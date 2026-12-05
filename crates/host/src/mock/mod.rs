//! A host that behaves like the TSS host, on a clock.
//!
//! All state sits behind one lock. Every call first brings the state up to the clock's time
//! (`sync`): due transitions happen then. Nothing runs in the background, so a test that moves a
//! [`ManualClock`](crate::ManualClock) sees exactly the same host every time.

mod civil;
mod files;
mod rpt;
mod services;

use std::collections::BTreeSet;
use std::io::{self, Read, Seek, SeekFrom};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::SystemTime;

use agent_core::config::WinPath;
use agent_protocol::ServiceId;

use crate::{
    A2sInfo, Clock, DirEntry, GameProcess, HostBackend, HostError, ScmState, ServiceInfo,
    ServiceStatus, StartMode,
};
use files::{Data, Files};
use rpt::Script;
use services::{Live, Pids, START_PENDING, STOP_PENDING, Service};

/// The fake A2S answer of a server that is online.
const A2S_MAP: &str = "Altis";
const A2S_MISSION: &str = "Waiting";
const A2S_MAX_PLAYERS: u8 = 40;

/// The mock host. Clones share the same host.
#[derive(Clone)]
pub struct MockHost(Arc<Inner>);

struct Inner {
    clock: Arc<dyn Clock>,
    state: Mutex<State>,
}

struct State {
    services: Vec<Service>,
    foreign_udp: BTreeSet<u16>,
    pids: Pids,
    files: Files,
}

impl State {
    fn service(&mut self, name: &ServiceId) -> Result<&mut Service, HostError> {
        self.services
            .iter_mut()
            .find(|s| &s.name == name)
            .ok_or_else(|| HostError::UnknownService(name.clone()))
    }

    /// Applies every transition and writes every RPT line due by `now`, in time order.
    fn sync(&mut self, now: SystemTime) {
        for service in &mut self.services {
            if service.state == ScmState::StartPending
                && let Some(started) = service.started_at
                && now >= started + START_PENDING
            {
                let game = GameProcess {
                    pid: self.pids.next(),
                    started_at: Some(started + START_PENDING),
                };
                service.state = ScmState::Running;
                service.game = Some(game);
                if let Some(role) = &service.role
                    && let Some(name) = role.console_log(game.pid)
                {
                    self.files
                        .create(role.profiles_dir(), &name, started + START_PENDING);
                }
            }
            if let Some(live) = &mut service.live {
                while let Some((due, _)) = live.pending.front()
                    && *due <= now
                {
                    if let Some((due, line)) = live.pending.pop_front() {
                        self.files
                            .append_data(&live.data, line.render(due).as_bytes(), due);
                    }
                }
            }
            if service.state == ScmState::StopPending
                && service
                    .stop_requested_at
                    .is_some_and(|t| now >= t + STOP_PENDING)
            {
                service.state = ScmState::Stopped;
                // Nothing is written once the process is gone.
                if let Some(live) = &mut service.live {
                    live.pending.clear();
                }
                service.pid = None;
                service.game = None;
                service.started_at = None;
                service.stop_requested_at = None;
            }
        }
    }
}

/// Creates the RPT of a run started at `at` and queues its start lines.
fn begin_run(service: &mut Service, files: &mut Files, at: SystemTime) {
    service.live = service.role.as_ref().map(|role| Live {
        data: files.create(role.profiles_dir(), &rpt::file_name(at), at),
        pending: Script::new(role.kind())
            .start
            .into_iter()
            .map(|l| (at + l.offset, l))
            .collect(),
    });
}

impl MockHost {
    /// The host as in the fixtures' snapshot, at the clock's current time.
    ///
    /// # Errors
    /// Names the fixture that failed to parse.
    pub fn new(clock: Arc<dyn Clock>) -> Result<Self, String> {
        let mut pids = Pids::new();
        let services = services::load(clock.now(), &mut pids)?;
        let hc_dirs: Vec<String> = services
            .iter()
            .filter_map(|s| match &s.role {
                Some(r @ services::Role::HeadlessClient { .. }) => {
                    Some(r.profiles_dir().as_str().to_ascii_lowercase())
                }
                _ => None,
            })
            .collect();
        let mut files = Files::from_fixtures(&hc_dirs)?;
        let mut services = services;
        for service in &mut services {
            if let (Some(started), Some(game)) = (service.started_at, service.game) {
                begin_run(service, &mut files, started);
                if let Some(role) = &service.role
                    && let Some(name) = role.console_log(game.pid)
                {
                    files.create(role.profiles_dir(), &name, started + START_PENDING);
                }
            }
        }
        Ok(Self(Arc::new(Inner {
            clock,
            state: Mutex::new(State {
                services,
                foreign_udp: BTreeSet::new(),
                pids,
                files,
            }),
        })))
    }

    /// From now on, `port` reads as bound by some other process.
    pub fn bind_foreign_udp(&self, port: u16) {
        self.lock().foreign_udp.insert(port);
    }

    /// Appends bytes to a file, as a writer on the host would.
    ///
    /// # Errors
    /// `NotFound` when there is no such file.
    pub fn append(&self, file: &WinPath, bytes: &[u8]) -> Result<(), HostError> {
        let now = self.0.clock.now();
        self.lock().files.append(file, bytes, now)
    }

    /// Deletes a file; readers that have it open keep reading it.
    ///
    /// # Errors
    /// `NotFound` when there is no such file.
    pub fn delete(&self, file: &WinPath) -> Result<(), HostError> {
        self.lock().files.delete(file)
    }

    /// The state, synced to the clock.
    fn lock(&self) -> MutexGuard<'_, State> {
        let mut state = self.0.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.sync(self.0.clock.now());
        state
    }
}

impl HostBackend for MockHost {
    type File = MockFile;

    fn services(&self) -> Result<Vec<ServiceInfo>, HostError> {
        Ok(self.lock().services.iter().map(Service::info).collect())
    }

    fn status(&self, service: &ServiceId) -> Result<ServiceStatus, HostError> {
        Ok(self.lock().service(service)?.status())
    }

    fn start(&self, service: &ServiceId) -> Result<(), HostError> {
        let now = self.0.clock.now();
        let mut state = self.lock();
        let State {
            services,
            pids,
            files,
            ..
        } = &mut *state;
        let service = services
            .iter_mut()
            .find(|s| &s.name == service)
            .ok_or_else(|| HostError::UnknownService(service.clone()))?;
        if service.start_mode == StartMode::Disabled {
            return Err(HostError::Disabled);
        }
        if service.state != ScmState::Stopped {
            return Err(HostError::NotStopped);
        }
        service.state = ScmState::StartPending;
        service.pid = Some(pids.next());
        service.started_at = Some(now);
        begin_run(service, files, now);
        state.sync(now);
        Ok(())
    }

    fn stop(&self, service: &ServiceId) -> Result<(), HostError> {
        let now = self.0.clock.now();
        let mut state = self.lock();
        let service = state.service(service)?;
        match service.state {
            ScmState::Running => {
                service.state = ScmState::StopPending;
                service.stop_requested_at = Some(now);
                if let (Some(role), Some(live)) = (&service.role, &mut service.live) {
                    let script = Script::new(role.kind());
                    // A server stopped while loading never reaches its later start lines.
                    live.pending.clear();
                    live.pending
                        .extend(script.stop.into_iter().map(|l| (now + l.offset, l)));
                }
                Ok(())
            }
            ScmState::Stopped => Err(HostError::NotActive),
            ScmState::StartPending | ScmState::StopPending => Err(HostError::CannotAcceptControl),
        }
    }

    fn game_process(&self, service: &ServiceId) -> Result<Option<GameProcess>, HostError> {
        Ok(self.lock().service(service)?.game)
    }

    fn udp_port_in_use(&self, port: u16) -> Result<bool, HostError> {
        let state = self.lock();
        let ours = state.services.iter().any(|s| {
            s.game.is_some()
                && s.ports()
                    .is_some_and(|(game, query)| port == game || port == query)
        });
        Ok(ours || state.foreign_udp.contains(&port))
    }

    fn list_dir(&self, dir: &WinPath) -> Result<Vec<DirEntry>, HostError> {
        self.lock().files.list(dir)
    }

    fn open_shared(&self, file: &WinPath) -> Result<Self::File, HostError> {
        let data = self.lock().files.open(file)?;
        Ok(MockFile {
            host: self.clone(),
            data,
            pos: 0,
        })
    }

    fn a2s_info(&self, addr: SocketAddr) -> Result<Option<A2sInfo>, HostError> {
        let now = self.0.clock.now();
        let state = self.lock();
        if addr.ip() != Ipv4Addr::LOCALHOST {
            return Ok(None);
        }
        let online = state
            .services
            .iter()
            .any(|s| s.ports().is_some_and(|(_, q)| q == addr.port()) && s.online(now));
        Ok(online.then(|| A2sInfo {
            map: A2S_MAP.to_owned(),
            mission: A2S_MISSION.to_owned(),
            players: 0,
            max_players: A2S_MAX_PLAYERS,
        }))
    }
}

/// An open mock file. Reading first brings the host up to the clock, so lines that fell due
/// since the last call are there; a deleted file stays readable through it.
pub struct MockFile {
    host: MockHost,
    data: Data,
    pos: u64,
}

impl Read for MockFile {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        drop(self.host.lock());
        let data = files::lock(&self.data);
        let start = usize::try_from(self.pos)
            .unwrap_or(usize::MAX)
            .min(data.len());
        let n = buf.len().min(data.len() - start);
        buf[..n].copy_from_slice(&data[start..start + n]);
        self.pos += n as u64;
        Ok(n)
    }
}

impl Seek for MockFile {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        drop(self.host.lock());
        let len = files::lock(&self.data).len() as u64;
        let target = match to {
            SeekFrom::Start(p) => Some(p),
            SeekFrom::End(d) => len.checked_add_signed(d),
            SeekFrom::Current(d) => self.pos.checked_add_signed(d),
        };
        self.pos = target.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "seek before the start of the file",
            )
        })?;
        Ok(self.pos)
    }
}
