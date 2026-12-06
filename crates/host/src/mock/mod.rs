//! A host that behaves like the TSS host, on a clock.
//!
//! All state sits behind one lock. Every call first brings the state up to the clock's time
//! (`sync`): due transitions happen then. Nothing runs in the background, so a test that moves a
//! [`ManualClock`](crate::ManualClock) sees exactly the same host every time.

mod civil;
mod files;
mod rpt;
mod services;

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Read, Seek, SeekFrom};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Barrier, Mutex, MutexGuard, PoisonError, Weak};
use std::time::SystemTime;

use agent_core::config::WinPath;
use agent_protocol::ServiceId;

use crate::{
    A2sInfo, Clock, DirEntry, EventSink, GameProcess, HostBackend, HostError, HostEvent, ScmState,
    ServiceInfo, ServiceListing, ServiceStatus, StartMode, Watch,
};
use files::{Data, Files};
use rpt::Script;
pub use services::StartBehavior;
use services::{Live, Pids, START_PENDING, STOP_PENDING, Service};

/// The fake A2S answer of a server that is online.
const A2S_NAME: &str = "TSS Combat Server (mock)";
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
    watchers: Vec<Watcher>,
    next_watcher: u64,
    /// How often a watch was asked to re-open what it lost.
    watch_retries: usize,
    /// Changes not yet delivered to the watchers.
    changes: Vec<Change>,
    /// The host's UTC offset in seconds at a time (RPT names and stamps are local time).
    zone: Zone,
    /// Per service, how many more `status`/`game_process` calls fail (a transient error).
    failing_reads: BTreeMap<ServiceId, u32>,
    /// Whether game start times are unreadable (as for an unprivileged account).
    hide_start_times: bool,
    /// Services whose name or config can't be read, by raw name.
    unreadable: Vec<String>,
    /// A barrier every port check meets twice: on arrival and before it answers.
    port_gate: Option<Arc<Barrier>>,
}

/// The host's UTC offset in seconds at a time.
pub type Zone = Arc<dyn Fn(SystemTime) -> i32 + Send + Sync>;

/// `at` as the host's local clock shows it, read as if it were UTC.
fn local(zone: &Zone, at: SystemTime) -> SystemTime {
    let offset = zone(at);
    let d = std::time::Duration::from_secs(u64::from(offset.unsigned_abs()));
    if offset >= 0 { at + d } else { at - d }
}

/// One `watch` subscription.
struct Watcher {
    id: u64,
    services: BTreeSet<ServiceId>,
    /// Lower-cased directory key → the path as the watcher gave it.
    dirs: BTreeMap<String, WinPath>,
    sink: EventSink,
}

/// A change the watchers may want to hear about.
enum Change {
    Service(ServiceId),
    FileCreated { dir: String, name: String },
    FileRemoved { dir: String, name: String },
}

impl State {
    /// Counts down a transient failure set by [`MockHost::fail_next_reads`].
    fn failing_read(&mut self, service: &ServiceId) -> Result<(), HostError> {
        match self.failing_reads.get_mut(service) {
            Some(n) if *n > 0 => {
                *n -= 1;
                Err(HostError::Io("injected read failure".to_owned()))
            }
            _ => Ok(()),
        }
    }

    fn service(&mut self, name: &ServiceId) -> Result<&mut Service, HostError> {
        self.services
            .iter_mut()
            .find(|s| &s.name == name)
            .ok_or_else(|| HostError::UnknownService(name.clone()))
    }

    /// Delivers the pending changes to the watchers that asked for them.
    fn flush(&mut self) {
        for change in self.changes.drain(..) {
            for w in &self.watchers {
                let event = match &change {
                    Change::Service(name) if w.services.contains(name) => {
                        HostEvent::Service(name.clone())
                    }
                    Change::FileCreated { dir, name } => match w.dirs.get(dir) {
                        Some(path) => HostEvent::FileCreated {
                            dir: path.clone(),
                            name: name.clone(),
                        },
                        None => continue,
                    },
                    Change::FileRemoved { dir, name } => match w.dirs.get(dir) {
                        Some(path) => HostEvent::FileRemoved {
                            dir: path.clone(),
                            name: name.clone(),
                        },
                        None => continue,
                    },
                    Change::Service(_) => continue,
                };
                (w.sink)(event);
            }
        }
    }

    /// Applies every transition and writes every RPT line due by `now`, in time order.
    fn sync(&mut self, now: SystemTime) {
        for service in &mut self.services {
            if service.state == ScmState::StartPending
                && service.start_behavior != StartBehavior::Hangs
                && let Some(started) = service.started_at
                && now >= started + START_PENDING
            {
                self.changes.push(Change::Service(service.name.clone()));
                if service.start_behavior == StartBehavior::Fails {
                    service.state = ScmState::Stopped;
                    service.pid = None;
                    service.started_at = None;
                    continue;
                }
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
                    self.changes.push(Change::FileCreated {
                        dir: files::key(role.profiles_dir().as_str()),
                        name,
                    });
                }
            }
            if let Some(live) = &mut service.live {
                while let Some((due, _)) = live.pending.front()
                    && *due <= now
                {
                    if let Some((due, line)) = live.pending.pop_front() {
                        let text = line.render(local(&self.zone, due));
                        self.files.append_data(&live.data, text.as_bytes(), due);
                    }
                }
            }
            if service.state == ScmState::StopPending
                && service
                    .stop_requested_at
                    .is_some_and(|t| now >= t + STOP_PENDING)
            {
                service.state = ScmState::Stopped;
                self.changes.push(Change::Service(service.name.clone()));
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

/// Creates the RPT of a run started at `at` and queues its start lines; returns the change.
fn begin_run(
    service: &mut Service,
    files: &mut Files,
    zone: &Zone,
    at: SystemTime,
) -> Option<Change> {
    let role = service.role.as_ref()?;
    let name = rpt::file_name(local(zone, at));
    service.live = Some(Live {
        data: files.create(role.profiles_dir(), &name, at),
        pending: Script::new(role.kind())
            .start
            .into_iter()
            .map(|l| (at + l.offset, l))
            .collect(),
    });
    Some(Change::FileCreated {
        dir: files::key(role.profiles_dir().as_str()),
        name,
    })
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
        let zone: Zone = Arc::new(|_| 0);
        for service in &mut services {
            if let (Some(started), Some(game)) = (service.started_at, service.game) {
                let _ = begin_run(service, &mut files, &zone, started);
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
                watchers: Vec::new(),
                next_watcher: 0,
                watch_retries: 0,
                changes: Vec::new(),
                zone,
                failing_reads: BTreeMap::new(),
                hide_start_times: false,
                unreadable: Vec::new(),
                port_gate: None,
            }),
        })))
    }

    /// Adds a stopped, manual-start service that isn't a game (no role), e.g. the agent's own.
    pub fn add_service(&self, name: ServiceId, path_name: &str) {
        self.lock().services.push(services::Service {
            name,
            path_name: path_name.to_owned(),
            start_mode: StartMode::Manual,
            state: ScmState::Stopped,
            pid: None,
            game: None,
            started_at: None,
            stop_requested_at: None,
            role: None,
            live: None,
            start_behavior: StartBehavior::Normal,
        });
    }

    /// From now on, every `udp_port_in_use` meets `gate` twice: once when it arrives, and
    /// again before it reads the host and answers. A test holds a port check in flight with it.
    pub fn hold_port_checks(&self, gate: Arc<Barrier>) {
        self.lock().port_gate = Some(gate);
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

    /// Places a link or junction named `name` in `dir`: `list_dir` leaves it out and
    /// `open_shared` refuses it, as on Windows.
    pub fn add_link(&self, dir: &WinPath, name: &str) {
        self.lock().files.add_link(dir, name);
    }

    /// Deletes a file; readers that have it open keep reading it.
    ///
    /// # Errors
    /// `NotFound` when there is no such file.
    pub fn delete(&self, file: &WinPath) -> Result<(), HostError> {
        let mut state = self.lock();
        let (dir, name) = state.files.delete(file)?;
        state.changes.push(Change::FileRemoved { dir, name });
        state.flush();
        Ok(())
    }

    /// The host's time zone from now on: its UTC offset in seconds at a time. RPTs created
    /// and lines written from now on use it; the fixtures' runs are named in UTC.
    pub fn set_zone(&self, zone: impl Fn(SystemTime) -> i32 + Send + Sync + 'static) {
        self.lock().zone = Arc::new(zone);
    }

    /// The next `count` `status` and `game_process` calls for `service` fail with an I/O error.
    pub fn fail_next_reads(&self, service: &ServiceId, count: u32) {
        self.lock().failing_reads.insert(service.clone(), count);
    }

    /// Whether `game_process` hides the game's start time (as for an unprivileged account).
    pub fn hide_start_times(&self, hide: bool) {
        self.lock().hide_start_times = hide;
    }

    /// From now on, `service_listing` reports these services as unreadable.
    pub fn set_unreadable_services(&self, names: Vec<String>) {
        self.lock().unreadable = names;
    }

    /// What the next starts of `service` do (unknown services are ignored).
    pub fn set_start_behavior(&self, service: &ServiceId, behavior: StartBehavior) {
        if let Ok(s) = self.lock().service(service) {
            s.start_behavior = behavior;
        }
    }

    /// How often [`Watch::retry`] was called on this host's watches.
    #[must_use]
    pub fn watch_retries(&self) -> usize {
        self.lock().watch_retries
    }

    /// The state, synced to the clock.
    fn lock(&self) -> MutexGuard<'_, State> {
        let mut state = self.0.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.sync(self.0.clock.now());
        state.flush();
        state
    }
}

impl HostBackend for MockHost {
    type File = MockFile;

    fn services(&self) -> Result<Vec<ServiceInfo>, HostError> {
        Ok(self.lock().services.iter().map(Service::info).collect())
    }

    fn service_listing(&self) -> Result<ServiceListing, HostError> {
        let state = self.lock();
        Ok(ServiceListing {
            services: state.services.iter().map(Service::info).collect(),
            unreadable: state.unreadable.clone(),
        })
    }

    fn status(&self, service: &ServiceId) -> Result<ServiceStatus, HostError> {
        let mut state = self.lock();
        state.failing_read(service)?;
        Ok(state.service(service)?.status())
    }

    fn start(&self, service: &ServiceId) -> Result<(), HostError> {
        let now = self.0.clock.now();
        let mut state = self.lock();
        let State {
            services,
            pids,
            files,
            zone,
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
        let mut changes = vec![Change::Service(service.name.clone())];
        if service.start_behavior == StartBehavior::Normal {
            changes.extend(begin_run(service, files, zone, now));
        }
        state.changes.extend(changes);
        state.sync(now);
        state.flush();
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
                let name = service.name.clone();
                if let (Some(role), Some(live)) = (&service.role, &mut service.live) {
                    let script = Script::new(role.kind());
                    // A server stopped while loading never reaches its later start lines.
                    live.pending.clear();
                    live.pending
                        .extend(script.stop.into_iter().map(|l| (now + l.offset, l)));
                }
                state.changes.push(Change::Service(name));
                state.flush();
                Ok(())
            }
            ScmState::Stopped => Err(HostError::NotActive),
            ScmState::StartPending | ScmState::StopPending => Err(HostError::CannotAcceptControl),
        }
    }

    fn game_process(&self, service: &ServiceId) -> Result<Option<GameProcess>, HostError> {
        let mut state = self.lock();
        state.failing_read(service)?;
        let hide = state.hide_start_times;
        Ok(state.service(service)?.game.map(|g| GameProcess {
            started_at: g.started_at.filter(|_| !hide),
            ..g
        }))
    }

    fn udp_port_in_use(&self, port: u16) -> Result<bool, HostError> {
        let gate = self.lock().port_gate.clone();
        if let Some(gate) = gate {
            gate.wait();
            gate.wait();
        }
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
            name: A2S_NAME.to_owned(),
            map: A2S_MAP.to_owned(),
            mission: A2S_MISSION.to_owned(),
            players: 0,
            max_players: A2S_MAX_PLAYERS,
        }))
    }

    fn watch(
        &self,
        services: &[ServiceId],
        dirs: &[WinPath],
        sink: EventSink,
    ) -> Result<Watch, HostError> {
        let mut state = self.lock();
        let id = state.next_watcher;
        state.next_watcher += 1;
        state.watchers.push(Watcher {
            id,
            services: services.iter().cloned().collect(),
            dirs: dirs
                .iter()
                .map(|d| (files::key(d.as_str()), d.clone()))
                .collect(),
            sink,
        });
        let inner: Weak<Inner> = Arc::downgrade(&self.0);
        let retried = Weak::clone(&inner);
        // The mock loses no directory; a retry is only counted.
        Ok(Watch::with_retry(
            move || {
                if let Some(inner) = inner.upgrade() {
                    let mut state = inner.state.lock().unwrap_or_else(PoisonError::into_inner);
                    state.watchers.retain(|w| w.id != id);
                }
            },
            move || {
                if let Some(inner) = retried.upgrade() {
                    let mut state = inner.state.lock().unwrap_or_else(PoisonError::into_inner);
                    state.watch_retries += 1;
                }
            },
        ))
    }

    fn utc_offset(&self, at: SystemTime) -> Result<i32, HostError> {
        Ok((self.lock().zone)(at))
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
