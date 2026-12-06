//! The state monitor: one task that keeps the table of every watched service, follows their
//! RPTs, asks A2S, checks drift, and pushes every change (spec §1–§5, §7).
//!
//! Host events only say what to re-read; every state is derived from facts read after the
//! event. Host calls block, so they run on `spawn_blocking`.

mod facts;
mod follow;

use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use agent_core::Allowlist;
use agent_core::config::WinPath;
use agent_core::control::Current;
use agent_core::drift::{HostService, drift};
use agent_core::state::{hc_state, server_state};
use agent_core::topology::Topology;
use agent_host::{Clock, EventSink, HostBackend, HostError, HostEvent, Watch};
use agent_protocol::{
    A2sInfo, DriftWarning, HcState, InstanceId, InstanceStatus, Push, RunState, ServiceId,
    ServiceRole, ServiceState, ServiceStatus, Snapshot, UnixMillis,
};
use tokio::sync::{broadcast, mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio::time::{MissedTickBehavior, interval};

use facts::{Fetched, Inputs, Svc, fetch};

/// How often the monitor looks at what it isn't told about.
#[derive(Clone, Copy, Debug)]
pub struct Settings {
    /// How often followed RPTs are read.
    pub follow_interval: Duration,
    /// How often servers in the browser are asked over A2S.
    pub a2s_every: Duration,
    /// How often everything is re-read and drift is checked.
    pub recheck_every: Duration,
}

impl Settings {
    /// The spec's values: A2S every 10 s, the safety re-check every 60 s.
    #[must_use]
    pub fn new(follow_interval: Duration) -> Self {
        Self {
            follow_interval,
            a2s_every: Duration::from_secs(10),
            recheck_every: Duration::from_secs(60),
        }
    }
}

/// One service in the table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub status: ServiceStatus,
    /// What the control rules look at.
    pub current: Current,
}

/// Everything the agent knows right now.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Table {
    pub services: BTreeMap<ServiceId, Entry>,
    /// Per instance, its server's last A2S answer while it answers.
    pub a2s: BTreeMap<InstanceId, Option<A2sInfo>>,
    pub drift: Vec<DriftWarning>,
}

/// One line read from a followed RPT (for #12's live view).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FollowedLine {
    pub service: ServiceId,
    /// The line without its line end.
    pub text: Arc<str>,
}

/// A change in a watched directory, as the host reported it: what to re-list, not what is
/// there now (for the log registry).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DirEvent {
    /// A file appeared in `dir`.
    Created { dir: WinPath, name: String },
    /// A file disappeared from `dir`.
    Removed { dir: WinPath, name: String },
    /// Events may have been lost: re-list every directory.
    Resync,
}

/// What a burst of host events asks the monitor to re-read.
enum Reread {
    /// Everything (events may have been lost).
    All,
    /// These services, each once.
    Some(BTreeSet<ServiceId>),
}

/// A re-read request, with who to tell once it is in the table.
type Recheck = (ServiceId, Option<oneshot::Sender<()>>);

/// Talks to the monitor task.
#[derive(Clone)]
pub struct MonitorHandle {
    table: watch::Receiver<Table>,
    recheck: mpsc::UnboundedSender<Recheck>,
    lines: broadcast::Sender<FollowedLine>,
    dirs: broadcast::Sender<DirEvent>,
}

impl MonitorHandle {
    /// The table; `changed()` wakes on every update.
    #[must_use]
    pub fn table(&self) -> watch::Receiver<Table> {
        self.table.clone()
    }

    /// Asks for an immediate re-read of `service` (after the agent started or stopped it).
    pub fn recheck(&self, service: &ServiceId) {
        let _ = self.recheck.send((service.clone(), None));
    }

    /// Re-reads `service` now; returns once the table shows what was read.
    pub async fn refreshed(&self, service: &ServiceId) {
        let (done, wait) = oneshot::channel();
        if self.recheck.send((service.clone(), Some(done))).is_ok() {
            let _ = wait.await;
        }
    }

    /// Every line read from now on.
    #[must_use]
    pub fn lines(&self) -> broadcast::Receiver<FollowedLine> {
        self.lines.subscribe()
    }

    /// Every directory event of the monitor's host watch from now on. A lagging receiver
    /// should re-list everything, as for [`DirEvent::Resync`].
    #[must_use]
    pub fn dir_events(&self) -> broadcast::Receiver<DirEvent> {
        self.dirs.subscribe()
    }
}

/// The page's view of the table.
#[must_use]
pub fn snapshot(table: &Table, topo: &Topology, build: &str) -> Snapshot {
    let instances = topo
        .instances()
        .iter()
        .map(|(id, inst)| InstanceStatus {
            instance: id.clone(),
            label: inst.label.clone(),
            services: std::iter::once(&inst.server)
                .chain(&inst.headless)
                .filter_map(|s| table.services.get(s).map(|e| e.status.clone()))
                .collect(),
            a2s: table.a2s.get(id).cloned().flatten(),
        })
        .collect();
    Snapshot {
        instances,
        drift: table.drift.clone(),
        agent_build: build.to_owned(),
    }
}

fn millis(t: SystemTime) -> UnixMillis {
    UnixMillis::new(
        t.duration_since(UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX)),
    )
}

/// The monitor's own state; lives in its task.
struct Monitor<H: HostBackend> {
    host: Arc<H>,
    topo: Arc<Topology>,
    allowlist: Allowlist,
    clock: Arc<dyn Clock>,
    pushes: broadcast::Sender<Push>,
    lines: broadcast::Sender<FollowedLine>,
    dirs: broadcast::Sender<DirEvent>,
    table: watch::Sender<Table>,
    svcs: BTreeMap<ServiceId, Svc<H::File>>,
    /// The drift found by the last check.
    drift: Vec<DriftWarning>,
    /// When the monitor started: the `since` of states it found already in place.
    started: SystemTime,
}

/// Starts the monitor: reads every watched service once (so the first snapshot is complete),
/// subscribes to host events, and runs the loop on a task. Returns the handle and the task,
/// which runs until the process ends: if it ends, the monitor has died (a panic).
///
/// # Errors
/// When the host's event subscription can't be set up.
pub async fn spawn<H>(
    host: Arc<H>,
    topo: Arc<Topology>,
    allowlist: Allowlist,
    settings: Settings,
    clock: Arc<dyn Clock>,
    pushes: broadcast::Sender<Push>,
) -> Result<(MonitorHandle, JoinHandle<()>), HostError>
where
    H: HostBackend + 'static,
    H::File: 'static,
{
    for warning in topo.warnings() {
        tracing::warn!(%warning, "a discovered service is in no instance and is not watched");
    }
    let (events_tx, events) = mpsc::unbounded_channel();
    let sink: EventSink = Arc::new(move |e: HostEvent| {
        let _ = events_tx.send(e);
    });
    let services: Vec<ServiceId> = topo.services().keys().cloned().collect();
    // One watch per directory; Windows paths ignore case.
    let dirs: Vec<_> = topo
        .services()
        .values()
        .filter_map(|w| w.discovered.as_ref().map(|d| d.profiles_dir().clone()))
        .map(|d| (d.as_str().to_ascii_lowercase(), d))
        .collect::<BTreeMap<_, _>>()
        .into_values()
        .collect();
    let watch_host = Arc::clone(&host);
    let host_watch = blocking(move || watch_host.watch(&services, &dirs, sink)).await?;
    let (table_tx, table_rx) = watch::channel(Table::default());
    let (lines, _) = broadcast::channel(1024);
    let (dirs, _) = broadcast::channel(1024);
    let (recheck_tx, recheck_rx) = mpsc::unbounded_channel();
    let svcs = topo
        .services()
        .iter()
        .map(|(id, w)| (id.clone(), Svc::new(id.clone(), w)))
        .collect();
    let started = clock.now();
    let mut monitor = Monitor {
        host,
        topo,
        allowlist,
        clock,
        pushes,
        lines: lines.clone(),
        dirs: dirs.clone(),
        table: table_tx,
        svcs,
        drift: Vec::new(),
        started,
    };
    monitor.refresh_all().await;
    monitor.ask_a2s().await;
    monitor.check_drift().await;
    monitor.publish(true);
    let task = tokio::spawn(async move {
        monitor.run(settings, host_watch, events, recheck_rx).await;
    });
    let handle = MonitorHandle {
        table: table_rx,
        recheck: recheck_tx,
        lines,
        dirs,
    };
    Ok((handle, task))
}

/// Runs a blocking host call off the async threads.
async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    match tokio::task::spawn_blocking(f).await {
        Ok(t) => t,
        Err(e) => std::panic::resume_unwind(e.into_panic()),
    }
}

impl<H> Monitor<H>
where
    H: HostBackend + 'static,
    H::File: 'static,
{
    async fn run(
        &mut self,
        settings: Settings,
        host_watch: Watch,
        mut events: mpsc::UnboundedReceiver<HostEvent>,
        mut recheck: mpsc::UnboundedReceiver<Recheck>,
    ) {
        let mut follow = interval(settings.follow_interval);
        let mut a2s = interval(settings.a2s_every);
        let mut safety = interval(settings.recheck_every);
        for tick in [&mut follow, &mut a2s, &mut safety] {
            tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
            // The first tick is immediate; `spawn` just did all of that.
            tick.tick().await;
        }
        let mut rechecking = true;
        loop {
            tokio::select! {
                Some(event) = events.recv() => {
                    // What is already queued is handled together: each service is re-read
                    // once, and a resync re-reads everything once.
                    let queued = events.len();
                    let burst = std::iter::once(event)
                        .chain(std::iter::from_fn(|| events.try_recv().ok()).take(queued));
                    match self.coalesce(burst) {
                        Reread::All => self.refresh_all().await,
                        Reread::Some(ids) => {
                            for id in ids {
                                self.refresh(&id).await;
                            }
                        }
                    }
                    self.publish(false);
                }
                id = recheck.recv(), if rechecking => match id {
                    Some((id, done)) => {
                        self.refresh(&id).await;
                        self.publish(false);
                        if let Some(done) = done {
                            let _ = done.send(());
                        }
                    }
                    None => rechecking = false,
                },
                _ = follow.tick() => {
                    if self.read_followed().await {
                        self.publish(false);
                    }
                }
                _ = a2s.tick() => {
                    self.ask_a2s().await;
                    self.publish(false);
                }
                _ = safety.tick() => {
                    // Directories the watch lost are tried again; one that is back brings a
                    // resync.
                    host_watch.retry();
                    self.refresh_all().await;
                    self.check_drift().await;
                    self.publish(false);
                }
            }
        }
    }

    /// What a burst of host events asks to re-read. Every event is still passed on to
    /// [`MonitorHandle::dir_events`].
    fn coalesce(&self, burst: impl IntoIterator<Item = HostEvent>) -> Reread {
        let mut resync = false;
        let mut ids = BTreeSet::new();
        let mut dirs = BTreeMap::new();
        for event in burst {
            self.forward_dir_event(&event);
            match event {
                HostEvent::Service(id) => {
                    ids.insert(id);
                }
                HostEvent::FileCreated { dir, .. } | HostEvent::FileRemoved { dir, .. } => {
                    dirs.entry(dir.as_str().to_ascii_lowercase()).or_insert(dir);
                }
                HostEvent::Resync => resync = true,
            }
        }
        if resync {
            return Reread::All;
        }
        for dir in dirs.values() {
            ids.extend(
                self.svcs
                    .values()
                    .filter(|s| s.uses_dir(dir))
                    .map(|s| s.id.clone()),
            );
        }
        Reread::Some(ids)
    }

    /// Passes a directory event on to [`MonitorHandle::dir_events`].
    fn forward_dir_event(&self, event: &HostEvent) {
        let forwarded = match event {
            HostEvent::FileCreated { dir, name } => DirEvent::Created {
                dir: dir.clone(),
                name: name.clone(),
            },
            HostEvent::FileRemoved { dir, name } => DirEvent::Removed {
                dir: dir.clone(),
                name: name.clone(),
            },
            HostEvent::Resync => DirEvent::Resync,
            HostEvent::Service(_) => return,
        };
        let _ = self.dirs.send(forwarded);
    }

    async fn refresh_all(&mut self) {
        let ids: Vec<ServiceId> = self.svcs.keys().cloned().collect();
        for id in ids {
            self.refresh(&id).await;
        }
    }

    /// Re-reads one service from the host.
    async fn refresh(&mut self, id: &ServiceId) {
        let Some(svc) = self.svcs.get_mut(id) else {
            return;
        };
        let inputs = Inputs {
            id: id.clone(),
            logs: svc.logs.clone(),
            prev_pid: svc.game.map(|g| g.pid),
            follow: svc.follow.take(),
            floor: svc.floor,
            read_at: svc.read_at,
        };
        let host = Arc::clone(&self.host);
        let now = self.clock.now();
        let fetched: Fetched<H::File> = blocking(move || fetch(&*host, now, inputs)).await;
        if let Err(e) = &fetched.status {
            tracing::warn!(service = %id, error = %e, "cannot read a watched service");
        }
        let lines = svc.apply(fetched, now);
        svc.ingest(&lines, now);
        self.send_lines(id, lines);
    }

    /// Reads every followed RPT; whether a marker was found.
    async fn read_followed(&mut self) -> bool {
        let follows: Vec<_> = self
            .svcs
            .values_mut()
            .filter_map(|s| Some((s.id.clone(), s.follow.take()?)))
            .collect();
        if follows.is_empty() {
            return false;
        }
        let read = blocking(move || {
            follows
                .into_iter()
                .map(|(id, mut f)| {
                    let lines = f.read_lines().unwrap_or_default();
                    (id, f, lines)
                })
                .collect::<Vec<_>>()
        })
        .await;
        let now = self.clock.now();
        let mut found = false;
        for (id, f, lines) in read {
            if let Some(svc) = self.svcs.get_mut(&id) {
                svc.follow = Some(f);
                found |= svc.ingest(&lines, now);
            }
            self.send_lines(&id, lines);
        }
        found
    }

    fn send_lines(&self, id: &ServiceId, lines: Vec<String>) {
        if self.lines.receiver_count() == 0 {
            return;
        }
        for text in lines {
            let _ = self.lines.send(FollowedLine {
                service: id.clone(),
                text: text.into(),
            });
        }
    }

    /// Asks A2S of each server that is in the browser.
    async fn ask_a2s(&mut self) {
        let now = self.clock.now();
        let asked: Vec<(ServiceId, u16)> = self
            .svcs
            .values()
            .filter(|s| s.role == ServiceRole::Server)
            .filter(|s| {
                matches!(
                    server_state(&s.server_facts(), now),
                    ServiceState::InBrowser | ServiceState::Online
                )
            })
            .filter_map(|s| Some((s.id.clone(), s.query_port?)))
            .collect();
        for (id, port) in asked {
            let host = Arc::clone(&self.host);
            let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
            let answer = blocking(move || host.a2s_info(addr)).await;
            let now = self.clock.now();
            if let Some(svc) = self.svcs.get_mut(&id) {
                match answer {
                    Ok(Some(info)) => {
                        svc.a2s_at = Some(now);
                        svc.a2s = Some(A2sInfo {
                            name: info.name,
                            map: info.map,
                            mission: info.mission,
                            players: u16::from(info.players),
                            max_players: u16::from(info.max_players),
                        });
                    }
                    Ok(None) => svc.a2s = None,
                    Err(e) => {
                        tracing::warn!(service = %id, error = %e, "A2S query failed");
                        svc.a2s = None;
                    }
                }
            }
        }
    }

    /// Compares the host with the config and stores the warnings in the table.
    async fn check_drift(&mut self) {
        let host = Arc::clone(&self.host);
        let dirs: Vec<(ServiceId, agent_core::config::WinPath)> = self
            .svcs
            .values()
            .filter_map(|s| Some((s.id.clone(), s.logs.as_ref()?.0.clone())))
            .collect();
        let read = blocking(move || {
            let services = host.services();
            let missing: BTreeSet<ServiceId> = dirs
                .into_iter()
                .filter(|(_, d)| matches!(host.list_dir(d), Err(HostError::NotFound(_))))
                .map(|(s, _)| s)
                .collect();
            (services, missing)
        })
        .await;
        let (services, missing) = match read {
            (Ok(services), missing) => (services, missing),
            (Err(e), _) => {
                tracing::warn!(error = %e, "cannot list the host's services for drift");
                return;
            }
        };
        let rows: Vec<HostService<'_>> = services
            .iter()
            .map(|s| HostService {
                name: s.name.as_str(),
                path_name: &s.path_name,
            })
            .collect();
        self.drift = drift(&self.topo, &self.allowlist, &rows, &missing);
    }

    /// Derives every state; updates the table and pushes what changed (not on `initial`).
    fn publish(&mut self, initial: bool) {
        let now = self.clock.now();
        let mut table = self.table.borrow().clone();
        let mut pushes = Vec::new();
        // A server below the browser has no A2S answer to show.
        for svc in self.svcs.values_mut() {
            if svc.role == ServiceRole::Server
                && !matches!(
                    server_state(&svc.server_facts(), now),
                    ServiceState::InBrowser | ServiceState::Online
                )
            {
                svc.a2s = None;
            }
        }
        for svc in self.svcs.values() {
            let state = self.derive(svc, now);
            let game_pid = svc.game.map(|g| g.pid);
            let old = table.services.get(&svc.id);
            let since = match old {
                Some(o) if o.status.state == state && o.status.game_pid == game_pid => {
                    o.status.since
                }
                Some(_) => millis(now),
                None => millis(initial_since(
                    state,
                    svc.game.map(|g| g.started_at),
                    self.started,
                )),
            };
            let changed =
                old.is_some_and(|o| o.status.state != state || o.status.game_pid != game_pid);
            let status = ServiceStatus {
                service: svc.id.clone(),
                instance: svc.instance.clone(),
                role: svc.role,
                state,
                since,
                game_pid,
            };
            if changed && !initial {
                pushes.push(Push::StateChanged {
                    status: status.clone(),
                });
            }
            table.services.insert(
                svc.id.clone(),
                Entry {
                    status,
                    current: Current {
                        scm: svc.scm,
                        disabled: svc.disabled,
                    },
                },
            );
        }
        for (id, inst) in self.topo.instances() {
            let a2s = self.svcs.get(&inst.server).and_then(|s| s.a2s.clone());
            let old = table.a2s.insert(id.clone(), a2s.clone());
            if !initial && old.flatten() != a2s {
                pushes.push(Push::A2sChanged {
                    instance: id.clone(),
                    a2s,
                });
            }
        }
        if table.drift != self.drift {
            table.drift.clone_from(&self.drift);
            if !initial {
                pushes.push(Push::Drift {
                    warnings: self.drift.clone(),
                });
            }
        }
        self.table.send_replace(table);
        for push in pushes {
            let _ = self.pushes.send(push);
        }
    }

    fn derive(&self, svc: &Svc<H::File>, now: SystemTime) -> RunState {
        match svc.role {
            ServiceRole::HeadlessClient => {
                let server = self
                    .topo
                    .instances()
                    .get(&svc.instance)
                    .and_then(|i| self.svcs.get(&i.server))
                    .map(Svc::server_facts);
                RunState::Hc(hc_state(&svc.hc_facts(), server.as_ref()))
            }
            ServiceRole::Server | ServiceRole::Unknown => {
                RunState::Server(server_state(&svc.server_facts(), now))
            }
        }
    }
}

/// The `since` of a state found already in place: the game start for states of a running
/// game, else the monitor's start.
fn initial_since(
    state: RunState,
    game_start: Option<SystemTime>,
    started: SystemTime,
) -> SystemTime {
    let running = match state {
        RunState::Server(s) => matches!(
            s,
            ServiceState::Running
                | ServiceState::Listening
                | ServiceState::InBrowser
                | ServiceState::Online
        ),
        RunState::Hc(h) => matches!(h, HcState::Waiting | HcState::Connected),
    };
    match game_start {
        Some(t) if running => t,
        _ => started,
    }
}
