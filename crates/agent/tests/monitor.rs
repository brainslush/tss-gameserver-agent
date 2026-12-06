//! The state monitor over the mock host, on paused time.
#![allow(clippy::unwrap_used, reason = "tests")]

mod harness;

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use agent::monitor::{self, Settings, snapshot};
use agent_core::config::WinPath;
use agent_core::topology::Topology;
use agent_host::mock::{MockFile, MockHost};
use agent_host::{
    A2sInfo, Clock, DirEntry, EventSink, GameProcess, HostBackend, HostError, HostEvent,
    ServiceInfo, ServiceStatus, Watch,
};
use agent_protocol::{HcState, InstanceId, Push, RunState, ServiceId, ServiceState};
use harness::{
    COMBAT_DIR, HC1_DIR, PausedClock, RUNNING_RPT, config, id, monitored, monitored_with,
    next_push, next_state, path, secs, state_of,
};

fn server_state(s: ServiceState) -> RunState {
    RunState::Server(s)
}

#[tokio::test(start_paused = true)]
async fn initial_table_matches_running_fixture() {
    let m = monitored().await;
    tokio::time::sleep(secs(11)).await;
    assert_eq!(
        state_of(&m.monitor, &id("TSS Combat Server")),
        server_state(ServiceState::Online)
    );
    assert_eq!(
        state_of(&m.monitor, &id("TSS-HC1")),
        RunState::Hc(HcState::Connected)
    );
    assert_eq!(
        state_of(&m.monitor, &id("TSS-HC2")),
        RunState::Hc(HcState::Stopped)
    );
    let table = m.monitor.table().borrow().clone();
    let combat = InstanceId::try_from("tss-combat").unwrap();
    let a2s = table.a2s[&combat].clone().unwrap();
    assert_eq!(
        (a2s.map.as_str(), a2s.mission.as_str(), a2s.max_players),
        ("Altis", "Waiting", 40)
    );
    let snap = snapshot(&table, &m.topo, "test");
    assert_eq!(snap.instances.len(), 1);
    assert_eq!(snap.instances[0].services.len(), 3);
    assert_eq!(snap.instances[0].label, "TSS Combat");
    assert_eq!(snap.drift, vec![]);
    assert_eq!(snap.agent_build, "test");
}

#[tokio::test(start_paused = true)]
async fn the_first_table_is_complete_without_waiting() {
    let m = monitored().await;
    // The servers are known as soon as `spawn` returns, before any tick.
    assert_eq!(m.monitor.table().borrow().services.len(), 3);
    assert_eq!(
        state_of(&m.monitor, &id("TSS-HC1")),
        RunState::Hc(HcState::Connected)
    );
}

#[tokio::test(start_paused = true)]
async fn external_stop_is_pushed() {
    let mut m = monitored().await;
    let hc1 = id("TSS-HC1");
    m.host.stop(&hc1).unwrap();
    let (state, pid) = next_state(&mut m.rx, &hc1, secs(2)).await;
    assert_eq!(state, RunState::Hc(HcState::Stopping));
    assert!(pid.is_some());
    let (state, pid) = next_state(&mut m.rx, &hc1, secs(10)).await;
    assert_eq!(state, RunState::Hc(HcState::Stopped));
    assert_eq!(pid, None);
}

#[tokio::test(start_paused = true)]
async fn start_progresses_through_server_states() {
    let mut m = monitored().await;
    let server = id("TSS Combat Server");
    m.host.stop(&server).unwrap();
    loop {
        let (state, _) = next_state(&mut m.rx, &server, secs(10)).await;
        if state == server_state(ServiceState::Stopped) {
            break;
        }
    }
    // The A2S answer went with the server (pushed when it left the browser).
    let combat = InstanceId::try_from("tss-combat").unwrap();
    assert_eq!(m.monitor.table().borrow().a2s[&combat], None);

    let started = tokio::time::Instant::now();
    m.host.start(&server).unwrap();
    let mut seen = Vec::new();
    let mut listening_after = None;
    while seen.last() != Some(&server_state(ServiceState::Online)) {
        let (state, _) = next_state(&mut m.rx, &server, secs(70)).await;
        if state == server_state(ServiceState::Listening) {
            listening_after = Some(started.elapsed());
        }
        seen.push(state);
    }
    assert_eq!(
        seen,
        [
            ServiceState::Starting,
            ServiceState::Running,
            ServiceState::Listening,
            ServiceState::InBrowser,
            ServiceState::Online
        ]
        .map(server_state)
    );
    // Review Focus 3: the new run's markers start empty; Listening comes from its own line.
    assert!(listening_after.unwrap() >= secs(50), "{listening_after:?}");
    let back = next_push(&mut m.rx, secs(1), |p| matches!(p, Push::A2sChanged { .. })).await;
    assert!(
        matches!(back, Push::A2sChanged { a2s: Some(_), .. }),
        "{back:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn hc_waits_again_after_its_server_restarts() {
    let mut m = monitored().await;
    let server = id("TSS Combat Server");
    let hc1 = id("TSS-HC1");
    m.host.stop(&server).unwrap();
    tokio::time::sleep(secs(5)).await;
    m.host.start(&server).unwrap();
    loop {
        let (state, _) = next_state(&mut m.rx, &hc1, secs(10)).await;
        if state == RunState::Hc(HcState::Waiting) {
            break;
        }
    }
}

#[tokio::test(start_paused = true)]
async fn partial_line_is_matched_once_complete() {
    let m = monitored().await;
    let mut lines = m.monitor.lines();
    let rpt = path(COMBAT_DIR, RUNNING_RPT);
    m.host
        .append(&rpt, b"2026/12/04, 15:00:00 Connected to Ste")
        .unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(lines.try_recv().is_err());
    m.host.append(&rpt, b"am servers\r\n").unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    let line = lines.try_recv().unwrap();
    assert_eq!(line.service, id("TSS Combat Server"));
    assert_eq!(
        &*line.text,
        "2026/12/04, 15:00:00 Connected to Steam servers"
    );
    assert!(lines.try_recv().is_err());
}

#[tokio::test(start_paused = true)]
async fn deleted_rpt_does_not_break_the_follower() {
    let m = monitored().await;
    let hc1 = id("TSS-HC1");
    m.host.delete(&path(HC1_DIR, RUNNING_RPT)).unwrap();
    tokio::time::sleep(secs(2)).await;
    assert_eq!(state_of(&m.monitor, &hc1), RunState::Hc(HcState::Connected));
    // The monitor still works: an external stop is still seen.
    m.host.stop(&hc1).unwrap();
    tokio::time::sleep(secs(1)).await;
    assert_eq!(state_of(&m.monitor, &hc1), RunState::Hc(HcState::Stopping));
}

#[tokio::test(start_paused = true)]
async fn followed_lines_carry_no_diagnostics_into_state() {
    let m = monitored().await;
    tokio::time::sleep(secs(11)).await;
    let before = m.monitor.table().borrow().clone();
    m.host
        .append(
            &path(COMBAT_DIR, RUNNING_RPT),
            b"2026/12/04, 15:00:11    Player1 bandwidth=<12,34> ping=<56,78> desync=0\r\n",
        )
        .unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    let after = m.monitor.table().borrow().clone();
    assert_eq!(before.services, after.services);
}

/// 2026-12-04T14:30:00Z: between the fixture runs' start (14:00Z) and the monitor's (15:00Z).
fn dst_switch() -> std::time::SystemTime {
    std::time::UNIX_EPOCH + Duration::from_mins(29_939_910)
}

#[tokio::test(start_paused = true)]
async fn dst_switch_since_the_run_started_still_finds_its_rpt() {
    // Review Focus 5: the runs began at UTC+0 local; the agent starts after a switch to +1 h.
    let mut m = monitored_with(|h| h.set_zone(|at| if at < dst_switch() { 0 } else { 3600 })).await;
    let server = id("TSS Combat Server");
    assert_eq!(
        state_of(&m.monitor, &id("TSS-HC1")),
        RunState::Hc(HcState::Connected)
    );
    assert!(matches!(
        state_of(&m.monitor, &server),
        RunState::Server(ServiceState::InBrowser | ServiceState::Online)
    ));
    // A new run is named in the new local time and is followed too.
    m.host.stop(&server).unwrap();
    tokio::time::sleep(secs(10)).await;
    m.host.start(&server).unwrap();
    loop {
        let (state, _) = next_state(&mut m.rx, &server, secs(70)).await;
        if state == server_state(ServiceState::Listening) {
            break;
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_transient_read_error_pushes_no_state() {
    let mut m = monitored().await;
    let server = id("TSS Combat Server");
    tokio::time::sleep(secs(11)).await;
    assert_eq!(
        state_of(&m.monitor, &server),
        server_state(ServiceState::Online)
    );
    while m.rx.try_recv().is_ok() {}
    m.host.fail_next_reads(&server, 2);
    m.monitor.recheck(&server);
    tokio::time::sleep(secs(5)).await;
    while let Ok(push) = m.rx.try_recv() {
        if let Push::StateChanged { status } = &push {
            assert_ne!(status.service, server, "{push:?}");
        }
    }
    assert_eq!(
        state_of(&m.monitor, &server),
        server_state(ServiceState::Online)
    );
}

#[tokio::test(start_paused = true)]
async fn unreadable_start_times_still_show_a_connected_hc() {
    // Review Focus 1, as an unprivileged account sees it: no game start times.
    let m = monitored_with(|h| h.hide_start_times(true)).await;
    assert_eq!(
        state_of(&m.monitor, &id("TSS-HC1")),
        RunState::Hc(HcState::Connected)
    );
    assert!(matches!(
        state_of(&m.monitor, &id("TSS Combat Server")),
        RunState::Server(ServiceState::InBrowser | ServiceState::Online)
    ));
}

/// The mock host, counting the monitor's re-reads and keeping the watch's sink, so a test can
/// queue host events before the monitor's loop runs.
struct Counting {
    inner: MockHost,
    /// `status` calls: one per service re-read.
    status: AtomicUsize,
    /// `list_dir` calls per directory, lower-cased.
    listed: Mutex<BTreeMap<String, usize>>,
    sink: Mutex<Option<EventSink>>,
}

impl Counting {
    fn statuses(&self) -> usize {
        self.status.load(Ordering::SeqCst)
    }

    fn listings(&self, dir: &str) -> usize {
        self.listed
            .lock()
            .unwrap()
            .get(&dir.to_ascii_lowercase())
            .copied()
            .unwrap_or(0)
    }

    fn send(&self, event: HostEvent) {
        let sink = self.sink.lock().unwrap().clone().unwrap();
        sink(event);
    }
}

impl HostBackend for Counting {
    type File = MockFile;

    fn services(&self) -> Result<Vec<ServiceInfo>, HostError> {
        self.inner.services()
    }
    fn status(&self, s: &ServiceId) -> Result<ServiceStatus, HostError> {
        self.status.fetch_add(1, Ordering::SeqCst);
        self.inner.status(s)
    }
    fn start(&self, s: &ServiceId) -> Result<(), HostError> {
        self.inner.start(s)
    }
    fn stop(&self, s: &ServiceId) -> Result<(), HostError> {
        self.inner.stop(s)
    }
    fn game_process(&self, s: &ServiceId) -> Result<Option<GameProcess>, HostError> {
        self.inner.game_process(s)
    }
    fn udp_port_in_use(&self, port: u16) -> Result<bool, HostError> {
        self.inner.udp_port_in_use(port)
    }
    fn list_dir(&self, dir: &WinPath) -> Result<Vec<DirEntry>, HostError> {
        *self
            .listed
            .lock()
            .unwrap()
            .entry(dir.as_str().to_ascii_lowercase())
            .or_default() += 1;
        self.inner.list_dir(dir)
    }
    fn open_shared(&self, file: &WinPath) -> Result<MockFile, HostError> {
        self.inner.open_shared(file)
    }
    fn a2s_info(&self, addr: SocketAddr) -> Result<Option<A2sInfo>, HostError> {
        self.inner.a2s_info(addr)
    }
    fn watch(
        &self,
        services: &[ServiceId],
        dirs: &[WinPath],
        sink: EventSink,
    ) -> Result<Watch, HostError> {
        *self.sink.lock().unwrap() = Some(Arc::clone(&sink));
        self.inner.watch(services, dirs, sink)
    }
    fn utc_offset(&self, at: SystemTime) -> Result<i32, HostError> {
        self.inner.utc_offset(at)
    }
}

/// The monitor over a [`Counting`] host; its first full read is done when this returns.
async fn counted() -> (Arc<Counting>, monitor::MonitorHandle) {
    let clock: Arc<dyn Clock> = Arc::new(PausedClock::new());
    let host = Arc::new(Counting {
        inner: MockHost::new(Arc::clone(&clock)).unwrap(),
        status: AtomicUsize::new(0),
        listed: Mutex::new(BTreeMap::new()),
        sink: Mutex::new(None),
    });
    let config = config();
    let (pushes, _) = tokio::sync::broadcast::channel(1024);
    let (handle, _task) = monitor::spawn(
        Arc::clone(&host),
        Arc::new(Topology::from_config(&config)),
        config.allowlist().clone(),
        Settings::new(config.follow_interval()),
        clock,
        pushes,
    )
    .await
    .unwrap();
    (host, handle)
}

fn hc1_created(n: usize) -> HostEvent {
    HostEvent::FileCreated {
        dir: WinPath::parse(HC1_DIR).unwrap(),
        name: format!("file{n}.log"),
    }
}

#[tokio::test(start_paused = true)]
async fn burst_of_events_rereads_once() {
    // One Resync after a burst: one full re-read, and no per-directory re-read besides it.
    let (host, monitor) = counted().await;
    let services = monitor.table().borrow().services.len();
    let (statuses, listings) = (host.statuses(), host.listings(HC1_DIR));
    let mut dir_events = monitor.dir_events();
    for n in 0..50 {
        host.send(hc1_created(n));
    }
    host.send(HostEvent::Resync);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(host.statuses() - statuses, services);
    assert_eq!(host.listings(HC1_DIR) - listings, 1);
    // The log registry still hears every event.
    let mut forwarded = 0;
    while dir_events.try_recv().is_ok() {
        forwarded += 1;
    }
    assert_eq!(forwarded, 51);

    // A burst in one directory: that directory is re-read once.
    let (statuses, listings) = (host.statuses(), host.listings(HC1_DIR));
    for n in 0..50 {
        host.send(hc1_created(n));
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(host.listings(HC1_DIR) - listings, 1);
    assert_eq!(host.statuses() - statuses, 1);
}

#[tokio::test(start_paused = true)]
async fn retry_restores_a_dropped_dir_watch() {
    let m = monitored().await;
    let before = m.host.watch_retries();
    tokio::time::sleep(Settings::new(Duration::from_millis(250)).recheck_every + secs(1)).await;
    assert_eq!(m.host.watch_retries(), before + 1);
}
