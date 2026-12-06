//! `cli::serve` over the mock host, on paused time: it ends with an error when a supervised
//! task dies, and with `Ok` on shutdown.
#![allow(clippy::unwrap_used, reason = "tests")]

mod harness;
mod support;

use std::net::SocketAddr;
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime};

use agent::cli;
use agent::key::AgentKey;
use agent::logs::Registry;
use agent::monitor::{self, Settings};
use agent::runtime::{RunError, Supervised};
use agent::session::SessionSettings;
use agent::shutdown::Shutdown;
use agent_core::config::WinPath;
use agent_core::topology::Topology;
use agent_host::mock::{MockFile, MockHost};
use agent_host::{
    A2sInfo, Clock, DirEntry, EventSink, GameProcess, HostBackend, HostError, ServiceInfo,
    ServiceStatus, Watch,
};
use agent_protocol::ServiceId;
use harness::{HC1_DIR, PausedClock, config, id, path};
use support::{TIMINGS, test_tls};
use tokio::sync::broadcast;
use url::Url;

/// An old RPT of TSS-HC1 that no one has open.
const HC1_OLD: &str = "arma3server_x64_2025-02-17_22-34-30.rpt";

/// The mock host with an injected panic: once `armed`, `status` panics (only the monitor
/// reads it here).
/// While `held`, `status` waits (up to [`HOLD_MAX`]) and sets `entered`: a slow start-up.
struct PanicHost {
    inner: MockHost,
    armed: AtomicBool,
    held: AtomicBool,
    entered: AtomicBool,
}

/// The longest `status` waits while held, so a test can't hang on it.
const HOLD_MAX: Duration = Duration::from_secs(10);

impl HostBackend for PanicHost {
    type File = MockFile;

    fn services(&self) -> Result<Vec<ServiceInfo>, HostError> {
        self.inner.services()
    }
    fn status(&self, s: &ServiceId) -> Result<ServiceStatus, HostError> {
        assert!(!self.armed.load(Ordering::SeqCst), "injected monitor panic");
        let t0 = std::time::Instant::now();
        while self.held.load(Ordering::SeqCst) && t0.elapsed() < HOLD_MAX {
            self.entered.store(true, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(10));
        }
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
        self.inner.watch(services, dirs, sink)
    }
    fn utc_offset(&self, at: SystemTime) -> Result<i32, HostError> {
        self.inner.utc_offset(at)
    }
}

/// A site nobody listens on: the session keeps retrying, which is all these tests need.
fn settings() -> SessionSettings {
    SessionSettings {
        url: Url::parse("wss://127.0.0.1:1/agent/ws").unwrap(),
        site_host: "localhost".to_owned(),
        tls: test_tls(),
        timings: TIMINGS,
        build: "test".to_owned(),
    }
}

fn host() -> (Arc<PanicHost>, Arc<dyn Clock>) {
    let clock: Arc<dyn Clock> = Arc::new(PausedClock::new());
    let inner = MockHost::new(Arc::clone(&clock)).unwrap();
    let host = Arc::new(PanicHost {
        inner,
        armed: AtomicBool::new(false),
        held: AtomicBool::new(false),
        entered: AtomicBool::new(false),
    });
    (host, clock)
}

#[tokio::test(start_paused = true)]
async fn a_dead_monitor_ends_serve() {
    let (host, clock) = host();
    let config = config();
    let dir = tempfile::tempdir().unwrap();
    let (_trigger, shutdown) = Shutdown::new();
    let mut serving = pin!(cli::serve(
        Arc::clone(&host),
        &config,
        dir.path(),
        clock,
        settings(),
        AgentKey::generate().unwrap(),
        shutdown,
    ));
    assert!(
        tokio::time::timeout(Duration::from_secs(1), &mut serving)
            .await
            .is_err(),
        "serve ended before anything died"
    );
    host.armed.store(true, Ordering::SeqCst);
    // The stop's event makes the monitor read the service's status.
    host.inner.stop(&id("TSS-HC1")).unwrap();
    let result = tokio::time::timeout(Duration::from_secs(1), &mut serving)
        .await
        .expect("serve did not end within 1 s of the monitor's death");
    match result {
        Err(RunError::TaskDied(t)) => {
            assert_eq!(t.task, "monitor");
            assert!(
                t.message.contains("injected monitor panic"),
                "{}",
                t.message
            );
        }
        other => panic!("expected TaskDied, got {other:?}"),
    }
}

/// The registry's events task ends after its first event (the registry's own test hook, so
/// no host call has to guess who is asking); the supervisor names it.
#[tokio::test(start_paused = true)]
async fn a_dead_registry_event_task_is_named() {
    let (host, clock) = host();
    let config = config();
    let topo = Arc::new(Topology::from_config(&config));
    let (pushes, _rx) = broadcast::channel(16);
    let (monitor, monitor_task) = monitor::spawn(
        Arc::clone(&host),
        Arc::clone(&topo),
        config.allowlist().clone(),
        Settings::new(config.follow_interval()),
        clock,
        pushes.clone(),
    )
    .await
    .unwrap();
    let (_registry, registry_tasks) =
        Registry::spawn_with_dying_events(Arc::clone(&host), topo, &config, &monitor, pushes).await;
    let supervised = Supervised::new(monitor_task, registry_tasks);
    let mut dying = pin!(supervised.died());
    assert!(
        tokio::time::timeout(Duration::from_secs(1), &mut dying)
            .await
            .is_err(),
        "a task died before any event"
    );
    // The removal's directory event is the first one the events task sees.
    host.inner.delete(&path(HC1_DIR, HC1_OLD)).unwrap();
    let died = tokio::time::timeout(Duration::from_secs(1), &mut dying)
        .await
        .expect("the dead events task was not noticed within 1 s");
    assert_eq!(died.task, "log registry events");
}

#[tokio::test(start_paused = true)]
async fn shutdown_ends_serve_ok() {
    let (host, clock) = host();
    let config = config();
    let dir = tempfile::tempdir().unwrap();
    let (trigger, shutdown) = Shutdown::new();
    let mut serving = pin!(cli::serve(
        host,
        &config,
        dir.path(),
        clock,
        settings(),
        AgentKey::generate().unwrap(),
        shutdown,
    ));
    assert!(
        tokio::time::timeout(Duration::from_secs(1), &mut serving)
            .await
            .is_err(),
        "serve ended before shutdown"
    );
    trigger.trigger();
    let result = tokio::time::timeout(Duration::from_secs(1), &mut serving)
        .await
        .expect("serve did not end within 1 s of shutdown");
    assert!(result.is_ok(), "{result:?}");
}

/// A Stop while the agent is still starting ends `serve` at once, without waiting for the
/// start-up. Real time: the held host call blocks a thread.
#[tokio::test(flavor = "multi_thread")]
async fn shutdown_during_start_ends_serve_ok() {
    let (host, clock) = host();
    host.held.store(true, Ordering::SeqCst);
    let config = config();
    let dir = tempfile::tempdir().unwrap();
    let (trigger, shutdown) = Shutdown::new();
    let serving = tokio::spawn({
        let host = Arc::clone(&host);
        let dir = dir.path().to_owned();
        async move {
            cli::serve(
                host,
                &config,
                &dir,
                clock,
                settings(),
                AgentKey::generate().unwrap(),
                shutdown,
            )
            .await
        }
    });
    let t0 = std::time::Instant::now();
    while !host.entered.load(Ordering::SeqCst) {
        assert!(
            t0.elapsed() < Duration::from_secs(5),
            "start never reached the host"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    trigger.trigger();
    let result = tokio::time::timeout(Duration::from_secs(2), serving).await;
    // Let the held call return before asserting, so the runtime can shut down.
    host.held.store(false, Ordering::SeqCst);
    let result = result.expect("serve did not end within 2 s of shutdown during start");
    assert!(result.unwrap().is_ok());
}
