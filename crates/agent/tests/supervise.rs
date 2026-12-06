//! `cli::serve` over the mock host, on paused time: it ends with an error when a supervised
//! task dies, and with `Ok` on shutdown.
#![allow(clippy::unwrap_used, reason = "tests")]

mod harness;
mod support;

use std::cell::Cell;
use std::net::SocketAddr;
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime};

use agent::cli;
use agent::key::AgentKey;
use agent::runtime::RunError;
use agent::session::SessionSettings;
use agent::shutdown::Shutdown;
use agent_core::config::WinPath;
use agent_host::mock::{MockFile, MockHost};
use agent_host::{
    A2sInfo, Clock, DirEntry, EventSink, GameProcess, HostBackend, HostError, ServiceInfo,
    ServiceStatus, Watch,
};
use agent_protocol::ServiceId;
use harness::{HC1_DIR, PausedClock, config, id, path};
use support::{TIMINGS, test_tls};
use url::Url;

/// An old RPT of TSS-HC1 that no one has open.
const HC1_OLD: &str = "arma3server_x64_2025-02-17_22-34-30.rpt";

thread_local! {
    /// Set by `status`, taken by the next `list_dir` on the same thread: the monitor reads a
    /// service's status and then lists its log directory in one blocking call, while the log
    /// registry's listings call `list_dir` alone.
    static AFTER_STATUS: Cell<bool> = const { Cell::new(false) };
}

/// The mock host with two injected panics: once `armed`, `status` panics (only the monitor
/// reads it here); once `listing_armed`, `list_dir` panics unless the monitor calls it.
/// While `held`, `status` waits (up to [`HOLD_MAX`]) and sets `entered`: a slow start-up.
struct PanicHost {
    inner: MockHost,
    armed: AtomicBool,
    listing_armed: AtomicBool,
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
        AFTER_STATUS.set(true);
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
        let monitor = AFTER_STATUS.replace(false);
        assert!(
            monitor || !self.listing_armed.load(Ordering::SeqCst),
            "injected listing panic"
        );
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
        listing_armed: AtomicBool::new(false),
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

#[tokio::test(start_paused = true)]
async fn a_dead_registry_event_task_ends_serve() {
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
    host.listing_armed.store(true, Ordering::SeqCst);
    // The removal's directory event makes the registry re-list the directory.
    host.inner.delete(&path(HC1_DIR, HC1_OLD)).unwrap();
    let result = tokio::time::timeout(Duration::from_secs(1), &mut serving)
        .await
        .expect("serve did not end within 1 s of the registry event task's death");
    match result {
        Err(RunError::TaskDied(t)) => {
            assert_eq!(t.task, "log registry events");
            assert!(
                t.message.contains("injected listing panic"),
                "{}",
                t.message
            );
        }
        other => panic!("expected TaskDied, got {other:?}"),
    }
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
