//! The monitor (and controller) over the mock host, on tokio's paused clock.
#![allow(dead_code, reason = "each test binary uses a different part")]
#![allow(
    clippy::unwrap_used,
    reason = "test support: a failure should fail the test"
)]

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use agent::audit::{AUDIT_FILE, AuditLog};
use agent::controller::Controller;
use agent::dispatch::Handler;
use agent::handler::AgentHandler;
use agent::handlers::logs::LogsHandler;
use agent::logs::Registry;
use agent::monitor::{self, MonitorHandle, Settings};
use agent_core::Config;
use agent_core::config::WinPath;
use agent_core::topology::Topology;
use agent_host::mock::MockHost;
use agent_host::{Clock, ManualClock};
use agent_protocol::{
    AccountId, Action, Actor, DisplayName, InstanceId, Push, Request, Response, RunState, ServiceId,
};
use tokio::sync::broadcast;

pub const AGENT: &str = include_str!("../../../../fixtures/config/agent.toml");
pub const DISCOVERED: &str = include_str!("../../../../fixtures/config/discovered.toml");
pub const COMBAT_DIR: &str = r"C:\Games\Arma3\A3MasterTSS\Servers\CombatProfile";
pub const HC1_DIR: &str = r"C:\Games\Arma3\A3MasterTSS\Servers\hc1";
/// The RPT of the runs the mock host starts with (an hour before the clock's start).
pub const RUNNING_RPT: &str = "arma3server_x64_2026-12-04_14-00-00.rpt";

/// The mock's start time plus tokio's (paused) elapsed time.
pub struct PausedClock {
    base: SystemTime,
    start: tokio::time::Instant,
}

impl PausedClock {
    pub fn new() -> Self {
        Self {
            base: ManualClock::new().now(),
            start: tokio::time::Instant::now(),
        }
    }
}

impl Clock for PausedClock {
    fn now(&self) -> SystemTime {
        self.base + self.start.elapsed()
    }
}

pub fn id(s: &str) -> ServiceId {
    ServiceId::try_from(s).unwrap()
}

pub fn path(dir: &str, name: &str) -> WinPath {
    WinPath::parse(&format!("{dir}\\{name}")).unwrap()
}

pub fn config() -> Config {
    Config::parse(AGENT, Some(DISCOVERED)).unwrap()
}

pub struct Monitored {
    pub host: MockHost,
    pub clock: Arc<dyn Clock>,
    pub topo: Arc<Topology>,
    pub monitor: MonitorHandle,
    pub pushes: broadcast::Sender<Push>,
    pub rx: broadcast::Receiver<Push>,
}

pub async fn monitored() -> Monitored {
    monitored_with(|_| {}).await
}

/// Like [`monitored`], with `setup` run on the host before the monitor starts.
pub async fn monitored_with(setup: impl FnOnce(&MockHost)) -> Monitored {
    let clock: Arc<dyn Clock> = Arc::new(PausedClock::new());
    let host = MockHost::new(Arc::clone(&clock)).unwrap();
    setup(&host);
    let config = config();
    let topo = Arc::new(Topology::from_config(&config));
    let (pushes, rx) = broadcast::channel(1024);
    let (monitor, _task) = monitor::spawn(
        Arc::new(host.clone()),
        Arc::clone(&topo),
        config.allowlist().clone(),
        Settings::new(config.follow_interval()),
        Arc::clone(&clock),
        pushes.clone(),
    )
    .await
    .unwrap();
    Monitored {
        host,
        clock,
        topo,
        monitor,
        pushes,
        rx,
    }
}

/// The next push `pred` accepts, within `within` of (paused) time; others are skipped.
pub async fn next_push(
    rx: &mut broadcast::Receiver<Push>,
    within: Duration,
    mut pred: impl FnMut(&Push) -> bool,
) -> Push {
    tokio::time::timeout(within, async {
        loop {
            let push = rx.recv().await.unwrap();
            if pred(&push) {
                return push;
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("no matching push within {within:?}"))
}

/// The next state push for `service`.
pub async fn next_state(
    rx: &mut broadcast::Receiver<Push>,
    service: &ServiceId,
    within: Duration,
) -> (RunState, Option<u32>) {
    match next_push(
        rx,
        within,
        |p| matches!(p, Push::StateChanged { status } if &status.service == service),
    )
    .await
    {
        Push::StateChanged { status } => (status.state, status.game_pid),
        _ => unreachable!(),
    }
}

/// The state the monitor's table holds for `service`.
pub fn state_of(monitor: &MonitorHandle, service: &ServiceId) -> RunState {
    monitor.table().borrow().services[service].status.state
}

pub fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

/// The monitor, the controller and the request handler, with an audit file in a temp dir.
pub struct Controlled {
    pub m: Monitored,
    pub handler: Arc<AgentHandler<MockHost>>,
    pub audit: std::path::PathBuf,
    pub audit_log: Arc<AuditLog>,
    _dir: tempfile::TempDir,
}

pub async fn controlled() -> Controlled {
    controlled_with(|_| {}).await
}

/// Like [`controlled`], with `setup` run on the host before the monitor starts.
pub async fn controlled_with(setup: impl FnOnce(&MockHost)) -> Controlled {
    controlled_on(setup, &config()).await
}

/// The fixture config with `global_per_minute` set to `global`.
pub fn config_with_global_limit(global: u32) -> Config {
    let agent = format!(
        "{AGENT}\n[rate_limits]\nper_service_per_minute = 6\nglobal_per_minute = {global}\n"
    );
    Config::parse(&agent, Some(DISCOVERED)).unwrap()
}

/// Like [`controlled_with`], with the controller under `config`'s allowlist and rate limits.
pub async fn controlled_on(setup: impl FnOnce(&MockHost), config: &Config) -> Controlled {
    let m = monitored_with(setup).await;
    let dir = tempfile::tempdir().unwrap();
    let audit = dir.path().join(AUDIT_FILE);
    let audit_log = Arc::new(AuditLog::open(&audit).unwrap());
    let controller = Controller::new(
        Arc::new(m.host.clone()),
        Arc::clone(&m.topo),
        config,
        Arc::clone(&m.clock),
        m.monitor.clone(),
        m.pushes.clone(),
        Arc::clone(&audit_log),
    );
    let (registry, _tasks) = Registry::spawn(
        Arc::new(m.host.clone()),
        Arc::clone(&m.topo),
        config,
        &m.monitor,
        m.pushes.clone(),
    )
    .await;
    let logs = Arc::new(LogsHandler::new(
        registry,
        Arc::clone(&m.topo),
        config.allowlist().clone(),
    ));
    let handler = Arc::new(AgentHandler::new(
        controller,
        m.monitor.clone(),
        Arc::clone(&m.topo),
        "test".into(),
        logs,
    ));
    Controlled {
        m,
        handler,
        audit,
        audit_log,
        _dir: dir,
    }
}

pub fn actor() -> Actor {
    Actor {
        account_id: AccountId::try_from("u1").unwrap(),
        display_name: DisplayName::try_from("Hapo").unwrap(),
    }
}

impl Controlled {
    pub async fn request(&self, body: Request) -> Response {
        self.handler.handle(actor(), body).await
    }

    pub async fn control(&self, service: &str, action: Action) -> Response {
        self.request(Request::Control {
            service: id(service),
            action,
        })
        .await
    }

    pub async fn restart_instance(&self) -> Response {
        self.request(Request::RestartInstance {
            instance: InstanceId::try_from("tss-combat").unwrap(),
        })
        .await
    }

    /// The audit file's lines, parsed, once every line queued so far is written.
    pub fn audit_lines(&self) -> Vec<serde_json::Value> {
        self.audit_log.sync();
        std::fs::read_to_string(&self.audit)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }
}

/// The next `OperationFinished` push.
pub async fn finished(rx: &mut broadcast::Receiver<Push>, within: Duration) -> Push {
    next_push(rx, within, |p| matches!(p, Push::OperationFinished { .. })).await
}
