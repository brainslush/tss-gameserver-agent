//! Builds the agent's working parts over a host: topology, monitor, log registry, audit log,
//! controller and request handler; and supervises the tasks the agent can't do without.

use std::any::Any;
use std::fmt;
use std::path::Path;
use std::sync::Arc;

use agent_core::config::Config;
use agent_core::topology::Topology;
use agent_host::{Clock, HostBackend};
use agent_protocol::Push;
use tokio::sync::broadcast;
use tokio::task::{JoinError, JoinHandle};

use crate::audit::{AUDIT_FILE, AuditLog};
use crate::controller::Controller;
use crate::handler::AgentHandler;
use crate::handlers::logs::LogsHandler;
use crate::logs::{Registry, RegistryTasks};
use crate::monitor::{self, Settings};

/// What [`start`] built.
pub struct Started<H: HostBackend + 'static> {
    pub handler: Arc<AgentHandler<H>>,
    pub pushes: broadcast::Sender<Push>,
    /// The audit file; [`AuditLog::close`] it when serving ends, so every queued line is
    /// written before the runtime goes away.
    pub audit: Arc<AuditLog>,
    /// The monitor's and the log registry's tasks.
    pub tasks: Supervised,
}

/// The tasks that run as long as the agent does. None is restarted: when one ends, the agent
/// exits (and the service manager restarts it).
pub struct Supervised {
    monitor: JoinHandle<()>,
    registry: RegistryTasks,
}

impl Supervised {
    /// Resolves when the first task ends, naming it.
    pub async fn died(self) -> TaskDied {
        let Self {
            monitor,
            registry: RegistryTasks { follow, events },
        } = self;
        let (task, joined) = tokio::select! {
            joined = monitor => ("monitor", joined),
            joined = follow => ("log registry", joined),
            joined = events => ("log registry events", joined),
        };
        TaskDied {
            task,
            message: match joined {
                Err(e) if e.is_panic() => panic_text(e),
                _ => "ended".to_owned(),
            },
        }
    }
}

fn panic_text(e: JoinError) -> String {
    let payload: Box<dyn Any + Send> = e.into_panic();
    match payload.downcast::<String>() {
        Ok(s) => *s,
        Err(payload) => payload
            .downcast_ref::<&str>()
            .map_or_else(|| "a panic".to_owned(), |s| (*s).to_owned()),
    }
}

/// A supervised task ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TaskDied {
    /// `"monitor"`, `"log registry"` (its updater) or `"log registry events"`.
    pub task: &'static str,
    /// The panic's text, or `"ended"`.
    pub message: String,
}

impl fmt::Display for TaskDied {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "the {} task died: {}", self.task, self.message)
    }
}

/// Why serving stopped other than by shutdown.
#[derive(Debug)]
pub enum RunError {
    /// The agent could not start.
    Start(String),
    /// A supervised task ended.
    TaskDied(TaskDied),
}

impl fmt::Display for RunError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Start(message) => f.write_str(message),
            Self::TaskDied(died) => died.fmt(f),
        }
    }
}

impl std::error::Error for RunError {}

/// Starts the monitor and the log registry (indexing the current logs, on `config`'s memory
/// cap and follow interval) and builds the handler. Call inside a tokio runtime.
///
/// # Errors
/// When the audit file can't be opened or the host's events can't be subscribed to.
pub async fn start<H: HostBackend + 'static>(
    host: Arc<H>,
    config: &Config,
    config_dir: &Path,
    clock: Arc<dyn Clock>,
    build: String,
) -> Result<Started<H>, String>
where
    H::File: 'static,
{
    start_with(host, config, config_dir, clock, build, false).await
}

/// Test hook: [`start`], but the log registry's events task ends after its first event.
///
/// # Errors
/// As [`start`].
#[doc(hidden)]
pub async fn start_with_dying_events<H: HostBackend + 'static>(
    host: Arc<H>,
    config: &Config,
    config_dir: &Path,
    clock: Arc<dyn Clock>,
    build: String,
) -> Result<Started<H>, String>
where
    H::File: 'static,
{
    start_with(host, config, config_dir, clock, build, true).await
}

async fn start_with<H: HostBackend + 'static>(
    host: Arc<H>,
    config: &Config,
    config_dir: &Path,
    clock: Arc<dyn Clock>,
    build: String,
    events_end_after_first: bool,
) -> Result<Started<H>, String>
where
    H::File: 'static,
{
    let topo = Arc::new(Topology::from_config(config));
    let (pushes, _) = broadcast::channel(256);
    let audit_path = config_dir.join(AUDIT_FILE);
    let audit = Arc::new(
        AuditLog::open(&audit_path)
            .map_err(|e| format!("audit file {}: {e}", audit_path.display()))?,
    );
    let (monitor, monitor_task) = monitor::spawn(
        Arc::clone(&host),
        Arc::clone(&topo),
        config.allowlist().clone(),
        Settings::new(config.follow_interval()),
        Arc::clone(&clock),
        pushes.clone(),
    )
    .await
    .map_err(|e| format!("watching the host: {e}"))?;
    let (registry, registry_tasks) = if events_end_after_first {
        Registry::spawn_with_dying_events(
            Arc::clone(&host),
            Arc::clone(&topo),
            config,
            &monitor,
            pushes.clone(),
        )
        .await
    } else {
        Registry::spawn(
            Arc::clone(&host),
            Arc::clone(&topo),
            config,
            &monitor,
            pushes.clone(),
        )
        .await
    };
    let logs = Arc::new(LogsHandler::new(
        registry,
        Arc::clone(&topo),
        config.allowlist().clone(),
    ));
    let controller = Controller::new(
        host,
        Arc::clone(&topo),
        config,
        clock,
        monitor.clone(),
        pushes.clone(),
        Arc::clone(&audit),
    );
    let handler = Arc::new(AgentHandler::new(controller, monitor, topo, build, logs));
    Ok(Started {
        handler,
        pushes,
        audit,
        tasks: Supervised {
            monitor: monitor_task,
            registry: registry_tasks,
        },
    })
}
