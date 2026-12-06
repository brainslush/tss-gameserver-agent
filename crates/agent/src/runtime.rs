//! Builds the agent's working parts over a host: topology, monitor, log registry, audit log,
//! controller and request handler.

use std::path::Path;
use std::sync::Arc;

use agent_core::config::Config;
use agent_core::topology::Topology;
use agent_host::{Clock, HostBackend};
use agent_protocol::Push;
use tokio::sync::broadcast;

use crate::audit::{AUDIT_FILE, AuditLog};
use crate::controller::Controller;
use crate::handler::AgentHandler;
use crate::handlers::logs::LogsHandler;
use crate::logs::Registry;
use crate::monitor::{self, Settings};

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
) -> Result<(Arc<AgentHandler<H>>, broadcast::Sender<Push>), String>
where
    H::File: 'static,
{
    let topo = Arc::new(Topology::from_config(config));
    let (pushes, _) = broadcast::channel(256);
    let audit_path = config_dir.join(AUDIT_FILE);
    let audit = AuditLog::open(&audit_path)
        .map_err(|e| format!("audit file {}: {e}", audit_path.display()))?;
    let monitor = monitor::spawn(
        Arc::clone(&host),
        Arc::clone(&topo),
        config.allowlist().clone(),
        Settings::new(config.follow_interval()),
        Arc::clone(&clock),
        pushes.clone(),
    )
    .await
    .map_err(|e| format!("watching the host: {e}"))?;
    let registry = Registry::spawn(
        Arc::clone(&host),
        Arc::clone(&topo),
        config,
        &monitor,
        pushes.clone(),
    )
    .await;
    let logs = Arc::new(LogsHandler::new(
        registry,
        Arc::clone(&topo),
        config.allowlist().clone(),
    ));
    let controller = Controller::new(
        host,
        Arc::clone(&topo),
        config.rate_limits(),
        clock,
        monitor.clone(),
        pushes.clone(),
        audit,
    );
    let handler = Arc::new(AgentHandler::new(controller, monitor, topo, build, logs));
    Ok((handler, pushes))
}
