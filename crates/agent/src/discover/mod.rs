//! `agent discover`: finds the allowlisted FireDaemon services, infers their log folders,
//! grants the agent's account what it needs and writes `discovered.toml`.

pub(crate) mod acl;
mod export;
#[cfg(test)]
pub(crate) mod fake;
#[cfg(test)]
mod tests;

pub use export::{
    CandidateError, FireDaemon, FireDaemonCli, TEMP_DIR_SDDL, export_one, firedaemon_exe, temp_dir,
};

use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;
use std::time::SystemTime;

use agent_core::config::{AgentConfig, DISCOVERED_FILE, Discovered, DiscoveredService};
use agent_core::grouping::group_discovered;
use agent_core::inference::Reader;
use agent_core::{Config, ConfigError};
use agent_host::service_sid::service_sid;
use agent_host::{HostBackend, SERVICE_NAME, Security, private_file};

/// What `discover` works with.
pub struct Env<'a, H, S, F> {
    pub host: &'a H,
    pub security: &'a S,
    pub firedaemon: &'a F,
    /// Reads `-par=` files and `server.cfg`.
    pub read: &'a Reader<'a>,
    pub config_dir: &'a Path,
    pub now: SystemTime,
}

/// The lines to print, and how it ended.
#[derive(Debug)]
pub struct Report {
    pub lines: Vec<String>,
    pub result: Result<(), DiscoverError>,
}

#[derive(Debug)]
pub enum DiscoverError {
    NotElevated,
    Config(ConfigError),
    /// The old `discovered.toml` can't be read.
    Baseline(String),
    /// The services, the temp dir or a DACL to change couldn't be read.
    Host(String),
    /// At least one candidate failed; the lines name each.
    Candidates,
    /// The agent wouldn't load the new `discovered.toml` with this `agent.toml`.
    NewFileRejected(ConfigError),
    /// A change failed; the lines say what was applied.
    Apply(String),
}

impl fmt::Display for DiscoverError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotElevated => f.write_str("not elevated"),
            Self::Config(e) => write!(f, "agent.toml: {e}"),
            Self::Baseline(e) | Self::Host(e) | Self::Apply(e) => f.write_str(e),
            Self::Candidates => f.write_str("some services couldn't be read; nothing was changed"),
            Self::NewFileRejected(e) => write!(
                f,
                "the agent wouldn't load the new discovered.toml with this agent.toml ({e}); \
                 nothing was changed"
            ),
        }
    }
}

impl std::error::Error for DiscoverError {}

/// Discovers the allowlisted FireDaemon services, grants the agent's account exactly what
/// they need (taking back the rest) and writes `discovered.toml`, all or nothing. With
/// `dry_run`, prints the same lines, the changes prefixed `would `, and changes nothing.
#[must_use]
pub fn run<H: HostBackend, S: Security, F: FireDaemon>(
    env: &Env<'_, H, S, F>,
    dry_run: bool,
) -> Report {
    let mut lines = Vec::new();
    let result = discover(env, dry_run, &mut lines);
    Report { lines, result }
}

fn discover<H: HostBackend, S: Security, F: FireDaemon>(
    env: &Env<'_, H, S, F>,
    dry_run: bool,
    lines: &mut Vec<String>,
) -> Result<(), DiscoverError> {
    match env.security.is_elevated() {
        Ok(true) => {}
        Ok(false) => {
            lines.push("run agent discover from an elevated (administrator) prompt".into());
            return Err(DiscoverError::NotElevated);
        }
        Err(e) => return Err(DiscoverError::Host(format!("can't check elevation: {e}"))),
    }
    let agent = AgentConfig::load(env.config_dir).map_err(DiscoverError::Config)?;
    let old_file = env.config_dir.join(DISCOVERED_FILE);
    let baseline = match std::fs::read_to_string(&old_file) {
        Ok(text) => Discovered::baseline(&text).map_err(|e| baseline_error(&old_file, &e))?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            Discovered::new(String::new(), BTreeMap::new())
        }
        Err(e) => return Err(baseline_error(&old_file, &e)),
    };
    let listing = env
        .host
        .service_listing()
        .map_err(|e| DiscoverError::Host(format!("can't list the services: {e}")))?;
    if !listing.unreadable.is_empty() {
        lines.push(format!(
            "skip {} services whose name or config can't be read: {}",
            listing.unreadable.len(),
            listing.unreadable.join(", ")
        ));
    }
    let services = listing.services;
    let found = export_all(env, &agent, &services, lines)?;
    let new = Discovered::new(agent_core::time::iso_utc_ms(env.now), found);
    let text = new.to_toml();
    Config::parse(agent.text(), Some(&text)).map_err(DiscoverError::NewFileRejected)?;
    for warning in group_discovered(&new, agent.instances()).warnings {
        lines.push(format!("warn: {warning}"));
    }
    let sid = service_sid(SERVICE_NAME);
    let plan =
        acl::plan(env.security, &sid, &new, &baseline, &services).map_err(DiscoverError::Host)?;
    let prefix = if dry_run { "would write " } else { "" };
    lines.extend(
        acl::diff(&baseline, &new)
            .into_iter()
            .map(|l| format!("{prefix}{l}")),
    );
    lines.extend(plan.kept.iter().cloned());
    if !plan.unreadable.is_empty() {
        lines.push(format!(
            "skip checking {} services whose permissions can't be read: {}",
            plan.unreadable.len(),
            plan.unreadable.join(", ")
        ));
    }
    let count = plan.changes.len();
    let services_n = new.services().len();
    if dry_run {
        lines.extend(plan.changes.iter().map(|c| format!("would {}", c.line())));
        lines.push(format!(
            "dry run: {count} permission changes; discovered.toml would list {services_n} services"
        ));
        return Ok(());
    }
    for (i, change) in plan.changes.iter().enumerate() {
        if let Err(e) = change.apply(env.security, &sid) {
            lines.push(format!("failed: {}: {e}", change.line()));
            lines.extend(
                plan.changes[i + 1..]
                    .iter()
                    .map(|c| format!("not applied: {}", c.line())),
            );
            lines.push("not applied: discovered.toml (unchanged); rerun discover".into());
            return Err(DiscoverError::Apply(format!(
                "{i} of {count} permission changes applied"
            )));
        }
        lines.push(change.line());
    }
    private_file::replace(&old_file, text.as_bytes()).map_err(|e| {
        DiscoverError::Apply(format!(
            "permissions are set but {} couldn't be written: {e}; rerun discover",
            old_file.display()
        ))
    })?;
    lines.push(format!(
        "done: {count} permission changes; discovered.toml lists {services_n} services"
    ));
    Ok(())
}

/// Exports and infers every allowlisted FireDaemon service, printing every failure.
fn export_all<H: HostBackend, S: Security, F: FireDaemon>(
    env: &Env<'_, H, S, F>,
    agent: &AgentConfig,
    services: &[agent_host::ServiceInfo],
    lines: &mut Vec<String>,
) -> Result<BTreeMap<agent_protocol::ServiceId, DiscoveredService>, DiscoverError> {
    let mut candidates = Vec::new();
    for info in services {
        if !agent.allowlist().permits(info.name.as_str()) {
            continue;
        }
        match firedaemon_exe(&info.path_name) {
            Some(exe) => candidates.push((info.name.clone(), exe)),
            None => lines.push(format!(
                "skip {}: not a FireDaemon service",
                info.name.as_str()
            )),
        }
    }
    let tmp = temp_dir(env.config_dir, env.security).map_err(DiscoverError::Host)?;
    let mut found = BTreeMap::new();
    let mut failed = false;
    for (service, exe) in &candidates {
        match export_one(env.firedaemon, exe, service, &tmp, env.read) {
            Ok(inferred) => {
                found.insert(service.clone(), DiscoveredService::from_inferred(&inferred));
            }
            Err(e) => {
                failed = true;
                lines.push(format!("{}: {e}", service.as_str()));
            }
        }
    }
    if failed {
        return Err(DiscoverError::Candidates);
    }
    Ok(found)
}

fn baseline_error(file: &Path, e: &dyn fmt::Display) -> DiscoverError {
    DiscoverError::Baseline(format!(
        "{} can't be read ({e}); fix it or delete it. Deleting it means folders granted by \
         earlier runs can't be found, and keep the agent's access",
        file.display()
    ))
}
