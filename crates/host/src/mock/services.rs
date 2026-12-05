//! The mock's services: the host snapshot from the fixtures, and their timeline.

use std::collections::VecDeque;
use std::time::{Duration, SystemTime};

use agent_core::Config;
use agent_core::config::{DiscoveredService, WinPath};
use agent_protocol::ServiceId;

use super::files::Data;
use super::rpt::{Kind, Line};
use crate::{GameProcess, ScmState, ServiceInfo, ServiceStatus, StartMode};

const SCM_SNAPSHOT: &str = include_str!("../../../../fixtures/scm/all-managed-services.txt");
const AGENT_TOML: &str = include_str!("../../../../fixtures/config/agent.toml");
const DISCOVERED_TOML: &str = include_str!("../../../../fixtures/config/discovered.toml");

/// How long a start stays pending before the game process is up.
pub(super) const START_PENDING: Duration = Duration::from_secs(1);
/// How long a stop stays pending.
pub(super) const STOP_PENDING: Duration = Duration::from_secs(4);
/// From the start request until the server is in the Steam browser and answers A2S.
pub(super) const ONLINE_AFTER: Duration = Duration::from_secs(51);
/// How long ago the services running in the snapshot were started.
const ALREADY_RUNNING_FOR: Duration = Duration::from_secs(3600);

/// What `agent discover` knows about a service, as far as the mock needs it.
#[derive(Clone, Debug)]
pub(super) enum Role {
    Server {
        profiles_dir: WinPath,
        console_log: Option<String>,
        game_port: u16,
        query_port: u16,
    },
    HeadlessClient {
        profiles_dir: WinPath,
    },
}

impl Role {
    pub fn profiles_dir(&self) -> &WinPath {
        match self {
            Self::Server { profiles_dir, .. } | Self::HeadlessClient { profiles_dir } => {
                profiles_dir
            }
        }
    }

    pub fn kind(&self) -> Kind {
        match self {
            Self::Server { .. } => Kind::Server,
            Self::HeadlessClient { .. } => Kind::HeadlessClient,
        }
    }

    /// The console log's file name for a game process, if the server writes one.
    pub fn console_log(&self, pid: u32) -> Option<String> {
        match self {
            Self::Server {
                console_log: Some(pattern),
                ..
            } => Some(pattern.replace("<pid>", &pid.to_string())),
            _ => None,
        }
    }

    fn from_discovered(d: &DiscoveredService) -> Self {
        match d {
            DiscoveredService::Server {
                profiles_dir,
                console_log,
                game_port,
                query_port,
                ..
            } => Self::Server {
                profiles_dir: profiles_dir.clone(),
                console_log: console_log.clone(),
                game_port: *game_port,
                query_port: *query_port,
            },
            DiscoveredService::HeadlessClient { profiles_dir, .. } => Self::HeadlessClient {
                profiles_dir: profiles_dir.clone(),
            },
        }
    }
}

/// One mock service and where it is on its timeline.
#[derive(Debug)]
pub(super) struct Service {
    pub name: ServiceId,
    pub path_name: String,
    pub start_mode: StartMode,
    pub state: ScmState,
    pub pid: Option<u32>,
    pub game: Option<GameProcess>,
    /// When the current run was requested.
    pub started_at: Option<SystemTime>,
    /// When the current stop was requested.
    pub stop_requested_at: Option<SystemTime>,
    pub role: Option<Role>,
    /// The RPT this run writes, and its lines still to come.
    pub live: Option<Live>,
    /// What the next starts do.
    pub start_behavior: StartBehavior,
}

/// What a mock start does, for tests of failing starts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum StartBehavior {
    /// Pending for a second, then running with a game process.
    #[default]
    Normal,
    /// Pending for a second, then stopped again without a game process (the wrapper exited).
    Fails,
    /// Stays start-pending.
    Hangs,
}

/// An RPT being written by a mock run.
#[derive(Debug)]
pub(super) struct Live {
    pub data: Data,
    /// Lines with the time they are due, in order.
    pub pending: VecDeque<(SystemTime, Line)>,
}

impl Service {
    pub fn info(&self) -> ServiceInfo {
        ServiceInfo {
            name: self.name.clone(),
            status: self.status(),
            path_name: self.path_name.clone(),
        }
    }

    pub fn status(&self) -> ServiceStatus {
        ServiceStatus {
            state: self.state,
            start_mode: self.start_mode,
            pid: self.pid,
        }
    }

    /// The server's ports, if this is a server.
    pub fn ports(&self) -> Option<(u16, u16)> {
        match self.role {
            Some(Role::Server {
                game_port,
                query_port,
                ..
            }) => Some((game_port, query_port)),
            _ => None,
        }
    }

    /// Whether the server would answer A2S at `now`.
    pub fn online(&self, now: SystemTime) -> bool {
        self.state == ScmState::Running && self.started_at.is_some_and(|t| now >= t + ONLINE_AFTER)
    }
}

/// Hands out process IDs like Windows does: multiples of four.
#[derive(Debug)]
pub(super) struct Pids(u32);

impl Pids {
    pub fn new() -> Self {
        Self(4000)
    }

    pub fn next(&mut self) -> u32 {
        let pid = self.0;
        self.0 += 4;
        pid
    }
}

/// The services of the host snapshot, as they are at `now`.
pub(super) fn load(now: SystemTime, pids: &mut Pids) -> Result<Vec<Service>, String> {
    let config = Config::parse(AGENT_TOML, Some(DISCOVERED_TOML))
        .map_err(|e| format!("fixtures/config: {e}"))?;
    let discovered = config
        .discovered()
        .ok_or("fixtures/config: discovered.toml missing")?;
    let mut services = Vec::new();
    for line in SCM_SNAPSHOT.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let bad = || format!("fixtures/scm/all-managed-services.txt: bad line `{line}`");
        let cols: Vec<&str> = line.split('|').map(str::trim).collect();
        let [name, state, mode, path_name] = cols[..] else {
            return Err(bad());
        };
        let name = ServiceId::try_from(name).map_err(|_| bad())?;
        let start_mode = match mode {
            "Auto" => StartMode::Auto,
            "Manual" => StartMode::Manual,
            "Disabled" => StartMode::Disabled,
            _ => return Err(bad()),
        };
        let running = match state {
            "Running" => true,
            "Stopped" => false,
            _ => return Err(bad()),
        };
        let role = discovered.services().get(&name).map(Role::from_discovered);
        let mut service = Service {
            name,
            path_name: path_name.to_owned(),
            start_mode,
            state: ScmState::Stopped,
            pid: None,
            game: None,
            started_at: None,
            stop_requested_at: None,
            role,
            live: None,
            start_behavior: StartBehavior::Normal,
        };
        if running {
            let started = now.checked_sub(ALREADY_RUNNING_FOR).unwrap_or(now);
            service.state = ScmState::Running;
            service.pid = Some(pids.next());
            service.game = Some(GameProcess {
                pid: pids.next(),
                started_at: Some(started + START_PENDING),
            });
            service.started_at = Some(started);
        }
        services.push(service);
    }
    Ok(services)
}
