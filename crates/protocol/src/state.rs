//! Service and instance state as the agent reports it.

use serde::{Deserialize, Serialize};

use crate::{InstanceId, ServiceId, UnixMillis};

/// What a service runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceRole {
    Server,
    HeadlessClient,
    #[serde(other)]
    Unknown,
}

/// State of a game server service, from the service manager, RPT markers and A2S.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceState {
    Stopped,
    Starting,
    /// The game process is up.
    Running,
    /// RPT: `Initializing Steam server`.
    Listening,
    /// RPT: `Connected to Steam servers`.
    InBrowser,
    /// A2S answers.
    Online,
    Stopping,
    Disabled,
    #[serde(other)]
    Unknown,
}

/// State of a headless client service.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HcState {
    Stopped,
    Starting,
    /// Running, not yet seen connected.
    Waiting,
    Connected,
    /// The server still lists a headless client that no longer answers (handoff §7.3).
    GhostSuspected,
    Stopping,
    Disabled,
    #[serde(other)]
    Unknown,
}

/// The state of one service, by role.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunState {
    Server(ServiceState),
    Hc(HcState),
}

/// One service and its state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceStatus {
    pub service: ServiceId,
    pub instance: InstanceId,
    pub role: ServiceRole,
    pub state: RunState,
    /// When `state` was entered.
    pub since: UnixMillis,
    #[serde(default)]
    pub game_pid: Option<u32>,
}

/// What the Steam A2S query reports for a server.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct A2sInfo {
    pub name: String,
    /// Empty while Arma waits for a mission.
    pub map: String,
    /// The A2S "game" field: `Waiting` while no mission runs, else the mission name.
    #[serde(default)]
    pub mission: String,
    pub players: u16,
    pub max_players: u16,
}

/// A game instance: a server, its headless clients and the A2S view of it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstanceStatus {
    pub instance: InstanceId,
    pub label: String,
    pub services: Vec<ServiceStatus>,
    #[serde(default)]
    pub a2s: Option<A2sInfo>,
}

/// A difference between the agent's config and what it sees on the host; rerun `discover`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DriftWarning {
    /// A service on the host matches the allowlist but isn't in the config.
    NewServiceMatches { name: String },
    /// A configured service no longer exists.
    ServiceMissing { service: ServiceId },
    /// A configured profile directory is gone.
    ProfileDirMissing { service: ServiceId },
    /// A configured service is no longer managed by `FireDaemon`.
    NotFireDaemon { service: ServiceId },
    #[serde(other)]
    Unknown,
}

/// Everything tss-page needs to render the Game servers page.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snapshot {
    pub instances: Vec<InstanceStatus>,
    #[serde(default)]
    pub drift: Vec<DriftWarning>,
    pub agent_build: String,
}
