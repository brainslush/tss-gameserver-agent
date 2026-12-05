//! Control actions and why the agent refuses them.

use serde::{Deserialize, Serialize};

use crate::{InstanceId, ServiceId};

/// What to do with one service.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Start,
    Stop,
    Restart,
}

/// Why the agent refused a control action.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum ControlError {
    /// Not in the allowlist, or unknown.
    NotAllowed,
    Disabled,
    /// The game port is already bound on the host.
    PortInUse {
        port: u16,
    },
    /// Another operation on this service is in progress.
    Busy,
    AlreadyRunning,
    AlreadyStopped,
    RateLimited,
    Failed {
        message: String,
    },
    #[serde(other)]
    Unknown,
}

/// What an operation did: a control action on one service, or a restart of a whole instance.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationAction {
    Start,
    Stop,
    Restart,
    RestartInstance,
    #[serde(other)]
    Unknown,
}

/// What an operation acted on.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Target {
    Service {
        service: ServiceId,
    },
    Instance {
        instance: InstanceId,
    },
    #[serde(other)]
    Unknown,
}

/// The step of an operation that failed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum OperationStep {
    Stop {
        service: ServiceId,
    },
    /// Whether the server's game port is free, after its stop.
    CheckPort {
        port: u16,
    },
    Start {
        service: ServiceId,
    },
    /// Waiting for the server to reach Listening (restart instance).
    WaitListening {
        service: ServiceId,
    },
    #[serde(other)]
    Unknown,
}

/// How an accepted operation ended.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum OperationResult {
    Succeeded,
    Failed {
        step: OperationStep,
        error: ControlError,
    },
    #[serde(other)]
    Unknown,
}
