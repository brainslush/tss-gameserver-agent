//! Control actions and why the agent refuses them.

use serde::{Deserialize, Serialize};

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
