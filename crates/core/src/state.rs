//! A service's panel state from host facts (spec §2): the service manager, the game process,
//! the markers of the current run's RPT and the last A2S answer.

use std::time::{Duration, SystemTime};

use agent_protocol::{HcState, ServiceState};

use crate::rpt::Marker;

/// The service manager's view, without start mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scm {
    Stopped,
    StartPending,
    Running,
    StopPending,
}

/// The game process of a run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Game {
    pub pid: u32,
    /// The process start, or when the agent first saw this PID if it can't read the start.
    pub started_at: SystemTime,
}

/// What one run's RPT has said so far.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RunMarkers {
    pub listening: bool,
    pub in_browser: bool,
    /// The latest `sessionID` line.
    pub session_at: Option<SystemTime>,
    pub clean_shutdown: bool,
    /// The latest ghost-HC line (server RPT).
    pub ghost_line_at: Option<SystemTime>,
}

impl RunMarkers {
    /// Records a marker seen in a line written at `at`.
    pub fn apply(&mut self, m: Marker, at: SystemTime) {
        let latest = |slot: &mut Option<SystemTime>| {
            if slot.is_none_or(|t| t < at) {
                *slot = Some(at);
            }
        };
        match m {
            Marker::Listening => self.listening = true,
            Marker::InBrowser => self.in_browser = true,
            Marker::Session => latest(&mut self.session_at),
            Marker::CleanShutdown => self.clean_shutdown = true,
            Marker::GhostHc => latest(&mut self.ghost_line_at),
        }
    }
}

/// A server's facts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServerFacts {
    pub scm: Scm,
    pub disabled: bool,
    pub game: Option<Game>,
    /// The current run's markers.
    pub markers: RunMarkers,
    /// When A2S last answered.
    pub a2s_at: Option<SystemTime>,
}

/// A headless client's facts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HcFacts {
    pub scm: Scm,
    pub disabled: bool,
    pub game: Option<Game>,
    /// The current run's markers while running, else the last run's.
    pub markers: RunMarkers,
    /// When the last run ended: its RPT's last write.
    pub stopped_at: Option<SystemTime>,
}

/// A server counts as Online while A2S answered this recently.
pub const ONLINE_WITHIN: Duration = Duration::from_secs(30);

/// The states every service shares; `None` when its game process is up.
fn lifecycle(scm: Scm, disabled: bool, game: Option<Game>) -> Option<ServiceState> {
    Some(match scm {
        Scm::Stopped if disabled => ServiceState::Disabled,
        Scm::Stopped => ServiceState::Stopped,
        Scm::StartPending => ServiceState::Starting,
        Scm::StopPending => ServiceState::Stopping,
        Scm::Running if game.is_none() => ServiceState::Starting,
        Scm::Running => return None,
    })
}

/// A server's state at `now`.
#[must_use]
pub fn server_state(f: &ServerFacts, now: SystemTime) -> ServiceState {
    if let Some(state) = lifecycle(f.scm, f.disabled, f.game) {
        return state;
    }
    let answered = f
        .a2s_at
        .is_some_and(|t| now.duration_since(t).unwrap_or_default() <= ONLINE_WITHIN);
    if answered {
        ServiceState::Online
    } else if f.markers.in_browser {
        ServiceState::InBrowser
    } else if f.markers.listening {
        ServiceState::Listening
    } else {
        ServiceState::Running
    }
}

/// Ghost rule A: stopped without a clean shutdown, its server running since before that stop,
/// and the server logged the ghost line after it.
fn ghost(hc: &HcFacts, server: Option<&ServerFacts>) -> bool {
    let (Some(stopped), Some(server)) = (hc.stopped_at, server) else {
        return false;
    };
    !hc.markers.clean_shutdown
        && server.game.is_some_and(|g| g.started_at < stopped)
        && server.markers.ghost_line_at.is_some_and(|t| t > stopped)
}

/// A headless client's state; `server` is its instance's server, if watched.
#[must_use]
pub fn hc_state(hc: &HcFacts, server: Option<&ServerFacts>) -> HcState {
    if let Some(state) = lifecycle(hc.scm, hc.disabled, hc.game) {
        return match state {
            ServiceState::Disabled => HcState::Disabled,
            ServiceState::Stopped if ghost(hc, server) => HcState::GhostSuspected,
            ServiceState::Starting => HcState::Starting,
            ServiceState::Stopping => HcState::Stopping,
            _ => HcState::Stopped,
        };
    }
    let Some(session) = hc.markers.session_at else {
        return HcState::Waiting;
    };
    match server.and_then(|s| s.game) {
        Some(g) if session <= g.started_at => HcState::Waiting,
        _ => HcState::Connected,
    }
}
