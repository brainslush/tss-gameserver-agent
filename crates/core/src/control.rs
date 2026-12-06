//! Control admission (spec §6): whether a request may run, and the steps it runs.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::{Duration, SystemTime};

use agent_protocol::{Action, ControlError, InstanceId, OperationAction, ServiceId, Target};

use crate::Allowlist;
use crate::config::RateLimits;
use crate::state::Scm;
use crate::topology::Topology;

/// How long a start or a stop may take.
pub const START_STOP_LIMIT: Duration = Duration::from_secs(60);
/// How long a restarted instance's server may take to reach Listening.
pub const LISTENING_LIMIT: Duration = Duration::from_secs(180);
/// Why a server without a discovered game port can't be started.
pub const PORT_UNKNOWN: &str = "game port unknown; run agent discover";
/// The rate-limit window.
const WINDOW: Duration = Duration::from_secs(60);

/// A control request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Op {
    Control { service: ServiceId, action: Action },
    RestartInstance { instance: InstanceId },
}

impl Op {
    #[must_use]
    pub fn action(&self) -> OperationAction {
        match self {
            Self::Control { action, .. } => match action {
                Action::Start => OperationAction::Start,
                Action::Stop => OperationAction::Stop,
                Action::Restart => OperationAction::Restart,
            },
            Self::RestartInstance { .. } => OperationAction::RestartInstance,
        }
    }

    #[must_use]
    pub fn target(&self) -> Target {
        match self {
            Self::Control { service, .. } => Target::Service {
                service: service.clone(),
            },
            Self::RestartInstance { instance } => Target::Instance {
                instance: instance.clone(),
            },
        }
    }
}

/// What admission needs to know about a service right now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Current {
    pub scm: Scm,
    pub disabled: bool,
}

impl Current {
    fn pending(self) -> bool {
        matches!(self.scm, Scm::StartPending | Scm::StopPending)
    }
}

/// Accepted control actions of the last minute.
#[derive(Clone, Debug, Default)]
pub struct RateWindow {
    accepted: VecDeque<(SystemTime, ServiceId)>,
}

impl RateWindow {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Records an accepted request that touches `services`.
    pub fn record(&mut self, now: SystemTime, services: &[ServiceId]) {
        self.accepted
            .extend(services.iter().map(|s| (now, s.clone())));
    }

    /// Removes exactly what `record(at, services)` added: one entry per service.
    pub fn forget(&mut self, at: SystemTime, services: &[ServiceId]) {
        for service in services {
            if let Some(i) = self
                .accepted
                .iter()
                .rposition(|(t, s)| *t == at && s == service)
            {
                self.accepted.remove(i);
            }
        }
    }

    /// Forgets what was accepted more than a minute before `now`.
    pub fn prune(&mut self, now: SystemTime) {
        while let Some((at, _)) = self.accepted.front()
            && now.duration_since(*at).unwrap_or_default() > WINDOW
        {
            self.accepted.pop_front();
        }
    }

    #[must_use]
    pub fn per_service(&self, service: &ServiceId) -> u32 {
        u32::try_from(self.accepted.iter().filter(|(_, s)| s == service).count())
            .unwrap_or(u32::MAX)
    }

    #[must_use]
    pub fn total(&self) -> u32 {
        u32::try_from(self.accepted.len()).unwrap_or(u32::MAX)
    }
}

/// When a start counts as done.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Until {
    /// The service manager says Running (with a game process) or Stopped; at most 60 s.
    RunningOrStopped,
    /// The server reached Listening; at most 3 min.
    Listening,
}

/// One step of an operation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Step {
    /// Stop these together and wait until all are Stopped.
    Stop(Vec<ServiceId>),
    /// Fail if the game port is bound.
    CheckPort(u16),
    Start {
        service: ServiceId,
        until: Until,
    },
    /// Start these together, each until running or stopped.
    StartAll(Vec<ServiceId>),
}

/// An accepted request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Admitted {
    /// The services this operation keeps busy, and counts against the rate limits.
    pub touched: Vec<ServiceId>,
    pub steps: Vec<Step>,
    /// A port to check before accepting (start of a stopped server): bound means `PortInUse`.
    pub port_check: Option<u16>,
    /// Disabled headless clients a restart of their instance leaves stopped.
    pub skipped: Vec<ServiceId>,
}

fn check_rate(
    touched: &[ServiceId],
    limits: RateLimits,
    window: &RateWindow,
) -> Result<(), ControlError> {
    let per_service = touched
        .iter()
        .any(|s| window.per_service(s) >= limits.per_service_per_minute());
    let n = u32::try_from(touched.len()).unwrap_or(u32::MAX);
    if per_service || window.total().saturating_add(n) > limits.global_per_minute() {
        return Err(ControlError::RateLimited);
    }
    Ok(())
}

fn port_of(topo: &Topology, server: &ServiceId) -> Result<u16, ControlError> {
    topo.game_port(server).ok_or_else(|| ControlError::Failed {
        message: PORT_UNKNOWN.into(),
    })
}

/// Checks a request against the rules, in the spec's order, and plans its steps.
///
/// A service the topology knows but `allowlist` doesn't permit is not allowed: the topology
/// is built only from allowed services, and this checks it again on every request.
///
/// # Errors
/// The first rule the request breaks.
pub fn admit(
    op: &Op,
    topo: &Topology,
    allowlist: &Allowlist,
    limits: RateLimits,
    window: &RateWindow,
    busy: &BTreeSet<ServiceId>,
    current: &BTreeMap<ServiceId, Current>,
) -> Result<Admitted, ControlError> {
    let allowed = |s: &ServiceId| {
        if allowlist.permits(s.as_str()) {
            Ok(())
        } else {
            Err(ControlError::NotAllowed)
        }
    };
    match op {
        Op::Control { service, action } => {
            allowed(service)?;
            admit_one(service, *action, topo, limits, window, busy, current)
        }
        Op::RestartInstance { instance } => {
            let inst = topo
                .instances()
                .get(instance)
                .ok_or(ControlError::NotAllowed)?;
            allowed(&inst.server)?;
            inst.headless.iter().try_for_each(allowed)?;
            admit_instance(instance, topo, limits, window, busy, current)
        }
    }
}

fn admit_one(
    service: &ServiceId,
    action: Action,
    topo: &Topology,
    limits: RateLimits,
    window: &RateWindow,
    busy: &BTreeSet<ServiceId>,
    current: &BTreeMap<ServiceId, Current>,
) -> Result<Admitted, ControlError> {
    let (Some(watched), Some(&now)) = (topo.service(service), current.get(service)) else {
        return Err(ControlError::NotAllowed);
    };
    let touched = vec![service.clone()];
    check_rate(&touched, limits, window)?;
    // The service manager takes no control while a service is pending; a start of a service
    // that is already starting is answered below.
    let start_of_starting = action == Action::Start && now.scm == Scm::StartPending;
    if busy.contains(service) || (now.pending() && !start_of_starting) {
        return Err(ControlError::Busy);
    }
    let is_server = watched.role == agent_protocol::ServiceRole::Server;
    let start = Step::Start {
        service: service.clone(),
        until: Until::RunningOrStopped,
    };
    let (steps, port_check) = match action {
        Action::Start => {
            if now.disabled {
                return Err(ControlError::Disabled);
            }
            if now.scm != Scm::Stopped {
                return Err(ControlError::AlreadyRunning);
            }
            let port = if is_server {
                Some(port_of(topo, service)?)
            } else {
                None
            };
            (vec![start], port)
        }
        Action::Stop => {
            if now.scm == Scm::Stopped {
                return Err(ControlError::AlreadyStopped);
            }
            (vec![Step::Stop(touched.clone())], None)
        }
        Action::Restart => {
            if now.disabled {
                return Err(ControlError::Disabled);
            }
            let port = if is_server {
                Some(port_of(topo, service)?)
            } else {
                None
            };
            if now.scm == Scm::Stopped {
                (vec![start], port)
            } else {
                let mut steps = vec![Step::Stop(touched.clone())];
                steps.extend(port.map(Step::CheckPort));
                steps.push(start);
                (steps, None)
            }
        }
    };
    Ok(Admitted {
        touched,
        steps,
        port_check,
        skipped: Vec::new(),
    })
}

fn admit_instance(
    instance: &InstanceId,
    topo: &Topology,
    limits: RateLimits,
    window: &RateWindow,
    busy: &BTreeSet<ServiceId>,
    current: &BTreeMap<ServiceId, Current>,
) -> Result<Admitted, ControlError> {
    let inst = topo
        .instances()
        .get(instance)
        .ok_or(ControlError::NotAllowed)?;
    let now = |s: &ServiceId| current.get(s).copied().ok_or(ControlError::NotAllowed);
    let server = now(&inst.server)?;
    let mut hcs = Vec::new();
    for h in &inst.headless {
        hcs.push((h.clone(), now(h)?));
    }
    // A disabled headless client is never started; one still running is stopped with the rest.
    let skipped: Vec<ServiceId> = hcs
        .iter()
        .filter(|(_, c)| c.disabled)
        .map(|(h, _)| h.clone())
        .collect();
    let to_start: Vec<ServiceId> = hcs
        .iter()
        .filter(|(_, c)| !c.disabled)
        .map(|(h, _)| h.clone())
        .collect();
    let to_stop: Vec<ServiceId> = hcs
        .iter()
        .filter(|(_, c)| c.scm != Scm::Stopped)
        .map(|(h, _)| h.clone())
        .collect();
    let mut touched = vec![inst.server.clone()];
    for (h, c) in &hcs {
        if !c.disabled || c.scm != Scm::Stopped {
            touched.push(h.clone());
        }
    }
    check_rate(&touched, limits, window)?;
    let pending = server.pending() || hcs.iter().any(|(h, c)| touched.contains(h) && c.pending());
    if pending || touched.iter().any(|s| busy.contains(s)) {
        return Err(ControlError::Busy);
    }
    if server.disabled {
        return Err(ControlError::Disabled);
    }
    let port = port_of(topo, &inst.server)?;
    let mut steps = Vec::new();
    if !to_stop.is_empty() {
        steps.push(Step::Stop(to_stop));
    }
    if server.scm != Scm::Stopped {
        steps.push(Step::Stop(vec![inst.server.clone()]));
    }
    steps.push(Step::CheckPort(port));
    steps.push(Step::Start {
        service: inst.server.clone(),
        until: Until::Listening,
    });
    if !to_start.is_empty() {
        steps.push(Step::StartAll(to_start));
    }
    Ok(Admitted {
        touched,
        steps,
        port_check: None,
        skipped,
    })
}
