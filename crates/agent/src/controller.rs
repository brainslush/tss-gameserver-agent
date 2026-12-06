//! The controller: admits control requests under the agent's rules and runs each accepted
//! operation on its own task, independent of the connection that asked (spec §6).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use agent_core::audit::{outcome_line, request_line};
use agent_core::config::RateLimits;
use agent_core::control::{
    Admitted, LISTENING_LIMIT, Op, RateWindow, START_STOP_LIMIT, Step, Until, admit,
};
use agent_core::state::Scm;
use agent_core::topology::Topology;
use agent_core::{Allowlist, Config};
use agent_host::{Clock, HostBackend, HostError};
use agent_protocol::{
    Actor, ControlError, OperationResult, OperationStep, Push, Response, RunState, ServiceId,
    ServiceState,
};
use tokio::sync::broadcast;

use crate::audit::AuditLog;
use crate::monitor::{MonitorHandle, Table};

const NOT_STOPPED: &str = "not stopped after 60 s";
const NOT_RUNNING: &str = "not running after 60 s";
const STOPPED_WHILE_STARTING: &str = "stopped while starting";
const NOT_LISTENING: &str = "server not Listening after 3 min";

/// Busy services and the accepted actions of the last minute.
#[derive(Default)]
struct ControlState {
    busy: BTreeSet<ServiceId>,
    window: RateWindow,
}

/// Admits and runs control operations.
pub struct Controller<H: HostBackend> {
    host: Arc<H>,
    topo: Arc<Topology>,
    allowlist: Allowlist,
    limits: RateLimits,
    clock: Arc<dyn Clock>,
    monitor: MonitorHandle,
    pushes: broadcast::Sender<Push>,
    audit: Arc<AuditLog>,
    state: Mutex<ControlState>,
}

/// Frees an operation's services when it ends, however it ends.
struct BusyGuard<H: HostBackend + 'static> {
    controller: Arc<Controller<H>>,
    touched: Vec<ServiceId>,
}

impl<H: HostBackend + 'static> Drop for BusyGuard<H> {
    fn drop(&mut self) {
        let mut state = self.controller.lock();
        for s in &self.touched {
            state.busy.remove(s);
        }
    }
}

fn failed(step: OperationStep, message: impl Into<String>) -> OperationResult {
    OperationResult::Failed {
        step,
        error: ControlError::Failed {
            message: message.into(),
        },
    }
}

fn host_failed(step: OperationStep, e: &HostError) -> OperationResult {
    failed(step, e.to_string())
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    match tokio::task::spawn_blocking(f).await {
        Ok(t) => t,
        Err(e) => std::panic::resume_unwind(e.into_panic()),
    }
}

impl<H: HostBackend + 'static> Controller<H> {
    /// A controller under `config`'s allowlist and rate limits.
    #[must_use]
    pub fn new(
        host: Arc<H>,
        topo: Arc<Topology>,
        config: &Config,
        clock: Arc<dyn Clock>,
        monitor: MonitorHandle,
        pushes: broadcast::Sender<Push>,
        audit: Arc<AuditLog>,
    ) -> Arc<Self> {
        Arc::new(Self {
            host,
            topo,
            allowlist: config.allowlist().clone(),
            limits: config.rate_limits(),
            clock,
            monitor,
            pushes,
            audit,
            state: Mutex::new(ControlState::default()),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, ControlState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Answers a control request: accepted (the operation then runs on its own) or rejected.
    /// Both are audited.
    pub async fn submit(self: &Arc<Self>, actor: Actor, op: Op) -> Response {
        let result = self.admit(&op).await;
        let now = self.clock.now();
        self.audit
            .append(&request_line(now, &actor, &op, result.as_ref().map(|_| ())));
        match result {
            Ok((admitted, guard)) => {
                let this = Arc::clone(self);
                tokio::spawn(async move { this.run(actor, op, admitted, guard).await });
                Response::ControlAccepted
            }
            Err(error) => Response::ControlRejected { error },
        }
    }

    /// Checks the rules; on success the touched services are busy until the guard drops.
    async fn admit(self: &Arc<Self>, op: &Op) -> Result<(Admitted, BusyGuard<H>), ControlError> {
        let (admitted, at) = {
            let mut state = self.lock();
            let at = self.clock.now();
            state.window.prune(at);
            let current = self
                .monitor
                .table()
                .borrow()
                .services
                .iter()
                .map(|(id, e)| (id.clone(), e.current))
                .collect::<BTreeMap<_, _>>();
            let admitted = admit(
                op,
                &self.topo,
                &self.allowlist,
                self.limits,
                &state.window,
                &state.busy,
                &current,
            )?;
            // Reserve and count now, so a request arriving during the port check below is
            // Busy, or sees this one against the rate limits.
            state.busy.extend(admitted.touched.iter().cloned());
            state.window.record(at, &admitted.touched);
            (admitted, at)
        };
        let guard = BusyGuard {
            controller: Arc::clone(self),
            touched: admitted.touched.clone(),
        };
        if let Some(port) = admitted.port_check {
            let host = Arc::clone(&self.host);
            let rejected = match blocking(move || host.udp_port_in_use(port)).await {
                Ok(false) => None,
                Ok(true) => Some(ControlError::PortInUse { port }),
                Err(e) => Some(ControlError::Failed {
                    message: e.to_string(),
                }),
            };
            if let Some(error) = rejected {
                // Not accepted after all: it doesn't count against the limits.
                self.lock().window.forget(at, &admitted.touched);
                return Err(error);
            }
        }
        Ok((admitted, guard))
    }

    async fn run(self: Arc<Self>, actor: Actor, op: Op, admitted: Admitted, guard: BusyGuard<H>) {
        let mut result = OperationResult::Succeeded;
        for step in &admitted.steps {
            if let Err(failure) = self.step(step).await {
                result = failure;
                break;
            }
        }
        // Free the services first: a request answered after the outcome push is not Busy.
        drop(guard);
        let now = self.clock.now();
        self.audit
            .append(&outcome_line(now, &actor, &op, &result, &admitted.skipped));
        let _ = self.pushes.send(Push::OperationFinished {
            action: op.action(),
            target: op.target(),
            actor,
            result,
        });
    }

    async fn step(&self, step: &Step) -> Result<(), OperationResult> {
        match step {
            Step::Stop(services) => self.stop_all(services).await,
            Step::CheckPort(port) => {
                let port = *port;
                let host = Arc::clone(&self.host);
                match blocking(move || host.udp_port_in_use(port)).await {
                    Ok(false) => Ok(()),
                    Ok(true) => Err(OperationResult::Failed {
                        step: OperationStep::CheckPort { port },
                        error: ControlError::PortInUse { port },
                    }),
                    Err(e) => Err(host_failed(OperationStep::CheckPort { port }, &e)),
                }
            }
            Step::Start { service, until } => {
                self.start(service).await?;
                match until {
                    Until::RunningOrStopped => self.wait_running(service).await,
                    Until::Listening => self.wait_listening(service).await,
                }
            }
            Step::StartAll(services) => {
                for s in services {
                    self.start(s).await?;
                }
                for s in services {
                    self.wait_running(s).await?;
                }
                Ok(())
            }
        }
    }

    /// Asks the service manager to start `service`; returns once the table shows the service
    /// as read after that, so a Stopped seen from then on means the start failed.
    async fn start(&self, service: &ServiceId) -> Result<(), OperationResult> {
        let host = Arc::clone(&self.host);
        let id = service.clone();
        let started = blocking(move || host.start(&id)).await;
        self.monitor.refreshed(service).await;
        match started {
            Ok(()) => Ok(()),
            Err(e) => Err(host_failed(
                OperationStep::Start {
                    service: service.clone(),
                },
                &e,
            )),
        }
    }

    async fn stop_all(&self, services: &[ServiceId]) -> Result<(), OperationResult> {
        for s in services {
            let host = Arc::clone(&self.host);
            let id = s.clone();
            let stopped = blocking(move || host.stop(&id)).await;
            self.monitor.recheck(s);
            match stopped {
                Ok(()) | Err(HostError::NotActive) => {}
                Err(e) => {
                    return Err(host_failed(OperationStep::Stop { service: s.clone() }, &e));
                }
            }
        }
        let all_stopped = |t: &Table| {
            services
                .iter()
                .all(|s| {
                    t.services
                        .get(s)
                        .is_some_and(|e| e.current.scm == Scm::Stopped)
                })
                .then_some(Ok(()))
        };
        self.wait(START_STOP_LIMIT, all_stopped)
            .await
            .unwrap_or_else(|| {
                let table = self.monitor.table();
                let table = table.borrow();
                let first = services
                    .iter()
                    .find(|s| {
                        table
                            .services
                            .get(*s)
                            .is_none_or(|e| e.current.scm != Scm::Stopped)
                    })
                    .unwrap_or(&services[0]);
                Err(failed(
                    OperationStep::Stop {
                        service: first.clone(),
                    },
                    NOT_STOPPED,
                ))
            })
    }

    /// Until the service runs with a game process, or is stopped again after `asked`.
    async fn wait_running(&self, service: &ServiceId) -> Result<(), OperationResult> {
        let step = || OperationStep::Start {
            service: service.clone(),
        };
        let done = self
            .wait(START_STOP_LIMIT, |t| {
                let e = t.services.get(service)?;
                if e.current.scm == Scm::Running && e.status.game_pid.is_some() {
                    Some(Ok(()))
                } else if e.current.scm == Scm::Stopped {
                    Some(Err(failed(step(), STOPPED_WHILE_STARTING)))
                } else {
                    None
                }
            })
            .await;
        done.unwrap_or_else(|| Err(failed(step(), NOT_RUNNING)))
    }

    /// Until the server is Listening (or further), or stopped again.
    async fn wait_listening(&self, service: &ServiceId) -> Result<(), OperationResult> {
        let step = || OperationStep::WaitListening {
            service: service.clone(),
        };
        let done = self
            .wait(LISTENING_LIMIT, |t| {
                let e = t.services.get(service)?;
                match e.status.state {
                    RunState::Server(
                        ServiceState::Listening | ServiceState::InBrowser | ServiceState::Online,
                    ) => Some(Ok(())),
                    _ if e.current.scm == Scm::Stopped => {
                        Some(Err(failed(step(), STOPPED_WHILE_STARTING)))
                    }
                    _ => None,
                }
            })
            .await;
        done.unwrap_or_else(|| Err(failed(step(), NOT_LISTENING)))
    }

    /// Waits until `check` decides, for at most `limit`; `None` on timeout.
    async fn wait<T>(
        &self,
        limit: Duration,
        mut check: impl FnMut(&Table) -> Option<T>,
    ) -> Option<T> {
        let mut table = self.monitor.table();
        tokio::time::timeout(limit, async {
            loop {
                if let Some(done) = check(&table.borrow_and_update()) {
                    return Some(done);
                }
                if table.changed().await.is_err() {
                    return None;
                }
            }
        })
        .await
        .ok()
        .flatten()
    }
}
