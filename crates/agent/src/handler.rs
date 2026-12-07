//! Answers tss-page's requests: the snapshot from the monitor's table, control through the
//! controller, log requests through [`LogsHandler`].

use std::future::Future;
use std::sync::Arc;

use agent_core::control::Op;
use agent_core::topology::Topology;
use agent_host::HostBackend;
use agent_protocol::{Actor, Request, Response};

use crate::controller::Controller;
use crate::dispatch::Handler;
use crate::handlers::logs::LogsHandler;
use crate::monitor::{MonitorHandle, snapshot};

/// The agent's request handler.
pub struct AgentHandler<H: HostBackend + 'static> {
    controller: Arc<Controller<H>>,
    monitor: MonitorHandle,
    topo: Arc<Topology>,
    build: String,
    logs: Arc<LogsHandler<H>>,
}

impl<H: HostBackend + 'static> AgentHandler<H> {
    #[must_use]
    pub fn new(
        controller: Arc<Controller<H>>,
        monitor: MonitorHandle,
        topo: Arc<Topology>,
        build: String,
        logs: Arc<LogsHandler<H>>,
    ) -> Self {
        Self {
            controller,
            monitor,
            topo,
            build,
            logs,
        }
    }
}

impl<H> Handler for AgentHandler<H>
where
    H: HostBackend + 'static,
    H::File: 'static,
{
    fn handle(&self, actor: Actor, request: Request) -> impl Future<Output = Response> + Send {
        let controller = Arc::clone(&self.controller);
        let logs = Arc::clone(&self.logs);
        let snap = matches!(request, Request::Snapshot)
            .then(|| snapshot(&self.monitor.table().borrow(), &self.topo, &self.build));
        async move {
            match request {
                Request::Snapshot => match snap {
                    Some(snapshot) => Response::Snapshot { snapshot },
                    None => Response::Unsupported,
                },
                Request::Control { service, action } => {
                    controller
                        .submit(actor, Op::Control { service, action })
                        .await
                }
                Request::RestartInstance { instance } => {
                    controller
                        .submit(actor, Op::RestartInstance { instance })
                        .await
                }
                request @ (Request::ListLogs { .. }
                | Request::Problems { .. }
                | Request::Timeline { .. }
                | Request::Expand { .. }
                | Request::Search { .. }
                | Request::Raw { .. }
                | Request::Tail { .. }
                | Request::Untail { .. }) => logs.handle(request).await,
                // Task 5 answers Entries and Milestones.
                Request::Entries { .. } | Request::Milestones { .. } | Request::Unknown => {
                    Response::Unsupported
                }
            }
        }
    }

    fn disconnected(&self) {
        self.logs.disconnected();
    }
}
