//! Answers tss-page's requests: the snapshot from the monitor's table, control through the
//! controller. Log requests come with #10–#12.

use std::future::Future;
use std::sync::Arc;

use agent_core::control::Op;
use agent_core::topology::Topology;
use agent_host::HostBackend;
use agent_protocol::{Actor, Request, Response};

use crate::controller::Controller;
use crate::dispatch::Handler;
use crate::monitor::{MonitorHandle, snapshot};

/// The agent's request handler.
pub struct AgentHandler<H: HostBackend + 'static> {
    controller: Arc<Controller<H>>,
    monitor: MonitorHandle,
    topo: Arc<Topology>,
    build: String,
}

impl<H: HostBackend + 'static> AgentHandler<H> {
    #[must_use]
    pub fn new(
        controller: Arc<Controller<H>>,
        monitor: MonitorHandle,
        topo: Arc<Topology>,
        build: String,
    ) -> Self {
        Self {
            controller,
            monitor,
            topo,
            build,
        }
    }
}

impl<H: HostBackend + 'static> Handler for AgentHandler<H> {
    fn handle(&self, actor: Actor, request: Request) -> impl Future<Output = Response> + Send {
        let controller = Arc::clone(&self.controller);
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
                _ => Response::Unsupported,
            }
        }
    }
}
