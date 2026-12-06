//! The real Windows implementation of [`HostBackend`].
//!
//! Each call opens what it needs and closes it again, asking for only the rights that call
//! needs: the agent's account is granted `QUERY_STATUS | START | STOP | INTERROGATE` on the
//! allowlisted services (plus the default `QUERY_CONFIG`), nothing more.

pub(crate) mod ffi;
mod files;
mod ports;
mod process;
mod scm;
mod security;
mod setup;
mod watch;

use std::fs::File;
use std::net::SocketAddr;
use std::time::SystemTime;

use agent_core::config::WinPath;
use agent_protocol::ServiceId;

pub use ffi::ProcessExit;
pub use security::WindowsSecurity;
pub use setup::WindowsSetup;

use crate::a2s::{self, QueryError, StdUdp};
use crate::{
    A2sInfo, DirEntry, EventSink, GameProcess, HostBackend, HostError, ServiceInfo, ServiceListing,
    ServiceStatus, Watch,
};

/// The host backend on Windows. Holds no handles.
#[derive(Clone, Copy, Debug, Default)]
pub struct WindowsHost;

impl WindowsHost {
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

impl HostBackend for WindowsHost {
    type File = File;

    fn services(&self) -> Result<Vec<ServiceInfo>, HostError> {
        Ok(scm::service_listing()?.services)
    }

    fn service_listing(&self) -> Result<ServiceListing, HostError> {
        scm::service_listing()
    }

    fn status(&self, service: &ServiceId) -> Result<ServiceStatus, HostError> {
        scm::status(service)
    }

    fn start(&self, service: &ServiceId) -> Result<(), HostError> {
        scm::start(service)
    }

    fn stop(&self, service: &ServiceId) -> Result<(), HostError> {
        scm::stop(service)
    }

    fn game_process(&self, service: &ServiceId) -> Result<Option<GameProcess>, HostError> {
        let wrapper = scm::status(service)?.pid;
        process::game_process(service, wrapper)
    }

    fn udp_port_in_use(&self, port: u16) -> Result<bool, HostError> {
        ports::udp_port_in_use(port)
    }

    fn list_dir(&self, dir: &WinPath) -> Result<Vec<DirEntry>, HostError> {
        files::list_dir(dir)
    }

    fn open_shared(&self, file: &WinPath) -> Result<Self::File, HostError> {
        files::open_shared(file)
    }

    fn a2s_info(&self, addr: SocketAddr) -> Result<Option<A2sInfo>, HostError> {
        let mut udp =
            StdUdp::connect(addr).map_err(|e| HostError::Io(format!("A2S to {addr}: {e}")))?;
        a2s::query_info(&mut udp, a2s::TIMEOUT).map_err(|e| match e {
            QueryError::Io(e) => HostError::Io(format!("A2S to {addr}: {e}")),
            QueryError::Reply(e) => HostError::Io(format!("bad A2S reply from {addr}: {e}")),
        })
    }

    fn watch(
        &self,
        services: &[ServiceId],
        dirs: &[WinPath],
        sink: EventSink,
    ) -> Result<Watch, HostError> {
        watch::watch(services, dirs, sink)
    }

    fn utc_offset(&self, at: SystemTime) -> Result<i32, HostError> {
        ffi::local_utc_offset(at).map_err(|e| HostError::Io(format!("time zone: {e}")))
    }
}
