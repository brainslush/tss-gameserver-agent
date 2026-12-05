//! Services through the `windows-service` crate (enumeration through `ffi`).

use std::ffi::OsStr;

use agent_protocol::ServiceId;
use windows_service::service::{Service, ServiceAccess};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

use super::ffi;
use crate::windows_rules::{scm_state, service_error, start_mode};
use crate::{HostError, ServiceInfo, ServiceStatus};

fn manager() -> Result<ServiceManager, HostError> {
    ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(|e| HostError::Io(format!("service manager: {e}")))
}

fn error(e: &windows_service::Error, service: &ServiceId) -> HostError {
    let code = match e {
        windows_service::Error::Winapi(io) => io.raw_os_error(),
        _ => None,
    };
    service_error(
        code,
        service,
        &format!("service `{}`: {e}", service.as_str()),
    )
}

fn open(service: &ServiceId, access: ServiceAccess) -> Result<Service, HostError> {
    manager()?
        .open_service(service.as_str(), access)
        .map_err(|e| error(&e, service))
}

pub(super) fn status(service: &ServiceId) -> Result<ServiceStatus, HostError> {
    let handle = open(
        service,
        ServiceAccess::QUERY_STATUS | ServiceAccess::QUERY_CONFIG,
    )?;
    let status = handle.query_status().map_err(|e| error(&e, service))?;
    let config = handle.query_config().map_err(|e| error(&e, service))?;
    Ok(ServiceStatus {
        state: scm_state(status.current_state as u32),
        start_mode: start_mode(config.start_type.to_raw()),
        pid: status.process_id.filter(|&pid| pid != 0),
    })
}

/// Every service whose config can be read; the others are left out (see the design).
pub(super) fn services() -> Result<Vec<ServiceInfo>, HostError> {
    let raw = ffi::enum_services().map_err(|e| HostError::Io(format!("service list: {e}")))?;
    let manager = manager()?;
    Ok(raw
        .into_iter()
        .filter_map(|service| {
            let name = ServiceId::try_from(service.name.as_str()).ok()?;
            let config = manager
                .open_service(&service.name, ServiceAccess::QUERY_CONFIG)
                .and_then(|handle| handle.query_config())
                .ok()?;
            Some(ServiceInfo {
                name,
                status: ServiceStatus {
                    state: scm_state(service.state),
                    start_mode: start_mode(config.start_type.to_raw()),
                    pid: service.pid,
                },
                path_name: config.executable_path.to_string_lossy().into_owned(),
            })
        })
        .collect())
}

pub(super) fn start(service: &ServiceId) -> Result<(), HostError> {
    open(service, ServiceAccess::START)?
        .start::<&OsStr>(&[])
        .map_err(|e| error(&e, service))
}

pub(super) fn stop(service: &ServiceId) -> Result<(), HostError> {
    open(service, ServiceAccess::STOP)?
        .stop()
        .map(drop)
        .map_err(|e| error(&e, service))
}
