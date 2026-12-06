//! Services through the `windows-service` crate (enumeration through `ffi`).

use std::ffi::OsStr;

use agent_protocol::ServiceId;
use windows_service::service::{Service, ServiceAccess};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

use super::ffi;
use crate::windows_rules::{service_error, service_status};
use crate::{HostError, ServiceInfo, ServiceListing, ServiceStatus};

fn manager() -> Result<ServiceManager, HostError> {
    ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT).map_err(
        |e| match &e {
            windows_service::Error::Winapi(io) => match io.raw_os_error() {
                Some(code) => HostError::Io(format!("service manager: Windows error {code}")),
                None => HostError::Io(format!("service manager: {io}")),
            },
            _ => HostError::Io(format!("service manager: {e}")),
        },
    )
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

pub(super) fn open(service: &ServiceId, access: ServiceAccess) -> Result<Service, HostError> {
    manager()?
        .open_service(service.as_str(), access)
        .map_err(|e| error(&e, service))
}

pub(super) fn status(service: &ServiceId) -> Result<ServiceStatus, HostError> {
    let handle = open(
        service,
        ServiceAccess::QUERY_STATUS | ServiceAccess::QUERY_CONFIG,
    )?;
    let (state, pid) = ffi::query_service_status(&handle).map_err(|e| {
        service_error(
            e.raw_os_error(),
            service,
            &format!("service `{}`: {e}", service.as_str()),
        )
    })?;
    let config = handle.query_config().map_err(|e| error(&e, service))?;
    Ok(service_status(state, pid, config.start_type.to_raw()))
}

/// Every service, split into those whose name and config could be read and the raw names of
/// the others.
pub(super) fn service_listing() -> Result<ServiceListing, HostError> {
    let raw = ffi::enum_services().map_err(|e| HostError::Io(format!("service list: {e}")))?;
    let manager = manager()?;
    let mut listing = ServiceListing::default();
    for service in raw {
        let read = ServiceId::try_from(service.name.as_str())
            .ok()
            .and_then(|name| {
                let config = manager
                    .open_service(&service.name, ServiceAccess::QUERY_CONFIG)
                    .and_then(|handle| handle.query_config())
                    .ok()?;
                Some(ServiceInfo {
                    name,
                    status: service_status(service.state, service.pid, config.start_type.to_raw()),
                    path_name: config.executable_path.to_string_lossy().into_owned(),
                })
            });
        match read {
            Some(info) => listing.services.push(info),
            None => listing.unreadable.push(service.name),
        }
    }
    Ok(listing)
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
