//! [`Security`] on Windows.

use std::io;
use std::path::Path;

use agent_protocol::ServiceId;
use windows_service::service::{Service, ServiceAccess};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

use super::ffi;
use crate::Security;

/// The Windows security calls. Holds no handles.
#[derive(Clone, Copy, Debug, Default)]
pub struct WindowsSecurity;

fn io_error(e: windows_service::Error) -> io::Error {
    match e {
        windows_service::Error::Winapi(io) => io,
        other => io::Error::other(other.to_string()),
    }
}

fn open(service: &ServiceId, access: ServiceAccess) -> io::Result<Service> {
    ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(io_error)?
        .open_service(service.as_str(), access)
        .map_err(io_error)
}

impl Security for WindowsSecurity {
    fn service_dacl(&self, service: &ServiceId) -> io::Result<String> {
        ffi::service_dacl(&open(service, ServiceAccess::READ_CONTROL)?)
    }

    fn set_service_dacl(&self, service: &ServiceId, dacl: &str) -> io::Result<()> {
        ffi::set_service_dacl(&open(service, ServiceAccess::WRITE_DAC)?, dacl)
    }

    fn path_dacl(&self, path: &Path) -> io::Result<Option<String>> {
        match ffi::path_dacl(path) {
            Ok(dacl) => Ok(Some(dacl)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn path_security(&self, path: &Path) -> io::Result<Option<String>> {
        match ffi::security_sddl(path) {
            Ok(sddl) => Ok(Some(sddl)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn set_path_dacl(&self, path: &Path, dacl: &str) -> io::Result<()> {
        ffi::set_path_dacl(path, dacl)
    }

    fn create_dir(&self, path: &Path, sddl: Option<&str>) -> io::Result<()> {
        ffi::create_dir(path, sddl)
    }

    fn create_file(&self, path: &Path, sddl: &str) -> io::Result<std::fs::File> {
        ffi::create_new_with_sddl(path, sddl)
    }

    fn is_elevated(&self) -> io::Result<bool> {
        ffi::is_elevated()
    }

    fn token_user(&self) -> io::Result<String> {
        ffi::token_user()
    }

    fn set_path_owner(&self, path: &Path, owner: &str) -> io::Result<()> {
        ffi::set_path_owner(path, owner)
    }
}
