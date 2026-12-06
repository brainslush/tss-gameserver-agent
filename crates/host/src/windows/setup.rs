//! [`ServiceSetup`] on Windows, through the `windows-service` crate.

use std::ffi::{OsStr, OsString};
use std::io;
use std::time::{Duration, Instant};

use windows_service::service::{
    Service, ServiceAccess, ServiceAction, ServiceActionType, ServiceErrorControl, ServiceExitCode,
    ServiceFailureActions, ServiceFailureResetPeriod, ServiceInfo, ServiceStartType, ServiceState,
    ServiceType,
};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

use super::ffi;
use crate::ScmState;
use crate::setup::{
    ERROR_SERVICE_DOES_NOT_EXIST, Installed, ProcessWait, RECOVERY, RECOVERY_RESET, ServiceSetup,
    ServiceSpec, binary_of, deleted_already,
};
use crate::windows_rules::scm_state;

const ERROR_SERVICE_CANNOT_ACCEPT_CTRL: i32 = 1061;
const ERROR_SERVICE_NOT_ACTIVE: i32 = 1062;

/// The access `create` and `update` open the service with. `CHANGE_CONFIG` for the
/// configuration, and `START` because `ChangeServiceConfig2(SERVICE_CONFIG_FAILURE_ACTIONS)`
/// is denied without it whenever an action is `SC_ACTION_RESTART`, which all of ours are.
const CONFIG_ACCESS: ServiceAccess = ServiceAccess::CHANGE_CONFIG.union(ServiceAccess::START);

/// How often [`ServiceSetup::stop`] looks at the state while waiting.
const POLL: Duration = Duration::from_millis(250);

/// The Windows service-setup calls. Holds no handles.
#[derive(Clone, Copy, Debug, Default)]
pub struct WindowsSetup;

impl WindowsSetup {
    #[must_use]
    pub fn new() -> Self {
        Self
    }

    /// Whether the service's automatic start is delayed.
    ///
    /// # Errors
    /// When the service can't be opened for `QUERY_CONFIG` or read.
    pub fn delayed_auto_start(&self, name: &str) -> io::Result<bool> {
        ffi::delayed_auto_start(&open(name, ServiceAccess::QUERY_CONFIG)?)
    }
}

fn io_error(e: windows_service::Error) -> io::Error {
    match e {
        windows_service::Error::Winapi(io) => io,
        other => io::Error::other(other.to_string()),
    }
}

fn manager(access: ServiceManagerAccess) -> io::Result<ServiceManager> {
    ServiceManager::local_computer(None::<&str>, access).map_err(io_error)
}

fn open(name: &str, access: ServiceAccess) -> io::Result<Service> {
    manager(ServiceManagerAccess::CONNECT)?
        .open_service(name, access)
        .map_err(io_error)
}

/// The `windows-service` description of `name` running `spec` as `NT SERVICE\<name>`.
fn info(name: &str, spec: &ServiceSpec) -> ServiceInfo {
    ServiceInfo {
        name: OsString::from(name),
        display_name: OsString::from(&spec.display_name),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: spec.binary.clone(),
        launch_arguments: spec.args.clone(),
        dependencies: Vec::new(),
        account_name: Some(OsString::from(format!(r"NT SERVICE\{name}"))),
        // A virtual account has no password.
        account_password: None,
    }
}

/// The settings `ChangeServiceConfig2` holds: description, delayed start, recovery.
fn configure(service: &Service, spec: &ServiceSpec) -> io::Result<()> {
    service
        .set_description(&spec.description)
        .map_err(io_error)?;
    service.set_delayed_auto_start(true).map_err(io_error)?;
    service
        .update_failure_actions(ServiceFailureActions {
            reset_period: ServiceFailureResetPeriod::After(RECOVERY_RESET),
            reboot_msg: None,
            command: None,
            actions: Some(
                RECOVERY
                    .iter()
                    .map(|&delay| ServiceAction {
                        action_type: ServiceActionType::Restart,
                        delay,
                    })
                    .collect(),
            ),
        })
        .map_err(io_error)?;
    service
        .set_failure_actions_on_non_crash_failures(true)
        .map_err(io_error)
}

impl ServiceSetup for WindowsSetup {
    fn query(&self, name: &str) -> io::Result<Option<Installed>> {
        let service = match open(
            name,
            ServiceAccess::QUERY_STATUS | ServiceAccess::QUERY_CONFIG,
        ) {
            Ok(service) => service,
            Err(e) if e.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST) => return Ok(None),
            Err(e) => return Err(e),
        };
        let (state, _pid) = ffi::query_service_status(&service)?;
        let state = scm_state(state);
        let exit_code = if state == ScmState::Stopped {
            match service.query_status().map_err(io_error)?.exit_code {
                ServiceExitCode::Win32(code) | ServiceExitCode::ServiceSpecific(code) => Some(code),
            }
        } else {
            None
        };
        let config = service.query_config().map_err(io_error)?;
        Ok(Some(Installed {
            state,
            binary: binary_of(&config.executable_path.to_string_lossy()),
            exit_code,
        }))
    }

    fn create(&self, name: &str, spec: &ServiceSpec) -> io::Result<()> {
        let service =
            manager(ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE)?
                .create_service(&info(name, spec), CONFIG_ACCESS)
                .map_err(io_error)?;
        configure(&service, spec)
    }

    fn update(&self, name: &str, spec: &ServiceSpec) -> io::Result<()> {
        let service = open(name, CONFIG_ACCESS)?;
        service.change_config(&info(name, spec)).map_err(io_error)?;
        configure(&service, spec)
    }

    fn delete(&self, name: &str) -> io::Result<()> {
        let deleted = open(name, ServiceAccess::DELETE)
            .and_then(|service| service.delete().map_err(io_error));
        match deleted {
            Err(e) if deleted_already(&e) => Ok(()),
            deleted => deleted,
        }
    }

    fn start(&self, name: &str) -> io::Result<()> {
        open(name, ServiceAccess::START)?
            .start::<&OsStr>(&[])
            .map_err(io_error)
    }

    fn stop(&self, name: &str, wait: Duration) -> io::Result<ProcessWait> {
        let service = match open(name, ServiceAccess::STOP | ServiceAccess::QUERY_STATUS) {
            Ok(service) => service,
            // Not installed: nothing runs, so `uninstall` can be run again.
            Err(e) if e.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST) => {
                return Ok(ProcessWait::NotNeeded);
            }
            Err(e) => return Err(e),
        };
        // A stopped service reports PID 0, so the process is found now, before Stop. The
        // handle keeps the PID from being reused while we wait. Already stopped: nothing to
        // wait for. A process that can't be opened doesn't block the stop: the caller is
        // told that only Stopped was waited for.
        let (_, pid) = ffi::query_service_status(&service)?;
        let process = ffi::ProcessExit::open(pid).map_err(|e| e.to_string());
        match service.stop() {
            Ok(_) => {}
            // Already stopped, or already stopping (no control accepted while pending).
            Err(windows_service::Error::Winapi(e))
                if matches!(
                    e.raw_os_error(),
                    Some(ERROR_SERVICE_NOT_ACTIVE | ERROR_SERVICE_CANNOT_ACCEPT_CTRL)
                ) => {}
            Err(e) => return Err(io_error(e)),
        }
        let t0 = Instant::now();
        loop {
            let status = service.query_status().map_err(io_error)?;
            if status.current_state == ServiceState::Stopped {
                // The service manager says Stopped before the process has necessarily
                // exited; wait for that too, so the binary can be replaced.
                return match &process {
                    Ok(Some(process)) => {
                        if process.wait(wait.saturating_sub(t0.elapsed()))? {
                            Ok(ProcessWait::Waited)
                        } else {
                            Err(io::Error::new(
                                io::ErrorKind::TimedOut,
                                format!(
                                    "the process of service `{name}` did not exit within {wait:?}"
                                ),
                            ))
                        }
                    }
                    Ok(None) => Ok(ProcessWait::NotNeeded),
                    Err(e) => Ok(ProcessWait::Skipped(e.clone())),
                };
            }
            let elapsed = t0.elapsed();
            if elapsed >= wait {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("service `{name}` did not stop within {wait:?}"),
                ));
            }
            std::thread::sleep(POLL.min(wait.saturating_sub(elapsed)));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_access_can_set_restart_actions() {
        assert!(CONFIG_ACCESS.contains(ServiceAccess::CHANGE_CONFIG));
        assert!(CONFIG_ACCESS.contains(ServiceAccess::START));
    }
}
