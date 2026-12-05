//! `tss-test-service`: a Windows service that reports Running when started and, when told to
//! stop, stop-pending for two seconds (like a game shutting down) and then stopped. Nothing
//! else. `agent-host`'s admin-only SCM test installs it.

use std::process::ExitCode;

fn main() -> ExitCode {
    #[cfg(windows)]
    {
        match service::run() {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("tss-test-service: {e}");
                ExitCode::FAILURE
            }
        }
    }
    #[cfg(not(windows))]
    {
        eprintln!("tss-test-service runs on Windows only");
        ExitCode::FAILURE
    }
}

#[cfg(windows)]
mod service {
    use std::ffi::OsString;
    use std::sync::mpsc;
    use std::time::Duration;

    /// How long the service stays stop-pending, so the test can see its process meanwhile.
    const STOP_PENDING: Duration = Duration::from_secs(2);

    use windows_service::service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
        ServiceType,
    };
    use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
    use windows_service::{define_windows_service, service_dispatcher};

    define_windows_service!(ffi_service_main, service_main);

    /// Hands the process to the service manager until the service stops. The name is ignored
    /// for an own-process service, so the test can install it under any name.
    pub fn run() -> windows_service::Result<()> {
        service_dispatcher::start("", ffi_service_main)
    }

    fn service_main(arguments: Vec<OsString>) {
        if let Err(e) = serve(arguments) {
            eprintln!("tss-test-service: {e}");
        }
    }

    fn status(state: ServiceState, accept: ServiceControlAccept) -> ServiceStatus {
        let pending = state == ServiceState::StopPending;
        ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: accept,
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: u32::from(pending),
            wait_hint: if pending {
                STOP_PENDING * 3
            } else {
                Duration::ZERO
            },
            process_id: None,
        }
    }

    fn serve(arguments: Vec<OsString>) -> windows_service::Result<()> {
        let (stop_tx, stop_rx) = mpsc::channel();
        let handler = move |control| match control {
            ServiceControl::Stop => {
                let _ = stop_tx.send(());
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        };
        let name = arguments.into_iter().next().unwrap_or_default();
        let handle = service_control_handler::register(name, handler)?;
        handle.set_service_status(status(ServiceState::Running, ServiceControlAccept::STOP))?;
        let _ = stop_rx.recv();
        handle.set_service_status(status(
            ServiceState::StopPending,
            ServiceControlAccept::empty(),
        ))?;
        std::thread::sleep(STOP_PENDING);
        handle.set_service_status(status(ServiceState::Stopped, ServiceControlAccept::empty()))
    }
}
