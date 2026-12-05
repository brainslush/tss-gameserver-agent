//! Service control against a real, freshly installed service (`agent-test-service`). Needs
//! admin to install it, so it's ignored by default; the Windows CI job (elevated) runs it:
//! `cargo build -p agent-test-service` then
//! `cargo nextest run -p agent-host --test windows_scm --run-ignored all`.
#![cfg(windows)]
#![allow(clippy::unwrap_used, reason = "tests")]

use std::ffi::OsString;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use agent_host::{
    EventSink, HostBackend, HostError, HostEvent, ScmState, ServiceStatus, StartMode, WindowsHost,
};
use agent_protocol::ServiceId;
use windows_service::service::{
    ServiceAccess, ServiceErrorControl, ServiceInfo, ServiceStartType, ServiceState, ServiceType,
};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

/// `target/<profile>/tss-test-service.exe`: the nearest folder above this test binary that
/// holds it (test binaries sit in `deps/` or, with newer Cargo, `build/<crate>/<hash>/`).
fn test_service_exe() -> PathBuf {
    let exe = std::env::current_exe().unwrap();
    exe.ancestors()
        .skip(1)
        .map(|dir| dir.join("tss-test-service.exe"))
        .find(|path| path.exists())
        .unwrap_or_else(|| {
            panic!(
                "build agent-test-service first: no tss-test-service.exe above {}",
                exe.display()
            )
        })
}

/// The installed test service; stopped and deleted on drop, also when the test fails.
struct Installed {
    name: String,
}

impl Installed {
    fn new(name: &str) -> Self {
        let manager = ServiceManager::local_computer(
            None::<&str>,
            ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
        )
        .unwrap();
        let info = ServiceInfo {
            name: OsString::from(name),
            display_name: OsString::from(name),
            service_type: ServiceType::OWN_PROCESS,
            start_type: ServiceStartType::OnDemand,
            error_control: ServiceErrorControl::Normal,
            executable_path: test_service_exe(),
            launch_arguments: Vec::new(),
            dependencies: Vec::new(),
            account_name: None,
            account_password: None,
        };
        manager
            .create_service(&info, ServiceAccess::QUERY_STATUS)
            .unwrap();
        Self { name: name.into() }
    }

    fn set_disabled(&self) {
        let manager =
            ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT).unwrap();
        let service = manager
            .open_service(
                &self.name,
                ServiceAccess::QUERY_CONFIG | ServiceAccess::CHANGE_CONFIG,
            )
            .unwrap();
        let config = service.query_config().unwrap();
        service
            .change_config(&ServiceInfo {
                name: OsString::from(&self.name),
                display_name: OsString::from(&self.name),
                service_type: ServiceType::OWN_PROCESS,
                start_type: ServiceStartType::Disabled,
                error_control: ServiceErrorControl::Normal,
                executable_path: config.executable_path,
                launch_arguments: Vec::new(),
                dependencies: Vec::new(),
                account_name: None,
                account_password: None,
            })
            .unwrap();
    }
}

impl Drop for Installed {
    fn drop(&mut self) {
        let Ok(manager) =
            ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        else {
            return;
        };
        let access = ServiceAccess::STOP | ServiceAccess::QUERY_STATUS | ServiceAccess::DELETE;
        let Ok(service) = manager.open_service(&self.name, access) else {
            return;
        };
        let _ = service.stop();
        let t0 = Instant::now();
        while t0.elapsed() < Duration::from_secs(5)
            && service
                .query_status()
                .is_ok_and(|s| s.current_state != ServiceState::Stopped)
        {
            std::thread::sleep(Duration::from_millis(100));
        }
        let _ = service.delete();
    }
}

fn wait_for(host: &impl HostBackend, id: &ServiceId, state: ScmState) -> ServiceStatus {
    let t0 = Instant::now();
    loop {
        let status = host.status(id).unwrap();
        if status.state == state {
            return status;
        }
        assert!(
            t0.elapsed() < Duration::from_secs(10),
            "still {:?}, waiting for {state:?}",
            status.state
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[test]
#[ignore = "needs admin; CI runs it"]
fn install_query_start_stop() {
    // A space in the name, like `TSS Combat Server`.
    let name = format!("tss agent test {}", std::process::id());
    let installed = Installed::new(&name);
    let id = ServiceId::try_from(name.as_str()).unwrap();
    let host = WindowsHost::new();

    assert_eq!(
        host.status(&id).unwrap(),
        ServiceStatus {
            state: ScmState::Stopped,
            start_mode: StartMode::Manual,
            pid: None,
        }
    );
    assert_eq!(host.stop(&id), Err(HostError::NotActive));

    let (tx, events) = std::sync::mpsc::channel();
    let tx = std::sync::Mutex::new(tx);
    let sink: EventSink = std::sync::Arc::new(move |e| {
        let _ = tx.lock().unwrap().send(e);
    });
    let watch = host.watch(std::slice::from_ref(&id), &[], sink).unwrap();
    host.start(&id).unwrap();
    assert_eq!(
        events.recv_timeout(Duration::from_secs(10)).unwrap(),
        HostEvent::Service(id.clone())
    );
    drop(watch);
    let running = wait_for(&host, &id, ScmState::Running);
    assert!(running.pid.is_some());
    assert_eq!(host.start(&id), Err(HostError::NotStopped));
    assert!(host.services().unwrap().iter().any(|s| s.name == id));

    host.stop(&id).unwrap();
    // The test service stays stop-pending for 2 s; its process is still reported meanwhile.
    let stopping = wait_for(&host, &id, ScmState::StopPending);
    assert_eq!(stopping.pid, running.pid);
    let stopped = wait_for(&host, &id, ScmState::Stopped);
    assert_eq!(stopped.pid, None);

    installed.set_disabled();
    assert_eq!(host.start(&id), Err(HostError::Disabled));
}
