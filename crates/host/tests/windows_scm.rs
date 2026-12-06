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
    EventSink, HostBackend, HostError, HostEvent, ProcessExit, RECOVERY, RECOVERY_RESET, ScmState,
    ServiceSetup, ServiceSpec, ServiceStatus, StartMode, WindowsHost, WindowsSetup,
};
use agent_protocol::ServiceId;
use windows_service::service::{
    ServiceAccess, ServiceAction, ServiceActionType, ServiceErrorControl,
    ServiceFailureResetPeriod, ServiceInfo, ServiceStartType, ServiceState, ServiceType,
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
            .open_service(&self.name, ServiceAccess::CHANGE_CONFIG)
            .unwrap();
        service
            .change_config(&ServiceInfo {
                name: OsString::from(&self.name),
                display_name: OsString::from(&self.name),
                service_type: ServiceType::OWN_PROCESS,
                start_type: ServiceStartType::Disabled,
                error_control: ServiceErrorControl::Normal,
                // The path as installed: the queried one comes back quoted, and would be
                // quoted again.
                executable_path: test_service_exe(),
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
        remove(&self.name);
    }
}

/// Stops and deletes `name` if it exists; ignores every error.
fn remove(name: &str) {
    let Ok(manager) = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
    else {
        return;
    };
    let access = ServiceAccess::STOP | ServiceAccess::QUERY_STATUS | ServiceAccess::DELETE;
    let Ok(service) = manager.open_service(name, access) else {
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

/// Removes the service on drop, also when the test fails.
struct Removed(&'static str);

impl Drop for Removed {
    fn drop(&mut self) {
        remove(self.0);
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

#[test]
#[ignore = "needs admin; CI runs it"]
fn stop_returns_after_the_process_exited() {
    let name = format!("tss agent stop test {}", std::process::id());
    let _installed = Installed::new(&name);
    let id = ServiceId::try_from(name.as_str()).unwrap();
    let host = WindowsHost::new();
    host.start(&id).unwrap();
    let pid = wait_for(&host, &id, ScmState::Running).pid.unwrap();

    WindowsSetup::new()
        .stop(&name, Duration::from_secs(60))
        .unwrap();
    // The old process is gone: it can't be opened any more, or it is already signalled.
    if let Some(process) = ProcessExit::open(pid).unwrap() {
        assert!(process.wait(Duration::ZERO).unwrap(), "{pid} still runs");
    }
    // Already stopped: returns at once.
    let t0 = Instant::now();
    WindowsSetup::new()
        .stop(&name, Duration::from_secs(60))
        .unwrap();
    assert!(t0.elapsed() < Duration::from_secs(5));
}

#[test]
#[ignore = "needs admin; CI runs it"]
fn service_listing_lists_a_readable_service() {
    let name = format!("tss agent listing test {}", std::process::id());
    let _installed = Installed::new(&name);
    let host = WindowsHost::new();
    let listing = host.service_listing().unwrap();
    assert!(
        listing.services.iter().any(|s| s.name.as_str() == name),
        "{:?}",
        listing.unreadable
    );
    assert!(!listing.unreadable.contains(&name));
    let services = host.services().unwrap();
    assert!(services.iter().any(|s| s.name.as_str() == name));
}

/// Polls `query` until `done` holds for its result; panics after `limit`.
fn wait_until(
    setup: WindowsSetup,
    name: &str,
    limit: Duration,
    done: impl Fn(&Option<agent_host::Installed>) -> bool,
) -> Option<agent_host::Installed> {
    let t0 = Instant::now();
    loop {
        let installed = setup.query(name).unwrap();
        if done(&installed) {
            return installed;
        }
        assert!(t0.elapsed() < limit, "still {installed:?} after {limit:?}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[test]
#[ignore = "needs admin; CI runs it"]
fn setup_create_update_query_delete() {
    const NAME: &str = "tss-setup-test";
    // A run that crashed before its guard dropped may have left it behind.
    remove(NAME);
    let _removed = Removed(NAME);
    let setup = WindowsSetup::new();
    // Deleting only marks it; `create` fails with 1072 until the entry is gone.
    wait_until(setup, NAME, Duration::from_secs(10), Option::is_none);
    let exe = test_service_exe();
    let spec = ServiceSpec {
        binary: exe.clone(),
        args: vec![OsString::from("--before")],
        display_name: "TSS setup test".into(),
        description: "agent-host's ServiceSetup test".into(),
    };
    assert_eq!(setup.query(NAME).unwrap(), None);

    setup.create(NAME, &spec).unwrap();
    // Its exit code before the first start is the SCM's "never started"; not checked here.
    let installed = setup.query(NAME).unwrap().unwrap();
    assert_eq!(installed.state, ScmState::Stopped);
    assert_eq!(installed.binary, exe);
    assert!(installed.exit_code.is_some());

    let manager =
        ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT).unwrap();
    let read = || {
        manager
            .open_service(NAME, ServiceAccess::QUERY_CONFIG)
            .unwrap()
    };
    let config = read().query_config().unwrap();
    let account = config.account_name.unwrap();
    assert!(
        account
            .to_string_lossy()
            .eq_ignore_ascii_case(&format!(r"NT SERVICE\{NAME}")),
        "{account:?}"
    );
    assert_eq!(config.start_type, ServiceStartType::AutoStart);
    assert!(config.service_type.contains(ServiceType::OWN_PROCESS));
    assert!(setup.delayed_auto_start(NAME).unwrap());
    let actions = read().get_failure_actions().unwrap();
    assert_eq!(
        actions.reset_period,
        ServiceFailureResetPeriod::After(RECOVERY_RESET)
    );
    assert_eq!(
        actions.actions,
        Some(
            RECOVERY
                .iter()
                .map(|&delay| ServiceAction {
                    action_type: ServiceActionType::Restart,
                    delay,
                })
                .collect()
        )
    );
    assert!(read().get_failure_actions_on_non_crash_failures().unwrap());

    setup
        .update(
            NAME,
            &ServiceSpec {
                args: vec![OsString::from("--after")],
                ..spec
            },
        )
        .unwrap();
    let line = read()
        .query_config()
        .unwrap()
        .executable_path
        .to_string_lossy()
        .into_owned();
    // The program, quoted or not, then the arguments.
    let args = match line.strip_prefix('"') {
        Some(rest) => rest.split_once('"').map_or("", |(_, args)| args),
        None => line.split_once(' ').map_or("", |(_, args)| args),
    };
    assert_eq!(agent_core::cmdline::split(args), ["--after"], "{line}");
    assert!(setup.delayed_auto_start(NAME).unwrap());

    setup.start(NAME).unwrap();
    wait_until(setup, NAME, Duration::from_secs(30), |s| {
        s.as_ref().is_some_and(|s| s.state == ScmState::Running)
    });
    setup.stop(NAME, Duration::from_secs(60)).unwrap();
    assert_eq!(setup.query(NAME).unwrap().unwrap().state, ScmState::Stopped);

    drop(manager);
    setup.delete(NAME).unwrap();
    // The entry goes once the last handle closes; give the service manager a moment.
    wait_until(setup, NAME, Duration::from_secs(10), Option::is_none);

    // `uninstall` can run again: a missing service counts as stopped and deleted.
    setup.stop(NAME, Duration::from_secs(1)).unwrap();
    setup.delete(NAME).unwrap();
}
