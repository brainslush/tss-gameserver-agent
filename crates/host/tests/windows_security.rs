//! DACLs, private directories and elevation against the real Windows APIs. The service test
//! needs admin, so it's ignored by default; the Windows CI job (elevated) runs it:
//! `cargo build -p agent-test-service` then
//! `cargo nextest run -p agent-host --test windows_security --run-ignored all`.
#![cfg(windows)]
#![allow(clippy::unwrap_used, reason = "tests")]

use std::ffi::OsString;
use std::path::PathBuf;

use agent_host::sddl::{AgentAce, edit_dacl, readers_outside};
use agent_host::{Security, WindowsSecurity};
use agent_protocol::ServiceId;
use windows_service::service::{
    ServiceAccess, ServiceErrorControl, ServiceInfo, ServiceStartType, ServiceType,
};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

/// A service SID like the agent's: Windows has no alias for it, so SDDL shows it verbatim
/// (a well-known SID such as Local Service would come back as `LS`).
fn sid() -> String {
    agent_host::service_sid::service_sid("tss-agent-security-test")
}

#[test]
fn temp_dir_gets_exactly_its_descriptor() {
    let parent = tempfile::tempdir().unwrap();
    let p = parent.path().join("private");
    WindowsSecurity
        .create_dir(&p, Some("O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"))
        .unwrap();
    let d = WindowsSecurity.path_dacl(&p).unwrap().unwrap();
    assert!(d.starts_with("D:P"), "{d}");
    // Owner and DACL: owned by Administrators (CI runs elevated), readable by nobody else.
    let full = WindowsSecurity.path_security(&p).unwrap().unwrap();
    assert!(full.starts_with("O:BA"), "{full}");
    assert!(readers_outside(&full, &["SY", "BA"]).is_empty(), "{full}");
    assert_eq!(
        WindowsSecurity
            .path_security(&parent.path().join("missing"))
            .unwrap(),
        None
    );
}

#[test]
fn folder_grant_is_inherited_by_new_files() {
    let parent = tempfile::tempdir().unwrap();
    let p = parent.path().join("profiles");
    WindowsSecurity.create_dir(&p, None).unwrap();
    let d = WindowsSecurity.path_dacl(&p).unwrap().unwrap();
    let edit = edit_dacl(&d, &sid(), Some(AgentAce::Folder)).unwrap();
    WindowsSecurity
        .set_path_dacl(&p, &edit.dacl.unwrap())
        .unwrap();
    // Read back: Windows may render the ACE differently, but it is still ours.
    let again = WindowsSecurity.path_dacl(&p).unwrap().unwrap();
    assert_eq!(
        edit_dacl(&again, &sid(), Some(AgentAce::Folder))
            .unwrap()
            .dacl,
        None,
        "{again}"
    );
    let file = p.join("x.rpt");
    std::fs::write(&file, "x").unwrap();
    let f = WindowsSecurity.path_dacl(&file).unwrap().unwrap();
    assert!(
        f.split(')')
            .any(|ace| ace.contains("ID;") && ace.ends_with(&sid())),
        "{f}"
    );
}

/// The ACEs of an SDDL DACL that were inherited (`ID` flag).
fn inherited(dacl: &str) -> Vec<String> {
    dacl.split('(')
        .skip(1)
        .filter_map(|ace| ace.strip_suffix(')'))
        .filter(|ace| {
            ace.split(';')
                .nth(1)
                .is_some_and(|flags| flags.contains("ID"))
        })
        .map(str::to_owned)
        .collect()
}

#[test]
fn created_dir_keeps_inherited_aces_after_a_grant() {
    let parent = tempfile::tempdir().unwrap();
    let p = parent.path().join("profiles");
    WindowsSecurity.create_dir(&p, None).unwrap();
    let before = WindowsSecurity.path_dacl(&p).unwrap().unwrap();
    let from_parent = inherited(&before);
    assert!(!from_parent.is_empty(), "{before}");
    let edit = edit_dacl(&before, &sid(), Some(AgentAce::Folder)).unwrap();
    WindowsSecurity
        .set_path_dacl(&p, &edit.dacl.unwrap())
        .unwrap();
    let after = WindowsSecurity.path_dacl(&p).unwrap().unwrap();
    assert!(!after.starts_with("D:P"), "{after}");
    assert_eq!(inherited(&after), from_parent, "{before} -> {after}");
    assert!(after.contains(&sid()), "{after}");
}

#[test]
fn missing_path_is_none() {
    let parent = tempfile::tempdir().unwrap();
    assert_eq!(
        WindowsSecurity
            .path_dacl(&parent.path().join("nope"))
            .unwrap(),
        None
    );
}

#[test]
fn elevation_is_readable() {
    WindowsSecurity.is_elevated().unwrap();
}

fn test_service_exe() -> PathBuf {
    let exe = std::env::current_exe().unwrap();
    exe.ancestors()
        .skip(1)
        .map(|dir| dir.join("tss-test-service.exe"))
        .find(|path| path.exists())
        .unwrap_or_else(|| panic!("build agent-test-service first"))
}

/// The installed test service, deleted on drop.
struct Installed(String);

impl Installed {
    fn new(name: &str) -> Self {
        let manager = ServiceManager::local_computer(
            None::<&str>,
            ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
        )
        .unwrap();
        manager
            .create_service(
                &ServiceInfo {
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
                },
                ServiceAccess::QUERY_STATUS,
            )
            .unwrap();
        Self(name.into())
    }
}

impl Drop for Installed {
    fn drop(&mut self) {
        if let Ok(manager) =
            ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
            && let Ok(service) = manager.open_service(&self.0, ServiceAccess::DELETE)
        {
            let _ = service.delete();
        }
    }
}

#[test]
#[ignore = "needs admin; CI runs it"]
fn service_grant_round_trips() {
    let name = format!("tss agent sec test {}", std::process::id());
    let _installed = Installed::new(&name);
    let id = ServiceId::try_from(name.as_str()).unwrap();
    let before = WindowsSecurity.service_dacl(&id).unwrap();
    let edit = edit_dacl(&before, &sid(), Some(AgentAce::Service)).unwrap();
    WindowsSecurity
        .set_service_dacl(&id, &edit.dacl.unwrap())
        .unwrap();
    let granted = WindowsSecurity.service_dacl(&id).unwrap();
    let ours: Vec<_> = granted.split(')').filter(|a| a.ends_with(&sid())).collect();
    assert_eq!(ours.len(), 1, "{granted}");
    assert_eq!(
        edit_dacl(&granted, &sid(), Some(AgentAce::Service))
            .unwrap()
            .dacl,
        None,
        "{granted}"
    );
    let revoke = edit_dacl(&granted, &sid(), None).unwrap().dacl.unwrap();
    WindowsSecurity.set_service_dacl(&id, &revoke).unwrap();
    let after = WindowsSecurity.service_dacl(&id).unwrap();
    assert!(!after.contains(&sid()), "{after}");
}

#[test]
#[ignore = "needs admin; CI runs it"]
fn discover_rerun_leaves_service_dacl_identical() {
    let name = format!("tss agent rerun test {}", std::process::id());
    let _installed = Installed::new(&name);
    let id = ServiceId::try_from(name.as_str()).unwrap();
    let before = WindowsSecurity.service_dacl(&id).unwrap();
    let grant = edit_dacl(&before, &sid(), Some(AgentAce::Service))
        .unwrap()
        .dacl
        .unwrap();
    WindowsSecurity.set_service_dacl(&id, &grant).unwrap();
    let first = WindowsSecurity.service_dacl(&id).unwrap();
    // A rerun plans no change, and applying the same grant again changes nothing either.
    assert_eq!(
        edit_dacl(&first, &sid(), Some(AgentAce::Service))
            .unwrap()
            .dacl,
        None,
        "{first}"
    );
    WindowsSecurity.set_service_dacl(&id, &grant).unwrap();
    let second = WindowsSecurity.service_dacl(&id).unwrap();
    assert_eq!(second, first);
}
