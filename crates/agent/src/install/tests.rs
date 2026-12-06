//! `install` end to end with the fake security, the fake service setup and temp dirs.
#![allow(clippy::unwrap_used, reason = "tests")]

use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use agent_host::service_sid::service_sid;
use agent_host::{SERVICE_NAME, ScmState};

use super::fake::{Call, FakeSetup};
use super::{Env, InstallError, Report, install};
use crate::audit::AUDIT_FILE;
use crate::discover::fake::{Change, FakeSecurity};
use crate::key::KEY_FILE;
use crate::logging::LOG_DIR;

const TRUSTED_INSTALLER: &str = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

/// `C:\Program Files` as Windows shows it: users and app packages read and execute.
fn program_files_dacl() -> String {
    format!(
        "D:PAI(A;;FA;;;{TRUSTED_INSTALLER})(A;CIIO;GA;;;{TRUSTED_INSTALLER})\
         (A;;0x1301bf;;;SY)(A;OICIIO;GA;;;SY)(A;;0x1301bf;;;BA)(A;OICIIO;GA;;;BA)\
         (A;;0x1200a9;;;BU)(A;OICIIO;GXGR;;;BU)(A;OICIIO;GA;;;CO)\
         (A;;0x1200a9;;;AC)(A;OICIIO;GXGR;;;AC)"
    )
}

/// A dir under Program Files, inheriting it.
const INHERITED_DACL: &str =
    "D:AI(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)(A;OICIID;0x1200a9;;;BU)(A;OICIIOID;GA;;;CO)";

fn sid() -> String {
    service_sid(SERVICE_NAME)
}

fn config_dacl() -> String {
    format!(
        "D:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;0x1200a9;;;{})",
        sid()
    )
}

const SERVICE_DACL: &str = "D:(A;;FA;;;BA)(A;;FA;;;SY)(A;;0x20085;;;IU)";

struct Host {
    _tmp: tempfile::TempDir,
    security: FakeSecurity,
    setup: FakeSetup,
    exe: PathBuf,
    program_files: PathBuf,
    program_dir: PathBuf,
    config_dir: PathBuf,
}

impl Host {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let build = tmp.path().join("build");
        std::fs::create_dir(&build).unwrap();
        let exe = build.join("tss-gameserver-agent.exe");
        std::fs::write(&exe, b"new build").unwrap();
        let program_files = tmp.path().join("Program Files");
        std::fs::create_dir(&program_files).unwrap();
        let security = FakeSecurity::default();
        security.set_path(&program_files, &program_files_dacl());
        Self {
            program_dir: program_files.join("tss-gameserver-agent"),
            config_dir: tmp.path().join("config"),
            _tmp: tmp,
            security,
            setup: FakeSetup::default(),
            exe,
            program_files,
        }
    }

    fn target(&self) -> PathBuf {
        self.program_dir.join("tss-gameserver-agent.exe")
    }

    fn new_file(&self) -> PathBuf {
        self.program_dir.join("tss-gameserver-agent.exe.new")
    }

    /// An existing install: the program dir with the old binary, the service in `state`.
    fn installed(&self, state: ScmState) {
        std::fs::create_dir(&self.program_dir).unwrap();
        self.security.set_path(&self.program_dir, INHERITED_DACL);
        std::fs::write(self.target(), b"old build").unwrap();
        self.setup.add(SERVICE_NAME, state, &self.target());
    }

    fn install_with(&self, exe: &Path, config_dir_arg: Option<&Path>) -> Report {
        install(&Env {
            security: &self.security,
            setup: &self.setup,
            exe,
            program_dir: &self.program_dir,
            config_dir: &self.config_dir,
            config_dir_arg,
        })
    }

    fn install(&self) -> Report {
        self.install_with(&self.exe, None)
    }
}

fn has(report: &Report, text: &str) -> bool {
    report.lines.iter().any(|l| l.contains(text))
}

fn step(report: &Report) -> Option<&'static str> {
    match &report.result {
        Err(InstallError::Step { step, .. }) => Some(step),
        _ => None,
    }
}

fn args(list: &[&str]) -> Vec<OsString> {
    list.iter().map(OsString::from).collect()
}

fn created_spec(setup: &FakeSetup) -> agent_host::ServiceSpec {
    match &setup.calls()[..] {
        [Call::Create(name, spec)] if name == SERVICE_NAME => spec.clone(),
        calls => panic!("{calls:?}"),
    }
}

#[test]
fn not_elevated_refuses_and_changes_nothing() {
    let mut h = Host::new();
    h.security.elevated = false;
    let report = h.install();
    assert!(matches!(report.result, Err(InstallError::NotElevated)));
    assert!(has(&report, "elevated"));
    assert_eq!(h.security.changes(), []);
    assert_eq!(h.setup.calls(), []);
    assert!(!h.config_dir.exists());
    assert!(!h.program_dir.exists());
}

#[test]
fn first_install_creates_everything() {
    let h = Host::new();
    let report = h.install();
    assert!(report.result.is_ok(), "{report:?}");

    // Config dir, logs and the audit file.
    assert_eq!(h.security.path(&h.config_dir).unwrap(), config_dacl());
    let logs = h.config_dir.join(LOG_DIR);
    assert!(logs.is_dir());
    assert_eq!(
        h.security.path(&logs).unwrap(),
        format!("{}(A;OICI;0x1301bf;;;{})", config_dacl(), sid())
    );
    let audit = h.config_dir.join(AUDIT_FILE);
    assert_eq!(std::fs::read(&audit).unwrap(), b"");
    let audit_dacl = h.security.path(&audit).unwrap();
    assert!(
        audit_dacl.contains(&format!("(A;;0x1301bf;;;{})", sid())),
        "{audit_dacl}"
    );

    // Key.
    let key = crate::key::AgentKey::load(&h.config_dir.join(KEY_FILE)).unwrap();
    assert!(has(&report, &key.public_line()));
    assert!(has(&report, "new key: paste it into tss-page"));

    // Binary, in Program Files.
    assert_eq!(std::fs::read(h.target()).unwrap(), b"new build");
    assert!(!h.new_file().exists());
    assert!(
        h.security
            .creates()
            .contains(&(h.program_dir.clone(), None)),
        "{:?}",
        h.security.creates()
    );

    // Service, not started.
    let spec = created_spec(&h.setup);
    assert_eq!(spec.binary, h.target());
    assert_eq!(spec.args, args(&["service"]));
    assert_eq!(spec.display_name, "TSS game-server agent");
    assert_ne!(spec.description, "");
    assert_eq!(h.setup.state(SERVICE_NAME), Some(ScmState::Stopped));
    assert!(
        h.security
            .changes()
            .contains(&Change::Service(SERVICE_NAME.into(), SERVICE_DACL.into()))
    );

    // Next steps.
    for text in [
        "agent.toml",
        "discover --dry-run",
        "discover`",
        "sc.exe start tss-gameserver-agent",
    ] {
        assert!(has(&report, text), "{text}: {:?}", report.lines);
    }
}

#[test]
fn handmade_config_dir_gets_protected_dacl() {
    let h = Host::new();
    std::fs::create_dir(&h.config_dir).unwrap();
    h.security.set_path(
        &h.config_dir,
        "D:AI(A;OICI;0x1301bf;;;BU)(A;OICIID;FA;;;BA)(A;OICIID;FA;;;SY)",
    );
    let report = h.install();
    assert!(report.result.is_ok(), "{report:?}");
    assert_eq!(h.security.path(&h.config_dir).unwrap(), config_dacl());
    assert!(
        h.security
            .changes()
            .contains(&Change::Path(h.config_dir.clone(), config_dacl()))
    );
}

#[test]
fn rerun_keeps_key() {
    let h = Host::new();
    let first = h.install();
    assert!(first.result.is_ok(), "{first:?}");
    let key_file = h.config_dir.join(KEY_FILE);
    let bytes = std::fs::read(&key_file).unwrap();

    let second = h.install();
    assert!(second.result.is_ok(), "{second:?}");
    assert_eq!(std::fs::read(&key_file).unwrap(), bytes);
    assert!(has(&second, "key unchanged"));
    assert!(!has(&second, "new key"));
    let line = crate::key::AgentKey::load(&key_file).unwrap().public_line();
    assert!(has(&second, &line));
    // The rerun converges: same DACLs, the service updated, not started.
    assert_eq!(h.security.path(&h.config_dir).unwrap(), config_dacl());
    assert!(matches!(h.setup.calls().last(), Some(Call::Update(..))));
    assert_eq!(h.setup.state(SERVICE_NAME), Some(ScmState::Stopped));
}

#[test]
fn update_stops_swaps_and_restarts() {
    let mut h = Host::new();
    h.setup.observe = Some(h.target());
    h.installed(ScmState::Running);
    let report = h.install();
    assert!(report.result.is_ok(), "{report:?}");
    let calls = h.setup.calls();
    assert!(
        matches!(&calls[..], [
            Call::Stop(n1, wait),
            Call::Update(n2, spec),
            Call::Start(n3),
        ] if *wait == Duration::from_secs(60)
            && [n1, n2, n3].iter().all(|n| *n == SERVICE_NAME)
            && spec.binary == h.target()),
        "{calls:?}"
    );
    // Stopped before the copy, updated and started after it.
    assert_eq!(
        h.setup.observed(),
        [
            Some(b"old build".to_vec()),
            Some(b"new build".to_vec()),
            Some(b"new build".to_vec()),
        ]
    );
    assert!(!h.new_file().exists());
    assert_eq!(h.setup.state(SERVICE_NAME), Some(ScmState::Running));
    assert!(!has(&report, "sc.exe start"));

    // Stopped beforehand: updated, not started.
    let h = Host::new();
    h.installed(ScmState::Stopped);
    let report = h.install();
    assert!(report.result.is_ok(), "{report:?}");
    assert!(
        matches!(&h.setup.calls()[..], [Call::Update(..)]),
        "{:?}",
        h.setup.calls()
    );
    assert_eq!(std::fs::read(h.target()).unwrap(), b"new build");
    assert_eq!(h.setup.state(SERVICE_NAME), Some(ScmState::Stopped));
}

#[test]
fn install_from_program_dir_skips_copy() {
    let h = Host::new();
    h.installed(ScmState::Stopped);
    std::fs::write(h.target(), b"same build").unwrap();
    let report = h.install_with(&h.target(), None);
    assert!(report.result.is_ok(), "{report:?}");
    assert!(has(&report, "not copied"), "{:?}", report.lines);
    assert!(!has(&report, "copied "), "{:?}", report.lines);
    assert!(!h.new_file().exists());
    assert_eq!(std::fs::read(h.target()).unwrap(), b"same build");
    assert!(matches!(&h.setup.calls()[..], [Call::Update(_, spec)] if spec.binary == h.target()));
}

#[test]
fn stop_timeout_aborts_before_copy() {
    let mut h = Host::new();
    h.setup.stop_error = Some(io::ErrorKind::TimedOut);
    h.installed(ScmState::Running);
    let report = h.install();
    assert_eq!(step(&report), Some("stop"), "{report:?}");
    assert_eq!(std::fs::read(h.target()).unwrap(), b"old build");
    assert!(!h.new_file().exists());
    assert!(
        matches!(&h.setup.calls()[..], [Call::Stop(..)]),
        "{:?}",
        h.setup.calls()
    );
    assert!(
        !h.security
            .changes()
            .iter()
            .any(|c| matches!(c, Change::Service(..)))
    );
}

#[test]
fn writable_program_dir_refuses() {
    // The program dir exists and users may write to it.
    let h = Host::new();
    h.installed(ScmState::Stopped);
    h.security.set_path(
        &h.program_dir,
        "D:AI(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)(A;OICIID;0x1301bf;;;BU)",
    );
    let report = h.install();
    assert_eq!(step(&report), Some("binary"), "{report:?}");
    assert!(
        report
            .result
            .as_ref()
            .unwrap_err()
            .to_string()
            .contains("BU")
    );
    assert_eq!(std::fs::read(h.target()).unwrap(), b"old build");
    assert_eq!(h.setup.calls(), []);

    // It doesn't exist, and users may write to Program Files: it isn't created.
    let h = Host::new();
    h.security.set_path(
        &h.program_files,
        "D:(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;AU)",
    );
    let report = h.install();
    assert_eq!(step(&report), Some("binary"), "{report:?}");
    assert!(!h.program_dir.exists());
    assert_eq!(h.setup.calls(), []);
}

#[test]
fn config_dir_arg_is_recorded() {
    let h = Host::new();
    let report = h.install_with(&h.exe, Some(&h.config_dir));
    assert!(report.result.is_ok(), "{report:?}");
    let spec = created_spec(&h.setup);
    let mut want = args(&["service", "--config-dir"]);
    want.push(h.config_dir.clone().into_os_string());
    assert_eq!(spec.args, want);
    // The next steps name the same config dir.
    assert!(has(&report, &h.config_dir.display().to_string()));
}
