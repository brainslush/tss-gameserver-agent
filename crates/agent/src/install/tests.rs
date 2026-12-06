//! `install` and `uninstall` end to end with the fake security, the fake service setup, the
//! mock host and temp dirs.
#![allow(clippy::unwrap_used, reason = "tests")]

use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use agent_core::config::DISCOVERED_FILE;
use agent_host::mock::MockHost;
use agent_host::service_sid::service_sid;
use agent_host::{ManualClock, ProcessWait, SERVICE_NAME, ScmState};

use super::fake::{Call, FakeSetup};
use super::{Env, InstallError, Report, install, uninstall};
use crate::audit::AUDIT_FILE;
use crate::discover::fake::{
    BASE, Change, DEFAULT_DIR, FakeFireDaemon, FakeSecurity, files, fixture, reader,
};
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
    mock: MockHost,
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
        let config_dir = tmp.path().join("config");
        Self {
            program_dir: program_files.join("tss-gameserver-agent"),
            config_dir,
            _tmp: tmp,
            security,
            setup: FakeSetup::default(),
            exe,
            program_files,
            mock: MockHost::new(Arc::new(ManualClock::new())).unwrap(),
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

    fn uninstall_with(&self, exe: &Path, purge: bool, dry_run: bool) -> Report {
        uninstall(
            &Env {
                security: &self.security,
                setup: &self.setup,
                exe,
                program_dir: &self.program_dir,
                config_dir: &self.config_dir,
                config_dir_arg: None,
            },
            &self.mock,
            purge,
            dry_run,
        )
    }

    fn uninstall(&self, purge: bool, dry_run: bool) -> Report {
        self.uninstall_with(&self.exe, purge, dry_run)
    }

    /// Installs, then runs `discover` for the fixtures' services, so their DACLs and
    /// folders carry the agent's grants and `discovered.toml` lists them.
    fn installed_and_discovered(&self) {
        let report = self.install();
        assert!(report.result.is_ok(), "{report:?}");
        for d in ["CombatProfile", "hc1", "hc2"] {
            self.security.set_path(&profiles(d), DEFAULT_DIR);
        }
        std::fs::write(
            self.config_dir.join("agent.toml"),
            fixture("config/agent.toml"),
        )
        .unwrap();
        let files = files();
        let read = reader(&files);
        let report = crate::discover::run(
            &crate::discover::Env {
                host: &self.mock,
                security: &self.security,
                firedaemon: &FakeFireDaemon::fixtures(),
                read: &read,
                config_dir: &self.config_dir,
                now: SystemTime::UNIX_EPOCH + Duration::from_secs(1_796_000_000),
            },
            false,
        );
        assert!(report.result.is_ok(), "{report:?}");
        assert!(self.config_dir.join(DISCOVERED_FILE).is_file());
    }
}

fn profiles(name: &str) -> PathBuf {
    PathBuf::from(format!(r"{BASE}\Servers\{name}"))
}

/// The services `discover` grants on the fixtures.
const GRANTED: [&str; 3] = ["TSS Combat Server", "TSS-HC1", "TSS-HC2"];
const FOLDERS: [&str; 3] = ["CombatProfile", "hc1", "hc2"];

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
            .contains(&(h.program_dir.clone(), Some("O:BA".to_owned()))),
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

/// The old process couldn't be opened: install still swaps and restarts, and says it waited
/// for Stopped only.
#[test]
fn update_goes_on_when_the_process_wait_was_skipped() {
    let mut h = Host::new();
    h.setup.process_wait = Some(ProcessWait::Skipped("access denied (os error 5)".into()));
    h.installed(ScmState::Running);
    let report = h.install();
    assert!(report.result.is_ok(), "{report:?}");
    assert!(
        has(
            &report,
            "can't watch the old process (access denied (os error 5)); waited for Stopped only"
        ),
        "{:?}",
        report.lines
    );
    assert!(
        matches!(
            &h.setup.calls()[..],
            [Call::Stop(..), Call::Update(..), Call::Start(..)]
        ),
        "{:?}",
        h.setup.calls()
    );
    assert_eq!(std::fs::read(h.target()).unwrap(), b"new build");
}

#[test]
fn stop_timeout_message_says_the_service_may_be_stopped() {
    let mut h = Host::new();
    h.setup.stop_error = Some(io::ErrorKind::TimedOut);
    h.installed(ScmState::Running);
    let report = h.install();
    let message = message(&report);
    assert!(
        message.contains("didn't finish stopping within 60 s")
            && message.contains("the service may be stopped while its process still exits")
            && message.contains("nothing else was changed")
            && message.contains("Rerun install once it has exited"),
        "{message}"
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

// ---- uninstall ----

/// Every DACL `discover` grants on: the services', then the folders'.
fn granted_dacls(security: &FakeSecurity) -> Vec<String> {
    GRANTED
        .iter()
        .map(|s| security.service(s).unwrap())
        .chain(FOLDERS.iter().map(|d| security.path(&profiles(d)).unwrap()))
        .collect()
}

/// A DACL's flags part and its ACEs, each as written.
fn split_aces(dacl: &str) -> (String, Vec<String>) {
    let body = dacl.strip_prefix("D:").unwrap();
    let at = body.find('(').unwrap_or(body.len());
    let (flags, list) = body.split_at(at);
    let aces = list
        .split_inclusive(')')
        .map(str::to_owned)
        .collect::<Vec<_>>();
    assert_eq!(aces.concat(), list);
    (flags.to_owned(), aces)
}

/// An explicit plain allow ACE for the agent's account: what `discover` grants.
fn is_agent_grant(ace: &str) -> bool {
    let fields: Vec<&str> = ace.trim_matches(['(', ')']).split(';').collect();
    fields[0] == "A" && fields[5].eq_ignore_ascii_case(&sid()) && !fields[1].contains("ID")
}

fn has_agent_grant(dacl: &str) -> bool {
    split_aces(dacl).1.iter().any(|a| is_agent_grant(a))
}

#[test]
fn uninstall_not_elevated_refuses_and_changes_nothing() {
    let mut h = Host::new();
    h.installed_and_discovered();
    let changes = h.security.changes();
    let calls = h.setup.calls();
    h.security.elevated = false;
    let report = h.uninstall(true, false);
    assert!(matches!(report.result, Err(InstallError::NotElevated)));
    assert!(has(&report, "elevated"));
    assert_eq!(h.security.changes(), changes);
    assert_eq!(h.setup.calls(), calls);
    assert!(h.program_dir.exists());
    assert!(h.config_dir.exists());
}

#[test]
fn uninstall_keeps_config_and_grants() {
    let h = Host::new();
    h.installed_and_discovered();
    let key = std::fs::read(h.config_dir.join(KEY_FILE)).unwrap();
    let discovered = std::fs::read(h.config_dir.join(DISCOVERED_FILE)).unwrap();
    let changes = h.security.changes();
    let dacls = granted_dacls(&h.security);
    let before = h.setup.calls().len();

    let report = h.uninstall(false, false);
    assert!(report.result.is_ok(), "{report:?}");

    let calls = h.setup.calls();
    assert!(
        matches!(&calls[before..], [Call::Stop(n1, wait), Call::Delete(n2)]
            if *wait == Duration::from_secs(60) && n1 == SERVICE_NAME && n2 == SERVICE_NAME),
        "{calls:?}"
    );
    assert_eq!(h.setup.state(SERVICE_NAME), None);
    assert!(!h.program_dir.exists());
    assert!(h.program_files.is_dir());
    // The config dir, the key and the grants are as they were.
    assert_eq!(std::fs::read(h.config_dir.join(KEY_FILE)).unwrap(), key);
    assert_eq!(
        std::fs::read(h.config_dir.join(DISCOVERED_FILE)).unwrap(),
        discovered
    );
    assert_eq!(h.security.changes(), changes);
    assert_eq!(granted_dacls(&h.security), dacls);
    assert!(
        granted_dacls(&h.security)
            .iter()
            .all(|d| has_agent_grant(d))
    );
    for text in [
        "kept",
        "key",
        "--purge",
        &h.config_dir.display().to_string(),
    ] {
        assert!(has(&report, text), "{text}: {:?}", report.lines);
    }
}

#[test]
fn uninstall_twice_is_fine() {
    let h = Host::new();
    h.installed_and_discovered();
    let first = h.uninstall(false, false);
    assert!(first.result.is_ok(), "{first:?}");
    let second = h.uninstall(false, false);
    assert!(second.result.is_ok(), "{second:?}");
    assert!(has(&second, "not installed"), "{:?}", second.lines);
    assert!(!h.program_dir.exists());
    assert!(h.config_dir.exists());

    // And with --purge, twice.
    let first = h.uninstall(true, false);
    assert!(first.result.is_ok(), "{first:?}");
    assert!(!h.config_dir.exists());
    let second = h.uninstall(true, false);
    assert!(second.result.is_ok(), "{second:?}");
    assert!(!h.config_dir.exists());
}

#[test]
fn purge_revokes_then_deletes_config() {
    let h = Host::new();
    // Other ACEs the revocation must leave byte for byte: a deny for everyone, another
    // service's account, a user, the agent's own deny (not a grant), inherited ones.
    h.security.set_service(
        "TSS-HC1",
        "D:(D;;WP;;;WD)(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)\
         (A;;0x14;;;S-1-5-80-1-2-3-4-5)(A;;CCLCSWLOCRRC;;;IU)",
    );
    h.installed_and_discovered();
    h.security.set_path(
        &profiles("hc1"),
        &format!(
            "D:PAI(D;OICI;WD;;;{})(A;OICI;0x120089;;;{})(A;OICI;FA;;;SY)\
             (A;OICI;0x1301bf;;;S-1-5-21-1-2-3-1001)(A;OICIID;FA;;;BA)",
            sid(),
            sid()
        ),
    );
    let before = granted_dacls(&h.security);
    assert!(before.iter().all(|d| has_agent_grant(d)), "{before:#?}");
    let changes = h.security.changes().len();

    let report = h.uninstall(true, false);
    assert!(report.result.is_ok(), "{report:?}");

    // One change per DACL, the services first, and only the agent's grants are gone.
    let made = &h.security.changes()[changes..];
    assert_eq!(made.len(), GRANTED.len() + FOLDERS.len(), "{made:#?}");
    assert!(
        made[..GRANTED.len()]
            .iter()
            .all(|c| matches!(c, Change::Service(..)))
    );
    assert!(
        made[GRANTED.len()..]
            .iter()
            .all(|c| matches!(c, Change::Path(..)))
    );
    let after = granted_dacls(&h.security);
    for (old, new) in before.iter().zip(&after) {
        let (old_flags, old_aces) = split_aces(old);
        let (new_flags, new_aces) = split_aces(new);
        assert_eq!(new_flags, old_flags, "{old} → {new}");
        let expected: Vec<String> = old_aces
            .into_iter()
            .filter(|a| !is_agent_grant(a))
            .collect();
        assert_eq!(new_aces, expected, "{old} → {new}");
        assert!(!has_agent_grant(new), "{new}");
    }
    // The agent's deny stays: it isn't a grant.
    assert!(after[GRANTED.len() + 1].contains(&format!("(D;OICI;WD;;;{})", sid())));
    // Nothing else was touched: the agent's own service is gone, others never granted.
    assert!(h.security.service("ASG-HC1").is_none());

    assert!(!h.config_dir.exists());
    assert!(!h.program_dir.exists());
    assert_eq!(h.setup.state(SERVICE_NAME), None);
    for s in GRANTED {
        assert!(
            has(&report, &format!("revoke {s}")),
            "{s}: {:?}",
            report.lines
        );
    }
    assert!(has(
        &report,
        &format!("revoke {}", profiles("hc1").display())
    ));
    assert!(has(&report, &format!("deleted {}", h.config_dir.display())));
}

#[test]
fn purge_without_baseline_revokes_services() {
    let h = Host::new();
    h.installed_and_discovered();
    std::fs::remove_file(h.config_dir.join(DISCOVERED_FILE)).unwrap();
    let report = h.uninstall(true, false);
    assert!(report.result.is_ok(), "{report:?}");
    let notice = report
        .lines
        .iter()
        .find(|l| l.contains("discovered.toml missing"))
        .unwrap_or_else(|| panic!("{:?}", report.lines));
    for text in [
        "folder permissions not checked",
        r#"icacls <dir> /findsid "NT SERVICE\tss-gameserver-agent" /t"#,
    ] {
        assert!(notice.contains(text), "{text}: {notice}");
    }
    for s in GRANTED {
        assert!(!has_agent_grant(&h.security.service(s).unwrap()), "{s}");
    }
    // The folders weren't found, so they keep their grants.
    for d in FOLDERS {
        assert!(
            has_agent_grant(&h.security.path(&profiles(d)).unwrap()),
            "{d}"
        );
    }
    assert!(!h.config_dir.exists());
}

#[test]
fn purge_with_unreadable_baseline_keeps_config_dir() {
    // Present but not TOML, and present but not readable (a dir).
    for corrupt in [true, false] {
        let h = Host::new();
        h.installed_and_discovered();
        let file = h.config_dir.join(DISCOVERED_FILE);
        if corrupt {
            std::fs::write(&file, "not = [toml").unwrap();
        } else {
            std::fs::remove_file(&file).unwrap();
            std::fs::create_dir(&file).unwrap();
        }
        let report = h.uninstall(true, false);
        assert_eq!(step(&report), Some("revoke"), "{corrupt}: {report:?}");
        // The service grants are still taken back.
        for s in GRANTED {
            assert!(!has_agent_grant(&h.security.service(s).unwrap()), "{s}");
        }
        // The config dir and the file stay: it is the only record of the folder grants.
        assert!(h.config_dir.is_dir());
        assert!(h.config_dir.join(KEY_FILE).is_file());
        if corrupt {
            assert_eq!(std::fs::read(&file).unwrap(), b"not = [toml");
        } else {
            assert!(file.is_dir());
        }
        let line = format!(
            "not applied: delete {} (kept: discovered.toml couldn't be read)",
            h.config_dir.display()
        );
        assert!(report.lines.contains(&line), "{line}: {:?}", report.lines);
        let deleted = format!("deleted {}", h.config_dir.display());
        assert!(!has(&report, &deleted), "{:?}", report.lines);
        // The file's contents are never quoted.
        assert!(!has(&report, "[toml"), "{:?}", report.lines);
    }
}

#[test]
fn purge_failure_keeps_config_dir() {
    let mut h = Host::new();
    h.installed_and_discovered();
    // The services are revoked first; the first folder's change fails.
    h.security.fail_after = Some(h.security.changes().len() + GRANTED.len());
    let report = h.uninstall(true, false);
    assert_eq!(step(&report), Some("revoke"), "{report:?}");
    assert!(h.config_dir.is_dir());
    assert!(h.config_dir.join(DISCOVERED_FILE).is_file());
    assert!(h.config_dir.join(KEY_FILE).is_file());
    let failed: Vec<_> = report
        .lines
        .iter()
        .filter(|l| l.starts_with("failed: "))
        .collect();
    assert_eq!(failed.len(), 1, "{:?}", report.lines);
    assert!(failed[0].contains(&profiles("CombatProfile").display().to_string()));
    let not_applied: Vec<_> = report
        .lines
        .iter()
        .filter(|l| l.starts_with("not applied: "))
        .collect();
    for d in ["hc1", "hc2"] {
        let line = format!("not applied: revoke {}", profiles(d).display());
        assert!(
            not_applied.iter().any(|l| **l == line),
            "{line}: {:?}",
            report.lines
        );
    }
    assert!(
        not_applied
            .iter()
            .any(|l| l.contains(&h.config_dir.display().to_string())),
        "{:?}",
        report.lines
    );
    // A rerun, once it works, finishes the job.
    h.security.fail_after = None;
    let report = h.uninstall(true, false);
    assert!(report.result.is_ok(), "{report:?}");
    assert!(!h.config_dir.exists());
    for d in FOLDERS {
        assert!(
            !has_agent_grant(&h.security.path(&profiles(d)).unwrap()),
            "{d}"
        );
    }
}

#[test]
fn purge_dry_run_changes_nothing() {
    let h = Host::new();
    h.installed_and_discovered();
    let changes = h.security.changes();
    let calls = h.setup.calls();
    let dacls = granted_dacls(&h.security);
    let report = h.uninstall(true, true);
    assert!(report.result.is_ok(), "{report:?}");
    assert_eq!(h.security.changes(), changes);
    assert_eq!(h.setup.calls(), calls);
    assert_eq!(granted_dacls(&h.security), dacls);
    assert_eq!(h.setup.state(SERVICE_NAME), Some(ScmState::Stopped));
    assert!(h.program_dir.join("tss-gameserver-agent.exe").is_file());
    assert!(h.config_dir.join(DISCOVERED_FILE).is_file());
    assert_ne!(report.lines, [] as [String; 0]);
    assert!(
        report.lines.iter().all(|l| l.starts_with("would ")),
        "{:#?}",
        report.lines
    );
    for s in GRANTED {
        assert!(has(&report, &format!("would revoke {s}")), "{s}");
    }
    assert!(has(
        &report,
        &format!("would delete {}", h.config_dir.display())
    ));
}

#[test]
fn uninstall_from_program_dir_renames_running_binary() {
    let h = Host::new();
    let report = h.install();
    assert!(report.result.is_ok(), "{report:?}");
    std::fs::write(h.program_dir.join("notes.txt"), b"x").unwrap();
    std::fs::create_dir(h.program_dir.join("sub")).unwrap();
    std::fs::write(h.program_dir.join("sub").join("f"), b"x").unwrap();

    let report = h.uninstall_with(&h.target(), false, false);
    assert!(report.result.is_ok(), "{report:?}");
    let left: Vec<_> = std::fs::read_dir(&h.program_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(left, [OsString::from("tss-gameserver-agent.exe.old")]);
    assert_eq!(
        std::fs::read(h.program_dir.join("tss-gameserver-agent.exe.old")).unwrap(),
        b"new build"
    );
    let line = format!(
        "delete {} by hand after this prompt closes",
        h.program_dir.display()
    );
    assert!(report.lines.contains(&line), "{:?}", report.lines);

    // Run again from the renamed binary: it stays, the same advice is printed.
    let old = h.program_dir.join("tss-gameserver-agent.exe.old");
    let report = h.uninstall_with(&old, false, false);
    assert!(report.result.is_ok(), "{report:?}");
    assert!(old.is_file());
    assert!(report.lines.contains(&line), "{:?}", report.lines);
}

#[test]
fn uninstall_from_program_dir_replaces_stale_old_binary() {
    let h = Host::new();
    let report = h.install();
    assert!(report.result.is_ok(), "{report:?}");
    // Left by an earlier uninstall that ran from here.
    let old = h.program_dir.join("tss-gameserver-agent.exe.old");
    std::fs::write(&old, b"stale build").unwrap();

    let report = h.uninstall_with(&h.target(), false, false);
    assert!(report.result.is_ok(), "{report:?}");
    let left: Vec<_> = std::fs::read_dir(&h.program_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(left, [OsString::from("tss-gameserver-agent.exe.old")]);
    assert_eq!(std::fs::read(&old).unwrap(), b"new build");
    let line = format!(
        "delete {} by hand after this prompt closes",
        h.program_dir.display()
    );
    assert!(report.lines.contains(&line), "{:?}", report.lines);
}

#[test]
fn purge_dry_run_prints_only_changes_with_would() {
    let h = Host::new();
    // The agent's own deny ACE is kept, and said so, without `would`.
    h.security.set_service(
        "TSS-HC1",
        &format!(
            "D:(D;;WP;;;{})(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)",
            sid()
        ),
    );
    h.installed_and_discovered();
    let report = h.uninstall(true, true);
    assert!(report.result.is_ok(), "{report:?}");
    assert!(!has(&report, "would kept"), "{:?}", report.lines);
    assert!(
        report
            .lines
            .iter()
            .any(|l| l.starts_with("kept on TSS-HC1: ")),
        "{:?}",
        report.lines
    );

    // Nothing installed and no config dir: no `would delete` for it.
    let h = Host::new();
    let report = h.uninstall(true, true);
    assert!(report.result.is_ok(), "{report:?}");
    assert!(
        !has(&report, &format!("would delete {}", h.config_dir.display())),
        "{:?}",
        report.lines
    );
    assert!(
        !report.lines.iter().any(|l| l.starts_with("would skip")),
        "{:?}",
        report.lines
    );
}

#[test]
fn uninstall_goes_on_when_the_process_wait_was_skipped() {
    let mut h = Host::new();
    h.installed(ScmState::Running);
    h.setup.process_wait = Some(ProcessWait::Skipped("access denied (os error 5)".into()));
    let report = h.uninstall(false, false);
    assert!(report.result.is_ok(), "{report:?}");
    assert!(
        has(
            &report,
            "can't watch the old process (access denied (os error 5)); waited for Stopped only"
        ),
        "{:?}",
        report.lines
    );
    assert_eq!(h.setup.state(SERVICE_NAME), None);
}

#[test]
fn uninstall_stop_timeout_deletes_nothing() {
    let mut h = Host::new();
    h.setup.stop_error = Some(io::ErrorKind::TimedOut);
    h.installed(ScmState::Running);
    let report = h.uninstall(true, false);
    assert_eq!(step(&report), Some("stop"), "{report:?}");
    assert_eq!(h.setup.state(SERVICE_NAME), Some(ScmState::Running));
    assert!(h.target().is_file());
    assert_eq!(h.security.changes(), []);
    let message = message(&report);
    assert!(
        message.contains("didn't finish stopping within 60 s")
            && message.contains("the service may be stopped while its process still exits")
            && message.contains("nothing else was changed")
            && message.contains("Rerun uninstall once it has exited"),
        "{message}"
    );
}

fn message(report: &Report) -> String {
    report.result.as_ref().unwrap_err().to_string()
}

const USER: &str = "S-1-5-21-1-2-3-1001";

#[test]
fn inherit_only_writer_on_files_refuses() {
    // Users may write every file created in the program dir, though not the dir itself.
    let h = Host::new();
    h.installed(ScmState::Stopped);
    h.security.set_path(
        &h.program_dir,
        "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OIIO;FA;;;BU)",
    );
    let report = h.install();
    assert_eq!(step(&report), Some("binary"), "{report:?}");
    assert!(message(&report).contains("BU"), "{}", message(&report));
    assert_eq!(std::fs::read(h.target()).unwrap(), b"old build");
    assert!(!h.new_file().exists());
    assert_eq!(h.setup.calls(), []);
}

#[test]
fn inherit_only_writer_on_program_files_refuses() {
    // Program Files grants users write on whatever is created in it.
    let h = Host::new();
    h.security.set_path(
        &h.program_files,
        "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;OICIIO;GA;;;BU)",
    );
    let report = h.install();
    assert_eq!(step(&report), Some("binary"), "{report:?}");
    let message = message(&report);
    assert!(message.contains("BU"), "{message}");
    // The dir was created, and is left; the message says so.
    assert!(h.program_dir.is_dir());
    assert!(message.contains("left in place"), "{message}");
    assert!(!h.target().exists());
    assert!(!h.new_file().exists());
    assert_eq!(h.setup.calls(), []);
}

#[test]
fn non_admin_owned_program_dir_refuses() {
    let h = Host::new();
    h.installed(ScmState::Stopped);
    h.security.set_owner(&h.program_dir, USER);
    let report = h.install();
    assert_eq!(step(&report), Some("binary"), "{report:?}");
    assert!(message(&report).contains(USER), "{}", message(&report));
    assert_eq!(std::fs::read(h.target()).unwrap(), b"old build");
    assert!(!h.new_file().exists());
    assert_eq!(h.setup.calls(), []);
}

#[test]
fn non_admin_owned_config_dir_refuses_before_any_change() {
    for owner in ["BU", USER] {
        let h = Host::new();
        std::fs::create_dir(&h.config_dir).unwrap();
        h.security.set_path(&h.config_dir, &config_dacl());
        h.security.set_owner(&h.config_dir, owner);
        let report = h.install();
        assert_eq!(step(&report), Some("config dir"), "{owner}: {report:?}");
        let message = message(&report);
        assert!(
            message.contains(&h.config_dir.display().to_string())
                && message.contains(&refusal(&h.config_dir, owner)),
            "{message}"
        );
        assert_eq!(h.security.changes(), [], "{owner}");
        assert!(!h.config_dir.join(KEY_FILE).exists());
    }

    // The same for logs\ and the audit file.
    for name in [LOG_DIR, AUDIT_FILE] {
        let h = Host::new();
        std::fs::create_dir(&h.config_dir).unwrap();
        h.security.set_path(&h.config_dir, &config_dacl());
        let path = h.config_dir.join(name);
        h.security.set_path(&path, &config_dacl());
        h.security.set_owner(&path, USER);
        let report = h.install();
        assert_eq!(step(&report), Some("config dir"), "{name}: {report:?}");
        assert!(message(&report).contains(&path.display().to_string()));
        assert_eq!(h.security.changes(), [], "{name}");
    }
}

#[test]
fn failure_after_stop_says_the_service_is_stopped() {
    let h = Host::new();
    h.installed(ScmState::Running);
    h.security.set_path(
        &h.program_dir,
        "D:AI(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)(A;OICIID;0x1301bf;;;BU)",
    );
    let report = h.install();
    assert_eq!(step(&report), Some("binary"), "{report:?}");
    let message = message(&report);
    assert!(
        message.contains("stopped") && message.contains("not running"),
        "{message}"
    );
    assert!(
        !message.contains("nothing after it was changed"),
        "{message}"
    );
    assert_eq!(h.setup.state(SERVICE_NAME), Some(ScmState::Stopped));
}

#[test]
fn admin_with_user_default_owner_installs_owned_by_administrators() {
    // Elevated with UAC off (the built-in Administrator): new objects default to the
    // user's SID as owner, and an inherited creator-owner ACE would map to it.
    let mut h = Host::new();
    h.security.creator = Some(USER.to_owned());
    h.security.set_owner(&h.program_files, TRUSTED_INSTALLER);
    let first = h.install();
    assert!(first.result.is_ok(), "{first:?}");

    let owner = |p: &Path| {
        let sd = agent_host::Security::path_security(&h.security, p)
            .unwrap()
            .unwrap();
        sd.strip_prefix("O:")
            .unwrap()
            .split("D:")
            .next()
            .unwrap()
            .to_owned()
    };
    let logs = h.config_dir.join(LOG_DIR);
    for path in [&h.config_dir, &logs, &h.program_dir] {
        assert_eq!(owner(path), "BA", "{}", path.display());
    }
    let changes = h.security.changes();
    for file in [h.new_file(), h.config_dir.join(AUDIT_FILE)] {
        assert!(
            changes
                .iter()
                .any(|c| matches!(c, Change::CreateFile(p, sddl) if *p == file && sddl.starts_with("O:BA"))),
            "{}: {changes:?}",
            file.display()
        );
    }
    // No ACE for the user: the inherited creator-owner ACE became BA.
    let dacl = h.security.path(&h.program_dir).unwrap();
    assert!(!dacl.contains(USER), "{dacl}");
    assert_eq!(std::fs::read(h.target()).unwrap(), b"new build");

    // The key file: on Windows `private_file::create` makes it `O:BA`; the fake doesn't see
    // that write, so it would show the creator.
    h.security.set_owner(&h.config_dir.join(KEY_FILE), "BA");
    // A rerun finds everything owned by Administrators.
    let second = h.install();
    assert!(second.result.is_ok(), "{second:?}");
}

#[test]
fn service_marked_for_deletion_says_what_to_close() {
    for existing in [false, true] {
        let mut h = Host::new();
        if existing {
            h.installed(ScmState::Stopped);
        }
        // ERROR_SERVICE_MARKED_FOR_DELETE
        h.setup.config_error = Some(1072);
        let report = h.install();
        assert_eq!(step(&report), Some("service"), "{report:?}");
        let message = message(&report);
        assert!(
            message.contains("still marked for deletion")
                && message.contains("services.msc")
                && message.contains("rerun install"),
            "{message}"
        );
    }
}

/// Rewrites `agent.toml`'s allowlist to also permit `ASG-HC1`.
fn allowlist_asg_hc1(h: &Host) {
    let file = h.config_dir.join("agent.toml");
    let text = std::fs::read_to_string(&file).unwrap();
    let widened = text.replace(r#"include = ["TSS*"]"#, r#"include = ["TSS*", "ASG-HC1"]"#);
    assert_ne!(widened, text);
    std::fs::write(&file, widened).unwrap();
}

/// A DACL `edit_dacl` can't understand.
const GARBLED_DACL: &str = "not a dacl";

#[test]
fn purge_skips_unrelated_unreadable_services() {
    let h = Host::new();
    h.installed_and_discovered();
    h.mock
        .set_unreadable_services(vec!["SomeOtherSvc".to_owned()]);
    let report = h.uninstall(true, false);
    assert!(report.result.is_ok(), "{report:?}");
    assert!(
        report
            .lines
            .iter()
            .any(|l| l.starts_with("skip ") && l.contains("SomeOtherSvc")),
        "{:?}",
        report.lines
    );
    assert!(!h.config_dir.exists());
    for s in GRANTED {
        assert!(!has_agent_grant(&h.security.service(s).unwrap()), "{s}");
    }
}

#[test]
fn purge_fails_on_an_unreadable_discovered_service() {
    // With agent.toml (TSS-HC1 is allowlisted too) and without it (discovered.toml only).
    for agent_toml in [true, false] {
        let h = Host::new();
        h.installed_and_discovered();
        if !agent_toml {
            std::fs::remove_file(h.config_dir.join("agent.toml")).unwrap();
        }
        h.mock.set_unreadable_services(vec!["TSS-HC1".to_owned()]);
        let changes = h.security.changes();

        let dry = h.uninstall(true, true);
        assert_eq!(step(&dry), Some("revoke"), "{agent_toml}: {dry:?}");
        assert_eq!(h.security.changes(), changes, "{agent_toml}");
        assert_blocks(&dry, "TSS-HC1");

        let report = h.uninstall(true, false);
        assert_eq!(step(&report), Some("revoke"), "{agent_toml}: {report:?}");
        assert_eq!(message(&dry), message(&report));
        assert!(message(&report).contains("TSS-HC1"), "{}", message(&report));
        assert!(h.config_dir.is_dir());
        assert!(h.config_dir.join(DISCOVERED_FILE).is_file());
        assert_blocks(&report, "TSS-HC1");
        assert!(
            !has(&report, &format!("deleted {}", h.config_dir.display())),
            "{:?}",
            report.lines
        );
        assert_eq!(
            has(&report, "agent.toml missing"),
            !agent_toml,
            "{:?}",
            report.lines
        );
    }
}

#[test]
fn purge_fails_on_an_unreadable_dacl_of_an_allowlisted_service() {
    let h = Host::new();
    h.installed_and_discovered();
    allowlist_asg_hc1(&h);
    h.security.set_service("ASG-HC1", GARBLED_DACL);
    let report = h.uninstall(true, false);
    assert_eq!(step(&report), Some("revoke"), "{report:?}");
    assert!(message(&report).contains("ASG-HC1"), "{}", message(&report));
    assert!(h.config_dir.is_dir());
    assert!(h.config_dir.join(DISCOVERED_FILE).is_file());
    assert_blocks(&report, "ASG-HC1");
    // The grants that could be read are taken back all the same.
    for s in GRANTED {
        assert!(!has_agent_grant(&h.security.service(s).unwrap()), "{s}");
    }

    // Without a readable agent.toml only discovered.toml counts: ASG-HC1 is skipped.
    for unreadable in [false, true] {
        let h = Host::new();
        h.installed_and_discovered();
        let agent = h.config_dir.join("agent.toml");
        std::fs::remove_file(&agent).unwrap();
        if unreadable {
            std::fs::create_dir(&agent).unwrap();
        }
        h.security.set_service("ASG-HC1", GARBLED_DACL);
        let report = h.uninstall(true, false);
        assert!(report.result.is_ok(), "{unreadable}: {report:?}");
        assert!(
            report
                .lines
                .iter()
                .any(|l| l.starts_with("skip ") && l.contains("ASG-HC1")),
            "{:?}",
            report.lines
        );
        let notice = if unreadable {
            "agent.toml can't be read"
        } else {
            "agent.toml missing"
        };
        assert!(has(&report, notice), "{notice}: {:?}", report.lines);
        assert!(!h.config_dir.exists());
    }
}

#[test]
fn non_admin_owned_agent_toml_refuses() {
    for name in ["agent.toml", DISCOVERED_FILE, "notes.txt"] {
        let h = Host::new();
        std::fs::create_dir(&h.config_dir).unwrap();
        h.security.set_path(&h.config_dir, &config_dacl());
        let path = h.config_dir.join(name);
        std::fs::write(&path, b"x").unwrap();
        h.security.set_owner(&path, USER);
        let report = h.install();
        assert_eq!(step(&report), Some("config dir"), "{name}: {report:?}");
        let message = message(&report);
        assert!(message.contains(&refusal(&path, USER)), "{message}");
        assert_eq!(h.security.changes(), [], "{name}");
        assert!(!h.config_dir.join(KEY_FILE).exists());
    }

    // Not recursive: the agent's account writes its own files under logs\.
    let h = Host::new();
    std::fs::create_dir(&h.config_dir).unwrap();
    h.security.set_path(&h.config_dir, &config_dacl());
    let logs = h.config_dir.join(LOG_DIR);
    std::fs::create_dir(&logs).unwrap();
    h.security.set_path(&logs, &config_dacl());
    let log = logs.join("agent.log");
    std::fs::write(&log, b"x").unwrap();
    h.security.set_owner(&log, USER);
    let report = h.install();
    assert!(report.result.is_ok(), "{report:?}");
}

#[test]
fn purge_dry_run_with_unreadable_baseline_fails() {
    let h = Host::new();
    h.installed_and_discovered();
    let file = h.config_dir.join(DISCOVERED_FILE);
    std::fs::write(&file, "not = [toml").unwrap();
    let changes = h.security.changes();
    let calls = h.setup.calls();
    let dacls = granted_dacls(&h.security);

    let dry = h.uninstall(true, true);
    assert_eq!(step(&dry), Some("revoke"), "{dry:?}");
    // It printed its lines first.
    for s in GRANTED {
        assert!(
            has(&dry, &format!("would revoke {s}")),
            "{s}: {:?}",
            dry.lines
        );
    }
    let line = format!(
        "would not delete {} (kept: discovered.toml couldn't be read)",
        h.config_dir.display()
    );
    assert!(dry.lines.contains(&line), "{line}: {:?}", dry.lines);
    // Nothing changed.
    assert_eq!(h.security.changes(), changes);
    assert_eq!(h.setup.calls(), calls);
    assert_eq!(granted_dacls(&h.security), dacls);
    assert_eq!(std::fs::read(&file).unwrap(), b"not = [toml");
    assert!(h.program_dir.join("tss-gameserver-agent.exe").is_file());

    // The same error as the real run.
    let real = h.uninstall(true, false);
    assert_eq!(step(&real), Some("revoke"), "{real:?}");
    assert_eq!(message(&dry), message(&real));
}

/// The refusal for `path` owned by the non-admin `sid`.
fn refusal(path: &Path, sid: &str) -> String {
    let path = path.display();
    format!(
        "{path} is owned by a non-admin ({sid}); inspect it, then take ownership with \
         icacls \"{path}\" /setowner *S-1-5-32-544 or delete it, and rerun install"
    )
}

/// `name` is printed as blocking the purge, not as skipped.
fn assert_blocks(report: &Report, name: &str) {
    let line = format!("can't read {name} (not revoked; blocks the purge)");
    assert!(report.lines.contains(&line), "{line}: {:?}", report.lines);
    assert!(
        !report
            .lines
            .iter()
            .any(|l| l.starts_with("skip ") && l.contains(name)),
        "{:?}",
        report.lines
    );
}

#[test]
fn user_owned_agent_toml_from_the_installer_is_reset_to_administrators() {
    // Elevated with UAC off: a hand-written agent.toml is owned by the installing account.
    let mut h = Host::new();
    h.security.user = Some(USER.to_owned());
    std::fs::create_dir(&h.config_dir).unwrap();
    h.security.set_path(&h.config_dir, &config_dacl());
    let agent = h.config_dir.join("agent.toml");
    std::fs::write(&agent, b"x").unwrap();
    h.security.set_owner(&agent, USER);
    let report = h.install();
    assert!(report.result.is_ok(), "{report:?}");
    let sd = agent_host::Security::path_security(&h.security, &agent)
        .unwrap()
        .unwrap();
    assert!(sd.starts_with("O:BAD:"), "{sd}");
    let line = format!(
        "owner of {} set to Administrators (was the installing account)",
        agent.display()
    );
    assert!(report.lines.contains(&line), "{line}: {:?}", report.lines);

    // Another account's file still refuses, before any change.
    let mut h = Host::new();
    h.security.user = Some(USER.to_owned());
    std::fs::create_dir(&h.config_dir).unwrap();
    h.security.set_path(&h.config_dir, &config_dacl());
    let other = "S-1-5-21-1-2-3-1002";
    let notes = h.config_dir.join("notes.txt");
    std::fs::write(&notes, b"x").unwrap();
    h.security.set_owner(&notes, other);
    let agent = h.config_dir.join("agent.toml");
    std::fs::write(&agent, b"x").unwrap();
    h.security.set_owner(&agent, USER);
    let report = h.install();
    assert_eq!(step(&report), Some("config dir"), "{report:?}");
    assert!(
        message(&report).contains(&refusal(&notes, other)),
        "{}",
        message(&report)
    );
    assert_eq!(h.security.changes(), []);
}
