//! `run` end to end with the fake security, the fake FireDaemon and the mock host.
#![allow(clippy::unwrap_used, reason = "tests")]

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use agent_core::config::DISCOVERED_FILE;
use agent_host::mock::MockHost;
use agent_host::service_sid::service_sid;
use agent_host::{ManualClock, SERVICE_NAME};
use agent_protocol::ServiceId;

use super::fake::{
    BASE, Change, DEFAULT_DIR, FakeFireDaemon, FakeSecurity, files, fixture, reader,
};
use super::{DiscoverError, Env, Report, run};

fn dir(name: &str) -> PathBuf {
    PathBuf::from(format!(r"{BASE}\Servers\{name}"))
}

/// The profiles folders' parent.
fn servers() -> PathBuf {
    PathBuf::from(format!(r"{BASE}\Servers"))
}

struct Setup {
    config: tempfile::TempDir,
    host: MockHost,
    security: FakeSecurity,
    firedaemon: FakeFireDaemon,
}

impl Setup {
    fn new() -> Self {
        let config = tempfile::tempdir().unwrap();
        std::fs::write(
            config.path().join("agent.toml"),
            fixture("config/agent.toml"),
        )
        .unwrap();
        let clock = Arc::new(ManualClock::new());
        let security = FakeSecurity::default();
        security.set_path(&servers(), DEFAULT_DIR);
        for d in ["CombatProfile", "hc1", "hc2"] {
            security.set_path(&dir(d), DEFAULT_DIR);
        }
        Self {
            config,
            host: MockHost::new(clock).unwrap(),
            security,
            firedaemon: FakeFireDaemon::fixtures(),
        }
    }

    fn agent_toml(&self, text: &str) {
        std::fs::write(self.config.path().join("agent.toml"), text).unwrap();
    }

    fn run(&self, dry_run: bool) -> Report {
        let files = files();
        let read = reader(&files);
        run(
            &Env {
                host: &self.host,
                security: &self.security,
                firedaemon: &self.firedaemon,
                read: &read,
                config_dir: self.config.path(),
                now: SystemTime::UNIX_EPOCH + Duration::from_secs(1_796_000_000),
            },
            dry_run,
        )
    }

    fn discovered(&self) -> Option<String> {
        std::fs::read_to_string(self.config.path().join(DISCOVERED_FILE)).ok()
    }
}

fn sid() -> String {
    service_sid(SERVICE_NAME)
}

fn has(report: &Report, text: &str) -> bool {
    report.lines.iter().any(|l| l.contains(text))
}

fn services_set(security: &FakeSecurity) -> Vec<String> {
    security
        .sets()
        .into_iter()
        .filter_map(|c| match c {
            Change::Service(s, _) => Some(s),
            _ => None,
        })
        .collect()
}

fn paths_set(security: &FakeSecurity) -> Vec<PathBuf> {
    security
        .sets()
        .into_iter()
        .filter_map(|c| match c {
            Change::Path(p, _) => Some(p),
            _ => None,
        })
        .collect()
}

#[test]
fn first_run_grants_and_writes() {
    let s = Setup::new();
    let report = s.run(false);
    assert!(
        report.result.is_ok(),
        "{:?} {:#?}",
        report.result,
        report.lines
    );
    let written = agent_core::config::Discovered::baseline(&s.discovered().unwrap()).unwrap();
    let expected =
        agent_core::config::Discovered::baseline(&fixture("config/discovered.toml")).unwrap();
    assert_eq!(written.services(), expected.services());
    assert_eq!(
        services_set(&s.security),
        vec!["TSS Combat Server", "TSS-HC1", "TSS-HC2"]
    );
    assert_eq!(paths_set(&s.security).len(), 3);
    assert!(s.security.service("ASG-HC1").is_none());
    assert!(
        s.security
            .service("TSS-HC1")
            .unwrap()
            .contains(&format!("(A;;CCLCRPWPLO;;;{})", sid()))
    );
    assert!(has(&report, "grant TSS-HC1"), "{:#?}", report.lines);
    assert!(
        has(&report, "discovered.toml: + TSS-HC1"),
        "{:#?}",
        report.lines
    );
}

#[test]
fn dry_run_sets_and_writes_nothing() {
    let s = Setup::new();
    let report = s.run(true);
    assert!(report.result.is_ok(), "{:?}", report.result);
    assert_eq!(s.security.sets(), vec![]);
    assert_eq!(
        s.security.creates(),
        vec![(
            s.config.path().join("tmp"),
            Some(super::TEMP_DIR_SDDL.to_owned())
        )]
    );
    assert_eq!(s.discovered(), None);
    let (summary, rest) = report.lines.split_last().unwrap();
    assert_ne!(rest, &[] as &[String]);
    assert!(
        rest.iter()
            .filter(|l| !["kept ", "warn: ", "skip "]
                .iter()
                .any(|p| l.starts_with(p)))
            .all(|l| l.starts_with("would ")),
        "{rest:#?}"
    );
    assert!(!summary.starts_with("would "), "{summary}");
}

#[test]
fn dry_run_prefixes_only_changes() {
    let s = Setup::new();
    // A deny ACE for the agent is kept, and HC2 outside the instance is a warning.
    s.security.set_service(
        "TSS-HC1",
        &format!("{}(D;;WP;;;{})", super::fake::DEFAULT_SERVICE, sid()),
    );
    s.agent_toml(&fixture("config/agent.toml").replace(", \"TSS-HC2\"]", "]"));
    let report = s.run(true);
    assert!(
        report.result.is_ok(),
        "{:?} {:#?}",
        report.result,
        report.lines
    );
    assert!(
        report
            .lines
            .iter()
            .any(|l| l.starts_with("kept on TSS-HC1")),
        "{:#?}",
        report.lines
    );
    assert!(
        report.lines.iter().any(|l| l.starts_with("warn: ")),
        "{:#?}",
        report.lines
    );
    assert!(
        !report
            .lines
            .iter()
            .any(|l| l.starts_with("would kept") || l.starts_with("would warn")),
        "{:#?}",
        report.lines
    );
    assert!(has(&report, "would grant TSS-HC1"), "{:#?}", report.lines);
}

#[test]
fn discover_prints_unreadable_services_as_skipped() {
    let s = Setup::new();
    s.host
        .set_unreadable_services(vec!["Broken One".to_owned(), "Broken Two".to_owned()]);
    for dry_run in [true, false] {
        let report = s.run(dry_run);
        assert!(
            report.result.is_ok(),
            "{:?} {:#?}",
            report.result,
            report.lines
        );
        let line = report
            .lines
            .iter()
            .find(|l| l.contains("Broken One"))
            .unwrap_or_else(|| panic!("{:#?}", report.lines));
        assert!(line.starts_with("skip "), "{line}");
        assert!(line.contains("Broken Two"), "{line}");
    }
}

#[test]
fn missing_grandparent_refuses_before_any_change() {
    let mut s = Setup::new();
    let hc2 = &mut s.firedaemon.exports.get_mut("TSS-HC2").unwrap().0;
    *hc2 = hc2.replace(r"-profiles=Servers\hc2", r"-profiles=Servers\gone\hc2");
    let report = s.run(false);
    let gone = dir("gone").display().to_string();
    match &report.result {
        Err(DiscoverError::Host(e)) => assert!(e.contains(&gone), "{e}"),
        other => panic!("{other:?} {:#?}", report.lines),
    }
    assert_eq!(s.security.sets(), vec![]);
    assert_eq!(
        s.security.creates(),
        vec![(
            s.config.path().join("tmp"),
            Some(super::TEMP_DIR_SDDL.to_owned())
        )]
    );
    assert!(s.security.path(&dir("gone")).is_none());
    assert_eq!(s.discovered(), None);
    let dry = s.run(true);
    assert!(
        matches!(&dry.result, Err(DiscoverError::Host(e)) if e.contains(&gone)),
        "{:?}",
        dry.result
    );
    assert!(
        !has(&dry, &format!("would create {gone}")),
        "{:#?}",
        dry.lines
    );
}

#[test]
fn one_failing_candidate_changes_nothing() {
    let mut s = Setup::new();
    s.firedaemon.exports.get_mut("TSS-HC2").unwrap().1 = 1;
    let report = s.run(false);
    assert!(
        matches!(report.result, Err(DiscoverError::Candidates)),
        "{:?}",
        report.result
    );
    assert_eq!(s.security.sets(), vec![]);
    assert_eq!(s.discovered(), None);
    assert!(has(&report, "TSS-HC2"), "{:#?}", report.lines);
}

#[test]
fn rerun_without_changes_sets_nothing() {
    let s = Setup::new();
    assert!(s.run(false).result.is_ok());
    let before = s.security.sets().len();
    let report = s.run(false);
    assert!(report.result.is_ok(), "{:?}", report.result);
    assert_eq!(s.security.sets().len(), before);
    assert_eq!(report.lines.len(), 1, "{:#?}", report.lines);
}

#[test]
fn narrowed_allowlist_revokes_service_and_folder() {
    let s = Setup::new();
    assert!(s.run(false).result.is_ok());
    s.agent_toml(
        &fixture("config/agent.toml")
            .replace(
                "include = [\"TSS*\"]",
                "include = [\"TSS*\"]\nexclude = [\"TSS-HC2\"]",
            )
            .replace(", \"TSS-HC2\"]", "]"),
    );
    let report = s.run(false);
    assert!(
        report.result.is_ok(),
        "{:?} {:#?}",
        report.result,
        report.lines
    );
    assert!(has(&report, "revoke TSS-HC2"), "{:#?}", report.lines);
    assert!(
        has(&report, &format!("revoke {}", dir("hc2").display())),
        "{:#?}",
        report.lines
    );
    assert!(
        has(&report, "discovered.toml: - TSS-HC2"),
        "{:#?}",
        report.lines
    );
    assert!(!s.discovered().unwrap().contains("TSS-HC2"));
    assert!(!s.security.service("TSS-HC2").unwrap().contains(&sid()));
    assert!(!s.security.path(&dir("hc2")).unwrap().contains(&sid()));
}

#[test]
fn shared_folder_is_granted_once_and_kept() {
    let mut s = Setup::new();
    let hc2 = &mut s.firedaemon.exports.get_mut("TSS-HC2").unwrap().0;
    *hc2 = hc2.replace(r"-profiles=Servers\hc2", r"-profiles=Servers\HC1");
    let report = s.run(false);
    assert!(
        report.result.is_ok(),
        "{:?} {:#?}",
        report.result,
        report.lines
    );
    assert_eq!(paths_set(&s.security).len(), 2, "{:#?}", s.security.sets());
    s.agent_toml(
        &fixture("config/agent.toml")
            .replace(
                "include = [\"TSS*\"]",
                "include = [\"TSS*\"]\nexclude = [\"TSS-HC2\"]",
            )
            .replace(", \"TSS-HC2\"]", "]"),
    );
    let report = s.run(false);
    assert!(report.result.is_ok(), "{:?}", report.result);
    assert!(
        !report.lines.iter().any(|l| l.starts_with("revoke C:")),
        "{:#?}",
        report.lines
    );
    assert!(s.security.path(&dir("hc1")).unwrap().contains(&sid()));
}

#[test]
fn respelled_folder_is_not_revoked() {
    let mut s = Setup::new();
    assert!(s.run(false).result.is_ok());
    let hc1 = &mut s.firedaemon.exports.get_mut("TSS-HC1").unwrap().0;
    *hc1 = hc1.replace(
        r"-profiles=Servers\hc1",
        &format!(r"-profiles={BASE}\\Servers\hc1\"),
    );
    let report = s.run(false);
    assert!(report.result.is_ok(), "{:?}", report.result);
    assert!(
        !report.lines.iter().any(|l| l.starts_with("revoke C:")),
        "{:#?}",
        report.lines
    );
    assert!(s.security.path(&dir("hc1")).unwrap().contains(&sid()));
}

#[test]
fn missing_profiles_folder_is_created() {
    let s = Setup::new();
    let missing = FakeSecurity::default();
    missing.set_path(&servers(), DEFAULT_DIR);
    for d in ["CombatProfile", "hc1"] {
        missing.set_path(&dir(d), DEFAULT_DIR);
    }
    let s = Setup {
        security: missing,
        ..s
    };
    let hc2 = dir("hc2").display().to_string();
    let report = s.run(true);
    assert!(
        has(&report, &format!("would create {hc2}")),
        "{:?} {:#?}",
        report.result,
        report.lines
    );
    assert!(s.security.path(&dir("hc2")).is_none());
    let report = s.run(false);
    assert!(report.result.is_ok(), "{:?}", report.result);
    let create = report
        .lines
        .iter()
        .position(|l| l == &format!("create {hc2}"));
    let grant = report
        .lines
        .iter()
        .position(|l| l == &format!("grant {hc2}"));
    assert!(create.is_some() && create < grant, "{:#?}", report.lines);
    assert!(
        s.security
            .creates()
            .iter()
            .any(|(p, sddl)| p == &dir("hc2") && sddl.is_none())
    );
    assert!(s.security.path(&dir("hc2")).unwrap().contains(&sid()));
}

#[test]
fn new_file_the_agent_rejects_fails() {
    let s = Setup::new();
    s.agent_toml(
        &fixture("config/agent.toml")
            .replace("server = \"TSS Combat Server\"", "server = \"TSS-HC1\"")
            .replace("[\"TSS-HC1\", \"TSS-HC2\"]", "[\"TSS-HC2\"]"),
    );
    let report = s.run(false);
    assert!(
        matches!(report.result, Err(DiscoverError::NewFileRejected(_))),
        "{:?}",
        report.result
    );
    assert_eq!(s.security.sets(), vec![]);
    assert_eq!(s.discovered(), None);
}

#[test]
fn not_elevated_is_refused() {
    let mut s = Setup::new();
    s.security.elevated = false;
    let report = s.run(false);
    assert!(matches!(report.result, Err(DiscoverError::NotElevated)));
    assert!(has(&report, "elevated"));
    assert_eq!(s.security.changes(), vec![]);
    assert_eq!(*s.firedaemon.calls.borrow(), 0);
}

#[test]
fn own_service_is_never_touched() {
    let s = Setup::new();
    s.host.add_service(
        ServiceId::try_from(SERVICE_NAME).unwrap(),
        r"C:\Program Files\tss\tss-gameserver-agent.exe",
    );
    let own = format!("D:(A;;FA;;;SY)(A;;0xb5;;;{})", sid());
    s.security.set_service(SERVICE_NAME, &own);
    let report = s.run(false);
    assert!(report.result.is_ok(), "{:?}", report.result);
    assert_eq!(s.security.service(SERVICE_NAME).unwrap(), own);
    assert!(!services_set(&s.security).contains(&SERVICE_NAME.to_owned()));
}

#[test]
fn apply_failure_stops_before_the_file() {
    let mut s = Setup::new();
    // Three service grants and one folder grant succeed; the second folder grant fails.
    s.security.fail_after = Some(4);
    let report = s.run(false);
    assert!(
        matches!(report.result, Err(DiscoverError::Apply(_))),
        "{:?}",
        report.result
    );
    assert_eq!(s.discovered(), None);
    assert!(has(&report, "grant TSS-HC1"), "{:#?}", report.lines);
    assert!(has(&report, "not applied"), "{:#?}", report.lines);
}

#[test]
fn output_has_no_secrets() {
    let mut s = Setup::new();
    let report = s.run(true);
    let mut all = report.lines;
    s.firedaemon.exports.get_mut("TSS-HC2").unwrap().1 = 1;
    all.extend(s.run(false).lines);
    let empty = std::collections::BTreeMap::new();
    let read = reader(&empty);
    let failed = run(
        &Env {
            host: &s.host,
            security: &s.security,
            firedaemon: &s.firedaemon,
            read: &read,
            config_dir: s.config.path(),
            now: SystemTime::UNIX_EPOCH,
        },
        false,
    );
    all.extend(failed.lines);
    all.push(format!("{:?}", failed.result));
    for line in &all {
        assert!(!line.to_ascii_lowercase().contains("password"), "{line}");
        assert!(!line.contains("REDACTED"), "{line}");
    }
    let _: &Path = s.config.path();
}
