//! Drift between the config and the host (spec §7).
#![expect(clippy::unwrap_used, reason = "test inputs are valid literals")]

use std::collections::BTreeSet;

use agent_core::Config;
use agent_core::drift::{HostService, drift};
use agent_core::topology::Topology;
use agent_protocol::{DriftWarning, ServiceId};

const AGENT: &str = include_str!("../../../fixtures/config/agent.toml");
const DISCOVERED: &str = include_str!("../../../fixtures/config/discovered.toml");
const SCM: &str = include_str!("../../../fixtures/scm/all-managed-services.txt");

fn id(s: &str) -> ServiceId {
    ServiceId::try_from(s).unwrap()
}

/// `(name, path_name)` of every row of the SCM snapshot.
fn host_rows() -> Vec<(String, String)> {
    SCM.lines()
        .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
        .map(|l| {
            let cols: Vec<&str> = l.split('|').map(str::trim).collect();
            (cols[0].to_owned(), cols[3].to_owned())
        })
        .collect()
}

fn check(rows: &[(String, String)], missing: &BTreeSet<ServiceId>) -> Vec<DriftWarning> {
    let config = Config::parse(AGENT, Some(DISCOVERED)).unwrap();
    let topo = Topology::from_config(&config);
    let host: Vec<HostService<'_>> = rows
        .iter()
        .map(|(name, path_name)| HostService { name, path_name })
        .collect();
    drift(&topo, config.allowlist(), &host, missing)
}

#[test]
fn fixture_host_has_no_drift() {
    assert_eq!(check(&host_rows(), &BTreeSet::new()), vec![]);
}

#[test]
fn new_allowlisted_service_is_reported() {
    let mut rows = host_rows();
    rows.push((
        "TSS-HC3".into(),
        r#""C:\Program Files\FireDaemon Pro\FireDaemon.exe" -s"#.into(),
    ));
    rows.push(("ASG-HC4".into(), "x".into()));
    assert_eq!(
        check(&rows, &BTreeSet::new()),
        vec![DriftWarning::NewServiceMatches {
            name: "TSS-HC3".into()
        }]
    );
}

#[test]
fn missing_service_and_dir_reported() {
    let rows: Vec<_> = host_rows()
        .into_iter()
        .filter(|(n, _)| n != "TSS-HC2")
        .collect();
    let missing = BTreeSet::from([id("TSS-HC1")]);
    assert_eq!(
        check(&rows, &missing),
        vec![
            DriftWarning::ServiceMissing {
                service: id("TSS-HC2")
            },
            DriftWarning::ProfileDirMissing {
                service: id("TSS-HC1")
            },
        ]
    );
}

#[test]
fn servy_path_is_not_firedaemon() {
    let rows: Vec<_> = host_rows()
        .into_iter()
        .map(|(n, p)| {
            if n == "TSS-HC1" {
                (
                    n,
                    r#""C:\ProgramData\Servy\Servy.Service.CLI.exe" "TSS-HC1""#.into(),
                )
            } else {
                (n, p.to_ascii_uppercase())
            }
        })
        .collect();
    assert_eq!(
        check(&rows, &BTreeSet::new()),
        vec![DriftWarning::NotFireDaemon {
            service: id("TSS-HC1")
        }]
    );
}
