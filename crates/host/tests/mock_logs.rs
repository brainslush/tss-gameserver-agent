//! Core's log addressing over the mock's listings: a junction named like an RPT is never
//! offered, never resolved and never opened.
#![allow(clippy::unwrap_used, reason = "tests")]

use std::sync::Arc;

use agent_core::config::{Discovered, WinPath};
use agent_core::logs::{Listed, LogSource};
use agent_host::mock::MockHost;
use agent_host::{HostBackend, HostError, ManualClock};
use agent_protocol::{FileId, LogKind};

const COMBAT: &str = r"C:\Games\Arma3\A3MasterTSS\Servers\CombatProfile";
const DISCOVERED: &str = include_str!("../../../fixtures/config/discovered.toml");

#[test]
fn junction_named_like_an_rpt_is_unknown() {
    let host = MockHost::new(Arc::new(ManualClock::new())).unwrap();
    let dir = WinPath::parse(COMBAT).unwrap();
    let name = "arma3server_x64_2026-12-05_00-00-00.rpt";
    host.add_link(&dir, name);
    let listed: Vec<Listed> = host
        .list_dir(&dir)
        .unwrap()
        .into_iter()
        .map(|e| Listed {
            name: e.name,
            size: e.size,
            modified: e.modified,
            created: e.created,
        })
        .collect();
    let discovered = Discovered::baseline(DISCOVERED).unwrap();
    let combat = discovered
        .services()
        .iter()
        .find(|(id, _)| id.as_str() == "TSS Combat Server")
        .unwrap()
        .1;
    let src = LogSource::of(combat, LogKind::Rpt).unwrap();
    let files = src.list(&listed, None, 0);
    assert_ne!(files, []);
    assert!(files.iter().all(|f| f.id.as_str() != name));
    assert_eq!(src.resolve(&FileId::try_from(name).unwrap(), &files), None);
    assert!(matches!(
        host.open_shared(&dir.join(name).unwrap()),
        Err(HostError::AccessDenied(_))
    ));
}
