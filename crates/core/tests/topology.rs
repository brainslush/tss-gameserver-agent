//! Which services the agent watches and how they form instances.
#![expect(
    clippy::unwrap_used,
    reason = "test helpers build IDs from valid literals"
)]

use agent_core::Config;
use agent_core::grouping::GroupWarning;
use agent_core::topology::Topology;
use agent_protocol::{InstanceId, ServiceId, ServiceRole};

const AGENT: &str = include_str!("../../../fixtures/config/agent.toml");
const DISCOVERED: &str = include_str!("../../../fixtures/config/discovered.toml");

fn id(s: &str) -> ServiceId {
    ServiceId::try_from(s).unwrap()
}

fn inst(s: &str) -> InstanceId {
    InstanceId::try_from(s).unwrap()
}

fn no_instances(agent: &str) -> String {
    agent
        .split("[instances.tss-combat]")
        .next()
        .unwrap()
        .to_owned()
}

#[test]
fn fixture_topology_has_tss_combat() {
    let topo = Topology::from_config(&Config::parse(AGENT, Some(DISCOVERED)).unwrap());
    assert_eq!(topo.instances().len(), 1);
    let combat = &topo.instances()[&inst("tss-combat")];
    assert_eq!(combat.label, "TSS Combat");
    assert_eq!(combat.server, id("TSS Combat Server"));
    assert_eq!(combat.headless, vec![id("TSS-HC1"), id("TSS-HC2")]);
    assert_eq!(topo.game_port(&id("TSS Combat Server")), Some(2330));
    assert_eq!(topo.query_port(&id("TSS Combat Server")), Some(2331));
    assert_eq!(topo.game_port(&id("TSS-HC1")), None);
    let hc = topo.service(&id("TSS-HC1")).unwrap();
    assert_eq!(hc.role, ServiceRole::HeadlessClient);
    assert_eq!(hc.instance, inst("tss-combat"));
    assert!(hc.discovered.is_some());
    assert_eq!(topo.services().len(), 3);
    assert_eq!(topo.warnings(), &[]);
}

#[test]
fn without_discovered_only_configured_services_and_no_ports() {
    let topo = Topology::from_config(&Config::parse(AGENT, None).unwrap());
    assert_eq!(topo.services().len(), 3);
    let server = topo.service(&id("TSS Combat Server")).unwrap();
    assert_eq!(server.role, ServiceRole::Server);
    assert_eq!(server.discovered, None);
    assert_eq!(topo.game_port(&id("TSS Combat Server")), None);
    assert!(topo.knows("TSS-HC2"));
    assert!(!topo.knows("TSS-HC3"));
}

#[test]
fn grouped_instance_without_config() {
    let topo =
        Topology::from_config(&Config::parse(&no_instances(AGENT), Some(DISCOVERED)).unwrap());
    let grouped = &topo.instances()[&inst("tss-combat-server")];
    assert_eq!(grouped.label, "TSS Combat Server");
    assert_eq!(grouped.headless, vec![id("TSS-HC1"), id("TSS-HC2")]);
    assert_eq!(topo.services().len(), 3);
}

#[test]
fn shared_port_services_are_not_watched() {
    let discovered = format!(
        "{DISCOVERED}\n[services.\"TSS Sahara Server\"]\nrole = \"server\"\nprofiles_dir = 'C:\\Games\\Sahara'\nrpt_glob = \"arma3server_x64_*.rpt\"\ngame_port = 2330\nquery_port = 2331\n"
    );
    let topo =
        Topology::from_config(&Config::parse(&no_instances(AGENT), Some(&discovered)).unwrap());
    assert!(topo.services().is_empty(), "{:?}", topo.services().keys());
    assert!(matches!(
        topo.warnings(),
        [GroupWarning::SharedPort { port: 2330, .. }]
    ));
    for name in ["TSS Combat Server", "TSS Sahara Server", "TSS-HC1"] {
        assert!(topo.knows(name), "{name}");
    }
}
