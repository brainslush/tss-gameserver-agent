//! The mock host's services, timeline, ports and A2S, on a manual clock.
#![allow(clippy::unwrap_used, reason = "tests")]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use agent_host::mock::MockHost;
use agent_host::{A2sInfo, Clock, HostBackend, HostError, ManualClock, ScmState, StartMode};
use agent_protocol::ServiceId;

fn id(name: &str) -> ServiceId {
    ServiceId::try_from(name).unwrap()
}

fn host() -> (ManualClock, MockHost) {
    let clock = ManualClock::new();
    let host = MockHost::new(Arc::new(clock.clone())).unwrap();
    (clock, host)
}

fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

fn a2s(port: u16) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], port))
}

#[test]
fn fixture_services_are_all_listed() {
    let (_, host) = host();
    let services = host.services().unwrap();
    assert_eq!(services.len(), 14);
    let find = |name: &str| services.iter().find(|s| s.name.as_str() == name).unwrap();
    let server = find("TSS Combat Server");
    assert_eq!(server.status.state, ScmState::Running);
    assert!(server.status.pid.is_some());
    let hc2 = find("TSS-HC2");
    assert_eq!(hc2.status.state, ScmState::Stopped);
    assert_eq!(hc2.status.start_mode, StartMode::Manual);
    assert_eq!(hc2.status.pid, None);
    assert_eq!(
        find("Clone-1-of-TSS Combat Server").status.start_mode,
        StartMode::Disabled
    );
    find("Servy-TSS-Combat");
    find("ASG-HC1");
    for s in &services {
        let wrapper = if s.name.as_str().starts_with("Servy-") {
            "Servy.Service.CLI.exe"
        } else {
            "FireDaemon.exe"
        };
        assert!(s.path_name.contains(wrapper), "{}", s.path_name);
    }
}

#[test]
fn start_goes_stopped_starting_running_with_a_game_pid() {
    let (clock, host) = host();
    let hc2 = id("TSS-HC2");
    let t0 = clock.now();
    host.start(&hc2).unwrap();
    assert_eq!(host.status(&hc2).unwrap().state, ScmState::StartPending);
    assert_eq!(host.game_process(&hc2).unwrap(), None);
    clock.advance(secs(1));
    let status = host.status(&hc2).unwrap();
    assert_eq!(status.state, ScmState::Running);
    assert!(status.pid.is_some());
    let game = host.game_process(&hc2).unwrap().unwrap();
    assert_eq!(game.started_at, Some(t0 + secs(1)));
    assert_ne!(Some(game.pid), status.pid);
}

#[test]
fn stop_clears_the_pids() {
    let (clock, host) = host();
    let hc1 = id("TSS-HC1");
    assert!(host.game_process(&hc1).unwrap().is_some());
    host.stop(&hc1).unwrap();
    let status = host.status(&hc1).unwrap();
    assert_eq!(status.state, ScmState::StopPending);
    assert!(status.pid.is_some());
    clock.advance(secs(3));
    assert_eq!(host.status(&hc1).unwrap().state, ScmState::StopPending);
    clock.advance(secs(1));
    let status = host.status(&hc1).unwrap();
    assert_eq!(status.state, ScmState::Stopped);
    assert_eq!(status.pid, None);
    assert_eq!(host.game_process(&hc1).unwrap(), None);
}

#[test]
fn disabled_service_refuses_start() {
    let (_, host) = host();
    let sahara = id("Clone-1-of-TSS Combat Server");
    assert_eq!(host.start(&sahara), Err(HostError::Disabled));
    assert_eq!(host.status(&sahara).unwrap().state, ScmState::Stopped);
}

#[test]
fn start_while_not_stopped_is_refused() {
    let (_, host) = host();
    let hc1 = id("TSS-HC1");
    assert_eq!(host.start(&hc1), Err(HostError::NotStopped));
    host.stop(&hc1).unwrap();
    assert_eq!(host.start(&hc1), Err(HostError::NotStopped));
    assert_eq!(host.status(&hc1).unwrap().state, ScmState::StopPending);
}

#[test]
fn stop_during_start_pending_is_refused() {
    let (_, host) = host();
    let hc2 = id("TSS-HC2");
    assert_eq!(host.stop(&hc2), Err(HostError::NotActive));
    host.start(&hc2).unwrap();
    assert_eq!(host.stop(&hc2), Err(HostError::CannotAcceptControl));
    assert_eq!(host.status(&hc2).unwrap().state, ScmState::StartPending);
}

#[test]
fn unknown_service_is_an_error() {
    let (_, host) = host();
    assert_eq!(
        host.status(&id("Nope")),
        Err(HostError::UnknownService(id("Nope")))
    );
}

#[test]
fn game_ports_are_in_use_while_the_server_runs() {
    let (clock, host) = host();
    assert!(host.udp_port_in_use(2330).unwrap());
    assert!(host.udp_port_in_use(2331).unwrap());
    host.stop(&id("TSS Combat Server")).unwrap();
    clock.advance(secs(4));
    assert!(!host.udp_port_in_use(2330).unwrap());
    assert!(!host.udp_port_in_use(2331).unwrap());
    host.bind_foreign_udp(2330);
    assert!(host.udp_port_in_use(2330).unwrap());
}

#[test]
fn a2s_answers_only_once_online() {
    let (clock, host) = host();
    let server = id("TSS Combat Server");
    assert!(host.a2s_info(a2s(2331)).unwrap().is_some());
    host.stop(&server).unwrap();
    assert_eq!(host.a2s_info(a2s(2331)).unwrap(), None);
    clock.advance(secs(4));
    host.start(&server).unwrap();
    clock.advance(secs(50));
    assert_eq!(host.a2s_info(a2s(2331)).unwrap(), None);
    clock.advance(secs(1));
    assert_eq!(
        host.a2s_info(a2s(2331)).unwrap(),
        Some(A2sInfo {
            map: "Altis".into(),
            mission: "Waiting".into(),
            players: 0,
            max_players: 40,
        })
    );
    assert_eq!(host.a2s_info(a2s(9999)).unwrap(), None);
}
