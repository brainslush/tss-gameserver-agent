//! Server and headless-client states from host facts (spec §2).

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use agent_core::rpt::Marker;
use agent_core::state::{Game, HcFacts, RunMarkers, Scm, ServerFacts, hc_state, server_state};
use agent_protocol::{HcState, ServiceState};
use proptest::prelude::*;

fn t(secs: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(1_796_396_400 + secs)
}

fn game(started: u64) -> Game {
    Game {
        pid: 4000,
        started_at: t(started),
    }
}

fn server(scm: Scm) -> ServerFacts {
    ServerFacts {
        scm,
        disabled: false,
        game: None,
        markers: RunMarkers::default(),
        a2s_at: None,
    }
}

fn running_server(started: u64) -> ServerFacts {
    ServerFacts {
        game: Some(game(started)),
        ..server(Scm::Running)
    }
}

fn hc(scm: Scm) -> HcFacts {
    HcFacts {
        scm,
        disabled: false,
        game: None,
        markers: RunMarkers::default(),
        stopped_at: None,
    }
}

fn with(mut markers: RunMarkers, m: Marker, at: u64) -> RunMarkers {
    markers.apply(m, t(at));
    markers
}

const NOW: u64 = 1000;

#[test]
fn server_table() {
    let s = |f: &ServerFacts| server_state(f, t(NOW));
    assert_eq!(
        s(&ServerFacts {
            disabled: true,
            ..server(Scm::Stopped)
        }),
        ServiceState::Disabled
    );
    assert_eq!(s(&server(Scm::Stopped)), ServiceState::Stopped);
    assert_eq!(s(&server(Scm::StartPending)), ServiceState::Starting);
    assert_eq!(s(&server(Scm::Running)), ServiceState::Starting);
    assert_eq!(s(&server(Scm::StopPending)), ServiceState::Stopping);
    let mut f = running_server(0);
    assert_eq!(s(&f), ServiceState::Running);
    f.markers = with(f.markers, Marker::Listening, 50);
    assert_eq!(s(&f), ServiceState::Listening);
    f.markers = with(f.markers, Marker::InBrowser, 51);
    assert_eq!(s(&f), ServiceState::InBrowser);
    f.a2s_at = Some(t(NOW - 5));
    assert_eq!(s(&f), ServiceState::Online);
}

#[test]
fn online_expires_after_30_s() {
    let mut f = running_server(0);
    f.markers = with(f.markers, Marker::InBrowser, 51);
    f.a2s_at = Some(t(NOW - 31));
    assert_eq!(server_state(&f, t(NOW)), ServiceState::InBrowser);
    f.a2s_at = Some(t(NOW - 30));
    assert_eq!(server_state(&f, t(NOW)), ServiceState::Online);
}

#[test]
fn disabled_needs_stopped() {
    let f = ServerFacts {
        disabled: true,
        ..running_server(0)
    };
    assert_eq!(server_state(&f, t(NOW)), ServiceState::Running);
}

#[test]
fn hc_table() {
    let srv = running_server(0);
    let h = |f: &HcFacts| hc_state(f, Some(&srv));
    assert_eq!(
        h(&HcFacts {
            disabled: true,
            ..hc(Scm::Stopped)
        }),
        HcState::Disabled
    );
    assert_eq!(h(&hc(Scm::Stopped)), HcState::Stopped);
    assert_eq!(h(&hc(Scm::StartPending)), HcState::Starting);
    assert_eq!(h(&hc(Scm::Running)), HcState::Starting);
    assert_eq!(h(&hc(Scm::StopPending)), HcState::Stopping);
    let mut f = HcFacts {
        game: Some(game(10)),
        ..hc(Scm::Running)
    };
    assert_eq!(h(&f), HcState::Waiting);
    f.markers = with(f.markers, Marker::Session, 59);
    assert_eq!(h(&f), HcState::Connected);
}

#[test]
fn hc_waits_after_server_restart() {
    let f = HcFacts {
        game: Some(game(10)),
        markers: with(RunMarkers::default(), Marker::Session, 59),
        ..hc(Scm::Running)
    };
    // The server's game process started after the session line: the HC hasn't reconnected.
    assert_eq!(hc_state(&f, Some(&running_server(100))), HcState::Waiting);
    // Its server is down: the session line is all there is.
    assert_eq!(
        hc_state(&f, Some(&server(Scm::Stopped))),
        HcState::Connected
    );
    assert_eq!(hc_state(&f, None), HcState::Connected);
}

/// HC stopped at 200 without the clean-shutdown line; the server has run since 0.
fn ghost_case() -> (HcFacts, ServerFacts) {
    let h = HcFacts {
        markers: with(RunMarkers::default(), Marker::Session, 59),
        stopped_at: Some(t(200)),
        ..hc(Scm::Stopped)
    };
    let mut s = running_server(0);
    s.markers = with(s.markers, Marker::GhostHc, 300);
    (h, s)
}

#[test]
fn ghost_when_unclean_stop_and_later_ghost_line() {
    let (h, s) = ghost_case();
    assert_eq!(hc_state(&h, Some(&s)), HcState::GhostSuspected);
}

#[test]
fn no_ghost_after_clean_shutdown() {
    let (mut h, s) = ghost_case();
    h.markers = with(h.markers, Marker::CleanShutdown, 199);
    assert_eq!(hc_state(&h, Some(&s)), HcState::Stopped);
}

#[test]
fn no_ghost_when_server_restarted_after_stop() {
    let (h, mut s) = ghost_case();
    s.game = Some(game(250));
    assert_eq!(hc_state(&h, Some(&s)), HcState::Stopped);
}

#[test]
fn no_ghost_when_line_before_stop() {
    let (h, mut s) = ghost_case();
    s.markers = with(RunMarkers::default(), Marker::GhostHc, 150);
    assert_eq!(hc_state(&h, Some(&s)), HcState::Stopped);
}

#[test]
fn no_ghost_without_a_known_stop_or_server() {
    let (mut h, s) = ghost_case();
    assert_eq!(hc_state(&h, None), HcState::Stopped);
    h.stopped_at = None;
    assert_eq!(hc_state(&h, Some(&s)), HcState::Stopped);
}

#[test]
fn ghost_clears_when_the_hc_starts() {
    let (mut h, s) = ghost_case();
    h.scm = Scm::StartPending;
    assert_eq!(hc_state(&h, Some(&s)), HcState::Starting);
}

#[test]
fn markers_keep_the_latest_times() {
    let m = with(
        with(RunMarkers::default(), Marker::Session, 59),
        Marker::Session,
        40,
    );
    assert_eq!(m.session_at, Some(t(59)));
}

fn scm() -> impl Strategy<Value = Scm> {
    prop_oneof![
        Just(Scm::Stopped),
        Just(Scm::StartPending),
        Just(Scm::Running),
        Just(Scm::StopPending)
    ]
}

fn opt_t() -> impl Strategy<Value = Option<SystemTime>> {
    prop::option::of((0u64..2000).prop_map(t))
}

fn markers() -> impl Strategy<Value = RunMarkers> {
    (
        any::<bool>(),
        any::<bool>(),
        opt_t(),
        any::<bool>(),
        opt_t(),
    )
        .prop_map(
            |(listening, in_browser, session_at, clean_shutdown, ghost_line_at)| RunMarkers {
                listening,
                in_browser,
                session_at,
                clean_shutdown,
                ghost_line_at,
            },
        )
}

proptest! {
    #[test]
    fn derivation_never_panics(
        s in (scm(), any::<bool>(), prop::option::of(0u64..2000), markers(), opt_t()),
        h in (scm(), any::<bool>(), prop::option::of(0u64..2000), markers(), opt_t()),
    ) {
        let srv = ServerFacts { scm: s.0, disabled: s.1, game: s.2.map(game), markers: s.3, a2s_at: s.4 };
        let hcf = HcFacts { scm: h.0, disabled: h.1, game: h.2.map(game), markers: h.3, stopped_at: h.4 };
        let _ = server_state(&srv, t(NOW));
        let _ = hc_state(&hcf, Some(&srv));
    }
}
