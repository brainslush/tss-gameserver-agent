//! RPT lines: timestamps, markers and which file is the current run's.
#![expect(clippy::unwrap_used, reason = "test inputs are valid literals")]

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use agent_core::rpt::{
    LineClock, Marker, RptFile, Stamp, current_rpt, last_rpt, marker, name_time, rpt_files,
    split_stamp,
};
use agent_core::time::{LocalSecs, iso_utc_ms, local, to_utc};
use proptest::prelude::*;

const SERVER: &str = include_str!("../../../fixtures/arma/server.rpt.excerpt");
const HC: &str = include_str!("../../../fixtures/arma/hc.rpt.excerpt");

fn marker_of(line: &str) -> Option<Marker> {
    marker(split_stamp(line).1)
}

fn find(text: &str, needle: &str) -> String {
    text.lines()
        .find(|l| l.contains(needle))
        .unwrap()
        .trim_end_matches('\r')
        .to_owned()
}

#[test]
fn fixture_lines_give_their_markers() {
    assert_eq!(
        marker_of(&find(SERVER, "Initializing Steam server")),
        Some(Marker::Listening)
    );
    assert_eq!(
        marker_of(&find(SERVER, "Connected to Steam servers")),
        Some(Marker::InBrowser)
    );
    assert_eq!(
        marker_of(&find(SERVER, "Memory should be free now.")),
        Some(Marker::CleanShutdown)
    );
    assert_eq!(marker_of(&find(HC, "sessionID: ")), Some(Marker::Session));
    assert_eq!(
        marker_of(
            "2026/12/04,  1:02:03 Slow network for player name='headlessclient' (id=HC1234) DisconnectTimeout too high (0/60000 ms)"
        ),
        Some(Marker::GhostHc)
    );
}

#[test]
fn other_lines_have_no_marker() {
    assert_eq!(
        marker_of("2026/12/04,  1:02:03    Player1 bandwidth=<12,34> ping=<56,78> desync=0"),
        None
    );
    assert_eq!(
        marker_of(" 0:41:10 Slow network for player name='Player1' DisconnectTimeout too high"),
        None
    );
    assert_eq!(marker_of(" 0:41:10 sessionID: "), None);
    assert_eq!(
        marker_of("Connected to Steam servers"),
        Some(Marker::InBrowser)
    );
}

#[test]
fn stamps_are_split_off() {
    assert_eq!(
        split_stamp(" 0:41:10 x"),
        (Some(Stamp::Short { secs_of_day: 2470 }), "x")
    );
    assert_eq!(
        split_stamp("13:05:00 y z"),
        (
            Some(Stamp::Short {
                secs_of_day: 47_100
            }),
            "y z"
        )
    );
    assert_eq!(
        split_stamp("2026/12/04,  0:42:00 x"),
        (
            Some(Stamp::Full {
                date: (2026, 12, 4),
                secs_of_day: 2520
            }),
            "x"
        )
    );
    assert_eq!(split_stamp(" ➥ Context: x"), (None, " ➥ Context: x"));
    assert_eq!(split_stamp("Type: Public"), (None, "Type: Public"));
}

fn at(y: i64, mo: u32, d: u32, h: u32, mi: u32, s: u32) -> LocalSecs {
    LocalSecs::from_civil(y, mo, d, h, mi, s).unwrap()
}

#[test]
fn line_clock_rolls_over_midnight() {
    let mut clock = LineClock::new(at(2026, 12, 4, 23, 59, 50));
    let first = clock.time(split_stamp("23:59:59 a").0.unwrap());
    let second = clock.time(split_stamp(" 0:00:05 b").0.unwrap());
    assert_eq!(first, at(2026, 12, 4, 23, 59, 59));
    assert_eq!(second, at(2026, 12, 5, 0, 0, 5));
}

#[test]
fn line_clock_takes_dates_from_full_stamps() {
    let mut clock = LineClock::new(at(2026, 12, 4, 0, 41, 10));
    let full = clock.time(split_stamp("2026/12/05,  0:42:00 a").0.unwrap());
    assert_eq!(full, at(2026, 12, 5, 0, 42, 0));
    let short = clock.time(split_stamp(" 0:43:00 b").0.unwrap());
    assert_eq!(short, at(2026, 12, 5, 0, 43, 0));
}

#[test]
fn small_backwards_steps_are_not_a_new_day() {
    let mut clock = LineClock::new(at(2026, 12, 4, 10, 0, 0));
    clock.time(split_stamp("10:00:10 a").0.unwrap());
    assert_eq!(
        clock.time(split_stamp("10:00:09 b").0.unwrap()),
        at(2026, 12, 4, 10, 0, 9)
    );
}

#[test]
fn name_time_parses_arma_names() {
    assert_eq!(
        name_time("arma3server_x64_2026-12-04_00-41-10.rpt"),
        Some(at(2026, 12, 4, 0, 41, 10))
    );
    assert_eq!(
        name_time("ARMA3SERVER_X64_2026-12-04_00-41-10.RPT"),
        Some(at(2026, 12, 4, 0, 41, 10))
    );
    assert_eq!(name_time("arma3server_x64_2026-13-04_00-41-10.rpt"), None);
    assert_eq!(name_time("Combat_server_1234.log"), None);
}

fn utc(secs: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(secs)
}

/// 2026-12-04T15:00:00Z.
const T0: u64 = 1_796_396_400;

fn file(name: &str) -> RptFile {
    RptFile {
        name: name.into(),
        modified: utc(T0),
    }
}

#[test]
fn rpt_files_match_the_glob_and_sort_by_name_time() {
    let files = rpt_files(
        "arma3server_x64_*.rpt",
        [
            (
                "arma3server_x64_2026-12-04_15-00-00.rpt".to_owned(),
                utc(T0),
            ),
            ("Combat_server_1.log".to_owned(), utc(T0)),
            (
                "ARMA3SERVER_X64_2026-12-04_14-00-00.RPT".to_owned(),
                utc(T0),
            ),
            ("arma3server_x64_garbage.rpt".to_owned(), utc(T0)),
        ],
    );
    let names: Vec<&str> = files.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(
        names,
        [
            "ARMA3SERVER_X64_2026-12-04_14-00-00.RPT",
            "arma3server_x64_2026-12-04_15-00-00.rpt"
        ]
    );
    assert_eq!(
        last_rpt(&files).unwrap().name,
        "arma3server_x64_2026-12-04_15-00-00.rpt"
    );
}

#[test]
fn current_rpt_within_two_seconds() {
    let files = [
        file("arma3server_x64_2026-12-04_15-00-00.rpt"),
        file("arma3server_x64_2026-12-04_15-30-00.rpt"),
    ];
    let chosen = current_rpt(&files, Some(utc(T0 + 1)), 0).unwrap();
    assert_eq!(chosen.name, "arma3server_x64_2026-12-04_15-00-00.rpt");
}

#[test]
fn current_rpt_newest_after_start() {
    let files = [
        file("arma3server_x64_2026-12-04_14-00-00.rpt"),
        file("arma3server_x64_2026-12-04_15-00-10.rpt"),
        file("arma3server_x64_2026-12-04_15-00-20.rpt"),
    ];
    let chosen = current_rpt(&files, Some(utc(T0)), 0).unwrap();
    assert_eq!(chosen.name, "arma3server_x64_2026-12-04_15-00-20.rpt");
}

#[test]
fn current_rpt_none_when_all_older() {
    let files = [file("arma3server_x64_2026-12-04_14-00-00.rpt")];
    assert_eq!(current_rpt(&files, Some(utc(T0)), 0), None);
}

#[test]
fn current_rpt_without_start_is_newest() {
    let files = [
        file("arma3server_x64_2026-12-04_14-00-00.rpt"),
        file("arma3server_x64_2026-12-04_15-00-00.rpt"),
    ];
    assert_eq!(
        current_rpt(&files, None, 0).unwrap().name,
        "arma3server_x64_2026-12-04_15-00-00.rpt"
    );
}

#[test]
fn current_rpt_with_utc_offset() {
    // The host is at UTC+1: the run started 15:00:01Z, its RPT is named 16:00:00 local.
    let files = [file("arma3server_x64_2026-12-04_16-00-00.rpt")];
    assert_eq!(
        current_rpt(&files, Some(utc(T0 + 1)), 3600).unwrap().name,
        "arma3server_x64_2026-12-04_16-00-00.rpt"
    );
    let near = [
        file("arma3server_x64_2026-12-04_16-00-00.rpt"),
        file("arma3server_x64_2026-12-04_15-00-00.rpt"),
    ];
    // With the right offset the 16:00 file is within 2 s; without it the 15:00 one would be.
    assert_eq!(
        current_rpt(&near, Some(utc(T0 + 1)), 3600).unwrap().name,
        "arma3server_x64_2026-12-04_16-00-00.rpt"
    );
    assert_eq!(
        current_rpt(&near, Some(utc(T0 + 1)), 0).unwrap().name,
        "arma3server_x64_2026-12-04_15-00-00.rpt"
    );
}

#[test]
fn local_and_utc_convert_with_the_offset() {
    let l = local(utc(T0), 3600);
    assert_eq!(l, at(2026, 12, 4, 16, 0, 0));
    assert_eq!(to_utc(l, 3600), utc(T0));
}

#[test]
fn iso_utc_ms_formats() {
    assert_eq!(iso_utc_ms(utc(T0)), "2026-12-04T15:00:00.000Z");
    assert_eq!(
        iso_utc_ms(utc(T0) + Duration::from_millis(1234)),
        "2026-12-04T15:00:01.234Z"
    );
}

proptest! {
    #[test]
    fn split_stamp_never_panics(line in ".{0,80}") {
        let _ = split_stamp(&line);
    }

    #[test]
    fn name_time_never_panics(name in ".{0,60}") {
        let _ = name_time(&name);
    }

    #[test]
    fn marker_never_panics(text in ".{0,120}") {
        let _ = marker(&text);
    }
}
