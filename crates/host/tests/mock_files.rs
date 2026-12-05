//! The mock host's files and the live RPT, on a manual clock.
#![allow(clippy::unwrap_used, reason = "tests")]

use std::io::{Read, Seek, SeekFrom};
use std::sync::{Arc, Mutex};
use std::time::{Duration, UNIX_EPOCH};

use agent_core::config::WinPath;
use agent_host::mock::MockHost;
use agent_host::{Clock, EventSink, HostBackend, HostError, HostEvent, ManualClock};
use agent_protocol::ServiceId;

const COMBAT: &str = "C:\\Games\\Arma3\\A3MasterTSS\\Servers\\CombatProfile";
const HC2: &str = "C:\\Games\\Arma3\\A3MasterTSS\\Servers\\hc2";
const NEW_RPT: &str = "arma3server_x64_2026-12-04_15-00-04.rpt";

fn id(name: &str) -> ServiceId {
    ServiceId::try_from(name).unwrap()
}

fn path(p: &str) -> WinPath {
    WinPath::parse(p).unwrap()
}

fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

fn host() -> (ManualClock, MockHost) {
    let clock = ManualClock::new();
    let host = MockHost::new(Arc::new(clock.clone())).unwrap();
    (clock, host)
}

/// Stops the server at 15:00:00 and starts it again at 15:00:04.
fn restarted_server() -> (ManualClock, MockHost) {
    let (clock, host) = host();
    host.stop(&id("TSS Combat Server")).unwrap();
    clock.advance(secs(4));
    host.start(&id("TSS Combat Server")).unwrap();
    (clock, host)
}

fn text(host: &MockHost, file: &str) -> String {
    let mut s = String::new();
    host.open_shared(&path(file))
        .unwrap()
        .read_to_string(&mut s)
        .unwrap();
    s
}

fn new_rpt() -> String {
    format!("{COMBAT}\\{NEW_RPT}")
}

#[test]
fn profile_dirs_list_the_fixture_files() {
    let (_, host) = host();
    let entries = host.list_dir(&path(COMBAT)).unwrap();
    let rpt = entries
        .iter()
        .find(|e| e.name == "arma3server_x64_2026-12-04_01-46-20.rpt")
        .unwrap();
    // 2026-12-04 13:50 UTC
    assert_eq!(rpt.modified, UNIX_EPOCH + secs(1_796_396_400 - 70 * 60));
    assert!(rpt.size > 0);
    assert!(matches!(
        host.list_dir(&path("C:\\Nope")),
        Err(HostError::NotFound(_))
    ));
}

#[test]
fn paths_ignore_case() {
    let (_, host) = host();
    assert_eq!(
        host.list_dir(&path(&COMBAT.to_ascii_lowercase())).unwrap(),
        host.list_dir(&path(COMBAT)).unwrap()
    );
}

#[test]
fn start_creates_a_new_rpt() {
    let (_, host) = restarted_server();
    let names: Vec<String> = host
        .list_dir(&path(COMBAT))
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert!(names.iter().any(|n| n == NEW_RPT), "{names:?}");
    assert!(text(&host, &new_rpt()).contains("Current time:  2026/12/04 15:00:04"));
}

#[test]
fn rpt_reaches_listening_at_50s_and_steam_at_51s() {
    let (clock, host) = restarted_server();
    clock.advance(secs(49));
    assert!(!text(&host, &new_rpt()).contains("Initializing Steam server"));
    clock.advance(secs(1));
    assert!(
        text(&host, &new_rpt())
            .contains("2026/12/04, 15:00:54 Initializing Steam server - Game Port: 2330")
    );
    clock.advance(secs(1));
    assert!(text(&host, &new_rpt()).contains("2026/12/04, 15:00:55 Connected to Steam servers"));
}

#[test]
fn hc_rpt_logs_session_at_49s() {
    let (clock, host) = host();
    host.start(&id("TSS-HC2")).unwrap();
    let rpt = format!("{HC2}\\arma3server_x64_2026-12-04_15-00-00.rpt");
    clock.advance(secs(48));
    assert!(!text(&host, &rpt).contains("sessionID"));
    clock.advance(secs(1));
    assert!(text(&host, &rpt).contains("15:00:49 sessionID"));
}

#[test]
fn open_reader_sees_lines_as_the_clock_moves() {
    let (clock, host) = restarted_server();
    let mut reader = host.open_shared(&path(&new_rpt())).unwrap();
    let mut first = String::new();
    reader.read_to_string(&mut first).unwrap();
    assert!(!first.contains("Connected to Steam servers"));
    clock.advance(secs(51));
    let mut more = String::new();
    reader.read_to_string(&mut more).unwrap();
    assert!(more.contains("Connected to Steam servers"));
    assert!(!more.contains("Current time"));
}

#[test]
fn big_jump_writes_the_whole_start() {
    let (clock, host) = restarted_server();
    clock.advance(secs(3600));
    let rpt = text(&host, &new_rpt());
    assert_eq!(rpt.matches("Connected to Steam servers").count(), 1);
    assert_eq!(rpt.matches("Initializing Steam server").count(), 1);
    let listening = rpt.find("Initializing Steam server").unwrap();
    assert!(listening < rpt.find("Connected to Steam servers").unwrap());
    assert!(rpt.find("Current time").unwrap() < listening);
    assert!(rpt.lines().all(|l| !l.starts_with('#') && l != "..."));
}

#[test]
fn stop_writes_the_shutdown_lines() {
    let (clock, host) = restarted_server();
    clock.advance(secs(60));
    host.stop(&id("TSS Combat Server")).unwrap();
    clock.advance(secs(1));
    assert!(!text(&host, &new_rpt()).contains("Deinitialized shape"));
    clock.advance(secs(3));
    let rpt = text(&host, &new_rpt());
    assert!(rpt.trim_end().ends_with("not deallocated"), "{rpt}");
    assert!(rpt.ends_with("\r\n"));
}

#[test]
fn appended_bytes_reach_an_open_reader() {
    let (_, host) = restarted_server();
    let mut reader = host.open_shared(&path(&new_rpt())).unwrap();
    reader.seek(SeekFrom::End(0)).unwrap();
    host.append(&path(&new_rpt()), b"hello\r\n").unwrap();
    let mut more = String::new();
    reader.read_to_string(&mut more).unwrap();
    assert_eq!(more, "hello\r\n");
}

#[test]
fn deleted_file_keeps_working_for_its_reader() {
    let (_, host) = host();
    let file = format!("{COMBAT}\\arma3server_x64_2026-12-04_01-46-20.rpt");
    let whole = text(&host, &file);
    let mut reader = host.open_shared(&path(&file)).unwrap();
    host.delete(&path(&file)).unwrap();
    let mut after = String::new();
    reader.read_to_string(&mut after).unwrap();
    assert_eq!(after, whole);
    assert!(
        host.list_dir(&path(COMBAT))
            .unwrap()
            .iter()
            .all(|e| e.name != "arma3server_x64_2026-12-04_01-46-20.rpt")
    );
    assert!(matches!(
        host.open_shared(&path(&file)),
        Err(HostError::NotFound(_))
    ));
}

#[test]
fn console_log_appears_with_the_game_pid() {
    let (clock, host) = restarted_server();
    clock.advance(secs(1));
    let pid = host
        .game_process(&id("TSS Combat Server"))
        .unwrap()
        .unwrap()
        .pid;
    let name = format!("Combat_server_{pid}.log");
    assert!(
        host.list_dir(&path(COMBAT))
            .unwrap()
            .iter()
            .any(|e| e.name == name)
    );
}

#[test]
fn stopping_mid_load_writes_no_start_lines_after() {
    let (clock, host) = restarted_server();
    clock.advance(secs(10));
    host.stop(&id("TSS Combat Server")).unwrap();
    clock.advance(secs(4));
    let rpt = text(&host, &new_rpt());
    assert!(rpt.trim_end().ends_with("not deallocated"), "{rpt}");
    clock.advance(secs(60));
    let later = text(&host, &new_rpt());
    assert_eq!(later, rpt);
    assert!(!later.contains("Initializing Steam server"));
}

#[test]
fn snapshot_services_have_a_current_rpt_and_console_log() {
    let (clock, host) = host();
    let now = agent_host::Clock::now(&clock);
    let server = id("TSS Combat Server");
    let pid = host.game_process(&server).unwrap().unwrap().pid;
    let entries = host.list_dir(&path(COMBAT)).unwrap();
    assert!(entries.iter().all(|e| e.modified <= now));
    let newest = entries
        .iter()
        .filter(|e| e.name.starts_with("arma3server_x64_"))
        .max_by_key(|e| e.modified)
        .unwrap();
    let rpt = text(&host, &format!("{COMBAT}\\{}", newest.name));
    assert!(
        rpt.contains("Connected to Steam servers"),
        "{}",
        newest.name
    );
    assert!(!rpt.contains("not deallocated"));
    let log = format!("Combat_server_{pid}.log");
    assert!(entries.iter().any(|e| e.name == log));

    host.stop(&server).unwrap();
    clock.advance(secs(4));
    let rpt = text(&host, &format!("{COMBAT}\\{}", newest.name));
    assert!(rpt.trim_end().ends_with("not deallocated"));
}

#[test]
fn delete_emits_file_removed() {
    let (_, host) = host();
    let seen: Arc<Mutex<Vec<HostEvent>>> = Arc::default();
    let sink_seen = Arc::clone(&seen);
    let sink: EventSink = Arc::new(move |e| sink_seen.lock().unwrap().push(e));
    let dir = path(HC2);
    let _watch = host.watch(&[], std::slice::from_ref(&dir), sink).unwrap();
    let name = "arma3server_x64_2026-12-04_00-36-57.rpt";
    host.delete(&path(&format!("{HC2}\\{name}"))).unwrap();
    assert_eq!(
        *seen.lock().unwrap(),
        vec![HostEvent::FileRemoved {
            dir,
            name: name.into()
        }]
    );
}

#[test]
fn links_are_not_listed_and_not_opened() {
    let (_, host) = host();
    let name = "arma3server_x64_2026-12-05_00-00-00.rpt";
    host.add_link(&path(COMBAT), name);
    let entries = host.list_dir(&path(COMBAT)).unwrap();
    assert!(entries.iter().all(|e| e.name != name));
    assert!(matches!(
        host.open_shared(&path(&format!("{COMBAT}\\{name}"))),
        Err(HostError::AccessDenied(_))
    ));
}

#[test]
fn listed_files_have_a_creation_time() {
    let (clock, host) = restarted_server();
    let entries = host.list_dir(&path(COMBAT)).unwrap();
    // Files written after their creation (the running server's) are modified later.
    for e in &entries {
        assert!(e.created <= e.modified, "{}", e.name);
    }
    let new = entries.iter().find(|e| e.name == NEW_RPT).unwrap();
    assert_eq!(new.created, clock.now());
}
