//! The Windows backend against the real host: files, UDP ports and stock services. No admin
//! needed; the admin-only service-control test is `windows_scm.rs`.
#![cfg(windows)]
#![allow(clippy::unwrap_used, reason = "tests")]

use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::UdpSocket;
use std::time::{Duration, Instant};

use agent_core::config::WinPath;
use agent_host::{EventSink, HostBackend, HostError, HostEvent, ScmState, WindowsHost};
use agent_protocol::ServiceId;

fn win(path: &std::path::Path) -> WinPath {
    WinPath::parse(path.to_str().unwrap()).unwrap()
}

fn id(name: &str) -> ServiceId {
    ServiceId::try_from(name).unwrap()
}

#[test]
fn open_shared_reads_while_another_handle_writes() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("server.rpt");
    let mut writer = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&path)
        .unwrap();
    writer.write_all(b"a\r\n").unwrap();
    writer.flush().unwrap();

    let mut reader = WindowsHost::new().open_shared(&win(&path)).unwrap();
    let mut text = String::new();
    reader.read_to_string(&mut text).unwrap();
    assert_eq!(text, "a\r\n");

    writer.write_all(b"b\r\n").unwrap();
    writer.flush().unwrap();
    text.clear();
    reader.read_to_string(&mut text).unwrap();
    assert_eq!(text, "b\r\n");
}

#[test]
fn open_shared_survives_delete_and_rename() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("old.rpt");
    fs::write(&path, b"content").unwrap();
    let mut reader = WindowsHost::new().open_shared(&win(&path)).unwrap();

    let moved = dir.path().join("moved.rpt");
    fs::rename(&path, &moved).unwrap();
    fs::remove_file(&moved).unwrap();

    let mut text = String::new();
    reader.read_to_string(&mut text).unwrap();
    assert_eq!(text, "content");
}

#[test]
fn list_dir_lists_files_only() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("a.rpt"), b"abc").unwrap();
    fs::create_dir(dir.path().join("sub")).unwrap();
    let host = WindowsHost::new();

    let entries = host.list_dir(&win(dir.path())).unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].name, "a.rpt");
    assert_eq!(entries[0].size, 3);

    let missing = win(&dir.path().join("missing"));
    assert!(matches!(
        host.list_dir(&missing),
        Err(HostError::NotFound(_))
    ));
}

#[test]
fn udp_port_in_use_sees_v4_and_v6() {
    let host = WindowsHost::new();
    let v4 = UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = v4.local_addr().unwrap().port();
    assert!(host.udp_port_in_use(port).unwrap());
    drop(v4);
    let t0 = Instant::now();
    while host.udp_port_in_use(port).unwrap() {
        assert!(
            t0.elapsed() < Duration::from_secs(1),
            "port {port} stayed bound"
        );
        std::thread::sleep(Duration::from_millis(50));
    }

    let v6 = UdpSocket::bind("[::1]:0").unwrap();
    assert!(
        host.udp_port_in_use(v6.local_addr().unwrap().port())
            .unwrap()
    );
}

#[test]
fn unknown_service_is_typed() {
    let name = id(&format!("no-such-service-{}", std::process::id()));
    assert_eq!(
        WindowsHost::new().status(&name),
        Err(HostError::UnknownService(name))
    );
}

#[test]
fn a_stock_service_has_a_status() {
    let host = WindowsHost::new();
    let status = host.status(&id("EventLog")).unwrap();
    assert_eq!(status.state, ScmState::Running);
    assert!(status.pid.is_some());

    let services = host.services().unwrap();
    let event_log = services
        .iter()
        .find(|s| s.name.as_str().eq_ignore_ascii_case("EventLog"))
        .unwrap();
    assert!(
        event_log.path_name.to_ascii_lowercase().contains("svchost"),
        "{}",
        event_log.path_name
    );
}

#[test]
fn game_process_of_a_wrapper_without_game_is_none() {
    assert_eq!(
        WindowsHost::new().game_process(&id("EventLog")).unwrap(),
        None
    );
}

fn channel_sink() -> (EventSink, std::sync::mpsc::Receiver<HostEvent>) {
    let (tx, rx) = std::sync::mpsc::channel();
    let tx = std::sync::Mutex::new(tx);
    let sink: EventSink = std::sync::Arc::new(move |e| {
        let _ = tx.lock().unwrap().send(e);
    });
    (sink, rx)
}

/// The next event, within five seconds.
fn next_event(rx: &std::sync::mpsc::Receiver<HostEvent>) -> HostEvent {
    rx.recv_timeout(Duration::from_secs(5)).unwrap()
}

#[test]
fn dir_watch_reports_create_and_delete() {
    let dir = tempfile::tempdir().unwrap();
    let (sink, rx) = channel_sink();
    let watched = win(dir.path());
    let _watch = WindowsHost::new()
        .watch(&[], std::slice::from_ref(&watched), sink)
        .unwrap();
    let file = dir.path().join("a.rpt");
    fs::write(&file, b"x").unwrap();
    assert_eq!(
        next_event(&rx),
        HostEvent::FileCreated {
            dir: watched.clone(),
            name: "a.rpt".into()
        }
    );
    fs::remove_file(&file).unwrap();
    assert_eq!(
        next_event(&rx),
        HostEvent::FileRemoved {
            dir: watched,
            name: "a.rpt".into()
        }
    );
}

#[test]
fn dropping_the_watch_stops_the_events() {
    let dir = tempfile::tempdir().unwrap();
    let (sink, rx) = channel_sink();
    let watch = WindowsHost::new()
        .watch(&[], &[win(dir.path())], sink)
        .unwrap();
    drop(watch);
    fs::write(dir.path().join("b.rpt"), b"x").unwrap();
    assert!(rx.recv_timeout(Duration::from_millis(500)).is_err());
}

#[test]
fn missing_dirs_are_skipped() {
    let dir = tempfile::tempdir().unwrap();
    let missing = win(&dir.path().join("gone"));
    let (sink, _rx) = channel_sink();
    assert!(WindowsHost::new().watch(&[], &[missing], sink).is_ok());
}

/// Retries `watch` and creates a new file in `dir` until its `FileCreated` arrives, for up to
/// ten seconds: the retry only wakes the watch thread, which reopens the directory meanwhile.
fn created_after_retry(
    watch: &agent_host::Watch,
    rx: &std::sync::mpsc::Receiver<HostEvent>,
    dir: &std::path::Path,
) {
    let watched = win(dir);
    let deadline = Instant::now() + Duration::from_secs(10);
    for n in 0.. {
        assert!(Instant::now() < deadline, "no FileCreated within 10 s");
        watch.retry();
        std::thread::sleep(Duration::from_millis(100));
        let name = format!("after-{n}.rpt");
        fs::write(dir.join(&name), b"x").unwrap();
        let until = Instant::now() + Duration::from_millis(500);
        while let Ok(event) = rx.recv_timeout(until.saturating_duration_since(Instant::now())) {
            if let HostEvent::FileCreated { dir: d, .. } = &event
                && *d == watched
            {
                return;
            }
        }
    }
}

#[test]
fn dir_watch_comes_back_after_the_dir_is_recreated() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("profiles");
    fs::create_dir(&dir).unwrap();
    let (sink, rx) = channel_sink();
    let watch = WindowsHost::new().watch(&[], &[win(&dir)], sink).unwrap();
    fs::remove_dir_all(&dir).unwrap();
    // Losing the directory asks for a re-read.
    let deadline = Instant::now() + Duration::from_secs(5);
    while next_event(&rx) != HostEvent::Resync {
        assert!(Instant::now() < deadline, "no Resync after the delete");
    }
    fs::create_dir(&dir).unwrap();
    created_after_retry(&watch, &rx, &dir);
}

#[test]
fn dir_missing_at_start_is_watched_once_created() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("profiles");
    let (sink, rx) = channel_sink();
    let watch = WindowsHost::new().watch(&[], &[win(&dir)], sink).unwrap();
    fs::create_dir(&dir).unwrap();
    created_after_retry(&watch, &rx, &dir);
}

#[test]
fn utc_offset_is_whole_quarter_hours() {
    let offset = WindowsHost::new()
        .utc_offset(std::time::SystemTime::now())
        .unwrap();
    assert_eq!(offset % 900, 0, "{offset}");
    assert!(offset.abs() <= 14 * 3600, "{offset}");
}

/// A junction `dir\\j` pointing at `dir\\target`, made with `mklink /J` (no admin needed).
fn junction(dir: &std::path::Path) -> std::path::PathBuf {
    let target = dir.join("target");
    fs::create_dir(&target).unwrap();
    let j = dir.join("j.rpt");
    let ok = std::process::Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(&j)
        .arg(&target)
        .output()
        .unwrap()
        .status
        .success();
    assert!(ok);
    j
}

#[test]
fn junctions_are_not_listed() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("a.rpt"), b"abc").unwrap();
    junction(dir.path());
    let entries = WindowsHost::new().list_dir(&win(dir.path())).unwrap();
    let names: Vec<_> = entries.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, ["a.rpt"]);
}

#[test]
fn open_shared_refuses_a_junction() {
    let dir = tempfile::tempdir().unwrap();
    let j = junction(dir.path());
    assert!(matches!(
        WindowsHost::new().open_shared(&win(&j)),
        Err(HostError::AccessDenied(_))
    ));
}

/// A file symlink opens without `FILE_FLAG_BACKUP_SEMANTICS` (a junction doesn't), so this
/// reaches the reparse-attribute check.
#[test]
fn open_shared_refuses_a_file_symlink() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("target.rpt");
    fs::write(&target, b"abc").unwrap();
    let link = dir.path().join("link.rpt");
    if let Err(e) = std::os::windows::fs::symlink_file(&target, &link) {
        // ERROR_PRIVILEGE_NOT_HELD: no developer mode and not elevated.
        if e.raw_os_error() == Some(1314) {
            eprintln!("skipped: creating a symlink needs a privilege this account lacks: {e}");
            return;
        }
        panic!("symlink_file: {e}");
    }
    assert!(matches!(
        WindowsHost::new().open_shared(&win(&link)),
        Err(HostError::AccessDenied(_))
    ));
    // The target itself still opens.
    WindowsHost::new().open_shared(&win(&target)).unwrap();
}

#[test]
fn list_dir_reports_creation_time() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("a.rpt"), b"abc").unwrap();
    let entries = WindowsHost::new().list_dir(&win(dir.path())).unwrap();
    let age = std::time::SystemTime::now()
        .duration_since(entries[0].created)
        .unwrap_or_default();
    assert!(age < Duration::from_secs(60), "{age:?}");
}
