//! Decisions the Windows backend takes on raw Windows facts (error codes, state numbers,
//! process lists, byte orders). Platform-independent so they're tested on Linux.

use std::io;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use agent_core::config::WinPath;
use agent_protocol::ServiceId;

use crate::{GameProcess, HostError, ScmState, ServiceStatus, StartMode};

const ERROR_ACCESS_DENIED: i32 = 5;
const ERROR_SERVICE_ALREADY_RUNNING: i32 = 1056;
const ERROR_SERVICE_DISABLED: i32 = 1058;
const ERROR_SERVICE_DOES_NOT_EXIST: i32 = 1060;
const ERROR_SERVICE_CANNOT_ACCEPT_CTRL: i32 = 1061;
const ERROR_SERVICE_NOT_ACTIVE: i32 = 1062;

/// The game's executable name, compared ignoring ASCII case.
pub(crate) const GAME_EXE: &str = "arma3server_x64.exe";

/// 100 ns ticks from 1601-01-01 to 1970-01-01.
const FILETIME_UNIX_EPOCH: u64 = 116_444_736_000_000_000;

/// A service-manager error code as a `HostError`. An unmapped code is reported by number
/// (locale-neutral, and `windows-service` drops it from its own message); `message` is used
/// only when there is no code.
pub(crate) fn service_error(code: Option<i32>, service: &ServiceId, message: &str) -> HostError {
    match code {
        Some(ERROR_SERVICE_DOES_NOT_EXIST) => HostError::UnknownService(service.clone()),
        Some(ERROR_SERVICE_DISABLED) => HostError::Disabled,
        Some(ERROR_SERVICE_ALREADY_RUNNING) => HostError::NotStopped,
        Some(ERROR_SERVICE_NOT_ACTIVE) => HostError::NotActive,
        Some(ERROR_SERVICE_CANNOT_ACCEPT_CTRL) => HostError::CannotAcceptControl,
        Some(ERROR_ACCESS_DENIED) => HostError::AccessDenied(service.as_str().to_owned()),
        Some(code) => HostError::Io(format!(
            "service `{}`: Windows error {code}",
            service.as_str()
        )),
        None => HostError::Io(message.to_owned()),
    }
}

/// `SERVICE_STATUS::dwCurrentState`. Pause states count as running (the process is up);
/// an unknown value as stopped.
pub(crate) fn scm_state(raw: u32) -> ScmState {
    match raw {
        2 | 5 => ScmState::StartPending,
        3 => ScmState::StopPending,
        4 | 6 | 7 => ScmState::Running,
        _ => ScmState::Stopped,
    }
}

/// `QUERY_SERVICE_CONFIG::dwStartType`. Boot and system start count as automatic.
pub(crate) fn start_mode(raw: u32) -> StartMode {
    match raw {
        0..=2 => StartMode::Auto,
        4 => StartMode::Disabled,
        _ => StartMode::Manual,
    }
}

/// A service's status from the raw `dwCurrentState`, `dwProcessId` and `dwStartType`. The
/// process is kept in every state it is non-zero, pending ones included (the game is still
/// running while its service is stop-pending).
pub(crate) fn service_status(state: u32, pid: u32, start_type: u32) -> ServiceStatus {
    ServiceStatus {
        state: scm_state(state),
        start_mode: start_mode(start_type),
        pid: (pid != 0).then_some(pid),
    }
}

/// One process of a Toolhelp snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ProcessEntry {
    pub pid: u32,
    pub parent: u32,
    pub exe: String,
}

fn is_game(p: &ProcessEntry) -> bool {
    p.exe.eq_ignore_ascii_case(GAME_EXE)
}

/// The game under `wrapper`: its child `arma3server_x64.exe`, else FireDaemon's registry PID
/// if that process exists, is the game (a stale PID may now belong to anything) and isn't
/// the child of another living process (another service's game).
pub(crate) fn pick_game(
    procs: &[ProcessEntry],
    wrapper: u32,
    registry_pid: Option<u32>,
) -> Option<u32> {
    procs
        .iter()
        .find(|p| p.parent == wrapper && is_game(p))
        .or_else(|| {
            let pid = registry_pid?;
            procs.iter().find(|p| {
                p.pid == pid
                    && is_game(p)
                    && (p.parent == wrapper || !procs.iter().any(|q| q.pid == p.parent))
            })
        })
        .map(|p| p.pid)
}

/// FireDaemon's `RuntimeInfo` key for `service`; `None` for a name that would leave the
/// service's own key (`\` or `/`).
pub(crate) fn registry_key(service: &ServiceId) -> Option<String> {
    let name = service.as_str();
    if name.contains(['\\', '/']) {
        return None;
    }
    Some(format!(
        r"SYSTEM\CurrentControlSet\Services\{name}\RuntimeInfo\ProcessInfo"
    ))
}

/// The game process, with its start time when it could be read.
pub(crate) fn game_process(pid: Option<u32>, start: io::Result<SystemTime>) -> Option<GameProcess> {
    pid.map(|pid| GameProcess {
        pid,
        started_at: start.ok(),
    })
}

/// A `FILETIME` (100 ns ticks since 1601) as a `SystemTime`; `None` before 1970.
pub(crate) fn filetime_to_system_time(ticks: u64) -> Option<SystemTime> {
    let since = ticks.checked_sub(FILETIME_UNIX_EPOCH)?;
    let nanos = Duration::from_nanos(since % 10_000_000 * 100);
    Some(UNIX_EPOCH + Duration::from_secs(since / 10_000_000) + nanos)
}

/// `MIB_UDPROW_OWNER_PID::dwLocalPort`: the low 16 bits, in network byte order.
pub(crate) fn udp_local_port(raw: u32) -> u16 {
    u16::from_be((raw & 0xFFFF) as u16)
}

/// A file-system error as a `HostError` naming the path.
pub(crate) fn io_error(e: &io::Error, path: &WinPath) -> HostError {
    match e.kind() {
        io::ErrorKind::NotFound => HostError::NotFound(path.as_str().to_owned()),
        io::ErrorKind::PermissionDenied => HostError::AccessDenied(path.as_str().to_owned()),
        _ => HostError::Io(format!("{}: {e}", path.as_str())),
    }
}

/// A name added to or removed from a watched directory, or "changes were lost".
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum DirChange {
    /// Created, or renamed to this name.
    Added(String),
    /// Deleted, or renamed away from this name.
    Removed(String),
    /// The change buffer overflowed: re-read the directory.
    Overflow,
}

const FILE_ACTION_ADDED: u32 = 1;
const FILE_ACTION_REMOVED: u32 = 2;
const FILE_ACTION_RENAMED_OLD_NAME: u32 = 4;
const FILE_ACTION_RENAMED_NEW_NAME: u32 = 5;

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    let b = bytes.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

/// The `FILE_NOTIFY_INFORMATION` records `ReadDirectoryChangesW` filled `bytes` with. No bytes
/// means the system's buffer overflowed. Stops at the first malformed record.
pub(crate) fn parse_dir_changes(bytes: &[u8]) -> Vec<DirChange> {
    if bytes.is_empty() {
        return vec![DirChange::Overflow];
    }
    let mut out = Vec::new();
    let mut at = 0usize;
    while let (Some(next), Some(action), Some(len)) = (
        u32_at(bytes, at),
        u32_at(bytes, at + 4),
        u32_at(bytes, at + 8),
    ) {
        let start = at + 12;
        let Some(name) = usize::try_from(len)
            .ok()
            .and_then(|len| bytes.get(start..start.checked_add(len)?))
        else {
            break;
        };
        let units: Vec<u16> = name
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        let name = String::from_utf16_lossy(&units);
        match action {
            FILE_ACTION_ADDED | FILE_ACTION_RENAMED_NEW_NAME => out.push(DirChange::Added(name)),
            FILE_ACTION_REMOVED | FILE_ACTION_RENAMED_OLD_NAME => {
                out.push(DirChange::Removed(name));
            }
            _ => {}
        }
        if next == 0 {
            break;
        }
        let Some(n) = usize::try_from(next).ok().and_then(|n| at.checked_add(n)) else {
            break;
        };
        at = n;
    }
    out
}

/// Every `SERVICE_NOTIFY_*` state bit except the one for `state` (`dwCurrentState`, 1–7):
/// registering for the current state would fire at once, again and again.
pub(crate) fn notify_mask_except(state: u32) -> u32 {
    const ALL: u32 = 0x7F;
    match state {
        1..=7 => ALL & !(1 << (state - 1)),
        _ => ALL,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id() -> ServiceId {
        ServiceId::try_from("X").unwrap()
    }

    /// One `FILE_NOTIFY_INFORMATION` record, padded to a DWORD boundary.
    fn record(action: u32, name: &str, last: bool) -> Vec<u8> {
        let name: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let len = (12 + name.len()).next_multiple_of(4);
        let mut out = Vec::new();
        let next = if last { 0 } else { u32::try_from(len).unwrap() };
        out.extend_from_slice(&next.to_le_bytes());
        out.extend_from_slice(&action.to_le_bytes());
        out.extend_from_slice(&u32::try_from(name.len()).unwrap().to_le_bytes());
        out.extend_from_slice(&name);
        out.resize(len, 0);
        out
    }

    #[test]
    fn dir_changes_parse_every_record() {
        let mut bytes = record(1, "a.rpt", false);
        bytes.extend(record(3, "a.rpt", false));
        bytes.extend(record(4, "old.rpt", false));
        bytes.extend(record(5, "new.rpt", false));
        bytes.extend(record(2, "Ä.rpt", true));
        assert_eq!(
            parse_dir_changes(&bytes),
            vec![
                DirChange::Added("a.rpt".into()),
                DirChange::Removed("old.rpt".into()),
                DirChange::Added("new.rpt".into()),
                DirChange::Removed("Ä.rpt".into()),
            ]
        );
    }

    #[test]
    fn empty_dir_change_buffer_is_an_overflow() {
        assert_eq!(parse_dir_changes(&[]), vec![DirChange::Overflow]);
    }

    proptest::proptest! {
        #[test]
        fn dir_change_parser_never_panics(bytes in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..200)) {
            let _ = parse_dir_changes(&bytes);
        }
    }

    #[test]
    fn notify_mask_leaves_out_the_current_state() {
        // SERVICE_NOTIFY_* for all seven states is 0x7F.
        assert_eq!(notify_mask_except(1), 0x7E);
        assert_eq!(notify_mask_except(4), 0x77);
        assert_eq!(notify_mask_except(7), 0x3F);
        assert_eq!(notify_mask_except(0), 0x7F);
        assert_eq!(notify_mask_except(99), 0x7F);
    }

    fn proc(pid: u32, parent: u32, exe: &str) -> ProcessEntry {
        ProcessEntry {
            pid,
            parent,
            exe: exe.into(),
        }
    }

    #[test]
    fn service_errors_map_one_to_one() {
        let e = |code| service_error(code, &id(), "msg");
        assert_eq!(e(Some(1060)), HostError::UnknownService(id()));
        assert_eq!(e(Some(1058)), HostError::Disabled);
        assert_eq!(e(Some(1056)), HostError::NotStopped);
        assert_eq!(e(Some(1062)), HostError::NotActive);
        assert_eq!(e(Some(1061)), HostError::CannotAcceptControl);
        assert_eq!(e(Some(5)), HostError::AccessDenied("X".into()));
        assert_eq!(
            e(Some(1069)),
            HostError::Io("service `X`: Windows error 1069".into())
        );
        assert_eq!(e(None), HostError::Io("msg".into()));
    }

    #[test]
    fn states_and_start_modes() {
        let states = [
            (1, ScmState::Stopped),
            (2, ScmState::StartPending),
            (3, ScmState::StopPending),
            (4, ScmState::Running),
            (5, ScmState::StartPending),
            (6, ScmState::Running),
            (7, ScmState::Running),
            (99, ScmState::Stopped),
        ];
        for (raw, state) in states {
            assert_eq!(scm_state(raw), state, "state {raw}");
        }
        let modes = [
            (0, StartMode::Auto),
            (1, StartMode::Auto),
            (2, StartMode::Auto),
            (3, StartMode::Manual),
            (4, StartMode::Disabled),
            (99, StartMode::Manual),
        ];
        for (raw, mode) in modes {
            assert_eq!(start_mode(raw), mode, "start type {raw}");
        }
    }

    #[test]
    fn a_pending_service_keeps_its_process() {
        assert_eq!(
            service_status(3, 4000, 3),
            ServiceStatus {
                state: ScmState::StopPending,
                start_mode: StartMode::Manual,
                pid: Some(4000),
            }
        );
        assert_eq!(service_status(2, 4000, 2).pid, Some(4000));
        assert_eq!(service_status(1, 0, 4).pid, None);
    }

    #[test]
    fn child_of_the_wrapper_wins() {
        let procs = [
            proc(4000, 100, "ARMA3SERVER_X64.EXE"),
            proc(4004, 100, "conhost.exe"),
            proc(9, 7, "arma3server_x64.exe"),
        ];
        assert_eq!(pick_game(&procs, 100, Some(9)), Some(4000));
    }

    #[test]
    fn registry_pid_is_the_fallback() {
        let procs = [proc(16928, 7, "arma3server_x64.exe")];
        assert_eq!(pick_game(&procs, 100, Some(16928)), Some(16928));
        assert_eq!(pick_game(&procs, 100, None), None);
    }

    #[test]
    fn registry_pid_of_another_wrappers_game_is_rejected() {
        let procs = [
            proc(10, 1, "FireDaemon.exe"),
            proc(20, 1, "FireDaemon.exe"),
            proc(30, 20, "arma3server_x64.exe"),
        ];
        assert_eq!(pick_game(&procs, 10, Some(30)), None);
    }

    #[test]
    fn registry_pid_with_dead_parent_is_kept() {
        let procs = [
            proc(10, 1, "FireDaemon.exe"),
            proc(30, 99, "arma3server_x64.exe"),
        ];
        assert_eq!(pick_game(&procs, 10, Some(30)), Some(30));
    }

    #[test]
    fn registry_key_refuses_separators() {
        let id = |s: &str| ServiceId::try_from(s).unwrap();
        assert_eq!(registry_key(&id(r"a\b")), None);
        assert_eq!(registry_key(&id("a/b")), None);
        assert_eq!(
            registry_key(&id("TSS-HC1")).as_deref(),
            Some(r"SYSTEM\CurrentControlSet\Services\TSS-HC1\RuntimeInfo\ProcessInfo")
        );
    }

    #[test]
    fn registry_pid_of_another_exe_is_ignored() {
        let procs = [proc(16928, 7, "notepad.exe")];
        assert_eq!(pick_game(&procs, 100, Some(16928)), None);
        assert_eq!(pick_game(&procs, 100, Some(4)), None);
    }

    #[test]
    fn start_time_error_gives_none() {
        assert_eq!(
            game_process(
                Some(4),
                Err(io::Error::from(io::ErrorKind::PermissionDenied))
            ),
            Some(GameProcess {
                pid: 4,
                started_at: None
            })
        );
        assert_eq!(
            game_process(Some(4), Ok(UNIX_EPOCH)),
            Some(GameProcess {
                pid: 4,
                started_at: Some(UNIX_EPOCH)
            })
        );
        assert_eq!(game_process(None, Ok(UNIX_EPOCH)), None);
    }

    #[test]
    fn filetime_epochs() {
        assert_eq!(
            filetime_to_system_time(116_444_736_000_000_000),
            Some(UNIX_EPOCH)
        );
        assert_eq!(
            filetime_to_system_time(116_444_736_010_000_000),
            Some(UNIX_EPOCH + Duration::from_secs(1))
        );
        assert_eq!(filetime_to_system_time(0), None);
    }

    #[test]
    fn udp_ports_are_big_endian() {
        assert_eq!(udp_local_port(0x0000_1B09), 2331);
        assert_eq!(udp_local_port(0xFFFF_1B09), 2331);
    }

    #[test]
    fn io_errors_name_the_path() {
        let path = WinPath::parse(r"C:\Games\a.rpt").unwrap();
        assert_eq!(
            io_error(&io::Error::from(io::ErrorKind::NotFound), &path),
            HostError::NotFound(r"C:\Games\a.rpt".into())
        );
        assert_eq!(
            io_error(&io::Error::from(io::ErrorKind::PermissionDenied), &path),
            HostError::AccessDenied(r"C:\Games\a.rpt".into())
        );
        assert!(matches!(
            io_error(&io::Error::other("boom"), &path),
            HostError::Io(m) if m.contains(r"C:\Games\a.rpt") && m.contains("boom")
        ));
    }
}
