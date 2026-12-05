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
/// if that process exists and is the game (a stale PID may now belong to anything).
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
            procs.iter().find(|p| p.pid == pid && is_game(p))
        })
        .map(|p| p.pid)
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

#[cfg(test)]
mod tests {
    use super::*;

    fn id() -> ServiceId {
        ServiceId::try_from("X").unwrap()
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
