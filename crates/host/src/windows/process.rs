//! The game process under a service's wrapper.

use std::io;
use std::time::SystemTime;

use agent_protocol::ServiceId;

use super::ffi;
use crate::windows_rules::{filetime_to_system_time, game_process as combine, pick_game};
use crate::{GameProcess, HostError};

/// The wrapper's child `arma3server_x64.exe`, else FireDaemon's `RuntimeInfo` PID.
pub(super) fn game_process(
    service: &ServiceId,
    wrapper: Option<u32>,
) -> Result<Option<GameProcess>, HostError> {
    let Some(wrapper) = wrapper else {
        return Ok(None);
    };
    let procs = ffi::process_snapshot().map_err(|e| HostError::Io(format!("process list: {e}")))?;
    let key = format!(
        r"SYSTEM\CurrentControlSet\Services\{}\RuntimeInfo\ProcessInfo",
        service.as_str()
    );
    // Only a fallback: an unreadable key is the same as none.
    let registry = ffi::registry_dword(&key, "ProcessID").ok().flatten();
    let pid = pick_game(&procs, wrapper, registry);
    let start = pid.map_or_else(|| Err(io::ErrorKind::NotFound.into()), start_time);
    Ok(combine(pid, start))
}

fn start_time(pid: u32) -> io::Result<SystemTime> {
    let ticks = ffi::process_start_ticks(pid)?;
    filetime_to_system_time(ticks).ok_or_else(|| io::Error::other("start time before 1970"))
}

#[cfg(test)]
mod tests {
    use std::process::Command;
    use std::time::Duration;

    use super::*;

    #[test]
    fn snapshot_finds_our_child() {
        let mut child = Command::new("ping.exe")
            .args(["-n", "3", "127.0.0.1"])
            .spawn()
            .unwrap();
        let procs = ffi::process_snapshot().unwrap();
        let entry = procs.iter().find(|p| p.pid == child.id()).unwrap();
        assert_eq!(entry.parent, std::process::id());
        assert!(entry.exe.eq_ignore_ascii_case("PING.EXE"));
        let started = start_time(child.id()).unwrap();
        let age = SystemTime::now()
            .duration_since(started)
            .unwrap_or_default();
        assert!(age < Duration::from_secs(60));
        child.kill().unwrap();
        child.wait().unwrap();
    }
}
