# G7 Windows backend: design (short)

Issue: #7. Parent: `2026-12-04-gameserver-panel-design.md` (tss-page) §6.3 (privileges), §7.2 (`host`), "Game PID and current RPT"; #6 design (the port and mock).

**Intent.** The real `HostBackend` on the Windows host, so everything #9–#12 build and test against the mock works unchanged on the host. The agent runs unprivileged (virtual account `NT SERVICE\tss-gameserver-agent`); Arma runs as LocalSystem under FireDaemon.

**Goals.**
- `WindowsHost` implementing `HostBackend`.
- Services through the `windows-service` crate: `status` (`query_status` + `query_config`, numeric states only, never display text), `start`, `stop`. Each service is opened with only the rights the call needs (status: `QUERY_STATUS | QUERY_CONFIG`; start: `START`; stop: `STOP`). Windows errors map one to one onto `HostError` (`ERROR_SERVICE_DOES_NOT_EXIST` → `UnknownService`, `ERROR_SERVICE_DISABLED` → `Disabled`, `ERROR_SERVICE_ALREADY_RUNNING` → `NotStopped`, `ERROR_SERVICE_NOT_ACTIVE` → `NotActive`, `ERROR_SERVICE_CANNOT_ACCEPT_CTRL` → `CannotAcceptControl`, `ERROR_ACCESS_DENIED` → `AccessDenied`). `services()` enumerates with `EnumServicesStatusExW` (not in `windows-service`) and reads each config; a service whose config can't be read (access denied, or deleted between enumeration and query) is left out rather than failing the whole list, since `ServiceInfo` has no "unknown" start mode or path; `discover`, the caller that needs every service, runs elevated. (Changed while planning: the approved text said "listed with what is known".)
- Game process: the child `arma3server_x64.exe` (case-insensitive) of the wrapper PID, from a Toolhelp snapshot; if none, FireDaemon's `HKLM\SYSTEM\CurrentControlSet\Services\<name>\RuntimeInfo\ProcessInfo\ProcessID` (fixture `scm/firedaemon-runtimeinfo-TSS-HC1.txt`), used only if that PID exists and is an `arma3server_x64.exe`. Start time from `GetProcessTimes` with `PROCESS_QUERY_LIMITED_INFORMATION`.
- `udp_port_in_use` from `GetExtendedUdpTable` (IPv4 and IPv6).
- `open_shared` with std `OpenOptionsExt::share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)`; `list_dir` with `std::fs::read_dir` (files only). No `unsafe` for either.
- A2S in a platform-independent `crates/host/src/a2s.rs`: A2S_INFO request, the challenge round-trip (`0x41` → resend with the 4 bytes) when asked for one, and a parser, behind a small UDP exchange trait so it is tested on Linux with a fake responder. One-second total timeout; `None` on timeout.
- All raw Win32 calls (enumeration, Toolhelp, process times, UDP table, registry) in `crates/host/src/windows/ffi.rs`, with safe wrappers; the other Windows modules have no `unsafe`.

**Decided (owner approved).**
- `windows-service` for services (A): a widely used safe wrapper, and it provides the dispatcher the test service needs. Cost: a second `windows-sys` version (0.61 beside our 0.101) on Windows builds; `cargo deny` only warns.
- A tiny workspace crate `crates/test-service` (a service that only answers start and stop) for the acceptance test; it depends on no workspace crate and is added to the `xtask/src/arch.rs` table and the AGENTS.md crate tables. Tests that install services need admin: they are `#[ignore]`d by default with a reason, and the Windows CI job (admin) runs them explicitly (`--run-ignored all` for that test binary). On a dev box they run only when asked, in an elevated shell.
- Port changes, made in the trait and the mock in this issue:
  - `GameProcess::started_at` becomes `Option<SystemTime>`: the unprivileged agent may not be able to read a LocalSystem process's start time (parent design); #10 then picks the newest RPT.
  - `A2sInfo` gains `mission: String`, the A2S "game" field. Arma puts its state there while waiting (`Waiting`) and the mission name while one runs; the map field is empty while waiting (capture `fixtures/a2s/arma-info-waiting.bin`, 2026-12-05, Arma 2.22.154045). The mock returns a mission.

**The capture** (`fixtures/a2s/arma-info-waiting.bin`, 232 bytes, from 127.0.0.1:2331): no challenge was asked for; header `I`, protocol 17, name `=TSS= Combat Server - www.tactical-stealth-squad.de @ Joined Se` (cut at 63 bytes), map empty, folder `Arma3`, game `Waiting`, 0/64 players, server type `d`, environment `w`, password-protected, version `2.22.154045`, EDF `0xB1` (port 2330, Steam ID, keywords, game ID 107410). The parser must accept it and must also accept a reply with any EDF subset, or none.

**Acceptance.** On windows-latest: install the test service, query (Stopped, Manual), start (Running, PID), stop (Stopped), delete. Opening a file another handle is writing to works, and reads see appended data; deleting it while open works. Toolhelp finds a spawned child of the test process by name. `udp_port_in_use` is true for a port a test socket bound and false after it closes. On Linux: the A2S parser passes against the capture, plus round-trips with and without a challenge against a fake responder, and truncated or malformed replies give an error, never a panic (proptest).

**Non-goals.** Wiring `WindowsHost` into `agent run` (#9/#13). Granting service permissions (#8). Installing the agent as a service (#13). Picking the current RPT (#10).

**Anti-goals.** `unsafe` outside `ffi.rs`. Reading SCM display text or localized strings. A dummy-service test that leaves a service installed when it fails (cleanup on drop). Asking for more rights than the call needs (the agent only gets `QUERY_STATUS | START | STOP | INTERROGATE`, plus the default `QUERY_CONFIG`).

**Approaches.** Services: (A, chosen) `windows-service`; (B) raw `windows-sys` calls in `ffi.rs`: no extra dependency, ~300 more lines of our own `unsafe`, and the test service would need the same. Admin-only tests: (A, chosen) ignored by default, run explicitly in CI; (B) always run and fail when not elevated: honest, but a plain `cargo nextest` on a Windows dev box goes red.

**Left to the builder.** Module split under `windows/`, the UDP trait's shape, how the test service is located from the test (build path), the exact Win32 error-to-`Io` messages.
