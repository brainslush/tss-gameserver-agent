# G7 Windows backend — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A real `HostBackend` for the Windows host (`WindowsHost`), a platform-independent A2S client, and the two port changes the host forces (issue #7).

**Architecture:** Decisions on raw Windows facts (error codes, state numbers, which process is the game, UDP port byte order, FILETIME) live in a platform-independent `windows_rules` module tested on Linux. `windows/` gathers the facts: services through `windows-service`, the rest through safe wrappers in `windows/ffi.rs`, files through std. A2S is plain UDP behind a `UdpExchange` trait. A tiny `agent-test-service` crate is the dummy service for the admin-only SCM test.

**Tech Stack:** `windows-service = "0.8"` (new, `cfg(windows)`), `windows-sys` 0.101 (more features), std `OpenOptionsExt::share_mode`, proptest.

**Spec:** `docs/superpowers/specs/2026-12-05-g7-windows-backend-design.md`

## Global Constraints

- `unsafe` only in `crates/host/src/windows/ffi.rs`; every `unsafe` block has a `// SAFETY:` comment; ffi exposes safe functions only.
- Never parse localized Windows text: numeric states and error codes only.
- Open each service with only the rights the call needs: status `SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG`, start `SERVICE_START`, stop `SERVICE_STOP`; the manager with `SC_MANAGER_CONNECT` (plus `SC_MANAGER_ENUMERATE_SERVICE` for `services()`).
- Error mapping: 1060 `ERROR_SERVICE_DOES_NOT_EXIST` → `UnknownService`, 1058 `ERROR_SERVICE_DISABLED` → `Disabled`, 1056 `ERROR_SERVICE_ALREADY_RUNNING` → `NotStopped`, 1062 `ERROR_SERVICE_NOT_ACTIVE` → `NotActive`, 1061 `ERROR_SERVICE_CANNOT_ACCEPT_CTRL` → `CannotAcceptControl`, 5 `ERROR_ACCESS_DENIED` → `AccessDenied(<service name>)`, anything else → `Io`.
- Never kill `arma3server_x64.exe`; no code path terminates a process except the test's own children.
- Windows-only tests are `#[cfg(windows)]`; admin-only tests are additionally `#[ignore = "needs admin; CI runs it"]`.
- `mise run check` (incl. `check:clippy-windows`, which lints `cfg(windows)` code and tests for the msvc target) is the local gate. Windows tests can't run on this Linux machine: they run in the Windows CI job.

## Review Focus

1. **Service names with spaces** (`TSS Combat Server`). Expected: status/start/stop work by name. Test in Task 5: the test service is installed as `tss agent test <pid>`.
2. **A stale FireDaemon registry PID that now belongs to another process.** Expected: rejected, `game_process` returns `None`. Test in Task 3 (`registry_pid_of_another_exe_is_ignored`).
3. **A game process whose start time can't be read.** Expected: `GameProcess { started_at: None }`, not an error. Test in Task 3 (`start_time_error_gives_none`, on the pure combinator).
4. **A log deleted or renamed while open, and one still growing.** Expected: reads continue; appended bytes appear. Test in Task 4.
5. **An A2S responder that challenges forever, or answers with junk.** Expected: no hang beyond the 1 s total; junk → error, silence → `None`. Test in Task 2.

---

### Task 1: Port changes — optional start time, A2S mission

**Files:** Modify `crates/host/src/port.rs`, `crates/host/src/mock/mod.rs`, `crates/host/src/mock/services.rs`, `crates/host/tests/mock_services.rs`.

**Interfaces — Produces:**
- `GameProcess { pub pid: u32, pub started_at: Option<SystemTime> }` (doc: `None` when the agent may not read the start time of a process owned by another account).
- `A2sInfo { pub map: String, pub mission: String, pub players: u8, pub max_players: u8 }` (doc: `mission` is A2S's "game" field; Arma puts `Waiting` there while no mission runs and the mission name while one does; `map` is empty while waiting).
- Mock: `started_at: Some(..)`; online A2S answer gains `mission: "Waiting"` (const `A2S_MISSION`).

- [ ] **Step 1: Update the tests first.** In `crates/host/tests/mock_services.rs` change the start-time assertion to `assert_eq!(game.started_at, Some(t0 + secs(1)));` and the A2S assertion(s) to expect `mission: "Waiting".into()`.
- [ ] **Step 2: Run** `mise exec -- cargo nextest run -p agent-host`. Expected: compile errors (`started_at` type, missing field `mission`).
- [ ] **Step 3: Change the types and the mock** as in Interfaces. Internally the mock keeps a `SystemTime` and wraps it where it builds `GameProcess` (`mock/services.rs` and `mock/mod.rs` use of `game.started_at` for RPT names reads the inner value; the mock always has one).
- [ ] **Step 4: Run** `mise run check`. Expected: exit 0.
- [ ] **Step 5: Commit** "Make the game start time optional and add the A2S mission".

### Task 2: A2S client

**Files:** Create `crates/host/src/a2s.rs`, `fixtures/a2s/arma-info-waiting.bin` (already in the tree, from the spec), `crates/host/tests/a2s.rs`; modify `crates/host/src/lib.rs` (`pub mod a2s;`), `fixtures/README.md` (one line for `a2s/`).

**Interfaces — Produces** (`agent_host::a2s`):
- `pub const TIMEOUT: Duration = Duration::from_secs(1);`
- `pub enum A2sError { Truncated, NotInfo(u8), BadHeader }` + `Display` + `Error`.
- `pub fn parse_info(reply: &[u8]) -> Result<A2sInfo, A2sError>`: `FF FF FF FF`, `0x49`, protocol `u8`, name, map, folder, game (NUL-terminated, lossy UTF-8), id `u16` LE, players, max players, bots, server type, environment, visibility, VAC (`u8` each), version (NUL-terminated). Bytes after the version (EDF) are ignored. Header other than `FF FF FF FF` → `BadHeader` (this covers split replies `FE FF FF FF`); type byte other than `0x49` → `NotInfo(b)`; running out → `Truncated`.
- `pub trait UdpExchange { fn send(&mut self, data: &[u8]) -> io::Result<()>; fn recv(&mut self, buf: &mut [u8], timeout: Duration) -> io::Result<Option<usize>>; }` (`Ok(None)` on timeout).
- `pub struct StdUdp(UdpSocket)` with `pub fn connect(addr: SocketAddr) -> io::Result<Self>` (binds `0.0.0.0:0` or `[::]:0` to match, then `connect`s) implementing `UdpExchange` via `set_read_timeout`; `WouldBlock`/`TimedOut` → `Ok(None)`.
- `pub fn query_info(udp: &mut impl UdpExchange, total: Duration) -> Result<Option<A2sInfo>, QueryError>` with `pub enum QueryError { Io(io::Error), Reply(A2sError) }`: send `FF FF FF FF 54 "Source Engine Query\0"`; on a reply with type `0x41` and 4 more bytes, resend the request with those 4 bytes appended (at most twice in all; a third challenge → `Ok(None)`); every `recv` gets the time left of `total`; time used up → `Ok(None)`.

- [ ] **Step 1: Write the failing tests** in `crates/host/tests/a2s.rs`:
  - `parses_the_arma_capture`: `parse_info(include_bytes!("../../../fixtures/a2s/arma-info-waiting.bin"))` == `A2sInfo { map: "".into(), mission: "Waiting".into(), players: 0, max_players: 64 }`.
  - `edf_is_optional`: the capture cut right after the version's NUL parses to the same value.
  - `errors_are_typed`: capture[..20] → `Truncated`; byte 4 set to `0x41` → `NotInfo(0x41)`; byte 0 set to `0xFE` → `BadHeader`.
  - `parse_never_panics` (proptest): random `Vec<u8>` up to 300 bytes, and the capture with one random byte changed or truncated at a random length — `parse_info` returns without panicking.
  - A scripted `FakeUdp { replies: VecDeque<Option<Vec<u8>>>, sent: Vec<Vec<u8>> }`:
    - `answers_without_challenge`: one reply (the capture) → `Ok(Some(..))`, one request sent.
    - `answers_after_a_challenge`: replies `FF FF FF FF 41 01 02 03 04`, then the capture → `Ok(Some(..))`; the second request ends with `01 02 03 04`.
    - `endless_challenges_give_none`: three challenge replies → `Ok(None)`, three requests sent.
    - `silence_gives_none`: replies `[None]` → `Ok(None)`.
    - `junk_is_an_error`: reply `b"hello"` → `Err(QueryError::Reply(_))`.
  - `real_socket_round_trip`: a `UdpSocket` on `127.0.0.1:0` in a thread answers the first datagram with a challenge and the second with the capture; `query_info(&mut StdUdp::connect(addr)?, TIMEOUT)` → `Some`; and a bound socket that never answers → `Ok(None)` in under 1.5 s.
- [ ] **Step 2: Run** `mise exec -- cargo nextest run -p agent-host --test a2s`. Expected: compile error (no module `a2s`).
- [ ] **Step 3: Implement** `a2s.rs` as in Interfaces.
- [ ] **Step 4: Run** the tests. Expected: all pass. Then `mise run check`: exit 0.
- [ ] **Step 5: Commit** "Add the A2S info client with the challenge round-trip".

### Task 3: Windows rules (platform-independent)

**Files:** Create `crates/host/src/windows_rules.rs` (compiled on all platforms; `mod windows_rules;` in `lib.rs`, `pub(crate)`; module doc: "Decisions the Windows backend takes on raw Windows facts; platform-independent so they're tested on Linux").

**Interfaces — Produces** (`pub(crate)`):
- `service_error(code: Option<i32>, service: &ServiceId, message: &str) -> HostError` — the Global Constraints table; `Io` carries `message`.
- `scm_state(raw: u32) -> ScmState`: 1 Stopped, 2 StartPending, 3 StopPending, 4 Running, 5 ContinuePending → StartPending, 6 PausePending → Running, 7 Paused → Running, other → Stopped.
- `start_mode(raw: u32) -> StartMode`: 0 boot, 1 system, 2 auto → Auto; 3 → Manual; 4 → Disabled; other → Manual.
- `struct ProcessEntry { pub pid: u32, pub parent: u32, pub exe: String }`.
- `GAME_EXE: &str = "arma3server_x64.exe"`.
- `pick_game(procs: &[ProcessEntry], wrapper: u32, registry_pid: Option<u32>) -> Option<u32>`: the first entry with `parent == wrapper` and `exe` equal to `GAME_EXE` ignoring ASCII case; else `registry_pid` if an entry with that pid has exe `GAME_EXE`; else `None`.
- `game_process(pid: Option<u32>, start: io::Result<SystemTime>) -> Option<GameProcess>`: `None` without a pid; a start-time error gives `started_at: None`.
- `filetime_to_system_time(ticks: u64) -> Option<SystemTime>` (100 ns since 1601-01-01; `None` before 1970).
- `udp_local_port(raw: u32) -> u16`: the low 16 bits in network byte order → host order.
- `io_error(e: &io::Error, path: &WinPath) -> HostError`: `NotFound` → `NotFound(path)`, `PermissionDenied` → `AccessDenied(path)`, else `Io("<path>: <e>")`.

- [ ] **Step 1: Write the failing unit tests** in the module:
  - `service_errors_map_one_to_one`: each code in the table → its variant; `Some(5)` → `AccessDenied("X")`; `Some(1234)` and `None` → `Io(msg)`.
  - `states_and_start_modes`: every raw value above.
  - `child_of_the_wrapper_wins` (wrapper 100; procs `{4000,100,"ARMA3SERVER_X64.EXE"}`, `{4004,100,"conhost.exe"}`; registry `Some(9)`) → `Some(4000)`.
  - `registry_pid_is_the_fallback` (no child; `{16928,7,"arma3server_x64.exe"}`; registry `Some(16928)`) → `Some(16928)`.
  - `registry_pid_of_another_exe_is_ignored` (`{16928,7,"notepad.exe"}`) → `None`; registry pid not in the list → `None`.
  - `start_time_error_gives_none`: `game_process(Some(4), Err(io::Error::from(io::ErrorKind::PermissionDenied)))` == `Some(GameProcess { pid: 4, started_at: None })`; `game_process(None, Ok(UNIX_EPOCH))` == `None`.
  - `filetime_epochs`: `116_444_736_000_000_000` → `Some(UNIX_EPOCH)`; `+ 10_000_000` → `UNIX_EPOCH + 1 s`; `0` → `None`.
  - `udp_ports_are_big_endian`: `udp_local_port(0x0000_1B09)` == `2331`; high bits ignored (`0xFFFF_1B09` → `2331`).
  - `io_errors_name_the_path`.
- [ ] **Step 2: Run** `mise exec -- cargo nextest run -p agent-host windows_rules`. Expected: compile errors.
- [ ] **Step 3: Implement.** If clippy flags items as dead code on Linux (only `windows/` uses them), put `#[cfg_attr(not(windows), allow(dead_code))]` on the module declaration — not on items.
- [ ] **Step 4: Run** the tests, then `mise run check`. Expected: pass, exit 0.
- [ ] **Step 5: Commit** "Add the Windows backend's platform-independent rules".

### Task 4: WindowsHost — files, ports, processes, services

**Files:** Modify `crates/host/src/windows/ffi.rs`, `crates/host/src/windows/mod.rs`, `crates/host/src/lib.rs` (`#[cfg(windows)] pub use windows::WindowsHost;`), `crates/host/Cargo.toml`, `Cargo.toml` (workspace `windows-service = "0.8"`); create `crates/host/src/windows/{scm,process,ports,files}.rs`, `crates/host/tests/windows_host.rs` (`#![cfg(windows)]`).

**Interfaces:**
- Consumes: Task 3's rules; Task 2's `a2s::{query_info, StdUdp, TIMEOUT}`; Task 1's types.
- Produces: `pub struct WindowsHost` (`Default`, `pub fn new() -> Self`; holds no handles — each call opens what it needs) implementing `HostBackend` with `type File = std::fs::File`.
- ffi (all `pub(crate)`, safe signatures):
  - `enum_services() -> io::Result<Vec<(String, u32, Option<u32>)>>` — `EnumServicesStatusExW(SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL)` with the resume handle loop; (name, raw state, pid when non-zero).
  - `process_snapshot() -> io::Result<Vec<ProcessEntry>>` — `CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS)`, `Process32FirstW/NextW`.
  - `process_start_ticks(pid: u32) -> io::Result<u64>` — `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)`, `GetProcessTimes`, creation `FILETIME` as `u64`; handle closed via `OwnedHandle`.
  - `udp_local_ports() -> io::Result<Vec<u32>>` — `GetExtendedUdpTable(UDP_TABLE_OWNER_PID)` for `AF_INET` and `AF_INET6`, grow-and-retry on `ERROR_INSUFFICIENT_BUFFER`; raw `dwLocalPort` values.
  - `registry_dword(key: &str, value: &str) -> io::Result<Option<u32>>` — `RegGetValueW(HKEY_LOCAL_MACHINE, key, value, RRF_RT_REG_DWORD)`; `ERROR_FILE_NOT_FOUND` → `Ok(None)`.
- Behaviour:
  - `status`: open with the status rights; `query_status` (state via `scm_state(raw)`, `process_id`) + `query_config` (`start_mode(raw)`).
  - `services`: `enum_services`, then per name `query_config` for start mode and `path_name` (the configured binary path as a string); per-service `AccessDenied` or `UnknownService` → skip; names that aren't valid `ServiceId`s → skip.
  - `start` / `stop`: open with only that right; `start(&[] as &[&OsStr])`; `stop()` result discarded beyond errors.
  - `game_process`: wrapper pid from `status`; `None` → `Ok(None)`; else `pick_game(snapshot, wrapper, registry_dword("SYSTEM\\CurrentControlSet\\Services\\<name>\\RuntimeInfo\\ProcessInfo", "ProcessID"))` then `game_process(pid, start time via process_start_ticks + filetime_to_system_time)`.
  - `udp_port_in_use`: any `udp_local_port(raw) == port`.
  - `list_dir`: `read_dir` on the `WinPath`'s string, files only, `(name, len, modified)`; errors via `io_error`.
  - `open_shared`: `OpenOptions::new().read(true).share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)`.
  - `a2s_info`: `StdUdp::connect(addr)` (error → `Io`), `query_info(.., a2s::TIMEOUT)`; `QueryError::Reply(e)` → `Io("bad A2S reply from <addr>: <e>")`.
- Host `Cargo.toml` `cfg(windows)`: add `windows-service.workspace = true`; `windows-sys` features `Win32_System_Services`, `Win32_System_Diagnostics_ToolHelp`, `Win32_System_Threading`, `Win32_System_Registry`, `Win32_NetworkManagement_IpHelper`, `Win32_Networking_WinSock`.

- [ ] **Step 1: Write the failing tests** in `crates/host/tests/windows_host.rs` (no admin needed):
  - `open_shared_reads_while_another_handle_writes`: temp file opened for write (std, default sharing allows read+write) with `"a\r\n"`; `open_shared` reads it; writer appends `"b\r\n"`; reading on from the same handle gives `"b\r\n"`.
  - `open_shared_survives_delete_and_rename`: open shared, `fs::rename` the file (succeeds), then `fs::remove_file` (succeeds), reading the handle still returns the content.
  - `list_dir_lists_files_only`: temp dir with `a.rpt` (3 bytes) and a subdir → one entry `a.rpt`, size 3; a missing dir → `HostError::NotFound(_)`.
  - `udp_port_in_use_sees_v4_and_v6`: bind `127.0.0.1:0` → its port is in use; drop → not in use (retry up to 1 s); bind `[::1]:0` → in use.
  - `unknown_service_is_typed`: `status` of `no-such-service-<pid>` → `UnknownService`.
  - `a_stock_service_has_a_status`: `status("EventLog")` → `Running`, `pid.is_some()`; and `services()` contains `EventLog` with a non-empty `path_name`.
  - `game_process_of_a_wrapper_without_game_is_none`: `game_process("EventLog")` → `Ok(None)` (svchost has no arma child, no RuntimeInfo key).
  - Unit test in `windows/process.rs`: `snapshot_finds_our_child`: spawn `ping.exe -n 3 127.0.0.1`; `process_snapshot()` has an entry with that pid, `parent == std::process::id()`, exe `PING.EXE` ignoring case; `process_start_ticks(child)` converts to a time within 60 s of now; kill and wait on the child.
- [ ] **Step 2: Run** `mise run check:clippy-windows`. Expected: compile errors (no `WindowsHost`).
- [ ] **Step 3: Implement** ffi wrappers and the modules as in Interfaces.
- [ ] **Step 4: Run** `mise run check`. Expected: exit 0 (the Windows tests compile under `check:clippy-windows`; they run in CI, see Task 5).
- [ ] **Step 5: Commit** "Add the Windows host backend".

### Task 5: Test service, admin SCM test, CI

**Files:** Create `crates/test-service/{Cargo.toml,src/main.rs}`, `crates/host/tests/windows_scm.rs` (`#![cfg(windows)]`); modify `xtask/src/arch.rs` (`("agent-test-service", &[])`, array length 6), `AGENTS.md` (both tables), `.github/workflows/ci.yml` (the Windows job; find the file name with `ls .github/workflows`).

**Interfaces:**
- `agent-test-service` package, binary `tss-test-service`: on Windows, `service_dispatcher::start` with whatever name it is started under (`windows_service::define_windows_service!`), reports Running with `ServiceControlAccept::STOP`, and on Stop reports Stopped and exits; on other platforms `main` prints "Windows only" and exits 1. Deps: `windows-service` under `cfg(windows)` only.
- The SCM test finds the binary as `std::env::current_exe()?.parent()?.parent()?.join("tss-test-service.exe")` (`target/<profile>/deps/…` → `target/<profile>/`) and fails with "build agent-test-service first" if missing.

- [ ] **Step 1: Write the failing test** `crates/host/tests/windows_scm.rs`, one `#[test] #[ignore = "needs admin; CI runs it"] fn install_query_start_stop()`:
  - Installs `tss agent test <pid>` (`ServiceManager` with `CREATE_SERVICE`; own process, demand start, `LocalSystem`), held by a guard whose `Drop` stops (ignoring errors), waits up to 5 s for Stopped and deletes the service.
  - `WindowsHost::new().status(id)` == `ServiceStatus { state: Stopped, start_mode: Manual, pid: None }`.
  - `stop(id)` → `Err(NotActive)`.
  - `start(id)`, then poll `status` up to 10 s → `Running` with `pid.is_some()`; `start(id)` again → `Err(NotStopped)`.
  - `services()` contains the name.
  - `stop(id)`, poll up to 10 s → `Stopped`, `pid: None`.
  - Set start type to Disabled via the test's own handle (`change_config`), then `start(id)` → `Err(Disabled)`.
- [ ] **Step 2: Run** `mise run check:clippy-windows`. Expected: compile errors (no binary crate / missing items).
- [ ] **Step 3: Implement** the test-service crate; add it to `xtask/src/arch.rs` and AGENTS.md; in the CI Windows job, after the existing nextest step, add:
  ```yaml
      - run: cargo build -p agent-test-service --locked
      # Admin-only tests (the runner is elevated): install a dummy service, query, start, stop.
      - run: cargo nextest run -p agent-host --test windows_scm --locked --run-ignored all
  ```
  If the `unsafe_code` lint fires in `define_windows_service!`'s expansion inside `agent-test-service`, write a `Ruling:` and give that crate `unsafe_code = "deny"` with the expansion wrapped in a single `#[allow(unsafe_code)]` item, and add the crate's `main.rs` as a second allowed file in `xtask/src/unsafe_scan.rs` with its test updated — the lowest-cost way that keeps the rule visible.
- [ ] **Step 4: Run** `mise run check`. Expected: exit 0.
- [ ] **Step 5: Commit** "Add the dummy test service and the admin-only SCM test".
- [ ] **Step 6: Windows verification.** The Windows tests have only been compiled. Ledger `Task 5: Windows tests unrun locally (no Windows); need CI`. Running them needs a pushed branch and a pull request (CI triggers on `pull_request` and pushes to `main`) — a push, so ask the owner before the final review is acted on.
