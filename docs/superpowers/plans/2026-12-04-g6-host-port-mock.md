# G6 Host backend port and mock — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `agent-host` gets the `HostBackend` trait and a `MockHost` that behaves like the TSS host on a clock, so #9, #10–#12 and #8 can be built on Linux (issue #6).

**Architecture:** The trait reports raw host facts (SCM state, start mode, PIDs, files, ports, A2S). `MockHost` holds all state in one `Mutex`; every call (and every read on an open mock file) first "syncs" the state to the clock: due transitions happen and due RPT lines are appended. No background threads. Fixtures are compiled in with `include_str!`, so the mock needs no files at run time.

**Tech Stack:** std only, plus `agent-core` (`WinPath`, `Config`/`Discovered`) and `agent-protocol` (`ServiceId`); proptest (dev).

**Spec:** `docs/superpowers/specs/2026-12-04-g6-host-port-mock-design.md`

## Global Constraints

- The trait reports raw facts only; no panel states (`Listening`, `Online`, HC states) anywhere in `agent-host`.
- Methods are synchronous; `HostBackend: Send + Sync`.
- Mock services: every row of `fixtures/scm/all-managed-services.txt`, ASG and Servy included, with its state and start mode.
- Mock timings: start pending 1 s, then running with a game PID; server RPT `Initializing Steam server` at +50 s, `Connected to Steam servers` at +51 s; HC `sessionID` at +49 s; stop pending 4 s, then stopped with PIDs cleared. These come from the fixture timestamps (re-stamping makes them fall out), and are pinned by tests.
- Files are in memory under the real Windows paths; paths compare ignoring ASCII case.
- No real-time sleeps in tests: tests use `ManualClock`.
- `unsafe` stays only in `crates/host/src/windows/ffi.rs` (this issue adds none).

## Review Focus

1. **A reader open on the current RPT while the clock moves on.** Expected: the reader sees the newly due lines on its next `read` without any other call on the host. Test in Task 3 (`open_reader_sees_lines_as_the_clock_moves`).
2. **Start during stop pending / stop during start pending.** Expected: an error (`NotStopped` / `CannotAcceptControl`), the state unchanged. Test in Task 2.
3. **The same path in another case** (`c:\games\…\combatprofile`). Expected: same directory. Test in Task 3.
4. **A clock that jumps far ahead** (an hour in one step). Expected: every due transition and line applied in order; the RPT is complete, not partial. Test in Task 3 (`big_jump_writes_the_whole_start`).
5. **A2S on a port nobody serves, or before Online.** Expected: `Ok(None)`, not an error or a hang. Test in Task 2.

---

### Task 1: The port: types, errors, clocks

**Files:** Create `crates/host/src/port.rs`, `crates/host/src/clock.rs`; modify `crates/host/src/lib.rs`, `crates/host/Cargo.toml` (add `agent-core`, `agent-protocol` path deps), `crates/core/src/config/winpath.rs` (add `join`).

**Interfaces — Produces:**
- `agent_core::config::WinPath::join(&self, name: &str) -> Result<WinPath, String>`: appends `\name`; `Err(name)` if `name` is empty, `.`/`..`, or contains `\`, `/`, `:` or a control char.
- In `agent_host` (re-exported at the crate root):
  - `pub enum ScmState { Stopped, StartPending, Running, StopPending }`
  - `pub enum StartMode { Auto, Manual, Disabled }`
  - `pub struct ServiceStatus { pub state: ScmState, pub start_mode: StartMode, pub pid: Option<u32> }` (`pid` = the service wrapper's process)
  - `pub struct ServiceInfo { pub name: ServiceId, pub status: ServiceStatus, pub path_name: String }`
  - `pub struct GameProcess { pub pid: u32, pub started_at: SystemTime }`
  - `pub struct DirEntry { pub name: String, pub size: u64, pub modified: SystemTime }`
  - `pub struct A2sInfo { pub map: String, pub players: u8, pub max_players: u8 }`
  - `pub enum HostError { UnknownService(ServiceId), Disabled, NotStopped, NotActive, CannotAcceptControl, NotFound(String), AccessDenied(String), Io(String) }` with `Display` + `std::error::Error`. (`NotStopped` ≙ `ERROR_SERVICE_ALREADY_RUNNING`, `NotActive` ≙ `ERROR_SERVICE_NOT_ACTIVE`, `CannotAcceptControl` ≙ `ERROR_SERVICE_CANNOT_ACCEPT_CTRL`, for #7's mapping.)
  - `pub trait HostBackend: Send + Sync { type File: Read + Seek + Send; fn services(&self) -> Result<Vec<ServiceInfo>, HostError>; fn status(&self, service: &ServiceId) -> Result<ServiceStatus, HostError>; fn start(&self, service: &ServiceId) -> Result<(), HostError>; fn stop(&self, service: &ServiceId) -> Result<(), HostError>; fn game_process(&self, service: &ServiceId) -> Result<Option<GameProcess>, HostError>; fn udp_port_in_use(&self, port: u16) -> Result<bool, HostError>; fn list_dir(&self, dir: &WinPath) -> Result<Vec<DirEntry>, HostError>; fn open_shared(&self, file: &WinPath) -> Result<Self::File, HostError>; fn a2s_info(&self, addr: SocketAddr) -> Result<Option<A2sInfo>, HostError>; }` — each method with a doc comment saying what the Windows backend will use (SCM, toolhelp snapshot, `GetExtendedUdpTable`, `FindFirstFileW`, `CreateFileW` with `FILE_SHARE_READ|WRITE|DELETE`, A2S over UDP with a 1 s timeout → `None`).
  - `pub trait Clock: Send + Sync { fn now(&self) -> SystemTime; }`, `pub struct SystemClock;`, `#[derive(Clone)] pub struct ManualClock` (shared `Arc<Mutex<SystemTime>>`) with `ManualClock::new() -> ManualClock` starting at `2026-12-04T12:00:00Z` (`UNIX_EPOCH + 1_796_385_600 s`) and `advance(&self, by: Duration)`.

- [ ] **Step 1: Write the failing tests.**
  - `winpath.rs`: `join_appends_a_name` (`C:\Games` + `x.rpt` → `C:\Games\x.rpt`); `join_rejects_separators_and_dots` (`a\b`, `a/b`, `..`, `.`, `""`, `c:x` all `Err`); proptest `join_then_parse_round_trips(name in "[A-Za-z0-9_ .-]{1,30}")` filtered to names that aren't `.`/`..`: `WinPath::parse(joined.as_str()) == Ok(joined)`.
  - `clock.rs`: `manual_clock_starts_at_the_fixed_time_and_advances` (`now()` = the instant above; after `advance(90 s)`, +90 s; a clone sees the same time).
  - `port.rs`: `host_error_messages_name_the_thing` (`UnknownService("X")` and `NotFound("C:\\a")` mention `X` / `C:\a`).
- [ ] **Step 2:** `mise exec -- cargo nextest run -p agent-core -p agent-host` → FAIL (missing items).
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Tests pass; `mise run check` passes.
- [ ] **Step 5:** Commit `Add the host backend port`.

### Task 2: MockHost services, timeline, ports and A2S

**Files:** Create `crates/host/src/mock/{mod,services}.rs`; modify `crates/host/src/lib.rs` (`pub mod mock;`). Test: `crates/host/tests/mock_services.rs`.

**Interfaces:**
- Consumes: Task 1's types; `agent_core::Config::parse(agent, Some(discovered))` → `discovered().services()` (`DiscoveredService::Server { game_port, query_port, console_log, profiles_dir, .. }`).
- Produces:
  - `pub struct MockHost` (`Clone`, an `Arc` inside) implementing `HostBackend`.
  - `MockHost::new(clock: Arc<dyn Clock>) -> Result<MockHost, String>`: services from `include_str!` of `fixtures/scm/all-managed-services.txt` (skip `#` lines; `Name | State | StartMode | PathName`, trimmed), ports and profile dirs from `include_str!` of `fixtures/config/{agent,discovered}.toml`. `Err` names the fixture that failed to parse (a bug in the fixtures, but no `unwrap`/`expect` outside tests).
  - `MockHost::bind_foreign_udp(&self, port: u16)`: the port now reads as in use.
  - Services already `Running` in the fixture get a wrapper PID and a game process started one hour before the clock's start (fully online).
  - PIDs: from a counter starting at 4000, step 4 (wrapper PID, then game PID).
  - A2S for a server: `Some(A2sInfo { map: "Altis".into(), players: 0, max_players: 40 })` (builder's call, spec leaves the values open) when the request's IP is `127.0.0.1` and its port is the server's `query_port` and the server is at least 51 s past start and not stop pending/stopped; otherwise `Ok(None)`.
  - `udp_port_in_use(p)`: foreign-bound, or `p` is the `game_port`/`query_port` of a server with a live game process.

- [ ] **Step 1: Write the failing tests** (all on `ManualClock`):
  - `fixture_services_are_all_listed`: 14 services; `TSS Combat Server` is `Running` with a PID, `TSS-HC2` `Stopped`/`Manual` with `pid == None`, `Clone-1-of-TSS Combat Server` is `Disabled`, `Servy-TSS-Combat` and `ASG-HC1` are present; every `path_name` contains `FireDaemon.exe`.
  - `start_goes_stopped_starting_running_with_a_game_pid` (issue acceptance): `start(TSS-HC2)`; `status` is `StartPending`, `game_process` is `None`; `advance(1 s)` → `Running`, `pid` set, `game_process` is `Some` with `started_at` = start time + 1 s.
  - `stop_clears_the_pids` (issue acceptance): from running, `stop` → `StopPending` (PIDs still set); `advance(3 s)` → still `StopPending`; `advance(1 s)` → `Stopped`, `pid == None`, `game_process == None`.
  - `disabled_service_refuses_start`: `start(Clone-1-of-TSS Combat Server)` → `Err(Disabled)`, state unchanged.
  - `start_while_not_stopped_is_refused`: `start` on running → `NotStopped`; on stop pending → `NotStopped`.
  - `stop_during_start_pending_is_refused`: `CannotAcceptControl`; `stop` on stopped → `NotActive`.
  - `unknown_service_is_an_error`: `status("Nope")` → `UnknownService`.
  - `game_ports_are_in_use_while_the_server_runs`: fixture server running → `udp_port_in_use(2330)` and `(2331)` true; after a full stop, false; `bind_foreign_udp(2330)` → true again while stopped.
  - `a2s_answers_only_once_online`: stop then start the server; at +50 s `a2s_info(127.0.0.1:2331)` is `None`; at +51 s `Some` with `map == "Altis"`; `127.0.0.1:9999` → `None`.
- [ ] **Step 2:** `mise exec -- cargo nextest run -p agent-host` → FAIL.
- [ ] **Step 3:** Implement. State per service: `ScmState`, start mode, `started_at: Option<SystemTime>`, `stopping_at: Option<SystemTime>`, PIDs. `sync(now)` applies due transitions in time order (start pending → running at +1 s; stop pending → stopped at +4 s).
- [ ] **Step 4:** Tests pass; `mise run check` passes.
- [ ] **Step 5:** Commit `Add the mock host services`.

### Task 3: MockHost files and the live RPT

**Files:** Create `crates/host/src/mock/{files,rpt,civil}.rs`; modify `crates/host/src/mock/mod.rs`, `fixtures/README.md`, `AGENTS.md` (one line: the mock compiles the fixtures in). Test: `crates/host/tests/mock_files.rs`.

**Interfaces:**
- Consumes: Task 2's `MockHost` and its `sync`.
- Produces:
  - Initial files: every entry of `fixtures/arma/profile-dir-listings.txt` (`== <dir>` headers, then `YYYY-MM-DD HH:MM  <size>  <name>`), `modified` from the listing. Content: `.rpt` in `…\CombatProfile` → `server.rpt.excerpt` bytes, `.rpt` in `…\hc1`/`…\hc2` → `hc.rpt.excerpt`, `Combat_server_*.log` → `console-log.sample`, everything else empty. Sizes are the real content's, not the listing's.
  - `MockHost::append(&self, file: &WinPath, bytes: &[u8]) -> Result<(), HostError>` and `MockHost::delete(&self, file: &WinPath) -> Result<(), HostError>`.
  - `type File = MockFile` (`Read + Seek + Send`): holds the file's shared buffer (`Arc<Mutex<Vec<u8>>>`) and the host; `read` syncs the host first, then reads from its position. A deleted file's open readers keep their buffer.
  - On `start` of a service with a discovered profiles dir: a new `arma3server_x64_<YYYY-MM-DD>_<HH-MM-SS>.rpt` (start time, UTC) appears at once. Servers with `console_log` also get `Combat_server_<game pid>.log` (empty) when the game process appears.
  - The RPT script (`rpt.rs`): from the excerpt, drop `#` comment lines and `...` lines; lines without a timestamp (the header) are due at +0; lines with ` H:MM:SS ` or `YYYY/MM/DD, H:MM:SS ` are due at their offset from the header's `Current time:` value, and are written re-stamped to start + offset in the same format (`Current time:` re-stamped too). Start lines end at `Connected to Steam servers` (server) / the first `sessionID` (HC); the shutdown lines (from the first `Deinitialized shape`) are due on `stop` at +2 s plus their offset from that first line. Duplicated excerpt blocks in `hc.rpt.excerpt` are written once (keep lines up to the first `sessionID`). Line ends CRLF, as on the host.
  - `civil.rs`: `fn ymd_hms(t: SystemTime) -> (i32, u32, u32, u32, u32, u32)` (UTC, days-from-civil algorithm, no new dependency).

- [ ] **Step 1: Write the failing tests:**
  - `profile_dirs_list_the_fixture_files`: `list_dir(…\CombatProfile)` contains `arma3server_x64_2026-12-04_01-46-20.rpt` with `modified` = 2026-12-04 13:50 UTC; `list_dir` of a missing dir → `NotFound`.
  - `paths_ignore_case`: `list_dir("c:\\games\\arma3\\a3mastertss\\servers\\combatprofile")` equals the original.
  - `start_creates_a_new_rpt` (issue acceptance): `stop(TSS Combat Server)` at 12:00:00, `advance(4 s)`, `start`; the dir gains `arma3server_x64_2026-12-04_12-00-04.rpt`.
  - `rpt_reaches_listening_at_50s_and_steam_at_51s` (same start at 12:00:04): open the new RPT; at +49 s its text has no `Initializing Steam server`; at +50 s it contains `2026/12/04, 12:00:54 Initializing Steam server - Game Port: 2330`; at +51 s it contains `2026/12/04, 12:00:55 Connected to Steam servers`.
  - `hc_rpt_logs_session_at_49s`: start `TSS-HC2`; `sessionID` absent at +48 s, present at +49 s.
  - `open_reader_sees_lines_as_the_clock_moves` (Review Focus 1): open at +0, `read_to_string`; `advance(51 s)`; reading again from the same reader yields the new lines.
  - `big_jump_writes_the_whole_start` (Review Focus 4): `advance(3600 s)`; the RPT holds every start line once, in order.
  - `stop_writes_the_shutdown_lines`: after stop + 4 s the RPT ends with the `not deallocated` line.
  - `appended_bytes_reach_an_open_reader` and `deleted_file_keeps_working_for_its_reader` (reader still reads all bytes; `list_dir` no longer lists it; `open_shared` → `NotFound`).
  - `console_log_appears_with_the_game_pid`: after +1 s, `Combat_server_<game_process.pid>.log` exists.
  - proptest in `rpt.rs`: `restamp_never_panics(line in ".{0,80}")`.
- [ ] **Step 2:** `mise exec -- cargo nextest run -p agent-host` → FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Tests pass; `mise run check` passes.
- [ ] **Step 5:** Add to `fixtures/README.md`: "`agent-host`'s mock compiles `scm/`, `config/` and `arma/` in (`include_str!`); renaming them breaks the build." Commit `Add the mock host files and live RPT`.
