# G9 Control, state model, drift and audit: Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The agent derives and pushes the state of every watched service from host events, runs start/stop/restart and restart-instance under its own control rules, reports drift, audits every control request, and runs against `WindowsHost` or (`--mock`) `MockHost`.

**Architecture:** Pure rules in `agent-core` (RPT markers and line times, current-RPT choice, state derivation, topology, admission and operation plans, drift, audit records). `agent-host` gains a callback-based event subscription and the host's UTC offset (Windows: service notifications and a directory watcher on one alertable thread; mock: events from its timeline). `agent` runs one monitor task (table, follower, A2S, drift, pushes) and one controller (admission under a lock, each accepted operation on its own task), shared through a `tokio::sync::watch` of the table.

**Tech Stack:** Rust 2024, tokio (paused time in tests), windows-service / windows-sys, serde / serde_json, proptest.

**Spec:** `docs/superpowers/specs/2026-12-05-g9-control-state-design.md` (issue #9).

## Global Constraints

- `unsafe` only in `crates/host/src/windows/ffi.rs`; never parse localized Windows text (numeric states only).
- `agent-core` stays pure: no I/O, no clock reads; every time is a parameter.
- Stop only through `HostBackend::stop`; never terminate a process.
- Events only trigger re-reads; a state is always derived from facts read after the event.
- Busy requests are never queued; an operation runs once per accepted request and is not tied to the connection.
- Tests never sleep in real time, except the Windows event tests (they wait on a channel with a timeout). Agent tests use `#[tokio::test(start_paused = true)]` with a clock driven by tokio time.
- No player names in state or pushes: diagnostics-block player lines are never stored.
- Admission order: NotAllowed → RateLimited → Busy → Disabled → AlreadyRunning/AlreadyStopped → (server start) game port unknown → PortInUse.
- Values: follower 250 ms (configurable), A2S every 10 s from InBrowser on, Online = answered within 30 s, safety re-check and drift every 60 s, start/stop wait ≤ 60 s, Listening wait ≤ 3 min, rate limits from config (defaults 6/service, 20 global per minute).
- Protocol changes are additive; `ProtocolVersion::CURRENT` becomes 1.1.
- No secrets in results, errors, audit or `Debug` output (no `PathName` values in pushes; drift carries service names only).
- Definition of done: `mise run check` exits 0; Windows CI green. Cargo only through `mise exec --`.
- Commits: imperative subject; trailers `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>` and `Claude-Session: https://claude.ai/code/session_01548BUesi9gUPYssxRDkw1v`.

## Review Focus

1. **The agent starts while services already run.** The first table must come from facts (current RPT read from the start), not from history: a server running for an hour is InBrowser/Online and its HC Connected at once. → Task 9 `initial_table_matches_running_fixture`.
2. **A start that fails fast or hangs.** FireDaemon may exit at once (SCM back to Stopped) or hang in StartPending. Expect `OperationFinished Failed`, the service no longer Busy, and no further steps. → Task 2 mock knob, Task 10 `start_that_stops_again_fails` and `start_that_hangs_times_out_after_60_s`.
3. **The current RPT is deleted or a new run starts while it is followed.** Arma keeps 10 RPTs and deletes old ones; a restart creates a new one. The follower keeps the open handle, then switches to the new run with empty markers. → Task 9 `restart_resets_markers_to_the_new_run`, `deleted_rpt_does_not_break_the_follower`.
4. **A line split across two reads** (Arma flushes mid-line). Exactly one line, matched once. → Task 9 `partial_line_is_matched_once_complete`.
5. **Host time zone and DST.** RPT names are local time; the host is UTC+1/+2. The current RPT must still be found with a non-zero offset. → Task 5 `current_rpt_with_utc_offset`.

---

### Task 1: Protocol 1.1

**Files:**
- Modify: `crates/protocol/src/state.rs` (A2sInfo), `crates/protocol/src/frame.rs` (Push), `crates/protocol/src/control.rs` (operation types), `crates/protocol/src/version.rs`, `crates/protocol/src/lib.rs`
- Test: `crates/protocol/tests/frames.rs`

**Interfaces:**
- Produces (all `Clone, Debug, PartialEq, Eq, Serialize, Deserialize`, re-exported from the crate root):
  - `A2sInfo { name, map, #[serde(default)] mission: String, players: u16, max_players: u16 }`
  - `enum OperationAction { Start, Stop, Restart, RestartInstance, #[serde(other)] Unknown }` (snake_case)
  - `enum Target { Service { service: ServiceId }, Instance { instance: InstanceId } }` (`#[serde(tag = "kind", rename_all = "snake_case")]`)
  - `enum OperationStep { Stop { service: ServiceId }, CheckPort { port: u16 }, Start { service: ServiceId }, WaitListening { service: ServiceId }, #[serde(other)] Unknown }` (tag `kind`)
  - `enum OperationResult { Succeeded, Failed { step: OperationStep, error: ControlError }, #[serde(other)] Unknown }` (tag `outcome`)
  - `Push::OperationFinished { action: OperationAction, target: Target, actor: Actor, result: OperationResult }`
  - `Push::A2sChanged { instance: InstanceId, a2s: Option<A2sInfo> }`
  - `ProtocolVersion::CURRENT == { major: 1, minor: 1 }`

- [ ] **Step 1: Write the failing tests** in `crates/protocol/tests/frames.rs`: extend the `frame()` strategy with both new pushes (all step/result variants except `Unknown`), and add:

```rust
#[test]
fn a2s_info_without_mission_still_parses() {
    let json = r#"{"name":"n","map":"","players":0,"max_players":64}"#;
    let info: A2sInfo = serde_json::from_str(json).unwrap();
    assert_eq!(info.mission, "");
}

#[test]
fn operation_finished_wire_shape_is_pinned() {
    let push = Push::OperationFinished {
        action: OperationAction::RestartInstance,
        target: Target::Instance { instance: InstanceId::try_from("tss-combat").unwrap() },
        actor: Actor { account_id: AccountId::try_from("u").unwrap(), display_name: DisplayName::try_from("d").unwrap() },
        result: OperationResult::Failed {
            step: OperationStep::CheckPort { port: 2330 },
            error: ControlError::PortInUse { port: 2330 },
        },
    };
    assert_eq!(
        serde_json::to_string(&push).unwrap(),
        r#"{"kind":"operation_finished","action":"restart_instance","target":{"kind":"instance","instance":"tss-combat"},"actor":{"account_id":"u","display_name":"d"},"result":{"outcome":"failed","step":{"kind":"check_port","port":2330},"error":{"reason":"port_in_use","port":2330}}}"#
    );
}

#[test]
fn current_version_is_1_1() {
    assert_eq!(ProtocolVersion::CURRENT, ProtocolVersion { major: 1, minor: 1 });
}
```

Also assert in `unknown_push_and_enum_values_parse_as_unknown` that an unknown `step` kind and an unknown `outcome` parse as `Unknown`.

- [ ] **Step 2: Run, expect compile failure**

Run: `mise exec -- cargo nextest run -p agent-protocol`
Expected: FAIL (no `OperationAction`, no `mission`).

- [ ] **Step 3: Implement** the types above. Put the operation types in `control.rs`. Update the `Response::ControlAccepted` doc: progress arrives as state pushes and one `OperationFinished`.

- [ ] **Step 4: Run, expect pass**

Run: `mise exec -- cargo nextest run -p agent-protocol`
Expected: PASS. Then `mise exec -- cargo build --workspace`: callers that build `A2sInfo` fail to compile only in later tasks' code; nothing outside the protocol builds one yet, so expect success.

- [ ] **Step 5: Commit** `Add protocol 1.1: operation outcomes, A2S pushes and mission`.

---

### Task 2: Host port: events, UTC offset, A2S name; the mock implements them

**Files:**
- Modify: `crates/host/src/port.rs`, `crates/host/src/lib.rs`, `crates/host/src/a2s.rs` (keep `name`), `crates/host/src/mock/mod.rs`, `crates/host/src/mock/services.rs`, `crates/host/src/mock/files.rs`, `crates/host/src/windows/mod.rs` (temporary `watch` returning `Ok(Watch::none())` and `utc_offset` returning `Ok(0)`; Task 3 replaces both)
- Test: `crates/host/tests/mock_services.rs`, `crates/host/tests/mock_files.rs`, `crates/host/tests/a2s.rs`

**Interfaces:**
- Produces (in `agent_host`):
  - `A2sInfo { name: String, map, mission, players: u8, max_players: u8 }`
  - `enum HostEvent { Service(ServiceId), FileCreated { dir: WinPath, name: String }, FileRemoved { dir: WinPath, name: String }, Resync }` (`Clone, Debug, PartialEq, Eq`)
  - `type EventSink = Arc<dyn Fn(HostEvent) + Send + Sync>`: called from any thread, possibly while the host holds a lock. It must not call the host (the agent's sink only sends on a channel).
  - `struct Watch`: stops the subscription on drop. `Watch::new(stop: impl FnOnce() + Send + 'static)`, `Watch::none()`.
  - `HostBackend::watch(&self, services: &[ServiceId], dirs: &[WinPath], sink: EventSink) -> Result<Watch, HostError>`: a service event when its SCM state or process changes; file events for names created or removed in a watched dir. Dirs that don't exist are skipped (drift reports them).
  - `HostBackend::utc_offset(&self, at: SystemTime) -> Result<i32, HostError>`: seconds east of UTC of the host's local time at `at`.
  - `mock::StartBehavior { Normal, Fails, Hangs }` and `MockHost::set_start_behavior(&self, service: &ServiceId, b: StartBehavior)`:
    - `Fails`: StartPending, then Stopped after `START_PENDING` with no game process.
    - `Hangs`: stays StartPending.
- Mock events: `Service(name)` at every SCM state change (start, stop, each transition in `sync`). `FileCreated` when `Files::create` adds a name in a watched dir. `FileRemoved` from `MockHost::delete`. `utc_offset` is `Ok(0)` (mock RPT names are UTC).

- [ ] **Step 1: Write the failing tests**
  - `crates/host/tests/a2s.rs`: the capture's parsed `name` starts with `=TSS= Combat Server`.
  - `crates/host/tests/mock_services.rs`:

```rust
fn recorder() -> (EventSink, Arc<Mutex<Vec<HostEvent>>>) { /* push each event */ }

#[test]
fn start_emits_service_and_file_events() {
    let (clock, host) = host();
    let (sink, seen) = recorder();
    let hc2 = id("TSS-HC2");
    let dir = WinPath::parse(r"C:\Games\Arma3\A3MasterTSS\Servers\hc2").unwrap();
    let _watch = host.watch(&[hc2.clone()], &[dir.clone()], sink).unwrap();
    host.start(&hc2).unwrap();
    clock.advance(secs(1));
    host.status(&hc2).unwrap();
    let seen = seen.lock().unwrap();
    assert_eq!(seen.iter().filter(|e| **e == HostEvent::Service(hc2.clone())).count(), 2); // StartPending, Running
    assert!(seen.iter().any(|e| matches!(e, HostEvent::FileCreated { dir: d, name } if *d == dir && name.ends_with(".rpt"))));
}

#[test]
fn dropped_watch_gets_no_more_events() { /* drop the Watch, start: seen stays empty */ }

#[test]
fn unwatched_service_gets_no_events() { /* watch HC1 only, start HC2: no event */ }

#[test]
fn failing_start_goes_back_to_stopped() {
    // set_start_behavior(HC2, Fails); start; advance 1 s: Stopped, game_process None
}

#[test]
fn hanging_start_stays_pending() { /* Hangs; advance 120 s: StartPending */ }

#[test]
fn mock_offset_is_zero() { assert_eq!(host().1.utc_offset(SystemTime::now()).unwrap(), 0); }
```

  - `crates/host/tests/mock_files.rs`: `delete_emits_file_removed` (watch the hc2 dir, delete one of its RPTs, see `FileRemoved` with that name).

- [ ] **Step 2: Run, expect compile failure**

Run: `mise exec -- cargo nextest run -p agent-host`
Expected: FAIL (no `HostEvent`, `watch`, `name`).

- [ ] **Step 3: Implement.**
  - Watchers live in the mock's `State` as `Vec<(u64 id, BTreeSet<ServiceId>, BTreeSet<String /*dir key*/>, EventSink)>`.
  - `Watch`'s stop closure removes its entry. Hold a `Weak` to the mock's inner state, so a `Watch` outliving the host is harmless.
  - Emit while holding the state lock (sinks don't call back).

- [ ] **Step 4: Run, expect pass**

Run: `mise exec -- cargo nextest run -p agent-host && mise run check:clippy-windows`
Expected: PASS; the Windows build compiles with the temporary stubs.

- [ ] **Step 5: Commit** `Add host events and the UTC offset to the host port and mock`.

---

### Task 3: Windows event sources and UTC offset

**Files:**
- Create: `crates/host/src/windows/watch.rs`
- Modify: `crates/host/src/windows/ffi.rs`, `crates/host/src/windows/mod.rs`, `crates/host/Cargo.toml` (windows-sys features `Win32_System_IO`, `Win32_System_Time`)
- Test: `crates/host/tests/windows_host.rs`, `crates/host/tests/windows_scm.rs`

**Interfaces:**
- Consumes: `HostEvent`, `EventSink`, `Watch` (Task 2).
- Produces: `WindowsHost::watch` and `WindowsHost::utc_offset` (real).
- New safe wrappers in `ffi.rs`, and nothing `unsafe` elsewhere:
  - `ffi::local_utc_offset(at: SystemTime) -> io::Result<i32>`: `SystemTimeToTzSpecificLocalTimeEx` with `GetDynamicTimeZoneInformation`, minus UTC.
  - `ffi::DirWatch::open(path: &Path) -> io::Result<DirWatch>`: `CreateFileW(FILE_LIST_DIRECTORY, share RWD, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED)`.
  - `ffi::DirWatch::arm(&mut self, on_change: Box<dyn FnMut(DirChange)>) -> io::Result<()>`: `ReadDirectoryChangesW`, `FILE_NOTIFY_CHANGE_FILE_NAME`, not recursive, 64 KiB buffer, completion routine. `DirChange::{Added(String), Removed(String), RenamedFrom(String), RenamedTo(String), Overflow}`; it re-arms itself after each completion.
  - `ffi::ServiceWatch::register(service: &windows_service::service::Service, on_change: Box<dyn FnMut()>) -> io::Result<ServiceWatch>`:
    - `NotifyServiceStatusChangeW` with every `SERVICE_NOTIFY_*` state mask;
    - re-registers in its callback;
    - `ERROR_SERVICE_NOTIFY_CLIENT_LAGGING` and a deleted service become a resync signal.
  - `ffi::sleep_alertable()` (`SleepEx(INFINITE, TRUE)`), `ffi::wake(thread: &ThreadHandle)` (`QueueUserAPC` with a no-op).
- `watch.rs`:
  - One thread per `watch` call. It opens each service with `QUERY_STATUS` (skipping ones that fail, logged as a `Resync`), arms each dir, and loops on `sleep_alertable` until the stop flag is set.
  - `Watch`'s stop sets the flag, wakes the thread and joins it.
  - Mapping: `Added`/`RenamedTo` → `FileCreated`; `Removed`/`RenamedFrom` → `FileRemoved`; `Overflow` → `Resync`; a service callback → `Service(name)`.

- [ ] **Step 1: Write the failing tests**
  - `windows_host.rs`:
    - `dir_watch_reports_create_and_delete`: tempdir, watch it with a sink that sends on a `std::sync::mpsc` channel; create `a.rpt` → `FileCreated{name:"a.rpt"}` within `recv_timeout(5 s)`; delete it → `FileRemoved`.
    - `dropping_the_watch_stops_the_thread`: drop it; later changes send nothing in 500 ms.
    - `utc_offset_is_whole_quarter_hours`: `offset % 900 == 0 && offset.abs() <= 14 * 3600`.
  - `windows_scm.rs`, in `install_query_start_stop`: before `host.start`, `host.watch(&[id.clone()], &[], sink)`; after start, `recv_timeout(10 s)` yields `HostEvent::Service(id)`.

- [ ] **Step 2: Run on Linux for the Windows target, expect failure:** `mise run check:clippy-windows`. Expected: the tests don't compile until the code exists (or, with the stubs, they compile and would fail on Windows). The proof is the Windows CI job; push only when the user says so.

- [ ] **Step 3: Implement** as above. Keep `ffi.rs` wrappers small, and document each `unsafe` block's invariant.

- [ ] **Step 4: Verify:** `mise run check` (fmt, clippy for both targets, arch check: `unsafe` only in `ffi.rs`). Expected: exit 0. Windows behaviour is verified by the Windows CI job when the branch is pushed. Record in the ledger that the Windows tests ran only in CI.

- [ ] **Step 5: Commit** `Add Windows service and directory notifications and the UTC offset`.

---

### Task 4: Config, grouping from `discovered.toml`, topology

**Files:**
- Modify: `crates/core/src/config/mod.rs`, `crates/core/src/config/agent.rs`, `crates/core/src/grouping.rs`, `crates/core/src/lib.rs`
- Create: `crates/core/src/topology.rs`
- Test: `crates/core/tests/config.rs`, `crates/core/tests/topology.rs`

**Interfaces:**
- Produces:
  - `agent.toml` key `follow_interval_ms` (optional, default 250, valid 50..=5000, else `Problem::BadFollowInterval`). `Config::follow_interval() -> Duration`.
  - `enum SitePolicy { HttpsOnly, LoopbackOnly }`.
  - `Config::parse_with(agent, discovered, SitePolicy)` and `Config::load_with(dir, SitePolicy)`; `parse`/`load` keep `HttpsOnly`.
  - `LoopbackOnly` accepts `http` or `https`, but only for host `localhost`, `127.0.0.1` or `[::1]`; anything else gives `Problem::SiteNotLoopback`.
  - `grouping::group_discovered(d: &Discovered, configured: &BTreeMap<InstanceId, Instance>) -> Grouping`: the same rules as `group`. Refactor both onto one private fn over `(ServiceId, Side { Server(game_port) | Headless(port) })`.
  - `topology::Topology::from_config(config: &Config) -> Topology`. Its `instances()` are the configured ones plus the grouped ones (`group_discovered`, or only the configured ones without `discovered.toml`).
  - `instances() -> &BTreeMap<InstanceId, TopoInstance>` with `TopoInstance { pub label: String, pub server: ServiceId, pub headless: Vec<ServiceId> }`; the label is the configured one, else the server's name.
  - `service(&ServiceId) -> Option<&Watched>`, `services() -> &BTreeMap<ServiceId, Watched>`.
  - `Watched { pub instance: InstanceId, pub role: ServiceRole, pub discovered: Option<DiscoveredService> }`.
  - `game_port(&ServiceId) -> Option<u16>`, `query_port(&ServiceId) -> Option<u16>`.
  - `knows(name: &str) -> bool`: in an instance or in `discovered.toml`.
  - `warnings() -> &[GroupWarning]`.

- [ ] **Step 1: Write the failing tests**
  - `config.rs`:
    - `follow_interval_defaults_to_250_ms`
    - `follow_interval_out_of_range_is_a_problem` (40 and 6000)
    - `loopback_policy_accepts_http_localhost`: `http://localhost:8080`, `http://127.0.0.1`, `http://[::1]:3000`
    - `loopback_policy_refuses_remote_site`: `https://tactical-stealth-squad.de` gives `SiteNotLoopback`
    - `https_only_still_refuses_http_localhost`
  - `topology.rs`:
    - `fixture_topology_has_tss_combat`: fixtures `agent.toml`+`discovered.toml`. One instance `tss-combat`, label `TSS Combat`, server `TSS Combat Server`, headless `[TSS-HC1, TSS-HC2]`; `game_port(server) == Some(2330)`, `query_port == Some(2331)`; HC role `HeadlessClient`.
    - `without_discovered_only_configured_services_and_no_ports`: `game_port == None`, `discovered == None`.
    - `grouped_instance_without_config`: `discovered.toml` only, no `instances`. The id is `tss-combat-server`, the label `TSS Combat Server`, both HCs grouped.
    - `shared_port_services_are_not_watched`: two discovered servers on 2330 plus one HC. None of the three are in `services()`; one `SharedPort` warning; `knows` is true for all three.

- [ ] **Step 2: Run, expect failure:** `mise exec -- cargo nextest run -p agent-core`. Expected: FAIL (missing items).

- [ ] **Step 3: Implement.**

- [ ] **Step 4: Run, expect pass** (same command, plus `crates/core/tests/inference.rs` still green).

- [ ] **Step 5: Commit** `Add the follower interval, loopback site policy and topology`.

---

### Task 5: RPT markers, line times and the current RPT

**Files:**
- Create: `crates/core/src/rpt.rs`, `crates/core/src/time.rs`
- Modify: `crates/core/src/lib.rs`
- Test: unit tests in both files, `crates/core/tests/rpt.rs`

**Interfaces:**
- Produces:
  - `time::LocalSecs(i64)`: seconds since 1970-01-01 00:00 in the host's local civil time.
  - `time::to_utc(l: LocalSecs, offset: i32) -> SystemTime`.
  - `time::local(t: SystemTime, offset: i32) -> LocalSecs`.
  - `time::iso_utc_ms(t: SystemTime) -> String` (`2026-12-04T15:00:00.000Z`). Implement with `days_from_civil`, no date crate.
  - `rpt::Marker { Listening, InBrowser, Session, CleanShutdown, GhostHc }`.
  - `rpt::marker(text: &str) -> Option<Marker>`. `text` is the line after its timestamp; patterns from handoff §8.4:
    - `Initializing Steam server - Game Port:`
    - `Connected to Steam servers`
    - `sessionID: <hex>`
    - `Memory should be free now.`
    - `Slow network for player name='headlessclient'` … `DisconnectTimeout too high`
  - `rpt::split_stamp(line: &str) -> (Option<Stamp>, &str)`. `Stamp::Short { secs_of_day }` / `Stamp::Full { date: (i64, u32, u32), secs_of_day }`, matching handoff §8.3.
  - `rpt::LineClock::new(start: LocalSecs)`. `LineClock::time(&mut self, stamp: Stamp) -> LocalSecs`: a short stamp takes the date of the previous line (initially `start`'s), and the day rolls over when the time of day goes down by more than 1 h.
  - `rpt::name_time(name: &str) -> Option<LocalSecs>`: `<anything>_YYYY-MM-DD_HH-MM-SS.rpt`, case-insensitive extension.
  - `rpt::RptFile { pub name: String, pub modified: SystemTime }`.
  - `rpt::rpt_files(glob: &str, entries: impl IntoIterator<Item = (String, SystemTime)>) -> Vec<RptFile>`: names matching the glob case-insensitively (globset), sorted by `name_time` (unparsable names last, excluded from choice).
  - `rpt::current_rpt(files: &[RptFile], game_start: Option<SystemTime>, offset: i32) -> Option<&RptFile>`:
    - name time within ±2 s of the start, in UTC via `offset`;
    - else the newest whose name time ≥ the start;
    - else `None`;
    - with no start, the newest.
  - `rpt::last_rpt(files: &[RptFile]) -> Option<&RptFile>`: the newest.

- [ ] **Step 1: Write the failing tests**
  - `marker`: each fixture line from `fixtures/arma/server.rpt.excerpt` and `hc.rpt.excerpt`, after `split_stamp`. `Initializing…` → Listening, `Connected to Steam servers` → InBrowser, `sessionID: 3a60…` → Session, `Memory should be free now.` → CleanShutdown, and a literal ghost line `Slow network for player name='headlessclient' (id=HC1234) DisconnectTimeout too high (0/60000 ms)` → GhostHc. A diagnostics player line → `None`.
  - `split_stamp`: `" 0:41:10 x"` → `Short{2470}`, `"x"`; `"2026/12/04,  0:42:00 x"` → `Full`; `" ➥ Context"` → `(None, whole line)`; proptest `split_stamp_never_panics` on `.{0,80}`.
  - `line_clock_rolls_over_midnight`: start `2026-12-04 23:59:50`, short `23:59:59` then `0:00:05` → the second is on 12-05.
  - `name_time_parses_arma_names`; `name_time_rejects_garbage` (proptest never panics).
  - `current_rpt_within_two_seconds` (start 1 s after the name time wins over a newer file); `current_rpt_newest_after_start` (no ±2 s match); `current_rpt_none_when_all_older`; `current_rpt_without_start_is_newest`.
  - `current_rpt_with_utc_offset` (Review Focus 5): offset 3600. The name says `16-00-00` local, the start is `15:00:01Z` → chosen. With offset 0 the same file is not within ±2 s.
  - `iso_utc_ms_formats`: `ManualClock` start (1_796_396_400 s) → `2026-12-04T15:00:00.000Z`.

- [ ] **Step 2: Run, expect failure:** `mise exec -- cargo nextest run -p agent-core`

- [ ] **Step 3: Implement** (`globset` is already a core dependency).

- [ ] **Step 4: Run, expect pass.**

- [ ] **Step 5: Commit** `Add RPT markers, line times and current-RPT choice`.

---

### Task 6: State derivation

**Files:**
- Create: `crates/core/src/state.rs`
- Test: `crates/core/tests/state.rs`

**Interfaces:**
- Consumes: `rpt::Marker`.
- Produces:
  - `enum Scm { Stopped, StartPending, Running, StopPending }`.
  - `struct Game { pub pid: u32, pub started_at: SystemTime }`: process start, or when the agent first saw this PID if it can't read the start.
  - `#[derive(Default)] struct RunMarkers { pub listening: bool, pub in_browser: bool, pub session_at: Option<SystemTime>, pub clean_shutdown: bool, pub ghost_line_at: Option<SystemTime> }`.
  - `RunMarkers::apply(&mut self, m: Marker, at: SystemTime)`: `session_at` and `ghost_line_at` keep the latest time.
  - `struct ServerFacts { pub scm: Scm, pub disabled: bool, pub game: Option<Game>, pub markers: RunMarkers, pub a2s_at: Option<SystemTime> }`.
  - `struct HcFacts { pub scm: Scm, pub disabled: bool, pub game: Option<Game>, pub markers: RunMarkers, pub stopped_at: Option<SystemTime> }`. `markers` are the current run's while running, else the last run's; `stopped_at` is the last RPT's modified time.
  - `pub const ONLINE_WITHIN: Duration = Duration::from_secs(30)`.
  - `fn server_state(f: &ServerFacts, now: SystemTime) -> ServiceState`.
  - `fn hc_state(hc: &HcFacts, server: Option<&ServerFacts>) -> HcState`. `server` is `None` when the server isn't watched: then no Connected check against a restart, and no ghost.
- The tables from spec §2, in order:
  - Disabled = disabled && Stopped. StartPending, or Running without game → Starting.
  - Running → Online if `a2s_at` ≥ now−30 s, else InBrowser / Listening / Running by markers.
  - HC Connected iff `session_at` > server `game.started_at` (or any session when the server has no game, or isn't watched).
  - Ghost rule A exactly as the spec.

- [ ] **Step 1: Write the failing tests:** one test per table row, plus:
  - `online_expires_after_30_s` (a2s at t, now t+31 → InBrowser);
  - `hc_waits_after_server_restart` (session before the server's new start → Waiting);
  - `ghost_when_unclean_stop_and_later_ghost_line` → GhostSuspected;
  - `no_ghost_after_clean_shutdown`;
  - `no_ghost_when_server_restarted_after_stop`;
  - `no_ghost_when_line_before_stop`;
  - `disabled_needs_stopped` (disabled but Running → Running path).
  - A proptest `derivation_never_panics` over arbitrary facts.

- [ ] **Step 2: Run, expect failure:** `mise exec -- cargo nextest run -p agent-core --test state`

- [ ] **Step 3: Implement.**

- [ ] **Step 4: Run, expect pass.**

- [ ] **Step 5: Commit** `Derive server and headless-client states from host facts`.

---

### Task 7: Admission and operation plans

**Files:**
- Create: `crates/core/src/control.rs`
- Test: `crates/core/tests/control.rs`

**Interfaces:**
- Consumes: `Topology`, `RateLimits`, `state::Scm`, protocol `Action`, `ControlError`, `OperationAction`, `Target`.
- Produces:
  - `enum Op { Control { service: ServiceId, action: Action }, RestartInstance { instance: InstanceId } }`, with `Op::action() -> OperationAction` and `Op::target() -> Target`.
  - `#[derive(Clone, Copy)] struct Current { pub scm: Scm, pub disabled: bool }`.
  - `struct RateWindow` (`VecDeque<(SystemTime, ServiceId)>`):
    - `new()`;
    - `fn record(&mut self, now: SystemTime, services: &[ServiceId])`;
    - `fn prune(&mut self, now)` (drops entries older than 60 s);
    - `fn per_service(&self, &ServiceId) -> u32`;
    - `fn total(&self) -> u32`.
  - `enum Until { RunningOrStopped, Listening }`.
  - `enum Step { Stop(Vec<ServiceId>), CheckPort(u16), Start { service: ServiceId, until: Until }, StartAll(Vec<ServiceId>) }`.
  - `struct Admitted { pub touched: Vec<ServiceId>, pub steps: Vec<Step>, pub port_check: Option<u16>, pub skipped: Vec<ServiceId> }`. `port_check` is the pre-acceptance PortInUse check (start of a stopped server); the caller asks the host and rejects with `PortInUse` if bound.
  - `fn admit(op: &Op, topo: &Topology, limits: RateLimits, window: &RateWindow, busy: &BTreeSet<ServiceId>, current: &BTreeMap<ServiceId, Current>) -> Result<Admitted, ControlError>`.
  - `pub const START_STOP_LIMIT: Duration = 60 s; pub const LISTENING_LIMIT: Duration = 180 s`.
  - `pub const PORT_UNKNOWN: &str = "game port unknown; run agent discover"`.
- Rules, in order:
  1. NotAllowed: the service or instance isn't in the topology, or there is no `current` entry.
  2. RateLimited: for any touched service, `per_service ≥ limit`; or `total + touched.len() > global`.
  3. Busy: any touched service is in `busy`; or a Restart/RestartInstance member is in StartPending/StopPending.
  4. Disabled: start or restart of a disabled service; RestartInstance with a disabled server. Disabled HCs go to `skipped` and are left out of `touched` and the steps.
  5. AlreadyRunning: start of a non-Stopped service. AlreadyStopped: stop of a Stopped one.
  6. Server start or restart with `game_port == None` → `Failed { message: PORT_UNKNOWN }`.
- Plans:
  - **Start:** `[Start{s, RunningOrStopped}]`, plus `port_check` for a server.
  - **Stop:** `[Stop([s])]`.
  - **Restart, Stopped:** as Start, with `port_check`.
  - **Restart, Running:** `[Stop([s]), CheckPort(p)?, Start{s, RunningOrStopped}]`.
  - **RestartInstance:** `[Stop(running HCs)?, Stop([server])?, CheckPort(p), Start{server, Listening}, StartAll(enabled HCs)?]`. Steps with empty lists are left out. `touched` = server + enabled HCs.
- `RestartInstance` counts as `touched.len()` accepted actions. That's the reading of "counts once per service it touches" for the global limit; ledger it as a ruling.

- [ ] **Step 1: Write the failing tests:** one per rule and plan above, over the fixture topology. Include:
  - `order_not_allowed_before_rate_limited`;
  - `rate_limit_ignores_entries_older_than_a_minute`;
  - `restart_instance_skips_disabled_hc_and_stopped_members`;
  - `restart_instance_disabled_server_is_disabled`;
  - `restart_of_pending_service_is_busy`;
  - `server_without_discovered_entry_cannot_start` (`Failed{PORT_UNKNOWN}`) but `can_stop`;
  - `hc_start_has_no_port_check`;
  - `global_limit_counts_each_touched_service` (19 recorded + RestartInstance touching 3 → RateLimited).

- [ ] **Step 2: Run, expect failure:** `mise exec -- cargo nextest run -p agent-core --test control`

- [ ] **Step 3: Implement.**

- [ ] **Step 4: Run, expect pass.**

- [ ] **Step 5: Commit** `Add control admission and operation plans`.

---

### Task 8: Drift and audit records

**Files:**
- Create: `crates/core/src/drift.rs`, `crates/core/src/audit.rs`
- Modify: `crates/core/Cargo.toml` (`serde_json` from dev to normal dependency)
- Test: `crates/core/tests/drift.rs`, `crates/core/tests/audit.rs`

**Interfaces:**
- Produces:
  - `drift::HostService<'a> { pub name: &'a str, pub path_name: &'a str }`.
  - `drift::drift(topo: &Topology, allowlist: &Allowlist, host: &[HostService<'_>], missing_dirs: &BTreeSet<ServiceId>) -> Vec<DriftWarning>`, sorted and deduplicated:
    - `NewServiceMatches` for permitted names that `topo.knows` doesn't know;
    - `ServiceMissing` for watched services not on the host;
    - `ProfileDirMissing` for `missing_dirs`;
    - `NotFireDaemon` for watched services whose `path_name` lacks `firedaemon.exe` (ASCII case-insensitive).
  - `audit::request_line(at: SystemTime, actor: &Actor, op: &Op, result: Result<(), &ControlError>) -> String`.
  - `audit::outcome_line(at, actor, op, result: &OperationResult, skipped: &[ServiceId]) -> String`.
  - Both return one JSON object, no trailing newline.
- Audit line shape (pinned by tests):

```json
{"ts":"2026-12-04T15:00:00.000Z","actor":{"account_id":"u","display_name":"d"},"action":"start","target":{"kind":"service","service":"TSS-HC2"},"result":"accepted"}
{"ts":"…","actor":{…},"action":"restart_instance","target":{"kind":"instance","instance":"tss-combat"},"result":"rejected","reason":{"reason":"busy"}}
{"ts":"…","actor":{…},"action":"restart_instance","target":{…},"result":"failed","step":{"kind":"wait_listening","service":"TSS Combat Server"},"error":{"reason":"failed","message":"server not Listening after 3 min"},"skipped":["TSS-HC2"]}
```

`skipped` only when non-empty; `result` is `accepted` | `rejected` | `succeeded` | `failed`.

- [ ] **Step 1: Write the failing tests:**
  - drift: `fixture_host_has_no_drift`, using the mock's `fixtures/scm/all-managed-services.txt` rows parsed in the test, and the topology from the fixtures;
  - `new_allowlisted_service_is_reported`;
  - `missing_service_and_dir_reported`;
  - `servy_path_is_not_firedaemon`;
  - audit: the three lines above exactly, plus `succeeded` with no `skipped`.

- [ ] **Step 2: Run, expect failure:** `mise exec -- cargo nextest run -p agent-core`

- [ ] **Step 3: Implement** (serde structs with `#[serde(skip_serializing_if = "Vec::is_empty")]`).

- [ ] **Step 4: Run, expect pass**; `mise run check:machete` stays clean.

- [ ] **Step 5: Commit** `Add drift comparison and audit records`.

---

### Task 9: Monitor: table, follower, A2S, drift and pushes

**Files:**
- Create: `crates/agent/src/monitor/mod.rs` (task, table, pushes), `crates/agent/src/monitor/follow.rs` (follower), `crates/agent/src/monitor/facts.rs` (host facts → core facts)
- Modify: `crates/agent/src/lib.rs`, `crates/agent/Cargo.toml` (dev-dep `tokio` with `test-util`)
- Create: `crates/agent/tests/harness/mod.rs`, `crates/agent/tests/monitor.rs`

**Interfaces:**
- Consumes: Tasks 2 and 4–8.
- Produces:
  - `monitor::Table { pub services: BTreeMap<ServiceId, Entry>, pub a2s: BTreeMap<InstanceId, Option<A2sInfo>>, pub drift: Vec<DriftWarning> }` (`Clone, Default`).
  - `Entry { pub status: agent_protocol::ServiceStatus, pub current: control::Current }`.
  - `monitor::Settings { pub follow_interval: Duration, pub a2s_every: Duration /*10 s*/, pub recheck_every: Duration /*60 s*/ }` with `Settings::new(follow_interval)`.
  - `monitor::spawn<H: HostBackend + 'static>(host: Arc<H>, topo: Arc<Topology>, allowlist: Allowlist, settings: Settings, clock: Arc<dyn Clock>, pushes: broadcast::Sender<Push>) -> Result<MonitorHandle, HostError>`. It does the first full read before returning, so the first `Snapshot` is complete.
  - `MonitorHandle` (Clone):
    - `table() -> watch::Receiver<Table>`;
    - `recheck(&self, service: &ServiceId)`: asks for an immediate re-read; the controller calls it after `start`/`stop`;
    - `lines() -> broadcast::Receiver<FollowedLine>`.
  - `FollowedLine { pub service: ServiceId, pub text: Arc<str> }`: the subscription point for #12.
  - `monitor::snapshot(table: &Table, topo: &Topology, build: &str) -> Snapshot`.
- Behaviour:
  - Host events arrive through a `tokio::sync::mpsc::UnboundedSender` inside the `EventSink`. `Service(s)` → re-read s. `FileCreated/Removed` in a dir → re-read the services using that dir. `Resync` → re-read all.
  - Every host call goes through `tokio::task::spawn_blocking`.
  - **Follower:** every `follow_interval`, for each service with a discovered entry:
    - Read new bytes of its current RPT (`open_shared`, `Seek` to the saved position) and split complete CRLF/LF lines, keeping a partial tail.
    - For each line: `split_stamp`, `LineClock` → UTC time via `utc_offset` at the game start; then `marker` → `RunMarkers::apply`; then broadcast it as a `FollowedLine`.
    - Re-derive if a marker was found.
    - For a stopped HC, follow its last RPT the same way, so `clean_shutdown` and `stopped_at` are known.
  - **Run identity:** when a service's game PID changes or its current RPT name changes, reset its `RunMarkers` and follow the new file from offset 0.
  - **A2S:** every `a2s_every`, for each server whose state is InBrowser or Online, `a2s_info(127.0.0.1:query_port)`. An answer sets `a2s_at`. A change of `Option<A2sInfo>` (name, map, mission, players, max) → `Push::A2sChanged`. A server below InBrowser has `None`.
  - **Pushes:** a change of `RunState` or `game_pid` → `Push::StateChanged`, with `since` = the clock's now. The initial `since` = the game start for states from Running up (Waiting/Connected for HCs), else the monitor's start time.
  - **Every `recheck_every`:** re-read all services; compute drift (`services()`, and `list_dir` NotFound per discovered profiles dir). A changed set → `Push::Drift`.
  - Log the topology's grouping warnings once at start (`tracing::warn!`).
- Harness (`tests/harness/mod.rs`):
  - `PausedClock { base: SystemTime /* ManualClock::new().now() */, start: tokio::time::Instant }`, implementing `agent_host::Clock`.
  - `async fn monitor() -> (MockHost, MonitorHandle, broadcast::Receiver<Push>)` over the fixture config.
  - `async fn next_push(rx, pred, within: Duration) -> Push`, which uses `tokio::time::timeout` (paused time advances automatically).

- [ ] **Step 1: Write the failing tests** (`#[tokio::test(start_paused = true)]`):
  - `initial_table_matches_running_fixture` (Review Focus 1): after 11 s, server `Online`, HC1 `Connected`, HC2 `Stopped`; `a2s[tss-combat] == Some{map:"Altis", mission:"Waiting", max_players:40, ..}`; snapshot has one instance and empty drift.
  - `external_stop_is_pushed`: `host.stop(HC1)` directly, then StateChanged HC1 `Stopping`, then `Stopped` with `game_pid: None`, without any request.
  - `start_progresses_through_server_states`: stop the server (host), wait Stopped; `host.start(server)`. Pushes in order: Starting, Running, Listening (≈50 s), InBrowser (≈51 s), Online (next A2S); and one `A2sChanged` to `Some`.
  - `restart_resets_markers_to_the_new_run` (Review Focus 3): after a host restart of the server, Listening is not reported before the new run's 50 s line.
  - `partial_line_is_matched_once_complete` (Review Focus 4):
    - Subscribe to `lines()`.
    - `host.append(current_rpt, b"12:00:00 Connected to Ste")`, advance 300 ms: no line yet.
    - Append `b"am servers\r\n"`: exactly one `FollowedLine` with that text.
  - `deleted_rpt_does_not_break_the_follower`: delete HC1's current RPT; the monitor keeps running; HC1 stays `Connected`.
  - `followed_lines_carry_no_diagnostics_into_state`: append a diagnostics player line; the table is unchanged.

- [ ] **Step 2: Run, expect failure:** `mise exec -- cargo nextest run -p agent --test monitor`

- [ ] **Step 3: Implement.** The state loop is one task. It selects on host events, the follow, A2S and recheck intervals (`MissedTickBehavior::Delay`), and recheck requests. It owns the facts and `send_modify`s the watch.

- [ ] **Step 4: Run, expect pass;** then `mise exec -- cargo nextest run -p agent` (the existing conn tests stay green).

- [ ] **Step 5: Commit** `Add the monitor: state table, log follower, A2S and drift`.

---

### Task 10: Controller, audit file and handler

**Files:**
- Create: `crates/agent/src/controller.rs`, `crates/agent/src/audit.rs`, `crates/agent/src/handler.rs`
- Modify: `crates/agent/src/lib.rs`
- Test: `crates/agent/tests/control.rs` (uses the Task 9 harness, extended with the controller)

**Interfaces:**
- Consumes: `MonitorHandle`, `control::{admit, Admitted, Step, Until, Op, RateWindow}`, `audit::{request_line, outcome_line}`, `private_file::create`.
- Produces:
  - `audit::AuditLog::open(path: &Path) -> io::Result<AuditLog>`: creates the file with `private_file::create(path, b"")` if missing, else `private_file::check` and opens it for append. `AuditLog::append(&self, line: &str)` writes `line + "\n"`; errors are logged, never returned to the page. `AUDIT_FILE = "audit.jsonl"`.
  - `controller::Controller<H>::new(host: Arc<H>, topo: Arc<Topology>, limits: RateLimits, clock: Arc<dyn Clock>, monitor: MonitorHandle, pushes: broadcast::Sender<Push>, audit: AuditLog) -> Arc<Self>`.
  - `Controller::submit(self: &Arc<Self>, actor: Actor, op: Op) -> Response` (`ControlAccepted` / `ControlRejected`).
  - `handler::AgentHandler<H>::new(controller: Arc<Controller<H>>, monitor: MonitorHandle, topo: Arc<Topology>, build: String)`, implementing `dispatch::Handler`:
    - `Snapshot` → `Response::Snapshot`;
    - `Control`/`RestartInstance` → `submit`;
    - log requests → `Unsupported`.
- Behaviour:
  - **Admission:**
    - Under a `tokio::sync::Mutex<ControlState { busy: BTreeSet<ServiceId>, window: RateWindow }>`: prune, read `current` from the table, `admit`.
    - If `port_check`, call `udp_port_in_use` (`spawn_blocking`); bound → `PortInUse{port}`.
    - On success: mark `touched` busy, `window.record`, spawn the operation task. Audit the request line in both cases.
  - **Step runner:** a `Stop` stops each service still running (a `NotActive` error counts as stopped), then waits until all are `Stopped`, at most `START_STOP_LIMIT`.
    - Each wait is `watch::Receiver::wait_for` under `tokio::time::timeout`.
    - After each host call, `monitor.recheck(service)`.
  - **Failure messages** (exact):
    - `"not stopped after 60 s"`;
    - `"not running after 60 s"`;
    - `"stopped while starting"`;
    - `"server not Listening after 3 min"`;
    - a host error is `Failed { message: HostError::to_string() }`;
    - a bound port at `CheckPort` is `PortInUse{port}`.
  - **Step mapping:**
    - `Stop` → `OperationStep::Stop{service}`, naming the first service that failed;
    - `CheckPort(p)` → `CheckPort{port}`;
    - `Start{until: RunningOrStopped}` → `Start{service}`;
    - `Start{until: Listening}`: the host call failing is `Start{service}`, the wait is `WaitListening{service}`;
    - `StartAll`: start each, wait each `RunningOrStopped`.
  - **Wait ends:** `RunningOrStopped` ends when SCM is Running with a game process (Running), or Stopped (→ failure). `Listening` ends at server state ≥ Listening (Listening, InBrowser, Online).
  - **End of an operation:** clear busy for `touched` (also on failure and panic: use a drop guard), push `OperationFinished`, audit the outcome line.

- [ ] **Step 1: Write the failing tests** (`start_paused = true`; harness builds monitor + controller + handler over a tempdir audit path):
  - `start_hc2_succeeds_and_is_audited`:
    - `Control{TSS-HC2, Start}` → `ControlAccepted`.
    - Pushes: HC2 Starting, Waiting, then `OperationFinished{Start, Service HC2, Succeeded}`; Connected follows after ≈49 s.
    - `audit.jsonl` has 2 lines: `accepted`, `succeeded`.
  - `two_quick_starts_one_accepted` (spec Review Focus 5): the second is `Busy`; after `OperationFinished`, a third is `AlreadyRunning`.
  - `operation_survives_a_dropped_request`: spawn `handler.handle(start HC2)`, await `ControlAccepted`, drop the push receiver and subscribe a new one (a reconnect). `OperationFinished` still arrives once. Re-sending meanwhile gives `Busy`.
  - `restart_instance_runs_in_order`:
    - HC2 is stopped, so it has no stop step.
    - Push order: HC1 Stopping/Stopped → server Stopping/Stopped → server Starting … Listening → HC1 and HC2 Starting → `OperationFinished Succeeded`.
    - No HC `Starting` before the server is Listening.
  - `restart_instance_port_taken_fails_at_check_port`: `bind_foreign_udp(2330)` before the request. Accepted, then `Failed{step: CheckPort{2330}, error: PortInUse{2330}}`; the server stays Stopped and the HCs aren't started.
  - `stopped_server_start_with_port_taken_is_rejected` → `ControlRejected{PortInUse{2330}}`, audited `rejected`.
  - `start_that_stops_again_fails` (Review Focus 2): `set_start_behavior(HC2, Fails)` → `Failed{Start{HC2}, Failed{"stopped while starting"}}`; then a new start is accepted (not Busy).
  - `start_that_hangs_times_out_after_60_s`: `Hangs` → `Failed{Start{HC2}, Failed{"not running after 60 s"}}` at ≈60 s.
  - `unknown_service_is_not_allowed`: `ASG-HC1` → `NotAllowed`, audited.
  - `snapshot_request_answers_from_the_table`.
  - `log_requests_are_unsupported`.

- [ ] **Step 2: Run, expect failure:** `mise exec -- cargo nextest run -p agent --test control`

- [ ] **Step 3: Implement.**

- [ ] **Step 4: Run, expect pass;** then `mise exec -- cargo nextest run -p agent`.

- [ ] **Step 5: Commit** `Add the controller, audit log and request handler`.

---

### Task 11: Wiring: `agent run` and `agent run --mock`

**Files:**
- Create: `crates/agent/src/runtime.rs`
- Modify: `crates/agent/src/cli.rs`, `crates/agent/src/conn.rs`, `crates/agent/src/lib.rs`, `fixtures/README.md` (how to run mock mode), `docs/handoff.md` untouched
- Test: `crates/agent/tests/cli.rs`, unit tests in `conn.rs`

**Interfaces:**
- Produces:
  - `runtime::start<H: HostBackend + 'static>(host: Arc<H>, config: &Config, config_dir: &Path, clock: Arc<dyn Clock>, build: String) -> Result<(Arc<AgentHandler<H>>, broadcast::Sender<Push>), String>`. It builds the topology, the monitor (follow interval from config), the audit log at `config_dir/audit.jsonl` and the controller. It must be called inside a tokio runtime.
  - `conn::endpoint`: `https` → `wss`, `http` → `ws`.
  - `Command::Run { #[arg(long)] mock: bool }`:
    - Without `--mock` on Windows: `Config::load` + `WindowsHost`.
    - Without `--mock` elsewhere: error `"agent run needs Windows; use --mock"`.
    - With `--mock`: `Config::load_with(dir, SitePolicy::LoopbackOnly)` + `MockHost::new(Arc::new(SystemClock))`, logging a warning that the host is fake.

- [ ] **Step 1: Write the failing tests:**
  - `conn.rs`: `endpoint_maps_http_to_ws` (`http://localhost:8080` → `ws://localhost:8080/agent/ws`).
  - `cli.rs`:
    - `mock_refuses_a_remote_site`: config dir with the fixture `agent.toml` (https remote) and a key → `run --mock` exits non-zero and stderr names the loopback rule. Uses the existing CLI test pattern.
    - `run_without_mock_on_linux_says_so` (`#[cfg(not(windows))]`).

- [ ] **Step 2: Run, expect failure:** `mise exec -- cargo nextest run -p agent`

- [ ] **Step 3: Implement**; `run_agent` replaces the `Unsupported` handler with `runtime::start`'s handler. Document `--mock` in `fixtures/README.md`: copy `fixtures/config/`, set `site_url = "http://localhost:<port>"`, run `agent keygen` then `agent run --mock --config-dir <dir>`.

- [ ] **Step 4: Run the gate:** `mise run check`. Expected: exit 0.

- [ ] **Step 5: Commit** `Wire the monitor and controller into agent run, with --mock`.

---

## After the plan

- The final whole-branch review, then the finishing menu.
- After the merge, when the user says so: push, watch the Ubuntu and Windows CI jobs (Task 3's Windows tests run only there), then tag `protocol-v1.1.0`.
