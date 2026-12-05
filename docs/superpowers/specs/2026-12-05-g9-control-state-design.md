# G9 Control, state model, drift and agent audit: design

Issue: #9. Parent: `2026-12-04-gameserver-panel-design.md` (tss-page) "Control rules", "State model per service", "Drift"; handoff §7.3 (ghost HCs), §8.4 (RPT markers), §9 (A2S). Builds on #4 (connection, `Handler`, push channel), #6 (`HostBackend`, `MockHost`), #7 (`WindowsHost`).

## Intent

Admins start, stop and restart the TSS servers and headless clients from tss-page and see whether a server is really up (listening, in the browser, players), not just "service running". The agent is the authority: it decides the state of every service, enforces the control rules itself (a compromised page can only do what the panel can), tells the page about every change including ones nobody clicked, warns when the host no longer matches its config, and keeps its own audit of who did what.

The owner prefers event-driven, streaming designs over polling, specifically so that no service state is missed and log lines propagate fluently. Where Windows offers reliable events the agent uses them; where it doesn't (growing log files, A2S), it reads on a short interval, and says so.

## Goals

### 1. Host change stream (new in `HostBackend`)

- The port gains a subscription that delivers `HostEvent`s: a watched service changed (its SCM state or process), a file appeared in a watched directory, a file disappeared, and "resync" (events may have been lost: re-read everything).
- Events say *what to look at*, not the new state: the consumer re-reads the facts (`status`, `game_process`, `list_dir`) after each event. So a merged or late notification can't produce a wrong state, only a later one.
- **Windows:**
  - Services: `NotifyServiceStatusChangeW` for each watched service, re-registered after every notification, on one dedicated thread in an alertable wait (needs only `SERVICE_QUERY_STATUS`, which the agent is granted).
  - Directories: `ReadDirectoryChangesW` with `FILE_NOTIFY_CHANGE_FILE_NAME` on each watched profile dir (new and deleted RPTs and console logs). A buffer overflow becomes "resync".
  - Not used for file growth: NTFS updates the size of a file another process holds open lazily, so "file grew" notifications are unreliable for logs being written. Growth is handled by the follower (3).
  - Raw calls in `crates/host/src/windows/ffi.rs`, as for #7.
- **Mock:** emits the same events from its timeline (start/stop transitions, a new RPT at start), as it syncs to its clock.

### 2. State derivation (pure, `agent-core`)

From the facts of one service (SCM state and start mode, wrapper PID, game process, the markers seen in its current run's RPT, the last A2S answer) to the protocol's `RunState`:

**Server** (`ServiceState`):

| Facts | State |
|---|---|
| start mode Disabled and SCM Stopped | Disabled |
| SCM Stopped | Stopped |
| SCM StartPending, or Running without a game process | Starting |
| SCM StopPending | Stopping |
| game process up, no marker yet | Running |
| `Initializing Steam server` seen | Listening |
| `Connected to Steam servers` seen | InBrowser |
| A2S answered within the last 30 s | Online |

**Headless client** (`HcState`):

| Facts | State |
|---|---|
| Disabled / Stopped / Starting / Stopping | as for servers |
| game process up, no `sessionID` yet | Waiting |
| `sessionID: …` seen after its server's current game process started | Connected (else Waiting: after a server restart the client counts as waiting until it logs a new session) |
| ghost rule (below) | GhostSuspected (instead of Stopped) |

- **Ghost rule (owner's choice A).** A headless client is GhostSuspected when all hold:
  - it is stopped;
  - its last run's RPT ends without the clean-shutdown marker (`Memory should be free now.` / `<n> B not deallocated`);
  - its server's game process has run without a restart since before that stop;
  - the server's RPT has logged `Slow network for player name='headlessclient' … DisconnectTimeout too high` after that stop.

  It clears when the server's game process changes (restart) or the headless client is started again.
- **Current RPT** of a run: the RPT in the profile dir (matching the service's `rpt_glob`) whose name time is within ±2 s of the game process start; else the newest one created after the start; else none (state from SCM and process only). Without a start time (#7: may be unreadable), the newest RPT.
- **Markers:** the handoff §8.4 patterns, matched after stripping the timestamp. Only the current run's RPT counts, so markers of an earlier run never leak into the state.
- A restart that happened between two looks (a new game PID or a new current RPT) is a change of state like any other: the run's markers start empty.

### 3. Log follower

- Keeps the current RPT of every watched service open (shared read, #7) and reads new bytes every `follow_interval` (default 250 ms, configurable in `agent.toml`; the owner has not yet measured how often Arma flushes, so the value may be tuned later).
- It splits complete lines (keeping a partial last line until it completes), feeds them to the marker matcher, and switches files when a run's current RPT changes.
- #12's live view (tail) will subscribe to the same follower later. #9 builds the follower with a line-subscription point but no tail protocol.

### 4. A2S

- Queried every 10 s for each server whose state is InBrowser or Online (the only polled fact).
- Its answer feeds Online and the snapshot's `A2sInfo`.
- Protocol change (additive, backward-compatible): `agent_protocol::A2sInfo` gains `#[serde(default)] mission: String`. The host's `A2sInfo` gains `name`, which the parser already reads. tss-page can show `mission` later.

### 5. State table and pushes

- The agent keeps one table of `ServiceStatus` per watched service. It re-derives a service after every event for it, every follower read that found a marker, every A2S answer, and every 60 s for all services (safety net and drift).
- Any change of `RunState` or `game_pid` becomes a `Push::StateChanged` with `since` = when the agent saw the change. That includes changes nobody clicked: an external stop, a FireDaemon crash restart, a Disabled set by hand.
- `Request::Snapshot` answers from the table: instances (config `instances`, else #5's grouping), their services, A2S info of the server, the current drift warnings, agent build.

### 5a. Protocol additions (owner decisions, additive, protocol 1.0 → 1.1)

Older tss-page builds decode unknown pushes as `Push::Unknown` and ignore them; `mission` has `serde(default)`.

- **`Push::OperationFinished { action, target, actor, result }`**, sent once when an accepted operation ends.
  - `action`: the `Action` or restart-instance.
  - `target`: service or instance.
  - `actor`: who asked.
  - `result`: `Succeeded`, or `Failed { step, error: ControlError }`. That carries, for example, `PortInUse` found after a restart's stop step, a 60 s timeout, a Windows error, or "server not Listening after 3 min".
- **`Push::A2sChanged { instance, a2s: Option<A2sInfo> }`**, sent when an instance's A2S info changes: name, map, mission, players or max players, or answering/not answering. Player counts thus stream to the page instead of only being in the snapshot.
- `A2sInfo.mission` (see 4).

### 6. Control rules (pure admission in `agent-core`, run by one controller task in `agent`)

`Request::Control { service, action }` and `Request::RestartInstance { instance }` are checked in this order. The first failure answers `ControlRejected`:

1. **NotAllowed:** the service isn't allowlisted, or not in the agent's config (instances or `discovered.toml`); the instance isn't configured.
2. **RateLimited:** accepted control actions in the last minute ≥ `per_service_per_minute` for that service, or ≥ `global_per_minute` overall (config, defaults 6 and 20). Rejected requests don't count. `RestartInstance` counts once per service it touches.
3. **Busy:** an operation on that service (or on any service of the instance) is running. Busy requests are never queued.
4. **Disabled:** the start mode is Disabled (start, restart).
5. **AlreadyRunning / AlreadyStopped:** a start of a service that isn't Stopped; a stop of one that is.
6. **PortInUse { port }:** starting a stopped server whose game port is bound by any process (`udp_port_in_use`). Headless clients bind no game port. For a restart the port can only be checked after the stop step, so there it is a step of the operation (see "Outcome" below).

**Restart preconditions (builder-check calls):**
- *Restart of one service:* a Stopped service is simply started (restart means "make it run fresh"). A service in StartPending or StopPending that nobody in the agent started is rejected `Busy`, since the SCM can't take a control in a pending state.
- *RestartInstance:*
  - members already stopped skip their stop step;
  - a Disabled headless client is skipped (not started), and the audit says so;
  - a Disabled server rejects the whole request with `Disabled`.
- *A service without a `discovered.toml` entry* (no `discover` run yet, or a service only named in `instances`):
  - it is watched with SCM and process facts only, so its state stops at Running (no follower, markers, ghost rule or A2S);
  - stopping it is allowed;
  - starting a *server* without a known game port is refused with `Failed { message: "game port unknown; run agent discover" }`. The port check is the safety net against two servers on one port and is never skipped silently.
- *Discovered services that grouping can't place in an instance* (two servers on one port, a headless client without a known server) are not controllable (`NotAllowed`) and not in the snapshot. The agent logs grouping's warning at startup.

Accepted → `ControlAccepted` at once; the operation runs on the controller, independent of the connection.

- **Operations and their "busy" lifetime:**
  - Start: until SCM Running or Stopped, at most 60 s.
  - Stop: until Stopped, at most 60 s.
  - Restart (one service): stop, then start, as above.
  - **RestartInstance:**
    1. Stop the headless clients (together) and wait until they are Stopped.
    2. Stop the server and wait until it is Stopped.
    3. Check its port.
    4. Start the server and wait for Listening, up to 3 min.
    5. Start the headless clients.

    On a timeout or failure the sequence ends where it is (the headless clients aren't started without a Listening server).
- **Stop always through the SCM** (`HostBackend::stop`). The agent never terminates a process.
- **Two-admin burst** (issue plan Review Focus 5): the first start is accepted. The others get Busy while it runs, AlreadyRunning after.
- **Reconnect mid-operation** (Review Focus 2): the operation lives in the controller, not in the request task, so a reconnect neither aborts nor repeats it. A re-sent request gets Busy or AlreadyRunning/AlreadyStopped. After reconnecting, the page's Snapshot shows the real state.

### 7. Drift (pure comparison in `agent-core`)

Every 60 s, from `services()` and `list_dir`:
- **NewServiceMatches { name }:** an allowlisted service on the host that the config doesn't know.
- **ServiceMissing { service }:** a configured service that's gone.
- **ProfileDirMissing { service }:** its profiles dir doesn't exist.
- **NotFireDaemon { service }:** its `PathName` doesn't contain `FireDaemon.exe` (case-insensitive).

The set is in the snapshot, and `Push::Drift` is sent whenever it changes.

### 8. Audit

- Append-only JSON lines in `audit.jsonl` in the agent's config dir, created with the agent-only ACL (`private_file`, as the key).
- One line when a control request is answered:
  - `ts` (ISO 8601 UTC, ms)
  - `actor` (`account_id`, `display_name`)
  - `action` (`start` / `stop` / `restart` / `restart_instance`)
  - `target` (service or instance)
  - `result` (`accepted`, or `rejected` with the reason)
- One more line when an accepted operation ends (the same outcome as `Push::OperationFinished`) (`succeeded`, or `failed` with the step and reason, e.g. "server not Listening after 3 min").
- Log views are audited by #12 in the same file.
- No rotation: a few dozen lines a day.

### 9. Wiring

- `agent run` builds the controller and state loop over `WindowsHost` (Windows).
- `agent run --mock` runs them over `MockHost` with the system clock, on any OS, so tss-page development can run against a fake host. It loads the normal `--config-dir` (whose `agent.toml` must name the fixture services, e.g. a copy of `fixtures/config/`).
  - In mock mode only, an `http://` site URL is accepted for `localhost` / `127.0.0.1` / `::1`.
  - Mock mode refuses any non-loopback site URL, so a fake host can never push fake states to the production page. (Builder-check call.)
- The handler answers Snapshot, Control and RestartInstance. Log requests stay `Unsupported` until #10–#12.

## Non-goals

- The tss-page side (buttons, SSE, its own rate limits and audit view), done by tss-page issues.
- Log queries, the tail protocol, the pattern engine (#10–#12).
- `discover` and the permissions it grants (#8).
- Installing the agent as a service (#13).
- Restart policies or automatic recovery: the agent reports; humans act.

## Anti-goals

- A state that is wrong rather than late: events only trigger re-reads; the state is always derived from facts read after the event.
- An operation executed twice for one click, or queued behind another.
- Killing `arma3server_x64.exe`, or any stop not through the SCM.
- A request answered from the client's word: service and instance IDs are checked against the agent's own config on every request.
- Tests that sleep in real time or depend on thread timing (the mock and a paused clock drive everything).
- Personal data in the agent's pushes: player names from diagnostics blocks are not read into state.

## Constraints

- `unsafe` only in `crates/host/src/windows/ffi.rs`. Numeric states only, never localized text.
- `agent-core` stays pure (no I/O, no clock reads: time is passed in).
- Windows-only event code is tested in the Windows CI job; the event *consumer* is tested on Linux against the mock.
- Definition of done: `mise run check` passes; Windows CI green.

## Approaches

- **How changes are noticed:**
  - (A) polling everything every 2 s;
  - (B, chosen) **events where Windows offers reliable ones** (service notifications, directory watcher), a short-interval reader for growing logs (NTFS growth events are unreliable for open files), A2S polled (no events exist), and a 60 s safety re-check.

  The owner chose B. Missed states and fluent log propagation matter to them, and polling felt like the lazy approach. Cost: Windows event sources with a notifier thread and more `ffi`, tested only in Windows CI.
- **Where the logic lives:**
  - (A, chosen) pure rules in `agent-core` (state derivation, admission, restart steps, drift, audit records) with a thin async runtime in `agent` (one controller task, one state loop);
  - (B) everything in the agent behind locks: fewer types, but every rule testable only through the async runtime, and "one operation per service" becomes lock juggling.

  A matches the issue's file list.
- **Ghost headless clients:**
  - (A, chosen by the owner) per-HC inference from its unclean stop plus the server's ghost line;
  - (B) flag every stopped HC on any ghost line: noisy;
  - (C) flag the server instead: honest about the ambiguity, but GhostSuspected is an HC state in the protocol.

## Decided

- Event-driven as above. Follower interval 250 ms, configurable. A2S every 10 s from InBrowser on, Online = answered within 30 s. Safety re-check and drift every 60 s.
- Ghost rule A.
- The admission order above. Busy is never queued. Rate limits count accepted actions only.
- Restart instance order and its 3-minute Listening timeout. Start/stop wait at most 60 s.
- `A2sInfo.mission` added to the protocol (`serde(default)`); `name` added on the host side.
- Protocol 1.1: `Push::OperationFinished` (failures after `ControlAccepted` reach the page) and `Push::A2sChanged` (live player counts). Owner's choices 1A and 2A.
- Audit file `audit.jsonl` with the agent-only ACL, JSON lines, no rotation.
- `agent run --mock` included.

## Left to the builder

Type and module names; the shape of the subscription in `HostBackend` (it must stay a synchronous trait: a blocking receiver bridged with `spawn_blocking` is fine); how the mock is driven in tests (one test clock for both `ManualClock` and tokio's paused time); the exact `since` for the initial table; how the controller and the state loop share the table; the `agent.toml` key name for the follower interval.
