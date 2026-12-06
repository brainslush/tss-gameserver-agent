# Windows Service, Install and Release Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Run the agent as a crash-restarting Windows service that stops gracefully, installs, updates and uninstalls with one elevated command, logs to a rolling UTC file, and ships as a zip from a tagged release.

**Architecture:**
- **Shutdown signal.** A `Shutdown` signal is threaded through `session::run` and `dispatch::serve`, so foreground `run` (Ctrl+C) and the service (SCM Stop) share one graceful path.
- **Supervision.** `runtime::start` hands back the monitor and registry tasks; a supervisor ends the process non-zero if either dies.
- **Install and uninstall.** These are plain functions in the `agent` crate, written against three ports: the existing `Security` port, a new `ServiceSetup` port in `agent-host` (create, configure and delete our own service), and the file system. They are tested on Linux with fakes, and once end to end on the elevated Windows runner.

**Tech Stack:**
- Rust 1.100 (pinned);
- `windows-service` 0.8;
- `tracing-appender` (new);
- `tokio`;
- GitHub Actions on `windows-latest`.

**Spec:** `docs/superpowers/specs/2026-12-06-g13-service-install-design.md`

## Global Constraints

- **Gate:** `mise run check` exits 0, and cargo runs only through `mise exec --` or `mise run`. Run `mise exec -- cargo fmt --all` before every commit, because the hk hook fails silently on fmt.
- **Commits** end with:
  ```
  Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
  Claude-Session: https://claude.ai/code/session_01548BUesi9gUPYssxRDkw1v
  ```
  Never push.
- **Unsafe code:** `unsafe` is allowed only in `crates/host/src/windows/ffi.rs`, behind safe wrappers.
- **No localized text:** never parse localized Windows text. Use status codes, `TokenElevation`, SCM states and SDDL.
- **Our service only:** the service name is `agent_host::SERVICE_NAME` (`tss-gameserver-agent`), and the account is `NT SERVICE\tss-gameserver-agent` (SID `agent_host::service_sid(SERVICE_NAME)`). Install and uninstall touch no other service. The exception is `uninstall --purge`, which only removes the agent SID's own ACEs.
- **No secrets in output:** no key, HC password or `server.cfg` content in any output, log or error. Messages name paths only.
- **Paths:**
  - Program dir: `%ProgramFiles%\tss-gameserver-agent\tss-gameserver-agent.exe`.
  - Config dir default: `%ProgramData%\tss-gameserver-agent` (`config_dir()`).
  - Logs: `<config dir>\logs\agent.YYYY-MM-DD.log`, daily, keeping 14 files.
- **Timeouts:**
  - The close handshake waits ≤ **2 s** (`CLOSE_WAIT`).
  - StopPending wait hint: **10 s**.
  - Install and uninstall wait ≤ **60 s** for Stopped (`STOP_WAIT`).
- **Recovery actions:** restart after **10 s, 10 s, 60 s**; reset after **1 day**; the non-crash-failures flag set; start type automatic (delayed).
- **Production site policy:** `SitePolicy::HttpsOnly`. No test-only bypass in the shipped binary.
- **Tests never reach a real host.** Admin-only Windows tests are `#[ignore = "needs admin; CI runs it"]` and run in the Windows CI job with `--run-ignored all`.

## Review Focus

1. **Update run from inside Program Files, or while the service runs.** `install` must never copy over the running binary or over itself. Expected: the same file is skipped, the service is stopped before the swap, and the old binary is replaced atomically.
   → Task 5 `install_from_program_dir_skips_copy`, `update_stops_swaps_and_restarts`.
2. **Rerunning `install` on a host that has a key.** Expected: the key is never regenerated, and the output says "unchanged".
   → Task 5 `rerun_keeps_key`.
3. **SCM Stop arriving while the agent sleeps in reconnect backoff (up to minutes) or mid-handshake.** Expected: it stops within the 10 s wait hint and doesn't sleep out the backoff.
   → Task 1 `shutdown_during_backoff_returns_promptly`.
4. **A bad `agent.toml` or a missing key at service start.** Expected: one log line naming the file, Stopped with a documented exit code, no tight loop. The recovery actions pace retries.
   → Task 7 `start_failure_reports_exit_code`.
5. **`uninstall --purge` with `discovered.toml` missing or corrupt, or a revoke failing halfway.** Expected:
   - service grants are still revoked by scanning;
   - what can't be cleaned is listed;
   - on any revoke failure the config dir is kept.

   → Task 6 `purge_without_baseline_revokes_services`, `purge_failure_keeps_config_dir`.

---

### Task 1: Graceful shutdown through the session

**Files:**
- Create: `crates/agent/src/shutdown.rs`
- Modify:
  - `crates/agent/src/session.rs` (`run`, `attempt`)
  - `crates/agent/src/dispatch.rs` (`serve`, `ServeEnd`)
  - `crates/agent/src/lib.rs`
- Test: `crates/agent/tests/conn.rs`, using the existing fake page in `tests/support`

**Interfaces:**
- Produces:
  - `shutdown::Shutdown`:
    - `Shutdown::new() -> (ShutdownTrigger, Shutdown)`
    - `Shutdown: Clone`
    - `async fn wait(&mut self)` returns once triggered, and at once if already triggered
    - `fn is_set(&self) -> bool`
  - `ShutdownTrigger::trigger(&self)`, idempotent.
  
  Build it on `tokio::sync::watch`; no new dependency.
  - `session::run(settings, key, handler, pushes, shutdown: Shutdown)` now returns `()` and ends only on shutdown.
  - `dispatch::serve(.., shutdown: Shutdown) -> ServeEnd`, with a new `ServeEnd::Shutdown`.
  - `pub const CLOSE_WAIT: Duration = Duration::from_secs(2)` in `dispatch`.

- [ ] **Step 1: Write the failing tests** in `tests/conn.rs` (time-paused where the harness allows):
  - `shutdown_sends_close_and_returns`: connect to the fake page and complete the handshake. Trigger shutdown. Assert that the page receives `Message::Close(_)` and that `run` returns within `CLOSE_WAIT` + 1 s.
  - `shutdown_during_backoff_returns_promptly`: the page refuses the TCP connection, so the agent is sleeping in backoff with `backoff_max` ≥ 60 s. Trigger shutdown. Assert that `run` returns within 1 s.
  - `peer_close_is_answered`: the page sends Close. Assert that the page receives the agent's Close reply before the socket ends. This is the #4 item.
- [ ] **Step 2: Run** `mise exec -- cargo nextest run -p agent --test conn`. Expected: a compile failure (no `Shutdown`, wrong arity).
- [ ] **Step 3: Implement.**
  - `serve` selects on `shutdown.wait()`. On shutdown, send Close, then keep reading until the peer's Close or the end of the stream, for at most `CLOSE_WAIT`. Request tasks are shut down as today.
  - On a peer Close, send the reply and flush before returning `ServeEnd::Closed`.
  - `run` selects the backoff sleep and `attempt` against `shutdown.wait()`.
- [ ] **Step 4: Run** the same command, then `mise run check`. Expected: all pass. Fix the existing callers in `cli.rs` and the tests by passing a never-triggered `Shutdown`; `cli` wiring comes in Task 2.
- [ ] **Step 5: Commit** "Stop the session gracefully on shutdown".

### Task 2: Supervision and foreground shutdown

**Files:**
- Modify:
  - `crates/agent/src/runtime.rs`
  - `crates/agent/src/monitor/mod.rs` (expose its task handle)
  - `crates/agent/src/logs/registry.rs` (expose the follow task handle)
  - `crates/agent/src/cli.rs` (`serve`, `run_agent`)
- Test: `crates/agent/tests/control.rs` or a new `crates/agent/tests/supervise.rs`

**Interfaces:**
- Consumes: Task 1 `Shutdown`.
- Produces:
  - `runtime::start(..) -> Result<Started<H>, String>`, where `pub struct Started<H> { pub handler: Arc<AgentHandler<H>>, pub pushes: broadcast::Sender<Push>, pub tasks: Supervised }`.
  - `Supervised::died(self) -> TaskDied`, which resolves when the first supervised task ends. Its fields are `pub struct TaskDied { pub task: &'static str /* "monitor" | "log registry" */, pub message: String /* the panic text, or "ended" */ }`.
  - `cli::serve(..., shutdown: Shutdown) -> Result<(), RunError>`, which runs `session::run` until shutdown, or returns `Err(RunError::TaskDied(TaskDied))` first.
  - `pub enum RunError { Start(String), TaskDied(TaskDied) }`, in `crates/agent/src/runtime.rs`.
- Foreground `run` triggers shutdown on `tokio::signal::ctrl_c()`. A `TaskDied` is logged at `error` and the process exits non-zero.

- [ ] **Step 1: Write the failing tests.**
  - `a_dead_monitor_ends_serve`: inject a panic into the monitor through the mock host, the same way #12's `a_panicking_update_keeps_following` injects one. Assert that `serve` returns `Err(RunError::TaskDied(t))` with `t.task == "monitor"` within 1 s.
  - `shutdown_ends_serve_ok`: trigger shutdown. Assert `Ok(())`.
- [ ] **Step 2: Run** these tests. Expected: they fail to compile.
- [ ] **Step 3: Implement.** Use the `JoinHandle`s already spawned. Don't restart tasks; exiting is the recovery.
- [ ] **Step 4: Run** `mise run check`. Expected: it passes.
- [ ] **Step 5: Commit** "Exit when the monitor or log registry dies".

### Task 3: Log file, `[log] level`, key zeroizing

**Files:**
- Create: `crates/agent/src/logging.rs`
- Modify:
  - `crates/core/src/config/{agent.rs,mod.rs}` (`[log] level`)
  - `crates/agent/src/key.rs` (`Zeroizing` PEM)
  - `crates/agent/src/cli.rs` (init)
  - `Cargo.toml` (`tracing-appender` workspace dep; `zeroize` if it isn't reachable already)
- Test: `crates/core/tests/config.rs`; unit tests in `logging.rs`

**Interfaces:**
- Produces:
  - `agent_core::config::LogLevel { Error, Warn, Info, Debug }`, with `Config::log_level() -> LogLevel` (default `Info`).
  - In `logging`:
    - `pub enum LogOutput { Stderr, File(PathBuf /* logs dir */) }`
    - `pub fn init(output: LogOutput, level: LogLevel) -> Result<LogGuard, String>`
    - `LogGuard` flushes the writer on drop.
  - `pub const LOG_DIR: &str = "logs"`, `pub const LOG_PREFIX: &str = "agent"`, `pub const LOG_KEEP: usize = 14`.
  - The timestamp is `agent_core::time::iso_utc_ms`, through a `FormatTime` impl. File rotation is daily, UTC.
- **Ordering:** `[log] level` has to be read before the subscriber exists. `cli` loads the config, then calls `init`. Config errors found before `init` go to stderr; in the service, Task 7 writes them to the file.

- [ ] **Step 1: Write the failing tests.**
  - Config: `[log] level = "debug"` parses. A missing `[log]` gives `Info`. `level = "loud"` is rejected with a `Problem` naming `log.level` and the allowed values, reported together with the other problems. An unknown key under `[log]` is rejected.
  - Logging: `file_lines_are_utc_iso`. Init into a temp dir, log one line, drop the guard. Assert that a file `agent.<YYYY-MM-DD>.log` exists and its line starts with an ISO UTC timestamp ending in `Z`.
  - Key: `load_still_reads_keys`, an existing round-trip test kept green after the `Zeroizing` change.
- [ ] **Step 2: Run** the tests. Expected: they fail.
- [ ] **Step 3: Implement.** `tracing_appender::rolling::Builder` with `Rotation::DAILY`, `.filename_prefix(LOG_PREFIX)`, `.filename_suffix("log")` and `.max_log_files(LOG_KEEP)`. Run `cargo deny` to check the new dependency.
- [ ] **Step 4: Run** `mise run check`. Expected: it passes.
- [ ] **Step 5: Commit** "Log to a rolling UTC file and zeroize the key text".

### Task 4: `ServiceSetup` port and the ACE-type fix

**Files:**
- Create:
  - `crates/host/src/setup.rs` (trait plus types)
  - `crates/host/src/windows/setup.rs` (impl)
- Modify:
  - `crates/host/src/{lib.rs,windows/mod.rs}`
  - `crates/host/src/windows/ffi.rs`, only if `windows-service` lacks a call
  - `crates/host/src/sddl.rs` (unknown ACE types; `writers_outside`)
- Test:
  - `crates/host/tests/windows_scm.rs`: a new admin-only test using `tss-test-service`.
  - `crates/host/src/sddl.rs` unit tests.

**Interfaces:**
- Produces:
  ```rust
  pub struct ServiceSpec { pub binary: PathBuf, pub args: Vec<OsString>, pub display_name: String, pub description: String }
  pub struct Installed { pub state: ScmState, pub binary: PathBuf /* the exe, without args */ }
  pub trait ServiceSetup {
      fn query(&self, name: &str) -> io::Result<Option<Installed>>;
      /// Creates it with the virtual account `NT SERVICE\<name>`, own process, delayed auto
      /// start, and recovery actions 10 s / 10 s / 60 s, reset after 1 day, non-crash flag set.
      fn create(&self, name: &str, spec: &ServiceSpec) -> io::Result<()>;
      /// The same settings on an existing service.
      fn update(&self, name: &str, spec: &ServiceSpec) -> io::Result<()>;
      fn delete(&self, name: &str) -> io::Result<()>;
      fn start(&self, name: &str) -> io::Result<()>;
      /// Asks to stop, then waits up to `wait` for Stopped; `TimedOut` otherwise.
      fn stop(&self, name: &str, wait: Duration) -> io::Result<()>;
  }
  pub struct WindowsSetup; // cfg(windows)
  ```
  - `pub const RECOVERY: [Duration; 3] = [10 s, 10 s, 60 s]` and `pub const RECOVERY_RESET: Duration = 86_400 s`, in `setup.rs`.
  - `sddl::writers_outside(dacl_sddl: &str, allowed: &[&str]) -> Vec<String>`: SIDs other than `allowed` that hold write, append, delete, write-DAC or write-owner rights through allow ACEs.
  - `sddl::readers_outside` now treats unknown allow-like ACE types as readers (the #4 item).

- [ ] **Step 1: Write the failing tests.**
  - `sddl`:
    - `unknown_allow_type_counts_as_reader` (for example, an `XA` callback ACE for a foreign SID is reported);
    - `writers_outside_finds_users_write` (`(A;OICI;0x1301bf;;;BU)` gives `["BU"]`);
    - `writers_outside_ignores_read_execute` (`(A;OICI;0x1200a9;;;BU)` gives `[]`).
  - Windows admin test `setup_create_update_query_delete`, with service name `tss-setup-test`:
    1. Create it on `tss-test-service.exe`.
    2. `query` gives `Stopped` and the binary.
    3. Check the account (from `QueryServiceConfig`'s structured fields), the delayed auto start, the recovery actions and the non-crash flag.
    4. `update` with new args; the args change.
    5. `start` gives Running; `stop(…, 60 s)` gives Stopped.
    6. `delete`; `query` gives `None`.
    
    Remove the service in a drop guard.
- [ ] **Step 2: Run** `mise exec -- cargo nextest run -p agent-host`. Expected: the sddl tests fail. Check the Windows test with `mise run check:clippy-windows`; it runs in CI.
- [ ] **Step 3: Implement.** Use `windows-service`'s `ServiceManager::create_service`, `Service::change_config`, `update_failure_actions`, `set_failure_actions_on_non_crash_failures` and `set_delayed_auto_start`. If one is missing, add a wrapper in `ffi.rs`.
- [ ] **Step 4: Run** `mise run check`. Expected: it passes.
- [ ] **Step 5: Commit** "Add the service setup port and count unknown ACE types as readers".

### Task 5: `install`

**Files:**
- Create:
  - `crates/agent/src/install/mod.rs` (`install`, `Env`, `Report`)
  - `crates/agent/src/install/fake.rs` (`FakeSetup`, `cfg(test)` / test-support)
- Modify: `crates/agent/src/cli.rs` (the `Install` subcommand); `crates/agent/src/key.rs` if a "load or create" helper helps
- Test: `crates/agent/src/install/tests.rs` (Linux, with fakes and temp dirs)

**Interfaces:**
- Consumes:
  - Task 4 `ServiceSetup`, `ServiceSpec`, `sddl::writers_outside`;
  - the existing `Security`, `discover::fake::FakeSecurity`, `AgentKey`, `KEY_FILE`, `AUDIT_FILE`;
  - Task 3 `LOG_DIR`.
- Produces:
  ```rust
  pub struct Env<'a, S: Security, P: ServiceSetup> {
      pub security: &'a S, pub setup: &'a P,
      pub exe: &'a Path,          // the running binary
      pub program_dir: &'a Path,  // %ProgramFiles%\tss-gameserver-agent
      pub config_dir: &'a Path,
      pub config_dir_arg: Option<&'a Path>, // recorded as `--config-dir` in the service args
  }
  pub struct Report { pub lines: Vec<String>, pub result: Result<(), InstallError> }
  pub enum InstallError { NotElevated, Step { step: &'static str, message: String } }
  pub fn install<S: Security, P: ServiceSetup>(env: &Env<'_, S, P>) -> Report;
  ```
  - Step names in errors and lines: `"config dir"`, `"key"`, `"stop"`, `"binary"`, `"service"`, `"service permissions"`, `"start"`.
  - Service args: `["service"]`, plus `["--config-dir", DIR]` when `config_dir_arg` is set.
- **Config dir DACL**, set protected whether or not the dir exists:
  - `D:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;0x1200a9;;;<agent SID>)`
  - `logs\` adds `(A;OICI;0x1301bf;;;<agent SID>)`.
  - The audit file is created if missing, with the agent SID allowed `0x1301bf`.
- **Service DACL:** `D:(A;;FA;;;BA)(A;;FA;;;SY)(A;;0x20085;;;IU)`. `IU` (interactive users) may only query: `0x20085` is query config `0x1`, query status `0x4`, interrogate `0x80` and read control `0x20000`.
- **Binary:**
  - Skip the copy when `exe` and the target canonicalize to the same file.
  - Otherwise copy to `<program_dir>\tss-gameserver-agent.exe.new`, then rename over the target.
  - Refuse (step `"binary"`) when `writers_outside(program_dir DACL, ["BA", "SY", "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464" /* TrustedInstaller */, "CO"])` is not empty.
- **Output:**
  - The key line, plus `new key: paste it into tss-page` or `key unchanged`.
  - On a first install, the next steps: write `agent.toml`, `discover --dry-run`, `discover`, `sc.exe start tss-gameserver-agent`.

- [ ] **Step 1: Write the failing tests** (on Linux, with `FakeSecurity`, `FakeSetup` and temp dirs):
  - `not_elevated_refuses_and_changes_nothing`.
  - `first_install_creates_everything`:
    - the config dir DACL is exactly the constant above;
    - a key exists, and the output contains its public line and `new key`;
    - the binary is copied;
    - the service is created with args `["service"]`;
    - the service DACL is set;
    - the service is not started;
    - the next steps are printed.
  - `handmade_config_dir_gets_protected_dacl`: a pre-existing dir whose DACL grants `BU` write is reset to the constant.
  - `rerun_keeps_key`: the key bytes are unchanged and the output contains `key unchanged`.
  - `update_stops_swaps_and_restarts`: the fake service is Running. Expect the order: stop(60 s), copy, update, start. With the service Stopped beforehand, it is not started.
  - `install_from_program_dir_skips_copy`: `exe` is the target path. No copy and no `.new` file.
  - `stop_timeout_aborts_before_copy`: the fake `stop` returns `TimedOut`. Expect `Step { step: "stop" }`, the binary untouched, and nothing after it attempted.
  - `writable_program_dir_refuses`.
  - `config_dir_arg_is_recorded`.
- [ ] **Step 2: Run** `mise exec -- cargo nextest run -p agent install`. Expected: it fails to compile.
- [ ] **Step 3: Implement** in the step order of spec §`install`. A failure stops at its step and names it, and lines name only paths. On Windows, `cli` builds `Env` with `WindowsSecurity`, `WindowsSetup`, `std::env::current_exe()` and `%ProgramFiles%`. Elsewhere, `install` answers "needs Windows", as `discover` does.
- [ ] **Step 4: Run** `mise run check`. Expected: it passes.
- [ ] **Step 5: Commit** "Install and update the agent as a service".

### Task 6: `uninstall` and `--purge`

**Files:**
- Create: `crates/agent/src/install/uninstall.rs`
- Modify:
  - `crates/agent/src/discover/acl.rs`, to make `plan` and `Change` usable from `install` (`pub(crate)`)
  - `crates/agent/src/cli.rs`
- Test: `crates/agent/src/install/tests.rs`

**Interfaces:**
- Consumes: Task 5 `Env`, `Report`, `InstallError`; `discover::acl::{plan, Change}`; `Discovered::baseline`; `DISCOVERED_FILE`.
- Produces: `pub fn uninstall<S: Security, P: ServiceSetup, H: HostBackend>(env: &Env<'_, S, P>, host: &H, purge: bool, dry_run: bool) -> Report`.
  - The revoke plan is `acl::plan(security, &sid, &Discovered::new(String::new(), BTreeMap::new()), &baseline, &services)`, where an empty "new" means revoke everything. If the baseline is missing or unreadable, use an empty baseline: service grants are still found by scanning. Then add the line `discovered.toml missing or unreadable: folder permissions not checked`.
  - **Order:**
    1. elevation;
    2. stop (60 s);
    3. delete the service;
    4. remove the program dir;
    5. if `purge`: apply the revokes, and only if all succeed, delete the config dir.
    
    `dry_run` prints `would …` lines and changes nothing.
  - **The program dir when uninstall runs from it.** Delete the other files, rename the exe to `tss-gameserver-agent.exe.old`, and print `delete <dir> by hand after this prompt closes`. Don't schedule a reboot deletion.

- [ ] **Step 1: Write the failing tests:**
  - `uninstall_keeps_config_and_grants`: the service is deleted and the program dir is gone. The config dir, the key and the fake service grants are unchanged. The output says what was kept.
  - `uninstall_twice_is_fine`.
  - `purge_revokes_then_deletes_config`: arrange the grants with a `discover` run on the fakes. Purge removes only the agent SID's ACEs, and every other ACE string is byte-identical. The config dir is gone.
  - `purge_without_baseline_revokes_services`.
  - `purge_failure_keeps_config_dir`: the fake fails one `set_path_dacl`. The config dir and `discovered.toml` remain, the result is `Step { step: "revoke" }`, and a `not applied:` line lists the rest.
  - `purge_dry_run_changes_nothing`: the fakes record no changes, and the lines start with `would`.
- [ ] **Step 2: Run** these tests. Expected: they fail.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `mise run check`. Expected: it passes.
- [ ] **Step 5: Commit** "Uninstall the agent, purging its grants on request".

### Task 7: Service runtime and Windows acceptance

**Files:**
- Create:
  - `crates/agent/src/service.rs` (`cfg(windows)` dispatcher, plus a platform-neutral `start_and_serve` core)
  - `crates/agent/tests/windows_service.rs` (admin-only acceptance)
- Modify:
  - `crates/agent/src/cli.rs`: hidden `Service` subcommand; `run` refuses while the service is running;
  - `.github/workflows/ci.yml`: build the release binary, then run the acceptance test with `--run-ignored all`.

**Interfaces:**
- Consumes: Tasks 1–6.
- Produces:
  - `pub enum ExitReason { Config = 10, Key = 11, Log = 12, TaskDied = 20, Runtime = 21 }`, with `fn code(self) -> u32`. These are service-specific exit codes, documented in Task 8.
  - `pub async fn start_and_serve(dir: &Path, output: LogOutput, shutdown: Shutdown) -> Result<(), ExitReason>`. This is the shared body of `run` and `service`. It:
    1. loads the config;
    2. inits logging;
    3. loads the key;
    4. calls `runtime::start`;
    5. serves.
    
    Every failure writes one line naming the file or the task before it returns.
  - `service`:
    - Report StartPending, then Running as soon as `start_and_serve` has its runtime.
    - Stop and Shutdown controls report StopPending (wait hint 10 s) and trigger the `Shutdown`.
    - At the end, report Stopped: `ServiceExitCode::Win32(0)` on `Ok`, `ServiceSpecific(reason.code())` on `Err`.
  - `run` (not `--mock`): if `WindowsSetup.query(SERVICE_NAME)` is `Running`, refuse with `the installed service is running; stop it first (sc.exe stop tss-gameserver-agent)`.

- [ ] **Step 1: Write the failing tests.**
  - `start_failure_reports_exit_code` (Linux, `start_and_serve` with `LogOutput::File(temp)`):
    - with no `agent.toml`, `Err(ExitReason::Config)`, and the log file has a line naming `agent.toml`;
    - with a config but no key, `Err(ExitReason::Key)`.
  - `windows_service::install_start_stop_update_uninstall` (Windows, admin, ignored by default):
    1. Import `tests/support` `localhost.crt` into `LocalMachine\Root`; a guard removes it.
    2. Start the fake page over TLS on `localhost:<port>`.
    3. Run `install --config-dir <temp>` with the built release exe.
    4. Write `agent.toml` (site `https://localhost:<port>`) and give the page the printed public key.
    5. `sc start` through `ServiceSetup::start`.
    6. Within 30 s the page completes a verified handshake.
    7. `stop(60 s)`: the page got Close, and `QueryServiceStatusEx` shows exit code 0.
    8. `install` again: the key file is byte-identical and the service stays Stopped.
    9. `uninstall`: the service is gone, the program dir is gone, and the config dir is kept.
    10. `uninstall --purge`: the config dir is gone.
    11. `writers_outside` on the config dir DACL (taken before the purge) is empty.
- [ ] **Step 2: Run** the Linux test. Expected: it fails. The Windows test runs only in CI; it must pass `check:clippy-windows`.
- [ ] **Step 3: Implement.** Follow `crates/test-service`'s `define_windows_service!` pattern. The tokio runtime lives inside the service main. In `ci.yml`'s Windows job, add `cargo build -p agent --release --locked` and `cargo nextest run -p agent --test windows_service --locked --run-ignored all`.
- [ ] **Step 4: Run** `mise run check`. Expected: it passes. Since CI can't be run without a push, report that the Windows acceptance test only runs in CI.
- [ ] **Step 5: Commit** "Run the agent as a Windows service".

### Task 8: Release workflow and docs

**Files:**
- Create:
  - `.github/workflows/release.yml`
  - `docs/install.md`
  - `docs/smoke-checklist.md`
  - `.cargo/config.toml`, only if `+crt-static` goes there; otherwise set `RUSTFLAGS` in the workflow
- Modify: `README.md`, created if missing

**Interfaces:**
- Consumes: the Task 7 `ExitReason` codes, the Task 5 and 6 commands and lines, the Task 3 log paths.
- **Workflow:**
  - Trigger: `on: push: tags: ['v*.*.*']`. Permissions: `contents: write`. Runner: `windows-latest`. Actions pinned by SHA, as in `ci.yml`.
  - Steps:
    1. Checkout and `rustup toolchain install`.
    2. **Version check (PowerShell):** strip `v` and any `-suffix` from the tag, then compare with `cargo metadata --no-deps --format-version 1` → the `agent` package's `version`. Fail on a mismatch.
    3. `cargo build -p agent --release --locked`, with `RUSTFLAGS=-C target-feature=+crt-static`.
    4. Zip `tss-gameserver-agent.exe`, `README.md` and `docs/install.md` as `tss-gameserver-agent-${tag}-windows-x64.zip`, with a `.sha256` (`Get-FileHash`, lowercase hex, two spaces, file name).
    5. `gh release create $tag --generate-notes [--prerelease if the tag contains '-'] zip sha256`, using `GH_TOKEN: ${{ github.token }}`.
- **`docs/install.md` sections:**
  - Prerequisites
  - First install
  - Update
  - Rerun discover
  - Logs
  - Uninstall and purge
  - Exit codes, with the `ExitReason` table
  - Troubleshooting
- **`docs/smoke-checklist.md`:** the spec §Docs list, as checkboxes, each with the expected result.

- [ ] **Step 1: Validate the workflow.** Run `actionlint .github/workflows/release.yml` if it is available through mise; otherwise review it against `ci.yml`. Run `typos` on the docs.
- [ ] **Step 2: Check the commands.** Every command in `install.md` must match the CLI (`--help` output) and each exit code must match `ExitReason`. Read through both.
- [ ] **Step 3: Run** `mise run check`. Expected: it passes.
- [ ] **Step 4: Commit** "Release the Windows build and document install".
- [ ] **Step 5 (after merge, owner's OK only):** push a `v0.1.0-rc.1` tag. Check that the pre-release has the zip and the sha256, and that the exe inside starts (`--version`). Then delete the release and the tag.
