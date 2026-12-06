# #13 Windows service, install and release: design

**Issue:** brainslush/tss-gameserver-agent#13 (plan id `#G13`). This covers part A of #13's scope. The deferred backlog parked on #13 is split in two. Items that live in this issue's code are handled here. The rest go to a follow-up sweep issue, which comes next. Both must be done before the first real install.
**Upstream design:** tss-page `docs/superpowers/specs/2026-12-04-gameserver-panel-design.md` §3 (runtime account), §8 (agent release), §9 (testing).

## Intent

The agent so far runs only in the foreground (`agent run`). It has to run unattended on the production Windows host as a service, survive crashes, and be installable and updatable by an admin who isn't the owner, with one command and no Rust toolchain. A tagged release must produce the zip that admin downloads.

What success looks like:
- The admin unzips a release and runs `tss-gameserver-agent install` from an elevated prompt.
- The admin pastes the printed public key into tss-page, writes `agent.toml`, runs `discover` and starts the service.
- From then on the panel works until the host reboots, and after the reboot too.
- An update is: unzip the new release, run `install` again.

## Goals

1. **Windows service runtime.** The SCM starts the binary as a service. Stop and shutdown close the WebSocket gracefully: the Close frame is sent and flushed. The service then reports Stopped in time.
2. **`install`** (elevated). On a first install:
   - copy the binary to Program Files;
   - create and secure the config dir;
   - generate the key if it is missing, and print the public key;
   - create the service with the virtual account, recovery actions and a DACL.

   When the service already exists, `install` updates: stop, swap the binary, start again if it was running. The key and config are kept.
3. **`uninstall`** (elevated): stop and delete the service, then delete the Program Files dir. The config dir and key are kept unless `--purge` is given.
4. **Agent logs** go to a rolling file in the config dir, with UTC ISO 8601 timestamps.
5. **Supervision.** If the monitor or the log registry's follow task dies, the agent logs it and exits non-zero, so the SCM restarts it. This fixes #9's "frozen table".
6. **Release workflow.** On a `vX.Y.Z` tag it builds `x86_64-pc-windows-msvc` on `windows-latest` and attaches a zip and its SHA-256 to a GitHub release.
7. **Docs:** `README.md`, `docs/install.md` (install, update, rerunning discover, uninstall), and `docs/smoke-checklist.md` for the first real install.
8. **Backlog items in this code:**
   - the config dir ACL (#4, #8);
   - the close reply on graceful stop (#4);
   - unknown ACE types counted as readers (#4);
   - the key PEM is zeroized (#4);
   - install sets the agent's own service DACL (#8);
   - the `GetProcessTimes` question for LocalSystem processes is a smoke-checklist step (#9).

## Non-goals

- Anything in the sweep: watcher re-arm and coalescing, controller races, push-lag snapshots, discover minors, #12 minors, test bounds, bench floors.
- Code signing; the binary ships unsigned.
- Automatic updates or update checks.
- Windows Event Log output.
- An installer package (MSI). The zip and the binary's own `install` are enough.
- Running `discover` from `install`. Discover stays a separate, reviewable step with `--dry-run`.

## Anti-goals (a failure even if it technically works)

- **A non-admin can make the service run other code.** The binary, its directory, the service configuration and the config dir must be writable only by Administrators and SYSTEM.
- **A secret leaves the host or lands in a log.** This covers the key, HC passwords and `server.cfg`. The log file follows the same rule as everything else: nothing from `Debug` of secret-bearing types.
- **An update silently changes the agent's identity.** A rerun of `install` never regenerates an existing key.
- **`install`/`uninstall` touches any service other than `tss-gameserver-agent`**, or stops a game server. The one exception is `uninstall --purge`: it removes the agent account's own grants that `discover` made, and nothing else (owner's decision).
- **A stop that kills instead of closing**, so that tss-page logs an abnormal close on every update.
- **A crash loop that hides itself.** Every exit reason is in the log file before the process ends.
- **Parsing localized Windows text** anywhere. Elevation, SCM and ACL work use status codes and structured APIs.

## Constraints

- The `unsafe` rule: any new Win32 call (token elevation, failure-action flags if `windows-service` lacks them, DACLs) goes in `crates/host/src/windows/ffi.rs` behind a safe wrapper.
- The service name is `agent_host::SERVICE_NAME` (`tss-gameserver-agent`) and the account is `NT SERVICE\tss-gameserver-agent`.
- The config dir defaults to `%ProgramData%\tss-gameserver-agent` (the existing `config_dir()`).
- The production site policy is `SitePolicy::HttpsOnly`. No test-only bypass ships in the service.
- Tests never reach a real host.
- The Windows runner is elevated, and admin-only tests run with `--run-ignored all`, as `windows_scm` does today.
- The gate is `mise run check`. Run cargo only via `mise`. Never push unless asked. Tags need the owner's OK.

## Approaches considered

**Updates.**
- (a) `install` doubles as update: it detects the existing service, stops it, swaps the binary and restarts it.
- (b) The admin stops the service, copies the binary into Program Files by hand, and starts it.

**Chosen: (a), by the owner.** It is one command, and the admin needs to know no paths. It also can't copy over a running binary.

**Binary location.**
- Register the service on the binary where it was unpacked.
- Or copy it to `C:\Program Files\tss-gameserver-agent\`.

**Chosen: copy** (my call; the owner didn't object). A service runs whatever file its path points to, and a Downloads folder is user-writable.

**Scope.**
- One big plan for service plus backlog.
- Or two plans in sequence: service first, then the sweep.

**Chosen: two plans, service first, by the owner.** Each branch stays reviewable, and the riskiest unknown (does it run as a service at all) is learned first.

## The design

### Commands

`tss-gameserver-agent [--config-dir DIR] <command>`:

| Command | Who | What |
|---|---|---|
| `keygen [--force]` | admin | unchanged |
| `discover [--dry-run]` | admin, elevated | unchanged |
| `run [--mock]` | admin on the host (it reads the key); anyone with `--mock` | foreground; logs to stderr only (my call: the service owns the log file). Refuses when the installed service is running (SCM state, not text), because two agents with one key keep replacing each other at tss-page and share `audit.jsonl` (my call) |
| `install` | admin, elevated | see below |
| `uninstall [--purge] [--dry-run]` | admin, elevated | see below |
| `service` | the SCM only (hidden) | the service entry point |

- **Non-elevated callers.** `install`, `uninstall` and `discover` check the process token's elevation, through the structured `TokenElevation`. If it is not elevated, they refuse at once with "run this from an elevated prompt".
- **`--config-dir`.** When `--config-dir` is given to `install`, it is recorded in the service's command line (`… service --config-dir DIR`). This is how the CI acceptance test points the service at a temp dir.

### `install`

The steps run in this order, and each step is idempotent:

1. **Elevation check.**
2. **Config dir.** Create the dir if it is missing, with `logs\` under it. Always set a protected DACL, without inheritance and whether or not the dir existed:
   - Administrators and SYSTEM: full control;
   - the agent's service SID: read and execute on the dir;
   - the agent's service SID: modify on `logs\` and on the audit file.

   Existing files keep their own protected ACLs: the key from `keygen` and `discovered.toml` from `discover`.
3. **Key.** If `agent.key` is missing, generate it (as `keygen` does). Either way, print the public key line. The output says whether the key is new ("paste into tss-page") or kept ("unchanged").
4. **Binary.**
   - When the service exists: stop it through the SCM if it is running, wait for Stopped (bounded, about 60 s), and remember that it was running.
   - Copy the running executable to `C:\Program Files\tss-gameserver-agent\tss-gameserver-agent.exe`. Copy to a temp name in that dir, then rename over the old one. If the source and the target are the same file, skip the copy.
   - The Program Files dir inherits Program Files' ACL (admins and SYSTEM write; users read and execute). Install checks this and refuses if a non-admin can write there.
5. **Service.** Create the service if it is missing, otherwise update its config:
   - binary path `"…\tss-gameserver-agent.exe" service [--config-dir DIR]`;
   - own process;
   - automatic start (delayed), so it starts after the network;
   - account `NT SERVICE\tss-gameserver-agent`, with no password;
   - display name "TSS game-server agent" and a description;
   - **recovery actions:** restart after 10 s, 10 s, then 60 s; reset the failure count after 1 day; the "failure actions on non-crash failures" flag is set, so a non-zero exit also counts.
6. **Service DACL.**
   - Administrators and SYSTEM: full control.
   - Interactive users: query status and config only.
   - Nobody else may start, stop or reconfigure it.

   This uses the existing `Security` port.
7. **Start.** On an update, start the service again if it was running. On a first install, don't start it. Print the next steps instead: write `agent.toml`, run `discover --dry-run`, then `discover`, then start the service (`sc.exe start tss-gameserver-agent` or the Services console).

If a step fails, install stops there and names the step. A rerun converges. Every message names paths, never file contents.

### `uninstall`

1. Elevation check.
2. Stop the service through the SCM and wait for it.
3. Delete the service.
4. Remove the Program Files dir. If the binary is the running one (uninstall run from Program Files), schedule its deletion or tell the admin to delete the dir by hand. This is a builder's call; the message must be clear.
5. With `--purge` (owner's decision), first revoke everything `discover` granted the agent's account, then delete the config dir, which holds the key, config, audit file and logs:
   - **Service grants:** remove the agent SID's ACEs from every service DACL that has one. This is found the same way `discover` finds them, by scanning, so it works even without `discovered.toml`.
   - **Folder grants:** remove the agent SID's ACEs from each folder recorded in `discovered.toml`'s baseline. If `discovered.toml` is missing or unreadable, say so and list what couldn't be cleaned, but go on.
   - Only ACEs for the agent's SID are removed; every other ACE stays byte-identical. Reuse `discover`'s revoke code and the `Security` port.
   - `uninstall --purge --dry-run` prints what would be revoked and deleted, and changes nothing.
   - If revoking fails, the config dir is kept, so `discovered.toml` survives for a rerun.

   Without `--purge`, print that the config dir, the key and the grants were kept.

A missing service is not an error, so rerunning `uninstall` is fine.

### Service runtime (`service` subcommand)

- `windows-service` dispatcher with `define_windows_service!`, the same pattern as `crates/test-service`.
- It reports StartPending, loads the config and key, then reports Running and runs the same `runtime::start` and `session::run` as `agent run`, under a shutdown signal.
- **Config or key errors at start.** The service logs the error to the file, reports Stopped with a service-specific exit code, and exits. The recovery actions retry; with the 60 s step, a bad config costs one log entry a minute. That is acceptable and visible.
- **Stop or Shutdown control:**
  1. Report StopPending with a wait hint of about 10 s.
  2. Signal shutdown.
  3. The session sends Close and waits up to 2 s for the writer to flush and the peer's reply (the #4 item).
  4. Drop the runtime: the monitor, registry and controller tasks end with it.
  5. Report Stopped with exit code 0.
  
  A controller operation in flight is abandoned. The game service it was stopping or starting is left to the SCM, as it would be after a crash. It is never killed.
- **Shutdown plumbing.** `session::run` currently returns `Infallible`. It gains a shutdown future, for example a `tokio_util::sync::CancellationToken` or a `watch`. `run` (foreground) wires Ctrl+C to the same signal, so the graceful path is testable on Linux too.

### Supervision

`runtime::start` returns join handles, or a supervisor future, for the monitor task and the registry follow task. If either ends while the agent is not shutting down, for example from a panic:
1. log an error naming the task and the panic message;
2. end the process with a non-zero exit (the service reports Stopped with a service-specific code), so the recovery actions restart it.

`agent run` exits non-zero the same way.

### Agent log file

- `tracing-appender` daily rolling file at `<config dir>\logs\agent.YYYY-MM-DD.log`, keeping 14 files (my call).
- The timestamp format is UTC RFC 3339 / ISO 8601. The file date is UTC too.
- The level is `info` by default. An optional `[log] level` in `agent.toml` takes `error`/`warn`/`info`/`debug` (my call). Parse it like the other config keys, rejecting unknown values.
- `run` logs to stderr only; `service` logs to the file only.
- The non-blocking writer's guard is held for the process lifetime and dropped on exit, so the last lines (for example the supervision exit reason) are flushed.

### Release workflow (`.github/workflows/release.yml`)

- **Trigger:** a push of a tag matching `v*.*.*`. A tag with a pre-release suffix (`v0.1.0-rc.1`) makes a pre-release, which is how the acceptance "test tag" runs.
- **Steps on `windows-latest`:**
  1. Checkout.
  2. Install the pinned toolchain.
  3. Check that the tag's `X.Y.Z` equals the `agent` crate's version (a pre-release suffix is allowed and ignored by the check); fail otherwise (my call, so a test tag needs no version-bump commit).
  4. `cargo build -p agent --release --locked --target x86_64-pc-windows-msvc`.
  5. Zip `tss-gameserver-agent.exe`, `README.md`, `docs/install.md` and `LICENSE` (if one exists) as `tss-gameserver-agent-vX.Y.Z-windows-x64.zip`, plus a `.sha256` file.
  6. Create the release with `gh release create`, using generated notes, `--prerelease` for suffixed tags, and both files attached.
- **Permissions:** `contents: write` only. Actions are pinned by SHA, as in `ci.yml`.
- **Static release build:** the MSVC CRT is linked statically (`+crt-static` for the release target, via `.cargo/config.toml` or `RUSTFLAGS` in the workflow), so the host needs no VC++ redistributable. My call; check that the binary starts on a clean runner.

### Docs

- **`README.md`:** what the agent is, what it needs, and links.
- **`docs/install.md`:**
  - prerequisites;
  - first install (unzip, `install`, paste the key, write `agent.toml`, `discover --dry-run`, `discover`, start);
  - update (unzip, `install`);
  - rerunning discover after a game service changes;
  - logs location;
  - uninstall and purge;
  - troubleshooting by exit code and log line.
- **`docs/smoke-checklist.md`:** the first real install, step by step, with what to check at each step:
  - the service is running as the virtual account;
  - the panel connects;
  - the snapshot matches the SCM;
  - a log tail works;
  - stop and start through the panel;
  - a reboot, and the agent comes back;
  - an update via `install`;
  - the `GetProcessTimes`-on-LocalSystem question from #9;
  - permissions: a non-admin can't write the config dir or the binary, or stop the service.

### Tests

- **Linux and unit tests.**
  - Graceful shutdown in `session`: on shutdown, a Close frame reaches the fake page and `run` returns within the bound.
  - Supervision: a panicking monitor makes `serve` return an error.
  - Log config parsing.
  - The install planning logic (which steps run for fresh, update and unchanged), behind ports, with mock SCM and security where that's practical.
- **Windows acceptance** (admin-only, `--run-ignored all`, in the Windows CI job):
  1. Build the release binary.
  2. Import the existing test `localhost` certificate into `LocalMachine\Root`. The runner is ephemeral; the test removes the certificate afterwards.
  3. Start the test page server on `https://localhost:<port>`.
  4. `install --config-dir <temp>`, write `agent.toml` and the page's key, and start the service through the SCM.
  5. Assert that the page gets a verified handshake.
  6. Stop through the SCM, and assert that the page received a Close frame and the service reports Stopped with exit code 0.
  7. Run `install` again (update path), and assert that the key is unchanged and the service is back to its prior state.
  8. `uninstall`, and assert that the service and the Program Files dir are gone and the config dir is kept.
  9. `uninstall --purge` on a second run removes the config dir, and revokes the grants that a `discover` run against the dummy test service made, leaving its other ACEs unchanged. `--dry-run` changes nothing.
- **Linux tests for the revoke step:** against the fake `Security` port, covering the cases: `discovered.toml` present, missing, and revoke fails (config kept).
  10. Check the DACLs: the config dir and the service DACL grant no write to Users.
- **Release workflow:** verified once after merging, on a pre-release test tag (`v0.1.0-rc.1`) on `main`, pushed only with the owner's OK, and that release and tag deleted afterwards. It is not part of `mise run check`.

## Left to the builder

- Crate choices beyond `tracing-appender` and `tokio-util` (if used). Both must pass `cargo deny`.
- How a binary running from Program Files is removed by `uninstall`, as long as the message is clear.
- Whether failure actions and the non-crash flag come from `windows-service` or a small `ffi.rs` wrapper.
- Exact exit codes, as long as they are documented in `install.md`.
- Splitting `cli.rs` into `service.rs` and `install.rs` as the issue's file list says.
