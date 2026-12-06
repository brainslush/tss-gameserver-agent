# Sweep before the first install: design

**Issue:** brainslush/tss-gameserver-agent#17, plan id `#G17`. It also closes #15. This is part B of the backlog parked on #13. Part A shipped in #16.
**Sources:** the backlog comments on #13, the minors comment on #17, and #15.

## Intent

The agent is about to run unattended on the production host. This sweep fixes what would go wrong there that nobody would notice at once:
- a stale panel;
- a missed file;
- a control limit that can be beaten;
- a secret reaching the page;
- an admin command that fails late or says "ok" when it isn't;
- tests that could turn CI red for no reason.

It is the last code issue before the first real install.

**Success:**
- `mise run check` passes, and the Windows CI job is green.
- Every item below has a test that failed before its fix, or a reason in the plan why only CI can show it.
- The items not taken are parked in one follow-up issue.

## Scope (owner: "production cut")

**Taken:**
- the four groups below;
- #15;
- only the polish items that could make CI flaky.

**Not taken.** These are moved to a follow-up issue listing each one:
- query and registry performance;
- the Raw edge cases;
- the proptest gaps;
- `LogError` having no I/O variant (it is a protocol change);
- the bench floors;
- create-then-grant being two calls in discover;
- `Config`'s misplaced doc comment;
- `initial_table_matches_running_fixture` timing;
- `raw_reads_an_old_file_without_indexing_it`;
- all of #12's registry, query and raw minors;
- #16's minors that aren't listed below.

**Host check, not code.** Can `NT SERVICE\tss-gameserver-agent` read the start time of a LocalSystem `arma3server_x64.exe`? This goes in `docs/smoke-checklist.md` as a step, with what each answer means. Either answer works: on no, the RPT name time is used.

## Anti-goals

- **A secret reaches the page.** Masking is only ever added; no existing mask is weakened.
- **A protocol change.** Nothing here may need tss-page to change; the wire format stays 1.3.
- **A fix that hides a failure.** Every new "skip" or "retry" logs or prints what it skipped.
- **A new polling loop** where an event exists. The owner prefers event-driven designs.

## Approaches (decided)

### #15: a password value on the next line

Each line is masked on its own today, so this gets through:

```
password =
hunter2
```

Considered:
- **(a) Mark it while indexing.** Chosen by the owner.
- **(b) Look back one line at read time in each of the six response paths.** Rejected: six places to get right, an extra read per entry, and one miss leaks.

**The rule** (core, `logs::redact`):
- A *line* is text between LF bytes, everywhere: in Raw, and inside a multi-line entry. Inside an entry, a CRLF-split record can still contain bare LFs.
- A line is *dangling* when its **unmasked** text ends with a password key and an empty value: `\w*password\w*\s*=\s*$`, or `-password=` at the end, any case, trailing spaces and CR ignored. This is checked before masking, because the existing pattern already turns `password =` into `password =***`.
- The line right after a dangling line is masked whole (`***`). A line that is itself dangling masks the next one too.
- Masking whole is deliberate. We can't know how much of the next line is the value.

**Where it applies.** Every place that turns file bytes into text:
- **Lines inside an entry:** the reader (`reader.rs`) knows the previous line.
- **An entry's first line:** the index records whether the line before the entry was dangling. This is a bit per entry, computed while indexing, current and old files alike. Timeline, Expand from any start, Problems samples, Search and Tail all read it.
- **Search:** it matches against the masked text, as it does now. A search for the value finds nothing.
- **Raw:** it masks line by line, carrying the state. Today, inside one record, a key followed by a bare LF and then its value is masked by the entry readers but not by Raw. This rule closes that gap. At a chunk's start offset it reads back to the previous line's start to learn whether that line was dangling. The look-back is bounded at the 256 KiB raw-line limit; past that, mask the first line.

**Tests.**
- A fixture with the key and its value on separate lines, with no real passwords. Cover the value as an entry's first line, and as a continuation line inside an entry.
- Every request kind (Timeline, Expand, Search hits, Problems samples, Tail pushes) and Raw return `***` for the value.
- A Raw chunk that starts exactly on the value line is masked too.
- A proptest: no output ever contains a value that follows a dangling line.

### Pushes lost on a slow connection

The hosts have 1 Gbit links, so lag comes only from bursts of more than 256 pushes. When it happens today, the panel silently shows stale state.

Considered:
- **(a) Close the connection on `Lagged`.** Chosen by the owner.
- **(b) A new resync push.** Rejected: it needs protocol 1.4 and a tss-page change.
- **(c) A per-connection outbox that merges state pushes by key.** Noted as the upgrade path if the logs ever show repeated lag closes.

**The behaviour:**
- On `RecvError::Lagged`, `dispatch::serve` logs the warning with the count, as it already does.
- It sends Close, waits `CLOSE_WAIT` like a graceful stop, and returns a new `ServeEnd` variant: lagged.
- The session reconnects under the existing backoff rule. The backoff resets only after a connection was up for `stable_after` (30 s). So a burst that keeps recurring backs off instead of reconnecting every second. This is my call; the alternative, always resetting, could storm.
- tss-page then fetches a fresh snapshot and re-subscribes its tails, as it does after any reconnect.

**Test:** a connection whose push receiver lags is closed with a Close frame, and the session reconnects.

## The items

Each item gets a test that fails first, unless marked *CI-only*, which means only the Windows job can show it.

### U: running unattended

- **U1, service notification left unhandled.** In `host/windows/watch.rs`, after `drain_apcs` reopens a notification, the loop can sleep with a flag already set. Re-scan every flag after any reopen. *CI-only*, plus a unit test of the loop's decision if it can be factored out.
- **U2, directory watch never restored.** A profiles directory that vanishes and comes back is never watched again; only the 60 s re-check finds new RPTs. Directories that fail to open at start are also dropped silently (the `filter_map` in `watch.rs` `run`).
  - When a directory watch fails to open or re-arm, emit `Resync`, as now, and keep the directory on a re-arm list in the watch thread.
  - The watch thread can't see the agent's 60 s re-check, so add one call to the host port, for example `retry_watches()`, through `HostBackend` and `MockHost`. The monitor calls it from that existing re-check tick, which is not a new timer. The watch thread also retries the list on each event it wakes for.
  - Once a directory opens, its watch is back and a `Resync` follows.
  - *CI-only* for the Windows part, using the existing Windows watch tests' temp dirs. A mock test covers the monitor calling `retry_watches()` on the re-check.
- **U3, host events not coalesced.** In `monitor/mod.rs`, each `Resync`, `FileCreated` or `FileRemoved` does a full blocking re-read. Fix: drain what is already queued before acting, without a timer. One `Resync` covers everything; file events are merged per directory. Test: a burst of N events causes one re-read per directory, and one in total for any `Resync`.
- **U4, audit append is synchronous on a tokio worker** (`agent/src/audit.rs`). Move the writes to one blocking writer behind a channel. The order is kept, each line is flushed, and nothing is lost on graceful stop (drain before exit). A full channel blocks the caller rather than dropping: the audit log is the record of control actions. Test: appends from many tasks arrive complete and in order, and shutdown drains.
- **U5, a lagging connection.** As above.
- **U6, the rate window is recorded after the port-check await** (`controller.rs`). Two admissions on different servers can both pass the global limit. Record when busy is reserved, and remove the record if the port check rejects. Test: two concurrent admissions at the limit; exactly one passes.
- **U7, `admit` doesn't re-check the allowlist.** It is defence in depth: config load already refuses services outside the allowlist, and the topology is built only from those. Add the check, so "checked on every operation" (AGENTS.md) holds literally. The controller holds the allowlist, and core `admit` gets it as a parameter. Test: a topology built directly with a service outside a narrower allowlist; `admit` refuses it.

### D: what an admin would notice

- **D1, discover with a missing grandparent folder fails at apply time,** after the service grants. Check in the plan step, and refuse before any change, naming the folder. Discover does not create ancestors. Test: the plan refuses and nothing is changed.
- **D2, discover's dry run prints `would kept on …` and `would warn: …`.** Lines that aren't changes get no `would`, as uninstall does since #16. Relax the dry-run test to match.
- **D3, `WindowsHost::services()` silently drops services** whose name or config can't be read. Return them as unreadable entries rather than dropping them.
  - Discover prints them as skipped.
  - Uninstall's purge prints every unreadable service, whether its config or its DACL couldn't be read. It fails, keeping the config dir and failing at step `revoke`, only when an unreadable service is one the agent could have been granted on: its name is in `discovered.toml` or matches the allowlist in `agent.toml`. Any other unreadable service is printed as skipped and doesn't block. Without this, one unrelated unreadable service would block purge on that host forever.
  - This folds in #16's F9. It is my call.
- **D4, `ffi::service_dacl` assumes the size query fails.** Guard against `needed == 0`, returning an error rather than reading an empty buffer.
- **D5, a missing `created()` fails the whole Windows log listing** (`host/windows/files.rs`). Fall back to `modified`.
- **D6, a junction test that doesn't reach the check.** Add a `symlink_file` test that reaches the reparse-attribute check, skipping when the privilege is missing. *CI-only*.
- **D7, two missing Windows tests:**
  - a folder made by `create_dir(None)` plus a grant keeps its parent's inherited ACEs;
  - a discover rerun leaves a service DACL byte-identical.

  *CI-only*.
- **D8, the binary swap can race the old process's exit** (#16's F5). A stopped service reports PID 0, so:
  - Capture the PID before sending Stop, from the running service's status.
  - Open a handle to the process then (synchronize access), and after Stopped wait on it, event-driven and bounded at 30 s. If it hasn't exited, fail with the existing "rerun install" message.
  - A service already Stopped when install starts needs no wait.
  - Uninstall's program-dir removal does the same.
- **D9, install's owner check skips files already in the config dir** (#16's F10). Extend it to the dir's top-level entries: `agent.toml`, `discovered.toml`, anything else. Not recursive: the agent account writes its own files under `logs\`. `logs\` itself and the audit file are already checked. A non-admin owner refuses, as for the dir itself.
- **D10, a purge dry run with an unreadable `discovered.toml` returns Ok,** while the real run fails at `revoke`. Make the dry run return the same error, after printing.

### C: tests that could turn CI red

- **C1, `conn.rs::no_hello_answer_times_out` has no upper bound.** Add one: 5 s, generous for Windows CI.
- **C2, `recycle_keeps_the_buffer` relies on std's unspecified in-place collect.** Assert the behaviour, not the capacity, or make the reuse explicit in the code.
- **C3, `hc_current_answers_while_a_server_file_builds` sleeps for real.** Move it to a manual clock or an explicit sync point.
- **C4, `a_dead_registry_event_task_ends_serve` uses a thread-local to tell tasks apart.** Replace it with an explicit fault hook on the registry's event task.

## Constraints (unchanged from the project)

- Never parse localized Windows text. `unsafe` only in `host/src/windows/ffi.rs`.
- Tests never reach a real host. Fixtures contain no player names, no Windows user names and no real passwords.
- Never kill `arma3server_x64.exe`.
- Protocol stays 1.3. No tss-page change.
- `mise run check` is the gate. Windows behaviour is proven by the CI job.

## Left to the builder

- How the per-entry "previous line dangling" bit is stored in the index.
- How U3 drains: `try_recv` until empty, or a small merge buffer.
- The exact `ServeEnd` name for a lagged connection.
- The fault hook's shape in C4.
- How D8's process wait is exposed through the host port. It must stay behind `ServiceSetup` or `HostBackend`, with the FFI in `ffi.rs`.
- Task order and parallelism. The areas are core redaction, agent dispatch and session, monitor, controller and audit, host Windows watch, discover and install, and tests. Most can run in parallel.
