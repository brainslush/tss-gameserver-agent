# G8 `agent discover`: design

Issue: #8. Parent: `2026-12-04-gameserver-panel-design.md` §"Discovery (`agent discover`, elevated)", §"Drift", §"Instances"; the #3 design (config files), #5 (inference), #7 (Windows backend, `ffi.rs`). Depends on #5 and #7, both merged.

## Intent

The agent runs unprivileged (`NT SERVICE\tss-gameserver-agent`). Everything it needs to know about the Arma services, and every right it needs on them, comes from one elevated step an admin runs whenever the services change: `agent discover`. It reads each allowlisted FireDaemon service's definition, infers roles, log locations and ports, writes `discovered.toml`, and sets the agent account's Windows permissions to exactly what that file describes, no more. Rerunning it is how the admin answers a drift warning ("new service `TSS-HC3` matches the allowlist; rerun discover").

## Goals

- `agent discover [--dry-run] [--config-dir <dir>]`, Windows only. On other platforms it fails with `"agent discover needs Windows"`.
- Refuses to run unless the process token is elevated (`TokenElevation`), with a message saying to run it from an elevated prompt.
- **Reading the config** *(my call, after the builder check)*:
  - `agent.toml` (allowlist, instances) is read on its own: a new `agent-core` loader for that file alone, with the same checks `Config` applies to it. `agent.toml` is never written.
  - The old `discovered.toml`, if any, is read **only as the revocation baseline**: syntax and shape, not checked against the allowlist. Otherwise narrowing the allowlist, the very case revocation exists for, would make the old file "invalid" and stop the run.
  - The new `discovered.toml` must pass `Config::parse` together with the current `agent.toml` (for example, an `instances` server that is now detected as a headless client fails it). If it doesn't, that's an all-or-nothing failure: what the agent couldn't load is never written.
- **Candidates:** every SCM service that the allowlist permits and whose `PathName` is FireDaemon's (`FireDaemon\.exe"?\s+-s`, case-insensitive). Allowlisted services that aren't FireDaemon are printed as skipped (they show up as drift at runtime).
- **Per candidate:**
  1. Run `FireDaemon.exe --export "<name>" "<tmp>\<random>.xml"`. The `FireDaemon.exe` path is taken from that service's own `PathName`, never hard-coded. Success is judged by exit code only; its output is never parsed (it is localized).
  2. Parse the XML (#5 `firedaemon_xml::parse`).
  3. Delete the file at once, also on every error path, with a drop guard.
  4. Infer (#5 `inference::infer`), reading `-par=` files and `server.cfg` directly (the run is elevated).
- **Temp directory:** `<config dir>\tmp`, created if missing with a protected DACL: SYSTEM and Administrators full control, nothing inherited. Re-checked with the existing `sddl::readers_outside` before use: if anyone else can read it, refuse. File names are random (128 bits, hex).
- **All or nothing (owner decision).**
  - If any candidate fails (export exit code, XML, inference), every failure is printed, the command exits non-zero, and nothing is changed: no `discovered.toml`, no permission change.
  - The same applies to an existing `discovered.toml` that can't be read or has broken syntax: it is the baseline for folder revocation (below), so the run stops and says to fix or delete it. Deleting it means stale folder grants can't be found and are left in place; the message says so.
- **Grouping:** `grouping::group_discovered` with the `agent.toml` instances. Its warnings are printed. They don't fail the run: they are the same warnings the agent logs at runtime.
- **`discovered.toml`:**
  - Written whole and atomically (write `discovered.toml.new`, then rename), in the existing format (`fixtures/config/discovered.toml`) with `generated_at` in UTC.
  - Serialization is new code. It must round-trip through the existing parser (proptest).
  - It holds no parameters, passwords or `server.cfg` contents: only the fields the format has.
- **Permissions: grant and take back (owner decision).**
  - **Services:**
    - Each discovered service gets exactly one allow ACE for the agent's SID (`service_sid("tss-gameserver-agent")`) with `SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS | SERVICE_START | SERVICE_STOP | SERVICE_INTERROGATE` (`0xB5`).
      - Owner decision: `QUERY_CONFIG` is granted explicitly. The agent's status call reads the start mode, and relying on the default service DACL is unverified for FireDaemon's services.
      - An existing ACE for that SID is replaced, never duplicated.
    - **Every other** service on the machine that carries an ACE for the agent's SID loses it. The exception is the agent's own service `tss-gameserver-agent`, whose DACL belongs to #13 *(my call)*.
    - **"Ours" means the SID's explicit plain allow ACEs only** *(my call)*:
      - Deny ACEs for the SID (an admin's deliberate restriction) are never removed or changed.
      - Object, callback and other ACE types for the SID are left as they are and reported in one line each.
    - All services are enumerated for this. A service whose DACL can't be read even elevated is counted and reported in one line, not fatal.
  - **Profile folders:**
    - **A folder that doesn't exist yet** (Arma creates it on the first start) is created by `discover` (owner decision). It is created with the parent's inherited DACL, as Arma would create it, plus the agent's ACE below. `--dry-run` prints "would create". Creation and grant are one step.
    - Each discovered service's profiles folder gets one inheritable read ACE for the agent's SID (`(A;OICI;0x120089;;;<sid>)`, read and list), so RPTs created later are readable.
    - Folders that were in the previous `discovered.toml` but aren't in the new one lose the agent's ACE.
    - Only explicit ACEs are written. Inherited ACEs stay Windows' business: the DACL is set so that Windows recomputes inheritance, and its protected/unprotected state is kept as found.
- **One mechanism (approach A, owner decision):**
  - `ffi.rs` gains get/set of a service's and a path's DACL as SDDL (`QueryServiceObjectSecurity` / `SetServiceObjectSecurity`, `GetNamedSecurityInfoW` / `SetNamedSecurityInfoW`, with the SDDL conversions), a directory create with an SDDL, and the token elevation check.
  - The change itself is a pure function on SDDL text in `agent-core` or `agent-host` (`windows_rules`-style), tested on Linux. It takes the current DACL, the SID, and the wanted ACE (or none) and returns the new DACL, or "no change".
- **Output:**
  - Every change is printed, one line each, grouped by kind. Unchanged things print nothing, except a closing summary line.
  - The kinds: the `discovered.toml` diff (services added, removed, or with changed fields, field by field), services granted or revoked, folders granted or revoked, and skipped services.
  - `--dry-run` computes and prints exactly the same lines (prefixed "would") and changes nothing: no file is written, no permission is set. It still exports and deletes, because it must infer. It still creates the temp dir if missing.
- **Order of changes when applying:**
  1. Service grants.
  2. Folder creations and grants.
  3. Revocations.
  4. `discovered.toml` last, so the file always describes rights that were actually applied.

  A permission call that fails stops the run at that point, reports what was and wasn't applied, and exits non-zero. A rerun converges, because every step is idempotent and the old `discovered.toml` is still the baseline.

## Also in scope (carried in #8's comments)

- **Required:** a `-par=` file line with an unquoted path containing spaces (`-config=C:\Arma 3 Server\server.cfg`) is split at the space by `parfile::parse`. First find out how Arma reads a par-file line: one argument per line, or argv rules. Use Bohemia's documentation; if it doesn't say, ask the owner to test on the host. Then match it.
- **Fix while here (#5):**
  - `WinPath::resolve`: a rooted path without a drive (`\x`), UNC paths, `/` separators, and an empty `-profiles=`.
  - `server_cfg::parse`: two statements on one line, `//` inside a quoted value, and `/* */` comments.
  - `grouping::group` silently dropping a server whose slugged id collides or is too long: a new `GroupWarning` variant naming the server. No fallback id *(my call)*.
  - The wrong `NoServer` warning for an extra HC on a configured server's port: a new, accurate warning (the HC is on a configured instance's port but isn't listed in it). The HC is not attached automatically, because configured instances win *(my call)*.
  - The `cmdline::split` doc comment.
- **Fix while here (#7):**
  - The registry PID fallback must reject a PID whose parent is alive and isn't this service's wrapper.
  - The registry key must not be built from a `ServiceId` containing `\` or `/`.
  - `windows_scm`'s disable step double-quotes the executable path.
  - Note only: `services()` allocates an 8 KiB buffer per service.
- **Check with the real data (not code):** `/profiles=`-style arguments, and whether `agent.toml` service names compare case-sensitively with FireDaemon's.

## Non-goals

- Installing or registering the agent service (#13). `discover` works before the agent is installed: the virtual account's SID is computed from the name.
- Starting or stopping anything.
- Writing `agent.toml` or its `instances` section.
- Reading or storing secrets.
- A scheduled or automatic rerun: the runtime warns about drift, and an admin decides.

## Anti-goals

- Any secret in output, errors, logs or `Debug`: the export XML's parameters, HC passwords, `server.cfg` contents. Errors name paths and argument names, never values (the existing `QUOTE_ACCIDENT` rule).
- An export file left on disk after any path: success, parse error, inference error, panic, or a failed delete. A failed delete is itself a reported failure that stops the run.
- Granting more than `0xB5` on a service, or more than read and list on a folder.
- Touching ACEs of any SID other than the agent's, or the agent's deny ACEs.
- A partial `discovered.toml`.
- Parsing localized text: FireDaemon's and Windows' messages are never read, only exit codes, numeric errors and SDDL.

## Approaches

**Permissions (owner picked A).**
- **A, chosen:** Win32 security calls in `ffi.rs`, with the DACL edit as a pure function on SDDL text. One mechanism for services and folders, an exact `--dry-run`, and rules tested on Linux. Cost: about four new `unsafe` wrappers.
- **B:** `sc.exe sdset` and `icacls`. No new `unsafe`, but `icacls` output is localized (exit codes only), a dry-run preview would mean guessing, and grant and revoke behave differently for services and folders.

**On a candidate failure (owner picked all or nothing).** The alternatives:
- Writing what worked, which drops the failed service and revokes its rights.
- Keeping the failed service's old entry, which mixes fresh and stale data.

Both were rejected: with revocation on, one unreadable file could take a running HC out of the panel.

**Revocation (owner decision: take rights back).**
- Services are found by scanning every service's DACL.
- Folders are found from the previous `discovered.toml`. Windows offers no cheap way to find every folder with our ACE. *(My call.)*

## Structure (builder may adjust)

- `crates/agent/src/discover/`:
  - `mod.rs`: the command; candidates; all-or-nothing; the plan; print and apply.
  - `export.rs`: the CLI runner port, temp dir and drop guard.
  - `acl.rs`: the permissions port, plan and apply.
- **Ports:**
  - A FireDaemon runner trait (`export(exe, name, path) -> exit code`).
  - A permissions trait (get and set a service's or a path's DACL as SDDL).
  - Both are faked in tests, so the whole path runs on Linux.
  - Real implementations live in `agent-host`'s Windows module (`unsafe` only in `ffi.rs`).
- The SDDL edit is pure and proptested: never panics; idempotent; touches only the agent SID's explicit plain allow ACEs; keeps every other ACE (deny ACEs for the SID included) and the order Windows expects.

## Acceptance

- **Linux, with fakes:**
  - The export, parse and infer path works with the fixture XMLs.
  - The temp file is gone after success, a parse error and an inference error.
  - One failing candidate gives a non-zero exit, every failure printed, zero permission calls and no file written.
  - `--dry-run` gives zero set calls and no file written, and prints the same plan as a real run.
  - A rerun with nothing changed makes zero set calls.
  - A service removed from the allowlist is revoked (with the narrowed allowlist making the old file "not permitted"), and a folder dropped from the previous file is revoked.
  - A missing profiles folder is created and granted, and `--dry-run` only reports it.
  - A new file the agent couldn't load against `agent.toml` fails the run.
  - Output never contains the fixture's redacted or password values.
  - `discovered.toml` round-trips.
- **Windows CI (admin):**
  - On the dummy test service, the grant writes exactly one ACE with `0xB5` for the SID, and a rerun leaves the DACL byte-identical. Revocation removes it.
  - A temp folder gets the inheritable read ACE, and a file created in it afterwards inherits it. A missing folder is created with the parent's inherited ACEs plus ours.
  - The temp dir's DACL is protected and lists only SYSTEM and Administrators.
  - Whether the account can actually start the service but not change its config is checked through the DACL read back: rights present and absent. Running as the virtual account would need the agent service installed (#13).

## Left to the builder

- The exact output wording and grouping.
- Where the SDDL edit lives (core or host).
- How the CLI runner is spawned. It must not inherit a console that shows parameters; capture and discard its output.
- The random-name source.
- How the round-trip proptest generates services.
