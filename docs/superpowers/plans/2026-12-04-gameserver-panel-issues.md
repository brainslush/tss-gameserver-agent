# Game-server panel — Issue Plan

> **For agentic workers:** this plan is published as GitHub issues in two repos: `brainslush/tss-gameserver-agent` (issues `#G…`) and `brainslush/tss-page` (issues `#PM…`, `#GS…`). Each issue is one task. When an issue is picked up, use superpowers:writing-plans to turn it into step-level TDD tasks, then superpowers:subagent-driven-development or superpowers:executing-plans to build it. Read the spec first.

**Goal:** Admins control the TSS Arma servers from the TSS page, and mission makers and admins read large server logs with repeating patterns collapsed. A Windows agent on the game host does the work.

**Architecture:** An unprivileged Rust Windows service (`tss-gameserver-agent`) dials out over WSS to tss-page, authenticates with an Ed25519 challenge and answers versioned requests. It controls allowlisted FireDaemon services through the SCM and indexes their RPT logs in memory (script-error keys, noise rules, Drain). tss-page gets per-account permissions, a `gameservers` domain crate with an agent-hub adapter, and two pages.

**Tech Stack:** Rust 2024, tokio, tokio-tungstenite (agent) / axum WebSocket (tss-page), serde + JSON, ed25519-dalek, `windows-service` + `windows` crates, ripgrep's library crates / `regex`, quick-xml, proptest, insta, nextest, mise, cargo-deny, cargo-xwin, GitHub Actions (ubuntu + windows runners). tss-page side: Leptos 0.8, SeaORM, SSE.

**Spec:** `docs/superpowers/specs/2026-12-04-gameserver-panel-design.md` (tss-page repo). Host facts and fixtures: the handoff package `gameserver-webpanel-handoff/` (README §n = "handoff §n").

## Global Constraints

- Never parse localized Windows text (German host). Use exit codes, numeric states, structured output, and format timestamps as ISO 8601.
- Allowlist: matched against the SCM **service name**, case-insensitive, anchored, default deny, checked server-side on **every** operation, including log access. Default `agent.toml`: `[allowlist] match = "glob"`, `include = ["TSS*"]`. No built-in exclusions (Servy is removed from the host). Config is TOML: `agent.toml` (owner) and `discovered.toml` (written by `agent discover`), see `docs/superpowers/specs/2026-12-04-g3-config-allowlist-design.md`.
- No secret leaves the Windows host: HC `-password=`, `server.cfg` contents, FireDaemon exports. Exports go to a private temp dir and are deleted immediately. Redact `(-password=)\S+` and `(?im)^(\s*(password|passwordAdmin|serverCommandPassword)\s*=\s*).*$` on everything served.
- Never take a file path from a client. Logs are addressed as `(service id, log kind, file id)`. Never serve `*.cfg`.
- Never kill `arma3server_x64.exe`. Stop only through the SCM.
- The agent runs without admin rights. Only `agent discover` and `agent install` run elevated.
- No inbound port on the Windows host. The agent dials `wss://<site>/agent/ws`.
- Protocol `major.minor`: changes within a major version are additive only, unknown fields and kinds are ignored, an unknown request gets `Unsupported`. A major mismatch refuses the connection with a clear message.
- tss-page never waits on the agent to render. When the agent is offline, pages show "agent offline since …" and disable controls.
- Out of scope: Servy, Sahara, personal-data masking, config/mission/mod editing, RCon.
- Both repos: `mise run check` is the definition of done; `clippy::pedantic`, `-D warnings`; `unwrap_used` and `expect_used` denied outside tests; parse, don't validate, with proptest for every parser. Agent repo: `unsafe` only inside `crates/host/src/windows/ffi.rs` (or a module of that name), everywhere else `forbid`.
- tss-page: rules of its `AGENTS.md` (hexagonal crates, `check:arch`, in-memory fake per port, EN + DE text, 360 px, both themes, shared `ui` components).

## Review Focus

1. **Log file deleted while it's open or indexed.** Arma keeps ≤ 10 RPTs and deletes the oldest at server start. Expected: the file disappears from the list, open views get "file no longer exists", and the agent doesn't panic or leak memory. Test in #G12.
2. **The agent reconnects while a start or stop is in progress.** Expected: the operation isn't sent twice, the page shows the real state from the fresh snapshot, and the pending request on tss-page fails with "agent reconnected, check state". Tests in #G9 and #GS2.
3. **Path tricks through file ids.** File ids containing `..`, absolute paths, `\\?\`, or a junction placed in a profile dir. Expected: rejected as unknown, before any file system access outside the resolved dir. Test in #G10.
4. **HC RPT over midnight.** Short timestamps only; `23:59:58` followed by `0:00:03`. Expected: the second entry is dated the next day, and timeline order and buckets are correct. Test in #G10.
5. **A burst of Start clicks by two admins.** Expected: one start is executed; the others get `Busy` (or `AlreadyRunning`) without being queued. Tests in #G9 and #GS4.

## Labels and milestones

**tss-gameserver-agent (new, private):**
- Labels: `context:protocol`, `context:core`, `context:host`, `context:agent`, `type:feature`, `type:chore`, `type:infra`, `type:docs`, `bug`
- Milestones: `A0 Foundation`, `A1 Discovery and control`, `A2 Logs`, `A3 Release and install`

**tss-page:**
- New label `context:gameservers`; existing `context:identity`, `context:web`, `context:integrations`, `type:*`
- New milestones: `M7 Permissions`, `M8 Game servers`

## Published issues

| Plan id | Issue |
|---|---|
| `#G1` | brainslush/tss-gameserver-agent#1 |
| `#G2` | brainslush/tss-gameserver-agent#2 |
| `#G3` | brainslush/tss-gameserver-agent#3 |
| `#G4` | brainslush/tss-gameserver-agent#4 |
| `#G5` | brainslush/tss-gameserver-agent#5 |
| `#G6` | brainslush/tss-gameserver-agent#6 |
| `#G7` | brainslush/tss-gameserver-agent#7 |
| `#G8` | brainslush/tss-gameserver-agent#8 |
| `#G9` | brainslush/tss-gameserver-agent#9 |
| `#G10` | brainslush/tss-gameserver-agent#10 |
| `#G11` | brainslush/tss-gameserver-agent#11 |
| `#G12` | brainslush/tss-gameserver-agent#12 |
| `#G13` | brainslush/tss-gameserver-agent#13 |
| `#PM1` | brainslush/tss-page#123 |
| `#PM2` | brainslush/tss-page#124 |
| `#GS1` | brainslush/tss-page#125 |
| `#GS2` | brainslush/tss-page#126 |
| `#GS3` | brainslush/tss-page#127 |
| `#GS4` | brainslush/tss-page#128 |
| `#GS5` | brainslush/tss-page#129 |

## Shared names (used across issues)

| Name | Crate | Meaning |
|---|---|---|
| `ProtocolVersion { major, minor }`, `Hello`, `Challenge`, `ChallengeResponse` | agent `protocol` | handshake |
| `Envelope { id: RequestId, body }`, `Request`, `Response`, `Push` | agent `protocol` | correlation; `Push` = unsolicited (state change, tail entry, drift warning) |
| `Actor { account_id, display_name }` | agent `protocol` | who acted, sent with every control and log request |
| `ServiceId`, `InstanceId`, `LogKind { Rpt, Console }`, `FileId` | agent `protocol` | opaque IDs, parsed |
| `ServiceState { Stopped, Starting, Running, Listening, InBrowser, Online, Stopping, Disabled }`, `HcState { Stopped, Starting, Waiting, Connected, GhostSuspected }` | agent `protocol` | |
| `ControlError { NotAllowed, Disabled, PortInUse, Busy, AlreadyRunning, AlreadyStopped, RateLimited, Failed(String) }` | agent `protocol` | |
| `GroupId`, `PatternGroup`, `Severity { Error, Warning, Info, Noise }`, `TimelineRow` | agent `protocol` | log views |
| `Allowlist`, `AgentConfig`, `ServiceEntry` | agent `core` | parsed config |
| `HostBackend` (trait), `MockHost`, `WindowsHost` | agent `host` | |
| `Permission { ViewServerLogs, ControlServers }`, `PermissionGrant` | tss-page `identity` | |
| `GameServerAgent` (port), `AgentHub` (adapter), `FakeGameServerAgent` | tss-page `gameservers` / `adapters` | |

---

# tss-gameserver-agent

## A0 Foundation

### #G1 Workspace scaffold, tooling, CI and fixtures
`context:agent` `type:chore`
**Files:** `Cargo.toml` (workspace, lints), `crates/{protocol,core,host,agent}/`, `mise.toml`, `rust-toolchain.toml`, `deny.toml`, `typos.toml`, `hk.pkl`, `AGENTS.md`, `CLAUDE.md`, `.github/workflows/ci.yml`, `fixtures/` (copied from the handoff `samples/` and `reference/`, minus the `:Zone.Identifier` files), `docs/design.md` (link to the tss-page spec)
**Scope:** The same gate as tss-page: fmt, clippy pedantic (Linux and `x86_64-pc-windows-msvc` via cargo-xwin), nextest, deny, typos, machete. Lints: `unsafe_code = "forbid"` at workspace level, relaxed only for the `host` Windows FFI module. Dependency rules: `protocol` → none; `core` → `protocol`; `host` → `core`, `protocol`; `agent` → all. CI: check on ubuntu, build and test on windows-latest.
**Acceptance:** `mise run check` passes on a fresh clone. CI is green on both runners. An `unsafe` block outside the FFI module fails the gate.
**Depends on:** —

### #G2 Protocol v1
`context:protocol` `type:feature`
**Files:** `crates/protocol/src/{lib,version,handshake,envelope,control,logs,state}.rs`
**Scope:** All shared names above, as serde types with JSON encoding. `ProtocolVersion` constant `1.0`. Size limits: `MAX_FRAME_BYTES = 1 MiB`, log ranges paged. Compatibility rules from Global Constraints: `#[serde(default)]` on new fields, an `Unknown` catch-all for request and push kinds. Domain IDs are parsed (`ServiceId` non-empty, ≤ 256 chars, no control characters).
**Acceptance:** proptest round-trip for every message. A message with an extra unknown field parses. An unknown request kind parses to `Request::Unknown` and the reply is `Response::Unsupported`. Major mismatch: `ProtocolVersion::compatible(&self, other)` returns false.
**Depends on:** #G1

### #G3 Config and allowlist
`context:core` `type:feature`
**Files:** `crates/core/src/{config,allowlist}.rs`, `fixtures/config/*.yaml`
**Scope (as planned; built as TOML, see the G3 design):** Parse `agent.yaml`: `services.match (glob|regex)`, `include`, `exclude`, `alwaysExclude`; `instances` (label, server, headless); discovered `services` entries (role, profiles dir, RPT glob, console-log pattern, game port, query port, instance); `site_url`; `rate_limits`. `Allowlist::permits(&self, service_name: &str) -> bool`: case-insensitive, regexes anchored by the parser (wrap in `^(?:…)$` unless already anchored), `alwaysExclude` always wins.
**Acceptance:** On `fixtures/scm/all-managed-services.txt`, the default config permits exactly `TSS Combat Server`, `TSS-HC1` and `TSS-HC2`, and nothing else (not `Servy-TSS-*`, not `Clone-1-of-TSS Combat Server`, not `Servy`). proptest: anything that matches `alwaysExclude` is never permitted.
**Depends on:** #G1

### #G4 Agent connection and authentication
`context:agent` `type:feature`
**Files:** `crates/agent/src/{conn,auth,dispatch,key}.rs`, `crates/agent/tests/conn.rs` (with an in-test WSS server)
**Scope:** WSS client (rustls, normal certificate verification). Ed25519 key file: generated by `agent keygen` (later called by `install`), private key readable only by the service account. The public key is printed in the format tss-page expects (`ed25519:<base64>`). Handshake: `Hello(version)` → `Challenge(nonce 32 bytes)` → `ChallengeResponse(signature over "tss-agent-v1" ‖ nonce ‖ site host)`. Reconnect with jittered exponential backoff (1 s → 60 s). Dispatch loop: one task per request, responses carry the request ID. `agent run --mock` uses `MockHost` (#G6).
**Acceptance:** Tests: a wrong signature is rejected; a major-version mismatch is refused, logged, and retried slowly (every 10 min); a reconnect after a server drop works; a request without a reply times out on the server side, not in the agent.
**Depends on:** #G2

## A1 Discovery and control

### #G5 Command-line tokenizer and log-path inference
`context:core` `type:feature`
**Files:** `crates/core/src/{cmdline,parfile,firedaemon_xml,server_cfg,inference}.rs`
**Scope:** `CommandLineToArgvW` rules; par file (one argument per line, CRLF, quotes, blanks); FireDaemon XML (`/Service/Identification`, `/Service/Program`); `server.cfg` reading `logfile` and `timeStampFormat` **only**; the inference algorithm of handoff §8.2; instance grouping (§10) with config `instances` winning.
**Acceptance:** The three services in `fixtures/expected-inference.json` that are in scope (TSS Combat Server, TSS-HC1, TSS-HC2) produce exactly the expected results. proptest on the tokenizer (round-trip against a quoting function). Case-insensitive path comparison: `Servers\WW2server` == `Servers\WW2Server`.
**Depends on:** #G3

### #G6 Host backend port and mock
`context:host` `type:feature`
**Files:** `crates/host/src/{lib,mock}.rs`
**Scope:** The `HostBackend` trait: `services()`, `status(&ServiceId)`, `start`, `stop`, `game_process(&ServiceId)`, `udp_port_in_use(u16)`, `list_dir`, `open_shared(path) -> impl Read + Seek`, `a2s_info(addr)`. `MockHost`: services from fixtures, scripted transitions with realistic timings (fast mode for tests), files from `fixtures/arma/`, append-on-demand for tail tests, and a fake A2S.
**Acceptance:** Start on the mock goes Stopped → Starting → Running with the game PID set; the RPT appears; Stop removes the PID.
**Depends on:** #G3

### #G7 Windows backend
`context:host` `type:feature`
**Files:** `crates/host/src/windows/{mod,scm,process,ports,registry,a2s,ffi}.rs`, `crates/host/tests/windows_scm.rs` (`#[cfg(windows)]`)
**Scope:** SCM through the `windows-service` crate (numeric states, no text). Game PID = child `arma3server_x64.exe` of the wrapper PID (Toolhelp snapshot), falling back to `HKLM\SYSTEM\CurrentControlSet\Services\<name>\RuntimeInfo\ProcessInfo\ProcessID`. `udp_port_in_use` via `GetExtendedUdpTable`. File open with `FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE`. A2S_INFO with the challenge round-trip (also used by the mock tests, so it lives in `a2s.rs` behind a UDP trait).
**Acceptance:** On the windows-latest runner: install a dummy service (a tiny test binary), then query, start and stop it. Opening a file another handle is writing to works. The A2S parser passes against a captured response fixture.
**Depends on:** #G6

### #G8 `agent discover`
`context:agent` `type:feature`
**Files:** `crates/agent/src/discover/{mod,export,acl}.rs`
**Scope:** Must run elevated (check the token, refuse otherwise). For each allowlisted FireDaemon service (PathName matches `FireDaemon\.exe"?\s+-s`): `FireDaemon.exe --export "<name>" "<private temp>\<random>.xml"` (temp dir ACL: Administrators + SYSTEM only), parse, delete immediately (also on error, via a drop guard), infer (#G5), and write `discovered.toml` atomically (replaced whole; `agent.toml` is never touched). Grant the agent account (`NT SERVICE\tss-gameserver-agent`) `SERVICE_QUERY_STATUS | SERVICE_START | SERVICE_STOP | SERVICE_INTERROGATE` on exactly these services, and read access on their profile dirs. Print every change. `--dry-run` prints the changes and makes none.
**Acceptance:** Unit tests on the export/parse/infer path with fixture XMLs and a fake CLI runner. The temp file is gone after both success and a parse error. `--dry-run` makes no changes (fake ACL writer records zero calls). On the Windows runner: the DACL is set on a dummy service and the account can start it but not change its config.
**Depends on:** #G5, #G7

### #G9 Control, state model, drift and agent audit
`context:core` `type:feature`
**Files:** `crates/core/src/{control,state,drift,audit}.rs`, `crates/agent/src/handlers/control.rs`
**Scope:** State machine per `ServiceState`/`HcState` from SCM state plus RPT markers (handoff §8.4) plus A2S. Ghost HC from the "Slow network … DisconnectTimeout too high" marker. Control rules: allowlist; `Disabled` → refuse; `PortInUse` when the game port is bound by anyone; one operation per service (`Busy`); rate limit per service and global (from config); `restart_instance` = stop HCs → stop server → start server → wait for Listening (timeout 3 min) → start HCs. State pushes on every change, including changes the agent didn't cause. Drift warnings: an allowlisted service not in config, a configured service gone, a profile dir missing, PathName not FireDaemon. Audit: a JSON-lines file with actor, action, target, result, and ISO timestamp.
**Acceptance:** Tests against `MockHost`: the two-admin burst (Review Focus 5); restart order and timeout; `PortInUse` when a non-allowlisted process holds 2330; an external stop produces a push; a reconnect mid-operation doesn't repeat it (Review Focus 2); drift warnings for each case.
**Depends on:** #G4, #G6

## A2 Logs

### #G10 Log files and entry parser
`context:core` `type:feature`
**Files:** `crates/core/src/logs/{addressing,reader,entry,timestamps,redact}.rs`
**Scope:** File listing per service (RPT glob, console-log pattern). `FileId` = file name, validated against the listing (exact match on a listed name only). Resolved path = canonical dir + name, rejecting reparse points. Entry parser: short and full timestamps, the date from the file name or header with midnight rollover, continuation lines attached, script-error blocks merged into one entry, UTF-8 with or without BOM, CRLF, invalid UTF-8 replaced (not fatal). Current RPT by game-process start time (±2 s), else newest. Redaction on output.
**Acceptance:** Review Focus 3 (path tricks) and 4 (midnight) as tests. Golden parse of `fixtures/arma/server.rpt.excerpt` and `hc.rpt.excerpt` (insta). The RPT header line 3 is redacted. proptest: the parser never panics on arbitrary bytes.
**Depends on:** #G5

### #G11 Pattern engine
`context:core` `type:feature`
**Files:** `crates/core/src/patterns/{mod,script_error,noise,drain,index}.rs`, `crates/core/benches/patterns.rs`, `fixtures/generated/` (the generator is a test helper, not checked-in output)
**Scope:** Grouping order: script-error key (file + line + normalized message) → noise rules (config list; defaults: mod-loading warnings before `Initializing Steam server`, networking-diagnostics blocks) → Drain (masks: numbers, hex, quoted strings, paths; configurable similarity threshold and depth). A per-file incremental index: entry offsets, group IDs, timestamps; per group: template, exact count, first/last seen, 5-minute bucket counts, severity, up to 5 samples, top placeholder values. Memory budget per file (default 256 MiB); over budget, keep groups plus a sparse offset table (every 1,024th entry).
**Acceptance:** On a generated RPT with 3 injected script-error storms, the group counts equal the injected counts exactly, the storms are 3 groups, and mod noise is 1 group. Appending to the file updates counts incrementally to the same result as a full rescan. The benchmark reports MB/s and is ≥ 50 MB/s on the CI runner.
**Depends on:** #G10

### #G12 Log queries and tail
`context:core` `type:feature`
**Files:** `crates/core/src/logs/{queries,search,tail}.rs`, `crates/agent/src/handlers/logs.rs`
**Scope:** Requests: `ListLogs(service)`, `Problems(file, filters)`, `Timeline(file, from, page)` with folding of consecutive same-group runs and milestone markers, `Expand(file, row)`, `Search(file, regex|literal, filters, page)` with a limit of 1,000 hits and 2 s per query, `Raw(file, byte range ≤ 1 MiB)`, `Tail(file)` subscribe and unsubscribe. Every request checks the allowlist and the actor.
**Acceptance:** Review Focus 1 (file deleted while open) as a test. Search paging is stable while the file grows. A tail subscriber gets new entries already grouped. An invalid regex gives an error, not a panic.
**Depends on:** #G9, #G11

## A3 Release and install

### #G13 Windows service runtime, install and release
`context:agent` `type:infra`
**Files:** `crates/agent/src/{service,install}.rs`, `.github/workflows/release.yml`, `README.md`, `docs/install.md`, `docs/smoke-checklist.md`
**Scope:** Run as a Windows service (`windows-service` dispatcher; graceful stop closes the socket). `agent install`: elevated; creates the service with the virtual account, the config dir `C:\ProgramData\tss-gameserver-agent\` (ACL: Administrators + the agent account), generates the key, and prints the public key. `agent uninstall`. Agent logs go to a rolling file in that dir (UTC, ISO 8601). Release on a `vX.Y.Z` tag: build `x86_64-pc-windows-msvc` on windows-latest, zip with the README, attach to the GitHub release. Docs: install, update (stop → replace → start), rerun discover, and the smoke checklist for the first real install.
**Acceptance:** On the Windows runner: install → start → the service connects to a test server → stop → uninstall, all clean. The release workflow produces the zip on a test tag.
**Depends on:** #G8, #G12

---

# tss-page

## M7 Permissions

### #PM1 Permission model and grants
`context:identity` `type:feature`
**Files:** `crates/identity/src/{permission,grant}.rs`, the migration, `crates/adapters/src/{db,memory}/permission_store.rs`
**Scope:** `Permission { ViewServerLogs, ControlServers }`. Role defaults in code: Admin and HeadAdmin get both, Member and Recruit get none; the super admin has all. `ControlServers` implies `ViewServerLogs`. Grants per account are stored with who granted them and when. `effective_permissions(authority, grants) -> PermissionSet` is a pure function. `may_grant(actor, target, permission)`: actor ≥ HeadAdmin and target < actor. Granting `ControlServers` needs step-up (new `StepUpPurpose`). Grant and revoke are recorded.
**Acceptance:** Table tests over roles × grants. A Member with a `ViewServerLogs` grant can view logs and can't control servers. An Admin can't grant. A HeadAdmin can't grant to another HeadAdmin. The store behaves the same in the db and memory implementations (shared test suite, as in the existing stores).
**Depends on:** —

### #PM2 Admin people tab: grant and revoke permissions
`context:web` `type:feature`
**Files:** `crates/web/src/pages/admin/people*.rs`, `locales/{en,de}/*.json`
**Scope:** The people row shows effective permissions (role default vs. grant). HeadAdmin+ can grant and revoke; `ControlServers` goes through the step-up flow. Uses the shared `ui` components.
**Acceptance:** e2e: a HeadAdmin grants `ViewServerLogs` to a Member, and that Member then sees the Game servers nav entry; revoking removes it.
**Depends on:** #PM1

## M8 Game servers

### #GS1 `gameservers` crate, port and fake
`context:gameservers` `type:feature`
**Files:** `crates/gameservers/`, `xtask/src/arch.rs`, `AGENTS.md`, `Cargo.toml`, `deny.toml` (`allow-git` for `tss-gameserver-agent`)
**Scope:** The domain crate (depends on kernel and identity). Domain types parsed from `protocol` types at the boundary (the protocol crate is a git dependency pinned to a tag, used only in `adapters`, not in the domain crate). Port `GameServerAgent`: `snapshot()`, `control(actor, ServiceId, Action)`, log queries, `subscribe(...)`. Application services check `Permission` before every call. `FakeGameServerAgent` in `adapters` with the TSS Combat instance and fixture logs (also used by `mise run demo`).
**Acceptance:** `check:arch` passes with the new crate in the table. Service tests: no permission → `Forbidden` without calling the port.
**Depends on:** #PM1, #G2 (tag `protocol-v1.0.0`)

### #GS2 Agent hub adapter
`context:integrations` `type:feature`
**Files:** `crates/adapters/src/agent_hub/{mod,auth,conn,snapshot}.rs`, `crates/web/src/agent_route.rs` (or the axum router in `app`), `crates/app/src/wiring.rs`, `docs/deploy.md`
**Scope:** The axum WS route `/agent/ws`. Before auth: 10 s to authenticate, 4 KiB frame limit, rate limit per IP. Challenge check against `TSS_AGENT_PUBLIC_KEY` (`ed25519:<base64>`); the signed string includes the site host from `base_url`. One agent: a new authenticated connection replaces the old one. Requests with a 15 s timeout (control: 120 s). Pending requests fail with `AgentReconnected` when the connection drops. The latest snapshot and the state history (last 200 changes) are kept in memory. Version: minor ahead/behind works, a major mismatch is shown in the UI. Document the setting in `docs/deploy.md`; tss-infra needs the secret in `secrets/tss-page.env`.
**Acceptance:** Tests with an in-test agent client: a bad signature is closed; a slow-loris pre-auth connection is closed after 10 s; Review Focus 2 (reconnect mid-request); the snapshot survives a reconnect.
**Depends on:** #GS1, #G4

### #GS3 Audit log
`context:gameservers` `type:feature`
**Files:** `crates/gameservers/src/audit.rs`, the migration, the store implementations, the admin tab page
**Scope:** Record every control action (actor, target, action, result, time) and every log view (actor, service, file, view type). Admin tab "Server audit", newest first, filterable by person and service. Retention: *builder's call* (proposed 180 days).
**Acceptance:** A control action and a log view each create exactly one row; the tab shows them to admins only.
**Depends on:** #GS1

### #GS4 Game servers page
`context:web` `type:feature`
**Files:** `crates/web/src/pages/gameservers/{mod,instance,history}.rs`, an island for controls, SSE stream, `locales/*`
**Scope:** The layout from the spec's playback: instance card (server + HCs, states, A2S map and players, uptime), Start/Stop/Restart per service and Restart instance, with a confirmation for Stop/Restart while players > 0. State history including external changes. Drift warnings. "Agent offline since …" with controls disabled. Live updates via SSE. Buttons only with `ControlServers`; the page with `ViewServerLogs`. Debounce in the UI (the button shows the pending state until the state push arrives). Rate limit control actions per account (default 10 per minute) and globally (30 per minute), on top of the agent's own limits.
**Acceptance:** e2e against the fake: start → states progress → stop; agent-offline rendering; a Member with only `ViewServerLogs` sees no buttons; two quick clicks send one request (Review Focus 5). Works at 360 px and in both themes.
**Depends on:** #GS2, #GS3, #PM2

### #GS5 Log reader page
`context:web` `type:feature`
**Files:** `crates/web/src/pages/gameservers/logs/{mod,problems,timeline,search}.rs`, island(s), `locales/*`
**Scope:** File picker per service (current marked). **Problems** tab: count, group, first → last, sparkline, severity filter; expand → samples, placeholder values, "show in timeline". **Timeline** tab: folded runs, milestones, jump-to links, follow mode (tail via SSE). Search box (literal or regex) with filters and paging. Raw download link. Layout from `docs/superpowers/specs/2026-12-04-gameserver-panel-log-views-mockup.html`, styled with the shared `ui` components.
**Acceptance:** e2e against the fake with a fixture storm log: Problems shows the storm group with its exact count; "show in timeline" jumps to it; follow shows appended entries; a deleted file shows "file no longer exists" (Review Focus 1).
**Depends on:** #GS4, #G12

---

## Order

`G1 → G2 → (G3, G4) → G5 → G6 → G7 → G8 → G9 → G10 → G11 → G12 → G13`
`PM1 → PM2` can run in parallel with the agent work. `GS1` needs `PM1` and a tagged `protocol` (after G2). `GS2` needs G4, `GS5` needs G12. The first real install (G13 smoke checklist) comes after GS4 so control can be tried end-to-end.
