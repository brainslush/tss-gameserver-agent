# Game-server panel: design

Spans two repos: **tss-page** (this repo: the pages, permissions, the agent endpoint) and a new repo **`brainslush/tss-gameserver-agent`** (a Windows service on the game host). Source material: the host handoff in `gameserver-webpanel-handoff/` (README referenced as "handoff §n"; its `samples/` become test fixtures in the agent repo).

## 1. Intent

TSS runs its Arma 3 servers as FireDaemon services on a Windows host (`server.arma-sg.de`) that is shared with another community (ASG). Today, restarting a server or reading a log means getting onto that box. The goal is to do both from the TSS page:

- **Admins** start, stop and restart the TSS servers and headless clients, and see whether a server is actually up (listening, in the server browser, players), not just whether the Windows service says "Running".
- **Mission makers and admins** read the server and HC logs (`.rpt`). These can get very large because of script errors that repeat thousands of times. The log reader must **detect repeating patterns and collapse them**, so the real problems (and the one error that matters) are visible at a glance.

## 2. Goals

1. A **Game servers** page in tss-page: instances (a server plus its headless clients), live state, Start/Stop/Restart, state history, audit.
2. A **log reader** with two views over the same pattern groups (agreed mockup, layout only, not styling: `2026-12-04-gameserver-panel-log-views-mockup.html`):
   - **Problems**: one row per pattern group: count, first/last seen, trend sparkline, severity; click → samples, placeholder values, "show in timeline".
   - **Timeline**: the log in order, with runs of the same group folded (`× 47,009 until 03:10`), milestones marked (start, listening, in browser, mission loaded, clean shutdown), jump-to links, live follow.
   - Regex/text search over the raw file, filter by severity and group, time range.
   - Every fold expands back to the raw lines; raw ranged download of the file.
3. **Permission-based access** in tss-page: fixed per-role defaults in code plus per-account grants.
4. A Windows **agent** that never needs admin at runtime and opens **no inbound port**.
5. Everything develops and tests on Linux (mock backend fed by the handoff samples).

## 3. Non-goals

- **Servy.** The owner stays with FireDaemon. No Servy CLI, no Servy logs, no FireDaemon/Servy duplicate handling. `Servy-*` services are not in the default allowlist. (The SCM control path happens to be manager-agnostic; that is not a promise of Servy support.)
- No personal-data masking in logs (owner decision: most players have accounts, Arma deletes old RPTs itself). Access is controlled by permission and audited instead.
- No config, mission or mod editing; no RCon, kick/ban, chat; no creating or deleting services.
- No log storage or search index outside the Windows host; no log history beyond what Arma keeps (≤ 10 RPTs per profile dir).
- No FireDaemon Fusion, no FireDaemon DLLs (handoff §2.2, §2.3).
- ASG services: never visible, never controllable.
- The Sahara server (`Clone-1-of-TSS Combat Server`): deprecated by the owner and to be removed from the host. Not in the allowlist; no special handling.

## 4. Anti-goals (failure even if it works)

- A tss-page render waits on the agent, or breaks because the agent or the host is down.
- A secret reaches the VPS or a browser: the HC `-password=`, `server.cfg` passwords, FireDaemon exports.
- The panel can touch a service outside the allowlist, or a file outside the inferred log locations, through any input.
- The agent runs with admin rights, or a new port is opened on the Windows host.
- Killing `arma3server_x64.exe` directly (FireDaemon restarts it; killed HCs become ghosts, handoff §7.3).
- Reading a log blocks or disturbs Arma writing it.
- The pattern view hides an error: every collapsed line must be reachable, and counts must be exact.

## 5. Constraints

- Host facts from handoff §1: Windows Server 2019, **German locale** (never parse localized text; use exit codes, numeric states, structured output), Windows PowerShell 5.1 only, FireDaemon Pro 4.6.3.
- tss-page rules from `AGENTS.md`: hexagonal crates, parse-don't-validate with proptest per parser, in-memory fake per port, `mise run check`, `unsafe_code = forbid`, cargo-deny with `unknown-git = "deny"`.
- tss-page runs in Docker behind Traefik on the netcup VPS (tss-infra). The agent reaches it through the public HTTPS hostname.
- Security requirements of handoff §11 apply in full (HTTPS only, authenticated, default-deny allowlist server-side on every operation, audit, rate limiting, debounce).
- UI in English and German, 360 px wide, both themes, built on tss-page's shared components and tokens (the style alignment work, #95/#96).

## 6. Approaches (decided with the owner)

### 6.1 Communication between tss-page and the agent
| Option | Trade-offs | Outcome |
|---|---|---|
| A. Agent listens on HTTPS, firewall to VPS IP, mutual TLS | simplest code; a new inbound port on a shared, internet-facing host | rejected |
| **B. Agent dials out to tss-page over a WebSocket and keeps it open; tss-page sends requests down it** | no inbound port on the Windows host; request/response matching over one connection is extra code | **chosen** |
| C. WireGuard tunnel + A | private network, but WireGuard on both hosts and Docker networking changes in tss-infra | rejected |

### 6.2 Agent language
| Option | Trade-offs | Outcome |
|---|---|---|
| **Rust** | same language as tss-page: one shared protocol crate checked by the compiler on both sides; same tooling and rules; good fit for the pattern engine. Windows API calls need `unsafe` | **chosen** |
| Go | easiest Windows service + cross-compile; protocol defined twice, second toolchain | rejected |
| C#/.NET | most native on Windows; furthest from the rest, awkward on Linux | rejected |

### 6.3 Agent privileges (handoff §6.4)
| Option | Trade-offs | Outcome |
|---|---|---|
| Run as LocalSystem | simplest; compromise = the whole shared host | rejected |
| Unprivileged agent + privileged helper over a local pipe | least privilege, always-current paths; second service and protocol | rejected |
| **Unprivileged agent + `agent discover` run by an admin** | least privilege at low cost; rerun when services change; the panel warns about drift | **chosen** |

### 6.4 Access model in tss-page
| Option | Trade-offs | Outcome |
|---|---|---|
| Editable permissions per role | every Member gets the same rights | rejected |
| **Fixed role defaults in code + per-account grants** | mission makers get log access without becoming admins; "who can do what" stays short | **chosen** |
| Both | most flexible; most UI and hardest to explain | rejected |

### 6.5 Log search
| Option | Trade-offs | Outcome |
|---|---|---|
| Call the `rg` binary | external process, extra binary to ship, no pattern grouping | rejected |
| Full-text index (e.g. tantivy) | fast arbitrary queries; heavy for ≤ 10 files per dir that Arma deletes anyway | rejected |
| **In-process scan (ripgrep's library crates / `regex`) + incremental pattern index in memory** | milliseconds to seconds even for large files; groups computed once while the file grows | **chosen** |

## 7. Design

### 7.1 Overview
```
 Browser ──HTTPS/SSE──▶ Traefik ──▶ tss-page (VPS, Docker)
                                      │  gameservers port ── agent hub adapter
                                      ▲
                                      │ WSS, agent dials out, signed challenge
                                      │
                      Windows host:  tss-gameserver-agent  (Windows service, virtual account, no admin)
                                      ├─ SCM: query/start/stop allowlisted services (per-service DACL grants)
                                      ├─ logs: read profile dirs (read ACL), pattern index, tail
                                      └─ A2S query to 127.0.0.1:<query port>
                      `agent discover` (run elevated by an admin) ─▶ FireDaemon --export ─▶ agent config (no secrets)
```

### 7.2 The agent repo (`tss-gameserver-agent`)
Cargo workspace, same tooling style as tss-page (mise, `mise run check`, clippy pedantic, nextest, cargo-deny, typos, hk hooks).

| Crate | Owns |
|---|---|
| `protocol` | wire types shared with tss-page: handshake, requests, responses, stream messages, protocol version. No I/O. |
| `core` | allowlist (glob/regex, anchored, case-insensitive on the service name, default deny, `alwaysExclude`), Windows command-line tokenizer (`CommandLineToArgvW` rules), inference (handoff §8.2), instance grouping (§10), RPT parsing, pattern engine, search, redaction. Pure, platform-independent. |
| `host` | the backend port (service status/start/stop, process lookup, file access, A2S) with two implementations: `windows` (real) and `mock` (fed by `samples/`, scriptable state transitions). The only place `unsafe` is allowed, kept in one small module. |
| `agent` | binary: Windows service runtime, WebSocket client with reconnect/backoff, request dispatch; subcommands `install`, `uninstall`, `discover`, `run` (foreground, used with the mock on Linux). |

**Default allowlist.** `include: ["TSS*"]` (glob), which matches `TSS Combat Server`, `TSS-HC1` and `TSS-HC2` and nothing else on the host today. `alwaysExclude: ["Servy"]` stays as a guard.

**Discovery (`agent discover`, elevated).** For each FireDaemon service matching the allowlist: `FireDaemon.exe --export` into a private temp dir, parse, **delete immediately**, run the inference, and write the agent config: per service its role (server/HC), profiles dir, RPT glob, console-log pattern, game and query port, instance. It never writes parameters, passwords or the `server.cfg` contents. It then sets the Windows permissions: `SERVICE_QUERY_STATUS | SERVICE_START | SERVICE_STOP | SERVICE_INTERROGATE` for the agent's account on exactly the allowlisted services, plus read access on their profile dirs. It prints what it changed. `--dry-run` shows the changes without making them.

**Drift.** At runtime the agent (unprivileged) compares what it can see (SCM service list against the allowlist, profile dirs exist, `PathName` still FireDaemon) with its config. Differences are reported to tss-page as warnings ("new service `TSS-HC3` matches the allowlist; rerun discover").

**Runtime account.** *Builder's call, proposed:* a virtual service account (`NT SERVICE\tss-gameserver-agent`), so there is no password to manage.

**Game PID and current RPT.** Game PID = child `arma3server_x64.exe` of the service's wrapper PID (§6.3). The current RPT matches the process start time (±2 s), otherwise the newest by name. (Known limit: if someone runs a Servy copy that shares the profile dir, its RPT can be the newest one; acceptable, Servy is not used.) If an unprivileged account can't read the process start time of a LocalSystem process, use the newest RPT plus FireDaemon's `RuntimeInfo` registry key (§6.2) as a fallback.

**Control rules (enforced by the agent, not just the page).**
- Allowlist check on every request; service names arrive as IDs from the agent's own list, never as free text.
- Refuse to start a server whose game port is already in use (see below).
- Disabled service → reported as a state, Start refused with a clear reason.
- One operation per service at a time; debounce; Stop always through the SCM.
- **Port conflicts are checked on the port, not on the service list.** Before starting a server, the agent checks whether its game port (UDP) is already bound on the host, whoever holds it. That also catches the out-of-scope Servy copies (`Servy-TSS-Combat`), which the agent never queries or touches. *(Decided while writing; Servy stays out of scope.)*
- **Instances.** Default grouping: `tss-combat` = `TSS Combat Server` + `TSS-HC1` + `TSS-HC2`. An HC belongs to exactly one instance; when port-based inference is ambiguous, the explicit `instances` section of the config wins, and `agent discover` keeps that section when it's rerun. *(Decided while writing.)*
- *Builder's call, proposed:* **Restart instance** = stop HCs, stop server, start server, start HCs once the server is Listening.

**State model per service.** Stopped, Starting, Running (process up), Listening (RPT `Initializing Steam server`), In browser (`Connected to Steam servers`), Online (A2S answers: map, players/max), Stopping, Disabled. HCs: Stopped, Starting, Waiting, Connected, Ghost suspected (handoff §7.3 markers). State changes are pushed to tss-page, including ones the panel didn't cause.

### 7.3 Logs and the pattern engine (agent `core`)
- **Addressing.** `(service id, log kind, file id)`; the agent resolves paths from its config and directory listings. Never a path from the client; reject anything outside the resolved dir, links and junctions. Never serve `*.cfg`.
- **Reading.** Open with shared read/write/delete. Files are UTF-8 (console log with BOM), CRLF, long lines.
- **Entries, not lines.** Parse the two timestamp formats (short/full), roll the date over at midnight, and attach continuation lines (`➥ Context: …`) to the previous entry. Group Arma script-error blocks (`Error in expression` … `Error position` … `Error <message>` … `File <path>..., line <n>`) into one entry.
- **Grouping**, in this order:
  1. **Script errors** → key = file + line + normalized error message (variable names kept, values replaced).
  2. **Known-noise rules** (configurable list): mod-loading warnings at startup, networking diagnostics blocks, and similar → one group each.
  3. **Drain** template mining for everything else (numbers, hex, quoted strings, paths → `<*>`). Parameters (similarity threshold, tree depth) are configurable; the builder tunes them on the samples and on a large real RPT.
- **Index per file**, built in one streaming pass and extended as the file grows: entry offsets + group id + timestamp; per group: template, count, first/last seen, per-time-bucket counts (sparkline), severity, a few samples and placeholder values. Kept in memory and rebuilt at agent start (*builder's call:* index eagerly in the background, newest files first). Counts are exact.
- **Timeline folding.** Consecutive entries of the same group fold into one row; milestones from handoff §8.4 become markers.
- **Search.** Regex or literal over the raw file, using ripgrep's library crates (or `regex` on the entry stream), combined with group, severity and time filters. Results are paged; a hard limit on results and time per query.
- **Tail.** Watch the current file and push new entries (already grouped) to subscribers.
- **Redaction safety net.** The `-password=` and `password = …` patterns from the handoff config are scrubbed from everything served, including the RPT header line.
- **Size.** Design for files up to about 1 GB. *Builder's call:* the memory budget per file, and what happens when it's exceeded (for example, drop per-entry offsets and keep only groups and a sparse offset table).

### 7.4 Protocol
- **Transport.** The agent connects to `wss://<site>/agent/ws` (normal Let's Encrypt TLS via Traefik; the agent verifies the certificate). Reconnects with jittered backoff.
- **Agent authentication.** The agent has an Ed25519 key pair (created by `agent install`; the private key is readable only by the agent's account). tss-page is configured with the agent's public key (a `TSS_*` setting via sops in tss-infra). On connect, tss-page sends a random challenge and the agent signs it, bound to the TLS channel/session (exact binding is the builder's call). There is one agent; a second connection replaces the first only after it authenticates. Before authentication: a strict size and time limit, and rate limiting per IP.
- **Versioning.** Agent updates are manual and may need someone else's admin rights, so a tss-page release must not lock the panel out. The handshake carries `major.minor`. Within a major version, changes are additive only (new optional fields, new message kinds; unknown fields and kinds are ignored, and a request the agent doesn't know gets an "unsupported, update the agent" reply). A major mismatch refuses the connection with a clear message on the page. Breaking changes are rare and are released together with an agent build. *(Decided while writing.)*
- **Messages.** Request/response with correlation IDs and timeouts; server-push streams for state changes, tail, and drift warnings. A size limit on every message; large log ranges are paged.
- **Requests carry the acting account** (ID and display name) so the agent's own audit log names the person. The agent trusts tss-page for *who*. It enforces *what* itself (allowlist, operations, paths). A compromised VPS can therefore only do what the panel can do.
- *Builder's call:* message encoding (JSON is fine for debuggability; binary only if measured necessary).
- *Builder's call, proposed:* `protocol` lives in the agent repo, and tss-page depends on it as a git dependency pinned to a tag (add the repo to cargo-deny `allow-git`).

### 7.5 tss-page side
- **Permissions (identity).** New `Permission` enum: `ViewServerLogs`, `ControlServers` (more can be added later for other areas). Role defaults in code: Admin and HeadAdmin get both; Member and Recruit get none. The super admin has all. Per-account grants are stored and shown in the admin people tab. Granting or revoking takes HeadAdmin or higher; granting `ControlServers` requires step-up (the existing `StepUp` flow). `ControlServers` implies `ViewServerLogs`. Grants and revokes are recorded. The effective permission check is a pure function in identity (role defaults ∪ grants) with tests.
- **Game-server context.** A new domain crate (*builder's call:* name, e.g. `gameservers`; add it to the `xtask` arch table and `AGENTS.md`) with the port (`GameServerAgent`: list instances, status, control, log queries, subscriptions) and domain types parsed from protocol messages. Adapters: the WebSocket **agent hub** (axum route, auth, correlation, keeps the latest state snapshot) and an **in-memory fake** for dev, tests, e2e and `mise run demo`.
- **Never block on the agent.** Pages render from the hub's last snapshot. When the agent is offline, they show "agent offline since …" and disable the controls.
- **Pages** (`ViewServerLogs` to see, `ControlServers` for buttons): Game servers overview (instances, state, history, drift warnings, A2S info) and the log reader (Problems / Timeline / search / raw download). Live updates via SSE.
- **Audit.** Every control action and every log view is recorded (who, what, when, result). *Builder's call:* where to show it (an admin tab is enough).
- **Rate limits.** Control actions per account and globally; the agent enforces its own as well.

### 7.6 Deployment
- **Agent.** GitHub Actions builds the Windows binary (on a Windows runner, or cross-compiled with `cargo xwin` and tested on a Windows runner) and attaches it to a GitHub release per tag. Installed manually by an admin: copy, `agent install`, `agent discover`, start. Updates are manual (stop, replace, start). Logs go to the Windows Event Log or a rolling file (*builder's call*).
- **tss-page.** Normal release flow. A new setting holds the agent's public key. tss-infra needs only that secret; Traefik already passes WebSockets through.

## 8. Testing
- `core` is fully tested on Linux with the handoff fixtures: `expected-inference.json` as test vectors for inference and grouping, the FireDaemon XMLs, the RPT excerpts and listings. proptest for the tokenizer, the timestamp parser, the allowlist and the protocol parsers.
- Pattern engine: golden tests on a synthetic large RPT (generated from the samples with injected script-error storms) checking exact counts and fold boundaries; a benchmark for throughput.
- `mock` backend drives the agent end-to-end on Linux; tss-page e2e runs against the in-memory fake.
- Windows backend: integration tests on the GitHub Windows runner with a throwaway dummy service; a manual smoke checklist on the real host for the first install.

## 9. Open points for the owner (not blocking the plan)
- Who runs `agent discover` and agent updates on the host (owner or an ASG admin). The versioning rule in §7.4 keeps the panel working across tss-page releases either way.

## 10. Left to the builder
Everything marked *builder's call* above, plus: UI details within tss-page's style system, Drain tuning, exact message schemas, retry and timeout values, how the agent signals its version and build, and the milestone/issue breakdown in both repos.
