# G4 Agent connection and authentication — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The agent creates and protects its Ed25519 key, dials tss-page over WSS, authenticates, answers requests through a `Handler`, and keeps reconnecting sensibly (issue #4).

**Architecture:** `agent-host` gets a small cross-platform "private file" module (create with an owner-only ACL / mode, check it) whose Windows half is a few calls in `windows/ffi.rs`, plus pure helpers (service SID, SDDL check) tested on Linux. The `agent` crate becomes lib + bin: `key` (load/generate/sign), `backoff` (pure), `conn` (TLS + WebSocket connect), `auth` (handshake), `dispatch` (one task per request, push forwarding), `session` (the reconnect loop), and a clap CLI with `keygen` and `run`.

**Tech Stack:** tokio, tokio-tungstenite (`native-tls`), native-tls, futures-util, ed25519-dalek (`pkcs8`, `pem`), getrandom, base64, clap (derive), tracing + tracing-subscriber, sha1, windows-sys (Windows only); dev: tokio-native-tls, tempfile.

**Spec:** `docs/superpowers/specs/2026-12-04-g4-connection-auth-design.md`

## Global Constraints

- Endpoint: `wss://<site host>[:port]/agent/ws`, derived from `Config::site_url()` (scheme `wss`, path `/agent/ws`, port kept).
- Signed payload: `agent_protocol::signature_payload(nonce, site_host)` with `Config::site_host()`. Public key printed as `ed25519:<standard base64 of the 32 raw bytes>`.
- Key file: `<config dir>/agent.key`, PKCS#8 PEM. Windows DACL as SDDL: `D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;<service SID>)`, service name `tss-gameserver-agent`. Unix: mode `0600`; refuse if `mode & 0o077 != 0`.
- `keygen` never overwrites without `--force`; with `--force` it writes `agent.key.new` with the protection set at creation, then renames over `agent.key`.
- Timings (production defaults): backoff 1 s doubling to 60 s with full jitter; reset after 30 s connected past `Welcome`; refused retry 10 min; handshake timeout 10 s; ping every 30 s; drop when nothing was received for 60 s. All in one `Timings` struct so tests use milliseconds.
- WebSocket config: `max_message_size` and `max_frame_size` = `agent_protocol::MAX_FRAME_BYTES`.
- The agent never answers a request with a timeout; `Request::Unknown` → `Response::Unsupported`.
- Use the latest crate versions (`cargo add`); `windows-sys` goes under `[target.'cfg(windows)'.dependencies]`; `sha1` is a normal dependency (the SID helper is pure and tested on Linux). No `ring`, no `rcgen`, no `rustls` (they break `check:clippy-windows`).
- `unsafe` only in `crates/host/src/windows/ffi.rs`.

## Review Focus

1. **A key file others can read** (Unix `0644`; Windows an extra `(A;;FR;;;BU)` ACE). Expected: `run` refuses to start and names the file. Tests in Task 1 (SDDL) and Task 2 (Unix).
2. **The page never answers `Hello`.** Expected: handshake timeout, then normal backoff. Test in Task 4.
3. **A garbage text frame after `Welcome`.** Expected: logged and skipped; the connection stays up and the next request is answered. Test in Task 4.
4. **A certificate for the wrong host** (connect to `127.0.0.1` with a `localhost` certificate). Expected: TLS fails, no `Hello` is sent, retried with backoff. Test in Task 4.
5. **`keygen --force` over an existing key.** Expected: replaced in one rename, new key still owner-only; without `--force`, the old key is untouched and the command fails. Test in Task 2.

---

### Task 1: Private files and the service SID (`agent-host`)

**Files:** Create `crates/host/src/private_file.rs`, `crates/host/src/service_sid.rs`, `crates/host/src/sddl.rs`, `crates/host/src/windows/mod.rs`, `crates/host/src/windows/ffi.rs`; modify `crates/host/src/lib.rs`, `crates/host/Cargo.toml`, workspace `Cargo.toml`.

**Interfaces — Produces:**
- `pub const SERVICE_NAME: &str = "tss-gameserver-agent";` (in `lib.rs`)
- `service_sid::service_sid(name: &str) -> String`: `S-1-5-80-` + five decimal little-endian `u32`s from SHA-1 over the UTF-16LE bytes of `name.to_uppercase()`. Pure, compiled on all platforms.
- `sddl::readers_outside(dacl_sddl: &str, allowed: &[&str]) -> Vec<String>`: the SIDs/aliases in allow ACEs (types `A`, `OA`, `XA`, `ZA`) whose rights include read, that are not in `allowed`. Read rights: `0x…` with bit `0x1` (FILE_READ_DATA), `0x80000000` or `0x10000000`; or any of the codes `FA`, `FR`, `GA`, `GR`; an unknown two-letter code counts as read. A DACL without `D:` or with `NO_ACCESS_CONTROL` returns `["Everyone (no DACL)"]`. Pure.
- `private_file::create(path: &Path, contents: &[u8]) -> io::Result<()>`: fails with `AlreadyExists` if `path` exists; the file is owner-only from creation (Unix: `OpenOptions::mode(0o600)` + `create_new`; Windows: `ffi::create_new_with_sddl`).
- `private_file::replace(path: &Path, contents: &[u8]) -> io::Result<()>`: `create` at `path.with_extension("key.new")`-style sibling (`<name>.new`), then `std::fs::rename` over `path`.
- `private_file::check(path: &Path) -> Result<(), PrivateFileError>`; `pub enum PrivateFileError { Io(io::Error), Readable { path: PathBuf, by: Vec<String> } }` with `Display` naming the path and who can read it. Unix: `by = ["group/other (mode 0o644)"]`-style text when `mode & 0o077 != 0`. Windows: `ffi::dacl_sddl(path)` then `sddl::readers_outside(…, &["SY", "BA", "S-1-5-18", "S-1-5-32-544", &service_sid(SERVICE_NAME)])`.
- `windows::ffi` (cfg(windows), the only `#[allow(unsafe_code)]`): `create_new_with_sddl(path: &Path, sddl: &str) -> io::Result<File>` (`ConvertStringSecurityDescriptorToSecurityDescriptorW` → `CreateFileW(CREATE_NEW, GENERIC_WRITE, SECURITY_ATTRIBUTES)` → `File::from(OwnedHandle)`, `LocalFree` the descriptor) and `dacl_sddl(path: &Path) -> io::Result<String>` (`GetNamedSecurityInfoW(SE_FILE_OBJECT, DACL_SECURITY_INFORMATION)` → `ConvertSecurityDescriptorToStringSecurityDescriptorW`).

- [ ] **Step 1: Write the failing tests.**
  - `service_sid.rs`: `trusted_installer_vector`: `service_sid("TrustedInstaller") == "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"`; `case_is_ignored`: `service_sid("trustedinstaller")` equals the same.
  - `sddl.rs`: `our_dacl_is_clean`: `readers_outside("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;S-1-5-80-1-2-3-4-5)", &["SY","BA","S-1-5-80-1-2-3-4-5"])` is empty; `users_read_is_reported`: adding `(A;;FR;;;BU)` gives `["BU"]`; `hex_read_mask_is_reported`: `(A;;0x120089;;;WD)` gives `["WD"]`; `write_only_is_ignored`: `(A;;FW;;;BU)` gives `[]`; `deny_aces_are_ignored`: `(D;;FA;;;BU)` gives `[]`; `inherited_flags_are_parsed`: `(A;OICIID;FA;;;BU)` gives `["BU"]`; `null_dacl_is_reported`: `"D:NO_ACCESS_CONTROL"` and `"O:BA"` give one entry; proptest `never_panics(s in ".{0,200}")`.
  - `private_file.rs` (`#[cfg(unix)]`, tempfile): `create_is_owner_only` (mode `& 0o777 == 0o600`, `check` is `Ok`); `create_refuses_existing` (`ErrorKind::AlreadyExists`, contents untouched); `replace_swaps_contents_and_stays_private`; `group_readable_is_refused` (chmod `0o644` → `Readable { by, .. }`, `Display` contains the path).
  - `private_file.rs` (`#[cfg(windows)]`, runs on the Windows CI job): `create_then_check_is_ok`; `extra_reader_is_refused` (create with `D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;BU)` via `ffi::create_new_with_sddl`, then `check` → `Readable` containing `BU`).
- [ ] **Step 2:** `mise exec -- cargo nextest run -p agent-host` → FAIL (missing items).
- [ ] **Step 3:** Implement. Add `sha1` and (Windows-only) `windows-sys` with features `Win32_Foundation`, `Win32_Security`, `Win32_Security_Authorization`, `Win32_Storage_FileSystem`; `tempfile` as dev-dep. Extend `xtask` nothing (arch table unchanged).
- [ ] **Step 4:** `mise run check` passes (includes `check:clippy-windows` for the ffi code).
- [ ] **Step 5:** Commit `Add owner-only private files and the service SID`.

### Task 2: The agent key and `keygen`

**Files:** Create `crates/agent/src/lib.rs`, `crates/agent/src/key.rs`, `crates/agent/src/cli.rs`; modify `crates/agent/src/main.rs`, `crates/agent/Cargo.toml`, workspace `Cargo.toml`.

**Interfaces:**
- Consumes: `agent_host::private_file::{create, replace, check, PrivateFileError}`; `agent_protocol::{Nonce, Signature, signature_payload}`.
- Produces:
  - `pub struct AgentKey` (no `Debug` showing secret bytes): `generate() -> Result<AgentKey, KeyError>` (32-byte seed from `getrandom`), `load(path: &Path) -> Result<AgentKey, KeyError>` (runs `private_file::check` first, then `from_pkcs8_pem`), `save_new(&self, path: &Path, force: bool) -> Result<(), KeyError>`, `public_line(&self) -> String`, `sign_challenge(&self, nonce: &Nonce, site_host: &str) -> Signature`, `verifying_key(&self) -> ed25519_dalek::VerifyingKey`.
  - `pub enum KeyError { Exists(PathBuf), NotPrivate(PrivateFileError), Io(io::Error), Format(String), Random(String) }` with `Display` (`Exists` says to use `--force`).
  - `pub const KEY_FILE: &str = "agent.key";`
  - CLI (`cli.rs`, clap derive): `tss-gameserver-agent [--config-dir <DIR>] <keygen [--force] | run>`. Default config dir on Windows: `%ProgramData%\tss-gameserver-agent`; elsewhere `--config-dir` is required (clear error). `keygen` prints only the public line on stdout. `run` is added in Task 4.
  - `main.rs`: parse, init `tracing_subscriber::fmt` to stderr, dispatch, exit code 1 with the error's `Display` on failure.

- [ ] **Step 1: Write the failing tests** in `key.rs` (tempfile, `#[cfg(unix)]` where they touch modes):
  - `public_line_format`: starts with `ed25519:`, base64 decodes to 32 bytes equal to `verifying_key().to_bytes()`.
  - `signature_verifies_for_the_same_host_only`: `sign_challenge(&nonce, "tactical-stealth-squad.de")` verifies with `verifying_key()` over `signature_payload(&nonce, "Tactical-Stealth-Squad.de")` and fails over `signature_payload(&nonce, "evil.example")`.
  - `save_then_load_round_trips` (same `public_line`).
  - `save_refuses_existing_without_force`: `Err(Exists(_))`, file bytes unchanged.
  - `force_replaces_and_stays_private`: new `public_line` after load; mode `0o600`.
  - `load_refuses_group_readable_key`: chmod `0o644` → `Err(NotPrivate(_))` (Review Focus 1).
  - `debug_does_not_leak_secret`: `format!("{key:?}")` doesn't contain the PEM body.
  - In `crates/agent/tests/cli.rs`: `keygen_prints_public_line_once` runs the built binary (`env!("CARGO_BIN_EXE_tss-gameserver-agent")`) with `--config-dir <tmp> keygen`: exit 0, stdout one line `ed25519:…`; a second run exits non-zero and stderr mentions `--force` (Review Focus 5).
- [ ] **Step 2:** `mise exec -- cargo nextest run -p agent` → FAIL.
- [ ] **Step 3:** Implement. ed25519-dalek features `pkcs8`, `pem`, `zeroize`.
- [ ] **Step 4:** `mise run check` passes.
- [ ] **Step 5:** Commit `Add the agent key and keygen`.

### Task 3: Backoff and timings

**Files:** Create `crates/agent/src/backoff.rs`.

**Interfaces — Produces:**
- `pub struct Timings { pub backoff_base: Duration, pub backoff_max: Duration, pub stable_after: Duration, pub refused_retry: Duration, pub handshake_timeout: Duration, pub ping_every: Duration, pub silence_limit: Duration }` with `impl Default` = 1 s, 60 s, 30 s, 600 s, 10 s, 30 s, 60 s.
- `pub struct Backoff` : `new(base, max) -> Backoff`, `next_delay(&mut self, unit: f64) -> Duration` (full jitter: `unit ∈ [0,1)` × `min(max, base·2^attempt)`, then `attempt += 1`, saturating), `reset(&mut self)`.
- `pub fn jitter_unit() -> f64` (from `getrandom` u32 / 2^32).

- [ ] **Step 1: Write the failing tests:** `ceiling_doubles_then_caps`: with `unit` just below 1 the delays are ≈1, 2, 4, 8, 16, 32, 60, 60 s; `reset_starts_over`; `zero_unit_is_zero`; proptest `never_above_max(units in vec(0.0f64..1.0, 0..100))`: every delay ≤ 60 s and no panic after 100 attempts.
- [ ] **Step 2:** Run → FAIL. **Step 3:** Implement. **Step 4:** `mise run check`.
- [ ] **Step 5:** Commit `Add reconnect backoff`.

### Task 4: Connection, handshake, dispatch and `run`

**Files:** Create `crates/agent/src/{conn,auth,dispatch,session}.rs`, `crates/agent/tests/conn.rs`, `crates/agent/tests/support/mod.rs`, `fixtures/tls/{ca.crt,localhost.crt,localhost.key,README.md}`; modify `cli.rs`, `main.rs`, `fixtures/README.md`, `README.md` (usage: `keygen`, `run`).

**Interfaces:**
- Consumes: `AgentKey`, `Timings`, `Backoff`, `jitter_unit` (Tasks 2–3); `agent_core::config::Config` (`site_url`, `site_host`, `load`); `agent_protocol::{Frame, Request, Response, Push, RefuseReason, ProtocolVersion, encode, decode, MAX_FRAME_BYTES, Actor}`.
- Produces:
  - `conn::endpoint(site_url: &Url) -> Url` (`https://Host:8443/x` → `wss://host:8443/agent/ws`).
  - `conn::connect(url: &Url, tls: &native_tls::TlsConnector) -> Result<WsStream, ConnError>` using `connect_async_tls_with_config` with the frame limits.
  - `auth::handshake(ws: &mut WsStream, key: &AgentKey, site_host: &str, build: &str) -> Result<(), HandshakeError>`; `pub enum HandshakeError { Refused(RefuseReason), Incompatible { ours: ProtocolVersion, theirs: ProtocolVersion }, Unexpected(String), Closed, Ws(String) }`. On `Challenge` with an incompatible version it sends nothing and returns `Incompatible`.
  - `pub trait Handler: Send + Sync + 'static { fn handle(&self, actor: Actor, request: Request) -> impl Future<Output = Response> + Send; }`; `pub struct Unsupported;` implements it (always `Response::Unsupported`). `dispatch` answers `Request::Unknown` itself without calling the handler.
  - `dispatch::serve<H: Handler>(ws: WsStream, handler: Arc<H>, pushes: broadcast::Receiver<Push>, timings: &Timings) -> ServeEnd`: one writer task fed by an mpsc of `Frame`s; each `Request` spawned; pushes forwarded; ping every `ping_every`; returns when the socket closes, errors, or nothing arrived for `silence_limit`. Undecodable text frames: `tracing::warn!` and continue. `pub enum ServeEnd { Closed, Silent, Error(String) }`.
  - `session::run<H: Handler>(settings: SessionSettings, key: AgentKey, handler: Arc<H>, pushes: broadcast::Sender<Push>) -> std::convert::Infallible` (`async fn`, loops forever); `pub struct SessionSettings { pub url: Url, pub site_host: String, pub tls: native_tls::TlsConnector, pub timings: Timings, pub build: String }`. Loop: connect → handshake (wrapped in `handshake_timeout`) → serve. Waits: `Refused(VersionMismatch | BadSignature)` and `Incompatible` → `refused_retry` (and `error!` naming both versions or "the public key in tss-page doesn't match this agent"); anything else → `Backoff::next_delay(jitter_unit())`; if the last session lasted ≥ `stable_after` after `Welcome`, reset backoff first.
  - CLI `run`: `Config::load(dir)`, `AgentKey::load(dir/agent.key)`, default `TlsConnector`, `Timings::default()`, build `env!("CARGO_PKG_VERSION")`, handler `Unsupported`, an unused `broadcast::channel(64)`.
  - Test support: `TestServer::start(behaviour) -> (TestServer, Url)` on `127.0.0.1:0` with a `tokio-native-tls` acceptor from `fixtures/tls/localhost.{crt,key}` (`Identity::from_pkcs8`); the agent side trusts `fixtures/tls/ca.crt` via `TlsConnector::builder().add_root_certificate`. The server verifies signatures with an expected `VerifyingKey`, records every frame it got and every connection time, and is scripted per test (challenge version, reply to signature, drop after N ms, send raw text, never answer, ignore pings by not reading).
- Fixture generation (one time, in `fixtures/tls/README.md`): `openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.crt -days 36500 -subj "/CN=tss-agent test CA"`; leaf `localhost.key` (RSA 2048, PKCS#8) and `localhost.crt` signed by the CA, 36500 days, `subjectAltName=DNS:localhost`, `basicConstraints=CA:FALSE`, `extendedKeyUsage=serverAuth`. Delete `ca.key` after signing. README states these are test-only and trusted nowhere else.

- [ ] **Step 1:** Generate `fixtures/tls/` and its README; add a line to `fixtures/README.md` ("`tls/` is ours: a test-only CA and localhost certificate").
- [ ] **Step 2: Write the failing tests:**
  - `conn.rs` unit: `endpoint_keeps_port_and_lowercases_host`.
  - `auth.rs` unit, over a `tokio::io::duplex` WebSocket pair (`WebSocketStream::from_raw_socket`): `sends_hello_with_current_version`; `incompatible_challenge_sends_no_signature` (server `Challenge{2.0}` → `Incompatible`, server received only `Hello`); `refused_is_reported` (`Refused{BadSignature}` → `Refused(BadSignature)`).
  - `tests/conn.rs` (all timings in ms: base 20, max 200, stable 300, refused 1000, handshake 300, ping 50, silence 200), each with a 5 s test timeout:
    - `authenticates_and_answers_requests`: after `Welcome` the server sends `Request{id:7, Snapshot}` and `Request{id:8, Unknown-kind JSON}`; gets `Response{7, Unsupported}` and `Response{8, Unsupported}`.
    - `wrong_key_is_refused_and_retried_slowly`: server expects a different key → `Refused{BadSignature}`; second connection no earlier than 1000 ms after the first.
    - `major_mismatch_is_retried_slowly`: `Challenge{2.0}`; the server never gets a `ChallengeResponse`; second connection no earlier than 1000 ms later. Same for the server sending `Refused{VersionMismatch{2.0}}`.
    - `reconnects_after_server_drop`: server drops 50 ms after `Welcome`; a second authenticated connection follows within 500 ms.
    - `slow_handler_does_not_block_and_is_never_timed_out`: a test handler that never finishes for `Snapshot` and answers `ListLogs` immediately; `ListLogs` is answered; after 500 ms there is still no response for the `Snapshot` id and the connection is still up.
    - `pushes_reach_the_server`: `pushes.send(Push::Drift{…})` after `Welcome` arrives as a `Push` frame.
    - `silent_server_is_dropped`: the server stops reading after `Welcome`; the agent reconnects within `silence_limit + backoff_max` (600 ms).
    - `no_hello_answer_times_out` (Review Focus 2): server reads `Hello` and stays silent; a second connection after ≥ 300 ms.
    - `garbage_frame_is_skipped` (Review Focus 3): after `Welcome` the server sends `"not json"`, then a `Snapshot` request, which is answered on the same connection.
    - `wrong_host_certificate_fails_before_hello` (Review Focus 4): agent URL `wss://127.0.0.1:<port>/agent/ws`; the server records TLS failures, never a `Hello`; at least two attempts within 1 s.
- [ ] **Step 3:** `mise exec -- cargo nextest run -p agent` → FAIL.
- [ ] **Step 4:** Implement `conn`, `auth`, `dispatch`, `session`, then wire `run` into the CLI. Add `tokio` (`rt-multi-thread`, `macros`, `net`, `time`, `sync`), `tokio-tungstenite` (`connect`, `native-tls`, default features off as needed), `native-tls`, `futures-util`, `url`, `tracing`, `tracing-subscriber`; dev `tokio-native-tls`.
- [ ] **Step 5:** `mise run check` passes; also run `cargo deny check` output for new licences (OpenSSL's `Apache-2.0` is already allowed).
- [ ] **Step 6:** Commit `Add the connection, handshake, dispatch and run`.
