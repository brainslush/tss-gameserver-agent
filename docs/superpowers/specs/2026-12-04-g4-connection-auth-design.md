# G4 Agent connection and authentication: design (short)

Issue: #4. Parent: `2026-12-04-gameserver-panel-design.md` §7.4.

**Intent.** The agent dials out to tss-page, proves with its Ed25519 key that it is the one agent tss-page trusts, and then answers requests over that connection, surviving drops, restarts and version skew without anyone touching the Windows host.

**Goals.**
- `agent keygen [--force]`: writes `agent.key` in the config directory and prints the public key as `ed25519:<base64>` (standard base64 of the 32 raw bytes). Refuses to overwrite an existing key without `--force`.
- Key protection (owner chose option A): on Windows the file is created with its DACL already set (protected, no inheritance): SYSTEM and Administrators full control, `NT SERVICE\tss-gameserver-agent` read. The service SID is computed from the service name (`S-1-5-80-…`, SHA-1 of the upper-cased name), so `keygen` works before `install`. On start the agent refuses to run if the key's DACL grants read to anyone else. On Linux (dev/mock): mode `0600`, and the agent refuses group/other-readable keys.
- `agent run`: connects to `wss://<site_host>/agent/ws` from `Config`. Handshake: `Hello{CURRENT, agent_build}` → `Challenge{version, nonce}` → agent checks `compatible` → `ChallengeResponse{sign(signature_payload(nonce, site_host))}` → `Welcome` or `Refused`.
- Reconnect: full-jitter exponential backoff, 1 s doubling to 60 s; a connection held 30 s after `Welcome` resets it. `Refused{VersionMismatch}` or `Refused{BadSignature}` (and a local major mismatch seen in `Challenge`): log a clear message, retry every 10 min. `Refused{Replaced}`: normal backoff.
- Liveness: WebSocket ping every 30 s; no pong (or any frame) within 60 s → drop and reconnect.
- Dispatch: one task per `Request`; a `Handler` trait answers it; the response carries the request id. The default handler answers `Unsupported`. `Request::Unknown` always gets `Unsupported`. The agent never times requests out itself. Pushes go out through the same writer.
- Frames over `MAX_FRAME_BYTES` are refused by the WebSocket config; undecodable frames are logged and skipped.

**Non-goals.** `--mock` wiring and real handlers (#6, #9). Service runtime, `install` (#13). Rotating keys automatically. Channel binding beyond the site host in the payload plus normal certificate verification.

**Anti-goals.** The private key readable by any other local account, even briefly. Hammering tss-page every second while it refuses the agent. The agent hanging forever on a half-dead TCP connection.

**Approaches.** Key protection: (A, chosen) `keygen` sets the DACL at creation and the agent checks it at start; (B) plain file tightened by `install` later: readable by local users in between on a shared host; (C) DPAPI: `keygen` runs as an admin, not as the virtual account, and machine-scope DPAPI lets any local process decrypt. Libraries: `tokio`, `tokio-tungstenite` with `native-tls` (SChannel on Windows: patched by Windows Update and verifying against the Windows certificate store, so it stays current between manual agent updates; OpenSSL on Linux for dev and tests), `ed25519-dalek`, `windows-sys` in `crates/host/src/windows/ffi.rs` for the DACL. TLS stack (owner chose A after the first pick failed): (A, chosen) `native-tls`; (B) `rustls` + `ring`, rejected because `ring`'s C code can't build for the Windows lint target on Linux without downloading Microsoft's build kit (`cargo-xwin`); (C) a pure-Rust `rustls` crypto backend, too young for the part that protects the connection. The test server uses a throwaway CA and `localhost` certificate committed in `fixtures/tls/` (generating one with `rcgen` would pull `ring` back in).

**Left to the builder.** Key file encoding, module layout, log wording, how the test server trusts its throwaway certificate.
