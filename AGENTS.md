# tss-gameserver-agent: guide for humans and coding agents

A Windows service that controls the TSS Arma servers and serves their logs to tss-page. Design: `docs/superpowers/specs/2026-12-04-gameserver-panel-design.md`. Facts about the Windows host: `docs/handoff.md` ("handoff §n"); real host output in `fixtures/`.

## Crate layout
| Crate (dir) | Owns |
|---|---|
| `agent-protocol` (`crates/protocol`) | wire types shared with tss-page; no I/O |
| `agent-core` (`crates/core`) | config and allowlist, command-line tokenizer, log-path inference, control rules and state model, log parsing, pattern engine, search; pure and platform-independent |
| `agent-host` (`crates/host`) | the host backend port (`HostBackend`) with the real Windows implementation and `mock::MockHost`, which compiles `fixtures/` in and runs on a clock (`ManualClock` in tests) |
| `agent` (`crates/agent`) | the `tss-gameserver-agent` binary: Windows service, WebSocket client, subcommands |
| `agent-test-service` (`crates/test-service`) | `tss-test-service`, a Windows service that only answers start and stop; the dummy for `agent-host`'s admin-only SCM test |
| `xtask` | repository tooling: `arch-check` |

Packages are named `agent-*` because a package named `core` would shadow Rust's `core` crate.

## Dependency rules (enforced by `mise run check:arch`)
| crate | may depend on |
|---|---|
| agent-protocol | — |
| agent-core | agent-protocol |
| agent-host | agent-core, agent-protocol |
| agent | agent-protocol, agent-core, agent-host |
| agent-test-service | — |
| xtask | — |

Normal and build dependencies are checked; dev-dependencies are exempt. Adding a workspace crate requires adding it to the table in `xtask/src/arch.rs` and here.

## Unsafe code
`unsafe_code` is `forbid` everywhere except `agent-host`, where it is `deny`. Only `crates/host/src/windows/ffi.rs` may lift it (`#[allow(unsafe_code)]`). Keep that file small: safe wrappers around the Windows calls the `windows-service` crate doesn't cover. `check:arch` fails on `allow`/`expect(unsafe_code)` anywhere else.

## Rules from the host (see the design, Global Constraints of the issue plan)
- Never parse localized Windows text (the host is German): use exit codes, numeric states, structured output.
- The allowlist is checked on every operation; never take a service name or a file path from the client unchecked.
- No secret leaves the host: HC passwords, `server.cfg`, FireDaemon exports (private temp dir, deleted at once).
- Never kill `arma3server_x64.exe`; stop only through the service manager.

## Parse, don't validate
Parse every input once at the boundary into a domain type with private fields and a parser returning `Result`: protocol messages, config, FireDaemon XML, command lines, RPT lines. Every parser gets `proptest` tests. Use enums for states.

## The gate and workflow
- **Definition of done: `mise run check` exits 0.** It runs `check:fmt`, `check:clippy` and `check:clippy-windows` (`-D warnings`, the second one for the `x86_64-pc-windows-msvc` target so `cfg(windows)` code is linted on Linux), `check:test` (nextest), `check:deny`, `check:typos`, `check:machete` and `check:arch`.
- Run cargo only through `mise run ...` or `mise exec -- ...`; the toolchain is pinned in `mise.toml` and `rust-toolchain.toml`.
- CI also builds and tests on `windows-latest`; Windows-only tests are `#[cfg(windows)]`.
- Git hooks run through `hk` (fmt and clippy before commit). Do not bypass them.
- On the host, `agent discover` runs from an elevated prompt; run `agent discover --dry-run` first and read what it would change.
- Commits: short imperative subject, then a blank line and the trailer `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>` when an agent wrote the change. Never push unless asked.
- Lints (workspace-wide, also for `xtask`): `clippy::pedantic` warn, `unwrap_used` and `expect_used` denied outside tests.
- We follow the [Microsoft Pragmatic Rust Guidelines](https://microsoft.github.io/rust-guidelines), applied as in tss-page's `AGENTS.md`.
