# G1 Workspace scaffold, tooling, CI and fixtures — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** An empty but fully gated Cargo workspace for the agent (issue #1): four crates with enforced dependency directions, the tss-page gate, `unsafe` confined to one module, CI on Linux and Windows, and the handoff samples as fixtures.

**Architecture:** The same layout as tss-page: `crates/*` plus `xtask` for repository checks. `xtask arch-check` reads `cargo metadata` for the dependency rules and scans the sources for the `unsafe` rule.

**Tech Stack:** Rust 1.100.0 (mise, `rust-toolchain.toml`), mr-boxington build cache, nextest, cargo-deny, typos, cargo-machete, hk, GitHub Actions.

**Spec:** `docs/superpowers/specs/2026-12-04-gameserver-panel-design.md` (copied from tss-page); issue plan `docs/superpowers/plans/2026-12-04-gameserver-panel-issues.md`.

## Global Constraints

- Toolchain `1.100.0`, edition 2024, `resolver = "3"`, the same tool versions as tss-page's `mise.toml`.
- Workspace lints: `clippy::pedantic` warn (priority -1), `unwrap_used` and `expect_used` deny; `clippy.toml` allows both in tests.
- `unsafe_code`: `forbid` in every crate except `agent-host`, where it is `deny`. The only file allowed to lift it is `crates/host/src/windows/ffi.rs`.
- Package names (`core` would shadow Rust's `core` crate): `agent-protocol` (dir `crates/protocol`), `agent-core` (`crates/core`), `agent-host` (`crates/host`), `agent` (`crates/agent`, binary `tss-gameserver-agent`), `xtask`.
- Dependency rules: `agent-protocol` → none; `agent-core` → `agent-protocol`; `agent-host` → `agent-core`, `agent-protocol`; `agent` → all three; `xtask` → none.
- Fixtures: the handoff `samples/` and `reference/` copied verbatim into `fixtures/`, without the `*:Zone.Identifier` files.

## Review Focus

1. **`#[allow(unsafe_code)]` hidden in a nested module or a `#![…]` inner attribute in another file.** Expected: arch-check fails and names the file. Test in Task 2.
2. **A dev-dependency that breaks the direction** (`agent-protocol` dev-depending on `agent-core`). Expected: allowed, as in tss-page (dev-deps are exempt from the workspace-link rule). Test in Task 2.
3. **Windows-only code that doesn't compile on Linux, or the reverse.** Expected: CI builds on both. Task 3.
4. **Fixture files with CRLF being normalized by git.** Expected: fixtures keep their bytes (`.gitattributes` marks `fixtures/** -text`). Task 3.
5. **A Windows host-only lint run** (`clippy --target x86_64-pc-windows-msvc`) catching `#[cfg(windows)]` code. Expected: part of `mise run check`. Task 1.

---

### Task 1: Workspace, tooling and the gate

**Files:**
- Create: `Cargo.toml`, `rust-toolchain.toml`, `mise.toml`, `clippy.toml`, `deny.toml`, `typos.toml`, `hk.pkl`, `bacon.toml`, `.config/nextest.toml`, `.gitignore`, `.gitattributes`
- Create: `crates/{protocol,core,host,agent}/Cargo.toml` and `src/lib.rs` (`src/main.rs` for `agent`), each with a one-sentence crate doc
- Create: `README.md`, `AGENTS.md`, `CLAUDE.md` (`@AGENTS.md`)

**Interfaces:**
- Produces: `mise run check` running `check:fmt`, `check:clippy`, `check:clippy-windows` (`cargo clippy --workspace --all-targets --locked --target x86_64-pc-windows-msvc -- -D warnings`), `check:test`, `check:deny`, `check:typos`, `check:machete`, `check:arch`.

- [ ] **Step 1:** Write the files. `agent-host`'s `Cargo.toml` repeats the workspace lints with `unsafe_code = "deny"` instead of `[lints] workspace = true`. `main.rs` prints nothing and exits 0 (`fn main() {}`), with a doc comment naming the future subcommands.
- [ ] **Step 2:** Run `mise install && cargo generate-lockfile && mise run check` (without `check:arch`, which comes in Task 2: leave its task out until then). Expected: all pass.
- [ ] **Step 3:** Commit `Add the workspace scaffold and the check gate`.

### Task 2: `xtask arch-check`

**Files:**
- Create: `xtask/Cargo.toml`, `xtask/src/main.rs`, `xtask/src/arch.rs`, `xtask/src/unsafe_scan.rs`
- Modify: `mise.toml` (task `check:arch` = `cargo run -q --locked -p xtask -- arch-check`), `AGENTS.md`

**Interfaces:**
- Produces: `arch::check(deps: &[Dep]) -> Vec<Violation>` (the same shape as tss-page's `xtask/src/arch.rs`, with this repo's `ALLOWED` table and no framework ban); `unsafe_scan::check(files: &[(PathBuf, String)]) -> Vec<UnsafeViolation>`.

- [ ] **Step 1: Write the failing tests** in `arch.rs`: `agent_core_on_agent_host_is_a_violation`, `agent_on_all_three_is_fine`, `dev_dependency_against_direction_is_allowed`, `unknown_workspace_crate_is_a_violation`. In `unsafe_scan.rs`: `allow_unsafe_outside_ffi_is_reported` (an outer `#[allow(unsafe_code)]` in `crates/core/src/x.rs`), `inner_attribute_is_reported` (`#![allow(unsafe_code)]`), `expect_is_reported` (`#[expect(unsafe_code)]`), `ffi_file_is_fine` (`crates/host/src/windows/ffi.rs`), `comment_mentioning_it_is_fine` (a `// allow(unsafe_code)` comment line).
- [ ] **Step 2:** Run `mise exec -- cargo nextest run -p xtask`. Expected: FAIL (functions missing).
- [ ] **Step 3:** Implement both. Matching for the scan: the regex `#!?\[\s*(allow|expect)\s*\(\s*([^)]*\b)?unsafe_code\b` on lines that don't start with `//` after trimming. Files: every `*.rs` under `crates/`. `main.rs` prints each violation and exits 1.
- [ ] **Step 4:** Run the tests and `mise run check`. Expected: PASS.
- [ ] **Step 5:** Manual negative check: add `#[allow(unsafe_code)] fn f() {}` to `crates/core/src/lib.rs`, run `mise run check:arch`, and expect a failure naming `crates/core/src/lib.rs`. Revert.
- [ ] **Step 6:** Commit `Add the architecture and unsafe checks`.

### Task 3: Fixtures, docs and CI

**Files:**
- Create: `fixtures/**` (copied), `fixtures/README.md` (where they come from, redaction markers from handoff §13)
- Create: `docs/superpowers/specs/2026-12-04-gameserver-panel-design.md`, `docs/superpowers/specs/2026-12-04-gameserver-panel-log-views-mockup.html`, `docs/superpowers/plans/2026-12-04-gameserver-panel-issues.md` (copies from tss-page), `docs/handoff.md` (the handoff README)
- Create: `.github/workflows/ci.yml`
- Modify: `typos.toml` (exclude `fixtures/`, `docs/handoff.md`)

- [ ] **Step 1:** Copy the files. Check the byte equality with `diff -r` against the handoff (ignoring Zone.Identifier).
- [ ] **Step 2:** `ci.yml` with two jobs. `check` (ubuntu-24.04): checkout, mise-action, mr-boxington-action (same pinned SHAs as tss-page), `mise run check`. `windows` (windows-latest): checkout, `rustup show` (installs from `rust-toolchain.toml`), taiki-e/install-action `cargo-nextest` (pinned SHA), `cargo build --workspace --locked`, `cargo nextest run --workspace --locked --no-tests=pass`.
- [ ] **Step 3:** Validate the workflow with `mise exec actionlint -- actionlint` (if available), and run `mise run check`. Expected: pass.
- [ ] **Step 4:** Commit `Add the handoff fixtures, design docs and CI`.
