# tss-gameserver-agent

A Windows service on the TSS game host. It controls the allowlisted FireDaemon Arma services through the Windows service manager and serves their logs, with repeating patterns grouped, to the [TSS page](https://github.com/brainslush/tss-page). It dials out to the page over a WebSocket; it opens no port and runs without admin rights.

- Design: [`docs/superpowers/specs/2026-12-04-gameserver-panel-design.md`](docs/superpowers/specs/2026-12-04-gameserver-panel-design.md)
- Issue plan: [`docs/superpowers/plans/2026-12-04-gameserver-panel-issues.md`](docs/superpowers/plans/2026-12-04-gameserver-panel-issues.md)
- Host facts: [`docs/handoff.md`](docs/handoff.md), real host output in [`fixtures/`](fixtures/)
- Working on the repo: [`AGENTS.md`](AGENTS.md)

## Usage

The config directory holds `agent.toml`, `discovered.toml` and `agent.key`. On Windows it defaults to `%ProgramData%\tss-gameserver-agent`; elsewhere pass `--config-dir <DIR>`.

- `tss-gameserver-agent keygen [--force]` creates `agent.key`, readable only by the agent's service account (`NT SERVICE\tss-gameserver-agent`), SYSTEM and Administrators, and prints the public key (`ed25519:…`) for tss-page's setting. It never replaces an existing key without `--force`; after replacing, tss-page needs the new public key.
- `tss-gameserver-agent run` connects to `wss://<site>/agent/ws` in the foreground and keeps reconnecting. It refuses to start if others can read `agent.key`, and on Windows unless the installed service is stopped (or not installed), or when the service manager can't be queried.

- `tss-gameserver-agent discover [--dry-run]` finds the allowlisted game services and grants the agent's account access. Run it elevated, and read the `--dry-run` first.
- `tss-gameserver-agent install` (elevated) copies the program to `C:\Program Files\tss-gameserver-agent\`, secures the config dir, creates the key if missing and prints the public key, and creates the service. Run it again from a newer release to update.
- `tss-gameserver-agent uninstall [--purge] [--dry-run]` (elevated) removes the service and the program. `--purge` also revokes the grants and deletes the config dir.

## Install

Download `tss-gameserver-agent-<tag>-windows-x64.zip` from the [releases](https://github.com/brainslush/tss-gameserver-agent/releases), unzip it and follow [`docs/install.md`](docs/install.md). Then work through [`docs/smoke-checklist.md`](docs/smoke-checklist.md). It needs Windows x64 and an elevated prompt for install; no Rust toolchain.
