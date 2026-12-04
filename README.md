# tss-gameserver-agent

A Windows service on the TSS game host. It controls the allowlisted FireDaemon Arma services through the Windows service manager and serves their logs, with repeating patterns grouped, to the [TSS page](https://github.com/brainslush/tss-page). It dials out to the page over a WebSocket; it opens no port and runs without admin rights.

- Design: [`docs/superpowers/specs/2026-12-04-gameserver-panel-design.md`](docs/superpowers/specs/2026-12-04-gameserver-panel-design.md)
- Issue plan: [`docs/superpowers/plans/2026-12-04-gameserver-panel-issues.md`](docs/superpowers/plans/2026-12-04-gameserver-panel-issues.md)
- Host facts: [`docs/handoff.md`](docs/handoff.md), real host output in [`fixtures/`](fixtures/)
- Working on the repo: [`AGENTS.md`](AGENTS.md)

## Usage

The config directory holds `agent.toml`, `discovered.toml` and `agent.key`. On Windows it defaults to `%ProgramData%\tss-gameserver-agent`; elsewhere pass `--config-dir <DIR>`.

- `tss-gameserver-agent keygen [--force]` creates `agent.key`, readable only by the agent's service account (`NT SERVICE\tss-gameserver-agent`), SYSTEM and Administrators, and prints the public key (`ed25519:…`) for tss-page's setting. It never replaces an existing key without `--force`; after replacing, tss-page needs the new public key.
- `tss-gameserver-agent run` connects to `wss://<site>/agent/ws` in the foreground and keeps reconnecting. It refuses to start if others can read `agent.key`.

Install and update instructions follow with the first release (#13).
