# Fixtures

Real output from the production Windows host (2026-12-03/04), copied from the handoff package (`samples/`, `reference/`). The handoff itself is `docs/handoff.md`; its `samples/…` paths are `fixtures/…` here.

- Secrets are replaced by `***REDACTED***`.
- Personal data is anonymized: `Player<n>`, SteamID `76561190000000001`, IP `203.0.113.10`.
- Files keep their exact bytes (CRLF, BOMs): `.gitattributes` marks `fixtures/**` as `-text`.
- `expected-inference.json` holds the test vectors for the inference (#5).
- `config/` is ours, not host output: example `agent.toml` and `discovered.toml` (#3).
- `agent-host`'s mock compiles `scm/`, `config/` and `arma/` in (`include_str!`); renaming them breaks the build.
- `a2s/arma-info-waiting.bin`: an A2S info reply captured from the TSS Combat Server on 2026-12-05 (127.0.0.1:2331, Arma 2.22.154045, no challenge asked, mission "Waiting"); `agent-host`'s A2S tests include it.
- `tls/` is ours: a test-only CA and `localhost` certificate for the connection tests (see `tls/README.md`).
- `arma/script-errors.rpt.excerpt` and `arma/console-errors.rpt.excerpt` come from the owner's own game client, not the host (2026-12-05): script errors from a test mission (`File …, line n` blocks, code with bare-LF line breaks) and from code typed into the debug console (no `File` line). The Windows user name became `user`, the player name `Player1`; the log parser's golden tests (#10) read them.

## Running the agent on the fixtures (`--mock`)

`agent run --mock` serves a fake host built from these fixtures (the mock's services, RPTs and A2S answers, running on the real clock), so tss-page can be developed against it on any machine:

1. Copy `config/` to a directory of your own, e.g. `~/tss-agent-dev/`.
2. In its `agent.toml`, set `site_url = "http://localhost:<port>"`, the address of your local tss-page. With `--mock` the site must be on this machine (`localhost`, `127.0.0.1` or `[::1]`); `http` is allowed and is dialled as `ws://`.
3. `tss-gameserver-agent --config-dir ~/tss-agent-dev keygen` and register the printed public key with your tss-page.
4. `tss-gameserver-agent --config-dir ~/tss-agent-dev run --mock`.

Control requests act on the mock only, and are written to `audit.jsonl` in that directory. Without `--mock`, `agent run` needs Windows.

## Edits to the handoff material

- 2026-12-04, owner decision: Servy is removed from the host. Deleted `servy/`, `reference/Stop-ArmaGracefully.ps1` (the Servy pre-stop hook), `panel-config.example.yaml` (replaced by `config/`), and the Servy and Sahara entries of `expected-inference.json`. The host snapshot in `scm/` and the RPT excerpts stay unedited, so they still mention Servy where they did.
- Sahara (`Clone-1-of-TSS Combat Server`) is deprecated and not in the allowlist. Its FireDaemon export stays as an extra parsing vector (its display name contains U+206B).
