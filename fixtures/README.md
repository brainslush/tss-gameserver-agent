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

## Edits to the handoff material

- 2026-12-04, owner decision: Servy is removed from the host. Deleted `servy/`, `reference/Stop-ArmaGracefully.ps1` (the Servy pre-stop hook), `panel-config.example.yaml` (replaced by `config/`), and the Servy and Sahara entries of `expected-inference.json`. The host snapshot in `scm/` and the RPT excerpts stay unedited, so they still mention Servy where they did.
- Sahara (`Clone-1-of-TSS Combat Server`) is deprecated and not in the allowlist. Its FireDaemon export stays as an extra parsing vector (its display name contains U+206B).
