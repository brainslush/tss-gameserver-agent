# Fixtures

Real output from the production Windows host (2026-12-03/04), copied unchanged from the handoff package (`samples/`, `reference/`, `config/panel-config.example.yaml`). The handoff itself is `docs/handoff.md`; its `samples/…` paths are `fixtures/…` here.

- Secrets are replaced by `***REDACTED***`.
- Personal data is anonymized: `Player<n>`, SteamID `76561190000000001`, IP `203.0.113.10`. `76561197960265728` in `servy/stderr.log` is Steam's generic base ID.
- Files keep their exact bytes (CRLF, BOMs): `.gitattributes` marks `fixtures/**` as `-text`.
- `servy/` is out of scope (the owner stays with FireDaemon) and kept only for reference.
- `expected-inference.json` holds the test vectors for the inference (#5). Sahara (`Clone-1-of-TSS Combat Server`) is deprecated and not in the allowlist.
