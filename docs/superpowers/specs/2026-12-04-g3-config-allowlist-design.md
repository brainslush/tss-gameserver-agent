# G3 Config and allowlist: design (short)

Issue: #3. Parent: `2026-12-04-gameserver-panel-design.md` §7.2.

**Intent.** The agent knows which services it may touch, how they group into instances, where to connect, and how fast actions may come, from config a Windows admin edits by hand plus what `agent discover` (#8) finds. Everything is parsed once at startup and checked for consistency, so the rest of the agent only ever sees valid config.

**Goals.**
- Two TOML files in the config directory:
  - `agent.toml` (owner, hand-edited): `site_url` (must be `https`), `[allowlist]` with `match = "glob" | "regex"`, `include` (at least one pattern), `exclude` (optional), `[instances.<id>]` with `label`, `server`, `headless`, and `[rate_limits]` with `per_service_per_minute` (default 6) and `global_per_minute` (default 20). Unknown keys are an error.
  - `discovered.toml` (written only by `agent discover`): `generated_at`, `[services."<name>"]` with `role` (`server` | `headless_client`), `profiles_dir`, `rpt_glob`, `console_log` (optional pattern), `game_port`, `query_port` (servers), `connects_to_port` (HCs). Unknown keys are an error.
- `Allowlist::permits(&self, service_name: &str) -> bool`: matches against the service name, case-insensitive. Allowed = matches an `include` and no `exclude`. Default deny. Glob via `globset`; regex via `regex` with every pattern wrapped in `^(?:…)$`.
- Cross-checks at load, all problems reported together: every discovered service is permitted; every instance member is permitted; no service is in two instances; an instance's `server` is a discovered `server` (when discovered). `discovered.toml` may be missing (before the first discover); then only `agent.toml` checks apply.

**Non-goals.** Writing `discovered.toml` (#8). Reloading while running (restart the service). Anything Servy: the owner removes Servy from the host, so there is no built-in or configurable always-exclude.

**Anti-goals.** A typo in `agent.toml` silently widening or emptying the allowlist. A regex that matches part of a name (`TSS` matching `ASG-TSS-x`).

**Approaches.** Config format: TOML (chosen by the owner) over YAML (the usual Rust YAML crate is deprecated and its successor had soundness problems). Layout: two files (chosen) over one file that `discover` rewrites while keeping hand edits and comments (fragile).

**Also in this issue.** Remove Servy material from the repo: `fixtures/servy/`, `fixtures/reference/Stop-ArmaGracefully.ps1` (the Servy pre-stop hook), and the Servy and Sahara entries in `fixtures/expected-inference.json`. These are recorded as edits in `fixtures/README.md`. `fixtures/panel-config.example.yaml` is replaced by `fixtures/config/{agent,discovered}.toml`. The host snapshot `fixtures/scm/all-managed-services.txt` stays as it is (real output; the test proves that only the three TSS services pass).

**Left to the builder.** Type and error names, the windows-path newtype (absolute `X:\…`, compared case-insensitively), and how errors are worded.
