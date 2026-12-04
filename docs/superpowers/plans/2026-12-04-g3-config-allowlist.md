# G3 Config and allowlist — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `agent-core` parses `agent.toml` and `discovered.toml` into one checked `Config`, with an `Allowlist` that decides which services exist for the agent (issue #3).

**Architecture:** Raw serde structs (`deny_unknown_fields`) per file, converted into domain types with private fields. The allowlist compiles its patterns once. `Config::parse` runs every cross-check and returns all problems together.

**Tech Stack:** toml, globset, regex, url, serde; proptest (dev).

**Spec:** `docs/superpowers/specs/2026-12-04-g3-config-allowlist-design.md`

## Global Constraints

- Match on the Windows service name, case-insensitive; allowed = some `include` matches and no `exclude` matches; default deny. No Servy special case anywhere.
- Regex patterns are wrapped as `^(?:{pattern})$` before compiling.
- `include` must have at least one pattern.
- `site_url` scheme must be `https`.
- Rate limit defaults: `per_service_per_minute = 6`, `global_per_minute = 20`; both ≥ 1.
- Unknown keys in either file are an error.
- `agent-core` may depend on `agent-protocol` (use its `ServiceId`, `InstanceId`).

## Review Focus

1. **A regex without anchors** (`TSS`) against `ASG-TSS-x` and `TSS-HC1`. Expected: neither is permitted. Test in Task 1.
2. **A different case** (`tss-hc1`) against `include = ["TSS*"]`. Expected: permitted. Test in Task 1.
3. **A typo'd key** (`inculde`). Expected: load fails and the message names `inculde`. Test in Task 2.
4. **A first start before discovery.** No `discovered.toml`. Expected: loads; only the `agent.toml` checks apply. Test in Task 2.
5. **Several mistakes at once.** Expected: every problem is listed, not just the first. Test in Task 2.

---

### Task 1: Allowlist

**Files:** Create `crates/core/src/allowlist.rs`; modify `crates/core/src/lib.rs`, `crates/core/Cargo.toml`, workspace `Cargo.toml` (`globset`, `regex`, `toml`, `url` in `[workspace.dependencies]`).

**Interfaces — Produces:**
- `pub enum MatchMode { Glob, Regex }` (serde `snake_case`)
- `pub struct Allowlist` with `Allowlist::new(mode: MatchMode, include: &[String], exclude: &[String]) -> Result<Allowlist, AllowlistError>` and `permits(&self, service_name: &str) -> bool`
- `pub enum AllowlistError { NoInclude, BadPattern { pattern: String, message: String } }` with `Display`

- [ ] **Step 1: Write the failing tests** in `allowlist.rs`:
  - `default_glob_permits_exactly_the_tss_services`: read `fixtures/scm/all-managed-services.txt` (skip `#` lines, name = text before the first `|`, trimmed), use `Allowlist::new(Glob, &["TSS*"], &[])`, and assert the permitted set is `{"TSS Combat Server", "TSS-HC1", "TSS-HC2"}`.
  - `regex_equivalent_permits_the_same`: `Regex`, `["TSS([ -].*)?"]`, same assertion.
  - `unanchored_regex_matches_whole_names_only`: `Regex`, `["TSS"]`; `permits("ASG-TSS-x")`, `permits("TSS-HC1")` false; `permits("tss")` true.
  - `matching_is_case_insensitive`: `Glob`, `["TSS*"]`: `permits("tss-hc1")` true.
  - `exclude_wins`: `Glob`, include `["TSS*"]`, exclude `["TSS-HC2"]`: HC2 false, HC1 true.
  - `empty_include_is_rejected`: `Err(NoInclude)`.
  - `bad_regex_is_rejected`: `["TSS("]` gives `BadPattern { pattern: "TSS(", .. }`.
  - proptest `excluded_names_are_never_permitted(name in "[A-Za-z0-9 _-]{1,30}")`: include `["*"]`, exclude `[name]` (glob-escaped with `globset::escape`), so `!permits(&name)`.
- [ ] **Step 2:** `mise exec -- cargo nextest run -p agent-core` → FAIL (missing items).
- [ ] **Step 3:** Implement. Glob: `globset::GlobBuilder::new(p).case_insensitive(true).build()` into a `GlobSet`. Regex: `regex::RegexSetBuilder::new(wrapped).case_insensitive(true).build()`, plus a single build per pattern to report which one is bad.
- [ ] **Step 4:** Tests pass; `mise run check` passes.
- [ ] **Step 5:** Commit `Add the service allowlist`.

### Task 2: Config files, cross-checks and fixture cleanup

**Files:** Create `crates/core/src/config/{mod,agent,discovered,check,winpath}.rs`, `fixtures/config/agent.toml`, `fixtures/config/discovered.toml`; delete `fixtures/servy/`, `fixtures/reference/Stop-ArmaGracefully.ps1`, `fixtures/panel-config.example.yaml`; modify `fixtures/expected-inference.json` (drop the Servy and Sahara entries, fix the `_comment` input list), `fixtures/README.md`.

**Interfaces:**
- Consumes: `Allowlist`, `MatchMode`, `AllowlistError` (Task 1); `ServiceId`, `InstanceId` (agent-protocol).
- Produces:
  - `pub struct Config` with `Config::load(dir: &Path) -> Result<Config, ConfigError>` (reads `agent.toml`, and `discovered.toml` if present) and `Config::parse(agent: &str, discovered: Option<&str>) -> Result<Config, ConfigError>`; getters `site_host(&self) -> &str`, `site_url(&self) -> &url::Url`, `allowlist(&self) -> &Allowlist`, `instances(&self) -> &BTreeMap<InstanceId, Instance>`, `rate_limits(&self) -> RateLimits`, `discovered(&self) -> Option<&Discovered>`.
  - `pub struct Instance { label: String, server: ServiceId, headless: Vec<ServiceId> }` (getters).
  - `pub struct RateLimits { per_service_per_minute: u32, global_per_minute: u32 }` (`Copy`, getters).
  - `pub struct Discovered { generated_at: String, services: BTreeMap<ServiceId, DiscoveredService> }`; `pub enum DiscoveredService { Server { profiles_dir: WinPath, rpt_glob: String, console_log: Option<String>, game_port: u16, query_port: u16 }, HeadlessClient { profiles_dir: WinPath, rpt_glob: String, connects_to_port: u16 } }` (in TOML: `role = "server" | "headless_client"`, internally tagged).
  - `pub struct WinPath(String)`: parses `X:\…` (ASCII drive letter, `:\`), no `..` components; `PartialEq` case-insensitive; `as_str()`.
  - `pub enum ConfigError { Io { file: PathBuf, message: String }, Toml { file: &'static str, message: String }, Invalid(Vec<Problem>) }`
  - `pub enum Problem { SiteNotHttps, BadRateLimit { field: &'static str }, Allowlist(AllowlistError), NotPermitted { service: ServiceId, used_in: &'static str }, InTwoInstances { service: ServiceId }, ServerIsNotAServer { instance: InstanceId, service: ServiceId }, BadPath { service: ServiceId, path: String } }`, each with `Display`.

- [ ] **Step 1: Write `fixtures/config/agent.toml`** (the `site_url = "https://tactical-stealth-squad.de"`, `[allowlist] match = "glob"`, `include = ["TSS*"]`, `[instances.tss-combat]` with `label = "TSS Combat"`, `server = "TSS Combat Server"`, `headless = ["TSS-HC1", "TSS-HC2"]`, no `[rate_limits]`) and **`fixtures/config/discovered.toml`** with the three services, values from `fixtures/expected-inference.json` (server: profiles `C:\Games\Arma3\A3MasterTSS\Servers\CombatProfile`, rpt glob `arma3server_x64_*.rpt`, console log `Combat_server_<pid>.log`, ports 2330/2331; HCs: `…\Servers\hc1` and `…\Servers\hc2`, connect port 2330).
- [ ] **Step 2: Write the failing tests** in `crates/core/tests/config.rs`:
  - `fixture_config_loads`: `Config::load("fixtures/config")`: `site_host() == "tactical-stealth-squad.de"`, one instance with 2 headless clients, `rate_limits()` are 6/20, 3 discovered services, `TSS Combat Server` is a `Server` with `game_port == 2330`.
  - `missing_discovered_is_fine`: `Config::parse(agent, None)` is `Ok` and `discovered()` is `None`.
  - `unknown_key_names_it`: agent text with `inculde = ["x"]`: `Err(Toml { file: "agent.toml", message })` and `message.contains("inculde")`.
  - `http_site_is_rejected`: `Invalid` containing `SiteNotHttps`.
  - `zero_rate_limit_is_rejected`: `[rate_limits] global_per_minute = 0` → `BadRateLimit { field: "global_per_minute" }`.
  - `instance_member_outside_allowlist`: headless `"ASG-HC1"` → `NotPermitted { service: "ASG-HC1", used_in: "instance" }`.
  - `discovered_service_outside_allowlist`: `NotPermitted { used_in: "discovered" }`.
  - `service_in_two_instances` → `InTwoInstances`.
  - `server_slot_holds_a_headless_client` → `ServerIsNotAServer`.
  - `all_problems_are_reported`: one agent text with an http site, a zero limit and an `ASG-HC1` member → `Invalid(p)` with `p.len() == 3`.
  - `relative_or_dotted_paths_are_rejected`: `profiles_dir = "Servers\\hc1"` and `"C:\\a\\..\\b"` → `BadPath`.
  - proptest in `winpath.rs`: `WinPath` equality ignores ASCII case for generated `[A-Z]:\\[A-Za-z0-9_\\\\]{0,30}` paths.
- [ ] **Step 3:** Run → FAIL.
- [ ] **Step 4:** Implement. Raw structs with `#[serde(deny_unknown_fields, rename_all = "snake_case")]`; parse `site_url` with `url::Url::parse`; collect `Problem`s into a `Vec` and return `Invalid` when it isn't empty.
- [ ] **Step 5:** Fixture cleanup (files above); add to `fixtures/README.md`: "Edited: Servy material and the Sahara service removed (owner decision 2026-12-04); `config/` is ours, not host output."
- [ ] **Step 6:** Tests pass; `mise run check` passes.
- [ ] **Step 7:** Commit `Add the agent config and remove the Servy fixtures`.
