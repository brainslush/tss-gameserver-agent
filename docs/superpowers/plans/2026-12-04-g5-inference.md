# G5 Command-line tokenizer and log-path inference — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `agent-core` turns a FireDaemon export plus the `-par=` file and `server.cfg` into each service's role, log locations, ports and instance (issue #5).

**Architecture:** Small pure parsers (`cmdline`, `parfile`, `server_cfg`, `firedaemon_xml`) feed `inference`, which reads files only through a reader function passed in. `grouping` builds instances from inferred services, with config `instances` winning.

**Tech Stack:** `roxmltree` (new workspace dependency) for the XML; proptest (dev).

**Spec:** `docs/superpowers/specs/2026-12-04-g5-inference-design.md`

## Global Constraints

- `agent-core` does no I/O: file contents come through `&dyn Fn(&WinPath) -> Result<String, String>`.
- Windows paths compare ignoring ASCII case; relative paths resolve against `workingDir`; `..`/`.` components are rejected (`WinPath` rules).
- No `-password=` value, `parameters` string or `server.cfg` value other than `logfile`/`timeStampFormat` appears in any result, error or `Debug` output.
- Default game port 2302; query port = game port + 1.
- Command line wins over the par file for the same argument name; argument names match case-insensitively.
- Every parser gets proptest tests (AGENTS.md).

## Review Focus

1. **A quoted path with spaces in `-profiles=`** (`-profiles="Servers\My Profile"`). Expected: one argument, quotes removed, dir `…\Servers\My Profile`. Test in Task 1 (`quoted_value_with_spaces_is_one_argument`) and Task 3.
2. **A `server.cfg` that sets `logfile` inside a `//` comment or twice.** Expected: comments ignored; the last real assignment wins. Test in Task 2.
3. **A password containing `"` or `\` on the command line.** Expected: later arguments are not shifted; the password never appears in the result. Test in Task 3 (`password_never_leaks`).
4. **A par file with a BOM, LF-only lines or trailing spaces.** Expected: same arguments as the clean file. Test in Task 1.
5. **The reader failing for the par file or `server.cfg`.** Expected: an error for that service naming the path (not its contents); no panic. Test in Task 3.

---

### Task 1: Tokenizer, par file, path resolution

**Files:** Create `crates/core/src/cmdline.rs`, `crates/core/src/parfile.rs`; modify `crates/core/src/lib.rs`, `crates/core/src/config/winpath.rs`.

**Interfaces — Produces:**
- `agent_core::cmdline::split(s: &str) -> Vec<String>` (`CommandLineToArgvW` rules for arguments after the program name: whitespace = space/tab; `2n` backslashes + `"` → `n` backslashes, toggle quoting; `2n+1` backslashes + `"` → `n` backslashes + literal `"`; other backslashes literal; inside quotes `""` → literal `"` and quoting stays on).
- `agent_core::cmdline::quote(args: &[String]) -> String` (inverse: quote an arg when empty or containing space/tab/`"`; double backslashes that precede a `"` or the closing quote).
- `agent_core::parfile::parse(text: &str) -> Vec<String>`: strips a UTF-8 BOM, splits on `\n` (dropping `\r`), trims, skips blanks, `split`s each line and appends its arguments.
- `WinPath::resolve(&self, path: &str) -> Result<WinPath, String>`: absolute `X:\…` → `WinPath::parse`; otherwise `join` each `\`-separated component (empty components skipped). `Err(path)` on anything `join`/`parse` reject.

- [ ] **Step 1: Write the failing tests.**
  - `cmdline.rs`: `splits_on_whitespace` (`"-a  -b\t-c"` → `["-a","-b","-c"]`); `quoted_value_with_spaces_is_one_argument` (`-profiles="Servers\My Profile" -x` → `["-profiles=Servers\My Profile","-x"]`); `backslash_rules` table: `a\\b` → `a\\b` (literal), `a\"b` → `a"b`, `a\\\"b` → `a\"b`, `"a\\"` → `a\`, `"a""b"` → `a"b`; `real_hc_parameters` (TSS-HC1's parameter string from the fixture → 6 args, 5th `-password=***REDACTED***`, 6th `-profiles=Servers\hc1`); proptest `quote_then_split_round_trips(args in vec(any string without NUL, 0..6))`.
  - `parfile.rs`: `fixture_par_file` (`fixtures/arma/Combat_parameters.cfg.excerpt` with its `#` first line removed: first arg `-port=2330`, `-bandwidthAlg=2` trimmed, `-mod=C:\Games\Arma3\MasterRepo\TSS\@ace` without quotes); `bom_lf_and_blank_lines` (`"\u{feff}-a\n\n  -b  \r\n"` → `["-a","-b"]`); proptest `never_panics(text in ".{0,200}")`.
  - `winpath.rs`: `resolve_relative_and_absolute` (`C:\Games\A3` + `Servers\hc1\mods.cfg` → `C:\Games\A3\Servers\hc1\mods.cfg`; + `D:\x` → `D:\x`; `..\x` → `Err`; `Servers\WW2server` == resolve(`Servers\WW2Server`)).
- [ ] **Step 2:** `mise exec -- cargo nextest run -p agent-core` → FAIL (missing items).
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Tests pass; `mise run check` passes.
- [ ] **Step 5:** Commit `Add the Windows command-line tokenizer and par file reader`.

### Task 2: server.cfg and FireDaemon XML

**Files:** Create `crates/core/src/server_cfg.rs`, `crates/core/src/firedaemon_xml.rs`; modify `crates/core/src/lib.rs`, `crates/core/Cargo.toml`, workspace `Cargo.toml` (`roxmltree = "0.20"` or the current release).

**Interfaces — Produces:**
- `pub enum TimeStampFormat { None, Short, Full }` (in `server_cfg`; Arma's values `none`/`short`/`full`, case-insensitive; default `Short`).
- `pub struct ServerCfg { pub logfile: Option<String>, pub time_stamp_format: TimeStampFormat }` and `server_cfg::parse(text: &str) -> ServerCfg`: per line, cut at `//`, then `key = value ;` with optional quotes around the value; keys case-insensitive; only `logfile` and `timestampformat` read; last assignment wins; anything else skipped. Manual `Debug` is fine as derived (it holds only those two values).
- `pub struct FireDaemonService { pub name: ServiceId, pub executable: WinPath, pub working_dir: WinPath, parameters: String }` with `FireDaemonService::new(name, executable, working_dir, parameters: String) -> Self`, `parameters(&self) -> &str` and a manual `Debug` that prints `parameters: "<redacted>"`; `firedaemon_xml::parse(xml: &str) -> Result<FireDaemonService, String>` reading `/Service/Identification@name` and `/Service/Program@{executable,workingDir,parameters}`; the error names the missing element/attribute, never a value.

- [ ] **Step 1: Write the failing tests.**
  - `server_cfg.rs`: `fixture_keys` (`fixtures/arma/Combat_server.cfg.relevant-keys` → `logfile == Some("Combat_server.log")`, `Full`); `comments_and_repeats` (`"// logfile=\"x.log\";\nlogfile = \"a.log\"; // c\nLOGFILE=b.log;\ntimeStampFormat = none;"` → `Some("b.log")`, `None`); `nothing_set_defaults_to_short`; proptest `never_panics`.
  - `firedaemon_xml.rs`: `fixture_exports` (all three `fixtures/firedaemon/export-*.xml`: names `TSS Combat Server`, `TSS-HC1`, `Clone-1-of-TSS Combat Server`; executable `C:\Games\Arma3\A3MasterTSS\arma3server_x64.exe`; working dir `C:\Games\Arma3\A3MasterTSS`; HC1 parameters start with `-client -name=hc1`); `debug_hides_parameters` (`format!("{:?}", hc1)` lacks `REDACTED` and `-password`); `missing_program_is_an_error` (error mentions `Program`); proptest `never_panics(xml in ".{0,200}")`.
- [ ] **Step 2:** Run → FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Tests pass; `mise run check` passes (deny/machete for the new dependency).
- [ ] **Step 5:** Commit `Add the server.cfg and FireDaemon export readers`.

### Task 3: Inference and grouping

**Files:** Create `crates/core/src/inference.rs`, `crates/core/src/grouping.rs`, `crates/core/tests/inference.rs`; modify `crates/core/src/lib.rs`, `crates/core/Cargo.toml` (dev-dependency `serde_json` for the expected-results fixture).

**Interfaces:**
- Consumes: Tasks 1–2; `agent_core::config::Instance` (`server()`, `headless()`), `InstanceId`, `ServiceId`.
- Produces:
  - `pub enum Role { Server { game_port: u16, query_port: u16, console_log: Option<String>, server_cfg: Option<WinPath>, time_stamp_format: TimeStampFormat }, HeadlessClient { name: Option<String>, connect_host: String, connect_port: u16 } }`. `console_log` is the file-name pattern `<logfile stem>_<pid>.log` (e.g. `Combat_server_<pid>.log`), `None` without `logfile`.
  - `pub struct Inferred { pub service: ServiceId, pub role: Role, pub par_file: Option<WinPath>, pub profiles_dir: WinPath, pub rpt_glob: String }` (`rpt_glob` = `<exe stem>_*.rpt`, a file-name glob; the full glob is `profiles_dir` joined with it).
  - `pub enum InferError { NoProfiles, BadPath { arg: &'static str, path: String }, Read { path: String, message: String }, BadPort { arg: &'static str }, BadConnect }` with `Display` (never includes argument values other than paths).
  - `inference::infer(service: &FireDaemonService, read: &dyn Fn(&WinPath) -> Result<String, String>) -> Result<Inferred, InferError>`.
    Algorithm: `split(parameters)`; if a `-par=` argument exists, resolve it against `working_dir`, `read` it, `parfile::parse`; look-ups take the command line first, then the par file (names case-insensitive, value after the first `=`). `-profiles` → resolve (missing → `NoProfiles`). `-client` present → `HeadlessClient` (`-name`, `-connect=host:port`, missing/garbled → `BadConnect`); else server: `-port` (default 2302, unparsable → `BadPort`), `-config` → resolve, `read`, `server_cfg::parse`.
  - `pub struct Grouping { pub instances: BTreeMap<InstanceId, GroupedInstance>, pub warnings: Vec<GroupWarning> }`, `pub struct GroupedInstance { pub server: ServiceId, pub headless: Vec<ServiceId> }`, `pub enum GroupWarning { SharedPort { port: u16, servers: Vec<ServiceId>, headless: Vec<ServiceId> }, NoServer { headless: ServiceId, port: u16 } }` with `Display` (SharedPort says to add an `instances` entry).
  - `grouping::group(inferred: &[Inferred], configured: &BTreeMap<InstanceId, Instance>) -> Grouping`: configured instances first, verbatim; then, among services no configured instance names, each server whose game port no other unconfigured server shares becomes an instance with id `slug(service name)` (lower-case ASCII alphanumerics, runs of anything else → one `-`, trimmed) and takes the unconfigured HCs whose `connect_port` equals its game port; shared ports → `SharedPort` warning, no instance; HCs with no server → `NoServer`.

- [ ] **Step 1: Write the failing tests** in `crates/core/tests/inference.rs` (reader = a closure over a `BTreeMap<lower-cased path, String>` loaded from `fixtures/arma/Combat_parameters.cfg.excerpt` at `…\Servers\Combat\parameters.cfg`, `Combat_server.cfg.relevant-keys` at `…\Servers\Combat\server.cfg`, `hc1_mods.cfg.excerpt` at `…\Servers\hc1\mods.cfg`, each with `#` lines removed):
  - `expected_inference_matches` (issue acceptance): for each `services[]` entry of `fixtures/expected-inference.json`, build `FireDaemonService` from its `input`, `infer`, and compare role, `parFile`, `profilesDir`, `profilesDir\rptGlob`, `serverCfg`, `profilesDir\consoleLogPattern`, `gamePort`/`steamQueryPort`, `timeStampFormat` (servers), `hcName`/`connectsTo` (HCs), all case-insensitively for paths; then `group` with `Config::load("fixtures/config").instances()` and assert each service is in `tss-combat`.
  - `fixture_exports_infer` : the same three via `firedaemon_xml::parse` of the export files (Combat Server, HC1) give the same profiles dirs.
  - `cmdline_wins_over_par_file`: parameters `-port=2400 -par=p.cfg -profiles=P` with par file `-port=2330` → game port 2400.
  - `defaults_without_port_and_config`: `-profiles=P` only → port 2302/2303, `console_log == None`, `Short`.
  - `missing_profiles_is_an_error` → `NoProfiles`.
  - `password_never_leaks` (Review Focus 3): parameters `-client -name=hc9 -password="p\"w d\\" -connect=127.0.0.1:2330 -profiles=Servers\hc9`; `infer` succeeds with `connect_port == 2330`, profiles `…\Servers\hc9`; `format!("{:?}", result)` and every `InferError` `Display` in this file contain no `p"w` / `pw d`.
  - `quoted_profiles_with_spaces` (Review Focus 1): `-profiles="Servers\My Profile"` → `…\Servers\My Profile`.
  - `unreadable_par_file_names_the_path` (Review Focus 5): reader returns `Err("denied")` → `Read { path }` with the resolved par path.
  - Grouping: `config_instance_wins` (configured `x` = server A + HC B; inferred HC B connects to server C's port → B stays in `x`); `inferred_instance_gets_its_hcs` (no config: `tss-combat-server` with HC1, HC2); `shared_port_warns` (two unconfigured servers on 2330 + one HC → no instances, one `SharedPort`); `orphan_hc_warns` (`NoServer`); proptest `slug_is_lowercase_alnum_and_dashes(name in "[ -~]{1,40}")` (only `[a-z0-9-]`, never empty, never starts/ends with `-`; a name without alphanumerics gives `instance`).
- [ ] **Step 2:** `mise exec -- cargo nextest run -p agent-core` → FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Tests pass; `mise run check` passes.
- [ ] **Step 5:** Commit `Add the log-path inference and instance grouping`.
