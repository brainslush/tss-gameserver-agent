# G11 Pattern engine: design

Issue #11. Parent design: tss-page `docs/superpowers/specs/2026-12-04-gameserver-panel-design.md` §7.3 and its log-views mockup. Builds on #10 (`agent_core::logs`: `EntryParser`, `Entry`, `ResumePoint`, `redact`).

## Intent

Arma RPTs grow huge because the same few things repeat: a script error firing every frame, mod-loading warnings, networking diagnostics every minute, `Object N:N not found` hundreds of thousands of times. Mission makers and admins need the log as a short list of **what is going wrong**: one row per kind of entry, with an exact count, when it started and stopped, a sparkline, and a few samples. The one error that matters must stand out, never be buried in a noise group.

This issue builds that grouping and the per-file index behind it, in `agent-core` (pure, no I/O). Serving it (Problems view, timeline, search, tail) is #12.

## Goals

### 1. Grouping order (`core/src/patterns/`)

Every finished entry from `EntryParser` gets exactly one group, decided in this order:

1. **Script errors** (`EntryKind::ScriptError`, `script_error.rs`). Key: file + line + message with numbers masked. A console error (no file) is keyed by its message plus its expression with numbers masked, so two different console mistakes with the same message (`Missing ]`) stay apart. Severity **Error**. Template: `<message> (<file>, line <n>)`, or `<message>: <expression>` without a file. *(Owner, in the conversation: script errors keyed by file + line + error; the console key and the template wording are the builder's.)*
2. **Error-looking entries never become noise.** An entry looks like an error when its text starts with `Error` (case-insensitive) or contains `error:` (case-insensitive). These skip the noise rules and go to Drain (3) with severity **Error**. *(Owner: a genuine startup error must stand out, not sit in the startup-noise group.)*
3. **Noise rules** (`noise.rs`), each giving **one group** with severity **Noise**, the rule's name as its template:
   - **Startup** (built in): every entry from the start of the file until the first entry matching a startup-end marker. Default markers: `^Initializing Steam server` (server RPT, handoff §8.4) and `^sessionID: ` (HC RPT, where there is no Steam init). Configurable. A file without a marker stays in its startup window to the end (errors still stand out by rule 2).
   - **Networking diagnostics** (built in): each `*** Start: Players Networking Diagnostics ***` … `*** End: Players Networking Diagnostics ***` run, both markers and the per-player lines between them.
   - **Owner rules** from `agent.toml`: a name and an anchored-by-the-author regex matched against the entry text. They also never take an error-looking entry.
4. **Drain** template mining (`drain.rs`) for everything else.

Severity of a Drain group: **Error** when its entries look like errors (rule 2), **Warning** when the text starts with `Warning` (case-insensitive), otherwise **Info**. Set from the group's first entry; the words `Error`/`Warning` are kept literally in templates, so all entries of one template agree.

### 2. Drain, written in `agent-core`

*(Owner chose: our own implementation, approach 1.)* The fixed-depth parse tree of He et al., "Drain" (2017), as in logpai/Drain3:

- **Tokens:** split on whitespace.
- **Masks before mining:** each masked token becomes `<*>`.
  - numbers (including `-12`, `0.5`, `2:123`);
  - hex (`0x…` and runs of 8+ hex digits, e.g. session ids);
  - quoted strings (`"…"`, `'…'`);
  - paths: tokens containing `\` or `/` with a separator-separated shape.
- **Tree:**
  - The first level is the token count.
  - The next `depth − 2` levels are the leading tokens. A token containing a digit goes to `<*>`.
  - Leaves hold groups.
- **Matching:** an entry joins the most similar group in its leaf when the similarity is ≥ `similarity`, counting equal tokens over the token count. Otherwise it starts a new group.
- **Joining:** the group's template widens: differing positions become `<*>`.
- **Configurable:** `similarity` (default 0.4), `depth` (default 4), `max_children` per node (default 100), and `max_groups` per file (default 10 000), counted over all groups: script-error, noise and Drain groups.
- **Overflow:** past `max_groups`, an entry that would start a new group goes to an overflow group **of its severity**: `<other errors>` (Error), `<other warnings>` (Warning) or `<other>` (Info). Script errors past the cap go to `<other errors>` too. So an error is never buried among non-errors: it still counts in an Error group, with exact count, samples and first/last seen. *(Builder's call, from the anti-goal.)*
- **Error-looking entries are mined apart:** Drain keeps Error entries in their own tree, so an error line never widens a non-error template or the reverse. *(Builder's call.)*
- **Deterministic:** the same input gives the same groups, ids and templates. No randomness, no hash-order dependence in the results.
- **Multi-line entries:** only the first line is mined. Continuation lines stay in the entry text, so `Item … listed twice\n…` mines on its first line.

Group ids (`GroupId`, u32) are assigned in order of first appearance and **never change**: Drain never merges groups, only widens templates. Appending to the file therefore gives the same ids as a full rescan.

### 3. The per-file index (`index.rs`)

`FileIndex` is built in one streaming pass and extended as the file grows. It is fed `&[Entry]` from `EntryParser::feed`; the still-open last entry (`pending()`) is **not** indexed until the parser emits it (on the next entry or `finish()`), so a rescan and an incremental build see exactly the same entries. Acceptance: append-then-update equals full rescan, field by field.

**Per entry** (dense mode):
- the entry's start offset;
- its group id;
- its time as `Option<LocalSecs>`.

That is about 16 bytes per entry, struct-of-arrays.

**Per group:**
- the template, severity and **exact** count;
- first and last seen (`LocalSecs`);
- 5-minute bucket counts, kept sparse (only buckets with entries; the wire format's dense `buckets` is built when served, #12);
- up to 5 samples;
- the top placeholder values.

**Samples:** the first 5 distinct entry texts, each cut to 1 KiB on a char boundary, each with its entry index. The full entry is always reachable through the index. Texts are already redacted (#10).

**Top placeholder values:** for each `<*>` position of the template, the 5 most common values with counts.
- **Bounded:** a Space-Saving counter (k = 16) per position. Counts are therefore exact while a position has ≤ 16 distinct values, and upper bounds otherwise, with the error bound kept.
- **Widened templates:** when a position first becomes `<*>`, its earlier constant token gets the group's count so far.
- **Value length:** values are cut to 128 bytes.

**Memory budget** per file, default 256 MiB, configurable:
- **Accounting:** the index tracks its approximate size (entry arrays, group stats, samples, Drain tree).
- **Over budget:** it switches that file **permanently** to sparse mode. It keeps all group stats (still exact), **the per-entry group id array** (4 bytes an entry), and a sparse offset table: every 1,024th entry's `ResumePoint` plus its entry index. The per-entry offsets and times are dropped.
- **Group ids are never re-derived.** An entry's group is the one it got when it was first indexed, in both modes; re-parsing in sparse mode only recovers offsets, times and text, never the group. So a group-filtered timeline always agrees with the counts. *(Builder's call: re-classifying against today's Drain tree could give a different group.)* A 1 GB RPT (about 13 million entries) needs about 52 MB for the ids.
- **Reading in sparse mode:** an entry or range is found by resuming the parser at the nearest checkpoint and re-parsing at most 1,023 entries. The index exposes that lookup; the I/O stays with the caller (#12).

**Queries the index offers** (pure, for #12):
- groups;
- the entry → group mapping for an index range;
- the checkpoint for an entry index;
- the counts.

The timeline, folding, search and milestones are #12's.

### 4. Configuration (`agent.toml`)

A new optional `[patterns]` section with `deny_unknown_fields` like the rest of the config. Every key has the default above.

```toml
[patterns]
similarity = 0.4
depth = 4
max_groups = 10000
memory_mib = 256
startup_end = ['^Initializing Steam server', '^sessionID: ']

[[patterns.noise]]
name = "BattlEye chatter"
regex = '^BattlEye Server: '
```

Every regex is compiled at config load. A bad regex is a config error naming the key, never a runtime panic.

### 5. Protocol: placeholder values

`PatternGroup` gains `values: Vec<PlaceholderValues>` with `#[serde(default)]`.

- **Shape:** `PlaceholderValues { position: u32, top: Vec<ValueCount> }` and `ValueCount { value: String, count: u64, exact: bool }`.
- **`position`** is the 0-based order of the `<*>` among the template's placeholders, left to right. It is not a token index: a mask can replace part of a token (`bandwidth=<*>`, `Type_<*>)`), so one token can hold several placeholders. *(Builder's call.)*
- **Which groups carry values:** Drain groups whose template has placeholders, script-error groups for the `<*>` in their masked message, and none for noise and overflow groups. *(Builder's call.)*
- **Compatibility:** the change is additive. tss-page builds on `protocol-v1.1.0` ignore the field, because the protocol has no `deny_unknown_fields`.
- **Release:** it becomes `protocol-v1.2.0`. The tag is pushed only when the owner says so; tss-page is another session's work and is not touched here.

### 6. Synthetic RPT and benchmark

- **Generator:** a test helper (not checked-in output), `fixtures/generated/` holding only its README.
  - **Input:** the real fixtures (`server.rpt.excerpt`, `server-running.rpt.tail`, `script-errors.rpt.excerpt`).
  - **Output:** a large RPT with a seeded RNG, consistent timestamps across midnight, steady-state lines, and 3 injected script-error storms of known sizes (three different file/line/message keys, interleaved with other lines). It also returns the injected counts.
- **Benchmark** `crates/core/benches/patterns.rs`:
  - Built with `harness = false` and no new dependency.
  - It generates ≥ 200 MB, runs parser + grouping + index in release, and prints MB/s.
  - It exits non-zero below 50 MB/s.
  - It runs as `mise run bench` and as a CI step on the Ubuntu job.

## Non-goals

- Serving anything: Problems view, timeline folding, milestones, search, tail, wire paging (#12).
- Persisting the index across agent restarts; it is rebuilt at start (#12 decides eager background indexing).
- Console logs: they are grouped by the same engine only if #12 asks for it. This issue tests on RPTs.
- Tuning UI for Drain parameters.

## Anti-goals

- **A pattern view that hides an error.** Concretely:
  - An error-looking entry never lands in a noise group.
  - Every entry belongs to exactly one group.
  - Group counts are exact, including in sparse mode and in the overflow group.
- **Group ids or counts that differ** between an incremental build and a full rescan of the same bytes.
- **A password in any template, sample or placeholder value:** everything comes from redacted entry text (#10).
- **Unbounded memory:** placeholder counters, samples, groups and the Drain tree are all capped; entry arrays fall back to sparse mode.

## Testing

- **Unit tests:**
  - Each mask.
  - Drain on hand-written lines: widening, the similarity threshold, the depth, `max_groups` overflow.
  - The script-error key: file vs console, number masking.
  - The noise rules: the startup window with both markers and with none; diagnostics blocks; an owner rule; an error-looking entry inside each noise window.
  - Severity.
  - Space-Saving: exact under k, a bound over k, widening backfill.
- **Golden tests (insta)** on the #10 fixtures: groups with templates, counts and severities for `server.rpt.excerpt`, `server-running.rpt.tail`, `hc.rpt.excerpt` and `script-errors.rpt.excerpt`. The startup `Error: Bone headcutscene…` must be its own Error group.
- **Acceptance (issue #11)**, on the generated RPT:
  - The group counts equal the injected counts exactly, and the 3 storms are 3 groups.
  - Mod noise is 1 group.
  - Appending in random chunks equals a full rescan.
- **Proptests:**
  - Any chunking of any `log_bytes()`-style input gives the same index.
  - The counts sum to the number of entries.
  - Every entry index maps to one group.
  - Sparse mode answers the same group stats as dense mode.
- **Owner's large RPT** (`~/gitprojects/arma3server_x64_2026-11-25_22-44-24.rpt`, 63 MB, never committed): an `#[ignore]` test reads it from an env var path. The builder uses it to tune masks and Drain; the expectation is that `Object <*> not found (message <*>)` comes out as one group.
- **Benchmark** as in Goals 6.

## Left to the builder

- Exact masks' regexes and the template wording for script errors and noise groups.
- Data layout of the index and the Drain tree, within the memory rules above.
- How the generator lays out storms and filler, as long as counts are known exactly.
- Final defaults for `similarity` and `depth` after tuning on the large RPT; the owner reviews them in the plan's report.
