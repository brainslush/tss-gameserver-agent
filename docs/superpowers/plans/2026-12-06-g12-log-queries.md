# G12 Log queries and tail Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The agent answers tss-page's log requests from the files and the #11 index, and pushes live tails.

**Requests:** ListLogs, Problems, Timeline, Expand, Search, Raw and Tail/Untail.

**Architecture:**
- **`agent-core`:** gets pure, I/O-free query code over a `ByteSource` trait:
  - reading entries and raw ranges;
  - the incremental updater;
  - milestones;
  - Problems, Timeline and Expand;
  - block-wise search with a raw-bytes prefilter.
- **`agent`:** gets a log registry.
  - It holds index slots: building, read-only old files, and current files behind a short-held `RwLock`.
  - It enforces the total memory cap, runs the follow-timer updater and reacts to the monitor's directory events.
  - A logs handler maps requests onto it.
- **Lock rule:** every query first plans under the lock (memory only), then reads the file outside it.

**Tech Stack:** Rust (pinned by mise); tokio; `regex` and `regex::bytes`; `regex-syntax` and `memchr` (both already in `Cargo.lock` through `regex`; Task 2 adds `memchr` and Task 4 `regex-syntax` as workspace dependencies at the locked versions); serde; insta; proptest.

**Spec:** `docs/superpowers/specs/2026-12-06-g12-log-queries-design.md`

## Global Constraints

**From the spec and AGENTS.md:**
- `agent-core` stays pure: no file system, no tokio. File access only through a `ByteSource` trait the agent implements.
- `unsafe` only in `crates/host/src/windows/ffi.rs`. `unwrap_used` and `expect_used` are denied outside tests. `clippy::pedantic` runs with `-D warnings`.
- Never parse localized Windows text.

**Paths, secrets and locks:**
- Never a path from the client. A file is reached only through a `FileId` found in the service's current listing (#10 `LogSource::list`/`resolve`). The service must be allowlisted (`Allowlist::permits`).
- No password in any answer or push.
- Search matches the redacted entry text only. A raw-bytes prefilter may skip a block only when it provably cannot match (Task 4 rules).
- Never hold a lock across file I/O, parsing, searching or building. Old files are `Arc<Built>` with no lock. Current files sit behind `std::sync::RwLock`; recover poisoning with `PoisonError::into_inner`.

**Limits and values:**
- Search: at most **1,000 hits** and **2 s** per request.
- Raw: requested `len` ≤ **1 MiB** (`1_048_576`), else `LogError::NotFound`.
- Index memory cap: total default **1 GiB**, `[logs] memory_mib` (default `1024`).
- Updates run on the existing `follow_interval_ms` timer (default 250 ms).
- If a build isn't ready within **1 s** (`INDEXING_WAIT`), answer `LogError::Indexing { percent }`.
- Timeline folds runs of **≥ 2** entries of one group. `page.limit` counts rows. A milestone row comes right before its entry's row. A fold never spans a milestone.
- Milestones (matched on the redacted entry text, first line):
  - `Listening`: `^Initializing Steam server - Game Port:`
  - `InBrowser`: `^Connected to Steam servers`
  - `CleanShutdown`: `^Memory should be free now\.`
  - `MissionLoaded`: `^Starting mission:`
  - `ServerStart`: entry 0 of a server's file.
- **Every response and push stays under the frame limit.** `agent_protocol::codec::MAX_FRAME_BYTES` is 1 MiB. Use `FRAME_BUDGET = 960 * 1024` bytes of encoded JSON.
  - Pages, search hits and tail pushes are cut at the budget. `next` continues them, and tail entries go out in several pushes.

**Protocol 1.3** (additive; `CURRENT = 1.3`):
- `Push::TailEnded { subscription, reason: TailEnd }`
- `TailEnd::{Rotated { next: FileId }, FileGone, #[serde(other)] Unknown}`
- `LogError::Indexing { percent: u8 }`
- `Request::Expand.last_index: Option<u64>` (`#[serde(default)]`)
- `Response::Raw.next: Option<u64>` (`#[serde(default)]`)
- `Response::Problems.omitted: u64` (`#[serde(default)]`; see the rulings)

**Plan-time rulings** (spec gaps found while planning; reported to the owner):
- **Problems must fit 1 MiB.**
  - `buckets` holds **48** equal buckets over one common span: the filter's `from..to`, or the min `first`..max `last` over the file's groups. The page can derive the span. The wire never fixed the bucket width.
  - Problems carries at most **3 samples of ≤ 512 bytes** per group (the timeline with a group filter shows everything).
  - Groups are ordered Error, Warning, Info, Noise, then count descending.
  - If the encoded answer still exceeds the budget, samples are dropped from the lowest-ranked groups first, then the lowest-ranked groups themselves. `omitted` counts the dropped groups. So errors are the last to go.
- **Raw lines over 256 KiB** (`RAW_LINE_MAX`) are sent redacted and cut, with the marker `[… <n> bytes cut]`, and `next` moves past the line. Arma lines that long are `diag_log` dumps, so a download keeps every line but cuts the giant ones.
- **The tail pushes only finished entries.** An entry finishes when the next one starts or the file is finished. Same rule as the index (#11).
- **"Current"** for the registry is the newest `LogFile` of a `LogSource` by `created`, ties broken by `FileId`. This is independent of #10's process-based `current` flag, which `ListLogs` keeps showing.
- **The updater reads the file itself** (its own `open_shared` handle). The monitor's line follower is unchanged.

## Review Focus

1. **A file deleted while it is being built, searched or tailed** (Arma deletes the oldest RPT at server start, possibly mid-request). Expected:
   - the build or search ends with `FileGone`;
   - the tail ends with `TailEnded { FileGone }`;
   - the slot is gone and its memory freed;
   - no panic, no stuck future.
   
   → Task 7 `deleted_while_building_searching_tailing`.
2. **A timeline or search page asked for while the file grows between pages.** Expected: no row or hit repeats or goes missing; the last fold grows when re-fetched instead of reappearing. → Task 3 `timeline_pages_stable_while_growing`, Task 4 `search_pages_stable_while_growing`.
3. **A password probe.** Searching `password = a`, `b`, … gives identical results (no hit) for every guess, including in blocks the prefilter would skip. A literal containing `*` matches the mask the same way in every block. → Task 4 `password_probe_learns_nothing`.
4. **A huge storm between two ticks:** 50,000 entries written within one follow interval. Expected: the tail delivers all of them in order, in several pushes each under the frame budget, with exact groups. → Task 7 `storm_tail_split_under_budget`.
5. **Two requests for the same unindexed large old file, plus a request for another file meanwhile.** Expected:
   - one build, shared;
   - both requests get `Indexing` after 1 s, then results;
   - the other file answers at once.
   
   → Task 6 `concurrent_opens_share_one_build`.

---

### Task 1: Protocol 1.3

**Files:**
- Modify: `crates/protocol/src/{frame.rs,logs.rs,version.rs,lib.rs}`
- Test: in-crate tests next to existing ones; `crates/protocol/tests/*` if present

**Interfaces — produces:**
- `TailEnd` (exported from the crate root)
- `Push::TailEnded { subscription: SubscriptionId, reason: TailEnd }`
- `LogError::Indexing { percent: u8 }`
- `Request::Expand { log, first_index, #[serde(default)] last_index: Option<u64>, page }`
- `Response::Raw { text, eof, #[serde(default)] next: Option<u64> }`
- `Response::Problems { groups, #[serde(default)] omitted: u64 }`
- `ProtocolVersion::CURRENT = 1.3`

- [ ] **Step 1: Write the failing tests.**
  - `tail_ended_round_trips`: `TailEnded` with `Rotated { next }`.
  - `unknown_tail_end_is_unknown`: `{"reason":"something_new"}` decodes to `TailEnd::Unknown`.
  - `v1_2_expand_and_raw_decode`: JSON without `last_index`, `next`, `omitted` decodes with `None`/`None`/`0`.
  - `indexing_round_trips`.
  - `current_is_1_3`.
- [ ] **Step 2: Run** `mise exec -- cargo nextest run -p agent-protocol`. Expected: FAIL (types missing).
- [ ] **Step 3: Implement** the types above, with doc comments in the crate's style.
- [ ] **Step 4: Run** `mise run check`. Expected: exit 0. Fix every compile error in `agent` (new fields in matches; `Expand`/`Raw` are not handled yet, so `..` patterns suffice).
- [ ] **Step 5: Commit** "Add protocol 1.3: tail ends, indexing, raw and expand cursors".

### Task 2: Reading: byte source, updater, entries and raw ranges

**Files:**
- Create: `crates/core/src/logs/source.rs`
- Modify: `crates/core/src/logs/mod.rs`, `Cargo.toml` and `crates/core/Cargo.toml` (`memchr` as a workspace dependency, the locked version)
- Test: `crates/core/tests/source.rs`

**Interfaces — produces** (all in `agent_core::logs`):
- `pub trait ByteSource { fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize>; fn len(&mut self) -> std::io::Result<u64>; }`
  - Implement it for `std::io::Cursor<Vec<u8>>` in tests and for `&[u8]`-backed `MemSource` (pub, for tests and benches).
- `pub struct Updater`: the incremental reader.
  - `Updater::new(anchor: Option<LocalSecs>) -> Self`
  - `fn advance(&mut self, src: &mut impl ByteSource, max_bytes: usize) -> std::io::Result<Vec<Entry>>`: reads from its position up to `max_bytes` (the agent uses 4 MiB) and returns finished entries.
  - `fn finish(&mut self) -> Vec<Entry>`: the pending entry; only for old files at build end.
  - `fn pos(&self) -> u64`
  - `fn parser(&self) -> &EntryParser`: for `FileIndex::push`.
- `pub fn read_entries(src: &mut impl ByteSource, at: Located, from_index: u64, wanted: &[u64]) -> std::io::Result<Vec<(u64, Entry)>>`:
  - parses forward from `at` and returns the wanted entries, ascending;
  - for `Located::Dense { offset, .. }` it starts at that entry;
  - for `Sparse` it resumes at the checkpoint and skips to the wanted indices.
- `pub struct RawChunk { pub text: String, pub next: u64, pub eof: bool }`
- `pub const RAW_LINE_MAX: usize = 256 * 1024;`
- `pub fn read_raw(src: &mut impl ByteSource, offset: u64, len: u32, budget: usize) -> std::io::Result<RawChunk>`:
  - returns the whole lines starting in `[offset, offset+len)`, each passed through `redact`;
  - stops early when the text would exceed `budget`; `next` is then right after the last line included;
  - a line over `RAW_LINE_MAX` is cut with `[… <n> bytes cut]`;
  - a range starting mid-line skips to the next line start.

- [ ] **Step 1: Write the failing tests.**
  - `updater_equals_one_shot`: proptest. Feeding `log_bytes()` input through `advance` with random `max_bytes` and appends gives the same finished entries as `EntryParser` over the whole input. Reuse `tests/support/strategies.rs`.
  - `read_entries_dense_and_sparse`: for every index of a fixture, `read_entries` via `locate` returns the same `Entry` as a full parse. Run in dense mode and in sparse mode (`PatternsConfig::default().with_memory_bytes(1)?`, the validating constructor from #11's fix wave).
  - `raw_chunks_cover_every_byte`: proptest. Walking `read_raw` from 0 by `next` until `eof` reassembles the redacted file line by line, with no overlap and no gap, for random `len` in `1..=4096` and `budget` ≥ 1 KiB.
  - `raw_never_splits_a_password`: a line `password = "a;b"` across a requested range edge comes out as `password = ***` whole.
  - `raw_cuts_giant_lines`.
- [ ] **Step 2: Run** `mise exec -- cargo nextest run -p agent-core --test source`. Expected: FAIL (module missing).
- [ ] **Step 3: Implement.**
  - `read_raw` finds line starts by scanning for `\n` with `memchr`.
  - `read_entries` uses `EntryParser::resume(ResumePoint)` for sparse mode. For dense mode, build the `ResumePoint` from the `Dense` offset and time.
- [ ] **Step 4: Run** the tests, then `mise run check`. Expected: PASS, exit 0.
- [ ] **Step 5: Commit** "Read log entries and raw ranges through a byte source".

### Task 3: Milestones, Problems, Timeline and Expand

**Files:**
- Create: `crates/core/src/logs/queries.rs`
- Modify:
  - `crates/core/src/patterns/index.rs`: milestones recorded during `push`;
  - `FileIndex::make_sparse(&mut self)` made pub, for the cap.
- Test:
  - `crates/core/tests/queries.rs`
  - snapshots `crates/core/tests/snapshots/queries__*.snap`

**Interfaces:**
- **Consumes:** Task 2 `read_entries`; #11 `FileIndex`, `GroupStats`; protocol `Filter`, `Page`, `TimelineRow`, `PatternGroup`.
- **Produces:**
  - `FileIndex::milestones(&self) -> &[(u64, Milestone)]`: pattern milestones found while pushing, matched on the entry's first line. `ServerStart` is not recorded here.
  - `pub struct Zone<'a>(pub &'a (dyn Fn(LocalSecs) -> i32 + Sync))`: the host's UTC offset for a local time. Use it for all `LocalSecs` ↔ `UnixMillis` conversion.
  - `pub fn problems(index: &FileIndex, filter: &Filter, zone: Zone, budget: usize) -> (Vec<PatternGroup>, u64)`: groups and `omitted`, applying the Problems ruling (Global Constraints).
    - With a time range, counts, first/last and buckets are exact for the range.
    - In dense mode they come from per-entry group ids and times.
    - In sparse mode, `problems` returns `NeedsScan` instead. Change the return to `Result<…, NeedsScan { from: Located, from_index: u64, to_index: u64 }>`, so the agent re-parses that range outside the lock with `problems_from_entries(…)`.
    - Samples are the group's samples inside the range.
  - `pub struct TimelinePlan { pub rows: Vec<PlannedRow>, pub next: Option<u64>, pub reads: Vec<(u64, Located)> }`
  - `pub enum PlannedRow { Entry(u64), Folded { group, count, first_index, last_index }, Milestone(Milestone, u64) }`
  - `pub fn plan_timeline(index: &FileIndex, filter: &Filter, server: bool, page: Page) -> TimelinePlan`: memory only, run under the lock.
    - The cursor is an entry index.
    - Folds are runs of ≥ 2 consecutive entries (of the filtered sequence) with the same group, never spanning a milestone.
    - `next` is `None` when the last row reaches `index.len()`.
  - `pub fn fill_timeline(plan: TimelinePlan, entries: &BTreeMap<u64, Entry>, groups: &[GroupStats], zone: Zone, budget: usize) -> TimelinePage`: run outside the lock. It cuts at `budget` and sets `next` to the first dropped row's start.
  - `pub fn plan_expand(index: &FileIndex, first_index: u64, last_index: Option<u64>, page: Page) -> (Vec<(u64, Located)>, Option<u64>)`:
    - the entries of `group_of(first_index)` in `first_index..=last_index`;
    - or, without `last_index`, the raw-consecutive run.
  - `pub fn to_wire_entry(i: u64, e: &Entry, g: &GroupStats, zone: Zone) -> agent_protocol::Entry`.

- [ ] **Step 1: Write the failing tests.**
  - **Milestones:**
    - `milestones_on_fixtures`: server excerpt → `Listening`, `InBrowser`, with entry indices.
    - `server_start_only_for_servers`: `plan_timeline(.., server: true, ..)` starts with `Milestone(ServerStart, 0)`; `false` doesn't.
  - **Folding:**
    - `fold_needs_two`: a single entry stays an `Entry` row.
    - `fold_breaks_at_milestone`.
    - `filtered_fold_spans_hidden_entries`: with a group filter, a fold's `count` equals the group's entries between first and last. `plan_expand` with that `last_index` returns exactly those entries.
  - **Paging:**
    - `timeline_pages_stable_while_growing` (Review Focus 2). Page 1 with limit 3, append entries, page 2 from `next`. The concatenated rows equal one page over the final file, except the last fold, which only grows. Run in dense and sparse mode.
    - `limit_counts_rows`.
  - **Problems:**
    - `problems_time_range_exact`: counts with `from..to` equal a brute-force count over the parsed entries.
    - `problems_buckets_common_span`: every group has 48 buckets, and they sum to its count within the span.
    - `problems_fits_budget_errors_last_to_go`: 2,000 synthetic groups; the encoded JSON is ≤ budget; `omitted > 0`; every Error group is kept.
  - **Golden:**
    - `golden_timeline`: insta snapshots of page 1 (limit 50) for the 4 #10/#11 fixtures. Read every snapshot before accepting it: folds, milestones, nothing private.
- [ ] **Step 2: Run** `mise exec -- cargo nextest run -p agent-core --test queries`. Expected: FAIL.
- [ ] **Step 3: Implement** as specified.
  - Milestone regexes are compiled once (`LazyLock<Option<Regex>>`, the #10 pattern).
  - Budget checks measure `serde_json::to_vec(..).len()` incrementally, row by row.
- [ ] **Step 4: Run** the tests, then `mise run check`. Expected: PASS, exit 0.
- [ ] **Step 5: Commit** "Answer problems, timeline and expand from the index".

### Task 4: Search

**Files:**
- Create: `crates/core/src/logs/search.rs`
- Modify: `Cargo.toml` and `crates/core/Cargo.toml` (`regex-syntax` as a workspace dependency, the locked version)
- Test: `crates/core/tests/search.rs`

**Interfaces:**
- **Consumes:** Task 2 `ByteSource`, `read_entries`; Task 3 `to_wire_entry`, `Zone`; `FileIndex::locate`, `groups_in`, `CHECKPOINT_EVERY`.
- **Produces:**
  - `pub struct Matcher`: `Matcher::new(query: &SearchQuery) -> Result<Matcher, LogError>`.
    - An invalid regex gives `LogError::BadPattern { message }`. Use `RegexBuilder` with `size_limit(1 << 20)` and `nest_limit(64)`.
    - A literal is matched with `regex::escape`.
  - `pub struct SearchPlan { pub blocks: Vec<Block>, pub severities: BTreeMap<GroupId, Severity> }`
  - `pub struct Block { pub first_index: u64, pub at: Located, pub start: u64, pub end: u64, pub groups: Vec<GroupId> }`: one checkpoint block of ≤ 1,024 entries with its group ids. Copied under the lock, block by block, so a lock is never held long.
  - `pub fn plan_blocks(index: &FileIndex, filter: &Filter, cursor: u64, zone: Zone, max_blocks: usize) -> SearchPlan`: skips blocks with no entry passing the group/severity filter, and blocks wholly outside the time range by their checkpoint times.
  - `pub fn search_blocks(src: &mut impl ByteSource, plan: &SearchPlan, m: &Matcher, filter: &Filter, cursor: u64, deadline: Instant, hits_left: usize, budget: usize) -> std::io::Result<(Vec<agent_protocol::Entry>, Option<u64>, bool /*truncated*/)>`
    - The agent calls `plan_blocks` and `search_blocks` in turns until hits, deadline or budget run out.
    - `Instant` comes from the caller, so tests pass a fixed deadline.
- **Prefilter rules** (the only ways a block may be skipped without parsing):
  1. Take the pattern's **prefix literals** with `regex_syntax::hir::literal::Extractor` (`ExtractKind::Prefix`).
     - If the set is infinite or empty, or any literal contains `\n`, `\r` or `*`, or the pattern is case-insensitive in a way the set doesn't cover, there is no prefilter: parse every block.
  2. A block whose raw bytes contain `password` (ASCII case-insensitive) or any non-ASCII byte is **never** skipped.
  3. Otherwise skip the block when none of the literals occurs in its raw bytes (`memchr::memmem`). A case-insensitive set is checked with an ASCII-case-folded `regex::bytes::Regex` over the literals.
  
  Every match is confirmed on the redacted entry text.

- [ ] **Step 1: Write the failing tests.**
  - `prefilter_never_changes_results`: proptest over `log_bytes()` plus random patterns from a small alphabet (literals, `(?i)`, `^`, `.`, classes) and the literal `***`. Hits with the prefilter equal hits with the prefilter disabled (a test-only switch) equal a brute-force scan of the redacted entries.
  - `password_probe_learns_nothing` (Review Focus 3): a file with `serverCommandPassword = "s3cret"`; searches `s3cret`, `s3c`, `password = "s`, `(?i)PASSWORD.*s3` all give zero hits; searching `***` hits the same entries as a brute-force scan of the redacted text.
  - `search_pages_stable_while_growing` (Review Focus 2): page 1 with `hits_left` 2, append, continue from `next`; no repeats, no gaps.
  - `search_stops_at_deadline_with_cursor`: an already passed deadline gives `truncated: true` and a `next` at a block boundary.
  - `invalid_regex_is_bad_pattern`: `(` gives `BadPattern`, no panic.
  - `filters_apply`: severity, group and time-range filters equal brute force.
- [ ] **Step 2: Run** `mise exec -- cargo nextest run -p agent-core --test search`. Expected: FAIL.
- [ ] **Step 3: Implement.** Per block:
  1. read `start..end` raw;
  2. prefilter;
  3. if not skipped, `read_entries`-style parse from `at`;
  4. check each entry against the filter (group ids from `Block.groups`), then `redact` the text and match.
  
  Hits stop at `hits_left`, the deadline or `budget`. `next` is the first unsearched entry index.
- [ ] **Step 4: Run** the tests, then `mise run check`. Expected: PASS, exit 0.
- [ ] **Step 5: Commit** "Search entries with a raw-bytes prefilter".

### Task 5: Search benchmark

**Files:**
- Modify: `crates/core/benches/patterns.rs` (add a search case), or create `crates/core/benches/search.rs` with its own `[[bench]]`, run by `mise run bench`

**Interfaces — consumes:** Task 4; `tests/support/generate.rs` (as the patterns bench does).

- [ ] **Step 1: Write the bench.**
  - Generate ~1 GB in memory (`generate(3, 1_000_000_000)`); build the index once, outside timing.
  - Time a literal search that matches nothing over the whole file, best of 3.
  - Print `search (<bytes> bytes): best of 3 <x> GB/s`.
  - Exit non-zero above **2 s**, with a `TSS_BENCH_SEARCH_MAX_S` override.
  - Assert that a literal present 1,000+ times returns exactly 1,000 hits and `truncated`.
- [ ] **Step 2: Run** `mise run bench`. Expected: prints the line, exit 0. Record the number in the report.
  - If it is over the limit, profile the prefilter path (it should run at `memmem` speed).
  - Optimisations must keep Task 4's tests green unchanged.
- [ ] **Step 3: Commit** "Benchmark search over a 1 GB log".

### Task 6: Log registry

**Files:**
- Create: `crates/agent/src/logs/{mod.rs,registry.rs,source.rs}`
- Modify:
  - `crates/core/src/config/mod.rs`: `[logs] memory_mib` → `Config::logs() -> &LogsConfig { memory_bytes() }`, default 1024, range `64..=65536`, `Problem::BadLogsValue { field }`;
  - `crates/agent/src/monitor/mod.rs`: forward `HostEvent::{FileCreated, FileRemoved, Resync}` on `MonitorHandle::dir_events() -> broadcast::Receiver<DirEvent>`;
  - `crates/agent/src/lib.rs`
- Test: `crates/agent/tests/log_registry.rs` (against `MockHost` with `ManualClock`)

**Interfaces:**
- **Consumes:** Task 2 `Updater`, `ByteSource`; #10 `LogSource`; `HostBackend::{list_dir, open_shared, game_process, utc_offset}`; `FileIndex::{push, approx_bytes, make_sparse}`.
- **Produces:**
  - `struct HostSource<F>(F)`: implements `ByteSource` for `H::File` (`Read + Seek`).
  - `pub struct LogKey { service: ServiceId, kind: LogKind, file: FileId }`
  - `pub struct Registry<H>`: built in `runtime::start`, spawned with `Registry::spawn(host, topo, config, monitor, pushes) -> Arc<Registry<H>>`.
    - `async fn list(&self, service: &ServiceId) -> Result<Vec<LogFileInfo>, LogError>`
    - `async fn open(&self, key: &LogKey) -> Result<Opened<H>, LogError>`: waits up to `INDEXING_WAIT` (1 s), then `Err(LogError::Indexing { percent })`.
    - `Opened::{Old(Arc<Built<H>>), Current(Arc<RwLock<Live<H>>>)}`, each giving access to the `FileIndex`, a fresh `HostSource` (opened per request) and the service's `Zone`.
    - `fn subscribe(&self, key: &LogKey) -> Result<SubscriptionId, LogError>`
    - `fn unsubscribe(&self, id: SubscriptionId) -> bool`
    - `fn drop_subscriptions(&self)`: on disconnect.
- **Behaviour:**
  - Current files (the plan ruling) are indexed at start, servers first.
  - A follow-timer task advances every current slot. It reads outside the lock and then holds the write lock only for `push`. It sends the new entries (`to_wire_entry`) as `Push::Tail`, split under `FRAME_BUDGET`, to that key's subscribers.
  - Dir events trigger a re-list of that source:
    - a vanished file's slot is dropped, with `TailEnded { FileGone }` to its subscribers;
    - a new newest file makes the previous current file `Old` (`TailEnded { Rotated { next } }`) and starts indexing the new one.
    - `Resync` re-lists all.
  - Old files are built on first `open` by one shared build (a `futures_util::future::Shared`, or a `tokio::sync::watch` of the state). Progress is `pos / len` as a percent.
  - **Cap:** after each build or update, while total `approx_bytes` exceeds the cap:
    1. drop the least recently opened `Old` slot;
    2. once none is left, `make_sparse` the largest dense current index.

- [ ] **Step 1: Write the failing tests.**
  - `current_files_indexed_at_start`
  - `old_file_built_on_open`
  - `concurrent_opens_share_one_build` (Review Focus 5): two `open`s of one large old file and one of another. One build runs; the first two get `Indexing` after the 1 s wait (`ManualClock`/paused tokio time), then `Ok`; the other file answers at once.
  - `cap_drops_lru_old_then_sparsifies_current`
  - `rotation_ends_tail_with_next`
  - `deletion_drops_slot_and_ends_tail`
  - `updater_pushes_grouped_entries`: the pushed entries' groups equal a rescan.
  - `lock_not_held_across_io`: a `ByteSource` test double that blocks reads until released, plus a concurrent `open` and read of the same current slot, completes while the read is blocked.
- [ ] **Step 2: Run** `mise exec -- cargo nextest run -p agent --test log_registry`. Expected: FAIL.
- [ ] **Step 3: Implement.**
  - Blocking work (`list_dir`, `open_shared`, reading, `push` of a build) runs in `spawn_blocking`.
  - The registry's own map is a `std::sync::Mutex<BTreeMap<LogKey, Slot>>`, held only to look up or swap.
  - The `Zone` caches `host.utc_offset` per hour of local time.
- [ ] **Step 4: Run** the tests, then `mise run check`. Expected: PASS, exit 0.
- [ ] **Step 5: Commit** "Keep log indexes in a registry with a memory cap".

### Task 7: Logs handler

**Files:**
- Create: `crates/agent/src/handlers/logs.rs` (and `handlers/mod.rs`; move nothing else)
- Modify:
  - `crates/agent/src/handler.rs`: route log requests;
  - `crates/agent/src/dispatch.rs`: `Handler::disconnected(&self) {}` with a default no-op, called by `serve`'s caller when a connection ends;
  - `crates/agent/src/session.rs`;
  - `crates/agent/src/runtime.rs`: build the registry.
- Test: `crates/agent/tests/logs_handler.rs` (`MockHost`, real fixtures)

**Interfaces — consumes:** Tasks 2–4 and 6.

**Every request** first runs `Allowlist::permits(service)` and `topo.service(service)` (else `LogError::NotFound`), then resolves the file in the registry. Mapping:
- `ListLogs`: `registry.list`
- `Problems`: `open`, then under the read lock `problems(..)`. On `NeedsScan`, do the scan outside the lock.
- `Timeline`: `plan_timeline` under the lock, then `read_entries` and `fill_timeline` outside it (`server` = the service's role is `Server`).
- `Expand`: `plan_expand`, then read.
- `Search`: loop `plan_blocks` (short lock) and `search_blocks` (no lock) with a 2 s deadline and 1,000 hits.
- `Raw`: `len > 1 MiB` gives `NotFound`; else `read_raw` with `FRAME_BUDGET`.
- `Tail`/`Untail`: `registry.subscribe`/`unsubscribe`.
- I/O `NotFound` during a request, or a slot gone, gives `LogError::FileGone`.

- [ ] **Step 1: Write the failing tests.**
  - `deleted_while_building_searching_tailing` (Review Focus 1, the issue's acceptance):
    - delete the file during a build (answer `FileGone`), during a search, and while tailed (`TailEnded { FileGone }`);
    - then `ListLogs` no longer lists it, and the registry's total `approx_bytes` dropped.
  - `storm_tail_split_under_budget` (Review Focus 4): append 50,000 entries within one tick; the pushes arrive in order, each encoded ≤ `FRAME_BUDGET`, and together equal the appended entries with rescan groups.
  - `tail_gets_grouped_entries` (acceptance)
  - `invalid_regex_answers_bad_pattern` (acceptance)
  - `search_paging_stable_while_growing_end_to_end` (acceptance)
  - `unknown_service_or_file_not_found`: a non-allowlisted service, and a file id with `..`, both answer `NotFound` with no host file access. Assert on MockHost's open count.
  - `raw_over_1_mib_not_found`
  - `disconnect_drops_subscriptions`
  - `every_response_fits_frame`: a fuzz-ish loop over requests on the generated storm RPT; every encoded response is ≤ `MAX_FRAME_BYTES`.
- [ ] **Step 2: Run** `mise exec -- cargo nextest run -p agent --test logs_handler`. Expected: FAIL.
- [ ] **Step 3: Implement** the mapping above.
- [ ] **Step 4: Run** the tests, then `mise run check`. Expected: PASS, exit 0.
- [ ] **Step 5: Commit** "Serve log queries and tails".
