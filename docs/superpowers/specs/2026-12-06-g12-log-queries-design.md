# G12 Log queries and tail: design

Issue #12. Parent design: tss-page `docs/superpowers/specs/2026-12-04-gameserver-panel-design.md` §2 (log reader), §6.5 (search), §7.3 (logs), and the log-views mockup next to it. Issue plan: tss-page `docs/superpowers/plans/2026-12-04-gameserver-panel-issues.md` (#G12, Review Focus 1). Builds on #10 (`agent_core::logs`: addressing, `EntryParser`, `redact`) and #11 (`agent_core::patterns`: `FileIndex`, `Grouper`).

## Intent

Mission makers and admins read the server and HC RPTs from the TSS page. The reader shows two views over the same pattern groups:
- **Problems:** one row per group.
- **Timeline:** the log in order, with repeated runs folded and milestones marked.

It also offers search, raw download and live follow.

#11 built the grouping and the per-file index. This issue serves them: the agent answers tss-page's log requests from the index and the files on the host.

The bar is the parent design's anti-goals:
- Every collapsed line is reachable and counts are exact.
- Reading never disturbs Arma writing.
- Nothing outside the inferred log locations is reachable.
- No password reaches the page.
- A deleted file gives "file no longer exists", never a panic.

## Goals

### 1. Requests (wire types exist in `agent-protocol` since 1.0)

| Request | Answer |
|---|---|
| `ListLogs { service }` | `Logs { files }`: the service's RPTs (and console log) from #10's listing, newest first, `current` marked. |
| `Problems { log, filter }` | `Problems { groups }`: every group of the file passing the filter, with exact count, first/last, dense 5-minute `buckets` (built from #11's sparse buckets), samples, placeholder values. With a time range, counts, first/last and buckets are exact for that range (§4a). |
| `Timeline { log, filter, page }` | `Timeline { page }`: rows in entry order. A run of ≥ 2 consecutive entries of one group is one `Folded` row; milestones are `Milestone` rows. |
| `Expand { log, first_index, last_index, page }` | `Expanded { entries, next }`: the entries of the folded run, paged. `last_index` is new in 1.3 (§6). |
| `Search { log, query, filter, page }` | `SearchHits { page }`: matching entries, paged. |
| `Raw { log, offset, len }` | `Raw { text, eof, next }`: at most 1 MiB of whole lines, redacted. `next` is new in 1.3 (§7). |
| `Tail { log }` / `Untail { subscription }` | `Tailing { subscription }` / `Untailed`; then `Push::Tail { subscription, entries }`. |

**Every request** checks two things:
- the service is in the allowlist;
- the file id is in that service's current listing (#10 `LogSource::resolve`).

A client path is never used. An unknown service or file answers `LogError::NotFound`. A file deleted after it was listed answers `LogError::FileGone`.

The actor is carried for the agent's records. tss-page enforces who may read logs (`ViewServerLogs`); the agent enforces what can be read. *(Builder's call: log reads are not written to the agent's audit file, which records control actions. tss-page audits views.)*

### 2. Indexing lifecycle *(owner chose: B)*

- **Current files: indexed at start.** At agent start, each allowlisted service's current RPT is indexed (servers first, then HCs). It is kept up to date as Arma writes it.
- **Old files: indexed on demand.** An older RPT is indexed the first time a request needs it.
  - Concurrent requests for the same file share one build.
  - Other files and requests are never held up by a build.
- **Memory cap:** a total cap across all indexes, default **1 GiB**, configurable (`[logs] memory_mib`).
  - Over the cap, the least recently used **old** file's index is dropped and rebuilt on its next request.
  - Current files are never dropped. Over #11's per-file budget they fall back to sparse mode.
- **What "current" means here:** the newest log file of each service and kind, whether or not the game is running. *(Builder's call: when a server stops, its last RPT stays current, keeps updating and keeps any tails open, until a newer file appears. #10's `current` flag in `ListLogs`, which follows the game process, is unchanged.)*
- **Rotation:** when a newer file appears, the previous current file stops being updated. It becomes an ordinary old file, keeps its index, and is subject to the cap.
- **When current files alone pass the cap** *(builder's call)*: old indexes are dropped first. If current files still exceed the cap, the largest current index is switched to #11's sparse mode, and the next largest, until they fit. The cap governs all indexes; nothing is refused.
- **Console logs** *(builder's call)*: indexed like RPTs. #10's parser already reads them, so Problems, Timeline, Search and Tail work the same for both kinds.
- **Deletion:** when a file disappears from the listing (Arma deletes its oldest RPT at server start), its index is dropped at once and every request for it answers `FileGone`.
- **Updates come from reading the open file on the follow timer.** The host's directory watch reports files created and removed, but not a file growing while Arma holds it open. So updates use the existing `follow_interval_ms` timer (default 250 ms, the same one the monitor follows the current RPT with) and read only the current files.
  - *Builder's call:* whether the monitor's line follower and the index updater share one read of the file.

### 3. Concurrency *(owner chose: A, shared indexes, refined)*

- **Registry:** one log registry maps `(service, kind, file id)` to an index state: `Building` (a shared future), `Ready`, or gone.
- **Old files** are `Arc<FileIndex>`, read-only once built. They take no lock, and any number of requests read them at once.
- **Current files** sit behind a read/write lock. The lock is held only for short work:
  - the updater, to push one tick's entries;
  - a request, to copy what it needs (group stats, the group ids and offsets of one page's entries, a checkpoint).
- **File reads, parsing, searching and building never happen under a lock.** They run on blocking threads with copied data.
- **Building:** a build runs off to the side and is swapped into the registry when done.
- **"Still indexing":** a request for a file whose build is not ready within about 1 s answers `LogError::Indexing { percent }` (new, see §6). The page shows it and asks again. A 1 GB RPT takes about 20 s to index on the host, longer than tss-page waits for an answer.

### 4. Timeline and Expand

**Rows** *(builder's call)*:
- `page.limit` counts rows.
- A `Milestone` row comes right before the row holding its entry. Milestones are shown even when a filter hides their entry, since they're markers for finding your way.
- A page never splits a run: a run is one row.
- When the last row reaches the file's current end, `next` is `None`. Fetching that page again shows the grown fold, and live follow (§6) shows growth in the meantime. So a page never repeats a run as a second fold.

- **Folding:** consecutive entries of the same group (≥ 2) fold into `Folded { group, count, first_index, last_index, first, last }`.
  - Under a severity or group filter, folding applies to the filtered sequence.
  - A fold never spans a milestone.
- **Milestones,** from handoff §8.4, matched against the redacted entry text:
  - `ServerStart`: the first entry of a server RPT;
  - `Listening`: `^Initializing Steam server - Game Port:`;
  - `InBrowser`: `^Connected to Steam servers`;
  - `CleanShutdown`: `^Memory should be free now\.`;
  - `MissionLoaded`: a marker the builder takes from the fixtures.
  
  Milestones are found while indexing and kept per file (a few per run), so the timeline doesn't scan for them.
- **Paging:** `Page.cursor` is an entry index. Rows never shift while the file grows, because entry indices are stable (#11).
- **Reading entries:** a page's text comes from the file.
  - Dense mode: seek to each entry's offset.
  - Sparse mode: resume the parser at the checkpoint and re-parse at most 1,023 entries.
  
  Text is already redacted by the parser.
- **Expand** pages through the entries of one folded row: the entries of its group from `first_index` to `last_index`, inclusive. Under a filter, that row can span entries of other groups that the filter hid; those are not part of the fold (removing the filter shows them). Without `last_index` (a 1.2 page), the run is the raw-consecutive one starting at `first_index`.

### 4a. Time ranges *(builder's call)*

With `from`/`to`, Problems is exact for the range:
- **Dense mode:** counts, first/last and buckets come from walking the per-entry group ids and times in the range, in memory, about a millisecond per million entries.
- **Sparse mode:** re-parse from the checkpoint before `from` to `to`.
- **Samples:** the group's samples whose entries fall in the range, possibly fewer than 5.
- **Placeholder values:** stay whole-file, a documented limitation.
- **Buckets:** cover one common span for all groups (the range, or the file's first..last without one), so sparklines line up.

### 5. Search *(owner: use ripgrep's approach)*

- **Matching:** text or regex (`SearchQuery { pattern, regex }`), matched against the **redacted** entry text, never the raw bytes. A regex like `password=a.*` must not be able to probe a hidden value hit by hit.
- **Engine:** ripgrep's engine without its line layer: `regex::bytes` and `memchr`. `agent-core` already depends on `regex`; no `grep-searcher`, since entries span lines and the index already knows where they start.
  - **Raw-bytes prefilter:** scan the raw file bytes for the pattern at memory speed. Then parse only the entries around each candidate and confirm the match on the redacted entry text.
  - The prefilter must never miss an entry that matches its redacted text. Where it can't promise that, it is skipped. Examples: patterns that can span `\r\n`, or that can match the redaction mask itself.
- **Filters:**
  - **Group and severity:** the index gives the matching entry indices, so only those entries are read.
  - **Time range:** start at the first entry at or after `from`.
- **Limits:** at most **1,000 hits** and **2 s** per request. A cut-short page has `truncated: true` and a `next` cursor (an entry index) to continue from. Paging is stable while the file grows.
- **Errors:** an invalid regex answers `LogError::BadPattern { message }`, never a panic. Regex size and nesting limits come from the `regex` crate's builder.

### 6. Tail and protocol 1.3

- **`Tail { log }`** subscribes to a file. On every update tick, new entries of that file are pushed as `Push::Tail`, already grouped (the same `Entry` as the timeline). There are no pushes while nothing changed.
- **Ending a tail:** a tail is bound to one file. It ends with a new push, and the page shows a link to the new log. It never switches by itself *(owner)*.
  - `Rotated { next: FileId }`: the file stopped being current because a new RPT started.
  - `FileGone`: the file was deleted.
- **Subscriptions** end on `Untail`, on the push above, and on disconnect.
- **Protocol 1.3** (additive, all `#[serde(default)]` or new variants):
  - `Push::TailEnded { subscription, reason: TailEnd }` with `TailEnd::{Rotated { next }, FileGone, #[serde(other)] Unknown}`;
  - `LogError::Indexing { percent: u8 }`;
  - `Request::Expand.last_index: Option<u64>`;
  - `Response::Raw.next: Option<u64>`.
  
  Tag `protocol-v1.3.0` when the owner says so.

### 7. Raw

- `Raw { log, offset, len }` with `len ≤ 1 MiB`, else `LogError::NotFound`. *(Builder's call: a dedicated error kind isn't worth a protocol change.)*
- **Which bytes:** the answer holds the whole lines that start in `[offset, offset + len)`. A line that starts in the range is included in full, even past `offset + len` (up to #10's record cap).
- **Redaction:** each line is redacted whole, so a password is never cut at a chunk edge.
- **Stitching a download:** `next` is the byte offset right after the last line returned. The page asks for `next` until `eof`. Every byte of the file is in exactly one chunk, with no overlap and no gap. `eof` is set when `next` reaches the file's current end.
- **The first chunk:** a chunk starting at offset 0 includes the first line. A range starting mid-line skips to the next line start; only `offset = 0` or a previous `next` are meaningful.

## Non-goals

- tss-page's reader page (tss-page #129).
- Persisting indexes across agent restarts.
- A full-text index.
- Automatic follow across rotation.

## Anti-goals

- A request that blocks indexing or other requests because a large old RPT is being built or searched.
- A lock held across file I/O.
- A path or file id from the client reaching the file system unchecked.
- A password in any answer or push, including raw ranges and search hits.
- A search that can tell a password's characters by hit or miss.
- A panic or leak when a file is deleted while open, indexed, being searched or tailed.
- Paging that shifts or repeats rows while the file grows.

## Testing

- **Review Focus 1** (file deleted while open, indexed, searched and tailed), against `MockHost`:
  - the file leaves the listing;
  - requests answer `FileGone`;
  - the tail ends with `TailEnded { FileGone }`;
  - the index memory is released.
- **Search paging is stable while the file grows:** page 1, append, page 2 → no repeats, no gaps.
- **A tail subscriber gets new entries already grouped:** the same group ids as a rescan.
- **Rotation:** the tail ends with `Rotated { next }`.
- **An invalid regex** answers `BadPattern`, no panic.
- **A redaction probe** (`password=a`, `password=b`, …) gives identical results for every guess.
- **The prefilter never changes results:** a proptest compares prefiltered search with a plain scan of the redacted entries.
- **Golden tests** (insta) of timeline pages for the #10 fixtures, with folds and milestones.
- **`Indexing`** while a large generated RPT builds. Other files answer meanwhile.
- **LRU:** over the cap, the least recently used old index is dropped and rebuilt on demand; current files are never dropped.
- **Benchmark:** search over a generated 1 GB RPT. A literal search of the whole file fits in the 2 s limit on the CI runner (gated like #11's bench).

## Left to the builder

- Module split inside `crates/core/src/logs/{queries,search,tail}.rs` and `crates/agent/src/handlers/logs.rs` (the issue's file list), and the registry's types.
- The `MissionLoaded` marker.
- The "about 1 s" wait before `Indexing`.
- Whether the monitor's follower and the updater share a read.
- The prefilter's exact safety rules.
- Deferred minors from #11 that touch serving (commented on #12): the Space-Saving error bound on the wire, `groups()` cloning stats, the `EntryParser` clone before `finish`, `first`/`last` by entry order. Each is either fixed here or left with a note.

## Amendment: protocol 1.4

For tss-page's log reader (tss-page #129). Additive: every new field is `#[serde(default)]` or a new variant, so a 1.3 page keeps working. Tag `protocol-v1.4.0` when the owner says so.

A 1.3 agent answers the new requests (`Entries`, `Milestones`) with `Unsupported`. It does not reject the new Timeline fields, though: it ignores `direction`, `anchor` and `before` and answers the forward page from `page.cursor`. So the page must check the agent's minor version before it sends them.

### Cursor semantics

For Timeline, Expand and Entries the `Page.cursor` is an entry index. A forward cursor is the first entry of the page. A backward cursor is the entry the page ends before. The Search cursor stays opaque. `TimelinePage.next` and `prev` are cursors of this kind. Both are the start of a row, so paging never cuts a fold or a milestone.

### Timeline

- **`direction: Direction`** (`Forward` by default, or `Backward`). `Backward` ends right before `page.cursor`, or at the end of the file without a cursor. Ignored with an `anchor`. Paging back from the end and paging forward from the start show every visible entry and every milestone exactly once, in the same rows.
- **`anchor: Option<Anchor>`** centres the page on a place, instead of starting at `page.cursor`:
  - `Anchor::Index { index }`: the entry with that index.
  - `Anchor::Time { at }`: the first entry at or after that time. On a sparse index the answer is exact: the agent reads the checkpoint block.
  - If the anchor lies inside a folded run, or on a hidden entry, the anchor's row is the run from the anchor on, or the next visible row.
  - An anchor at or past the end, or one with nothing visible from it on (a filter hides the file's tail), gives the last full page, with no `anchor_row`.
- **`before: u32`** is the number of rows of context before the anchor's row, within `page.limit`. Ignored without an `anchor`. The anchor's row always fits.
- **`TimelinePage.prev: Option<u64>`** is the cursor for the page before this one (use it with `Backward`). `None` at the start of the file. An empty page past the end still gets `prev`, so the reader can go back from there.
- **`TimelinePage.bounds: Option<(u64, u64)>`** is the file's first and last entry index. `None` for an empty file.
- **`TimelinePage.anchor_row: Option<u32>`** is the position in `rows` of the row holding the anchor. `None` without an anchor, or when nothing shows from the anchor on.
- **Frame budget.** A page over the frame budget is cut by whole rows. A forward page drops rows from the end, and `next` is the first dropped row. A backward page drops rows from the front, and `prev` is the first kept row, so the rows nearest the cursor stay. An anchored page drops the rows before the anchor first, and never drops the anchor's row.
- **`TimelineRow::Folded.template` and `severity`** carry the group's template and severity, so the page needs no group lookup per fold. Absent in a 1.3 answer.
- **`PatternGroup.first_index` and `last_index`** are the entry indices of the group's first and last entry. They let the page jump to a group in the timeline with an `Anchor::Index`.

### Entries and Milestones

- **`Entries { log, from, to, page }`** answers `Response::Expanded`: the entries with index in `from..=to`, paged. It is a plain range read, ungrouped and unfiltered. A range with `from > to`, or past the end, gives an empty page with `next None`. A range that reaches past the end stops at the last entry.
- **`Milestones { log }`** answers `Response::Milestones { marks, omitted }`. Each `MilestoneMark` has the milestone, its entry `index` and its time `at`. The marks are ascending by entry, `ServerStart` first for a server's log. They are the same milestones as the timeline's milestone rows. The answer keeps as many marks from the start as fit the frame budget; `omitted` (default 0) counts those dropped from the end.

### Tail `from`

`Response::Tailing` has a new `from: Option<u64>`: the index of the first entry the subscription will push; `None` when the file has no index yet (never opened, or still indexing), and the page relies on its own gap detection.

The page reads `after+1..from` with `Entries` and drops duplicates by index. This is a ruling against the wording of the tss-page spec (§7.1 item 5), which says the tail first sends the entries after that index and then the live ones. Accepted by the owner on 2026-12-07. Same outcome, no gap, and no unbounded replay through the push channel during a log storm. A duplicate around subscribing is still possible, which is why the page drops by index.

### Errors

`LogError::Unreadable`: the file could not be opened, or its index could not be built (access denied, or a failed read while indexing). Asking again tries again. A read error on a file that is already open still answers `Timeout`, and so do a slow Problems and a slow Search.
