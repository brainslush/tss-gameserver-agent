# G10 Log files and entry parser: design

Issue: #10. Parent: `2026-12-04-gameserver-panel-design.md` (tss-page) §7.3 "Addressing", "Reading", "Entries, not lines", "Redaction safety net"; handoff §8.3 (RPT format), §8.5 (console log), §8.6 (serving logs). Builds on #5 (inference: `rpt_glob`, console-log pattern), #6/#7 (`HostBackend::list_dir`, `open_shared`), #9 (`rpt::{split_stamp, LineClock, rpt_files, current_rpt}`). Feeds #11 (pattern engine: groups and severity per entry) and #12 (queries, tail).

## Intent

Mission makers and admins read server and HC logs in tss-page. Under the pattern view and the timeline there has to be a layer that (1) says which log files a service has, (2) turns a file id from the page back into a file without ever letting the page name a path, and (3) turns the bytes of a file into **entries**: one timestamped event with its continuation lines, or one whole script-error block. Every count the panel shows later is a count of these entries, so the parser decides what "one error" is.

The owner prefers streaming designs. The parser is a **push parser**: bytes go in, finished entries come out. The same code runs the first pass over a large file and the live tail of a growing one, so a re-read and a live view can't disagree.

## Goals

### 1. Log listing per service (`core/src/logs/addressing.rs`)

- A `LogSource` per service and `LogKind`: its directory (the profiles dir from `discovered.toml`) and a name matcher.
  - `Rpt`: the service's `rpt_glob` (case-insensitive, as `rpt_files` already does); only names with a run time (`name_time`).
  - `Console` (servers with a `console_log` pattern only): `<stem>_<pid>.log`, i.e. the pattern's `<pid>` stands for one or more ASCII digits, case-insensitive. A service without a console-log pattern has no console files.
- `list(source, entries) -> Vec<LogFile>` from a host listing: only **plain files** (no directories, no links or junctions, see 4), only names the matcher accepts, never a name ending in `.cfg` (belt and braces). `LogFile { id: FileId, size, modified, created, current: bool }`. Names that aren't valid `FileId`s are skipped.
- **Current file:**
  - RPT: the existing `current_rpt` (game-process start ±2 s, else the newest named after it; with no known start, the newest).
  - Console: `<stem>_<game pid>.log` when the game process is known, else none.
- **Resolving a `FileId`:** exact, case-sensitive match against a name in a **fresh** listing of that source; anything else is `NotFound` (protocol `LogError::NotFound`). The path is `dir.join(name)`. The id is never parsed as a path: `..`, absolute paths, `\\?\`, `C:`, a name that differs only in case, a name of a link, or a `.cfg` file all fail the same way, before any file-system access other than the directory listing itself (Review Focus 3 of the issue plan).
- The `WinPath::join` follow-up from #6: also reject names ending in `.` or space (Windows strips them, so two spellings would reach one file).

### 2. Entries (`core/src/logs/entry.rs`)

```text
Entry {
    range: Range<u64>,          // byte offsets in the file, line ends included
    at: Option<LocalSecs>,      // local time of the first line; None for the header
    kind: EntryKind,
    text: String,               // see "Entry text" below
    truncated: bool,            // text was capped; `range` still covers the whole entry
}
EntryKind {
    Header,                     // everything before the first timestamped line (RPT `=====` block)
    Line,                       // a timestamped line plus its continuation lines
    ScriptError(ScriptError),
}
ScriptError {
    expression: String,         // inside `Error in expression <…>`, soft breaks kept as '\n'
    position: Option<String>,   // inside `Error position: <…>`
    message: String,            // after `Error `; may be empty
    file: Option<String>,       // from `File <path>..., line <n>`
    line: Option<u32>,
}
```

**Entry text** (*my call*): the entry's records joined with `\n`, soft breaks also as `\n`, each record **without its timestamp** (the time is in `at`; inner stamps of a script-error block are always the same second in the samples and would only leak into #11's templates). Leading indentation after the stamp is kept (`  Error position: …`). Redacted (5), UTF-8 lossy. The `Header` keeps its text as is, apart from redaction.

Group and severity are #11's; this layer has none. The protocol's `Entry` (with `group`, `severity`, `UnixMillis`) is built from this one later; the protocol does not change in #10.

### 3. The streaming parser (`core/src/logs/reader.rs`)

`EntryParser::new(anchor)` for a parse from byte 0; `EntryParser::resume(ResumePoint)` to start at an entry boundary inside a file (*my call*, because #11 keeps a sparse offset table for large files and #12 pages from stored offsets). `ResumePoint { offset, at: Option<LocalSecs>, crlf: bool }` is taken from an entry the parser produced (`Entry::resume_point()`); `range`s then count from `offset`. `feed(&mut self, bytes) -> Vec<Entry>` (finished entries only); `pending(&self) -> Option<Entry>` (a view of the unfinished last entry, for #12's tail); `finish(self) -> Option<Entry>` (end of file: the last entry is final).

**Records, not lines.** Observed on a real client RPT (`fixtures/arma/script-errors.rpt.excerpt`, generated by the owner on 2026-12-05): Arma ends every log line with **CRLF**, but a script error quotes the script's code with the script's own line breaks, which are **bare LF**:

```text
21:31:35 Error in expression < = 1;␊
if (_a == 1) then {␊
diag_log str (_undefinedThing + 1);␊
};␊
>␍␊
21:31:35   Error position: <_undefinedThing + 1);␊
};␊
>␍␊
21:31:35   Error Undefined variable in expression: _undefinedthing␍␊
21:31:35 File C:\…\error_generator.VR\e1_undefined.sqf..., line 4␍␊
```

- So a **record** ends at CRLF. A bare LF inside a record is a soft break: never the start of a new entry, even if the next bytes look like a timestamp.
- A file whose first line ends in a bare LF is an LF file: every LF ends a record. (No such Arma file has been seen; this keeps hand-edited or converted files readable.)
- A leading UTF-8 BOM is skipped (console logs have one); `range` still counts it.
- Invalid UTF-8 becomes U+FFFD per record; never an error.

**Entry rules**, per record after `split_stamp`:

1. Before the first timestamped record: all records form one `Header` entry.
2. A timestamped record starts a new entry, except as in 4.
3. A record without a timestamp is a continuation of the current entry (` ➥ Context: …`, the console log's `class Session { … }` block, a diagnostics line without a stamp).
4. **Script-error block.** A record whose text starts with `Error in expression <` starts a block. The next timestamped records join it while they match, in this order, each optional:
   `  Error position: <…>`, then `  Error <message>` (message may be empty: `  Error ` is real), then `File <path>..., line <n>`. The first record that doesn't match ends the block and is handled normally. Continuation records (no stamp) inside the block also join it. Observed forms (all now fixtures):
   - console-evaluated code: expression, position, message, **no `File` line** (16,335 blocks in the owner's client RPTs);
   - script files: all four parts, with the code over several soft-broken lines, including the `#line` path remnant at the start of the excerpt (`<or.VR\e4_syntax.sqf"`);
   - messages seen: `Undefined variable in expression: _x` (variable lowercased), `Generic error in expression`, `Missing ]`, `Suspending not allowed in this context`, `Type String, expected Object`, `2 elements provided, 3 expected`, empty.
5. An entry's `at` is its first record's time.

**Dates** (`LineClock` from #9 does the rollover: the next day when the time of day goes back by more than an hour; a full timestamp sets the date):
- RPT: the header's `Current time:  YYYY/MM/DD HH:MM:SS` when present, else the file name's run time.
- Console log: the file's **creation time** (local), which is when the run started; its lines carry only `HH:MM:SS`. (Handoff §8.5 suggested mtime; mtime is the end of the run, and runs last days.)
- `anchor: Option<LocalSecs>`; without one, `at` is `None` until the first full timestamp.
- Conversion to UTC stays with the caller (`time::to_utc` with the host offset), as today.

**Size limits** (builder's call, stated): an entry's `text` is capped at 64 KiB (`truncated = true`; `range` still covers all of it, so the raw download shows everything). A record that has no CRLF after 1 MiB is ended there, so memory stays bounded on a broken file. The parser holds at most one pending entry.

### 4. Links and junctions (`agent-host`)

- `DirEntry` gains `kind: EntryKind { File, Dir, Link }` and `created: SystemTime`. `Link` = any reparse point (symlink, junction, mount point, other). Windows: from the directory listing's attributes (`FILE_ATTRIBUTE_REPARSE_POINT`, `FILE_ATTRIBUTE_DIRECTORY`); `std::fs::symlink_metadata` gives them without following.
- `open_shared` opens with `FILE_FLAG_OPEN_REPARSE_POINT` and refuses a handle whose attributes show a reparse point (`AccessDenied`). That closes the gap where a file is swapped for a link between listing and open.
- `MockHost`: listings can contain links and directories (a test can place a "junction" named like an RPT); `open_shared` refuses them the same way.
- The profiles directory itself comes from `discovered.toml`, written by an admin; it isn't checked for being a link.

### 5. Redaction (`core/src/logs/redact.rs`)

`redact(&str) -> Cow<str>`, applied to every entry's `text` and to the `ScriptError` fields before they leave the parser, so everything downstream (#11 samples, #12 search hits) is already scrubbed:
- `-password=<value>` (value up to whitespace, or a quoted value) → `-password=***`; any case.
- Config style (*my call*): a key that **contains** `password` (any case: `password`, `passwordAdmin`, `serverCommandPassword`, also SQF `_password`), then `=`, then the value up to `;`, a line or soft break, or the end of the record → the key is kept and the value becomes `***` (`passwordAdmin = ***;`). Scrubbing a script variable called `_password` in a script-error excerpt is accepted: a safety net that's too wide only blanks a value, one that's too narrow leaks.
- Arma already masks the HC's `-password=` in the RPT header (handoff §8.3), so on real files this is a safety net; the tests feed unmasked text.
- #12's raw-range download and raw search must apply the same function per record; noted there.

## Non-goals

- Groups, severity, Drain, folding (#11). Queries, paging, search, tail subscriptions, watching growth (#12).
- Changing the protocol.
- Replacing #9's marker follower (`agent/src/monitor/follow.rs`, which splits on every LF). It only looks for markers, which never sit inside script code. #12 may move it onto this parser.
- Masking personal data (parent design: non-goal).

## Anti-goals

- A path or path fragment from the client reaching the file system.
- An entry boundary that depends on how the bytes were chunked (tail vs re-read): the parser's output must be identical for any split of the input.
- A lost line: every byte of the file belongs to exactly one entry's `range`.
- A panic or an error on bad bytes.
- A password in any entry text.

## Testing

- **Golden** (insta, new dev-dependency): `fixtures/arma/server.rpt.excerpt`, `hc.rpt.excerpt`, `console-log.sample`, and two new fixtures:
  - `fixtures/arma/script-errors.rpt.excerpt`: from the owner's generated client RPT (`Arma3_x64_2026-12-05_21-27-07.rpt`): all seven cases, the storm cut to 3 blocks, the Windows user name replaced. Bytes kept exactly (CRLF and bare LF).
  - `fixtures/arma/console-errors.rpt.excerpt`: console-evaluated blocks from the owner's client RPTs (`2026-11-30`, `2026-12-04`), player names replaced, including the empty-message form.
  - Both get a `#` comment header like the other fixtures; the parser tests strip it as they do today.
- **Header redaction:** the RPT header line 3 with an unmasked `-password=secret` is redacted (issue acceptance).
- **Review Focus 3 (path tricks):** `..`, `..\x.rpt`, `C:\Windows\win.ini`, `\\?\C:\x.rpt`, `Server.cfg`, a case-variant of a listed name, a listed `Link` named like an RPT → all `NotFound`, and the mock records no open.
- **Review Focus 4 (midnight):** an HC file with short stamps only, `23:59:58 a` then `0:00:03 b` → `b` is dated the next day; also across two midnights.
- **Soft breaks:** a code line inside a block that looks like a timestamp (`12:00:00 x` after a bare LF) doesn't start an entry.
- **proptest:**
  - never panics on arbitrary bytes;
  - any chunking of the input gives the same entries as one `feed` (plus `finish`);
  - the entry ranges are contiguous and cover the input exactly;
  - resuming at any entry boundary gives the same entries from there on as the full parse.
- Host: Windows test that a junction in a temp dir is listed as `Link` and `open_shared` on it is refused; mock tests for the same.

## Left to the builder

Module layout beyond the issue's file list (the existing `rpt.rs` stays and is reused, not moved); exact type names; the console-log name matcher's implementation; how `pending()` is computed cheaply.
