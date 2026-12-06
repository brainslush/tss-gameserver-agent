//! Search: entries whose **redacted** text matches a literal or a regex, filtered and paged.
//!
//! The index is walked in checkpoint blocks of [`CHECKPOINT_EVERY`] entries.
//! [`plan_blocks`] runs on the index (under its lock) and copies what a search needs, block
//! by block; [`search_blocks`] reads and parses them outside the lock.
//!
//! **The prefilter.** A block's raw bytes are scanned for the pattern's prefix literals
//! first; a block holding none of them is not parsed. It may only skip a block that
//! provably holds no hit, as every match must start with one of the literals and a literal
//! that occurs in an entry's redacted text occurs in the raw bytes, under these rules:
//!
//! 1. No prefilter (every block parsed) when the prefix literal set is infinite or empty,
//!    holds an empty literal, or any literal holds `\n` or `\r` (the text joins records with
//!    `\n`, the file may not have one there) or `*` (the redaction mask `***` is not in the
//!    raw bytes).
//! 2. A block whose raw bytes hold `password` in any ASCII case, or any non-ASCII byte, is
//!    never skipped: redaction may change its text, and lossy UTF-8 decoding and Unicode case
//!    folding make text that isn't byte for byte in the file.
//! 3. Otherwise the block is skipped when none of the literals occurs in it. A set with case
//!    variants (a case-insensitive pattern) is checked folded to ASCII case, which finds at
//!    least every occurrence of the exact set.
//!
//! Every match is confirmed on the redacted entry text, so a hidden password can't be
//! probed: a hit or miss depends only on text the page could be shown anyway.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io;
use std::sync::LazyLock;
use std::time::Instant;

use agent_protocol::{self as wire, Filter, GroupId, LogError, SearchQuery, Severity};
use memchr::memmem;
use regex::bytes::{Regex as BytesRegex, RegexBuilder as BytesRegexBuilder};
use regex::{Regex, RegexBuilder};
use regex_syntax::hir::literal::{ExtractKind, Extractor, Literal};

use super::entry::Entry;
use super::queries::{Window, Zone, encoded_len, passes, wire_entry};
use super::reader::EntryParser;
use super::redact::redact;
use super::source::{ByteSource, read_entries, read_full, resume_at};
use crate::patterns::{CHECKPOINT_EVERY, FileIndex, Located};

/// The compiled regex's size limit, in bytes.
const SIZE_LIMIT: usize = 1 << 20;
/// The deepest nesting a regex may have.
const NEST_LIMIT: u32 = 64;
/// A block longer than this is not read whole: it is parsed as a stream, without the
/// prefilter.
pub const MAX_BLOCK_BYTES: usize = 16 * 1024 * 1024;

/// Rule 2's `password`, in any ASCII case (the non-ASCII half of the rule is `is_ascii`, a
/// much faster scan than a byte class in the regex). `None` if it fails to build, and then no
/// block is ever skipped.
static NEVER_SKIP: LazyLock<Option<BytesRegex>> =
    LazyLock::new(|| BytesRegex::new(r"(?i-u)password").ok());

/// The raw-bytes check of rule 3.
#[derive(Clone, Debug)]
enum Prefilter {
    /// The literals, case as they are.
    Exact(Vec<memmem::Finder<'static>>),
    /// The literals folded to ASCII case, as one alternation.
    Folded(BytesRegex),
}

impl Prefilter {
    /// Rule 1: the prefilter of `pattern`, if its prefix literals allow one.
    fn new(pattern: &str) -> Option<Self> {
        let hir = regex_syntax::ParserBuilder::new()
            .nest_limit(NEST_LIMIT)
            .build()
            .parse(pattern)
            .ok()?;
        let seq = Extractor::new().kind(ExtractKind::Prefix).extract(&hir);
        let literals = seq.literals()?;
        let unsafe_byte = |b: &u8| matches!(b, b'\n' | b'\r' | b'*');
        if literals.is_empty()
            || literals
                .iter()
                .any(|l| l.is_empty() || l.as_bytes().iter().any(unsafe_byte))
        {
            return None;
        }
        let mut exact: Vec<&[u8]> = literals.iter().map(Literal::as_bytes).collect();
        exact.sort_unstable();
        exact.dedup();
        let mut folded: Vec<Vec<u8>> = exact.iter().map(|l| l.to_ascii_lowercase()).collect();
        folded.sort_unstable();
        folded.dedup();
        if folded.len() == exact.len() {
            return Some(Self::Exact(
                exact
                    .into_iter()
                    .map(|l| memmem::Finder::new(l).into_owned())
                    .collect(),
            ));
        }
        let mut alternation = String::from("(?i-u:");
        for (k, literal) in folded.iter().enumerate() {
            if k > 0 {
                alternation.push('|');
            }
            for b in literal {
                // `write!` to a String cannot fail.
                let _ = write!(alternation, r"\x{b:02x}");
            }
        }
        alternation.push(')');
        BytesRegexBuilder::new(&alternation)
            .size_limit(SIZE_LIMIT)
            .build()
            .ok()
            .map(Self::Folded)
    }

    /// Whether any literal occurs in `raw`.
    fn found(&self, raw: &[u8]) -> bool {
        match self {
            Self::Exact(finders) => finders.iter().any(|f| f.find(raw).is_some()),
            Self::Folded(regex) => regex.is_match(raw),
        }
    }
}

/// A compiled search query.
#[derive(Clone, Debug)]
pub struct Matcher {
    regex: Regex,
    prefilter: Option<Prefilter>,
}

impl Matcher {
    /// The query compiled: a regex, or a literal (escaped). Regexes are held to a compiled
    /// size of 1 MiB and a nesting depth of 64.
    ///
    /// # Errors
    /// [`LogError::BadPattern`] for an invalid regex or one over the limits.
    pub fn new(query: &SearchQuery) -> Result<Self, LogError> {
        let pattern = if query.regex {
            Cow::Borrowed(query.pattern.as_str())
        } else {
            Cow::Owned(regex::escape(&query.pattern))
        };
        let regex = RegexBuilder::new(&pattern)
            .size_limit(SIZE_LIMIT)
            .nest_limit(NEST_LIMIT)
            .build()
            .map_err(|e| LogError::BadPattern {
                message: e.to_string(),
            })?;
        Ok(Self {
            regex,
            prefilter: Prefilter::new(&pattern),
        })
    }

    /// Whether blocks may be skipped by their raw bytes (rule 1 allowed a prefilter).
    #[must_use]
    pub fn has_prefilter(&self) -> bool {
        self.prefilter.is_some()
    }

    /// For tests only: the same matcher without its prefilter, so every block is parsed.
    /// Not reachable by a client, which only ever gets a matcher from [`Matcher::new`].
    #[doc(hidden)]
    #[must_use]
    pub fn without_prefilter(mut self) -> Self {
        self.prefilter = None;
        self
    }

    /// For tests: whether a block of these raw bytes is skipped without parsing (rules 2
    /// and 3).
    #[doc(hidden)]
    #[must_use]
    pub fn prefilter_skips(&self, raw: &[u8]) -> bool {
        let Some(prefilter) = &self.prefilter else {
            return false;
        };
        let Some(never) = &*NEVER_SKIP else {
            return false;
        };
        raw.is_ascii() && !never.is_match(raw) && !prefilter.found(raw)
    }
}

/// One checkpoint block of at most [`CHECKPOINT_EVERY`] entries, copied from the index.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Block {
    /// The block's first entry to search: a checkpoint's, or the cursor inside its block.
    pub first_index: u64,
    /// Where `first_index` is.
    pub at: Located,
    /// The byte offset the parse starts at (`at`'s).
    pub start: u64,
    /// The byte offset of the next block's first entry; `u64::MAX` for the last block: to
    /// the file's current end.
    pub end: u64,
    /// The groups of entries `first_index..first_index + groups.len()`.
    pub groups: Vec<GroupId>,
}

/// The blocks to search, copied from the index.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SearchPlan {
    pub blocks: Vec<Block>,
    /// The severity of every group passing the filter's groups and severities. An entry of
    /// any other group is never a hit.
    pub severities: BTreeMap<GroupId, Severity>,
    /// The file's line-ending flag ([`FileIndex::crlf`]).
    pub crlf: bool,
    /// Where the next plan starts when this one stopped at `max_blocks`; `None` when it
    /// reaches the end of what the index holds.
    pub next: Option<u64>,
}

/// Plans up to `max_blocks` blocks from entry `cursor` on (run it under the lock: it only
/// copies). Skips blocks without an entry of a group passing the filter, and blocks wholly
/// outside the time range by their checkpoints' times.
#[must_use]
pub fn plan_blocks(
    index: &FileIndex,
    filter: &Filter,
    cursor: u64,
    zone: Zone,
    max_blocks: usize,
) -> SearchPlan {
    let range = Window::new(filter, zone).blocks(index);
    let checkpoints = index.checkpoints();
    let mut verdicts: BTreeMap<GroupId, Option<Severity>> = BTreeMap::new();
    let mut verdict = |g: GroupId| {
        *verdicts.entry(g).or_insert_with(|| {
            index
                .severity(g)
                .filter(|&severity| passes(filter, g, severity))
        })
    };
    let mut plan = SearchPlan {
        blocks: Vec::new(),
        severities: BTreeMap::new(),
        crlf: index.crlf(),
        next: None,
    };
    let mut start = cursor.max(range.start);
    while start < range.end {
        if plan.blocks.len() >= max_blocks {
            plan.next = Some(start);
            break;
        }
        let k = start / CHECKPOINT_EVERY;
        let stop = (k + 1).saturating_mul(CHECKPOINT_EVERY).min(range.end);
        let groups = index.groups_in(start..stop);
        let mut any = false;
        for &g in groups {
            if let Some(severity) = verdict(g) {
                plan.severities.insert(g, severity);
                any = true;
            }
        }
        if any {
            let Some(at) = index.locate(start) else {
                // Not reached: `groups` holds entry `start`. Never pass over entries.
                plan.next = Some(start);
                break;
            };
            let begin = match at {
                Located::Dense { offset, .. } => offset,
                Located::Sparse { from, .. } => from.offset,
            };
            let end = usize::try_from(k + 1)
                .ok()
                .and_then(|k| checkpoints.get(k))
                .map_or(u64::MAX, |c| c.offset);
            plan.blocks.push(Block {
                first_index: start,
                at,
                start: begin,
                end,
                groups: groups.to_vec(),
            });
        }
        start = stop;
    }
    plan
}

/// One turn of a search: what [`search_blocks`] found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SearchTurn {
    /// The hits, redacted, ascending.
    pub hits: Vec<wire::Entry>,
    /// Where to go on from: the first entry not searched, or the plan's `next`.
    pub next: Option<u64>,
    /// The turn stopped before the end of the plan (hits, budget or deadline).
    pub truncated: bool,
    /// The encoded size of the page's hits so far (a JSON array, brackets and commas
    /// included): pass it as the next turn's `page_used`.
    pub used: usize,
}

/// Searches the planned blocks from entry `cursor` on (outside the lock), as one turn of a
/// page: `page_used` is what earlier turns' hits take ([`SearchTurn::used`]), 0 for a new
/// page; `budget` is the whole page's.
///
/// - Stops after `hits_left` hits; before a hit that would take the page's encoded hits past
///   `budget` (the first hit of an empty page is always taken, so a page never comes back
///   empty for want of room); and at `deadline`, checked between blocks. Then `next` is the
///   first entry not searched (a block's first entry at the deadline, maybe one inside a
///   block for the hits and the budget; [`plan_blocks`] takes either as its cursor) and
///   `truncated` is set.
/// - Having searched every block, `next` is the plan's.
///
/// The caller:
/// - checks the deadline between turns too: the first block of every turn is searched
///   whatever the time, so each turn makes progress;
/// - holds, per turn, at most about [`MAX_BLOCK_BYTES`] of raw bytes and one block of
///   entries ([`CHECKPOINT_EVERY`], each at most [`MAX_TEXT`](super::MAX_TEXT) of text);
/// - should know that an entry still open at the file's end (the index's last) can gain a
///   continuation line after a cursor passed it: a search page shows it as it was.
///
/// # Errors
/// When the source fails; [`io::ErrorKind::UnexpectedEof`] when the file holds fewer
/// entries than the index planned (it was cut or replaced since): the file is gone.
#[expect(
    clippy::too_many_arguments,
    reason = "the search's inputs and its three limits"
)]
pub fn search_blocks(
    src: &mut impl ByteSource,
    plan: &SearchPlan,
    m: &Matcher,
    filter: &Filter,
    cursor: u64,
    zone: Zone,
    deadline: Instant,
    hits_left: usize,
    page_used: usize,
    budget: usize,
) -> io::Result<SearchTurn> {
    let window = Window::new(filter, zone);
    let mut turn = SearchTurn {
        hits: Vec::new(),
        next: plan.next,
        truncated: false,
        used: page_used,
    };
    let stopped = |mut turn: SearchTurn, next: u64| {
        turn.next = Some(next);
        turn.truncated = true;
        Ok(turn)
    };
    for (k, block) in plan.blocks.iter().enumerate() {
        let stop = block.first_index + block.groups.len() as u64;
        let first = block.first_index.max(cursor);
        if first >= stop {
            continue;
        }
        if turn.hits.len() >= hits_left || (k > 0 && Instant::now() >= deadline) {
            return stopped(turn, first);
        }
        let Some(entries) = block_entries(src, block, plan.crlf, m)? else {
            continue;
        };
        let read = entries
            .iter()
            .filter(|(i, _)| (first..stop).contains(i))
            .count();
        if (read as u64) < stop - first {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "the log file holds fewer entries than its index",
            ));
        }
        for (i, entry) in entries {
            if i < first {
                continue;
            }
            let Some(&g) = usize::try_from(i - block.first_index)
                .ok()
                .and_then(|j| block.groups.get(j))
            else {
                break;
            };
            let Some(&severity) = plan.severities.get(&g) else {
                continue;
            };
            if !window.contains(entry.at) {
                continue;
            }
            let text = redact(&entry.text);
            if !m.regex.is_match(&text) {
                continue;
            }
            let mut hit = wire_entry(i, &entry, g, severity, zone);
            if let Cow::Owned(text) = text {
                hit.text = text;
            }
            // `[` and `]` around the first hit, a comma before every other.
            let empty = turn.used == 0;
            let size = encoded_len(&hit).saturating_add(if empty { 2 } else { 1 });
            if !empty && turn.used.saturating_add(size) > budget {
                return stopped(turn, i);
            }
            turn.used = turn.used.saturating_add(size);
            turn.hits.push(hit);
            if turn.hits.len() >= hits_left {
                return stopped(turn, i + 1);
            }
        }
    }
    Ok(turn)
}

/// The block's entries, each with its index; `None` when the prefilter skips the block.
fn block_entries(
    src: &mut impl ByteSource,
    block: &Block,
    crlf: bool,
    m: &Matcher,
) -> io::Result<Option<Vec<(u64, Entry)>>> {
    let stop = block.first_index + block.groups.len() as u64;
    let end = block.end.min(src.len()?);
    let size = usize::try_from(end.saturating_sub(block.start)).unwrap_or(usize::MAX);
    if size > MAX_BLOCK_BYTES {
        let wanted: Vec<u64> = (block.first_index..stop).collect();
        return read_entries(src, block.at, block.first_index, &wanted, crlf).map(Some);
    }
    let mut raw = vec![0; size];
    let n = read_full(src, block.start, &mut raw)?;
    raw.truncate(n);
    if m.prefilter_skips(&raw) {
        return Ok(None);
    }
    let (point, from) = resume_at(block.at, block.first_index, crlf);
    debug_assert_eq!(
        point.offset, block.start,
        "a block starts where its parse does"
    );
    let mut parser = EntryParser::resume(point);
    let mut entries = parser.feed(&raw);
    if from + (entries.len() as u64) < stop {
        // The block's last entry ends where the next block starts.
        entries.extend(parser.finish());
    }
    Ok(Some(
        (from..)
            .zip(entries)
            .skip_while(|(i, _)| *i < block.first_index)
            .take_while(|(i, _)| *i < stop)
            .collect(),
    ))
}
