//! The per-file index: per entry its offset, group and time; per group exact counts, first
//! and last seen, 5-minute buckets, samples and the most common placeholder values.

use std::collections::BTreeMap;
use std::mem::size_of;
use std::ops::Range;
use std::sync::LazyLock;

use agent_protocol::{GroupId, Milestone, PlaceholderValues, Severity};
use regex::Regex;

use crate::logs::{Entry, EntryKind, EntryParser, LineMasker, ResumePoint};
use crate::time::LocalSecs;

use super::config::PatternsConfig;
use super::grouper::{Classified, Grouper};
use super::topk::TopK;

/// The width of a time bucket, in seconds.
pub const BUCKET_SECS: i64 = 300;
/// Samples kept per group.
pub const SAMPLES: usize = 5;
/// The longest sample text, in bytes.
pub const SAMPLE_BYTES: usize = 1024;
/// A checkpoint is kept for every this many entries (entry 0, 1024, …).
pub const CHECKPOINT_EVERY: u64 = 1024;

/// While dense, the memory budget is checked again after this many entries, or after as
/// many entries as there are groups if that is more: measuring it walks every group, so
/// the walks cost O(1) per entry, amortised. Both are functions of the entries alone, so
/// the switch point never depends on how the entries were pushed.
const BUDGET_CHECK_EVERY: u64 = 64;

/// Counters per placeholder.
const TOP_K: usize = 16;
/// Values reported per placeholder.
const TOP_VALUES: usize = 5;
/// An estimate of one bucket's share of its map, node overhead included.
const BUCKET_BYTES: usize = 2 * size_of::<(i64, u32)>();

/// The pattern milestones (handoff §8.4), matched on an entry's first line, redacted.
/// `ServerStart` is not a pattern: the timeline adds it for a server's file.
static LISTENING: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^Initializing Steam server - Game Port:").ok());
static IN_BROWSER: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^Connected to Steam servers").ok());
static CLEAN_SHUTDOWN: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^Memory should be free now\.").ok());
/// Arma's `Starting mission:` block (the mission file, world and directory follow).
static MISSION_LOADED: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^Starting mission:").ok());

/// The milestone `entry` marks, if any.
fn milestone(entry: &Entry) -> Option<Milestone> {
    if !matches!(entry.kind, EntryKind::Line) {
        return None;
    }
    let first = entry.text.split('\n').next().unwrap_or_default();
    // Every marker starts with one of these letters: most entries skip the regexes.
    let (regex, milestone) = match first.as_bytes().first()? {
        b'I' => (&LISTENING, Milestone::Listening),
        b'C' => (&IN_BROWSER, Milestone::InBrowser),
        b'M' => (&CLEAN_SHUTDOWN, Milestone::CleanShutdown),
        b'S' => (&MISSION_LOADED, Milestone::MissionLoaded),
        _ => return None,
    };
    regex
        .as_ref()
        .is_some_and(|r| r.is_match(first))
        .then_some(milestone)
}

/// One sample entry of a group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sample {
    /// The entry's index in the file.
    pub index: u64,
    /// The entry's text, cut to [`SAMPLE_BYTES`] at a char boundary.
    pub text: String,
}

/// What the index knows about one group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupStats {
    pub id: GroupId,
    /// The template now; it widens as entries come in.
    pub template: String,
    pub severity: Severity,
    /// Exact.
    pub count: u64,
    /// The time of the group's first entry with a time.
    pub first: Option<LocalSecs>,
    /// The time of the group's last entry with a time.
    pub last: Option<LocalSecs>,
    /// Exact: the index of the group's first entry.
    pub first_index: u64,
    /// Exact: the index of the group's last entry.
    pub last_index: u64,
    /// Entries with a time per bucket; the key is the local time divided by [`BUCKET_SECS`].
    pub buckets: BTreeMap<i64, u32>,
    /// The first [`SAMPLES`] distinct texts.
    pub samples: Vec<Sample>,
    /// The top 5 values of each placeholder, in template order.
    pub values: Vec<PlaceholderValues>,
}

/// Where an entry is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Located {
    /// The entry starts at `offset`; a parse resumed there with `at` as its anchor dates the
    /// entries as the first parse did. `at` is the entry's time, except for the first entry,
    /// where it is the anchor the file was read with (an undated header has no time of its
    /// own, but dates the short timestamps after it). `masker`: what the lines before the
    /// entry left, so the parse masks as the first one did.
    Dense {
        offset: u64,
        at: Option<LocalSecs>,
        masker: LineMasker,
    },
    /// The entry is found by resuming the parser at `from`, the entry `from_index`, and
    /// parsing on.
    Sparse { from: ResumePoint, from_index: u64 },
}

/// The running stats of one group.
struct Stats {
    count: u64,
    first: Option<LocalSecs>,
    last: Option<LocalSecs>,
    first_index: u64,
    last_index: u64,
    buckets: BTreeMap<i64, u32>,
    samples: Vec<Sample>,
    /// One per placeholder of the template.
    values: Vec<TopK>,
}

impl Stats {
    fn new() -> Self {
        Self {
            count: 0,
            first: None,
            last: None,
            first_index: 0,
            last_index: 0,
            buckets: BTreeMap::new(),
            samples: Vec::new(),
            values: Vec::new(),
        }
    }

    fn add(&mut self, index: u64, entry: &Entry, classified: &Classified) {
        for w in &classified.widened {
            let mut top = TopK::new(TOP_K);
            if self.count > 0 {
                // A collapsed placeholder's old token is a template fragment (`Type_<*>`),
                // not a value seen, so its count is not exact; a constant's is.
                if w.merged > 0 {
                    top.add_inexact(&w.old, self.count);
                } else {
                    top.add(&w.old, self.count);
                }
            }
            // The grouper keeps one counter per placeholder, so this never clamps.
            debug_assert!(
                w.ordinal + w.merged <= self.values.len(),
                "a widened position past the counters: {w:?}, {} counters",
                self.values.len()
            );
            let end = (w.ordinal + w.merged).min(self.values.len());
            let start = w.ordinal.min(end);
            self.values.splice(start..end, [top]);
        }
        if self.values.len() < classified.values.len() {
            self.values
                .resize_with(classified.values.len(), || TopK::new(TOP_K));
        }
        for (top, value) in self.values.iter_mut().zip(&classified.values) {
            top.add(value, 1);
        }
        if self.count == 0 {
            self.first_index = index;
        }
        self.last_index = index;
        self.count += 1;
        if let Some(at) = entry.at {
            self.first.get_or_insert(at);
            self.last = Some(at);
            let bucket = self
                .buckets
                .entry(at.0.div_euclid(BUCKET_SECS))
                .or_insert(0);
            *bucket = bucket.saturating_add(1);
        }
        if self.samples.len() < SAMPLES {
            let text = cut(&entry.text, SAMPLE_BYTES);
            if !self.samples.iter().any(|s| s.text == text) {
                self.samples.push(Sample {
                    index,
                    text: text.to_owned(),
                });
            }
        }
    }

    fn approx_bytes(&self) -> usize {
        size_of::<Self>()
            + self.buckets.len() * BUCKET_BYTES
            + self.samples.capacity() * size_of::<Sample>()
            + self
                .samples
                .iter()
                .map(|s| s.text.capacity())
                .sum::<usize>()
            + self.values.capacity() * size_of::<TopK>()
            + self.values.iter().map(TopK::approx_bytes).sum::<usize>()
    }
}

/// `text` cut to at most `max` bytes at a char boundary.
pub(crate) fn cut(text: &str, max: usize) -> &str {
    if text.len() <= max {
        return text;
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// The index of one log file, fed its entries in order as the parser emits them. Feeding
/// them in any number of [`push`](Self::push) calls gives the same index.
pub struct FileIndex {
    grouper: Grouper,
    /// Per entry: its first byte, its group and its time.
    offsets: Vec<u64>,
    groups: Vec<GroupId>,
    times: Vec<Option<LocalSecs>>,
    /// The resume point of entry `k * CHECKPOINT_EVERY`, per `k`.
    checkpoints: Vec<ResumePoint>,
    /// The entries whose masker is not clean (a password value may start them), with it,
    /// ascending. Rare, so kept in sparse mode too.
    masked_starts: Vec<(u64, LineMasker)>,
    /// Per group id.
    stats: Vec<Stats>,
    /// The pattern milestones, by entry index, ascending.
    milestones: Vec<(u64, Milestone)>,
    /// The memory budget, in bytes. A soft bound: the group id array keeps growing, 4 bytes
    /// per entry, after the switch to sparse mode.
    memory_bytes: usize,
    /// Over the budget: `offsets` and `times` are dropped for good.
    sparse: bool,
    /// The entry index of the next budget check.
    next_budget_check: u64,
    /// The number of groups seen by each budget walk, summed: the walks' total cost.
    #[cfg(test)]
    walked_groups: usize,
}

impl FileIndex {
    #[must_use]
    pub fn new(config: &PatternsConfig) -> Self {
        Self {
            grouper: Grouper::new(config),
            offsets: Vec::new(),
            groups: Vec::new(),
            times: Vec::new(),
            checkpoints: Vec::new(),
            masked_starts: Vec::new(),
            stats: Vec::new(),
            milestones: Vec::new(),
            memory_bytes: config.memory_bytes(),
            sparse: false,
            next_budget_check: 0,
            #[cfg(test)]
            walked_groups: 0,
        }
    }

    /// Adds entries `parser` just emitted (from feed or finish), in order.
    pub fn push(&mut self, entries: &[Entry], parser: &EntryParser) {
        self.groups.reserve(entries.len());
        if !self.sparse {
            self.offsets.reserve(entries.len());
            self.times.reserve(entries.len());
        }
        for entry in entries {
            let index = self.len();
            if index.is_multiple_of(CHECKPOINT_EVERY) {
                self.checkpoints.push(parser.resume_point(entry));
            }
            let classified = self.grouper.classify(entry);
            let g = usize::try_from(classified.group.get()).unwrap_or(usize::MAX);
            if g >= self.stats.len() {
                self.stats.resize_with(g + 1, Stats::new);
            }
            self.stats[g].add(index, entry, &classified);
            self.groups.push(classified.group);
            if !entry.masker.is_clean() {
                self.masked_starts.push((index, entry.masker));
            }
            if let Some(m) = milestone(entry) {
                self.milestones.push((index, m));
            }
            if !self.sparse {
                self.offsets.push(entry.range.start);
                self.times.push(entry.at);
                if index == self.next_budget_check {
                    let groups = u64::try_from(self.stats.len()).unwrap_or(u64::MAX);
                    self.next_budget_check = index.saturating_add(groups.max(BUDGET_CHECK_EVERY));
                    if self.dense_bytes() > self.memory_bytes {
                        self.make_sparse();
                    }
                }
            }
        }
    }

    /// Drops the offsets and times, and frees them, for good: the index goes on in sparse
    /// mode. The group ids stay: they are never re-derived, as a fresh classification could
    /// differ from the one made then. Called when the index passes its own budget, and by
    /// the owner of several indexes to keep them under a shared cap.
    pub fn make_sparse(&mut self) {
        self.sparse = true;
        self.offsets = Vec::new();
        self.times = Vec::new();
    }

    /// Frees the spare capacity of the per-entry vectors, so [`approx_bytes`](Self::approx_bytes)
    /// (which counts what is allocated) matches what is held. For an index that no longer
    /// grows: a finished file's, or one just made sparse.
    pub fn shrink_to_fit(&mut self) {
        self.offsets.shrink_to_fit();
        self.groups.shrink_to_fit();
        self.times.shrink_to_fit();
        self.checkpoints.shrink_to_fit();
        self.masked_starts.shrink_to_fit();
        self.milestones.shrink_to_fit();
    }

    /// The number of entries indexed.
    #[must_use]
    pub fn len(&self) -> u64 {
        self.groups.len() as u64
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.groups.is_empty()
    }

    /// Every group, by id.
    #[must_use]
    pub fn groups(&self) -> Vec<GroupStats> {
        self.stats
            .iter()
            .zip(0u32..)
            .map(|(s, i)| {
                let id = GroupId::new(i);
                GroupStats {
                    id,
                    template: self.grouper.template(id),
                    severity: self.grouper.severity(id),
                    count: s.count,
                    first: s.first,
                    last: s.last,
                    first_index: s.first_index,
                    last_index: s.last_index,
                    buckets: s.buckets.clone(),
                    samples: s.samples.clone(),
                    values: s
                        .values
                        .iter()
                        .zip(0u32..)
                        .map(|(top, position)| PlaceholderValues {
                            position,
                            top: top.top(TOP_VALUES),
                        })
                        .collect(),
                }
            })
            .collect()
    }

    /// Every group with an entry, with the index of its first entry, by id. Takes no copy of
    /// the stats.
    pub fn first_indices(&self) -> impl Iterator<Item = (GroupId, u64)> + '_ {
        self.stats
            .iter()
            .zip(0u32..)
            .filter(|(s, _)| s.count > 0)
            .map(|(s, i)| (GroupId::new(i), s.first_index))
    }

    /// The severity of group `id`; `None` for an id the index doesn't have.
    #[must_use]
    pub fn severity(&self, id: GroupId) -> Option<Severity> {
        let i = usize::try_from(id.get()).ok()?;
        (i < self.stats.len()).then(|| self.grouper.severity(id))
    }

    /// The template of group `id` now; `None` for an id the index doesn't have.
    #[must_use]
    pub fn template(&self, id: GroupId) -> Option<String> {
        let i = usize::try_from(id.get()).ok()?;
        (i < self.stats.len()).then(|| self.grouper.template(id))
    }

    /// The group of entry `index`.
    #[must_use]
    pub fn group_of(&self, index: u64) -> Option<GroupId> {
        self.groups.get(usize::try_from(index).ok()?).copied()
    }

    /// The groups of the entries in `range`, cut to the entries indexed.
    #[must_use]
    pub fn groups_in(&self, range: Range<u64>) -> &[GroupId] {
        let len = self.groups.len();
        let end = usize::try_from(range.end).unwrap_or(usize::MAX).min(len);
        let start = usize::try_from(range.start).unwrap_or(usize::MAX).min(end);
        &self.groups[start..end]
    }

    /// Where entry `index` is; `None` past the end.
    #[must_use]
    pub fn locate(&self, index: u64) -> Option<Located> {
        let i = usize::try_from(index).ok()?;
        if i >= self.groups.len() {
            return None;
        }
        if self.sparse {
            let k = index / CHECKPOINT_EVERY;
            return Some(Located::Sparse {
                from: *self.checkpoints.get(usize::try_from(k).ok()?)?,
                from_index: k * CHECKPOINT_EVERY,
            });
        }
        let at = if i == 0 {
            self.checkpoints.first()?.at
        } else {
            *self.times.get(i)?
        };
        Some(Located::Dense {
            offset: *self.offsets.get(i)?,
            at,
            masker: self
                .masked_starts
                .binary_search_by_key(&index, |&(i, _)| i)
                .map_or_else(|_| LineMasker::default(), |k| self.masked_starts[k].1),
        })
    }

    /// The pattern milestones found while pushing, by entry index, ascending: each matched on
    /// its entry's first line, redacted. `ServerStart` is not among them.
    #[must_use]
    pub fn milestones(&self) -> &[(u64, Milestone)] {
        &self.milestones
    }

    /// Whether the file's lines end in CRLF, for [`read_entries`](crate::logs::read_entries):
    /// what the parser had decided at the first entry (CRLF before any line end, like Arma).
    #[must_use]
    pub fn crlf(&self) -> bool {
        self.checkpoints.first().is_none_or(|c| c.crlf)
    }

    /// The resume points of entries 0, [`CHECKPOINT_EVERY`], 2 × [`CHECKPOINT_EVERY`], ….
    #[must_use]
    pub fn checkpoints(&self) -> &[ResumePoint] {
        &self.checkpoints
    }

    /// Every entry's time, while dense; `None` once sparse.
    #[must_use]
    pub fn times(&self) -> Option<&[Option<LocalSecs>]> {
        (!self.sparse).then_some(self.times.as_slice())
    }

    /// The latest time of any entry, kept in sparse mode too.
    #[must_use]
    pub fn latest(&self) -> Option<LocalSecs> {
        self.stats.iter().filter_map(|s| s.last).max()
    }

    /// The index dropped its per-entry offsets and times to stay in its memory budget.
    #[must_use]
    pub fn is_sparse(&self) -> bool {
        self.sparse
    }

    /// An estimate of the memory held, for the memory budget. Templates are counted by the
    /// grouper.
    #[must_use]
    pub fn approx_bytes(&self) -> usize {
        self.fixed_bytes()
            + self.offsets.capacity() * size_of::<u64>()
            + self.groups.capacity() * size_of::<GroupId>()
            + self.times.capacity() * size_of::<Option<LocalSecs>>()
    }

    /// The memory held apart from the per-entry vectors. Built entry by entry, so it never
    /// depends on how the entries were pushed.
    fn fixed_bytes(&self) -> usize {
        size_of::<Self>()
            + self.checkpoints.capacity() * size_of::<ResumePoint>()
            + self.masked_starts.capacity() * size_of::<(u64, LineMasker)>()
            + self.milestones.capacity() * size_of::<(u64, Milestone)>()
            + self.stats.capacity() * size_of::<Stats>()
            + self.stats.iter().map(Stats::approx_bytes).sum::<usize>()
            + self.grouper.approx_bytes()
    }

    /// What the dense index holds, counting the per-entry vectors by length rather than
    /// capacity (`reserve` makes capacity depend on how entries were pushed). The switch to
    /// sparse mode goes by this.
    fn dense_bytes(&mut self) -> usize {
        #[cfg(test)]
        {
            self.walked_groups += self.stats.len();
        }
        self.fixed_bytes()
            + self.groups.len()
                * (size_of::<u64>() + size_of::<GroupId>() + size_of::<Option<LocalSecs>>())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One CRLF timestamped line per shape and round: `shapes` groups, `rounds` entries each.
    fn many_shapes(shapes: usize, rounds: usize) -> Vec<u8> {
        const LETTERS: &[u8] = b"ghijklmnopqrstuvwxyz";
        let word = |n: usize| {
            let a = char::from(LETTERS[n % LETTERS.len()]);
            let b = char::from(LETTERS[n / LETTERS.len() % LETTERS.len()]);
            format!("{a}{b}")
        };
        let mut out = b" 0:00:00 Initializing Steam server\r\n".to_vec();
        for r in 0..rounds {
            for s in 0..shapes {
                let pad = "pad ".repeat(s / 8100);
                out.extend_from_slice(
                    format!(
                        " 0:00:01 {} {} {pad}value {r}\r\n",
                        word(s % 90),
                        word(s / 90 % 90)
                    )
                    .as_bytes(),
                );
            }
        }
        out
    }

    /// The budget walk costs O(groups); it must run rarely enough that its total cost stays
    /// within a small multiple of the entry count, however many groups there are.
    #[test]
    fn budget_walks_are_amortised() {
        let bytes = many_shapes(5000, 4);
        let mut parser = EntryParser::new(None);
        let mut entries = parser.feed(&bytes);
        let last = parser.clone();
        entries.extend(parser.finish());
        let mut index = FileIndex::new(&PatternsConfig::default());
        index.push(&entries, &last);
        assert!(index.stats.len() >= 5000, "{} groups", index.stats.len());
        let n = entries.len();
        assert!(
            index.walked_groups <= 2 * n,
            "the budget walks saw {} groups for {n} entries",
            index.walked_groups
        );
    }

    #[test]
    fn shrink_to_fit_keeps_the_index_and_frees_spare_room() {
        let bytes = many_shapes(10, 100);
        let mut parser = EntryParser::new(None);
        let mut index = FileIndex::new(&PatternsConfig::default());
        // Pushed one by one, so the vectors grow with spare room.
        for entry in parser.feed(&bytes) {
            index.push(std::slice::from_ref(&entry), &parser);
        }
        let groups = index.groups_in(0..u64::MAX).to_vec();
        let before = index.approx_bytes();
        index.shrink_to_fit();
        assert!(index.approx_bytes() < before);
        assert_eq!(index.groups_in(0..u64::MAX), groups.as_slice());
        assert_eq!(index.offsets.capacity(), index.offsets.len());
    }
}
