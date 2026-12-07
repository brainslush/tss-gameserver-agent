//! Answers from a file's index: Problems (one row per group), the timeline (entries in
//! order, runs folded, milestones marked) and expand (the entries of one folded row).
//!
//! Planning runs on the index alone and is meant to run under the index's lock; reading the
//! entries a plan names ([`read_entries`](super::read_entries)) and filling the answer run
//! outside it.
//!
//! **Times.** The index keeps local times ([`LocalSecs`]); the wire carries UTC
//! ([`UnixMillis`]). [`Zone`] converts between them. A filter's `from`/`to` are UTC and are
//! turned into local bounds once, through the zone; entries are then compared in local time.
//! In a DST overlap (a local hour that happens twice) a local time has the one offset the
//! zone gives it, the same in both directions, so the conversion stays deterministic: the
//! two real hours read as one.

use std::cmp::Reverse;
use std::collections::BTreeMap;
use std::fmt;
use std::io;
use std::ops::Range;
use std::time::Instant;

use agent_protocol::{
    self as wire, Filter, GroupId, Milestone, Page, PatternGroup, Severity, TimelinePage,
    TimelineRow, UnixMillis,
};

use super::entry::Entry;
use super::source::{ByteSource, read_entries};
use crate::patterns::{BUCKET_SECS, CHECKPOINT_EVERY, FileIndex, GroupStats, Located, cut};
use crate::time::LocalSecs;

/// Buckets per group in a Problems answer, over one span common to all groups.
pub const BUCKETS: usize = 48;
/// Samples per group in a Problems answer.
pub const PROBLEM_SAMPLES: usize = 3;
/// The longest sample in a Problems answer, in bytes.
pub const PROBLEM_SAMPLE_BYTES: usize = 512;

/// Room for what wraps the measured parts of a Problems answer:
/// `{"groups":[],"omitted":<u64>}`.
const ANSWER_OVERHEAD: usize = 64;

/// The host's UTC offset (local minus UTC, in seconds) at a local time.
#[derive(Clone, Copy)]
pub struct Zone<'a>(pub &'a (dyn Fn(LocalSecs) -> i32 + Sync));

impl fmt::Debug for Zone<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Zone")
    }
}

impl Zone<'_> {
    fn offset(self, at: LocalSecs) -> i64 {
        i64::from((self.0)(at))
    }

    /// The UTC instant of a local time.
    #[must_use]
    pub fn utc(self, at: LocalSecs) -> UnixMillis {
        UnixMillis::new(at.0.saturating_sub(self.offset(at)).saturating_mul(1000))
    }

    /// The local time of the UTC second `secs`: the offset is looked up at a first guess,
    /// then at the time it gives, so a DST change between the two is followed.
    fn local(self, secs: i64) -> LocalSecs {
        let guess = LocalSecs(secs.saturating_add(self.offset(LocalSecs(secs))));
        LocalSecs(secs.saturating_add(self.offset(guess)))
    }

    /// The first whole local second whose UTC instant is at or after `at`: where a time
    /// anchor or a filter's `from` starts.
    #[must_use]
    pub fn local_ceil(self, at: UnixMillis) -> LocalSecs {
        let (secs, rest) = (at.get().div_euclid(1000), at.get().rem_euclid(1000));
        self.local(secs.saturating_add(i64::from(rest != 0)))
    }
}

/// A filter's time range in local seconds, both ends inclusive.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Window {
    from: Option<LocalSecs>,
    to: Option<LocalSecs>,
}

impl Window {
    /// Whole local seconds whose UTC instant is in `from..=to`: `from` rounds up, `to` down.
    pub(crate) fn new(filter: &Filter, zone: Zone) -> Self {
        Self {
            from: filter.from.map(|t| zone.local_ceil(t)),
            to: filter.to.map(|t| zone.local(t.get().div_euclid(1000))),
        }
    }

    fn is_all(self) -> bool {
        self.from.is_none() && self.to.is_none()
    }

    /// An entry without a time is in the window only when there is no window.
    pub(crate) fn contains(self, at: Option<LocalSecs>) -> bool {
        if self.is_all() {
            return true;
        }
        at.is_some_and(|at| self.from.is_none_or(|f| at >= f) && self.to.is_none_or(|t| at <= t))
    }

    /// The entries that may lie in the window, by the checkpoints' times, in whole blocks of
    /// [`CHECKPOINT_EVERY`]. Assumes times don't go back, as the parser's clock gives them.
    pub(crate) fn blocks(self, index: &FileIndex) -> Range<u64> {
        let cps = index.checkpoints();
        let len = index.len();
        let lo = self.from.map_or(0, |f| {
            let k = cps.partition_point(|c| c.at.is_none_or(|t| t < f));
            k.saturating_sub(1) as u64 * CHECKPOINT_EVERY
        });
        let hi = self.to.map_or(len, |t| {
            let k = cps.partition_point(|c| c.at.is_none_or(|at| at <= t));
            (k as u64).saturating_mul(CHECKPOINT_EVERY).min(len)
        });
        lo.min(hi)..hi
    }
}

/// Whether a group passes the filter's severities and groups.
pub(crate) fn passes(filter: &Filter, id: GroupId, severity: Severity) -> bool {
    (filter.severities.is_empty() || filter.severities.contains(&severity))
        && (filter.groups.is_empty() || filter.groups.contains(&id))
}

fn slot(id: GroupId) -> usize {
    usize::try_from(id.get()).unwrap_or(usize::MAX)
}

// ---- Problems -----------------------------------------------------------------------------

/// A sparse index can't answer a time range from memory: re-parse entries
/// `from_index..to_index` outside the lock, block by block, with a [`RangeScan`] (or pass
/// them all to [`problems_from_entries`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NeedsScan {
    /// Where entry `from_index` is.
    pub from: Located,
    pub from_index: u64,
    /// Exclusive.
    pub to_index: u64,
    /// The groups of entries `from_index..to_index`, copied: the parse can't re-derive them.
    pub ids: Vec<GroupId>,
    /// The first entry of every checkpoint block in the range, with its place (the first is
    /// `from_index` at `from`): where each block's parse starts.
    pub chunks: Vec<(u64, Located)>,
}

/// One group's answer before the budget.
struct Row<'a> {
    stats: &'a GroupStats,
    count: u64,
    first: Option<LocalSecs>,
    last: Option<LocalSecs>,
    /// The group's first and last entry counted.
    first_index: u64,
    last_index: u64,
    buckets: Vec<u32>,
    samples: Vec<String>,
}

/// The groups of the file passing `filter`, ranked, with `omitted`: how many were dropped to
/// keep the encoded answer within `budget` bytes.
///
/// - Without a time range: each group's whole-file count, first and last.
/// - With one: exact for the range, from the per-entry groups and times. A group without an
///   entry in the range is left out.
/// - [`BUCKETS`] buckets per group over one span: the range, its open ends closed by the
///   earliest `first` and latest `last` among the groups shown.
/// - At most [`PROBLEM_SAMPLES`] samples of at most [`PROBLEM_SAMPLE_BYTES`] bytes, from the
///   range. Placeholder values stay whole-file.
/// - Ranked by severity (errors first), then count, descending, then id. Over the budget, the
///   lowest-ranked groups are dropped (errors last); samples go before any group does, and
///   come back to the highest-ranked groups as far as the room left allows.
///
/// # Errors
/// [`NeedsScan`] for a time range on a sparse index.
pub fn problems(
    index: &FileIndex,
    filter: &Filter,
    zone: Zone,
    budget: usize,
) -> Result<(Vec<PatternGroup>, u64), NeedsScan> {
    let window = Window::new(filter, zone);
    let groups = index.groups();
    if window.is_all() {
        return Ok(fit(whole(&groups, filter), zone, budget));
    }
    let Some(times) = index.times() else {
        let range = window.blocks(index);
        return match index.locate(range.start) {
            Some(from) if !range.is_empty() => Err(NeedsScan {
                from,
                from_index: range.start,
                to_index: range.end,
                ids: index.groups_in(range.clone()).to_vec(),
                chunks: range
                    .clone()
                    .step_by(usize::try_from(CHECKPOINT_EVERY).unwrap_or(usize::MAX))
                    .filter_map(|i| Some((i, index.locate(i)?)))
                    .collect(),
            }),
            _ => Ok((Vec::new(), 0)),
        };
    };
    let ids = index.groups_in(0..index.len());
    let rows = ranged(
        &groups,
        filter,
        window,
        || (0u64..).zip(ids.iter().copied().zip(times.iter().copied())),
        |i| {
            usize::try_from(i)
                .ok()
                .and_then(|i| times.get(i).copied().flatten())
        },
    );
    Ok(fit(rows, zone, budget))
}

/// [`problems`] for a sparse index's time range: `entries` are those `scan` asked for, as
/// [`read_entries`](super::read_entries) returned them (ascending); `groups` the index's.
/// Holds every entry at once: a server reads the range with a [`RangeScan`] instead.
#[must_use]
pub fn problems_from_entries(
    scan: &NeedsScan,
    entries: &[(u64, Entry)],
    groups: &[GroupStats],
    filter: &Filter,
    zone: Zone,
    budget: usize,
) -> (Vec<PatternGroup>, u64) {
    let mut acc = RangeScan::new(scan, groups, filter, zone);
    acc.add(entries);
    acc.finish(zone, budget)
}

/// [`problems`] without a time range, from a copy of the index's groups (`index.groups()`):
/// the ranking and budget fitting run outside the lock.
#[must_use]
pub fn problems_from_groups(
    groups: &[GroupStats],
    filter: &Filter,
    zone: Zone,
    budget: usize,
) -> (Vec<PatternGroup>, u64) {
    fit(whole(groups, filter), zone, budget)
}

/// A sparse index's time range for Problems, folded block by block: only one checkpoint
/// block's entries ([`CHECKPOINT_EVERY`]) are held at a time. What it keeps besides is per
/// group (a tally, and the local seconds its counted entries fell on, one count per second)
/// and the times of the groups' samples, never entry text.
pub struct RangeScan<'a> {
    scan: &'a NeedsScan,
    groups: &'a [GroupStats],
    filter: Filter,
    window: Window,
    pass: Vec<bool>,
    tally: Vec<Tally>,
    /// Per group, `(local second, entries)` of its counted entries with a time.
    seconds: Vec<Vec<(i64, u32)>>,
    /// The times of the sample entries in the range, once read.
    sample_times: BTreeMap<u64, Option<LocalSecs>>,
    /// The most entries one [`add`](Self::add) passed.
    largest: usize,
}

impl<'a> RangeScan<'a> {
    #[must_use]
    pub fn new(scan: &'a NeedsScan, groups: &'a [GroupStats], filter: &Filter, zone: Zone) -> Self {
        let pass: Vec<bool> = groups
            .iter()
            .map(|g| passes(filter, g.id, g.severity))
            .collect();
        let range = scan.from_index..scan.to_index;
        let sample_times = groups
            .iter()
            .zip(&pass)
            .filter(|&(_, &p)| p)
            .flat_map(|(g, _)| g.samples.iter().map(|s| s.index))
            .filter(|i| range.contains(i))
            .map(|i| (i, None))
            .collect();
        Self {
            scan,
            groups,
            filter: filter.clone(),
            window: Window::new(filter, zone),
            tally: vec![Tally::default(); groups.len()],
            seconds: vec![Vec::new(); groups.len()],
            pass,
            sample_times,
            largest: 0,
        }
    }

    /// Folds in entries of the scan's range (ascending, as
    /// [`read_entries`](super::read_entries) returns them); other indices are ignored.
    pub fn add(&mut self, entries: &[(u64, Entry)]) {
        self.largest = self.largest.max(entries.len());
        for (i, e) in entries {
            if let Some(t) = self.sample_times.get_mut(i) {
                *t = e.at;
            }
            let Some(g) = i
                .checked_sub(self.scan.from_index)
                .and_then(|k| usize::try_from(k).ok())
                .and_then(|k| self.scan.ids.get(k).copied())
            else {
                continue;
            };
            let s = slot(g);
            if !self.pass.get(s).copied().unwrap_or(false) || !self.window.contains(e.at) {
                continue;
            }
            let t = &mut self.tally[s];
            if t.count == 0 {
                t.first_index = *i;
            }
            t.last_index = *i;
            t.count += 1;
            if let Some(at) = e.at {
                t.first = Some(t.first.map_or(at, |f| f.min(at)));
                t.last = Some(t.last.map_or(at, |l| l.max(at)));
                let secs = &mut self.seconds[s];
                match secs.last_mut() {
                    Some((sec, n)) if *sec == at.0 => *n = n.saturating_add(1),
                    _ => secs.push((at.0, 1)),
                }
            }
        }
    }

    /// Reads and folds in the whole range from `src`, one checkpoint block at a time.
    /// `Ok(false)` when `deadline` passed first (checked before every block): the answer
    /// would be incomplete.
    ///
    /// # Errors
    /// When the source fails; [`io::ErrorKind::UnexpectedEof`] when the file holds fewer
    /// entries than the index planned (it was cut or replaced since): the file is gone.
    pub fn scan(
        &mut self,
        src: &mut impl ByteSource,
        crlf: bool,
        deadline: Instant,
    ) -> io::Result<bool> {
        let chunks = &self.scan.chunks;
        for (k, &(start, at)) in chunks.iter().enumerate() {
            if Instant::now() >= deadline {
                return Ok(false);
            }
            let end = chunks
                .get(k + 1)
                .map_or(self.scan.to_index, |&(next, _)| next)
                .min(self.scan.to_index);
            let wanted: Vec<u64> = (start..end).collect();
            let entries = read_entries(src, at, start, &wanted, crlf)?;
            if entries.len() < wanted.len() {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "the log file holds fewer entries than its index",
                ));
            }
            self.add(&entries);
        }
        Ok(true)
    }

    /// The most entries one [`add`](Self::add) was given: [`scan`](Self::scan) keeps it to
    /// one checkpoint block.
    #[must_use]
    pub fn largest_chunk(&self) -> usize {
        self.largest
    }

    /// The answer, ranked and fitted to `budget` as [`problems`] does.
    #[must_use]
    pub fn finish(self, zone: Zone, budget: usize) -> (Vec<PatternGroup>, u64) {
        if self.window.is_all() {
            return fit(whole(self.groups, &self.filter), zone, budget);
        }
        let span = span(
            self.window.from,
            self.window.to,
            &self
                .tally
                .iter()
                .filter(|t| t.count > 0)
                .map(|t| (t.first, t.last))
                .collect::<Vec<_>>(),
        );
        let window = self.window;
        let sample_times = &self.sample_times;
        let rows = self
            .groups
            .iter()
            .zip(self.tally)
            .zip(self.seconds)
            .filter(|((_, t), _)| t.count > 0)
            .map(|((g, t), seconds)| {
                let mut buckets = vec![0u32; BUCKETS];
                if let Some(span) = span {
                    for (sec, n) in seconds {
                        let b = &mut buckets[bucket(span, sec)];
                        *b = b.saturating_add(n);
                    }
                }
                Row {
                    stats: g,
                    count: t.count,
                    first: t.first,
                    last: t.last,
                    first_index: t.first_index,
                    last_index: t.last_index,
                    buckets,
                    samples: samples(g, |i| {
                        window.contains(sample_times.get(&i).copied().flatten())
                    }),
                }
            })
            .collect();
        fit(rows, zone, budget)
    }
}

/// Whole-file rows.
fn whole<'a>(groups: &'a [GroupStats], filter: &Filter) -> Vec<Row<'a>> {
    let shown: Vec<&GroupStats> = groups
        .iter()
        .filter(|g| passes(filter, g.id, g.severity))
        .collect();
    let span = span(
        None,
        None,
        &shown.iter().map(|g| (g.first, g.last)).collect::<Vec<_>>(),
    );
    shown
        .into_iter()
        .map(|g| {
            let mut buckets = vec![0u32; BUCKETS];
            if let Some(span) = span {
                for (&k, &n) in &g.buckets {
                    let b = &mut buckets[bucket(span, k.saturating_mul(BUCKET_SECS))];
                    *b = b.saturating_add(n);
                }
            }
            Row {
                stats: g,
                count: g.count,
                first: g.first,
                last: g.last,
                first_index: g.first_index,
                last_index: g.last_index,
                buckets,
                samples: samples(g, |_| true),
            }
        })
        .collect()
}

/// Per group: count, first and last in the window.
#[derive(Clone, Copy, Default)]
struct Tally {
    count: u64,
    first: Option<LocalSecs>,
    last: Option<LocalSecs>,
    first_index: u64,
    last_index: u64,
}

/// Rows exact for `window`, from `entries()`: `(index, (group, time))` per entry, walked twice
/// (counts, then buckets over the span the counts give). `time_of` gives an entry's time for
/// the samples.
fn ranged<'a, I>(
    groups: &'a [GroupStats],
    filter: &Filter,
    window: Window,
    entries: impl Fn() -> I,
    time_of: impl Fn(u64) -> Option<LocalSecs>,
) -> Vec<Row<'a>>
where
    I: Iterator<Item = (u64, (GroupId, Option<LocalSecs>))>,
{
    let pass: Vec<bool> = groups
        .iter()
        .map(|g| passes(filter, g.id, g.severity))
        .collect();
    let counted = |g: GroupId, at: Option<LocalSecs>| {
        pass.get(slot(g)).copied().unwrap_or(false) && window.contains(at)
    };
    let mut tally = vec![Tally::default(); groups.len()];
    for (i, (g, at)) in entries() {
        if !counted(g, at) {
            continue;
        }
        let t = &mut tally[slot(g)];
        if t.count == 0 {
            t.first_index = i;
        }
        t.last_index = i;
        t.count += 1;
        if let Some(at) = at {
            t.first = Some(t.first.map_or(at, |f| f.min(at)));
            t.last = Some(t.last.map_or(at, |l| l.max(at)));
        }
    }
    let span = span(
        window.from,
        window.to,
        &tally
            .iter()
            .filter(|t| t.count > 0)
            .map(|t| (t.first, t.last))
            .collect::<Vec<_>>(),
    );
    let mut buckets: Vec<Vec<u32>> = tally
        .iter()
        .map(|t| {
            if t.count > 0 {
                vec![0; BUCKETS]
            } else {
                Vec::new()
            }
        })
        .collect();
    if let Some(span) = span {
        for (_, (g, at)) in entries() {
            if let Some(at) = at
                && counted(g, Some(at))
            {
                let b = &mut buckets[slot(g)][bucket(span, at.0)];
                *b = b.saturating_add(1);
            }
        }
    }
    groups
        .iter()
        .zip(tally)
        .zip(buckets)
        .filter(|((_, t), _)| t.count > 0)
        .map(|((g, t), buckets)| Row {
            stats: g,
            count: t.count,
            first: t.first,
            last: t.last,
            first_index: t.first_index,
            last_index: t.last_index,
            buckets,
            samples: samples(g, |i| window.contains(time_of(i))),
        })
        .collect()
}

/// The common span, in local seconds: the window's ends, an open end closed by the groups'
/// earliest first or latest last; `None` when nothing has a time.
fn span(
    from: Option<LocalSecs>,
    to: Option<LocalSecs>,
    groups: &[(Option<LocalSecs>, Option<LocalSecs>)],
) -> Option<(i64, i64)> {
    let start = from.or_else(|| groups.iter().filter_map(|g| g.0).min())?;
    let end = to.or_else(|| groups.iter().filter_map(|g| g.1).max())?;
    Some((start.0, end.0.max(start.0)))
}

/// The bucket of local second `t` in `span` (clamped into it).
fn bucket((start, end): (i64, i64), t: i64) -> usize {
    let width = i128::from(end) - i128::from(start) + 1;
    let at = i128::from(t.clamp(start, end)) - i128::from(start);
    usize::try_from(at * BUCKETS as i128 / width)
        .unwrap_or(BUCKETS - 1)
        .min(BUCKETS - 1)
}

/// The group's samples whose entries pass `keep`, cut for Problems.
fn samples(g: &GroupStats, keep: impl Fn(u64) -> bool) -> Vec<String> {
    g.samples
        .iter()
        .filter(|s| keep(s.index))
        .take(PROBLEM_SAMPLES)
        .map(|s| cut(&s.text, PROBLEM_SAMPLE_BYTES).to_owned())
        .collect()
}

pub(crate) fn encoded_len<T: serde::Serialize + ?Sized>(value: &T) -> usize {
    serde_json::to_vec(value).map_or(usize::MAX, |v| v.len())
}

/// Ranks the rows and keeps what fits in `budget`: the most groups possible, then samples
/// for as many of them, from the top, as the room left allows. Every part is encoded once.
fn fit(mut rows: Vec<Row>, zone: Zone, budget: usize) -> (Vec<PatternGroup>, u64) {
    rows.sort_by_key(|r| (r.stats.severity, Reverse(r.count), r.stats.id));
    let mut wire: Vec<(PatternGroup, Vec<String>)> = rows
        .into_iter()
        .map(|r| {
            let g = PatternGroup {
                id: r.stats.id,
                template: r.stats.template.clone(),
                severity: r.stats.severity,
                count: r.count,
                first: r.first.map(|t| zone.utc(t)),
                last: r.last.map(|t| zone.utc(t)),
                first_index: Some(r.first_index),
                last_index: Some(r.last_index),
                buckets: r.buckets,
                samples: Vec::new(),
                values: r.stats.values.clone(),
            };
            (g, r.samples)
        })
        .collect();
    let mut used = ANSWER_OVERHEAD;
    let mut kept = 0;
    for (g, _) in &wire {
        // A comma between groups.
        let size = encoded_len(g).saturating_add(1);
        if used.saturating_add(size) > budget {
            break;
        }
        used += size;
        kept += 1;
    }
    let omitted = (wire.len() - kept) as u64;
    wire.truncate(kept);
    let mut room = true;
    let groups = wire
        .into_iter()
        .map(|(mut g, samples)| {
            if room {
                // The samples' strings and their commas.
                let size = samples
                    .iter()
                    .map(|s| encoded_len(s.as_str()).saturating_add(1))
                    .fold(0usize, usize::saturating_add);
                if used.saturating_add(size) <= budget {
                    used += size;
                    g.samples = samples;
                } else {
                    room = false;
                }
            }
            g
        })
        .collect();
    (groups, omitted)
}

// ---- Timeline -----------------------------------------------------------------------------

/// One row of a planned timeline page.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PlannedRow {
    /// A lone entry and its group.
    Entry(u64, GroupId),
    /// A run of `count` ≥ 2 entries of `group`, consecutive in the filtered sequence.
    Folded {
        group: GroupId,
        count: u64,
        first_index: u64,
        last_index: u64,
    },
    /// A milestone at an entry, right before that entry's row.
    Milestone(Milestone, u64),
}

impl PlannedRow {
    /// The entry index a page starting at this row has as its cursor.
    #[must_use]
    pub fn start(&self) -> u64 {
        match *self {
            Self::Entry(i, _) | Self::Milestone(_, i) => i,
            Self::Folded { first_index, .. } => first_index,
        }
    }
}

/// A timeline page planned from the index: its rows, the cursors of the pages next to it, and
/// the entries to read for the rows' text and times (ascending, each with its place).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TimelinePlan {
    pub rows: Vec<PlannedRow>,
    /// The cursor of the page after this one, forward.
    pub next: Option<u64>,
    /// The cursor of the page before this one, backward: the first row's start, when a
    /// visible entry or a milestone lies before it.
    pub prev: Option<u64>,
    /// Around an anchor: the row of the anchor (the first row from it on); `None` when
    /// nothing is shown from the anchor on.
    pub anchor_row: Option<usize>,
    /// How many rows, from the first, were planned backward from the cursor or anchor: over
    /// the budget [`fill_timeline`] cuts those from the front, the others from the end.
    pub back: usize,
    pub reads: Vec<(u64, Located)>,
}

/// A run being built.
#[derive(Clone, Copy)]
struct Run {
    group: GroupId,
    first: u64,
    last: u64,
    count: u64,
}

impl Run {
    fn row(self) -> PlannedRow {
        if self.count == 1 {
            PlannedRow::Entry(self.first, self.group)
        } else {
            PlannedRow::Folded {
                group: self.group,
                count: self.count,
                first_index: self.first,
                last_index: self.last,
            }
        }
    }
}

/// What a page is made of: milestones and the run starting at their entry, which go
/// together (a page never ends between a milestone and its row), or a run alone.
struct Unit {
    milestones: Vec<(Milestone, u64)>,
    run: Option<Run>,
}

impl Unit {
    fn rows(&self) -> usize {
        self.milestones.len() + usize::from(self.run.is_some())
    }

    fn start(&self) -> u64 {
        self.milestones
            .first()
            .map(|&(_, i)| i)
            .or(self.run.map(|r| r.first))
            .unwrap_or(0)
    }

    /// Takes entry `i` of group `g`, shown, with the milestones `here` at it, into the run, if
    /// it continues it: same group, and no milestone would fall inside the run. Walking
    /// forward, a milestone at `i` starts a new unit; walking backward, the milestones at `i`
    /// become this unit's, which then is whole.
    fn extend(
        &mut self,
        i: u64,
        g: GroupId,
        here: &mut Vec<(Milestone, u64)>,
        backward: bool,
    ) -> bool {
        let Some(run) = self.run.as_mut().filter(|r| r.group == g) else {
            return false;
        };
        if backward {
            if !self.milestones.is_empty() {
                return false;
            }
            run.first = i;
            self.milestones = std::mem::take(here);
        } else {
            if !here.is_empty() {
                return false;
            }
            run.last = i;
        }
        run.count += 1;
        true
    }

    fn emit(self, rows: &mut Vec<PlannedRow>) {
        rows.extend(
            self.milestones
                .into_iter()
                .map(|(m, i)| PlannedRow::Milestone(m, i)),
        );
        rows.extend(self.run.map(Run::row));
    }
}

/// What a timeline shows of the index under one filter: which entries are visible, which
/// milestones mark them, and the units they make.
struct Walk<'a> {
    index: &'a FileIndex,
    filter: &'a Filter,
    window: Window,
    /// The entries' times, when the window checks them (dense with a time range).
    times: Option<&'a [Option<LocalSecs>]>,
    /// The entries a page may hold: all, or in sparse mode the window's blocks.
    range: Range<u64>,
    server: bool,
    /// Per group slot, whether the group passes the filter, once asked.
    pass: Vec<Option<bool>>,
}

impl<'a> Walk<'a> {
    fn new(index: &'a FileIndex, filter: &'a Filter, server: bool, zone: Zone) -> Self {
        let window = Window::new(filter, zone);
        // Dense: every entry's time is checked, so the walk needs no narrowing.
        let range = if index.is_sparse() {
            window.blocks(index)
        } else {
            0..index.len()
        };
        Self {
            index,
            filter,
            window,
            times: index.times().filter(|_| !window.is_all()),
            range,
            server,
            pass: Vec::new(),
        }
    }

    /// `span` cut to the walk's range.
    fn clamp(&self, span: Range<u64>) -> Range<u64> {
        span.start.max(self.range.start)..span.end.min(self.range.end)
    }

    fn in_window(&self, i: u64) -> bool {
        self.times.is_none_or(|t| {
            usize::try_from(i)
                .ok()
                .and_then(|i| t.get(i))
                .is_some_and(|&at| self.window.contains(at))
        })
    }

    /// Whether entry `i`, of group `g`, is visible.
    fn shown(&mut self, i: u64, g: GroupId) -> bool {
        let s = slot(g);
        if s >= self.pass.len() {
            self.pass.resize(s + 1, None);
        }
        let (index, filter) = (self.index, self.filter);
        *self.pass[s]
            .get_or_insert_with(|| index.severity(g).is_some_and(|sev| passes(filter, g, sev)))
            && self.in_window(i)
    }

    /// The milestones at entries `span` in the window, ascending: `ServerStart` at entry 0
    /// for a server, then the index's. They show even when the filter hides their entry.
    fn marks(&self, span: Range<u64>) -> Vec<(u64, Milestone)> {
        let span = self.clamp(span);
        let mut marks = Vec::new();
        if self.server && span.start == 0 && !span.is_empty() {
            marks.push((0, Milestone::ServerStart));
        }
        let found = self.index.milestones();
        let from = found.partition_point(|&(i, _)| i < span.start);
        marks.extend(
            found[from..]
                .iter()
                .take_while(|&&(i, _)| i < span.end)
                .copied(),
        );
        marks.retain(|&(i, _)| self.in_window(i));
        marks
    }

    /// The units of entries `span`, in walk order: ascending, or descending when `backward`.
    /// Both directions cut the same units, so a unit seen from either side is the same rows;
    /// only the span's own ends cut a run.
    fn units(&mut self, span: Range<u64>, backward: bool) -> Units<'_, 'a> {
        let span = self.clamp(span);
        let marks = self.marks(span.clone());
        Units {
            left: span,
            marks_left: 0..marks.len(),
            marks,
            walk: self,
            backward,
            pending: None,
        }
    }

    /// Whether a visible entry or a milestone lies before entry `start`. Without a time
    /// window, a visible entry does when a group the filter passes starts before it: one
    /// look per group, not per entry.
    fn any_before(&mut self, start: u64) -> bool {
        let span = self.clamp(0..start);
        if !self.marks(span.clone()).is_empty() {
            return true;
        }
        let index = self.index;
        if self.window.is_all() {
            return index
                .first_indices()
                .any(|(g, first)| first < span.end && self.shown(first, g));
        }
        // Dense with a window: times don't go back, so no entry before the first at or after
        // the window's start is in it.
        let lo = match (self.times, self.window.from) {
            (Some(times), Some(from)) => {
                (times.partition_point(|t| t.is_none_or(|t| t < from)) as u64).min(span.end)
            }
            _ => span.start,
        };
        let span = span.start.max(lo)..span.end;
        span.clone()
            .rev()
            .zip(index.groups_in(span).iter().rev())
            .any(|(i, &g)| self.shown(i, g))
    }

    /// The cursor of the page before one whose first row is `rows`' (an empty page: the one
    /// that would start at `at`): that start, when anything shows before it.
    fn prev(&mut self, rows: &[PlannedRow], at: u64) -> Option<u64> {
        let from = rows
            .first()
            .map_or(at.min(self.range.end), PlannedRow::start);
        self.any_before(from).then_some(from)
    }

    /// The units from entry `start` on, while they fit in `limit` rows (the first always
    /// does), and the cursor of the next page. Stops as soon as the unit that doesn't fit
    /// begins: walking forward, its rows are known from its first entry.
    fn forward(&mut self, start: u64, limit: usize) -> (Vec<PlannedRow>, Option<u64>) {
        let mut rows = Vec::new();
        let mut units = self.units(start..u64::MAX, false);
        while let Some(unit) = units.next() {
            unit.emit(&mut rows);
            if let Some(after) = units.begun()
                && rows.len() + after.rows() > limit
            {
                return (rows, Some(after.start()));
            }
        }
        (rows, None)
    }

    /// The units that end before entry `end`, the last first, while they fit in `limit` rows
    /// (the first always does unless `strict`), ascending, and the cursor of the page before.
    /// Walking backward a unit only gains rows, so the walk stops as soon as the one begun
    /// is too many.
    fn backward(&mut self, end: u64, limit: usize, strict: bool) -> (Vec<PlannedRow>, Option<u64>) {
        let mut taken_units = Vec::new();
        let mut taken = 0;
        let mut more = false;
        let mut units = self.units(0..end, true);
        loop {
            let over = |u: &Unit| (taken > 0 || strict) && taken + u.rows() > limit;
            if units.begun().is_some_and(over) {
                more = true;
                break;
            }
            let Some(unit) = units.next() else { break };
            if over(&unit) {
                more = true;
                break;
            }
            taken += unit.rows();
            taken_units.push(unit);
        }
        let mut rows = Vec::with_capacity(taken);
        for unit in taken_units.into_iter().rev() {
            unit.emit(&mut rows);
        }
        let prev = rows.first().map(PlannedRow::start).filter(|_| more);
        (rows, prev)
    }
}

/// The units of a span, built as [`Walk::units`] describes.
struct Units<'w, 'a> {
    walk: &'w mut Walk<'a>,
    /// The entries not walked yet.
    left: Range<u64>,
    marks: Vec<(u64, Milestone)>,
    /// The marks not walked yet.
    marks_left: Range<usize>,
    backward: bool,
    /// The unit being built: it is whole once the walk meets the next one.
    pending: Option<Unit>,
}

impl Units<'_, '_> {
    /// The marks at entry `i`, the next entry of the walk, in the index's order.
    fn marks_at(&mut self, i: u64) -> Vec<(Milestone, u64)> {
        let left = &mut self.marks_left;
        let at = if self.backward {
            let end = left.end;
            while left.end > left.start && self.marks[left.end - 1].0 == i {
                left.end -= 1;
            }
            left.end..end
        } else {
            let start = left.start;
            while left.start < left.end && self.marks[left.start].0 == i {
                left.start += 1;
            }
            start..left.start
        };
        self.marks[at].iter().map(|&(i, m)| (m, i)).collect()
    }

    /// Walks one entry.
    fn step(&mut self) -> Step {
        let i = if self.backward {
            self.left.next_back()
        } else {
            self.left.next()
        };
        let Some((i, g)) = i.and_then(|i| Some((i, self.walk.index.group_of(i)?))) else {
            return Step::End;
        };
        let mut here = self.marks_at(i);
        let shown = self.walk.shown(i, g);
        if here.is_empty() && !shown {
            return Step::Walked;
        }
        if shown
            && self
                .pending
                .as_mut()
                .is_some_and(|u| u.extend(i, g, &mut here, self.backward))
        {
            return Step::Walked;
        }
        let unit = Unit {
            milestones: here,
            run: shown.then_some(Run {
                group: g,
                first: i,
                last: i,
                count: 1,
            }),
        };
        match self.pending.replace(unit) {
            Some(done) => Step::Completed(done),
            None => Step::Walked,
        }
    }

    /// The unit begun and not yet whole, walking to the next one if none is: `None` when the
    /// span holds no more. Its start is final; forward, so are its rows.
    fn begun(&mut self) -> Option<&Unit> {
        while self.pending.is_none() && !matches!(self.step(), Step::End) {}
        self.pending.as_ref()
    }
}

/// What one step of [`Units`] did.
enum Step {
    /// The span is walked.
    End,
    /// The entry was hidden, joined the unit begun, or began the first one.
    Walked,
    /// The entry began a unit, completing this one.
    Completed(Unit),
}

impl Iterator for Units<'_, '_> {
    type Item = Unit;

    fn next(&mut self) -> Option<Unit> {
        loop {
            match self.step() {
                Step::End => return self.pending.take(),
                Step::Completed(done) => return Some(done),
                Step::Walked => {}
            }
        }
    }
}

fn limit_of(page: Page) -> usize {
    usize::try_from(page.limit.get()).unwrap_or(usize::MAX)
}

/// Plans one timeline page from the index alone (run it under the lock).
///
/// - `page.cursor` is an entry index; `page.limit` counts rows. A run is never split: it is
///   one row however long. A milestone and the row of its entry stay on one page, so a page
///   of limit 1 can hold both.
/// - Runs of ≥ 2 consecutive entries of one group, in the sequence `filter` leaves, fold;
///   a run never spans a milestone.
/// - Milestones show even when the filter hides their entry; `server` adds `ServerStart` at
///   entry 0.
/// - A time range is exact in dense mode. In sparse mode it narrows the page to whole blocks
///   of [`CHECKPOINT_EVERY`] entries by the checkpoints' times.
/// - `next` is `None` when the last row reaches the end of what the index holds: asking
///   again later shows the last run grown.
/// - `prev` is the first row's start when anything shows before it; on an empty page, the
///   cursor (cut to the end of the index) when anything shows before that.
#[must_use]
pub fn plan_timeline(
    index: &FileIndex,
    filter: &Filter,
    server: bool,
    page: Page,
    zone: Zone,
) -> TimelinePlan {
    let mut walk = Walk::new(index, filter, server, zone);
    let start = page.cursor.unwrap_or(0);
    let (rows, next) = walk.forward(start, limit_of(page));
    let prev = walk.prev(&rows, start);
    TimelinePlan {
        reads: reads(index, &rows),
        rows,
        next,
        prev,
        anchor_row: None,
        back: 0,
    }
}

/// Plans the timeline page that ends right before entry `page.cursor` (`None`: the end of
/// the index), with the rules of [`plan_timeline`]: the same rows paging forward would show
/// there, the last `page.limit` of them (more only when one milestone and its row need it).
/// A run the cursor cuts is shown up to it. `next` is the cursor; `prev` the first row's
/// start when anything shows before it.
#[must_use]
pub fn plan_timeline_back(
    index: &FileIndex,
    filter: &Filter,
    server: bool,
    page: Page,
    zone: Zone,
) -> TimelinePlan {
    let mut walk = Walk::new(index, filter, server, zone);
    let (rows, prev) = walk.backward(page.cursor.unwrap_or(u64::MAX), limit_of(page), false);
    TimelinePlan {
        reads: reads(index, &rows),
        back: rows.len(),
        rows,
        next: page.cursor,
        prev,
        anchor_row: None,
    }
}

/// Plans a timeline page around entry `anchor` (`page.cursor` is not used): up to `before`
/// rows of [`plan_timeline_back`] ending at the anchor, then [`plan_timeline`] from the
/// anchor filling the rest of `page.limit`. The rows before leave room for the anchor's own
/// (its milestones and its run), so the page keeps to the limit wherever the anchor's row
/// can.
///
/// The anchor's row is the run from the anchor on: inside a run, the part before the anchor
/// is a row of its own; on a hidden entry, it is the next visible row. `anchor_row` is its
/// place, `None` when nothing shows from the anchor on (an anchor past the end). `prev` is
/// the first row's start (on an empty page, the anchor cut to the end of the index) when
/// anything shows before it; `next` is the forward half's.
#[must_use]
pub fn plan_timeline_around(
    index: &FileIndex,
    filter: &Filter,
    server: bool,
    anchor: u64,
    before: u32,
    page: Page,
    zone: Zone,
) -> TimelinePlan {
    let mut walk = Walk::new(index, filter, server, zone);
    let limit = limit_of(page);
    let head = walk
        .units(anchor..u64::MAX, false)
        .begun()
        .map_or(0, Unit::rows);
    let room = limit
        .saturating_sub(head)
        .min(usize::try_from(before).unwrap_or(usize::MAX));
    let (mut rows, mut prev) = if room == 0 {
        (Vec::new(), None)
    } else {
        walk.backward(anchor, room, true)
    };
    let (ahead, next) = walk.forward(anchor, limit - rows.len());
    let back = rows.len();
    let anchor_row = (!ahead.is_empty()).then_some(back);
    if rows.is_empty() {
        prev = walk.prev(&ahead, anchor);
    }
    rows.extend(ahead);
    TimelinePlan {
        reads: reads(index, &rows),
        rows,
        next,
        prev,
        anchor_row,
        back,
    }
}

/// Where a time falls in the index: see [`resolve_time`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TimeHit {
    /// The first entry with a time at or after it.
    Exact(u64),
    /// Sparse: that entry is in this checkpoint block, or is its `end` when no entry of the
    /// block is at or after the time. Reading the block's entries finds it.
    Block(Range<u64>),
    /// Every entry is earlier (or the index has no times).
    After,
}

/// The first entry with a local time at or after `at`: exact in dense mode, the checkpoint
/// block holding it in sparse mode. Assumes times don't go back, as the parser's clock gives
/// them; entries without a time count as earlier.
#[must_use]
pub fn resolve_time(index: &FileIndex, at: LocalSecs) -> TimeHit {
    let before = |t: &Option<LocalSecs>| t.is_none_or(|t| t < at);
    if let Some(times) = index.times() {
        let i = times.partition_point(before);
        return if i < times.len() {
            TimeHit::Exact(i as u64)
        } else {
            TimeHit::After
        };
    }
    if index.latest().is_none_or(|l| l < at) {
        return TimeHit::After;
    }
    let k = index.checkpoints().partition_point(|c| before(&c.at)) as u64;
    if k == 0 {
        return TimeHit::Exact(0);
    }
    TimeHit::Block((k - 1) * CHECKPOINT_EVERY..(k * CHECKPOINT_EVERY).min(index.len()))
}

/// The entries the rows need, ascending, each with its place: a lone entry, a fold's ends
/// (their times), a milestone's entry (its time).
fn reads(index: &FileIndex, rows: &[PlannedRow]) -> Vec<(u64, Located)> {
    let mut wanted: Vec<u64> = rows
        .iter()
        .flat_map(|r| match *r {
            PlannedRow::Entry(i, _) | PlannedRow::Milestone(_, i) => [i, i],
            PlannedRow::Folded {
                first_index,
                last_index,
                ..
            } => [first_index, last_index],
        })
        .collect();
    wanted.sort_unstable();
    wanted.dedup();
    wanted
        .into_iter()
        .filter_map(|i| Some((i, index.locate(i)?)))
        .collect()
}

/// The entry `i` on the wire.
#[must_use]
pub fn to_wire_entry(i: u64, e: &Entry, g: &GroupStats, zone: Zone) -> wire::Entry {
    wire_entry(i, e, g.id, g.severity, zone)
}

/// [`to_wire_entry`] from a group's id and severity alone.
pub(crate) fn wire_entry(
    i: u64,
    e: &Entry,
    group: GroupId,
    severity: Severity,
    zone: Zone,
) -> wire::Entry {
    wire::Entry {
        index: i,
        at: e.at.map(|t| zone.utc(t)),
        group,
        severity,
        text: e.text.clone(),
    }
}

/// The stats of `id` in `groups` (by id).
fn stats_of(groups: &[GroupStats], id: GroupId) -> Option<&GroupStats> {
    groups
        .get(slot(id))
        .filter(|g| g.id == id)
        .or_else(|| groups.iter().find(|g| g.id == id))
}

/// Room for what wraps a timeline page's rows:
/// `{"rows":[],"next":<u64>,"prev":<u64>,"bounds":[<u64>,<u64>],"anchor_row":<u32>}`.
const PAGE_OVERHEAD: usize = 192;

/// Fills a planned page with the entries read for it (outside the lock), within `budget`
/// bytes encoded. A row whose entry is missing is never shown, nor the rows past it on its
/// side, and a milestone never goes without the row of its entry.
///
/// - The rows from the cursor or anchor on (`plan.rows[plan.back..]`) are kept first, from
///   the first: over the budget, the page stops before the row that doesn't fit, and `next`
///   is that row's start.
/// - The rows planned backward (`plan.rows[..plan.back]`) get the room left, from the last:
///   the ones nearest the cursor or anchor stay, and `prev` is the first kept row's start.
///   They get none once a row after the anchor was cut.
/// - `anchor_row` is the anchor's row in the kept rows; `None` when that row was cut.
#[must_use]
pub fn fill_timeline(
    plan: TimelinePlan,
    entries: &BTreeMap<u64, Entry>,
    groups: &[GroupStats],
    zone: Zone,
    budget: usize,
) -> TimelinePage {
    let at = |i: u64| entries.get(&i).and_then(|e| e.at).map(|t| zone.utc(t));
    let back = plan.back.min(plan.rows.len());
    let mut rows: Vec<(u64, Option<TimelineRow>)> = plan
        .rows
        .into_iter()
        .map(|row| {
            let start = row.start();
            let filled = match row {
                PlannedRow::Entry(i, g) => {
                    entries
                        .get(&i)
                        .zip(stats_of(groups, g))
                        .map(|(e, g)| TimelineRow::Entry {
                            entry: to_wire_entry(i, e, g, zone),
                        })
                }
                PlannedRow::Folded {
                    group,
                    count,
                    first_index,
                    last_index,
                } => Some(TimelineRow::Folded {
                    group,
                    count,
                    first_index,
                    last_index,
                    first: at(first_index),
                    last: at(last_index),
                    template: stats_of(groups, group).map(|g| g.template.clone()),
                    severity: stats_of(groups, group).map(|g| g.severity),
                }),
                PlannedRow::Milestone(milestone, index) => Some(TimelineRow::Milestone {
                    milestone,
                    index,
                    at: at(index),
                }),
            };
            (start, filled)
        })
        .collect();
    // A comma between rows; a missing row never fits.
    let size = |r: &Option<TimelineRow>| {
        r.as_ref()
            .map_or(usize::MAX, |r| encoded_len(r).saturating_add(1))
    };
    let sizes: Vec<usize> = rows.iter().map(|(_, r)| size(r)).collect();
    let same_unit = |a: usize, b: usize| rows[a].0 == rows[b].0;
    let mut used = PAGE_OVERHEAD;
    // Forward: rows[back..end] kept.
    let mut end = back;
    while end < rows.len() && used.saturating_add(sizes[end]) <= budget {
        used += sizes[end];
        end += 1;
    }
    let mut next = plan.next;
    let forward_cut = end < rows.len();
    if forward_cut {
        next = Some(rows[end].0);
        // The milestones of the row cut go with it.
        while end > back && same_unit(end - 1, end) {
            end -= 1;
        }
    }
    // Backward: rows[start..back] kept, only while nothing after the anchor was cut.
    let mut start = back;
    if !forward_cut {
        while start > 0 && used.saturating_add(sizes[start - 1]) <= budget {
            used += sizes[start - 1];
            start -= 1;
        }
        // The row of milestones cut goes with them.
        while start > 0 && start < back && same_unit(start - 1, start) {
            start += 1;
        }
    }
    let first = if start < end {
        Some(rows[start].0)
    } else {
        None
    };
    let prev = if start > 0 {
        first.or(plan.prev)
    } else {
        plan.prev
    };
    let anchor_row = plan
        .anchor_row
        .filter(|_| end > back)
        .and_then(|_| u32::try_from(back - start).ok());
    rows.truncate(end);
    TimelinePage {
        rows: rows.drain(start..).filter_map(|(_, r)| r).collect(),
        next,
        prev,
        bounds: None,
        anchor_row,
    }
}

// ---- Expand -------------------------------------------------------------------------------

/// The entries of one folded row, paged: those of `first_index`'s group in
/// `first_index..=last_index` (entries of other groups a filter hid are not part of it);
/// without `last_index` (a 1.2 page), the raw-consecutive run from `first_index`. Each with
/// its place, and the cursor of the next page.
#[must_use]
pub fn plan_expand(
    index: &FileIndex,
    first_index: u64,
    last_index: Option<u64>,
    page: Page,
) -> (Vec<(u64, Located)>, Option<u64>) {
    let Some(group) = index.group_of(first_index) else {
        return (Vec::new(), None);
    };
    let limit = usize::try_from(page.limit.get()).unwrap_or(usize::MAX);
    let start = page.cursor.unwrap_or(first_index).max(first_index);
    let end = last_index.map_or(index.len(), |l| l.saturating_add(1).min(index.len()));
    let mut out = Vec::new();
    for (i, &g) in (start..).zip(index.groups_in(start..end)) {
        if g != group {
            if last_index.is_none() {
                break;
            }
            continue;
        }
        if out.len() == limit {
            return (out, Some(i));
        }
        if let Some(at) = index.locate(i) {
            out.push((i, at));
        }
    }
    (out, None)
}

/// Every entry of `from..=to`, of every group, paged: `page.cursor` is an entry index (the
/// range starts at `from` when it is absent or before it), `page.limit` counts entries. Each
/// comes with its place, and the cursor of the next page.
///
/// `to` is cut to the entries indexed. An empty range (`from > to`, or `from` past the end)
/// and a cursor outside the range give an empty page with no next.
#[must_use]
pub fn plan_entries(
    index: &FileIndex,
    from: u64,
    to: u64,
    page: Page,
) -> (Vec<(u64, Located)>, Option<u64>) {
    let limit = limit_of(page);
    let end = to.saturating_add(1).min(index.len());
    let start = page.cursor.unwrap_or(from).max(from);
    if start >= end {
        return (Vec::new(), None);
    }
    let taken = end.min(start.saturating_add(limit as u64));
    let out = (start..taken)
        .filter_map(|i| Some((i, index.locate(i)?)))
        .collect();
    (out, (taken < end).then_some(taken))
}

/// The milestones of the file, ascending by entry: `ServerStart` at entry 0 for a
/// non-empty server log, then the index's, as the timeline shows them. The handler reads
/// their times.
#[must_use]
pub fn milestone_marks(index: &FileIndex, server: bool) -> Vec<(Milestone, u64)> {
    let mut marks = Vec::new();
    if server && !index.is_empty() {
        marks.push((Milestone::ServerStart, 0));
    }
    marks.extend(index.milestones().iter().map(|&(i, m)| (m, i)));
    marks
}

#[cfg(test)]
mod tests {
    use agent_protocol::PageLimit;
    use proptest::prelude::*;
    use regex::Regex;

    use super::*;
    use crate::logs::EntryParser;
    use crate::patterns::PatternsConfig;

    /// What a timeline shows, entry by entry: a milestone, or a visible entry.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Item {
        Mark(Milestone, u64),
        Entry(u64),
    }

    /// An index of one entry per kind: four shapes, then two milestones. Entry `i` is at local
    /// second `1 + i / 2` (two entries a second, rising).
    fn index_of(kinds: &[u8], sparse: bool) -> FileIndex {
        let mut bytes = Vec::new();
        for (i, k) in kinds.iter().enumerate() {
            let text = match k {
                0 => format!("player {i} connected"),
                1 => format!("mission loaded in {i} ms"),
                2 => format!("heartbeat {i}"),
                3 => format!("Error: object {i} not found"),
                4 => "Connected to Steam servers".to_owned(),
                _ => "Memory should be free now.".to_owned(),
            };
            let t = 1 + i / 2;
            bytes.extend_from_slice(
                format!("{:2}:{:02}:{:02} {text}\r\n", t / 3600, t / 60 % 60, t % 60).as_bytes(),
            );
        }
        let config = PatternsConfig::default().with_startup_end(vec![Regex::new("").unwrap()]);
        let mut p = EntryParser::new(Some(LocalSecs(0)));
        let mut index = FileIndex::new(&config);
        let fed = p.feed(&bytes);
        index.push(&fed, &p);
        let last = p.clone();
        index.push(&p.finish(), &last);
        assert_eq!(index.len(), kinds.len() as u64);
        if sparse {
            index.make_sparse();
        }
        index
    }

    #[test]
    fn index_of_entries_rise_two_a_second() {
        let index = index_of(&[0, 1, 2, 3, 0], false);
        let times: Vec<Option<LocalSecs>> = index.times().unwrap().to_vec();
        assert_eq!(times[0], Some(LocalSecs(1)));
        assert_eq!(times[3], Some(LocalSecs(2)));
        assert_eq!(times[4], Some(LocalSecs(3)));
    }

    /// 1200 entries: a storm of one group, then other groups and two milestones.
    fn mixed(sparse: bool) -> FileIndex {
        let mut kinds = vec![2u8; 700];
        kinds.extend((0..500).map(|i| [0u8, 1, 3][i % 3]));
        kinds.extend([4, 5]);
        index_of(&kinds, sparse)
    }

    #[test]
    fn entries_cover_every_group_in_range() {
        for sparse in [false, true] {
            let index = mixed(sparse);
            let (from, to) = (10, index.len() - 1);
            let mut seen = Vec::new();
            let mut cursor = None;
            loop {
                let (got, next) = plan_entries(&index, from, to, page(cursor, 500));
                assert!(got.len() <= 500);
                for (i, at) in &got {
                    assert_eq!(index.locate(*i).unwrap(), *at);
                }
                seen.extend(got.iter().map(|&(i, _)| i));
                match next {
                    Some(n) => cursor = Some(n),
                    None => break,
                }
            }
            assert_eq!(seen, (from..=to).collect::<Vec<_>>(), "sparse: {sparse}");
        }
    }

    #[test]
    fn entries_stop_at_to_and_clamp() {
        let index = mixed(false);
        let (got, next) = plan_entries(&index, 5, 8, page(None, 500));
        assert_eq!(got.iter().map(|g| g.0).collect::<Vec<_>>(), [5, 6, 7, 8]);
        assert_eq!(next, None);
        let (got, next) = plan_entries(&index, 5, 8, page(None, 2));
        assert_eq!(got.len(), 2);
        assert_eq!(next, Some(7));
        let (got, next) = plan_entries(&index, index.len() - 2, u64::MAX, page(None, 500));
        assert_eq!(got.len(), 2);
        assert_eq!(next, None);
        // A cursor before `from` starts at `from`.
        let (got, _) = plan_entries(&index, 5, 8, page(Some(1), 500));
        assert_eq!(got[0].0, 5);
    }

    #[test]
    fn entries_past_the_end_are_empty() {
        let index = mixed(false);
        let end = index.len();
        for (from, to, cursor) in [
            (end, end + 5, None),
            (end + 1, u64::MAX, None),
            (9, 3, None),
            (0, 8, Some(9)),
            (0, 8, Some(end + 3)),
        ] {
            let (got, next) = plan_entries(&index, from, to, page(cursor, 500));
            assert!(got.is_empty(), "{from} {to} {cursor:?}");
            assert_eq!(next, None);
        }
    }

    #[test]
    fn milestone_marks_start_with_server_start() {
        let index = mixed(false);
        let with = milestone_marks(&index, true);
        assert_eq!(with[0], (Milestone::ServerStart, 0));
        assert_eq!(
            with[1..],
            index
                .milestones()
                .iter()
                .map(|&(i, m)| (m, i))
                .collect::<Vec<_>>()
        );
        assert!(with.len() >= 2);
        assert!(with.windows(2).all(|w| w[0].1 <= w[1].1));
        assert_eq!(milestone_marks(&index, false).len(), with.len() - 1);
        let empty = index_of(&[], false);
        assert_eq!(milestone_marks(&empty, true).len(), 0);
    }

    /// What a timeline of `index` under `filter` shows, entry by entry: entries and
    /// milestones in the time window (dense: by each entry's time; sparse: the window's whole
    /// checkpoint blocks), entries also by group.
    struct Oracle<'a> {
        index: &'a FileIndex,
        filter: &'a Filter,
        window: Window,
        range: Range<u64>,
    }

    impl<'a> Oracle<'a> {
        fn new(index: &'a FileIndex, filter: &'a Filter) -> Self {
            let window = Window::new(filter, Zone(&utc));
            let range = if index.is_sparse() {
                window.blocks(index)
            } else {
                0..index.len()
            };
            Self {
                index,
                filter,
                window,
                range,
            }
        }

        fn in_window(&self, i: u64) -> bool {
            self.range.contains(&i)
                && self
                    .index
                    .times()
                    .is_none_or(|t| self.window.contains(t[usize::try_from(i).unwrap()]))
        }

        fn visible(&self, i: u64) -> bool {
            let g = self.index.group_of(i).unwrap();
            passes(self.filter, g, self.index.severity(g).unwrap()) && self.in_window(i)
        }
    }

    /// Every milestone and visible entry, in order, worked out entry by entry.
    fn expected(o: &Oracle, server: bool) -> Vec<Item> {
        let index = o.index;
        let mut want = Vec::new();
        for i in 0..index.len() {
            if o.in_window(i) {
                if server && i == 0 {
                    want.push(Item::Mark(Milestone::ServerStart, 0));
                }
                for &(j, m) in index.milestones() {
                    if j == i {
                        want.push(Item::Mark(m, i));
                    }
                }
            }
            if o.visible(i) {
                want.push(Item::Entry(i));
            }
        }
        want
    }

    /// What rows show: a folded row stands for the visible entries of its span, all of its
    /// group, `count` (≥ 2) of them.
    fn items(o: &Oracle, rows: &[PlannedRow]) -> Vec<Item> {
        let index = o.index;
        let mut out = Vec::new();
        for row in rows {
            match *row {
                PlannedRow::Milestone(m, i) => out.push(Item::Mark(m, i)),
                PlannedRow::Entry(i, g) => {
                    assert_eq!(index.group_of(i), Some(g));
                    out.push(Item::Entry(i));
                }
                PlannedRow::Folded {
                    group,
                    count,
                    first_index,
                    last_index,
                } => {
                    let shown: Vec<u64> = (first_index..=last_index)
                        .filter(|&j| o.visible(j))
                        .collect();
                    assert!(count >= 2, "{row:?}");
                    assert_eq!(shown.len() as u64, count, "{row:?}");
                    assert!(shown.iter().all(|&j| index.group_of(j) == Some(group)));
                    out.extend(shown.into_iter().map(Item::Entry));
                }
            }
        }
        out
    }

    fn page(cursor: Option<u64>, limit: u32) -> Page {
        Page {
            cursor,
            limit: PageLimit::try_from(limit).unwrap(),
        }
    }

    fn utc(_: LocalSecs) -> i32 {
        0
    }

    /// A filter of severities and groups, each a bit set (empty: all), and a time window of
    /// UTC milliseconds (the zone is UTC).
    fn filter_of(severities: u8, groups: u8, window: (Option<i64>, Option<i64>)) -> Filter {
        let all = [
            Severity::Error,
            Severity::Warning,
            Severity::Info,
            Severity::Noise,
        ];
        Filter {
            severities: (0..4)
                .filter(|b| severities & (1 << b) != 0)
                .map(|b| all[b])
                .collect(),
            groups: (0..8u32)
                .filter(|b| groups & (1 << b) != 0)
                .map(GroupId::new)
                .collect(),
            from: window.0.map(UnixMillis::new),
            to: window.1.map(UnixMillis::new),
        }
    }

    /// No window most of the time; else open or closed ends around the entries' times.
    fn window() -> impl Strategy<Value = (Option<i64>, Option<i64>)> {
        let end = || proptest::option::of(0i64..160_000);
        prop_oneof![1 => Just((None, None)), 2 => (end(), end())]
    }

    /// The sizes of the units `rows` are made of, in order: the milestones at an entry and
    /// the row starting there, or a row alone.
    fn unit_sizes(rows: &[PlannedRow]) -> Vec<usize> {
        let mut sizes = Vec::new();
        let mut r = 0;
        while r < rows.len() {
            let s = rows[r].start();
            let marks = rows[r..]
                .iter()
                .take_while(|row| matches!(row, PlannedRow::Milestone(_, i) if *i == s))
                .count();
            let run = rows.get(r + marks).is_some_and(|row| {
                !matches!(row, PlannedRow::Milestone(..)) && (marks == 0 || row.start() == s)
            });
            let size = marks + usize::from(run);
            sizes.push(size);
            r += size;
        }
        sizes
    }

    fn kinds(most: usize) -> impl Strategy<Value = Vec<u8>> {
        proptest::collection::vec(prop_oneof![8 => 0u8..4, 1 => 4u8..6], 0..most)
    }

    proptest! {
        /// Paged forward from the start and backward from the end, the timeline shows every
        /// visible entry and every milestone exactly once, in order, in the same rows.
        #[test]
        fn both_directions_cover_each_visible_entry_once(
            kinds in kinds(300),
            severities in any::<u8>(),
            groups in any::<u8>(),
            limit in 1u32..=7,
            server in any::<bool>(),
            sparse in any::<bool>(),
            window in window(),
        ) {
            let index = index_of(&kinds, sparse);
            let filter = filter_of(severities, groups, window);
            let zone = Zone(&utc);
            let oracle = Oracle::new(&index, &filter);
            let want = expected(&oracle, server);
            // Only the unit a page can't do without (forward its first, backward its last)
            // may pass the limit.
            let limit_rows = limit as usize;

            let mut forward = Vec::new();
            let mut cursor = None;
            for turn in 0.. {
                prop_assert!(turn <= kinds.len() + 2, "forward paging does not end");
                let p = plan_timeline(&index, &filter, server, page(cursor, limit), zone);
                let first = unit_sizes(&p.rows).first().copied().unwrap_or(0);
                prop_assert!(p.rows.len() <= limit_rows.max(first), "{:?}", p.rows);
                let first = p.rows.first().map(PlannedRow::start);
                prop_assert_eq!(p.prev, first.filter(|_| turn > 0));
                forward.extend(p.rows);
                match p.next {
                    Some(n) => cursor = Some(n),
                    None => break,
                }
            }
            prop_assert_eq!(&items(&oracle, &forward), &want);

            let mut pages = Vec::new();
            let mut cursor = None;
            for turn in 0.. {
                prop_assert!(turn <= kinds.len() + 2, "backward paging does not end");
                let p = plan_timeline_back(&index, &filter, server, page(cursor, limit), zone);
                let last = unit_sizes(&p.rows).last().copied().unwrap_or(0);
                prop_assert!(p.rows.len() <= limit_rows.max(last), "{:?}", p.rows);
                prop_assert_eq!(p.next, cursor);
                pages.push(p.rows);
                match p.prev {
                    Some(s) => cursor = Some(s),
                    None => break,
                }
            }
            let backward: Vec<PlannedRow> = pages.into_iter().rev().flatten().collect();
            prop_assert_eq!(&items(&oracle, &backward), &want);
            prop_assert_eq!(backward, forward);
        }

        /// Around an anchor: a stretch of the timeline, cut at the anchor, its row marked.
        #[test]
        fn around_an_anchor_cuts_there(
            kinds in kinds(100),
            severities in any::<u8>(),
            groups in any::<u8>(),
            anchor in 0u64..110,
            before in 0u32..6,
            limit in 1u32..=7,
            server in any::<bool>(),
            sparse in any::<bool>(),
            window in window(),
        ) {
            let index = index_of(&kinds, sparse);
            let filter = filter_of(severities, groups, window);
            let zone = Zone(&utc);
            let oracle = Oracle::new(&index, &filter);
            let want = expected(&oracle, server);
            let p = plan_timeline_around(
                &index, &filter, server, anchor, before, page(None, limit), zone,
            );
            // The rows of the anchor's unit, which the page can't do without.
            let split = p.anchor_row.unwrap_or(p.rows.len());
            let head = unit_sizes(&p.rows[split..]).first().copied().unwrap_or(0);
            prop_assert!(p.rows.len() <= (limit as usize).max(head), "{:?}", p.rows);
            // A stretch of the timeline, in order.
            let got = items(&oracle, &p.rows);
            let at = got
                .first()
                .map_or(0, |g| want.iter().position(|w| w == g).unwrap());
            prop_assert_eq!(&want[at..at + got.len()], got.as_slice());
            // Cut at the anchor.
            let ends_before = |r: &PlannedRow| match *r {
                PlannedRow::Folded { last_index, .. } => last_index < anchor,
                _ => r.start() < anchor,
            };
            prop_assert!(p.rows[..split].iter().all(ends_before), "{:?}", p);
            prop_assert!(p.rows[split..].iter().all(|r| r.start() >= anchor), "{:?}", p);
            let index_of_item = |w: &Item| match *w {
                Item::Mark(_, i) | Item::Entry(i) => i,
            };
            let shown_from = want.iter().any(|w| index_of_item(w) >= anchor);
            prop_assert_eq!(p.anchor_row.is_some(), shown_from);
            // Rows before: `min(before, what the anchor's unit leaves)`, fewer only when the
            // file has no more before them or the next unit (at most three rows) won't fit.
            let room = (before as usize).min((limit as usize).saturating_sub(head));
            prop_assert!(split <= room, "{:?}", p);
            let more_before = want
                .iter()
                .any(|w| index_of_item(w) < p.rows.first().map_or(anchor, PlannedRow::start));
            if more_before {
                prop_assert!(split + 2 >= room, "{:?}", p);
            }
            // `prev`: the first row's start (an empty page: the anchor, cut to the end) when
            // anything shows before it.
            let from = p
                .rows
                .first()
                .map_or(anchor.min(index.len()), PlannedRow::start);
            let shows_before = want.iter().any(|w| index_of_item(w) < from);
            prop_assert_eq!(p.prev, shows_before.then_some(from));
        }
    }
}
