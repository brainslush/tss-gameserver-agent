//! Log requests (spec §1): listing, Problems, timeline, expand, entries, milestones, search,
//! raw and tails, served from the [`Registry`]'s indexes and the files on the host.
//!
//! - **Checks first.** Every request with a service checks the allowlist and the topology
//!   before it touches the registry or the host: anything else answers
//!   [`LogError::NotFound`]. The registry then resolves the file id against a fresh listing.
//! - **Locks.** A request plans under [`Opened::with_index`] (memory work and copying only),
//!   then reads and fills outside it. Everything after the registry's `open` runs on a
//!   blocking thread: file reads, parsing, searching and the host's time zone. Planning
//!   converts times through the zone under the lock: a lookup may ask the host for its UTC
//!   offset (`utc_offset`), an in-process conversion cached per local hour, never file I/O.
//! - **Raw** resolves the file through the listing only ([`Registry::open_file`]): a
//!   download never builds an index.
//! - **Deleted files.** An I/O `NotFound`, or a file holding fewer entries than its index (cut
//!   or replaced since it was indexed), answers [`LogError::FileGone`].
//! - **Unreadable files.** A file that can't be opened or indexed other than by a deletion
//!   (access denied) answers [`LogError::Unreadable`]; an I/O error while reading an opened
//!   file answers [`LogError::Timeout`], as does a Problems range or a search too slow for
//!   its time limit: asking again tries again.
//! - **Timeline pages** run forward from the cursor, backward to it, or around an anchor: an
//!   entry index, or a time, which is the first entry at or after it (on a sparse index, found
//!   by reading the checkpoint block that holds it). An anchor past the last entry answers
//!   the file's last page, with no anchor row.
//! - **Frames.** Every answer is kept within [`FRAME_BUDGET`] by the query functions (raw text
//!   by its encoded size here); an answer that still wouldn't fit a frame is replaced by
//!   [`Response::Internal`] and logged, never sent.

use std::collections::BTreeMap;
use std::io;
use std::sync::Arc;
use std::time::{Duration, Instant};

use agent_core::Allowlist;
use agent_core::logs::{
    ByteSource, FRAME_BUDGET, Matcher, NeedsScan, PlannedRow, RangeScan, SearchPlan, TimeHit, Zone,
    fill_timeline, milestone_marks, plan_blocks, plan_entries, plan_expand, plan_timeline,
    plan_timeline_around, plan_timeline_back, problems, problems_from_groups, read_entries,
    read_raw, resolve_time, search_blocks, to_wire_entry,
};
use agent_core::patterns::{GroupStats, Located};
use agent_core::time::LocalSecs;
use agent_core::topology::Topology;
use agent_host::HostBackend;
use agent_protocol::{
    Anchor, Direction, Filter, GroupId, LogError, LogRef, MAX_FRAME_BYTES, Milestone,
    MilestoneMark, Page, Request, Response, SearchPage, SearchQuery, ServiceId, UnixMillis,
};

use crate::logs::{LogKey, Opened, Registry, group_stub};

/// The longest a search runs before it answers what it found, truncated.
pub const SEARCH_TIME: Duration = Duration::from_secs(2);
/// The longest a Problems time range on a sparse index re-parses before it answers
/// [`LogError::Timeout`].
pub const SCAN_TIME: Duration = Duration::from_secs(5);
/// The most hits one search answer holds.
pub const MAX_HITS: usize = 1000;
/// The longest raw range one request may ask for.
pub const RAW_MAX_LEN: u32 = 1024 * 1024;

/// Checkpoint blocks planned per search turn: the deadline is checked between turns, and a
/// turn always searches its first block, so turns stay short.
const SEARCH_BLOCKS: usize = 8;

/// Room in a frame for the response envelope around an answer's body.
const ENVELOPE: usize = 128;

/// Serves log requests.
pub struct LogsHandler<H: HostBackend + 'static> {
    registry: Arc<Registry<H>>,
    topo: Arc<Topology>,
    allowlist: Allowlist,
}

impl<H> LogsHandler<H>
where
    H: HostBackend + 'static,
    H::File: 'static,
{
    #[must_use]
    pub fn new(registry: Arc<Registry<H>>, topo: Arc<Topology>, allowlist: Allowlist) -> Self {
        Self {
            registry,
            topo,
            allowlist,
        }
    }

    /// Answers a log request; any other request answers [`Response::Unsupported`].
    pub async fn handle(&self, request: Request) -> Response {
        let answer = match request {
            Request::ListLogs { service } => self.list(&service).await,
            Request::Problems { log, filter } => self.problems(log, filter).await,
            Request::Timeline {
                log,
                filter,
                page,
                direction,
                anchor,
                before,
            } => {
                let target = anchor.map_or(Target::Page(direction), Target::Anchor);
                self.timeline(log, filter, page, target, before).await
            }
            Request::Expand {
                log,
                first_index,
                last_index,
                page,
            } => self.expand(log, first_index, last_index, page).await,
            Request::Entries {
                log,
                from,
                to,
                page,
            } => self.entries(log, from, to, page).await,
            Request::Milestones { log } => self.milestones(log).await,
            Request::Search {
                log,
                query,
                filter,
                page,
            } => self.search(log, &query, filter, page).await,
            Request::Raw { log, offset, len } => self.raw(log, offset, len).await,
            Request::Tail { log } => self.tail(log),
            Request::Untail { subscription } => {
                self.registry.unsubscribe(subscription);
                Ok(Response::Untailed)
            }
            _ => Ok(Response::Unsupported),
        };
        fit_frame(answer.unwrap_or_else(|error| Response::LogError { error }))
    }

    /// The connection ended: every tail ends with it.
    pub fn disconnected(&self) {
        self.registry.drop_subscriptions();
    }

    /// The service is allowlisted and watched; checked before anything else.
    fn check(&self, service: &ServiceId) -> Result<(), LogError> {
        if self.allowlist.permits(service.as_str()) && self.topo.service(service).is_some() {
            Ok(())
        } else {
            Err(LogError::NotFound)
        }
    }

    /// The checked file's index, from the registry.
    async fn open(&self, log: LogRef) -> Result<Opened<H>, LogError> {
        self.check(&log.service)?;
        self.registry.open(&LogKey::from(log)).await
    }

    async fn list(&self, service: &ServiceId) -> Result<Response, LogError> {
        self.check(service)?;
        let files = self.registry.list(service).await?;
        Ok(Response::Logs { files })
    }

    fn tail(&self, log: LogRef) -> Result<Response, LogError> {
        self.check(&log.service)?;
        let (subscription, from) = self.registry.subscribe(&LogKey::from(log))?;
        Ok(Response::Tailing { subscription, from })
    }

    async fn problems(&self, log: LogRef, filter: Filter) -> Result<Response, LogError> {
        let opened = self.open(log).await?;
        let deadline = Instant::now() + SCAN_TIME;
        blocking(move || {
            let zone = opened.zone();
            let crlf = opened.crlf();
            let whole = filter.from.is_none() && filter.to.is_none();
            // Without a time range only the stats are copied under the lock; ranking and
            // fitting happen outside it. A range on a dense index is answered under the lock
            // from memory (§4a). `zone` may ask the host for its UTC offset there: an
            // in-process conversion, cached per local hour, never file I/O.
            let planned = opened.with_index(|index| {
                if whole {
                    Planned::Fit(index.groups())
                } else {
                    match problems(index, &filter, zone, FRAME_BUDGET) {
                        Ok(answer) => Planned::Done(answer),
                        Err(scan) => Planned::Scan(scan, index.groups()),
                    }
                }
            });
            let (groups, omitted) = match planned {
                Planned::Done(answer) => answer,
                Planned::Fit(groups) => problems_from_groups(&groups, &filter, zone, FRAME_BUDGET),
                Planned::Scan(scan, groups) => {
                    // A sparse index: the range is re-parsed one checkpoint block at a time,
                    // so memory stays at one block of entries, within the deadline.
                    let mut src = opened.source()?;
                    let mut acc = RangeScan::new(&scan, &groups, &filter, zone);
                    if !acc
                        .scan(&mut src, crlf, deadline)
                        .map_err(|e| io_error(&e))?
                    {
                        // There is no partial Problems answer.
                        return Err(LogError::Timeout);
                    }
                    acc.finish(zone, FRAME_BUDGET)
                }
            };
            Ok(Response::Problems { groups, omitted })
        })
        .await
    }

    async fn timeline(
        &self,
        log: LogRef,
        filter: Filter,
        page: Page,
        target: Target,
        before: u32,
    ) -> Result<Response, LogError> {
        let opened = self.open(log).await?;
        blocking(move || {
            let zone = opened.zone();
            let server = opened.is_server();
            let crlf = opened.crlf();
            let anchor = match target {
                Target::Page(_) => None,
                Target::Anchor(Anchor::Index { index }) => Some(Found::At(index)),
                Target::Anchor(Anchor::Time { at }) => {
                    Some(find_time(&opened, zone.local_ceil(at), crlf)?)
                }
            };
            // `zone` may ask the host's UTC offset under the lock (cached per hour; no file I/O).
            let (plan, stubs, bounds) = opened.with_index(|index| {
                let last_page = || {
                    let page = Page {
                        cursor: None,
                        ..page
                    };
                    plan_timeline_back(index, &filter, server, page, zone)
                };
                let plan = match (anchor, target) {
                    (Some(Found::At(anchor)), _) if anchor < index.len() => {
                        let around = plan_timeline_around(
                            index, &filter, server, anchor, before, page, zone,
                        );
                        // Nothing shows from the anchor on: as past the end.
                        if around.anchor_row.is_some() {
                            around
                        } else {
                            last_page()
                        }
                    }
                    // Past the last entry (a time, or an index the file doesn't hold yet):
                    // the file's last page.
                    (Some(Found::At(_) | Found::After), _) => last_page(),
                    (None, Target::Page(Direction::Backward)) => {
                        plan_timeline_back(index, &filter, server, page, zone)
                    }
                    (None, _) => plan_timeline(index, &filter, server, page, zone),
                };
                let stubs = stubs(
                    index,
                    plan.rows.iter().filter_map(|row| match row {
                        PlannedRow::Entry(at, group) => Some((*group, *at)),
                        PlannedRow::Folded {
                            group, first_index, ..
                        } => Some((*group, *first_index)),
                        PlannedRow::Milestone(..) => None,
                    }),
                );
                let bounds = index.len().checked_sub(1).map(|last| (0, last));
                (plan, stubs, bounds)
            });
            let planned = !plan.rows.is_empty();
            let entries = read_places(&opened, &plan.reads, crlf)?;
            let mut page = fill_timeline(plan, &entries, &stubs, zone, FRAME_BUDGET);
            // Not even the row next to the cursor could be read: the file was cut or replaced.
            // Answering the empty page would send the client back to the same cursor forever.
            if planned && page.rows.is_empty() {
                return Err(LogError::FileGone);
            }
            page.bounds = bounds;
            Ok(Response::Timeline { page })
        })
        .await
    }

    async fn expand(
        &self,
        log: LogRef,
        first_index: u64,
        last_index: Option<u64>,
        page: Page,
    ) -> Result<Response, LogError> {
        let opened = self.open(log).await?;
        blocking(move || {
            let zone = opened.zone();
            let crlf = opened.crlf();
            let (reads, next, stub) = opened.with_index(|index| {
                let (reads, next) = plan_expand(index, first_index, last_index, page);
                let stub = index
                    .group_of(first_index)
                    .and_then(|g| Some(group_stub(g, index.severity(g)?, first_index)));
                (reads, next, stub)
            });
            let Some(stub) = stub else {
                return Ok(Response::Expanded {
                    entries: Vec::new(),
                    next: None,
                });
            };
            let read = read_places(&opened, &reads, crlf)?;
            fit_entries(reads.iter().map(|&(i, _)| (i, &stub)), &read, next, zone)
        })
        .await
    }

    async fn entries(
        &self,
        log: LogRef,
        from: u64,
        to: u64,
        page: Page,
    ) -> Result<Response, LogError> {
        let opened = self.open(log).await?;
        blocking(move || {
            let zone = opened.zone();
            let crlf = opened.crlf();
            let (reads, next, stubs) = opened.with_index(|index| {
                let (mut reads, mut next) = plan_entries(index, from, to, page);
                let mut stubs: Vec<(u64, GroupStats)> = Vec::with_capacity(reads.len());
                for &(i, _) in &reads {
                    let stub = index
                        .group_of(i)
                        .and_then(|g| Some(group_stub(g, index.severity(g)?, i)));
                    // Every planned entry is indexed, so it has a group; were one without,
                    // the page would stop before it rather than skip it.
                    let Some(stub) = stub else {
                        next = Some(i);
                        break;
                    };
                    stubs.push((i, stub));
                }
                reads.truncate(stubs.len());
                (reads, next, stubs)
            });
            let read = read_places(&opened, &reads, crlf)?;
            fit_entries(stubs.iter().map(|(i, g)| (*i, g)), &read, next, zone)
        })
        .await
    }

    async fn milestones(&self, log: LogRef) -> Result<Response, LogError> {
        let opened = self.open(log).await?;
        blocking(move || {
            let zone = opened.zone();
            let server = opened.is_server();
            let crlf = opened.crlf();
            let (marks, omitted, reads) = opened.with_index(|index| {
                let (marks, omitted) = fit_marks(milestone_marks(index, server));
                // Ascending by entry, as the marks are: only the kept ones are read.
                let mut wanted: Vec<u64> = marks.iter().map(|&(_, i)| i).collect();
                wanted.dedup();
                let reads: Vec<(u64, Located)> = wanted
                    .into_iter()
                    .filter_map(|i| Some((i, index.locate(i)?)))
                    .collect();
                (marks, omitted, reads)
            });
            // Their times, one parse per place.
            let read = read_places(&opened, &reads, crlf)?;
            let marks = marks
                .into_iter()
                .map(|(milestone, index)| MilestoneMark {
                    milestone,
                    index,
                    at: read.get(&index).and_then(|e| e.at).map(|t| zone.utc(t)),
                })
                .collect();
            Ok(Response::Milestones { marks, omitted })
        })
        .await
    }

    async fn search(
        &self,
        log: LogRef,
        query: &SearchQuery,
        filter: Filter,
        page: Page,
    ) -> Result<Response, LogError> {
        self.check(&log.service)?;
        let matcher = Matcher::new(query)?;
        let opened = self.open(log).await?;
        let deadline = Instant::now() + SEARCH_TIME;
        let hits_wanted = usize::try_from(page.limit.get())
            .unwrap_or(MAX_HITS)
            .min(MAX_HITS);
        blocking(move || {
            let zone = opened.zone();
            let mut cursor = page.cursor.unwrap_or(0);
            let mut out = SearchPage {
                hits: Vec::new(),
                next: None,
                truncated: false,
            };
            let mut used = 0;
            loop {
                // `zone` may ask the host's UTC offset under the lock (cached per hour).
                let plan = opened
                    .with_index(|index| plan_blocks(index, &filter, cursor, zone, SEARCH_BLOCKS));
                if plan.blocks.is_empty() {
                    out.next = plan.next;
                    return Ok(Response::SearchHits { page: out });
                }
                // Opened afresh every turn: a file deleted meanwhile no longer opens.
                let mut src = opened.source()?;
                // A file shorter than the planned blocks was cut or replaced. The prefilter
                // would skip its missing bytes as holding no hit.
                if src.len().map_err(|e| io_error(&e))? < planned_len(&plan) {
                    return Err(LogError::FileGone);
                }
                let turn = search_blocks(
                    &mut src,
                    &plan,
                    &matcher,
                    &filter,
                    cursor,
                    zone,
                    deadline,
                    hits_wanted.saturating_sub(out.hits.len()),
                    used,
                    FRAME_BUDGET,
                )
                .map_err(|e| io_error(&e))?;
                out.hits.extend(turn.hits);
                used = turn.used;
                out.next = turn.next;
                if turn.truncated {
                    out.truncated = true;
                    return Ok(Response::SearchHits { page: out });
                }
                let Some(next) = turn.next else {
                    return Ok(Response::SearchHits { page: out });
                };
                cursor = next;
                if Instant::now() >= deadline {
                    out.truncated = true;
                    return Ok(Response::SearchHits { page: out });
                }
            }
        })
        .await
    }

    async fn raw(&self, log: LogRef, offset: u64, len: u32) -> Result<Response, LogError> {
        self.check(&log.service)?;
        if len > RAW_MAX_LEN {
            return Err(LogError::NotFound);
        }
        // Only the listing: a download never builds an index.
        let mut src = self.registry.open_file(&LogKey::from(log)).await?;
        blocking(move || {
            // The budget counts JSON-escaped bytes and every line is cut at `RAW_LINE_MAX`
            // escaped bytes, so the chunk fits a frame and `next` always moves, even past a
            // line of control characters.
            let chunk = read_raw(&mut src, offset, len, FRAME_BUDGET).map_err(|e| io_error(&e))?;
            let file_len = src.len().map_err(|e| io_error(&e))?;
            let at_end = chunk.eof && chunk.next >= file_len;
            Ok(Response::Raw {
                text: chunk.text,
                eof: chunk.eof,
                next: (!at_end).then_some(chunk.next),
            })
        })
        .await
    }
}

/// The marks, from the first, that fit [`FRAME_BUDGET`] with any time, and how many were
/// left out after them.
fn fit_marks(mut marks: Vec<(Milestone, u64)>) -> (Vec<(Milestone, u64)>, u64) {
    // `[` and `]`, then a comma before every mark but the first.
    let mut used: usize = 2;
    let mut kept = 0;
    for &(milestone, index) in &marks {
        // The longest time the mark can carry.
        let size = encoded_len(&MilestoneMark {
            milestone,
            index,
            at: Some(UnixMillis::new(i64::MIN)),
        })
        .saturating_add(1);
        if used.saturating_add(size) > FRAME_BUDGET {
            break;
        }
        used += size;
        kept += 1;
    }
    let omitted = (marks.len() - kept) as u64;
    marks.truncate(kept);
    (marks, omitted)
}

/// What a timeline page runs from.
#[derive(Clone, Copy)]
enum Target {
    /// The cursor, forward or backward.
    Page(Direction),
    /// An anchor, with rows before it.
    Anchor(Anchor),
}

/// Where an anchor falls.
#[derive(Clone, Copy)]
enum Found {
    /// The entry the page is centred on.
    At(u64),
    /// A time past the last entry.
    After,
}

/// The first entry at or after local time `at`. On a sparse index the checkpoint block that
/// holds it is read, outside the lock.
fn find_time<H: HostBackend>(
    opened: &Opened<H>,
    at: LocalSecs,
    crlf: bool,
) -> Result<Found, LogError> {
    let (hit, reads, len) = opened.with_index(|index| {
        let hit = resolve_time(index, at);
        let reads: Vec<(u64, Located)> = match &hit {
            TimeHit::Block(block) => block
                .clone()
                .filter_map(|i| Some((i, index.locate(i)?)))
                .collect(),
            TimeHit::Exact(_) | TimeHit::After => Vec::new(),
        };
        (hit, reads, index.len())
    });
    let block = match hit {
        TimeHit::Exact(i) => return Ok(Found::At(i)),
        TimeHit::After => return Ok(Found::After),
        TimeHit::Block(block) => block,
    };
    let entries = read_places(opened, &reads, crlf)?;
    if entries.is_empty() && !reads.is_empty() {
        return Err(LogError::FileGone);
    }
    // Times don't go back: the first entry of the block at or after `at`; with none, the
    // next block's first.
    let first = entries
        .iter()
        .find(|(_, e)| e.at.is_some_and(|t| t >= at))
        .map_or(block.end, |(&i, _)| i);
    Ok(if first < len {
        Found::At(first)
    } else {
        Found::After
    })
}

/// The entries `wanted` names (ascending, each with its group's stub), as read, on the wire
/// within [`FRAME_BUDGET`]; `next` is the cursor of the page after. Over the budget, or at an
/// entry missing from the file, the page stops there and `next` is that entry; the first one
/// missing means the file was cut or replaced.
fn fit_entries<'a>(
    wanted: impl Iterator<Item = (u64, &'a GroupStats)>,
    read: &BTreeMap<u64, agent_core::logs::Entry>,
    mut next: Option<u64>,
    zone: Zone,
) -> Result<Response, LogError> {
    let mut entries = Vec::new();
    // `[` and `]`, then a comma before every entry but the first.
    let mut used: usize = 2;
    for (i, stub) in wanted {
        let Some(entry) = read.get(&i) else {
            if entries.is_empty() {
                return Err(LogError::FileGone);
            }
            next = Some(i);
            break;
        };
        let wire = to_wire_entry(i, entry, stub, zone);
        let size = encoded_len(&wire).saturating_add(usize::from(!entries.is_empty()));
        if !entries.is_empty() && used.saturating_add(size) > FRAME_BUDGET {
            next = Some(i);
            break;
        }
        used = used.saturating_add(size);
        entries.push(wire);
    }
    Ok(Response::Expanded { entries, next })
}

/// What a Problems request takes from under the lock.
enum Planned {
    /// Answered under the lock (a time range on a dense index).
    Done((Vec<agent_protocol::PatternGroup>, u64)),
    /// The whole file: its groups, ranked and fitted outside the lock.
    Fit(Vec<GroupStats>),
    /// A time range on a sparse index: entries to re-parse, and the groups.
    Scan(NeedsScan, Vec<GroupStats>),
}

/// The file length the plan's blocks prove: past every block's start, and up to each
/// block's end that the index knows.
fn planned_len(plan: &SearchPlan) -> u64 {
    plan.blocks
        .iter()
        .map(|b| {
            if b.end == u64::MAX {
                b.start + 1
            } else {
                b.end
            }
        })
        .max()
        .unwrap_or(0)
}

/// The id, severity and template of each group in `ids` (with an entry of it), as
/// `to_wire_entry` and the folded rows need them.
fn stubs(
    index: &agent_core::patterns::FileIndex,
    ids: impl Iterator<Item = (GroupId, u64)>,
) -> Vec<GroupStats> {
    let mut ids: Vec<(GroupId, u64)> = ids.collect();
    ids.sort_unstable();
    ids.dedup_by_key(|(g, _)| *g);
    ids.into_iter()
        .filter_map(|(g, at)| {
            let mut stub = group_stub(g, index.severity(g)?, at);
            stub.template = index.template(g)?;
            Some(stub)
        })
        .collect()
}

/// The entries at `reads` (ascending, each with its place), one parse per place: an entry of
/// a dense index alone, the entries of one checkpoint block of a sparse one together. Opens
/// the file only if there is something to read. Entries missing from the file are left out.
fn read_places<H: HostBackend>(
    opened: &Opened<H>,
    reads: &[(u64, Located)],
    crlf: bool,
) -> Result<BTreeMap<u64, agent_core::logs::Entry>, LogError> {
    let mut out = BTreeMap::new();
    if reads.is_empty() {
        return Ok(out);
    }
    let mut src = opened.source()?;
    let mut places: Vec<(Located, Vec<u64>)> = Vec::new();
    for &(i, at) in reads {
        match places.last_mut() {
            Some((place, wanted)) if *place == at => wanted.push(i),
            _ => places.push((at, vec![i])),
        }
    }
    for (at, wanted) in places {
        let got = read_entries(&mut src, at, wanted[0], &wanted, crlf).map_err(|e| io_error(&e))?;
        out.extend(got);
    }
    Ok(out)
}

/// What an I/O error during a request answers: a missing file, or one holding fewer entries
/// than its index, is gone; anything else may pass.
fn io_error(e: &io::Error) -> LogError {
    match e.kind() {
        io::ErrorKind::NotFound | io::ErrorKind::UnexpectedEof => LogError::FileGone,
        _ => {
            tracing::warn!(error = %e, "reading a log file failed");
            LogError::Timeout
        }
    }
}

fn encoded_len<T: serde::Serialize + ?Sized>(value: &T) -> usize {
    serde_json::to_vec(value).map_or(usize::MAX, |v| v.len())
}

/// `response`, or [`Response::Internal`] if it wouldn't fit one frame.
fn fit_frame(response: Response) -> Response {
    let size = encoded_len(&response);
    if size.saturating_add(ENVELOPE) <= MAX_FRAME_BYTES {
        return response;
    }
    tracing::error!(bytes = size, "a log answer is too large for one frame");
    Response::Internal {
        message: "the answer is too large to send".to_owned(),
    }
}

/// Runs `f` on a blocking thread. A panic answers [`LogError::Timeout`] and is logged.
async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, LogError> + Send + 'static,
) -> Result<T, LogError> {
    tokio::task::spawn_blocking(f).await.unwrap_or_else(|e| {
        tracing::error!(error = %e, "a log request panicked");
        Err(LogError::Timeout)
    })
}
