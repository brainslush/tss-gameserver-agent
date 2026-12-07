//! The log registry: one index per log file in use, shared by every request for it (spec
//! §2, §3, §6).
//!
//! - **Current files** (the newest file of each service and kind, by creation time, ties by
//!   name) are indexed at start, servers first, a few at a time (a request for one still
//!   queued starts it at once), and kept up to date on the follow timer. A newer file makes
//!   the previous current file old: its tails get its last entries, then end with
//!   [`TailEnd::Rotated`].
//! - **Old files** are built on their first [`open`](Registry::open), by one build that
//!   every request for the file shares. A request waits up to [`INDEXING_WAIT`] for it.
//! - **Deleted files** lose their index at once: their tails end with [`TailEnd::FileGone`]
//!   and requests answer [`LogError::FileGone`].
//! - **The memory cap** (`[logs] memory_mib`) covers every finished index (a build in
//!   progress is not counted until it is installed). Over it, the least recently opened old
//!   index is dropped, then the largest dense current index turns sparse.
//! - **Failures** other than a deletion (access denied, I/O errors, panics) fail only that
//!   attempt: the file stays listed, its tails go on, and the next request (or, for a current
//!   file, a later tick) tries again. Requests waiting on it answer [`LogError::Unreadable`].
//!
//! **Locks.** The registry's map is a mutex held only to look up or swap. A current index
//! sits behind an [`RwLock`] that the updater write-locks only to push one chunk of entries;
//! requests read-lock it only through [`Opened::with_index`]. File reads, parsing and
//! building happen with neither held, on blocking threads. (The updater's own reader sits
//! behind a third lock that serializes updates of one file; no request ever takes it.)

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering as AtomicOrdering};
use std::sync::{
    Arc, Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard, Weak,
};
use std::time::{Duration, SystemTime};

use agent_core::Allowlist;
use agent_core::config::{Config, WinPath};
use agent_core::logs::{
    ByteSource, Entry, FRAME_BUDGET, GameRun, Listed, LogFile, LogSource, Updater, Zone,
    to_wire_entry,
};
use agent_core::patterns::{FileIndex, GroupStats, PatternsConfig};
use agent_core::rpt::name_time;
use agent_core::time::LocalSecs;
use agent_core::topology::Topology;
use agent_host::{HostBackend, HostError};
use agent_protocol::{
    self as wire, FileId, LogError, LogFileInfo, LogKind, LogRef, Push, ServiceId, ServiceRole,
    SubscriptionId, TailEnd, UnixMillis,
};
use tokio::sync::{Semaphore, broadcast, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tokio::time::{MissedTickBehavior, interval};

use super::source::{HostSource, ZoneFn, host_zone, secs_of};
use crate::monitor::{DirEvent, MonitorHandle};

/// How long a request waits for a build before it answers [`LogError::Indexing`].
pub const INDEXING_WAIT: Duration = Duration::from_secs(1);

/// How much a build or an update reads before pushing what it parsed into the index (and,
/// for a build, reporting its progress).
const CHUNK: usize = 1024 * 1024;

/// How many deleted files are remembered, so a request for one answers `FileGone` rather
/// than `NotFound`.
const GONE_REMEMBERED: usize = 1024;

/// A current file's key and index, as the updater visits them.
type LiveSlot<H> = (LogKey, Arc<Live<H>>);

/// How often a current file whose build failed (not deleted) is tried again.
const RETRY_EVERY: Duration = Duration::from_secs(10);

/// How long an old index counts as in use after it was built or opened: a page reading it
/// asks again within seconds, and dropping it then would rebuild it for every page.
const RECENT: Duration = Duration::from_secs(10);

/// How many old files are built at once. Builds are outside the cap until installed: two
/// 1 GB builds already take about twice the memory of one. Further builds wait their turn
/// (their requests answer `Indexing` meanwhile).
const OLD_BUILDS: usize = 2;

/// One log file: a service, a kind and a file name. Only an address: every request checks
/// it against the allowlist and a fresh listing.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct LogKey {
    service: ServiceId,
    kind: LogKind,
    file: FileId,
}

impl LogKey {
    #[must_use]
    pub fn new(service: ServiceId, kind: LogKind, file: FileId) -> Self {
        Self {
            service,
            kind,
            file,
        }
    }

    #[must_use]
    pub fn service(&self) -> &ServiceId {
        &self.service
    }

    #[must_use]
    pub fn kind(&self) -> LogKind {
        self.kind
    }

    #[must_use]
    pub fn file(&self) -> &FileId {
        &self.file
    }

    fn source(&self) -> SourceKey {
        SourceKey(self.service.clone(), kind_rank(self.kind))
    }

    fn sort_key(&self) -> (&ServiceId, u8, &FileId) {
        (&self.service, kind_rank(self.kind), &self.file)
    }
}

impl From<LogRef> for LogKey {
    fn from(r: LogRef) -> Self {
        Self::new(r.service, r.kind, r.file)
    }
}

impl PartialOrd for LogKey {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for LogKey {
    fn cmp(&self, other: &Self) -> Ordering {
        self.sort_key().cmp(&other.sort_key())
    }
}

fn kind_rank(kind: LogKind) -> u8 {
    match kind {
        LogKind::Rpt => 0,
        LogKind::Console => 1,
    }
}

fn kind_of(rank: u8) -> LogKind {
    if rank == 0 {
        LogKind::Rpt
    } else {
        LogKind::Console
    }
}

/// One service's logs of one kind (a [`LogSource`]).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct SourceKey(ServiceId, u8);

/// What one file's index needs besides the index.
struct FileCtx<H: HostBackend> {
    key: LogKey,
    path: WinPath,
    /// When the file was created (a console log's date anchor).
    created: SystemTime,
    server: bool,
    host: Arc<H>,
    zone: Arc<ZoneFn>,
}

impl<H: HostBackend> FileCtx<H> {
    /// The parser's date anchor: an RPT's name time, a console log's creation time (local).
    /// Asks the host for its zone: call on a blocking thread.
    fn anchor(&self) -> Option<LocalSecs> {
        match self.key.kind {
            LogKind::Rpt => name_time(self.key.file.as_str()),
            LogKind::Console => {
                let utc = secs_of(self.created);
                let offset = self.host.utc_offset(self.created).unwrap_or(0);
                Some(LocalSecs(utc.saturating_add(i64::from(offset))))
            }
        }
    }

    fn open(&self) -> Result<HostSource<H::File>, Failure> {
        self.host
            .open_shared(&self.path)
            .map(HostSource::new)
            .map_err(|e| match e {
                HostError::NotFound(_) => Failure::Gone,
                e => {
                    tracing::warn!(file = %self.path, error = %e, "cannot open a log file");
                    Failure::Failed
                }
            })
    }
}

/// A listed file, resolved.
struct Resolved {
    path: WinPath,
    /// When the file was created (a console log's date anchor).
    created: SystemTime,
    server: bool,
}

/// Why reading a log file failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Failure {
    /// The file is gone (`NotFound`): it was deleted.
    Gone,
    /// Anything else (access denied, an I/O error, a panic): this attempt failed, the file
    /// stays listed, and the next request or tick tries again.
    Failed,
}

impl Failure {
    fn of_io(e: &io::Error) -> Self {
        if e.kind() == io::ErrorKind::NotFound {
            Self::Gone
        } else {
            Self::Failed
        }
    }

    /// What a request hears: `FileGone` for a deleted file, else `Unreadable` (the file
    /// can't be opened or indexed; asking again tries again).
    fn to_wire(self) -> LogError {
        match self {
            Self::Gone => LogError::FileGone,
            Self::Failed => LogError::Unreadable,
        }
    }
}

/// An old file's index: finished, read without a lock.
pub struct Built<H: HostBackend> {
    ctx: FileCtx<H>,
    index: FileIndex,
    crlf: bool,
}

/// A current file's index, kept up to date by the updater.
pub struct Live<H: HostBackend> {
    ctx: FileCtx<H>,
    index: RwLock<FileIndex>,
    /// The updater's state; `None` once the file is finished.
    follower: Mutex<Option<Follower<H::File>>>,
    /// The file stopped being current: it is being (or was) finished, and never updated again.
    retired: AtomicBool,
    /// `index.crlf()`, refreshed after every push, so reading it takes no lock.
    crlf: AtomicBool,
}

impl<H: HostBackend> Live<H> {
    /// Pushes entries the follower's parser emitted; returns the index of the first. Holds
    /// the write lock for the push only.
    fn push(&self, entries: &[Entry], updater: &Updater) -> u64 {
        let mut index = write(&self.index);
        let start = index.len();
        index.push(entries, updater.parser());
        self.crlf.store(index.crlf(), AtomicOrdering::Release);
        start
    }
}

/// The updater's reader of one current file: its own handle, kept open across ticks and
/// reopened after an error.
struct Follower<F> {
    updater: Updater,
    src: Option<HostSource<F>>,
}

enum Held<H: HostBackend> {
    Built(Arc<Built<H>>),
    Live(Arc<Live<H>>),
}

/// An index ready for a request. Cheap to clone and `Send`: move it to a blocking thread.
///
/// - [`with_index`](Self::with_index) runs a closure on the index. A current file's index is
///   read-locked for exactly that closure, so keep it to memory work (plan, copy what the
///   file read needs), never file I/O. Make no other `Opened` call inside it: take what the
///   closure needs (zone, `crlf`) before.
/// - [`source`](Self::source) opens the file afresh for this request (blocking).
/// - [`zone`](Self::zone), [`is_server`](Self::is_server) and [`crlf`](Self::crlf) are what
///   the query functions of `agent_core::logs` take besides the index and the source.
///
/// An index dropped by the memory cap, or a file deleted meanwhile, stays readable through
/// an `Opened` until it is dropped; reading the file then fails with [`LogError::FileGone`].
pub struct Opened<H: HostBackend> {
    held: Held<H>,
}

impl<H: HostBackend> Clone for Opened<H> {
    fn clone(&self) -> Self {
        Self {
            held: self.held.clone(),
        }
    }
}

impl<H: HostBackend> Clone for Held<H> {
    fn clone(&self) -> Self {
        match self {
            Self::Built(b) => Self::Built(Arc::clone(b)),
            Self::Live(l) => Self::Live(Arc::clone(l)),
        }
    }
}

impl<H: HostBackend> Opened<H> {
    /// Runs `f` on the index. For a current file the index is read-locked for the call only:
    /// the updater waits meanwhile, so `f` must not read files, parse or search, nor call
    /// this `Opened` again (a nested read lock can deadlock behind a waiting writer).
    pub fn with_index<R>(&self, f: impl FnOnce(&FileIndex) -> R) -> R {
        match &self.held {
            Held::Built(b) => f(&b.index),
            Held::Live(l) => f(&read(&l.index)),
        }
    }

    /// Opens the file for this request. Blocks: call on a blocking thread.
    ///
    /// # Errors
    /// [`LogError::FileGone`] when the file was deleted; [`LogError::Unreadable`] when it
    /// can't be opened otherwise (access denied; asking again tries again).
    pub fn source(&self) -> Result<HostSource<H::File>, LogError> {
        self.ctx().open().map_err(Failure::to_wire)
    }

    /// The host's time zone, for UTC times on the wire. A lookup may ask the host (once per
    /// local hour): call on a blocking thread.
    #[must_use]
    pub fn zone(&self) -> Zone<'_> {
        Zone(&*self.ctx().zone)
    }

    /// The file is a server's (its first entry is a `ServerStart` milestone).
    #[must_use]
    pub fn is_server(&self) -> bool {
        self.ctx().server
    }

    /// The file's line-ending flag, for `read_entries`. Takes no lock.
    #[must_use]
    pub fn crlf(&self) -> bool {
        match &self.held {
            Held::Built(b) => b.crlf,
            Held::Live(l) => l.crlf.load(AtomicOrdering::Acquire),
        }
    }

    #[must_use]
    pub fn key(&self) -> &LogKey {
        &self.ctx().key
    }

    fn ctx(&self) -> &FileCtx<H> {
        match &self.held {
            Held::Built(b) => &b.ctx,
            Held::Live(l) => &l.ctx,
        }
    }

    fn approx_bytes(&self) -> usize {
        self.with_index(FileIndex::approx_bytes)
    }

    fn is_sparse(&self) -> bool {
        self.with_index(FileIndex::is_sparse)
    }

    /// The index of a current file that is still updated.
    fn live(&self) -> Option<&Arc<Live<H>>> {
        match &self.held {
            Held::Live(l) if !l.retired.load(AtomicOrdering::Acquire) => Some(l),
            _ => None,
        }
    }
}

/// How a build is going, for the requests that wait on it.
enum Progress<H: HostBackend> {
    /// Percent of the file read, `0..=100`.
    Building(u8),
    Ready(Opened<H>),
    Failed(LogError),
}

/// A build under way.
struct Pending<H: HostBackend> {
    id: u64,
    progress: Arc<watch::Sender<Progress<H>>>,
    cancel: Arc<AtomicBool>,
    /// A start-up build still waiting its turn: the first request for the file takes it and
    /// runs it at once.
    queued: Option<Queued<H>>,
}

/// A ready slot as the cap sees it.
struct Ready<H: HostBackend> {
    key: LogKey,
    file: Opened<H>,
    /// The LRU clock at its last open.
    used: u64,
    /// Used within [`RECENT`].
    recent: bool,
    /// The current file's index, still updated.
    current: bool,
    bytes: usize,
}

/// A build job that whoever takes it first runs.
type Queued<H> = Arc<Mutex<Option<BuildJob<H>>>>;

/// How many start-up builds of current files run at once (servers first). Requests for a
/// file still queued start its build at once, so no file waits for another's build.
const STARTUP_BUILDS: usize = 2;

enum Slot<H: HostBackend> {
    Building(Pending<H>),
    Ready {
        file: Opened<H>,
        /// When it was last opened, on the registry's LRU clock.
        used: u64,
        /// When it was installed or last opened: an old index used within [`RECENT`] is
        /// dropped by the cap only after the current ones turned sparse.
        used_at: Instant,
    },
}

/// What the registry last listed of one source.
#[derive(Default)]
struct Listing {
    files: BTreeSet<FileId>,
    current: Option<FileId>,
}

/// A build to run: started by [`Registry::start_build`], run by [`Registry::run_build`].
struct BuildJob<H: HostBackend> {
    key: LogKey,
    id: u64,
    ctx: FileCtx<H>,
    progress: Arc<watch::Sender<Progress<H>>>,
    cancel: Arc<AtomicBool>,
    /// An old file's build: it waits for one of the [`OLD_BUILDS`] turns.
    old: bool,
}

struct State<H: HostBackend> {
    slots: BTreeMap<LogKey, Slot<H>>,
    sources: BTreeMap<SourceKey, Listing>,
    subs: BTreeMap<SubscriptionId, Sub>,
    gone: VecDeque<LogKey>,
    next_build: u64,
    /// The LRU clock: one tick per open.
    clock: u64,
    cap: usize,
}

/// A tail subscription: its file, and the first entry it is pushed.
struct Sub {
    key: LogKey,
    from: u64,
}

impl<H: HostBackend> State<H> {
    fn is_current(&self, key: &LogKey) -> bool {
        self.sources
            .get(&key.source())
            .and_then(|l| l.current.as_ref())
            == Some(&key.file)
    }

    fn tick(&mut self) -> u64 {
        self.clock += 1;
        self.clock
    }

    fn remember_gone(&mut self, key: LogKey) {
        if !self.gone.contains(&key) {
            if self.gone.len() >= GONE_REMEMBERED {
                self.gone.pop_front();
            }
            self.gone.push_back(key);
        }
    }

    /// Ends every subscription to `key` with `reason`; the pushes to send.
    fn end_subs(&mut self, key: &LogKey, reason: &TailEnd) -> Vec<Push> {
        let ended: Vec<SubscriptionId> = self
            .subs
            .iter()
            .filter(|(_, sub)| sub.key == *key)
            .map(|(id, _)| *id)
            .collect();
        ended
            .into_iter()
            .map(|subscription| {
                self.subs.remove(&subscription);
                Push::TailEnded {
                    subscription,
                    reason: reason.clone(),
                }
            })
            .collect()
    }

    /// Drops `key`'s slot (a build is cancelled), remembers it as deleted and ends its tails.
    fn forget(&mut self, key: &LogKey) -> Vec<Push> {
        if let Some(Slot::Building(p)) = self.slots.remove(key) {
            p.cancel.store(true, AtomicOrdering::Release);
            p.progress
                .send_replace(Progress::Failed(LogError::FileGone));
        }
        self.remember_gone(key.clone());
        self.end_subs(key, &TailEnd::FileGone)
    }
}

/// Where a log slot stands, for diagnostics and tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlotState {
    /// Being built; percent of the file read.
    Building { percent: u8 },
    /// An old file's index.
    Old,
    /// The current file's index, kept up to date.
    Current,
}

/// One slot of the registry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlotInfo {
    pub key: LogKey,
    pub state: SlotState,
    /// The index's memory estimate (0 while building).
    pub bytes: usize,
    pub sparse: bool,
}

/// The log registry. See the module docs.
pub struct Registry<H: HostBackend + 'static> {
    me: Weak<Self>,
    host: Arc<H>,
    topo: Arc<Topology>,
    allowlist: Allowlist,
    patterns: PatternsConfig,
    zone: Arc<ZoneFn>,
    pushes: broadcast::Sender<Push>,
    state: Mutex<State<H>>,
    next_sub: AtomicU64,
    /// Turns for old-file builds.
    old_builds: Arc<Semaphore>,
}

/// The registry's long-running tasks. Each ends only when the registry is dropped, when the
/// monitor's directory events end, or when it dies (a panic outside an update).
pub struct RegistryTasks {
    /// The updater: reads on in the current files on every follow tick.
    pub follow: JoinHandle<()>,
    /// The reaction to the monitor's directory events: re-lists on created and removed files.
    pub events: JoinHandle<()>,
}

impl<H> Registry<H>
where
    H: HostBackend + 'static,
    H::File: 'static,
{
    /// Lists every source, starts indexing the current files (servers first,
    /// [`STARTUP_BUILDS`] at a time; a request for a queued file starts its build at once)
    /// and starts the updater (on `config`'s follow interval) and the reaction to the
    /// monitor's directory events. Returns the registry and those two tasks.
    pub async fn spawn(
        host: Arc<H>,
        topo: Arc<Topology>,
        config: &Config,
        monitor: &MonitorHandle,
        pushes: broadcast::Sender<Push>,
    ) -> (Arc<Self>, RegistryTasks) {
        Self::spawn_with(host, topo, config, monitor, pushes, false).await
    }

    /// Test hook: [`Registry::spawn`], but the events task ends after its first event, as if
    /// it had died.
    #[doc(hidden)]
    pub async fn spawn_with_dying_events(
        host: Arc<H>,
        topo: Arc<Topology>,
        config: &Config,
        monitor: &MonitorHandle,
        pushes: broadcast::Sender<Push>,
    ) -> (Arc<Self>, RegistryTasks) {
        Self::spawn_with(host, topo, config, monitor, pushes, true).await
    }

    async fn spawn_with(
        host: Arc<H>,
        topo: Arc<Topology>,
        config: &Config,
        monitor: &MonitorHandle,
        pushes: broadcast::Sender<Push>,
        events_end_after_first: bool,
    ) -> (Arc<Self>, RegistryTasks) {
        // Subscribed before the first listing, so no change is missed.
        let events = monitor.dir_events();
        let registry = Arc::new_cyclic(|me| Self {
            me: me.clone(),
            zone: host_zone(Arc::clone(&host)),
            host,
            topo,
            allowlist: config.allowlist().clone(),
            patterns: config.patterns().clone(),
            pushes,
            state: Mutex::new(State {
                slots: BTreeMap::new(),
                sources: BTreeMap::new(),
                subs: BTreeMap::new(),
                gone: VecDeque::new(),
                next_build: 0,
                clock: 0,
                cap: config.logs().memory_bytes(),
            }),
            next_sub: AtomicU64::new(1),
            old_builds: Arc::new(Semaphore::new(OLD_BUILDS)),
        });
        let jobs = registry.relist(registry.sources()).await;
        let queue: VecDeque<Queued<H>> = {
            let mut st = lock(&registry.state);
            jobs.into_iter()
                .map(|job| {
                    let key = job.key.clone();
                    let queued = Arc::new(Mutex::new(Some(job)));
                    if let Some(Slot::Building(p)) = st.slots.get_mut(&key) {
                        p.queued = Some(Arc::clone(&queued));
                    }
                    queued
                })
                .collect()
        };
        let queue = Arc::new(Mutex::new(queue));
        for _ in 0..STARTUP_BUILDS {
            let (me, queue) = (Arc::downgrade(&registry), Arc::clone(&queue));
            tokio::spawn(async move {
                loop {
                    let next = lock(&queue).pop_front();
                    let Some(queued) = next else {
                        return;
                    };
                    let job = lock(&queued).take();
                    if let Some(job) = job {
                        Self::run_build(me.clone(), job).await;
                    }
                }
            });
        }
        let events = tokio::spawn(Self::react(
            Arc::downgrade(&registry),
            events,
            events_end_after_first,
        ));
        let follow = tokio::spawn(Self::follow(
            Arc::downgrade(&registry),
            config.follow_interval(),
        ));
        (registry, RegistryTasks { follow, events })
    }

    /// The service's log files, both kinds, newest first; `current` marks the running game's
    /// files (#10's rule, independent of the registry's current files).
    ///
    /// # Errors
    /// [`LogError::NotFound`] for a service that isn't allowlisted and watched.
    pub async fn list(&self, service: &ServiceId) -> Result<Vec<LogFileInfo>, LogError> {
        let sources: Vec<LogSource> = [LogKind::Rpt, LogKind::Console]
            .into_iter()
            .filter_map(|kind| self.source_of(service, kind).map(|(s, _)| s))
            .collect();
        if sources.is_empty() {
            return Err(LogError::NotFound);
        }
        let host = Arc::clone(&self.host);
        let service = service.clone();
        let mut files = blocking(move || {
            let game = host.game_process(&service).ok().flatten();
            let offset = game
                .and_then(|g| g.started_at)
                .map_or(0, |t| host.utc_offset(t).unwrap_or(0));
            let run = game.map(|g| GameRun {
                pid: g.pid,
                started_at: g.started_at,
            });
            sources
                .iter()
                .flat_map(|s| {
                    let listed = list_dir(&*host, s.dir());
                    s.list(&listed, run, offset)
                        .into_iter()
                        .map(|f| (s.kind(), f))
                        .collect::<Vec<_>>()
                })
                .collect::<Vec<_>>()
        })
        .await;
        files.sort_by(|(_, a), (_, b)| newer(b, a));
        Ok(files
            .into_iter()
            .map(|(kind, f)| LogFileInfo {
                file: f.id,
                kind,
                size: f.size,
                modified: millis(f.modified),
                current: f.current,
            })
            .collect())
    }

    /// The index of `key`'s file, built first if it has none. Waits up to [`INDEXING_WAIT`]
    /// for a build (shared with every other request for the file).
    ///
    /// # Errors
    /// - [`LogError::NotFound`]: the service isn't allowlisted and watched, or the file isn't
    ///   in its fresh listing (and wasn't deleted lately);
    /// - [`LogError::FileGone`]: the file was deleted;
    /// - [`LogError::Indexing`]: the build isn't done within [`INDEXING_WAIT`]; ask again;
    /// - [`LogError::Unreadable`]: the build failed other than by a deletion (access denied,
    ///   an I/O error, a panic); asking again builds it again.
    pub async fn open(&self, key: &LogKey) -> Result<Opened<H>, LogError> {
        let Resolved {
            path,
            created,
            server,
        } = self.resolve(key).await?;
        let (mut progress, job) = {
            let mut st = lock(&self.state);
            let now = st.tick();
            match st.slots.get_mut(key) {
                Some(Slot::Ready {
                    file,
                    used,
                    used_at,
                }) => {
                    *used = now;
                    *used_at = Instant::now();
                    return Ok(file.clone());
                }
                Some(Slot::Building(p)) => (
                    p.progress.subscribe(),
                    p.queued.as_ref().and_then(|q| lock(q).take()),
                ),
                None => {
                    let ctx = self.ctx(key.clone(), path, created, server);
                    let job = Self::start_build(&mut st, ctx);
                    (job.progress.subscribe(), Some(job))
                }
            }
        };
        if let Some(job) = job {
            tokio::spawn(Self::run_build(self.me.clone(), job));
        }
        let waited = tokio::time::timeout(
            INDEXING_WAIT,
            progress.wait_for(|p| !matches!(p, Progress::Building(_))),
        )
        .await
        .map(|done| done.map(|p| outcome(&p)));
        match waited {
            Ok(Ok(outcome)) => outcome,
            // The build was dropped without a word: its slot went away.
            Ok(Err(_)) => Err(LogError::FileGone),
            Err(_) => outcome(&progress.borrow()),
        }
    }

    /// Opens `key`'s file for reading, without indexing it (a raw download needs only the
    /// listing). Blocks on the host only on a blocking thread.
    ///
    /// # Errors
    /// [`LogError::NotFound`] and [`LogError::FileGone`] as [`open`](Self::open);
    /// [`LogError::Unreadable`] when the file can't be opened other than by a deletion.
    pub async fn open_file(&self, key: &LogKey) -> Result<HostSource<H::File>, LogError> {
        let Resolved {
            path,
            created,
            server,
        } = self.resolve(key).await?;
        let ctx = self.ctx(key.clone(), path, created, server);
        blocking(move || ctx.open().map_err(Failure::to_wire)).await
    }

    /// `key`'s file in a fresh listing of its source.
    async fn resolve(&self, key: &LogKey) -> Result<Resolved, LogError> {
        let (source, server) = self
            .source_of(&key.service, key.kind)
            .ok_or(LogError::NotFound)?;
        let host = Arc::clone(&self.host);
        let listed_source = source.clone();
        let files = blocking(move || {
            let listed = list_dir(&*host, listed_source.dir());
            listed_source.list(&listed, None, 0)
        })
        .await;
        let Some(file) = files.iter().find(|f| f.id == key.file) else {
            let st = lock(&self.state);
            return Err(if st.slots.contains_key(key) || st.gone.contains(key) {
                LogError::FileGone
            } else {
                LogError::NotFound
            });
        };
        let path = source
            .resolve(&key.file, &files)
            .ok_or(LogError::NotFound)?;
        Ok(Resolved {
            path,
            created: file.created,
            server,
        })
    }

    /// Subscribes to `key`'s new entries: [`Push::Tail`] on every update, until
    /// [`Push::TailEnded`], [`unsubscribe`](Self::unsubscribe) or
    /// [`drop_subscriptions`](Self::drop_subscriptions). An old file never grows: its tail
    /// stays quiet until the file is deleted.
    ///
    /// With the subscription comes the index of the first entry it is pushed: the length of
    /// the file's index, read under the map's lock as the subscription is inserted. The
    /// updater pushes entries into the index before it sends them to the tails under that
    /// lock, so an entry is either in the index before `from` or sent to the subscription;
    /// the tail skips what lies before `from`, so its first push starts exactly there.
    /// `None` while the file has no index (it is being built, or never was): the pushes then
    /// start where the build ends.
    ///
    /// # Errors
    /// [`LogError::NotFound`] for a file the registry's listing doesn't have,
    /// [`LogError::FileGone`] for one deleted lately. That listing is the one of the last
    /// directory event, not a fresh one: a file created just before its event arrives briefly
    /// answers `NotFound`.
    pub fn subscribe(&self, key: &LogKey) -> Result<(SubscriptionId, Option<u64>), LogError> {
        if self.source_of(&key.service, key.kind).is_none() {
            return Err(LogError::NotFound);
        }
        let mut st = lock(&self.state);
        let listed = st
            .sources
            .get(&key.source())
            .is_some_and(|l| l.files.contains(&key.file));
        if !listed {
            return Err(if st.gone.contains(key) {
                LogError::FileGone
            } else {
                LogError::NotFound
            });
        }
        // The index's read lock under the map's lock: the updater never holds the index's
        // write lock while it waits for the map.
        let from = match st.slots.get(key) {
            Some(Slot::Ready { file, .. }) => Some(file.with_index(FileIndex::len)),
            _ => None,
        };
        let id = SubscriptionId::new(self.next_sub.fetch_add(1, AtomicOrdering::Relaxed));
        st.subs.insert(
            id,
            Sub {
                key: key.clone(),
                from: from.unwrap_or(0),
            },
        );
        Ok((id, from))
    }

    /// Ends a subscription; whether it existed.
    pub fn unsubscribe(&self, id: SubscriptionId) -> bool {
        lock(&self.state).subs.remove(&id).is_some()
    }

    /// Ends every subscription (the connection to tss-page ended).
    pub fn drop_subscriptions(&self) {
        lock(&self.state).subs.clear();
    }

    /// The memory estimate of every index held.
    #[must_use]
    pub fn approx_bytes(&self) -> usize {
        self.ready().iter().map(|r| r.bytes).sum()
    }

    /// Every slot, by key.
    #[must_use]
    pub fn slots(&self) -> Vec<SlotInfo> {
        let building: Vec<SlotInfo> = lock(&self.state)
            .slots
            .iter()
            .filter_map(|(key, slot)| match slot {
                Slot::Building(p) => Some(SlotInfo {
                    key: key.clone(),
                    state: SlotState::Building {
                        percent: match &*p.progress.borrow() {
                            Progress::Building(percent) => *percent,
                            Progress::Ready(_) | Progress::Failed(_) => 100,
                        },
                    },
                    bytes: 0,
                    sparse: false,
                }),
                Slot::Ready { .. } => None,
            })
            .collect();
        let mut all: Vec<SlotInfo> = self
            .ready()
            .into_iter()
            .map(|r| SlotInfo {
                state: if r.current {
                    SlotState::Current
                } else {
                    SlotState::Old
                },
                bytes: r.bytes,
                sparse: r.file.is_sparse(),
                key: r.key,
            })
            .chain(building)
            .collect();
        all.sort_by(|a, b| a.key.cmp(&b.key));
        all
    }

    /// Sets the memory cap and applies it at once.
    pub fn set_memory_cap(&self, bytes: usize) {
        lock(&self.state).cap = bytes;
        self.enforce_cap();
    }

    // ---- Sources and listings -----------------------------------------------------------

    /// The source of `service`'s logs of `kind`, if the service is allowlisted, watched and
    /// discovered; and whether it is a server.
    fn source_of(&self, service: &ServiceId, kind: LogKind) -> Option<(LogSource, bool)> {
        if !self.allowlist.permits(service.as_str()) {
            return None;
        }
        let watched = self.topo.service(service)?;
        let source = LogSource::of(watched.discovered.as_ref()?, kind)?;
        Some((source, watched.role == ServiceRole::Server))
    }

    /// Every source, servers first.
    fn sources(&self) -> Vec<(SourceKey, LogSource, bool)> {
        let mut all: Vec<(SourceKey, LogSource, bool)> = self
            .topo
            .services()
            .keys()
            .flat_map(|id| {
                [LogKind::Rpt, LogKind::Console]
                    .into_iter()
                    .filter_map(move |kind| {
                        let (source, server) = self.source_of(id, kind)?;
                        Some((SourceKey(id.clone(), kind_rank(kind)), source, server))
                    })
            })
            .collect();
        all.sort_by_key(|(_, _, server)| !server);
        all
    }

    /// Re-lists `sources` and applies what changed; the builds to run, in order.
    async fn relist(&self, sources: Vec<(SourceKey, LogSource, bool)>) -> Vec<BuildJob<H>> {
        let host = Arc::clone(&self.host);
        let listed = blocking(move || {
            sources
                .into_iter()
                .map(|(key, source, server)| {
                    let files = host.list_dir(source.dir()).map(|entries| {
                        let listed: Vec<Listed> = entries.into_iter().map(to_listed).collect();
                        source.list(&listed, None, 0)
                    });
                    (key, source, server, files)
                })
                .collect::<Vec<_>>()
        })
        .await;
        let mut jobs = Vec::new();
        for (key, source, server, files) in listed {
            let files = match files {
                Ok(files) => files,
                Err(HostError::NotFound(_)) => Vec::new(),
                Err(e) => {
                    tracing::warn!(dir = %source.dir(), error = %e, "cannot list a log directory");
                    continue;
                }
            };
            jobs.extend(self.apply_listing(&key, &source, server, &files));
        }
        jobs
    }

    /// Re-lists every source in `dir`.
    async fn relist_dir(&self, dir: &WinPath) {
        let sources = self
            .sources()
            .into_iter()
            .filter(|(_, s, _)| same_dir(s.dir(), dir))
            .collect();
        for job in self.relist(sources).await {
            tokio::spawn(Self::run_build(self.me.clone(), job));
        }
    }

    /// Applies a fresh listing of one source: deleted files are dropped, a new newest file
    /// rotates the current one. The builds to run.
    fn apply_listing(
        &self,
        source_key: &SourceKey,
        source: &LogSource,
        server: bool,
        files: &[LogFile],
    ) -> Option<BuildJob<H>> {
        let ids: BTreeSet<FileId> = files.iter().map(|f| f.id.clone()).collect();
        let newest = files.iter().max_by(|a, b| newer(a, b));
        let key_of =
            |file: &FileId| LogKey::new(source_key.0.clone(), kind_of(source_key.1), file.clone());
        let mut st = lock(&self.state);
        let mut pushes = Vec::new();
        let vanished: Vec<LogKey> = st
            .slots
            .keys()
            .filter(|k| k.source() == *source_key && !ids.contains(&k.file))
            .cloned()
            .collect();
        for key in &vanished {
            pushes.extend(st.forget(key));
        }
        let listing = st.sources.entry(source_key.clone()).or_default();
        let previous = listing.current.take();
        let gone_before: Vec<FileId> = listing.files.difference(&ids).cloned().collect();
        listing.files.clone_from(&ids);
        listing.current = newest.map(|f| f.id.clone());
        // Deleted files without a slot are remembered too, and their tails end: a page may
        // follow a file whose index was never built, or was dropped by the cap.
        for file in gone_before {
            let key = key_of(&file);
            pushes.extend(st.end_subs(&key, &TailEnd::FileGone));
            st.remember_gone(key);
        }
        let mut retire = None;
        if let (Some(prev), Some(next)) = (&previous, newest)
            && *prev != next.id
            && ids.contains(prev)
        {
            let prev_key = key_of(prev);
            let reason = TailEnd::Rotated {
                next: next.id.clone(),
            };
            let now = st.tick();
            let live = match st.slots.get_mut(&prev_key) {
                Some(Slot::Ready {
                    file,
                    used,
                    used_at,
                }) => {
                    *used = now;
                    *used_at = Instant::now();
                    file.live().cloned()
                }
                _ => None,
            };
            match live {
                // Its tails get its last entries first, then the end.
                Some(live) => retire = Some((prev_key, live, reason)),
                None => pushes.extend(st.end_subs(&prev_key, &reason)),
            }
        }
        // The current file has an index that is kept up to date, or one being built.
        let mut job = None;
        if let Some(next) = newest {
            let key = key_of(&next.id);
            let up_to_date = match st.slots.get(&key) {
                Some(Slot::Building(_)) => true,
                Some(Slot::Ready { file, .. }) => file.live().is_some(),
                None => false,
            };
            if !up_to_date && let Some(path) = source.resolve(&next.id, files) {
                st.slots.remove(&key);
                let ctx = self.ctx(key, path, next.created, server);
                job = Some(Self::start_build(&mut st, ctx));
            }
        }
        for push in pushes {
            let _ = self.pushes.send(push);
        }
        drop(st);
        if let Some((key, live, reason)) = retire {
            self.retire(key, live, Some(reason));
        }
        job
    }

    fn ctx(&self, key: LogKey, path: WinPath, created: SystemTime, server: bool) -> FileCtx<H> {
        FileCtx {
            key,
            path,
            created,
            server,
            host: Arc::clone(&self.host),
            zone: Arc::clone(&self.zone),
        }
    }

    // ---- Builds --------------------------------------------------------------------------

    /// Puts a building slot for `ctx`'s file in place; the caller runs the job.
    fn start_build(st: &mut State<H>, ctx: FileCtx<H>) -> BuildJob<H> {
        st.next_build += 1;
        let id = st.next_build;
        let (progress, _) = watch::channel(Progress::Building(0));
        let progress = Arc::new(progress);
        let cancel = Arc::new(AtomicBool::new(false));
        st.gone.retain(|k| *k != ctx.key);
        st.slots.insert(
            ctx.key.clone(),
            Slot::Building(Pending {
                id,
                progress: Arc::clone(&progress),
                cancel: Arc::clone(&cancel),
                queued: None,
            }),
        );
        BuildJob {
            old: !st.is_current(&ctx.key),
            key: ctx.key.clone(),
            id,
            ctx,
            progress,
            cancel,
        }
    }

    /// Builds on a blocking thread, then installs the index (if the slot still waits for
    /// it) and applies the cap.
    async fn run_build(me: Weak<Self>, job: BuildJob<H>) {
        let Some(patterns) = me.upgrade().map(|r| r.patterns.clone()) else {
            return;
        };
        let BuildJob {
            key,
            id,
            ctx,
            progress,
            cancel,
            old,
        } = job;
        // An old file waits for its turn; the permit is held through the install.
        let _turn = if old {
            let Some(turns) = me.upgrade().map(|r| Arc::clone(&r.old_builds)) else {
                return;
            };
            turns.acquire_owned().await.ok()
        } else {
            None
        };
        let path = ctx.path.clone();
        let reporter = Arc::clone(&progress);
        let joined = tokio::task::spawn_blocking(move || {
            build(&ctx, &patterns, &reporter, &cancel).map(|built| (ctx, built))
        })
        .await;
        let result = joined.unwrap_or_else(|e| {
            tracing::error!(file = %path, error = %e, "indexing a log file panicked");
            Err(Failure::Failed)
        });
        let Some(registry) = me.upgrade() else {
            return;
        };
        let rebuild = registry.install(&key, id, &progress, result);
        let capped = Arc::clone(&registry);
        if let Err(e) = tokio::task::spawn_blocking(move || capped.enforce_cap()).await {
            tracing::error!(error = %e, "applying the log memory cap panicked");
        }
        if let Some(job) = rebuild {
            Box::pin(Self::run_build(me, job)).await;
        }
    }

    /// Puts a finished build in its slot: live if the file is current, else finished. A
    /// build to run when the file became current meanwhile.
    fn install(
        &self,
        key: &LogKey,
        id: u64,
        progress: &watch::Sender<Progress<H>>,
        result: Result<(FileCtx<H>, Built3<H>), Failure>,
    ) -> Option<BuildJob<H>> {
        let ours =
            |st: &State<H>| matches!(st.slots.get(key), Some(Slot::Building(p)) if p.id == id);
        let (ctx, (mut index, mut updater, src)) = match result {
            Ok(built) => built,
            Err(failure) => {
                let mut st = lock(&self.state);
                if ours(&st) {
                    // Deleted: dropped, remembered, tails ended. Else only this attempt
                    // failed: the slot goes, so the next request (or tick) tries again.
                    let pushes = if failure == Failure::Gone {
                        st.forget(key)
                    } else {
                        st.slots.remove(key);
                        Vec::new()
                    };
                    for push in pushes {
                        let _ = self.pushes.send(push);
                    }
                }
                progress.send_replace(Progress::Failed(failure.to_wire()));
                return None;
            }
        };
        let current = lock(&self.state).is_current(key);
        let file = if current {
            Opened {
                held: Held::Live(Arc::new(Live {
                    ctx,
                    crlf: AtomicBool::new(index.crlf()),
                    index: RwLock::new(index),
                    follower: Mutex::new(Some(Follower {
                        updater,
                        src: Some(src),
                    })),
                    retired: AtomicBool::new(false),
                })),
            }
        } else {
            let last = updater.finish();
            index.push(&last, updater.parser());
            // Finished: it no longer grows, so its spare room goes.
            index.shrink_to_fit();
            Opened {
                held: Held::Built(Arc::new(Built {
                    ctx,
                    crlf: index.crlf(),
                    index,
                })),
            }
        };
        let mut st = lock(&self.state);
        if !ours(&st) {
            // Cancelled: the file was deleted meanwhile.
            return None;
        }
        let used = st.tick();
        st.slots.insert(
            key.clone(),
            Slot::Ready {
                file: file.clone(),
                used,
                used_at: Instant::now(),
            },
        );
        progress.send_replace(Progress::Ready(file.clone()));
        let still_current = st.is_current(key);
        match (&file.held, still_current) {
            (Held::Live(live), false) => {
                let live = Arc::clone(live);
                drop(st);
                self.retire(key.clone(), live, None);
                None
            }
            (Held::Built(b), true) => {
                // Became current while built as old: build it again, to keep it up to date.
                let ctx = FileCtx {
                    key: key.clone(),
                    path: b.ctx.path.clone(),
                    created: b.ctx.created,
                    server: b.ctx.server,
                    host: Arc::clone(&self.host),
                    zone: Arc::clone(&self.zone),
                };
                st.slots.remove(key);
                Some(Self::start_build(&mut st, ctx))
            }
            _ => None,
        }
    }

    // ---- The memory cap ------------------------------------------------------------------

    /// Every ready slot, with its size.
    fn ready(&self) -> Vec<Ready<H>> {
        let held: Vec<(LogKey, Opened<H>, u64, Instant, bool)> = {
            let st = lock(&self.state);
            st.slots
                .iter()
                .filter_map(|(key, slot)| match slot {
                    Slot::Ready {
                        file,
                        used,
                        used_at,
                    } => Some((
                        key.clone(),
                        file.clone(),
                        *used,
                        *used_at,
                        st.is_current(key) && file.live().is_some(),
                    )),
                    Slot::Building(_) => None,
                })
                .collect()
        };
        held.into_iter()
            .map(|(key, file, used, used_at, current)| Ready {
                bytes: file.approx_bytes(),
                key,
                file,
                used,
                recent: used_at.elapsed() < RECENT,
                current,
            })
            .collect()
    }

    /// While the indexes pass the cap:
    /// 1. drops the least recently opened old index not used within [`RECENT`];
    /// 2. with none left, makes the largest dense current index sparse;
    /// 3. with none left either, drops the least recently opened old index, however recent.
    ///
    /// So a freshly built old index isn't dropped at once (and rebuilt by the page's next
    /// request) while the current indexes can still shrink.
    fn enforce_cap(&self) {
        loop {
            let ready = self.ready();
            let cap = lock(&self.state).cap;
            if ready.iter().map(|r| r.bytes).sum::<usize>() <= cap {
                return;
            }
            let lru_old = |recent_too: bool| {
                ready
                    .iter()
                    .filter(|r| !r.current && (recent_too || !r.recent))
                    .min_by_key(|r| r.used)
            };
            if let Some(old) = lru_old(false) {
                self.drop_old(old);
                continue;
            }
            let largest = ready
                .iter()
                .filter(|r| r.current && !r.file.is_sparse())
                .max_by_key(|r| r.bytes)
                .and_then(|r| r.file.live().cloned());
            if let Some(live) = largest {
                let mut index = write(&live.index);
                index.make_sparse();
                index.shrink_to_fit();
                continue;
            }
            match lru_old(true) {
                Some(old) => self.drop_old(old),
                None => return,
            }
        }
    }

    /// Drops an old index, unless it was opened since it was looked at.
    fn drop_old(&self, old: &Ready<H>) {
        let mut st = lock(&self.state);
        if matches!(st.slots.get(&old.key), Some(Slot::Ready { used, .. }) if *used == old.used) {
            st.slots.remove(&old.key);
        }
    }

    // ---- Updates and tails ---------------------------------------------------------------

    /// Re-lists on the monitor's directory events.
    async fn react(
        me: Weak<Self>,
        mut events: broadcast::Receiver<DirEvent>,
        end_after_first: bool,
    ) {
        loop {
            let event = events.recv().await;
            let Some(registry) = me.upgrade() else {
                return;
            };
            match event {
                Ok(DirEvent::Created { dir, .. } | DirEvent::Removed { dir, .. }) => {
                    registry.relist_dir(&dir).await;
                }
                Ok(DirEvent::Resync) | Err(broadcast::error::RecvError::Lagged(_)) => {
                    for job in registry.relist(registry.sources()).await {
                        tokio::spawn(Self::run_build(me.clone(), job));
                    }
                }
                Err(broadcast::error::RecvError::Closed) => return,
            }
            if end_after_first {
                return;
            }
        }
    }

    /// Updates the current files on every follow tick. A panic in an update is logged and
    /// the next tick goes on. Current files whose build failed are tried again every
    /// [`RETRY_EVERY`].
    async fn follow(me: Weak<Self>, every: Duration) {
        let mut tick = interval(every);
        tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut last_retry: Option<tokio::time::Instant> = None;
        loop {
            tick.tick().await;
            let Some(registry) = me.upgrade() else {
                return;
            };
            let updater = Arc::clone(&registry);
            let (shrunk, missing) =
                match tokio::task::spawn_blocking(move || updater.update()).await {
                    Ok(found) => found,
                    Err(e) => {
                        tracing::error!(error = %e, "updating the current log files panicked");
                        continue;
                    }
                };
            for key in shrunk {
                registry.rebuild(&key).await;
            }
            if !missing.is_empty() && last_retry.is_none_or(|t| t.elapsed() >= RETRY_EVERY) {
                last_retry = Some(tokio::time::Instant::now());
                let sources = registry
                    .sources()
                    .into_iter()
                    .filter(|(s, _, _)| missing.contains(s))
                    .collect();
                for job in registry.relist(sources).await {
                    tokio::spawn(Self::run_build(me.clone(), job));
                }
            }
        }
    }

    /// Reads on in every current file, pushes the new entries into its index and to its
    /// tails. Blocks. The files that shrank (to rebuild), and the sources whose current file
    /// has no index (its build failed; to try again).
    fn update(&self) -> (Vec<LogKey>, Vec<SourceKey>) {
        let (lives, missing): (Vec<LiveSlot<H>>, Vec<SourceKey>) = {
            let st = lock(&self.state);
            let lives = st
                .slots
                .iter()
                .filter(|(key, _)| st.is_current(key))
                .filter_map(|(key, slot)| match slot {
                    Slot::Ready { file, .. } => Some((key.clone(), Arc::clone(file.live()?))),
                    Slot::Building(_) => None,
                })
                .collect();
            let missing = st
                .sources
                .iter()
                .filter(|(source, listing)| {
                    listing.current.as_ref().is_some_and(|file| {
                        !st.slots.contains_key(&LogKey::new(
                            source.0.clone(),
                            kind_of(source.1),
                            file.clone(),
                        ))
                    })
                })
                .map(|(source, _)| source.clone())
                .collect();
            (lives, missing)
        };
        let mut shrunk = Vec::new();
        for (key, live) in lives {
            // The follower's lock is held through the push to the tails, so the tails get
            // every file's entries in order, and the rotation's last ones after these.
            let mut follower = lock(&live.follower);
            let Some(f) = follower.as_mut() else {
                continue;
            };
            let (entries, error) = advance(&live, f);
            // Always sent: who is subscribed is decided after the push into the index, so a
            // page that subscribes meanwhile finds the entries in one place or the other.
            self.send_tail(&key, &live, &entries, None);
            drop(follower);
            match error {
                Some(e) if e.kind() == io::ErrorKind::InvalidData => {
                    tracing::warn!(file = %live.ctx.path, "a current log file shrank; indexing it again");
                    shrunk.push(key);
                }
                Some(e) => {
                    tracing::debug!(file = %live.ctx.path, error = %e, "cannot read a current log file");
                }
                None => {}
            }
        }
        self.enforce_cap();
        (shrunk, missing)
    }

    /// Stops updating a file that is no longer current: on a blocking thread, reads it to its
    /// end once more, finishes its last entry, pushes those entries to its tails and then
    /// ends them with `ended` (if any).
    fn retire(&self, key: LogKey, live: Arc<Live<H>>, ended: Option<TailEnd>) {
        live.retired.store(true, AtomicOrdering::Release);
        let me = self.me.clone();
        tokio::spawn(async move {
            let (finisher, k, m, reason) =
                (Arc::clone(&live), key.clone(), me.clone(), ended.clone());
            let joined = tokio::task::spawn_blocking(move || {
                let mut follower = lock(&finisher.follower);
                let mut entries = Vec::new();
                if let Some(mut f) = follower.take() {
                    let (read, error) = advance(&finisher, &mut f);
                    if let Some(e) = error {
                        tracing::debug!(file = %finisher.ctx.path, error = %e, "cannot read a rotated log file");
                    }
                    entries = read;
                    let last = f.updater.finish();
                    let start = finisher.push(&last, &f.updater);
                    entries.extend((start..).zip(last));
                }
                if let Some(registry) = m.upgrade() {
                    registry.send_tail(&k, &finisher, &entries, reason);
                }
            })
            .await;
            if let Err(e) = joined {
                tracing::error!(file = %live.ctx.path, error = %e, "finishing a rotated log file panicked");
                if let (Some(registry), Some(reason)) = (me.upgrade(), ended) {
                    let mut st = lock(&registry.state);
                    for push in st.end_subs(&key, &reason) {
                        let _ = registry.pushes.send(push);
                    }
                }
            }
        });
    }

    /// Drops a current file's index, ending its tails, and builds it again.
    async fn rebuild(&self, key: &LogKey) {
        {
            let mut st = lock(&self.state);
            if matches!(st.slots.get(key), Some(Slot::Ready { .. })) {
                st.slots.remove(key);
            }
            for push in st.end_subs(key, &TailEnd::FileGone) {
                let _ = self.pushes.send(push);
            }
        }
        let sources = self
            .sources()
            .into_iter()
            .filter(|(s, _, _)| *s == key.source())
            .collect();
        for job in self.relist(sources).await {
            tokio::spawn(Self::run_build(self.me.clone(), job));
        }
    }

    /// Pushes `entries` (indexed from `live`) to `key`'s tails, split under the frame budget;
    /// then, with `ended`, ends those tails. Call after the entries are in the index.
    fn send_tail(
        &self,
        key: &LogKey,
        live: &Live<H>,
        entries: &[(u64, Entry)],
        ended: Option<TailEnd>,
    ) {
        if ended.is_none()
            && (entries.is_empty() || !lock(&self.state).subs.values().any(|s| s.key == *key))
        {
            return;
        }
        let groups: Vec<Option<GroupStats>> = {
            let index = read(&live.index);
            entries
                .iter()
                .map(|(i, _)| {
                    let id = index.group_of(*i)?;
                    Some(group_stub(id, index.severity(id)?, *i))
                })
                .collect()
        };
        let zone = Zone(&*live.ctx.zone);
        let wire: Vec<wire::Entry> = entries
            .iter()
            .zip(&groups)
            .filter_map(|((i, e), g)| Some(to_wire_entry(*i, e, g.as_ref()?, zone)))
            .collect();
        let chunks = split_tail(wire);
        // Sent under the map's lock, so no tail follows the push that ended it, and each
        // subscription gets what lies from its `from` on.
        let mut st = lock(&self.state);
        for (subscription, sub) in &st.subs {
            if sub.key != *key {
                continue;
            }
            for chunk in &chunks {
                let entries: Vec<wire::Entry> =
                    if chunk.first().is_some_and(|e| e.index >= sub.from) {
                        chunk.clone()
                    } else {
                        chunk
                            .iter()
                            .filter(|e| e.index >= sub.from)
                            .cloned()
                            .collect()
                    };
                if !entries.is_empty() {
                    let _ = self.pushes.send(Push::Tail {
                        subscription: *subscription,
                        entries,
                    });
                }
            }
        }
        if let Some(reason) = ended {
            for push in st.end_subs(key, &reason) {
                let _ = self.pushes.send(push);
            }
        }
    }
}

/// What a build makes: the index, the updater at the end of what it read, and its reader.
type Built3<H> = (FileIndex, Updater, HostSource<<H as HostBackend>::File>);

/// Reads `ctx`'s file from its start into a fresh index, reporting progress. Blocks.
fn build<H: HostBackend>(
    ctx: &FileCtx<H>,
    patterns: &PatternsConfig,
    progress: &watch::Sender<Progress<H>>,
    cancel: &AtomicBool,
) -> Result<Built3<H>, Failure> {
    let mut src = ctx.open()?;
    let mut updater = Updater::new(ctx.anchor());
    let mut index = FileIndex::new(patterns);
    let mut shown = 0;
    let gone = |e: io::Error| {
        tracing::warn!(file = %ctx.path, error = %e, "cannot read a log file to index it");
        Failure::of_io(&e)
    };
    loop {
        if cancel.load(AtomicOrdering::Acquire) {
            return Err(Failure::Gone);
        }
        let len = src.len().map_err(gone)?;
        let entries = updater.advance(&mut src, CHUNK).map_err(gone)?;
        index.push(&entries, updater.parser());
        let percent = percent(updater.pos(), len);
        if percent != shown {
            shown = percent;
            progress.send_replace(Progress::Building(percent));
        }
        if updater.pos() >= len {
            return Ok((index, updater, src));
        }
    }
}

/// What a request waiting on a build answers now.
fn outcome<H: HostBackend>(progress: &Progress<H>) -> Result<Opened<H>, LogError> {
    match progress {
        Progress::Ready(file) => Ok(file.clone()),
        Progress::Failed(e) => Err(e.clone()),
        Progress::Building(percent) => Err(LogError::Indexing { percent: *percent }),
    }
}

/// `pos / len` in percent, `0..=100`.
fn percent(pos: u64, len: u64) -> u8 {
    if len == 0 {
        return 100;
    }
    let p = u128::from(pos.min(len)) * 100 / u128::from(len);
    u8::try_from(p).unwrap_or(100)
}

/// Reads on in a current file to its end with its follower `f` (whose lock the caller
/// holds), pushing each chunk into the index under the write lock. The new entries with
/// their indices, and the error that stopped the reading, if any. Blocks.
fn advance<H: HostBackend>(
    live: &Live<H>,
    f: &mut Follower<H::File>,
) -> (Vec<(u64, Entry)>, Option<io::Error>) {
    let mut out = Vec::new();
    loop {
        let src = match &mut f.src {
            Some(src) => src,
            None => match live.ctx.open() {
                Ok(src) => f.src.insert(src),
                Err(failure) => {
                    let kind = if failure == Failure::Gone {
                        io::ErrorKind::NotFound
                    } else {
                        io::ErrorKind::Other
                    };
                    return (
                        out,
                        Some(io::Error::new(kind, "the log file can't be opened")),
                    );
                }
            },
        };
        let before = f.updater.pos();
        let entries = match f.updater.advance(src, CHUNK) {
            Ok(entries) => entries,
            Err(e) => {
                // Reopened on the next tick.
                f.src = None;
                return (out, Some(e));
            }
        };
        let read = f.updater.pos() - before;
        if !entries.is_empty() {
            let start = live.push(&entries, &f.updater);
            out.extend((start..).zip(entries));
        }
        if read < CHUNK as u64 {
            return (out, None);
        }
    }
}

/// The stats of a group as `to_wire_entry` needs them: its id and severity; `at` is the
/// index of the entry it stands in for, its first and last. No template.
pub(crate) fn group_stub(id: wire::GroupId, severity: wire::Severity, at: u64) -> GroupStats {
    GroupStats {
        id,
        template: String::new(),
        severity,
        count: 0,
        first: None,
        last: None,
        first_index: at,
        last_index: at,
        buckets: BTreeMap::new(),
        samples: Vec::new(),
        values: Vec::new(),
    }
}

/// `entries` in pushes that each encode within [`FRAME_BUDGET`] (one entry per push at
/// least).
fn split_tail(entries: Vec<wire::Entry>) -> Vec<Vec<wire::Entry>> {
    let overhead = push_len(&Push::Tail {
        subscription: SubscriptionId::new(u64::MAX),
        entries: Vec::new(),
    });
    let mut chunks = Vec::new();
    let mut chunk = Vec::new();
    let mut used = overhead;
    for entry in entries {
        // The entry and its comma.
        let len = serde_json::to_vec(&entry).map_or(FRAME_BUDGET, |v| v.len()) + 1;
        if !chunk.is_empty() && used + len > FRAME_BUDGET {
            chunks.push(std::mem::take(&mut chunk));
            used = overhead;
        }
        used += len;
        chunk.push(entry);
    }
    if !chunk.is_empty() {
        chunks.push(chunk);
    }
    chunks
}

fn push_len(push: &Push) -> usize {
    serde_json::to_vec(push).map_or(FRAME_BUDGET, |v| v.len())
}

/// `a` was created after `b` (ties by name).
fn newer(a: &LogFile, b: &LogFile) -> Ordering {
    a.created.cmp(&b.created).then_with(|| a.id.cmp(&b.id))
}

fn same_dir(a: &WinPath, b: &WinPath) -> bool {
    a.as_str()
        .trim_end_matches('\\')
        .eq_ignore_ascii_case(b.as_str().trim_end_matches('\\'))
}

fn to_listed(e: agent_host::DirEntry) -> Listed {
    Listed {
        name: e.name,
        size: e.size,
        modified: e.modified,
        created: e.created,
    }
}

/// The directory's files; none when it can't be listed.
fn list_dir<H: HostBackend>(host: &H, dir: &WinPath) -> Vec<Listed> {
    match host.list_dir(dir) {
        Ok(entries) => entries.into_iter().map(to_listed).collect(),
        Err(HostError::NotFound(_)) => Vec::new(),
        Err(e) => {
            tracing::warn!(%dir, error = %e, "cannot list a log directory");
            Vec::new()
        }
    }
}

fn millis(t: SystemTime) -> UnixMillis {
    UnixMillis::new(secs_of(t).saturating_mul(1000))
}

/// Runs a blocking call off the async threads.
async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    match tokio::task::spawn_blocking(f).await {
        Ok(t) => t,
        Err(e) => std::panic::resume_unwind(e.into_panic()),
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn read<T>(l: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    l.read().unwrap_or_else(PoisonError::into_inner)
}

fn write<T>(l: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    l.write().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(i: u64, text: &str) -> wire::Entry {
        wire::Entry {
            index: i,
            at: None,
            group: wire::GroupId::new(0),
            severity: wire::Severity::Info,
            text: text.to_owned(),
        }
    }

    #[test]
    fn tails_split_under_the_frame_budget() {
        let text = "x".repeat(60 * 1024);
        let entries: Vec<_> = (0..40).map(|i| entry(i, &text)).collect();
        let chunks = split_tail(entries.clone());
        assert!(chunks.len() > 1);
        for chunk in &chunks {
            let push = Push::Tail {
                subscription: SubscriptionId::new(u64::MAX),
                entries: chunk.clone(),
            };
            assert!(push_len(&push) <= FRAME_BUDGET);
        }
        assert_eq!(chunks.concat(), entries);
        assert_eq!(split_tail(Vec::new()), Vec::<Vec<wire::Entry>>::new());
    }

    #[test]
    fn percent_is_bounded() {
        assert_eq!(percent(0, 0), 100);
        assert_eq!(percent(1, 3), 33);
        assert_eq!(percent(5, 3), 100);
        assert_eq!(percent(u64::MAX - 1, u64::MAX), 99);
    }

    #[test]
    fn keys_order_by_service_kind_file() {
        let k = |s: &str, kind, f: &str| {
            LogKey::new(
                ServiceId::try_from(s).unwrap(),
                kind,
                FileId::try_from(f).unwrap(),
            )
        };
        let mut keys = vec![
            k("b", LogKind::Rpt, "a"),
            k("a", LogKind::Console, "a"),
            k("a", LogKind::Rpt, "b"),
            k("a", LogKind::Rpt, "a"),
        ];
        keys.sort();
        assert_eq!(
            keys,
            vec![
                k("a", LogKind::Rpt, "a"),
                k("a", LogKind::Rpt, "b"),
                k("a", LogKind::Console, "a"),
                k("b", LogKind::Rpt, "a"),
            ]
        );
    }
}
