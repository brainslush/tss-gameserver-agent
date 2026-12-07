//! Log requests through the agent's handler over the mock host, on paused time: the
//! allowlist and listing checks, every request kind, deletion while building, searching and
//! tailing, tails under a storm, and every answer within one frame.
#![allow(clippy::unwrap_used, reason = "tests")]

#[path = "../../core/tests/support/generate.rs"]
mod generate;
mod harness;

use std::io::{self, Cursor, Read, Seek, SeekFrom};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use agent::audit::{AUDIT_FILE, AuditLog};
use agent::controller::Controller;
use agent::dispatch::Handler;
use agent::handler::AgentHandler;
use agent::handlers::logs::LogsHandler;
use agent::logs::{LogKey, Registry, SlotState};
use agent::monitor::{self, Settings};
use agent_core::config::WinPath;
use agent_core::logs::{EntryParser, FRAME_BUDGET};
use agent_core::patterns::FileIndex;
use agent_core::rpt::name_time;
use agent_core::topology::Topology;
use agent_host::mock::{MockFile, MockHost};
use agent_host::{
    A2sInfo, Clock, DirEntry, EventSink, GameProcess, HostBackend, HostError, ServiceInfo,
    ServiceStatus, Watch,
};
use agent_protocol::{
    Anchor, Direction, Entry, FileId, Filter, Frame, LogError, LogKind, LogRef, MAX_FRAME_BYTES,
    Milestone, Page, PageLimit, Push, Request, RequestId, Response, SearchQuery, Severity,
    SubscriptionId, TailEnd, TimelinePage, TimelineRow, UnixMillis, encode,
};
use harness::{COMBAT_DIR, HC1_DIR, PausedClock, RUNNING_RPT, actor, config, id, path};
use tokio::sync::broadcast;

const HC2_DIR: &str = r"C:\Games\Arma3\A3MasterTSS\Servers\hc2";
/// HC2 is stopped at the start: its newest fixture RPT is its current file.
const HC2_CURRENT: &str = "arma3server_x64_2026-12-04_00-48-31.rpt";
const HC1_OLD_A: &str = "arma3server_x64_2026-11-30_16-30-45.rpt";

// ---- A host that counts file access and can delete or empty a file on open -----------------

#[derive(Default)]
struct Hooks {
    /// Every `open_shared`, by full path (lower-cased).
    opens: Mutex<Vec<String>>,
    /// Every `list_dir`.
    listings: AtomicUsize,
    /// Delete this file (lower-cased path) at its open after `skip` more opens.
    delete_on_open: Mutex<Option<(String, usize)>>,
    /// Opens of this file (lower-cased path) read as an empty file: cut or replaced.
    empty: Mutex<Option<String>>,
    /// How many deletions the hook made.
    deleted: AtomicUsize,
    /// Opens of this file (lower-cased path) are refused: access denied.
    denied: Mutex<Option<String>>,
}

impl Hooks {
    fn opens(&self) -> usize {
        self.opens.lock().unwrap().len()
    }

    fn delete_at_open(&self, file: &WinPath, skip: usize) {
        *self.delete_on_open.lock().unwrap() = Some((file.as_str().to_ascii_lowercase(), skip));
    }

    fn empty_on_open(&self, file: &WinPath) {
        *self.empty.lock().unwrap() = Some(file.as_str().to_ascii_lowercase());
    }

    fn deny(&self, file: Option<&WinPath>) {
        *self.denied.lock().unwrap() = file.map(|f| f.as_str().to_ascii_lowercase());
    }
}

#[derive(Clone)]
struct HookHost {
    inner: MockHost,
    hooks: Arc<Hooks>,
}

enum HookFile {
    Mock(MockFile),
    Empty(Cursor<Vec<u8>>),
}

impl Read for HookFile {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Mock(f) => f.read(buf),
            Self::Empty(f) => f.read(buf),
        }
    }
}

impl Seek for HookFile {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        match self {
            Self::Mock(f) => f.seek(to),
            Self::Empty(f) => f.seek(to),
        }
    }
}

impl HostBackend for HookHost {
    type File = HookFile;

    fn services(&self) -> Result<Vec<ServiceInfo>, HostError> {
        self.inner.services()
    }
    fn status(&self, s: &agent_protocol::ServiceId) -> Result<ServiceStatus, HostError> {
        self.inner.status(s)
    }
    fn start(&self, s: &agent_protocol::ServiceId) -> Result<(), HostError> {
        self.inner.start(s)
    }
    fn stop(&self, s: &agent_protocol::ServiceId) -> Result<(), HostError> {
        self.inner.stop(s)
    }
    fn game_process(
        &self,
        s: &agent_protocol::ServiceId,
    ) -> Result<Option<GameProcess>, HostError> {
        self.inner.game_process(s)
    }
    fn udp_port_in_use(&self, port: u16) -> Result<bool, HostError> {
        self.inner.udp_port_in_use(port)
    }
    fn list_dir(&self, dir: &WinPath) -> Result<Vec<DirEntry>, HostError> {
        self.hooks.listings.fetch_add(1, Ordering::SeqCst);
        self.inner.list_dir(dir)
    }
    fn open_shared(&self, file: &WinPath) -> Result<HookFile, HostError> {
        let name = file.as_str().to_ascii_lowercase();
        self.hooks.opens.lock().unwrap().push(name.clone());
        let delete = {
            let mut armed = self.hooks.delete_on_open.lock().unwrap();
            match armed.as_mut() {
                Some((n, 0)) if *n == name => {
                    *armed = None;
                    true
                }
                Some((n, skip)) if *n == name => {
                    *skip -= 1;
                    false
                }
                _ => false,
            }
        };
        if self.hooks.denied.lock().unwrap().as_deref() == Some(name.as_str()) {
            return Err(HostError::AccessDenied(file.to_string()));
        }
        if delete {
            self.inner.delete(file).unwrap();
            self.hooks.deleted.fetch_add(1, Ordering::SeqCst);
        }
        if self.hooks.empty.lock().unwrap().as_deref() == Some(name.as_str()) {
            return Ok(HookFile::Empty(Cursor::new(Vec::new())));
        }
        self.inner.open_shared(file).map(HookFile::Mock)
    }
    fn a2s_info(&self, addr: SocketAddr) -> Result<Option<A2sInfo>, HostError> {
        self.inner.a2s_info(addr)
    }
    fn watch(
        &self,
        services: &[agent_protocol::ServiceId],
        dirs: &[WinPath],
        sink: EventSink,
    ) -> Result<Watch, HostError> {
        self.inner.watch(services, dirs, sink)
    }
    fn utc_offset(&self, at: SystemTime) -> Result<i32, HostError> {
        self.inner.utc_offset(at)
    }
}

// ---- Setup --------------------------------------------------------------------------------

struct Setup {
    host: MockHost,
    hooks: Arc<Hooks>,
    registry: Arc<Registry<HookHost>>,
    handler: Arc<AgentHandler<HookHost>>,
    rx: broadcast::Receiver<Push>,
    _dir: tempfile::TempDir,
}

impl Setup {
    async fn ask(&self, body: Request) -> Response {
        self.handler.handle(actor(), body).await
    }
}

async fn setup() -> Setup {
    setup_with(|_| {}).await
}

async fn setup_with(prepare: impl FnOnce(&MockHost)) -> Setup {
    let clock: Arc<dyn Clock> = Arc::new(PausedClock::new());
    let host = MockHost::new(Arc::clone(&clock)).unwrap();
    prepare(&host);
    let hooks = Arc::new(Hooks::default());
    let hooked = Arc::new(HookHost {
        inner: host.clone(),
        hooks: Arc::clone(&hooks),
    });
    let config = config();
    let topo = Arc::new(Topology::from_config(&config));
    let (pushes, rx) = broadcast::channel(4096);
    // The monitor reads the plain host: the hooks see the registry's and the handler's access.
    let (monitor, _task) = monitor::spawn(
        Arc::new(host.clone()),
        Arc::clone(&topo),
        config.allowlist().clone(),
        Settings::new(config.follow_interval()),
        Arc::clone(&clock),
        pushes.clone(),
    )
    .await
    .unwrap();
    let (registry, _tasks) = Registry::spawn(
        Arc::clone(&hooked),
        Arc::clone(&topo),
        &config,
        &monitor,
        pushes.clone(),
    )
    .await;
    let dir = tempfile::tempdir().unwrap();
    let controller = Controller::new(
        hooked,
        Arc::clone(&topo),
        &config,
        clock,
        monitor.clone(),
        pushes,
        Arc::new(AuditLog::open(&dir.path().join(AUDIT_FILE)).unwrap()),
    );
    let logs = Arc::new(LogsHandler::new(
        Arc::clone(&registry),
        Arc::clone(&topo),
        config.allowlist().clone(),
    ));
    let handler = Arc::new(AgentHandler::new(
        controller,
        monitor,
        topo,
        "test".into(),
        logs,
    ));
    Setup {
        host,
        hooks,
        registry,
        handler,
        rx,
        _dir: dir,
    }
}

fn log(service: &str, file: &str) -> LogRef {
    LogRef {
        service: id(service),
        kind: LogKind::Rpt,
        file: FileId::try_from(file).unwrap(),
    }
}

fn hc1(file: &str) -> LogRef {
    log("TSS-HC1", file)
}

fn hc2(file: &str) -> LogRef {
    log("TSS-HC2", file)
}

fn page(cursor: Option<u64>, limit: u32) -> Page {
    Page {
        cursor,
        limit: PageLimit::try_from(limit).unwrap(),
    }
}

fn literal(pattern: &str) -> SearchQuery {
    SearchQuery {
        pattern: pattern.to_owned(),
        regex: false,
    }
}

/// Waits until no slot is building (paused time stands still while a build runs).
async fn settle(registry: &Registry<HookHost>) {
    for _ in 0..400 {
        if !registry
            .slots()
            .iter()
            .any(|s| matches!(s.state, SlotState::Building { .. }))
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("the registry never settled: {:?}", registry.slots());
}

/// RPT lines `HH:MM:SS text`, CRLF-ended.
fn lines(texts: &[String]) -> Vec<u8> {
    texts
        .iter()
        .flat_map(|t| format!(" 1:00:00 {t}\r\n").into_bytes())
        .collect()
}

/// A fresh index of the whole file, as a rescan would group it.
fn rescan(host: &MockHost, dir: &str, name: &str) -> FileIndex {
    let mut file = host.open_shared(&path(dir, name)).unwrap();
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).unwrap();
    let mut parser = EntryParser::new(name_time(name));
    let mut index = FileIndex::new(config().patterns());
    let entries = parser.feed(&bytes);
    index.push(&entries, &parser);
    index
}

/// The next push `pred` accepts, within `within` of paused time.
async fn next_push(
    rx: &mut broadcast::Receiver<Push>,
    within: Duration,
    mut pred: impl FnMut(&Push) -> bool,
) -> Push {
    tokio::time::timeout(within, async {
        loop {
            let push = rx.recv().await.unwrap();
            if pred(&push) {
                return push;
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("no matching push within {within:?}"))
}

fn error_of(response: &Response) -> Option<&LogError> {
    match response {
        Response::LogError { error } => Some(error),
        _ => None,
    }
}

async fn tail(s: &Setup, log: LogRef) -> SubscriptionId {
    match s.ask(Request::Tail { log }).await {
        Response::Tailing { subscription, .. } => subscription,
        other => panic!("{other:?}"),
    }
}

/// The entries pushed to `sub` until at least `want` arrived; every push checked for size.
async fn tailed(
    rx: &mut broadcast::Receiver<Push>,
    sub: SubscriptionId,
    want: usize,
) -> (Vec<Entry>, usize) {
    let mut got = Vec::new();
    let mut pushes = 0;
    while got.len() < want {
        let push = next_push(
            rx,
            Duration::from_secs(10),
            |p| matches!(p, Push::Tail { subscription, .. } if *subscription == sub),
        )
        .await;
        let encoded = serde_json::to_vec(&push).unwrap().len();
        assert!(encoded <= FRAME_BUDGET, "a push of {encoded} bytes");
        assert!(encode(&Frame::Push { body: push.clone() }).len() <= MAX_FRAME_BYTES);
        pushes += 1;
        if let Push::Tail { entries, .. } = push {
            got.extend(entries);
        }
    }
    (got, pushes)
}

fn hits(response: Response) -> (Vec<Entry>, Option<u64>, bool) {
    match response {
        Response::SearchHits { page } => (page.hits, page.next, page.truncated),
        other => panic!("{other:?}"),
    }
}

// ---- Tests --------------------------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn deleted_while_building_searching_tailing() {
    // Enough entries for a search of more than one turn.
    let filler: Vec<String> = (0..10_000).map(|i| format!("filler {i}")).collect();
    let mut s = setup_with(|h| {
        h.append(&path(HC1_DIR, RUNNING_RPT), &lines(&filler))
            .unwrap();
    })
    .await;
    settle(&s.registry).await;
    let sub = tail(&s, hc2(HC2_CURRENT)).await;
    let before = s.registry.approx_bytes();

    // Deleted while its index builds.
    s.hooks.delete_at_open(&path(HC1_DIR, HC1_OLD_A), 0);
    let r = s
        .ask(Request::Problems {
            log: hc1(HC1_OLD_A),
            filter: Filter::default(),
        })
        .await;
    assert_eq!(error_of(&r), Some(&LogError::FileGone), "{r:?}");
    assert_eq!(s.hooks.deleted.load(Ordering::SeqCst), 1);

    // Deleted between two turns of a search.
    s.hooks.delete_at_open(&path(HC1_DIR, RUNNING_RPT), 1);
    let r = s
        .ask(Request::Search {
            log: hc1(RUNNING_RPT),
            query: literal("never written anywhere"),
            filter: Filter::default(),
            page: page(None, 500),
        })
        .await;
    assert_eq!(error_of(&r), Some(&LogError::FileGone), "{r:?}");
    assert_eq!(s.hooks.deleted.load(Ordering::SeqCst), 2);

    // Deleted while tailed.
    s.host.delete(&path(HC2_DIR, HC2_CURRENT)).unwrap();
    let push = next_push(
        &mut s.rx,
        Duration::from_secs(5),
        |p| matches!(p, Push::TailEnded { subscription, .. } if *subscription == sub),
    )
    .await;
    assert!(
        matches!(
            push,
            Push::TailEnded {
                reason: TailEnd::FileGone,
                ..
            }
        ),
        "{push:?}"
    );

    // Gone from the listings, and their index memory released.
    let running = LogKey::from(hc1(RUNNING_RPT));
    for _ in 0..100 {
        if s.registry.slots().iter().all(|slot| slot.key != running) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    settle(&s.registry).await;
    for (service, gone) in [
        ("TSS-HC1", HC1_OLD_A),
        ("TSS-HC1", RUNNING_RPT),
        ("TSS-HC2", HC2_CURRENT),
    ] {
        let Response::Logs { files } = s
            .ask(Request::ListLogs {
                service: id(service),
            })
            .await
        else {
            panic!("no listing");
        };
        assert_ne!(files, []);
        assert!(files.iter().all(|f| f.file.as_str() != gone), "{files:?}");
    }
    assert!(
        s.registry.approx_bytes() < before,
        "{} >= {before}",
        s.registry.approx_bytes()
    );
    for gone in [hc1(HC1_OLD_A), hc1(RUNNING_RPT), hc2(HC2_CURRENT)] {
        let r = s
            .ask(Request::Timeline {
                log: gone,
                filter: Filter::default(),
                page: page(None, 10),
                direction: Direction::Forward,
                anchor: None,
                before: 0,
            })
            .await;
        assert_eq!(error_of(&r), Some(&LogError::FileGone), "{r:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn storm_tail_split_under_budget() {
    let mut s = setup().await;
    settle(&s.registry).await;
    let log = hc2(HC2_CURRENT);
    let start = s
        .registry
        .open(&LogKey::from(log.clone()))
        .await
        .unwrap()
        .with_index(FileIndex::len);
    let sub = tail(&s, log).await;
    let texts: Vec<String> = (0..50_000)
        .map(|i| match i % 3 {
            0 => format!("Player storm{i} connected"),
            1 => format!("Warning Message: no entry 'cfg{i}'"),
            _ => format!("Ragdoll {i} fell over"),
        })
        .collect();
    // All within one tick.
    s.host
        .append(&path(HC2_DIR, HC2_CURRENT), &lines(&texts))
        .unwrap();
    // The fixture's open last entry, then every appended one but the last (still open).
    let (got, push_count) = tailed(&mut s.rx, sub, texts.len()).await;
    assert_eq!(got.len(), texts.len());
    assert!(push_count > 1, "{push_count} push(es)");
    let fresh = rescan(&s.host, HC2_DIR, HC2_CURRENT);
    for (n, e) in got.iter().enumerate() {
        assert_eq!(e.index, start + n as u64, "pushes out of order");
        assert_eq!(Some(e.group), fresh.group_of(e.index), "{e:?}");
    }
    let pushed: Vec<&str> = got[1..].iter().map(|e| e.text.as_str()).collect();
    let appended: Vec<&str> = texts[..texts.len() - 1]
        .iter()
        .map(String::as_str)
        .collect();
    assert_eq!(pushed, appended);
}

#[tokio::test(start_paused = true)]
async fn tail_gets_grouped_entries() {
    let mut s = setup().await;
    settle(&s.registry).await;
    let log = hc2(HC2_CURRENT);
    let start = s
        .registry
        .open(&LogKey::from(log.clone()))
        .await
        .unwrap()
        .with_index(FileIndex::len);
    let sub = tail(&s, log).await;
    let texts: Vec<String> = (0..40)
        .map(|i| match i % 3 {
            0 => format!("Player {i} connected"),
            1 => format!("Warning Message: no entry {i}"),
            _ => format!("Ragdoll {i} fell over"),
        })
        .collect();
    s.host
        .append(&path(HC2_DIR, HC2_CURRENT), &lines(&texts))
        .unwrap();
    let (got, _) = tailed(&mut s.rx, sub, texts.len()).await;
    assert_eq!(got.len(), texts.len());
    let fresh = rescan(&s.host, HC2_DIR, HC2_CURRENT);
    for (n, e) in got.iter().enumerate() {
        assert_eq!(e.index, start + n as u64);
        assert_eq!(Some(e.group), fresh.group_of(e.index), "{e:?}");
    }
    assert_eq!(got.last().unwrap().text, texts[38]);
    assert_eq!(
        s.ask(Request::Untail { subscription: sub }).await,
        Response::Untailed
    );
}

#[tokio::test(start_paused = true)]
async fn invalid_regex_answers_bad_pattern() {
    let s = setup().await;
    settle(&s.registry).await;
    for pattern in ["(", "a{99999999}", "[z-a]"] {
        let r = s
            .ask(Request::Search {
                log: hc2(HC2_CURRENT),
                query: SearchQuery {
                    pattern: pattern.to_owned(),
                    regex: true,
                },
                filter: Filter::default(),
                page: page(None, 10),
            })
            .await;
        assert!(
            matches!(error_of(&r), Some(LogError::BadPattern { .. })),
            "{pattern}: {r:?}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn search_paging_stable_while_growing_end_to_end() {
    let s = setup().await;
    settle(&s.registry).await;
    let file = path(HC2_DIR, HC2_CURRENT);
    let batch = |from: usize| -> Vec<String> {
        (from..from + 30)
            .map(|i| {
                if i % 2 == 0 {
                    format!("needle {i} found")
                } else {
                    format!("hay {i}")
                }
            })
            .collect()
    };
    s.host.append(&file, &lines(&batch(0))).unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    let search = |cursor| Request::Search {
        log: hc2(HC2_CURRENT),
        query: literal("needle"),
        filter: Filter::default(),
        page: page(cursor, 4),
    };
    let (first, next, truncated) = hits(s.ask(search(None)).await);
    assert_eq!(first.len(), 4);
    assert!(truncated);
    let mut seen = first;
    // The file grows between pages.
    s.host.append(&file, &lines(&batch(30))).unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    let mut cursor = next;
    let mut pages = 0;
    while let Some(c) = cursor {
        let (page_hits, next, _) = hits(s.ask(search(Some(c))).await);
        assert!(page_hits.len() <= 4);
        seen.extend(page_hits);
        cursor = next;
        pages += 1;
        assert!(pages < 100, "paging never ends");
    }
    let indices: Vec<u64> = seen.iter().map(|e| e.index).collect();
    assert!(indices.windows(2).all(|w| w[0] < w[1]), "{indices:?}");
    // The same hits as one search of the grown file: no repeats, no gaps.
    let (all, _, _) = hits(
        s.ask(Request::Search {
            log: hc2(HC2_CURRENT),
            query: literal("needle"),
            filter: Filter::default(),
            page: page(None, 500),
        })
        .await,
    );
    assert_eq!(seen, all);
    // Every needle but the last line (still open) is found.
    assert_eq!(all.len(), 30);
}

#[tokio::test(start_paused = true)]
async fn unknown_service_or_file_not_found() {
    let s = setup().await;
    settle(&s.registry).await;
    let requests = |log: LogRef| {
        vec![
            Request::ListLogs {
                service: log.service.clone(),
            },
            Request::Problems {
                log: log.clone(),
                filter: Filter::default(),
            },
            Request::Timeline {
                log: log.clone(),
                filter: Filter::default(),
                page: page(None, 10),
                direction: Direction::Forward,
                anchor: None,
                before: 0,
            },
            Request::Expand {
                log: log.clone(),
                first_index: 0,
                last_index: None,
                page: page(None, 10),
            },
            Request::Search {
                log: log.clone(),
                query: literal("x"),
                filter: Filter::default(),
                page: page(None, 10),
            },
            Request::Raw {
                log: log.clone(),
                offset: 0,
                len: 1024,
            },
            Request::Tail { log },
        ]
    };
    let opens = s.hooks.opens();
    let listings = s.hooks.listings.load(Ordering::SeqCst);
    // Not allowlisted; allowlisted but not watched.
    for service in ["Spooler", "TSS Unknown"] {
        for request in requests(log(service, RUNNING_RPT)) {
            let r = s.ask(request.clone()).await;
            assert_eq!(
                error_of(&r),
                Some(&LogError::NotFound),
                "{request:?}: {r:?}"
            );
        }
    }
    assert_eq!(s.hooks.opens(), opens);
    assert_eq!(s.hooks.listings.load(Ordering::SeqCst), listings);
    // A file id that isn't in the listing, however it looks.
    for file in ["..", "..\\x.rpt", "../x.rpt"] {
        assert!(FileId::try_from(file).is_err(), "{file}");
    }
    for file in [
        "..arma3server_x64_2026-12-04_14-00-00.rpt",
        "arma3server_x64_2026-12-04_14-00-00.rpt..",
        "server.cfg",
    ] {
        for request in requests(hc1(file)).into_iter().skip(1) {
            let r = s.ask(request.clone()).await;
            assert_eq!(
                error_of(&r),
                Some(&LogError::NotFound),
                "{request:?}: {r:?}"
            );
        }
    }
    assert_eq!(
        s.hooks.opens(),
        opens,
        "{:?}",
        s.hooks.opens.lock().unwrap()
    );
}

#[tokio::test(start_paused = true)]
async fn raw_over_1_mib_not_found() {
    let s = setup().await;
    settle(&s.registry).await;
    let raw = |len| Request::Raw {
        log: hc2(HC2_CURRENT),
        offset: 0,
        len,
    };
    let r = s.ask(raw(1024 * 1024 + 1)).await;
    assert_eq!(error_of(&r), Some(&LogError::NotFound), "{r:?}");
    let r = s.ask(raw(u32::MAX)).await;
    assert_eq!(error_of(&r), Some(&LogError::NotFound), "{r:?}");
    match s.ask(raw(1024 * 1024)).await {
        Response::Raw { text, eof, next } => {
            assert_ne!(text, "");
            assert!(eof);
            assert_eq!(next, None);
        }
        other => panic!("{other:?}"),
    }
}

#[tokio::test(start_paused = true)]
async fn raw_reads_an_old_file_without_indexing_it() {
    let s = setup().await;
    settle(&s.registry).await;
    let slots = s.registry.slots();
    let bytes = s.registry.approx_bytes();
    let r = s
        .ask(Request::Raw {
            log: hc1(HC1_OLD_A),
            offset: 0,
            len: 4096,
        })
        .await;
    assert!(
        matches!(&r, Response::Raw { text, .. } if !text.is_empty()),
        "{r:?}"
    );
    settle(&s.registry).await;
    assert_eq!(s.registry.slots(), slots);
    assert_eq!(s.registry.approx_bytes(), bytes);
    // Deleted, it answers FileGone; never listed, NotFound.
    s.host.delete(&path(HC1_DIR, HC1_OLD_A)).unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    let r = s
        .ask(Request::Raw {
            log: hc1(HC1_OLD_A),
            offset: 0,
            len: 4096,
        })
        .await;
    assert!(
        matches!(error_of(&r), Some(LogError::FileGone | LogError::NotFound)),
        "{r:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn raw_chunks_stitch_the_file() {
    let s = setup().await;
    settle(&s.registry).await;
    let file = path(HC2_DIR, HC2_CURRENT);
    let mut whole = String::new();
    let mut offset = 0;
    for _ in 0..1000 {
        let Response::Raw { text, eof, next } = s
            .ask(Request::Raw {
                log: hc2(HC2_CURRENT),
                offset,
                len: 4096,
            })
            .await
        else {
            panic!("not raw");
        };
        whole.push_str(&text);
        if eof {
            break;
        }
        offset = next.unwrap();
    }
    let mut bytes = Vec::new();
    s.host
        .open_shared(&file)
        .unwrap()
        .read_to_end(&mut bytes)
        .unwrap();
    let redacted: String = String::from_utf8_lossy(&bytes)
        .split_inclusive('\n')
        .map(|line| agent_core::logs::redact(line).into_owned())
        .collect();
    assert_eq!(whole, redacted);
}

#[tokio::test(start_paused = true)]
async fn disconnect_drops_subscriptions() {
    let mut s = setup().await;
    settle(&s.registry).await;
    let sub = tail(&s, hc2(HC2_CURRENT)).await;
    s.handler.disconnected();
    assert!(!s.registry.unsubscribe(sub), "still subscribed");
    let texts: Vec<String> = (0..5).map(|i| format!("after {i}")).collect();
    s.host
        .append(&path(HC2_DIR, HC2_CURRENT), &lines(&texts))
        .unwrap();
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(
        !std::iter::from_fn(|| s.rx.try_recv().ok())
            .any(|p| matches!(p, Push::Tail { subscription, .. } if subscription == sub))
    );
}

#[tokio::test(start_paused = true)]
async fn replaced_file_answers_file_gone() {
    let s = setup().await;
    settle(&s.registry).await;
    // The file is cut to nothing after it was indexed: no planned entry can be read.
    s.hooks.empty_on_open(&path(HC2_DIR, HC2_CURRENT));
    let filter = Filter {
        severities: vec![Severity::Info, Severity::Warning, Severity::Error],
        ..Filter::default()
    };
    for request in [
        Request::Timeline {
            log: hc2(HC2_CURRENT),
            filter: filter.clone(),
            page: page(Some(3), 10),
            direction: Direction::Forward,
            anchor: None,
            before: 0,
        },
        Request::Expand {
            log: hc2(HC2_CURRENT),
            first_index: 3,
            last_index: None,
            page: page(None, 10),
        },
        // Skipped by the prefilter, and parsed.
        Request::Search {
            log: hc2(HC2_CURRENT),
            query: literal("a"),
            filter: Filter::default(),
            page: page(None, 10),
        },
        Request::Search {
            log: hc2(HC2_CURRENT),
            query: SearchQuery {
                pattern: ".".into(),
                regex: true,
            },
            filter: Filter::default(),
            page: page(None, 10),
        },
    ] {
        let r = s.ask(request.clone()).await;
        assert_eq!(
            error_of(&r),
            Some(&LogError::FileGone),
            "{request:?}: {r:?}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn problems_time_range_same_dense_and_sparse() {
    let s = setup().await;
    settle(&s.registry).await;
    let ask = || {
        s.ask(Request::Problems {
            log: hc2(HC2_CURRENT),
            filter: Filter {
                from: Some(UnixMillis::new(0)),
                to: Some(UnixMillis::new(4_000_000_000_000)),
                ..Filter::default()
            },
        })
    };
    let dense = ask().await;
    assert!(
        matches!(&dense, Response::Problems { groups, .. } if !groups.is_empty()),
        "{dense:?}"
    );
    s.registry.set_memory_cap(0);
    assert!(s.registry.slots().iter().all(|slot| slot.sparse));
    assert_eq!(ask().await, dense);
}

/// A tiny deterministic generator.
struct Lcg(u64);

impl Lcg {
    fn next(&mut self, below: u64) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) % below.max(1)
    }
}

/// A storm RPT's lines: many short entries, and a stretch of big ones (40, from line 1000)
/// full of characters JSON escapes, alternating so they don't fold.
fn storm_texts() -> Vec<String> {
    (0..20_000)
        .map(|i: usize| {
            if (1000..1040).contains(&i) {
                let word = if i.is_multiple_of(2) { "alpha" } else { "beta" };
                format!("Big {word} {i}: {}", "\"q\\ ".repeat(15_000))
            } else {
                match i % 4 {
                    0 => format!("Player p{i} connected"),
                    1 => format!("Warning Message: no entry 'cfg{i}'"),
                    2 => format!("Error in expression <x{i}>"),
                    _ => format!("Ragdoll {i} fell over"),
                }
            }
        })
        .collect()
}

/// The `n`th request of the fuzz loop over `log`, with `len` entries; `stretch` is the first
/// big entry, `raw_next` where the raw download goes on.
fn fuzz_request(
    n: usize,
    rng: &mut Lcg,
    log: &LogRef,
    len: u64,
    stretch: u64,
    raw_next: u64,
) -> Request {
    let cursor = if n.is_multiple_of(5) {
        stretch
    } else {
        rng.next(len)
    };
    let filter = match rng.next(3) {
        0 => Filter::default(),
        1 => Filter {
            severities: vec![Severity::Info, Severity::Warning],
            ..Filter::default()
        },
        _ => Filter {
            from: Some(UnixMillis::new(0)),
            ..Filter::default()
        },
    };
    let log = log.clone();
    match n % 10 {
        0 => Request::Problems { log, filter },
        1 => Request::Timeline {
            log,
            filter,
            page: page(Some(cursor), 500),
            direction: Direction::Forward,
            anchor: None,
            before: 0,
        },
        6 => Request::Timeline {
            log,
            filter,
            page: page(Some(cursor + 500), 500),
            direction: Direction::Backward,
            anchor: None,
            before: 0,
        },
        7 => Request::Timeline {
            log,
            filter,
            page: page(None, 500),
            direction: Direction::Forward,
            anchor: Some(if rng.next(2) == 0 {
                Anchor::Index { index: cursor }
            } else {
                Anchor::Time {
                    at: UnixMillis::new(
                        1_764_806_400_000 + i64::try_from(rng.next(86_400_000)).unwrap(),
                    ),
                }
            }),
            before: u32::try_from(rng.next(500)).unwrap(),
        },
        8 => Request::Entries {
            log,
            from: cursor,
            to: cursor + rng.next(5000),
            page: page(None, 500),
        },
        9 => Request::Milestones { log },
        2 => Request::Expand {
            log,
            first_index: cursor,
            last_index: Some(cursor + rng.next(2000)),
            page: page(None, 500),
        },
        3 => Request::Search {
            log,
            query: if rng.next(2) == 0 {
                literal("\"q")
            } else {
                SearchQuery {
                    pattern: ".".into(),
                    regex: true,
                }
            },
            filter,
            page: page(Some(cursor), 500),
        },
        4 => Request::Raw {
            log,
            offset: raw_next,
            len: 1024 * 1024,
        },
        _ => Request::ListLogs {
            service: id("TSS-HC2"),
        },
    }
}

/// `r` fits one frame, with the largest request id.
fn assert_fits(r: &Response) {
    let frame = encode(&Frame::Response {
        id: RequestId::new(u64::MAX),
        body: r.clone(),
    });
    assert!(frame.len() <= MAX_FRAME_BYTES, "{} bytes", frame.len());
}

#[tokio::test(start_paused = true)]
async fn every_response_fits_frame() {
    let texts = storm_texts();
    let s = setup_with(|h| {
        h.append(&path(HC2_DIR, HC2_CURRENT), &lines(&texts))
            .unwrap();
    })
    .await;
    settle(&s.registry).await;
    let log = hc2(HC2_CURRENT);
    let len = s
        .registry
        .open(&LogKey::from(log.clone()))
        .await
        .unwrap()
        .with_index(FileIndex::len);
    // The last line is still open: text `i` is entry `base + i`.
    let base = len - (texts.len() as u64 - 1);
    let stretch = base + 1000;
    let mut rng = Lcg(7);
    let mut answered = std::collections::BTreeMap::<&str, usize>::new();
    let mut raw_next = Some(0);
    let mut raw_shrunk = false;
    for n in 0..100 {
        let request = fuzz_request(n, &mut rng, &log, len, stretch, raw_next.unwrap_or(0));
        let r = s.ask(request).await;
        assert_fits(&r);
        let kind = match &r {
            Response::Problems { .. } => "problems",
            Response::Timeline { page } if !page.rows.is_empty() => "timeline",
            Response::Expanded { entries, .. } if !entries.is_empty() => "expanded",
            Response::SearchHits { page } if !page.hits.is_empty() => "search",
            Response::Raw { text, next, .. } => {
                // A chunk of the big stretch: escaping makes it much longer than its bytes.
                let escaped = serde_json::to_string(text).unwrap().len();
                raw_shrunk |= escaped > FRAME_BUDGET / 2 && escaped > text.len() * 13 / 10;
                raw_next = *next;
                "raw"
            }
            Response::Logs { .. } => "logs",
            Response::Milestones { .. } => "milestones",
            Response::LogError { .. } | Response::Internal { .. } => panic!("{r:?}"),
            _ => "empty",
        };
        *answered.entry(kind).or_default() += 1;
    }
    for kind in [
        "problems",
        "timeline",
        "expanded",
        "search",
        "raw",
        "logs",
        "milestones",
    ] {
        assert!(
            answered.contains_key(kind),
            "no {kind} answer: {answered:?}"
        );
    }
    assert!(raw_shrunk, "no raw chunk of the big stretch");
    // The big stretch: a page that would hold them all is cut, and goes on from there.
    let r = s
        .ask(Request::Timeline {
            log: log.clone(),
            filter: Filter::default(),
            page: page(Some(stretch), 500),
            direction: Direction::Forward,
            anchor: None,
            before: 0,
        })
        .await;
    assert_fits(&r);
    let Response::Timeline { page: cut } = r else {
        panic!("{r:?}");
    };
    assert!(cut.rows.len() < 40, "{} rows", cut.rows.len());
    assert!(cut.next.is_some_and(|n| n > stretch));
    assert!(matches!(cut.rows[0], TimelineRow::Entry { .. }));
}

#[tokio::test(start_paused = true)]
async fn raw_pages_past_a_nul_line() {
    let mut nul = vec![0u8; 300 * 1024];
    nul.extend_from_slice(b"\r\n 1:00:00 after the crash\r\n");
    let s = setup_with(|h| {
        h.append(&path(HC1_DIR_FOR_RAW, HC1_OLD_A), &nul).unwrap();
    })
    .await;
    settle(&s.registry).await;
    let mut offset = 0;
    let mut whole = String::new();
    for _ in 0..100 {
        let response = s
            .ask(Request::Raw {
                log: hc1(HC1_OLD_A),
                offset,
                len: 1024 * 1024,
            })
            .await;
        assert_fits(&response);
        let Response::Raw { text, eof, next } = response else {
            panic!("not raw: {response:?}");
        };
        whole.push_str(&text);
        if eof {
            break;
        }
        offset = next.unwrap();
    }
    // The line after one past the raw-line limit is masked: whether that one dangles (a
    // password key at its end) is unknown.
    assert!(
        whole.ends_with("bytes cut]\r\n***\r\n"),
        "{}",
        &whole[whole.len() - 40..]
    );
}

const HC1_DIR_FOR_RAW: &str = r"C:\Games\Arma3\A3MasterTSS\Servers\hc1";

// ---- #15: a password value on the line after its key ----------------------------------------

/// A made-up value, never a real password.
const VALUE: &str = "hunter2";

/// CRLF records with the value on the line after its key: as an entry's first line, as a
/// continuation record, after a bare LF inside a record, and inside a script error's code.
fn split_password(tag: &str) -> Vec<u8> {
    format!(
        " 1:00:00 {tag} config password =\r\n\
         \x201:00:00 {VALUE}\r\n\
         \x201:00:00 {tag} block password =\r\n\
         {VALUE}\r\n\
         \x201:00:00 {tag} soft password =\n{VALUE}\r\n\
         \x201:00:00 Error in expression <_password =\n{VALUE}>\r\n\
         \x201:00:00   Error position: <{tag}>\r\n\
         \x201:00:00   Error Undefined variable in expression: _x\r\n\
         \x201:00:00 {tag} after\r\n"
    )
    .into_bytes()
}

/// The response as sent, checked for the value.
fn assert_masked(what: &str, response: &impl serde::Serialize) {
    let json = serde_json::to_string(response).unwrap();
    assert!(!json.contains(VALUE), "{what}: {json}");
}

#[tokio::test(start_paused = true)]
async fn split_password_is_masked_in_every_response() {
    let mut s = setup_with(|h| {
        h.append(&path(HC2_DIR, HC2_CURRENT), &split_password("old"))
            .unwrap();
    })
    .await;
    settle(&s.registry).await;
    let log = hc2(HC2_CURRENT);
    let file = path(HC2_DIR, HC2_CURRENT);
    let mut bytes = Vec::new();
    s.host
        .open_shared(&file)
        .unwrap()
        .read_to_end(&mut bytes)
        .unwrap();
    assert!(bytes.windows(VALUE.len()).any(|w| w == VALUE.as_bytes()));
    // The value entry: the first entry that follows a dangling line.
    let value_index = EntryParser::new(name_time(HC2_CURRENT))
        .feed(&bytes)
        .iter()
        .position(|e| !e.masker.is_clean())
        .unwrap() as u64;
    let value_offset = bytes
        .windows(VALUE.len() + 9)
        .position(|w| w == format!(" 1:00:00 {VALUE}").as_bytes())
        .unwrap() as u64;

    let sub = tail(&s, log.clone()).await;
    for sparse in [false, true] {
        if sparse {
            s.registry.set_memory_cap(0);
            assert!(s.registry.slots().iter().all(|slot| slot.sparse));
        }
        assert_requests_masked(&s, &log, sparse, value_index, value_offset).await;
    }

    // Tail pushes: the same records appended live, then one more line to finish them.
    s.host.append(&file, &split_password("new")).unwrap();
    s.host.append(&file, b" 1:00:00 closing\r\n").unwrap();
    let mut pushed = Vec::new();
    while !pushed.iter().any(|e: &Entry| e.text == "new after") {
        let (got, _) = tailed(&mut s.rx, sub, 1).await;
        pushed.extend(got);
    }
    assert!(pushed.iter().any(|e| e.text == "***"), "{pushed:?}");
    assert_masked("tail", &pushed);
}

#[tokio::test(start_paused = true)]
async fn dangling_chain_and_tail_resume() {
    let mut s = setup().await;
    settle(&s.registry).await;
    let file = path(HC2_DIR, HC2_CURRENT);
    let sub = tail(&s, hc2(HC2_CURRENT)).await;
    // The key is the last line of one tick: it finishes the fixture's open entry.
    s.host
        .append(&file, b" 1:00:00 chain password =\r\n")
        .unwrap();
    let (first, _) = tailed(&mut s.rx, sub, 1).await;
    assert!(first.iter().all(|e| !e.text.contains("chain")), "{first:?}");
    // The value arrives in the next tick, behind a second dangling line.
    s.host
        .append(
            &file,
            format!(" 1:00:00 password =\r\n 1:00:00 {VALUE}\r\n 1:00:00 done\r\n 1:00:00 x\r\n")
                .as_bytes(),
        )
        .unwrap();
    let (got, _) = tailed(&mut s.rx, sub, 4).await;
    let texts: Vec<&str> = got.iter().map(|e| e.text.as_str()).collect();
    assert_eq!(texts, ["chain password =***", "***", "***", "done"]);
    assert_masked("tail", &got);
}

/// Timeline, Expand at the value entry, Search for the value, Problems and Raw (from the
/// start and from the value line) of `log`: none holds the value.
async fn assert_requests_masked(
    s: &Setup,
    log: &LogRef,
    sparse: bool,
    value_index: u64,
    value_offset: u64,
) {
    let what = |kind: &str| format!("{kind} (sparse: {sparse})");
    let mut cursor = None;
    let mut rows = Vec::new();
    loop {
        let timeline = s
            .ask(Request::Timeline {
                log: log.clone(),
                filter: Filter::default(),
                page: page(cursor, 500),
                direction: Direction::Forward,
                anchor: None,
                before: 0,
            })
            .await;
        assert_masked(&what("timeline"), &timeline);
        let Response::Timeline { page } = timeline else {
            panic!("{timeline:?}");
        };
        rows.extend(page.rows);
        cursor = page.next;
        if cursor.is_none() {
            break;
        }
    }
    assert!(
        serde_json::to_string(&rows).unwrap().contains("\"***\""),
        "{rows:?}"
    );
    let expand = s
        .ask(Request::Expand {
            log: log.clone(),
            first_index: value_index,
            last_index: None,
            page: page(None, 10),
        })
        .await;
    assert!(
        serde_json::to_string(&expand).unwrap().contains("\"***\""),
        "{expand:?}"
    );
    assert_masked(&what("expand"), &expand);
    let search = s
        .ask(Request::Search {
            log: log.clone(),
            query: literal(VALUE),
            filter: Filter::default(),
            page: page(None, 10),
        })
        .await;
    assert_eq!(hits(search.clone()).0, Vec::<Entry>::new());
    assert_masked(&what("search"), &search);
    let problems = s
        .ask(Request::Problems {
            log: log.clone(),
            filter: Filter::default(),
        })
        .await;
    assert!(
        matches!(&problems, Response::Problems { groups, .. } if !groups.is_empty()),
        "{problems:?}"
    );
    assert_masked(&what("problems"), &problems);
    for offset in [0, value_offset] {
        let raw = s
            .ask(Request::Raw {
                log: log.clone(),
                offset,
                len: 1024 * 1024,
            })
            .await;
        let Response::Raw { text, .. } = &raw else {
            panic!("not raw: {raw:?}");
        };
        if offset == value_offset {
            assert!(text.starts_with("***\r\n"), "{text}");
        }
        assert_masked(&what("raw"), &raw);
    }
}

// ---- Protocol 1.4: paging back, anchors, ranges, milestones, tail `from` -------------------

/// RPT lines two seconds apart from 1:00:00, of two shapes in turn, so none fold.
fn stamped(n: usize) -> Vec<u8> {
    let mut out = Vec::new();
    for i in 0..n {
        let t = 3600 + 2 * i;
        let text = if i.is_multiple_of(2) {
            format!("Player p{i} connected")
        } else {
            format!("Ragdoll {i} fell over")
        };
        out.extend_from_slice(
            format!("{:2}:{:02}:{:02} {text}\r\n", t / 3600, t / 60 % 60, t % 60).as_bytes(),
        );
    }
    out
}

async fn len_of(s: &Setup, log: &LogRef) -> u64 {
    s.registry
        .open(&LogKey::from(log.clone()))
        .await
        .unwrap()
        .with_index(FileIndex::len)
}

fn timeline_request(
    log: &LogRef,
    page: Page,
    direction: Direction,
    anchor: Option<Anchor>,
    before: u32,
) -> Request {
    Request::Timeline {
        log: log.clone(),
        filter: Filter::default(),
        page,
        direction,
        anchor,
        before,
    }
}

/// The page `request` answers, checked to fit a frame.
async fn timeline_page(s: &Setup, request: Request) -> TimelinePage {
    let r = s.ask(request).await;
    assert_fits(&r);
    match r {
        Response::Timeline { page } => page,
        other => panic!("{other:?}"),
    }
}

/// Every row of the timeline, paged forward.
async fn all_rows(s: &Setup, log: &LogRef) -> Vec<TimelineRow> {
    let mut rows = Vec::new();
    let mut cursor = None;
    loop {
        let p = timeline_page(
            s,
            timeline_request(log, page(cursor, 500), Direction::Forward, None, 0),
        )
        .await;
        rows.extend(p.rows);
        match p.next {
            Some(n) => cursor = Some(n),
            None => return rows,
        }
    }
}

/// The entries `from..=to` asks for, paged at `limit`; every page checked to fit a frame and
/// to hold `limit` entries unless it is the last.
async fn entries_of(s: &Setup, log: &LogRef, from: u64, to: u64, limit: u32) -> Vec<Entry> {
    let mut out = Vec::new();
    let mut cursor = None;
    for _ in 0..100_000 {
        let r = s
            .ask(Request::Entries {
                log: log.clone(),
                from,
                to,
                page: page(cursor, limit),
            })
            .await;
        assert_fits(&r);
        let Response::Expanded { entries, next } = r else {
            panic!("{r:?}");
        };
        if next.is_some() {
            assert_eq!(entries.len(), limit as usize, "a short page before the end");
        }
        out.extend(entries);
        match next {
            Some(n) => cursor = Some(n),
            None => return out,
        }
    }
    panic!("entries never end");
}

/// The entry index a page starting at `row` has as its cursor.
fn row_start(row: &TimelineRow) -> u64 {
    match row {
        TimelineRow::Entry { entry } => entry.index,
        TimelineRow::Folded { first_index, .. } => *first_index,
        TimelineRow::Milestone { index, .. } => *index,
        TimelineRow::Unknown => panic!("an unknown row"),
    }
}

/// Where `part` sits in `whole`, as a slice of it.
fn position_in(whole: &[TimelineRow], part: &[TimelineRow]) -> usize {
    (0..=whole.len() - part.len())
        .find(|&at| whole[at..at + part.len()] == *part)
        .unwrap_or_else(|| panic!("not a part of the timeline: {part:?}"))
}

#[tokio::test(start_paused = true)]
async fn timeline_back_from_the_end() {
    let s = setup_with(|h| {
        h.append(&path(HC2_DIR, HC2_CURRENT), &stamped(300))
            .unwrap();
    })
    .await;
    settle(&s.registry).await;
    let log = hc2(HC2_CURRENT);
    let len = len_of(&s, &log).await;
    let all = all_rows(&s, &log).await;
    let back = |cursor| timeline_request(&log, page(cursor, 20), Direction::Backward, None, 0);
    let last = timeline_page(&s, back(None)).await;
    assert_eq!(last.rows[..], all[all.len() - 20..]);
    assert_eq!(last.next, None);
    assert_eq!(last.prev, Some(row_start(&last.rows[0])));
    assert_eq!(last.bounds, Some((0, len - 1)));
    assert_eq!(last.anchor_row, None);
    let before = timeline_page(&s, back(last.prev)).await;
    assert_eq!(before.rows[..], all[all.len() - 40..all.len() - 20]);
    assert_eq!(before.next, last.prev);
}

#[tokio::test(start_paused = true)]
async fn timeline_around_an_index_marks_the_anchor() {
    let s = setup_with(|h| {
        h.append(&path(HC2_DIR, HC2_CURRENT), &stamped(300))
            .unwrap();
    })
    .await;
    settle(&s.registry).await;
    let log = hc2(HC2_CURRENT);
    let len = len_of(&s, &log).await;
    let all = all_rows(&s, &log).await;
    let anchor = len - 100;
    let p = timeline_page(
        &s,
        timeline_request(
            &log,
            page(None, 20),
            Direction::Forward,
            Some(Anchor::Index { index: anchor }),
            5,
        ),
    )
    .await;
    assert_eq!(p.anchor_row, Some(5));
    assert_eq!(row_start(&p.rows[5]), anchor);
    assert_eq!(p.rows.len(), 20);
    let at = position_in(&all, &p.rows);
    assert_eq!(p.prev, Some(row_start(&all[at])));
    assert_eq!(p.next, Some(row_start(&all[at + 20])));
    assert_eq!(p.bounds, Some((0, len - 1)));
    // Past the last entry, as for a time past it: the file's last page, no anchor row, even
    // without context asked for.
    for (index, before) in [(len, 0), (len + 7, 5)] {
        let p = timeline_page(
            &s,
            timeline_request(
                &log,
                page(None, 20),
                Direction::Forward,
                Some(Anchor::Index { index }),
                before,
            ),
        )
        .await;
        assert_eq!(p.rows[..], all[all.len() - 20..], "{index}");
        assert_eq!((p.anchor_row, p.next), (None, None));
    }
}

#[tokio::test(start_paused = true)]
async fn timeline_around_a_time_finds_the_first_entry_at_or_after() {
    let s = setup_with(|h| {
        h.append(&path(HC2_DIR, HC2_CURRENT), &stamped(3000))
            .unwrap();
    })
    .await;
    settle(&s.registry).await;
    let log = hc2(HC2_CURRENT);
    let len = len_of(&s, &log).await;
    let entries = entries_of(&s, &log, 0, u64::MAX, 500).await;
    assert_eq!(entries.len() as u64, len);
    // Inside a checkpoint block, and the first entry of one (the block before holds no entry
    // at or after the time).
    let targets = [len - 1500, 2048];
    let around = |at: UnixMillis| {
        timeline_request(
            &log,
            page(None, 10),
            Direction::Forward,
            Some(Anchor::Time { at }),
            3,
        )
    };
    for sparse in [false, true] {
        if sparse {
            s.registry.set_memory_cap(0);
            assert!(s.registry.slots().iter().all(|slot| slot.sparse));
        }
        for k in targets {
            let k_at = usize::try_from(k).unwrap();
            let at = entries[k_at].at.unwrap();
            assert!(entries[k_at - 1].at.unwrap().get() < at.get() - 1000);
            for asked in [at, UnixMillis::new(at.get() - 1000)] {
                let p = timeline_page(&s, around(asked)).await;
                let row = p.anchor_row.unwrap() as usize;
                assert_eq!(row_start(&p.rows[row]), k, "sparse: {sparse}, {asked:?}");
                assert_eq!(row, 3);
            }
        }
        // Past the last entry: the page ends at the end of the file, with no anchor row.
        let last = entries.last().unwrap().at.unwrap();
        let p = timeline_page(&s, around(UnixMillis::new(last.get() + 10_000))).await;
        assert_eq!(p.anchor_row, None);
        assert_eq!(p.next, None);
        assert_eq!(
            p.rows.last().map(row_start),
            Some(len - 1),
            "sparse: {sparse}"
        );
        assert_eq!(p.rows.len(), 10);
    }
}

#[tokio::test(start_paused = true)]
async fn timeline_folds_carry_template_and_severity() {
    let texts: Vec<String> = (0..12).map(|i| format!("Ragdoll {i} fell over")).collect();
    let s = setup_with(|h| {
        h.append(&path(HC2_DIR, HC2_CURRENT), &lines(&texts))
            .unwrap();
    })
    .await;
    settle(&s.registry).await;
    let log = hc2(HC2_CURRENT);
    let Response::Problems { groups, .. } = s
        .ask(Request::Problems {
            log: log.clone(),
            filter: Filter::default(),
        })
        .await
    else {
        panic!("no problems");
    };
    let mut folded = 0;
    for row in all_rows(&s, &log).await {
        if let TimelineRow::Folded {
            group,
            template,
            severity,
            ..
        } = row
        {
            let g = groups.iter().find(|g| g.id == group).unwrap();
            assert_eq!(template.as_deref(), Some(g.template.as_str()));
            assert_eq!(severity, Some(g.severity));
            folded += 1;
        }
    }
    assert!(folded > 0, "no folded row");
}

#[tokio::test(start_paused = true)]
async fn entries_over_a_storm_page_and_fit_the_frame() {
    let storm = generate::generate(11, 5_000_000);
    let s = setup_with(|h| {
        h.append(&path(HC2_DIR, HC2_CURRENT), &storm.bytes).unwrap();
    })
    .await;
    settle(&s.registry).await;
    let log = hc2(HC2_CURRENT);
    let len = len_of(&s, &log).await;
    assert!(len > 50_000, "{len} entries");
    let got = entries_of(&s, &log, 0, u64::MAX, 500).await;
    let indices: Vec<u64> = got.iter().map(|e| e.index).collect();
    assert_eq!(indices, (0..len).collect::<Vec<_>>());
    // A range inside the file stops at its end.
    let got = entries_of(&s, &log, 1000, 1999, 500).await;
    assert_eq!(got.first().map(|e| e.index), Some(1000));
    assert_eq!(got.last().map(|e| e.index), Some(1999));
}

#[tokio::test(start_paused = true)]
async fn milestones_list_start_listening_and_mission() {
    const COMBAT_OLD: &str = "arma3server_x64_2026-12-04_00-48-32.rpt";
    let s = setup_with(|h| {
        h.append(
            &path(COMBAT_DIR, COMBAT_OLD),
            b" 0:45:00 Starting mission:\r\n 0:45:01 Mission file: x\r\n",
        )
        .unwrap();
    })
    .await;
    settle(&s.registry).await;
    let log = log("TSS Combat Server", COMBAT_OLD);
    // Built on its first request.
    let mut r = s.ask(Request::Milestones { log: log.clone() }).await;
    for _ in 0..50 {
        if !matches!(error_of(&r), Some(LogError::Indexing { .. })) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        r = s.ask(Request::Milestones { log: log.clone() }).await;
    }
    assert_fits(&r);
    let Response::Milestones { marks, omitted } = r else {
        panic!("{r:?}");
    };
    assert_eq!(omitted, 0);
    assert_eq!(marks[0].milestone, Milestone::ServerStart);
    assert_eq!(marks[0].index, 0);
    for want in [Milestone::Listening, Milestone::MissionLoaded] {
        let mark = marks.iter().find(|m| m.milestone == want).unwrap();
        assert!(mark.at.is_some(), "{mark:?}");
    }
    assert!(marks.windows(2).all(|w| w[0].index <= w[1].index));
    // Where the timeline shows them.
    let shown: Vec<(Milestone, u64, Option<UnixMillis>)> = all_rows(&s, &log)
        .await
        .into_iter()
        .filter_map(|row| match row {
            TimelineRow::Milestone {
                milestone,
                index,
                at,
            } => Some((milestone, index, at)),
            _ => None,
        })
        .collect();
    let listed: Vec<(Milestone, u64, Option<UnixMillis>)> =
        marks.iter().map(|m| (m.milestone, m.index, m.at)).collect();
    assert_eq!(listed, shown);
}

#[tokio::test(start_paused = true)]
async fn tail_reports_from_and_misses_nothing() {
    let mut s = setup().await;
    settle(&s.registry).await;
    let log = hc2(HC2_CURRENT);
    let file = path(HC2_DIR, HC2_CURRENT);
    let writer = {
        let host = s.host.clone();
        let file = file.clone();
        tokio::spawn(async move {
            for i in 0..300 {
                host.append(&file, format!(" 1:00:00 line {i}\r\n").as_bytes())
                    .unwrap();
                tokio::time::sleep(Duration::from_millis(7)).await;
            }
        })
    };
    let mut rng = Lcg(3);
    // Per subscription: what the page knew (`after`) and the entries it read up to `from`.
    let mut subs = Vec::new();
    for _ in 0..12 {
        let after = len_of(&s, &log).await;
        tokio::time::sleep(Duration::from_millis(rng.next(300))).await;
        let Response::Tailing { subscription, from } =
            s.ask(Request::Tail { log: log.clone() }).await
        else {
            panic!("not tailing");
        };
        let from = from.unwrap();
        assert!(from >= after, "{from} < {after}");
        let read: Vec<u64> = if from > after {
            entries_of(&s, &log, after, from - 1, 500)
                .await
                .iter()
                .map(|e| e.index)
                .collect()
        } else {
            Vec::new()
        };
        subs.push((subscription, after, read));
    }
    writer.await.unwrap();
    s.host.append(&file, b" 1:00:00 closing\r\n").unwrap();
    tokio::time::sleep(Duration::from_secs(2)).await;
    let end = len_of(&s, &log).await;
    let mut pushed = std::collections::BTreeMap::<SubscriptionId, Vec<u64>>::new();
    while let Ok(push) = s.rx.try_recv() {
        if let Push::Tail {
            subscription,
            entries,
        } = push
        {
            pushed
                .entry(subscription)
                .or_default()
                .extend(entries.iter().map(|e| e.index));
        }
    }
    for (sub, after, read) in subs {
        let mut seen = read;
        seen.extend(pushed.get(&sub).into_iter().flatten());
        seen.sort_unstable();
        seen.dedup();
        assert_eq!(
            seen,
            (after..end).collect::<Vec<_>>(),
            "{sub:?} after {after}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn failed_build_answers_unreadable() {
    let s = setup().await;
    settle(&s.registry).await;
    let file = path(HC1_DIR, HC1_OLD_A);
    s.hooks.deny(Some(&file));
    for request in [
        Request::Problems {
            log: hc1(HC1_OLD_A),
            filter: Filter::default(),
        },
        Request::Milestones {
            log: hc1(HC1_OLD_A),
        },
        Request::Raw {
            log: hc1(HC1_OLD_A),
            offset: 0,
            len: 1024,
        },
    ] {
        let r = s.ask(request.clone()).await;
        assert_eq!(
            error_of(&r),
            Some(&LogError::Unreadable),
            "{request:?}: {r:?}"
        );
    }
    // Asking again, once the file opens, builds it.
    s.hooks.deny(None);
    let r = s
        .ask(Request::Problems {
            log: hc1(HC1_OLD_A),
            filter: Filter::default(),
        })
        .await;
    assert!(matches!(r, Response::Problems { .. }), "{r:?}");
}

#[tokio::test(start_paused = true)]
async fn many_milestones_fit_the_frame() {
    let texts: Vec<String> = (0..16_000)
        .map(|i| {
            if i % 2 == 0 {
                "Connected to Steam servers".to_owned()
            } else {
                format!("Starting mission: m{i}")
            }
        })
        .collect();
    let s = setup_with(|h| {
        h.append(&path(HC2_DIR, HC2_CURRENT), &lines(&texts))
            .unwrap();
    })
    .await;
    settle(&s.registry).await;
    let r = s
        .ask(Request::Milestones {
            log: hc2(HC2_CURRENT),
        })
        .await;
    assert_fits(&r);
    let Response::Milestones { marks, omitted } = r else {
        panic!("{r:?}");
    };
    assert!(omitted > 0, "{} marks, none omitted", marks.len());
    // From the start, ascending, every kept one with its time.
    assert!(marks.windows(2).all(|w| w[0].index < w[1].index));
    assert!(marks.iter().all(|m| m.at.is_some()));
    // Every appended line but the last (still open) is a mark.
    assert!(marks.len() as u64 + omitted >= texts.len() as u64 - 1);
}

#[tokio::test(start_paused = true)]
async fn an_anchor_with_nothing_shown_after_gives_the_last_page() {
    let mut texts: Vec<String> = (0..40).map(|i| format!("Player p{i} connected")).collect();
    texts.extend((0..20).map(|i| format!("Ragdoll {i} fell over")));
    let s = setup_with(|h| {
        h.append(&path(HC2_DIR, HC2_CURRENT), &lines(&texts))
            .unwrap();
    })
    .await;
    settle(&s.registry).await;
    let log = hc2(HC2_CURRENT);
    let len = len_of(&s, &log).await;
    let Response::Problems { groups, .. } = s
        .ask(Request::Problems {
            log: log.clone(),
            filter: Filter::default(),
        })
        .await
    else {
        panic!("no problems");
    };
    let players = groups
        .iter()
        .find(|g| g.template.starts_with("Player"))
        .unwrap()
        .id;
    // The ragdolls at the end are hidden.
    let filter = Filter {
        groups: vec![players],
        ..Filter::default()
    };
    let ask = |anchor: Option<Anchor>, p: Page| {
        s.ask(Request::Timeline {
            log: log.clone(),
            filter: filter.clone(),
            page: p,
            direction: Direction::Backward,
            anchor,
            before: 0,
        })
    };
    let Response::Timeline { page: last } = ask(None, page(None, 5)).await else {
        panic!("no timeline");
    };
    assert_ne!(last.rows, []);
    let anchor = Some(Anchor::Index { index: len - 10 });
    let Response::Timeline { page: p } = ask(anchor, page(None, 5)).await else {
        panic!("no timeline");
    };
    assert_eq!(p.rows, last.rows);
    assert_eq!((p.anchor_row, p.next), (None, None));
}
