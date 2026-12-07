//! The log registry over the mock host, on paused time: current files indexed at start, old
//! files built on demand by one shared build, the memory cap, rotation, deletion and tails.
#![allow(clippy::unwrap_used, reason = "tests")]

mod harness;

use std::collections::BTreeMap;
use std::io::{self, Read, Seek, SeekFrom};
use std::net::SocketAddr;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant, SystemTime};

use agent::logs::{INDEXING_WAIT, LogKey, Registry, SlotState};
use agent::monitor::{self, Settings};
use agent_core::config::WinPath;
use agent_core::logs::{ByteSource, EntryParser, read_entries};
use agent_core::patterns::FileIndex;
use agent_core::rpt::name_time;
use agent_core::topology::Topology;
use agent_host::mock::{MockFile, MockHost};
use agent_host::{
    A2sInfo, Clock, DirEntry, EventSink, GameProcess, HostBackend, HostError, ServiceInfo,
    ServiceStatus, Watch,
};
use agent_protocol::{FileId, LogError, LogKind, Push, ServiceId, TailEnd};
use harness::{HC1_DIR, PausedClock, RUNNING_RPT, config, id, path};
use tokio::sync::broadcast;

const HC2_DIR: &str = r"C:\Games\Arma3\A3MasterTSS\Servers\hc2";
/// HC2 is stopped at the start: its newest fixture RPT is its current file.
const HC2_CURRENT: &str = "arma3server_x64_2026-12-04_00-48-31.rpt";
const HC1_OLD_A: &str = "arma3server_x64_2026-11-30_16-30-45.rpt";
const HC1_OLD_B: &str = "arma3server_x64_2026-12-04_01-46-27.rpt";

// ---- A host whose file reads can be held -------------------------------------------------

#[derive(Default)]
struct GateState {
    /// Reads of these files (lower-cased names) at or past `from` wait until released.
    names: Vec<String>,
    from: u64,
    /// Reads waiting right now.
    waiting: usize,
}

#[derive(Default)]
struct Gate {
    state: Mutex<GateState>,
    cv: Condvar,
    /// Every `open_shared`, by file name.
    opens: Mutex<Vec<String>>,
    /// The next read of this file panics.
    panic_once: Mutex<Option<String>>,
    /// The next open of this file is refused (`AccessDenied`).
    deny_once: Mutex<Option<String>>,
}

impl Gate {
    fn hold(&self, name: &str, from: u64) {
        let mut s = self.state.lock().unwrap();
        s.names.push(name.to_ascii_lowercase());
        s.from = from;
    }

    fn release(&self) {
        self.state.lock().unwrap().names.clear();
        self.cv.notify_all();
    }

    fn waiting(&self) -> usize {
        self.state.lock().unwrap().waiting
    }

    fn opens_of(&self, name: &str) -> usize {
        self.opens
            .lock()
            .unwrap()
            .iter()
            .filter(|n| n.eq_ignore_ascii_case(name))
            .count()
    }

    fn panic_next_read(&self, name: &str) {
        *self.panic_once.lock().unwrap() = Some(name.to_ascii_lowercase());
    }

    fn deny_next_open(&self, name: &str) {
        *self.deny_once.lock().unwrap() = Some(name.to_ascii_lowercase());
    }

    /// Takes the one-shot flag in `slot` if it names `name`.
    fn take_if(slot: &Mutex<Option<String>>, name: &str) -> bool {
        let mut s = slot.lock().unwrap();
        if s.as_deref() == Some(name) {
            *s = None;
            true
        } else {
            false
        }
    }

    fn wait_if_held(&self, name: &str, pos: u64) {
        let mut s = self.state.lock().unwrap();
        while s.names.iter().any(|n| n == name) && pos >= s.from {
            s.waiting += 1;
            s = self.cv.wait(s).unwrap();
            s.waiting -= 1;
        }
    }

    /// Waits (in real time, up to 10 s) until a read is held.
    async fn until_held(&self) {
        self.until_holding(1).await;
    }

    /// Waits (in real time, up to 10 s) until `n` reads are held.
    async fn until_holding(&self, n: usize) {
        let end = Instant::now() + Duration::from_secs(10);
        while self.waiting() < n {
            assert!(Instant::now() < end, "no read was held");
            tokio::task::yield_now().await;
            std::thread::sleep(Duration::from_millis(1));
        }
    }
}

/// Releases the gate when dropped, so a failing test doesn't leave a read held (and the
/// runtime waiting for it).
struct ReleaseOnDrop(Arc<Gate>);

impl Drop for ReleaseOnDrop {
    fn drop(&mut self) {
        self.0.release();
    }
}

#[derive(Clone)]
struct GatedHost {
    inner: MockHost,
    gate: Arc<Gate>,
}

struct GatedFile {
    inner: MockFile,
    name: String,
    pos: u64,
    gate: Arc<Gate>,
}

impl Read for GatedFile {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        assert!(
            !Gate::take_if(&self.gate.panic_once, &self.name),
            "injected read panic"
        );
        self.gate.wait_if_held(&self.name, self.pos);
        let n = self.inner.read(buf)?;
        self.pos += n as u64;
        Ok(n)
    }
}

impl Seek for GatedFile {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        self.pos = self.inner.seek(to)?;
        Ok(self.pos)
    }
}

impl HostBackend for GatedHost {
    type File = GatedFile;

    fn services(&self) -> Result<Vec<ServiceInfo>, HostError> {
        self.inner.services()
    }
    fn status(&self, s: &ServiceId) -> Result<ServiceStatus, HostError> {
        self.inner.status(s)
    }
    fn start(&self, s: &ServiceId) -> Result<(), HostError> {
        self.inner.start(s)
    }
    fn stop(&self, s: &ServiceId) -> Result<(), HostError> {
        self.inner.stop(s)
    }
    fn game_process(&self, s: &ServiceId) -> Result<Option<GameProcess>, HostError> {
        self.inner.game_process(s)
    }
    fn udp_port_in_use(&self, port: u16) -> Result<bool, HostError> {
        self.inner.udp_port_in_use(port)
    }
    fn list_dir(&self, dir: &WinPath) -> Result<Vec<DirEntry>, HostError> {
        self.inner.list_dir(dir)
    }
    fn open_shared(&self, file: &WinPath) -> Result<GatedFile, HostError> {
        let name = file
            .as_str()
            .rsplit_once('\\')
            .map_or(file.as_str(), |(_, n)| n)
            .to_ascii_lowercase();
        self.gate.opens.lock().unwrap().push(name.clone());
        if Gate::take_if(&self.gate.deny_once, &name) {
            return Err(HostError::AccessDenied(file.to_string()));
        }
        Ok(GatedFile {
            inner: self.inner.open_shared(file)?,
            name,
            pos: 0,
            gate: Arc::clone(&self.gate),
        })
    }
    fn a2s_info(&self, addr: SocketAddr) -> Result<Option<A2sInfo>, HostError> {
        self.inner.a2s_info(addr)
    }
    fn watch(
        &self,
        services: &[ServiceId],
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
    gate: Arc<Gate>,
    registry: Arc<Registry<GatedHost>>,
    rx: broadcast::Receiver<Push>,
    /// Opens before the registry started (the monitor's).
    opens_before: usize,
}

async fn setup() -> Setup {
    setup_with(|_| {}).await
}

async fn setup_with(prepare: impl FnOnce(&MockHost)) -> Setup {
    setup_gated(prepare, |_| {}).await
}

/// Like [`setup_with`], with `gate` set up before the registry starts.
async fn setup_gated(prepare: impl FnOnce(&MockHost), gate_setup: impl FnOnce(&Gate)) -> Setup {
    let clock: Arc<dyn Clock> = Arc::new(PausedClock::new());
    let host = MockHost::new(Arc::clone(&clock)).unwrap();
    prepare(&host);
    let gate = Arc::new(Gate::default());
    let gated = Arc::new(GatedHost {
        inner: host.clone(),
        gate: Arc::clone(&gate),
    });
    let config = config();
    let topo = Arc::new(Topology::from_config(&config));
    let (pushes, rx) = broadcast::channel(1024);
    // The monitor reads the plain host: the gate is for the registry's reads only.
    let (monitor, _task) = monitor::spawn(
        Arc::new(host.clone()),
        Arc::clone(&topo),
        config.allowlist().clone(),
        Settings::new(config.follow_interval()),
        clock,
        pushes.clone(),
    )
    .await
    .unwrap();
    let opens_before = gate.opens.lock().unwrap().len();
    gate_setup(&gate);
    let (registry, _tasks) = Registry::spawn(gated, topo, &config, &monitor, pushes).await;
    Setup {
        host,
        gate,
        registry,
        rx,
        opens_before,
    }
}

fn key(service: &str, kind: LogKind, file: &str) -> LogKey {
    LogKey::new(id(service), kind, FileId::try_from(file).unwrap())
}

fn hc1(file: &str) -> LogKey {
    key("TSS-HC1", LogKind::Rpt, file)
}

fn hc2(file: &str) -> LogKey {
    key("TSS-HC2", LogKind::Rpt, file)
}

/// Waits until no slot is building (paused time stands still while a build runs).
async fn settle<H: HostBackend + 'static>(registry: &Registry<H>) {
    for _ in 0..200 {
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

fn state_of<H: HostBackend + 'static>(registry: &Registry<H>, key: &LogKey) -> Option<SlotState> {
    registry
        .slots()
        .into_iter()
        .find(|s| &s.key == key)
        .map(|s| s.state)
}

/// The whole file's entries as a fresh index of it would see them (`finish` for an old file).
fn rescan(host: &MockHost, dir: &str, name: &str, finish: bool) -> (FileIndex, usize) {
    let mut file = host.open_shared(&path(dir, name)).unwrap();
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).unwrap();
    let mut parser = EntryParser::new(name_time(name));
    let mut index = FileIndex::new(config().patterns());
    let entries = parser.feed(&bytes);
    index.push(&entries, &parser);
    let mut n = entries.len();
    if finish {
        let last = parser.clone().finish();
        index.push(&last, &parser);
        n += last.len();
    }
    (index, n)
}

/// RPT lines `HH:MM:SS text`, CRLF-ended.
fn lines(texts: &[String]) -> Vec<u8> {
    texts
        .iter()
        .flat_map(|t| format!(" 1:00:00 {t}\r\n").into_bytes())
        .collect()
}

/// The next push for which `pred` says yes, within `within` of paused time.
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

// ---- Tests --------------------------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn current_files_indexed_at_start() {
    let s = setup().await;
    settle(&s.registry).await;
    let current = [
        key("TSS Combat Server", LogKind::Rpt, RUNNING_RPT),
        hc1(RUNNING_RPT),
        hc2(HC2_CURRENT),
    ];
    for k in &current {
        assert_eq!(state_of(&s.registry, k), Some(SlotState::Current), "{k:?}");
    }
    let console = s
        .registry
        .slots()
        .into_iter()
        .filter(|s| s.key.kind() == LogKind::Console)
        .collect::<Vec<_>>();
    assert_eq!(console.len(), 1, "{console:?}");
    assert_eq!(console[0].state, SlotState::Current);
    // Nothing else is indexed before it is asked for.
    assert_eq!(s.registry.slots().len(), 4);
    // Servers first.
    let opens = s.gate.opens.lock().unwrap()[s.opens_before..].to_vec();
    assert!(
        opens[..2].iter().any(|n| n.starts_with("combat_server_")),
        "{opens:?}"
    );
    assert!(
        opens[..2].iter().all(|n| !n.contains("00-48-31")),
        "{opens:?}"
    );
    // Their indexes answer at once, with every finished entry.
    let opened = s.registry.open(&hc2(HC2_CURRENT)).await.unwrap();
    let (_, n) = rescan(&s.host, HC2_DIR, HC2_CURRENT, false);
    assert_eq!(opened.with_index(FileIndex::len), n as u64);
    assert!(!opened.is_server());
    assert!(opened.crlf());
    assert!(s.registry.approx_bytes() > 0);
}

#[tokio::test(start_paused = true)]
async fn old_file_built_on_open() {
    let s = setup().await;
    settle(&s.registry).await;
    let k = hc1(HC1_OLD_A);
    assert_eq!(state_of(&s.registry, &k), None);
    let before = s.registry.approx_bytes();
    let opened = s.registry.open(&k).await.unwrap();
    assert_eq!(state_of(&s.registry, &k), Some(SlotState::Old));
    assert!(s.registry.approx_bytes() > before);
    // An old file is finished: its last entry is in.
    let (fresh, n) = rescan(&s.host, HC1_DIR, HC1_OLD_A, true);
    assert_eq!(opened.with_index(FileIndex::len), n as u64);
    assert_eq!(
        opened.with_index(|i| i.groups_in(0..u64::MAX).to_vec()),
        fresh.groups_in(0..u64::MAX).to_vec()
    );
    // A fresh source per request reads the file.
    let mut src = opened.source().unwrap();
    let at = opened.with_index(|i| i.locate(1)).unwrap();
    let got = read_entries(&mut src, at, 1, &[1], opened.crlf()).unwrap();
    assert_eq!(got.len(), 1);
    // Times are converted through the host's zone (UTC in the fixtures).
    let t = got[0].1.at.unwrap();
    assert_eq!(opened.zone().utc(t).get(), t.0 * 1000);
    // Opening again reuses the index.
    let opens = s.gate.opens_of(HC1_OLD_A);
    s.registry.open(&k).await.unwrap();
    assert_eq!(s.gate.opens_of(HC1_OLD_A), opens);
    // Unknown files and services are not found.
    assert_eq!(
        s.registry.open(&hc1("nope.rpt")).await.err(),
        Some(LogError::NotFound)
    );
    assert_eq!(
        s.registry
            .open(&key("Other", LogKind::Rpt, HC1_OLD_A))
            .await
            .err(),
        Some(LogError::NotFound)
    );
    assert_eq!(
        s.registry
            .open(&key("TSS-HC1", LogKind::Console, HC1_OLD_A))
            .await
            .err(),
        Some(LogError::NotFound)
    );
}

#[tokio::test(start_paused = true)]
async fn concurrent_opens_share_one_build() {
    let big: Vec<String> = (0..120_000).map(|i| format!("line {i} of many")).collect();
    let s = setup_with(|h| {
        h.append(&path(HC1_DIR, HC1_OLD_A), &lines(&big)).unwrap();
    })
    .await;
    settle(&s.registry).await;
    let len = s.host.list_dir(&WinPath::parse(HC1_DIR).unwrap()).unwrap();
    let len = len.iter().find(|e| e.name == HC1_OLD_A).unwrap().size;
    assert!(len > 3 * 1024 * 1024, "{len}");
    // The build stops halfway until released.
    s.gate.hold(HC1_OLD_A, len / 2);
    let _release = ReleaseOnDrop(Arc::clone(&s.gate));
    let big_key = hc1(HC1_OLD_A);
    let first = tokio::spawn({
        let (r, k) = (Arc::clone(&s.registry), big_key.clone());
        async move { r.open(&k).await.map(|_| ()) }
    });
    let second = tokio::spawn({
        let (r, k) = (Arc::clone(&s.registry), big_key.clone());
        async move { r.open(&k).await.map(|_| ()) }
    });
    s.gate.until_held().await;
    // Another file answers meanwhile, without waiting.
    let other = s.registry.open(&hc1(HC1_OLD_B)).await;
    assert!(other.is_ok(), "{:?}", other.err());
    // Both wait INDEXING_WAIT, then hear how far the one build got.
    for _ in 0..50 {
        if first.is_finished() && second.is_finished() {
            break;
        }
        tokio::time::advance(INDEXING_WAIT).await;
        tokio::task::yield_now().await;
    }
    for r in [first.await.unwrap(), second.await.unwrap()] {
        match r {
            Err(LogError::Indexing { percent }) => {
                assert!(percent > 0 && percent < 100, "{percent}");
            }
            other => panic!("expected Indexing, got {other:?}"),
        }
    }
    assert!(matches!(
        state_of(&s.registry, &big_key),
        Some(SlotState::Building { percent }) if percent > 0
    ));
    s.gate.release();
    let opened = s.registry.open(&big_key).await.unwrap();
    s.registry.open(&big_key).await.unwrap();
    assert_eq!(s.gate.opens_of(HC1_OLD_A), 1, "one build");
    let (_, n) = rescan(&s.host, HC1_DIR, HC1_OLD_A, true);
    assert_eq!(opened.with_index(FileIndex::len), n as u64);
}

#[tokio::test(start_paused = true)]
async fn cap_drops_lru_old_then_sparsifies_current() {
    let s = setup().await;
    settle(&s.registry).await;
    let (a, b) = (hc1(HC1_OLD_A), hc1(HC1_OLD_B));
    s.registry.open(&a).await.unwrap();
    let held_b = s.registry.open(&b).await.unwrap();
    // `a` is now the most recently opened.
    s.registry.open(&a).await.unwrap();
    // Neither counts as in use any more (indexes used within seconds are kept longer).
    tokio::time::sleep(Duration::from_secs(11)).await;
    let total = s.registry.approx_bytes();
    s.registry.set_memory_cap(total - 1);
    assert_eq!(
        state_of(&s.registry, &b),
        None,
        "the LRU old index is dropped"
    );
    assert_eq!(state_of(&s.registry, &a), Some(SlotState::Old));
    assert!(s.registry.approx_bytes() < total);
    // A request still holding it reads on.
    assert!(held_b.with_index(FileIndex::len) > 0);
    // Under any cap: every old index goes, then current ones turn sparse; none is dropped.
    s.registry.set_memory_cap(1);
    let slots = s.registry.slots();
    assert_eq!(slots.len(), 4, "{slots:?}");
    for slot in &slots {
        assert_eq!(slot.state, SlotState::Current, "{slot:?}");
        assert!(slot.sparse, "{slot:?}");
    }
    // A dropped old index is rebuilt on its next request.
    let opens = s.gate.opens_of(HC1_OLD_B);
    s.registry.set_memory_cap(usize::MAX);
    s.registry.open(&b).await.unwrap();
    assert_eq!(s.gate.opens_of(HC1_OLD_B), opens + 1);
}

#[tokio::test(start_paused = true)]
async fn rotation_ends_tail_with_next() {
    let mut s = setup().await;
    settle(&s.registry).await;
    let old = hc2(HC2_CURRENT);
    let sub = s.registry.subscribe(&old).unwrap().0;
    s.host.start(&id("TSS-HC2")).unwrap();
    let push = next_push(
        &mut s.rx,
        Duration::from_secs(5),
        |p| matches!(p, Push::TailEnded { subscription, .. } if *subscription == sub),
    )
    .await;
    let Push::TailEnded {
        reason: TailEnd::Rotated { next },
        ..
    } = push
    else {
        panic!("{push:?}");
    };
    assert_ne!(next.as_str(), HC2_CURRENT);
    assert!(next.as_str().starts_with("arma3server_x64_"));
    settle(&s.registry).await;
    assert_eq!(state_of(&s.registry, &old), Some(SlotState::Old));
    assert_eq!(
        state_of(&s.registry, &hc2(next.as_str())),
        Some(SlotState::Current)
    );
    // The ended subscription is gone; the old file still answers.
    assert!(!s.registry.unsubscribe(sub));
    s.registry.open(&old).await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn deletion_drops_slot_and_ends_tail() {
    let mut s = setup().await;
    settle(&s.registry).await;
    let gone = hc2(HC2_CURRENT);
    let sub = s.registry.subscribe(&gone).unwrap().0;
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
    assert_eq!(state_of(&s.registry, &gone), None);
    assert_eq!(s.registry.open(&gone).await.err(), Some(LogError::FileGone));
    assert_eq!(s.registry.subscribe(&gone).err(), Some(LogError::FileGone));
    // The next newest file is current now.
    settle(&s.registry).await;
    let next = hc2("arma3server_x64_2026-12-04_00-43-08.rpt");
    assert_eq!(state_of(&s.registry, &next), Some(SlotState::Current));
    let listed = s.registry.list(&id("TSS-HC2")).await.unwrap();
    assert!(listed.iter().all(|f| f.file.as_str() != HC2_CURRENT));
}

#[tokio::test(start_paused = true)]
async fn updater_pushes_grouped_entries() {
    let mut s = setup().await;
    settle(&s.registry).await;
    let k = hc2(HC2_CURRENT);
    let sub = s.registry.subscribe(&k).unwrap().0;
    let start = s
        .registry
        .open(&k)
        .await
        .unwrap()
        .with_index(FileIndex::len);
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
    let mut got = Vec::new();
    while got.len() < texts.len() {
        let push = next_push(
            &mut s.rx,
            Duration::from_secs(5),
            |p| matches!(p, Push::Tail { subscription, .. } if *subscription == sub),
        )
        .await;
        if let Push::Tail { entries, .. } = push {
            got.extend(entries);
        }
    }
    // Only finished entries: the fixture's open last one, then 39 of the 40 appended.
    assert_eq!(got.len(), texts.len());
    let (fresh, _) = rescan(&s.host, HC2_DIR, HC2_CURRENT, false);
    for (n, e) in got.iter().enumerate() {
        assert_eq!(e.index, start + n as u64);
        assert_eq!(Some(e.group), fresh.group_of(e.index), "{e:?}");
    }
    assert_eq!(got.last().unwrap().text, texts[38]);
    // Nothing more while nothing changes.
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(
        !std::iter::from_fn(|| s.rx.try_recv().ok())
            .any(|p| matches!(p, Push::Tail { subscription, .. } if subscription == sub))
    );
    assert!(s.registry.unsubscribe(sub));
}

#[tokio::test(start_paused = true)]
async fn lock_not_held_across_io() {
    // Long enough that reading its first entry stays far from its end.
    let filler: Vec<String> = (0..1000).map(|i| format!("filler {i}")).collect();
    let s = setup_with(|h| {
        h.append(&path(HC2_DIR, HC2_CURRENT), &lines(&filler))
            .unwrap();
    })
    .await;
    settle(&s.registry).await;
    let k = hc2(HC2_CURRENT);
    let file = path(HC2_DIR, HC2_CURRENT);
    let len = s.host.list_dir(&WinPath::parse(HC2_DIR).unwrap()).unwrap();
    let len = len.iter().find(|e| e.name == HC2_CURRENT).unwrap().size;
    // The updater's next read, of what is appended now, is held.
    s.gate.hold(HC2_CURRENT, len);
    let _release = ReleaseOnDrop(Arc::clone(&s.gate));
    s.host
        .append(&file, &lines(&["one".into(), "two".into()]))
        .unwrap();
    tokio::time::advance(Duration::from_secs(1)).await;
    s.gate.until_held().await;
    // Meanwhile a request opens the same current slot, reads its index and the file.
    let opened = s.registry.open(&k).await.unwrap();
    let (done, wait) = std::sync::mpsc::channel();
    let reader = opened.clone();
    std::thread::spawn(move || {
        let n = reader.with_index(FileIndex::len);
        let at = reader.with_index(|i| i.locate(0)).unwrap();
        let mut src = reader.source().unwrap();
        let first = read_entries(&mut src, at, 0, &[0], reader.crlf()).unwrap();
        done.send((n, first.len())).unwrap();
    });
    let (n, read) = wait
        .recv_timeout(Duration::from_secs(10))
        .expect("the request waited on the updater's read");
    assert_eq!(read, 1);
    s.gate.release();
    // The update goes through once the read is released.
    let end = Instant::now() + Duration::from_secs(10);
    while opened.with_index(FileIndex::len) <= n {
        assert!(Instant::now() < end, "the update never landed");
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

#[tokio::test(start_paused = true)]
async fn list_shows_both_kinds_newest_first() {
    let s = setup().await;
    let files = s.registry.list(&id("TSS Combat Server")).await.unwrap();
    assert!(files.iter().any(|f| f.kind == LogKind::Console));
    let rpts: Vec<_> = files.iter().filter(|f| f.kind == LogKind::Rpt).collect();
    assert_eq!(rpts[0].file.as_str(), RUNNING_RPT);
    assert!(rpts[0].current);
    assert!(rpts.iter().skip(1).all(|f| !f.current));
    let by: BTreeMap<_, _> = files
        .iter()
        .map(|f| (f.file.as_str(), f.modified))
        .collect();
    assert_eq!(by.len(), files.len());
    assert_eq!(
        s.registry.list(&id("Other")).await.err(),
        Some(LogError::NotFound)
    );
}

/// `ByteSource` is what the handler reads through.
fn _source_is_a_byte_source<S: ByteSource>(_: S) {}

/// Every `Tail` entry of `sub` until its `TailEnded`, and that end.
async fn tail_until_end(
    rx: &mut broadcast::Receiver<Push>,
    sub: agent_protocol::SubscriptionId,
) -> (Vec<agent_protocol::Entry>, TailEnd) {
    let mut got = Vec::new();
    loop {
        let push = next_push(rx, Duration::from_secs(10), |p| {
            matches!(p, Push::Tail { subscription, .. } | Push::TailEnded { subscription, .. }
                if *subscription == sub)
        })
        .await;
        match push {
            Push::Tail { entries, .. } => got.extend(entries),
            Push::TailEnded { reason, .. } => return (got, reason),
            _ => unreachable!(),
        }
    }
}

#[tokio::test(start_paused = true)]
async fn rotation_tails_every_entry_before_it_ends() {
    let mut s = setup().await;
    settle(&s.registry).await;
    let k = hc2(HC2_CURRENT);
    let start = s
        .registry
        .open(&k)
        .await
        .unwrap()
        .with_index(FileIndex::len);
    let sub = s.registry.subscribe(&k).unwrap().0;
    // Written since the last tick, then the server starts a new RPT before the next one.
    let texts: Vec<String> = (0..5).map(|i| format!("last words {i}")).collect();
    s.host
        .append(&path(HC2_DIR, HC2_CURRENT), &lines(&texts))
        .unwrap();
    s.host.start(&id("TSS-HC2")).unwrap();
    let (got, end) = tail_until_end(&mut s.rx, sub).await;
    assert!(matches!(end, TailEnd::Rotated { .. }), "{end:?}");
    // The fixture's open last entry, then all five, the last one finished by the rotation.
    let indices: Vec<u64> = got.iter().map(|e| e.index).collect();
    assert_eq!(indices, (start..start + 6).collect::<Vec<_>>());
    let tail: Vec<&str> = got[1..].iter().map(|e| e.text.as_str()).collect();
    assert_eq!(tail, texts.iter().map(String::as_str).collect::<Vec<_>>());
}

#[tokio::test(start_paused = true)]
async fn subscribing_during_an_update_misses_nothing() {
    let filler: Vec<String> = (0..1000).map(|i| format!("filler {i}")).collect();
    let mut s = setup_with(|h| {
        h.append(&path(HC2_DIR, HC2_CURRENT), &lines(&filler))
            .unwrap();
    })
    .await;
    settle(&s.registry).await;
    let k = hc2(HC2_CURRENT);
    let len = s.host.list_dir(&WinPath::parse(HC2_DIR).unwrap()).unwrap();
    let len = len.iter().find(|e| e.name == HC2_CURRENT).unwrap().size;
    let before = s
        .registry
        .open(&k)
        .await
        .unwrap()
        .with_index(FileIndex::len);
    // The update has started reading when the page subscribes.
    s.gate.hold(HC2_CURRENT, len);
    let _release = ReleaseOnDrop(Arc::clone(&s.gate));
    let texts: Vec<String> = (0..10).map(|i| format!("new {i}")).collect();
    s.host
        .append(&path(HC2_DIR, HC2_CURRENT), &lines(&texts))
        .unwrap();
    tokio::time::advance(Duration::from_secs(1)).await;
    s.gate.until_held().await;
    let (sub, from) = s.registry.subscribe(&k).unwrap();
    // Nothing of this update is in the index yet: the pushes start where it ends.
    assert_eq!(from, Some(before));
    s.gate.release();
    let mut got = Vec::new();
    while got.len() < texts.len() {
        let push = next_push(
            &mut s.rx,
            Duration::from_secs(5),
            |p| matches!(p, Push::Tail { subscription, .. } if *subscription == sub),
        )
        .await;
        if let Push::Tail { entries, .. } = push {
            got.extend(entries);
        }
    }
    // From the filler's open last entry on: no gap.
    assert_eq!(got[0].index, before);
    for pair in got.windows(2) {
        assert_eq!(pair[1].index, pair[0].index + 1);
    }
}

#[tokio::test(start_paused = true)]
async fn subscribing_between_a_push_and_its_send_starts_at_from() {
    let mut s = setup().await;
    settle(&s.registry).await;
    let k = hc2(HC2_CURRENT);
    let size = s.host.list_dir(&WinPath::parse(HC2_DIR).unwrap()).unwrap();
    let size = size.iter().find(|e| e.name == HC2_CURRENT).unwrap().size;
    let opened = s.registry.open(&k).await.unwrap();
    let before = opened.with_index(FileIndex::len);
    // Over one update chunk (1 MiB): the update pushes its first chunk into the index, then
    // waits reading the second, before it sends anything to the tails.
    s.gate.hold(HC2_CURRENT, size + 1024 * 1024);
    let _release = ReleaseOnDrop(Arc::clone(&s.gate));
    let texts: Vec<String> = (0..60_000)
        .map(|i| format!("between push and send {i}"))
        .collect();
    s.host
        .append(&path(HC2_DIR, HC2_CURRENT), &lines(&texts))
        .unwrap();
    tokio::time::advance(Duration::from_secs(1)).await;
    s.gate.until_held().await;
    let (sub, from) = s.registry.subscribe(&k).unwrap();
    let from = from.unwrap();
    assert_eq!(from, opened.with_index(FileIndex::len));
    assert!(
        from > before,
        "the first chunk is in the index: {from} <= {before}"
    );
    s.gate.release();
    // The fixture's open last entry, then every appended one but the last (still open).
    let end = before + texts.len() as u64;
    let mut got = Vec::new();
    while got
        .last()
        .is_none_or(|e: &agent_protocol::Entry| e.index + 1 < end)
    {
        let push = next_push(
            &mut s.rx,
            Duration::from_secs(5),
            |p| matches!(p, Push::Tail { subscription, .. } if *subscription == sub),
        )
        .await;
        if let Push::Tail { entries, .. } = push {
            got.extend(entries);
        }
    }
    // Exactly from `from`, no entry twice, no gap.
    let indices: Vec<u64> = got.iter().map(|e| e.index).collect();
    assert_eq!(indices, (from..end).collect::<Vec<_>>());
}

#[tokio::test(start_paused = true)]
async fn hc_current_answers_while_a_server_file_builds() {
    let big: Vec<String> = (0..120_000).map(|i| format!("line {i} of many")).collect();
    let server_file = path(harness::COMBAT_DIR, RUNNING_RPT);
    let s = setup_gated(
        |h| h.append(&server_file, &lines(&big)).unwrap(),
        // The server's RPT build stays under way (HC1's RPT has the same name, so the gate
        // holds it too: HC2 is the one asked for).
        |g| g.hold(RUNNING_RPT, 1024 * 1024),
    )
    .await;
    let _release = ReleaseOnDrop(Arc::clone(&s.gate));
    s.gate.until_held().await;
    let k = hc2(HC2_CURRENT);
    let open = tokio::spawn({
        let (r, k) = (Arc::clone(&s.registry), k.clone());
        async move { r.open(&k).await.map(|o| o.with_index(FileIndex::len)) }
    });
    // The held build never finishes, so the open can only answer by its INDEXING_WAIT
    // running out. That wait is paused time: with every task idle the runtime advances the
    // clock to it, and the timeout is the bound (no real sleep, no polling).
    let answer = tokio::time::timeout(INDEXING_WAIT * 2, open)
        .await
        .expect("the open did not answer within twice INDEXING_WAIT")
        .unwrap();
    assert!(matches!(answer, Ok(n) if n > 0), "{answer:?}");
    assert!(matches!(
        state_of(
            &s.registry,
            &key("TSS Combat Server", LogKind::Rpt, RUNNING_RPT)
        ),
        Some(SlotState::Building { .. })
    ));
}

#[tokio::test(start_paused = true)]
async fn a_panicking_build_fails_and_is_retried() {
    let s = setup().await;
    settle(&s.registry).await;
    let k = hc1(HC1_OLD_A);
    s.gate.panic_next_read(HC1_OLD_A);
    let first = s.registry.open(&k).await;
    assert!(
        matches!(first, Err(ref e) if *e != LogError::FileGone && *e != LogError::NotFound),
        "{:?}",
        first.as_ref().err()
    );
    assert!(!matches!(
        state_of(&s.registry, &k),
        Some(SlotState::Building { .. })
    ));
    let opened = s.registry.open(&k).await.unwrap();
    assert!(opened.with_index(FileIndex::len) > 0);
}

#[tokio::test(start_paused = true)]
async fn a_panicking_update_keeps_following() {
    let mut s = setup().await;
    settle(&s.registry).await;
    let k = hc2(HC2_CURRENT);
    let sub = s.registry.subscribe(&k).unwrap().0;
    s.gate.panic_next_read(HC2_CURRENT);
    let file = path(HC2_DIR, HC2_CURRENT);
    s.host.append(&file, &lines(&["one".into()])).unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    s.host
        .append(&file, &lines(&["two".into(), "three".into()]))
        .unwrap();
    let mut got = Vec::new();
    while !got.iter().any(|e: &agent_protocol::Entry| e.text == "two") {
        let push = next_push(
            &mut s.rx,
            Duration::from_secs(5),
            |p| matches!(p, Push::Tail { subscription, .. } if *subscription == sub),
        )
        .await;
        if let Push::Tail { entries, .. } = push {
            got.extend(entries);
        }
    }
    assert!(got.iter().any(|e| e.text == "one"));
}

#[tokio::test(start_paused = true)]
async fn a_refused_open_is_not_a_deletion() {
    let mut s = setup().await;
    settle(&s.registry).await;
    let k = hc1(HC1_OLD_A);
    let sub = s.registry.subscribe(&k).unwrap().0;
    s.gate.deny_next_open(HC1_OLD_A);
    let first = s.registry.open(&k).await;
    assert!(
        matches!(first, Err(ref e) if *e != LogError::FileGone && *e != LogError::NotFound),
        "{:?}",
        first.as_ref().err()
    );
    // Still listed, its tail goes on, and the next open builds it.
    assert!(s.registry.subscribe(&k).is_ok());
    assert!(
        !std::iter::from_fn(|| s.rx.try_recv().ok())
            .any(|p| matches!(p, Push::TailEnded { subscription, .. } if subscription == sub))
    );
    s.registry.open(&k).await.unwrap();
}

const HC1_OLD_C: &str = "arma3server_x64_2025-02-17_22-34-30.rpt";

#[tokio::test(start_paused = true)]
async fn deleting_an_unindexed_old_file_ends_its_tail() {
    let mut s = setup().await;
    settle(&s.registry).await;
    let k = hc1(HC1_OLD_C);
    let sub = s.registry.subscribe(&k).unwrap().0;
    assert_eq!(state_of(&s.registry, &k), None, "never indexed");
    s.host.delete(&path(HC1_DIR, HC1_OLD_C)).unwrap();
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
    assert!(!s.registry.unsubscribe(sub), "the subscription ended");
}

#[tokio::test(start_paused = true)]
async fn a_fresh_old_index_is_kept_and_current_ones_turn_sparse() {
    // A current file big enough that turning it sparse frees more than an old index takes.
    let filler: Vec<String> = (0..100_000).map(|i| format!("filler {i}")).collect();
    let s = setup_with(|h| {
        h.append(&path(HC2_DIR, HC2_CURRENT), &lines(&filler))
            .unwrap();
    })
    .await;
    settle(&s.registry).await;
    let currents = s.registry.approx_bytes();
    s.registry.set_memory_cap(currents + 1);
    let k = hc1(HC1_OLD_A);
    s.registry.open(&k).await.unwrap();
    s.registry.open(&k).await.unwrap();
    assert_eq!(s.gate.opens_of(HC1_OLD_A), 1, "the new old index was kept");
    assert_eq!(state_of(&s.registry, &k), Some(SlotState::Old));
    let hc2_slot = s
        .registry
        .slots()
        .into_iter()
        .find(|slot| slot.key == hc2(HC2_CURRENT))
        .unwrap();
    assert!(hc2_slot.sparse, "{hc2_slot:?}");
    assert!(s.registry.approx_bytes() <= currents + 1);
}

#[tokio::test(start_paused = true)]
async fn old_builds_are_bounded() {
    let s = setup().await;
    settle(&s.registry).await;
    // Two old builds are under way and held.
    s.gate.hold(HC1_OLD_A, 0);
    s.gate.hold(HC1_OLD_B, 0);
    let _release = ReleaseOnDrop(Arc::clone(&s.gate));
    let spawn_open = |file: &str| {
        let (r, k) = (Arc::clone(&s.registry), hc1(file));
        tokio::spawn(async move { r.open(&k).await.map(|_| ()) })
    };
    let a = spawn_open(HC1_OLD_A);
    let b = spawn_open(HC1_OLD_B);
    s.gate.until_holding(2).await;
    // A third waits for its turn, and says so after INDEXING_WAIT.
    let c = spawn_open(HC1_OLD_C);
    for _ in 0..50 {
        if c.is_finished() {
            break;
        }
        tokio::task::yield_now().await;
        std::thread::sleep(Duration::from_millis(2));
        tokio::time::advance(Duration::from_millis(100)).await;
    }
    assert_eq!(
        c.await.unwrap().err(),
        Some(LogError::Indexing { percent: 0 })
    );
    assert_eq!(s.gate.opens_of(HC1_OLD_C), 0, "not started");
    s.gate.release();
    for r in [a.await.unwrap(), b.await.unwrap()] {
        assert!(
            matches!(r, Ok(()) | Err(LogError::Indexing { .. })),
            "{r:?}"
        );
    }
    settle(&s.registry).await;
    s.registry.open(&hc1(HC1_OLD_C)).await.unwrap();
    assert_eq!(s.gate.opens_of(HC1_OLD_C), 1);
}
