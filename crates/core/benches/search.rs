//! Throughput of log search over a synthetic 1 GB RPT held in memory, single threaded: a
//! literal that matches nothing, over the whole file (the prefilter path), driven in turns
//! as the handler does. Best of `RUNS`; fails above `MAX_S` seconds (override with
//! `TSS_BENCH_SEARCH_MAX_S` for slow machines). A literal present in many entries must give
//! exactly `HITS` hits and a truncated page, so a fast but wrong search fails too.
#![allow(
    clippy::expect_used,
    reason = "a benchmark: a bad override should stop the run"
)]

#[path = "../tests/support/generate.rs"]
mod generate;

use std::time::{Duration, Instant};

use agent_core::logs::{
    EntryParser, FRAME_BUDGET, Matcher, MemSource, Zone, plan_blocks, search_blocks,
};
use agent_core::patterns::{FileIndex, PatternsConfig};
use agent_protocol::{Filter, SearchQuery};

const TARGET_BYTES: usize = 1_000_000_000;
/// The time the whole-file search may take, in seconds.
const MAX_S: f64 = 2.0;
/// Timed runs.
const RUNS: usize = 3;
const CHUNK: usize = 1024 * 1024;
/// Blocks planned per turn.
const TURN_BLOCKS: usize = 8;
/// The hits a page may hold in the truncation check.
const HITS: usize = 1_000;

fn floor(var: &str, default: f64) -> f64 {
    std::env::var(var).map_or(default, |v| {
        v.parse()
            .unwrap_or_else(|_| panic!("{var} must be a number"))
    })
}

fn index(bytes: &[u8]) -> FileIndex {
    let mut parser = EntryParser::new(None);
    let mut index = FileIndex::new(&PatternsConfig::default());
    for piece in bytes.chunks(CHUNK) {
        let entries = parser.feed(piece);
        index.push(&entries, &parser);
    }
    let last = parser.clone();
    index.push(&parser.finish(), &last);
    index
}

/// One page of a search from the start: the hits, and whether it was cut short. Turns of
/// `plan_blocks` and `search_blocks`, the deadline checked between them.
fn search(bytes: &[u8], index: &FileIndex, pattern: &str, hits_max: usize) -> (usize, bool) {
    let matcher = Matcher::new(&SearchQuery {
        pattern: pattern.to_owned(),
        regex: false,
    })
    .expect("a literal compiles");
    let filter = Filter::default();
    let zone = Zone(&|_| 0);
    let deadline = Instant::now() + Duration::from_secs(3600);
    let mut src = MemSource::new(bytes);
    let (mut cursor, mut hits, mut used) = (0, 0, 0);
    loop {
        let plan = plan_blocks(index, &filter, cursor, zone, TURN_BLOCKS);
        if plan.blocks.is_empty() {
            return (hits, false);
        }
        let turn = search_blocks(
            &mut src,
            &plan,
            &matcher,
            &filter,
            cursor,
            zone,
            deadline,
            hits_max - hits,
            used,
            FRAME_BUDGET,
        )
        .expect("a memory source cannot fail");
        hits += turn.hits.len();
        used = turn.used;
        if turn.truncated {
            return (hits, true);
        }
        match turn.next {
            Some(next) if Instant::now() < deadline => cursor = next,
            _ => return (hits, false),
        }
    }
}

fn main() {
    let max = floor("TSS_BENCH_SEARCH_MAX_S", MAX_S);
    let generated = generate::generate(3, TARGET_BYTES);
    let bytes = &generated.bytes;
    let index = index(bytes);
    let mut failed = false;

    let (hits, truncated) = search(bytes, &index, "Player Player7 connected", HITS);
    if hits != HITS || !truncated {
        eprintln!("search: {hits} hits, truncated {truncated}, want {HITS} and truncated");
        failed = true;
    }

    let mut best = f64::MAX;
    for _ in 0..RUNS {
        let started = Instant::now();
        let (hits, truncated) = search(bytes, &index, "no such text in the log", usize::MAX);
        best = best.min(started.elapsed().as_secs_f64());
        if hits != 0 || truncated {
            eprintln!("search: {hits} hits, truncated {truncated}, want none");
            failed = true;
        }
    }
    #[allow(clippy::cast_precision_loss, reason = "a byte count well below 2^52")]
    let gb = bytes.len() as f64 / 1e9;
    println!(
        "search ({} bytes): best of {RUNS} {:.2} GB/s ({best:.3} s)",
        bytes.len(),
        gb / best
    );
    if best > max {
        eprintln!("search: {best:.3} s, above the maximum of {max} s");
        failed = true;
    }
    if failed {
        std::process::exit(1);
    }
}
