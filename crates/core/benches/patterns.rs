//! Throughput of the pattern engine, single threaded: parse a synthetic 200 MB RPT and index
//! it (fails below `MIN_MB_S`, override with `TSS_BENCH_MIN` for slow machines); then inputs
//! of many distinct shapes, so the per-group costs show (fail below `MIN_MANY_MB_S`, override
//! with `TSS_BENCH_MANY_MIN`). Each input is timed `RUNS` times and gated on the best run;
//! every run's result is checked, so a fast but wrong engine fails too.
#![allow(
    clippy::expect_used,
    reason = "a benchmark: a bad override should stop the run"
)]

#[path = "../tests/support/generate.rs"]
mod generate;

use std::time::Instant;

use agent_core::logs::EntryParser;
use agent_core::patterns::{FileIndex, GroupStats, PatternsConfig};
use agent_protocol::Severity;

/// The throughput the CI runner must reach, in MB/s.
const MIN_MB_S: f64 = 50.0;
/// The throughput the CI runner must reach on the many-group inputs, in MB/s.
const MIN_MANY_MB_S: f64 = 20.0;
const TARGET_BYTES: usize = 200_000_000;
/// The size of each many-group input.
const MANY_BYTES: usize = 50_000_000;
/// The distinct shapes, so about the groups, of the many-group inputs.
const SHAPES: [usize; 3] = [50, 2_000, 9_000];
const CHUNK: usize = 1024 * 1024;
/// Timed runs per input.
const RUNS: usize = 3;

fn floor(var: &str, default: f64) -> f64 {
    std::env::var(var).map_or(default, |v| {
        v.parse()
            .unwrap_or_else(|_| panic!("{var} must be a number"))
    })
}

/// Indexes `bytes` [`RUNS`] times; the best throughput in MB/s, after `check` passed on
/// every run's index.
fn best(bytes: &[u8], check: impl Fn(&FileIndex) -> Result<(), String>) -> Result<f64, String> {
    let mut best = 0.0f64;
    for _ in 0..RUNS {
        let (index, rate) = run(bytes);
        check(&index)?;
        best = best.max(rate);
    }
    Ok(best)
}

/// The synthetic RPT's index has exactly its three storm groups, as the only errors, with
/// their exact counts, and counts every entry.
fn check_storms(index: &FileIndex, generated: &generate::Generated) -> Result<(), String> {
    let groups = index.groups();
    let errors: Vec<&GroupStats> = groups
        .iter()
        .filter(|g| g.severity == Severity::Error)
        .collect();
    if errors.len() != generated.storms.len() {
        return Err(format!(
            "{} error groups, want {}",
            errors.len(),
            generated.storms.len()
        ));
    }
    for storm in &generated.storms {
        // The template spells `file:line` as `file, line n)`.
        let (file, line) = storm
            .key
            .split_once(':')
            .ok_or_else(|| format!("bad storm key {}", storm.key))?;
        let needle = format!("\\{file}, line {line})");
        let counts: Vec<u64> = errors
            .iter()
            .filter(|g| g.template.contains(&needle))
            .map(|g| g.count)
            .collect();
        if counts != [storm.count] {
            return Err(format!(
                "storm {}: groups with counts {counts:?}, want [{}]",
                storm.key, storm.count
            ));
        }
    }
    let sum: u64 = groups.iter().map(|g| g.count).sum();
    if index.len() != generated.entries || sum != generated.entries {
        return Err(format!(
            "{} entries, counts sum to {sum}, want {}",
            index.len(),
            generated.entries
        ));
    }
    Ok(())
}

/// The many-shapes input's index has one group per shape plus the startup group.
fn check_shapes(index: &FileIndex, shapes: usize) -> Result<(), String> {
    let groups = index.groups().len();
    if groups == shapes + 1 {
        Ok(())
    } else {
        Err(format!("{groups} groups, want {}", shapes + 1))
    }
}

/// Parses and indexes `bytes` in chunks; the index and the throughput in MB/s.
fn run(bytes: &[u8]) -> (FileIndex, f64) {
    let started = Instant::now();
    let mut parser = EntryParser::new(None);
    let mut index = FileIndex::new(&PatternsConfig::default());
    for piece in bytes.chunks(CHUNK) {
        let entries = parser.feed(piece);
        index.push(&entries, &parser);
    }
    let last = parser.clone();
    index.push(&parser.finish(), &last);
    let secs = started.elapsed().as_secs_f64();
    #[allow(clippy::cast_precision_loss, reason = "a byte count well below 2^52")]
    let mb = bytes.len() as f64 / 1e6;
    (index, mb / secs)
}

/// About `target` bytes of lines in `shapes` distinct shapes, round robin, after the line
/// that ends the startup phase. Each shape is two letter-only words (distinct tree paths)
/// and a number, in a line of about 80 bytes like the RPT's.
fn many_shapes(shapes: usize, target: usize) -> Vec<u8> {
    const LETTERS: &[u8] = b"ghijklmnopqrstuvwxyz";
    let word = |n: usize| {
        let a = char::from(LETTERS[n % LETTERS.len()]);
        let b = char::from(LETTERS[n / LETTERS.len() % LETTERS.len()]);
        format!("{a}{b}")
    };
    let mut out = b" 0:00:00 Initializing Steam server\r\n".to_vec();
    let mut round = 0u64;
    while out.len() < target {
        for s in 0..shapes {
            let pad = "pad ".repeat(s / 8100);
            let line = format!(
                " 0:00:01 {} {} {pad}value {round} in the many-shapes input, of an ordinary length\r\n",
                word(s % 90),
                word(s / 90 % 90)
            );
            out.extend_from_slice(line.as_bytes());
        }
        round += 1;
    }
    out
}

fn main() {
    let min = floor("TSS_BENCH_MIN", MIN_MB_S);
    let many_min = floor("TSS_BENCH_MANY_MIN", MIN_MANY_MB_S);
    let mut failed = false;
    let mut gate = |name: String, rate: Result<f64, String>, min: f64| match rate {
        Ok(rate) if rate >= min => println!("{name}: best of {RUNS} {rate:.1} MB/s"),
        Ok(rate) => {
            eprintln!("{name}: best of {RUNS} {rate:.1} MB/s, below the minimum of {min} MB/s");
            failed = true;
        }
        Err(wrong) => {
            eprintln!("{name}: wrong result: {wrong}");
            failed = true;
        }
    };

    let generated = generate::generate(1, TARGET_BYTES);
    let rate = best(&generated.bytes, |index| check_storms(index, &generated));
    gate(
        format!("patterns ({} bytes)", generated.bytes.len()),
        rate,
        min,
    );

    for shapes in SHAPES {
        let bytes = many_shapes(shapes, MANY_BYTES);
        let rate = best(&bytes, |index| check_shapes(index, shapes));
        gate(
            format!("patterns, {shapes} shapes ({} bytes)", bytes.len()),
            rate,
            many_min,
        );
    }
    if failed {
        std::process::exit(1);
    }
}
