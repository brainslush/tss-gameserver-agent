//! A synthetic server RPT with exactly known counts, for the pattern-engine tests and the
//! throughput benchmark. Included with `#[path = "support/generate.rs"] mod generate;`.
//!
//! The startup block comes from `fixtures/arma/server.rpt.excerpt`; the steady state is
//! networking diagnostics, `Object N:N not found` lines and player lines, with three
//! script-error storms interleaved. Nothing here is written to disk.
#![allow(dead_code, reason = "each includer uses part of this module")]
#![allow(
    clippy::expect_used,
    reason = "test support: a missing fixture should stop the run"
)]
#![allow(
    clippy::many_single_char_names,
    reason = "short loop-local names in a generator"
)]

use std::io::Write;

/// One injected script-error storm.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Storm {
    /// `<file name>:<line>` of the error's `File` record.
    pub key: &'static str,
    pub count: u64,
}

#[derive(Clone, Debug)]
pub struct Generated {
    pub bytes: Vec<u8>,
    pub storms: Vec<Storm>,
    /// What `agent_core::logs::EntryParser` produces for `bytes`.
    pub entries: u64,
}

/// (file, line, message, expression code); the code uses bare LFs like Arma does.
const STORM_KINDS: [(&str, u32, &str, &str, &str); 3] = [
    (
        "e1_undefined.sqf",
        4,
        "Undefined variable in expression: _undefinedthing",
        " = 1;\nif (_a == 1) then {\ndiag_log str (_undefinedThing + 1);\n};\n",
        "_undefinedThing + 1);\n};\n",
    ),
    (
        "e4_syntax.sqf",
        2,
        "Missing ]",
        "or.VR\\e4_syntax.sqf\"\n\nprivate _b = [1, 2;\ndiag_log str _b;\n",
        ";\ndiag_log str _b;\n",
    ),
    (
        "e7_storm.sqf",
        3,
        "Zero divisor",
        "private _z = 0;\nprivate _r = 5 / _z;\ndiag_log str _r;\n",
        "/ _z;\ndiag_log str _r;\n",
    ),
];
const STORM_KEYS: [&str; 3] = ["e1_undefined.sqf:4", "e4_syntax.sqf:2", "e7_storm.sqf:3"];
const STORM_DIR: &str = "C:\\Users\\user\\Documents\\Arma 3\\missions\\error_generator.VR\\";

/// Upper bound of one storm block's size, for sizing the storms against the target.
const BLOCK_BYTES: usize = 400;
/// The steady state spans this many hours, so it crosses midnight from a 00:42 start.
const SPAN_MS: u64 = 30 * 3_600_000;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: u64) -> u64 {
        (self.next() >> 11) % n
    }
}

/// The startup block's bytes and entry count (header = 1, then every stamped record).
fn startup() -> (Vec<u8>, u64) {
    let raw = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/arma/server.rpt.excerpt"
    ))
    .expect("fixture is readable");
    let mut out = Vec::new();
    let mut entries = 1;
    for line in raw.split_inclusive(|&b| b == b'\n') {
        let text = String::from_utf8_lossy(line);
        if text.starts_with('#') || text.contains("Error: Bone headcutscene") {
            continue;
        }
        out.extend_from_slice(line);
        let first = text.trim_start_matches(' ').bytes().next();
        if first.is_some_and(|b| b.is_ascii_digit()) {
            entries += 1;
        }
        if text.contains("Initializing Steam server") {
            break;
        }
    }
    (out, entries)
}

fn stamp(out: &mut Vec<u8>, ms: u64) {
    let secs = ms / 1000 % 86_400;
    let (h, m, s) = (secs / 3600, secs / 60 % 60, secs % 60);
    if h < 10 {
        out.push(b' ');
    }
    // `write!` to a Vec cannot fail.
    let _ = write!(out, "{h}:{m:02}:{s:02} ");
}

/// A server RPT of about `target_bytes`, deterministic for `seed`.
pub fn generate(seed: u64, target_bytes: usize) -> Generated {
    let mut rng = Rng(seed ^ 0x9E37_79B9_7F4A_7C15 | 1);
    let (mut out, mut entries) = startup();
    out.reserve(target_bytes + target_bytes / 8);

    let budget = u64::try_from(target_bytes / 2 / BLOCK_BYTES).unwrap_or(u64::MAX);
    let extra = budget.saturating_sub(1500) / 3;
    let mut remaining = [0u64; 3];
    let mut storms = Vec::new();
    for (i, left) in remaining.iter_mut().enumerate() {
        let count = 500 + rng.below(4500).min(extra);
        *left = count;
        storms.push(Storm {
            key: STORM_KEYS[i],
            count,
        });
    }

    let start_ms: u64 = (42 * 60 + 1) * 1000;
    let mut now_ms = start_ms;

    while out.len() < target_bytes || remaining.iter().any(|&r| r > 0) {
        // Time follows the bytes written, so the whole run spans `SPAN_MS`.
        let progress = u64::try_from(out.len()).unwrap_or(u64::MAX) * SPAN_MS
            / u64::try_from(target_bytes).unwrap_or(u64::MAX).max(1);
        now_ms = now_ms.max(start_ms + progress);
        let done = out.len() >= target_bytes;
        // Storm i opens at 10%, 35% and 60% of the target.
        let active: Vec<usize> = (0..3)
            .filter(|&i| {
                remaining[i] > 0 && (done || out.len() * 100 >= target_bytes * (10 + 25 * i))
            })
            .collect();
        if !active.is_empty() && (done || rng.below(2) == 0) {
            let i = active[usize::try_from(rng.below(active.len() as u64)).unwrap_or(0)];
            remaining[i] -= 1;
            storm_block(&mut out, now_ms, i);
            entries += 1;
            continue;
        }
        match rng.below(100) {
            0..30 => {
                stamp(&mut out, now_ms);
                out.extend_from_slice(b"*** Start: Players Networking Diagnostics ***\r\n");
                for _ in 0..=rng.below(3) {
                    stamp(&mut out, now_ms);
                    let (a, b, c) = (rng.below(40), rng.below(40), rng.below(40));
                    let (p, q, r) = (rng.below(90), rng.below(90), rng.below(90));
                    let desync = rng.below(3);
                    let _ = write!(
                        out,
                        "  headlessclient bandwidth=<{a},{b},{c}> ping=<{p},{q},{r}> desync={desync}\r\n"
                    );
                    entries += 1;
                }
                stamp(&mut out, now_ms);
                out.extend_from_slice(b"*** End: Players Networking Diagnostics ***\r\n");
                entries += 2;
            }
            30..80 => {
                stamp(&mut out, now_ms);
                let (a, b, n) = (rng.below(30), rng.below(3000), rng.below(900));
                let _ = write!(
                    out,
                    "Server: Object {a}:{b} not found (message Type_{n})\r\n"
                );
                entries += 1;
            }
            _ => {
                stamp(&mut out, now_ms);
                let n = rng.below(60);
                let _ = write!(
                    out,
                    "Player Player{n} connected (id=7656119000000000{n}).\r\n"
                );
                entries += 1;
            }
        }
    }
    Generated {
        bytes: out,
        storms,
        entries,
    }
}

/// One script-error block: four CRLF records at one second, code quoted with bare LFs.
fn storm_block(out: &mut Vec<u8>, ms: u64, kind: usize) {
    let (file, line, message, expression, position) = STORM_KINDS[kind];
    stamp(out, ms);
    let _ = write!(out, "Error in expression <{expression}>\r\n");
    stamp(out, ms);
    let _ = write!(out, "  Error position: <{position}>\r\n");
    stamp(out, ms);
    let _ = write!(out, "  Error {message}\r\n");
    stamp(out, ms);
    let _ = write!(out, "File {STORM_DIR}{file}..., line {line}\r\n");
}
