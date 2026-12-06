//! Reading through a byte source: the incremental updater, entries by index, raw ranges.
#![expect(clippy::unwrap_used, reason = "test inputs are valid literals")]

#[path = "support/generate.rs"]
mod generate;
#[path = "support/strategies.rs"]
mod strategies;

use std::io::Cursor;

use agent_core::logs::{
    ByteSource, Entry, EntryParser, FRAME_BUDGET, LineMasker, MemSource, RAW_LINE_MAX, RawChunk,
    Updater, read_entries, read_raw,
};
use agent_core::patterns::{FileIndex, Located, PatternsConfig};
use agent_core::time::LocalSecs;
use proptest::prelude::*;

/// A fixture without its `#` comment lines, bytes otherwise exact.
fn fixture(name: &str) -> Vec<u8> {
    let raw = std::fs::read(format!("../../fixtures/arma/{name}")).unwrap();
    raw.split_inclusive(|&b| b == b'\n')
        .filter(|l| !l.starts_with(b"#"))
        .flatten()
        .copied()
        .collect()
}

fn one_shot(bytes: &[u8], anchor: Option<LocalSecs>) -> Vec<Entry> {
    let mut p = EntryParser::new(anchor);
    let mut out = p.feed(bytes);
    out.extend(p.finish());
    out
}

proptest! {
    #[test]
    fn updater_equals_one_shot(
        bytes in strategies::log_bytes(),
        cuts in proptest::collection::vec(any::<prop::sample::Index>(), 0..6),
        max_bytes in proptest::collection::vec(1usize..64, 1..8),
    ) {
        let mut cuts: Vec<usize> = cuts.iter().map(|c| c.index(bytes.len() + 1)).collect();
        cuts.push(bytes.len());
        cuts.sort_unstable();
        let mut src = Cursor::new(Vec::new());
        let mut updater = Updater::new(None);
        let mut got = Vec::new();
        let mut step = 0;
        for cut in cuts {
            // The file grows; the updater reads part of it, maybe not all.
            let have = src.get_ref().len();
            src.get_mut().extend_from_slice(&bytes[have..cut]);
            let max = max_bytes[step % max_bytes.len()];
            step += 1;
            got.extend(updater.advance(&mut src, max).unwrap());
            prop_assert!(updater.pos() <= cut as u64);
        }
        while updater.pos() < bytes.len() as u64 {
            let max = max_bytes[step % max_bytes.len()];
            step += 1;
            got.extend(updater.advance(&mut src, max).unwrap());
        }
        prop_assert!(updater.advance(&mut src, 4096).unwrap().is_empty());
        prop_assert_eq!(updater.pos(), bytes.len() as u64);
        got.extend(updater.finish());
        prop_assert_eq!(got, one_shot(&bytes, None));
    }
}

/// The index of `bytes` built through an updater, with every entry.
fn build(
    config: &PatternsConfig,
    bytes: &[u8],
    anchor: Option<LocalSecs>,
) -> (FileIndex, Vec<Entry>, bool) {
    let mut src = MemSource::new(bytes);
    let mut updater = Updater::new(anchor);
    let mut index = FileIndex::new(config);
    let mut all = Vec::new();
    loop {
        let fed = updater.advance(&mut src, 4 * 1024 * 1024).unwrap();
        if fed.is_empty() && updater.pos() == src.len().unwrap() {
            break;
        }
        index.push(&fed, updater.parser());
        all.extend(fed);
    }
    let last = updater.finish();
    index.push(&last, updater.parser());
    all.extend(last);
    let crlf = updater.parser().resume_point(&all[0]).crlf;
    (index, all, crlf)
}

fn check_read_entries(config: &PatternsConfig, bytes: &[u8], anchor: Option<LocalSecs>) -> bool {
    let (index, all, crlf) = build(config, bytes, anchor);
    assert_eq!(all, one_shot(bytes, anchor));
    assert_eq!(index.len(), all.len() as u64);
    let mut src = MemSource::new(bytes);
    let n = index.len();
    // One entry at a time: dense for every index, sparse for a sample (each one re-parses
    // up to a checkpoint's worth).
    let step = if index.is_sparse() { 97 } else { 1 };
    for i in (0..n).step_by(step).chain([n - 1]) {
        let at = index.locate(i).unwrap();
        let got = read_entries(&mut src, at, i, &[i], crlf).unwrap();
        assert_eq!(
            got,
            vec![(i, all[usize::try_from(i).unwrap()].clone())],
            "entry {i}"
        );
    }
    // Many at once, out of order, with duplicates and some before the start: every index.
    let mut i = 0;
    while i < n {
        let at = index.locate(i).unwrap();
        let from = match at {
            Located::Dense { .. } => i,
            Located::Sparse { from_index, .. } => from_index,
        };
        let end = (i + 1024).min(n);
        let mut wanted: Vec<u64> = (i..end).rev().collect();
        wanted.push(i);
        if i > 0 {
            wanted.push(i - 1);
        }
        let got = read_entries(&mut src, at, i, &wanted, crlf).unwrap();
        let expected: Vec<(u64, Entry)> = (i.max(from)..end)
            .map(|k| (k, all[usize::try_from(k).unwrap()].clone()))
            .collect();
        assert_eq!(got, expected, "entries {i}..{end}");
        i = end;
    }
    // Past the end: nothing.
    let at = index.locate(n - 1).unwrap();
    let got = read_entries(&mut src, at, n - 1, &[n, n + 5], crlf).unwrap();
    assert_eq!(got, vec![]);
    index.is_sparse()
}

#[test]
fn read_entries_dense_and_sparse() {
    let generated = generate::generate(7, 300_000);
    let anchor = LocalSecs::from_civil(2026, 12, 4, 0, 41, 10);
    let errors = fixture("script-errors.rpt.excerpt");
    let errors_anchor = LocalSecs::from_civil(2026, 12, 5, 21, 27, 7);
    let tiny = PatternsConfig::default().with_memory_bytes(1).unwrap();
    let dense = PatternsConfig::default();

    assert!(generated.entries > 2 * 1024);
    assert!(!check_read_entries(&dense, &generated.bytes, anchor));
    assert!(check_read_entries(&tiny, &generated.bytes, anchor));
    assert!(!check_read_entries(&dense, &errors, errors_anchor));
    assert!(check_read_entries(&tiny, &errors, errors_anchor));
    // An undated header, then short stamps across midnight: only the caller's anchor dates
    // them.
    let bytes = banner_then_short_stamps(3000);
    let all = one_shot(&bytes, anchor);
    assert_eq!(all[0].at, None);
    assert!(all[1..].iter().all(|e| e.at.is_some()));
    assert_ne!(
        all[1].at.unwrap().split().0,
        all[2999].at.unwrap().split().0
    );
    assert!(!check_read_entries(&dense, &bytes, anchor));
    assert!(check_read_entries(&tiny, &bytes, anchor));
}

/// `Some banner`, then `n` CRLF lines with `H:MM:SS` stamps from 23:00:00, 2 s apart.
fn banner_then_short_stamps(n: u32) -> Vec<u8> {
    let mut out = b"Some banner\r\n".to_vec();
    for i in 0..n {
        let t = (23 * 3600 + 2 * i) % 86_400;
        let line = format!("{}:{:02}:{:02} line {i}\r\n", t / 3600, t / 60 % 60, t % 60);
        out.extend_from_slice(line.as_bytes());
    }
    out
}

/// Reads entries `from..` through `locate(from)`, for every `from`.
fn read_every_tail(config: &PatternsConfig, bytes: &[u8], anchor: Option<LocalSecs>) {
    let (index, all, crlf) = build(config, bytes, anchor);
    let mut src = MemSource::new(bytes);
    let n = index.len();
    for from in 0..n {
        let wanted: Vec<u64> = (from..n).collect();
        let got = read_entries(&mut src, index.locate(from).unwrap(), from, &wanted, crlf).unwrap();
        let expected: Vec<(u64, Entry)> = (from..n)
            .map(|k| (k, all[usize::try_from(k).unwrap()].clone()))
            .collect();
        assert_eq!(got, expected, "from {from}");
    }
}

#[test]
fn read_entries_keep_the_anchor() {
    let bytes = b"Some banner\r\n 0:41:10 a\r\n 0:41:11 b\r\n 0:41:12 c\r\n";
    let anchor = LocalSecs::from_civil(2026, 12, 4, 0, 0, 0);
    let all = one_shot(bytes, anchor);
    assert_eq!(all.len(), 4);
    assert_eq!(all[1].at, LocalSecs::from_civil(2026, 12, 4, 0, 41, 10));
    let tiny = PatternsConfig::default().with_memory_bytes(1).unwrap();
    for config in [PatternsConfig::default(), tiny] {
        let (index, _, crlf) = build(&config, bytes, anchor);
        let got = read_entries(
            &mut MemSource::new(bytes),
            index.locate(0).unwrap(),
            0,
            &[0, 1, 2, 3],
            crlf,
        )
        .unwrap();
        let expected: Vec<(u64, Entry)> = (0..4).zip(all.iter().cloned()).collect();
        assert_eq!(got, expected, "sparse: {}", index.is_sparse());
        read_every_tail(&config, bytes, anchor);
    }
}

proptest! {
    #[test]
    fn read_entries_from_any_index(
        bytes in strategies::log_bytes(),
        anchored in any::<bool>(),
        sparse in any::<bool>(),
    ) {
        let anchor = if anchored { LocalSecs::from_civil(2026, 12, 4, 0, 0, 0) } else { None };
        let config = if sparse {
            PatternsConfig::default().with_memory_bytes(1).unwrap()
        } else {
            PatternsConfig::default()
        };
        prop_assume!(!one_shot(&bytes, anchor).is_empty());
        read_every_tail(&config, &bytes, anchor);
    }
}

/// The file's lines with their ends: each line's content masked, its end kept; a CRLF ends
/// a record.
fn redacted_lines(bytes: &[u8]) -> Vec<(u64, u64, String)> {
    let mut out = Vec::new();
    let mut start = 0u64;
    let mut masker = LineMasker::new(false);
    for line in bytes.split_inclusive(|&b| b == b'\n') {
        let (content, end) = if let Some(c) = line.strip_suffix(b"\r\n") {
            (c, "\r\n")
        } else if let Some(c) = line.strip_suffix(b"\n") {
            (c, "\n")
        } else {
            (line, "")
        };
        let text = masker.line(&String::from_utf8_lossy(content)).into_owned() + end;
        if end == "\r\n" {
            masker.end_record();
        }
        let next = start + line.len() as u64;
        out.push((start, next, text));
        start = next;
    }
    out
}

fn many_logs() -> impl Strategy<Value = Vec<u8>> {
    proptest::collection::vec(strategies::log_bytes(), 1..5).prop_map(|v| v.concat())
}

/// The bytes `text` takes in a JSON string, as the raw budget counts them.
fn escaped(text: &str) -> usize {
    serde_json::to_string(text).unwrap().len() - 2
}

proptest! {
    #[test]
    fn raw_chunks_cover_every_byte(
        bytes in many_logs(),
        lens in proptest::collection::vec(1u32..=4096, 1..8),
        budget in 1024usize..4096,
    ) {
        let lines = redacted_lines(&bytes);
        let file_len = bytes.len() as u64;
        // Where reading on after the end starts: the start of an unfinished last line.
        let resume_at = match lines.last() {
            Some(l) if !l.2.ends_with('\n') => l.0,
            _ => file_len,
        };
        let mut src = MemSource::new(&bytes);
        let mut offset = 0u64;
        let mut whole = String::new();
        let mut step = 0;
        loop {
            let len = lens[step % lens.len()];
            step += 1;
            let RawChunk { text, next, eof } = read_raw(&mut src, offset, len, budget).unwrap();
            // Exactly the lines from `offset` to `next`; at the end, an unfinished last line
            // too, with `next` at its start.
            let covered = if eof { file_len } else { next };
            let taken: Vec<_> = lines.iter().filter(|l| l.0 >= offset && l.1 <= covered).collect();
            let expected: String = taken.iter().map(|l| l.2.as_str()).collect();
            prop_assert_eq!(&text, &expected);
            prop_assert!(next == file_len || lines.iter().any(|l| l.0 == next));
            if eof {
                prop_assert_eq!(next, resume_at);
            } else {
                prop_assert!(next <= resume_at);
            }
            prop_assert!(!text.contains("password=x"));
            if !eof {
                prop_assert!(next > offset, "no progress at {}", offset);
                // Every line starting in the range is in, unless the budget stopped it.
                let following = lines.iter().find(|l| l.0 == next).unwrap();
                prop_assert!(
                    next >= offset + u64::from(len) || escaped(&text) + escaped(&following.2) > budget,
                    "stopped early at {} for {}+{}", next, offset, len
                );
                prop_assert!(taken.len() <= 1 || escaped(&text) <= budget);
            }
            whole.push_str(&text);
            offset = next;
            if eof {
                break;
            }
        }
        prop_assert_eq!(offset, resume_at);
        let expected: String = lines.iter().map(|l| l.2.as_str()).collect();
        prop_assert_eq!(whole, expected);
    }
}

#[test]
fn raw_rereads_an_unfinished_last_line() {
    let mut src = Cursor::new(b"one\r\npassword = \"a;".to_vec());
    let chunk = read_raw(&mut src, 0, 4096, FRAME_BUDGET).unwrap();
    assert_eq!(chunk.text, "one\r\npassword = ***");
    assert_eq!(chunk.next, 5);
    assert!(chunk.eof);
    // The file grows: reading on from `next` gives the whole line again, now finished.
    src.get_mut().extend_from_slice(b"b\";\r\ntwo");
    let chunk = read_raw(&mut src, chunk.next, 4096, FRAME_BUDGET).unwrap();
    assert_eq!(chunk.text, "password = ***;\r\ntwo");
    assert_eq!(chunk.next, 24);
    assert!(chunk.eof);
    src.get_mut().extend_from_slice(b"\n");
    let chunk = read_raw(&mut src, chunk.next, 4096, FRAME_BUDGET).unwrap();
    assert_eq!(
        (chunk.text.as_str(), chunk.next, chunk.eof),
        ("two\n", 28, true)
    );
    // The budget stops before an unfinished last line: not the end yet.
    let mut src = MemSource::new(b"one\nlonger line");
    let chunk = read_raw(&mut src, 0, 4096, 6).unwrap();
    assert_eq!(
        (chunk.text.as_str(), chunk.next, chunk.eof),
        ("one\n", 4, false)
    );
    let chunk = read_raw(&mut src, 4, 4096, 6).unwrap();
    assert_eq!(
        (chunk.text.as_str(), chunk.next, chunk.eof),
        ("longer line", 4, true)
    );
}

#[test]
fn raw_never_splits_a_password() {
    let bytes = b"line one\r\npassword = \"a;b\"\r\nafter\r\n".to_vec();
    let second = 10u64;
    let third = second + 18;
    let mut src = MemSource::new(&bytes);
    // The range ends inside the password line: the line comes out whole.
    for len in 11..=15 {
        let chunk = read_raw(&mut src, 0, len, FRAME_BUDGET).unwrap();
        assert_eq!(chunk.text, "line one\r\npassword = ***\r\n");
        assert_eq!(chunk.next, third);
        assert!(!chunk.eof);
    }
    // The range starts inside it: skipped to the next line.
    for offset in second + 1..third {
        let chunk = read_raw(&mut src, offset, 100, FRAME_BUDGET).unwrap();
        assert_eq!(chunk.text, "after\r\n");
        assert_eq!(chunk.next, bytes.len() as u64);
        assert!(chunk.eof);
    }
    // The budget stops before it: the next chunk has it whole.
    let chunk = read_raw(&mut src, 0, 100, 12).unwrap();
    assert_eq!(chunk.text, "line one\r\n");
    assert_eq!(chunk.next, second);
    let chunk = read_raw(&mut src, chunk.next, 1, 12).unwrap();
    assert_eq!(chunk.text, "password = ***\r\n");
    assert_eq!(chunk.next, third);
    // A command line in a CRLF file.
    let bytes = b"x.exe -password=\"two words\" -name=hc\r\n";
    let chunk = read_raw(&mut MemSource::new(bytes), 0, 1, FRAME_BUDGET).unwrap();
    assert_eq!(chunk.text, "x.exe -password=*** -name=hc\r\n");
}

#[test]
fn raw_cuts_giant_lines() {
    let extra = 1000;
    let mut bytes = vec![b'a'; RAW_LINE_MAX + extra];
    bytes.extend_from_slice(b"\r\ntail\n");
    let mut src = MemSource::new(&bytes);
    let chunk = read_raw(&mut src, 0, 1, FRAME_BUDGET).unwrap();
    let cut = format!("{}[… {extra} bytes cut]\r\n", "a".repeat(RAW_LINE_MAX));
    assert_eq!(chunk.text, cut);
    assert_eq!(chunk.next, (RAW_LINE_MAX + extra + 2) as u64);
    assert!(!chunk.eof);
    let chunk = read_raw(&mut src, chunk.next, 1, FRAME_BUDGET).unwrap();
    // The line before is past the limit, so whether it dangles is unknown: masked.
    assert_eq!(chunk.text, "***\n");
    assert!(chunk.eof);

    // A giant password value is masked, not shown up to the cut.
    let mut bytes = b"password = \"".to_vec();
    bytes.extend(std::iter::repeat_n(b's', 2 * RAW_LINE_MAX));
    bytes.extend_from_slice(b"\";\n");
    let chunk = read_raw(&mut MemSource::new(&bytes), 0, 1, FRAME_BUDGET).unwrap();
    assert!(
        chunk.text.starts_with("password = ***[… "),
        "{}",
        &chunk.text[..40]
    );
    assert!(!chunk.text.contains("sss"));
    assert_eq!(chunk.next, bytes.len() as u64);
    assert!(chunk.eof);

    // Exactly at the limit, nothing is cut; a giant last line without an end too.
    let bytes = vec![b'b'; RAW_LINE_MAX];
    let chunk = read_raw(&mut MemSource::new(&bytes), 0, 1, FRAME_BUDGET).unwrap();
    assert_eq!(chunk.text, "b".repeat(RAW_LINE_MAX));
    let bytes = vec![b'b'; RAW_LINE_MAX + 1];
    let chunk = read_raw(&mut MemSource::new(&bytes), 0, 1, FRAME_BUDGET).unwrap();
    assert_eq!(
        chunk.text,
        format!("{}[… 1 bytes cut]", "b".repeat(RAW_LINE_MAX))
    );
    assert!(chunk.eof);
}

#[test]
fn raw_edges() {
    let mut empty = MemSource::new(b"");
    let chunk = read_raw(&mut empty, 0, 10, FRAME_BUDGET).unwrap();
    assert_eq!((chunk.text.as_str(), chunk.next, chunk.eof), ("", 0, true));
    let bytes = b"one\ntwo\n";
    let mut src = MemSource::new(bytes);
    let chunk = read_raw(&mut src, 100, 10, FRAME_BUDGET).unwrap();
    assert_eq!((chunk.text.as_str(), chunk.next, chunk.eof), ("", 8, true));
    // Mid-line with no line starting in the range: nothing, and `next` at the next line.
    let chunk = read_raw(&mut src, 1, 1, FRAME_BUDGET).unwrap();
    assert_eq!((chunk.text.as_str(), chunk.next, chunk.eof), ("", 4, false));
}

#[test]
fn raw_control_lines_fit_and_advance() {
    // An unclean shutdown leaves a run of NULs: each escapes to six bytes in JSON.
    let mut bytes = b" 0:00:01 before\r\n".to_vec();
    bytes.extend(std::iter::repeat_n(0u8, 300 * 1024));
    bytes.extend_from_slice(b"\r\n 0:00:02 after\r\n");
    let mut src = MemSource::new(&bytes);
    let mut offset = 0;
    let mut whole = String::new();
    for _ in 0..100 {
        let chunk = read_raw(&mut src, offset, 1024 * 1024, FRAME_BUDGET).unwrap();
        let encoded = serde_json::to_string(&chunk.text).unwrap().len();
        assert!(encoded <= FRAME_BUDGET, "{encoded}");
        assert!(chunk.next > offset || chunk.eof);
        whole.push_str(&chunk.text);
        if chunk.eof {
            break;
        }
        offset = chunk.next;
    }
    assert!(whole.starts_with("0:00:01 before\r\n") || whole.starts_with(" 0:00:01 before\r\n"));
    // The line after one past the limit is masked: whether that one dangles is unknown.
    assert!(
        whole.ends_with("bytes cut]\r\n***\r\n"),
        "{}",
        &whole[whole.len() - 40..]
    );
    // The NUL line is shown up to the cut, and says how much is left out.
    let nul_line = whole.lines().nth(1).unwrap();
    let shown = nul_line.chars().take_while(|&c| c == '\0').count();
    assert!(shown > 0);
    assert!(
        nul_line.ends_with(&format!("[… {} bytes cut]\r", 300 * 1024 - shown))
            || nul_line.ends_with(&format!("[… {} bytes cut]", 300 * 1024 - shown)),
        "{}",
        &nul_line[shown..]
    );
}

// ---- #15: a password value on the line after its key ----------------------------------------

/// A made-up value, never a real password.
const VALUE: &str = "hunter2";

const SPLIT: &[u8] = b"a\r\npassword =\r\nhunter2\r\nb\r\n";

#[test]
fn raw_masks_the_line_after_a_dangling_line() {
    let chunk = read_raw(&mut MemSource::new(SPLIT), 0, 4096, FRAME_BUDGET).unwrap();
    assert_eq!(chunk.text, "a\r\npassword =***\r\n***\r\nb\r\n");
    assert!(chunk.eof);
    // The masked line chains, and a line after a masked dangling one is masked too.
    let bytes = b"password =\npassword =\nhunter2\nok\n";
    let chunk = read_raw(&mut MemSource::new(bytes), 0, 4096, FRAME_BUDGET).unwrap();
    assert_eq!(chunk.text, "password =***\n***\n***\nok\n");
}

#[test]
fn raw_chunk_starting_on_the_value_line_is_masked() {
    let value_at = 15;
    assert_eq!(&SPLIT[value_at..value_at + 7], VALUE.as_bytes());
    let chunk = read_raw(&mut MemSource::new(SPLIT), value_at as u64, 1, FRAME_BUDGET).unwrap();
    assert_eq!(chunk.text, "***\r\n");
    // A range starting inside the dangling line skips to the value line: masked too.
    let chunk = read_raw(&mut MemSource::new(SPLIT), 5, 100, FRAME_BUDGET).unwrap();
    assert_eq!(chunk.text, "***\r\nb\r\n");
    // Chunked by the budget, one line each: the same lines as one read.
    let mut src = MemSource::new(SPLIT);
    let mut offset = 0;
    let mut whole = String::new();
    loop {
        let chunk = read_raw(&mut src, offset, 4096, 1).unwrap();
        whole.push_str(&chunk.text);
        offset = chunk.next;
        if chunk.eof {
            break;
        }
    }
    assert_eq!(whole, "a\r\npassword =***\r\n***\r\nb\r\n");
}

#[test]
fn raw_masks_after_a_bare_lf_inside_a_record() {
    let bytes = b" 0:00:01 soft password =\nhunter2\r\n 0:00:02 ok\r\n";
    let chunk = read_raw(&mut MemSource::new(bytes), 0, 4096, FRAME_BUDGET).unwrap();
    assert_eq!(
        chunk.text,
        " 0:00:01 soft password =***\n***\r\n 0:00:02 ok\r\n"
    );
    let chunk = read_raw(&mut MemSource::new(bytes), 25, 1, FRAME_BUDGET).unwrap();
    assert_eq!(chunk.text, "***\r\n");
}

#[test]
fn raw_lookback_past_the_line_limit_masks() {
    // The previous line is past the limit: whether it dangles is unknown, so masked.
    let mut bytes = vec![b'x'; RAW_LINE_MAX + 1];
    bytes.extend_from_slice(b"\r\nplain\r\n");
    let at = (RAW_LINE_MAX + 3) as u64;
    let chunk = read_raw(&mut MemSource::new(&bytes), at, 1, FRAME_BUDGET).unwrap();
    assert_eq!(chunk.text, "***\r\n");
    // Read on from the start, the same.
    let chunk = read_raw(&mut MemSource::new(&bytes), 0, u32::MAX, FRAME_BUDGET).unwrap();
    assert!(
        chunk.text.ends_with("cut]\r\n***\r\n"),
        "{}",
        &chunk.text[RAW_LINE_MAX..]
    );
    // Exactly at the limit (its CR not counted), the line is known and doesn't dangle.
    let mut bytes = vec![b'x'; RAW_LINE_MAX];
    bytes.extend_from_slice(b"\r\nplain\r\n");
    let at = (RAW_LINE_MAX + 2) as u64;
    let chunk = read_raw(&mut MemSource::new(&bytes), at, 1, FRAME_BUDGET).unwrap();
    assert_eq!(chunk.text, "plain\r\n");
    // A dangling line at the limit, ending a long look-back, still masks.
    let mut bytes = vec![b'x'; RAW_LINE_MAX - 10];
    bytes.extend_from_slice(b"password =\r\nhunter2\r\n");
    let at = (RAW_LINE_MAX + 2) as u64;
    let chunk = read_raw(&mut MemSource::new(&bytes), at, 1, FRAME_BUDGET).unwrap();
    assert_eq!(chunk.text, "***\r\n");
}

// ---- Fix round 1: every record-level mask is kept -------------------------------------------

/// The reviewer's records (bare LFs inside a CRLF record) and the value each hid.
const RECORD_CASES: &[(&str, &str)] = &[
    ("x -password=\"ab\ncdSECRET\" y", "SECRET"),
    ("x -password=\"ab\ncd\nefSECRET\" y", "SECRET"),
    ("password\n= SECRET1;", "SECRET1"),
    ("password =\n\nSECRET2", "SECRET2"),
    ("password\n=\nSECRET3", "SECRET3"),
    ("password =   \n   \nSECRET5", "SECRET5"),
    ("Error in expression <_password\n= SECRET4;>", "SECRET4"),
];

/// Every line start of `bytes`, 0 included.
fn line_starts(bytes: &[u8]) -> Vec<u64> {
    std::iter::once(0)
        .chain(
            bytes
                .iter()
                .enumerate()
                .filter(|(_, b)| **b == b'\n')
                .map(|(i, _)| i as u64 + 1),
        )
        .filter(|&s| s < bytes.len() as u64)
        .collect()
}

/// Raw from every line start, read on to the end; and the file read in one-line chunks.
fn raw_reads(bytes: &[u8]) -> Vec<String> {
    let mut src = MemSource::new(bytes);
    let mut out: Vec<String> = line_starts(bytes)
        .into_iter()
        .map(|s| read_raw(&mut src, s, u32::MAX, FRAME_BUDGET).unwrap().text)
        .collect();
    let mut chunked = String::new();
    let mut offset = 0;
    loop {
        let chunk = read_raw(&mut src, offset, 1, FRAME_BUDGET).unwrap();
        chunked.push_str(&chunk.text);
        if chunk.eof {
            break;
        }
        offset = chunk.next;
    }
    out.push(chunked);
    out
}

#[test]
fn raw_keeps_record_level_masks() {
    for &(record, value) in RECORD_CASES {
        assert!(
            !agent_core::logs::redact(record).contains(value),
            "{record:?}"
        );
        let bytes = format!(" 0:00:01 a\r\n 0:00:01 {record}\r\n 0:00:02 next\r\n");
        for text in raw_reads(bytes.as_bytes()) {
            assert!(!text.contains(value), "{record:?}: {text:?}");
        }
    }
}

/// Templates of password-ish pieces with a value `v` somewhere.
fn templates() -> impl Strategy<Value = (String, String)> {
    let piece = prop_oneof![
        Just("password"),
        Just(" "),
        Just("="),
        Just("\n"),
        Just("\""),
        Just("-password="),
        Just(";"),
        Just("x"),
    ];
    (
        proptest::collection::vec(piece, 0..14),
        "[a-z0-9]{6,12}",
        any::<prop::sample::Index>(),
    )
        .prop_map(|(pieces, v, at)| {
            let mut pieces: Vec<String> = pieces.into_iter().map(str::to_owned).collect();
            pieces.insert(at.index(pieces.len() + 1), v.clone());
            (pieces.concat(), v)
        })
}

proptest! {
    /// What the old record-level redaction hid stays hidden: in entry text, in script-error
    /// fields, and in Raw read whole or from any line start.
    #[test]
    fn masking_hides_what_record_level_redaction_hid((t, v) in templates()) {
        if agent_core::logs::redact(&t).contains(&v) {
            return Ok(());
        }
        // A CRLF line first: it makes a CRLF file, where `t` is one record.
        let line = format!(" 0:00:00 a\r\n 0:00:01 {t}\r\n 0:00:02 end\r\n");
        let block = format!(
            " 0:00:00 a\r\n 0:00:01 Error in expression <{t}>\r\n 0:00:01   Error position: <{t}>\r\n 0:00:01   Error {t}\r\n 0:00:02 end\r\n"
        );
        for bytes in [&line, &block] {
            for e in one_shot(bytes.as_bytes(), None) {
                prop_assert!(!format!("{:?}", e.kind).contains(&v), "{:?}", e);
                prop_assert!(!e.text.contains(&v), "{:?}", e);
            }
        }
        for bytes in [format!("{t}\r\nend\r\n"), line] {
            for text in raw_reads(bytes.as_bytes()) {
                prop_assert!(!text.contains(&v), "{:?}: {:?}", bytes, text);
            }
        }
    }
}

#[test]
fn raw_lookback_replays_the_state() {
    // Inside an open quoted value: masked from any line start, as from the start.
    let bytes = b" 0:00:01 x -password=\"ab\ncd\nef\" y\r\n 0:00:02 ok\r\n";
    let whole = read_raw(&mut MemSource::new(bytes), 0, u32::MAX, FRAME_BUDGET).unwrap();
    assert_eq!(
        whole.text,
        " 0:00:01 x -password=***\n***\n***\r\n 0:00:02 ok\r\n"
    );
    for offset in [25, 28] {
        let chunk = read_raw(&mut MemSource::new(bytes), offset, u32::MAX, FRAME_BUDGET).unwrap();
        assert!(
            whole.text.ends_with(&chunk.text),
            "{offset}: {:?}",
            chunk.text
        );
    }
    // Far past the look-back, short CRLF records settle the state: nothing extra is masked.
    let mut bytes = b" 0:00:01 x -password=\"ab\n".to_vec();
    while bytes.len() < 3 * RAW_LINE_MAX {
        bytes.extend_from_slice(b" 0:00:01 filler line\r\n");
    }
    let last = bytes.len() as u64;
    bytes.extend_from_slice(b" 0:00:02 plain\r\n");
    let chunk = read_raw(&mut MemSource::new(&bytes), last, 1, FRAME_BUDGET).unwrap();
    assert_eq!(chunk.text, " 0:00:02 plain\r\n");
    // Past the look-back without a record end, the state can't be known: masked, as a read
    // from the start masks it (the quote is still open).
    let mut bytes = b"x -password=\"ab\n".to_vec();
    while bytes.len() < 3 * RAW_LINE_MAX {
        bytes.extend_from_slice(b"inside the value\n");
    }
    let last = bytes.len() as u64;
    bytes.extend_from_slice(b"still inside\n");
    let chunk = read_raw(&mut MemSource::new(&bytes), last, 1, FRAME_BUDGET).unwrap();
    assert_eq!(chunk.text, "***\n");
    let whole = read_raw(&mut MemSource::new(&bytes), 0, u32::MAX, usize::MAX).unwrap();
    assert!(whole.text.ends_with("***\n***\n"));
}
