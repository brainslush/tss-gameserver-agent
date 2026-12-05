//! The synthetic RPT generator: determinism, size, exact counts against the real parser.

#[path = "support/generate.rs"]
mod generate;

use agent_core::logs::{Entry, EntryKind, EntryParser};
use agent_core::time::LocalSecs;
use generate::generate;

fn parse(bytes: &[u8]) -> Vec<Entry> {
    let mut p = EntryParser::new(None);
    let mut out = p.feed(bytes);
    out.extend(p.finish());
    out
}

#[test]
fn deterministic() {
    let a = generate(7, 2_000_000);
    let b = generate(7, 2_000_000);
    assert_eq!(a.bytes, b.bytes);
    assert_eq!(a.storms, b.storms);
    assert_ne!(a.bytes, generate(8, 2_000_000).bytes);
}

#[test]
fn size_is_close() {
    for target in [2_000_000usize, 20_000_000] {
        let g = generate(1, target);
        let len = g.bytes.len();
        assert!(
            (target / 10 * 9..=target / 10 * 11).contains(&len),
            "{target}: {len}"
        );
    }
}

#[test]
fn entries_match_parser() {
    let g = generate(3, 3_000_000);
    let entries = parse(&g.bytes);
    assert_eq!(entries.len() as u64, g.entries);
    let errors: Vec<_> = entries
        .iter()
        .filter_map(|e| match &e.kind {
            EntryKind::ScriptError(s) => Some(s),
            _ => None,
        })
        .collect();
    assert_eq!(
        errors.len() as u64,
        g.storms.iter().map(|s| s.count).sum::<u64>()
    );
    for storm in &g.storms {
        let n = errors
            .iter()
            .filter(|s| {
                let file = s.file.as_deref().unwrap();
                let base = file.rsplit('\\').next().unwrap();
                format!("{base}:{}", s.line.unwrap()) == storm.key
            })
            .count();
        assert_eq!(n as u64, storm.count, "{}", storm.key);
    }
}

#[test]
fn crosses_midnight() {
    let g = generate(5, 2_000_000);
    let times: Vec<LocalSecs> = parse(&g.bytes).iter().filter_map(|e| e.at).collect();
    let first = times.first().unwrap().split().0;
    assert!(times.iter().any(|t| t.split().0 > first));
}

#[test]
fn three_storms_in_range() {
    for (seed, size) in [(1, 2_000_000), (9, 50_000_000)] {
        let g = generate(seed, size);
        assert_eq!(g.storms.len(), 3);
        let mut keys: Vec<_> = g.storms.iter().map(|s| s.key).collect();
        keys.sort_unstable();
        keys.dedup();
        assert_eq!(keys.len(), 3);
        assert!(g.storms.iter().all(|s| (500..5000).contains(&s.count)));
    }
}
