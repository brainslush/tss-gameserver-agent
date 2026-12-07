//! The grouper: script errors, error checks, noise rules, Drain, severity and overflow; the
//! file index.
#![expect(clippy::unwrap_used, reason = "test inputs are valid literals")]

#[path = "support/generate.rs"]
mod generate;
#[path = "support/strategies.rs"]
mod strategies;

use std::collections::{BTreeMap, HashMap, HashSet};

use agent_core::logs::{Entry, EntryKind, EntryParser, LineMasker};
use agent_core::patterns::{
    BUCKET_SECS, DrainParams, FileIndex, GroupStats, Grouper, Located, NoiseRule, PatternsConfig,
    SAMPLE_BYTES, SAMPLES, Widened, looks_like_error,
};
use agent_core::time::LocalSecs;
use agent_protocol::{GroupId, PlaceholderValues, Severity, ValueCount};
use proptest::prelude::*;
use regex::Regex;

/// A fixture without its `#` comment lines, bytes otherwise exact.
fn fixture(name: &str) -> Vec<u8> {
    let raw = std::fs::read(format!("../../fixtures/arma/{name}")).unwrap();
    raw.split_inclusive(|&b| b == b'\n')
        .filter(|l| !l.starts_with(b"#"))
        .flatten()
        .copied()
        .collect()
}

fn entries(bytes: &[u8], anchor: Option<LocalSecs>) -> Vec<Entry> {
    let mut p = EntryParser::new(anchor);
    let mut out = p.feed(bytes);
    out.extend(p.finish());
    out
}

/// Every entry's group, in entry order, and the grouper.
fn classify(config: &PatternsConfig, entries: &[Entry]) -> (Grouper, Vec<GroupId>) {
    let mut g = Grouper::new(config);
    let ids = entries.iter().map(|e| g.classify(e).group).collect();
    (g, ids)
}

/// (template, severity, count) per group, in group id order.
fn groups(config: &PatternsConfig, entries: &[Entry]) -> Vec<(String, Severity, usize)> {
    let (g, ids) = classify(config, entries);
    (0..g.len())
        .map(|i| {
            let id = GroupId::new(u32::try_from(i).unwrap());
            let count = ids.iter().filter(|&&x| x == id).count();
            (g.template(id), g.severity(id), count)
        })
        .collect()
}

/// A config whose startup window ends at the first entry.
fn steady() -> PatternsConfig {
    PatternsConfig::default().with_startup_end(vec![Regex::new("").unwrap()])
}

/// CRLF timestamped lines.
fn lines(lines: &[&str]) -> Vec<u8> {
    let mut out = Vec::new();
    for l in lines {
        out.extend_from_slice(b" 0:00:01 ");
        out.extend_from_slice(l.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out
}

/// One script-error block's records.
fn block(expression: &str, message: &str, file_line: Option<(&str, u32)>) -> Vec<String> {
    let mut out = vec![
        format!("Error in expression <{expression}>"),
        format!("  Error position: <{expression}>"),
        format!("  Error {message}"),
    ];
    if let Some((file, line)) = file_line {
        out.push(format!("File {file}..., line {line}"));
    }
    out
}

fn blocks(blocks: &[Vec<String>]) -> Vec<u8> {
    let all: Vec<&str> = blocks.iter().flatten().map(String::as_str).collect();
    lines(&all)
}

fn is_script_error(e: &Entry) -> bool {
    matches!(e.kind, EntryKind::ScriptError(_))
}

#[test]
fn script_errors_group_by_file_and_line() {
    let e = entries(&fixture("script-errors.rpt.excerpt"), None);
    let (g, ids) = classify(&PatternsConfig::default(), &e);
    let script: Vec<GroupId> = e
        .iter()
        .zip(&ids)
        .filter(|(e, _)| is_script_error(e))
        .map(|(_, &id)| id)
        .collect();
    assert_eq!(script.len(), 9);
    assert_eq!(script.iter().collect::<HashSet<_>>().len(), 7);
    let e7 = script[6];
    assert!(script[6..].iter().all(|&id| id == e7));
    assert_eq!(
        g.template(e7),
        r"Undefined variable in expression: _nope (C:\Users\user\Documents\Arma 3\missions\error_generator.VR\e7_storm.sqf, line 3)"
    );
    assert!(script.iter().all(|&id| g.severity(id) == Severity::Error));
}

#[test]
fn script_error_key_masks_numbers_not_lines() {
    let e = entries(
        &blocks(&[
            block("a", "Generic error in expression", Some((r"C:\m\f.sqf", 3))),
            block("a", "Generic error in expression", Some((r"C:\m\f.sqf", 4))),
        ]),
        None,
    );
    let got = groups(&steady(), &e);
    assert_eq!(got.len(), 2, "{got:?}");

    let e = entries(
        &blocks(&[
            block(
                "b",
                "2 elements provided, 3 expected",
                Some((r"C:\m\f.sqf", 3)),
            ),
            block(
                "c",
                "4 elements provided, 3 expected",
                Some((r"C:\m\f.sqf", 3)),
            ),
        ]),
        None,
    );
    let mut g = Grouper::new(&steady());
    let first = g.classify(&e[0]);
    let second = g.classify(&e[1]);
    assert_eq!(first.group, second.group);
    assert_eq!(
        g.template(first.group),
        r"<*> elements provided, <*> expected (C:\m\f.sqf, line 3)"
    );
    assert_eq!(second.values, ["4", "3"]);
    assert_eq!(second.widened, []);
}

#[test]
fn console_errors_keep_expression() {
    let e = entries(&fixture("console-errors.rpt.excerpt"), None);
    let (g, ids) = classify(&PatternsConfig::default(), &e);
    let group_of = |expression: &str| -> Vec<GroupId> {
        e.iter()
            .zip(&ids)
            .filter(
                |(e, _)| matches!(&e.kind, EntryKind::ScriptError(s) if s.expression == expression),
            )
            .map(|(_, &id)| id)
            .collect()
    };
    let all = group_of("allplayers #");
    assert_eq!(all.len(), 3);
    assert!(all.iter().all(|&id| id == all[0]));
    let getpos = group_of("getpos");
    let nearest = group_of("nearestTerrainObjects [5");
    assert_eq!((getpos.len(), nearest.len()), (1, 1));
    assert_ne!(getpos[0], all[0]);
    assert_ne!(nearest[0], all[0]);
    assert_ne!(nearest[0], getpos[0]);
    assert_eq!(
        g.template(nearest[0]),
        "Missing ]: nearestTerrainObjects [<*>"
    );
    assert_eq!(g.severity(nearest[0]), Severity::Error);
}

#[test]
fn startup_error_stands_out() {
    let e = entries(&fixture("server.rpt.excerpt"), None);
    let (g, ids) = classify(&PatternsConfig::default(), &e);
    let steam = e
        .iter()
        .position(|e| e.text.starts_with("Initializing Steam server"))
        .unwrap();
    let bone = e
        .iter()
        .position(|e| e.text.starts_with("Error: Bone headcutscene"))
        .unwrap();
    assert!(bone < steam);
    let bone_group = ids[bone];
    assert_eq!(g.severity(bone_group), Severity::Error);
    assert_eq!(ids.iter().filter(|&&id| id == bone_group).count(), 1);

    let startup = ids[0];
    assert_eq!(e[0].kind, EntryKind::Header);
    assert_eq!(g.template(startup), "Startup (mod loading)");
    assert_eq!(g.severity(startup), Severity::Noise);
    for (i, id) in ids[..steam].iter().enumerate() {
        if i != bone {
            assert_eq!(*id, startup, "entry {i}: {:?}", e[i].text);
        }
    }
    assert_eq!(ids.iter().filter(|&&id| id == startup).count(), steam - 1);
    assert_ne!(g.severity(ids[steam]), Severity::Noise);
    assert_ne!(g.template(ids[steam]), "Startup (mod loading)");
}

#[test]
fn diagnostics_blocks_are_one_group() {
    let e = entries(&fixture("server-running.rpt.tail"), None);
    let got = groups(&PatternsConfig::default(), &e);
    assert_eq!(
        got,
        [(
            "Networking diagnostics".to_owned(),
            Severity::Noise,
            e.len()
        )]
    );
    assert_eq!(e.len(), 12);

    // In the server excerpt, after startup: two blocks, five entries.
    let e = entries(&fixture("server.rpt.excerpt"), None);
    let got = groups(&PatternsConfig::default(), &e);
    let diag: Vec<_> = got
        .iter()
        .filter(|(t, _, _)| t == "Networking diagnostics")
        .collect();
    assert_eq!(diag.len(), 1);
    assert_eq!(diag[0].2, 5);
}

#[test]
fn hc_without_session_stays_startup() {
    let e = entries(&lines(&["Warning: x", "Error: y"]), None);
    let got = groups(&PatternsConfig::default(), &e);
    assert_eq!(
        got,
        [
            ("Startup (mod loading)".to_owned(), Severity::Noise, 1),
            ("Error: y".to_owned(), Severity::Error, 1),
        ]
    );
}

#[test]
fn owner_rule_never_takes_errors() {
    let config = steady().with_noise(vec![NoiseRule {
        name: "all".to_owned(),
        regex: Regex::new(".").unwrap(),
    }]);
    let mut records: Vec<String> = vec!["start".into(), "foo".into(), "Error: foo".into()];
    records.extend(block("x", "Missing ]", None));
    let e = entries(
        &lines(&records.iter().map(String::as_str).collect::<Vec<_>>()),
        None,
    );
    assert_eq!(e.len(), 4);
    let (g, ids) = classify(&config, &e);
    assert_eq!(g.template(ids[1]), "all");
    assert_eq!(g.severity(ids[1]), Severity::Noise);
    for &id in &ids[2..] {
        assert_ne!(g.template(id), "all");
        assert_eq!(g.severity(id), Severity::Error);
    }
}

#[test]
fn severity_by_text() {
    let e = entries(
        &lines(&[
            "start",
            "Warning Message: x",
            "ErrOR: x",
            "contains Error: x",
            "Mission read.",
        ]),
        None,
    );
    let (g, ids) = classify(&steady(), &e);
    let sev: Vec<Severity> = ids[1..].iter().map(|&id| g.severity(id)).collect();
    assert_eq!(
        sev,
        [
            Severity::Warning,
            Severity::Error,
            Severity::Error,
            Severity::Info
        ]
    );
}

#[test]
fn looks_like_error_checks() {
    assert!(looks_like_error("Error: x"));
    assert!(looks_like_error("error in expression"));
    assert!(looks_like_error("a b ERROR: c"));
    assert!(!looks_like_error("an error occurred"));
    assert!(!looks_like_error("Mission read."));
    assert!(!looks_like_error(""));
    assert!(!looks_like_error("terror"));
}

#[test]
fn overflow_keeps_severity() {
    let config = steady().with_max_groups(6).unwrap();
    let mut records = Vec::new();
    for i in 1..=10 {
        records.push(format!("Error:{}", " e".repeat(i)));
        records.push(format!("info{}", " i".repeat(i)));
    }
    let e = entries(
        &lines(&records.iter().map(String::as_str).collect::<Vec<_>>()),
        None,
    );
    assert_eq!(e.len(), 20);
    let (g, ids) = classify(&config, &e);
    assert!(g.len() <= 6, "{} groups", g.len());
    let find = |t: &str| {
        (0..g.len())
            .map(|i| GroupId::new(u32::try_from(i).unwrap()))
            .find(|&id| g.template(id) == t)
    };
    let errors = find("<other errors>").unwrap();
    let other = find("<other>").unwrap();
    assert_eq!(g.severity(errors), Severity::Error);
    assert_eq!(g.severity(other), Severity::Info);
    assert!(find("<other warnings>").is_none());
    for (e, &id) in e.iter().zip(&ids) {
        if id == errors {
            assert!(looks_like_error(&e.text), "{:?}", e.text);
        }
        if id == other {
            assert!(!looks_like_error(&e.text), "{:?}", e.text);
        }
        if looks_like_error(&e.text) {
            assert_eq!(g.severity(id), Severity::Error);
        }
    }
    let counts: usize = groups(&config, &e).iter().map(|(_, _, c)| c).sum();
    assert_eq!(counts, 20);
}

#[test]
fn existing_clusters_still_match_past_the_cap() {
    let config = steady().with_max_groups(4).unwrap();
    // One Drain group fits (4 - 3 reserved); later lines of its shape still join it.
    let e = entries(
        &lines(&["a Type_1 b x", "other line", "a Type_2 c x"]),
        None,
    );
    let mut g = Grouper::new(&config);
    let first = g.classify(&e[0]);
    let over = g.classify(&e[1]);
    let joined = g.classify(&e[2]);
    assert_eq!(g.template(over.group), "<other>");
    assert_eq!(joined.group, first.group);
    assert_eq!(g.template(first.group), "a Type_<*> <*> x");
}

#[test]
fn widened_reports_placeholder_ordinals() {
    let e = entries(
        &lines(&["a Type_1 b x", "a Type_2 c x", "a Type_3 d x"]),
        None,
    );
    let mut g = Grouper::new(&steady());
    let first = g.classify(&e[0]);
    assert_eq!(first.values, ["1"]);
    assert_eq!(first.widened, []);
    let second = g.classify(&e[1]);
    assert_eq!(second.group, first.group);
    assert_eq!(second.values, ["2", "c"]);
    assert_eq!(
        second.widened,
        [Widened {
            ordinal: 1,
            old: "b".to_owned(),
            merged: 0
        }]
    );
    let third = g.classify(&e[2]);
    assert_eq!(third.values, ["3", "d"]);
    assert_eq!(third.widened, []);
    assert!(g.approx_bytes() > 0);
}

/// Applies `widened` to per-placeholder counters, as the index does.
fn apply(model: &mut Vec<u64>, widened: &[Widened]) {
    for w in widened {
        model.splice(w.ordinal..w.ordinal + w.merged, [0]);
    }
}

fn placeholders(template: &str) -> usize {
    template.matches("<*>").count()
}

#[test]
fn widening_a_masked_token_reports_the_merge() {
    let e = entries(
        &lines(&["Object 1.2.3 not found", "Object abc not found"]),
        None,
    );
    let mut g = Grouper::new(&steady());
    let first = g.classify(&e[0]);
    assert_eq!(placeholders(&g.template(first.group)), 2);
    let second = g.classify(&e[1]);
    assert_eq!(second.group, first.group);
    assert_eq!(g.template(first.group), "Object <*> not found");
    assert_eq!(
        second.widened,
        [Widened {
            ordinal: 0,
            old: "<*>.<*>".to_owned(),
            merged: 2
        }]
    );
    assert_eq!(second.values, ["abc"]);
}

#[test]
fn widening_several_positions_applies_in_order() {
    let e = entries(
        &lines(&["k 1.2.3 Type_1 7.8.9 p x", "k 1.2.3 q r s x"]),
        None,
    );
    let mut g = Grouper::new(&steady());
    let first = g.classify(&e[0]);
    let mut model = vec![0; placeholders(&g.template(first.group))];
    assert_eq!(model.len(), 5);
    let second = g.classify(&e[1]);
    assert_eq!(second.group, first.group);
    assert_eq!(g.template(first.group), "k <*>.<*> <*> <*> <*> x");
    let got: Vec<(usize, &str, usize)> = second
        .widened
        .iter()
        .map(|w| (w.ordinal, w.old.as_str(), w.merged))
        .collect();
    assert_eq!(got, [(2, "Type_<*>", 1), (3, "<*>.<*>", 2), (4, "p", 0)]);
    apply(&mut model, &second.widened);
    assert_eq!(model.len(), 5);
    assert_eq!(second.values.len(), 5);
}

fn token() -> impl Strategy<Value = &'static str> {
    prop_oneof![
        Just("a"),
        Just("b"),
        Just("1"),
        Just("1.2.3"),
        Just("Type_3"),
        Just("x=<1,2>"),
        Just("'q'"),
        Just("<*>"),
    ]
}

proptest! {
    #[test]
    fn widened_keeps_counters_aligned(
        rows in proptest::collection::vec(proptest::collection::vec(token(), 4), 1..30)
    ) {
        let config = steady().with_drain(DrainParams::new(0.01, 3, 100).unwrap());
        let records: Vec<String> = rows.iter().map(|r| format!("k {}", r.join(" "))).collect();
        let e = entries(&lines(&records.iter().map(String::as_str).collect::<Vec<_>>()), None);
        let mut g = Grouper::new(&config);
        let mut models: HashMap<GroupId, Vec<u64>> = HashMap::new();
        for entry in &e {
            let c = g.classify(entry);
            let template = g.template(c.group);
            let model = models
                .entry(c.group)
                .or_insert_with(|| vec![0; placeholders(&template)]);
            apply(model, &c.widened);
            prop_assert_eq!(model.len(), placeholders(&template));
            prop_assert_eq!(c.values.len(), placeholders(&template));
        }
    }

    #[test]
    fn every_entry_one_group(bytes in strategies::log_bytes()) {
        let e = entries(&bytes, None);
        let mut g = Grouper::new(&PatternsConfig::default());
        for entry in &e {
            let c = g.classify(entry);
            prop_assert!((c.group.get() as usize) < g.len());
            if looks_like_error(&entry.text) || is_script_error(entry) {
                prop_assert_eq!(g.severity(c.group), Severity::Error);
            }
        }
    }
}

/// An index of `bytes` built in one feed.
fn index(config: &PatternsConfig, bytes: &[u8], anchor: Option<LocalSecs>) -> FileIndex {
    let mut p = EntryParser::new(anchor);
    let mut index = FileIndex::new(config);
    let fed = p.feed(bytes);
    index.push(&fed, &p);
    let last = p.clone();
    index.push(&p.finish(), &last);
    index
}

/// CRLF lines with their own `H:MM:SS` stamps.
fn stamped(lines: &[(&str, &str)]) -> Vec<u8> {
    lines
        .iter()
        .flat_map(|(stamp, text)| format!("{stamp} {text}\r\n").into_bytes())
        .collect()
}

#[test]
fn counts_sum_to_entries() {
    for name in [
        "server.rpt.excerpt",
        "server-running.rpt.tail",
        "script-errors.rpt.excerpt",
        "console-errors.rpt.excerpt",
        "hc.rpt.excerpt",
        "console-log.sample",
    ] {
        let bytes = fixture(name);
        let parsed = entries(&bytes, None).len() as u64;
        let index = index(&PatternsConfig::default(), &bytes, None);
        let sum: u64 = index.groups().iter().map(|g| g.count).sum();
        assert!(parsed > 0, "{name}");
        assert_eq!(index.len(), parsed, "{name}");
        assert_eq!(sum, parsed, "{name}");
        assert!(!index.is_sparse());
        assert!(index.approx_bytes() > 0);
    }
}

#[test]
fn buckets_and_times() {
    let anchor = LocalSecs::from_civil(2026, 12, 5, 0, 0, 0);
    let bytes = stamped(&[
        (" 0:00:10", "tick"),
        (" 0:04:59", "tick"),
        (" 0:05:00", "tick"),
    ]);
    let e = entries(&bytes, anchor);
    let index = index(&steady(), &bytes, anchor);
    let groups = index.groups();
    assert_eq!(groups.len(), 1);
    let g = &groups[0];
    assert_eq!(g.count, 3);
    assert_eq!(g.first, e[0].at);
    assert_eq!(g.last, e[2].at);
    let base = e[0].at.unwrap().0.div_euclid(BUCKET_SECS);
    assert_eq!(g.buckets, BTreeMap::from([(base, 2), (base + 1, 1)]));
}

#[test]
fn samples_are_distinct_and_cut() {
    let long = format!("x{}", "é".repeat(1536));
    let texts = [
        "Load item 1".to_owned(),
        "Load item 1".to_owned(),
        "Load item 2".to_owned(),
        format!("Load item {long}"),
        "Load item 3".to_owned(),
        "Load item 4".to_owned(),
        "Load item 5".to_owned(),
    ];
    let index = index(
        &steady(),
        &lines(&texts.iter().map(String::as_str).collect::<Vec<_>>()),
        None,
    );
    let groups = index.groups();
    assert_eq!(groups.len(), 1);
    let samples = &groups[0].samples;
    assert_eq!(samples.len(), SAMPLES);
    let indexes: Vec<u64> = samples.iter().map(|s| s.index).collect();
    assert_eq!(indexes, [0, 2, 3, 4, 5]);
    let distinct: HashSet<&str> = samples.iter().map(|s| s.text.as_str()).collect();
    assert_eq!(distinct.len(), SAMPLES);
    assert!(samples.iter().all(|s| s.text.len() <= SAMPLE_BYTES));
    assert_eq!(samples[2].text.len(), 1023);
    assert!(texts[3].starts_with(&samples[2].text));
    assert_eq!(samples[0].text, "Load item 1");
}

#[test]
fn placeholder_values() {
    let index = index(
        &steady(),
        &lines(&[
            "Player Player1 connected",
            "Player Player1 connected",
            "Player Player1 connected",
            "Player Player2 connected",
        ]),
        None,
    );
    let groups = index.groups();
    assert_eq!(groups.len(), 1);
    assert_eq!(groups[0].template, "Player <*> connected");
    let vc = |value: &str, count| ValueCount {
        value: value.to_owned(),
        count,
        exact: true,
    };
    assert_eq!(
        groups[0].values,
        [PlaceholderValues {
            position: 0,
            top: vec![vc("Player1", 3), vc("Player2", 1)],
        }]
    );
}

#[test]
fn groups_without_placeholders_have_no_values() {
    let index = index(&steady(), &lines(&["plain line", "plain line"]), None);
    let groups = index.groups();
    assert_eq!(groups.len(), 1);
    assert_eq!(groups[0].values, []);
    assert_eq!(index.groups_in(0..10), [groups[0].id, groups[0].id]);
    assert_eq!(index.group_of(2), None);
}

#[test]
fn checkpoints_every_1024() {
    let records: Vec<String> = (0..3000).map(|i| format!("line {i}")).collect();
    let bytes = lines(&records.iter().map(String::as_str).collect::<Vec<_>>());
    let e = entries(&bytes, None);
    let index = index(&steady(), &bytes, None);
    assert_eq!(index.len(), 3000);
    for i in [0, 1024, 2048] {
        assert_eq!(
            index.locate(i),
            Some(Located::Dense {
                offset: e[usize::try_from(i).unwrap()].range.start,
                at: e[usize::try_from(i).unwrap()].at,
                masker: LineMasker::default(),
            })
        );
    }
    assert_eq!(index.locate(3000), None);
}

/// Sorted split points inside `len` bytes.
fn splits(len: usize, cuts: &[prop::sample::Index]) -> Vec<usize> {
    let mut at: Vec<usize> = cuts.iter().map(|c| c.index(len + 1)).collect();
    at.sort_unstable();
    at
}

proptest! {
    #[test]
    fn incremental_equals_rescan(
        bytes in strategies::log_bytes(),
        cuts in proptest::collection::vec(any::<prop::sample::Index>(), 0..8),
    ) {
        let config = PatternsConfig::default();
        let whole = index(&config, &bytes, None);
        let mut p = EntryParser::new(None);
        let mut chunked = FileIndex::new(&config);
        let mut start = 0;
        for end in splits(bytes.len(), &cuts).into_iter().chain([bytes.len()]) {
            let fed = p.feed(&bytes[start..end]);
            chunked.push(&fed, &p);
            start = end;
        }
        let last = p.clone();
        chunked.push(&p.finish(), &last);
        prop_assert_eq!(chunked.len(), whole.len());
        prop_assert_eq!(chunked.groups(), whole.groups());
        for i in 0..=whole.len() {
            prop_assert_eq!(chunked.group_of(i), whole.group_of(i));
            prop_assert_eq!(chunked.locate(i), whole.locate(i));
        }
    }
}

/// A config whose memory budget is `bytes`.
fn budget(bytes: usize) -> PatternsConfig {
    steady().with_memory_bytes(bytes).unwrap()
}

/// 5000 lines in a few shapes, so there are several groups.
fn many_lines(n: usize) -> Vec<u8> {
    let records: Vec<String> = (0..n)
        .map(|i| match i % 3 {
            0 => format!("player {i} connected"),
            1 => format!("mission loaded in {} ms", i * 7),
            _ => format!("heartbeat {i}"),
        })
        .collect();
    lines(&records.iter().map(String::as_str).collect::<Vec<_>>())
}

#[test]
fn sparse_keeps_stats() {
    let bytes = many_lines(5000);
    let dense = index(&budget(usize::MAX), &bytes, None);
    let sparse = index(&budget(4096), &bytes, None);
    assert!(!dense.is_sparse());
    assert!(sparse.is_sparse());
    assert_eq!(sparse.len(), dense.len());
    assert_eq!(sparse.groups(), dense.groups());
    for i in 0..=dense.len() {
        assert_eq!(sparse.group_of(i), dense.group_of(i));
    }
    assert_eq!(sparse.groups_in(100..200), dense.groups_in(100..200));
}

#[test]
fn sparse_locate_resumes() {
    let bytes = many_lines(5000);
    let all = entries(&bytes, None);
    let sparse = index(&budget(4096), &bytes, None);
    assert!(sparse.is_sparse());
    for i in [0u64, 1023, 1024, 1500, 2048, 4999] {
        let Some(Located::Sparse { from, from_index }) = sparse.locate(i) else {
            panic!("entry {i} is not sparse");
        };
        assert_eq!(from_index, i / 1024 * 1024);
        let start = usize::try_from(from_index).unwrap();
        assert_eq!(from.offset, all[start].range.start);
        let mut p = EntryParser::resume(from);
        let mut got = p.feed(&bytes[usize::try_from(from.offset).unwrap()..]);
        got.extend(p.finish());
        let skip = usize::try_from(i - from_index).unwrap();
        assert_eq!(got[skip].text, all[usize::try_from(i).unwrap()].text);
        assert_eq!(got[skip].range, all[usize::try_from(i).unwrap()].range);
    }
    assert_eq!(
        sparse.locate(1500).map(|l| match l {
            Located::Sparse { from_index, .. } => from_index,
            Located::Dense { .. } => u64::MAX,
        }),
        Some(1024)
    );
    assert_eq!(sparse.locate(5000), None);
}

#[test]
fn switch_mid_push() {
    let bytes = many_lines(3000);
    let all = entries(&bytes, None);
    let dense = index(&budget(usize::MAX), &bytes, None);
    // One push of every entry, with a budget crossed part way through.
    let mut p = EntryParser::new(None);
    let mut fed = p.feed(&bytes);
    let last = p.clone();
    fed.extend(p.finish());
    let mut mid = FileIndex::new(&budget(60_000));
    assert!(!mid.is_sparse());
    mid.push(&fed, &last);
    assert_eq!(mid.len(), 3000);
    assert!(mid.is_sparse());
    assert_eq!(mid.groups(), dense.groups());
    for i in 0..3000 {
        assert_eq!(mid.group_of(i), dense.group_of(i));
    }
    assert!(matches!(
        mid.locate(0),
        Some(Located::Sparse { from_index: 0, .. })
    ));
    let Some(Located::Sparse {
        from,
        from_index: 2048,
    }) = mid.locate(2048)
    else {
        panic!("entry 2048 is not sparse");
    };
    assert_eq!(from.offset, all[2048].range.start);
}

#[test]
fn sparse_shrinks() {
    let bytes = many_lines(5000);
    let dense = index(&budget(usize::MAX), &bytes, None);
    let sparse = index(&budget(4096), &bytes, None);
    assert!(sparse.approx_bytes() < dense.approx_bytes());
}

proptest! {
    #[test]
    fn sparse_incremental_equals_rescan(
        bytes in strategies::log_bytes(),
        cuts in proptest::collection::vec(any::<prop::sample::Index>(), 0..8),
    ) {
        let config = budget(1);
        let whole = index(&config, &bytes, None);
        let mut p = EntryParser::new(None);
        let mut chunked = FileIndex::new(&config);
        let mut start = 0;
        for end in splits(bytes.len(), &cuts).into_iter().chain([bytes.len()]) {
            let fed = p.feed(&bytes[start..end]);
            chunked.push(&fed, &p);
            start = end;
        }
        let last = p.clone();
        chunked.push(&p.finish(), &last);
        prop_assert_eq!(chunked.is_sparse(), whole.is_sparse());
        prop_assert_eq!(chunked.groups(), whole.groups());
        for i in 0..=whole.len() {
            prop_assert_eq!(chunked.group_of(i), whole.group_of(i));
            prop_assert_eq!(chunked.locate(i), whole.locate(i));
        }
    }
}

proptest! {
    /// The switch point is a function of the entries, never of how they were fed.
    #[test]
    fn sparse_switch_ignores_chunking(
        n in 100usize..1500,
        memory in 8_000usize..70_000,
        cuts in proptest::collection::vec(any::<prop::sample::Index>(), 0..8),
    ) {
        let bytes = many_lines(n);
        let config = budget(memory);
        let whole = index(&config, &bytes, None);
        let mut p = EntryParser::new(None);
        let mut chunked = FileIndex::new(&config);
        let mut start = 0;
        for end in splits(bytes.len(), &cuts).into_iter().chain([bytes.len()]) {
            let fed = p.feed(&bytes[start..end]);
            chunked.push(&fed, &p);
            start = end;
        }
        let last = p.clone();
        chunked.push(&p.finish(), &last);
        prop_assert_eq!(chunked.is_sparse(), whole.is_sparse());
        for i in 0..=whole.len() {
            prop_assert_eq!(chunked.locate(i), whole.locate(i));
        }
    }
}

/// An index of `bytes` fed in chunks of `chunk` bytes, pushing after every feed.
fn chunked_index(config: &PatternsConfig, bytes: &[u8], chunk: usize) -> FileIndex {
    let mut p = EntryParser::new(None);
    let mut index = FileIndex::new(config);
    for piece in bytes.chunks(chunk) {
        let fed = p.feed(piece);
        index.push(&fed, &p);
    }
    let last = p.clone();
    index.push(&p.finish(), &last);
    index
}

#[test]
fn acceptance_storms_are_exact() {
    let generated = generate::generate(7, 20_000_000);
    let index = index(&PatternsConfig::default(), &generated.bytes, None);
    let groups = index.groups();
    let errors: Vec<&GroupStats> = groups
        .iter()
        .filter(|g| g.severity == Severity::Error)
        .collect();
    assert_eq!(errors.len(), 3, "{errors:#?}");
    for storm in &generated.storms {
        // The template spells `file:line` as `file, line n)`.
        let (file, line) = storm.key.split_once(':').unwrap();
        let needle = format!("\\{file}, line {line})");
        let matching: Vec<&&GroupStats> = errors
            .iter()
            .filter(|g| g.template.contains(&needle))
            .collect();
        assert_eq!(matching.len(), 1, "{}: {errors:#?}", storm.key);
        assert_eq!(matching[0].count, storm.count, "{}", storm.key);
    }
    let startup = groups
        .iter()
        .filter(|g| g.template == "Startup (mod loading)")
        .count();
    assert_eq!(startup, 1);
    let sum: u64 = groups.iter().map(|g| g.count).sum();
    assert_eq!(sum, generated.entries);
    assert_eq!(index.len(), generated.entries);
}

#[test]
fn acceptance_append_equals_rescan() {
    let generated = generate::generate(7, 20_000_000);
    let config = PatternsConfig::default();
    let whole = index(&config, &generated.bytes, None);
    let chunked = chunked_index(&config, &generated.bytes, 64 * 1024);
    assert_eq!(chunked.len(), whole.len());
    assert_eq!(chunked.groups(), whole.groups());
    for i in 0..=whole.len() {
        assert_eq!(chunked.group_of(i), whole.group_of(i), "entry {i}");
    }
}

#[test]
fn golden_groups() {
    for name in [
        "server.rpt.excerpt",
        "server-running.rpt.tail",
        "hc.rpt.excerpt",
        "script-errors.rpt.excerpt",
    ] {
        let index = index(&PatternsConfig::default(), &fixture(name), None);
        let summary: Vec<(String, Severity, u64, usize)> = index
            .groups()
            .into_iter()
            .map(|g| (g.template, g.severity, g.count, g.samples.len()))
            .collect();
        insta::assert_debug_snapshot!(name, summary);
    }
}

/// The owner's real server RPT, from `TSS_LARGE_RPT`; it never enters the repository.
#[test]
#[ignore = "needs a large real RPT in TSS_LARGE_RPT"]
fn owner_large_rpt() {
    let Some(path) = std::env::var_os("TSS_LARGE_RPT") else {
        return;
    };
    let bytes = std::fs::read(path).unwrap();
    let started = std::time::Instant::now();
    let index = chunked_index(&PatternsConfig::default(), &bytes, 1024 * 1024);
    let elapsed = started.elapsed();
    let mut groups = index.groups();
    groups.sort_by(|a, b| b.count.cmp(&a.count).then(a.id.get().cmp(&b.id.get())));
    println!(
        "{} bytes, {} entries, {} groups, indexed in {elapsed:?}",
        bytes.len(),
        index.len(),
        groups.len()
    );
    for g in groups.iter().take(20) {
        println!("{:>9} {:?} {}", g.count, g.severity, g.template);
    }
    assert!(
        groups[0]
            .template
            .starts_with("Server: Object <*> not found"),
        "{}",
        groups[0].template
    );
    let objects: Vec<(&str, u64)> = groups
        .iter()
        .filter(|g| g.template.starts_with("Server: Object <*> not found"))
        .map(|g| (g.template.as_str(), g.count))
        .collect();
    assert_eq!(objects.len(), 1, "the Object lines split: {objects:?}");
}

proptest! {
    /// The settings' constructors check what `agent.toml` checks; `max_groups` is at least 3
    /// (the overflow groups), so the group count never passes it.
    #[test]
    fn max_groups_is_a_hard_cap(max_groups in 0u32..12, bytes in strategies::log_bytes()) {
        let config = PatternsConfig::default().with_max_groups(max_groups);
        prop_assert_eq!(config.is_ok(), max_groups >= 3);
        let Ok(config) = config else { return Ok(()) };
        prop_assert_eq!(config.max_groups(), max_groups);
        let (g, _) = classify(&config, &entries(&bytes, None));
        prop_assert!(g.len() <= max_groups as usize, "{} groups", g.len());
    }
}

#[test]
fn checked_settings() {
    assert!(DrainParams::new(0.0, 4, 100).is_err());
    assert!(DrainParams::new(1.5, 4, 100).is_err());
    assert!(DrainParams::new(0.4, 2, 100).is_err());
    assert!(DrainParams::new(0.4, 17, 100).is_err());
    assert!(DrainParams::new(0.4, 4, 0).is_err());
    let d = DrainParams::new(1.0, 16, 1).unwrap();
    assert_eq!((d.similarity(), d.depth(), d.max_children()), (1.0, 16, 1));
    assert!(PatternsConfig::default().with_memory_bytes(0).is_err());
    assert_eq!(
        PatternsConfig::default()
            .with_memory_bytes(1)
            .unwrap()
            .memory_bytes(),
        1
    );
}

/// More than the longest template the caps allow: a Drain template is 1 KiB of line with
/// each byte masked to at most `<*>`; a script-error template two such parts and a 1 KiB
/// file.
const MAX_TEMPLATE: usize = 8 * 1024;

#[test]
fn templates_are_capped() {
    let many_words = format!("start {}", "word ".repeat(13_000));
    let one_token = format!("start {}", "x".repeat(60_000));
    let digits = format!("start {}", "1 ".repeat(30_000));
    let long_message = format!("Undefined variable {}", "v".repeat(60_000));
    let long_expression = format!("call {}", "y ".repeat(30_000));
    let mut records = vec!["start".to_owned(), many_words, one_token, digits];
    records.extend(block(&long_expression, &long_message, None));
    records.extend(block("x", &long_message, Some(("C:\\m\\a.sqf", 3))));
    let e = entries(
        &lines(&records.iter().map(String::as_str).collect::<Vec<_>>()),
        None,
    );
    assert_eq!(e.iter().filter(|e| is_script_error(e)).count(), 2);
    let (g, ids) = classify(&steady(), &e);
    for &id in &ids {
        let t = g.template(id);
        assert!(t.len() <= MAX_TEMPLATE, "a template of {} bytes", t.len());
    }
}

#[test]
fn capped_lines_keep_severity_and_determinism() {
    let prefix = "word ".repeat(400);
    let records = [
        "start".to_owned(),
        format!("{prefix}tail one"),
        format!("{prefix}tail two error: x"),
        format!("{prefix}tail three"),
    ];
    let e = entries(
        &lines(&records.iter().map(String::as_str).collect::<Vec<_>>()),
        None,
    );
    let (g, ids) = classify(&steady(), &e);
    // The same first 1 KiB: the two non-errors share a group; the error never joins it.
    assert_eq!(ids[1], ids[3]);
    assert_ne!(ids[1], ids[2]);
    assert_eq!(g.severity(ids[2]), Severity::Error);
    assert_eq!(g.severity(ids[1]), Severity::Info);
    let (again, ids_again) = classify(&steady(), &e);
    assert_eq!(ids, ids_again);
    for &id in &ids {
        assert_eq!(g.template(id), again.template(id));
    }
}

/// (value, count, exact) of each placeholder's top values.
fn tops(g: &GroupStats) -> Vec<Vec<(String, u64, bool)>> {
    g.values
        .iter()
        .map(|p| {
            p.top
                .iter()
                .map(|v| (v.value.clone(), v.count, v.exact))
                .collect()
        })
        .collect()
}

#[test]
fn collapsed_placeholders_backfill_inexact() {
    let records = [
        "start",
        "k Type_1 y",
        "k Type_2 y",
        "k Foo y",
        "m z a q",
        "m z b q",
    ];
    let index = index(&steady(), &lines(&records), None);
    let groups = index.groups();
    let k = groups.iter().find(|g| g.template == "k <*> y").unwrap();
    // `Type_<*>` is a template fragment, not a value seen: its count is not exact.
    assert_eq!(
        tops(k),
        [vec![
            ("Type_<*>".to_owned(), 2, false),
            ("Foo".to_owned(), 1, true)
        ]]
    );
    // A constant that widened is a real value: exact.
    let m = groups.iter().find(|g| g.template == "m z <*> q").unwrap();
    assert_eq!(
        tops(m),
        [vec![("a".to_owned(), 1, true), ("b".to_owned(), 1, true)]]
    );
}

#[test]
fn group_positions_are_exact() {
    let generated = generate::generate(7, 20_000_000);
    let mut dense = index(&PatternsConfig::default(), &generated.bytes, None);
    let check = |index: &FileIndex| {
        let groups = index.groups();
        let storms = groups
            .iter()
            .filter(|g| g.severity == Severity::Error)
            .count();
        assert_eq!(storms, 3);
        for g in &groups {
            let at: Vec<u64> = (0..index.len())
                .filter(|&i| index.group_of(i) == Some(g.id))
                .collect();
            assert_eq!(g.first_index, at[0], "{}", g.template);
            assert_eq!(g.last_index, *at.last().unwrap(), "{}", g.template);
        }
    };
    check(&dense);
    // Sparse mode keeps them.
    dense.make_sparse();
    check(&dense);
}
