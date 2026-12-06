//! Search: matching on redacted entry text, the raw-bytes prefilter, filters and paging.
#![expect(clippy::unwrap_used, reason = "test inputs are valid literals")]

use std::time::{Duration, Instant};

use agent_core::logs::{
    Entry, EntryParser, FRAME_BUDGET, Matcher, MemSource, Zone, plan_blocks, redact, search_blocks,
};
use agent_core::patterns::{CHECKPOINT_EVERY, FileIndex, PatternsConfig};
use agent_core::time::LocalSecs;
use agent_protocol::{self as wire, Filter, LogError, SearchQuery, Severity, UnixMillis};
use proptest::prelude::*;
use regex::Regex;

/// Local midnight: the stamps count from it.
const ANCHOR: i64 = 1_799_971_200;

/// Central European winter time.
fn cet(_: LocalSecs) -> i32 {
    3600
}

fn zone() -> Zone<'static> {
    Zone(&cet)
}

fn regex(pattern: &str) -> SearchQuery {
    SearchQuery {
        pattern: pattern.to_owned(),
        regex: true,
    }
}

fn literal(pattern: &str) -> SearchQuery {
    SearchQuery {
        pattern: pattern.to_owned(),
        regex: false,
    }
}

fn far() -> Instant {
    Instant::now() + Duration::from_secs(3600)
}

/// An index of `bytes`, finished; sparse when asked.
fn index(bytes: &[u8], sparse: bool) -> FileIndex {
    let mut p = EntryParser::new(Some(LocalSecs(ANCHOR)));
    let mut index = FileIndex::new(&PatternsConfig::default());
    if sparse {
        index.make_sparse();
    }
    let fed = p.feed(bytes);
    index.push(&fed, &p);
    let last = p.clone();
    index.push(&p.finish(), &last);
    index
}

fn entries(bytes: &[u8]) -> Vec<Entry> {
    let mut p = EntryParser::new(Some(LocalSecs(ANCHOR)));
    let mut out = p.feed(bytes);
    out.extend(p.finish());
    out
}

/// The regex a query means, built on its own.
fn reference(query: &SearchQuery) -> Regex {
    if query.regex {
        Regex::new(&query.pattern).unwrap()
    } else {
        Regex::new(&regex::escape(&query.pattern)).unwrap()
    }
}

/// Every hit, by a plain scan of the redacted entries.
fn brute(bytes: &[u8], index: &FileIndex, query: &SearchQuery, filter: &Filter) -> Vec<u64> {
    let re = reference(query);
    let ranged = filter.from.is_some() || filter.to.is_some();
    entries(bytes)
        .iter()
        .zip(0u64..)
        .take(usize::try_from(index.len()).unwrap())
        .filter(|(e, i)| {
            let g = index.group_of(*i).unwrap();
            let sev = index.severity(g).unwrap();
            let at = e.at.map(|t| zone().utc(t));
            (filter.groups.is_empty() || filter.groups.contains(&g))
                && (filter.severities.is_empty() || filter.severities.contains(&sev))
                && (!ranged
                    || at.is_some_and(|at| {
                        filter.from.is_none_or(|f| at >= f) && filter.to.is_none_or(|t| at <= t)
                    }))
                && re.is_match(&redact(&e.text))
        })
        .map(|(_, i)| i)
        .collect()
}

/// A search as the agent runs it: plans of `max_blocks` blocks searched in turns until the
/// hits, the budget or the plans run out.
fn search(
    bytes: &[u8],
    index: &FileIndex,
    m: &Matcher,
    filter: &Filter,
    cursor: u64,
    hits_left: usize,
) -> (Vec<wire::Entry>, Option<u64>, bool) {
    let mut src = MemSource::new(bytes);
    let mut hits = Vec::new();
    let mut cursor = cursor;
    let mut used = 0;
    loop {
        let plan = plan_blocks(index, filter, cursor, zone(), 2);
        if plan.blocks.is_empty() {
            return (hits, None, false);
        }
        let turn = search_blocks(
            &mut src,
            &plan,
            m,
            filter,
            cursor,
            zone(),
            far(),
            hits_left - hits.len(),
            used,
            FRAME_BUDGET,
        )
        .unwrap();
        let (found, next, truncated) = (turn.hits, turn.next, turn.truncated);
        used = turn.used;
        hits.extend(found);
        if truncated {
            return (hits, next, true);
        }
        match next {
            Some(next) => cursor = next,
            None => return (hits, None, false),
        }
    }
}

fn indices(hits: &[wire::Entry]) -> Vec<u64> {
    hits.iter().map(|h| h.index).collect()
}

/// `n` CRLF lines stamped a second apart from midnight; line `i` is `make(i)`.
fn numbered(n: usize, make: impl Fn(usize) -> String) -> Vec<u8> {
    let mut out = Vec::new();
    for i in 0..n {
        let s = i % 86_400;
        out.extend_from_slice(
            format!(
                "{:2}:{:02}:{:02} {}\r\n",
                s / 3600,
                s / 60 % 60,
                s % 60,
                make(i)
            )
            .as_bytes(),
        );
    }
    out
}

// ---- The prefilter ------------------------------------------------------------------------

/// RPT-like pieces, with passwords, case variants, stars and bytes that aren't UTF-8.
fn search_bytes() -> impl Strategy<Value = Vec<u8>> {
    let piece = prop_oneof![
        Just(b" 0:00:01 ".to_vec()),
        Just(b"23:59:58 ".to_vec()),
        Just(b"\r\n".to_vec()),
        Just(b"\n".to_vec()),
        Just(b"\r".to_vec()),
        Just("\u{feff}".as_bytes().to_vec()),
        Just("\u{212a}".as_bytes().to_vec()),
        Just(b"\xff".to_vec()),
        Just(b"Error in expression <".to_vec()),
        Just(b"  Error ".to_vec()),
        Just(b">".to_vec()),
        Just(b"-password=ab".to_vec()),
        Just(b"password = \"ab\";".to_vec()),
        Just(b"PassWord=s3".to_vec()),
        Just(b"***".to_vec()),
        Just(b"*".to_vec()),
        Just(b"AB".to_vec()),
        Just(b"Ab k".to_vec()),
        // A continuation record: the text joins it with `\n` where the file has `\r\n`.
        Just(b"a\r\nb".to_vec()),
        "[abAB]{1,4}".prop_map(String::into_bytes),
        "[abks =]{0,6}".prop_map(String::into_bytes),
    ];
    proptest::collection::vec(piece, 0..60).prop_map(|p| p.concat())
}

/// Like [`search_bytes`] without a password or a non-ASCII byte: blocks rule 2 lets the
/// prefilter skip.
fn plain_bytes() -> impl Strategy<Value = Vec<u8>> {
    let piece = prop_oneof![
        Just(b" 0:00:01 ".to_vec()),
        Just(b"23:59:58 ".to_vec()),
        Just(b"\r\n".to_vec()),
        Just(b"\n".to_vec()),
        Just(b"\r".to_vec()),
        Just(b"Error in expression <".to_vec()),
        Just(b">".to_vec()),
        Just(b"***".to_vec()),
        Just(b"*".to_vec()),
        Just(b"= ".to_vec()),
        Just(b"AB".to_vec()),
        Just(b"Ab k".to_vec()),
        Just(b"a\r\nb".to_vec()),
        "[abAB]{1,4}".prop_map(String::into_bytes),
        "[abks =]{0,6}".prop_map(String::into_bytes),
    ];
    proptest::collection::vec(piece, 0..40).prop_map(|p| p.concat())
}

/// Plain pieces and non-ASCII bytes (invalid UTF-8, a BOM, the Kelvin sign), without a
/// password: what lossy decoding and Unicode case folding change.
fn odd_bytes() -> impl Strategy<Value = Vec<u8>> {
    let piece = prop_oneof![
        3 => Just(b" 0:00:01 ".to_vec()),
        3 => Just(b"\r\n".to_vec()),
        1 => Just(b"\xff".to_vec()),
        1 => Just(b"\xef\xbf".to_vec()),
        1 => Just("\u{feff}".as_bytes().to_vec()),
        1 => Just("\u{212a}".as_bytes().to_vec()),
        3 => "[abkAB ]{1,4}".prop_map(String::into_bytes),
    ];
    proptest::collection::vec(piece, 0..30).prop_map(|p| p.concat())
}

/// Patterns from a small alphabet: literals, case-insensitivity, anchors, dots, classes,
/// line ends and the redaction mask.
fn pattern() -> impl Strategy<Value = SearchQuery> {
    let atom = prop_oneof![
        Just("a"),
        Just("b"),
        Just("ab"),
        Just("AB"),
        Just("k"),
        Just("s3"),
        Just("word"),
        Just("password"),
        Just("Error"),
        Just(r"\*\*\*"),
        Just(r"\*"),
        Just("="),
        Just(" "),
        Just("."),
        Just("^"),
        Just("$"),
        Just("[ab]"),
        Just("[a-z]+"),
        Just(r"\s"),
        Just(r"\n"),
        Just("\u{fffd}"),
        Just("(?i)"),
    ];
    let regexes = (any::<bool>(), proptest::collection::vec(atom, 1..4)).prop_map(|(ci, atoms)| {
        regex(&format!(
            "{}{}",
            if ci { "(?i)" } else { "" },
            atoms.concat()
        ))
    });
    let literals = prop_oneof![
        Just("***"),
        Just("ab"),
        Just("AB"),
        Just("password = "),
        Just("="),
        Just("*"),
    ]
    .prop_map(literal);
    // Patterns where a careless prefilter goes wrong: case variants, line ends, the mask,
    // text that lossy decoding or Unicode case folding makes.
    let risky = prop_oneof![
        Just("(?i)ab"),
        Just("(?i)AB"),
        Just("(?i)b"),
        Just("(?i)ab|k"),
        Just("(?i)k"),
        Just("(?i)password"),
        Just(r"a\nb"),
        Just(r"a\n"),
        Just(r"\nb"),
        Just(r"a\r"),
        Just("\u{fffd}"),
        Just("a\u{fffd}"),
        Just("(?i)\u{fffd}k"),
        Just(r"\*\*\*"),
        Just(r"= \*"),
        Just(r"=\*"),
        Just("ab|AB"),
        // Several literals that differ by more than case.
        Just("b|a"),
        Just("k|AB"),
        Just("[ab]k"),
    ]
    .prop_map(regex);
    prop_oneof![3 => regexes, 1 => literals, 2 => risky]
}

/// Lines of a few shapes, enough of them for several blocks.
fn many_lines() -> impl Strategy<Value = Vec<u8>> {
    let line = prop_oneof![
        Just("Ab one"),
        Just("ab two"),
        Just("AB upper"),
        Just("x a\r\nb continued"),
        Just("x a\r\nb continued"),
        Just("AB upper"),
        Just("password = \"ab\";"),
        Just("-password=s3 k"),
        Just("\u{212a}elvin"),
        Just("plain words"),
        Just("***"),
    ];
    // Runs of one shape, so some blocks hold no literal at all.
    proptest::collection::vec((line, 1usize..600), 2..8).prop_map(|runs| {
        let all: Vec<&str> = runs
            .into_iter()
            .flat_map(|(l, n)| std::iter::repeat_n(l, n))
            .collect();
        numbered(all.len(), |i| all[i].to_owned())
    })
}

/// The hits with the prefilter, without it, and by brute force are the same.
fn same_three_ways(bytes: &[u8], sparse: bool, query: &SearchQuery) -> Result<(), TestCaseError> {
    let index = index(bytes, sparse);
    let filter = Filter::default();
    let m = Matcher::new(query).unwrap();
    let with = search(bytes, &index, &m, &filter, 0, usize::MAX);
    let without = search(
        bytes,
        &index,
        &m.clone().without_prefilter(),
        &filter,
        0,
        usize::MAX,
    );
    let expected = brute(bytes, &index, query, &filter);
    prop_assert_eq!(&with.0, &without.0, "{:?}", query);
    prop_assert_eq!(indices(&with.0), expected, "{:?}", query);
    for hit in &with.0 {
        prop_assert_eq!(hit.text.as_str(), redact(&hit.text));
    }
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn prefilter_never_changes_results(
        bytes in prop_oneof![
            2 => plain_bytes(),
            1 => odd_bytes(),
            1 => search_bytes(),
            1 => strategies::log_bytes(),
        ],
        query in pattern(),
        sparse in any::<bool>(),
    ) {
        same_three_ways(&bytes, sparse, &query)?;
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(24))]

    #[test]
    fn prefilter_never_changes_results_across_blocks(
        bytes in many_lines(),
        query in pattern(),
        sparse in any::<bool>(),
    ) {
        same_three_ways(&bytes, sparse, &query)?;
    }
}

#[path = "support/strategies.rs"]
mod strategies;

#[test]
fn prefilter_rules() {
    let m = Matcher::new(&literal("needle")).unwrap();
    assert!(m.has_prefilter());
    assert!(m.prefilter_skips(b" 0:00:01 hay\r\n"));
    assert!(!m.prefilter_skips(b" 0:00:01 a needle\r\n"));
    // Rule 2: a password or a non-ASCII byte is never skipped.
    assert!(!m.prefilter_skips(b" 0:00:01 PassWord = x\r\n"));
    assert!(!m.prefilter_skips(" 0:00:01 h\u{e4}y\r\n".as_bytes()));
    assert!(!m.prefilter_skips(b" 0:00:01 \xff\r\n"));
    // Case-insensitive sets are checked folded.
    let ci = Matcher::new(&regex("(?i)needle")).unwrap();
    assert!(ci.has_prefilter());
    assert!(!ci.prefilter_skips(b" 0:00:01 a NeEdLe\r\n"));
    assert!(ci.prefilter_skips(b" 0:00:01 a needl\r\n"));
    // Rule 1: no prefilter where the literals can't promise a miss.
    for p in [
        r"\*\*\*",
        r"=\*",
        r"a\nb",
        r"a\r",
        ".*x",
        "[a-z]x",
        "a*",
        "[^\\s\\S]",
    ] {
        let m = Matcher::new(&regex(p)).unwrap();
        assert!(!m.has_prefilter(), "{p}");
        assert!(!m.prefilter_skips(b"zzz"), "{p}");
    }
    assert!(!Matcher::new(&literal("***")).unwrap().has_prefilter());
    // The test switch.
    let off = m.clone().without_prefilter();
    assert!(!off.has_prefilter());
}

// ---- Passwords ----------------------------------------------------------------------------

#[test]
fn password_probe_learns_nothing() {
    let bytes = numbered(3000, |i| match i % 500 {
        7 => r#"serverCommandPassword = "s3cret";"#.to_owned(),
        8 => "x.exe -client -password=s3cret -name=hc".to_owned(),
        9 => r#"password = "s3cret" more"#.to_owned(),
        _ => format!("line {i}"),
    });
    for sparse in [false, true] {
        let index = index(&bytes, sparse);
        let filter = Filter::default();
        for q in [
            literal("s3cret"),
            literal("s3c"),
            literal(r#"password = "s"#),
            regex("(?i)PASSWORD.*s3"),
            regex("password=s"),
            regex(r"=\s*s"),
            regex("cret"),
        ] {
            let m = Matcher::new(&q).unwrap();
            let (hits, _, _) = search(&bytes, &index, &m, &filter, 0, usize::MAX);
            assert!(hits.is_empty(), "{q:?} hit {hits:?}");
        }
        for q in [literal("***"), regex(r"\*+"), regex("(?i)password")] {
            let m = Matcher::new(&q).unwrap();
            let (hits, _, _) = search(&bytes, &index, &m, &filter, 0, usize::MAX);
            assert_eq!(indices(&hits), brute(&bytes, &index, &q, &filter), "{q:?}");
            assert!(!hits.is_empty(), "{q:?}");
            assert!(hits.iter().all(|h| !h.text.contains("s3cret")));
        }
    }
}

/// Every guess at a password's first letter answers the same.
#[test]
fn redaction_probe_is_flat() {
    let bytes = numbered(50, |i| {
        if i == 3 {
            "password=hunter2".to_owned()
        } else {
            format!("x{i}")
        }
    });
    let index = index(&bytes, false);
    let answers: Vec<Vec<u64>> = ('a'..='z')
        .map(|c| {
            let m = Matcher::new(&regex(&format!("password={c}"))).unwrap();
            indices(&search(&bytes, &index, &m, &Filter::default(), 0, usize::MAX).0)
        })
        .collect();
    assert!(answers.iter().all(Vec::is_empty), "{answers:?}");
}

// ---- Paging -------------------------------------------------------------------------------

#[test]
fn search_pages_stable_while_growing() {
    let make = |i: usize| {
        if i.is_multiple_of(700) {
            format!("needle {i}")
        } else {
            format!("hay {i}")
        }
    };
    let all = numbered(5000, make);
    let first_part = numbered(2600, make);
    let q = literal("needle");
    let m = Matcher::new(&q).unwrap();
    for sparse in [false, true] {
        let before = index(&first_part, sparse);
        let (page1, next, truncated) = search(&first_part, &before, &m, &Filter::default(), 0, 2);
        assert_eq!(indices(&page1), [0, 700]);
        assert!(truncated);
        let next = next.unwrap();
        let after = index(&all, sparse);
        let (page2, _, _) = search(&all, &after, &m, &Filter::default(), next, usize::MAX);
        let mut joined = indices(&page1);
        joined.extend(indices(&page2));
        assert_eq!(joined, brute(&all, &after, &q, &Filter::default()));
        assert_eq!(joined, [0, 700, 1400, 2100, 2800, 3500, 4200, 4900]);
    }
}

#[test]
fn search_stops_at_deadline_with_cursor() {
    let bytes = numbered(5000, |i| format!("line {i}"));
    let q = literal("line");
    let m = Matcher::new(&q).unwrap();
    for sparse in [false, true] {
        let index = index(&bytes, sparse);
        let filter = Filter::default();
        let plan = plan_blocks(&index, &filter, 0, zone(), 8);
        let passed = Instant::now().checked_sub(Duration::from_secs(1)).unwrap();
        let mut src = MemSource::new(&bytes);
        let turn = search_blocks(
            &mut src,
            &plan,
            &m,
            &filter,
            0,
            zone(),
            passed,
            usize::MAX,
            0,
            FRAME_BUDGET,
        )
        .unwrap();
        let (hits, next, truncated) = (turn.hits, turn.next, turn.truncated);
        assert!(truncated);
        let next = next.unwrap();
        assert_eq!(next % CHECKPOINT_EVERY, 0, "next {next}");
        // Nothing before `next` was skipped, nothing after it returned.
        assert_eq!(indices(&hits), (0..next).collect::<Vec<_>>());
        let (rest, _, _) = search(&bytes, &index, &m, &filter, next, usize::MAX);
        let mut joined = indices(&hits);
        joined.extend(indices(&rest));
        assert_eq!(joined, brute(&bytes, &index, &q, &filter));
    }
}

#[test]
fn budget_cuts_hits() {
    let bytes = numbered(3000, |i| format!("line {i} {}", "x".repeat(100)));
    let q = literal("line");
    let m = Matcher::new(&q).unwrap();
    let index = index(&bytes, false);
    let filter = Filter::default();
    let plan = plan_blocks(&index, &filter, 0, zone(), 8);
    let mut src = MemSource::new(&bytes);
    let turn = search_blocks(
        &mut src,
        &plan,
        &m,
        &filter,
        0,
        zone(),
        far(),
        usize::MAX,
        0,
        4096,
    )
    .unwrap();
    let (hits, next, truncated) = (turn.hits, turn.next, turn.truncated);
    assert_eq!(turn.used, serde_json::to_vec(&hits).unwrap().len());
    assert!(truncated);
    assert_ne!(hits.len(), 0);
    assert!(serde_json::to_vec(&hits).unwrap().len() <= 4096);
    assert_eq!(next, Some(hits.len() as u64));
}

#[test]
fn hits_left_cuts_mid_block() {
    let bytes = numbered(3000, |i| format!("line {i}"));
    let m = Matcher::new(&literal("line")).unwrap();
    let index = index(&bytes, true);
    let (hits, next, truncated) = search(&bytes, &index, &m, &Filter::default(), 5, 3);
    assert_eq!(indices(&hits), [5, 6, 7]);
    assert_eq!(next, Some(8));
    assert!(truncated);
}

// ---- Errors -------------------------------------------------------------------------------

#[test]
fn invalid_regex_is_bad_pattern() {
    for p in ["(", "[a-", "a{99999999}", "(?z)"] {
        match Matcher::new(&regex(p)) {
            Err(LogError::BadPattern { message }) => assert_ne!(message, ""),
            other => panic!("{p}: {other:?}"),
        }
    }
    // Over the size limit.
    assert!(matches!(
        Matcher::new(&regex(r"\w{1000}\w{1000}")),
        Err(LogError::BadPattern { .. })
    ));
    // Too deep.
    let deep = format!("{}a{}", "(".repeat(100), ")".repeat(100));
    assert!(matches!(
        Matcher::new(&regex(&deep)),
        Err(LogError::BadPattern { .. })
    ));
    // A literal is never a bad pattern.
    assert!(Matcher::new(&literal("(")).is_ok());
}

// ---- Filters ------------------------------------------------------------------------------

#[test]
fn filters_apply() {
    let bytes = numbered(4000, |i| match i % 7 {
        0 => format!("Warning Message: thing {i} broke"),
        1 => "Error: the server crashed".to_owned(),
        2 => format!("Player {i} connected"),
        _ => format!("Object {i}:{} not found", i * 3),
    });
    // An undated header in front: excluded by a time range.
    let mut with_header = b"== header ==\r\n".to_vec();
    with_header.extend_from_slice(&bytes);
    for sparse in [false, true] {
        let index = index(&with_header, sparse);
        let groups = index.groups();
        let error = groups
            .iter()
            .find(|g| g.severity == Severity::Error)
            .unwrap();
        let some = groups[1].id;
        let start = zone().utc(LocalSecs(ANCHOR)).get();
        let filters = [
            Filter::default(),
            Filter {
                severities: vec![error.severity],
                ..Filter::default()
            },
            Filter {
                groups: vec![some],
                ..Filter::default()
            },
            Filter {
                from: Some(UnixMillis::new(start + 1_000_500)),
                to: Some(UnixMillis::new(start + 2_500_000)),
                ..Filter::default()
            },
            Filter {
                from: Some(UnixMillis::new(start + 3_000_000)),
                ..Filter::default()
            },
            Filter {
                to: Some(UnixMillis::new(start + 10_000)),
                ..Filter::default()
            },
            Filter {
                from: Some(UnixMillis::new(start + 10_000_000_000)),
                ..Filter::default()
            },
        ];
        for filter in &filters {
            for q in [literal("e"), regex("[0-9]+"), regex("(?i)error")] {
                let m = Matcher::new(&q).unwrap();
                let (hits, _, _) = search(&with_header, &index, &m, filter, 0, usize::MAX);
                assert_eq!(
                    indices(&hits),
                    brute(&with_header, &index, &q, filter),
                    "{filter:?} {q:?} sparse {sparse}"
                );
                for h in &hits {
                    let g = groups.iter().find(|g| g.id == h.group).unwrap();
                    assert_eq!(h.severity, g.severity);
                }
            }
        }
        // The time range gave some, not all.
        let m = Matcher::new(&literal("e")).unwrap();
        let (ranged, _, _) = search(&with_header, &index, &m, &filters[3], 0, usize::MAX);
        assert!(!ranged.is_empty() && ranged.len() < 3000);
        assert!(ranged.iter().all(|h| h.at.is_some()));
    }
}

#[test]
fn hits_carry_wire_fields() {
    let bytes = numbered(10, |i| format!("thing {i}"));
    let index = index(&bytes, false);
    let m = Matcher::new(&literal("thing 3")).unwrap();
    let (hits, next, truncated) = search(&bytes, &index, &m, &Filter::default(), 0, usize::MAX);
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].index, 3);
    assert_eq!(hits[0].text, "thing 3");
    assert_eq!(hits[0].group, index.group_of(3).unwrap());
    assert!(hits[0].at.is_some());
    assert_eq!(next, None);
    assert!(!truncated);
}

/// The handler's loop: one block per turn, the page's budget shared by every turn, each
/// turn told what the page already holds.
fn page_by_turns(
    bytes: &[u8],
    index: &FileIndex,
    m: &Matcher,
    cursor: u64,
    budget: usize,
) -> (Vec<wire::Entry>, Option<u64>, bool) {
    let mut src = MemSource::new(bytes);
    let filter = Filter::default();
    let mut hits: Vec<wire::Entry> = Vec::new();
    let mut cursor = cursor;
    let mut used = 0;
    loop {
        let plan = plan_blocks(index, &filter, cursor, zone(), 1);
        if plan.blocks.is_empty() {
            return (hits, None, false);
        }
        let turn = search_blocks(
            &mut src,
            &plan,
            m,
            &filter,
            cursor,
            zone(),
            far(),
            usize::MAX,
            used,
            budget,
        )
        .unwrap();
        let (found, next, truncated) = (turn.hits, turn.next, turn.truncated);
        used = turn.used;
        hits.extend(found);
        assert_eq!(used, serde_json::to_vec(&hits).unwrap().len());
        if truncated {
            return (hits, next, true);
        }
        match next {
            Some(next) => cursor = next,
            None => return (hits, None, false),
        }
    }
}

#[test]
fn pages_stay_in_budget_across_turns() {
    let big = "y".repeat(60_000);
    let bytes = numbered(5000, |i| {
        if [10, 1500, 1600, 2500, 4000].contains(&i) {
            format!("needle {i} {big}")
        } else {
            format!("hay {i}")
        }
    });
    let m = Matcher::new(&literal("needle")).unwrap();
    for sparse in [false, true] {
        let index = index(&bytes, sparse);
        for budget in [1_000, 130_000] {
            let mut cursor = 0;
            let mut all = Vec::new();
            loop {
                let (page, next, truncated) = page_by_turns(&bytes, &index, &m, cursor, budget);
                let size = serde_json::to_vec(&page).unwrap().len();
                assert!(
                    page.len() <= 1 || size <= budget,
                    "{} hits, {size} bytes over {budget}",
                    page.len()
                );
                assert_ne!(page.len(), 0, "a page always progresses");
                all.extend(indices(&page));
                match next {
                    Some(next) if truncated => cursor = next,
                    _ => break,
                }
            }
            assert_eq!(all, [10, 1500, 1600, 2500, 4000], "budget {budget}");
        }
    }
}

/// A file cut after it was indexed is an error, not entries passed over.
#[test]
fn a_cut_file_is_an_error() {
    let bytes = numbered(3000, |i| format!("line {i}"));
    let m = Matcher::new(&literal("line")).unwrap();
    for sparse in [false, true] {
        let index = index(&bytes, sparse);
        let filter = Filter::default();
        let plan = plan_blocks(&index, &filter, 0, zone(), 8);
        let mut src = MemSource::new(&bytes[..bytes.len() / 2]);
        let err = search_blocks(
            &mut src,
            &plan,
            &m,
            &filter,
            0,
            zone(),
            far(),
            usize::MAX,
            0,
            FRAME_BUDGET,
        )
        .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);
    }
}
