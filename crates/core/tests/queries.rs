//! Answering from the index: milestones, problems, the timeline and expand.
#![expect(clippy::unwrap_used, reason = "test inputs are valid literals")]

use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;

use agent_core::logs::{
    Entry, EntryParser, MemSource, NeedsScan, PlannedRow, RangeScan, TimeHit, TimelinePlan, Zone,
    fill_timeline, plan_expand, plan_timeline, plan_timeline_around, plan_timeline_back, problems,
    problems_from_entries, read_entries, resolve_time,
};
use agent_core::patterns::{CHECKPOINT_EVERY, FileIndex, GroupStats, Located, PatternsConfig};
use agent_core::time::LocalSecs;
use agent_protocol::{
    Filter, GroupId, Milestone, Page, PageLimit, PatternGroup, Severity, TimelinePage, TimelineRow,
    UnixMillis,
};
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

/// An index of `bytes`, finished.
fn index(config: &PatternsConfig, bytes: &[u8], anchor: Option<LocalSecs>) -> FileIndex {
    let mut p = EntryParser::new(anchor);
    let mut index = FileIndex::new(config);
    let fed = p.feed(bytes);
    index.push(&fed, &p);
    let last = p.clone();
    index.push(&p.finish(), &last);
    index
}

/// A config whose startup window ends at the first entry.
fn steady() -> PatternsConfig {
    PatternsConfig::default().with_startup_end(vec![Regex::new("").unwrap()])
}

/// CRLF lines stamped ` 0:00:01`.
fn lines(lines: &[&str]) -> Vec<u8> {
    let mut out = Vec::new();
    for l in lines {
        out.extend_from_slice(b" 0:00:01 ");
        out.extend_from_slice(l.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out
}

/// Central European winter time.
fn cet(_: LocalSecs) -> i32 {
    3600
}

fn zone() -> Zone<'static> {
    Zone(&cet)
}

fn page(cursor: Option<u64>, limit: u32) -> Page {
    Page {
        cursor,
        limit: PageLimit::try_from(limit).unwrap(),
    }
}

/// The entries a plan needs, read from `bytes` as the agent would: one parse per place.
fn read_plan(index: &FileIndex, bytes: &[u8], reads: &[(u64, Located)]) -> BTreeMap<u64, Entry> {
    let mut by_place: Vec<(Located, Vec<u64>)> = Vec::new();
    for &(i, at) in reads {
        match by_place.last_mut() {
            Some((place, wanted)) if *place == at => wanted.push(i),
            _ => by_place.push((at, vec![i])),
        }
    }
    let mut out = BTreeMap::new();
    for (at, wanted) in by_place {
        let got = read_entries(
            &mut MemSource::new(bytes),
            at,
            wanted[0],
            &wanted,
            index.crlf(),
        )
        .unwrap();
        out.extend(got);
    }
    out
}

/// One timeline page, planned, read and filled.
fn timeline(
    index: &FileIndex,
    bytes: &[u8],
    filter: &Filter,
    server: bool,
    p: Page,
) -> TimelinePage {
    let plan = plan_timeline(index, filter, server, p, zone());
    let read = read_plan(index, bytes, &plan.reads);
    fill_timeline(plan, &read, &index.groups(), zone(), usize::MAX)
}

fn plan_rows(plan: &TimelinePlan) -> Vec<PlannedRow> {
    plan.rows.clone()
}

/// Only the group `id`.
fn group_filter(id: GroupId) -> Filter {
    Filter {
        groups: vec![id],
        ..Filter::default()
    }
}

// ---- Milestones -------------------------------------------------------------------------

#[test]
fn milestones_on_fixtures() {
    let marks = [
        (
            "Initializing Steam server - Game Port:",
            Milestone::Listening,
        ),
        ("Connected to Steam servers", Milestone::InBrowser),
        ("Memory should be free now.", Milestone::CleanShutdown),
        ("Starting mission:", Milestone::MissionLoaded),
    ];
    for name in [
        "server.rpt.excerpt",
        "hc.rpt.excerpt",
        "script-errors.rpt.excerpt",
        "server-running.rpt.tail",
    ] {
        let bytes = fixture(name);
        let all = entries(&bytes, None);
        let want: Vec<(u64, Milestone)> = all
            .iter()
            .zip(0u64..)
            .filter_map(|(e, i)| {
                let first = e.text.split('\n').next().unwrap();
                marks
                    .iter()
                    .find(|(p, _)| first.starts_with(p))
                    .map(|&(_, m)| (i, m))
            })
            .collect();
        let index = index(&PatternsConfig::default(), &bytes, None);
        assert_eq!(index.milestones(), want.as_slice(), "{name}");
    }
    let index = index(
        &PatternsConfig::default(),
        &fixture("server.rpt.excerpt"),
        None,
    );
    let kinds: Vec<Milestone> = index.milestones().iter().map(|&(_, m)| m).collect();
    assert_eq!(
        kinds,
        [
            Milestone::Listening,
            Milestone::InBrowser,
            Milestone::CleanShutdown
        ]
    );
    let script = index_of(&fixture("script-errors.rpt.excerpt"));
    assert_eq!(
        script
            .milestones()
            .iter()
            .map(|&(_, m)| m)
            .collect::<Vec<_>>(),
        [Milestone::MissionLoaded]
    );
}

fn index_of(bytes: &[u8]) -> FileIndex {
    index(&PatternsConfig::default(), bytes, None)
}

#[test]
fn milestones_only_on_the_first_line() {
    let bytes = lines(&["header line", "  Connected to Steam servers", "tick 1"]);
    let index = index(&steady(), &bytes, None);
    assert!(index.milestones().is_empty(), "{:?}", index.milestones());
}

#[test]
fn server_start_only_for_servers() {
    let bytes = fixture("server.rpt.excerpt");
    let index = index_of(&bytes);
    let server = plan_timeline(&index, &Filter::default(), true, page(None, 50), zone());
    assert_eq!(
        server.rows[0],
        PlannedRow::Milestone(Milestone::ServerStart, 0)
    );
    let hc = plan_timeline(&index, &Filter::default(), false, page(None, 50), zone());
    assert!(
        !hc.rows
            .iter()
            .any(|r| matches!(r, PlannedRow::Milestone(Milestone::ServerStart, _)))
    );
    // A later page doesn't repeat it.
    let later = plan_timeline(&index, &Filter::default(), true, page(Some(1), 50), zone());
    assert!(
        !later
            .rows
            .iter()
            .any(|r| matches!(r, PlannedRow::Milestone(Milestone::ServerStart, _)))
    );
}

// ---- Folding ----------------------------------------------------------------------------

#[test]
fn fold_needs_two() {
    let bytes = lines(&[
        "player 1 connected",
        "mission loaded in 10 ms",
        "mission loaded in 20 ms",
        "mission loaded in 30 ms",
        "player 2 connected",
    ]);
    let index = index(&steady(), &bytes, None);
    let (a, b) = (index.group_of(0).unwrap(), index.group_of(1).unwrap());
    assert_ne!(a, b);
    assert_eq!(index.group_of(3), Some(b));
    assert_eq!(index.group_of(4), Some(a));
    let plan = plan_timeline(&index, &Filter::default(), false, page(None, 50), zone());
    assert_eq!(
        plan_rows(&plan),
        [
            PlannedRow::Entry(0, a),
            PlannedRow::Folded {
                group: b,
                count: 3,
                first_index: 1,
                last_index: 3
            },
            PlannedRow::Entry(4, a),
        ]
    );
    assert_eq!(plan.next, None);
}

#[test]
fn fold_breaks_at_milestone() {
    let bytes = lines(&[
        "heartbeat 1",
        "heartbeat 2",
        "Connected to Steam servers",
        "heartbeat 3",
        "heartbeat 4",
    ]);
    let index = index(&steady(), &bytes, None);
    let hb = index.group_of(0).unwrap();
    assert_eq!(index.group_of(4), Some(hb));
    assert_eq!(index.milestones(), [(2, Milestone::InBrowser)]);
    // Unfiltered, the milestone's own entry stands between the runs.
    let plan = plan_timeline(&index, &Filter::default(), false, page(None, 50), zone());
    let steam = index.group_of(2).unwrap();
    let fold = |first_index, last_index| PlannedRow::Folded {
        group: hb,
        count: 2,
        first_index,
        last_index,
    };
    assert_eq!(
        plan_rows(&plan),
        [
            fold(0, 1),
            PlannedRow::Milestone(Milestone::InBrowser, 2),
            PlannedRow::Entry(2, steam),
            fold(3, 4),
        ]
    );
    // Filtered to the heartbeats, the hidden milestone still splits the run.
    let plan = plan_timeline(&index, &group_filter(hb), false, page(None, 50), zone());
    assert_eq!(
        plan_rows(&plan),
        [
            fold(0, 1),
            PlannedRow::Milestone(Milestone::InBrowser, 2),
            fold(3, 4),
        ]
    );
}

#[test]
fn filtered_fold_spans_hidden_entries() {
    let bytes = lines(&[
        "heartbeat 1",
        "player 1 connected",
        "heartbeat 2",
        "player 2 connected",
        "heartbeat 3",
        "player 3 connected",
    ]);
    let index = index(&steady(), &bytes, None);
    let hb = index.group_of(0).unwrap();
    assert_ne!(index.group_of(1), Some(hb));
    let plan = plan_timeline(&index, &group_filter(hb), false, page(None, 50), zone());
    assert_eq!(
        plan_rows(&plan),
        [PlannedRow::Folded {
            group: hb,
            count: 3,
            first_index: 0,
            last_index: 4
        }]
    );
    let (got, next) = plan_expand(&index, 0, Some(4), page(None, 500));
    assert_eq!(got.iter().map(|&(i, _)| i).collect::<Vec<_>>(), [0, 2, 4]);
    assert_eq!(next, None);
    assert_eq!(got[1].1, index.locate(2).unwrap());
    // Paged.
    let (got, next) = plan_expand(&index, 0, Some(4), page(None, 2));
    assert_eq!(got.iter().map(|&(i, _)| i).collect::<Vec<_>>(), [0, 2]);
    assert_eq!(next, Some(4));
    let (got, next) = plan_expand(&index, 0, Some(4), page(next, 2));
    assert_eq!(got.iter().map(|&(i, _)| i).collect::<Vec<_>>(), [4]);
    assert_eq!(next, None);
    // A 1.2 page without `last_index`: the raw-consecutive run only.
    let (got, next) = plan_expand(&index, 0, None, page(None, 500));
    assert_eq!(got.iter().map(|&(i, _)| i).collect::<Vec<_>>(), [0]);
    assert_eq!(next, None);
    // The filled fold carries the times of its ends.
    let filled = timeline(&index, &bytes, &group_filter(hb), false, page(None, 50));
    let TimelineRow::Folded { count, .. } = &filled.rows[0] else {
        panic!("{:?}", filled.rows);
    };
    assert_eq!(*count, 3);
}

#[test]
fn expand_raw_run() {
    let bytes = lines(&[
        "heartbeat 1",
        "heartbeat 2",
        "heartbeat 3",
        "player 1 connected",
        "heartbeat 4",
    ]);
    let index = index(&steady(), &bytes, None);
    let (got, next) = plan_expand(&index, 0, None, page(None, 2));
    assert_eq!(got.iter().map(|&(i, _)| i).collect::<Vec<_>>(), [0, 1]);
    assert_eq!(next, Some(2));
    let (got, next) = plan_expand(&index, 0, None, page(next, 2));
    assert_eq!(got.iter().map(|&(i, _)| i).collect::<Vec<_>>(), [2]);
    assert_eq!(next, None);
    let (got, next) = plan_expand(&index, 99, None, page(None, 2));
    assert_eq!(got, []);
    assert_eq!(next, None);
}

// ---- Paging -----------------------------------------------------------------------------

/// Runs of three shapes, the run lengths varying.
fn runs(n: usize) -> Vec<u8> {
    let mut records = Vec::new();
    let mut i = 0;
    for k in 0..n {
        for _ in 0..=(k % 4) {
            i += 1;
            records.push(match k % 3 {
                0 => format!("player {i} connected"),
                1 => format!("mission loaded in {i} ms"),
                _ => format!("heartbeat {i}"),
            });
        }
    }
    lines(&records.iter().map(String::as_str).collect::<Vec<_>>())
}

/// The first `cut` bytes of `bytes` fed (the last entry stays open), then the rest fed and
/// finished. Calls `between` on the index in between.
fn grow(
    config: &PatternsConfig,
    bytes: &[u8],
    cut: usize,
    sparse: bool,
    mut between: impl FnMut(&FileIndex),
) -> FileIndex {
    let mut p = EntryParser::new(None);
    let mut index = FileIndex::new(config);
    let fed = p.feed(&bytes[..cut]);
    index.push(&fed, &p);
    if sparse {
        index.make_sparse();
    }
    between(&index);
    let fed = p.feed(&bytes[cut..]);
    index.push(&fed, &p);
    let last = p.clone();
    index.push(&p.finish(), &last);
    index
}

#[test]
fn timeline_pages_stable_while_growing() {
    let bytes = runs(300);
    let cut = bytes.len() / 4;
    for sparse in [false, true] {
        let mut first = None;
        let mut whole_prefix = None;
        let index = grow(&steady(), &bytes, cut, sparse, |index| {
            let p1 = timeline(index, &bytes, &Filter::default(), false, page(None, 3));
            assert_eq!(p1.rows.len(), 3);
            assert!(p1.next.is_some());
            first = Some(p1);
            let all = timeline(index, &bytes, &Filter::default(), false, page(None, 500));
            assert_eq!(all.next, None);
            whole_prefix = Some(all);
        });
        assert_eq!(index.is_sparse(), sparse);
        let first = first.unwrap();
        let p2 = timeline(
            &index,
            &bytes,
            &Filter::default(),
            false,
            page(first.next, 500),
        );
        assert_eq!(p2.next, None);
        let all = timeline(&index, &bytes, &Filter::default(), false, page(None, 500));
        assert_eq!(all.next, None);
        let mut joined = first.rows.clone();
        joined.extend(p2.rows);
        assert_eq!(joined, all.rows, "sparse: {sparse}");
        // A page that reached the end, fetched again: the same rows, but the last one, a
        // run still open then, only grew.
        let before = whole_prefix.unwrap().rows;
        let n = before.len();
        assert_eq!(before[..n - 1], all.rows[..n - 1], "sparse: {sparse}");
        match (&before[n - 1], &all.rows[n - 1]) {
            (
                TimelineRow::Folded {
                    group: g0,
                    count: c0,
                    first_index: f0,
                    ..
                },
                TimelineRow::Folded {
                    group: g1,
                    count: c1,
                    first_index: f1,
                    ..
                },
            ) => {
                assert_eq!((g0, f0), (g1, f1));
                assert!(c1 >= c0);
            }
            (TimelineRow::Entry { entry }, TimelineRow::Folded { first_index, .. }) => {
                assert_eq!(*first_index, entry.index);
            }
            (TimelineRow::Entry { entry }, TimelineRow::Entry { entry: e1 }) => {
                assert_eq!(e1, entry);
            }
            other => panic!("{other:?}"),
        }
    }
}

#[test]
fn limit_counts_rows() {
    let bytes = runs(40);
    let index = index(&steady(), &bytes, None);
    for limit in [1, 2, 5, 17] {
        let plan = plan_timeline(&index, &Filter::default(), false, page(None, limit), zone());
        assert_eq!(plan.rows.len(), limit as usize);
        assert!(plan.next.is_some());
        let filled = timeline(&index, &bytes, &Filter::default(), false, page(None, limit));
        assert_eq!(filled.rows.len(), limit as usize);
    }
    // Walking the pages one row at a time gives the whole timeline.
    let all = timeline(&index, &bytes, &Filter::default(), false, page(None, 500));
    let mut walked = Vec::new();
    let mut cursor = None;
    loop {
        let p = timeline(&index, &bytes, &Filter::default(), false, page(cursor, 1));
        walked.extend(p.rows);
        match p.next {
            Some(n) => cursor = Some(n),
            None => break,
        }
    }
    assert_eq!(walked, all.rows);
}

#[test]
fn milestone_stays_with_its_row_across_pages() {
    let bytes = fixture("server.rpt.excerpt");
    let index = index_of(&bytes);
    let all = timeline(&index, &bytes, &Filter::default(), true, page(None, 500));
    for limit in [1, 2, 3] {
        let mut walked = Vec::new();
        let mut cursor = None;
        loop {
            let p = timeline(
                &index,
                &bytes,
                &Filter::default(),
                true,
                page(cursor, limit),
            );
            walked.extend(p.rows);
            match p.next {
                Some(n) => cursor = Some(n),
                None => break,
            }
        }
        assert_eq!(walked, all.rows, "limit {limit}");
    }
}

#[test]
fn fill_cuts_at_budget() {
    let bytes = runs(40);
    let index = index(&steady(), &bytes, None);
    let plan = plan_timeline(&index, &Filter::default(), false, page(None, 50), zone());
    let read = read_plan(&index, &bytes, &plan.reads);
    let full = fill_timeline(plan.clone(), &read, &index.groups(), zone(), usize::MAX);
    let budget = serde_json::to_vec(&full).unwrap().len() / 2;
    let cut = fill_timeline(plan, &read, &index.groups(), zone(), budget);
    assert!(serde_json::to_vec(&cut).unwrap().len() <= budget);
    assert!(cut.rows.len() < full.rows.len());
    assert_eq!(cut.rows[..], full.rows[..cut.rows.len()]);
    let rest = timeline(
        &index,
        &bytes,
        &Filter::default(),
        false,
        page(cut.next, 50),
    );
    assert_eq!(rest.rows[0], full.rows[cut.rows.len()]);
}

/// Alternating shapes that never fold, a milestone and its entry every fifth record.
fn marked(n: usize) -> Vec<u8> {
    let records: Vec<String> = (0..n)
        .map(|i| match i % 5 {
            4 => "Connected to Steam servers".to_owned(),
            k if k % 2 == 0 => format!("player {i} connected"),
            _ => format!("mission loaded in {i} ms"),
        })
        .collect();
    lines(&records.iter().map(String::as_str).collect::<Vec<_>>())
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

/// `plan` filled whole and at every budget from tiny to whole: each cut page within its
/// budget, and `check` given the whole page, the cut one and the budget.
fn fill_at_budgets(
    index: &FileIndex,
    bytes: &[u8],
    plan: &TimelinePlan,
    mut check: impl FnMut(&TimelinePage, &TimelinePage),
) {
    let read = read_plan(index, bytes, &plan.reads);
    let groups = index.groups();
    let full = fill_timeline(plan.clone(), &read, &groups, zone(), usize::MAX);
    let whole = serde_json::to_vec(&full).unwrap().len();
    let mut cut_any = false;
    for budget in (400..whole + 300).step_by(97) {
        let cut = fill_timeline(plan.clone(), &read, &groups, zone(), budget);
        assert!(
            serde_json::to_vec(&cut).unwrap().len() <= budget,
            "{budget}"
        );
        cut_any |= cut.rows.len() < full.rows.len();
        check(&full, &cut);
    }
    assert!(cut_any, "no budget cut the page");
}

/// Neither end of `cut` (a part of `full` starting at `at`) splits a milestone from its row.
fn no_split_unit(full: &TimelinePage, cut: &TimelinePage, at: usize) {
    let end = at + cut.rows.len();
    if at > 0 && at < full.rows.len() {
        assert_ne!(row_start(&full.rows[at - 1]), row_start(&full.rows[at]));
    }
    if end > at && end < full.rows.len() {
        assert_ne!(row_start(&full.rows[end - 1]), row_start(&full.rows[end]));
    }
}

#[test]
fn back_page_over_the_budget_keeps_the_rows_nearest_the_cursor() {
    let bytes = marked(200);
    let index = index(&steady(), &bytes, None);
    for cursor in [None, Some(150)] {
        let plan = plan_timeline_back(&index, &Filter::default(), true, page(cursor, 60), zone());
        fill_at_budgets(&index, &bytes, &plan, |full, cut| {
            assert_ne!(cut.rows, []);
            let at = full.rows.len() - cut.rows.len();
            assert_eq!(cut.rows[..], full.rows[at..], "the rows nearest the cursor");
            no_split_unit(full, cut, at);
            assert_eq!(cut.next, full.next);
            assert_eq!(cut.anchor_row, None);
            let first = row_start(&cut.rows[0]);
            if at > 0 {
                assert_eq!(cut.prev, Some(first));
            } else {
                assert_eq!(cut.prev, full.prev);
            }
        });
    }
}

#[test]
fn anchored_page_over_the_budget_keeps_the_anchor_row() {
    let bytes = marked(200);
    let index = index(&steady(), &bytes, None);
    for anchor in [100, 104, 5] {
        let plan = plan_timeline_around(
            &index,
            &Filter::default(),
            true,
            anchor,
            30,
            page(None, 60),
            zone(),
        );
        fill_at_budgets(&index, &bytes, &plan, |full, cut| {
            let full_anchor = full.anchor_row.unwrap() as usize;
            let row = cut.anchor_row.expect("the anchor's row is kept") as usize;
            let at = full_anchor - row;
            assert_eq!(cut.rows[..], full.rows[at..at + cut.rows.len()]);
            assert_eq!(cut.rows[row], full.rows[full_anchor]);
            no_split_unit(full, cut, at);
            // The rows before go first: the rows after the anchor are cut only once none
            // before are left.
            if at + cut.rows.len() < full.rows.len() {
                assert_eq!(row, 0);
                assert_eq!(cut.next, Some(row_start(&full.rows[at + cut.rows.len()])));
            } else {
                assert_eq!(cut.next, full.next);
            }
            if at > 0 {
                assert_eq!(cut.prev, Some(row_start(&cut.rows[0])));
            } else {
                assert_eq!(cut.prev, full.prev);
            }
        });
    }
}

// ---- Problems ---------------------------------------------------------------------------

/// `n` lines of a few shapes, seven seconds apart from 2026-12-05 00:00 local.
fn timed(n: usize) -> Vec<u8> {
    let mut out = Vec::new();
    for i in 0..n {
        let t = i * 7;
        let text = match i % 5 {
            0 | 3 => format!("player {i} connected"),
            1 => format!("mission loaded in {i} ms"),
            2 => format!("Error: object {i} not found"),
            _ => format!("heartbeat {i}"),
        };
        out.extend_from_slice(
            format!(
                "{:2}:{:02}:{:02} {text}\r\n",
                t / 3600 % 24,
                t / 60 % 60,
                t % 60
            )
            .as_bytes(),
        );
    }
    out
}

fn anchor() -> Option<LocalSecs> {
    LocalSecs::from_civil(2026, 12, 5, 0, 0, 0)
}

fn utc_ms(l: LocalSecs) -> i64 {
    (l.0 - 3600) * 1000
}

/// Problems for `filter`, dense or by the sparse scan.
fn problems_of(
    index: &FileIndex,
    bytes: &[u8],
    filter: &Filter,
    budget: usize,
) -> (Vec<PatternGroup>, u64) {
    match problems(index, filter, zone(), budget) {
        Ok(answer) => {
            assert!(!index.is_sparse() || filter.from.is_none() && filter.to.is_none());
            answer
        }
        Err(scan) => {
            assert!(index.is_sparse());
            let NeedsScan {
                from,
                from_index,
                to_index,
                ..
            } = &scan;
            let wanted: Vec<u64> = (*from_index..*to_index).collect();
            let got = read_entries(
                &mut MemSource::new(bytes),
                *from,
                *from_index,
                &wanted,
                index.crlf(),
            )
            .unwrap();
            problems_from_entries(&scan, &got, &index.groups(), filter, zone(), budget)
        }
    }
}

#[test]
fn problems_time_range_exact() {
    let bytes = timed(5000);
    let all = entries(&bytes, anchor());
    let dense = index(&steady(), &bytes, anchor());
    let mut sparse = index(&steady(), &bytes, anchor());
    sparse.make_sparse();
    let from = utc_ms(all[1234].at.unwrap()) + 500;
    let to = utc_ms(all[3456].at.unwrap());
    let filter = Filter {
        from: Some(UnixMillis::new(from)),
        to: Some(UnixMillis::new(to)),
        ..Filter::default()
    };
    // Brute force: per group, (count, first, last) over the entries in range.
    let mut want: HashMap<GroupId, (u64, i64, i64)> = HashMap::new();
    for (i, e) in all.iter().enumerate() {
        let Some(at) = e.at else { continue };
        let ms = utc_ms(at);
        if ms < from || ms > to {
            continue;
        }
        let g = dense.group_of(i as u64).unwrap();
        let w = want.entry(g).or_insert((0, i64::MAX, i64::MIN));
        w.0 += 1;
        w.1 = w.1.min(ms);
        w.2 = w.2.max(ms);
    }
    assert!(want.len() >= 3);
    for index in [&dense, &sparse] {
        let (groups, omitted) = problems_of(index, &bytes, &filter, usize::MAX);
        assert_eq!(omitted, 0);
        let got: HashMap<GroupId, (u64, i64, i64)> = groups
            .iter()
            .map(|g| {
                (
                    g.id,
                    (g.count, g.first.unwrap().get(), g.last.unwrap().get()),
                )
            })
            .collect();
        assert_eq!(got, want, "sparse: {}", index.is_sparse());
        // Samples come from the range.
        for g in &groups {
            assert!(g.samples.len() <= 3);
        }
    }
    // Without a range, whole-file counts.
    let (groups, _) = problems_of(&sparse, &bytes, &Filter::default(), usize::MAX);
    let sum: u64 = groups.iter().map(|g| g.count).sum();
    assert_eq!(sum, all.len() as u64);
}

#[test]
fn sparse_range_scan_is_exact_and_block_by_block() {
    let bytes = timed(5000);
    let all = entries(&bytes, anchor());
    let dense = index(&steady(), &bytes, anchor());
    let mut sparse = index(&steady(), &bytes, anchor());
    sparse.make_sparse();
    let filter = Filter {
        from: Some(UnixMillis::new(utc_ms(all[10].at.unwrap()))),
        to: Some(UnixMillis::new(utc_ms(all[4990].at.unwrap()))),
        ..Filter::default()
    };
    let want = problems(&dense, &filter, zone(), usize::MAX).unwrap();
    let scan = problems(&sparse, &filter, zone(), usize::MAX).unwrap_err();
    // One place per checkpoint block of the range.
    assert_eq!(scan.chunks.len(), 5);
    assert!(
        scan.chunks
            .iter()
            .all(|&(i, at)| i % CHECKPOINT_EVERY == 0 && sparse.locate(i) == Some(at))
    );
    let groups = sparse.groups();
    let mut acc = RangeScan::new(&scan, &groups, &filter, zone());
    let far = std::time::Instant::now() + std::time::Duration::from_secs(3600);
    assert!(
        acc.scan(&mut MemSource::new(&bytes), sparse.crlf(), far)
            .unwrap()
    );
    // At most one block of entries is held at a time.
    assert!(acc.largest_chunk() > 0);
    assert!(acc.largest_chunk() as u64 <= CHECKPOINT_EVERY);
    assert_eq!(acc.finish(zone(), usize::MAX), want);
    // Out of time before the first block: nothing read, no answer.
    let mut late = RangeScan::new(&scan, &groups, &filter, zone());
    let past = std::time::Instant::now();
    assert!(
        !late
            .scan(&mut MemSource::new(&bytes), sparse.crlf(), past)
            .unwrap()
    );
    assert_eq!(late.largest_chunk(), 0);
    // A file holding fewer entries than the index planned is gone.
    let mut cut = RangeScan::new(&scan, &groups, &filter, zone());
    let err = cut
        .scan(
            &mut MemSource::new(&bytes[..bytes.len() / 2]),
            sparse.crlf(),
            far,
        )
        .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);
}

#[test]
fn problems_rank_and_filter() {
    let bytes = timed(500);
    let index = index(&steady(), &bytes, anchor());
    let (groups, omitted) = problems_of(&index, &bytes, &Filter::default(), usize::MAX);
    assert_eq!(omitted, 0);
    assert_eq!(groups[0].severity, Severity::Error);
    for w in groups.windows(2) {
        assert!(
            (w[0].severity, std::cmp::Reverse(w[0].count))
                <= (w[1].severity, std::cmp::Reverse(w[1].count)),
            "{w:?}"
        );
    }
    let only_errors = Filter {
        severities: vec![Severity::Error],
        ..Filter::default()
    };
    let (errors, _) = problems_of(&index, &bytes, &only_errors, usize::MAX);
    assert!(!errors.is_empty(), "no error groups");
    assert!(errors.iter().all(|g| g.severity == Severity::Error));
    let one = Filter {
        groups: vec![groups[1].id],
        ..Filter::default()
    };
    let (picked, _) = problems_of(&index, &bytes, &one, usize::MAX);
    assert_eq!(picked.len(), 1);
    assert_eq!(picked[0].id, groups[1].id);
    for g in &groups {
        assert!(g.samples.len() <= 3);
        assert!(g.samples.iter().all(|s| s.len() <= 512));
    }
}

#[test]
fn problems_buckets_common_span() {
    let bytes = timed(3000);
    let all = entries(&bytes, anchor());
    let index = index(&steady(), &bytes, anchor());
    let groups = index.groups();
    let timed_count = |id: GroupId| -> u32 {
        groups
            .iter()
            .find(|g| g.id == id)
            .map(|g: &GroupStats| g.buckets.values().sum())
            .unwrap()
    };
    let (whole, _) = problems_of(&index, &bytes, &Filter::default(), usize::MAX);
    for g in &whole {
        assert_eq!(g.buckets.len(), 48, "{}", g.template);
        assert_eq!(g.buckets.iter().sum::<u32>(), timed_count(g.id));
    }
    let filter = Filter {
        from: Some(UnixMillis::new(utc_ms(all[100].at.unwrap()))),
        to: Some(UnixMillis::new(utc_ms(all[2000].at.unwrap()))),
        ..Filter::default()
    };
    let (ranged, _) = problems_of(&index, &bytes, &filter, usize::MAX);
    for g in &ranged {
        assert_eq!(g.buckets.len(), 48);
        assert_eq!(u64::from(g.buckets.iter().sum::<u32>()), g.count);
    }
    // One span for all: in range, the error group's entries fill the buckets evenly.
    let errors = ranged
        .iter()
        .find(|g| g.severity == Severity::Error)
        .unwrap();
    assert!(
        errors.buckets.iter().all(|&b| b > 0),
        "{:?}",
        errors.buckets
    );
}

/// `shapes` distinct line shapes, `rounds` entries each, the first `errors` of them errors.
fn many_shapes(shapes: usize, errors: usize, rounds: usize) -> Vec<u8> {
    const LETTERS: &[u8] = b"ghijklmnopqrstuvwxyz";
    let word = |n: usize| {
        let a = char::from(LETTERS[n % LETTERS.len()]);
        let b = char::from(LETTERS[n / LETTERS.len() % LETTERS.len()]);
        format!("{a}{b}")
    };
    let mut out = b" 0:00:00 Initializing Steam server\r\n".to_vec();
    for r in 0..rounds {
        for s in 0..shapes {
            let error = if s < errors { "Error: " } else { "" };
            let pad = "pad ".repeat(s / 8100);
            out.extend_from_slice(
                format!(
                    " 0:00:01 {error}{} {} {pad}value {r} {}\r\n",
                    word(s % 90),
                    word(s / 90 % 90),
                    "x".repeat(200)
                )
                .as_bytes(),
            );
        }
    }
    out
}

#[test]
fn problems_fits_budget_errors_last_to_go() {
    let bytes = many_shapes(2000, 30, 2);
    let index = index(&PatternsConfig::default(), &bytes, None);
    assert!(index.groups().len() >= 2000, "{}", index.groups().len());
    let budget = 200 * 1024;
    let (groups, omitted) = problems_of(&index, &bytes, &Filter::default(), budget);
    let answer = (&groups, omitted);
    let encoded = serde_json::to_vec(&answer).unwrap().len();
    assert!(encoded <= budget, "{encoded} > {budget}");
    assert!(omitted > 0);
    assert_eq!(groups.len() as u64 + omitted, index.groups().len() as u64);
    let all_errors = index
        .groups()
        .iter()
        .filter(|g| g.severity == Severity::Error)
        .count();
    assert!(all_errors > 0);
    let kept_errors = groups
        .iter()
        .filter(|g| g.severity == Severity::Error)
        .count();
    assert_eq!(kept_errors, all_errors);
    // Samples went before any group: the kept groups that still have samples are the top.
    let with = groups.iter().take_while(|g| !g.samples.is_empty()).count();
    assert!(groups[with..].iter().all(|g| g.samples.is_empty()));
    assert_eq!(groups.last().unwrap().samples, Vec::<String>::new());

    // A budget that only costs samples: every group stays, the errors keep theirs.
    let (full, _) = problems_of(&index, &bytes, &Filter::default(), usize::MAX);
    let bare: Vec<PatternGroup> = full
        .iter()
        .cloned()
        .map(|mut g| {
            g.samples.clear();
            g
        })
        .collect();
    let budget = serde_json::to_vec(&(&bare, 0u64)).unwrap().len() + 64 * 1024;
    let (groups, omitted) = problems_of(&index, &bytes, &Filter::default(), budget);
    assert!(serde_json::to_vec(&(&groups, omitted)).unwrap().len() <= budget);
    assert_eq!(omitted, 0);
    assert!(
        groups
            .iter()
            .filter(|g| g.severity == Severity::Error)
            .all(|g| !g.samples.is_empty())
    );
    assert_eq!(groups.last().unwrap().samples, Vec::<String>::new());
}

#[test]
fn timeline_time_range() {
    let bytes = timed(3000);
    let all = entries(&bytes, anchor());
    let filter = Filter {
        from: Some(UnixMillis::new(utc_ms(all[1100].at.unwrap()))),
        to: Some(UnixMillis::new(utc_ms(all[1200].at.unwrap()))),
        ..Filter::default()
    };
    let dense = index(&steady(), &bytes, anchor());
    let p = timeline(&dense, &bytes, &filter, false, page(None, 500));
    let mut shown = Vec::new();
    for row in &p.rows {
        match row {
            TimelineRow::Entry { entry } => shown.push(entry.index),
            TimelineRow::Folded {
                first_index,
                last_index,
                ..
            } => shown.extend([*first_index, *last_index]),
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(shown.first(), Some(&1100));
    assert_eq!(shown.last(), Some(&1200));
    assert_eq!(p.next, None);
    // Sparse: whole checkpoint blocks around the range.
    let mut sparse = index(&steady(), &bytes, anchor());
    sparse.make_sparse();
    let plan = plan_timeline(&sparse, &filter, false, page(None, 500), zone());
    let first = plan.rows.first().map(PlannedRow::start);
    assert_eq!(first, Some(1024));
}

// ---- Golden -----------------------------------------------------------------------------

/// One line per row: what it is, its indices, its time, and the first 100 bytes of text.
fn render(page: &TimelinePage) -> String {
    let short = |t: &str| {
        let line = t.split('\n').next().unwrap_or_default();
        let mut end = line.len().min(100);
        while !line.is_char_boundary(end) {
            end -= 1;
        }
        line[..end].to_owned()
    };
    let time = |t: Option<UnixMillis>| t.map_or("-".to_owned(), |t| t.get().to_string());
    let mut out = String::new();
    for row in &page.rows {
        let _ = match row {
            TimelineRow::Entry { entry } => writeln!(
                out,
                "entry  {:>3}       g{:<3} {:?} @{} {}",
                entry.index,
                entry.group.get(),
                entry.severity,
                time(entry.at),
                short(&entry.text)
            ),
            TimelineRow::Folded {
                group,
                count,
                first_index,
                last_index,
                first,
                last,
                ..
            } => writeln!(
                out,
                "folded {first_index:>3}..={last_index:<3} g{:<3} x{count} @{}..{}",
                group.get(),
                time(*first),
                time(*last)
            ),
            TimelineRow::Milestone {
                milestone,
                index,
                at,
            } => writeln!(out, "-- {milestone:?} at {index} @{}", time(*at)),
            TimelineRow::Unknown => writeln!(out, "unknown"),
        };
    }
    let _ = writeln!(out, "next: {:?}", page.next);
    out
}

#[test]
fn golden_timeline() {
    for (name, server) in [
        ("server.rpt.excerpt", true),
        ("server-running.rpt.tail", true),
        ("hc.rpt.excerpt", false),
        ("script-errors.rpt.excerpt", false),
    ] {
        let bytes = fixture(name);
        let index = index_of(&bytes);
        let p = timeline(&index, &bytes, &Filter::default(), server, page(None, 50));
        insta::assert_snapshot!(name, render(&p));
    }
}

#[test]
fn problems_carry_positions_in_range() {
    let bytes = timed(5000);
    let all = entries(&bytes, anchor());
    let dense = index(&steady(), &bytes, anchor());
    let mut sparse = index(&steady(), &bytes, anchor());
    sparse.make_sparse();
    let from = utc_ms(all[1234].at.unwrap()) + 500;
    let to = utc_ms(all[3456].at.unwrap());
    let ranged = Filter {
        from: Some(UnixMillis::new(from)),
        to: Some(UnixMillis::new(to)),
        ..Filter::default()
    };
    for filter in [&ranged, &Filter::default()] {
        let mut want: HashMap<GroupId, (u64, u64)> = HashMap::new();
        for (i, e) in all.iter().enumerate() {
            let ms = e.at.map(utc_ms);
            let inside = filter.from.is_none() && filter.to.is_none()
                || ms.is_some_and(|ms| ms >= from && ms <= to);
            if inside {
                let g = dense.group_of(i as u64).unwrap();
                want.entry(g).or_insert((i as u64, 0)).1 = i as u64;
            }
        }
        assert!(want.len() >= 3);
        for index in [&dense, &sparse] {
            let (groups, _) = problems_of(index, &bytes, filter, usize::MAX);
            let got: HashMap<GroupId, (u64, u64)> = groups
                .iter()
                .map(|g| (g.id, (g.first_index.unwrap(), g.last_index.unwrap())))
                .collect();
            assert_eq!(got, want, "sparse: {}", index.is_sparse());
        }
    }
}

#[test]
fn folded_rows_carry_template_and_severity() {
    let bytes = lines(&[
        "player 1 connected",
        "mission loaded in 10 ms",
        "mission loaded in 20 ms",
        "mission loaded in 30 ms",
        "Error: object 4 not found",
        "Error: object 5 not found",
    ]);
    let idx = index(&steady(), &bytes, None);
    let groups = idx.groups();
    let page = timeline(&idx, &bytes, &Filter::default(), false, page(None, 200));
    let mut folded = 0;
    for row in &page.rows {
        if let TimelineRow::Folded {
            group,
            template,
            severity,
            ..
        } = row
        {
            let g = &groups[group.get() as usize];
            assert_eq!(template.as_deref(), Some(g.template.as_str()));
            assert_eq!(*severity, Some(g.severity));
            folded += 1;
        }
    }
    assert!(folded > 0, "no folded rows on the page");
}

// ---- Backwards and around an anchor -----------------------------------------------------

/// The first and one past the last entry of [`storm`]'s run of errors.
const STORM: (u64, u64) = (3, 43);

/// A storm of 40 errors of one shape between a few other lines, a milestone before it.
fn storm() -> Vec<u8> {
    let mut records = vec![
        "player 1 connected".to_owned(),
        "mission loaded in 10 ms".to_owned(),
        "Connected to Steam servers".to_owned(),
    ];
    records.extend((0..STORM.1 - STORM.0).map(|i| format!("Error: object {i} not found")));
    records.extend(
        [
            "player 2 connected",
            "heartbeat 1",
            "player 3 connected",
            "heartbeat 2",
            "mission loaded in 20 ms",
        ]
        .map(str::to_owned),
    );
    lines(&records.iter().map(String::as_str).collect::<Vec<_>>())
}

/// Every row `plan_timeline` gives, paged forward from the start at `limit`.
fn forward_all(index: &FileIndex, filter: &Filter, limit: u32) -> Vec<PlannedRow> {
    let mut rows = Vec::new();
    let mut cursor = None;
    loop {
        let p = plan_timeline(index, filter, true, page(cursor, limit), zone());
        rows.extend(p.rows);
        match p.next {
            Some(n) => cursor = Some(n),
            None => return rows,
        }
    }
}

#[test]
fn back_page_from_the_end_shows_the_last_rows() {
    let bytes = storm();
    let index = index(&steady(), &bytes, None);
    let storm_group = index.group_of(STORM.0).unwrap();
    assert_eq!(index.group_of(STORM.1 - 1), Some(storm_group));
    let all = forward_all(&index, &Filter::default(), 3);
    let back = plan_timeline_back(&index, &Filter::default(), true, page(None, 5), zone());
    assert_eq!(back.rows.len(), 5);
    assert_eq!(back.rows.last(), all.last());
    assert_eq!(back.rows[..], all[all.len() - 5..]);
    assert_eq!(back.next, None);
    assert_eq!(back.prev, Some(back.rows[0].start()));
    assert_eq!(back.anchor_row, None);
    // Paged back to the start: the same rows, the storm one row.
    let mut pages = Vec::new();
    let mut cursor = None;
    loop {
        let p = plan_timeline_back(&index, &Filter::default(), true, page(cursor, 2), zone());
        assert!(p.rows.len() <= 2, "{:?}", p.rows);
        assert_eq!(p.next, cursor);
        pages.push(p.rows);
        match p.prev {
            Some(s) => cursor = Some(s),
            None => break,
        }
    }
    let walked: Vec<PlannedRow> = pages.into_iter().rev().flatten().collect();
    assert_eq!(walked, all);
    assert!(walked.contains(&PlannedRow::Folded {
        group: storm_group,
        count: STORM.1 - STORM.0,
        first_index: STORM.0,
        last_index: STORM.1 - 1,
    }));
}

#[test]
fn forward_pages_know_what_lies_before() {
    let bytes = storm();
    let index = index(&steady(), &bytes, None);
    let first = plan_timeline(&index, &Filter::default(), true, page(None, 3), zone());
    assert_eq!(first.prev, None);
    let second = plan_timeline(
        &index,
        &Filter::default(),
        true,
        page(first.next, 3),
        zone(),
    );
    assert_eq!(second.prev, Some(second.rows[0].start()));
    // Filtered to the heartbeats from entry 10: the milestone (its entry hidden) still lies
    // before them; from the start it is the first row.
    let hb = index.group_of(STORM.1 + 1).unwrap();
    let filter = Filter {
        groups: vec![hb],
        ..Filter::default()
    };
    let p = plan_timeline(&index, &filter, false, page(Some(10), 3), zone());
    assert_eq!(p.rows[0].start(), STORM.1 + 1);
    assert_eq!(p.prev, Some(STORM.1 + 1));
    let p = plan_timeline(&index, &filter, false, page(None, 3), zone());
    assert_eq!(p.rows[0], PlannedRow::Milestone(Milestone::InBrowser, 2));
    assert_eq!(p.prev, None);
}

#[test]
fn anchor_inside_a_run_starts_its_row() {
    let bytes = storm();
    let index = index(&steady(), &bytes, None);
    let g = index.group_of(STORM.0).unwrap();
    let anchor = STORM.0 + 20;
    let plan = plan_timeline_around(
        &index,
        &Filter::default(),
        true,
        anchor,
        3,
        page(None, 10),
        zone(),
    );
    assert_eq!(plan.anchor_row, Some(3));
    assert_eq!(
        plan.rows[3],
        PlannedRow::Folded {
            group: g,
            count: STORM.1 - anchor,
            first_index: anchor,
            last_index: STORM.1 - 1,
        }
    );
    // The part of the run before the anchor is a row of its own, right before it.
    assert_eq!(
        plan.rows[2],
        PlannedRow::Folded {
            group: g,
            count: anchor - STORM.0,
            first_index: STORM.0,
            last_index: anchor - 1,
        }
    );
    // Three rows before, the anchor's, then the five rows to the end.
    assert_eq!(plan.rows.len(), 9);
    assert_eq!(plan.prev, Some(plan.rows[0].start()));
    assert_eq!(plan.next, None);
    assert!(plan.reads.iter().any(|&(i, _)| i == anchor));
}

#[test]
fn anchor_on_a_hidden_entry_lands_on_the_next_visible_row() {
    let bytes = storm();
    let index = index(&steady(), &bytes, None);
    let hb = index.group_of(STORM.1 + 1).unwrap();
    // Entry `STORM.1` (player 2) is hidden; the heartbeats fold across player 3.
    let plan = plan_timeline_around(
        &index,
        &group_filter(hb),
        false,
        STORM.1,
        3,
        page(None, 10),
        zone(),
    );
    assert_eq!(
        plan.rows,
        [
            PlannedRow::Milestone(Milestone::InBrowser, 2),
            PlannedRow::Folded {
                group: hb,
                count: 2,
                first_index: STORM.1 + 1,
                last_index: STORM.1 + 3,
            },
        ]
    );
    assert_eq!(plan.anchor_row, Some(1));
    assert_eq!(plan.prev, None);
    assert_eq!(plan.next, None);
}

#[test]
fn anchor_rows_stay_within_the_limit() {
    let bytes = storm();
    let index = index(&steady(), &bytes, None);
    // `before` past the limit: one row is kept for the anchor's.
    let plan = plan_timeline_around(
        &index,
        &Filter::default(),
        true,
        STORM.1,
        9,
        page(None, 4),
        zone(),
    );
    assert_eq!(plan.rows.len(), 4);
    assert_eq!(plan.anchor_row, Some(3));
    assert_eq!(plan.rows[3].start(), STORM.1);
    assert_eq!(plan.next, Some(STORM.1 + 1));
    // No context asked for.
    let plan = plan_timeline_around(
        &index,
        &Filter::default(),
        true,
        STORM.1,
        0,
        page(None, 4),
        zone(),
    );
    assert_eq!(plan.anchor_row, Some(0));
    assert_eq!(plan.rows[0].start(), STORM.1);
    assert_eq!(plan.prev, Some(STORM.1));
    // An anchor on a milestone's entry: the milestone and its row come whole, before the
    // context.
    let plan = plan_timeline_around(
        &index,
        &Filter::default(),
        true,
        2,
        5,
        page(None, 2),
        zone(),
    );
    assert_eq!(plan.anchor_row, Some(0));
    assert_eq!(plan.rows[0], PlannedRow::Milestone(Milestone::InBrowser, 2));
    assert_eq!(plan.rows.len(), 2);
    assert_eq!(plan.prev, Some(2));
}

#[test]
fn anchor_past_the_end_has_no_anchor_row() {
    let bytes = storm();
    let index = index(&steady(), &bytes, None);
    let all = forward_all(&index, &Filter::default(), 500);
    let plan = plan_timeline_around(
        &index,
        &Filter::default(),
        true,
        index.len() + 7,
        3,
        page(None, 10),
        zone(),
    );
    assert_eq!(plan.anchor_row, None);
    assert_eq!(plan.rows[..], all[all.len() - 3..]);
    assert_eq!(plan.next, None);
}

#[test]
fn empty_pages_past_the_end_lead_back() {
    let bytes = storm();
    let index = index(&steady(), &bytes, None);
    let end = index.len();
    // No context asked for: the page is empty, but the file is not.
    let plan = plan_timeline_around(
        &index,
        &Filter::default(),
        true,
        end + 7,
        0,
        page(None, 10),
        zone(),
    );
    assert_eq!(plan.rows, []);
    assert_eq!(
        (plan.prev, plan.next, plan.anchor_row),
        (Some(end), None, None)
    );
    let plan = plan_timeline(
        &index,
        &Filter::default(),
        true,
        page(Some(end + 7), 10),
        zone(),
    );
    assert_eq!(plan.rows, []);
    assert_eq!((plan.prev, plan.next), (Some(end), None));
    // Paging back from there shows the last rows.
    let back = plan_timeline_back(&index, &Filter::default(), true, page(plan.prev, 1), zone());
    assert_eq!(back.rows.last().map(PlannedRow::start), Some(end - 1));
    // An empty file has nothing before.
    let empty = FileIndex::new(&steady());
    let plan = plan_timeline(&empty, &Filter::default(), true, page(Some(3), 10), zone());
    assert_eq!((plan.prev, plan.next), (None, None));
}

#[test]
fn resolve_time_dense_is_exact() {
    let bytes = timed(3000);
    let all = entries(&bytes, anchor());
    let dense = index(&steady(), &bytes, anchor());
    let t = all[1100].at.unwrap();
    assert_eq!(resolve_time(&dense, t), TimeHit::Exact(1100));
    // Between two entries: the later one.
    assert_eq!(
        resolve_time(&dense, LocalSecs(t.0 + 1)),
        TimeHit::Exact(1101)
    );
    // Before every entry: the first.
    assert_eq!(resolve_time(&dense, LocalSecs(0)), TimeHit::Exact(0));
}

#[test]
fn resolve_time_sparse_gives_the_block() {
    let bytes = timed(3000);
    let all = entries(&bytes, anchor());
    let mut sparse = index(&steady(), &bytes, anchor());
    sparse.make_sparse();
    let t = all[1100].at.unwrap();
    let block = CHECKPOINT_EVERY..2 * CHECKPOINT_EVERY;
    assert_eq!(resolve_time(&sparse, t), TimeHit::Block(block.clone()));
    assert_eq!(
        resolve_time(&sparse, LocalSecs(t.0 + 1)),
        TimeHit::Block(block)
    );
    // The last block ends at the last entry.
    let t = all[2500].at.unwrap();
    assert_eq!(
        resolve_time(&sparse, t),
        TimeHit::Block(2 * CHECKPOINT_EVERY..3000)
    );
    assert_eq!(resolve_time(&sparse, LocalSecs(0)), TimeHit::Exact(0));
}

#[test]
fn resolve_time_after_the_end() {
    let bytes = timed(3000);
    let all = entries(&bytes, anchor());
    let last = all.last().unwrap().at.unwrap();
    let mut index = index(&steady(), &bytes, anchor());
    assert_eq!(resolve_time(&index, last), TimeHit::Exact(2999));
    assert_eq!(resolve_time(&index, LocalSecs(last.0 + 1)), TimeHit::After);
    index.make_sparse();
    assert_eq!(resolve_time(&index, LocalSecs(last.0 + 1)), TimeHit::After);
    let empty = FileIndex::new(&steady());
    assert_eq!(resolve_time(&empty, last), TimeHit::After);
}

#[test]
fn a_time_anchor_rounds_up_to_the_local_second() {
    let t = anchor().unwrap();
    let at = |ms: i64| zone().local_ceil(UnixMillis::new(ms));
    assert_eq!(at(utc_ms(t)), t);
    assert_eq!(at(utc_ms(t) - 999), t);
    assert_eq!(at(utc_ms(t) + 1), LocalSecs(t.0 + 1));
}
