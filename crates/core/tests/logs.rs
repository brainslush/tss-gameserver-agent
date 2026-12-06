//! Log entries from bytes: records, timestamps, continuations, limits, redaction.
#![expect(clippy::unwrap_used, reason = "test inputs are valid literals")]

use agent_core::logs::{
    Entry, EntryKind, EntryParser, LineMasker, MAX_RECORD, MAX_TEXT, MemSource, ResumePoint,
    ScriptError, read_entries,
};
use agent_core::patterns::{FileIndex, PatternsConfig};
use std::fmt::Write as _;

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

fn parse(bytes: &[u8], anchor: Option<LocalSecs>) -> Vec<Entry> {
    let mut p = EntryParser::new(anchor);
    let mut out = p.feed(bytes);
    out.extend(p.finish());
    out
}

fn at(d: u32, h: u32, m: u32, s: u32) -> LocalSecs {
    LocalSecs::from_civil(2026, 12, d, h, m, s).unwrap()
}

fn texts(entries: &[Entry]) -> Vec<&str> {
    entries.iter().map(|e| e.text.as_str()).collect()
}

#[test]
fn header_then_lines() {
    let e = parse(
        b"====\r\n== x\r\n\r\n 0:41:10 a\r\n 0:41:11 b\r\n",
        Some(at(4, 0, 41, 0)),
    );
    assert_eq!(texts(&e), ["====\n== x\n", "a", "b"]);
    assert_eq!(e[0].kind, EntryKind::Header);
    assert_eq!(e[0].at, None);
    assert_eq!(e[1].kind, EntryKind::Line);
    assert_eq!(e[1].at, Some(at(4, 0, 41, 10)));
    assert_eq!(e[2].at, Some(at(4, 0, 41, 11)));
    assert_eq!(e[0].range, 0..14);
    assert_eq!(e[1].range, 14..26);
}

#[test]
fn continuation_lines_join() {
    let e = parse(
        "0:41:13 a\r\n   ➥ b\r\nc\r\n 0:41:14 d\r\n".as_bytes(),
        Some(at(4, 0, 0, 0)),
    );
    assert_eq!(texts(&e), ["a\n   ➥ b\nc", "d"]);
}

#[test]
fn soft_break_never_starts_an_entry() {
    let e = parse(
        // The first line end decides the file is CRLF, as Arma's header does.
        b"====\r\n21:31:35 Error in x <a\n12:00:00 not a stamp\n>\r\n21:31:36 next\r\n",
        Some(at(5, 21, 0, 0)),
    );
    assert_eq!(
        texts(&e),
        ["====", "Error in x <a\n12:00:00 not a stamp\n>", "next"]
    );
}

#[test]
fn lf_file_breaks_on_every_lf() {
    let e = parse(b" 0:00:01 a\n 0:00:02 b\n", Some(at(4, 0, 0, 0)));
    assert_eq!(texts(&e), ["a", "b"]);
}

#[test]
fn bom_is_skipped_but_counted() {
    let bytes = "\u{feff}16:24:37 Game Port\r\n".as_bytes();
    let e = parse(bytes, Some(at(4, 16, 24, 0)));
    assert_eq!(texts(&e), ["Game Port"]);
    assert_eq!(e[0].range, 0..bytes.len() as u64);
    assert_eq!(e[0].at, Some(at(4, 16, 24, 37)));
}

#[test]
fn invalid_utf8_is_replaced() {
    let e = parse(b" 0:00:01 a\xff\r\n", None);
    assert_eq!(texts(&e), ["a\u{fffd}"]);
}

#[test]
fn midnight_rolls_the_day() {
    let e = parse(
        b"23:59:58 a\r\n 0:00:03 b\r\n23:59:59 c\r\n 0:00:01 d\r\n",
        Some(at(4, 23, 59, 0)),
    );
    let days: Vec<_> = e.iter().map(|e| e.at.unwrap()).collect();
    assert_eq!(
        days,
        [
            at(4, 23, 59, 58),
            at(5, 0, 0, 3),
            at(5, 23, 59, 59),
            at(6, 0, 0, 1)
        ]
    );
}

#[test]
fn header_current_time_is_the_anchor() {
    let e = parse(&fixture("server.rpt.excerpt"), None);
    let first = e.iter().find(|e| e.kind == EntryKind::Line).unwrap();
    assert_eq!(first.at, Some(at(4, 0, 41, 10)));
}

#[test]
fn full_stamp_sets_the_date_for_later_short_ones() {
    let e = parse(
        b" 0:41:10 a\r\n2026/12/05,  0:42:00 b\r\n 0:43:00 c\r\n",
        Some(at(4, 0, 41, 0)),
    );
    assert_eq!(texts(&e), ["a", "b", "c"]);
    assert_eq!(e[1].at, Some(at(5, 0, 42, 0)));
    assert_eq!(e[2].at, Some(at(5, 0, 43, 0)));
}

#[test]
fn without_anchor_short_stamps_wait_for_a_full_one() {
    let e = parse(b" 0:41:10 a\r\n2026/12/05,  0:42:00 b\r\n", None);
    assert_eq!(e[0].at, None);
    assert_eq!(e[1].at, Some(at(5, 0, 42, 0)));
}

#[test]
fn crlf_split_across_feeds() {
    let whole = parse(b" 0:00:01 a\r\n 0:00:02 b\r\n", None);
    let mut p = EntryParser::new(None);
    let mut split = p.feed(b" 0:00:01 a\r");
    split.extend(p.feed(b"\n 0:00:02 b\r\n"));
    split.extend(p.finish());
    assert_eq!(split, whole);
}

#[test]
fn unterminated_last_record() {
    let bytes = b" 0:00:01 a\r\n 0:00:02 b";
    let mut p = EntryParser::new(None);
    assert_eq!(p.feed(bytes), []);
    assert_eq!(texts(&[p.pending().unwrap()]), ["a"]);
    let rest = p.finish();
    assert_eq!(texts(&rest), ["a", "b"]);
    assert_eq!(rest[1].range, 12..bytes.len() as u64);
}

#[test]
fn pending_shows_complete_records() {
    let mut p = EntryParser::new(None);
    assert_eq!(p.feed(b" 0:00:01 a\r\n  more\r\n  half"), []);
    assert_eq!(p.pending().unwrap().text, "a\n  more");
}

#[test]
fn header_password_is_redacted() {
    let e = parse(
        b"====\r\n== \"x.exe\" -client -password=secret -profiles=p\r\n 0:00:01 a\r\n",
        None,
    );
    assert!(e[0].text.contains("-password=***"), "{}", e[0].text);
    assert!(!e[0].text.contains("secret"));
}

#[test]
fn cap_respects_char_boundaries() {
    let line = format!(" 0:00:01 {}\r\n", "➥".repeat(40_000));
    let e = parse(line.as_bytes(), None);
    assert_eq!(e.len(), 1);
    assert!(e[0].truncated);
    assert!(e[0].text.len() <= MAX_TEXT);
    assert!(e[0].text.len() > MAX_TEXT - 4);
    assert_eq!(e[0].range, 0..line.len() as u64);
}

#[test]
fn endless_record_is_cut() {
    let mut bytes = b" 0:00:01 ".to_vec();
    bytes.extend(std::iter::repeat_n(b'a', MAX_RECORD + 10));
    bytes.extend(b"\r\n 0:00:02 b\r\n");
    let e = parse(&bytes, None);
    assert_eq!(e.len(), 2);
    assert!(e[0].truncated);
    assert_eq!(e[0].range.end, e[1].range.start);
    assert_eq!(e[1].range.end, bytes.len() as u64);
}

#[test]
fn block_fields_are_capped() {
    let code = "\u{27a5}".repeat(100_000);
    let bytes = format!(
        " 0:00:01 Error in expression <{code}>\r\n 0:00:01   Error position: <{code}>\r\n 0:00:01   Error {code}\r\n"
    );
    let e = parse(bytes.as_bytes(), Some(at(4, 0, 0, 0)));
    assert_eq!(e.len(), 1);
    assert!(e[0].truncated);
    let errors = script_errors(&e);
    let error = errors[0];
    assert!(
        error.expression.len() <= MAX_TEXT,
        "{}",
        error.expression.len()
    );
    assert!(error.expression.starts_with('\u{27a5}'));
    assert!(error.position.as_deref().unwrap().len() <= MAX_TEXT);
    assert!(error.message.len() <= MAX_TEXT);
}

/// Text built from the pieces logs are made of: stamps, both line ends, soft breaks.
fn log_bytes() -> impl Strategy<Value = Vec<u8>> {
    let piece = prop_oneof![
        Just(" 0:00:01 ".to_owned()),
        Just("23:59:58 ".to_owned()),
        Just("2026/12/05,  0:42:00 ".to_owned()),
        Just("\r\n".to_owned()),
        Just("\n".to_owned()),
        Just("\r".to_owned()),
        Just("\u{feff}".to_owned()),
        Just("➥ Context".to_owned()),
        Just("Error in expression <".to_owned()),
        Just("  Error position: <".to_owned()),
        Just("  Error ".to_owned()),
        Just("File C:\\x.sqf..., line 3".to_owned()),
        Just(">".to_owned()),
        Just("-password=x".to_owned()),
        Just("password =".to_owned()),
        "[a-z ]{0,8}",
    ];
    proptest::collection::vec(piece, 0..60).prop_map(|p| p.concat().into_bytes())
}

fn parse_in_pieces(bytes: &[u8], cuts: &[usize]) -> Vec<Entry> {
    let mut cuts: Vec<usize> = cuts.iter().map(|c| c % (bytes.len() + 1)).collect();
    cuts.sort_unstable();
    let mut p = EntryParser::new(Some(at(4, 0, 0, 0)));
    let mut out = Vec::new();
    let mut last = 0;
    for c in cuts {
        out.extend(p.feed(&bytes[last..c]));
        last = c;
    }
    out.extend(p.feed(&bytes[last..]));
    out.extend(p.finish());
    out
}

/// The entries of `bytes` when parsing resumes at entry `i` of the full parse.
fn resumed(bytes: &[u8], anchor: Option<LocalSecs>, i: usize) -> (Vec<Entry>, Vec<Entry>) {
    let mut p = EntryParser::new(anchor);
    let mut full = p.feed(bytes);
    let point: ResumePoint = full.get(i).map_or(
        ResumePoint {
            offset: 0,
            at: None,
            crlf: true,
            masker: LineMasker::default(),
        },
        |e| p.resume_point(e),
    );
    full.extend(p.finish());
    let start = usize::try_from(point.offset).unwrap();
    let mut r = EntryParser::resume(point);
    let mut tail = r.feed(&bytes[start..]);
    tail.extend(r.finish());
    (full.split_off(i.min(full.len())), tail)
}

#[test]
fn resume_matches_the_full_parse() {
    for (name, anchor) in [
        ("script-errors.rpt.excerpt", Some(at(5, 21, 27, 7))),
        ("server.rpt.excerpt", None),
        ("console-errors.rpt.excerpt", Some(at(30, 16, 26, 50))),
    ] {
        let bytes = fixture(name);
        let n = EntryParser::new(anchor).feed(&bytes).len();
        assert!(n > 5, "{name}");
        for i in 0..n {
            let (want, got) = resumed(&bytes, anchor, i);
            assert_eq!(got, want, "{name} at entry {i}");
        }
    }
}

proptest! {
    #[test]
    fn resume_at_any_boundary(bytes in log_bytes(), pick in any::<usize>()) {
        let n = EntryParser::new(Some(at(4, 0, 0, 0))).feed(&bytes).len();
        prop_assume!(n > 0);
        let (want, got) = resumed(&bytes, Some(at(4, 0, 0, 0)), pick % n);
        prop_assert_eq!(got, want);
    }

    #[test]
    fn never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..4096)) {
        let _ = parse(&bytes, None);
    }

    #[test]
    fn chunking_does_not_matter(
        bytes in log_bytes(),
        cuts in proptest::collection::vec(0..4096usize, 0..8),
    ) {
        prop_assert_eq!(parse_in_pieces(&bytes, &cuts), parse_in_pieces(&bytes, &[]));
    }

    #[test]
    fn ranges_cover_the_input(bytes in log_bytes()) {
        let e = parse(&bytes, Some(at(4, 0, 0, 0)));
        let mut next = 0;
        for entry in &e {
            prop_assert_eq!(entry.range.start, next);
            prop_assert!(entry.range.end > entry.range.start);
            next = entry.range.end;
        }
        prop_assert_eq!(next, bytes.len() as u64);
    }
}

fn script_errors(entries: &[Entry]) -> Vec<&ScriptError> {
    entries
        .iter()
        .filter_map(|e| match &e.kind {
            EntryKind::ScriptError(s) => Some(s),
            _ => None,
        })
        .collect()
}

#[test]
fn console_block_without_file() {
    let e = parse(
        &fixture("console-errors.rpt.excerpt"),
        Some(at(30, 20, 0, 0)),
    );
    assert_eq!(
        *script_errors(&e)[0],
        ScriptError {
            expression: "\"R Alpha 1-3:2 (Player1)\" assignCurator cur; cur addCuratorEditabl"
                .to_owned(),
            position: Some("assignCurator cur; cur addCuratorEditabl".to_owned()),
            message: "assigncurator: Type String, expected Object".to_owned(),
            file: None,
            line: None,
        }
    );
}

#[test]
fn empty_message_block() {
    let e = parse(
        &fixture("console-errors.rpt.excerpt"),
        Some(at(30, 20, 0, 0)),
    );
    assert_eq!(
        *script_errors(&e)[1],
        ScriptError {
            expression: "allplayers #".to_owned(),
            position: Some(String::new()),
            message: String::new(),
            file: None,
            line: None,
        }
    );
}

#[test]
fn file_block_with_soft_breaks() {
    let e = parse(&fixture("script-errors.rpt.excerpt"), Some(at(5, 21, 0, 0)));
    assert_eq!(
        *script_errors(&e)[0],
        ScriptError {
            expression: " = 1;\nif (_a == 1) then {\ndiag_log str (_undefinedThing + 1);\n};\n"
                .to_owned(),
            position: Some("_undefinedThing + 1);\n};\n".to_owned()),
            message: "Undefined variable in expression: _undefinedthing".to_owned(),
            file: Some(
                r"C:\Users\user\Documents\Arma 3\missions\error_generator.VR\e1_undefined.sqf"
                    .to_owned()
            ),
            line: Some(4),
        }
    );
}

#[test]
fn script_errors_fixture_has_all_cases() {
    let e = parse(&fixture("script-errors.rpt.excerpt"), Some(at(5, 21, 0, 0)));
    let lines: Vec<_> = script_errors(&e).iter().map(|s| s.line).collect();
    assert_eq!(lines, [4, 2, 3, 2, 5, 3, 3, 3, 3].map(Some),);
    let nan = e
        .iter()
        .position(|e| e.text == "\"[1,2,scalar NaN]\"")
        .unwrap();
    assert_eq!(e[nan].kind, EntryKind::Line);
    assert!(matches!(e[nan - 1].kind, EntryKind::ScriptError(_)));
    assert!(matches!(e[nan + 1].kind, EntryKind::ScriptError(_)));
}

#[test]
fn foreign_line_ends_a_block() {
    let e = parse(
        b"====\r\n1:00:00 Error in expression <a>\r\n1:00:00 something else\r\n1:00:00   Error position: <a>\r\n",
        Some(at(4, 0, 0, 0)),
    );
    assert_eq!(
        texts(&e),
        [
            "====",
            "Error in expression <a>",
            "something else",
            "  Error position: <a>"
        ]
    );
    assert_eq!(
        *script_errors(&e)[0],
        ScriptError {
            expression: "a".to_owned(),
            position: None,
            message: String::new(),
            file: None,
            line: None,
        }
    );
    assert_eq!(e[3].kind, EntryKind::Line);
}

#[test]
fn block_parts_are_redacted() {
    let e = parse(
        b"====\r\n1:00:00 Error in expression <_password = \"x\";>\r\n1:00:00   Error position: <_password = \"x\";>\r\n1:00:00   Error boom\r\n",
        Some(at(4, 0, 0, 0)),
    );
    let s = script_errors(&e)[0];
    assert_eq!(s.expression, "_password = ***;");
    assert!(!e[1].text.contains("\"x\""), "{}", e[1].text);
}

#[test]
fn golden_fixtures() {
    for (name, anchor) in [
        ("server.rpt.excerpt", None),
        ("hc.rpt.excerpt", None),
        ("server-running.rpt.tail", Some(at(4, 1, 46, 20))),
        ("console-log.sample", Some(at(4, 16, 24, 0))),
        ("script-errors.rpt.excerpt", Some(at(5, 21, 27, 7))),
        ("console-errors.rpt.excerpt", Some(at(30, 16, 26, 50))),
    ] {
        insta::assert_debug_snapshot!(name, parse(&fixture(name), anchor));
    }
}

mod addressing {
    use std::time::{Duration, UNIX_EPOCH};

    use agent_core::config::{Discovered, DiscoveredService, WinPath};
    use agent_core::logs::{GameRun, Listed, LogSource};
    use agent_core::time::{LocalSecs, to_utc};
    use agent_protocol::{FileId, LogKind};

    const DISCOVERED: &str = include_str!("../../../fixtures/config/discovered.toml");
    const LISTINGS: &str = include_str!("../../../fixtures/arma/profile-dir-listings.txt");
    const COMBAT: &str = r"C:\Games\Arma3\A3MasterTSS\Servers\CombatProfile";

    fn service(name: &str) -> DiscoveredService {
        let d = Discovered::baseline(DISCOVERED).unwrap();
        d.services()
            .iter()
            .find(|(id, _)| id.as_str() == name)
            .unwrap()
            .1
            .clone()
    }

    /// The `CombatProfile` block of the host listing.
    fn combat() -> Vec<Listed> {
        let at = UNIX_EPOCH + Duration::from_secs(1_796_000_000);
        LISTINGS
            .lines()
            .skip_while(|l| !l.ends_with("CombatProfile"))
            .skip(1)
            .take_while(|l| !l.trim().is_empty())
            .map(|l| {
                let parts: Vec<_> = l.split_whitespace().collect();
                Listed {
                    name: parts[3].to_owned(),
                    size: parts[2].parse().unwrap(),
                    modified: at,
                    created: at,
                }
            })
            .collect()
    }

    fn listed(name: &str) -> Listed {
        Listed {
            name: name.to_owned(),
            size: 1,
            modified: UNIX_EPOCH,
            created: UNIX_EPOCH,
        }
    }

    fn running() -> GameRun {
        let start = LocalSecs::from_civil(2026, 12, 4, 1, 46, 20).unwrap();
        GameRun {
            pid: 16840,
            started_at: Some(to_utc(start, 3600)),
        }
    }

    fn ids(files: &[agent_core::logs::LogFile]) -> Vec<&str> {
        files.iter().map(|f| f.id.as_str()).collect()
    }

    #[test]
    fn combat_rpts() {
        let src = LogSource::of(&service("TSS Combat Server"), LogKind::Rpt).unwrap();
        assert_eq!(src.dir(), &WinPath::parse(COMBAT).unwrap());
        assert_eq!(src.kind(), LogKind::Rpt);
        let files = src.list(&combat(), Some(running()), 3600);
        assert_eq!(files.len(), 10);
        assert_eq!(
            files[0].id.as_str(),
            "arma3server_x64_2026-11-23_15-40-01.rpt"
        );
        let current: Vec<_> = files.iter().filter(|f| f.current).collect();
        assert_eq!(current.len(), 1);
        assert_eq!(
            current[0].id.as_str(),
            "arma3server_x64_2026-12-04_01-46-20.rpt"
        );
    }

    #[test]
    fn combat_console_logs() {
        let src = LogSource::of(&service("TSS Combat Server"), LogKind::Console).unwrap();
        let files = src.list(&combat(), Some(running()), 3600);
        assert_eq!(files.len(), 18);
        assert!(ids(&files).iter().all(|n| n.starts_with("Combat_server_")));
        let current: Vec<_> = files
            .iter()
            .filter(|f| f.current)
            .map(|f| f.id.as_str())
            .collect();
        assert_eq!(current, ["Combat_server_16840.log"]);
        assert!(src.list(&combat(), None, 3600).iter().all(|f| !f.current));
    }

    #[test]
    fn hc_has_no_console_source() {
        assert!(LogSource::of(&service("TSS-HC1"), LogKind::Console).is_none());
        assert!(LogSource::of(&service("TSS-HC1"), LogKind::Rpt).is_some());
    }

    #[test]
    fn cfg_is_never_listed() {
        let src = LogSource::of(&service("TSS Combat Server"), LogKind::Rpt).unwrap();
        let files = src.list(
            &[
                listed("arma3server_x64_2026-12-04_01-46-20.rpt.cfg"),
                listed("arma3server_x64_2026-12-04_01-46-20.rpt"),
            ],
            None,
            0,
        );
        assert_eq!(ids(&files), ["arma3server_x64_2026-12-04_01-46-20.rpt"]);
        let console = LogSource::of(&service("TSS Combat Server"), LogKind::Console).unwrap();
        assert_eq!(console.list(&[listed("Combat_server_1.cfg")], None, 0), []);
    }

    #[test]
    fn console_pattern_is_literal() {
        let d = DiscoveredService::Server {
            profiles_dir: WinPath::parse(COMBAT).unwrap(),
            rpt_glob: "x_*.rpt".to_owned(),
            console_log: Some("Combat server (1)[x]_<pid>.log".to_owned()),
            game_port: 2302,
            query_port: 2303,
        };
        let src = LogSource::of(&d, LogKind::Console).unwrap();
        let files = src.list(
            &[
                listed("Combat server (1)[x]_42.log"),
                listed("combat SERVER (1)[x]_7.LOG"),
                listed("Combat server 1x_42.log"),
                listed("Combat server (1)[x]_.log"),
                listed("Combat server (1)[x]_4a2.log"),
            ],
            None,
            0,
        );
        assert_eq!(
            ids(&files),
            ["Combat server (1)[x]_42.log", "combat SERVER (1)[x]_7.LOG"]
        );
    }

    #[test]
    fn path_tricks_are_unknown() {
        let src = LogSource::of(&service("TSS Combat Server"), LogKind::Rpt).unwrap();
        let files = src.list(&combat(), None, 0);
        for id in [
            "arma3server_x64_2026-12-04_01-46-20.RPT",
            "server.cfg",
            "parameters.cfg",
            "Combat_server_16840.log",
            "arma3server_x64_2026-12-04_01-46-20.rpt.",
            "arma3server_x64_2026-12-04_01-46-20.rpt ",
        ] {
            let id = FileId::try_from(id).unwrap();
            assert_eq!(src.resolve(&id, &files), None, "{}", id.as_str());
        }
        for path in [
            "..",
            r"..\x.rpt",
            r"C:\Windows\win.ini",
            r"\\?\C:\x.rpt",
            "a/b.rpt",
        ] {
            assert!(FileId::try_from(path).is_err(), "{path}");
        }
        let id = FileId::try_from("arma3server_x64_2026-12-04_01-46-20.rpt").unwrap();
        assert_eq!(
            src.resolve(&id, &files).unwrap().as_str(),
            format!(r"{COMBAT}\arma3server_x64_2026-12-04_01-46-20.rpt")
        );
    }
}

// ---- #15: a password value on the line after its key ----------------------------------------

/// A made-up value, never a real password.
const VALUE: &str = "hunter2";

/// CRLF records: the value as an entry's first record (entry 2), as a continuation record
/// (entry 4), after a bare LF inside a record (entry 5), as a script error's expression
/// record (entry 7), and as a script error's quoted code after a bare LF (entry 8).
fn split_password_log() -> String {
    [
        " 0:00:01 start\r\n",
        " 0:00:02 config password =\r\n",
        " 0:00:03 hunter2\r\n",
        " 0:00:04 next\r\n",
        " 0:00:05 block password =\r\n",
        "hunter2\r\n",
        " 0:00:06 soft password =\nhunter2\r\n",
        " 0:00:07 serverCommandPassword=\r\n",
        " 0:00:08 Error in expression <hunter2>\r\n",
        " 0:00:08   Error position: <foo>\r\n",
        " 0:00:09 Error in expression <_password =\nhunter2>\r\n",
        " 0:00:10 end\r\n",
    ]
    .concat()
}

fn assert_no_value(entries: &[Entry]) {
    for e in entries {
        assert!(!e.text.contains(VALUE), "{e:?}");
        assert!(!format!("{:?}", e.kind).contains(VALUE), "{e:?}");
    }
}

#[test]
fn value_on_the_next_entry_is_masked() {
    let e = parse(split_password_log().as_bytes(), Some(at(4, 0, 0, 0)));
    assert_eq!(e[1].text, "config password =***");
    assert!(e[1].masker.is_clean());
    assert_eq!(e[2].text, "***");
    assert!(!e[2].masker.is_clean());
    assert!(e[3].masker.is_clean());
    assert_eq!(e[3].text, "next");
    assert_no_value(&e);
}

#[test]
fn value_on_a_continuation_line_is_masked() {
    let e = parse(split_password_log().as_bytes(), Some(at(4, 0, 0, 0)));
    assert_eq!(e[4].text, "block password =***\n***");
    assert_eq!(e[5].text, "soft password =***\n***");
    assert!(!e[7].masker.is_clean());
    assert_eq!(e[7].text, "***\n  Error position: <foo>");
    assert!(matches!(e[7].kind, EntryKind::ScriptError(_)), "{:?}", e[7]);
    let EntryKind::ScriptError(error) = &e[8].kind else {
        panic!("{:?}", e[8]);
    };
    assert_eq!(error.expression, "_password =***\n***");
    assert_no_value(&e);
}

#[test]
fn resume_after_a_dangling_line_masks() {
    let bytes = split_password_log().into_bytes();
    let mut p = EntryParser::new(Some(at(4, 0, 0, 0)));
    let full = p.feed(&bytes);
    let point = p.resume_point(&full[2]);
    assert!(!point.masker.is_clean());
    let start = usize::try_from(point.offset).unwrap();
    let mut r = EntryParser::resume(point);
    let mut tail = r.feed(&bytes[start..]);
    tail.extend(r.finish());
    assert_eq!(tail[0].text, "***");
    assert!(!tail[0].masker.is_clean());
    assert_no_value(&tail);
}

/// `n` filler entries, then the split password, so the value entry is entry `n + 1`.
fn split_after(n: usize) -> Vec<u8> {
    let mut out = String::new();
    for i in 0..n {
        writeln!(out, " 0:00:01 filler {i}\r").unwrap();
    }
    out.push_str(" 0:00:02 password =\r\n 0:00:03 hunter2\r\n 0:00:04 after\r\n");
    out.into_bytes()
}

#[test]
fn dense_and_sparse_locate_carry_the_flag() {
    // The value is entry 1024: a checkpoint, so the sparse index resumes right on it.
    let bytes = split_after(1023);
    for sparse in [false, true] {
        let mut p = EntryParser::new(Some(at(4, 0, 0, 0)));
        let mut index = FileIndex::new(&PatternsConfig::default());
        let fed = p.feed(&bytes);
        index.push(&fed, &p);
        let last = p.clone();
        index.push(&p.finish(), &last);
        if sparse {
            index.make_sparse();
        }
        assert_eq!(index.is_sparse(), sparse);
        let located = index.locate(1024).unwrap();
        let got = read_entries(
            &mut MemSource::new(&bytes),
            located,
            1024,
            &[1024, 1025],
            index.crlf(),
        )
        .unwrap();
        assert_eq!(got[0].0, 1024);
        assert_eq!(got[0].1.text, "***", "sparse: {sparse}");
        assert!(!got[0].1.masker.is_clean());
        assert_eq!(got[1].1.text, "after");
    }
}

#[test]
fn masking_keeps_ranges_and_kinds() {
    let log = split_password_log();
    // The same bytes with no key left: nothing dangles, nothing is masked.
    let plain = log
        .replace("password", "xxxxxxxx")
        .replace("Password", "Xxxxxxxx");
    let masked = parse(log.as_bytes(), Some(at(4, 0, 0, 0)));
    let unmasked = parse(plain.as_bytes(), Some(at(4, 0, 0, 0)));
    assert!(unmasked.iter().all(|e| e.masker.is_clean()));
    assert!(unmasked.iter().any(|e| e.text.contains(VALUE)));
    assert_eq!(masked.len(), unmasked.len());
    for (m, u) in masked.iter().zip(&unmasked) {
        assert_eq!(m.range, u.range);
        assert_eq!(m.at, u.at);
        assert_eq!(
            std::mem::discriminant(&m.kind),
            std::mem::discriminant(&u.kind),
            "{m:?} vs {u:?}"
        );
    }
}

// ---- Fix round 1: every record-level mask is kept -------------------------------------------

/// The reviewer's records, each a CRLF record with bare LFs inside (in a CRLF file), and the
/// made-up value
/// that the old record-level `redact` hid in it.
const RECORD_CASES: &[(&str, &str)] = &[
    ("x -password=\"ab\ncdSECRET\" y", "SECRET"),
    ("x -password=\"ab\ncd\nefSECRET\" y", "SECRET"),
    ("password\n= SECRET1;", "SECRET1"),
    ("password =\n\nSECRET2", "SECRET2"),
    ("password\n=\nSECRET3", "SECRET3"),
    ("password =   \n   \nSECRET5", "SECRET5"),
];

#[test]
fn record_level_masks_are_kept_in_entry_text() {
    for &(record, value) in RECORD_CASES {
        assert!(
            !agent_core::logs::redact(record).contains(value),
            "{record:?}"
        );
        // A CRLF line first: the first line end makes it a CRLF file.
        let bytes = format!(" 0:00:00 a\r\n 0:00:01 {record}\r\n 0:00:02 next\r\n");
        let e = parse(bytes.as_bytes(), Some(at(4, 0, 0, 0)));
        assert_eq!(e.len(), 3, "{record:?}: {e:?}");
        assert_no_secret(&e, value, record);
    }
}

#[test]
fn record_level_masks_are_kept_in_script_error_fields() {
    let blocks = [
        (
            " 0:00:01 Error in expression <_password\n= SECRET4;>\r\n 0:00:01   Error position: <x>\r\n",
            "SECRET4",
        ),
        (
            " 0:00:01 Error in expression <x -password=\"ab\ncdSECRET6\" y>\r\n 0:00:01   Error position: <x -password=\"ab\ncdSECRET7\" y>\r\n 0:00:01   Error x -password=\"ab\ncdSECRET8\" y\r\n",
            "SECRET",
        ),
    ];
    for (bytes, value) in blocks {
        let bytes = format!(" 0:00:00 a\r\n{bytes} 0:00:02 next\r\n");
        let e = parse(bytes.as_bytes(), Some(at(4, 0, 0, 0)));
        assert!(matches!(e[1].kind, EntryKind::ScriptError(_)), "{e:?}");
        assert_no_secret(&e, value, &bytes);
    }
}

fn assert_no_secret(entries: &[Entry], value: &str, what: &str) {
    for e in entries {
        assert!(!e.text.contains(value), "{what:?}: {e:?}");
        if let EntryKind::ScriptError(error) = &e.kind {
            assert!(!format!("{error:?}").contains(value), "{what:?}: {error:?}");
        }
    }
}
