//! The redaction safety net: password values never leave the agent.
//!
//! A *line* is text between LF bytes. Each line is redacted on its own, and a line the lines
//! before leave a password value on (after a [`dangling`] key, a key whose `=` is on the next
//! line, an open quoted value) is masked whole: [`LineMasker`] carries that state.

use std::borrow::Cow;
use std::sync::LazyLock;

use regex::Regex;

/// `-password=<value>` on a command line: a quoted value with whatever sticks to it, or a
/// run of non-space.
static COMMAND_LINE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#"(?i)(-password=)(?:"[^"]*"?\S*|[^\s"]\S*)"#).ok());

/// `<key> = <value>` where the key is a whole word containing `password` (`passwordAdmin`,
/// `serverCommandPassword`, `_password`), not a command-line option: a quoted value runs to
/// its closing quote (a `;` inside it is part of the password), any other value to `;`, a
/// line break or the end.
static ASSIGNMENT: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r#"(?i)(^|[^\w-])(\w*password\w*\s*=\s*)(?:"[^"\n]*"?|[^;\n]*)"#).ok()
});

/// A password key at the end of a line with nothing after it: `<key> =` for a key containing
/// `password` (not a command-line option), or `-password=`. Trailing white space is ignored.
static DANGLING: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?i)(?:(?:^|[^\w-])\w*password\w*\s*=|-password=)\s*$").ok());

/// Whether the **unmasked** `line` ends with a password key and an empty value, so the value
/// may be on the next line: `password =`, `serverCommandPassword=`, `x -password=` (any
/// case; trailing spaces and a CR ignored). Checked before [`redact`], which turns
/// `password =` into `password =***`.
#[must_use]
pub fn dangling(line: &str) -> bool {
    if !may_hold_password(line) {
        return false;
    }
    // Never let a value through unchecked: without the regex, every line dangles.
    DANGLING.as_ref().is_none_or(|r| r.is_match(line))
}

/// A password key at the end of a line with no `=` after it: the `=` may start a later line.
/// The key as [`ASSIGNMENT`] takes it (not a command-line option); trailing white space is
/// ignored.
static KEY_ONLY: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?i)(?:^|[^\w-])\w*password\w*\s*$").ok());

/// The previous line left a line masked whole, whatever it holds: it was [`dangling`].
const DANGLING_BIT: u8 = 1 << 1;
/// The previous line ended in a password key without `=`: a line starting with `=` (after
/// white space) is masked whole.
const KEY_BIT: u8 = 1 << 2;
/// The previous line opened a quoted `-password="` value without closing it: every line is
/// masked whole up to and including the one holding the closing `"`, within the record.
const QUOTE_BIT: u8 = 1 << 3;
/// None of the above.
const CLEAN_BIT: u8 = 1;
/// Nothing known: every state is possible.
const UNKNOWN: u8 = CLEAN_BIT | DANGLING_BIT | KEY_BIT | QUOTE_BIT;

/// Redacts the lines of a file in order, carrying what one line leaves for the next.
///
/// A *line* is text between LF bytes; a *record* ends at CRLF (in an LF file, at every LF).
/// Each line is [`redact`]ed on its own, and masked whole (`***`) when the lines before it
/// leave a password value on it. The state is the set of what the lines before may have left
/// (one state when they are known; several after a gap, so it fails closed); a line is masked
/// whole when any of them masks it:
///
/// - **dangling**: the previous non-blank line was [`dangling`] (`password =`, `-password=`).
///   The next line is masked whole; a blank (white-space-only) line keeps the state.
/// - **key**: the previous non-blank line ended in a password key without `=` (`password`).
///   The next line is masked whole if it starts with `=` after optional white space, and is
///   then read as if the key were in front of it (`=` alone leaves it dangling). A blank line
///   keeps the state; any other line ends it.
/// - **quote**: a `-password="` value is open (its line has no closing `"`). Every line is
///   masked whole up to and including the next one holding a `"`; the state then goes on
///   from the text after that `"` and the non-space run after it, as the command-line
///   pattern takes it. The end of a record ends it, as no pattern runs past a record.
///
/// Every line also leaves dangling or key when it ends that way, whatever state it was read
/// in. So a masked dangling line still masks the next one.
///
/// [`text`](Self::text), for one record, also masks whole every line that the record-level
/// [`redact`] reaches past the line its match starts on: whatever redacting the whole record
/// hid stays hidden, even in a shape these states miss.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct LineMasker {
    states: u8,
}

impl Default for LineMasker {
    fn default() -> Self {
        Self::new(false)
    }
}

impl LineMasker {
    /// A masker at a line start: after a [`dangling`] line when `after_dangling` is set, else
    /// with nothing pending (the start of a file).
    #[must_use]
    pub fn new(after_dangling: bool) -> Self {
        Self {
            states: if after_dangling {
                DANGLING_BIT
            } else {
                CLEAN_BIT
            },
        }
    }

    /// A masker at a line start whose lines before are unknown: it masks whatever any state
    /// would.
    #[must_use]
    pub fn unknown() -> Self {
        Self { states: UNKNOWN }
    }

    /// Nothing is pending: the next line is only [`redact`]ed.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.states == CLEAN_BIT
    }

    /// Exactly one state is possible.
    #[must_use]
    pub fn is_known(&self) -> bool {
        self.states.is_power_of_two()
    }

    /// One line (no LF in it): `***` when the state masks it, else [`redact`]ed. The record
    /// goes on; a caller ending one calls [`end_record`](Self::end_record).
    pub fn line<'a>(&mut self, raw: &'a str) -> Cow<'a, str> {
        // One prefilter scan for both the redaction and the state.
        let hot = may_hold_password(raw);
        let masked = if self.masks(raw) {
            Cow::Borrowed("***")
        } else {
            redact_scanned(raw, hot)
        };
        self.step(raw, hot);
        masked
    }

    /// One record: `raw` split at each `\n`, every part masked by [`line`](Self::line), and
    /// every part the record-level [`redact`] reaches past its match's first line masked
    /// whole; joined again. Ends the record.
    pub fn text(&mut self, raw: &str) -> String {
        let reached = reached_lines(raw);
        let mut out = String::with_capacity(raw.len());
        for (i, line) in raw.split('\n').enumerate() {
            if i > 0 {
                out.push('\n');
            }
            let masked = self.line(line);
            if reached.get(i).copied().unwrap_or(false) {
                out.push_str("***");
            } else {
                out.push_str(&masked);
            }
        }
        self.end_record();
        out
    }

    /// The end of a record: an open quoted value ends with it.
    pub fn end_record(&mut self) {
        self.states &= !QUOTE_BIT;
        if self.states == 0 {
            self.states = CLEAN_BIT;
        }
    }

    /// A line whose end is not known (cut, too long to read): `has_quote` says whether it
    /// holds a `"` anywhere. Whatever it could leave is assumed.
    pub(crate) fn unknown_line(&mut self, has_quote: bool) {
        self.states = if has_quote {
            UNKNOWN
        } else {
            (self.states & QUOTE_BIT) | CLEAN_BIT | DANGLING_BIT | KEY_BIT
        };
    }

    /// Whether any possible state masks `raw` whole.
    fn masks(self, raw: &str) -> bool {
        self.states & (DANGLING_BIT | QUOTE_BIT) != 0
            || (self.states & KEY_BIT != 0 && raw.trim_start().starts_with('='))
    }

    /// Moves past `raw` without masking it.
    pub(crate) fn advance(&mut self, raw: &str) {
        self.step(raw, may_hold_password(raw));
    }

    /// [`advance`](Self::advance), with `hot` the result of [`may_hold_password`] on `raw`.
    fn step(&mut self, raw: &str, hot: bool) {
        let blank = raw.trim().is_empty();
        let own = ends_scanned(raw, hot);
        // What the line leaves whatever state it is read in.
        let tail = own & (DANGLING_BIT | KEY_BIT);
        let mut next = 0;
        if self.states & CLEAN_BIT != 0 {
            next |= own;
        }
        if self.states & DANGLING_BIT != 0 {
            next |= if blank { DANGLING_BIT } else { own };
        }
        if self.states & KEY_BIT != 0 {
            next |= if blank {
                KEY_BIT
            } else if raw.trim_start().starts_with('=') {
                ends(&format!("password{raw}")) | tail
            } else {
                own
            };
        }
        if self.states & QUOTE_BIT != 0 {
            next |= match raw.find('"') {
                Some(i) => {
                    let after = raw[i + 1..].trim_start_matches(|c: char| !c.is_whitespace());
                    ends(after) | tail
                }
                None => QUOTE_BIT | tail,
            };
        }
        self.states = if next == 0 { CLEAN_BIT } else { next };
    }
}

/// What `text`, as a line on its own, leaves for the next line.
fn ends(text: &str) -> u8 {
    ends_scanned(text, may_hold_password(text))
}

/// [`ends`], with `hot` the result of [`may_hold_password`] on `text`.
fn ends_scanned(text: &str, hot: bool) -> u8 {
    if !hot {
        return CLEAN_BIT;
    }
    let (Some(command_line), Some(dangling), Some(key)) = (&*COMMAND_LINE, &*DANGLING, &*KEY_ONLY)
    else {
        // Never pass a value through unchecked.
        return UNKNOWN;
    };
    let mut states = 0;
    // An open quoted value is always the last match: it runs to the end.
    if command_line
        .captures_iter(text)
        .last()
        .and_then(|c| Some(c.get(0)?.as_str().get(c.get(1)?.len()..)?.to_owned()))
        .is_some_and(|value| value.starts_with('"') && !value[1..].contains('"'))
    {
        states |= QUOTE_BIT;
    }
    if dangling.is_match(text) {
        states |= DANGLING_BIT;
    }
    if key.is_match(text) {
        states |= KEY_BIT;
    }
    if states == 0 { CLEAN_BIT } else { states }
}

/// Per line of the record `raw` (split at `\n`): whether the record-level [`redact`] hides
/// some of it from a match that starts on an earlier line. Empty when no match spans lines.
fn reached_lines(raw: &str) -> Vec<bool> {
    if !raw.contains('\n') || !may_hold_password(raw) {
        return Vec::new();
    }
    let lines = raw.split('\n').count();
    let (Some(command_line), Some(assignment)) = (&*COMMAND_LINE, &*ASSIGNMENT) else {
        return vec![true; lines];
    };
    // The byte offsets of the LFs: line `n` starts after the `n`th.
    let lfs: Vec<usize> = raw.match_indices('\n').map(|(i, _)| i).collect();
    let line_of = |at: usize| lfs.partition_point(|&lf| lf < at);
    let mut reached = vec![false; lines];
    let mut mark = |first: usize, last: usize, start: usize| {
        for r in reached.iter_mut().take(last + 1).skip(first.max(start + 1)) {
            *r = true;
        }
    };
    // As `redact` does: command-line values first, on the raw text; then assignments on
    // the text with those values replaced. `breaks` maps that text back to raw lines: per LF
    // kept, its offset there and the raw line after it.
    let mut replaced = String::with_capacity(raw.len());
    let mut breaks: Vec<(usize, usize)> = Vec::new();
    let mut keep = |replaced: &mut String, from: usize, to: usize| {
        for (i, _) in raw[from..to].match_indices('\n') {
            breaks.push((replaced.len() + i, line_of(from + i) + 1));
        }
        replaced.push_str(&raw[from..to]);
    };
    let mut last = 0;
    for c in command_line.captures_iter(raw) {
        let (Some(m), Some(key)) = (c.get(0), c.get(1)) else {
            continue;
        };
        mark(
            line_of(key.end()),
            line_of(m.end() - 1),
            line_of(key.start()),
        );
        keep(&mut replaced, last, key.end());
        replaced.push_str("***");
        last = m.end();
    }
    keep(&mut replaced, last, raw.len());
    let raw_line = |at: usize| {
        let n = breaks.partition_point(|&(lf, _)| lf < at);
        n.checked_sub(1).map_or(0, |n| breaks[n].1)
    };
    for c in assignment.captures_iter(&replaced) {
        let (Some(m), Some(key)) = (c.get(0), c.get(2)) else {
            continue;
        };
        if m.end() > key.end() {
            mark(
                raw_line(key.end()),
                raw_line(m.end() - 1),
                raw_line(key.start()),
            );
        }
    }
    reached
}

/// `text` with every password value replaced by `***`: `-password=***` on command lines,
/// and `<key> = ***` for any key containing `password` (any case). Idempotent. Text without
/// a password is returned as it is, without a copy.
#[must_use]
pub fn redact(text: &str) -> Cow<'_, str> {
    redact_scanned(text, may_hold_password(text))
}

/// [`redact`], with `hot` the result of [`may_hold_password`] on `text`.
fn redact_scanned(text: &str, hot: bool) -> Cow<'_, str> {
    if !hot {
        return Cow::Borrowed(text);
    }
    let (Some(command_line), Some(assignment)) = (&*COMMAND_LINE, &*ASSIGNMENT) else {
        // Never pass text through unchecked.
        return Cow::Borrowed("***");
    };
    match command_line.replace_all(text, "${1}***") {
        Cow::Borrowed(text) => assignment.replace_all(text, "${1}${2}***"),
        Cow::Owned(once) => Cow::Owned(assignment.replace_all(&once, "${1}${2}***").into_owned()),
    }
}

/// Whether either pattern could match `text`: both need `password` in some case. ASCII text
/// without it is skipped without running the regexes; other text always runs them, as
/// Unicode case folding matches more than ASCII letters (`ſ` for `s`).
fn may_hold_password(text: &str) -> bool {
    let bytes = text.as_bytes();
    !bytes.is_ascii()
        || bytes
            .windows(8)
            .any(|w| (w[0] | 0x20) == b'p' && w.eq_ignore_ascii_case(b"password"))
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn command_line_password() {
        assert_eq!(
            redact(r"x.exe -client -password=hunter2 -profiles=Servers\hc2"),
            r"x.exe -client -password=*** -profiles=Servers\hc2"
        );
        assert_eq!(
            redact(r#"-PASSWORD="two words" -name=hc2"#),
            "-PASSWORD=*** -name=hc2"
        );
    }

    #[test]
    fn quoted_value_is_masked_whole() {
        assert_eq!(redact(r#"x password="a;b" y"#), "x password=*** y");
        assert_eq!(redact(r#"password = "abc;def";"#), "password = ***;");
        assert_eq!(
            redact(r#"-password="ab"cd -name=x"#),
            "-password=*** -name=x"
        );
    }

    #[test]
    fn config_style_keeps_the_key() {
        assert_eq!(redact(r#"password = "abc";"#), "password = ***;");
        assert_eq!(redact(r#"passwordAdmin="abc";"#), "passwordAdmin=***;");
        assert_eq!(
            redact(r#"serverCommandPassword = "abc";"#),
            "serverCommandPassword = ***;"
        );
    }

    #[test]
    fn script_variable_stops_at_the_line() {
        assert_eq!(
            redact("_password = \"x\";\ndiag_log 1;"),
            "_password = ***;\ndiag_log 1;"
        );
    }

    #[test]
    fn already_masked_header_stays_put() {
        let l = r"-connect=127.0.0.1:2330 -password=***REDACTED*** -profiles=Servers\hc2";
        assert_eq!(
            redact(l),
            r"-connect=127.0.0.1:2330 -password=*** -profiles=Servers\hc2"
        );
    }

    #[test]
    fn other_text_is_borrowed() {
        assert!(matches!(
            redact(" 0:41:10 Initializing stats manager."),
            Cow::Borrowed(_)
        ));
    }

    #[test]
    fn dangling_detects_empty_values() {
        for line in [
            "password =",
            "serverCommandPassword=  ",
            "password =\r",
            "x -password=",
        ] {
            assert!(dangling(line), "{line:?}");
        }
        for line in ["password = x", r#"password = """#, "no key here"] {
            assert!(!dangling(line), "{line:?}");
        }
    }

    #[test]
    fn masker_masks_the_line_after_and_chains() {
        let mut m = LineMasker::new(false);
        let out: Vec<String> = ["password =", "hunter2", "ok"]
            .iter()
            .map(|l| m.line(l).into_owned())
            .collect();
        assert_eq!(out, ["password =***", "***", "ok"]);
        assert!(m.is_clean());
        let mut m = LineMasker::new(false);
        let out: Vec<String> = ["password =", "password =", "hunter2"]
            .iter()
            .map(|l| m.line(l).into_owned())
            .collect();
        assert_eq!(out[2], "***");
        assert_eq!(LineMasker::new(true).line("hunter2"), "***");
        assert_eq!(
            LineMasker::new(false).text("a\npassword =\nhunter2\nb"),
            "a\npassword =***\n***\nb"
        );
    }

    /// Lines masked one by one, as Raw does: `\n` splits lines, `\r\n` ends a record.
    fn lines(masker: &mut LineMasker, text: &str) -> Vec<String> {
        text.split_inclusive('\n')
            .map(|l| {
                let (content, crlf) = match l.strip_suffix("\r\n") {
                    Some(c) => (c, true),
                    None => (l.strip_suffix('\n').unwrap_or(l), false),
                };
                let out = masker.line(content).into_owned();
                if crlf {
                    masker.end_record();
                }
                out
            })
            .collect()
    }

    #[test]
    fn states_mask_the_lines_they_leave_a_value_on() {
        let cases: &[(&str, &[&str])] = &[
            // Key, then `=` on the next line: masked, and left dangling by `=` alone.
            ("password\n= v;\nok", &["password", "***", "ok"]),
            ("password\n=\nv\nok", &["password", "***", "***", "ok"]),
            // Blank lines keep the state.
            (
                "password =\n\n  \nv\nok",
                &["password =***", "***", "***", "***", "ok"],
            ),
            ("password\n \n= v\nok", &["password", " ", "***", "ok"]),
            // A key followed by any other line ends the state.
            ("password\nok = 1\n= 2", &["password", "ok = 1", "= 2"]),
            // An open quote masks up to and including the closing line, then goes on.
            (
                "x -password=\"a\nb\nc\" password =\nv\nok",
                &["x -password=***", "***", "***", "***", "ok"],
            ),
            // The end of a record closes an open quote.
            ("-password=\"a\r\nok\r\n", &["-password=***", "ok"]),
        ];
        for (text, want) in cases {
            assert_eq!(lines(&mut LineMasker::default(), text), *want, "{text:?}");
        }
    }

    #[test]
    fn text_keeps_what_the_record_level_redaction_hid() {
        // Each masked by the states too; `reached_lines` alone must hide it as well.
        for (record, line) in [
            ("x -password=\"ab\ncdSECRET\" y", 1),
            ("password\n= SECRET;", 1),
            ("password =\n\nSECRET", 2),
            ("a = 1; password\n\n=\n  SECRET", 3),
        ] {
            assert!(!redact(record).contains("SECRET"));
            let reached = reached_lines(record);
            assert!(reached[line], "{record:?}: {reached:?}");
            assert!(!reached[0], "{record:?}: {reached:?}");
            assert!(!LineMasker::default().text(record).contains("SECRET"));
        }
        assert!(
            reached_lines("password = a\nb").is_empty() || !reached_lines("password = a\nb")[1]
        );
    }

    #[test]
    fn unknown_masks_what_any_state_would() {
        let mut m = LineMasker::unknown();
        assert_eq!(m.line("v"), "***");
        // `v` closes no quote: an open one may go on.
        assert_eq!(m.line("w"), "***");
        m.end_record();
        assert!(m.is_clean());
        assert_eq!(m.line("w"), "w");
    }

    #[test]
    fn unicode_case_folding_still_redacts() {
        assert_eq!(redact("-paſſword=hunter2 x"), "-paſſword=*** x");
    }

    proptest! {
        /// The prefilter never lets through text the regexes would change.
        #[test]
        fn prefilter_agrees_with_the_regexes(s in "[ -~]{0,40}(?i:pass ?word)?[ -~=\"]{0,40}") {
            if !may_hold_password(&s) {
                let (Some(c), Some(a)) = (&*COMMAND_LINE, &*ASSIGNMENT) else { unreachable!() };
                prop_assert!(!c.is_match(&s) && !a.is_match(&s));
            }
        }

        #[test]
        fn idempotent(s in ".{0,200}") {
            let once = redact(&s).into_owned();
            prop_assert_eq!(redact(&once), once.as_str());
        }

        #[test]
        fn no_password_value_survives(v in "[a-z0-9]{6,20}") {
            let out = redact(&format!("a -password={v} b; password = {v};")).into_owned();
            prop_assert!(!out.contains(&v));
        }

        #[test]
        fn no_value_after_a_dangling_line_survives(v in "[a-z0-9]{6,12}") {
            let out = LineMasker::new(false).text(&format!("password =\n{v}"));
            prop_assert!(!out.contains(&v), "{}", out);
        }

        /// Every line of a record that the record-level redaction hid stays hidden.
        #[test]
        fn text_hides_what_redact_hid(
            pieces in proptest::collection::vec(
                prop_oneof![
                    Just("password"), Just(" "), Just("="), Just("\n"), Just("\""),
                    Just("-password="), Just(";"), Just("x"),
                ],
                0..14,
            ),
            v in "[a-z0-9]{6,12}",
            at in any::<prop::sample::Index>(),
        ) {
            let mut pieces: Vec<&str> = pieces;
            pieces.insert(at.index(pieces.len() + 1), &v);
            let t = pieces.concat();
            if redact(&t).contains(&v) {
                return Ok(());
            }
            let out = LineMasker::default().text(&t);
            prop_assert!(!out.contains(&v), "{:?} -> {:?}", t, out);
        }

        #[test]
        fn no_quoted_value_survives(a in "[a-z ;=]{0,6}", d in "[0-9]{6,10}") {
            for text in [
                format!(r#"password = "{a};{d}";"#),
                format!(r#"-password="{a};{d}" -name=x"#),
                format!(r#"-password="{a}"{d}"#),
            ] {
                let out = redact(&text).into_owned();
                prop_assert!(!out.contains(&d), "{}", out);
            }
        }
    }
}
