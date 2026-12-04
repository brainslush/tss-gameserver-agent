//! The RPT a mock start writes: the fixture excerpt's lines, re-stamped and released on time.
//!
//! The excerpt's own timestamps set the timeline: a line is due at its offset from the
//! header's `Current time:`, so the server reaches `Initializing Steam server` after 50 s and
//! `Connected to Steam servers` after 51 s, and a headless client logs `sessionID` after 49 s,
//! exactly as on the host.

use std::time::{Duration, SystemTime};

use super::civil::Civil;

pub(super) const SERVER_EXCERPT: &str =
    include_str!("../../../../fixtures/arma/server.rpt.excerpt");
pub(super) const HC_EXCERPT: &str = include_str!("../../../../fixtures/arma/hc.rpt.excerpt");

/// How long after a stop request the first shutdown line is written.
const STOP_LINES_AFTER: Duration = Duration::from_secs(2);
const DAY_SECS: u32 = 86_400;
const CURRENT_TIME: &str = "Current time:  ";

/// Which excerpt, and where its start part ends.
#[derive(Clone, Copy, Debug)]
pub(super) enum Kind {
    Server,
    HeadlessClient,
}

impl Kind {
    fn excerpt(self) -> &'static str {
        match self {
            Self::Server => SERVER_EXCERPT,
            Self::HeadlessClient => HC_EXCERPT,
        }
    }

    fn last_start_line(self) -> &'static str {
        match self {
            Self::Server => "Connected to Steam servers",
            Self::HeadlessClient => "sessionID",
        }
    }
}

/// One line of the script, due `offset` after its start (or stop) request.
#[derive(Clone, Debug)]
pub(super) struct Line {
    pub offset: Duration,
    text: String,
}

impl Line {
    /// The line as written at `at`: its timestamp replaced, CRLF-terminated.
    pub fn render(&self, at: SystemTime) -> String {
        format!("{}\r\n", restamp(&self.text, at))
    }
}

/// The lines a start writes and the lines a stop writes.
#[derive(Clone, Debug)]
pub(super) struct Script {
    pub start: Vec<Line>,
    pub stop: Vec<Line>,
}

impl Script {
    pub fn new(kind: Kind) -> Self {
        let lines: Vec<&str> = kind
            .excerpt()
            .lines()
            .map(|l| l.trim_end_matches('\r'))
            .filter(|l| !l.starts_with('#') && *l != "...")
            .collect();
        let origin = lines
            .iter()
            .find_map(|l| l.strip_prefix(CURRENT_TIME))
            .and_then(|t| t.get(11..))
            .and_then(parse_hms)
            .unwrap_or(0);
        let start_end = lines
            .iter()
            .position(|l| l.contains(kind.last_start_line()))
            .map_or(lines.len(), |i| i + 1);
        let start = lines[..start_end]
            .iter()
            .map(|l| line(l, origin, Duration::ZERO))
            .collect();
        let stop_from = lines[start_end..]
            .iter()
            .position(|l| l.contains("Deinitialized shape"))
            .map_or(lines.len(), |i| start_end + i);
        let stop_origin = lines
            .get(stop_from)
            .and_then(|l| stamp(l))
            .map_or(0, |s| s.secs);
        let stop = lines[stop_from..]
            .iter()
            .map(|l| line(l, stop_origin, STOP_LINES_AFTER))
            .collect();
        Self { start, stop }
    }
}

fn line(text: &str, origin: u32, base: Duration) -> Line {
    let offset = stamp(text).map_or(Duration::ZERO, |s| {
        Duration::from_secs(u64::from((s.secs + DAY_SECS - origin) % DAY_SECS))
    });
    Line {
        offset: base + offset,
        text: text.to_owned(),
    }
}

/// Where a line's time of day sits, and its value in seconds.
struct Stamp {
    /// Byte index of the two-character hour.
    at: usize,
    dated: bool,
    secs: u32,
}

/// ` H:MM:SS ` / `HH:MM:SS ` at the start, or after `YYYY/MM/DD, `.
fn stamp(line: &str) -> Option<Stamp> {
    let b = line.as_bytes();
    let dated = b.len() >= 12
        && b[..4].iter().all(u8::is_ascii_digit)
        && b[4] == b'/'
        && b[7] == b'/'
        && b[10] == b','
        && b[11] == b' ';
    let at = if dated { 12 } else { 0 };
    let t = b.get(at..at + 9)?;
    if t[8] != b' ' {
        return None;
    }
    let secs = parse_hms(std::str::from_utf8(&t[..8]).ok()?)?;
    Some(Stamp { at, dated, secs })
}

/// `" H:MM:SS"` or `"HH:MM:SS"` to seconds of the day.
fn parse_hms(s: &str) -> Option<u32> {
    let b = s.as_bytes();
    if b.len() < 8 || b[2] != b':' || b[5] != b':' {
        return None;
    }
    let num = |r: std::ops::Range<usize>| -> Option<u32> {
        let t = std::str::from_utf8(&b[r]).ok()?.trim_start();
        if t.is_empty() || !t.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        t.parse().ok()
    };
    let (h, m, s) = (num(0..2)?, num(3..5)?, num(6..8)?);
    (h < 24 && m < 60 && s < 60).then_some(h * 3600 + m * 60 + s)
}

/// The line with its timestamp (or `Current time:` value) set to `at`, in the same format.
pub(super) fn restamp(line: &str, at: SystemTime) -> String {
    let c = Civil::of(at);
    let date = format!("{:04}/{:02}/{:02}", c.year, c.month, c.day);
    if let Some(rest) = line.strip_prefix(CURRENT_TIME) {
        if rest.len() >= 19 && rest.is_char_boundary(19) {
            return format!(
                "{CURRENT_TIME}{date} {:02}:{:02}:{:02}{}",
                c.hour,
                c.minute,
                c.second,
                &rest[19..]
            );
        }
        return line.to_owned();
    }
    let Some(s) = stamp(line) else {
        return line.to_owned();
    };
    let time = format!("{:>2}:{:02}:{:02}", c.hour, c.minute, c.second);
    let prefix = if s.dated {
        format!("{date}, ")
    } else {
        String::new()
    };
    format!("{prefix}{time}{}", &line[s.at + 8..])
}

/// `arma3server_x64_<YYYY-MM-DD>_<HH-MM-SS>.rpt` for a run started at `at`.
pub(super) fn file_name(at: SystemTime) -> String {
    let c = Civil::of(at);
    format!(
        "arma3server_x64_{:04}-{:02}-{:02}_{:02}-{:02}-{:02}.rpt",
        c.year, c.month, c.day, c.hour, c.minute, c.second
    )
}

#[cfg(test)]
mod tests {
    use std::time::UNIX_EPOCH;

    use proptest::prelude::*;

    use super::*;

    fn noon_plus(secs: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(1_796_385_600 + secs)
    }

    #[test]
    fn server_script_hits_its_markers_at_50_and_51_s() {
        let script = Script::new(Kind::Server);
        let at = |needle: &str| {
            script
                .start
                .iter()
                .find(|l| l.text.contains(needle))
                .map(|l| l.offset)
        };
        assert_eq!(
            at("Initializing Steam server"),
            Some(Duration::from_secs(50))
        );
        assert_eq!(
            at("Connected to Steam servers"),
            Some(Duration::from_secs(51))
        );
        assert!(
            script
                .stop
                .last()
                .is_some_and(|l| l.text.contains("not deallocated"))
        );
        assert_eq!(script.stop[0].offset, Duration::from_secs(2));
    }

    #[test]
    fn hc_script_logs_its_session_at_49_s() {
        let script = Script::new(Kind::HeadlessClient);
        let last = script.start.last().unwrap();
        assert!(last.text.contains("sessionID"));
        assert_eq!(last.offset, Duration::from_secs(49));
        assert_eq!(
            script
                .start
                .iter()
                .filter(|l| l.text.contains("sessionID"))
                .count(),
            1
        );
    }

    #[test]
    fn restamp_keeps_each_format() {
        assert_eq!(
            restamp(" 0:41:10 Stats config disabled.", noon_plus(4)),
            "12:00:04 Stats config disabled."
        );
        assert_eq!(
            restamp(
                "2026/12/04,  0:42:01 Connected to Steam servers",
                noon_plus(55)
            ),
            "2026/12/04, 12:00:55 Connected to Steam servers"
        );
        assert_eq!(
            restamp("Current time:  2026/12/04 00:41:10", noon_plus(4)),
            "Current time:  2026/12/04 12:00:04"
        );
        assert_eq!(restamp("Type: Public", noon_plus(4)), "Type: Public");
        assert_eq!(
            file_name(noon_plus(4)),
            "arma3server_x64_2026-12-04_12-00-04.rpt"
        );
    }

    proptest! {
        #[test]
        fn restamp_never_panics(line in ".{0,80}") {
            let _ = restamp(&line, noon_plus(0));
        }
    }
}
