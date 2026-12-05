//! RPT lines and files: timestamps (handoff §8.3), state markers (§8.4) and which file is the
//! current run's.

use std::time::{Duration, SystemTime};

use globset::GlobBuilder;

use crate::time::{LocalSecs, to_utc};

/// A line that changes a service's state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Marker {
    /// `Initializing Steam server - Game Port: …`
    Listening,
    /// `Connected to Steam servers`
    InBrowser,
    /// `sessionID: <hex>` (headless client).
    Session,
    /// `Memory should be free now.`
    CleanShutdown,
    /// `Slow network for player name='headlessclient' … DisconnectTimeout too high`
    GhostHc,
}

/// The marker of a line's text (after its timestamp). Player lines of diagnostics blocks are
/// never markers: they carry personal data.
#[must_use]
pub fn marker(text: &str) -> Option<Marker> {
    if text.starts_with("Initializing Steam server - Game Port:") {
        Some(Marker::Listening)
    } else if text.starts_with("Connected to Steam servers") {
        Some(Marker::InBrowser)
    } else if text.starts_with("Memory should be free now.") {
        Some(Marker::CleanShutdown)
    } else if let Some(id) = text.strip_prefix("sessionID: ") {
        let id = id.trim_end();
        (!id.is_empty() && id.bytes().all(|b| b.is_ascii_hexdigit())).then_some(Marker::Session)
    } else if text.starts_with("Slow network for player name='headlessclient'")
        && text.contains("DisconnectTimeout too high")
    {
        Some(Marker::GhostHc)
    } else {
        None
    }
}

/// A line's timestamp.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stamp {
    /// ` H:MM:SS` or `HH:MM:SS`, no date.
    Short { secs_of_day: u32 },
    /// `YYYY/MM/DD, H:MM:SS`.
    Full {
        date: (i64, u32, u32),
        secs_of_day: u32,
    },
}

fn digits(b: &[u8]) -> Option<u32> {
    if b.is_empty() || !b.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(b).ok()?.parse().ok()
}

/// `H:MM:SS ` or `HH:MM:SS ` (hour 1–2 digits) at the start of `b`; the seconds of the day and
/// the length including the space.
fn hms(b: &[u8]) -> Option<(u32, usize)> {
    let colon = b.iter().take(3).position(|&c| c == b':')?;
    if colon == 0 {
        return None;
    }
    let h = digits(&b[..colon])?;
    let rest = b.get(colon + 1..colon + 7)?;
    if rest[2] != b':' || rest[5] != b' ' {
        return None;
    }
    let (m, s) = (digits(&rest[..2])?, digits(&rest[3..5])?);
    (h < 24 && m < 60 && s < 60).then_some((h * 3600 + m * 60 + s, colon + 7))
}

/// The timestamp at the start of a line, and the text after it. Lines without one
/// (continuations, the header) come back whole.
#[must_use]
pub fn split_stamp(line: &str) -> (Option<Stamp>, &str) {
    let b = line.as_bytes();
    let full = (b.len() >= 12 && b[4] == b'/' && b[7] == b'/' && b[10] == b',')
        .then(|| {
            let (y, m, d) = (digits(&b[..4])?, digits(&b[5..7])?, digits(&b[8..10])?);
            let spaces = b[11..].iter().take_while(|&&c| c == b' ').count();
            if spaces == 0 {
                return None;
            }
            let (secs_of_day, len) = hms(&b[11 + spaces..])?;
            Some((
                Stamp::Full {
                    date: (i64::from(y), m, d),
                    secs_of_day,
                },
                11 + spaces + len,
            ))
        })
        .flatten();
    let found = full.or_else(|| {
        let skip = usize::from(b.first() == Some(&b' '));
        let (secs_of_day, len) = hms(&b[skip..])?;
        Some((Stamp::Short { secs_of_day }, skip + len))
    });
    match found {
        Some((stamp, len)) if line.is_char_boundary(len) => (Some(stamp), &line[len..]),
        _ => (None, line),
    }
}

/// Dates short timestamps: the date of the previous line, and the next day when the time
/// of day goes back by more than an hour (midnight).
#[derive(Clone, Debug)]
pub struct LineClock {
    day: i64,
    last: u32,
}

impl LineClock {
    /// For an RPT whose run started at `start` (its name time).
    #[must_use]
    pub fn new(start: LocalSecs) -> Self {
        let (day, last) = start.split();
        Self { day, last }
    }

    /// The local time of a line with this stamp.
    pub fn time(&mut self, stamp: Stamp) -> LocalSecs {
        match stamp {
            Stamp::Full {
                date: (y, m, d),
                secs_of_day,
            } => {
                if let Some(l) = LocalSecs::from_civil(y, m, d, 0, 0, 0) {
                    self.day = l.split().0;
                }
                self.last = secs_of_day;
            }
            Stamp::Short { secs_of_day } => {
                if secs_of_day + 3600 < self.last {
                    self.day += 1;
                }
                self.last = secs_of_day;
            }
        }
        LocalSecs(self.day * 86_400 + i64::from(self.last))
    }
}

/// The run start in an RPT name: `<anything>_YYYY-MM-DD_HH-MM-SS.rpt`.
#[must_use]
pub fn name_time(name: &str) -> Option<LocalSecs> {
    let stem = name
        .len()
        .checked_sub(4)
        .filter(|&i| name.is_char_boundary(i) && name[i..].eq_ignore_ascii_case(".rpt"))
        .map(|i| &name[..i])?;
    let b = stem.as_bytes();
    let t = b.get(b.len().checked_sub(20)?..)?;
    if t[0] != b'_'
        || t[5] != b'-'
        || t[8] != b'-'
        || t[11] != b'_'
        || t[14] != b'-'
        || t[17] != b'-'
    {
        return None;
    }
    LocalSecs::from_civil(
        i64::from(digits(&t[1..5])?),
        digits(&t[6..8])?,
        digits(&t[9..11])?,
        digits(&t[12..14])?,
        digits(&t[15..17])?,
        digits(&t[18..20])?,
    )
}

/// One RPT in a profiles directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RptFile {
    pub name: String,
    pub modified: SystemTime,
}

/// The entries whose names match `glob` (ignoring case) and carry a run time, oldest first.
#[must_use]
pub fn rpt_files(
    glob: &str,
    entries: impl IntoIterator<Item = (String, SystemTime)>,
) -> Vec<RptFile> {
    let Ok(matcher) = GlobBuilder::new(glob)
        .case_insensitive(true)
        .literal_separator(true)
        .build()
        .map(|g| g.compile_matcher())
    else {
        return Vec::new();
    };
    let mut files: Vec<(LocalSecs, RptFile)> = entries
        .into_iter()
        .filter(|(name, _)| matcher.is_match(name))
        .filter_map(|(name, modified)| Some((name_time(&name)?, RptFile { name, modified })))
        .collect();
    files.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.name.cmp(&b.1.name)));
    files.into_iter().map(|(_, f)| f).collect()
}

/// How far an RPT's name time may be from the game process start.
const SAME_RUN: Duration = Duration::from_secs(2);

/// The current run's RPT among `files` (oldest first, as [`rpt_files`] returns them):
/// - the one named within ±2 s of `game_start`;
/// - else the newest named after it;
/// - else none;
/// - with no known start, the newest.
///
/// `offset` turns the local name times into UTC.
#[must_use]
pub fn current_rpt(
    files: &[RptFile],
    game_start: Option<SystemTime>,
    offset: i32,
) -> Option<&RptFile> {
    let Some(start) = game_start else {
        return last_rpt(files);
    };
    let at = |f: &RptFile| name_time(&f.name).map(|l| to_utc(l, offset));
    let gap = |t: SystemTime| t.duration_since(start).unwrap_or_else(|e| e.duration());
    files
        .iter()
        .filter_map(|f| Some((f, gap(at(f)?))))
        .filter(|(_, g)| *g <= SAME_RUN)
        .min_by_key(|(_, g)| *g)
        .map(|(f, _)| f)
        .or_else(|| {
            files
                .iter()
                .rev()
                .find(|f| at(f).is_some_and(|t| t >= start))
        })
}

/// The newest RPT (the last run's, for a stopped service).
#[must_use]
pub fn last_rpt(files: &[RptFile]) -> Option<&RptFile> {
    files.last()
}
