//! The streaming entry parser: bytes in, finished entries out.
//!
//! A **record** ends at CRLF. Arma quotes script code with the script's own line breaks,
//! which are bare LF, so in a CRLF file a bare LF is a soft break inside the record and never
//! starts an entry. The first line end decides: a file whose first LF has no CR before it is
//! an LF file, where every LF ends a record.
//!
//! Redaction goes by **lines**, text between LF bytes, so a record with soft breaks is
//! several lines, masked by one [`LineMasker`] across records and entries alike: a line after
//! a [`dangling`](super::redact::dangling) one is masked whole, and so is every line the
//! record-level redaction hid. Records are classified on their raw text, so masking never
//! changes an entry's range or kind.

use std::borrow::Cow;

use super::entry::{Entry, EntryKind, MAX_TEXT, ScriptError};
use super::redact::{LineMasker, redact};
use crate::rpt::{LineClock, Stamp, split_stamp};
use crate::time::LocalSecs;

/// A record longer than this without a line end is ended there.
pub const MAX_RECORD: usize = 1024 * 1024;

const BOM: &str = "\u{feff}";

/// One record: its byte range and its content without the line end.
#[derive(Debug)]
struct Record<'a> {
    start: u64,
    end: u64,
    text: &'a str,
}

/// The entry being built from complete records.
#[derive(Clone, Debug)]
struct Open {
    start: u64,
    end: u64,
    at: Option<LocalSecs>,
    kind: EntryKind,
    text: String,
    truncated: bool,
    masker: LineMasker,
}

impl Open {
    fn new(start: u64, at: Option<LocalSecs>, kind: EntryKind, masker: LineMasker) -> Self {
        Self {
            start,
            end: start,
            at,
            kind,
            text: String::new(),
            truncated: false,
            masker,
        }
    }

    /// Appends one record's masked text (already without its stamp) on a new line, up to
    /// [`MAX_TEXT`].
    fn push(&mut self, end: u64, masked: &str, first: bool) {
        self.end = end;
        if self.truncated {
            return;
        }
        if !first {
            self.text.push('\n');
        }
        self.text.push_str(masked);
        self.truncated = cap(&mut self.text);
    }

    fn entry(self) -> Entry {
        Entry {
            range: self.start..self.end,
            at: self.at,
            kind: self.kind,
            text: self.text,
            truncated: self.truncated,
            masker: self.masker,
        }
    }
}

/// Where a parse can start inside a file: at an entry the parser produced, with what the
/// bytes before it decided (the date, and whether the file is CRLF).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResumePoint {
    /// The entry's first byte in the file.
    pub offset: u64,
    /// The entry's time: it dates the short timestamps that follow.
    pub at: Option<LocalSecs>,
    pub crlf: bool,
    /// What the lines before the entry left: the parse starts masking with it.
    pub masker: LineMasker,
}

/// Turns the bytes of a log file into entries, in any number of [`feed`](Self::feed) calls:
/// how the bytes are split never changes the entries. [`finish`](Self::finish) consumes it:
/// a caller that still needs [`resume_point`](Self::resume_point) for the last entries
/// clones it first.
#[derive(Clone, Debug)]
pub struct EntryParser {
    /// The bytes of the record being read, line end not yet seen.
    raw: Vec<u8>,
    /// The file offset of `raw[0]`.
    raw_start: u64,
    /// `Some(true)` for a CRLF file, once the first LF has been seen.
    crlf: Option<bool>,
    /// Still before the first timestamped record.
    in_header: bool,
    /// The date for short timestamps until the first one: the caller's, or the header's
    /// `Current time:`.
    anchor: Option<LocalSecs>,
    /// The anchor this parser was started with, for resuming at the first entry.
    start_anchor: Option<LocalSecs>,
    clock: Option<LineClock>,
    open: Option<Open>,
    /// The parts the open script-error block has taken, when one is open.
    block: Option<Part>,
    /// Masks line by line; its state is whether the last line read was dangling.
    masker: LineMasker,
}

/// The parts of a script-error block, in the order Arma writes them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Part {
    Expression,
    Position,
    Message,
    File,
}

/// Which part of a block a record's text (after its stamp) is.
fn part(text: &str) -> Option<Part> {
    if text.starts_with("Error in expression <") {
        Some(Part::Expression)
    } else if text.starts_with("  Error position: <") {
        Some(Part::Position)
    } else if text.starts_with("  Error ") {
        Some(Part::Message)
    } else if file_line(text).is_some() {
        Some(Part::File)
    } else {
        None
    }
}

/// Cuts `text` to [`MAX_TEXT`] bytes at a char boundary; whether it cut.
fn cap(text: &mut String) -> bool {
    if text.len() <= MAX_TEXT {
        return false;
    }
    let mut cut = MAX_TEXT;
    while !text.is_char_boundary(cut) {
        cut -= 1;
    }
    text.truncate(cut);
    true
}

/// `text` redacted and capped: a block field carries no more than an entry's text.
fn field(text: &str) -> String {
    let mut field = redact(text).into_owned();
    cap(&mut field);
    field
}

/// The text between the first `<` and the last `>` (or the end, without one).
fn quoted(text: &str) -> String {
    let inner = text.split_once('<').map_or("", |(_, rest)| rest);
    field(inner.rsplit_once('>').map_or(inner, |(inner, _)| inner))
}

/// `File <path>..., line <n>`.
fn file_line(text: &str) -> Option<(&str, u32)> {
    let (path, line) = text.strip_prefix("File ")?.rsplit_once("..., line ")?;
    Some((path, line.trim_end().parse().ok()?))
}

impl EntryParser {
    /// A parser for a file read from its first byte. `anchor` dates short timestamps until a
    /// header `Current time:` or a full timestamp says otherwise: for an RPT its name time,
    /// for a console log its creation time (local).
    #[must_use]
    pub fn new(anchor: Option<LocalSecs>) -> Self {
        Self {
            raw: Vec::new(),
            raw_start: 0,
            crlf: None,
            in_header: true,
            anchor,
            start_anchor: anchor,
            clock: None,
            open: None,
            block: None,
            masker: LineMasker::new(false),
        }
    }

    /// A parser for a file read from `point` on, as [`resume_point`](Self::resume_point)
    /// gave it; ranges count from the start of the file. Resuming at offset 0 is a fresh
    /// parse with `point.at` as its anchor.
    #[must_use]
    pub fn resume(point: ResumePoint) -> Self {
        if point.offset == 0 {
            return Self::new(point.at);
        }
        Self {
            raw: Vec::new(),
            raw_start: point.offset,
            crlf: Some(point.crlf),
            in_header: false,
            anchor: point.at,
            start_anchor: None,
            clock: point.at.map(LineClock::new),
            open: None,
            block: None,
            masker: point.masker,
        }
    }

    /// Where a parse can resume at `entry`, one this parser produced. At the first entry
    /// (offset 0) it carries the anchor this parser started with.
    #[must_use]
    pub fn resume_point(&self, entry: &Entry) -> ResumePoint {
        ResumePoint {
            offset: entry.range.start,
            at: if entry.range.start == 0 {
                self.start_anchor
            } else {
                entry.at
            },
            // Arma's logs are CRLF; a parser that hasn't seen a line end yet assumes it.
            crlf: self.crlf.unwrap_or(true),
            masker: entry.masker,
        }
    }

    /// The entries finished by these bytes. The last entry stays open until the next one
    /// starts or [`finish`](Self::finish) is called.
    pub fn feed(&mut self, bytes: &[u8]) -> Vec<Entry> {
        let mut out = Vec::new();
        let mut rest = bytes;
        while !rest.is_empty() {
            let room = MAX_RECORD - self.raw.len();
            let lf = rest.iter().take(room).position(|&b| b == b'\n');
            match lf {
                Some(i) => {
                    self.raw.extend_from_slice(&rest[..=i]);
                    rest = &rest[i + 1..];
                    self.line_feed(&mut out);
                }
                None if rest.len() >= room => {
                    self.raw.extend_from_slice(&rest[..room]);
                    rest = &rest[room..];
                    let len = self.raw.len();
                    self.end_record(len, &mut out);
                }
                None => {
                    self.raw.extend_from_slice(rest);
                    rest = &[];
                }
            }
        }
        out
    }

    /// The open entry, from its complete records only: what a live view shows before the
    /// next entry starts.
    #[must_use]
    pub fn pending(&self) -> Option<Entry> {
        self.open.clone().map(Open::entry)
    }

    /// The end of the file: the last record, even without a line end, and the open entry.
    #[must_use]
    pub fn finish(mut self) -> Vec<Entry> {
        let mut out = Vec::new();
        if !self.raw.is_empty() {
            let len = self.raw.len();
            let content = len - usize::from(self.raw.last() == Some(&b'\r'));
            self.record(content, len, &mut out);
        }
        out.extend(self.open.take().map(Open::entry));
        out
    }

    /// `raw` ends in an LF: a record end, or a soft break inside the record.
    fn line_feed(&mut self, out: &mut Vec<Entry>) {
        let len = self.raw.len();
        let cr = len >= 2 && self.raw[len - 2] == b'\r';
        let crlf = *self.crlf.get_or_insert(cr);
        if crlf && !cr {
            // A soft break: the LF stays in the record, unless that makes it too long.
            if len >= MAX_RECORD {
                self.end_record(len, out);
            }
            return;
        }
        self.record(len - 1 - usize::from(cr), len, out);
    }

    /// Ends the record at `raw[..len]` without a line end of its own (a cut).
    fn end_record(&mut self, len: usize, out: &mut Vec<Entry>) {
        self.record(len, len, out);
    }

    /// Takes `raw[..len]` as one record whose content is `raw[..content]`.
    fn record(&mut self, content: usize, len: usize, out: &mut Vec<Entry>) {
        // Taken out for the call, then put back emptied: its buffer is reused.
        let mut raw = std::mem::take(&mut self.raw);
        let start = self.raw_start;
        self.raw_start += len as u64;
        let content = &raw[..content];
        let content = match content.strip_prefix(BOM.as_bytes()) {
            Some(rest) if start == 0 => rest,
            _ => content,
        };
        let text = String::from_utf8_lossy(content);
        self.take(
            &Record {
                start,
                end: self.raw_start,
                text: &text,
            },
            out,
        );
        drop(text);
        raw.drain(..len);
        self.raw = raw;
    }

    /// One record's `text` masked line by line, carrying the masker's state, and the record
    /// ended; borrowed when unchanged.
    fn mask<'a>(&mut self, text: &'a str) -> Cow<'a, str> {
        if text.contains('\n') {
            Cow::Owned(self.masker.text(text))
        } else {
            let masked = self.masker.line(text);
            self.masker.end_record();
            masked
        }
    }

    /// Adds one record to the entries.
    fn take(&mut self, record: &Record, out: &mut Vec<Entry>) {
        // What the record's first line is masked with, before masking moves on.
        let start_state = self.masker;
        let (stamp, rest) = split_stamp(record.text);
        let Some(stamp) = stamp else {
            // A continuation, or a header line.
            let kind = if self.in_header {
                if let Some(start) = current_time(record.text) {
                    self.anchor = Some(start);
                }
                EntryKind::Header
            } else {
                EntryKind::Line
            };
            let masked = self.mask(record.text);
            let open = self
                .open
                .get_or_insert_with(|| Open::new(record.start, None, kind, start_state));
            let first = open.end == open.start;
            open.push(record.end, &masked, first);
            return;
        };
        // Classified on the raw text; everything kept is built from the masked text.
        let masked = self.mask(rest);
        self.in_header = false;
        let at = self.time(stamp);
        let part = part(rest);
        if let (Some(taken), Some(next), Some(open)) = (self.block, part, self.open.as_mut())
            && next > taken
            && next != Part::Expression
            && let EntryKind::ScriptError(error) = &mut open.kind
        {
            match next {
                Part::Position => error.position = Some(quoted(&masked)),
                Part::Message => {
                    let message = masked.strip_prefix("  Error ").unwrap_or_default();
                    error.message = field(message.trim_end());
                }
                Part::File => {
                    // A record masked whole keeps no path and no line.
                    let file = file_line(&masked);
                    error.file = Some(file.map_or_else(|| "***".to_owned(), |(p, _)| field(p)));
                    error.line = file.map(|(_, line)| line);
                }
                Part::Expression => {}
            }
            open.push(record.end, &masked, false);
            self.block = Some(next);
            return;
        }
        out.extend(self.open.take().map(Open::entry));
        let kind = if part == Some(Part::Expression) {
            self.block = Some(Part::Expression);
            EntryKind::ScriptError(ScriptError {
                expression: quoted(&masked),
                position: None,
                message: String::new(),
                file: None,
                line: None,
            })
        } else {
            self.block = None;
            EntryKind::Line
        };
        let mut open = Open::new(record.start, at, kind, start_state);
        open.push(record.end, &masked, true);
        self.open = Some(open);
    }

    /// The local time of a stamp: dated by the clock, which starts at the anchor or at the
    /// first full timestamp.
    fn time(&mut self, stamp: Stamp) -> Option<LocalSecs> {
        if self.clock.is_none() {
            self.clock = match (stamp, self.anchor) {
                (_, Some(anchor)) => Some(LineClock::new(anchor)),
                (
                    Stamp::Full {
                        date: (y, m, d), ..
                    },
                    None,
                ) => LocalSecs::from_civil(y, m, d, 0, 0, 0).map(LineClock::new),
                (Stamp::Short { .. }, None) => None,
            };
        }
        self.clock.as_mut().map(|c| c.time(stamp))
    }
}

/// The RPT header's `Current time:  2026/12/04 00:41:10`: when the run started (local).
fn current_time(line: &str) -> Option<LocalSecs> {
    let value = line.strip_prefix("Current time:")?.trim();
    let (date, time) = value.split_once(' ')?;
    let date: Vec<u32> = date
        .split('/')
        .map(str::parse)
        .collect::<Result<_, _>>()
        .ok()?;
    let time: Vec<u32> = time
        .trim()
        .split(':')
        .map(str::parse)
        .collect::<Result<_, _>>()
        .ok()?;
    let (&[year, month, day], &[hour, minute, second]) = (&date[..], &time[..]) else {
        return None;
    };
    LocalSecs::from_civil(i64::from(year), month, day, hour, minute, second)
}
