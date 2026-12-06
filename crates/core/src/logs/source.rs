//! Reading a log file through a [`ByteSource`]: the incremental [`Updater`], entries by
//! index ([`read_entries`]) and raw line ranges ([`read_raw`]). The file itself is the
//! caller's: this module never touches the file system.

use std::fmt::Write as _;
use std::io;

use memchr::{memchr, memrchr};

use super::entry::Entry;
use super::reader::{EntryParser, ResumePoint};
use super::redact::{LineMasker, dangling};
use crate::patterns::{CHECKPOINT_EVERY, Located};
use crate::time::LocalSecs;

/// How much is read at once.
const BLOCK: usize = 64 * 1024;

/// The first read of [`read_entries`]; each next one doubles, up to [`BLOCK`].
const FIRST_READ: usize = 1024;

/// The longest raw line shown, in bytes and in JSON-escaped bytes alike (a control byte
/// escapes to up to six); the rest is replaced by `[… <n> bytes cut]`.
pub const RAW_LINE_MAX: usize = 256 * 1024;

/// Random-access reads of a file that may grow.
pub trait ByteSource {
    /// Reads bytes from `offset` into `buf`, returning how many; 0 at or past the end. May
    /// return fewer than asked before the end.
    ///
    /// # Errors
    /// When the read fails.
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> io::Result<usize>;

    /// The current length.
    ///
    /// # Errors
    /// When the length can't be read.
    fn len(&mut self) -> io::Result<u64>;

    /// Whether the source is empty.
    ///
    /// # Errors
    /// When the length can't be read.
    fn is_empty(&mut self) -> io::Result<bool> {
        Ok(self.len()? == 0)
    }
}

fn read_slice(bytes: &[u8], offset: u64, buf: &mut [u8]) -> usize {
    let start = usize::try_from(offset)
        .unwrap_or(usize::MAX)
        .min(bytes.len());
    let n = buf.len().min(bytes.len() - start);
    buf[..n].copy_from_slice(&bytes[start..start + n]);
    n
}

impl<T: AsRef<[u8]>> ByteSource for io::Cursor<T> {
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        Ok(read_slice(self.get_ref().as_ref(), offset, buf))
    }

    fn len(&mut self) -> io::Result<u64> {
        Ok(self.get_ref().as_ref().len() as u64)
    }
}

/// A file held in memory, for tests and benchmarks.
#[derive(Clone, Copy, Debug)]
pub struct MemSource<'a> {
    bytes: &'a [u8],
}

impl<'a> MemSource<'a> {
    #[must_use]
    pub fn new(bytes: &'a [u8]) -> Self {
        Self { bytes }
    }
}

impl ByteSource for MemSource<'_> {
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        Ok(read_slice(self.bytes, offset, buf))
    }

    fn len(&mut self) -> io::Result<u64> {
        Ok(self.bytes.len() as u64)
    }
}

/// Fills `buf` from `offset` as far as the source goes; how many bytes were read.
pub(crate) fn read_full(
    src: &mut impl ByteSource,
    offset: u64,
    buf: &mut [u8],
) -> io::Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        match src.read_at(offset + filled as u64, &mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(filled)
}

/// Reads a file from its first byte on as it grows, and turns it into entries.
#[derive(Clone, Debug)]
pub struct Updater {
    parser: EntryParser,
    pos: u64,
}

impl Updater {
    /// An updater at the start of a file; `anchor` as for [`EntryParser::new`].
    #[must_use]
    pub fn new(anchor: Option<LocalSecs>) -> Self {
        Self {
            parser: EntryParser::new(anchor),
            pos: 0,
        }
    }

    /// Reads on from [`pos`](Self::pos), at most `max_bytes` and not past the source's
    /// current end, and returns the entries this finished.
    ///
    /// # Errors
    /// When the source fails, or is shorter than what was already read (a log file only
    /// grows; the caller rebuilds).
    pub fn advance(
        &mut self,
        src: &mut impl ByteSource,
        max_bytes: usize,
    ) -> io::Result<Vec<Entry>> {
        let end = src.len()?;
        if end < self.pos {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the log file is shorter than what was read",
            ));
        }
        let stop = end.min(self.pos.saturating_add(max_bytes as u64));
        let mut out = Vec::new();
        let mut buf = vec![0; usize::try_from(stop - self.pos).unwrap_or(BLOCK).min(BLOCK)];
        while self.pos < stop {
            let want = usize::try_from(stop - self.pos).unwrap_or(BLOCK).min(BLOCK);
            let n = read_full(src, self.pos, &mut buf[..want])?;
            if n == 0 {
                break;
            }
            out.extend(self.parser.feed(&buf[..n]));
            self.pos += n as u64;
        }
        Ok(out)
    }

    /// The end of the file: the entry still open. Only for a file that no longer grows,
    /// once, after the last [`advance`](Self::advance); [`parser`](Self::parser) stays
    /// usable for the entries returned.
    #[must_use]
    pub fn finish(&mut self) -> Vec<Entry> {
        self.parser.clone().finish()
    }

    /// The byte offset read up to.
    #[must_use]
    pub fn pos(&self) -> u64 {
        self.pos
    }

    /// The parser, for [`FileIndex::push`](crate::patterns::FileIndex::push).
    #[must_use]
    pub fn parser(&self) -> &EntryParser {
        &self.parser
    }
}

/// The entries `wanted` (indices, in any order), parsed from the file at `at`, ascending.
///
/// `at` is what [`FileIndex::locate`](crate::patterns::FileIndex::locate) gave for entry
/// `from_index`. A `Dense` place starts the parse at that entry; a `Sparse` one resumes at
/// its checkpoint (its own `from_index`) and parses on. Indices before the start, or past
/// the end of the file, are not returned. `crlf` is the file's line-ending flag.
///
/// Only indices below the index's `len()` are meaningful: past it, the file's still-open
/// last entry would come back as if finished. Callers must not ask for them.
///
/// # Errors
/// When the source fails.
pub fn read_entries(
    src: &mut impl ByteSource,
    at: Located,
    from_index: u64,
    wanted: &[u64],
    crlf: bool,
) -> io::Result<Vec<(u64, Entry)>> {
    let (point, start) = resume_at(at, from_index, crlf);
    let mut wanted: Vec<u64> = wanted.iter().copied().filter(|&i| i >= start).collect();
    wanted.sort_unstable();
    wanted.dedup();
    let mut found = Found {
        wanted: &wanted,
        next: 0,
        index: start,
        out: Vec::with_capacity(wanted.len()),
    };
    let mut parser = EntryParser::resume(point);
    let mut pos = point.offset;
    // Most entries are short: small reads first, so one wanted entry isn't a block's parse.
    let mut size = FIRST_READ;
    let mut buf = vec![0; BLOCK];
    while !found.done() {
        let n = read_full(src, pos, &mut buf[..size])?;
        if n == 0 {
            found.take(parser.finish());
            break;
        }
        found.take(parser.feed(&buf[..n]));
        pos += n as u64;
        size = (size * 2).min(BLOCK);
    }
    Ok(found.out)
}

/// Where a parse for entry `from_index`, located at `at`, starts: the resume point and the
/// index of the entry there (`from_index` itself, or its checkpoint's when sparse).
pub(crate) fn resume_at(at: Located, from_index: u64, crlf: bool) -> (ResumePoint, u64) {
    match at {
        Located::Dense {
            offset,
            at,
            after_dangling,
        } => (
            ResumePoint {
                offset,
                at,
                crlf,
                after_dangling,
            },
            from_index,
        ),
        Located::Sparse {
            from,
            from_index: checkpoint,
        } => {
            debug_assert!(
                (checkpoint..checkpoint + CHECKPOINT_EVERY).contains(&from_index),
                "entry {from_index} was not located at checkpoint {checkpoint}"
            );
            (from, checkpoint)
        }
    }
}

/// The wanted entries as the parse goes by.
struct Found<'a> {
    /// Ascending, without duplicates, none before the start.
    wanted: &'a [u64],
    /// The next of `wanted` to find.
    next: usize,
    /// The index of the next entry parsed.
    index: u64,
    out: Vec<(u64, Entry)>,
}

impl Found<'_> {
    fn done(&self) -> bool {
        self.next >= self.wanted.len()
    }

    fn take(&mut self, entries: Vec<Entry>) {
        for entry in entries {
            if self.done() {
                return;
            }
            if self.wanted[self.next] == self.index {
                self.out.push((self.index, entry));
                self.next += 1;
            }
            self.index += 1;
        }
    }
}

/// Whole lines of a file, redacted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawChunk {
    pub text: String,
    /// Where the next chunk starts: right after the last line in `text`, or at the start of
    /// an unfinished last line (one without a line end), which `text` holds as it is now.
    pub next: u64,
    /// `text` reaches the file's current end. Reading on from `next` once the file grew
    /// gives an unfinished last line again, whole.
    pub eof: bool,
}

/// The whole lines starting in `[offset, offset + len)`, each redacted as a whole, its line
/// end kept.
///
/// - A line is text between LF bytes. A line right after a
///   [`dangling`](super::redact::dangling) one is masked whole (`***`), and so is a line
///   after one past [`RAW_LINE_MAX`] bytes (its end, and so whether it dangles, is not
///   kept). At `offset` the line before is read back, at most that far, so a chunk masks as
///   a read from the start would.
/// - A range starting mid-line skips to the next line start: only 0 or a previous `next`
///   are meaningful offsets.
/// - A line that starts in the range is read to its end, however far: a password is never
///   cut off from its key. A line is cut once it passes [`RAW_LINE_MAX`] bytes, or (after
///   redaction) [`RAW_LINE_MAX`] bytes of JSON-escaped text; the rest is replaced by
///   `[… <n> bytes cut]`, `n` counting the bytes left out (of the redacted text, for the
///   part cut by its escaped size).
/// - `budget` counts JSON-escaped bytes, as the text is sent: stops before a line that
///   would take the escaped text past it, but always takes the first line (at most
///   [`RAW_LINE_MAX`] escaped bytes plus the marker and line end), so `next` always moves.
/// - An unfinished last line is returned with `next` at its start and `eof` set: a later
///   read from `next` returns it again, whole, so a growing file never loses its tail.
///
/// # Errors
/// When the source fails.
pub fn read_raw(
    src: &mut impl ByteSource,
    offset: u64,
    len: u32,
    budget: usize,
) -> io::Result<RawChunk> {
    let file_len = src.len()?;
    let mut window = Window::default();
    let mut pos = offset.min(file_len);
    if pos > 0 && window.at(src, pos - 1)?.first() != Some(&b'\n') {
        pos = window.skip_line(src, pos)?;
    }
    let mut masker = LineMasker::new(pos > 0 && previous_masks(src, pos)?);
    let end = offset.saturating_add(u64::from(len));
    let mut text = String::new();
    let mut used = 0;
    let mut first = true;
    let mut eof = pos >= file_len;
    while pos < end && pos < file_len {
        let (line, next, ended) = window.line(src, pos, &mut masker)?;
        let size = escaped_len(&line);
        if !first && used + size > budget {
            break;
        }
        first = false;
        used += size;
        text.push_str(&line);
        if !ended {
            // Unfinished: read again from its start once the file grew.
            eof = true;
            break;
        }
        pos = next;
        eof = pos >= file_len;
    }
    Ok(RawChunk {
        text,
        next: pos,
        eof,
    })
}

/// Whether the line ending right before `pos` (a line start, not 0) masks the next: it
/// dangles, or it is longer than [`RAW_LINE_MAX`] (its CR not counted). Reads back at most
/// that far, in growing steps: most lines are short.
fn previous_masks(src: &mut impl ByteSource, pos: u64) -> io::Result<bool> {
    // The previous line's bytes end at its LF, `pos - 1`; its CR is allowed past the limit.
    let end = pos - 1;
    let bound = end.min(RAW_LINE_MAX as u64 + 2);
    let mut size = FIRST_READ as u64;
    loop {
        let n = size.min(bound);
        let mut buf = vec![0; usize::try_from(n).unwrap_or(usize::MAX)];
        let got = read_full(src, end - n, &mut buf)?;
        if got < buf.len() {
            // The file shrank under the read: nothing is known.
            return Ok(true);
        }
        let line = match memrchr(b'\n', &buf) {
            Some(i) => &buf[i + 1..],
            None if n == end => &buf[..],
            None if n < bound => {
                size = size.saturating_mul(2);
                continue;
            }
            // Past the limit without its start.
            None => return Ok(true),
        };
        let content = line.strip_suffix(b"\r").unwrap_or(line);
        return Ok(content.len() > RAW_LINE_MAX || dangling(&String::from_utf8_lossy(content)));
    }
}

/// How many bytes `c` takes in a JSON string (as `serde_json` writes it).
fn escaped_char_len(c: char) -> usize {
    match c {
        '"' | '\\' | '\u{8}' | '\u{c}' | '\n' | '\r' | '\t' => 2,
        c if (c as u32) < 0x20 => 6,
        c => c.len_utf8(),
    }
}

/// How many bytes `text` takes in a JSON string, quotes left out.
fn escaped_len(text: &str) -> usize {
    text.chars().map(escaped_char_len).sum()
}

/// The length in bytes of the longest prefix of `text` that takes at most `max` bytes in a
/// JSON string (always at a char boundary).
fn escaped_prefix(text: &str, max: usize) -> usize {
    let mut used = 0;
    for (i, c) in text.char_indices() {
        used += escaped_char_len(c);
        if used > max {
            return i;
        }
    }
    text.len()
}

/// The bytes last read, reused while lines lie in them.
#[derive(Default)]
struct Window {
    buf: Vec<u8>,
    /// The file offset of `buf[0]`.
    start: u64,
}

impl Window {
    /// The bytes from `pos` on that are in memory, reading a block when none are; empty at
    /// the end of the file.
    fn at(&mut self, src: &mut impl ByteSource, pos: u64) -> io::Result<&[u8]> {
        let end = self.start + self.buf.len() as u64;
        if pos < self.start || pos >= end {
            self.buf.resize(BLOCK, 0);
            let n = read_full(src, pos, &mut self.buf)?;
            self.buf.truncate(n);
            self.start = pos;
        }
        let i = usize::try_from(pos - self.start).unwrap_or(usize::MAX);
        Ok(self.buf.get(i..).unwrap_or_default())
    }

    /// The start of the line after the one holding `pos`, or the end of the file.
    fn skip_line(&mut self, src: &mut impl ByteSource, mut pos: u64) -> io::Result<u64> {
        loop {
            let bytes = self.at(src, pos)?;
            if bytes.is_empty() {
                return Ok(pos);
            }
            if let Some(i) = memchr(b'\n', bytes) {
                return Ok(pos + i as u64 + 1);
            }
            pos += bytes.len() as u64;
        }
    }

    /// The line starting at `pos`, masked by `masker` and cut, with its end; where the next
    /// starts; and whether it has a line end.
    fn line(
        &mut self,
        src: &mut impl ByteSource,
        pos: u64,
        masker: &mut LineMasker,
    ) -> io::Result<(String, u64, bool)> {
        let mut content = Vec::new();
        let mut cut = 0u64;
        let mut at = pos;
        let mut last = None;
        let mut ended = false;
        loop {
            let bytes = self.at(src, at)?;
            if bytes.is_empty() {
                break;
            }
            let (part, lf) = match memchr(b'\n', bytes) {
                Some(i) => (&bytes[..i], true),
                None => (bytes, false),
            };
            let room = RAW_LINE_MAX - content.len();
            let kept = part.len().min(room);
            content.extend_from_slice(&part[..kept]);
            cut += (part.len() - kept) as u64;
            if let Some(&b) = part.last() {
                last = Some(b);
            }
            at += part.len() as u64 + u64::from(lf);
            if lf {
                ended = true;
                break;
            }
        }
        let ending = if ended && last == Some(b'\r') {
            // The CR belongs to the line end, kept or cut.
            if cut > 0 {
                cut -= 1;
            } else {
                content.pop();
            }
            "\r\n"
        } else if ended {
            "\n"
        } else {
            ""
        };
        let mut text = masker.line(&String::from_utf8_lossy(&content)).into_owned();
        if cut > 0 {
            // Its end is not kept: whether it dangles is unknown.
            *masker = LineMasker::new(true);
        }
        // Masked first, then cut: a mask is never undone, only shortened.
        let kept = escaped_prefix(&text, RAW_LINE_MAX);
        cut += (text.len() - kept) as u64;
        text.truncate(kept);
        if cut > 0 {
            // `write!` to a String cannot fail.
            let _ = write!(text, "[… {cut} bytes cut]");
        }
        text.push_str(ending);
        Ok((text, at, ended))
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{escaped_len, escaped_prefix};

    proptest! {
        #[test]
        fn escaped_len_is_what_serde_writes(text in any::<String>(), max in 0usize..64) {
            let json = serde_json::to_string(&text).unwrap();
            prop_assert_eq!(escaped_len(&text), json.len() - 2);
            let kept = escaped_prefix(&text, max);
            prop_assert!(text.is_char_boundary(kept));
            prop_assert!(escaped_len(&text[..kept]) <= max);
            if kept < text.len() {
                let next = text[kept..].chars().next().unwrap();
                prop_assert!(escaped_len(&text[..kept + next.len_utf8()]) > max);
            }
        }
    }
}
