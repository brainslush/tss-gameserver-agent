//! Following one RPT: the bytes written since the last read, split into complete lines.

use std::io::{self, Read, Seek, SeekFrom};
use std::time::SystemTime;

use agent_core::rpt::{LineClock, Stamp, name_time};
use agent_core::time::to_utc;

/// A line longer than this without a line end is passed on as it is.
const MAX_PARTIAL: usize = 64 * 1024;

/// An open RPT and how far it has been read.
pub(super) struct Follow<F> {
    pub name: String,
    file: F,
    pos: u64,
    /// The last line, while it has no line end yet.
    partial: Vec<u8>,
    clock: Option<LineClock>,
    /// The host's UTC offset, for the local times in the file.
    offset: i32,
}

impl<F: Read + Seek> Follow<F> {
    pub fn new(name: String, file: F, offset: i32) -> Self {
        let clock = name_time(&name).map(LineClock::new);
        Self {
            name,
            file,
            pos: 0,
            partial: Vec::new(),
            clock,
            offset,
        }
    }

    /// The complete lines written since the last call, without their line ends.
    ///
    /// # Errors
    /// When the file can't be read.
    pub fn read_lines(&mut self) -> io::Result<Vec<String>> {
        self.file.seek(SeekFrom::Start(self.pos))?;
        let mut buf = Vec::new();
        self.file.read_to_end(&mut buf)?;
        self.pos += buf.len() as u64;
        self.partial.extend_from_slice(&buf);
        let mut lines = Vec::new();
        // One pass over the buffer, one drain at the end: linear in the bytes read.
        let mut start = 0;
        while let Some(i) = self.partial[start..].iter().position(|&b| b == b'\n') {
            let end = start + i;
            let line = &self.partial[start..end];
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            lines.push(String::from_utf8_lossy(line).into_owned());
            start = end + 1;
        }
        self.partial.drain(..start);
        if self.partial.len() > MAX_PARTIAL {
            let line = std::mem::take(&mut self.partial);
            lines.push(String::from_utf8_lossy(&line).into_owned());
        }
        Ok(lines)
    }
}

impl<F> Follow<F> {
    /// When a line with this stamp was written; `None` if the file name has no run time.
    pub fn time_of(&mut self, stamp: Stamp) -> Option<SystemTime> {
        let clock = self.clock.as_mut()?;
        Some(to_utc(clock.time(stamp), self.offset))
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    /// A file that grows between reads.
    struct Growing(std::rc::Rc<std::cell::RefCell<Vec<u8>>>, u64);

    impl Read for Growing {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let data = self.0.borrow();
            let start = usize::try_from(self.1)
                .unwrap_or(usize::MAX)
                .min(data.len());
            let n = buf.len().min(data.len() - start);
            buf[..n].copy_from_slice(&data[start..start + n]);
            self.1 += n as u64;
            Ok(n)
        }
    }

    impl Seek for Growing {
        fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
            if let SeekFrom::Start(p) = to {
                self.1 = p;
            }
            Ok(self.1)
        }
    }

    #[test]
    fn lines_split_across_reads_come_out_once() {
        let data = std::rc::Rc::new(std::cell::RefCell::new(b"a\r\nb".to_vec()));
        let mut f = Follow::new("x.rpt".into(), Growing(data.clone(), 0), 0);
        assert_eq!(f.read_lines().unwrap(), ["a"]);
        assert_eq!(f.read_lines().unwrap(), Vec::<String>::new());
        data.borrow_mut().extend_from_slice(b"c\nd\r\n");
        assert_eq!(f.read_lines().unwrap(), ["bc", "d"]);
    }

    #[test]
    fn a_large_file_is_split_in_linear_time() {
        // Several MB of RPT, as read from the start at every new run.
        let line = format!("{}\r\n", "x".repeat(78));
        let data = line.repeat(100_000);
        let mut f = Follow::new("x.rpt".into(), Cursor::new(data.into_bytes()), 0);
        let t0 = std::time::Instant::now();
        assert_eq!(f.read_lines().unwrap().len(), 100_000);
        assert!(
            t0.elapsed() < std::time::Duration::from_secs(2),
            "{:?}",
            t0.elapsed()
        );
    }

    #[test]
    fn an_endless_line_is_passed_on() {
        let long = vec![b'x'; MAX_PARTIAL + 1];
        let mut f = Follow::new("x.rpt".into(), Cursor::new(long), 0);
        assert_eq!(f.read_lines().unwrap()[0].len(), MAX_PARTIAL + 1);
    }

    #[test]
    fn invalid_utf8_is_replaced() {
        let mut f = Follow::new("x.rpt".into(), Cursor::new(b"a\xff\n".to_vec()), 0);
        assert_eq!(f.read_lines().unwrap(), ["a\u{fffd}"]);
    }
}
