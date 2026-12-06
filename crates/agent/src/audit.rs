//! The agent's audit file: append-only JSON lines in `audit.jsonl`, readable only by the agent
//! (and the machine's administrators).

use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::Path;
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{Mutex, PoisonError};
use std::thread::JoinHandle;

use agent_host::private_file;

/// The audit file's name in the config directory.
pub const AUDIT_FILE: &str = "audit.jsonl";

/// How many lines may wait for the writer; a full queue blocks the caller.
const QUEUE: usize = 1024;

/// What the writer thread is asked to do.
enum Msg {
    Line(String),
    /// Answer once every line queued before this one is written.
    Sync(mpsc::Sender<()>),
}

/// The open audit file. Lines are queued and written, in order and each flushed, by a
/// dedicated thread, so a caller on the async runtime never waits for the disk (only for room
/// in the queue). The queue is drained on [`AuditLog::close`] and on drop.
pub struct AuditLog {
    queue: Mutex<Option<SyncSender<Msg>>>,
    writer: Mutex<Option<JoinHandle<()>>>,
}

impl AuditLog {
    /// Opens the file for appending, creating it private if it doesn't exist and refusing one
    /// other accounts can read, and starts its writer thread.
    ///
    /// # Errors
    /// Any I/O error, or a file readable by others.
    pub fn open(path: &Path) -> io::Result<Self> {
        match private_file::create(path, b"") {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                private_file::check(path).map_err(io::Error::other)?;
            }
            Err(e) => return Err(e),
        }
        let file = OpenOptions::new().append(true).open(path)?;
        let (tx, rx) = mpsc::sync_channel(QUEUE);
        let writer = std::thread::Builder::new()
            .name("audit".into())
            .spawn(move || write_all(file, &rx))?;
        Ok(Self {
            queue: Mutex::new(Some(tx)),
            writer: Mutex::new(Some(writer)),
        })
    }

    fn sender(&self) -> Option<SyncSender<Msg>> {
        self.queue
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Queues one line; blocks while the queue is full. A failure to write is logged; the
    /// request it records still happened.
    pub fn append(&self, line: &str) {
        let sent = self
            .sender()
            .is_some_and(|tx| tx.send(Msg::Line(line.to_owned())).is_ok());
        if !sent {
            tracing::error!("the audit file is closed; a line was not written");
        }
    }

    /// Waits until every line queued so far is written.
    pub fn sync(&self) {
        let (done, wait) = mpsc::channel();
        if self
            .sender()
            .is_some_and(|tx| tx.send(Msg::Sync(done)).is_ok())
        {
            let _ = wait.recv();
        }
    }

    /// Writes every queued line and stops the writer. Later lines are not written (each is
    /// logged as an error). Blocks until the queue is drained.
    pub fn close(&self) {
        drop(
            self.queue
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take(),
        );
        let writer = self
            .writer
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(writer) = writer
            && writer.join().is_err()
        {
            tracing::error!("the audit writer panicked");
        }
    }
}

impl Drop for AuditLog {
    fn drop(&mut self) {
        self.close();
    }
}

/// The writer thread: until every sender is gone, writes and flushes each line in order.
fn write_all(mut file: File, queue: &Receiver<Msg>) {
    for msg in queue {
        match msg {
            Msg::Line(mut line) => {
                line.push('\n');
                if let Err(e) = file.write_all(line.as_bytes()).and_then(|()| file.flush()) {
                    tracing::error!(error = %e, "cannot write the audit file");
                }
            }
            Msg::Sync(done) => {
                let _ = done.send(());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_are_appended_across_opens() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(AUDIT_FILE);
        AuditLog::open(&path).unwrap().append("{\"a\":1}");
        AuditLog::open(&path).unwrap().append("{\"b\":2}");
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "{\"a\":1}\n{\"b\":2}\n"
        );
        private_file::check(&path).unwrap();
    }

    #[test]
    fn audit_lines_arrive_in_order_and_complete() {
        const TASKS: usize = 8;
        const LINES: usize = 200;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(AUDIT_FILE);
        let log = AuditLog::open(&path).unwrap();
        std::thread::scope(|s| {
            for task in 0..TASKS {
                let log = &log;
                s.spawn(move || {
                    for n in 0..LINES {
                        log.append(&format!("{{\"task\":{task},\"n\":{n}}}"));
                    }
                });
            }
        });
        log.close();
        let text = std::fs::read_to_string(&path).unwrap();
        let mut next = [0; TASKS];
        let mut count = 0;
        for line in text.lines() {
            let v: serde_json::Value = serde_json::from_str(line).unwrap();
            let task = usize::try_from(v["task"].as_u64().unwrap()).unwrap();
            let n = usize::try_from(v["n"].as_u64().unwrap()).unwrap();
            assert_eq!(n, next[task], "task {task} out of order");
            next[task] += 1;
            count += 1;
        }
        assert_eq!(count, TASKS * LINES);
        assert_eq!(next, [LINES; TASKS]);
    }

    #[test]
    fn audit_close_drains() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(AUDIT_FILE);
        let log = AuditLog::open(&path).unwrap();
        // More than the channel holds, so the writer is still busy when close is called.
        for n in 0..3000 {
            log.append(&format!("{{\"n\":{n}}}"));
        }
        log.close();
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text.lines().count(), 3000);
        assert_eq!(text.lines().last(), Some("{\"n\":2999}"));
        // A line after close is not written (and doesn't panic).
        log.append("{\"late\":true}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
    }

    #[test]
    fn drop_drains() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(AUDIT_FILE);
        let log = AuditLog::open(&path).unwrap();
        for n in 0..100 {
            log.append(&format!("{{\"n\":{n}}}"));
        }
        drop(log);
        assert_eq!(std::fs::read_to_string(&path).unwrap().lines().count(), 100);
    }
}
