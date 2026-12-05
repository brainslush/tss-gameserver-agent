//! The agent's audit file: append-only JSON lines in `audit.jsonl`, readable only by the agent
//! (and the machine's administrators).

use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::Path;
use std::sync::{Mutex, PoisonError};

use agent_host::private_file;

/// The audit file's name in the config directory.
pub const AUDIT_FILE: &str = "audit.jsonl";

/// The open audit file.
pub struct AuditLog {
    file: Mutex<File>,
}

impl AuditLog {
    /// Opens the file for appending; creates it private if it doesn't exist, and refuses one
    /// other accounts can read.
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
        Ok(Self {
            file: Mutex::new(file),
        })
    }

    /// Appends one line. A failure is logged; the request it records still happened.
    pub fn append(&self, line: &str) {
        let mut file = self.file.lock().unwrap_or_else(PoisonError::into_inner);
        if let Err(e) = writeln!(file, "{line}").and_then(|()| file.flush()) {
            tracing::error!(error = %e, "cannot write the audit file");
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
}
