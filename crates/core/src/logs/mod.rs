//! Log files and their entries: which files a service has, resolving a page's file id, the
//! streaming entry parser and redaction (design: `2026-12-05-g10-logs-design.md`).

pub mod addressing;
pub mod entry;
pub mod reader;
pub mod redact;

pub use addressing::{GameRun, Listed, LogFile, LogSource};
pub use entry::{Entry, EntryKind, MAX_TEXT, ScriptError};
pub use reader::{EntryParser, MAX_RECORD, ResumePoint};
pub use redact::redact;
