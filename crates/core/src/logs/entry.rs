//! One log entry: a timestamped line with its continuation lines, a script-error block, or
//! the RPT header.

use std::ops::Range;

use crate::time::LocalSecs;

/// The longest entry text kept, in bytes; the entry's `range` still covers all of it.
pub const MAX_TEXT: usize = 64 * 1024;

/// One entry of a log file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// Byte offsets in the file, line ends included.
    pub range: Range<u64>,
    /// The local time of its first line; `None` for the header, or before any date is known.
    pub at: Option<LocalSecs>,
    pub kind: EntryKind,
    /// The records joined with `\n`, each without its timestamp; redacted.
    pub text: String,
    /// `text` was cut at [`MAX_TEXT`].
    pub truncated: bool,
    /// The line before the entry's first byte was
    /// [`dangling`](super::redact::dangling): its first line is masked whole.
    pub follows_dangling: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EntryKind {
    /// Everything before the first timestamped line (the RPT's `=====` block).
    Header,
    /// A timestamped line and its continuation lines.
    Line,
    ScriptError(ScriptError),
}

/// An Arma script error: `Error in expression <…>`, then optionally `Error position: <…>`,
/// `Error <message>` and `File <path>..., line <n>`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScriptError {
    pub expression: String,
    pub position: Option<String>,
    /// May be empty: Arma writes a bare `Error ` for some console errors.
    pub message: String,
    pub file: Option<String>,
    pub line: Option<u32>,
}
