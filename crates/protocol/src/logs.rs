//! Log listing, pattern groups, timeline, search and tail.

use serde::{Deserialize, Serialize};

use crate::{FileId, GroupId, ServiceId, UnixMillis};

/// Which log of a service.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogKind {
    /// The Arma `.rpt` file.
    Rpt,
    /// The server console log (`logfile=` in `server.cfg`).
    Console,
}

/// Addresses one log file. The agent resolves it; it is never a path.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct LogRef {
    pub service: ServiceId,
    pub kind: LogKind,
    pub file: FileId,
}

/// One file in a log listing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogFileInfo {
    pub file: FileId,
    pub kind: LogKind,
    pub size: u64,
    pub modified: UnixMillis,
    /// The file the running game process writes.
    pub current: bool,
}

/// How bad an entry or a group is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Error,
    Warning,
    Info,
    /// Known noise, such as mod loading or network diagnostics.
    Noise,
    #[serde(other)]
    Unknown,
}

/// Narrows a query. Empty lists and missing bounds mean "all".
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Filter {
    pub severities: Vec<Severity>,
    pub groups: Vec<GroupId>,
    pub from: Option<UnixMillis>,
    pub to: Option<UnixMillis>,
}

/// Why a page size is out of range.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PageLimitError(pub u32);

impl std::fmt::Display for PageLimitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "page limit {} is not within 1..={}",
            self.0,
            Page::MAX_LIMIT
        )
    }
}

impl std::error::Error for PageLimitError {}

/// A page size of `1..=500`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "u32", into = "u32")]
pub struct PageLimit(u32);

impl PageLimit {
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0
    }
}

impl TryFrom<u32> for PageLimit {
    type Error = PageLimitError;
    fn try_from(n: u32) -> Result<Self, PageLimitError> {
        if (1..=Page::MAX_LIMIT).contains(&n) {
            Ok(Self(n))
        } else {
            Err(PageLimitError(n))
        }
    }
}

impl From<PageLimit> for u32 {
    fn from(limit: PageLimit) -> u32 {
        limit.0
    }
}

/// Where a page starts and how long it is.
///
/// For Timeline, Expand and Entries the cursor is an entry index: a forward cursor is the
/// first entry of the page, a backward cursor is the entry the page ends before. The Search
/// cursor stays opaque.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Page {
    #[serde(default)]
    pub cursor: Option<u64>,
    pub limit: PageLimit,
}

impl Page {
    /// The largest page.
    pub const MAX_LIMIT: u32 = 500;
}

/// Which way a timeline page extends from its cursor or anchor.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    /// The page starts at `cursor` (the start of the file without one).
    #[default]
    Forward,
    /// The page ends right before `cursor`, or at the end of the file without one.
    Backward,
}

/// A place in the file a timeline page is centred on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "anchor", rename_all = "snake_case")]
pub enum Anchor {
    /// The entry with this index. Past the last entry, the page ends at the end of the
    /// file and has no anchor row.
    Index { index: u64 },
    /// The first entry at or after this time. Past the last entry, the page ends at the end
    /// of the file and has no anchor row.
    Time { at: UnixMillis },
}

/// A text search over the raw file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchQuery {
    pub pattern: String,
    /// `pattern` is a regex; otherwise a literal.
    #[serde(default)]
    pub regex: bool,
}

/// One log entry: a timestamped line with its continuation lines, or a whole script-error block.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    /// Position in the file's entry sequence.
    pub index: u64,
    #[serde(default)]
    pub at: Option<UnixMillis>,
    pub group: GroupId,
    pub severity: Severity,
    pub text: String,
}

/// Entries that share one pattern.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatternGroup {
    pub id: GroupId,
    /// The template with placeholders, e.g. `Slow network for player name=<*>`.
    pub template: String,
    pub severity: Severity,
    /// Exact.
    pub count: u64,
    #[serde(default)]
    pub first: Option<UnixMillis>,
    #[serde(default)]
    pub last: Option<UnixMillis>,
    /// Entry index of the group's first entry.
    #[serde(default)]
    pub first_index: Option<u64>,
    /// Entry index of the group's last entry.
    #[serde(default)]
    pub last_index: Option<u64>,
    /// Counts per time bucket, oldest first, for the sparkline.
    #[serde(default)]
    pub buckets: Vec<u32>,
    #[serde(default)]
    pub samples: Vec<String>,
    /// The most common values of the template's placeholders.
    #[serde(default)]
    pub values: Vec<PlaceholderValues>,
}

/// The most common values seen at one placeholder of a pattern.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlaceholderValues {
    /// 0-based order of the `<*>` among the template's placeholders, left to right; not a token index.
    pub position: u32,
    /// The most common values, most frequent first.
    pub top: Vec<ValueCount>,
}

/// One value and how often it occurred.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValueCount {
    pub value: String,
    /// Exact when `exact`, otherwise an upper bound.
    pub count: u64,
    pub exact: bool,
}

/// A marker in the timeline.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Milestone {
    ServerStart,
    Listening,
    InBrowser,
    MissionLoaded,
    CleanShutdown,
    #[serde(other)]
    Unknown,
}

/// Where a milestone sits in the file.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MilestoneMark {
    pub milestone: Milestone,
    pub index: u64,
    #[serde(default)]
    pub at: Option<UnixMillis>,
}

/// One row of the timeline view.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "row", rename_all = "snake_case")]
pub enum TimelineRow {
    Entry {
        entry: Entry,
    },
    /// A run of consecutive entries of one group.
    Folded {
        group: GroupId,
        count: u64,
        first_index: u64,
        last_index: u64,
        #[serde(default)]
        first: Option<UnixMillis>,
        #[serde(default)]
        last: Option<UnixMillis>,
        /// The group's template, so the row needs no separate group lookup.
        #[serde(default)]
        template: Option<String>,
        #[serde(default)]
        severity: Option<Severity>,
    },
    Milestone {
        milestone: Milestone,
        index: u64,
        #[serde(default)]
        at: Option<UnixMillis>,
    },
    #[serde(other)]
    Unknown,
}

/// A page of the timeline.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimelinePage {
    pub rows: Vec<TimelineRow>,
    #[serde(default)]
    pub next: Option<u64>,
    /// Cursor for the page before this one; `None` at the start of the file.
    #[serde(default)]
    pub prev: Option<u64>,
    /// The file's first and last entry index.
    #[serde(default)]
    pub bounds: Option<(u64, u64)>,
    /// Position in `rows` of the row holding the requested anchor.
    #[serde(default)]
    pub anchor_row: Option<u32>,
}

/// A page of search hits.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchPage {
    pub hits: Vec<Entry>,
    #[serde(default)]
    pub next: Option<u64>,
    /// The hit or time limit was reached.
    #[serde(default)]
    pub truncated: bool,
}

/// Why a tail subscription ended.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum TailEnd {
    /// A newer file became the current one; resubscribe to `next`.
    Rotated {
        /// The new current file.
        next: FileId,
    },
    /// The file was deleted.
    FileGone,
    #[serde(other)]
    Unknown,
}

/// Why a log request failed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum LogError {
    /// Unknown service, or a file that isn't in the service's listing.
    NotFound,
    /// The file was deleted (Arma keeps at most ten).
    FileGone,
    BadPattern {
        message: String,
    },
    Timeout,
    /// The file can't be opened, or its index could not be built (access denied, or a
    /// failed read while indexing); asking again tries again. A read error on a file
    /// already opened for a request answers `Timeout`.
    Unreadable,
    /// The file's index isn't ready yet; ask again shortly.
    Indexing {
        /// How much of the file is indexed so far, `0..=100`.
        percent: u8,
    },
    #[serde(other)]
    Unknown,
}
