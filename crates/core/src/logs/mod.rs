//! Log files and their entries: which files a service has, resolving a page's file id, the
//! streaming entry parser and redaction (design: `2026-12-05-g10-logs-design.md`).

pub mod addressing;
pub mod entry;
pub mod queries;
pub mod reader;
pub mod redact;
pub mod search;
pub mod source;

pub use addressing::{GameRun, Listed, LogFile, LogSource};
pub use entry::{Entry, EntryKind, MAX_TEXT, ScriptError};
pub use queries::{
    NeedsScan, PlannedRow, RangeScan, TimeHit, TimelinePlan, Zone, fill_timeline, milestone_marks,
    plan_entries, plan_expand, plan_timeline, plan_timeline_around, plan_timeline_back, problems,
    problems_from_entries, problems_from_groups, resolve_time, to_wire_entry,
};
pub use reader::{EntryParser, MAX_RECORD, ResumePoint};
pub use redact::{LineMasker, dangling, redact};
pub use search::{Block, Matcher, SearchPlan, SearchTurn, plan_blocks, search_blocks};
pub use source::{ByteSource, MemSource, RAW_LINE_MAX, RawChunk, Updater, read_entries, read_raw};

/// The most text one answer carries, leaving room in a WebSocket frame for the envelope.
pub const FRAME_BUDGET: usize = 960 * 1024;
