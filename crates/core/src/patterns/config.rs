//! The checked `[patterns]` section of `agent.toml`.
//!
//! The values are checked once, by the constructors here; config parsing goes through the
//! same checks.

use std::fmt;

use regex::Regex;

/// The fewest groups allowed: the three overflow groups. With 3 every entry goes to an
/// overflow group; the group count never passes `max_groups`.
pub const MIN_MAX_GROUPS: u32 = 3;

/// A pattern setting outside its range.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BadPatternValue {
    field: &'static str,
}

impl BadPatternValue {
    /// The setting's `agent.toml` key under `[patterns]`, e.g. `depth`.
    #[must_use]
    pub fn field(&self) -> &'static str {
        self.field
    }
}

impl fmt::Display for BadPatternValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "patterns.{} is out of range", self.field)
    }
}

impl std::error::Error for BadPatternValue {}

fn checked<T>(value: T, field: &'static str, ok: bool) -> Result<T, BadPatternValue> {
    if ok {
        Ok(value)
    } else {
        Err(BadPatternValue { field })
    }
}

/// In (0, 1].
pub(crate) fn check_similarity(v: f64) -> Result<f64, BadPatternValue> {
    checked(v, "similarity", v > 0.0 && v <= 1.0)
}

/// 3 to 16.
pub(crate) fn check_depth(v: usize) -> Result<usize, BadPatternValue> {
    checked(v, "depth", (3..=16).contains(&v))
}

/// At least 1.
pub(crate) fn check_max_children(v: usize) -> Result<usize, BadPatternValue> {
    checked(v, "max_children", v >= 1)
}

/// At least [`MIN_MAX_GROUPS`].
pub(crate) fn check_max_groups(v: u32) -> Result<u32, BadPatternValue> {
    checked(v, "max_groups", v >= MIN_MAX_GROUPS)
}

/// At least 1 byte; `agent.toml` gives it in MiB (`memory_mib`), so at least 1 MiB there.
pub(crate) fn check_memory_bytes(v: usize) -> Result<usize, BadPatternValue> {
    checked(v, "memory_mib", v >= 1)
}

/// Tuning of the Drain tree.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct DrainParams {
    similarity: f64,
    depth: usize,
    max_children: usize,
}

impl DrainParams {
    /// Checked tuning: `similarity` in (0, 1], `depth` 3 to 16, `max_children` at least 1.
    ///
    /// # Errors
    /// The first value out of range.
    pub fn new(
        similarity: f64,
        depth: usize,
        max_children: usize,
    ) -> Result<Self, BadPatternValue> {
        Ok(Self {
            similarity: check_similarity(similarity)?,
            depth: check_depth(depth)?,
            max_children: check_max_children(max_children)?,
        })
    }

    /// Minimum token similarity, in (0, 1], for a line to join a group.
    #[must_use]
    pub fn similarity(&self) -> f64 {
        self.similarity
    }

    /// Depth of the parse tree, 3 to 16.
    #[must_use]
    pub fn depth(&self) -> usize {
        self.depth
    }

    /// Most children per tree node.
    #[must_use]
    pub fn max_children(&self) -> usize {
        self.max_children
    }
}

impl Default for DrainParams {
    fn default() -> Self {
        Self {
            similarity: 0.4,
            depth: 4,
            max_children: 100,
        }
    }
}

/// A named regex whose matching lines are treated as noise.
#[derive(Clone, Debug)]
pub struct NoiseRule {
    pub name: String,
    pub regex: Regex,
}

/// Checked pattern-engine settings: [`Default`], changed by the `with_*` methods, which
/// check what config parsing checks.
#[derive(Clone, Debug)]
pub struct PatternsConfig {
    drain: DrainParams,
    max_groups: u32,
    memory_bytes: usize,
    startup_end: Vec<Regex>,
    noise: Vec<NoiseRule>,
}

pub(crate) const DEFAULT_STARTUP_END: [&str; 2] = ["^Initializing Steam server", "^sessionID: "];

impl Default for PatternsConfig {
    fn default() -> Self {
        Self {
            drain: DrainParams::default(),
            max_groups: 10_000,
            memory_bytes: 256 * 1024 * 1024,
            startup_end: DEFAULT_STARTUP_END
                .iter()
                .filter_map(|p| Regex::new(p).ok())
                .collect(),
            noise: Vec::new(),
        }
    }
}

impl PatternsConfig {
    /// With the Drain tuning `drain`.
    #[must_use]
    pub fn with_drain(mut self, drain: DrainParams) -> Self {
        self.drain = drain;
        self
    }

    /// With at most `max_groups` groups per file.
    ///
    /// # Errors
    /// If `max_groups` is below [`MIN_MAX_GROUPS`].
    pub fn with_max_groups(mut self, max_groups: u32) -> Result<Self, BadPatternValue> {
        self.max_groups = check_max_groups(max_groups)?;
        Ok(self)
    }

    /// With a per-file index budget of `memory_bytes`.
    ///
    /// # Errors
    /// If `memory_bytes` is 0.
    pub fn with_memory_bytes(mut self, memory_bytes: usize) -> Result<Self, BadPatternValue> {
        self.memory_bytes = check_memory_bytes(memory_bytes)?;
        Ok(self)
    }

    /// With the lines that end the startup phase.
    #[must_use]
    pub fn with_startup_end(mut self, startup_end: Vec<Regex>) -> Self {
        self.startup_end = startup_end;
        self
    }

    /// With the owner's noise rules.
    #[must_use]
    pub fn with_noise(mut self, noise: Vec<NoiseRule>) -> Self {
        self.noise = noise;
        self
    }

    /// The Drain tuning.
    #[must_use]
    pub fn drain(&self) -> DrainParams {
        self.drain
    }

    /// The most groups per file, overflow groups included; at least [`MIN_MAX_GROUPS`].
    #[must_use]
    pub fn max_groups(&self) -> u32 {
        self.max_groups
    }

    /// Per-file index budget. Soft: after the index goes sparse its group id array still
    /// grows, 4 bytes per entry.
    #[must_use]
    pub fn memory_bytes(&self) -> usize {
        self.memory_bytes
    }

    /// Lines matching one of these end the startup phase.
    #[must_use]
    pub fn startup_end(&self) -> &[Regex] {
        &self.startup_end
    }

    /// The owner's noise rules.
    #[must_use]
    pub fn noise(&self) -> &[NoiseRule] {
        &self.noise
    }
}
