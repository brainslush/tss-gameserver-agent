//! Noise rules: the startup window, networking-diagnostics blocks and the owner's rules.

use regex::Regex;

use crate::logs::{Entry, EntryKind};

use super::config::{NoiseRule, PatternsConfig};

const DIAG_START: &str = "*** Start: Players Networking Diagnostics ***";
const DIAG_END: &str = "*** End: Players Networking Diagnostics ***";

/// Which noise group an entry belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NoiseKind {
    Startup,
    Diagnostics,
    /// The owner rule with this index.
    Rule(usize),
}

impl NoiseKind {
    /// A dense index: startup, diagnostics, then the rules.
    pub(crate) fn slot(self) -> usize {
        match self {
            Self::Startup => 0,
            Self::Diagnostics => 1,
            Self::Rule(i) => 2 + i,
        }
    }
}

/// The noise windows of one file, fed entries in order.
///
/// A diagnostics block opened by a Start line stays open until an End line: if the End line
/// never comes (a crash, a cut file), every later non-error entry is diagnostics noise.
pub(crate) struct Noise {
    startup_end: Vec<Regex>,
    rules: Vec<NoiseRule>,
    in_startup: bool,
    in_diag: bool,
}

impl Noise {
    pub(crate) fn new(config: &PatternsConfig) -> Self {
        Self {
            startup_end: config.startup_end().to_vec(),
            rules: config.noise().to_vec(),
            in_startup: true,
            in_diag: false,
        }
    }

    /// The number of noise kinds (slots).
    pub(crate) fn kinds(&self) -> usize {
        2 + self.rules.len()
    }

    pub(crate) fn template(&self, kind: NoiseKind) -> &str {
        match kind {
            NoiseKind::Startup => "Startup (mod loading)",
            NoiseKind::Diagnostics => "Networking diagnostics",
            NoiseKind::Rule(i) => &self.rules[i].name,
        }
    }

    /// Moves the windows past `entry` (whose first line is `first_line`) and returns its
    /// noise kind. An error-looking entry still moves the windows but is never noise.
    pub(crate) fn check(
        &mut self,
        entry: &Entry,
        first_line: &str,
        error: bool,
    ) -> Option<NoiseKind> {
        let diag = if first_line.starts_with(DIAG_START) {
            self.in_diag = true;
            true
        } else if first_line.starts_with(DIAG_END) {
            self.in_diag = false;
            true
        } else {
            self.in_diag
        };
        let startup = self.in_startup
            && (entry.kind == EntryKind::Header
                || !self.startup_end.iter().any(|r| r.is_match(first_line)));
        if !startup {
            self.in_startup = false;
        }
        if error {
            None
        } else if diag {
            Some(NoiseKind::Diagnostics)
        } else if startup {
            Some(NoiseKind::Startup)
        } else {
            self.rules
                .iter()
                .position(|r| r.regex.is_match(&entry.text))
                .map(NoiseKind::Rule)
        }
    }
}
