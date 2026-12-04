//! Which Windows services exist for the agent: include/exclude patterns over the service name.

use std::fmt;

use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use regex::{RegexBuilder, RegexSet, RegexSetBuilder};
use serde::Deserialize;

/// How the allowlist patterns are written.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchMode {
    Glob,
    Regex,
}

/// Why the allowlist could not be built.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AllowlistError {
    NoInclude,
    BadPattern { pattern: String, message: String },
}

impl fmt::Display for AllowlistError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoInclude => f.write_str("allowlist.include needs at least one pattern"),
            Self::BadPattern { pattern, message } => {
                write!(f, "allowlist pattern `{pattern}` is invalid: {message}")
            }
        }
    }
}

impl std::error::Error for AllowlistError {}

#[derive(Clone, Debug)]
enum Matcher {
    Glob(GlobSet),
    Regex(RegexSet),
}

impl Matcher {
    fn build(mode: MatchMode, patterns: &[String]) -> Result<Self, AllowlistError> {
        let bad = |pattern: &str, message: String| AllowlistError::BadPattern {
            pattern: pattern.to_owned(),
            message,
        };
        match mode {
            MatchMode::Glob => {
                let mut set = GlobSetBuilder::new();
                for p in patterns {
                    let glob = GlobBuilder::new(p)
                        .case_insensitive(true)
                        .build()
                        .map_err(|e| bad(p, e.kind().to_string()))?;
                    set.add(glob);
                }
                set.build()
                    .map(Self::Glob)
                    .map_err(|e| bad(&patterns.join(", "), e.to_string()))
            }
            MatchMode::Regex => {
                let wrapped: Vec<String> = patterns.iter().map(|p| format!("^(?:{p})$")).collect();
                for (p, w) in patterns.iter().zip(&wrapped) {
                    RegexBuilder::new(w)
                        .case_insensitive(true)
                        .build()
                        .map_err(|e| bad(p, e.to_string()))?;
                }
                RegexSetBuilder::new(&wrapped)
                    .case_insensitive(true)
                    .build()
                    .map(Self::Regex)
                    .map_err(|e| bad(&patterns.join(", "), e.to_string()))
            }
        }
    }

    fn is_match(&self, name: &str) -> bool {
        match self {
            Self::Glob(set) => set.is_match(name),
            Self::Regex(set) => set.is_match(name),
        }
    }
}

/// The compiled allowlist. A service is allowed when an `include` pattern matches its name
/// and no `exclude` pattern does; everything else doesn't exist for the agent.
#[derive(Clone, Debug)]
pub struct Allowlist {
    include: Matcher,
    exclude: Matcher,
}

impl Allowlist {
    /// Compiles the patterns; matching is case-insensitive and regexes must match the whole name.
    ///
    /// # Errors
    /// [`AllowlistError::NoInclude`] for an empty `include`, [`AllowlistError::BadPattern`]
    /// for a pattern that doesn't compile.
    pub fn new(
        mode: MatchMode,
        include: &[String],
        exclude: &[String],
    ) -> Result<Self, AllowlistError> {
        if include.is_empty() {
            return Err(AllowlistError::NoInclude);
        }
        Ok(Self {
            include: Matcher::build(mode, include)?,
            exclude: Matcher::build(mode, exclude)?,
        })
    }

    /// Whether the service with this Windows service name is allowed.
    #[must_use]
    pub fn permits(&self, service_name: &str) -> bool {
        self.include.is_match(service_name) && !self.exclude.is_match(service_name)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use proptest::prelude::*;

    use super::*;

    fn strings(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| (*s).to_owned()).collect()
    }

    fn host_services() -> Vec<String> {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../fixtures/scm/all-managed-services.txt"
        );
        std::fs::read_to_string(path)
            .unwrap()
            .lines()
            .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
            .map(|l| l.split('|').next().unwrap().trim().to_owned())
            .collect()
    }

    fn permitted(list: &Allowlist) -> BTreeSet<String> {
        host_services()
            .into_iter()
            .filter(|s| list.permits(s))
            .collect()
    }

    fn tss() -> BTreeSet<String> {
        strings(&["TSS Combat Server", "TSS-HC1", "TSS-HC2"])
            .into_iter()
            .collect()
    }

    #[test]
    fn default_glob_permits_exactly_the_tss_services() {
        let list = Allowlist::new(MatchMode::Glob, &strings(&["TSS*"]), &[]).unwrap();
        assert_eq!(permitted(&list), tss());
    }

    #[test]
    fn regex_equivalent_permits_the_same() {
        let list = Allowlist::new(MatchMode::Regex, &strings(&["TSS([ -].*)?"]), &[]).unwrap();
        assert_eq!(permitted(&list), tss());
    }

    #[test]
    fn unanchored_regex_matches_whole_names_only() {
        let list = Allowlist::new(MatchMode::Regex, &strings(&["TSS"]), &[]).unwrap();
        assert!(!list.permits("ASG-TSS-x"));
        assert!(!list.permits("TSS-HC1"));
        assert!(list.permits("tss"));
    }

    #[test]
    fn alternation_cannot_escape_the_anchors() {
        let list = Allowlist::new(MatchMode::Regex, &strings(&["TSS-HC1|ASG"]), &[]).unwrap();
        assert!(!list.permits("ASG-HC1"));
        assert!(list.permits("ASG"));
    }

    #[test]
    fn matching_is_case_insensitive() {
        let list = Allowlist::new(MatchMode::Glob, &strings(&["TSS*"]), &[]).unwrap();
        assert!(list.permits("tss-hc1"));
    }

    #[test]
    fn exclude_wins() {
        let list =
            Allowlist::new(MatchMode::Glob, &strings(&["TSS*"]), &strings(&["TSS-HC2"])).unwrap();
        assert!(!list.permits("TSS-HC2"));
        assert!(list.permits("TSS-HC1"));
    }

    #[test]
    fn empty_include_is_rejected() {
        assert_eq!(
            Allowlist::new(MatchMode::Glob, &[], &[]).unwrap_err(),
            AllowlistError::NoInclude
        );
    }

    #[test]
    fn bad_regex_is_rejected() {
        let err = Allowlist::new(MatchMode::Regex, &strings(&["TSS("]), &[]).unwrap_err();
        assert!(matches!(err, AllowlistError::BadPattern { ref pattern, .. } if pattern == "TSS("));
    }

    proptest! {
        #[test]
        fn excluded_names_are_never_permitted(name in "[A-Za-z0-9 _*?\\[\\]-]{1,30}") {
            let escaped = globset::escape(&name);
            let list = Allowlist::new(MatchMode::Glob, &strings(&["*"]), &[escaped]).unwrap();
            prop_assert!(!list.permits(&name));
        }
    }
}
