//! Dependency-direction rules for the workspace, as a pure check over a dependency list.

use std::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DepKind {
    Normal,
    Build,
    Dev,
}

#[derive(Clone, Debug)]
pub struct Dep {
    pub from: String,
    /// Package name, not a rename.
    pub to: String,
    pub kind: DepKind,
    pub to_is_workspace: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Violation {
    pub from: String,
    pub to: String,
    pub rule: &'static str,
}

impl fmt::Display for Violation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} → {}: {}", self.from, self.to, self.rule)
    }
}

/// Allowed workspace dependencies per crate.
const ALLOWED: [(&str, &[&str]); 6] = [
    ("agent-protocol", &[]),
    ("agent-core", &["agent-protocol"]),
    ("agent-host", &["agent-core", "agent-protocol"]),
    ("agent", &["agent-protocol", "agent-core", "agent-host"]),
    ("agent-test-service", &[]),
    ("xtask", &[]),
];

const RULE_LINK: &str = "workspace dependency not allowed by the architecture rules";
const RULE_UNKNOWN: &str =
    "crate is not in the architecture table, add it to the architecture rules";

fn allowed_for(krate: &str) -> Option<&'static [&'static str]> {
    ALLOWED
        .iter()
        .find(|(name, _)| *name == krate)
        .map(|(_, allowed)| *allowed)
}

/// Checks the direct dependencies of the workspace crates against the rules.
#[must_use]
pub fn check(workspace_crates: &[String], deps: &[Dep]) -> Vec<Violation> {
    let mut violations: Vec<Violation> = workspace_crates
        .iter()
        .filter(|krate| allowed_for(krate).is_none())
        .map(|krate| Violation {
            from: krate.clone(),
            to: krate.clone(),
            rule: RULE_UNKNOWN,
        })
        .collect();
    for dep in deps {
        let Some(allowed) = allowed_for(&dep.from) else {
            continue;
        };
        if dep.to_is_workspace && dep.kind != DepKind::Dev && !allowed.contains(&dep.to.as_str()) {
            violations.push(Violation {
                from: dep.from.clone(),
                to: dep.to.clone(),
                rule: RULE_LINK,
            });
        }
    }
    violations
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dep(from: &str, to: &str, kind: DepKind) -> Dep {
        Dep {
            from: from.into(),
            to: to.into(),
            kind,
            to_is_workspace: ALLOWED.iter().any(|(n, _)| *n == to),
        }
    }

    fn names() -> Vec<String> {
        ALLOWED.iter().map(|(n, _)| (*n).to_string()).collect()
    }

    #[test]
    fn full_allowed_graph_passes() {
        let deps: Vec<Dep> = ALLOWED
            .iter()
            .flat_map(|(from, to)| to.iter().map(|t| dep(from, t, DepKind::Normal)))
            .collect();
        assert_eq!(check(&names(), &deps), Vec::new());
    }

    #[test]
    fn agent_core_on_agent_host_is_a_violation() {
        let v = check(
            &names(),
            &[dep("agent-core", "agent-host", DepKind::Normal)],
        );
        assert_eq!(
            v,
            vec![Violation {
                from: "agent-core".into(),
                to: "agent-host".into(),
                rule: RULE_LINK,
            }]
        );
    }

    #[test]
    fn build_dependency_is_checked_too() {
        let v = check(
            &names(),
            &[dep("agent-protocol", "agent-core", DepKind::Build)],
        );
        assert_eq!(v.len(), 1);
    }

    #[test]
    fn dev_dependency_against_direction_is_allowed() {
        let v = check(
            &names(),
            &[dep("agent-protocol", "agent-core", DepKind::Dev)],
        );
        assert_eq!(v, Vec::new());
    }

    #[test]
    fn external_crates_are_not_restricted() {
        let v = check(&names(), &[dep("agent-protocol", "serde", DepKind::Normal)]);
        assert_eq!(v, Vec::new());
    }

    #[test]
    fn unknown_workspace_crate_is_a_violation() {
        let mut crates = names();
        crates.push("agent-extra".into());
        let v = check(&crates, &[]);
        assert_eq!(v.len(), 1);
        assert!(v[0].to_string().contains("agent-extra"));
    }
}
