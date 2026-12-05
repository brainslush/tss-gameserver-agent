//! What `agent discover` found: per allowlisted service, its role, log locations and ports.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use agent_protocol::ServiceId;
use serde::Deserialize;

use super::WinPath;
use crate::inference::{Inferred, Role};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawDiscovered {
    pub generated_at: String,
    #[serde(default)]
    pub services: BTreeMap<ServiceId, RawService>,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "role", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum RawService {
    Server {
        profiles_dir: String,
        rpt_glob: String,
        console_log: Option<String>,
        game_port: u16,
        query_port: u16,
    },
    HeadlessClient {
        profiles_dir: String,
        rpt_glob: String,
        connects_to_port: u16,
    },
}

/// The discovered facts about one service.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DiscoveredService {
    Server {
        profiles_dir: WinPath,
        rpt_glob: String,
        /// File name pattern with `<pid>` for the game process id.
        console_log: Option<String>,
        game_port: u16,
        query_port: u16,
    },
    HeadlessClient {
        profiles_dir: WinPath,
        rpt_glob: String,
        connects_to_port: u16,
    },
}

impl DiscoveredService {
    /// What `discovered.toml` records of an inference result.
    #[must_use]
    pub fn from_inferred(i: &Inferred) -> Self {
        match &i.role {
            Role::Server {
                game_port,
                query_port,
                console_log,
                ..
            } => Self::Server {
                profiles_dir: i.profiles_dir.clone(),
                rpt_glob: i.rpt_glob.clone(),
                console_log: console_log.clone(),
                game_port: *game_port,
                query_port: *query_port,
            },
            Role::HeadlessClient { connect_port, .. } => Self::HeadlessClient {
                profiles_dir: i.profiles_dir.clone(),
                rpt_glob: i.rpt_glob.clone(),
                connects_to_port: *connect_port,
            },
        }
    }

    /// Where the service's RPT files are.
    #[must_use]
    pub fn profiles_dir(&self) -> &WinPath {
        match self {
            Self::Server { profiles_dir, .. } | Self::HeadlessClient { profiles_dir, .. } => {
                profiles_dir
            }
        }
    }

    #[must_use]
    pub fn is_server(&self) -> bool {
        matches!(self, Self::Server { .. })
    }
}

/// Everything `discovered.toml` holds.
#[derive(Clone, Debug)]
pub struct Discovered {
    generated_at: String,
    services: BTreeMap<ServiceId, DiscoveredService>,
}

impl Discovered {
    #[must_use]
    pub fn new(generated_at: String, services: BTreeMap<ServiceId, DiscoveredService>) -> Self {
        Self {
            generated_at,
            services,
        }
    }

    #[must_use]
    pub fn generated_at(&self) -> &str {
        &self.generated_at
    }

    #[must_use]
    pub fn services(&self) -> &BTreeMap<ServiceId, DiscoveredService> {
        &self.services
    }

    /// The file `agent discover` writes: the format of `fixtures/config/discovered.toml`,
    /// services in name order.
    #[must_use]
    pub fn to_toml(&self) -> String {
        let mut lines = vec![
            "# Written by `agent discover`; do not edit.".to_owned(),
            format!("generated_at = {}", basic(&self.generated_at)),
        ];
        for (name, service) in &self.services {
            lines.push(String::new());
            lines.push(format!("[services.{}]", basic(name.as_str())));
            match service {
                DiscoveredService::Server {
                    profiles_dir,
                    rpt_glob,
                    console_log,
                    game_port,
                    query_port,
                } => {
                    lines.push("role = \"server\"".to_owned());
                    lines.push(format!("profiles_dir = {}", path(profiles_dir)));
                    lines.push(format!("rpt_glob = {}", basic(rpt_glob)));
                    if let Some(log) = console_log {
                        lines.push(format!("console_log = {}", basic(log)));
                    }
                    lines.push(format!("game_port = {game_port}"));
                    lines.push(format!("query_port = {query_port}"));
                }
                DiscoveredService::HeadlessClient {
                    profiles_dir,
                    rpt_glob,
                    connects_to_port,
                } => {
                    lines.push("role = \"headless_client\"".to_owned());
                    lines.push(format!("profiles_dir = {}", path(profiles_dir)));
                    lines.push(format!("rpt_glob = {}", basic(rpt_glob)));
                    lines.push(format!("connects_to_port = {connects_to_port}"));
                }
            }
        }
        lines.push(String::new());
        lines.join("\n")
    }
}

/// A TOML basic string: `"…"` with `\\`, `"` and control characters escaped.
fn basic(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            c if c.is_control() => {
                let _ = write!(out, "\\u{:04X}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// A path as a TOML literal string (`'C:\x'`, as in the fixture) when it can be one.
fn path(p: &WinPath) -> String {
    let s = p.as_str();
    if s.contains('\'') {
        basic(s)
    } else {
        format!("'{s}'")
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn service() -> impl Strategy<Value = DiscoveredService> {
        let dir = r"C:\\[a-z]{1,8}(\\[a-z ]{1,8}){0,3}".prop_map(|p| {
            WinPath::parse(p.trim_end()).unwrap_or_else(|_| WinPath::parse(r"C:\x").unwrap())
        });
        prop_oneof![
            (
                dir.clone(),
                proptest::option::of("[A-Za-z_]{1,8}_<pid>\\.log"),
                1..=65535u16,
                1..=65535u16
            )
                .prop_map(|(profiles_dir, console_log, game_port, query_port)| {
                    DiscoveredService::Server {
                        profiles_dir,
                        rpt_glob: "arma3server_x64_*.rpt".into(),
                        console_log,
                        game_port,
                        query_port,
                    }
                }),
            (dir, 1..=65535u16).prop_map(|(profiles_dir, connects_to_port)| {
                DiscoveredService::HeadlessClient {
                    profiles_dir,
                    rpt_glob: "arma3server_x64_*.rpt".into(),
                    connects_to_port,
                }
            }),
        ]
    }

    proptest! {
        #[test]
        fn to_toml_round_trips(
            services in proptest::collection::btree_map(
                "[A-Za-z0-9 _-]{1,20}".prop_filter_map("service id", |n| ServiceId::try_from(n.as_str()).ok()),
                service(),
                0..6,
            )
        ) {
            let d = Discovered::new("2026-12-05T10:00:00.000Z".into(), services);
            let again = Discovered::baseline(&d.to_toml()).unwrap();
            prop_assert_eq!(again.services(), d.services());
            prop_assert_eq!(again.generated_at(), d.generated_at());
        }
    }
}
