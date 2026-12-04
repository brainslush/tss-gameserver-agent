//! What `agent discover` found: per allowlisted service, its role, log locations and ports.

use std::collections::BTreeMap;

use agent_protocol::ServiceId;
use serde::Deserialize;

use super::WinPath;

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
    pub(super) fn new(
        generated_at: String,
        services: BTreeMap<ServiceId, DiscoveredService>,
    ) -> Self {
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
}
