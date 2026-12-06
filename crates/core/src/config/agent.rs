//! The raw shape of `agent.toml`, as written by the owner.

use std::collections::BTreeMap;

use agent_protocol::{InstanceId, ServiceId};
use serde::Deserialize;

use crate::MatchMode;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawAgent {
    pub site_url: String,
    pub allowlist: RawAllowlist,
    #[serde(default)]
    pub instances: BTreeMap<InstanceId, RawInstance>,
    #[serde(default)]
    pub rate_limits: RawRateLimits,
    /// How often the log follower reads new lines, in milliseconds.
    pub follow_interval_ms: Option<u64>,
    #[serde(default)]
    pub patterns: RawPatterns,
    #[serde(default)]
    pub logs: RawLogs,
    #[serde(default)]
    pub log: RawLog,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawLog {
    /// `error`, `warn`, `info` or `debug`.
    pub level: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawLogs {
    /// The cap on all log indexes together, in MiB.
    pub memory_mib: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawPatterns {
    pub similarity: Option<f64>,
    pub depth: Option<usize>,
    pub max_children: Option<usize>,
    pub max_groups: Option<u32>,
    pub memory_mib: Option<usize>,
    pub startup_end: Option<Vec<String>>,
    #[serde(default)]
    pub noise: Vec<RawNoiseRule>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawNoiseRule {
    pub name: String,
    pub regex: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawAllowlist {
    #[serde(rename = "match")]
    pub mode: MatchMode,
    pub include: Vec<String>,
    #[serde(default)]
    pub exclude: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawInstance {
    pub label: String,
    pub server: ServiceId,
    #[serde(default)]
    pub headless: Vec<ServiceId>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub(super) struct RawRateLimits {
    pub per_service_per_minute: u32,
    pub global_per_minute: u32,
}

impl Default for RawRateLimits {
    fn default() -> Self {
        Self {
            per_service_per_minute: 6,
            global_per_minute: 20,
        }
    }
}
