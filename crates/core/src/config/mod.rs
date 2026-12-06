//! The agent's config: `agent.toml` (the owner's) and `discovered.toml` (written by
//! `agent discover`), parsed into one checked [`Config`].

mod agent;
mod discovered;
mod winpath;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use agent_protocol::{InstanceId, ServiceId};
use regex::Regex;

use crate::patterns::{BadPatternValue, DrainParams, NoiseRule, PatternsConfig};

pub use discovered::{Discovered, DiscoveredService};
pub use winpath::WinPath;

use crate::{Allowlist, AllowlistError};
use agent::RawAgent;
use discovered::{RawDiscovered, RawService};

/// The owner's file.
pub const AGENT_FILE: &str = "agent.toml";
/// The file `agent discover` writes.
pub const DISCOVERED_FILE: &str = "discovered.toml";

/// One game instance from `agent.toml`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Instance {
    label: String,
    server: ServiceId,
    headless: Vec<ServiceId>,
}

impl Instance {
    #[must_use]
    pub fn label(&self) -> &str {
        &self.label
    }

    #[must_use]
    pub fn server(&self) -> &ServiceId {
        &self.server
    }

    #[must_use]
    pub fn headless(&self) -> &[ServiceId] {
        &self.headless
    }
}

/// The follower's interval when `agent.toml` doesn't set one.
pub const DEFAULT_FOLLOW_INTERVAL: Duration = Duration::from_millis(250);
/// The range `follow_interval_ms` must be in.
const FOLLOW_INTERVAL_MS: std::ops::RangeInclusive<u64> = 50..=5000;

/// The log index memory cap when `agent.toml` doesn't set one, in MiB.
pub const DEFAULT_LOGS_MEMORY_MIB: u64 = 1024;
/// The range `[logs] memory_mib` must be in.
const LOGS_MEMORY_MIB: std::ops::RangeInclusive<u64> = 64..=65_536;

/// The checked `[logs]` section: how the agent serves logs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LogsConfig {
    memory_bytes: usize,
}

impl LogsConfig {
    /// The cap on the memory of all log indexes together, in bytes (`memory_mib`). Over it,
    /// old files' indexes are dropped and current ones turn sparse.
    #[must_use]
    pub fn memory_bytes(self) -> usize {
        self.memory_bytes
    }
}

impl Default for LogsConfig {
    fn default() -> Self {
        Self {
            memory_bytes: mib_to_bytes(DEFAULT_LOGS_MEMORY_MIB),
        }
    }
}

fn mib_to_bytes(mib: u64) -> usize {
    usize::try_from(mib.saturating_mul(1024 * 1024)).unwrap_or(usize::MAX)
}

/// How much the agent writes to its own log (`[log] level`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum LogLevel {
    Error,
    Warn,
    #[default]
    Info,
    Debug,
}

impl LogLevel {
    /// The accepted spellings, for messages.
    const ALLOWED: &'static str = "error, warn, info, debug";

    fn parse(text: &str) -> Option<Self> {
        match text {
            "error" => Some(Self::Error),
            "warn" => Some(Self::Warn),
            "info" => Some(Self::Info),
            "debug" => Some(Self::Debug),
            _ => None,
        }
    }
}

/// Which site URLs the config accepts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SitePolicy {
    /// The production rule: `https` only.
    HttpsOnly,
    /// `agent run --mock`: `http` or `https`, but only to this machine, so a fake host can never
    /// push fake states to a real page.
    LoopbackOnly,
}

/// How many control actions are accepted per minute.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RateLimits {
    per_service_per_minute: u32,
    global_per_minute: u32,
}

impl RateLimits {
    #[must_use]
    pub fn per_service_per_minute(self) -> u32 {
        self.per_service_per_minute
    }

    #[must_use]
    pub fn global_per_minute(self) -> u32 {
        self.global_per_minute
    }
}

/// One thing wrong with the config. All of them are reported together.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Problem {
    SiteNotHttps,
    /// Mock mode: the site isn't `localhost`, `127.0.0.1` or `[::1]`.
    SiteNotLoopback,
    BadFollowInterval,
    BadSiteUrl {
        message: String,
    },
    BadRateLimit {
        field: &'static str,
    },
    /// A `[patterns]` regex that doesn't compile; `key` names it, e.g. `patterns.noise[0].regex`.
    BadPatternRegex {
        key: String,
        message: String,
    },
    /// A `[patterns]` number outside its range.
    BadPatternValue {
        field: &'static str,
    },
    /// A `[logs]` number outside its range.
    BadLogsValue {
        field: &'static str,
    },
    /// `[log] level` is not one of the allowed names.
    BadLogLevel {
        value: String,
    },
    Allowlist(AllowlistError),
    /// A service named in `used_in` ("instance" or "discovered") that the allowlist doesn't permit.
    NotPermitted {
        service: ServiceId,
        used_in: &'static str,
    },
    InTwoInstances {
        service: ServiceId,
    },
    ServerIsNotAServer {
        instance: InstanceId,
        service: ServiceId,
    },
    BadPath {
        service: ServiceId,
        path: String,
    },
}

impl fmt::Display for Problem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SiteNotHttps => f.write_str("site_url must use https"),
            Self::SiteNotLoopback => f.write_str(
                "with --mock, site_url must be on this machine (localhost, 127.0.0.1 or [::1])",
            ),
            Self::BadFollowInterval => write!(
                f,
                "follow_interval_ms must be between {} and {}",
                FOLLOW_INTERVAL_MS.start(),
                FOLLOW_INTERVAL_MS.end()
            ),
            Self::BadSiteUrl { message } => write!(f, "site_url is invalid: {message}"),
            Self::BadRateLimit { field } => write!(f, "rate_limits.{field} must be at least 1"),
            Self::BadPatternRegex { key, message } => {
                write!(f, "{key} is not a valid regex: {message}")
            }
            Self::BadPatternValue { field } => write!(f, "patterns.{field} is out of range"),
            Self::BadLogsValue { field } => write!(
                f,
                "logs.{field} must be between {} and {}",
                LOGS_MEMORY_MIB.start(),
                LOGS_MEMORY_MIB.end()
            ),
            Self::BadLogLevel { value } => write!(
                f,
                "log.level `{value}` is not one of: {}",
                LogLevel::ALLOWED
            ),
            Self::Allowlist(e) => e.fmt(f),
            Self::NotPermitted { service, used_in } => write!(
                f,
                "service `{service}` ({used_in}) is not permitted by the allowlist"
            ),
            Self::InTwoInstances { service } => {
                write!(f, "service `{service}` is in more than one instance")
            }
            Self::ServerIsNotAServer { instance, service } => write!(
                f,
                "instance `{instance}`: server `{service}` was discovered as a headless client"
            ),
            Self::BadPath { service, path } => write!(
                f,
                "service `{service}`: `{path}` is not an absolute Windows path without . or .."
            ),
        }
    }
}

/// Why the config could not be loaded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConfigError {
    Io { file: PathBuf, message: String },
    Toml { file: &'static str, message: String },
    Invalid(Vec<Problem>),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { file, message } => write!(f, "cannot read {}: {message}", file.display()),
            Self::Toml { file, message } => write!(f, "{file}: {message}"),
            Self::Invalid(problems) => {
                f.write_str("the config has problems:")?;
                for p in problems {
                    write!(f, "\n  - {p}")?;
                }
                Ok(())
            }
        }
    }
}

impl std::error::Error for ConfigError {}

/// The checked config. Only [`Config::parse`] and [`Config::load`] create one.
/// `agent.toml` alone, as `agent discover` reads it (`discovered.toml` is what it writes).
#[derive(Clone, Debug)]
pub struct AgentConfig {
    config: Config,
    text: String,
}

impl AgentConfig {
    /// Reads `agent.toml` from `dir`.
    ///
    /// # Errors
    /// As [`AgentConfig::parse`], or [`ConfigError::Io`].
    pub fn load(dir: &Path) -> Result<Self, ConfigError> {
        let file = dir.join(AGENT_FILE);
        let text = std::fs::read_to_string(&file).map_err(|e| ConfigError::Io {
            file,
            message: e.to_string(),
        })?;
        Self::parse(&text)
    }

    /// Parses `agent.toml` with exactly the checks [`Config`] applies to that file.
    ///
    /// # Errors
    /// [`ConfigError::Toml`] or [`ConfigError::Invalid`].
    pub fn parse(text: &str) -> Result<Self, ConfigError> {
        let config = Config::parse_with(text, None, SitePolicy::HttpsOnly)?;
        Ok(Self {
            config,
            text: text.to_owned(),
        })
    }

    #[must_use]
    pub fn allowlist(&self) -> &Allowlist {
        self.config.allowlist()
    }

    #[must_use]
    pub fn instances(&self) -> &BTreeMap<InstanceId, Instance> {
        self.config.instances()
    }

    /// The file as read, for checking a new `discovered.toml` against it.
    #[must_use]
    pub fn text(&self) -> &str {
        &self.text
    }
}

impl Discovered {
    /// Reads a `discovered.toml` only as the record of what the last run granted: its syntax
    /// and paths are checked, not the allowlist or the instances.
    ///
    /// # Errors
    /// [`ConfigError::Toml`], or [`ConfigError::Invalid`] for unusable paths.
    pub fn baseline(text: &str) -> Result<Self, ConfigError> {
        let raw: RawDiscovered = toml::from_str(text).map_err(|e| ConfigError::Toml {
            file: DISCOVERED_FILE,
            message: e.to_string(),
        })?;
        let mut problems = Vec::new();
        let discovered = convert_discovered(raw, &mut problems);
        if problems.is_empty() {
            Ok(discovered)
        } else {
            Err(ConfigError::Invalid(problems))
        }
    }
}

#[derive(Clone, Debug)]
pub struct Config {
    site_url: url::Url,
    site_host: String,
    allowlist: Allowlist,
    instances: BTreeMap<InstanceId, Instance>,
    rate_limits: RateLimits,
    follow_interval: Duration,
    patterns: PatternsConfig,
    logs: LogsConfig,
    log_level: LogLevel,
    discovered: Option<Discovered>,
}

impl Config {
    /// Reads `agent.toml` and, if it exists, `discovered.toml` from `dir`.
    ///
    /// # Errors
    /// See [`ConfigError`].
    pub fn load(dir: &Path) -> Result<Self, ConfigError> {
        Self::load_with(dir, SitePolicy::HttpsOnly)
    }

    /// [`Config::load`] with a site policy.
    ///
    /// # Errors
    /// See [`ConfigError`].
    pub fn load_with(dir: &Path, policy: SitePolicy) -> Result<Self, ConfigError> {
        let read = |name: &str| {
            let file = dir.join(name);
            std::fs::read_to_string(&file).map_err(|e| (file, e))
        };
        let agent = read(AGENT_FILE).map_err(|(file, e)| ConfigError::Io {
            file,
            message: e.to_string(),
        })?;
        let discovered = match read(DISCOVERED_FILE) {
            Ok(text) => Some(text),
            Err((_, e)) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err((file, e)) => {
                return Err(ConfigError::Io {
                    file,
                    message: e.to_string(),
                });
            }
        };
        Self::parse_with(&agent, discovered.as_deref(), policy)
    }

    /// Parses and checks both files' contents; `discovered` is `None` before the first discovery.
    ///
    /// # Errors
    /// [`ConfigError::Toml`] for syntax and unknown keys, [`ConfigError::Invalid`] with every
    /// problem found otherwise.
    pub fn parse(agent: &str, discovered: Option<&str>) -> Result<Self, ConfigError> {
        Self::parse_with(agent, discovered, SitePolicy::HttpsOnly)
    }

    /// [`Config::parse`] with a site policy.
    ///
    /// # Errors
    /// As [`Config::parse`].
    pub fn parse_with(
        agent: &str,
        discovered: Option<&str>,
        policy: SitePolicy,
    ) -> Result<Self, ConfigError> {
        let raw: RawAgent = toml::from_str(agent).map_err(|e| ConfigError::Toml {
            file: AGENT_FILE,
            message: e.to_string(),
        })?;
        let raw_discovered: Option<RawDiscovered> = discovered
            .map(|text| {
                toml::from_str(text).map_err(|e| ConfigError::Toml {
                    file: DISCOVERED_FILE,
                    message: e.to_string(),
                })
            })
            .transpose()?;

        let mut problems = Vec::new();
        let site_url = parse_site(&raw.site_url, policy, &mut problems);
        let follow_interval = match raw.follow_interval_ms {
            None => DEFAULT_FOLLOW_INTERVAL,
            Some(ms) if FOLLOW_INTERVAL_MS.contains(&ms) => Duration::from_millis(ms),
            Some(_) => {
                problems.push(Problem::BadFollowInterval);
                DEFAULT_FOLLOW_INTERVAL
            }
        };
        let rate_limits = parse_rate_limits(&raw.rate_limits, &mut problems);
        let patterns = parse_patterns(raw.patterns, &mut problems);
        let logs = parse_logs(&raw.logs, &mut problems);
        let log_level = parse_log_level(&raw.log, &mut problems);
        let allowlist = Allowlist::new(
            raw.allowlist.mode,
            &raw.allowlist.include,
            &raw.allowlist.exclude,
        )
        .map_err(|e| problems.push(Problem::Allowlist(e)))
        .ok();
        let discovered = raw_discovered.map(|d| convert_discovered(d, &mut problems));
        let instances = convert_instances(
            raw.instances,
            allowlist.as_ref(),
            discovered.as_ref(),
            &mut problems,
        );

        if let (Some(list), Some(d)) = (&allowlist, &discovered) {
            for service in d.services().keys() {
                if !list.permits(service.as_str()) {
                    problems.push(Problem::NotPermitted {
                        service: service.clone(),
                        used_in: "discovered",
                    });
                }
            }
        }

        match (site_url, allowlist) {
            (Some((site_host, site_url)), Some(allowlist)) if problems.is_empty() => Ok(Self {
                site_url,
                site_host,
                allowlist,
                instances,
                rate_limits,
                follow_interval,
                patterns,
                logs,
                log_level,
                discovered,
            }),
            _ => Err(ConfigError::Invalid(problems)),
        }
    }

    #[must_use]
    pub fn site_url(&self) -> &url::Url {
        &self.site_url
    }

    /// The site's host name, lowercased; part of the signed handshake payload.
    #[must_use]
    pub fn site_host(&self) -> &str {
        &self.site_host
    }

    #[must_use]
    pub fn allowlist(&self) -> &Allowlist {
        &self.allowlist
    }

    #[must_use]
    pub fn instances(&self) -> &BTreeMap<InstanceId, Instance> {
        &self.instances
    }

    #[must_use]
    pub fn rate_limits(&self) -> RateLimits {
        self.rate_limits
    }

    /// How often the log follower reads new lines.
    #[must_use]
    pub fn follow_interval(&self) -> Duration {
        self.follow_interval
    }

    /// The log pattern engine's settings; defaults when `[patterns]` is absent.
    #[must_use]
    pub fn patterns(&self) -> &PatternsConfig {
        &self.patterns
    }

    /// How logs are served; defaults when `[logs]` is absent.
    #[must_use]
    pub fn logs(&self) -> &LogsConfig {
        &self.logs
    }

    /// How much the agent logs; `Info` when `[log]` is absent.
    #[must_use]
    pub fn log_level(&self) -> LogLevel {
        self.log_level
    }

    /// `None` until `agent discover` has run.
    #[must_use]
    pub fn discovered(&self) -> Option<&Discovered> {
        self.discovered.as_ref()
    }
}

fn parse_site(
    text: &str,
    policy: SitePolicy,
    problems: &mut Vec<Problem>,
) -> Option<(String, url::Url)> {
    let url = url::Url::parse(text)
        .map_err(|e| {
            problems.push(Problem::BadSiteUrl {
                message: e.to_string(),
            });
        })
        .ok()?;
    match policy {
        SitePolicy::HttpsOnly if url.scheme() != "https" => {
            problems.push(Problem::SiteNotHttps);
            return None;
        }
        SitePolicy::LoopbackOnly => {
            let loopback = match url.host() {
                Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
                Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
                Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
                None => false,
            };
            if !matches!(url.scheme(), "http" | "https") || !loopback {
                problems.push(Problem::SiteNotLoopback);
                return None;
            }
        }
        SitePolicy::HttpsOnly => {}
    }
    let Some(host) = url.host_str() else {
        problems.push(Problem::BadSiteUrl {
            message: "no host".into(),
        });
        return None;
    };
    Some((host.to_ascii_lowercase(), url))
}

fn parse_rate_limits(raw: &agent::RawRateLimits, problems: &mut Vec<Problem>) -> RateLimits {
    for (field, value) in [
        ("per_service_per_minute", raw.per_service_per_minute),
        ("global_per_minute", raw.global_per_minute),
    ] {
        if value == 0 {
            problems.push(Problem::BadRateLimit { field });
        }
    }
    RateLimits {
        per_service_per_minute: raw.per_service_per_minute,
        global_per_minute: raw.global_per_minute,
    }
}

fn parse_logs(raw: &agent::RawLogs, problems: &mut Vec<Problem>) -> LogsConfig {
    match raw.memory_mib {
        None => LogsConfig::default(),
        Some(mib) if LOGS_MEMORY_MIB.contains(&mib) => LogsConfig {
            memory_bytes: mib_to_bytes(mib),
        },
        Some(_) => {
            problems.push(Problem::BadLogsValue {
                field: "memory_mib",
            });
            LogsConfig::default()
        }
    }
}

fn parse_log_level(raw: &agent::RawLog, problems: &mut Vec<Problem>) -> LogLevel {
    let Some(text) = &raw.level else {
        return LogLevel::default();
    };
    LogLevel::parse(text).unwrap_or_else(|| {
        problems.push(Problem::BadLogLevel {
            value: text.clone(),
        });
        LogLevel::default()
    })
}

fn parse_patterns(raw: agent::RawPatterns, problems: &mut Vec<Problem>) -> PatternsConfig {
    use crate::patterns::config::{
        check_depth, check_max_children, check_max_groups, check_memory_bytes, check_similarity,
    };

    /// `checked`'s value, or `default` with a problem.
    fn or_default<T>(
        checked: Result<T, BadPatternValue>,
        default: T,
        problems: &mut Vec<Problem>,
    ) -> T {
        checked.unwrap_or_else(|e| {
            problems.push(Problem::BadPatternValue { field: e.field() });
            default
        })
    }

    let defaults = PatternsConfig::default();
    let d = defaults.drain();
    let similarity = raw.similarity.unwrap_or(d.similarity());
    let similarity = or_default(check_similarity(similarity), d.similarity(), problems);
    let depth = raw.depth.unwrap_or(d.depth());
    let depth = or_default(check_depth(depth), d.depth(), problems);
    let max_children = raw.max_children.unwrap_or(d.max_children());
    let max_children = or_default(check_max_children(max_children), d.max_children(), problems);
    let max_groups = raw.max_groups.unwrap_or(defaults.max_groups());
    let max_groups = or_default(
        check_max_groups(max_groups),
        defaults.max_groups(),
        problems,
    );
    let memory_bytes = raw.memory_mib.map_or(defaults.memory_bytes(), |mib| {
        mib.saturating_mul(1024 * 1024)
    });
    let memory_bytes = or_default(
        check_memory_bytes(memory_bytes),
        defaults.memory_bytes(),
        problems,
    );

    let compile = |key: String, text: &str, problems: &mut Vec<Problem>| {
        Regex::new(text)
            .map_err(|e| {
                problems.push(Problem::BadPatternRegex {
                    key,
                    message: e.to_string(),
                });
            })
            .ok()
    };
    let startup_end = match raw.startup_end {
        None => defaults.startup_end().to_vec(),
        Some(list) => list
            .iter()
            .enumerate()
            .filter_map(|(i, text)| compile(format!("patterns.startup_end[{i}]"), text, problems))
            .collect(),
    };
    let noise = raw
        .noise
        .into_iter()
        .enumerate()
        .filter_map(|(i, rule)| {
            compile(format!("patterns.noise[{i}].regex"), &rule.regex, problems).map(|regex| {
                NoiseRule {
                    name: rule.name,
                    regex,
                }
            })
        })
        .collect();

    // Every value was checked above or is a default, so this cannot fail; and with a
    // problem the config is not used.
    let build = || -> Result<PatternsConfig, BadPatternValue> {
        Ok(defaults
            .with_drain(DrainParams::new(similarity, depth, max_children)?)
            .with_max_groups(max_groups)?
            .with_memory_bytes(memory_bytes)?
            .with_startup_end(startup_end)
            .with_noise(noise))
    };
    build().unwrap_or_default()
}

fn convert_instances(
    raw: BTreeMap<InstanceId, agent::RawInstance>,
    allowlist: Option<&Allowlist>,
    discovered: Option<&Discovered>,
    problems: &mut Vec<Problem>,
) -> BTreeMap<InstanceId, Instance> {
    let mut seen = BTreeSet::new();
    let mut instances = BTreeMap::new();
    for (id, inst) in raw {
        for service in std::iter::once(&inst.server).chain(&inst.headless) {
            if let Some(list) = allowlist
                && !list.permits(service.as_str())
            {
                problems.push(Problem::NotPermitted {
                    service: service.clone(),
                    used_in: "instance",
                });
            }
            if !seen.insert(service.clone()) {
                problems.push(Problem::InTwoInstances {
                    service: service.clone(),
                });
            }
        }
        if let Some(found) = discovered.and_then(|d| d.services().get(&inst.server))
            && !found.is_server()
        {
            problems.push(Problem::ServerIsNotAServer {
                instance: id.clone(),
                service: inst.server.clone(),
            });
        }
        instances.insert(
            id,
            Instance {
                label: inst.label,
                server: inst.server,
                headless: inst.headless,
            },
        );
    }
    instances
}

fn convert_discovered(raw: RawDiscovered, problems: &mut Vec<Problem>) -> Discovered {
    let mut services = BTreeMap::new();
    for (service, raw_service) in raw.services {
        let path = |p: String, problems: &mut Vec<Problem>| {
            WinPath::parse(&p)
                .map_err(|path| {
                    problems.push(Problem::BadPath {
                        service: service.clone(),
                        path,
                    });
                })
                .ok()
        };
        let converted = match raw_service {
            RawService::Server {
                profiles_dir,
                rpt_glob,
                console_log,
                game_port,
                query_port,
            } => path(profiles_dir, problems).map(|profiles_dir| DiscoveredService::Server {
                profiles_dir,
                rpt_glob,
                console_log,
                game_port,
                query_port,
            }),
            RawService::HeadlessClient {
                profiles_dir,
                rpt_glob,
                connects_to_port,
            } => {
                path(profiles_dir, problems).map(|profiles_dir| DiscoveredService::HeadlessClient {
                    profiles_dir,
                    rpt_glob,
                    connects_to_port,
                })
            }
        };
        if let Some(c) = converted {
            services.insert(service, c);
        }
    }
    Discovered::new(raw.generated_at, services)
}
