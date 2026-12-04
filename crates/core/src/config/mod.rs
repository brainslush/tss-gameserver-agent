//! The agent's config: `agent.toml` (the owner's) and `discovered.toml` (written by
//! `agent discover`), parsed into one checked [`Config`].

mod agent;
mod discovered;
mod winpath;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};

use agent_protocol::{InstanceId, ServiceId};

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
    BadSiteUrl {
        message: String,
    },
    BadRateLimit {
        field: &'static str,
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
            Self::BadSiteUrl { message } => write!(f, "site_url is invalid: {message}"),
            Self::BadRateLimit { field } => write!(f, "rate_limits.{field} must be at least 1"),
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
#[derive(Clone, Debug)]
pub struct Config {
    site_url: url::Url,
    site_host: String,
    allowlist: Allowlist,
    instances: BTreeMap<InstanceId, Instance>,
    rate_limits: RateLimits,
    discovered: Option<Discovered>,
}

impl Config {
    /// Reads `agent.toml` and, if it exists, `discovered.toml` from `dir`.
    ///
    /// # Errors
    /// See [`ConfigError`].
    pub fn load(dir: &Path) -> Result<Self, ConfigError> {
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
        Self::parse(&agent, discovered.as_deref())
    }

    /// Parses and checks both files' contents; `discovered` is `None` before the first discovery.
    ///
    /// # Errors
    /// [`ConfigError::Toml`] for syntax and unknown keys, [`ConfigError::Invalid`] with every
    /// problem found otherwise.
    pub fn parse(agent: &str, discovered: Option<&str>) -> Result<Self, ConfigError> {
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
        let site_url = parse_site(&raw.site_url, &mut problems);
        let rate_limits = parse_rate_limits(&raw.rate_limits, &mut problems);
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

    /// `None` until `agent discover` has run.
    #[must_use]
    pub fn discovered(&self) -> Option<&Discovered> {
        self.discovered.as_ref()
    }
}

fn parse_site(text: &str, problems: &mut Vec<Problem>) -> Option<(String, url::Url)> {
    let url = url::Url::parse(text)
        .map_err(|e| {
            problems.push(Problem::BadSiteUrl {
                message: e.to_string(),
            });
        })
        .ok()?;
    if url.scheme() != "https" {
        problems.push(Problem::SiteNotHttps);
        return None;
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
