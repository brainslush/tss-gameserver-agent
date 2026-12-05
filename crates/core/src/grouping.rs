//! Instance grouping (handoff §10): a server and the headless clients that connect to its
//! game port. The config's `instances` section wins for every service it names.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use agent_protocol::{InstanceId, ServiceId};

use crate::config::{Discovered, DiscoveredService, Instance};
use crate::inference::{Inferred, Role};

/// The instances found, and what couldn't be grouped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Grouping {
    pub instances: BTreeMap<InstanceId, GroupedInstance>,
    pub warnings: Vec<GroupWarning>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupedInstance {
    pub server: ServiceId,
    pub headless: Vec<ServiceId>,
}

/// Something grouping left for a person to decide.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GroupWarning {
    /// Several servers use one game port, so their headless clients can't be assigned.
    SharedPort {
        port: u16,
        servers: Vec<ServiceId>,
        headless: Vec<ServiceId>,
    },
    /// A headless client connects to a port no server uses.
    NoServer { headless: ServiceId, port: u16 },
}

fn names(ids: &[ServiceId]) -> String {
    ids.iter()
        .map(|s| format!("`{}`", s.as_str()))
        .collect::<Vec<_>>()
        .join(", ")
}

impl fmt::Display for GroupWarning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SharedPort {
                port,
                servers,
                headless,
            } => write!(
                f,
                "servers {} all use game port {port}; add an `instances` entry to agent.toml to \
                 say which one the headless clients {} belong to",
                names(servers),
                names(headless)
            ),
            Self::NoServer { headless, port } => write!(
                f,
                "headless client `{}` connects to port {port}, which no server uses",
                headless.as_str()
            ),
        }
    }
}

/// An instance id from a service name: lower-case ASCII letters and digits, every run of
/// anything else one `-`, none at either end; `instance` if nothing is left.
#[must_use]
pub fn slug(name: &str) -> String {
    let mut out = String::new();
    for c in name.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
        } else if !out.is_empty() && !out.ends_with('-') {
            out.push('-');
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    if out.is_empty() {
        out.push_str("instance");
    }
    out
}

/// What grouping needs to know about one service.
enum Side {
    Server { game_port: u16 },
    Headless { port: u16 },
}

/// Groups services into instances: the configured ones verbatim, then each remaining server
/// with the remaining headless clients that connect to its game port.
#[must_use]
pub fn group(inferred: &[Inferred], configured: &BTreeMap<InstanceId, Instance>) -> Grouping {
    group_sides(
        inferred.iter().map(|i| {
            let side = match &i.role {
                Role::Server { game_port, .. } => Side::Server {
                    game_port: *game_port,
                },
                Role::HeadlessClient { connect_port, .. } => Side::Headless {
                    port: *connect_port,
                },
            };
            (&i.service, side)
        }),
        configured,
    )
}

/// [`group`] over what `discovered.toml` recorded.
#[must_use]
pub fn group_discovered(
    discovered: &Discovered,
    configured: &BTreeMap<InstanceId, Instance>,
) -> Grouping {
    group_sides(
        discovered.services().iter().map(|(service, d)| {
            let side = match d {
                DiscoveredService::Server { game_port, .. } => Side::Server {
                    game_port: *game_port,
                },
                DiscoveredService::HeadlessClient {
                    connects_to_port, ..
                } => Side::Headless {
                    port: *connects_to_port,
                },
            };
            (service, side)
        }),
        configured,
    )
}

fn group_sides<'a>(
    services: impl Iterator<Item = (&'a ServiceId, Side)>,
    configured: &BTreeMap<InstanceId, Instance>,
) -> Grouping {
    let mut instances = BTreeMap::new();
    let mut taken = BTreeSet::new();
    for (id, instance) in configured {
        taken.insert(instance.server().clone());
        taken.extend(instance.headless().iter().cloned());
        instances.insert(
            id.clone(),
            GroupedInstance {
                server: instance.server().clone(),
                headless: instance.headless().to_vec(),
            },
        );
    }
    let mut servers: BTreeMap<u16, Vec<ServiceId>> = BTreeMap::new();
    let mut headless: BTreeMap<u16, Vec<ServiceId>> = BTreeMap::new();
    for (service, side) in services.filter(|(s, _)| !taken.contains(*s)) {
        match side {
            Side::Server { game_port } => {
                servers.entry(game_port).or_default().push(service.clone());
            }
            Side::Headless { port } => {
                headless.entry(port).or_default().push(service.clone());
            }
        }
    }
    let mut warnings = Vec::new();
    for (port, on_port) in servers {
        let hcs = headless.remove(&port).unwrap_or_default();
        if let [server] = &on_port[..] {
            let mut id = slug(server.as_str());
            if instances.keys().any(|k: &InstanceId| k.as_str() == id) {
                id = format!("{id}-{port}");
            }
            if let Ok(id) = InstanceId::try_from(id) {
                instances.insert(
                    id,
                    GroupedInstance {
                        server: server.clone(),
                        headless: hcs,
                    },
                );
            }
        } else {
            warnings.push(GroupWarning::SharedPort {
                port,
                servers: on_port,
                headless: hcs,
            });
        }
    }
    for (port, hcs) in headless {
        warnings.extend(
            hcs.into_iter()
                .map(|h| GroupWarning::NoServer { headless: h, port }),
        );
    }
    Grouping {
        instances,
        warnings,
    }
}
