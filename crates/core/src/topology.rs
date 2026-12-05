//! The services the agent watches, grouped into instances, from its config.

use std::collections::BTreeMap;

use agent_protocol::{InstanceId, ServiceId, ServiceRole};

use crate::Config;
use crate::config::DiscoveredService;
use crate::grouping::{GroupWarning, group_discovered};

/// One instance: a server and its headless clients.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TopoInstance {
    /// The configured label, else the server's name.
    pub label: String,
    pub server: ServiceId,
    pub headless: Vec<ServiceId>,
}

/// One watched service.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Watched {
    pub instance: InstanceId,
    pub role: ServiceRole,
    /// `None` when `agent discover` hasn't recorded it: its state then comes from the service
    /// manager and the process table only.
    pub discovered: Option<DiscoveredService>,
}

/// The instances and the services in them. A discovered service grouping can't place in an
/// instance is not watched and can't be controlled.
#[derive(Clone, Debug)]
pub struct Topology {
    instances: BTreeMap<InstanceId, TopoInstance>,
    services: BTreeMap<ServiceId, Watched>,
    discovered: BTreeMap<ServiceId, DiscoveredService>,
    warnings: Vec<GroupWarning>,
}

impl Topology {
    /// The configured instances, plus those grouped from `discovered.toml`.
    #[must_use]
    pub fn from_config(config: &Config) -> Self {
        let discovered = config
            .discovered()
            .map_or_else(BTreeMap::new, |d| d.services().clone());
        let (grouped, warnings) = match config.discovered() {
            Some(d) => {
                let g = group_discovered(d, config.instances());
                (g.instances, g.warnings)
            }
            None => (BTreeMap::new(), Vec::new()),
        };
        let mut instances = BTreeMap::new();
        for (id, g) in grouped {
            let label = config
                .instances()
                .get(&id)
                .map_or_else(|| g.server.as_str().to_owned(), |i| i.label().to_owned());
            instances.insert(
                id,
                TopoInstance {
                    label,
                    server: g.server,
                    headless: g.headless,
                },
            );
        }
        for (id, i) in config.instances() {
            instances.entry(id.clone()).or_insert_with(|| TopoInstance {
                label: i.label().to_owned(),
                server: i.server().clone(),
                headless: i.headless().to_vec(),
            });
        }
        let mut services = BTreeMap::new();
        for (id, i) in &instances {
            let members = std::iter::once((&i.server, ServiceRole::Server))
                .chain(i.headless.iter().map(|h| (h, ServiceRole::HeadlessClient)));
            for (service, role) in members {
                services.insert(
                    service.clone(),
                    Watched {
                        instance: id.clone(),
                        role,
                        discovered: discovered.get(service).cloned(),
                    },
                );
            }
        }
        Self {
            instances,
            services,
            discovered,
            warnings,
        }
    }

    #[must_use]
    pub fn instances(&self) -> &BTreeMap<InstanceId, TopoInstance> {
        &self.instances
    }

    #[must_use]
    pub fn services(&self) -> &BTreeMap<ServiceId, Watched> {
        &self.services
    }

    #[must_use]
    pub fn service(&self, id: &ServiceId) -> Option<&Watched> {
        self.services.get(id)
    }

    /// A watched server's game port, if discovered.
    #[must_use]
    pub fn game_port(&self, id: &ServiceId) -> Option<u16> {
        match self.service(id)?.discovered.as_ref()? {
            DiscoveredService::Server { game_port, .. } => Some(*game_port),
            DiscoveredService::HeadlessClient { .. } => None,
        }
    }

    /// A watched server's Steam query port, if discovered.
    #[must_use]
    pub fn query_port(&self, id: &ServiceId) -> Option<u16> {
        match self.service(id)?.discovered.as_ref()? {
            DiscoveredService::Server { query_port, .. } => Some(*query_port),
            DiscoveredService::HeadlessClient { .. } => None,
        }
    }

    /// Whether the config names this service: in an instance or in `discovered.toml`.
    #[must_use]
    pub fn knows(&self, name: &str) -> bool {
        self.services.keys().any(|s| s.as_str() == name)
            || self.discovered.keys().any(|s| s.as_str() == name)
    }

    /// What grouping couldn't decide; logged at startup.
    #[must_use]
    pub fn warnings(&self) -> &[GroupWarning] {
        &self.warnings
    }
}
