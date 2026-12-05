//! Drift: where the host no longer matches the agent's config (spec §7).

use std::collections::BTreeSet;

use agent_protocol::{DriftWarning, ServiceId};

use crate::Allowlist;
use crate::topology::Topology;

/// One service on the host, as the service manager lists it.
#[derive(Clone, Copy, Debug)]
pub struct HostService<'a> {
    pub name: &'a str,
    /// The configured binary path and arguments; only checked for `FireDaemon.exe`.
    pub path_name: &'a str,
}

/// The warnings, grouped by kind, each kind in name order. `missing_dirs` are the watched
/// services whose profiles directory doesn't exist.
#[must_use]
pub fn drift(
    topo: &Topology,
    allowlist: &Allowlist,
    host: &[HostService<'_>],
    missing_dirs: &BTreeSet<ServiceId>,
) -> Vec<DriftWarning> {
    let new: BTreeSet<&str> = host
        .iter()
        .map(|s| s.name)
        .filter(|n| allowlist.permits(n) && !topo.knows(n))
        .collect();
    let on_host = |id: &ServiceId| host.iter().find(|s| s.name == id.as_str());
    let mut out: Vec<DriftWarning> = new
        .into_iter()
        .map(|name| DriftWarning::NewServiceMatches { name: name.into() })
        .collect();
    out.extend(
        topo.services()
            .keys()
            .filter(|s| on_host(s).is_none())
            .map(|s| DriftWarning::ServiceMissing { service: s.clone() }),
    );
    out.extend(
        missing_dirs
            .iter()
            .map(|s| DriftWarning::ProfileDirMissing { service: s.clone() }),
    );
    out.extend(
        topo.services()
            .keys()
            .filter(|s| {
                on_host(s)
                    .is_some_and(|h| !h.path_name.to_ascii_lowercase().contains("firedaemon.exe"))
            })
            .map(|s| DriftWarning::NotFireDaemon { service: s.clone() }),
    );
    out
}
