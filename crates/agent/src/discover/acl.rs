//! The permission changes `discover` makes: planned from the current DACLs, then applied.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::{Path, PathBuf};

use agent_core::config::{Discovered, DiscoveredService, WinPath};
use agent_host::sddl::{AgentAce, edit_dacl};
use agent_host::{SERVICE_NAME, Security, ServiceInfo};
use agent_protocol::ServiceId;

/// One permission change.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Change {
    GrantService(ServiceId, String),
    RevokeService(ServiceId, String),
    /// A missing profiles folder, created inheriting from its parent; its grant follows.
    CreateDir(PathBuf),
    /// `None` when the folder is created first and its DACL is only known then.
    GrantDir(PathBuf, Option<String>),
    RevokeDir(PathBuf, String),
}

impl Change {
    /// The line printed for it.
    pub(crate) fn line(&self) -> String {
        match self {
            Self::GrantService(s, _) => format!("grant {}", s.as_str()),
            Self::RevokeService(s, _) => format!("revoke {}", s.as_str()),
            Self::CreateDir(p) => format!("create {}", p.display()),
            Self::GrantDir(p, _) => format!("grant {}", p.display()),
            Self::RevokeDir(p, _) => format!("revoke {}", p.display()),
        }
    }

    /// Makes the change.
    pub(crate) fn apply(&self, security: &impl Security, sid: &str) -> io::Result<()> {
        match self {
            Self::GrantService(s, dacl) | Self::RevokeService(s, dacl) => {
                security.set_service_dacl(s, dacl)
            }
            Self::CreateDir(p) => security.create_dir(p, None),
            Self::GrantDir(p, Some(dacl)) | Self::RevokeDir(p, dacl) => {
                security.set_path_dacl(p, dacl)
            }
            Self::GrantDir(p, None) => {
                let dacl = security
                    .path_dacl(p)?
                    .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
                match edit_dacl(&dacl, sid, Some(AgentAce::Folder))
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?
                    .dacl
                {
                    Some(dacl) => security.set_path_dacl(p, &dacl),
                    None => Ok(()),
                }
            }
        }
    }
}

/// The changes in the order they are applied, and what was noticed on the way.
#[derive(Debug, Default)]
pub(crate) struct Plan {
    pub changes: Vec<Change>,
    /// The SID's ACEs left alone, one line each.
    pub kept: Vec<String>,
    /// Services whose DACL couldn't be read, so they weren't checked for revocation.
    pub unreadable: Vec<String>,
}

fn profiles_dir(d: &DiscoveredService) -> &WinPath {
    match d {
        DiscoveredService::Server { profiles_dir, .. }
        | DiscoveredService::HeadlessClient { profiles_dir, .. } => profiles_dir,
    }
}

/// Profiles folders by lowercased path (Windows paths compare ignoring case, also beyond
/// ASCII), first spelling.
fn folders(d: &Discovered) -> BTreeMap<String, PathBuf> {
    let mut out = BTreeMap::new();
    for service in d.services().values() {
        let dir = profiles_dir(service).as_str();
        out.entry(dir.to_lowercase())
            .or_insert_with(|| PathBuf::from(dir));
    }
    out
}

/// The parent of a profiles folder spelled as a [`WinPath`] (`X:\a\b`, single separators);
/// `None` for a drive root. Split by hand: off Windows, `Path` doesn't split at `\`.
fn win_parent(dir: &Path) -> Option<PathBuf> {
    let s = dir.to_str()?;
    let at = s.rfind('\\')?;
    if at + 1 == s.len() {
        return None;
    }
    // `X:\a` has the root `X:\` as its parent.
    let end = if at == 2 { 3 } else { at };
    Some(PathBuf::from(&s[..end]))
}

fn kept(plan: &mut Plan, what: &str, aces: Vec<String>) {
    plan.kept.extend(
        aces.into_iter()
            .map(|ace| format!("kept on {what}: {ace} (not an allow ACE discover manages)")),
    );
}

/// Plans the grants for `new`, and the revocations for every other service and for
/// `baseline`'s folders that `new` no longer uses.
///
/// # Errors
/// When a DACL that must be changed can't be read or understood, or when a missing profiles
/// folder's parent is missing too (discover creates no ancestors).
pub(crate) fn plan(
    security: &impl Security,
    sid: &str,
    new: &Discovered,
    baseline: &Discovered,
    services: &[ServiceInfo],
) -> Result<Plan, String> {
    let mut plan = Plan::default();
    let mut grants = Vec::new();
    for service in new.services().keys() {
        let dacl = security
            .service_dacl(service)
            .map_err(|e| format!("can't read the permissions of `{}`: {e}", service.as_str()))?;
        let edit = edit_dacl(&dacl, sid, Some(AgentAce::Service)).map_err(|e| {
            format!(
                "can't understand the permissions of `{}`: {e}",
                service.as_str()
            )
        })?;
        kept(&mut plan, service.as_str(), edit.kept);
        if let Some(dacl) = edit.dacl {
            grants.push(Change::GrantService(service.clone(), dacl));
        }
    }
    let mut dirs = Vec::new();
    let used = folders(new);
    for dir in used.values() {
        match security
            .path_dacl(dir)
            .map_err(|e| format!("can't read the permissions of {}: {e}", dir.display()))?
        {
            None => {
                // Only the profiles folder itself is created, never its ancestors.
                let parent = win_parent(dir);
                let parent_exists = match &parent {
                    Some(parent) => security
                        .path_dacl(parent)
                        .map_err(|e| {
                            format!("can't read the permissions of {}: {e}", parent.display())
                        })?
                        .is_some(),
                    None => false,
                };
                if !parent_exists {
                    return Err(format!(
                        "{} doesn't exist, so the profiles folder {} can't be created; \
                         create it or fix the service's -profiles=, then rerun discover",
                        parent.as_deref().unwrap_or(dir).display(),
                        dir.display()
                    ));
                }
                dirs.push(Change::CreateDir(dir.clone()));
                dirs.push(Change::GrantDir(dir.clone(), None));
            }
            Some(dacl) => {
                let edit = edit_dacl(&dacl, sid, Some(AgentAce::Folder)).map_err(|e| {
                    format!("can't understand the permissions of {}: {e}", dir.display())
                })?;
                kept(&mut plan, &dir.display().to_string(), edit.kept);
                if let Some(dacl) = edit.dacl {
                    dirs.push(Change::GrantDir(dir.clone(), Some(dacl)));
                }
            }
        }
    }
    let mut revokes = Vec::new();
    let names: BTreeSet<&ServiceId> = new.services().keys().collect();
    for info in services {
        if names.contains(&info.name) || info.name.as_str().eq_ignore_ascii_case(SERVICE_NAME) {
            continue;
        }
        let edit = security
            .service_dacl(&info.name)
            .map_err(|e| e.to_string())
            .and_then(|dacl| edit_dacl(&dacl, sid, None));
        match edit {
            Ok(edit) => {
                kept(&mut plan, info.name.as_str(), edit.kept);
                if let Some(dacl) = edit.dacl {
                    revokes.push(Change::RevokeService(info.name.clone(), dacl));
                }
            }
            Err(_) => plan.unreadable.push(info.name.as_str().to_owned()),
        }
    }
    for (key, dir) in folders(baseline) {
        if used.contains_key(&key) {
            continue;
        }
        let dacl = security
            .path_dacl(&dir)
            .map_err(|e| format!("can't read the permissions of {}: {e}", dir.display()))?;
        // A folder that's gone has no grant left to take back.
        let Some(dacl) = dacl else { continue };
        let edit = edit_dacl(&dacl, sid, None)
            .map_err(|e| format!("can't understand the permissions of {}: {e}", dir.display()))?;
        kept(&mut plan, &dir.display().to_string(), edit.kept);
        if let Some(dacl) = edit.dacl {
            revokes.push(Change::RevokeDir(dir, dacl));
        }
    }
    plan.changes = grants.into_iter().chain(dirs).chain(revokes).collect();
    Ok(plan)
}

/// `discovered.toml` changes, one line per service added or removed and per changed field.
pub(super) fn diff(old: &Discovered, new: &Discovered) -> Vec<String> {
    let mut out = Vec::new();
    for (name, service) in new.services() {
        match old.services().get(name) {
            None => out.push(format!("discovered.toml: + {}", name.as_str())),
            Some(before) => {
                let (a, b) = (fields(before), fields(service));
                for key in a.keys().chain(b.keys()).collect::<BTreeSet<_>>() {
                    let (x, y) = (a.get(key), b.get(key));
                    if x != y {
                        let show = |v: Option<&String>| v.map_or("none".to_owned(), Clone::clone);
                        out.push(format!(
                            "discovered.toml: ~ {}: {key} {} → {}",
                            name.as_str(),
                            show(x),
                            show(y)
                        ));
                    }
                }
            }
        }
    }
    for name in old.services().keys() {
        if !new.services().contains_key(name) {
            out.push(format!("discovered.toml: - {}", name.as_str()));
        }
    }
    out
}

fn fields(d: &DiscoveredService) -> BTreeMap<&'static str, String> {
    let mut out = BTreeMap::new();
    match d {
        DiscoveredService::Server {
            profiles_dir,
            rpt_glob,
            console_log,
            game_port,
            query_port,
        } => {
            out.insert("role", "server".to_owned());
            out.insert("profiles_dir", profiles_dir.as_str().to_owned());
            out.insert("rpt_glob", rpt_glob.clone());
            if let Some(log) = console_log {
                out.insert("console_log", log.clone());
            }
            out.insert("game_port", game_port.to_string());
            out.insert("query_port", query_port.to_string());
        }
        DiscoveredService::HeadlessClient {
            profiles_dir,
            rpt_glob,
            connects_to_port,
        } => {
            out.insert("role", "headless_client".to_owned());
            out.insert("profiles_dir", profiles_dir.as_str().to_owned());
            out.insert("rpt_glob", rpt_glob.clone());
            out.insert("connects_to_port", connects_to_port.to_string());
        }
    }
    out
}
