//! `agent uninstall`: stops and deletes the service and removes the program dir; with
//! `--purge`, also takes back what `discover` granted the agent's account and deletes the
//! config dir. A missing service or dir is not an error, so a rerun converges.

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};

use agent_core::config::{AGENT_FILE, AgentConfig, DISCOVERED_FILE, Discovered};
use agent_host::service_sid::service_sid;
use agent_host::{HostBackend, SERVICE_NAME, Security, ServiceSetup};

use super::{Env, InstallError, Report, STOP_WAIT, elevated, fail};
use crate::discover::acl;

/// The running binary's new name when uninstall runs from the program dir.
const OLD_BINARY: &str = "tss-gameserver-agent.exe.old";

/// The agent's account, as `icacls` takes it.
const ACCOUNT: &str = r"NT SERVICE\tss-gameserver-agent";

/// Uninstalls the agent, in the steps of the design: elevation, stop, delete the service,
/// remove the program dir; with `purge`, revoke every grant of the agent's account (service
/// DACLs found by scanning, folders from `discovered.toml`) and, only if all succeed, delete
/// the config dir. With `dry_run`, prints `would …` lines and changes nothing. Stops at the
/// first failing step and names it.
#[must_use]
pub fn uninstall<S: Security, P: ServiceSetup, H: HostBackend>(
    env: &Env<'_, S, P>,
    host: &H,
    purge: bool,
    dry_run: bool,
) -> Report {
    let mut lines = Vec::new();
    let result = run(env, host, purge, dry_run, &mut lines);
    Report { lines, result }
}

fn run<S: Security, P: ServiceSetup, H: HostBackend>(
    env: &Env<'_, S, P>,
    host: &H,
    purge: bool,
    dry_run: bool,
    lines: &mut Vec<String>,
) -> Result<(), InstallError> {
    elevated(env.security, "uninstall", lines)?;

    let installed = env
        .setup
        .query(SERVICE_NAME)
        .map_err(|e| format!("can't read service {SERVICE_NAME}: {e}"))
        .map_err(fail("stop"))?;
    if installed.is_none() {
        lines.push(format!("skip service {SERVICE_NAME}: not installed"));
    } else if dry_run {
        lines.push(format!("would stop service {SERVICE_NAME}"));
        lines.push(format!("would delete service {SERVICE_NAME}"));
    } else {
        env.setup
            .stop(SERVICE_NAME, STOP_WAIT)
            .map_err(|e| stop_error(&e))
            .map_err(fail("stop"))?;
        lines.push(format!("stopped {SERVICE_NAME}"));
        env.setup
            .delete(SERVICE_NAME)
            .map_err(|e| format!("can't delete service {SERVICE_NAME}: {e}"))
            .map_err(fail("delete"))?;
        lines.push(format!("deleted service {SERVICE_NAME}"));
    }

    program_dir(env, dry_run, lines).map_err(fail("program dir"))?;

    if purge {
        revoke_and_delete(env, host, dry_run, lines)
    } else {
        let kept = if dry_run { "would keep" } else { "kept" };
        lines.push(format!(
            "{kept} {} (agent.toml, discovered.toml, the key, the audit file and logs) and \
             the permissions discover granted; uninstall --purge removes them",
            env.config_dir.display()
        ));
        Ok(())
    }
}

fn stop_error(e: &io::Error) -> String {
    if e.kind() == io::ErrorKind::TimedOut {
        format!(
            "{SERVICE_NAME} didn't stop within {} s; nothing was deleted, rerun uninstall",
            STOP_WAIT.as_secs()
        )
    } else {
        format!("can't stop {SERVICE_NAME}: {e}")
    }
}

/// Removes the program dir. When the running binary is in it, removes everything else,
/// renames the binary to [`OLD_BINARY`] and tells the admin to delete the dir by hand.
fn program_dir<S: Security, P: ServiceSetup>(
    env: &Env<'_, S, P>,
    dry_run: bool,
    lines: &mut Vec<String>,
) -> Result<(), String> {
    let dir = env.program_dir;
    let would = if dry_run { "would " } else { "" };
    if !dir.exists() {
        lines.push(format!("skip {}: doesn't exist", dir.display()));
        return Ok(());
    }
    let Some(running) = running_in(env.exe, dir) else {
        if !dry_run {
            std::fs::remove_dir_all(dir)
                .map_err(|e| format!("can't remove {}: {e}", dir.display()))?;
        }
        lines.push(format!("{would}remove {}", dir.display()));
        return Ok(());
    };
    let old = dir.join(OLD_BINARY);
    let entries =
        std::fs::read_dir(dir).map_err(|e| format!("can't read {}: {e}", dir.display()))?;
    for entry in entries {
        let path = entry
            .map_err(|e| format!("can't read {}: {e}", dir.display()))?
            .path();
        if path == running {
            continue;
        }
        if !dry_run {
            remove(&path).map_err(|e| format!("can't remove {}: {e}", path.display()))?;
        }
        lines.push(format!("{would}remove {}", path.display()));
    }
    if running != old {
        if !dry_run {
            std::fs::rename(&running, &old).map_err(|e| {
                format!(
                    "can't rename {} to {}: {e}",
                    running.display(),
                    old.display()
                )
            })?;
        }
        lines.push(format!(
            "{would}rename the running {} to {}",
            running.display(),
            old.display()
        ));
    }
    lines.push(format!(
        "{would}delete {} by hand after this prompt closes",
        dir.display()
    ));
    Ok(())
}

/// The running binary's path in `dir` (as `dir`'s entry), if it runs from there.
fn running_in(exe: &Path, dir: &Path) -> Option<PathBuf> {
    let exe = std::fs::canonicalize(exe).ok()?;
    let dir_canonical = std::fs::canonicalize(dir).ok()?;
    let same = |a: &Path, b: &Path| {
        if cfg!(windows) {
            a.to_string_lossy().to_lowercase() == b.to_string_lossy().to_lowercase()
        } else {
            a == b
        }
    };
    let name = exe.file_name()?;
    same(exe.parent()?, &dir_canonical).then(|| dir.join(name))
}

fn remove(path: &Path) -> io::Result<()> {
    if std::fs::symlink_metadata(path)?.is_dir() {
        std::fs::remove_dir_all(path)
    } else {
        std::fs::remove_file(path)
    }
}

/// What `discovered.toml` gave.
enum Baseline {
    Read(Discovered),
    Missing,
    /// Present but unreadable or not understood: it must survive the purge.
    Unreadable(String),
}

fn read_baseline(file: &Path) -> Baseline {
    match std::fs::read_to_string(file) {
        Ok(text) => match Discovered::baseline(&text) {
            Ok(d) => Baseline::Read(d),
            // The parser's message quotes the file; name no contents.
            Err(_) => Baseline::Unreadable("not a valid discovered.toml".to_owned()),
        },
        Err(e) if e.kind() == io::ErrorKind::NotFound => Baseline::Missing,
        Err(e) => Baseline::Unreadable(e.to_string()),
    }
}

/// Revokes every grant of the agent's account, then deletes the config dir if all were
/// revoked. On a failure, when `discovered.toml` is there but can't be read, or when a
/// service the agent could have been granted on can't be read (see [`blocking`]), prints
/// what wasn't applied and keeps the config dir, so `discovered.toml` is there for a rerun.
/// A dry run prints the same and fails the same way, changing nothing.
fn revoke_and_delete<S: Security, P: ServiceSetup, H: HostBackend>(
    env: &Env<'_, S, P>,
    host: &H,
    dry_run: bool,
    lines: &mut Vec<String>,
) -> Result<(), InstallError> {
    let none = || Discovered::new(String::new(), BTreeMap::new());
    let file = env.config_dir.join(DISCOVERED_FILE);
    // Service grants are found by scanning in every case.
    let (baseline, unreadable) = load_baseline(&file, lines);
    let listing = host
        .service_listing()
        .map_err(|e| format!("can't list the services: {e}"))
        .map_err(fail("revoke"))?;
    let sid = service_sid(SERVICE_NAME);
    let plan = acl::plan(env.security, &sid, &none(), &baseline, &listing.services)
        .map_err(fail("revoke"))?;
    lines.extend(plan.kept.iter().cloned());
    let blocking = blocking(
        env.config_dir,
        &baseline,
        listing.unreadable.iter().chain(&plan.unreadable),
        lines,
    );
    // Every unreadable service is printed: those that block the purge one by one, the
    // others as skipped.
    for name in &blocking {
        lines.push(format!("can't read {name} (not revoked; blocks the purge)"));
    }
    skipped(
        lines,
        "whose name or config can't be read (not checked)",
        &listing.unreadable,
        &blocking,
    );
    skipped(
        lines,
        "whose permissions can't be read (not revoked)",
        &plan.unreadable,
        &blocking,
    );
    let config_dir = env.config_dir.display();
    let keep = keep_reasons(env.config_dir, &file, unreadable, &blocking);
    if dry_run {
        lines.extend(plan.changes.iter().map(|c| format!("would {}", c.line())));
        if !keep.is_empty() {
            return Err(kept(keep, lines, "would not "));
        }
        if env.config_dir.exists() {
            lines.push(format!("would delete {config_dir}"));
        }
        return Ok(());
    }
    let count = plan.changes.len();
    for (i, change) in plan.changes.iter().enumerate() {
        if let Err(e) = change.apply(env.security, &sid) {
            lines.push(format!("failed: {}: {e}", change.line()));
            lines.extend(
                plan.changes[i + 1..]
                    .iter()
                    .map(|c| format!("not applied: {}", c.line())),
            );
            lines.push(format!(
                "not applied: delete {config_dir} (kept with discovered.toml); rerun \
                 uninstall --purge"
            ));
            return Err(InstallError::Step {
                step: "revoke",
                message: format!("{i} of {count} permission changes applied"),
            });
        }
        lines.push(change.line());
    }
    if !keep.is_empty() {
        return Err(kept(keep, lines, "not applied: "));
    }
    match std::fs::remove_dir_all(env.config_dir) {
        Ok(()) => lines.push(format!("deleted {config_dir}")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            lines.push(format!("skip {config_dir}: doesn't exist"));
        }
        Err(e) => {
            return Err(InstallError::Step {
                step: "config dir",
                message: format!("can't delete {config_dir}: {e}"),
            });
        }
    }
    Ok(())
}

/// Prints `names` not in `blocking` as skipped services `what`.
fn skipped(lines: &mut Vec<String>, what: &str, names: &[String], blocking: &[String]) {
    let names: Vec<&str> = names
        .iter()
        .filter(|n| !blocking.contains(n))
        .map(String::as_str)
        .collect();
    if !names.is_empty() {
        lines.push(format!(
            "skip {} services {what}: {}",
            names.len(),
            names.join(", ")
        ));
    }
}

/// `discovered.toml` (or none), and whether it is there but unreadable. Prints why when it
/// isn't read.
fn load_baseline(file: &Path, lines: &mut Vec<String>) -> (Discovered, bool) {
    let none = || Discovered::new(String::new(), BTreeMap::new());
    match read_baseline(file) {
        Baseline::Read(d) => (d, false),
        Baseline::Missing => {
            lines.push(format!(
                "discovered.toml missing: folder permissions not checked; find leftover \
                 folder grants with `icacls <dir> /findsid \"{ACCOUNT}\" /t`"
            ));
            (none(), false)
        }
        Baseline::Unreadable(e) => {
            lines.push(format!(
                "{} can't be read ({e}): folder permissions not checked",
                file.display()
            ));
            (none(), true)
        }
    }
}

/// Why the config dir must be kept, one entry per reason: the line's text and the error's
/// message. `baseline_unreadable` says `file` (`discovered.toml`) couldn't be read;
/// `blocking` are the unreadable services the agent could have been granted on.
fn keep_reasons(
    config_dir: &Path,
    file: &Path,
    baseline_unreadable: bool,
    blocking: &[String],
) -> Vec<(String, String)> {
    let config_dir = config_dir.display();
    let mut keep = Vec::new();
    if baseline_unreadable {
        keep.push((
            format!("delete {config_dir} (kept: discovered.toml couldn't be read)"),
            format!(
                "{} can't be read, so the folder grants it lists weren't revoked; fix it \
                 and rerun uninstall --purge",
                file.display()
            ),
        ));
    }
    if !blocking.is_empty() {
        let names = blocking.join(", ");
        keep.push((
            format!("delete {config_dir} (kept: {names} couldn't be read)"),
            format!(
                "{names} can't be read, so the agent's permissions on them weren't checked; \
                 fix them and rerun uninstall --purge"
            ),
        ));
    }
    keep
}

/// Prints each reason's line after `prefix`; the error joins their messages.
fn kept(keep: Vec<(String, String)>, lines: &mut Vec<String>, prefix: &str) -> InstallError {
    let mut messages = Vec::new();
    for (line, message) in keep {
        lines.push(format!("{prefix}{line}"));
        messages.push(message);
    }
    InstallError::Step {
        step: "revoke",
        message: messages.join("; "),
    }
}

/// The unreadable services (`names`) that block the purge: those the agent could have been
/// granted on, because `discovered.toml` names them or `agent.toml`'s allowlist permits
/// them. Without a readable `agent.toml`, only `discovered.toml` counts, and a notice says so.
fn blocking<'a>(
    config_dir: &Path,
    baseline: &Discovered,
    names: impl Iterator<Item = &'a String>,
    lines: &mut Vec<String>,
) -> Vec<String> {
    let names: Vec<&String> = names
        .filter(|n| !n.eq_ignore_ascii_case(SERVICE_NAME))
        .collect();
    if names.is_empty() {
        return Vec::new();
    }
    let only = "only the services discovered.toml names block the purge when they can't be read";
    let file = config_dir.join(AGENT_FILE);
    let unreadable =
        |e: &dyn std::fmt::Display| format!("{} can't be read ({e}): {only}", file.display());
    let agent = match std::fs::read_to_string(&file) {
        Ok(text) => {
            let agent = AgentConfig::parse(&text).ok();
            if agent.is_none() {
                // The parser's message quotes the file; name no contents.
                lines.push(unreadable(&"not a valid agent.toml"));
            }
            agent
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            lines.push(format!("{AGENT_FILE} missing: {only}"));
            None
        }
        Err(e) => {
            lines.push(unreadable(&e));
            None
        }
    };
    names
        .into_iter()
        .filter(|name| {
            baseline
                .services()
                .keys()
                .any(|s| s.as_str().eq_ignore_ascii_case(name))
                || agent.as_ref().is_some_and(|a| a.allowlist().permits(name))
        })
        .cloned()
        .collect()
}
