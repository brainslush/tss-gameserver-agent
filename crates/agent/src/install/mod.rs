//! `agent install`: installs the agent as a Windows service, or updates it. Sets up the
//! config dir and the key, copies the binary to Program Files, creates or reconfigures the
//! service and locks it down. Every step is idempotent, so a rerun converges.

#[cfg(test)]
pub(crate) mod fake;
#[cfg(test)]
mod tests;
mod uninstall;

pub use uninstall::uninstall;

use std::ffi::OsString;
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use agent_host::sddl::writers_outside;
use agent_host::service_sid::service_sid;
use agent_host::{
    ERROR_SERVICE_MARKED_FOR_DELETE, ProcessWait, SERVICE_NAME, ScmState, Security, ServiceSetup,
    ServiceSpec,
};
use agent_protocol::ServiceId;

use crate::audit::AUDIT_FILE;
use crate::key::{AgentKey, KEY_FILE};
use crate::logging::LOG_DIR;

/// The binary's file name in the program dir.
pub const BINARY_NAME: &str = "tss-gameserver-agent.exe";

/// The service's DACL: Administrators and SYSTEM full control; interactive users query
/// config (`0x1`), query status (`0x4`), interrogate (`0x80`) and read control (`0x20000`).
pub const SERVICE_DACL: &str = "D:(A;;FA;;;BA)(A;;FA;;;SY)(A;;0x20085;;;IU)";

/// `NT SERVICE\TrustedInstaller`, which owns Windows' own files in Program Files.
pub const TRUSTED_INSTALLER: &str =
    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

/// Who may write to the program dir before install creates anything in it: Administrators,
/// SYSTEM, `TrustedInstaller` and the creator-owner placeholder (it becomes the creator, an
/// administrator).
const PROGRAM_DIR_WRITERS: [&str; 4] = ["BA", "SY", TRUSTED_INSTALLER, "CO"];

/// Who may write to, or own, the program dir and the binary as they end up.
const BINARY_WRITERS: [&str; 3] = ["BA", "SY", TRUSTED_INSTALLER];

/// Administrators and SYSTEM, as aliases and as SIDs.
const ADMINS: [&str; 4] = ["BA", "SY", "S-1-5-32-544", "S-1-5-18"];

/// The owner install gives everything it creates. Without it the token's default owner
/// would own them: the user's own SID for an administrator with UAC off, which an inherited
/// creator-owner ACE would also grant full control.
const OWNER: &str = "O:BA";

/// How long `install` waits for the running service to stop.
pub const STOP_WAIT: Duration = Duration::from_secs(60);

const DISPLAY_NAME: &str = "TSS game-server agent";
const DESCRIPTION: &str = "Controls the TSS Arma servers and serves their logs to tss-page.";

/// The config dir's DACL, protected: Administrators and SYSTEM full control, the agent's
/// account read and execute.
#[must_use]
pub fn config_dir_dacl(sid: &str) -> String {
    format!("D:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;0x1200a9;;;{sid})")
}

/// `logs\`'s DACL: the config dir's, and the agent's account may modify.
#[must_use]
pub fn logs_dacl(sid: &str) -> String {
    format!("{}(A;OICI;0x1301bf;;;{sid})", config_dir_dacl(sid))
}

/// The audit file's DACL, protected: Administrators and SYSTEM full control, the agent's
/// account modify.
#[must_use]
pub fn audit_dacl(sid: &str) -> String {
    format!("D:P(A;;FA;;;BA)(A;;FA;;;SY)(A;;0x1301bf;;;{sid})")
}

/// What `install` and `uninstall` work with.
pub struct Env<'a, S: Security, P: ServiceSetup> {
    pub security: &'a S,
    pub setup: &'a P,
    /// The running binary.
    pub exe: &'a Path,
    /// `%ProgramFiles%\tss-gameserver-agent`.
    pub program_dir: &'a Path,
    pub config_dir: &'a Path,
    /// Recorded as `--config-dir` in the service's arguments.
    pub config_dir_arg: Option<&'a Path>,
}

/// The lines to print, and how it ended.
#[derive(Debug)]
pub struct Report {
    pub lines: Vec<String>,
    pub result: Result<(), InstallError>,
}

#[derive(Debug)]
pub enum InstallError {
    NotElevated,
    /// A step failed; the steps before it are done, the ones after it not attempted.
    Step {
        step: &'static str,
        message: String,
    },
}

impl fmt::Display for InstallError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotElevated => f.write_str("not elevated"),
            Self::Step { step, message } => write!(f, "{step}: {message}"),
        }
    }
}

impl std::error::Error for InstallError {}

fn fail(step: &'static str) -> impl FnOnce(String) -> InstallError {
    move |message| InstallError::Step { step, message }
}

/// Installs or updates the agent's service, in the steps of the design: elevation, config
/// dir, key, stop, binary, service, service permissions, start. Stops at the first failing
/// step and names it. Lines name paths, never file contents.
#[must_use]
pub fn install<S: Security, P: ServiceSetup>(env: &Env<'_, S, P>) -> Report {
    let mut lines = Vec::new();
    let result = run(env, &mut lines);
    Report { lines, result }
}

fn run<S: Security, P: ServiceSetup>(
    env: &Env<'_, S, P>,
    lines: &mut Vec<String>,
) -> Result<(), InstallError> {
    elevated(env.security, "install", lines)?;
    let sid = service_sid(SERVICE_NAME);
    config_dir(env, &sid, lines).map_err(fail("config dir"))?;

    let (key, created) = AgentKey::load_or_create(&env.config_dir.join(KEY_FILE)).map_err(|e| {
        InstallError::Step {
            step: "key",
            message: e.to_string(),
        }
    })?;
    lines.push(key.public_line());
    lines.push(
        if created {
            "new key: paste it into tss-page"
        } else {
            "key unchanged"
        }
        .into(),
    );

    let installed = env
        .setup
        .query(SERVICE_NAME)
        .map_err(|e| format!("can't read service {SERVICE_NAME}: {e}"))
        .map_err(fail("stop"))?;
    let stopped = installed
        .as_ref()
        .is_some_and(|s| s.state != ScmState::Stopped);
    let was_running = match &installed {
        Some(service) if stopped => {
            let waited = env
                .setup
                .stop(SERVICE_NAME, STOP_WAIT)
                .map_err(|e| stop_error(&e, "install"))
                .map_err(fail("stop"))?;
            stopped_lines(&waited, lines);
            matches!(service.state, ScmState::Running | ScmState::StartPending)
        }
        _ => false,
    };

    after_stop(env, installed.is_some(), was_running, lines).map_err(|e| match e {
        InstallError::Step { step, message } if stopped => InstallError::Step {
            step,
            message: format!(
                "{message}; {SERVICE_NAME} was stopped by install and is not running, rerun \
                 install to finish and start it"
            ),
        },
        e => e,
    })
}

/// The steps after `stop`: binary, service, service permissions, start.
fn after_stop<S: Security, P: ServiceSetup>(
    env: &Env<'_, S, P>,
    exists: bool,
    was_running: bool,
    lines: &mut Vec<String>,
) -> Result<(), InstallError> {
    let target = binary(env, lines).map_err(fail("binary"))?;

    let spec = ServiceSpec {
        binary: target,
        args: service_args(env.config_dir_arg),
        display_name: DISPLAY_NAME.to_owned(),
        description: DESCRIPTION.to_owned(),
    };
    if exists {
        env.setup
            .update(SERVICE_NAME, &spec)
            .map_err(|e| service_error("update", &e))
            .map_err(fail("service"))?;
        lines.push(format!("updated service {SERVICE_NAME}"));
    } else {
        env.setup
            .create(SERVICE_NAME, &spec)
            .map_err(|e| service_error("create", &e))
            .map_err(fail("service"))?;
        lines.push(format!("created service {SERVICE_NAME}"));
    }

    let id = ServiceId::try_from(SERVICE_NAME)
        .map_err(|e| format!("{SERVICE_NAME}: {e}"))
        .map_err(fail("service permissions"))?;
    env.security
        .set_service_dacl(&id, SERVICE_DACL)
        .map_err(|e| format!("can't set the permissions of service {SERVICE_NAME}: {e}"))
        .map_err(fail("service permissions"))?;
    lines.push(format!("set the permissions of service {SERVICE_NAME}"));

    if was_running {
        env.setup
            .start(SERVICE_NAME)
            .map_err(|e| format!("can't start {SERVICE_NAME}: {e}"))
            .map_err(fail("start"))?;
        lines.push(format!("started {SERVICE_NAME}"));
    } else if exists {
        lines.push(format!("{SERVICE_NAME} was not running; not started"));
    } else {
        next_steps(env, lines);
    }
    Ok(())
}

/// Refuses unless the process is elevated.
fn elevated(
    security: &impl Security,
    command: &str,
    lines: &mut Vec<String>,
) -> Result<(), InstallError> {
    match security.is_elevated() {
        Ok(true) => Ok(()),
        Ok(false) => {
            lines.push(format!(
                "run agent {command} from an elevated (administrator) prompt"
            ));
            Err(InstallError::NotElevated)
        }
        Err(e) => {
            lines.push(format!("can't check elevation: {e}"));
            Err(InstallError::NotElevated)
        }
    }
}

/// Why the service couldn't be created or updated (`verb`).
fn service_error(verb: &str, e: &io::Error) -> String {
    if e.raw_os_error() == Some(ERROR_SERVICE_MARKED_FOR_DELETE) {
        "the old service is still marked for deletion; close the Services console \
         (services.msc) and any `sc` sessions, then rerun install"
            .to_owned()
    } else {
        format!("can't {verb} service {SERVICE_NAME}: {e}")
    }
}

/// Why `command` (`install` or `uninstall`) couldn't stop the service. A timeout may come
/// after Stopped, while the process still exits.
fn stop_error(e: &io::Error, command: &str) -> String {
    if e.kind() == io::ErrorKind::TimedOut {
        format!(
            "{SERVICE_NAME} didn't finish stopping within {} s (the service may be stopped \
             while its process still exits); nothing else was changed. Rerun {command} once \
             it has exited.",
            STOP_WAIT.as_secs()
        )
    } else {
        format!("can't stop {SERVICE_NAME}: {e}")
    }
}

/// The lines for a stop that succeeded, saying so when the old process wasn't waited for.
fn stopped_lines(waited: &ProcessWait, lines: &mut Vec<String>) {
    if let ProcessWait::Skipped(e) = waited {
        lines.push(format!(
            "can't watch the old process ({e}); waited for Stopped only"
        ));
    }
    lines.push(format!("stopped {SERVICE_NAME}"));
}

/// Creates the config dir and `logs\` if missing and sets their protected DACLs; creates
/// the audit file if missing and sets its DACL.
fn config_dir<S: Security, P: ServiceSetup>(
    env: &Env<'_, S, P>,
    sid: &str,
    lines: &mut Vec<String>,
) -> Result<(), String> {
    let dir = env.config_dir;
    let logs = dir.join(LOG_DIR);
    let audit = dir.join(AUDIT_FILE);
    owners(env.security, dir, lines)?;
    protected_dir(env.security, dir, &config_dir_dacl(sid), lines)?;
    protected_dir(env.security, &logs, &logs_dacl(sid), lines)?;
    match env
        .security
        .create_file(&audit, &format!("{OWNER}{}", audit_dacl(sid)))
    {
        Ok(_) => lines.push(format!("created {}", audit.display())),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(format!("can't create {}: {e}", audit.display())),
    }
    set_dacl(env.security, &audit, &audit_dacl(sid), lines)
}

/// Checks the owners of the config dir and its top-level entries (`logs\`, the audit file,
/// `agent.toml`, `discovered.toml`, anything else) before anything is changed: a non-admin
/// owner could undo the DACLs install sets. Not recursive: the agent's account writes its
/// own files under `logs\`.
///
/// An entry owned by the installing account (an administrator with UAC off writes files
/// owned by its own SID) is given to Administrators, as everything else here is. That is
/// safe: install runs only elevated, so that account is an administrator right now, and no
/// one else can make a file owned by another account's SID without `SeRestorePrivilege`.
/// Any other non-admin owner refuses.
fn owners(security: &impl Security, dir: &Path, lines: &mut Vec<String>) -> Result<(), String> {
    // `logs\` and the audit file by name too: they are checked even when not listed.
    let mut entries = vec![dir.join(LOG_DIR), dir.join(AUDIT_FILE)];
    for path in top_level(dir)? {
        if !entries.contains(&path) {
            entries.push(path);
        }
    }
    let mut reset = Vec::new();
    let mut installer = None;
    let checked = std::iter::once((dir, false)).chain(entries.iter().map(|p| (p.as_path(), true)));
    for (path, entry) in checked {
        let Some(owner) = owner_of(security, path)? else {
            continue;
        };
        if ADMINS.iter().any(|a| a.eq_ignore_ascii_case(&owner)) {
            continue;
        }
        if entry {
            if installer.is_none() {
                installer = Some(
                    security
                        .token_user()
                        .map_err(|e| format!("can't read the installing account: {e}"))?,
                );
            }
            if installer
                .as_deref()
                .is_some_and(|i| i.eq_ignore_ascii_case(&owner))
            {
                reset.push(path);
                continue;
            }
        }
        let shown = path.display();
        return Err(format!(
            "{shown} is owned by a non-admin ({owner}); inspect it, then take ownership with \
             icacls \"{shown}\" /setowner *S-1-5-32-544 or delete it, and rerun install"
        ));
    }
    for path in reset {
        security
            .set_path_owner(path, "BA")
            .map_err(|e| format!("can't set the owner of {}: {e}", path.display()))?;
        lines.push(format!(
            "owner of {} set to Administrators (was the installing account)",
            path.display()
        ));
    }
    Ok(())
}

/// The entries directly in `dir`; none while it doesn't exist.
fn top_level(dir: &Path) -> Result<Vec<PathBuf>, String> {
    let read = |e: io::Error| format!("can't read {}: {e}", dir.display());
    match std::fs::read_dir(dir) {
        Ok(entries) => entries.map(|e| e.map(|e| e.path()).map_err(read)).collect(),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(read(e)),
    }
}

/// The owner of `path` (as SDDL writes it), or `None` if it doesn't exist.
fn owner_of(security: &impl Security, path: &Path) -> Result<Option<String>, String> {
    let sd = security
        .path_security(path)
        .map_err(|e| format!("can't read the owner of {}: {e}", path.display()))?;
    Ok(sd.map(|sd| {
        let rest = sd.strip_prefix("O:").unwrap_or("");
        let end = ["G:", "D:", "S:"]
            .iter()
            .filter_map(|section| rest.find(section))
            .min()
            .unwrap_or(rest.len());
        rest[..end].to_owned()
    }))
}

/// Checks what `path` ended up with: only Administrators, SYSTEM and `TrustedInstaller` may
/// write it, and one of them owns it.
fn verify(security: &impl Security, path: &Path) -> Result<(), String> {
    let owner = owner_of(security, path)?.ok_or_else(|| format!("{} is gone", path.display()))?;
    let owners = [&ADMINS[..], &[TRUSTED_INSTALLER]].concat();
    if !owners.iter().any(|a| a.eq_ignore_ascii_case(&owner)) {
        return Err(format!(
            "{} is owned by {}; only Administrators, SYSTEM or TrustedInstaller may own it",
            path.display(),
            if owner.is_empty() { "nobody" } else { &owner }
        ));
    }
    let dacl = security
        .path_dacl(path)
        .map_err(|e| format!("can't read the permissions of {}: {e}", path.display()))?
        .ok_or_else(|| format!("{} is gone", path.display()))?;
    let writers = writers_outside(&dacl, &BINARY_WRITERS);
    if !writers.is_empty() {
        return Err(format!(
            "{} can be changed by {}; only Administrators, SYSTEM and TrustedInstaller may \
             write there",
            path.display(),
            writers.join(", ")
        ));
    }
    Ok(())
}

fn protected_dir(
    security: &impl Security,
    dir: &Path,
    dacl: &str,
    lines: &mut Vec<String>,
) -> Result<(), String> {
    let exists = security
        .path_dacl(dir)
        .map_err(|e| format!("can't read the permissions of {}: {e}", dir.display()))?
        .is_some();
    if exists {
        set_dacl(security, dir, dacl, lines)
    } else {
        security
            .create_dir(dir, Some(&format!("{OWNER}{dacl}")))
            .map_err(|e| format!("can't create {}: {e}", dir.display()))?;
        lines.push(format!("created {}", dir.display()));
        Ok(())
    }
}

fn set_dacl(
    security: &impl Security,
    path: &Path,
    dacl: &str,
    lines: &mut Vec<String>,
) -> Result<(), String> {
    security
        .set_path_dacl(path, dacl)
        .map_err(|e| format!("can't set the permissions of {}: {e}", path.display()))?;
    lines.push(format!("set the permissions of {}", path.display()));
    Ok(())
}

/// Checks the program dir (or, while missing, its parent) is writable only by
/// administrators, creates it owned by Administrators and inheriting, and copies the running
/// binary in unless it is the target already. Returns the target.
fn binary<S: Security, P: ServiceSetup>(
    env: &Env<'_, S, P>,
    lines: &mut Vec<String>,
) -> Result<PathBuf, String> {
    let dir = env.program_dir;
    let read = |p: &Path| {
        env.security
            .path_dacl(p)
            .map_err(|e| format!("can't read the permissions of {}: {e}", p.display()))
    };
    let (checked, dacl, exists) = if let Some(dacl) = read(dir)? {
        (dir, dacl, true)
    } else {
        let parent = dir
            .parent()
            .ok_or_else(|| format!("{} has no parent", dir.display()))?;
        let dacl = read(parent)?.ok_or_else(|| format!("{} doesn't exist", parent.display()))?;
        (parent, dacl, false)
    };
    let writers = writers_outside(&dacl, &PROGRAM_DIR_WRITERS);
    if !writers.is_empty() {
        return Err(format!(
            "{} can be changed by {}; only Administrators, SYSTEM and TrustedInstaller may \
             write there",
            checked.display(),
            writers.join(", ")
        ));
    }
    if !exists {
        env.security
            .create_dir(dir, Some(OWNER))
            .map_err(|e| format!("can't create {}: {e}", dir.display()))?;
        lines.push(format!("created {}", dir.display()));
    }
    // What the dir really got (inherited ACEs included) decides, not the check above.
    let created = |e: String| {
        if exists {
            e
        } else {
            format!(
                "{e}; {} was created by install and left in place",
                dir.display()
            )
        }
    };
    verify(env.security, dir).map_err(created)?;
    let target = dir.join(BINARY_NAME);
    if same_file(env.exe, &target) {
        verify(env.security, &target)?;
        lines.push(format!(
            "{} is the running binary; not copied",
            target.display()
        ));
        return Ok(target);
    }
    let new = dir.join(format!("{BINARY_NAME}.new"));
    match std::fs::remove_file(&new) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => {
            return Err(format!("can't remove {}: {e}", new.display()));
        }
        _ => {}
    }
    copy_owned(env.security, env.exe, &new).map_err(|e| {
        let _ = std::fs::remove_file(&new);
        format!("can't copy {} to {}: {e}", env.exe.display(), new.display())
    })?;
    verify(env.security, &new).map_err(|e| {
        let _ = std::fs::remove_file(&new);
        created(format!("{e}; {} was removed", new.display()))
    })?;
    std::fs::rename(&new, &target).map_err(|e| {
        let _ = std::fs::remove_file(&new);
        format!("can't replace {}: {e}", target.display())
    })?;
    lines.push(format!(
        "copied {} to {}",
        env.exe.display(),
        target.display()
    ));
    Ok(target)
}

/// Copies `from` to the new file `to`, created owned by Administrators and inheriting its
/// DACL (`std::fs::copy` would leave the token's default owner).
fn copy_owned(security: &impl Security, from: &Path, to: &Path) -> io::Result<()> {
    let mut source = std::fs::File::open(from)?;
    let mut target = security.create_file(to, OWNER)?;
    io::copy(&mut source, &mut target)?;
    target.sync_all()
}

/// Whether both paths exist and canonicalize to the same file (ignoring case on Windows).
fn same_file(a: &Path, b: &Path) -> bool {
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(a), Ok(b)) if cfg!(windows) => {
            a.to_string_lossy().to_lowercase() == b.to_string_lossy().to_lowercase()
        }
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

/// `service`, then `--config-dir DIR` when one was given.
fn service_args(config_dir_arg: Option<&Path>) -> Vec<OsString> {
    let mut args = vec![OsString::from("service")];
    if let Some(dir) = config_dir_arg {
        args.push("--config-dir".into());
        args.push(dir.as_os_str().to_owned());
    }
    args
}

fn next_steps<S: Security, P: ServiceSetup>(env: &Env<'_, S, P>, lines: &mut Vec<String>) {
    let dir_arg = env
        .config_dir_arg
        .map_or_default(|d| format!(" --config-dir \"{}\"", d.display()));
    let exe = env.program_dir.join(BINARY_NAME);
    let cmd = format!("\"{}\"{dir_arg}", exe.display());
    lines.extend([
        format!("{SERVICE_NAME} is installed but not started. Next steps:"),
        format!("  1. write {}", env.config_dir.join("agent.toml").display()),
        format!("  2. run `{cmd} discover --dry-run` and read what it would change"),
        format!("  3. run `{cmd} discover`"),
        format!("  4. start the service: `sc.exe start {SERVICE_NAME}` (or the Services console)"),
    ]);
}
