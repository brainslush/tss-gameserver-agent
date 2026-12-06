//! The command line.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};

use std::sync::Arc;

use agent_core::config::{Config, LogLevel};
use agent_host::{Clock, HostBackend};

use crate::key::{AgentKey, KEY_FILE};
use crate::logging::{self, LogOutput};
use crate::runtime::{self, RunError, Started};
use crate::service::{Backend, RUNTIME_DROP, start_and_serve_on};
use crate::session::{self, SessionSettings};
use crate::shutdown::Shutdown;

/// The TSS game-server agent.
#[derive(Debug, Parser)]
#[command(version)]
struct Cli {
    /// Directory with `agent.toml`, `discovered.toml` and `agent.key`
    /// (default on Windows: `%ProgramData%\tss-gameserver-agent`).
    #[arg(long, global = true)]
    config_dir: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Create the agent's key and print its public key for tss-page.
    Keygen {
        /// Replace an existing key (tss-page must then get the new public key).
        #[arg(long)]
        force: bool,
    },
    /// Connect to tss-page and serve it, in the foreground.
    Run {
        /// Serve a fake host built from `fixtures/` (for developing tss-page). The site must
        /// be on this machine.
        #[arg(long)]
        mock: bool,
    },
    /// Find the allowlisted FireDaemon services, grant the agent's account what it needs on
    /// them (and take back the rest) and write `discovered.toml`. Run elevated.
    Discover {
        /// Print what would change, and change nothing.
        #[arg(long)]
        dry_run: bool,
    },
    /// Install the agent as a Windows service, or update it: set up the config dir and the
    /// key, copy this binary to Program Files and (re)configure the service. Run elevated.
    Install,
    /// Stop and delete the service and remove its Program Files dir. The config dir, the key
    /// and the permissions `discover` granted are kept unless `--purge` is given. Run
    /// elevated.
    Uninstall {
        /// Also take back every permission `discover` granted the agent's account, then
        /// delete the config dir (config, key, audit file, logs).
        #[arg(long)]
        purge: bool,
        /// Print what would change, and change nothing.
        #[arg(long)]
        dry_run: bool,
    },
    /// The service's entry point; only the service manager runs it.
    #[command(hide = true)]
    Service,
}

/// Runs the command line and returns the process exit code.
pub fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("error: {message}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<(), String> {
    let given = cli.config_dir.clone();
    let dir = config_dir(cli.config_dir)?;
    match cli.command {
        Command::Keygen { force } => {
            let _log = logging::init(LogOutput::Stderr, LogLevel::Info)?;
            let key = AgentKey::generate().map_err(|e| e.to_string())?;
            key.save_new(&dir.join(KEY_FILE), force)
                .map_err(|e| e.to_string())?;
            println!("{}", key.public_line());
            Ok(())
        }
        Command::Run { mock } => run_agent(&dir, mock),
        Command::Discover { dry_run } => {
            let _log = logging::init(LogOutput::Stderr, LogLevel::Info)?;
            discover(&dir, dry_run)
        }
        Command::Install => {
            let _log = logging::init(LogOutput::Stderr, LogLevel::Info)?;
            install(&dir, given.as_deref())
        }
        Command::Uninstall { purge, dry_run } => {
            let _log = logging::init(LogOutput::Stderr, LogLevel::Info)?;
            uninstall(&dir, purge, dry_run)
        }
        Command::Service => service_dispatch(dir),
    }
}

#[cfg(windows)]
fn service_dispatch(dir: PathBuf) -> Result<(), String> {
    crate::service::dispatch(dir)
}

#[cfg(not(windows))]
fn service_dispatch(_: PathBuf) -> Result<(), String> {
    Err("agent service runs on Windows only".to_owned())
}

/// `dir` is the config dir; `given` is `--config-dir` as given, recorded in the service.
#[cfg(windows)]
fn install(dir: &Path, given: Option<&Path>) -> Result<(), String> {
    use crate::install::{Env, install};

    let exe = std::env::current_exe().map_err(|e| format!("can't find this binary: {e}"))?;
    let program_files = std::env::var_os("ProgramFiles").ok_or("%ProgramFiles% is not set")?;
    let program_dir = PathBuf::from(program_files).join(agent_host::SERVICE_NAME);
    // The service runs elsewhere, so a relative --config-dir is made absolute here.
    let given = given
        .map(std::path::absolute)
        .transpose()
        .map_err(|e| format!("--config-dir: {e}"))?;
    let dir = given.as_deref().unwrap_or(dir);
    let report = install(&Env {
        security: &agent_host::WindowsSecurity,
        setup: &agent_host::WindowsSetup::new(),
        exe: &exe,
        program_dir: &program_dir,
        config_dir: dir,
        config_dir_arg: given.as_deref(),
    });
    for line in &report.lines {
        println!("{line}");
    }
    report.result.map_err(|e| e.to_string())
}

#[cfg(not(windows))]
fn install(_: &Path, _: Option<&Path>) -> Result<(), String> {
    Err("agent install needs Windows".to_owned())
}

#[cfg(windows)]
fn uninstall(dir: &Path, purge: bool, dry_run: bool) -> Result<(), String> {
    use crate::install::{Env, uninstall};

    let exe = std::env::current_exe().map_err(|e| format!("can't find this binary: {e}"))?;
    let program_files = std::env::var_os("ProgramFiles").ok_or("%ProgramFiles% is not set")?;
    let program_dir = PathBuf::from(program_files).join(agent_host::SERVICE_NAME);
    let report = uninstall(
        &Env {
            security: &agent_host::WindowsSecurity,
            setup: &agent_host::WindowsSetup::new(),
            exe: &exe,
            program_dir: &program_dir,
            config_dir: dir,
            config_dir_arg: None,
        },
        &agent_host::WindowsHost::new(),
        purge,
        dry_run,
    );
    for line in &report.lines {
        println!("{line}");
    }
    report.result.map_err(|e| e.to_string())
}

#[cfg(not(windows))]
fn uninstall(_: &Path, _: bool, _: bool) -> Result<(), String> {
    Err("agent uninstall needs Windows".to_owned())
}

#[cfg(windows)]
fn discover(dir: &Path, dry_run: bool) -> Result<(), String> {
    use crate::discover::{Env, FireDaemonCli, run};
    use agent_core::config::WinPath;

    // Bytes, not UTF-8: Arma's files may be in the ANSI code page. Errors name no content.
    let read = |p: &WinPath| {
        std::fs::read(p.as_str())
            .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
            .map_err(|e| e.to_string())
    };
    let report = run(
        &Env {
            host: &agent_host::WindowsHost::new(),
            security: &agent_host::WindowsSecurity,
            firedaemon: &FireDaemonCli,
            read: &read,
            config_dir: dir,
            now: std::time::SystemTime::now(),
        },
        dry_run,
    );
    for line in &report.lines {
        println!("{line}");
    }
    report.result.map_err(|e| e.to_string())
}

#[cfg(not(windows))]
fn discover(_: &Path, _: bool) -> Result<(), String> {
    Err("agent discover needs Windows".to_owned())
}

/// What `run` says while the installed service runs.
pub const SERVICE_RUNNING: &str =
    "the installed service is running; stop it first (sc.exe stop tss-gameserver-agent)";

fn run_agent(dir: &Path, mock: bool) -> Result<(), String> {
    let backend = if mock {
        Backend::Mock
    } else if cfg!(windows) {
        refuse_while_service_runs()?;
        Backend::Host
    } else {
        return Err("agent run needs Windows; use --mock".to_owned());
    };
    let runtime = tokio::runtime::Runtime::new().map_err(|e| format!("tokio runtime: {e}"))?;
    let served = runtime.block_on(async move {
        let (trigger, shutdown) = Shutdown::new();
        // The trigger lives in this task for the rest of the process: dropped unset, the
        // signal would never fire.
        tokio::spawn(async move {
            match tokio::signal::ctrl_c().await {
                Ok(()) => {
                    tracing::info!("Ctrl+C: shutting down");
                    trigger.trigger();
                }
                Err(e) => {
                    tracing::warn!(error = %e, "cannot listen for Ctrl+C");
                    std::future::pending::<()>().await;
                }
            }
        });
        start_and_serve_on(backend, dir, LogOutput::Stderr, shutdown).await
    });
    // Bounded: a plain drop would wait for host calls in flight.
    runtime.shutdown_timeout(RUNTIME_DROP);
    served.map_err(|reason| format!("{reason}; the reason is logged above"))
}

/// Refuses while the installed service is not stopped: two agents with one key would keep
/// replacing each other at tss-page and share the audit file.
#[cfg(windows)]
fn refuse_while_service_runs() -> Result<(), String> {
    use agent_host::{SERVICE_NAME, ScmState, ServiceSetup as _, WindowsSetup};

    match WindowsSetup::new().query(SERVICE_NAME) {
        Ok(Some(service)) if service.state != ScmState::Stopped => Err(SERVICE_RUNNING.to_owned()),
        Ok(_) => Ok(()),
        Err(e) => Err(format!(
            "can't check whether {SERVICE_NAME} is running: {e}"
        )),
    }
}

#[cfg(not(windows))]
#[allow(clippy::unnecessary_wraps, reason = "mirrors the Windows version")]
fn refuse_while_service_runs() -> Result<(), String> {
    Ok(())
}

/// Starts the agent over `host` (see [`runtime::start`]) and serves tss-page until
/// `shutdown` fires; a shutdown during start-up ends it at once with `Ok`. Call inside a
/// tokio runtime.
///
/// # Errors
/// [`RunError::Start`] when the agent can't start; [`RunError::TaskDied`] as soon as the
/// monitor or the log registry dies (nothing is restarted: the process should exit).
pub async fn serve<H: HostBackend + 'static>(
    host: Arc<H>,
    config: &Config,
    dir: &Path,
    clock: Arc<dyn Clock>,
    settings: SessionSettings,
    key: AgentKey,
    shutdown: Shutdown,
) -> Result<(), RunError>
where
    H::File: 'static,
{
    // A Stop during start-up must not wait for it: the service manager gives up on a
    // service that doesn't stop. Dropping the start drops what it had set up.
    let mut stopping = shutdown.clone();
    let started = tokio::select! {
        biased;
        () = stopping.wait() => return Ok(()),
        started = runtime::start(host, config, dir, clock, settings.build.clone()) => started,
    };
    let Started {
        handler,
        pushes,
        audit,
        tasks,
    } = started.map_err(RunError::Start)?;
    let served = tokio::select! {
        () = session::run(settings, key, handler, pushes, shutdown) => Ok(()),
        died = tasks.died() => Err(RunError::TaskDied(died)),
    };
    // Write what is queued before the runtime goes away; off the async workers.
    if tokio::task::spawn_blocking(move || audit.close())
        .await
        .is_err()
    {
        tracing::error!("closing the audit file failed");
    }
    served
}

fn config_dir(given: Option<PathBuf>) -> Result<PathBuf, String> {
    if let Some(dir) = given {
        return Ok(dir);
    }
    if cfg!(windows)
        && let Some(data) = std::env::var_os("ProgramData")
    {
        return Ok(PathBuf::from(data).join("tss-gameserver-agent"));
    }
    Err("--config-dir is required on this platform".to_owned())
}
