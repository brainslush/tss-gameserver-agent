//! The command line.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};

use std::sync::Arc;

use agent_core::config::{Config, LogLevel, SitePolicy};
use agent_host::mock::MockHost;
use agent_host::{Clock, HostBackend, SystemClock};

use crate::backoff::Timings;
use crate::conn::endpoint;
use crate::key::{AgentKey, KEY_FILE};
use crate::logging::{self, LogOutput};
use crate::runtime::{self, RunError, Started};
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
    }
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

fn run_agent(dir: &Path, mock: bool) -> Result<(), String> {
    let policy = if mock {
        SitePolicy::LoopbackOnly
    } else if cfg!(windows) {
        SitePolicy::HttpsOnly
    } else {
        return Err("agent run needs Windows; use --mock".to_owned());
    };
    let config = Config::load_with(dir, policy).map_err(|e| e.to_string())?;
    // The level comes from the config, so config errors above go to stderr unformatted.
    let _log = logging::init(LogOutput::Stderr, config.log_level())?;
    let key = AgentKey::load(&dir.join(KEY_FILE)).map_err(|e| e.to_string())?;
    let tls = native_tls::TlsConnector::new().map_err(|e| format!("TLS setup: {e}"))?;
    let settings = SessionSettings {
        url: endpoint(config.site_url()),
        site_host: config.site_host().to_owned(),
        tls,
        timings: Timings::default(),
        build: env!("CARGO_PKG_VERSION").to_owned(),
    };
    let runtime = tokio::runtime::Runtime::new().map_err(|e| format!("tokio runtime: {e}"))?;
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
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
        if mock {
            tracing::warn!("--mock: serving a fake host built from fixtures, not this machine");
            let host = Arc::new(MockHost::new(Arc::clone(&clock)).map_err(RunError::Start)?);
            serve(host, &config, dir, clock, settings, key, shutdown).await
        } else {
            serve_host(&config, dir, clock, settings, key, shutdown).await
        }
    });
    match served {
        Ok(()) => Ok(()),
        Err(RunError::TaskDied(died)) => {
            tracing::error!(task = died.task, message = %died.message, "a supervised task died; exiting");
            Err(died.to_string())
        }
        Err(e @ RunError::Start(_)) => Err(e.to_string()),
    }
}

#[cfg(windows)]
async fn serve_host(
    config: &Config,
    dir: &Path,
    clock: Arc<dyn Clock>,
    settings: SessionSettings,
    key: AgentKey,
    shutdown: Shutdown,
) -> Result<(), RunError> {
    let host = Arc::new(agent_host::WindowsHost::new());
    serve(host, config, dir, clock, settings, key, shutdown).await
}

#[cfg(not(windows))]
#[allow(clippy::unused_async, reason = "mirrors the Windows version")]
async fn serve_host(
    _: &Config,
    _: &Path,
    _: Arc<dyn Clock>,
    _: SessionSettings,
    _: AgentKey,
    _: Shutdown,
) -> Result<(), RunError> {
    Err(RunError::Start(
        "agent run needs Windows; use --mock".to_owned(),
    ))
}

/// Starts the agent over `host` (see [`runtime::start`]) and serves tss-page until
/// `shutdown` fires. Call inside a tokio runtime.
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
    let Started {
        handler,
        pushes,
        tasks,
    } = runtime::start(host, config, dir, clock, settings.build.clone())
        .await
        .map_err(RunError::Start)?;
    tokio::select! {
        () = session::run(settings, key, handler, pushes, shutdown) => Ok(()),
        died = tasks.died() => Err(RunError::TaskDied(died)),
    }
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
