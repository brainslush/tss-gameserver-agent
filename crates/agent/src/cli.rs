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
use crate::runtime;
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
    }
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
    let build = env!("CARGO_PKG_VERSION").to_owned();
    let settings = SessionSettings {
        url: endpoint(config.site_url()),
        site_host: config.site_host().to_owned(),
        tls,
        timings: Timings::default(),
        build: build.clone(),
    };
    let runtime = tokio::runtime::Runtime::new().map_err(|e| format!("tokio runtime: {e}"))?;
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    runtime.block_on(async move {
        if mock {
            tracing::warn!("--mock: serving a fake host built from fixtures, not this machine");
            let host = Arc::new(MockHost::new(Arc::clone(&clock))?);
            serve(host, &config, dir, clock, build, settings, key).await
        } else {
            serve_host(&config, dir, clock, build, settings, key).await
        }
    })
}

#[cfg(windows)]
async fn serve_host(
    config: &Config,
    dir: &Path,
    clock: Arc<dyn Clock>,
    build: String,
    settings: SessionSettings,
    key: AgentKey,
) -> Result<(), String> {
    let host = Arc::new(agent_host::WindowsHost::new());
    serve(host, config, dir, clock, build, settings, key).await
}

#[cfg(not(windows))]
#[allow(clippy::unused_async, reason = "mirrors the Windows version")]
async fn serve_host(
    _: &Config,
    _: &Path,
    _: Arc<dyn Clock>,
    _: String,
    _: SessionSettings,
    _: AgentKey,
) -> Result<(), String> {
    Err("agent run needs Windows; use --mock".to_owned())
}

async fn serve<H: HostBackend + 'static>(
    host: Arc<H>,
    config: &Config,
    dir: &Path,
    clock: Arc<dyn Clock>,
    build: String,
    settings: SessionSettings,
    key: AgentKey,
) -> Result<(), String>
where
    H::File: 'static,
{
    let (handler, pushes) = runtime::start(host, config, dir, clock, build).await?;
    // Never triggered: Ctrl+C is wired to it in a later change.
    let (_trigger, shutdown) = Shutdown::new();
    session::run(settings, key, handler, pushes, shutdown).await;
    Ok(())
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
