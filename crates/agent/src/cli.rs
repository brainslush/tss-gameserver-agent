//! The command line.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};

use std::sync::Arc;

use agent_core::config::Config;
use tokio::sync::broadcast;

use crate::backoff::Timings;
use crate::conn::endpoint;
use crate::dispatch::Unsupported;
use crate::key::{AgentKey, KEY_FILE};
use crate::session::{self, SessionSettings};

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
    Run,
}

/// Runs the command line and returns the process exit code.
pub fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .init();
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
            let key = AgentKey::generate().map_err(|e| e.to_string())?;
            key.save_new(&dir.join(KEY_FILE), force)
                .map_err(|e| e.to_string())?;
            println!("{}", key.public_line());
            Ok(())
        }
        Command::Run => run_agent(&dir),
    }
}

fn run_agent(dir: &std::path::Path) -> Result<(), String> {
    let config = Config::load(dir).map_err(|e| e.to_string())?;
    let key = AgentKey::load(&dir.join(KEY_FILE)).map_err(|e| e.to_string())?;
    let tls = native_tls::TlsConnector::new().map_err(|e| format!("TLS setup: {e}"))?;
    let settings = SessionSettings {
        url: endpoint(config.site_url()),
        site_host: config.site_host().to_owned(),
        tls,
        timings: Timings::default(),
        build: env!("CARGO_PKG_VERSION").to_owned(),
    };
    // Pushes come from the control and log handlers (#9, #12); nothing sends any yet.
    let (pushes, _) = broadcast::channel(64);
    let runtime = tokio::runtime::Runtime::new().map_err(|e| format!("tokio runtime: {e}"))?;
    match runtime.block_on(session::run(settings, key, Arc::new(Unsupported), pushes)) {}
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
