//! The agent's lifetime: [`start_and_serve`], the shared body of `agent run` and of the
//! Windows service, and (on Windows) the service dispatcher behind the hidden `service`
//! command.

use std::fmt;
use std::path::Path;
use std::sync::{Arc, Once};
use std::time::Duration;

use agent_core::config::{AGENT_FILE, Config, DISCOVERED_FILE, LogLevel, SitePolicy};
use agent_host::mock::MockHost;
use agent_host::{Clock, SystemClock};

use crate::backoff::Timings;
use crate::cli::serve;
use crate::conn::endpoint;
use crate::key::{AgentKey, KEY_FILE};
use crate::logging::{self, LogOutput};
use crate::runtime::RunError;
use crate::session::SessionSettings;
use crate::shutdown::Shutdown;

/// Why the agent ended with an error. The values are the service-specific exit codes the
/// service reports (`sc.exe query` shows them as `SERVICE_EXIT_CODE`), documented in
/// `docs/install.md`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExitReason {
    /// `agent.toml` or `discovered.toml` can't be read or is invalid.
    Config = 10,
    /// `agent.key` can't be read, is malformed or is not private.
    Key = 11,
    /// The log file can't be opened.
    Log = 12,
    /// A supervised task (the monitor or the log registry) died.
    TaskDied = 20,
    /// Anything else: the agent couldn't start or its runtime failed.
    Runtime = 21,
}

impl ExitReason {
    /// The service-specific exit code.
    #[must_use]
    pub fn code(self) -> u32 {
        self as u32
    }
}

impl fmt::Display for ExitReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Config => "config error",
            Self::Key => "key error",
            Self::Log => "log file error",
            Self::TaskDied => "a supervised task died",
            Self::Runtime => "runtime error",
        })?;
        write!(f, " (exit code {})", self.code())
    }
}

/// How long the tokio runtime may take to wind down after [`start_and_serve`] returned
/// (`Runtime::shutdown_timeout`). A plain drop would wait for every `spawn_blocking` host
/// call in flight; with this bound a stop takes at most [`crate::dispatch::CLOSE_WAIT`] plus
/// this, inside the service's [`STOP_WAIT_HINT`].
pub const RUNTIME_DROP: Duration = Duration::from_secs(5);

/// The wait hint the service reports while starting and stopping.
pub const STOP_WAIT_HINT: Duration = Duration::from_secs(10);

/// What the agent serves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Backend {
    /// This machine (Windows only; elsewhere it fails to start).
    Host,
    /// The fake host built from `fixtures/`; the site must be on this machine.
    Mock,
}

/// Starts the agent over this machine and serves tss-page until `shutdown` fires:
///   1. opens the log (`output`) at `info`;
///   2. loads the config from `dir`, then switches to its `[log] level`;
///   3. loads the key;
///   4. starts the monitor, the log registry and the handler ([`crate::runtime::start`]);
///   5. serves.
///
/// Every failure writes one error line, naming the file or the task, before it returns.
/// The log can't record its own failure; that one goes to stderr. Call inside a tokio
/// runtime; drop that runtime with [`RUNTIME_DROP`] afterwards.
///
/// # Errors
/// The [`ExitReason`] of the failure.
pub async fn start_and_serve(
    dir: &Path,
    output: LogOutput,
    shutdown: Shutdown,
) -> Result<(), ExitReason> {
    start_and_serve_on(Backend::Host, dir, output, shutdown).await
}

/// [`start_and_serve`] over `backend`.
pub(crate) async fn start_and_serve_on(
    backend: Backend,
    dir: &Path,
    output: LogOutput,
    shutdown: Shutdown,
) -> Result<(), ExitReason> {
    // Opened before the config so a config error lands in the file too; the configured
    // level applies right after.
    let log = logging::init(output, LogLevel::Info).map_err(|e| {
        eprintln!("error: cannot open the agent log: {e}");
        ExitReason::Log
    })?;
    log_panics();

    let policy = match backend {
        Backend::Host => SitePolicy::HttpsOnly,
        Backend::Mock => SitePolicy::LoopbackOnly,
    };
    let config = Config::load_with(dir, policy).map_err(|e| {
        tracing::error!(
            "cannot load the config ({AGENT_FILE}, {DISCOVERED_FILE} in {}): {e}",
            dir.display()
        );
        ExitReason::Config
    })?;
    if let Err(e) = log.set_level(config.log_level()) {
        tracing::warn!("cannot apply [log] level, staying at info: {e}");
    }
    let key_file = dir.join(KEY_FILE);
    let key = AgentKey::load(&key_file).map_err(|e| {
        tracing::error!("cannot load the key {}: {e}", key_file.display());
        ExitReason::Key
    })?;
    let tls = native_tls::TlsConnector::new().map_err(|e| {
        tracing::error!("TLS setup: {e}");
        ExitReason::Runtime
    })?;
    let settings = SessionSettings {
        url: endpoint(config.site_url()),
        site_host: config.site_host().to_owned(),
        tls,
        timings: Timings::default(),
        build: env!("CARGO_PKG_VERSION").to_owned(),
    };
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    tracing::info!(build = %settings.build, site = %config.site_url(), "starting");

    let served = match backend {
        Backend::Mock => {
            tracing::warn!("--mock: serving a fake host built from fixtures, not this machine");
            match MockHost::new(Arc::clone(&clock)) {
                Ok(host) => {
                    serve(Arc::new(host), &config, dir, clock, settings, key, shutdown).await
                }
                Err(e) => Err(RunError::Start(e)),
            }
        }
        Backend::Host => serve_host(&config, dir, clock, settings, key, shutdown).await,
    };
    match served {
        Ok(()) => {
            tracing::info!("stopped on request");
            Ok(())
        }
        Err(RunError::TaskDied(died)) => {
            tracing::error!(task = died.task, message = %died.message, "a supervised task died; exiting");
            Err(ExitReason::TaskDied)
        }
        Err(RunError::Start(message)) => {
            tracing::error!("cannot start: {message}");
            Err(ExitReason::Runtime)
        }
    }
}

/// Logs every panic at error level before the default hook prints it, so a panic reaches
/// the service's log file. Installed once per process.
fn log_panics() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let default = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            tracing::error!("panic: {info}");
            default(info);
        }));
    });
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

#[cfg(windows)]
pub use windows::dispatch;

#[cfg(windows)]
mod windows {
    use std::ffi::OsString;
    use std::panic::AssertUnwindSafe;
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, OnceLock};
    use std::time::Duration;

    use agent_host::SERVICE_NAME;
    use windows_service::service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
        ServiceType,
    };
    use windows_service::service_control_handler::{
        self, ServiceControlHandlerResult, ServiceStatusHandle,
    };
    use windows_service::{define_windows_service, service_dispatcher};

    use super::{ExitReason, RUNTIME_DROP, STOP_WAIT_HINT, start_and_serve};
    use crate::logging::{LOG_DIR, LogOutput};
    use crate::shutdown::Shutdown;

    /// The config dir, handed from the command line to the service's main.
    static CONFIG_DIR: OnceLock<PathBuf> = OnceLock::new();

    define_windows_service!(ffi_service_main, service_main);

    /// Hands the process to the service manager until the service stops. Only the service
    /// manager can start it this way.
    ///
    /// # Errors
    /// When the process wasn't started by the service manager.
    pub fn dispatch(dir: PathBuf) -> Result<(), String> {
        let _ = CONFIG_DIR.set(dir);
        service_dispatcher::start(SERVICE_NAME, ffi_service_main).map_err(|e| {
            format!("`service` is for the service manager only; use `run` instead ({e})")
        })
    }

    fn status(
        state: ServiceState,
        accept: ServiceControlAccept,
        exit_code: ServiceExitCode,
    ) -> ServiceStatus {
        let pending = matches!(
            state,
            ServiceState::StartPending | ServiceState::StopPending
        );
        ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: accept,
            exit_code,
            checkpoint: u32::from(pending),
            wait_hint: if pending {
                STOP_WAIT_HINT
            } else {
                Duration::ZERO
            },
            process_id: None,
        }
    }

    fn report(handle: ServiceStatusHandle, state: ServiceState, accept: ServiceControlAccept) {
        if let Err(e) = handle.set_service_status(status(state, accept, ServiceExitCode::Win32(0)))
        {
            tracing::warn!(?state, "cannot report the service state: {e}");
        }
    }

    fn service_main(_arguments: Vec<OsString>) {
        let Some(dir) = CONFIG_DIR.get() else {
            return;
        };
        let (trigger, shutdown) = Shutdown::new();
        let registered: Arc<OnceLock<ServiceStatusHandle>> = Arc::new(OnceLock::new());
        // The handler (and with it the trigger) lives as long as the process.
        let handler = {
            let registered = Arc::clone(&registered);
            move |control| match control {
                ServiceControl::Stop | ServiceControl::Shutdown => {
                    if let Some(&handle) = registered.get() {
                        report(
                            handle,
                            ServiceState::StopPending,
                            ServiceControlAccept::empty(),
                        );
                    }
                    tracing::info!("stop requested by the service manager");
                    trigger.trigger();
                    ServiceControlHandlerResult::NoError
                }
                ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
                _ => ServiceControlHandlerResult::NotImplemented,
            }
        };
        let handle = match service_control_handler::register(SERVICE_NAME, handler) {
            Ok(handle) => handle,
            Err(e) => {
                eprintln!("error: cannot register with the service manager: {e}");
                return;
            }
        };
        let _ = registered.set(handle);
        report(
            handle,
            ServiceState::StartPending,
            ServiceControlAccept::empty(),
        );

        let exit_code = match serve(dir, shutdown, handle) {
            Ok(()) => ServiceExitCode::Win32(0),
            Err(reason) => ServiceExitCode::ServiceSpecific(reason.code()),
        };
        // Nothing logs to the file any more (its writer flushed when `start_and_serve`
        // returned); a failure here can only go to stderr, which nobody reads.
        if let Err(e) = handle.set_service_status(status(
            ServiceState::Stopped,
            ServiceControlAccept::empty(),
            exit_code,
        )) {
            eprintln!("error: cannot report Stopped: {e}");
        }
    }

    /// Builds the runtime, reports Running and runs [`start_and_serve`] with the log in
    /// `dir\logs`; then drops the runtime within [`RUNTIME_DROP`].
    fn serve(
        dir: &Path,
        shutdown: Shutdown,
        handle: ServiceStatusHandle,
    ) -> Result<(), ExitReason> {
        let runtime = tokio::runtime::Runtime::new().map_err(|e| {
            eprintln!("error: tokio runtime: {e}");
            ExitReason::Runtime
        })?;
        report(
            handle,
            ServiceState::Running,
            ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
        );
        let output = LogOutput::File(dir.join(LOG_DIR));
        // A panic in the body has been logged by the panic hook; unwinding dropped the log
        // guard, which flushed the file. The service still reports Stopped with a code.
        let result = std::panic::catch_unwind(AssertUnwindSafe(|| {
            runtime.block_on(start_and_serve(dir, output, shutdown))
        }))
        .unwrap_or(Err(ExitReason::Runtime));
        runtime.shutdown_timeout(RUNTIME_DROP);
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dispatch::CLOSE_WAIT;

    #[test]
    fn exit_codes_match_the_docs() {
        assert_eq!(
            [
                ExitReason::Config,
                ExitReason::Key,
                ExitReason::Log,
                ExitReason::TaskDied,
                ExitReason::Runtime,
            ]
            .map(ExitReason::code),
            [10, 11, 12, 20, 21]
        );
    }

    #[test]
    fn a_stop_fits_the_wait_hint() {
        assert!(CLOSE_WAIT + RUNTIME_DROP < STOP_WAIT_HINT);
    }
}
