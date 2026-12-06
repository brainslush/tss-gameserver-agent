//! The host backend port: what the agent asks of the host, as raw facts.
//!
//! The port reports what the Windows service manager, the process table, the file system and
//! an A2S query say. It never decides panel states (Listening, Online, headless-client states):
//! those are derived from these facts in `agent-core`, so the same logic runs against the mock
//! and the real host.

use std::fmt;
use std::io::{Read, Seek};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::SystemTime;

use agent_core::config::WinPath;
use agent_protocol::ServiceId;

/// A service's state as the service manager reports it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScmState {
    Stopped,
    StartPending,
    Running,
    StopPending,
}

/// A service's start mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartMode {
    Auto,
    Manual,
    Disabled,
}

/// What the service manager says about one service right now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServiceStatus {
    pub state: ScmState,
    pub start_mode: StartMode,
    /// The service's own process (the FireDaemon wrapper), while it has one.
    pub pid: Option<u32>,
}

/// One installed service.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceInfo {
    pub name: ServiceId,
    pub status: ServiceStatus,
    /// The service's binary path and arguments, as configured.
    pub path_name: String,
}

/// Every installed service, and those that couldn't be read.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ServiceListing {
    pub services: Vec<ServiceInfo>,
    /// The raw names (lossy UTF-8) of the services whose name or config couldn't be read.
    pub unreadable: Vec<String>,
}

/// The game process (`arma3server_x64.exe`) under a service's wrapper.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GameProcess {
    pub pid: u32,
    /// When the process started; `None` when the agent may not read it (a process owned by
    /// another account, such as `LocalSystem`).
    pub started_at: Option<SystemTime>,
}

/// One entry of a directory listing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirEntry {
    pub name: String,
    pub size: u64,
    pub modified: SystemTime,
    /// When the file was created: for a log, the start of its run.
    pub created: SystemTime,
}

/// A game server's answer to an A2S info query.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct A2sInfo {
    /// The server name, as Arma cuts it (63 bytes).
    pub name: String,
    /// Empty while Arma waits for a mission.
    pub map: String,
    /// The A2S "game" field: Arma puts `Waiting` there while no mission runs and the mission
    /// name while one does.
    pub mission: String,
    pub players: u8,
    pub max_players: u8,
}

/// Something changed on the host. Events say what to look at, not the new state: the receiver
/// re-reads the facts, so a late or merged event can only make a state later, never wrong.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostEvent {
    /// A watched service's state or process changed.
    Service(ServiceId),
    /// A file appeared in a watched directory.
    FileCreated { dir: WinPath, name: String },
    /// A file disappeared from a watched directory.
    FileRemoved { dir: WinPath, name: String },
    /// Events may have been lost: re-read everything.
    Resync,
}

/// Where a watch delivers its events. Called from any thread, possibly while the host holds a
/// lock: it must not call the host (send the event on a channel instead).
pub type EventSink = Arc<dyn Fn(HostEvent) + Send + Sync>;

/// A running subscription; dropping it stops the events.
pub struct Watch {
    stop: Option<Box<dyn FnOnce() + Send>>,
    retry: Option<Box<dyn Fn() + Send + Sync>>,
}

impl Watch {
    /// A watch that runs `stop` when dropped.
    pub fn new(stop: impl FnOnce() + Send + 'static) -> Self {
        Self {
            stop: Some(Box::new(stop)),
            retry: None,
        }
    }

    /// A watch that runs `stop` when dropped and `retry` on [`Self::retry`].
    pub fn with_retry(
        stop: impl FnOnce() + Send + 'static,
        retry: impl Fn() + Send + Sync + 'static,
    ) -> Self {
        Self {
            stop: Some(Box::new(stop)),
            retry: Some(Box::new(retry)),
        }
    }

    /// A watch with nothing to stop.
    #[must_use]
    pub fn none() -> Self {
        Self {
            stop: None,
            retry: None,
        }
    }

    /// Asks the watch to re-open what it lost (a directory that vanished or never opened).
    /// Returns at once; a re-opened directory is followed by [`HostEvent::Resync`]. Does
    /// nothing for a watch that can't lose anything.
    pub fn retry(&self) {
        if let Some(retry) = &self.retry {
            retry();
        }
    }
}

impl Drop for Watch {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            stop();
        }
    }
}

impl fmt::Debug for Watch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Watch")
    }
}

/// Why a host call failed.
///
/// The service variants mirror the service manager's errors, so the Windows backend maps them
/// one to one: `NotStopped` is `ERROR_SERVICE_ALREADY_RUNNING`, `NotActive` is
/// `ERROR_SERVICE_NOT_ACTIVE`, `CannotAcceptControl` is `ERROR_SERVICE_CANNOT_ACCEPT_CTRL`,
/// `Disabled` is `ERROR_SERVICE_DISABLED`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostError {
    UnknownService(ServiceId),
    Disabled,
    NotStopped,
    NotActive,
    CannotAcceptControl,
    NotFound(String),
    AccessDenied(String),
    Io(String),
}

impl fmt::Display for HostError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownService(s) => write!(f, "no service named `{}`", s.as_str()),
            Self::Disabled => f.write_str("the service is disabled"),
            Self::NotStopped => f.write_str("the service is not stopped"),
            Self::NotActive => f.write_str("the service is not running"),
            Self::CannotAcceptControl => {
                f.write_str("the service cannot take that command in its current state")
            }
            Self::NotFound(p) => write!(f, "not found: {p}"),
            Self::AccessDenied(p) => write!(f, "access denied: {p}"),
            Self::Io(m) => write!(f, "host I/O error: {m}"),
        }
    }
}

impl std::error::Error for HostError {}

/// Everything the agent asks of the host. Calls block; async callers use `spawn_blocking`.
pub trait HostBackend: Send + Sync {
    /// An open file, readable while others write, rename or delete it.
    type File: Read + Seek + Send;

    /// Every installed service (Windows: `EnumServicesStatusExW` plus each service's config).
    ///
    /// # Errors
    /// When the service manager can't be asked.
    fn services(&self) -> Result<Vec<ServiceInfo>, HostError>;

    /// Every installed service, and the names of those whose name or config couldn't be
    /// read (Windows: as [`services`](Self::services), which leaves those out).
    ///
    /// # Errors
    /// When the service manager can't be asked.
    fn service_listing(&self) -> Result<ServiceListing, HostError> {
        self.services().map(|services| ServiceListing {
            services,
            unreadable: Vec::new(),
        })
    }

    /// One service's status (Windows: `QueryServiceStatusEx`, `QueryServiceConfigW`).
    ///
    /// # Errors
    /// `UnknownService`, or when the service manager can't be asked.
    fn status(&self, service: &ServiceId) -> Result<ServiceStatus, HostError>;

    /// Asks the service manager to start a service (Windows: `StartServiceW`).
    ///
    /// # Errors
    /// `UnknownService`, `Disabled`, `NotStopped`, `AccessDenied`.
    fn start(&self, service: &ServiceId) -> Result<(), HostError>;

    /// Asks the service manager to stop a service (Windows: `ControlService(SERVICE_CONTROL_STOP)`).
    ///
    /// # Errors
    /// `UnknownService`, `NotActive`, `CannotAcceptControl`, `AccessDenied`.
    fn stop(&self, service: &ServiceId) -> Result<(), HostError>;

    /// The game process under the service's wrapper, if there is one (Windows: a toolhelp
    /// snapshot, the child of the wrapper PID).
    ///
    /// # Errors
    /// `UnknownService`, or when the process table can't be read.
    fn game_process(&self, service: &ServiceId) -> Result<Option<GameProcess>, HostError>;

    /// Whether any process has bound this UDP port (Windows: `GetExtendedUdpTable`).
    ///
    /// # Errors
    /// When the table can't be read.
    fn udp_port_in_use(&self, port: u16) -> Result<bool, HostError>;

    /// The plain files in a directory: no directories, no links or junctions (any reparse
    /// point), so a link named like a log is never offered (Windows: `FindFirstFileW`).
    ///
    /// # Errors
    /// `NotFound`, `AccessDenied`, `Io`.
    fn list_dir(&self, dir: &WinPath) -> Result<Vec<DirEntry>, HostError>;

    /// Opens a file for reading without blocking its writer (Windows: `CreateFileW` with
    /// `FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE`). A link or junction is not
    /// followed: opening one is `AccessDenied`, even if it appeared after the listing.
    ///
    /// # Errors
    /// `NotFound`, `AccessDenied`, `Io`.
    fn open_shared(&self, file: &WinPath) -> Result<Self::File, HostError>;

    /// Asks a game server for its A2S info; `None` when nothing answers within a second.
    ///
    /// # Errors
    /// When the query can't be sent at all.
    fn a2s_info(&self, addr: SocketAddr) -> Result<Option<A2sInfo>, HostError>;

    /// Delivers events for `services` (state or process changes) and for files created or
    /// removed in `dirs` until the returned [`Watch`] is dropped. A directory that doesn't
    /// exist, or vanishes, is watched again once it exists at the next [`Watch::retry`] or
    /// event, and a [`HostEvent::Resync`] follows. (Windows: `NotifyServiceStatusChangeW` and `ReadDirectoryChangesW` on one
    /// thread.)
    ///
    /// # Errors
    /// When the subscription can't be set up at all.
    fn watch(
        &self,
        services: &[ServiceId],
        dirs: &[WinPath],
        sink: EventSink,
    ) -> Result<Watch, HostError>;

    /// The host's local time minus UTC at `at`, in seconds (RPT names are local time).
    ///
    /// # Errors
    /// When the time zone can't be read.
    fn utc_offset(&self, at: SystemTime) -> Result<i32, HostError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_error_messages_name_the_thing() {
        let id = ServiceId::try_from("X").unwrap();
        assert!(HostError::UnknownService(id).to_string().contains('X'));
        assert!(
            HostError::NotFound("C:\\a".into())
                .to_string()
                .contains("C:\\a")
        );
    }
}
