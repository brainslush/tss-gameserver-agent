//! The host backend: the service manager, processes, files and A2S, as a real Windows implementation and a mock.

pub mod a2s;
mod clock;
pub mod mock;
mod port;

pub use clock::{Clock, ManualClock, SystemClock};
pub use port::{
    A2sInfo, DirEntry, EventSink, GameProcess, HostBackend, HostError, HostEvent, ScmState,
    ServiceInfo, ServiceListing, ServiceStatus, StartMode, Watch,
};
pub mod private_file;
pub mod sddl;
mod security;
pub use security::Security;
pub mod service_sid;
mod setup;
pub use setup::{
    ERROR_SERVICE_MARKED_FOR_DELETE, Installed, ProcessWait, RECOVERY, RECOVERY_RESET,
    ServiceSetup, ServiceSpec,
};
#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::{ProcessExit, WindowsHost, WindowsSecurity, WindowsSetup};

/// The agent's Windows service name; its virtual account is `NT SERVICE\tss-gameserver-agent`.
pub const SERVICE_NAME: &str = "tss-gameserver-agent";
#[cfg_attr(not(windows), allow(dead_code))]
mod windows_rules;
