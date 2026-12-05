//! The host backend: the service manager, processes, files and A2S, as a real Windows implementation and a mock.

pub mod a2s;
mod clock;
pub mod mock;
mod port;

pub use clock::{Clock, ManualClock, SystemClock};
pub use port::{
    A2sInfo, DirEntry, GameProcess, HostBackend, HostError, ScmState, ServiceInfo, ServiceStatus,
    StartMode,
};
pub mod private_file;
pub mod sddl;
pub mod service_sid;
#[cfg(windows)]
mod windows;

/// The agent's Windows service name; its virtual account is `NT SERVICE\tss-gameserver-agent`.
pub const SERVICE_NAME: &str = "tss-gameserver-agent";
// Until Task 4 of #7 uses them on Windows too; then narrowed to `not(windows)`.
#[allow(dead_code)]
mod windows_rules;
