//! The host backend: the service manager, processes, files and A2S, as a real Windows implementation and a mock.

pub mod private_file;
pub mod sddl;
pub mod service_sid;
#[cfg(windows)]
mod windows;

/// The agent's Windows service name; its virtual account is `NT SERVICE\tss-gameserver-agent`.
pub const SERVICE_NAME: &str = "tss-gameserver-agent";
