//! Bound UDP ports.

use super::ffi;
use crate::HostError;
use crate::windows_rules::udp_local_port;

pub(super) fn udp_port_in_use(port: u16) -> Result<bool, HostError> {
    let ports = ffi::udp_local_ports().map_err(|e| HostError::Io(format!("UDP table: {e}")))?;
    Ok(ports.into_iter().any(|raw| udp_local_port(raw) == port))
}
