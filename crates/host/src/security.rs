//! The security port `agent discover` uses: DACLs of services and paths as SDDL, private
//! directories and elevation. Separate from [`crate::HostBackend`], which the running agent
//! uses and which must never change permissions.

use std::io;
use std::path::Path;

use agent_protocol::ServiceId;

pub trait Security {
    /// The service's DACL as SDDL (`D:…`).
    ///
    /// # Errors
    /// When the service can't be opened for `READ_CONTROL` or read.
    fn service_dacl(&self, service: &ServiceId) -> io::Result<String>;

    /// Replaces the service's DACL.
    ///
    /// # Errors
    /// When the service can't be opened for `WRITE_DAC`, or `dacl` isn't valid SDDL.
    fn set_service_dacl(&self, service: &ServiceId, dacl: &str) -> io::Result<()>;

    /// The path's DACL as SDDL (`D:…`, flags included); `None` if the path doesn't exist.
    ///
    /// # Errors
    /// When the path exists but its DACL can't be read.
    fn path_dacl(&self, path: &Path) -> io::Result<Option<String>>;

    /// The path's owner and DACL as SDDL (`O:…D:…`); `None` if the path doesn't exist.
    ///
    /// # Errors
    /// When the path exists but its descriptor can't be read.
    fn path_security(&self, path: &Path) -> io::Result<Option<String>>;

    /// Sets the explicit ACEs and flags of `dacl`; inherited ACEs are recomputed by Windows.
    ///
    /// # Errors
    /// When `dacl` isn't valid SDDL or the DACL can't be written.
    fn set_path_dacl(&self, path: &Path, dacl: &str) -> io::Result<()>;

    /// Creates a directory: with `sddl` as its descriptor, or inheriting from its parent
    /// when `None`. A part `sddl` leaves out comes from the defaults: no `D:` means the DACL
    /// is inherited, so `O:BA` alone only sets the owner. Parents must exist.
    ///
    /// # Errors
    /// When it exists already, a parent is missing, or `sddl` isn't valid.
    fn create_dir(&self, path: &Path, sddl: Option<&str>) -> io::Result<()>;

    /// Creates a new file for writing with `sddl` as its descriptor from the start. A part
    /// `sddl` leaves out comes from the defaults: no `D:` means the DACL is inherited from
    /// the parent, so `O:BA` alone only sets the owner.
    ///
    /// # Errors
    /// When it exists already, the parent is missing, `sddl` isn't valid, or the token may
    /// not set the owner it names.
    fn create_file(&self, path: &Path, sddl: &str) -> io::Result<std::fs::File>;

    /// Whether this process runs elevated.
    ///
    /// # Errors
    /// When the process token can't be read.
    fn is_elevated(&self) -> io::Result<bool>;

    /// The user SID of this process's token, spelled as [`path_security`] spells an owner
    /// (an alias such as `LA` where SDDL has one, `S-1-…` otherwise), so the two compare.
    ///
    /// # Errors
    /// When the process token can't be read.
    ///
    /// [`path_security`]: Self::path_security
    fn token_user(&self) -> io::Result<String>;

    /// Makes `owner` (an SDDL SID or alias, such as `BA`) the owner of `path`.
    ///
    /// # Errors
    /// When `owner` isn't valid, the path is missing, or the token may not set that owner.
    fn set_path_owner(&self, path: &Path, owner: &str) -> io::Result<()>;
}
