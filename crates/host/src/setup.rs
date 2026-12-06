//! The service-setup port `agent install` and `agent uninstall` use: create, reconfigure,
//! query, start, stop and delete a Windows service. Separate from [`crate::HostBackend`],
//! which the running agent uses and which must never install anything.

use std::ffi::OsString;
use std::io;
use std::path::PathBuf;
use std::time::Duration;

use crate::ScmState;

/// The delays before the first, second and later restarts after a failure.
pub const RECOVERY: [Duration; 3] = [
    Duration::from_secs(10),
    Duration::from_secs(10),
    Duration::from_secs(60),
];

/// The time without a failure after which the failure count goes back to zero (1 day).
pub const RECOVERY_RESET: Duration = Duration::from_hours(24);

/// What a service should run, and how it is shown.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceSpec {
    /// The executable.
    pub binary: PathBuf,
    /// Its arguments.
    pub args: Vec<OsString>,
    pub display_name: String,
    pub description: String,
}

/// An installed service, as the service manager reports it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Installed {
    pub state: ScmState,
    /// The executable, without arguments.
    pub binary: PathBuf,
    /// While stopped, the code it last exited with, from the structured status: the
    /// service-specific code if it reported one, its Win32 code otherwise (`0` after a clean
    /// stop). `None` while not stopped.
    pub exit_code: Option<u32>,
}

/// What [`ServiceSetup::stop`] did about the service's process once it was Stopped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProcessWait {
    /// It waited until the process had exited.
    Waited,
    /// Nothing to wait for: the service had no process, or it was gone already.
    NotNeeded,
    /// The process couldn't be opened (the OS error, with its code), so `stop` waited for
    /// Stopped only; the process may still be exiting.
    Skipped(String),
}

pub trait ServiceSetup {
    /// The service, or `None` if it doesn't exist.
    ///
    /// # Errors
    /// When the service manager can't be reached or the service can't be read.
    fn query(&self, name: &str) -> io::Result<Option<Installed>>;

    /// Creates it with the virtual account `NT SERVICE\<name>`, own process, delayed auto
    /// start, and recovery actions 10 s / 10 s / 60 s, reset after 1 day, non-crash flag set.
    ///
    /// # Errors
    /// When it exists already, or creating or configuring it fails (it may then exist with
    /// only part of the settings; [`ServiceSetup::update`] completes them).
    fn create(&self, name: &str, spec: &ServiceSpec) -> io::Result<()>;

    /// The same settings on an existing service.
    ///
    /// # Errors
    /// When it doesn't exist or can't be changed.
    fn update(&self, name: &str, spec: &ServiceSpec) -> io::Result<()>;

    /// Marks the service for deletion; it goes once it is stopped and no handle is open.
    /// A service that doesn't exist, or is marked for deletion already, counts as deleted
    /// (`Ok`), so `uninstall` can be rerun.
    ///
    /// # Errors
    /// When it can't be opened or deleted.
    fn delete(&self, name: &str) -> io::Result<()>;

    /// Asks the service manager to start it; doesn't wait for `Running`.
    ///
    /// # Errors
    /// When it can't be started (already running included).
    fn start(&self, name: &str) -> io::Result<()>;

    /// Asks to stop, then waits up to `wait`, all told, for Stopped **and** for the
    /// service's process to have exited (Windows reports Stopped before the process is gone,
    /// so its binary could still be locked); `TimedOut` otherwise. A service that isn't
    /// running counts as stopped, and so does one that doesn't exist (`Ok`, so `uninstall`
    /// can be rerun); neither has a process to wait for. When the process can't be opened,
    /// it still stops the service and waits for Stopped only ([`ProcessWait::Skipped`]).
    ///
    /// # Errors
    /// `TimedOut` as above, or when it can't be stopped or queried.
    fn stop(&self, name: &str, wait: Duration) -> io::Result<ProcessWait>;
}

/// `ERROR_SERVICE_DOES_NOT_EXIST`.
pub(crate) const ERROR_SERVICE_DOES_NOT_EXIST: i32 = 1060;
/// `ERROR_SERVICE_MARKED_FOR_DELETE`: deleted already, gone once its last handle closes.
pub const ERROR_SERVICE_MARKED_FOR_DELETE: i32 = 1072;

/// Whether `e`, from opening or deleting a service, means it is gone or going already.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn deleted_already(e: &io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(ERROR_SERVICE_DOES_NOT_EXIST | ERROR_SERVICE_MARKED_FOR_DELETE)
    )
}

/// The executable of a service command line (`lpBinaryPathName`): the quoted first token,
/// or everything up to the first space or tab. Windows reads the program name this way,
/// without the backslash escapes of the arguments.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn binary_of(command_line: &str) -> PathBuf {
    let line = command_line.trim_start_matches([' ', '\t']);
    let program = match line.strip_prefix('"') {
        Some(rest) => rest.split('"').next().unwrap_or(rest),
        None => line.split([' ', '\t']).next().unwrap_or(line),
    };
    PathBuf::from(program)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn quoted_binary_with_spaces() {
        assert_eq!(
            binary_of(r#""C:\Program Files\TSS\agent.exe" run --config "C:\a b.toml""#),
            PathBuf::from(r"C:\Program Files\TSS\agent.exe")
        );
    }

    #[test]
    fn unquoted_binary() {
        assert_eq!(
            binary_of(r"C:\TSS\agent.exe run"),
            PathBuf::from(r"C:\TSS\agent.exe")
        );
        assert_eq!(
            binary_of(r"C:\TSS\agent.exe"),
            PathBuf::from(r"C:\TSS\agent.exe")
        );
    }

    #[test]
    fn unterminated_quote_takes_the_rest() {
        assert_eq!(binary_of(r#""C:\a b.exe"#), PathBuf::from(r"C:\a b.exe"));
    }

    #[test]
    fn missing_or_marked_for_deletion_counts_as_deleted() {
        assert!(deleted_already(&io::Error::from_raw_os_error(1060)));
        assert!(deleted_already(&io::Error::from_raw_os_error(1072)));
        assert!(!deleted_already(&io::Error::from_raw_os_error(5)));
        assert!(!deleted_already(&io::Error::other("x")));
    }

    #[test]
    fn recovery_matches_the_design() {
        assert_eq!(RECOVERY.map(|d| d.as_secs()), [10, 10, 60]);
        assert_eq!(RECOVERY_RESET.as_secs(), 24 * 60 * 60);
    }

    proptest! {
        #[test]
        fn quoted_path_round_trips(path in r#"[^"\x00]{1,60}"#, args in ".{0,40}") {
            let line = format!("\"{path}\" {args}");
            prop_assert_eq!(binary_of(&line), PathBuf::from(path));
        }

        #[test]
        fn never_panics(line in ".{0,120}") {
            let _ = binary_of(&line);
        }
    }
}
