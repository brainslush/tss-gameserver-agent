//! Files only the agent (and the machine's administrators) may read: the agent's private key.
//!
//! The protection is set when the file is created, so there is no moment in which other
//! accounts could read it.

use std::fmt;
use std::fs::File;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

/// Why a private file is not private.
#[derive(Debug)]
pub enum PrivateFileError {
    Io(io::Error),
    /// Accounts other than the agent's, SYSTEM and Administrators can read the file.
    Readable {
        path: PathBuf,
        by: Vec<String>,
    },
}

impl fmt::Display for PrivateFileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "{e}"),
            Self::Readable { path, by } => write!(
                f,
                "{} can be read by {}; only the agent's account, SYSTEM and Administrators may read it",
                path.display(),
                by.join(", ")
            ),
        }
    }
}

impl std::error::Error for PrivateFileError {}

impl From<io::Error> for PrivateFileError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

/// Creates `path` with `contents`, readable only by its owner (Unix) or by the agent's
/// account, SYSTEM and Administrators (Windows). Fails with `AlreadyExists` if it exists.
///
/// # Errors
/// Any I/O error; a partly written file is removed.
pub fn create(path: &Path, contents: &[u8]) -> io::Result<()> {
    let mut file = open_new(path)?;
    let written = file.write_all(contents).and_then(|()| file.sync_all());
    if written.is_err() {
        drop(file);
        let _ = std::fs::remove_file(path);
    }
    written
}

/// Replaces `path` with a new private file holding `contents`, in one rename.
///
/// # Errors
/// Any I/O error; `path` is unchanged then.
pub fn replace(path: &Path, contents: &[u8]) -> io::Result<()> {
    let mut name = path.file_name().unwrap_or_default().to_owned();
    name.push(".new");
    let new = path.with_file_name(name);
    match std::fs::remove_file(&new) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    create(&new, contents)?;
    std::fs::rename(&new, path).inspect_err(|_| {
        let _ = std::fs::remove_file(&new);
    })
}

/// Checks that only the expected accounts can read `path`.
///
/// # Errors
/// `Readable` naming who else can read it, or `Io`.
pub fn check(path: &Path) -> Result<(), PrivateFileError> {
    let by = other_readers(path)?;
    if by.is_empty() {
        Ok(())
    } else {
        Err(PrivateFileError::Readable {
            path: path.to_owned(),
            by,
        })
    }
}

#[cfg(unix)]
fn open_new(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

#[cfg(unix)]
fn other_readers(path: &Path) -> io::Result<Vec<String>> {
    use std::os::unix::fs::PermissionsExt;
    /// Any permission bit for the group or others.
    const GROUP_OR_OTHER: u32 = 0o077;
    let mode = std::fs::metadata(path)?.permissions().mode() & 0o777;
    Ok(if mode & GROUP_OR_OTHER == 0 {
        Vec::new()
    } else {
        vec![format!("group/other (mode {mode:o})")]
    })
}

#[cfg(windows)]
fn key_sddl() -> String {
    format!(
        "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;{})",
        crate::service_sid::service_sid(crate::SERVICE_NAME)
    )
}

#[cfg(windows)]
fn open_new(path: &Path) -> io::Result<File> {
    /// `ERROR_INVALID_OWNER`: the token may not make Administrators the owner.
    const INVALID_OWNER: i32 = 1307;
    crate::windows::ffi::create_new_with_sddl(path, &key_sddl()).map_err(|e| {
        if e.raw_os_error() == Some(INVALID_OWNER) {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Administrators must own the key file: run this from an elevated (administrator) prompt",
            )
        } else {
            e
        }
    })
}

#[cfg(windows)]
fn other_readers(path: &Path) -> io::Result<Vec<String>> {
    let sid = crate::service_sid::service_sid(crate::SERVICE_NAME);
    let dacl = crate::windows::ffi::security_sddl(path)?;
    Ok(crate::sddl::readers_outside(
        &dacl,
        &["SY", "BA", "S-1-5-18", "S-1-5-32-544", &sid],
    ))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[expect(clippy::unwrap_used, reason = "test helper")]
    fn mode(path: &Path) -> u32 {
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn create_is_owner_only() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.key");
        create(&path, b"secret").unwrap();
        assert_eq!(mode(&path), 0o600);
        assert!(check(&path).is_ok());
    }

    #[test]
    fn create_refuses_existing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.key");
        create(&path, b"old").unwrap();
        let err = create(&path, b"new").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read(&path).unwrap(), b"old");
    }

    #[test]
    fn replace_swaps_contents_and_stays_private() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.key");
        create(&path, b"old").unwrap();
        replace(&path, b"new").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"new");
        assert_eq!(mode(&path), 0o600);
        assert!(!dir.path().join("agent.key.new").exists());
    }

    #[test]
    fn group_readable_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.key");
        create(&path, b"secret").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let err = check(&path).unwrap_err();
        assert!(matches!(&err, PrivateFileError::Readable { by, .. } if !by.is_empty()));
        assert!(err.to_string().contains(&path.display().to_string()));
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;

    #[test]
    fn create_then_check_is_ok() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.key");
        create(&path, b"secret").unwrap();
        check(&path).unwrap();
    }

    #[test]
    fn replace_swaps_contents_and_stays_private() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.key");
        create(&path, b"old").unwrap();
        replace(&path, b"new").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"new");
        assert!(!dir.path().join("agent.key.new").exists());
        check(&path).unwrap();
    }

    #[test]
    fn created_file_is_owned_by_administrators() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.key");
        create(&path, b"secret").unwrap();
        let sddl = crate::windows::ffi::security_sddl(&path).unwrap();
        assert!(sddl.starts_with("O:BA"), "{sddl}");
    }

    #[test]
    fn extra_reader_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.key");
        crate::windows::ffi::create_new_with_sddl(&path, "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;BU)")
            .unwrap();
        let err = check(&path).unwrap_err();
        assert!(
            matches!(&err, PrivateFileError::Readable { by, .. } if by.iter().any(|b| b == "BU"))
        );
    }
}
