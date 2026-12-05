//! Candidates and their FireDaemon export, through a private temp dir.

use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use agent_core::config::WinPath;
use agent_core::firedaemon_xml;
use agent_core::inference::{InferError, Inferred, Reader, infer};
use agent_host::Security;
use agent_host::sddl::readers_outside;
use agent_protocol::ServiceId;
use regex::Regex;

/// The temp dir's whole descriptor: owned by Administrators, SYSTEM and Administrators only,
/// nothing inherited.
pub const TEMP_DIR_SDDL: &str = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

/// `FireDaemon.exe`, quoted or not, run with `-s` (as a service host).
static SERVICE_HOST: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r#"(?i)^\s*(?:"([^"]*\\firedaemon\.exe)"|(\S.*?\\firedaemon\.exe))\s+-s(?:\s|$)"#)
        .ok()
});

/// The `FireDaemon.exe` of a service whose `PathName` runs it as a service host (`… -s`).
#[must_use]
pub fn firedaemon_exe(path_name: &str) -> Option<WinPath> {
    let caps = SERVICE_HOST.as_ref()?.captures(path_name)?;
    let exe = caps.get(1).or_else(|| caps.get(2))?;
    WinPath::parse(exe.as_str()).ok()
}

pub trait FireDaemon {
    /// Runs `<exe> --export "<service>" "<to>"`; its exit code. Output is discarded.
    ///
    /// # Errors
    /// When the program can't be run.
    fn export(&self, exe: &WinPath, service: &ServiceId, to: &Path) -> io::Result<i32>;
}

/// The real FireDaemon command line.
#[derive(Clone, Copy, Debug, Default)]
pub struct FireDaemonCli;

impl FireDaemon for FireDaemonCli {
    fn export(&self, exe: &WinPath, service: &ServiceId, to: &Path) -> io::Result<i32> {
        let mut command = std::process::Command::new(exe.as_str());
        command
            .arg("--export")
            .arg(service.as_str())
            .arg(to)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt as _;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            command.creation_flags(CREATE_NO_WINDOW);
        }
        // No exit code means it was killed: count that as a failure.
        Ok(command.status()?.code().unwrap_or(-1))
    }
}

/// `<config dir>\tmp`, created private if missing; refused if anyone else can read it or
/// owns it (an owner can always rewrite the DACL).
///
/// # Errors
/// A message naming the folder, when it can't be created or read, or others can read it.
pub fn temp_dir(config_dir: &Path, security: &impl Security) -> Result<PathBuf, String> {
    let dir = config_dir.join("tmp");
    let shown = dir.display();
    let sddl = match security.path_security(&dir) {
        Ok(Some(sddl)) => sddl,
        Ok(None) => {
            security
                .create_dir(&dir, Some(TEMP_DIR_SDDL))
                .map_err(|e| format!("can't create {shown}: {e}"))?;
            security
                .path_security(&dir)
                .map_err(|e| format!("can't read the permissions of {shown}: {e}"))?
                .ok_or_else(|| format!("{shown} vanished after it was created"))?
        }
        Err(e) => return Err(format!("can't read the permissions of {shown}: {e}")),
    };
    let readers = readers_outside(&sddl, &["SY", "BA"]);
    if readers.is_empty() {
        sweep(&dir)?;
        Ok(dir)
    } else {
        Err(format!(
            "{shown} can be read or is owned by more than SYSTEM and Administrators ({}); \
             delete it so it is created private",
            readers.join(", ")
        ))
    }
}

/// Deletes the exports an earlier run left behind (killed mid-export, say).
fn sweep(dir: &Path) -> Result<(), String> {
    let left = |e: &dyn fmt::Display| format!("can't clear {}: {e}", dir.display());
    for entry in std::fs::read_dir(dir).map_err(|e| left(&e))? {
        let path = entry.map_err(|e| left(&e))?.path();
        if path
            .extension()
            .is_some_and(|x| x.eq_ignore_ascii_case("xml"))
        {
            std::fs::remove_file(&path).map_err(|e| {
                format!(
                    "an earlier export, {}, can't be deleted: {e}",
                    path.display()
                )
            })?;
        }
    }
    Ok(())
}

/// Why one candidate couldn't be read. Never holds export text or parameters.
#[derive(Debug)]
pub enum CandidateError {
    /// FireDaemon exited with this code.
    Export {
        code: i32,
    },
    /// FireDaemon couldn't be run.
    Run(String),
    /// The export couldn't be read.
    Read(String),
    /// The export couldn't be deleted.
    Delete(String),
    /// The export isn't what we expect (the parser's message, which holds no values).
    Xml(String),
    Infer(InferError),
}

impl fmt::Display for CandidateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Export { code } => write!(f, "FireDaemon's export exited with code {code}"),
            Self::Run(e) => write!(f, "FireDaemon couldn't be run: {e}"),
            Self::Read(e) => write!(f, "the export couldn't be read: {e}"),
            Self::Delete(e) => write!(f, "the export couldn't be deleted: {e}"),
            Self::Xml(e) => write!(f, "the export isn't understood: {e}"),
            Self::Infer(e) => write!(f, "{e}"),
        }
    }
}

/// Deletes the export when dropped, whatever happened.
struct Remove<'a>(&'a Path);

impl Drop for Remove<'_> {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(self.0);
    }
}

/// Exports, reads, deletes, parses and infers one service. The file is deleted before
/// parsing and, by a guard, on every other path (panic included). An export still there
/// afterwards is reported as [`CandidateError::Delete`], naming the first failure too.
///
/// # Errors
/// The step that failed.
pub fn export_one(
    fd: &impl FireDaemon,
    exe: &WinPath,
    service: &ServiceId,
    tmp: &Path,
    read: &Reader<'_>,
) -> Result<Inferred, CandidateError> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|e| CandidateError::Run(e.to_string()))?;
    let name = u128::from_be_bytes(bytes);
    let file = tmp.join(format!("{name:032x}.xml"));
    let result = export_into(fd, exe, service, &file, read);
    match (std::fs::symlink_metadata(&file), result) {
        (Err(_), result) => result,
        (Ok(_), Ok(_)) => Err(CandidateError::Delete("it is still there".to_owned())),
        (Ok(_), Err(CandidateError::Delete(e))) => Err(CandidateError::Delete(e)),
        (Ok(_), Err(e)) => Err(CandidateError::Delete(format!(
            "it is still there after: {e}"
        ))),
    }
}

fn export_into(
    fd: &impl FireDaemon,
    exe: &WinPath,
    service: &ServiceId,
    file: &Path,
    read: &Reader<'_>,
) -> Result<Inferred, CandidateError> {
    let _guard = Remove(file);
    let code = fd
        .export(exe, service, file)
        .map_err(|e| CandidateError::Run(e.to_string()))?;
    if code != 0 {
        return Err(CandidateError::Export { code });
    }
    let text = std::fs::read_to_string(file).map_err(|e| CandidateError::Read(e.to_string()))?;
    std::fs::remove_file(file).map_err(|e| CandidateError::Delete(e.to_string()))?;
    let parsed =
        firedaemon_xml::parse(text.trim_start_matches('\u{feff}')).map_err(CandidateError::Xml)?;
    infer(&parsed, read).map_err(CandidateError::Infer)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "tests")]

    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};
    use std::{fs, io};

    use agent_core::config::WinPath;
    use agent_core::inference::{InferError, Role};
    use agent_protocol::ServiceId;

    use super::super::fake::{FakeSecurity, files, fixture, reader};
    use super::*;

    /// Writes `content` to the export target and exits with `code`.
    struct Fake {
        content: String,
        code: i32,
    }

    impl FireDaemon for Fake {
        fn export(&self, _exe: &WinPath, _service: &ServiceId, to: &Path) -> io::Result<i32> {
            fs::write(to, &self.content)?;
            Ok(self.code)
        }
    }

    fn hc1() -> Fake {
        Fake {
            content: fixture("firedaemon/export-TSS-HC1.xml"),
            code: 0,
        }
    }

    fn exe() -> WinPath {
        WinPath::parse(r"C:\Program Files\FireDaemon Pro\FireDaemon.exe").unwrap()
    }

    fn id() -> ServiceId {
        ServiceId::try_from("TSS-HC1").unwrap()
    }

    fn is_empty(dir: &Path) -> bool {
        fs::read_dir(dir).unwrap().next().is_none()
    }

    #[test]
    fn firedaemon_exe_from_path_names() {
        let want = Some(exe());
        assert_eq!(
            firedaemon_exe(r#""C:\Program Files\FireDaemon Pro\FireDaemon.exe" -s"#),
            want
        );
        assert_eq!(
            firedaemon_exe(r"C:\Program Files\FireDaemon Pro\FireDaemon.exe -s"),
            want
        );
        assert_eq!(
            firedaemon_exe(r#""c:\program files\firedaemon pro\firedaemon.exe" -s"#)
                .map(|p| p.as_str().to_ascii_lowercase()),
            Some(r"c:\program files\firedaemon pro\firedaemon.exe".to_owned())
        );
        let servy = fixture("scm/all-managed-services.txt")
            .lines()
            .find(|l| l.starts_with("Servy-TSS-HC2"))
            .unwrap()
            .rsplit('|')
            .next()
            .unwrap()
            .trim()
            .to_owned();
        assert_eq!(firedaemon_exe(&servy), None);
        assert_eq!(
            firedaemon_exe(r#""C:\Program Files\FireDaemon Pro\FireDaemon.exe""#),
            None
        );
        assert_eq!(
            firedaemon_exe(r#""C:\Program Files\FireDaemon Pro\FireDaemon.exe" -start"#),
            None
        );
    }

    #[test]
    fn export_infers_the_fixture() {
        let tmp = tempfile::tempdir().unwrap();
        let files = files();
        let got = export_one(&hc1(), &exe(), &id(), tmp.path(), &reader(&files)).unwrap();
        assert!(matches!(
            got.role,
            Role::HeadlessClient {
                connect_port: 2330,
                ..
            }
        ));
        assert!(is_empty(tmp.path()));
    }

    #[test]
    fn export_file_is_gone_after_every_outcome() {
        let files = files();
        let none = BTreeMap::new();
        let broken = Fake {
            content: "<broken".into(),
            code: 0,
        };
        let failing = Fake { code: 3, ..hc1() };
        let cases: [(&Fake, &BTreeMap<String, String>); 4] = [
            (&hc1(), &files),
            (&broken, &files),
            (&hc1(), &none),
            (&failing, &files),
        ];
        for (i, (fd, files)) in cases.into_iter().enumerate() {
            let tmp = tempfile::tempdir().unwrap();
            let got = export_one(fd, &exe(), &id(), tmp.path(), &reader(files));
            match i {
                0 => assert!(got.is_ok()),
                1 => assert!(matches!(got, Err(CandidateError::Xml(_))), "{got:?}"),
                2 => assert!(matches!(got, Err(CandidateError::Infer(_))), "{got:?}"),
                _ => assert!(
                    matches!(got, Err(CandidateError::Export { code: 3 })),
                    "{got:?}"
                ),
            }
            assert!(is_empty(tmp.path()), "case {i}");
        }
        let tmp = tempfile::tempdir().unwrap();
        let panicking = |_: &WinPath| -> Result<String, String> { panic!("reader") };
        let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            export_one(&hc1(), &exe(), &id(), tmp.path(), &panicking)
        }));
        assert!(caught.is_err());
        assert!(is_empty(tmp.path()));
    }

    #[test]
    fn errors_show_no_parameters() {
        let tmp = tempfile::tempdir().unwrap();
        let none = BTreeMap::new();
        let e = export_one(&hc1(), &exe(), &id(), tmp.path(), &reader(&none)).unwrap_err();
        assert!(
            matches!(e, CandidateError::Infer(InferError::Read { .. })),
            "{e:?}"
        );
        let shown = format!("{e} {e:?}");
        assert!(!shown.contains("-password"), "{shown}");
        assert!(!shown.contains("REDACTED"), "{shown}");
    }

    #[test]
    fn temp_dir_is_created_private() {
        let config = tempfile::tempdir().unwrap();
        let security = FakeSecurity::default();
        let got = temp_dir(config.path(), &security).unwrap();
        assert_eq!(got, config.path().join("tmp"));
        assert_eq!(
            security.creates(),
            vec![(got.clone(), Some(TEMP_DIR_SDDL.to_owned()))]
        );
        assert_eq!(TEMP_DIR_SDDL, "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
        // Present already and readable by Users: refused.
        let security = FakeSecurity::default();
        security.set_path(&got, "D:P(A;OICI;FA;;;SY)(A;;FR;;;BU)");
        assert!(temp_dir(config.path(), &security).is_err());
        let _: PathBuf = got;
    }

    #[test]
    fn leftover_exports_are_swept() {
        let config = tempfile::tempdir().unwrap();
        let security = FakeSecurity::default();
        let tmp = temp_dir(config.path(), &security).unwrap();
        fs::write(tmp.join("0123.xml"), "secret").unwrap();
        assert_eq!(temp_dir(config.path(), &security).unwrap(), tmp);
        assert!(is_empty(&tmp));
        // One that can't be deleted stops the run.
        fs::create_dir_all(tmp.join("stuck.xml").join("x")).unwrap();
        let e = temp_dir(config.path(), &security).unwrap_err();
        assert!(e.contains("stuck.xml"), "{e}");
    }

    /// Leaves a non-empty directory where the export goes, so it can't be deleted.
    struct Stuck;

    impl FireDaemon for Stuck {
        fn export(&self, _exe: &WinPath, _service: &ServiceId, to: &Path) -> io::Result<i32> {
            fs::create_dir_all(to.join("x"))?;
            Ok(1)
        }
    }

    #[test]
    fn an_export_left_behind_is_reported() {
        let tmp = tempfile::tempdir().unwrap();
        let files = files();
        let e = export_one(&Stuck, &exe(), &id(), tmp.path(), &reader(&files)).unwrap_err();
        assert!(matches!(e, CandidateError::Delete(_)), "{e:?}");
        assert!(e.to_string().contains("code 1"), "{e}");
    }

    #[test]
    fn temp_dir_owned_by_someone_else_is_refused() {
        let config = tempfile::tempdir().unwrap();
        let tmp = config.path().join("tmp");
        fs::create_dir(&tmp).unwrap();
        let security = FakeSecurity::default();
        security.set_path(&tmp, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
        security.set_owner(&tmp, "S-1-5-21-1-2-3-1001");
        let e = temp_dir(config.path(), &security).unwrap_err();
        assert!(e.contains("owner S-1-5-21-1-2-3-1001"), "{e}");
        // Owned by Administrators: fine.
        security.set_owner(&tmp, "BA");
        assert_eq!(temp_dir(config.path(), &security).unwrap(), tmp);
    }
}
