//! An in-memory [`Security`] for tests: DACLs by service and by path (case-insensitive, as on
//! Windows), recording every change. `create_dir` also creates the directory on disk, so files
//! can be written into it; a file on disk takes a DACL even if none was set before.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};

use agent_core::config::WinPath;
use agent_host::Security;
use agent_protocol::ServiceId;

use super::FireDaemon;

/// The DACL of a service or folder nobody set: SYSTEM and Administrators.
pub const DEFAULT_SERVICE: &str =
    "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)";
pub const DEFAULT_DIR: &str = "D:AI(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)";

pub fn fixture(name: &str) -> String {
    std::fs::read_to_string(Path::new("../../fixtures").join(name)).unwrap_or_default()
}

/// A fixture without its `#` comment lines.
fn host_file(name: &str) -> String {
    fixture(name)
        .split_inclusive('\n')
        .filter(|l| !l.starts_with('#'))
        .collect()
}

pub const BASE: &str = r"C:\Games\Arma3\A3MasterTSS";

/// The host files inference reads, by lowercased path.
pub fn files() -> BTreeMap<String, String> {
    [
        (
            r"Servers\Combat\parameters.cfg",
            "arma/Combat_parameters.cfg.excerpt",
        ),
        (
            r"Servers\Combat\server.cfg",
            "arma/Combat_server.cfg.relevant-keys",
        ),
        (r"Servers\hc1\mods.cfg", "arma/hc1_mods.cfg.excerpt"),
    ]
    .into_iter()
    .map(|(path, f)| (format!(r"{BASE}\{path}").to_ascii_lowercase(), host_file(f)))
    .collect()
}

pub fn reader(
    files: &BTreeMap<String, String>,
) -> impl Fn(&WinPath) -> Result<String, String> + '_ {
    |p: &WinPath| {
        files
            .get(&p.as_str().to_ascii_lowercase())
            .cloned()
            .ok_or_else(|| "missing".to_owned())
    }
}

/// FireDaemon with an export per service: writes the text, exits with the code.
#[derive(Debug, Default)]
pub struct FakeFireDaemon {
    pub exports: BTreeMap<String, (String, i32)>,
    pub calls: RefCell<usize>,
}

impl FakeFireDaemon {
    /// Combat and HC1 from the fixtures; HC2 from HC1's with its name and profiles changed.
    pub fn fixtures() -> Self {
        let hc1 = fixture("firedaemon/export-TSS-HC1.xml");
        let hc2 = hc1
            .replace("\"TSS-HC1\"", "\"TSS-HC2\"")
            .replace(r"-profiles=Servers\hc1", r"-profiles=Servers\hc2");
        let mut exports = BTreeMap::new();
        exports.insert(
            "TSS Combat Server".to_owned(),
            (fixture("firedaemon/export-TSS_Combat_Server.xml"), 0),
        );
        exports.insert("TSS-HC1".to_owned(), (hc1, 0));
        exports.insert("TSS-HC2".to_owned(), (hc2, 0));
        Self {
            exports,
            calls: RefCell::default(),
        }
    }
}

impl FireDaemon for FakeFireDaemon {
    fn export(&self, _exe: &WinPath, service: &ServiceId, to: &Path) -> io::Result<i32> {
        *self.calls.borrow_mut() += 1;
        let Some((text, code)) = self.exports.get(service.as_str()) else {
            return Ok(2);
        };
        std::fs::write(to, text)?;
        Ok(*code)
    }
}

/// How Windows shows the ACEs `discover` writes: rights and flags as letters.
fn render(dacl: &str) -> String {
    dacl.replace(";0xb5;", ";CCLCRPWPLO;")
        .replace(";OICI;0x120089;", ";CIOI;FR;")
}

/// A change the code under test made, in order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Change {
    Service(String, String),
    Path(PathBuf, String),
    Create(PathBuf, Option<String>),
}

#[derive(Debug)]
pub struct FakeSecurity {
    services: RefCell<BTreeMap<String, String>>,
    paths: RefCell<BTreeMap<String, String>>,
    /// Path owners; `BA` when not set.
    owners: RefCell<BTreeMap<String, String>>,
    changes: RefCell<Vec<Change>>,
    pub elevated: bool,
    /// Every set call fails once this many changes have been made.
    pub fail_after: Option<usize>,
}

impl Default for FakeSecurity {
    fn default() -> Self {
        Self {
            services: RefCell::default(),
            paths: RefCell::default(),
            owners: RefCell::default(),
            changes: RefCell::default(),
            elevated: true,
            fail_after: None,
        }
    }
}

fn key(path: &Path) -> String {
    path.to_string_lossy().to_ascii_lowercase()
}

impl FakeSecurity {
    pub fn set_service(&self, service: &str, dacl: &str) {
        self.services
            .borrow_mut()
            .insert(service.to_owned(), dacl.to_owned());
    }

    pub fn set_path(&self, path: &Path, dacl: &str) {
        self.paths.borrow_mut().insert(key(path), dacl.to_owned());
    }

    pub fn set_owner(&self, path: &Path, owner: &str) {
        self.owners.borrow_mut().insert(key(path), owner.to_owned());
    }

    pub fn service(&self, service: &str) -> Option<String> {
        self.services.borrow().get(service).cloned()
    }

    pub fn path(&self, path: &Path) -> Option<String> {
        self.paths.borrow().get(&key(path)).cloned()
    }

    pub fn changes(&self) -> Vec<Change> {
        self.changes.borrow().clone()
    }

    /// The DACL changes (services and paths), without creates.
    pub fn sets(&self) -> Vec<Change> {
        self.changes()
            .into_iter()
            .filter(|c| !matches!(c, Change::Create(..)))
            .collect()
    }

    pub fn creates(&self) -> Vec<(PathBuf, Option<String>)> {
        self.changes()
            .into_iter()
            .filter_map(|c| match c {
                Change::Create(p, s) => Some((p, s)),
                _ => None,
            })
            .collect()
    }

    fn record(&self, change: Change) -> io::Result<()> {
        if self
            .fail_after
            .is_some_and(|n| self.changes.borrow().len() >= n)
        {
            return Err(io::Error::other("access denied"));
        }
        self.changes.borrow_mut().push(change);
        Ok(())
    }
}

impl Security for FakeSecurity {
    fn service_dacl(&self, service: &ServiceId) -> io::Result<String> {
        Ok(self
            .service(service.as_str())
            .unwrap_or_else(|| DEFAULT_SERVICE.to_owned()))
    }

    fn set_service_dacl(&self, service: &ServiceId, dacl: &str) -> io::Result<()> {
        self.record(Change::Service(
            service.as_str().to_owned(),
            dacl.to_owned(),
        ))?;
        self.set_service(service.as_str(), &render(dacl));
        Ok(())
    }

    fn path_dacl(&self, path: &Path) -> io::Result<Option<String>> {
        Ok(self.path(path))
    }

    fn path_security(&self, path: &Path) -> io::Result<Option<String>> {
        let owner = self
            .owners
            .borrow()
            .get(&key(path))
            .cloned()
            .unwrap_or_else(|| "BA".to_owned());
        Ok(self.path(path).map(|dacl| format!("O:{owner}{dacl}")))
    }

    fn set_path_dacl(&self, path: &Path, dacl: &str) -> io::Result<()> {
        // A path is known when its DACL was set, or when it is a real file on disk.
        if self.path(path).is_none() && !(path.is_absolute() && path.exists()) {
            return Err(io::Error::from(io::ErrorKind::NotFound));
        }
        self.record(Change::Path(path.to_owned(), dacl.to_owned()))?;
        self.set_path(path, &render(dacl));
        Ok(())
    }

    fn create_dir(&self, path: &Path, sddl: Option<&str>) -> io::Result<()> {
        if self.path(path).is_some() {
            return Err(io::Error::from(io::ErrorKind::AlreadyExists));
        }
        self.record(Change::Create(path.to_owned(), sddl.map(str::to_owned)))?;
        if path.is_absolute() {
            std::fs::create_dir_all(path)?;
        }
        let sddl = sddl.unwrap_or(DEFAULT_DIR);
        // A descriptor with an owner (`O:…D:…`): keep the owner apart, as Windows does.
        match sddl.strip_prefix("O:").and_then(|s| s.split_once("D:")) {
            Some((owner, dacl)) => {
                self.set_owner(path, owner);
                self.set_path(path, &format!("D:{dacl}"));
            }
            None => self.set_path(path, sddl),
        }
        Ok(())
    }

    fn is_elevated(&self) -> io::Result<bool> {
        Ok(self.elevated)
    }
}
