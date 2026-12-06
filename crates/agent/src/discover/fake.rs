//! An in-memory [`Security`] for tests: DACLs by service and by path (case-insensitive, as on
//! Windows), recording every change. `create_dir` also creates the directory on disk, so files
//! can be written into it. A path on disk under a known directory, with no DACL set, has the
//! DACL it would inherit (see [`inherit`]); `create_dir` without a descriptor records that.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fmt::Write as _;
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

/// The installing administrator's own SID, when nothing else is set.
pub const ADMIN_USER: &str = "S-1-5-21-1-2-3-500";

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
    CreateFile(PathBuf, String),
    Owner(PathBuf, String),
}

#[derive(Debug)]
pub struct FakeSecurity {
    services: RefCell<BTreeMap<String, String>>,
    paths: RefCell<BTreeMap<String, String>>,
    /// Path owners; [`FakeSecurity::creator`] when not set.
    owners: RefCell<BTreeMap<String, String>>,
    changes: RefCell<Vec<Change>>,
    pub elevated: bool,
    /// Every set call fails once this many changes have been made.
    pub fail_after: Option<usize>,
    /// The token's default owner: what a new object gets when its descriptor names no
    /// owner, and the owner of every path without one set; `BA` when `None`. A user's SID
    /// models an elevated administrator with UAC off.
    pub creator: Option<String>,
    /// The token's user SID; the creator's (or [`ADMIN_USER`]) when `None`.
    pub user: Option<String>,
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
            creator: None,
            user: None,
        }
    }
}

/// The DACL a new file (or directory, `dir`) owned by `owner` inherits from its parent's
/// DACL, by the Windows rules: `OI` ACEs reach files, `CI` ones directories; `IO` makes an
/// ACE apply only to children; `NP` stops it after one level; `CO` (creator owner) becomes
/// the owner on the object itself. Rights are kept as written.
pub fn inherit(parent: &str, dir: bool, owner: &str) -> String {
    let body = parent.strip_prefix("D:").unwrap_or(parent);
    let mut out = String::from("D:AI");
    for ace in body.split('(').skip(1).filter_map(|a| a.strip_suffix(')')) {
        let f: Vec<&str> = ace.split(';').collect();
        let [kind, flags, rights, object, inherit_object, sid] = f[..] else {
            continue;
        };
        let has =
            |code: &str| (0..flags.len() / 2).any(|i| flags.get(i * 2..i * 2 + 2) == Some(code));
        let (oi, ci, np) = (has("OI"), has("CI"), has("NP"));
        let mut push = |flags: &str, sid: &str| {
            let _ = write!(
                out,
                "({kind};{flags};{rights};{object};{inherit_object};{sid})"
            );
        };
        let own = if sid == "CO" { owner } else { sid };
        if !dir {
            if oi {
                push("ID", own);
            }
            continue;
        }
        if ci {
            if np {
                push("ID", own);
            } else if sid == "CO" {
                push("ID", own);
                push(if oi { "OICIIOID" } else { "CIIOID" }, "CO");
            } else {
                push(if oi { "OICIID" } else { "CIID" }, sid);
            }
        } else if oi && !np {
            push("OIIOID", sid);
        }
    }
    out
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
            .filter(|c| !matches!(c, Change::Create(..) | Change::CreateFile(..)))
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

    /// The owner of `path`: as set, else the creator, else `BA`.
    fn owner(&self, path: &Path) -> String {
        self.owners
            .borrow()
            .get(&key(path))
            .cloned()
            .or_else(|| self.creator.clone())
            .unwrap_or_else(|| "BA".to_owned())
    }

    /// Records what a new `path` gets from `sddl`: its owner if it names one, else the
    /// creator's; its DACL if it has one, else what it inherits from its parent (`default`
    /// when the parent is unknown).
    fn created(&self, path: &Path, sddl: Option<&str>, default: &str) {
        let sddl = sddl.unwrap_or("");
        let dacl = sddl.find("D:").map(|at| &sddl[at..]);
        if let Some(owner) = sddl.strip_prefix("O:") {
            let end = ["G:", "D:", "S:"]
                .iter()
                .filter_map(|section| owner.find(section))
                .min()
                .unwrap_or(owner.len());
            self.set_owner(path, &owner[..end]);
        }
        let dacl = dacl.map_or_else(
            || {
                path.parent()
                    .filter(|_| path.exists())
                    .and_then(|parent| self.effective(parent))
                    .map_or_else(
                        || default.to_owned(),
                        |parent| inherit(&parent, path.is_dir(), &self.owner(path)),
                    )
            },
            str::to_owned,
        );
        self.set_path(path, &dacl);
    }

    /// The DACL of `path`: as set; else, for a path on disk whose parent has one, what it
    /// inherits from that parent.
    fn effective(&self, path: &Path) -> Option<String> {
        if let Some(dacl) = self.path(path) {
            return Some(dacl);
        }
        if !path.exists() {
            return None;
        }
        let parent = self.effective(path.parent()?)?;
        Some(inherit(&parent, path.is_dir(), &self.owner(path)))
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
        Ok(self.effective(path))
    }

    fn path_security(&self, path: &Path) -> io::Result<Option<String>> {
        let owner = self.owner(path);
        Ok(self.effective(path).map(|dacl| format!("O:{owner}{dacl}")))
    }

    fn set_path_dacl(&self, path: &Path, dacl: &str) -> io::Result<()> {
        if self.path(path).is_none() {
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
        self.created(path, sddl, DEFAULT_DIR);
        Ok(())
    }

    fn create_file(&self, path: &Path, sddl: &str) -> io::Result<std::fs::File> {
        if path.exists() {
            return Err(io::Error::from(io::ErrorKind::AlreadyExists));
        }
        self.record(Change::CreateFile(path.to_owned(), sddl.to_owned()))?;
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)?;
        self.created(path, Some(sddl), "D:");
        Ok(file)
    }

    fn is_elevated(&self) -> io::Result<bool> {
        Ok(self.elevated)
    }

    fn token_user(&self) -> io::Result<String> {
        Ok(self
            .user
            .clone()
            .or_else(|| self.creator.clone())
            .unwrap_or_else(|| ADMIN_USER.to_owned()))
    }

    fn set_path_owner(&self, path: &Path, owner: &str) -> io::Result<()> {
        if self.effective(path).is_none() {
            return Err(io::Error::from(io::ErrorKind::NotFound));
        }
        self.record(Change::Owner(path.to_owned(), owner.to_owned()))?;
        self.set_owner(path, owner);
        Ok(())
    }
}
