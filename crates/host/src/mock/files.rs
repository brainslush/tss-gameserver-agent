//! The mock's in-memory files, under the host's real Windows paths.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::SystemTime;

use agent_core::config::WinPath;

use super::civil::Civil;
use super::rpt::{HC_EXCERPT, SERVER_EXCERPT};
use crate::{DirEntry, HostError};

const LISTINGS: &str = include_str!("../../../../fixtures/arma/profile-dir-listings.txt");
const CONSOLE_LOG: &str = include_str!("../../../../fixtures/arma/console-log.sample");

/// A file's bytes, shared with every reader that has it open.
pub(super) type Data = Arc<Mutex<Vec<u8>>>;

#[derive(Debug)]
struct File {
    name: String,
    data: Data,
    modified: SystemTime,
    created: SystemTime,
}

#[derive(Debug, Default)]
struct Dir {
    /// Keyed by the lower-cased name: Windows names ignore case.
    files: BTreeMap<String, File>,
    /// Links and junctions, by lower-cased name: never listed, never opened.
    links: BTreeSet<String>,
}

/// Every mock directory, keyed by its lower-cased path.
#[derive(Debug, Default)]
pub(super) struct Files {
    dirs: BTreeMap<String, Dir>,
}

pub(super) fn key(s: &str) -> String {
    s.trim_end_matches('\\').to_ascii_lowercase()
}

/// `C:\a\b.rpt` → (`c:\a`, `b.rpt`).
fn split(file: &WinPath) -> Option<(String, &str)> {
    let (dir, name) = file.as_str().rsplit_once('\\')?;
    Some((key(dir), name))
}

pub(super) fn lock(data: &Data) -> std::sync::MutexGuard<'_, Vec<u8>> {
    data.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Files {
    /// The profile dirs of the host snapshot. A file's content is the matching fixture excerpt:
    /// server and headless-client RPTs, the console log; other files are empty.
    pub fn from_fixtures(hc_dirs: &[String]) -> Result<Self, String> {
        let mut files = Self::default();
        let mut dir: Option<String> = None;
        for line in LISTINGS.lines() {
            let line = line.trim_end();
            if line.is_empty() {
                continue;
            }
            if let Some(d) = line.strip_prefix("== ") {
                let d = key(d);
                files.dirs.entry(d.clone()).or_default();
                dir = Some(d);
                continue;
            }
            let bad = || format!("fixtures/arma/profile-dir-listings.txt: bad line `{line}`");
            let d = dir.as_ref().ok_or_else(bad)?;
            let mut parts = line.split_whitespace();
            let (Some(date), Some(time), Some(_size), Some(name)) =
                (parts.next(), parts.next(), parts.next(), parts.next())
            else {
                return Err(bad());
            };
            let modified = listing_time(date, time).ok_or_else(bad)?;
            let content: &str = if std::path::Path::new(name)
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("rpt"))
            {
                if hc_dirs.contains(d) {
                    HC_EXCERPT
                } else {
                    SERVER_EXCERPT
                }
            } else if name.starts_with("Combat_server_") {
                CONSOLE_LOG
            } else {
                ""
            };
            files.put(d, name, content.as_bytes().to_vec(), modified);
        }
        Ok(files)
    }

    fn put(&mut self, dir: &str, name: &str, bytes: Vec<u8>, modified: SystemTime) -> Data {
        let data: Data = Arc::new(Mutex::new(bytes));
        self.dirs.entry(dir.to_owned()).or_default().files.insert(
            name.to_ascii_lowercase(),
            File {
                name: name.to_owned(),
                data: Arc::clone(&data),
                modified,
                created: modified,
            },
        );
        data
    }

    /// Creates (or truncates) `name` in `dir`.
    pub fn create(&mut self, dir: &WinPath, name: &str, now: SystemTime) -> Data {
        self.put(&key(dir.as_str()), name, Vec::new(), now)
    }

    fn file(&mut self, path: &WinPath) -> Result<&mut File, HostError> {
        let not_found = || HostError::NotFound(path.to_string());
        let (dir, name) = split(path).ok_or_else(not_found)?;
        self.dirs
            .get_mut(&dir)
            .and_then(|d| d.files.get_mut(&name.to_ascii_lowercase()))
            .ok_or_else(not_found)
    }

    pub fn list(&self, dir: &WinPath) -> Result<Vec<DirEntry>, HostError> {
        let d = self
            .dirs
            .get(&key(dir.as_str()))
            .ok_or_else(|| HostError::NotFound(dir.to_string()))?;
        Ok(d.files
            .values()
            .map(|f| DirEntry {
                name: f.name.clone(),
                size: lock(&f.data).len() as u64,
                modified: f.modified,
                created: f.created,
            })
            .collect())
    }

    /// Places a link (or junction) named `name` in `dir`.
    pub fn add_link(&mut self, dir: &WinPath, name: &str) {
        self.dirs
            .entry(key(dir.as_str()))
            .or_default()
            .links
            .insert(name.to_ascii_lowercase());
    }

    pub fn open(&mut self, path: &WinPath) -> Result<Data, HostError> {
        if let Some((dir, name)) = split(path)
            && self
                .dirs
                .get(&dir)
                .is_some_and(|d| d.links.contains(&name.to_ascii_lowercase()))
        {
            return Err(HostError::AccessDenied(path.to_string()));
        }
        Ok(Arc::clone(&self.file(path)?.data))
    }

    pub fn append(
        &mut self,
        path: &WinPath,
        bytes: &[u8],
        now: SystemTime,
    ) -> Result<(), HostError> {
        let file = self.file(path)?;
        lock(&file.data).extend_from_slice(bytes);
        file.modified = now;
        Ok(())
    }

    /// Appends to a file by its data handle, if it still exists, and touches it.
    pub fn append_data(&mut self, data: &Data, bytes: &[u8], at: SystemTime) {
        lock(data).extend_from_slice(bytes);
        for dir in self.dirs.values_mut() {
            for file in dir.files.values_mut() {
                if Arc::ptr_eq(&file.data, data) {
                    file.modified = at;
                }
            }
        }
    }

    /// Deletes a file; returns its directory's key and its name.
    pub fn delete(&mut self, path: &WinPath) -> Result<(String, String), HostError> {
        let not_found = || HostError::NotFound(path.to_string());
        let (dir, name) = split(path).ok_or_else(not_found)?;
        let removed = self
            .dirs
            .get_mut(&dir)
            .and_then(|d| d.files.remove(&name.to_ascii_lowercase()))
            .ok_or_else(not_found)?;
        Ok((dir, removed.name))
    }
}

/// `2026-12-04` `13:50` (the listing's local time, taken as UTC).
fn listing_time(date: &str, time: &str) -> Option<SystemTime> {
    let mut d = date.split('-').map(str::parse::<u32>);
    let mut t = time.split(':').map(str::parse::<u32>);
    let (Some(Ok(year)), Some(Ok(month)), Some(Ok(day))) = (d.next(), d.next(), d.next()) else {
        return None;
    };
    let (Some(Ok(hour)), Some(Ok(minute))) = (t.next(), t.next()) else {
        return None;
    };
    Civil {
        year: i64::from(year),
        month,
        day,
        hour,
        minute,
        second: 0,
    }
    .to_time()
}
