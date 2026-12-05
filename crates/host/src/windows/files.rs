//! Directory listings and shared reads, through std (no `unsafe`).

use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::windows::fs::OpenOptionsExt;

use agent_core::config::WinPath;
use windows_sys::Win32::Storage::FileSystem::{
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
};

use crate::windows_rules::io_error;
use crate::{DirEntry, HostError};

/// The files (not directories) in `dir`. An entry that vanishes while listing is skipped.
pub(super) fn list_dir(dir: &WinPath) -> Result<Vec<DirEntry>, HostError> {
    let mut entries = Vec::new();
    for entry in fs::read_dir(dir.as_str()).map_err(|e| io_error(&e, dir))? {
        let entry = entry.map_err(|e| io_error(&e, dir))?;
        let meta = match entry.metadata() {
            Ok(meta) => meta,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(io_error(&e, dir)),
        };
        if !meta.is_file() {
            continue;
        }
        entries.push(DirEntry {
            name: entry.file_name().to_string_lossy().into_owned(),
            size: meta.len(),
            modified: meta.modified().map_err(|e| io_error(&e, dir))?,
        });
    }
    Ok(entries)
}

/// Opens `file` for reading without blocking its writer from writing, renaming or deleting.
pub(super) fn open_shared(file: &WinPath) -> Result<File, HostError> {
    OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .open(file.as_str())
        .map_err(|e| io_error(&e, file))
}
