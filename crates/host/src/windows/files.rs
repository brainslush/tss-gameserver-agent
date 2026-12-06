//! Directory listings and shared reads, through std (no `unsafe`).

use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};

use agent_core::config::WinPath;
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE,
};

use crate::windows_rules::io_error;
use crate::{DirEntry, HostError};

/// The plain files in `dir`: no directories and no reparse points (links, junctions). The
/// listing's metadata doesn't follow links. An entry that vanishes while listing is skipped.
pub(super) fn list_dir(dir: &WinPath) -> Result<Vec<DirEntry>, HostError> {
    let mut entries = Vec::new();
    for entry in fs::read_dir(dir.as_str()).map_err(|e| io_error(&e, dir))? {
        let entry = entry.map_err(|e| io_error(&e, dir))?;
        let meta = match entry.metadata() {
            Ok(meta) => meta,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(io_error(&e, dir)),
        };
        if !meta.is_file() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            continue;
        }
        let modified = meta.modified().map_err(|e| io_error(&e, dir))?;
        entries.push(DirEntry {
            name: entry.file_name().to_string_lossy().into_owned(),
            size: meta.len(),
            modified,
            // A file system without creation times still lists: the run starts at the
            // last write, the best guess left.
            created: meta.created().unwrap_or(modified),
        });
    }
    Ok(entries)
}

/// Opens `file` for reading without blocking its writer from writing, renaming or deleting.
/// A link or junction is opened as itself, not followed, and then refused.
pub(super) fn open_shared(file: &WinPath) -> Result<File, HostError> {
    let handle = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(file.as_str())
        .map_err(|e| io_error(&e, file))?;
    let attributes = handle
        .metadata()
        .map_err(|e| io_error(&e, file))?
        .file_attributes();
    if attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(HostError::AccessDenied(file.to_string()));
    }
    Ok(handle)
}
