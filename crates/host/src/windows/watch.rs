//! Host events on Windows: service status notifications and directory changes, on one
//! thread that waits alertably for their callbacks.

use std::os::windows::io::AsRawHandle;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, PoisonError};

use agent_core::config::WinPath;
use agent_protocol::ServiceId;
use windows_service::service::ServiceAccess;

use super::{ffi, scm};
use crate::windows_rules::{DirChange, notify_mask_except, parse_dir_changes};
use crate::{EventSink, HostError, HostEvent, Watch};

/// One watched service: its notification, re-armed after each one.
struct WatchedService {
    name: ServiceId,
    notify: Option<ffi::ServiceNotify>,
}

impl WatchedService {
    /// Opens the service and asks for its next change; `None` (and a resync) on failure.
    fn open(name: &ServiceId, sink: &EventSink) -> Option<ffi::ServiceNotify> {
        // The host crate has no logger: a failure surfaces as `Resync`, so the reader
        // re-reads the service's facts directly.
        let Ok(service) = scm::open(name, ServiceAccess::QUERY_STATUS) else {
            sink(HostEvent::Resync);
            return None;
        };
        let mut notify = ffi::ServiceNotify::new(service);
        if arm(&mut notify).is_ok() {
            Some(notify)
        } else {
            sink(HostEvent::Resync);
            None
        }
    }
}

fn arm(notify: &mut ffi::ServiceNotify) -> Result<(), ()> {
    let state = notify.current_state().map_err(|_| ())?;
    notify.arm(notify_mask_except(state)).map_err(|_| ())
}

struct WatchedDir {
    path: WinPath,
    notify: ffi::DirNotify,
}

impl WatchedDir {
    /// Opens the directory and starts reading its changes; `None` if it isn't there.
    fn open(path: &WinPath) -> Option<Self> {
        let mut notify = ffi::DirNotify::open(Path::new(path.as_str())).ok()?;
        notify.arm().ok()?;
        Some(Self {
            path: path.clone(),
            notify,
        })
    }
}

/// Handles every notification that fired. Returns whether a service notification was
/// reopened: dropping the old one runs the callbacks already queued (`drain_apcs`), which
/// may set flags this pass has already looked at.
fn handle_fired(
    watched: &mut [WatchedService],
    watched_dirs: &mut Vec<WatchedDir>,
    lost: &mut Vec<WinPath>,
    sink: &EventSink,
) -> bool {
    let mut reopened = false;
    for service in watched.iter_mut() {
        let Some(notify) = &mut service.notify else {
            continue;
        };
        let Some(status) = notify.take_fired() else {
            continue;
        };
        if status == 0 {
            sink(HostEvent::Service(service.name.clone()));
            if arm(notify).is_ok() {
                continue;
            }
        }
        // Lagging, deleted, or the re-arm failed: reopen and have everything re-read.
        service.notify = None;
        service.notify = WatchedService::open(&service.name, sink);
        sink(HostEvent::Resync);
        reopened = true;
    }
    watched_dirs.retain_mut(|dir| {
        let Some(result) = dir.notify.take() else {
            return true;
        };
        // An error (cancelled, or the directory was deleted) loses the directory, as does a
        // failed re-arm: it is opened afresh.
        if let Ok(bytes) = result {
            for change in parse_dir_changes(&bytes) {
                sink(match change {
                    DirChange::Added(name) => HostEvent::FileCreated {
                        dir: dir.path.clone(),
                        name,
                    },
                    DirChange::Removed(name) => HostEvent::FileRemoved {
                        dir: dir.path.clone(),
                        name,
                    },
                    DirChange::Overflow => HostEvent::Resync,
                });
            }
            if dir.notify.arm().is_ok() {
                return true;
            }
        }
        // The directory is gone; it is opened again once it is back.
        lost.push(dir.path.clone());
        sink(HostEvent::Resync);
        false
    });
    reopened
}

/// Opens the lost directories that are back; one `Resync` if any is.
fn reopen_lost(watched_dirs: &mut Vec<WatchedDir>, lost: &mut Vec<WinPath>, sink: &EventSink) {
    let before = lost.len();
    lost.retain(|path| match WatchedDir::open(path) {
        Some(dir) => {
            watched_dirs.push(dir);
            false
        }
        None => true,
    });
    if lost.len() < before {
        sink(HostEvent::Resync);
    }
}

fn run(
    services: &[ServiceId],
    dirs: &[WinPath],
    sink: &EventSink,
    stop: &AtomicBool,
    ready: &mpsc::Sender<()>,
) {
    let mut watched: Vec<WatchedService> = services
        .iter()
        .map(|name| WatchedService {
            name: name.clone(),
            notify: WatchedService::open(name, sink),
        })
        .collect();
    let mut watched_dirs = Vec::new();
    // Directories not watched now: missing at the start, or lost since. No `Resync` for those
    // missing at the start: the reader reads everything once the watch is set up.
    let mut lost = Vec::new();
    for path in dirs {
        match WatchedDir::open(path) {
            Some(dir) => watched_dirs.push(dir),
            None => lost.push(path.clone()),
        }
    }
    let _ = ready.send(());
    // A failed open above drops its notification and drains its callbacks, which can set an
    // earlier service's flag before the first sleep: handle those now, not at the next wake.
    while handle_fired(&mut watched, &mut watched_dirs, &mut lost, sink) {}
    while !stop.load(Ordering::SeqCst) {
        ffi::sleep_alertable();
        // Again until a pass reopens nothing, so no flag set meanwhile waits for the next
        // wake.
        while handle_fired(&mut watched, &mut watched_dirs, &mut lost, sink) {}
        // Every wake, a retry's included, tries the lost directories again.
        reopen_lost(&mut watched_dirs, &mut lost, sink);
    }
    // Dropping the notifications here, on this thread, cancels them and runs their last
    // callbacks before their buffers are freed.
    drop(watched);
    drop(watched_dirs);
}

/// Starts the watcher thread; returns once every notification is armed. The watch's retry
/// wakes the thread, which then tries the lost directories again.
pub(super) fn watch(
    services: &[ServiceId],
    dirs: &[WinPath],
    sink: EventSink,
) -> Result<Watch, HostError> {
    let stop = Arc::new(AtomicBool::new(false));
    let (ready, armed) = mpsc::channel();
    let services = services.to_vec();
    let dirs = dirs.to_vec();
    let thread_stop = Arc::clone(&stop);
    let thread = std::thread::Builder::new()
        .name("host-watch".into())
        .spawn(move || run(&services, &dirs, &sink, &thread_stop, &ready))
        .map_err(|e| HostError::Io(format!("watcher thread: {e}")))?;
    armed
        .recv()
        .map_err(|_| HostError::Io("the watcher thread ended early".into()))?;
    let thread = Arc::new(Mutex::new(Some(thread)));
    let woken = Arc::clone(&thread);
    Ok(Watch::with_retry(
        move || {
            stop.store(true, Ordering::SeqCst);
            let thread = thread.lock().unwrap_or_else(PoisonError::into_inner).take();
            if let Some(thread) = thread
                && ffi::wake(thread.as_raw_handle()).is_ok()
            {
                let _ = thread.join();
            }
        },
        move || {
            if let Some(thread) = &*woken.lock().unwrap_or_else(PoisonError::into_inner) {
                let _ = ffi::wake(thread.as_raw_handle());
            }
        },
    ))
}
