//! Host events on Windows: service status notifications and directory changes, on one
//! thread that waits alertably for their callbacks.

use std::os::windows::io::AsRawHandle;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;

use agent_core::config::WinPath;
use agent_protocol::ServiceId;
use windows_service::service::ServiceAccess;

use super::{ffi, scm};
use crate::windows_rules::{DirChange, notify_mask_except, parse_dir_changes};
use crate::{EventSink, HostError, HostEvent, Watch};

const ERROR_OPERATION_ABORTED: u32 = 995;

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
    let mut watched_dirs: Vec<WatchedDir> = dirs
        .iter()
        .filter_map(|path| {
            let mut notify = ffi::DirNotify::open(Path::new(path.as_str())).ok()?;
            notify.arm().ok()?;
            Some(WatchedDir {
                path: path.clone(),
                notify,
            })
        })
        .collect();
    let _ = ready.send(());
    while !stop.load(Ordering::SeqCst) {
        ffi::sleep_alertable();
        for service in &mut watched {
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
        }
        watched_dirs.retain_mut(|dir| {
            let Some(result) = dir.notify.take() else {
                return true;
            };
            match result {
                Ok(bytes) => {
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
                }
                Err(ERROR_OPERATION_ABORTED) => return false,
                Err(_) => sink(HostEvent::Resync),
            }
            if dir.notify.arm().is_ok() {
                true
            } else {
                // The directory is gone; drift reports it, the safety re-check re-reads it.
                sink(HostEvent::Resync);
                false
            }
        });
    }
    // Dropping the notifications here, on this thread, cancels them and runs their last
    // callbacks before their buffers are freed.
    drop(watched);
    drop(watched_dirs);
}

/// Starts the watcher thread; returns once every notification is armed.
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
    Ok(Watch::new(move || {
        stop.store(true, Ordering::SeqCst);
        if ffi::wake(thread.as_raw_handle()).is_ok() {
            let _ = thread.join();
        }
    }))
}
