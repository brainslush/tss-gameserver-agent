//! Which log files a service has, and turning a page's [`FileId`] back into a file: only
//! by an exact match on a name in a fresh listing, never by reading the id as a path.

use std::time::SystemTime;

use agent_protocol::{FileId, LogKind};

use crate::config::{DiscoveredService, WinPath};
use crate::rpt::{current_rpt, rpt_files};

/// One file of a directory listing (the host's `DirEntry`, mapped by the caller).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Listed {
    pub name: String,
    pub size: u64,
    pub modified: SystemTime,
    pub created: SystemTime,
}

/// The service's running game process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GameRun {
    pub pid: u32,
    /// `None` when the agent may not read it.
    pub started_at: Option<SystemTime>,
}

/// One log file of a service.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogFile {
    pub id: FileId,
    pub size: u64,
    pub modified: SystemTime,
    pub created: SystemTime,
    /// The file the running game process writes.
    pub current: bool,
}

#[derive(Clone, Debug)]
enum Matcher {
    /// `rpt_glob`, ignoring case.
    Rpt(String),
    /// `<prefix><pid><suffix>`, ignoring ASCII case; the pid is one or more ASCII digits.
    Console { prefix: String, suffix: String },
}

/// One kind of log of one service: its directory and which names belong to it.
#[derive(Clone, Debug)]
pub struct LogSource {
    dir: WinPath,
    kind: LogKind,
    matcher: Matcher,
}

impl LogSource {
    /// The service's logs of `kind`: RPTs for every service; console logs only for servers
    /// whose `console_log` pattern has a `<pid>`.
    #[must_use]
    pub fn of(service: &DiscoveredService, kind: LogKind) -> Option<Self> {
        let matcher = match (service, kind) {
            (
                DiscoveredService::Server { rpt_glob, .. }
                | DiscoveredService::HeadlessClient { rpt_glob, .. },
                LogKind::Rpt,
            ) => Matcher::Rpt(rpt_glob.clone()),
            (
                DiscoveredService::Server {
                    console_log: Some(pattern),
                    ..
                },
                LogKind::Console,
            ) => {
                let (prefix, suffix) = pattern.split_once("<pid>")?;
                Matcher::Console {
                    prefix: prefix.to_owned(),
                    suffix: suffix.to_owned(),
                }
            }
            _ => return None,
        };
        Some(Self {
            dir: service.profiles_dir().clone(),
            kind,
            matcher,
        })
    }

    #[must_use]
    pub fn dir(&self) -> &WinPath {
        &self.dir
    }

    #[must_use]
    pub fn kind(&self) -> LogKind {
        self.kind
    }

    /// This source's files in a listing of its directory, oldest first. Never a `.cfg` file,
    /// never a name that isn't a valid [`FileId`]. `current` marks the file of the running
    /// game (`game`; `offset` turns RPT name times into UTC): its RPT by start time, its
    /// console log by pid. Without a game process nothing is current.
    #[must_use]
    pub fn list(&self, entries: &[Listed], game: Option<GameRun>, offset: i32) -> Vec<LogFile> {
        let file = |e: &Listed, current: bool| {
            let id = FileId::try_from(e.name.as_str()).ok()?;
            (!e.name.to_ascii_lowercase().ends_with(".cfg")).then_some(LogFile {
                id,
                size: e.size,
                modified: e.modified,
                created: e.created,
                current,
            })
        };
        match &self.matcher {
            Matcher::Rpt(glob) => {
                let rpts = rpt_files(glob, entries.iter().map(|e| (e.name.clone(), e.modified)));
                let current = game
                    .and_then(|g| current_rpt(&rpts, g.started_at, offset))
                    .map(|f| f.name.clone());
                rpts.iter()
                    .filter_map(|r| {
                        let e = entries.iter().find(|e| e.name == r.name)?;
                        file(e, current.as_deref() == Some(r.name.as_str()))
                    })
                    .collect()
            }
            Matcher::Console { prefix, suffix } => {
                let current = game.map(|g| format!("{prefix}{}{suffix}", g.pid));
                let mut files: Vec<LogFile> = entries
                    .iter()
                    .filter(|e| console_name(&e.name, prefix, suffix))
                    .filter_map(|e| {
                        let current = current
                            .as_deref()
                            .is_some_and(|c| c.eq_ignore_ascii_case(&e.name));
                        file(e, current)
                    })
                    .collect();
                files.sort_by(|a, b| a.created.cmp(&b.created).then_with(|| a.id.cmp(&b.id)));
                files
            }
        }
    }

    /// The path of a listed file: `id` must equal (case included) the id of a file in
    /// `listing`, a fresh [`list`](Self::list) of this source. Anything else is `None`,
    /// whatever it looks like.
    #[must_use]
    pub fn resolve(&self, id: &FileId, listing: &[LogFile]) -> Option<WinPath> {
        listing
            .iter()
            .find(|f| f.id == *id)
            .and_then(|f| self.dir.join(f.id.as_str()).ok())
    }
}

/// `name` is `<prefix><digits><suffix>`, ignoring ASCII case.
fn console_name(name: &str, prefix: &str, suffix: &str) -> bool {
    let n = name.as_bytes();
    let (p, s) = (prefix.as_bytes(), suffix.as_bytes());
    n.len() > p.len() + s.len()
        && n[..p.len()].eq_ignore_ascii_case(p)
        && n[n.len() - s.len()..].eq_ignore_ascii_case(s)
        && n[p.len()..n.len() - s.len()].iter().all(u8::is_ascii_digit)
}
