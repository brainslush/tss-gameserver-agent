//! What the monitor knows about one service, and re-reading it from the host.

use std::time::{Duration, SystemTime};

use agent_core::config::{DiscoveredService, WinPath};
use agent_core::rpt::{RptFile, current_rpt, last_rpt, marker, name_time, rpt_files, split_stamp};
use agent_core::state::{Game, HcFacts, RunMarkers, Scm, ServerFacts};
use agent_core::time::to_utc;
use agent_core::topology::Watched;
use agent_host::{GameProcess, HostBackend, HostError, ScmState, ServiceStatus, StartMode};
use agent_protocol::{A2sInfo, InstanceId, ServiceId, ServiceRole};

use super::follow::Follow;

/// One watched service's facts.
pub(super) struct Svc<F> {
    pub id: ServiceId,
    pub role: ServiceRole,
    pub instance: InstanceId,
    /// Profiles directory and RPT glob, if discovered.
    pub logs: Option<(WinPath, String)>,
    pub query_port: Option<u16>,
    pub scm: Scm,
    pub disabled: bool,
    pub game: Option<Game>,
    pub follow: Option<Follow<F>>,
    pub markers: RunMarkers,
    pub stopped_at: Option<SystemTime>,
    pub a2s_at: Option<SystemTime>,
    pub a2s: Option<A2sInfo>,
    /// For a run without a readable start time that began while watched: the last read
    /// before it began; its RPT is named at or after this.
    pub floor: Option<SystemTime>,
    /// When the service was last read.
    pub read_at: Option<SystemTime>,
}

impl<F> Svc<F> {
    pub fn new(id: ServiceId, watched: &Watched) -> Self {
        let (logs, query_port) = match &watched.discovered {
            Some(DiscoveredService::Server {
                profiles_dir,
                rpt_glob,
                query_port,
                ..
            }) => (
                Some((profiles_dir.clone(), rpt_glob.clone())),
                Some(*query_port),
            ),
            Some(DiscoveredService::HeadlessClient {
                profiles_dir,
                rpt_glob,
                ..
            }) => (Some((profiles_dir.clone(), rpt_glob.clone())), None),
            None => (None, None),
        };
        Self {
            id,
            role: watched.role,
            instance: watched.instance.clone(),
            logs,
            query_port,
            scm: Scm::Stopped,
            disabled: false,
            game: None,
            follow: None,
            markers: RunMarkers::default(),
            stopped_at: None,
            a2s_at: None,
            a2s: None,
            floor: None,
            read_at: None,
        }
    }

    pub fn server_facts(&self) -> ServerFacts {
        ServerFacts {
            scm: self.scm,
            disabled: self.disabled,
            game: self.game,
            markers: self.markers,
            a2s_at: self.a2s_at,
        }
    }

    pub fn hc_facts(&self) -> HcFacts {
        HcFacts {
            scm: self.scm,
            disabled: self.disabled,
            game: self.game,
            markers: self.markers,
            stopped_at: self.stopped_at,
        }
    }

    /// Whether `dir` is this service's profiles directory (Windows paths ignore case).
    pub fn uses_dir(&self, dir: &WinPath) -> bool {
        self.logs
            .as_ref()
            .is_some_and(|(d, _)| d.as_str().eq_ignore_ascii_case(dir.as_str()))
    }

    /// Takes in what [`fetch`] read. Returns the lines read from the followed RPT.
    pub fn apply(&mut self, fetched: Fetched<F>, now: SystemTime) -> Vec<String> {
        self.follow = fetched.follow;
        // A failed read says nothing about the service: keep what is known.
        let Ok(status) = fetched.status else {
            return Vec::new();
        };
        self.read_at = Some(now);
        self.floor = fetched.floor;
        self.scm = scm(status.state);
        self.disabled = status.start_mode == StartMode::Disabled;
        let previous = self.game;
        self.game = fetched.game.map(|g| Game {
            pid: g.pid,
            started_at: g.started_at.unwrap_or(match previous {
                Some(p) if p.pid == g.pid => p.started_at,
                _ => fetched.run_start.unwrap_or(now),
            }),
        });
        if fetched.reset {
            self.markers = RunMarkers::default();
        }
        // An A2S answer belongs to the run that gave it.
        if fetched.reset || self.game.is_none() {
            self.a2s_at = None;
            self.a2s = None;
        }
        if self.game.is_none() {
            self.stopped_at = fetched.last_modified;
        }
        fetched.lines
    }

    /// Records the markers of `lines`; whether any was found.
    pub fn ingest(&mut self, lines: &[String], now: SystemTime) -> bool {
        let mut found = false;
        for line in lines {
            let (stamp, text) = split_stamp(line);
            let Some(m) = marker(text) else {
                continue;
            };
            let at = stamp
                .and_then(|s| self.follow.as_mut()?.time_of(s))
                .unwrap_or(now);
            self.markers.apply(m, at);
            found = true;
        }
        found
    }
}

fn scm(state: ScmState) -> Scm {
    match state {
        ScmState::Stopped => Scm::Stopped,
        ScmState::StartPending => Scm::StartPending,
        ScmState::Running => Scm::Running,
        ScmState::StopPending => Scm::StopPending,
    }
}

/// What a service's re-read needs from the monitor.
pub(super) struct Inputs<F> {
    pub id: ServiceId,
    pub logs: Option<(WinPath, String)>,
    pub prev_pid: Option<u32>,
    pub follow: Option<Follow<F>>,
    pub floor: Option<SystemTime>,
    pub read_at: Option<SystemTime>,
}

/// One re-read of a service.
pub(super) struct Fetched<F> {
    pub status: Result<ServiceStatus, HostError>,
    pub game: Option<GameProcess>,
    /// A new run: forget the old run's markers.
    pub reset: bool,
    /// The RPT followed from now on: the old one, or the new run's.
    pub follow: Option<Follow<F>>,
    /// Lines read from the followed RPT.
    pub lines: Vec<String>,
    /// The last write of the newest RPT (when no game runs: the last run's end).
    pub last_modified: Option<SystemTime>,
    /// The run's start from its RPT's name, for a game whose start time can't be read.
    pub run_start: Option<SystemTime>,
    pub floor: Option<SystemTime>,
}

/// RPT names have whole seconds.
const NAME_SLACK: Duration = Duration::from_secs(1);

/// The RPT a service's current run writes. A game without a readable start time takes the
/// newest RPT, but for a run that began while watched only one named at or after `floor` (the
/// last read before the run began): until the new run creates its own, there is none.
fn pick(
    files: &[RptFile],
    game: Option<GameProcess>,
    offset: i32,
    floor: Option<SystemTime>,
) -> Option<&RptFile> {
    match game {
        Some(GameProcess {
            started_at: None, ..
        }) if let Some(floor) = floor => {
            let floor = floor.checked_sub(NAME_SLACK).unwrap_or(floor);
            files
                .iter()
                .rev()
                .find(|f| name_time(&f.name).is_some_and(|l| to_utc(l, offset) >= floor))
        }
        Some(g) => current_rpt(files, g.started_at, offset),
        None => last_rpt(files),
    }
}

fn join(dir: &WinPath, name: &str) -> Option<WinPath> {
    WinPath::parse(&format!("{}\\{name}", dir.as_str().trim_end_matches('\\'))).ok()
}

/// Re-reads one service: its status, game process and RPTs, opening the current run's RPT
/// when the run changed, and the lines written since the last read. Blocking.
pub(super) fn fetch<H: HostBackend>(
    host: &H,
    now: SystemTime,
    inputs: Inputs<H::File>,
) -> Fetched<H::File> {
    let Inputs {
        id,
        logs,
        prev_pid,
        follow,
        floor,
        read_at,
    } = inputs;
    let unreadable = |status, follow| Fetched {
        status,
        game: None,
        reset: false,
        follow,
        lines: Vec::new(),
        last_modified: None,
        run_start: None,
        floor,
    };
    let status = match host.status(&id) {
        Ok(s) => Ok(s),
        Err(e) => return unreadable(Err(e), follow),
    };
    let game = match host.game_process(&id) {
        Ok(g) => g,
        Err(e) => return unreadable(Err(e), follow),
    };
    let files: Option<Vec<RptFile>> = logs.as_ref().and_then(|(dir, glob)| {
        let entries = host.list_dir(dir).ok()?;
        Some(rpt_files(
            glob,
            entries.into_iter().map(|e| (e.name, e.modified)),
        ))
    });
    // RPT names are the local time at the run's start, which may lie before a DST switch.
    let zone_at = game.and_then(|g| g.started_at).unwrap_or(now);
    let offset = host.utc_offset(zone_at).unwrap_or_else(|e| {
        tracing::warn!(error = %e, "cannot read the host's UTC offset; assuming UTC");
        0
    });
    let pid_changed = game.map(|g| g.pid) != prev_pid;
    let floor = match game {
        Some(GameProcess {
            started_at: None, ..
        }) if pid_changed => read_at,
        Some(GameProcess {
            started_at: None, ..
        }) => floor,
        _ => None,
    };
    let target = files
        .as_deref()
        .and_then(|files| pick(files, game, offset, floor));
    let run_start = target
        .and_then(|t| name_time(&t.name))
        .map(|l| to_utc(l, offset));
    let last_modified = files.as_deref().and_then(last_rpt).map(|f| f.modified);
    let other_file = match (&target, &follow) {
        (Some(t), Some(f)) => t.name != f.name,
        (Some(_), None) => true,
        (None, _) => false,
    };
    // A new run (game PID) or another current RPT: follow it from its start. An RPT that
    // vanished while its run goes on stays followed through the open handle.
    let reset = pid_changed || other_file;
    let mut follow = if reset {
        target.zip(logs.as_ref()).and_then(|(t, (dir, _))| {
            let file = host.open_shared(&join(dir, &t.name)?).ok()?;
            Some(Follow::new(t.name.clone(), file, offset))
        })
    } else {
        follow
    };
    let lines = follow
        .as_mut()
        .and_then(|f| f.read_lines().ok())
        .unwrap_or_default();
    Fetched {
        status,
        game,
        reset,
        follow,
        lines,
        last_modified,
        run_start,
        floor,
    }
}

#[cfg(test)]
mod tests {
    use std::time::UNIX_EPOCH;

    use super::*;

    fn file(name: &str) -> RptFile {
        RptFile {
            name: name.into(),
            modified: UNIX_EPOCH,
        }
    }

    const OLD: &str = "arma3server_x64_2026-12-04_14-00-00.rpt";
    const NEW: &str = "arma3server_x64_2026-12-04_15-00-00.rpt";

    fn unknown_start() -> Option<GameProcess> {
        GameProcess {
            pid: 7,
            started_at: None,
        }
        .into()
    }

    /// 2026-12-04T14:30:00Z: the last read before the new run began.
    fn floor() -> Option<SystemTime> {
        (UNIX_EPOCH + Duration::from_mins(29_939_910)).into()
    }

    #[test]
    fn a_new_run_without_start_time_never_takes_the_old_rpt() {
        let floor = floor();
        assert_eq!(pick(&[file(OLD)], unknown_start(), 0, floor), None);
        let both = [file(OLD), file(NEW)];
        assert_eq!(
            pick(&both, unknown_start(), 0, floor).map(|f| f.name.as_str()),
            Some(NEW)
        );
    }

    #[test]
    fn without_a_floor_the_newest_rpt_is_taken() {
        assert_eq!(
            pick(&[file(OLD)], unknown_start(), 0, None).map(|f| f.name.as_str()),
            Some(OLD)
        );
    }
}
