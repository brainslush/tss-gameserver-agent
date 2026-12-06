//! The agent's own log: to stderr on the command line, to a daily-rolling UTC file as a service.

use std::fmt;
use std::path::PathBuf;
use std::time::SystemTime;

use agent_core::config::LogLevel;
use agent_core::time::iso_utc_ms;
use tracing_appender::non_blocking::WorkerGuard;
use tracing_appender::rolling::{Builder, Rotation};
use tracing_subscriber::filter::LevelFilter;
use tracing_subscriber::fmt::format::Writer;
use tracing_subscriber::fmt::time::FormatTime;
use tracing_subscriber::layer::SubscriberExt as _;
use tracing_subscriber::util::SubscriberInitExt as _;
use tracing_subscriber::{Registry, reload};

/// The log directory's name, next to the config.
pub const LOG_DIR: &str = "logs";
/// The log files' name prefix: `agent.<YYYY-MM-DD>.log`.
pub const LOG_PREFIX: &str = "agent";
/// How many daily files are kept.
pub const LOG_KEEP: usize = 14;

/// Where the agent's own log goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LogOutput {
    Stderr,
    /// Daily files in this directory.
    File(PathBuf),
}

/// Flushes the file writer when dropped, and changes the level. Keep it alive as long as the
/// process logs.
#[derive(Debug)]
pub struct LogGuard {
    level: reload::Handle<LevelFilter, Registry>,
    _flush_on_drop: Option<WorkerGuard>,
}

impl LogGuard {
    /// Logs at `level` from now on.
    ///
    /// # Errors
    /// A message if the subscriber is gone.
    pub fn set_level(&self, level: LogLevel) -> Result<(), String> {
        self.level.reload(filter(level)).map_err(|e| e.to_string())
    }
}

/// Timestamps as `2026-12-04T15:00:00.000Z`.
struct UtcIso;

impl FormatTime for UtcIso {
    fn format_time(&self, w: &mut Writer<'_>) -> fmt::Result {
        w.write_str(&iso_utc_ms(SystemTime::now()))
    }
}

fn filter(level: LogLevel) -> LevelFilter {
    match level {
        LogLevel::Error => LevelFilter::ERROR,
        LogLevel::Warn => LevelFilter::WARN,
        LogLevel::Info => LevelFilter::INFO,
        LogLevel::Debug => LevelFilter::DEBUG,
    }
}

/// Installs the global subscriber, at `level` until [`LogGuard::set_level`] changes it.
///
/// # Errors
/// A message if the log directory or file can't be opened, or a subscriber is already set.
pub fn init(output: LogOutput, level: LogLevel) -> Result<LogGuard, String> {
    let (level_layer, handle) = reload::Layer::new(filter(level));
    let fmt = tracing_subscriber::fmt::layer().with_timer(UtcIso);
    let flush = match output {
        LogOutput::Stderr => {
            tracing_subscriber::registry()
                .with(level_layer)
                .with(fmt.with_writer(std::io::stderr))
                .try_init()
                .map_err(|e| e.to_string())?;
            None
        }
        LogOutput::File(dir) => {
            let appender = Builder::new()
                .rotation(Rotation::DAILY)
                .filename_prefix(LOG_PREFIX)
                .filename_suffix("log")
                .max_log_files(LOG_KEEP)
                .build(&dir)
                .map_err(|e| format!("{}: {e}", dir.display()))?;
            let (writer, guard) = tracing_appender::non_blocking(appender);
            tracing_subscriber::registry()
                .with(level_layer)
                .with(fmt.with_writer(writer).with_ansi(false))
                .try_init()
                .map_err(|e| e.to_string())?;
            Some(guard)
        }
    };
    Ok(LogGuard {
        level: handle,
        _flush_on_drop: flush,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn level_can_change_after_init() {
        let dir = tempfile::tempdir().unwrap();
        let guard = init(LogOutput::File(dir.path().to_owned()), LogLevel::Info).unwrap();
        tracing::debug!("hidden debug");
        guard.set_level(LogLevel::Debug).unwrap();
        tracing::debug!("shown debug");
        guard.set_level(LogLevel::Warn).unwrap();
        tracing::info!("hidden info");
        tracing::warn!("shown warn");
        drop(guard);

        let entry = std::fs::read_dir(dir.path()).unwrap().next().unwrap();
        let text = std::fs::read_to_string(entry.unwrap().path()).unwrap();
        assert!(text.contains("shown debug"), "{text}");
        assert!(text.contains("shown warn"), "{text}");
        assert!(!text.contains("hidden"), "{text}");
    }

    #[test]
    fn file_lines_are_utc_iso() {
        let dir = tempfile::tempdir().unwrap();
        let guard = init(LogOutput::File(dir.path().to_owned()), LogLevel::Info).unwrap();
        tracing::info!("hello");
        drop(guard);

        let files: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        assert_eq!(files.len(), 1, "{files:?}");
        let name = &files[0];
        let date = name
            .strip_prefix("agent.")
            .and_then(|n| n.strip_suffix(".log"))
            .unwrap_or_else(|| panic!("unexpected name {name}"));
        assert_eq!(date.len(), 10, "{name}");
        assert!(
            date.bytes().enumerate().all(|(i, b)| if i == 4 || i == 7 {
                b == b'-'
            } else {
                b.is_ascii_digit()
            }),
            "{name}"
        );

        let text = std::fs::read_to_string(dir.path().join(name)).unwrap();
        let line = text.lines().next().unwrap();
        let (stamp, rest) = line.split_once(' ').unwrap();
        assert!(stamp.ends_with('Z'), "{line}");
        assert_eq!(stamp.len(), 24, "{line}");
        assert_eq!(&stamp[10..11], "T", "{line}");
        assert!(rest.contains("hello"), "{line}");
    }
}
