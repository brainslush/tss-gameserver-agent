//! The service's shared start-up body, `service::start_and_serve`, on any platform: each
//! failure before serving ends in its exit reason and one line in the log file.
//!
//! `start_and_serve` installs the process-wide log subscriber, so each case is its own test
//! (nextest runs every test in its own process).
#![allow(clippy::unwrap_used, reason = "tests")]

use std::path::Path;
use std::time::Duration;

use agent::logging::{LOG_DIR, LogOutput};
use agent::service::{ExitReason, start_and_serve};
use agent::shutdown::Shutdown;

/// Runs `start_and_serve` over `dir` with the log in `dir\logs`, bounded.
async fn start(dir: &Path) -> Result<(), ExitReason> {
    let (_trigger, shutdown) = Shutdown::new();
    let output = LogOutput::File(dir.join(LOG_DIR));
    tokio::time::timeout(
        Duration::from_secs(10),
        start_and_serve(dir, output, shutdown),
    )
    .await
    .unwrap()
}

/// Every line of every file in `dir\logs`.
fn log_text(dir: &Path) -> String {
    let mut text = String::new();
    for entry in std::fs::read_dir(dir.join(LOG_DIR)).unwrap() {
        text.push_str(&std::fs::read_to_string(entry.unwrap().path()).unwrap());
    }
    text
}

mod start_failure_reports_exit_code {
    use super::*;

    #[tokio::test]
    async fn without_config() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(start(dir.path()).await, Err(ExitReason::Config));
        let log = log_text(dir.path());
        assert!(
            log.lines()
                .any(|l| l.contains("ERROR") && l.contains("agent.toml")),
            "{log}"
        );
    }

    #[tokio::test]
    async fn without_key() {
        let dir = tempfile::tempdir().unwrap();
        // Never dialled: the key is missing.
        std::fs::write(
            dir.path().join("agent.toml"),
            "site_url = \"https://localhost:1\"\n\n[allowlist]\nmatch = \"glob\"\ninclude = [\"TSS*\"]\n",
        )
        .unwrap();
        assert_eq!(start(dir.path()).await, Err(ExitReason::Key));
        let log = log_text(dir.path());
        assert!(
            log.lines()
                .any(|l| l.contains("ERROR") && l.contains("agent.key")),
            "{log}"
        );
    }

    #[tokio::test]
    async fn bad_log_dir() {
        let dir = tempfile::tempdir().unwrap();
        // A file where the log directory should be.
        std::fs::write(dir.path().join(LOG_DIR), "").unwrap();
        let (_trigger, shutdown) = Shutdown::new();
        let output = LogOutput::File(dir.path().join(LOG_DIR));
        assert_eq!(
            start_and_serve(dir.path(), output, shutdown).await,
            Err(ExitReason::Log)
        );
    }
}
