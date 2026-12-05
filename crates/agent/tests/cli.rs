//! The built binary's command line.
#![allow(clippy::unwrap_used, reason = "tests")]

use std::process::Command;

fn agent() -> Command {
    Command::new(env!("CARGO_BIN_EXE_tss-gameserver-agent"))
}

#[test]
fn keygen_prints_public_line_once() {
    let dir = tempfile::tempdir().unwrap();
    let first = agent()
        .arg("--config-dir")
        .arg(dir.path())
        .arg("keygen")
        .output()
        .unwrap();
    assert!(first.status.success(), "{first:?}");
    let stdout = String::from_utf8(first.stdout).unwrap();
    let lines: Vec<_> = stdout.lines().collect();
    assert_eq!(lines.len(), 1);
    assert!(lines[0].starts_with("ed25519:"));

    let second = agent()
        .arg("--config-dir")
        .arg(dir.path())
        .arg("keygen")
        .output()
        .unwrap();
    assert!(!second.status.success());
    assert!(
        String::from_utf8(second.stderr)
            .unwrap()
            .contains("--force")
    );
}

#[cfg(unix)]
#[test]
fn run_refuses_a_readable_key() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    copy_config(dir.path(), "http://localhost:8080");
    let keygen = agent()
        .arg("--config-dir")
        .arg(dir.path())
        .arg("keygen")
        .output()
        .unwrap();
    assert!(keygen.status.success());
    let key = dir.path().join("agent.key");
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();

    let run = agent()
        .arg("--config-dir")
        .arg(dir.path())
        .args(["run", "--mock"])
        .output()
        .unwrap();
    assert!(!run.status.success());
    let stderr = String::from_utf8(run.stderr).unwrap();
    assert!(stderr.contains(&key.display().to_string()), "{stderr}");
}

/// Copies the fixture config into `dir`, with `site_url` replaced.
fn copy_config(dir: &std::path::Path, site_url: &str) {
    let fixtures = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/config");
    let agent = std::fs::read_to_string(fixtures.join("agent.toml"))
        .unwrap()
        .replace("https://tactical-stealth-squad.de", site_url);
    std::fs::write(dir.join("agent.toml"), agent).unwrap();
    std::fs::copy(
        fixtures.join("discovered.toml"),
        dir.join("discovered.toml"),
    )
    .unwrap();
}

fn keygen(dir: &std::path::Path) {
    let out = agent()
        .arg("--config-dir")
        .arg(dir)
        .arg("keygen")
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
}

#[test]
fn mock_refuses_a_remote_site() {
    let dir = tempfile::tempdir().unwrap();
    copy_config(dir.path(), "https://tactical-stealth-squad.de");
    keygen(dir.path());
    let run = agent()
        .arg("--config-dir")
        .arg(dir.path())
        .args(["run", "--mock"])
        .output()
        .unwrap();
    assert!(!run.status.success());
    let stderr = String::from_utf8(run.stderr).unwrap();
    assert!(
        stderr.contains("site_url must be on this machine"),
        "{stderr}"
    );
}

#[cfg(not(windows))]
#[test]
fn run_without_mock_on_linux_says_so() {
    let dir = tempfile::tempdir().unwrap();
    // A site that can never resolve: this test must not reach a real host.
    copy_config(dir.path(), "https://example.invalid");
    keygen(dir.path());
    let run = agent()
        .arg("--config-dir")
        .arg(dir.path())
        .arg("run")
        .output()
        .unwrap();
    assert!(!run.status.success());
    let stderr = String::from_utf8(run.stderr).unwrap();
    assert!(
        stderr.contains("agent run needs Windows; use --mock"),
        "{stderr}"
    );
}

#[cfg(not(windows))]
#[test]
fn discover_on_linux_says_so() {
    let dir = tempfile::tempdir().unwrap();
    let out = agent()
        .arg("--config-dir")
        .arg(dir.path())
        .arg("discover")
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(stderr.contains("agent discover needs Windows"), "{stderr}");
}
