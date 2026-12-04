//! The built binary's command line.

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
    let fixtures = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/config");
    std::fs::copy(fixtures.join("agent.toml"), dir.path().join("agent.toml")).unwrap();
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
        .arg("run")
        .output()
        .unwrap();
    assert!(!run.status.success());
    let stderr = String::from_utf8(run.stderr).unwrap();
    assert!(stderr.contains(&key.display().to_string()), "{stderr}");
}
