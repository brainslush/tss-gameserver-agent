//! The release binary as a real Windows service, end to end: install, start, a verified
//! handshake with a stand-in tss-page over TLS, a graceful stop, an update, uninstall and
//! purge, which takes back a grant on a dummy service. Needs admin (it installs
//! `tss-gameserver-agent` and trusts the test CA machine-wide), so it's ignored by default;
//! the Windows CI job (elevated, ephemeral) runs it:
//! `cargo build -p agent-test-service --locked`, `cargo build -p agent --release --locked`,
//! then `cargo nextest run -p agent --test windows_service --locked --run-ignored all`.
//!
//! It refuses to run where the service or its Program Files dir already exists, and guards
//! undo everything it set up (service, dummy service, program dir, config dir, certificate),
//! also on panic. On a failure it prints the agent's logs and the service's state first.
#![cfg(windows)]
#![allow(clippy::unwrap_used, reason = "tests")]

mod support;

use std::ffi::OsStr;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use agent::cli::SERVICE_RUNNING;
use agent_host::sddl::writers_outside;
use agent_host::service_sid::service_sid;
use agent_host::{
    SERVICE_NAME, ScmState, Security as _, ServiceSetup as _, ServiceSpec, WindowsSecurity,
    WindowsSetup,
};
use agent_protocol::{ProtocolVersion, ServiceId};
use base64::Engine as _;
use ed25519_dalek::VerifyingKey;
use support::TestServer;
use tokio::sync::mpsc;

/// The SHA-1 thumbprint of `fixtures/tls/ca.crt`
/// (`openssl x509 -in fixtures/tls/ca.crt -noout -fingerprint -sha1`).
const CA_THUMBPRINT: &str = "eb65aac7ad0fdd3d7e1a5149e8521854991ca976";

/// How long an `install` or `uninstall` run may take.
const PROCESS_LIMIT: Duration = Duration::from_secs(120);
/// How long the service may take to stop (`install`'s own wait).
const STOP_LIMIT: Duration = Duration::from_secs(60);

/// `target/release/tss-gameserver-agent.exe`.
fn release_exe() -> PathBuf {
    let exe =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/release/tss-gameserver-agent.exe");
    assert!(
        exe.exists(),
        "build the release binary first (`cargo build -p agent --release --locked`): {} is missing",
        exe.display()
    );
    exe
}

fn program_dir() -> PathBuf {
    PathBuf::from(std::env::var_os("ProgramFiles").unwrap()).join(SERVICE_NAME)
}

/// Runs `certutil` (judged by its exit code only; its text is localized).
fn certutil(args: &[&OsStr]) -> ExitStatus {
    Command::new("certutil").args(args).status().unwrap()
}

/// The test CA in `LocalMachine\Root`; removed on drop. `localhost.crt` is a leaf signed by
/// `ca.crt`, so the CA is what makes the page's certificate verify.
struct TrustedCa;

impl TrustedCa {
    fn import() -> Self {
        let ca = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/tls/ca.crt");
        let status = certutil(&[
            "-addstore".as_ref(),
            "-f".as_ref(),
            "Root".as_ref(),
            ca.as_ref(),
        ]);
        assert!(status.success(), "certutil -addstore: {status}");
        Self
    }
}

impl Drop for TrustedCa {
    fn drop(&mut self) {
        let status = certutil(&[
            "-delstore".as_ref(),
            "Root".as_ref(),
            CA_THUMBPRINT.as_ref(),
        ]);
        if !status.success() {
            eprintln!("certutil -delstore Root {CA_THUMBPRINT}: {status}; remove it by hand");
        }
    }
}

/// Administrators and SYSTEM, as aliases and as SIDs.
const ADMINS: [&str; 4] = ["BA", "SY", "S-1-5-32-544", "S-1-5-18"];

/// Stops and deletes the service and removes the program dir and the config dir on drop.
/// When the test failed, first prints the service's state and the agent's log files.
struct Cleanup {
    config_dir: PathBuf,
}

impl Cleanup {
    /// What a failed run leaves to look at, to stderr.
    fn report(&self) {
        match WindowsSetup::new().query(SERVICE_NAME) {
            Ok(Some(s)) => eprintln!(
                "{SERVICE_NAME}: state {:?}, exit code {:?}",
                s.state, s.exit_code
            ),
            Ok(None) => eprintln!("{SERVICE_NAME}: not installed"),
            Err(e) => eprintln!("{SERVICE_NAME}: can't query: {e}"),
        }
        let logs = self.config_dir.join("logs");
        let Ok(entries) = std::fs::read_dir(&logs) else {
            eprintln!("no agent logs in {}", logs.display());
            return;
        };
        for path in entries.filter_map(|e| e.ok().map(|e| e.path())) {
            match std::fs::read(&path) {
                Ok(bytes) => eprintln!(
                    "---- {} ----\n{}",
                    path.display(),
                    String::from_utf8_lossy(&bytes)
                ),
                Err(e) => eprintln!("---- {}: can't read: {e}", path.display()),
            }
        }
    }
}

impl Drop for Cleanup {
    fn drop(&mut self) {
        if std::thread::panicking() {
            self.report();
        }
        let setup = WindowsSetup::new();
        if let Err(e) = setup.stop(SERVICE_NAME, STOP_LIMIT) {
            eprintln!("cleanup: stop {SERVICE_NAME}: {e}");
        }
        if let Err(e) = setup.delete(SERVICE_NAME) {
            eprintln!("cleanup: delete {SERVICE_NAME}: {e}");
        }
        for dir in [program_dir(), self.config_dir.clone()] {
            if dir.exists()
                && let Err(e) = std::fs::remove_dir_all(&dir)
            {
                eprintln!("cleanup: remove {}: {e}", dir.display());
            }
        }
    }
}

/// The name of the dummy service that stands in for a game server `discover` granted.
const DUMMY: &str = "tss-agent-purge-test";

/// `target/<profile>/tss-test-service.exe`: the nearest folder above this test binary that
/// holds it (as in `agent-host`'s `windows_scm` test).
fn test_service_exe() -> PathBuf {
    let exe = std::env::current_exe().unwrap();
    exe.ancestors()
        .skip(1)
        .map(|dir| dir.join("tss-test-service.exe"))
        .find(|path| path.exists())
        .unwrap_or_else(|| {
            panic!(
                "build agent-test-service first: no tss-test-service.exe above {}",
                exe.display()
            )
        })
}

/// The dummy service, never started; deleted on drop, also when the test fails.
struct Dummy;

impl Dummy {
    fn install() -> Self {
        let setup = WindowsSetup::new();
        // A run that crashed before its guard dropped may have left it behind; deleting
        // only marks it, so wait until it's gone.
        setup.delete(DUMMY).unwrap();
        let t0 = Instant::now();
        while !matches!(setup.query(DUMMY), Ok(None)) {
            assert!(t0.elapsed() < Duration::from_secs(30), "{DUMMY} stays");
            std::thread::sleep(Duration::from_millis(250));
        }
        setup
            .create(
                DUMMY,
                &ServiceSpec {
                    binary: test_service_exe(),
                    args: Vec::new(),
                    display_name: DUMMY.to_owned(),
                    description: "tss-gameserver-agent's purge test".to_owned(),
                },
            )
            .unwrap();
        Self
    }

    /// Adds an allow ACE for the agent's account, as `discover` grants a game server.
    fn grant() {
        let dacl = format!("{}(A;;0xb5;;;{})", Self::dacl(), service_sid(SERVICE_NAME));
        WindowsSecurity
            .set_service_dacl(&Self::id(), &dacl)
            .unwrap();
    }

    fn id() -> ServiceId {
        ServiceId::try_from(DUMMY).unwrap()
    }

    fn dacl() -> String {
        WindowsSecurity.service_dacl(&Self::id()).unwrap()
    }
}

impl Drop for Dummy {
    fn drop(&mut self) {
        if let Err(e) = WindowsSetup::new().delete(DUMMY) {
            eprintln!("cleanup: delete {DUMMY}: {e}");
        }
    }
}

/// The rights of an SDDL ACE (hex, or the two-letter codes Windows writes for a service).
fn mask(rights: &str) -> Option<u32> {
    if let Some(hex) = rights.strip_prefix("0x") {
        return u32::from_str_radix(hex, 16).ok();
    }
    (0..rights.len()).step_by(2).try_fold(0, |mask, i| {
        Some(
            mask | match rights.get(i..i + 2)? {
                "CC" => 0x1,
                "DC" => 0x2,
                "LC" => 0x4,
                "SW" => 0x8,
                "RP" => 0x10,
                "WP" => 0x20,
                "DT" => 0x40,
                "LO" => 0x80,
                "CR" => 0x100,
                "SD" => 0x1_0000,
                "RC" => 0x2_0000,
                "WD" => 0x4_0000,
                "WO" => 0x8_0000,
                "FA" => 0x1F_01FF,
                "GA" => 0x1000_0000,
                "GX" => 0x2000_0000,
                "GW" => 0x4000_0000,
                "GR" => 0x8000_0000,
                _ => return None,
            },
        )
    })
}

/// The ACEs of a service DACL that let someone other than Administrators and SYSTEM do
/// more than query config (`0x1`) and status (`0x4`), enumerate dependents (`0x8`),
/// interrogate (`0x80`) and read the DACL (`0x20000`). An ACE not understood counts.
fn service_writers(dacl: &str) -> Vec<String> {
    const READ: u32 = 0x1 | 0x4 | 0x8 | 0x80 | 0x2_0000;
    let body = dacl.strip_prefix("D:").unwrap_or(dacl);
    body.split('(')
        .skip(1)
        .filter_map(|ace| ace.strip_suffix(')'))
        .filter(|ace| match ace.split(';').collect::<Vec<_>>()[..] {
            ["A", _, rights, _, _, sid] => {
                !ADMINS.iter().any(|a| a.eq_ignore_ascii_case(sid))
                    && mask(rights).is_none_or(|m| m & !READ != 0)
            }
            [_, _, _, _, _, _] => false,
            _ => true,
        })
        .map(str::to_owned)
        .collect()
}

/// The names in `dir`, sorted; empty when it doesn't exist.
fn listing(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir).map_or_else(
        |_| Vec::new(),
        |entries| {
            entries
                .filter_map(|e| Some(e.ok()?.file_name().to_string_lossy().into_owned()))
                .collect()
        },
    );
    names.sort();
    names
}

struct Run {
    status: ExitStatus,
    stdout: String,
    stderr: String,
}

/// Runs the release binary with `args`, killing it after `limit`.
fn agent(args: &[&OsStr], limit: Duration) -> Run {
    let out = tempfile::tempdir().unwrap();
    let (stdout, stderr) = (out.path().join("stdout"), out.path().join("stderr"));
    let mut child = Command::new(release_exe())
        .args(args)
        .stdout(File::create(&stdout).unwrap())
        .stderr(File::create(&stderr).unwrap())
        .spawn()
        .unwrap();
    let t0 = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if t0.elapsed() > limit {
            let _ = child.kill();
            let _ = child.wait();
            panic!("{args:?} did not end within {limit:?}");
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    Run {
        status,
        stdout: std::fs::read_to_string(stdout).unwrap(),
        stderr: std::fs::read_to_string(stderr).unwrap(),
    }
}

/// `agent --config-dir <dir> <args>`, which must succeed.
fn agent_ok(dir: &Path, args: &[&str]) -> Run {
    let mut all: Vec<&OsStr> = vec!["--config-dir".as_ref(), dir.as_os_str()];
    all.extend(args.iter().map(AsRef::<OsStr>::as_ref));
    let run = agent(&all, PROCESS_LIMIT);
    assert!(
        run.status.success(),
        "{args:?}: {}\nstdout:\n{}\nstderr:\n{}",
        run.status,
        run.stdout,
        run.stderr
    );
    run
}

/// The `ed25519:<base64>` line `install` printed.
fn printed_key(stdout: &str) -> VerifyingKey {
    let line = stdout
        .lines()
        .find_map(|l| l.trim().strip_prefix("ed25519:"))
        .unwrap_or_else(|| panic!("no public key line in:\n{stdout}"));
    let bytes: [u8; 32] = base64::engine::general_purpose::STANDARD
        .decode(line)
        .unwrap()
        .try_into()
        .unwrap();
    VerifyingKey::from_bytes(&bytes).unwrap()
}

/// Polls the service until `done` holds, at most `limit`.
fn wait_for(limit: Duration, done: impl Fn(Option<&agent_host::Installed>) -> bool) {
    let setup = WindowsSetup::new();
    let t0 = Instant::now();
    loop {
        // Querying a service marked for deletion may fail until it's gone.
        if let Ok(installed) = setup.query(SERVICE_NAME)
            && done(installed.as_ref())
        {
            return;
        }
        assert!(
            t0.elapsed() < limit,
            "{SERVICE_NAME}: still {:?} after {limit:?}",
            setup.query(SERVICE_NAME)
        );
        std::thread::sleep(Duration::from_millis(250));
    }
}

/// Every line of every agent log file in `dir\logs`.
fn agent_log(dir: &Path) -> String {
    let mut text = String::new();
    for entry in std::fs::read_dir(dir.join("logs")).unwrap() {
        let path = entry.unwrap().path();
        if path.extension() == Some("log".as_ref()) {
            text.push_str(&std::fs::read_to_string(path).unwrap());
        }
    }
    text
}

#[derive(Debug, PartialEq, Eq)]
enum PageEvent {
    /// The agent connected; whether it signed the challenge with the installed key.
    Handshake(bool),
    /// The connection ended; whether the agent sent Close first.
    Ended { closed: bool },
}

/// The stand-in page: once `expected` is set, it authenticates each connection against it
/// and reports what happened.
async fn start_page(
    expected: Arc<OnceLock<VerifyingKey>>,
) -> (TestServer, mpsc::UnboundedReceiver<PageEvent>) {
    let (events_tx, events) = mpsc::unbounded_channel();
    let server = TestServer::start(move |mut conn, _| {
        let expected = Arc::clone(&expected);
        let events = events_tx.clone();
        async move {
            let Some(key) = expected.get().copied() else {
                return;
            };
            let verified = conn.authenticate(&key, ProtocolVersion::CURRENT).await;
            let _ = events.send(PageEvent::Handshake(verified));
            if verified {
                let closed = conn.expect_close().await;
                let _ = events.send(PageEvent::Ended { closed });
            }
        }
    })
    .await;
    (server, events)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs admin and the release binary; CI runs it"]
async fn install_start_stop_update_uninstall() {
    let setup = WindowsSetup::new();
    assert_eq!(
        setup.query(SERVICE_NAME).unwrap(),
        None,
        "{SERVICE_NAME} is installed on this machine; this test runs only where it isn't"
    );
    assert!(
        !program_dir().exists(),
        "{} exists; this test runs only where it doesn't",
        program_dir().display()
    );
    release_exe();
    test_service_exe();

    // 1. Trust the test CA.
    let _ca = TrustedCa::import();
    let base = tempfile::tempdir().unwrap();
    let dir = base.path().join("config");
    let _cleanup = Cleanup {
        config_dir: dir.clone(),
    };

    // 2. The page over TLS; it knows the agent's key once install printed it.
    let expected: Arc<OnceLock<VerifyingKey>> = Arc::new(OnceLock::new());
    let (server, mut events) = start_page(Arc::clone(&expected)).await;
    let mut next_event = async |limit: Duration| {
        tokio::time::timeout(limit, events.recv())
            .await
            .unwrap_or_else(|_| panic!("the page saw nothing within {limit:?}"))
            .unwrap()
    };

    // 3. Install with the config dir.
    let installed = tokio::task::block_in_place(|| agent_ok(&dir, &["install"]));
    assert!(installed.stdout.contains("new key"), "{}", installed.stdout);
    expected.set(printed_key(&installed.stdout)).unwrap();
    let key_file = dir.join("agent.key");
    let key_bytes = std::fs::read(&key_file).unwrap();
    assert_eq!(
        setup.query(SERVICE_NAME).unwrap().unwrap().state,
        ScmState::Stopped
    );

    // 4. The config: the page on localhost, no game service allowlisted here.
    std::fs::write(
        dir.join("agent.toml"),
        format!(
            "site_url = \"https://localhost:{}\"\n\n[allowlist]\nmatch = \"glob\"\n\
             include = [\"TSS-ACCEPTANCE-NONE-*\"]\n",
            server.port
        ),
    )
    .unwrap();

    // 5. and 6. Start; the page gets a verified handshake.
    setup.start(SERVICE_NAME).unwrap();
    assert_eq!(
        next_event(Duration::from_secs(30)).await,
        PageEvent::Handshake(true)
    );
    tokio::task::block_in_place(|| {
        wait_for(Duration::from_secs(10), |s| {
            s.is_some_and(|s| s.state == ScmState::Running)
        });
    });

    // `run` refuses while the service runs (bounded: a `run` that didn't refuse is killed).
    let run = tokio::task::block_in_place(|| {
        agent(
            &["--config-dir".as_ref(), dir.as_os_str(), "run".as_ref()],
            Duration::from_secs(30),
        )
    });
    assert!(!run.status.success());
    assert!(run.stderr.contains(SERVICE_RUNNING), "{}", run.stderr);

    // 7. Stop: the page gets Close, and the service exited with code 0.
    tokio::task::block_in_place(|| setup.stop(SERVICE_NAME, STOP_LIMIT)).unwrap();
    assert_eq!(
        next_event(Duration::from_secs(15)).await,
        PageEvent::Ended { closed: true }
    );
    let stopped = setup.query(SERVICE_NAME).unwrap().unwrap();
    assert_eq!(stopped.state, ScmState::Stopped);
    assert_eq!(stopped.exit_code, Some(0));
    let log = agent_log(&dir);
    assert!(log.contains("stopped on request"), "{log}");

    // 8. Install again: the key stays, and so does the state (Stopped).
    let again = tokio::task::block_in_place(|| agent_ok(&dir, &["install"]));
    assert!(again.stdout.contains("key unchanged"), "{}", again.stdout);
    assert_eq!(printed_key(&again.stdout), *expected.get().unwrap());
    assert_eq!(std::fs::read(&key_file).unwrap(), key_bytes);
    assert_eq!(
        setup.query(SERVICE_NAME).unwrap().unwrap().state,
        ScmState::Stopped
    );

    // 11. (Taken before the purge.)
    only_admins_may_change(&dir);

    // A grant for the agent's account on a dummy service, as `discover` makes on a game
    // server, for the purge to take back.
    let _dummy = tokio::task::block_in_place(Dummy::install);
    let before = Dummy::dacl();
    Dummy::grant();
    let granted = Dummy::dacl();
    assert_ne!(granted, before);

    // 9. Uninstall: the service and the program dir go, the config dir stays.
    tokio::task::block_in_place(|| {
        agent_ok(&dir, &["uninstall"]);
        wait_for(Duration::from_secs(30), |s| s.is_none());
    });
    assert!(!program_dir().exists(), "{}", program_dir().display());
    assert!(dir.join("agent.key").exists());

    // 10.
    tokio::task::block_in_place(|| purge(&dir, &before, &granted));
}

/// Only Administrators and SYSTEM may write the config dir or change the service;
/// interactive users may only query it.
fn only_admins_may_change(dir: &Path) {
    let dacl = WindowsSecurity.path_dacl(dir).unwrap().unwrap();
    assert_eq!(
        writers_outside(&dacl, &ADMINS),
        Vec::<String>::new(),
        "{dacl}"
    );
    let id = ServiceId::try_from(SERVICE_NAME).unwrap();
    let service_dacl = WindowsSecurity.service_dacl(&id).unwrap();
    assert_eq!(
        service_writers(&service_dacl),
        Vec::<String>::new(),
        "{service_dacl}"
    );
}

/// `uninstall --purge --dry-run` changes nothing; `uninstall --purge` takes the dummy's
/// grant back (its DACL `granted` becomes `before` again) and deletes the config dir.
fn purge(dir: &Path, before: &str, granted: &str) {
    let files = listing(dir);
    let logs = listing(&dir.join("logs"));
    let dry = agent_ok(dir, &["uninstall", "--purge", "--dry-run"]);
    assert!(dry.stdout.contains(DUMMY), "{}", dry.stdout);
    assert_eq!(Dummy::dacl(), granted);
    assert_eq!(listing(dir), files);
    assert_eq!(listing(&dir.join("logs")), logs);
    assert!(!program_dir().exists(), "{}", program_dir().display());

    agent_ok(dir, &["uninstall", "--purge"]);
    assert_eq!(Dummy::dacl(), before);
    assert!(!dir.exists(), "{}", dir.display());
}
