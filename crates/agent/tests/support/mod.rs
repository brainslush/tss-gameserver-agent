//! A WSS server standing in for tss-page, and helpers to run the agent against it.
#![allow(dead_code, reason = "each test binary uses a different part")]
#![allow(
    clippy::unwrap_used,
    reason = "test support: a failure should fail the test"
)]

use std::future::Future;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use agent::backoff::Timings;
use agent::dispatch::Handler;
use agent::key::AgentKey;
use agent::session::{self, SessionSettings};
use agent::shutdown::{Shutdown, ShutdownTrigger};
use agent_protocol::{
    Frame, Nonce, ProtocolVersion, Push, RefuseReason, decode, encode, signature_payload,
};
use ed25519_dalek::VerifyingKey;
use futures_util::{SinkExt as _, StreamExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::broadcast;
use tokio::task::JoinHandle;
use tokio_native_tls::TlsStream;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use url::Url;

/// Short timings so the tests run in milliseconds.
pub const TIMINGS: Timings = Timings {
    backoff_base: Duration::from_millis(20),
    backoff_max: Duration::from_millis(200),
    stable_after: Duration::from_millis(300),
    refused_retry: Duration::from_millis(1000),
    handshake_timeout: Duration::from_millis(300),
    ping_every: Duration::from_millis(50),
    silence_limit: Duration::from_millis(200),
};

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/tls")
        .join(name)
}

fn read(name: &str) -> Vec<u8> {
    std::fs::read(fixture(name)).unwrap()
}

/// One accepted WebSocket connection, as the test server sees it.
pub struct ServerConn {
    ws: WebSocketStream<TlsStream<TcpStream>>,
}

impl ServerConn {
    /// The next frame, skipping control messages; `None` when the agent closed.
    pub async fn recv(&mut self) -> Option<Frame> {
        loop {
            match self.ws.next().await? {
                Ok(Message::Text(t)) => return Some(decode(t.as_str()).unwrap()),
                Ok(Message::Close(_)) | Err(_) => return None,
                Ok(_) => {}
            }
        }
    }

    pub async fn send(&mut self, frame: &Frame) {
        self.send_text(&encode(frame)).await;
    }

    pub async fn send_text(&mut self, text: &str) {
        let _ = self.ws.send(Message::text(text)).await;
    }

    /// Reads `Hello`, challenges with `version`, checks the signature against `expected`
    /// and answers `Welcome` (true) or `Refused{BadSignature}` (false). False as well when
    /// the agent never signs.
    pub async fn authenticate(
        &mut self,
        expected: &VerifyingKey,
        version: ProtocolVersion,
    ) -> bool {
        let Some(Frame::Hello { .. }) = self.recv().await else {
            return false;
        };
        let nonce = Nonce::new([42; 32]);
        self.send(&Frame::Challenge { version, nonce }).await;
        let Some(Frame::ChallengeResponse { signature }) = self.recv().await else {
            return false;
        };
        let sig = ed25519_dalek::Signature::from_bytes(signature.bytes());
        if expected
            .verify_strict(&signature_payload(&nonce, "localhost"), &sig)
            .is_ok()
        {
            self.send(&Frame::Welcome).await;
            true
        } else {
            self.send(&Frame::Refused {
                reason: RefuseReason::BadSignature,
            })
            .await;
            false
        }
    }

    /// Reads until the agent's first ping, which shows it is serving the connection.
    pub async fn await_ping(&mut self) -> bool {
        loop {
            match self.ws.next().await {
                Some(Ok(Message::Ping(_))) => return true,
                Some(Ok(Message::Close(_)) | Err(_)) | None => return false,
                Some(Ok(_)) => {}
            }
        }
    }

    /// Reads until the agent's Close (true) or the end of the connection without one
    /// (false), then keeps reading so the reply goes out and the socket ends.
    pub async fn expect_close(&mut self) -> bool {
        loop {
            match self.ws.next().await {
                Some(Ok(Message::Close(_))) => {
                    while let Some(Ok(_)) = self.ws.next().await {}
                    return true;
                }
                Some(Err(_)) | None => return false,
                Some(Ok(_)) => {}
            }
        }
    }

    /// Sends Close and reports whether the agent answered with its own Close before the
    /// connection ended.
    pub async fn close_expecting_reply(&mut self) -> bool {
        if self.ws.close(None).await.is_err() {
            return false;
        }
        self.expect_close().await
    }

    /// Keeps reading (so pings are answered) until the agent goes away.
    pub async fn drain(mut self) {
        while self.recv().await.is_some() {}
    }
}

/// What the server saw.
#[derive(Default)]
pub struct Seen {
    /// When each WebSocket connection was accepted.
    pub connections: Vec<Instant>,
    /// Connections that never became a WebSocket: the TLS or the upgrade
    /// handshake failed. (`SChannel` clients check the server certificate only
    /// after the TLS handshake, so on Windows a rejected certificate shows up
    /// as a failed upgrade.)
    pub failed_handshakes: usize,
}

pub struct TestServer {
    pub seen: Arc<Mutex<Seen>>,
    pub port: u16,
    task: JoinHandle<()>,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// The test certificate as a TLS identity. On Windows, native-tls imports the key into a
/// key container named per process (`native-tls-0` for the first key), and test processes run
/// in parallel: two that both find the container missing race to create it, and the loser
/// fails with "Object already exists" (`NTE_EXISTS`). The container exists after that, so a
/// retry succeeds.
async fn tls_identity() -> native_tls::Identity {
    let (crt, key) = (read("localhost.crt"), read("localhost.key"));
    let mut tries = 0;
    loop {
        match native_tls::Identity::from_pkcs8(&crt, &key) {
            Ok(identity) => return identity,
            Err(e) if tries < 10 => {
                tries += 1;
                eprintln!("importing the test key failed ({e}); retrying");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Err(e) => panic!("importing the test key: {e}"),
        }
    }
}

impl TestServer {
    /// Starts the server; `script` runs once per accepted connection (with its index).
    pub async fn start<F, Fut>(script: F) -> Self
    where
        F: Fn(ServerConn, usize) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let v4 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = v4.local_addr().unwrap().port();
        // `localhost` resolves to `::1` first on Windows; a refused IPv6 connect there takes
        // longer than the tests' handshake timeout. Listen on both where IPv6 exists.
        let v6 = TcpListener::bind(("::1", port)).await.ok();
        let identity = tls_identity().await;
        let acceptor =
            tokio_native_tls::TlsAcceptor::from(native_tls::TlsAcceptor::new(identity).unwrap());
        let seen = Arc::new(Mutex::new(Seen::default()));
        let script = Arc::new(script);
        let task = tokio::spawn({
            let seen = Arc::clone(&seen);
            async move {
                loop {
                    let accepted = match &v6 {
                        Some(v6) => tokio::select! {
                            a = v4.accept() => a,
                            a = v6.accept() => a,
                        },
                        None => v4.accept().await,
                    };
                    let Ok((tcp, _)) = accepted else {
                        return;
                    };
                    let acceptor = acceptor.clone();
                    let seen = Arc::clone(&seen);
                    let script = Arc::clone(&script);
                    tokio::spawn(async move {
                        let Ok(tls) = acceptor.accept(tcp).await else {
                            seen.lock().unwrap().failed_handshakes += 1;
                            return;
                        };
                        let Ok(ws) = tokio_tungstenite::accept_async(tls).await else {
                            seen.lock().unwrap().failed_handshakes += 1;
                            return;
                        };
                        let index = {
                            let mut seen = seen.lock().unwrap();
                            seen.connections.push(Instant::now());
                            seen.connections.len() - 1
                        };
                        script(ServerConn { ws }, index).await;
                    });
                }
            }
        });
        Self { seen, port, task }
    }

    pub fn url(&self) -> Url {
        Url::parse(&format!("wss://localhost:{}/agent/ws", self.port)).unwrap()
    }

    pub fn connections(&self) -> Vec<Instant> {
        self.seen.lock().unwrap().connections.clone()
    }

    pub fn failed_handshakes(&self) -> usize {
        self.seen.lock().unwrap().failed_handshakes
    }
}

/// A TLS connector that trusts only the test CA.
pub fn test_tls() -> native_tls::TlsConnector {
    native_tls::TlsConnector::builder()
        .add_root_certificate(native_tls::Certificate::from_pem(&read("ca.crt")).unwrap())
        .build()
        .unwrap()
}

/// A running agent; aborted on drop.
pub struct RunningAgent {
    pub pushes: broadcast::Sender<Push>,
    shutdown: ShutdownTrigger,
    task: JoinHandle<()>,
}

impl RunningAgent {
    /// Triggers shutdown; true if `session::run` returned within `limit`.
    pub async fn stops_within(&mut self, limit: Duration) -> bool {
        self.shutdown.trigger();
        tokio::time::timeout(limit, &mut self.task).await.is_ok()
    }
}

impl Drop for RunningAgent {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub fn start_agent<H: Handler>(url: Url, key: AgentKey, handler: H) -> RunningAgent {
    start_agent_with(url, key, handler, TIMINGS)
}

pub fn start_agent_with<H: Handler>(
    url: Url,
    key: AgentKey,
    handler: H,
    timings: Timings,
) -> RunningAgent {
    let (pushes, _) = broadcast::channel(16);
    start_agent_on(url, key, Arc::new(handler), timings, pushes)
}

/// Like [`start_agent_with`], pushing through `pushes` (the handler's own sender).
pub fn start_agent_on<H: Handler>(
    url: Url,
    key: AgentKey,
    handler: Arc<H>,
    timings: Timings,
    pushes: broadcast::Sender<Push>,
) -> RunningAgent {
    let settings = SessionSettings {
        url,
        site_host: "localhost".to_owned(),
        tls: test_tls(),
        timings,
        build: "test".to_owned(),
    };
    let (trigger, shutdown) = Shutdown::new();
    let task = tokio::spawn({
        let pushes = pushes.clone();
        async move {
            session::run(settings, key, handler, pushes, shutdown).await;
        }
    });
    RunningAgent {
        pushes,
        shutdown: trigger,
        task,
    }
}

/// Polls `check` every 10 ms until it is true or `limit` passes.
pub async fn eventually(limit: Duration, mut check: impl FnMut() -> bool) -> bool {
    let end = Instant::now() + limit;
    while Instant::now() < end {
        if check() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    check()
}
