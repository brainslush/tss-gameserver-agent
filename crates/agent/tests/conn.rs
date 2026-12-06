//! The agent against a stand-in tss-page over real TLS and `WebSocket`s.

mod harness;
mod support;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use agent::backoff::Timings;
use agent::dispatch::{CLOSE_WAIT, Handler, Unsupported};
use agent::key::AgentKey;
use agent_protocol::{
    Actor, Frame, ProtocolVersion, Push, RefuseReason, Request, RequestId, Response,
};
use support::{
    ServerConn, TIMINGS, TestServer, eventually, start_agent, start_agent_on, start_agent_with,
};
use tokio::sync::mpsc;
use url::Url;

const V1: ProtocolVersion = ProtocolVersion::CURRENT;
const V2: ProtocolVersion = ProtocolVersion { major: 2, minor: 0 };
const LIMIT: Duration = Duration::from_secs(5);

fn request(id: u64, kind_json: &str) -> String {
    format!(
        r#"{{"type":"request","id":{id},"actor":{{"account_id":"u1","display_name":"Hapo"}},"body":{kind_json}}}"#
    )
}

const SNAPSHOT: &str = r#"{"kind":"snapshot"}"#;
const LIST_LOGS: &str = r#"{"kind":"list_logs","service":"TSS-HC1"}"#;
const UNKNOWN: &str = r#"{"kind":"kick_player","player":"x"}"#;

/// Collects responses until `want` of them arrived or the agent went away.
async fn responses(conn: &mut ServerConn, want: usize) -> Vec<(RequestId, Response)> {
    let mut out = Vec::new();
    while out.len() < want {
        match conn.recv().await {
            Some(Frame::Response { id, body }) => out.push((id, body)),
            Some(_) => {}
            None => break,
        }
    }
    out
}

fn gap_ms(server: &TestServer) -> u128 {
    let c = server.connections();
    (c[1] - c[0]).as_millis()
}

#[tokio::test]
async fn authenticates_and_answers_requests() {
    let key = AgentKey::generate().unwrap();
    let vk = key.verifying_key();
    let (tx, mut rx) = mpsc::unbounded_channel();
    let server = TestServer::start(move |mut conn, _| {
        let tx = tx.clone();
        async move {
            assert!(conn.authenticate(&vk, V1).await);
            conn.send_text(&request(7, SNAPSHOT)).await;
            conn.send_text(&request(8, UNKNOWN)).await;
            let _ = tx.send(responses(&mut conn, 2).await);
            conn.drain().await;
        }
    })
    .await;
    let _agent = start_agent(server.url(), key, Unsupported);
    let mut got = tokio::time::timeout(LIMIT, rx.recv())
        .await
        .unwrap()
        .unwrap();
    got.sort_by_key(|(id, _)| id.get());
    assert_eq!(
        got,
        [
            (RequestId::new(7), Response::Unsupported),
            (RequestId::new(8), Response::Unsupported)
        ]
    );
}

#[tokio::test]
async fn wrong_key_is_refused_and_retried_slowly() {
    let other = AgentKey::generate().unwrap().verifying_key();
    let server = TestServer::start(move |mut conn, _| async move {
        assert!(!conn.authenticate(&other, V1).await);
        conn.drain().await;
    })
    .await;
    let _agent = start_agent(server.url(), AgentKey::generate().unwrap(), Unsupported);
    assert!(eventually(LIMIT, || server.connections().len() >= 2).await);
    assert!(gap_ms(&server) >= 1000, "{} ms", gap_ms(&server));
}

#[tokio::test]
async fn major_mismatch_in_challenge_is_retried_slowly() {
    let key = AgentKey::generate().unwrap();
    let vk = key.verifying_key();
    let signed = Arc::new(Mutex::new(false));
    let server = TestServer::start({
        let signed = Arc::clone(&signed);
        move |mut conn, _| {
            let signed = Arc::clone(&signed);
            async move {
                // The agent must not sign a challenge from an incompatible version.
                if conn.authenticate(&vk, V2).await {
                    *signed.lock().unwrap() = true;
                }
            }
        }
    })
    .await;
    let _agent = start_agent(server.url(), key, Unsupported);
    assert!(eventually(LIMIT, || server.connections().len() >= 2).await);
    assert!(gap_ms(&server) >= 1000, "{} ms", gap_ms(&server));
    assert!(!*signed.lock().unwrap());
}

#[tokio::test]
async fn refused_version_is_retried_slowly() {
    let server = TestServer::start(|mut conn, _| async move {
        let _ = conn.recv().await;
        conn.send(&Frame::Refused {
            reason: RefuseReason::VersionMismatch { server: V2 },
        })
        .await;
        conn.drain().await;
    })
    .await;
    let _agent = start_agent(server.url(), AgentKey::generate().unwrap(), Unsupported);
    assert!(eventually(LIMIT, || server.connections().len() >= 2).await);
    assert!(gap_ms(&server) >= 1000, "{} ms", gap_ms(&server));
}

#[tokio::test]
async fn reconnects_after_server_drop() {
    let key = AgentKey::generate().unwrap();
    let vk = key.verifying_key();
    let authenticated = Arc::new(Mutex::new(0usize));
    let server = TestServer::start({
        let authenticated = Arc::clone(&authenticated);
        move |mut conn, _| {
            let authenticated = Arc::clone(&authenticated);
            async move {
                if conn.authenticate(&vk, V1).await {
                    *authenticated.lock().unwrap() += 1;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    })
    .await;
    let _agent = start_agent(server.url(), key, Unsupported);
    assert!(eventually(LIMIT, || *authenticated.lock().unwrap() >= 2).await);
    assert!(gap_ms(&server) < 500, "{} ms", gap_ms(&server));
}

/// Never answers `Snapshot`; answers `ListLogs` at once.
struct Slow;

impl Handler for Slow {
    async fn handle(&self, _actor: Actor, request: Request) -> Response {
        match request {
            Request::Snapshot => std::future::pending().await,
            _ => Response::Logs { files: Vec::new() },
        }
    }
}

#[tokio::test]
async fn slow_handler_does_not_block_and_is_never_timed_out() {
    let key = AgentKey::generate().unwrap();
    let vk = key.verifying_key();
    let (tx, mut rx) = mpsc::unbounded_channel();
    let server = TestServer::start(move |mut conn, _| {
        let tx = tx.clone();
        async move {
            assert!(conn.authenticate(&vk, V1).await);
            conn.send_text(&request(1, SNAPSHOT)).await;
            conn.send_text(&request(2, LIST_LOGS)).await;
            let first = responses(&mut conn, 1).await;
            let later = tokio::time::timeout(Duration::from_millis(500), responses(&mut conn, 1))
                .await
                .unwrap_or_default();
            let _ = tx.send((first, later));
            conn.drain().await;
        }
    })
    .await;
    let _agent = start_agent(server.url(), key, Slow);
    let (first, later) = tokio::time::timeout(LIMIT, rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        first,
        [(RequestId::new(2), Response::Logs { files: Vec::new() })]
    );
    assert_eq!(later, []);
    assert_eq!(server.connections().len(), 1);
}

#[tokio::test]
async fn pushes_reach_the_server() {
    let key = AgentKey::generate().unwrap();
    let vk = key.verifying_key();
    let (tx, mut rx) = mpsc::unbounded_channel();
    let server = TestServer::start(move |mut conn, _| {
        let tx = tx.clone();
        async move {
            assert!(conn.authenticate(&vk, V1).await);
            while let Some(frame) = conn.recv().await {
                if let Frame::Push { body } = frame {
                    let _ = tx.send(body);
                }
            }
        }
    })
    .await;
    let agent = start_agent(server.url(), key, Unsupported);
    let push = Push::Drift {
        warnings: Vec::new(),
    };
    let got = tokio::time::timeout(LIMIT, async {
        loop {
            let _ = agent.pushes.send(push.clone());
            if let Ok(Some(p)) = tokio::time::timeout(Duration::from_millis(20), rx.recv()).await {
                return p;
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(got, push);
}

#[tokio::test]
async fn silent_server_is_dropped() {
    let key = AgentKey::generate().unwrap();
    let vk = key.verifying_key();
    let server = TestServer::start(move |mut conn, _| async move {
        assert!(conn.authenticate(&vk, V1).await);
        // Stop reading: pings go unanswered.
        std::future::pending::<()>().await;
        drop(conn);
    })
    .await;
    let _agent = start_agent(server.url(), key, Unsupported);
    assert!(eventually(LIMIT, || server.connections().len() >= 2).await);
    assert!(gap_ms(&server) < 600, "{} ms", gap_ms(&server));
}

#[tokio::test]
async fn no_hello_answer_times_out() {
    let server = TestServer::start(|conn, _| conn.drain()).await;
    let started = Instant::now();
    let _agent = start_agent(server.url(), AgentKey::generate().unwrap(), Unsupported);
    assert!(eventually(LIMIT, || server.connections().len() >= 2).await);
    let elapsed = started.elapsed();
    assert!(elapsed < Duration::from_secs(5), "{elapsed:?}");
    // The 300 ms timeout covers connect and TLS too, and the server records a connection only
    // after TLS (slow under SChannel), so the gap is under 300 ms. Without the wait the agent
    // would reconnect after the 20 ms backoff.
    assert!(gap_ms(&server) >= 150, "{} ms", gap_ms(&server));
}

#[tokio::test]
async fn garbage_frame_is_skipped() {
    let key = AgentKey::generate().unwrap();
    let vk = key.verifying_key();
    let (tx, mut rx) = mpsc::unbounded_channel();
    let server = TestServer::start(move |mut conn, _| {
        let tx = tx.clone();
        async move {
            assert!(conn.authenticate(&vk, V1).await);
            conn.send_text("not json").await;
            conn.send_text(&request(3, SNAPSHOT)).await;
            let _ = tx.send(responses(&mut conn, 1).await);
            conn.drain().await;
        }
    })
    .await;
    let _agent = start_agent(server.url(), key, Unsupported);
    let got = tokio::time::timeout(LIMIT, rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got, [(RequestId::new(3), Response::Unsupported)]);
    assert_eq!(server.connections().len(), 1);
}

#[tokio::test]
async fn wrong_host_certificate_fails_before_hello() {
    let server = TestServer::start(|conn, _| conn.drain()).await;
    let url = Url::parse(&format!("wss://127.0.0.1:{}/agent/ws", server.port)).unwrap();
    let _agent = start_agent(url, AgentKey::generate().unwrap(), Unsupported);
    assert!(eventually(Duration::from_secs(1), || server.failed_handshakes() >= 2).await);
    assert_eq!(server.connections().len(), 0);
}

/// Counts how often a connection ended.
struct Counting(Arc<AtomicUsize>);

impl Handler for Counting {
    fn handle(
        &self,
        _actor: Actor,
        _request: Request,
    ) -> impl std::future::Future<Output = Response> + Send {
        std::future::ready(Response::Unsupported)
    }

    fn disconnected(&self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

#[tokio::test]
async fn connection_end_tells_the_handler() {
    let key = AgentKey::generate().unwrap();
    let vk = key.verifying_key();
    let server = TestServer::start(move |mut conn, _| async move {
        let _ = conn.authenticate(&vk, V1).await;
    })
    .await;
    let ended = Arc::new(AtomicUsize::new(0));
    let _agent = start_agent(server.url(), key, Counting(Arc::clone(&ended)));
    assert!(eventually(LIMIT, || ended.load(Ordering::SeqCst) >= 1).await);
}

#[tokio::test]
async fn shutdown_sends_close_and_returns() {
    let key = AgentKey::generate().unwrap();
    let vk = key.verifying_key();
    let (serving_tx, mut serving) = mpsc::unbounded_channel();
    let (closed_tx, mut closed) = mpsc::unbounded_channel();
    let server = TestServer::start(move |mut conn, _| {
        let serving_tx = serving_tx.clone();
        let closed_tx = closed_tx.clone();
        async move {
            assert!(conn.authenticate(&vk, V1).await);
            // A ping means the agent is past the handshake and serving.
            assert!(conn.await_ping().await);
            let _ = serving_tx.send(());
            let _ = closed_tx.send(conn.expect_close().await);
        }
    })
    .await;
    let mut agent = start_agent(server.url(), key, Unsupported);
    tokio::time::timeout(LIMIT, serving.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(
        agent
            .stops_within(CLOSE_WAIT + Duration::from_secs(1))
            .await,
        "run kept going after shutdown"
    );
    let got_close = tokio::time::timeout(LIMIT, closed.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(got_close, "the page never got the agent's Close");
    assert_eq!(server.connections().len(), 1);
}

#[tokio::test]
async fn shutdown_during_backoff_returns_promptly() {
    // A port nobody listens on: every connect is refused.
    let port = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    let url = Url::parse(&format!("wss://127.0.0.1:{port}/agent/ws")).unwrap();
    let timings = Timings {
        backoff_base: Duration::from_secs(60),
        backoff_max: Duration::from_secs(60),
        ..TIMINGS
    };
    let mut agent = start_agent_with(url, AgentKey::generate().unwrap(), Unsupported, timings);
    // Long enough for the first refused connect; the agent is now waiting to retry.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        agent.stops_within(Duration::from_secs(1)).await,
        "run kept sleeping through shutdown"
    );
}

#[tokio::test]
async fn shutdown_during_the_wait_before_reconnecting_returns_promptly() {
    // The server refuses the key, so the agent waits `refused_retry` (no jitter, unlike the
    // backoff) in the same wait as the backoff. The connection's end shows the attempt is
    // over: from then on only that wait can notice the shutdown.
    let other = AgentKey::generate().unwrap().verifying_key();
    let (tx, mut ended) = mpsc::unbounded_channel();
    let server = TestServer::start(move |mut conn, _| {
        let tx = tx.clone();
        async move {
            assert!(!conn.authenticate(&other, V1).await);
            while conn.recv().await.is_some() {}
            let _ = tx.send(());
        }
    })
    .await;
    let timings = Timings {
        backoff_base: Duration::from_secs(60),
        backoff_max: Duration::from_secs(60),
        refused_retry: Duration::from_secs(60),
        // Room for a slow TLS handshake: a timeout would take the jittered backoff instead.
        handshake_timeout: Duration::from_secs(30),
        ..TIMINGS
    };
    let mut agent = start_agent_with(
        server.url(),
        AgentKey::generate().unwrap(),
        Unsupported,
        timings,
    );
    tokio::time::timeout(LIMIT, ended.recv())
        .await
        .expect("the first connection did not end")
        .unwrap();
    assert!(
        agent.stops_within(Duration::from_secs(1)).await,
        "run kept waiting through shutdown"
    );
    assert_eq!(server.connections().len(), 1);
}

#[tokio::test]
async fn peer_close_is_answered() {
    let key = AgentKey::generate().unwrap();
    let vk = key.verifying_key();
    let (tx, mut rx) = mpsc::unbounded_channel();
    let server = TestServer::start(move |mut conn, _| {
        let tx = tx.clone();
        async move {
            assert!(conn.authenticate(&vk, V1).await);
            assert!(conn.await_ping().await);
            let _ = tx.send(conn.close_expecting_reply().await);
        }
    })
    .await;
    let _agent = start_agent(server.url(), key, Unsupported);
    let answered = tokio::time::timeout(LIMIT, rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(
        answered,
        "the agent dropped the socket without answering Close"
    );
}

/// Pushes enough to overflow any receiver that isn't polled meanwhile. The test runtime has
/// one thread, so the agent's serve loop can't drain while this runs.
fn flood(pushes: &tokio::sync::broadcast::Sender<Push>, count: usize) {
    for _ in 0..count {
        let _ = pushes.send(Push::Drift {
            warnings: Vec::new(),
        });
    }
}

#[tokio::test]
async fn lagged_pushes_close_the_connection() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let key = AgentKey::generate().unwrap();
        let vk = key.verifying_key();
        let (serving_tx, mut serving) = mpsc::unbounded_channel();
        let (closed_tx, mut closed) = mpsc::unbounded_channel();
        let server = TestServer::start(move |mut conn, index| {
            let serving_tx = serving_tx.clone();
            let closed_tx = closed_tx.clone();
            async move {
                assert!(conn.authenticate(&vk, V1).await);
                if index == 0 {
                    assert!(conn.await_ping().await);
                    let _ = serving_tx.send(());
                    let _ = closed_tx.send(conn.expect_close().await);
                } else {
                    conn.drain().await;
                }
            }
        })
        .await;
        let agent = start_agent(server.url(), key, Unsupported);
        serving.recv().await.unwrap();
        flood(&agent.pushes, 300);
        assert!(closed.recv().await.unwrap(), "the page never got a Close");
        assert!(eventually(LIMIT, || server.connections().len() >= 2).await);
    })
    .await
    .expect("lag test timed out");
}

#[tokio::test]
async fn lag_close_keeps_running_operations() {
    use agent_protocol::{Action, HcState, RunState};
    use harness::{controlled, id};

    tokio::time::timeout(Duration::from_secs(15), async {
        let c = controlled().await;
        let key = AgentKey::generate().unwrap();
        let vk = key.verifying_key();
        let (serving_tx, mut serving) = mpsc::unbounded_channel();
        let (snap_tx, mut snap) = mpsc::unbounded_channel();
        let go = Arc::new(tokio::sync::Notify::new());
        let go_in = Arc::clone(&go);
        let server = TestServer::start(move |mut conn, index| {
            let serving_tx = serving_tx.clone();
            let snap_tx = snap_tx.clone();
            let go = Arc::clone(&go_in);
            async move {
                assert!(conn.authenticate(&vk, V1).await);
                if index == 0 {
                    assert!(conn.await_ping().await);
                    let _ = serving_tx.send(());
                    let _ = conn.expect_close().await;
                } else {
                    // Keep reading while waiting, so pings are answered.
                    tokio::select! {
                        () = go.notified() => {}
                        () = async { while conn.recv().await.is_some() {} } => {}
                    }
                    conn.send_text(&request(1, SNAPSHOT)).await;
                    let _ = snap_tx.send(responses(&mut conn, 1).await);
                    conn.drain().await;
                }
            }
        })
        .await;
        let _agent = start_agent_on(
            server.url(),
            key,
            Arc::clone(&c.handler),
            TIMINGS,
            c.m.pushes.clone(),
        );
        serving.recv().await.unwrap();
        assert_eq!(
            c.control("TSS-HC2", Action::Start).await,
            Response::ControlAccepted
        );
        flood(&c.m.pushes, 1100);
        // The operation finishes although its connection is gone, and is audited.
        assert!(
            eventually(Duration::from_secs(10), || {
                std::fs::read_to_string(&c.audit)
                    .is_ok_and(|text| text.lines().any(|l| l.contains("\"succeeded\"")))
            })
            .await,
            "the operation did not finish"
        );
        go.notify_one();
        let got = snap.recv().await.unwrap();
        let [(_, Response::Snapshot { snapshot })] = got.as_slice() else {
            panic!("no snapshot: {got:?}");
        };
        let hc2 = id("TSS-HC2");
        let state = snapshot
            .instances
            .iter()
            .flat_map(|i| &i.services)
            .find(|s| s.service == hc2)
            .unwrap()
            .state;
        assert!(
            matches!(state, RunState::Hc(HcState::Waiting | HcState::Connected)),
            "{state:?}"
        );
    })
    .await
    .expect("lag operation test timed out");
}
