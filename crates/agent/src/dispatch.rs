//! Answering requests and forwarding pushes on an authenticated connection.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use agent_protocol::{Actor, Frame, Push, Request, Response, decode, encode};
use futures_util::{Sink, SinkExt as _, Stream, StreamExt as _};
use tokio::sync::{broadcast, mpsc};
use tokio::task::JoinSet;
use tokio::time::{Instant, MissedTickBehavior, interval_at, sleep_until};
use tokio_tungstenite::tungstenite::{Error as WsError, Message};

use crate::backoff::Timings;
use crate::shutdown::Shutdown;

/// Longest wait for the Close handshake: on shutdown for the page's reply, after the
/// page's Close for the agent's reply to go out.
pub const CLOSE_WAIT: Duration = Duration::from_secs(2);

/// Answers one request. Each request runs on its own task; tss-page, not the agent,
/// decides when it has waited long enough.
pub trait Handler: Send + Sync + 'static {
    fn handle(&self, actor: Actor, request: Request) -> impl Future<Output = Response> + Send;

    /// The connection to tss-page ended (whatever the reason): drop what was kept for it,
    /// such as log tails. Called once per served connection, after [`serve`] returns.
    fn disconnected(&self) {}
}

/// Answers every request with [`Response::Unsupported`].
#[derive(Clone, Copy, Debug, Default)]
pub struct Unsupported;

impl Handler for Unsupported {
    fn handle(&self, _actor: Actor, _request: Request) -> impl Future<Output = Response> + Send {
        std::future::ready(Response::Unsupported)
    }
}

/// Aborts the task when dropped.
struct AbortOnDrop<T>(tokio::task::JoinHandle<T>);

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Why serving a connection ended.
#[derive(Debug, PartialEq, Eq)]
pub enum ServeEnd {
    /// tss-page closed the connection.
    Closed,
    /// The agent is shutting down; it sent Close.
    Shutdown,
    /// Nothing arrived for `silence_limit`.
    Silent,
    /// Pushes outran the connection and `skipped` were lost; the agent sent Close so tss-page
    /// reconnects and starts from a fresh snapshot.
    Lagged {
        skipped: u64,
    },
    Error(String),
}

/// Serves an authenticated connection until it ends. When it returns, every request task of
/// the connection has finished or been cancelled, so what the caller does next (such as
/// [`Handler::disconnected`]) can't race a request still running.
///
/// On `shutdown`, or when pushes lag, it sends Close and reads on until the page's Close or the end of the
/// connection, for at most [`CLOSE_WAIT`]. A Close from the page is answered before it
/// returns.
pub async fn serve<S, H>(
    ws: S,
    handler: Arc<H>,
    pushes: broadcast::Receiver<Push>,
    timings: &Timings,
    shutdown: Shutdown,
) -> ServeEnd
where
    S: Stream<Item = Result<Message, WsError>> + Sink<Message, Error = WsError> + Send + 'static,
    H: Handler,
{
    let mut tasks = JoinSet::new();
    let end = serve_requests(ws, handler, pushes, timings, shutdown, &mut tasks).await;
    // Aborts the request tasks still running and waits until they are gone: dropping the set
    // would only abort them, and one being polled on another worker could still act.
    tasks.shutdown().await;
    end
}

/// [`serve`]'s loop; request tasks go to `tasks`.
async fn serve_requests<S, H>(
    ws: S,
    handler: Arc<H>,
    mut pushes: broadcast::Receiver<Push>,
    timings: &Timings,
    mut shutdown: Shutdown,
    tasks: &mut JoinSet<()>,
) -> ServeEnd
where
    S: Stream<Item = Result<Message, WsError>> + Sink<Message, Error = WsError> + Send + 'static,
    H: Handler,
{
    let (mut sink, mut stream) = ws.split();
    let (out, mut outgoing) = mpsc::channel::<Message>(64);
    // Ends with `Ok` once it has sent Close (or answered the page's) and flushed.
    let mut writer = AbortOnDrop(tokio::spawn(async move {
        while let Some(message) = outgoing.recv().await {
            if matches!(message, Message::Close(_)) {
                // `close` also flushes the reply tungstenite queued for the page's Close,
                // which sending a Close message would refuse.
                return sink.close().await.map_err(|e| e.to_string());
            }
            sink.send(message).await.map_err(|e| e.to_string())?;
        }
        Ok(())
    }));
    let mut ping = interval_at(Instant::now() + timings.ping_every, timings.ping_every);
    ping.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut deadline = Instant::now() + timings.silence_limit;
    let mut forwarding = true;
    loop {
        tokio::select! {
            () = sleep_until(deadline) => return ServeEnd::Silent,
            () = shutdown.wait() => {
                close_and_read_on(&out, &mut stream).await;
                return ServeEnd::Shutdown;
            }
            ended = &mut writer.0 => {
                let why = ended.ok().and_then(Result::err).unwrap_or_default();
                return ServeEnd::Error(format!("sending to tss-page failed: {why}"));
            }
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
            _ = ping.tick() => {
                let _ = out.send(Message::Ping(Vec::new().into())).await;
            }
            push = pushes.recv(), if forwarding => match push {
                Ok(body) => {
                    let _ = out.send(Message::text(encode(&Frame::Push { body }))).await;
                }
                Err(broadcast::error::RecvError::Lagged(n)) => {
                    tracing::warn!(skipped = n, "pushes came faster than the connection took them");
                    close_and_read_on(&out, &mut stream).await;
                    return ServeEnd::Lagged { skipped: n };
                }
                Err(broadcast::error::RecvError::Closed) => forwarding = false,
            },
            message = stream.next() => {
                deadline = Instant::now() + timings.silence_limit;
                match message {
                    None => return ServeEnd::Closed,
                    Some(Ok(Message::Close(_))) => {
                        let reply = async {
                            let _ = out.send(Message::Close(None)).await;
                            let _ = (&mut writer.0).await;
                        };
                        let _ = tokio::time::timeout(CLOSE_WAIT, reply).await;
                        return ServeEnd::Closed;
                    }
                    Some(Err(e)) => return ServeEnd::Error(e.to_string()),
                    Some(Ok(Message::Text(text))) => match decode(text.as_str()) {
                        Ok(Frame::Request { id, actor, body }) => {
                            let handler = Arc::clone(&handler);
                            let out = out.clone();
                            tasks.spawn(async move {
                                let body = match body {
                                    Request::Unknown => Response::Unsupported,
                                    body => handler.handle(actor, body).await,
                                };
                                let frame = Frame::Response { id, body };
                                let _ = out.send(Message::text(encode(&frame))).await;
                            });
                        }
                        Ok(other) => tracing::warn!(frame = ?other, "ignoring a frame that isn't a request"),
                        Err(e) => tracing::warn!(error = %e, "skipping a frame that doesn't decode"),
                    },
                    Some(Ok(_)) => {}
                }
            }
        }
    }
}

/// Sends Close, then reads on until the page's Close or the end of the connection, for at most
/// [`CLOSE_WAIT`]. Reading on matters: a socket closed with the page's Close still unread is
/// reset on Windows, and the page then never sees ours.
async fn close_and_read_on<St>(out: &mpsc::Sender<Message>, stream: &mut St)
where
    St: Stream<Item = Result<Message, WsError>> + Unpin,
{
    let close = async {
        let _ = out.send(Message::Close(None)).await;
        while let Some(Ok(message)) = stream.next().await {
            if let Message::Close(_) = message {
                break;
            }
        }
    };
    if tokio::time::timeout(CLOSE_WAIT, close).await.is_err() {
        tracing::warn!(
            "tss-page did not answer Close within {} ms",
            CLOSE_WAIT.as_millis()
        );
    }
}

#[cfg(test)]
mod tests {
    use std::pin::Pin;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::task::{Context, Poll};
    use std::time::Duration;

    use super::*;

    /// Reads what the test feeds it; every write fails, like a broken TCP send.
    struct BrokenWrites(mpsc::UnboundedReceiver<Result<Message, WsError>>);

    impl Stream for BrokenWrites {
        type Item = Result<Message, WsError>;
        fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
            self.0.poll_recv(cx)
        }
    }

    impl Sink<Message> for BrokenWrites {
        type Error = WsError;
        fn poll_ready(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<(), WsError>> {
            Poll::Ready(Ok(()))
        }
        fn start_send(self: Pin<&mut Self>, _: Message) -> Result<(), WsError> {
            Err(WsError::ConnectionClosed)
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<(), WsError>> {
            Poll::Ready(Ok(()))
        }
        fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<(), WsError>> {
            Poll::Ready(Ok(()))
        }
    }

    const TIMINGS: Timings = Timings {
        backoff_base: Duration::from_millis(20),
        backoff_max: Duration::from_millis(200),
        stable_after: Duration::from_millis(300),
        refused_retry: Duration::from_millis(1000),
        handshake_timeout: Duration::from_millis(300),
        ping_every: Duration::from_millis(50),
        silence_limit: Duration::from_millis(200),
    };

    /// Reads what the test feeds it; every write succeeds and goes nowhere.
    struct Loopback(mpsc::UnboundedReceiver<Result<Message, WsError>>);

    impl Stream for Loopback {
        type Item = Result<Message, WsError>;
        fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
            self.0.poll_recv(cx)
        }
    }

    impl Sink<Message> for Loopback {
        type Error = WsError;
        fn poll_ready(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<(), WsError>> {
            Poll::Ready(Ok(()))
        }
        fn start_send(self: Pin<&mut Self>, _: Message) -> Result<(), WsError> {
            Ok(())
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<(), WsError>> {
            Poll::Ready(Ok(()))
        }
        fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<(), WsError>> {
            Poll::Ready(Ok(()))
        }
    }

    /// Sets its flag when dropped.
    struct SetOnDrop(Arc<AtomicBool>);

    impl Drop for SetOnDrop {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    /// Starts every request and never finishes one; a request's state is dropped with it.
    struct Forever {
        started: Arc<AtomicBool>,
        dropped: Arc<AtomicBool>,
    }

    impl Handler for Forever {
        fn handle(&self, _: Actor, _: Request) -> impl Future<Output = Response> + Send {
            let started = Arc::clone(&self.started);
            let guard = SetOnDrop(Arc::clone(&self.dropped));
            async move {
                let _guard = guard;
                started.store(true, Ordering::SeqCst);
                std::future::pending().await
            }
        }
    }

    #[tokio::test]
    async fn request_tasks_are_gone_when_serve_returns() {
        let (feed, incoming) = mpsc::unbounded_channel();
        let handler = Arc::new(Forever {
            started: Arc::new(AtomicBool::new(false)),
            dropped: Arc::new(AtomicBool::new(false)),
        });
        let request = r#"{"type":"request","id":1,"actor":{"account_id":"u","display_name":"d"},"body":{"kind":"snapshot"}}"#;
        feed.send(Ok(Message::text(request))).unwrap();
        let started = Arc::clone(&handler.started);
        // The page hangs up once the request runs.
        tokio::spawn(async move {
            while !started.load(Ordering::SeqCst) {
                tokio::task::yield_now().await;
            }
            drop(feed);
        });
        let (_pushes, rx) = broadcast::channel(4);
        let (_trigger, shutdown) = Shutdown::new();
        let end = serve(
            Loopback(incoming),
            Arc::clone(&handler),
            rx,
            &TIMINGS,
            shutdown,
        )
        .await;
        assert_eq!(end, ServeEnd::Closed);
        // Before anything else runs: what `disconnected` does next can't race a request.
        assert!(
            handler.dropped.load(Ordering::SeqCst),
            "a request outlived serve"
        );
    }

    #[tokio::test]
    async fn dead_writer_ends_the_connection() {
        let (feed, incoming) = mpsc::unbounded_channel();
        let request = r#"{"type":"request","id":1,"actor":{"account_id":"u","display_name":"d"},"body":{"kind":"snapshot"}}"#;
        feed.send(Ok(Message::text(request))).unwrap();
        // The page keeps talking, so the silence limit never fires.
        tokio::spawn(async move {
            while feed.send(Ok(Message::Ping(Vec::new().into()))).is_ok() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        });
        let (_pushes, rx) = broadcast::channel(4);
        let (_trigger, shutdown) = Shutdown::new();
        let end = tokio::time::timeout(
            Duration::from_secs(2),
            serve(
                BrokenWrites(incoming),
                Arc::new(Unsupported),
                rx,
                &TIMINGS,
                shutdown,
            ),
        )
        .await
        .expect("serve kept going with a dead writer");
        assert!(matches!(end, ServeEnd::Error(_)), "{end:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn lag_close_reads_on_until_the_pages_close() {
        // The page never answers: `feed` stays open and sends nothing.
        let (_feed, incoming) = mpsc::unbounded_channel();
        let (pushes, rx) = broadcast::channel(4);
        for _ in 0..10 {
            pushes
                .send(Push::Drift {
                    warnings: Vec::new(),
                })
                .unwrap();
        }
        let (_trigger, shutdown) = Shutdown::new();
        let start = Instant::now();
        let end = serve(
            Loopback(incoming),
            Arc::new(Unsupported),
            rx,
            &TIMINGS,
            shutdown,
        )
        .await;
        assert_eq!(end, ServeEnd::Lagged { skipped: 6 });
        // Closing the socket with the page's Close still unread resets it on Windows, and the
        // page never sees our Close: so the agent waits for it, as on shutdown.
        let took = start.elapsed();
        assert!(took >= CLOSE_WAIT, "{took:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn shutdown_gives_up_on_a_silent_peer_after_close_wait() {
        // The page never answers: `feed` stays open and sends nothing.
        let (_feed, incoming) = mpsc::unbounded_channel();
        let (_pushes, rx) = broadcast::channel(4);
        let (trigger, shutdown) = Shutdown::new();
        trigger.trigger();
        let start = Instant::now();
        let end = serve(
            Loopback(incoming),
            Arc::new(Unsupported),
            rx,
            &TIMINGS,
            shutdown,
        )
        .await;
        assert_eq!(end, ServeEnd::Shutdown);
        let took = start.elapsed();
        assert!(took >= CLOSE_WAIT, "{took:?}");
        assert!(took < CLOSE_WAIT + Duration::from_millis(100), "{took:?}");
    }
}
