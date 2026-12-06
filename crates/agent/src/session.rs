//! The reconnect loop: connect, authenticate, serve, wait, again.

use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use agent_protocol::{Push, RefuseReason};
use tokio::sync::broadcast;
use tokio::time::Instant;
use url::Url;

use crate::auth::{HandshakeError, handshake};
use crate::backoff::{Backoff, Timings, jitter_unit};
use crate::conn::connect;
use crate::dispatch::{Handler, serve};
use crate::key::AgentKey;

/// Everything the loop needs besides the key and the handler.
pub struct SessionSettings {
    /// The WebSocket endpoint (see [`crate::conn::endpoint`]).
    pub url: Url,
    /// The host the signature is bound to.
    pub site_host: String,
    pub tls: native_tls::TlsConnector,
    pub timings: Timings,
    /// The agent's build, sent in `Hello`.
    pub build: String,
}

/// How one connection attempt ended.
enum Outcome {
    /// tss-page won't take this agent until something changes (version or key).
    Refused,
    /// Anything else; `healthy` if it stayed authenticated for `stable_after`.
    Ended { healthy: bool },
}

/// Why a connection could not be opened and authenticated.
enum OpenError {
    /// Refused for a reason only an update or a new key fixes.
    Refused(HandshakeError),
    Failed(String),
}

/// Connects, authenticates and serves, forever.
pub async fn run<H: Handler>(
    settings: SessionSettings,
    key: AgentKey,
    handler: Arc<H>,
    pushes: broadcast::Sender<Push>,
) -> Infallible {
    let timings = settings.timings;
    let mut backoff = Backoff::new(timings.backoff_base, timings.backoff_max);
    loop {
        let wait = match attempt(&settings, &key, &handler, &pushes).await {
            Outcome::Refused => timings.refused_retry,
            Outcome::Ended { healthy } => {
                if healthy {
                    backoff.reset();
                }
                backoff.next_delay(jitter_unit())
            }
        };
        tracing::info!(wait_ms = millis(wait), "reconnecting");
        tokio::time::sleep(wait).await;
    }
}

async fn attempt<H: Handler>(
    settings: &SessionSettings,
    key: &AgentKey,
    handler: &Arc<H>,
    pushes: &broadcast::Sender<Push>,
) -> Outcome {
    let timings = &settings.timings;
    let opened = tokio::time::timeout(timings.handshake_timeout, async {
        let mut ws = connect(&settings.url, &settings.tls)
            .await
            .map_err(|e| OpenError::Failed(e.to_string()))?;
        match handshake(&mut ws, key, &settings.site_host, &settings.build).await {
            Ok(()) => Ok(ws),
            Err(
                e @ (HandshakeError::Refused(
                    RefuseReason::VersionMismatch { .. } | RefuseReason::BadSignature,
                )
                | HandshakeError::Incompatible { .. }),
            ) => Err(OpenError::Refused(e)),
            Err(e) => Err(OpenError::Failed(e.to_string())),
        }
    })
    .await;
    let ws = match opened {
        Err(_) => {
            tracing::warn!(
                "no handshake within {} ms",
                millis(timings.handshake_timeout)
            );
            return Outcome::Ended { healthy: false };
        }
        Ok(Err(OpenError::Refused(e))) => {
            tracing::error!("{e}");
            return Outcome::Refused;
        }
        Ok(Err(OpenError::Failed(e))) => {
            tracing::warn!(url = %settings.url, "connecting failed: {e}");
            return Outcome::Ended { healthy: false };
        }
        Ok(Ok(ws)) => ws,
    };
    tracing::info!(url = %settings.url, "connected and authenticated");
    let since = Instant::now();
    let end = serve(ws, Arc::clone(handler), pushes.subscribe(), timings).await;
    tracing::warn!(?end, "connection ended");
    handler.disconnected();
    Outcome::Ended {
        healthy: since.elapsed() >= timings.stable_after,
    }
}

fn millis(d: Duration) -> u128 {
    d.as_millis()
}
