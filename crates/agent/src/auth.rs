//! The handshake: `Hello` → `Challenge` → `ChallengeResponse` → `Welcome` or `Refused`.

use std::fmt;

use agent_protocol::{Frame, Nonce, ProtocolVersion, RefuseReason, decode, encode};
use futures_util::{Sink, SinkExt as _, Stream, StreamExt as _};
use tokio_tungstenite::tungstenite::{Error as WsError, Message};

use crate::key::AgentKey;

/// Why the handshake did not end in `Welcome`.
#[derive(Debug)]
pub enum HandshakeError {
    /// tss-page refused the agent.
    Refused(RefuseReason),
    /// tss-page speaks another major version; the agent did not sign.
    Incompatible {
        ours: ProtocolVersion,
        theirs: ProtocolVersion,
    },
    /// A frame that doesn't belong at this point of the handshake.
    Unexpected(String),
    Closed,
    Ws(String),
}

impl fmt::Display for HandshakeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused(RefuseReason::VersionMismatch { server }) => write!(
                f,
                "tss-page refused protocol {}.{} (it speaks {}.{}); update the agent",
                ProtocolVersion::CURRENT.major,
                ProtocolVersion::CURRENT.minor,
                server.major,
                server.minor
            ),
            Self::Refused(RefuseReason::BadSignature) => f.write_str(
                "tss-page refused the signature: the public key configured in tss-page doesn't match this agent's key",
            ),
            Self::Refused(reason) => write!(f, "tss-page refused the agent: {reason:?}"),
            Self::Incompatible { ours, theirs } => write!(
                f,
                "tss-page speaks protocol {}.{}, this agent {}.{}; update the agent",
                theirs.major, theirs.minor, ours.major, ours.minor
            ),
            Self::Unexpected(what) => write!(f, "unexpected during the handshake: {what}"),
            Self::Closed => f.write_str("tss-page closed the connection during the handshake"),
            Self::Ws(e) => write!(f, "WebSocket error during the handshake: {e}"),
        }
    }
}

impl std::error::Error for HandshakeError {}

/// Authenticates the agent on a fresh connection to `site_host`.
///
/// # Errors
/// Anything but `Welcome` after a correctly signed challenge.
pub async fn handshake<S>(
    ws: &mut S,
    key: &AgentKey,
    site_host: &str,
    build: &str,
) -> Result<(), HandshakeError>
where
    S: Stream<Item = Result<Message, WsError>> + Sink<Message, Error = WsError> + Unpin,
{
    send(
        ws,
        &Frame::Hello {
            version: ProtocolVersion::CURRENT,
            agent_build: build.to_owned(),
        },
    )
    .await?;
    let mut signed = false;
    loop {
        match next_frame(ws).await? {
            Frame::Challenge { version, nonce } if !signed => {
                if !ProtocolVersion::CURRENT.compatible(version) {
                    return Err(HandshakeError::Incompatible {
                        ours: ProtocolVersion::CURRENT,
                        theirs: version,
                    });
                }
                sign(ws, key, &nonce, site_host).await?;
                signed = true;
            }
            Frame::Welcome if signed => return Ok(()),
            Frame::Refused { reason } => return Err(HandshakeError::Refused(reason)),
            other => return Err(HandshakeError::Unexpected(format!("{other:?}"))),
        }
    }
}

async fn sign<S>(
    ws: &mut S,
    key: &AgentKey,
    nonce: &Nonce,
    site_host: &str,
) -> Result<(), HandshakeError>
where
    S: Sink<Message, Error = WsError> + Unpin,
{
    let signature = key.sign_challenge(nonce, site_host);
    send(ws, &Frame::ChallengeResponse { signature }).await
}

async fn send<S>(ws: &mut S, frame: &Frame) -> Result<(), HandshakeError>
where
    S: Sink<Message, Error = WsError> + Unpin,
{
    ws.send(Message::text(encode(frame)))
        .await
        .map_err(|e| HandshakeError::Ws(e.to_string()))
}

/// The next text frame, skipping pings and pongs.
async fn next_frame<S>(ws: &mut S) -> Result<Frame, HandshakeError>
where
    S: Stream<Item = Result<Message, WsError>> + Unpin,
{
    loop {
        match ws.next().await {
            None | Some(Ok(Message::Close(_))) => return Err(HandshakeError::Closed),
            Some(Err(e)) => return Err(HandshakeError::Ws(e.to_string())),
            Some(Ok(Message::Text(text))) => {
                return decode(text.as_str())
                    .map_err(|e| HandshakeError::Unexpected(e.to_string()));
            }
            Some(Ok(Message::Binary(_))) => {
                return Err(HandshakeError::Unexpected("a binary frame".to_owned()));
            }
            Some(Ok(_)) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio_tungstenite::WebSocketStream;
    use tokio_tungstenite::tungstenite::protocol::Role;

    type Ws = WebSocketStream<tokio::io::DuplexStream>;

    async fn pair() -> (Ws, Ws) {
        let (a, b) = tokio::io::duplex(1 << 16);
        (
            WebSocketStream::from_raw_socket(a, Role::Client, None).await,
            WebSocketStream::from_raw_socket(b, Role::Server, None).await,
        )
    }

    async fn recv(ws: &mut Ws) -> Option<Frame> {
        match ws.next().await? {
            Ok(Message::Text(t)) => Some(decode(t.as_str()).unwrap()),
            _ => None,
        }
    }

    async fn send(ws: &mut Ws, frame: &Frame) {
        ws.send(Message::text(encode(frame))).await.unwrap();
    }

    const V2: ProtocolVersion = ProtocolVersion { major: 2, minor: 0 };

    #[tokio::test]
    async fn sends_hello_with_current_version() {
        let (mut agent, mut page) = pair().await;
        let key = AgentKey::generate().unwrap();
        let run = tokio::spawn(async move { handshake(&mut agent, &key, "localhost", "b1").await });
        assert_eq!(
            recv(&mut page).await,
            Some(Frame::Hello {
                version: ProtocolVersion::CURRENT,
                agent_build: "b1".to_owned()
            })
        );
        send(
            &mut page,
            &Frame::Refused {
                reason: RefuseReason::Replaced,
            },
        )
        .await;
        assert!(run.await.unwrap().is_err());
    }

    #[tokio::test]
    async fn incompatible_challenge_sends_no_signature() {
        let (mut agent, mut page) = pair().await;
        let key = AgentKey::generate().unwrap();
        let run = tokio::spawn(async move {
            let r = handshake(&mut agent, &key, "localhost", "b1").await;
            drop(agent);
            r
        });
        let _hello = recv(&mut page).await;
        send(
            &mut page,
            &Frame::Challenge {
                version: V2,
                nonce: Nonce::new([1; 32]),
            },
        )
        .await;
        assert!(matches!(
            run.await.unwrap(),
            Err(HandshakeError::Incompatible { theirs: V2, .. })
        ));
        assert_eq!(recv(&mut page).await, None);
    }

    #[tokio::test]
    async fn refused_is_reported() {
        let (mut agent, mut page) = pair().await;
        let key = AgentKey::generate().unwrap();
        let run = tokio::spawn(async move { handshake(&mut agent, &key, "localhost", "b1").await });
        let _hello = recv(&mut page).await;
        send(
            &mut page,
            &Frame::Challenge {
                version: ProtocolVersion::CURRENT,
                nonce: Nonce::new([1; 32]),
            },
        )
        .await;
        assert!(matches!(
            recv(&mut page).await,
            Some(Frame::ChallengeResponse { .. })
        ));
        send(
            &mut page,
            &Frame::Refused {
                reason: RefuseReason::BadSignature,
            },
        )
        .await;
        assert!(matches!(
            run.await.unwrap(),
            Err(HandshakeError::Refused(RefuseReason::BadSignature))
        ));
    }

    #[tokio::test]
    async fn welcome_before_challenge_is_unexpected() {
        let (mut agent, mut page) = pair().await;
        let key = AgentKey::generate().unwrap();
        let run = tokio::spawn(async move { handshake(&mut agent, &key, "localhost", "b1").await });
        let _hello = recv(&mut page).await;
        send(&mut page, &Frame::Welcome).await;
        assert!(matches!(
            run.await.unwrap(),
            Err(HandshakeError::Unexpected(_))
        ));
    }
}
