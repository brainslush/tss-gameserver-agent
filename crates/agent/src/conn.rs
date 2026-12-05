//! Opening the TLS WebSocket to tss-page.

use std::fmt;

use agent_protocol::MAX_FRAME_BYTES;
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::{
    Connector, MaybeTlsStream, WebSocketStream, connect_async_tls_with_config,
};
use url::Url;

/// The WebSocket to tss-page.
pub type WsStream = WebSocketStream<MaybeTlsStream<TcpStream>>;

/// The connection could not be opened (DNS, TCP, TLS or the WebSocket upgrade).
#[derive(Debug)]
pub struct ConnError(String);

impl fmt::Display for ConnError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ConnError {}

/// `wss://<host>[:port]/agent/ws` for the configured site.
#[must_use]
pub fn endpoint(site_url: &Url) -> Url {
    let mut url = site_url.clone();
    // `https` → `wss` and `http` → `ws` (mock mode on loopback) are always allowed: all four
    // are special schemes.
    let scheme = if url.scheme() == "http" { "ws" } else { "wss" };
    let _ = url.set_scheme(scheme);
    url.set_path("/agent/ws");
    url.set_query(None);
    url.set_fragment(None);
    url
}

/// Opens the WebSocket at `url`, verifying the server's certificate with `tls`.
///
/// # Errors
/// Any failure up to and including the WebSocket upgrade.
pub async fn connect(url: &Url, tls: &native_tls::TlsConnector) -> Result<WsStream, ConnError> {
    let config = WebSocketConfig::default()
        .max_message_size(Some(MAX_FRAME_BYTES))
        .max_frame_size(Some(MAX_FRAME_BYTES));
    let (ws, _response) = connect_async_tls_with_config(
        url.as_str(),
        Some(config),
        true,
        Some(Connector::NativeTls(tls.clone())),
    )
    .await
    .map_err(|e| ConnError(e.to_string()))?;
    Ok(ws)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_keeps_port_and_lowercases_host() {
        let site = Url::parse("https://Tactical-Stealth-Squad.DE:8443/x?y=1#z").unwrap();
        assert_eq!(
            endpoint(&site).as_str(),
            "wss://tactical-stealth-squad.de:8443/agent/ws"
        );
    }

    #[test]
    fn endpoint_maps_http_to_ws() {
        let site = Url::parse("http://localhost:8080").unwrap();
        assert_eq!(endpoint(&site).as_str(), "ws://localhost:8080/agent/ws");
    }

    #[test]
    fn endpoint_without_port() {
        let site = Url::parse("https://tactical-stealth-squad.de").unwrap();
        assert_eq!(
            endpoint(&site).as_str(),
            "wss://tactical-stealth-squad.de/agent/ws"
        );
    }
}
