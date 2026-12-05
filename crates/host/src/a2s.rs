//! The Steam A2S info query: one UDP request, the challenge round-trip when the server asks
//! for one, and a parser for the reply. Platform-independent; the Windows backend uses it
//! with a real socket, tests with a scripted [`UdpExchange`].
//!
//! Arma 3 (2.22) answers the first request directly (`fixtures/a2s/arma-info-waiting.bin`);
//! Valve's newer servers answer it with a challenge (`0x41` and four bytes) that the request
//! must repeat.

use std::fmt;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use crate::A2sInfo;

/// The total time a query may take, challenge included.
pub const TIMEOUT: Duration = Duration::from_secs(1);

const HEADER: [u8; 4] = [0xFF; 4];
const REQUEST: &[u8] = b"\xFF\xFF\xFF\xFFTSource Engine Query\0";
const INFO: u8 = 0x49;
const CHALLENGE: u8 = 0x41;
/// Requests sent in all, so a server that only ever challenges can't keep us busy.
const MAX_REQUESTS: usize = 3;
/// Larger than any single-packet reply.
const BUF_LEN: usize = 1400;

/// Why a reply isn't an A2S info answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum A2sError {
    /// The reply ended before its last required field.
    Truncated,
    /// A well-formed reply of another type (the byte after the header).
    NotInfo(u8),
    /// The reply doesn't start with the single-packet header (split replies included).
    BadHeader,
}

impl fmt::Display for A2sError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("the reply is cut short"),
            Self::NotInfo(b) => write!(f, "the reply is of type 0x{b:02X}, not an info answer"),
            Self::BadHeader => f.write_str("the reply has no single-packet header"),
        }
    }
}

impl std::error::Error for A2sError {}

/// Why a query failed (silence is not a failure: it is `Ok(None)`).
#[derive(Debug)]
pub enum QueryError {
    Io(io::Error),
    Reply(A2sError),
}

impl fmt::Display for QueryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "A2S I/O error: {e}"),
            Self::Reply(e) => write!(f, "bad A2S reply: {e}"),
        }
    }
}

impl std::error::Error for QueryError {}

impl From<io::Error> for QueryError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

/// One datagram out, one datagram in.
pub trait UdpExchange {
    /// Sends one datagram.
    ///
    /// # Errors
    /// When the datagram can't be sent.
    fn send(&mut self, data: &[u8]) -> io::Result<()>;

    /// Waits up to `timeout` for one datagram; `Ok(None)` when none arrives.
    ///
    /// # Errors
    /// When receiving fails for another reason than the timeout.
    fn recv(&mut self, buf: &mut [u8], timeout: Duration) -> io::Result<Option<usize>>;
}

/// A UDP socket connected to one server.
#[derive(Debug)]
pub struct StdUdp(UdpSocket);

impl StdUdp {
    /// Binds an ephemeral local port of the same family and connects it to `addr`.
    ///
    /// # Errors
    /// When the socket can't be bound or connected.
    pub fn connect(addr: SocketAddr) -> io::Result<Self> {
        let local: SocketAddr = if addr.is_ipv4() {
            (Ipv4Addr::UNSPECIFIED, 0).into()
        } else {
            (Ipv6Addr::UNSPECIFIED, 0).into()
        };
        let socket = UdpSocket::bind(local)?;
        socket.connect(addr)?;
        Ok(Self(socket))
    }
}

impl UdpExchange for StdUdp {
    fn send(&mut self, data: &[u8]) -> io::Result<()> {
        match self.0.send(data) {
            Ok(_) => Ok(()),
            // A port-unreachable from an earlier datagram can surface here; the next `recv`
            // then times out, which is the answer: nothing listens.
            Err(e) if unreachable(&e) => Ok(()),
            Err(e) => Err(e),
        }
    }

    fn recv(&mut self, buf: &mut [u8], timeout: Duration) -> io::Result<Option<usize>> {
        // A zero timeout means "block forever" to the socket.
        self.0
            .set_read_timeout(Some(timeout.max(Duration::from_millis(1))))?;
        match self.0.recv(buf) {
            Ok(n) => Ok(Some(n)),
            Err(e)
                if unreachable(&e)
                    || matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
            {
                Ok(None)
            }
            Err(e) => Err(e),
        }
    }
}

/// Whether `e` is the ICMP port-unreachable a connected UDP socket reports when nothing
/// listens (Linux: refused; Windows: `WSAECONNRESET`).
fn unreachable(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::ConnectionRefused | io::ErrorKind::ConnectionReset
    )
}

/// Asks for the server's info, answering up to two challenges, within `total`.
///
/// # Errors
/// `Io` when sending or receiving fails; `Reply` when the answer isn't an info reply.
pub fn query_info(
    udp: &mut impl UdpExchange,
    total: Duration,
) -> Result<Option<A2sInfo>, QueryError> {
    let deadline = Instant::now() + total;
    let mut request = REQUEST.to_vec();
    let mut buf = [0u8; BUF_LEN];
    for _ in 0..MAX_REQUESTS {
        udp.send(&request)?;
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Ok(None);
        }
        let Some(n) = udp.recv(&mut buf, left)? else {
            return Ok(None);
        };
        let reply = &buf[..n];
        if reply.len() == 9 && reply[..4] == HEADER && reply[4] == CHALLENGE {
            request.truncate(REQUEST.len());
            request.extend_from_slice(&reply[5..9]);
            continue;
        }
        return parse_info(reply).map(Some).map_err(QueryError::Reply);
    }
    Ok(None)
}

/// Parses an A2S info reply. Bytes after the version (the extra data flags) are ignored.
///
/// # Errors
/// See [`A2sError`].
pub fn parse_info(reply: &[u8]) -> Result<A2sInfo, A2sError> {
    let mut r = Reader(reply);
    if r.take(4)? != HEADER {
        return Err(A2sError::BadHeader);
    }
    let kind = r.byte()?;
    if kind != INFO {
        return Err(A2sError::NotInfo(kind));
    }
    let _protocol = r.byte()?;
    let name = r.string()?;
    let map = r.string()?;
    let _folder = r.string()?;
    let mission = r.string()?;
    let _app_id = r.take(2)?;
    let players = r.byte()?;
    let max_players = r.byte()?;
    // Bots, server type, environment, visibility, VAC.
    let _ = r.take(5)?;
    let _version = r.string()?;
    Ok(A2sInfo {
        name,
        map,
        mission,
        players,
        max_players,
    })
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], A2sError> {
        if self.0.len() < n {
            return Err(A2sError::Truncated);
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(head)
    }

    fn byte(&mut self) -> Result<u8, A2sError> {
        Ok(self.take(1)?[0])
    }

    /// A NUL-terminated string, decoded lossily (Arma cuts the server name mid-character).
    fn string(&mut self) -> Result<String, A2sError> {
        let end = self
            .0
            .iter()
            .position(|&b| b == 0)
            .ok_or(A2sError::Truncated)?;
        let s = String::from_utf8_lossy(&self.0[..end]).into_owned();
        self.0 = &self.0[end + 1..];
        Ok(s)
    }
}
