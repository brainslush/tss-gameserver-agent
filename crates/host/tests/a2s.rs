//! The A2S info client: the parser against a real Arma capture, and the query against a
//! scripted fake and a real local UDP socket.

use std::collections::VecDeque;
use std::io;
use std::net::UdpSocket;
use std::time::{Duration, Instant};

use agent_host::A2sInfo;
use agent_host::a2s::{A2sError, QueryError, StdUdp, TIMEOUT, UdpExchange, parse_info, query_info};
use proptest::prelude::*;

const CAPTURE: &[u8] = include_bytes!("../../../fixtures/a2s/arma-info-waiting.bin");
const CHALLENGE: &[u8] = &[0xFF, 0xFF, 0xFF, 0xFF, 0x41, 0x01, 0x02, 0x03, 0x04];

fn waiting() -> A2sInfo {
    A2sInfo {
        name: "=TSS= Combat Server - www.tactical-stealth-squad.de @ Joined Se".into(),
        map: String::new(),
        mission: "Waiting".into(),
        players: 0,
        max_players: 64,
    }
}

#[test]
fn parses_the_arma_capture() {
    assert_eq!(parse_info(CAPTURE), Ok(waiting()));
}

#[test]
fn edf_is_optional() {
    let version = b"2.22.154045\0";
    let end = CAPTURE
        .windows(version.len())
        .position(|w| w == version)
        .unwrap()
        + version.len();
    assert_eq!(parse_info(&CAPTURE[..end]), Ok(waiting()));
}

#[test]
fn errors_are_typed() {
    assert_eq!(parse_info(&CAPTURE[..20]), Err(A2sError::Truncated));
    let mut other = CAPTURE.to_vec();
    other[4] = 0x41;
    assert_eq!(parse_info(&other), Err(A2sError::NotInfo(0x41)));
    let mut split = CAPTURE.to_vec();
    split[0] = 0xFE;
    assert_eq!(parse_info(&split), Err(A2sError::BadHeader));
}

proptest! {
    #[test]
    fn parse_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..300)) {
        let _ = parse_info(&bytes);
    }

    #[test]
    fn parse_survives_damaged_captures(at in 0..CAPTURE.len(), byte in any::<u8>(), cut in 0..=CAPTURE.len()) {
        let mut damaged = CAPTURE.to_vec();
        damaged[at] = byte;
        let _ = parse_info(&damaged);
        let _ = parse_info(&CAPTURE[..cut]);
    }
}

/// Answers each request with the next scripted reply (`None` = silence).
#[derive(Default)]
struct FakeUdp {
    replies: VecDeque<Option<Vec<u8>>>,
    sent: Vec<Vec<u8>>,
}

impl FakeUdp {
    fn new(replies: &[Option<&[u8]>]) -> Self {
        Self {
            replies: replies.iter().map(|r| r.map(<[u8]>::to_vec)).collect(),
            sent: Vec::new(),
        }
    }
}

impl UdpExchange for FakeUdp {
    fn send(&mut self, data: &[u8]) -> io::Result<()> {
        self.sent.push(data.to_vec());
        Ok(())
    }

    fn recv(&mut self, buf: &mut [u8], _timeout: Duration) -> io::Result<Option<usize>> {
        match self.replies.pop_front().flatten() {
            Some(reply) => {
                buf[..reply.len()].copy_from_slice(&reply);
                Ok(Some(reply.len()))
            }
            None => Ok(None),
        }
    }
}

#[test]
fn answers_without_challenge() {
    let mut udp = FakeUdp::new(&[Some(CAPTURE)]);
    assert_eq!(query_info(&mut udp, TIMEOUT).unwrap(), Some(waiting()));
    assert_eq!(udp.sent.len(), 1);
    assert!(udp.sent[0].starts_with(b"\xFF\xFF\xFF\xFFTSource Engine Query\0"));
}

#[test]
fn answers_after_a_challenge() {
    let mut udp = FakeUdp::new(&[Some(CHALLENGE), Some(CAPTURE)]);
    assert_eq!(query_info(&mut udp, TIMEOUT).unwrap(), Some(waiting()));
    assert_eq!(udp.sent.len(), 2);
    assert!(udp.sent[1].ends_with(&[1, 2, 3, 4]));
}

#[test]
fn endless_challenges_give_none() {
    let mut udp = FakeUdp::new(&[Some(CHALLENGE), Some(CHALLENGE), Some(CHALLENGE)]);
    assert_eq!(query_info(&mut udp, TIMEOUT).unwrap(), None);
    assert_eq!(udp.sent.len(), 3);
}

#[test]
fn silence_gives_none() {
    let mut udp = FakeUdp::new(&[None]);
    assert_eq!(query_info(&mut udp, TIMEOUT).unwrap(), None);
}

#[test]
fn junk_is_an_error() {
    let mut udp = FakeUdp::new(&[Some(b"hello")]);
    assert!(matches!(
        query_info(&mut udp, TIMEOUT),
        Err(QueryError::Reply(_))
    ));
}

#[test]
fn real_socket_round_trip() {
    let server = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = server.local_addr().unwrap();
    let responder = std::thread::spawn(move || {
        let mut buf = [0u8; 1400];
        let (_, from) = server.recv_from(&mut buf).unwrap();
        server.send_to(CHALLENGE, from).unwrap();
        let (_, from) = server.recv_from(&mut buf).unwrap();
        server.send_to(CAPTURE, from).unwrap();
    });
    let mut udp = StdUdp::connect(addr).unwrap();
    assert_eq!(query_info(&mut udp, TIMEOUT).unwrap(), Some(waiting()));
    responder.join().unwrap();
}

#[test]
fn a_silent_socket_gives_none_in_time() {
    let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
    let mut udp = StdUdp::connect(silent.local_addr().unwrap()).unwrap();
    let t0 = Instant::now();
    assert_eq!(query_info(&mut udp, TIMEOUT).unwrap(), None);
    assert!(t0.elapsed() < Duration::from_millis(1500));
}

#[test]
fn a_closed_port_gives_none() {
    // Nothing listens: the host answers with ICMP port-unreachable, which a connected UDP
    // socket reports as an error on the next call (Linux: refused, Windows: reset).
    let port = UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let mut udp = StdUdp::connect(port).unwrap();
    assert_eq!(query_info(&mut udp, TIMEOUT).unwrap(), None);
}
