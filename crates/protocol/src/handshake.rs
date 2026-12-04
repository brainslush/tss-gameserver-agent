//! The challenge the agent signs to prove who it is.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// The domain-separation prefix of the signed payload.
pub const SIGNATURE_DOMAIN: &[u8] = b"tss-agent-v1\0";

/// Why a hex value could not be parsed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HexError {
    Length { expected: usize, got: usize },
    Digit,
}

impl fmt::Display for HexError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Length { expected, got } => {
                write!(f, "expected {expected} hex digits, got {got}")
            }
            Self::Digit => f.write_str("not a hex digit"),
        }
    }
}

impl std::error::Error for HexError {}

fn to_hex(bytes: &[u8]) -> String {
    use fmt::Write;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

fn from_hex<const N: usize>(s: &str) -> Result<[u8; N], HexError> {
    if s.len() != N * 2 {
        return Err(HexError::Length {
            expected: N * 2,
            got: s.len(),
        });
    }
    let mut out = [0u8; N];
    for (i, byte) in out.iter_mut().enumerate() {
        let pair = s.get(i * 2..i * 2 + 2).ok_or(HexError::Digit)?;
        *byte = u8::from_str_radix(pair, 16).map_err(|_| HexError::Digit)?;
    }
    Ok(out)
}

macro_rules! hex_bytes {
    ($(#[$doc:meta])* $name:ident, $n:expr) => {
        $(#[$doc])*
        #[derive(Clone, Copy, PartialEq, Eq)]
        pub struct $name([u8; $n]);

        impl $name {
            #[must_use]
            pub const fn new(bytes: [u8; $n]) -> Self {
                Self(bytes)
            }

            #[must_use]
            pub const fn bytes(&self) -> &[u8; $n] {
                &self.0
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}({})", stringify!($name), to_hex(&self.0))
            }
        }

        impl std::str::FromStr for $name {
            type Err = HexError;
            fn from_str(s: &str) -> Result<Self, HexError> {
                from_hex::<$n>(s).map(Self)
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                s.serialize_str(&to_hex(&self.0))
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                let s = String::deserialize(d)?;
                s.parse().map_err(serde::de::Error::custom)
            }
        }
    };
}

hex_bytes!(
    /// The random challenge tss-page sends; 32 bytes, hex on the wire.
    Nonce,
    32
);
hex_bytes!(
    /// The agent's Ed25519 signature over [`signature_payload`]; 64 bytes, hex on the wire.
    Signature,
    64
);

/// The bytes the agent signs: domain prefix, nonce, then the site host in lowercase.
///
/// Binding the host means a signature made for one site can't be replayed against another.
#[must_use]
pub fn signature_payload(nonce: &Nonce, site_host: &str) -> Vec<u8> {
    let host = site_host.to_ascii_lowercase();
    let mut payload = Vec::with_capacity(SIGNATURE_DOMAIN.len() + 32 + host.len());
    payload.extend_from_slice(SIGNATURE_DOMAIN);
    payload.extend_from_slice(nonce.bytes());
    payload.extend_from_slice(host.as_bytes());
    payload
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn nonce_round_trips(bytes in proptest::array::uniform32(any::<u8>())) {
            let nonce = Nonce::new(bytes);
            let json = serde_json::to_string(&nonce).unwrap();
            prop_assert_eq!(serde_json::from_str::<Nonce>(&json).unwrap(), nonce);
        }
    }

    #[test]
    fn wrong_length_hex_is_rejected() {
        let short = "a".repeat(63);
        assert_eq!(
            short.parse::<Nonce>(),
            Err(HexError::Length {
                expected: 64,
                got: 63
            })
        );
        assert!(serde_json::from_str::<Signature>(&format!("\"{}\"", "0".repeat(126))).is_err());
        assert_eq!("zz".repeat(32).parse::<Nonce>(), Err(HexError::Digit));
    }

    #[test]
    fn payload_is_domain_nonce_lowercase_host() {
        let nonce = Nonce::new([7; 32]);
        let payload = signature_payload(&nonce, "Tactical-Stealth-Squad.de");
        let mut expected = b"tss-agent-v1\0".to_vec();
        expected.extend_from_slice(&[7; 32]);
        expected.extend_from_slice(b"tactical-stealth-squad.de");
        assert_eq!(payload, expected);
    }
}
