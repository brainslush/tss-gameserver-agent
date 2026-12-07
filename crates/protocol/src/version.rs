//! The protocol version and the compatibility rule.

use std::fmt;

use serde::{Deserialize, Serialize};

/// A `major.minor` protocol version.
///
/// Within one major version, changes are additive only: peers ignore unknown fields and
/// unknown message kinds. A different major version refuses the connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtocolVersion {
    pub major: u16,
    pub minor: u16,
}

impl ProtocolVersion {
    /// The version this crate speaks.
    pub const CURRENT: Self = Self { major: 1, minor: 4 };

    /// Whether two peers with these versions can talk: the same major version.
    #[must_use]
    pub const fn compatible(self, other: Self) -> bool {
        self.major == other.major
    }
}

impl fmt::Display for ProtocolVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.major, self.minor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const fn v(major: u16, minor: u16) -> ProtocolVersion {
        ProtocolVersion { major, minor }
    }

    #[test]
    fn same_major_is_compatible() {
        assert!(v(1, 0).compatible(v(1, 7)));
        assert!(v(1, 7).compatible(v(1, 0)));
    }

    #[test]
    fn different_major_is_not() {
        assert!(!v(1, 0).compatible(v(2, 0)));
    }
}
