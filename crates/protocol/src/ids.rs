//! Parsed identifiers: service, instance, account and file names, and numeric IDs.

use std::fmt;

use serde::{Deserialize, Serialize};

/// Why a string is not a valid identifier.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IdError {
    Empty,
    TooLong { max: usize },
    ControlCharacter,
    PathLike,
}

impl fmt::Display for IdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("must not be empty"),
            Self::TooLong { max } => write!(f, "longer than {max} characters"),
            Self::ControlCharacter => f.write_str("contains a control character"),
            Self::PathLike => f.write_str("looks like a path"),
        }
    }
}

impl std::error::Error for IdError {}

fn check_text(s: &str, max: usize) -> Result<(), IdError> {
    if s.is_empty() {
        return Err(IdError::Empty);
    }
    if s.chars().count() > max {
        return Err(IdError::TooLong { max });
    }
    if s.chars().any(char::is_control) {
        return Err(IdError::ControlCharacter);
    }
    Ok(())
}

macro_rules! text_id {
    ($(#[$doc:meta])* $name:ident, $max:expr) => {
        $(#[$doc])*
        #[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
        #[serde(try_from = "String", into = "String")]
        pub struct $name(String);

        impl $name {
            /// The longest accepted value, in characters.
            pub const MAX_CHARS: usize = $max;

            #[must_use]
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl TryFrom<String> for $name {
            type Error = IdError;
            fn try_from(s: String) -> Result<Self, IdError> {
                check_text(&s, $max)?;
                Ok(Self(s))
            }
        }

        impl TryFrom<&str> for $name {
            type Error = IdError;
            fn try_from(s: &str) -> Result<Self, IdError> {
                Self::try_from(s.to_owned())
            }
        }

        impl From<$name> for String {
            fn from(id: $name) -> String {
                id.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }
    };
}

text_id!(
    /// A Windows service name (the SCM key), as the agent lists it.
    ServiceId,
    256
);
text_id!(
    /// A game instance: a server with its headless clients.
    InstanceId,
    256
);
text_id!(
    /// The tss-page account that acts.
    AccountId,
    128
);
text_id!(
    /// The display name of the acting account, for the agent's audit log.
    DisplayName,
    128
);

/// A log file name inside a resolved log directory. Never a path.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct FileId(String);

impl FileId {
    /// The longest accepted name, in characters.
    pub const MAX_CHARS: usize = 255;

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for FileId {
    type Error = IdError;
    fn try_from(s: String) -> Result<Self, IdError> {
        check_text(&s, Self::MAX_CHARS)?;
        if s.contains(['/', '\\', ':']) || s == "." || s == ".." {
            return Err(IdError::PathLike);
        }
        Ok(Self(s))
    }
}

impl TryFrom<&str> for FileId {
    type Error = IdError;
    fn try_from(s: &str) -> Result<Self, IdError> {
        Self::try_from(s.to_owned())
    }
}

impl From<FileId> for String {
    fn from(id: FileId) -> String {
        id.0
    }
}

impl fmt::Display for FileId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

macro_rules! num_id {
    ($(#[$doc:meta])* $name:ident, $t:ty) => {
        $(#[$doc])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
        #[serde(transparent)]
        pub struct $name($t);

        impl $name {
            #[must_use]
            pub const fn new(n: $t) -> Self {
                Self(n)
            }

            #[must_use]
            pub const fn get(self) -> $t {
                self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}", self.0)
            }
        }
    };
}

num_id!(
    /// Correlates a response with its request; chosen by tss-page.
    RequestId,
    u64
);
num_id!(
    /// A live tail subscription; chosen by the agent.
    SubscriptionId,
    u64
);
num_id!(
    /// A pattern group within one log file's index.
    GroupId,
    u32
);

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn service_id_round_trips(s in "[^\\p{Cc}]{1,256}") {
            let id = ServiceId::try_from(s.clone()).unwrap();
            let json = serde_json::to_string(&id).unwrap();
            prop_assert_eq!(serde_json::from_str::<ServiceId>(&json).unwrap(), id);
        }

        #[test]
        fn file_id_round_trips(s in "[^\\p{Cc}/\\\\:]{1,255}") {
            prop_assume!(s != "." && s != "..");
            let id = FileId::try_from(s).unwrap();
            let json = serde_json::to_string(&id).unwrap();
            prop_assert_eq!(serde_json::from_str::<FileId>(&json).unwrap(), id);
        }

        #[test]
        fn control_characters_are_rejected(a in "[a-z]{0,5}", c in "\\p{Cc}", b in "[a-z]{0,5}") {
            let s = format!("{a}{c}{b}");
            prop_assert_eq!(AccountId::try_from(s), Err(IdError::ControlCharacter));
        }
    }

    #[test]
    fn empty_and_too_long_are_rejected() {
        assert_eq!(ServiceId::try_from(""), Err(IdError::Empty));
        assert_eq!(
            AccountId::try_from("a".repeat(129)),
            Err(IdError::TooLong { max: 128 })
        );
        assert!(ServiceId::try_from("TSS Combat Server").is_ok());
    }

    #[test]
    fn path_like_file_ids_are_rejected() {
        for bad in ["..\\server.cfg", "C:\\x", "../x", "a/b", "..", ".", "x:y"] {
            assert_eq!(FileId::try_from(bad), Err(IdError::PathLike), "{bad}");
        }
        assert!(FileId::try_from("arma3server_x64_2026-12-04_00-41-10.rpt").is_ok());
    }

    #[test]
    fn invalid_ids_fail_to_deserialize() {
        assert!(serde_json::from_str::<FileId>("\"..\\\\server.cfg\"").is_err());
        assert!(serde_json::from_str::<ServiceId>("\"\"").is_err());
    }
}
