//! JSON encoding with a size limit.

use std::fmt;

use crate::Frame;

/// The largest frame either side accepts.
pub const MAX_FRAME_BYTES: usize = 1_048_576;

/// Why a frame could not be decoded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DecodeError {
    TooLarge { len: usize },
    Invalid(String),
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge { len } => {
                write!(f, "frame of {len} bytes exceeds {MAX_FRAME_BYTES}")
            }
            Self::Invalid(why) => write!(f, "invalid frame: {why}"),
        }
    }
}

impl std::error::Error for DecodeError {}

/// Encodes a frame as JSON text.
#[must_use]
pub fn encode(frame: &Frame) -> String {
    // Every type in a frame serializes to JSON infallibly: string keys, no non-finite floats.
    serde_json::to_string(frame).unwrap_or_else(|e| unreachable!("frame serialization: {e}"))
}

/// Decodes a JSON text frame, refusing anything over [`MAX_FRAME_BYTES`] before parsing.
///
/// # Errors
/// [`DecodeError::TooLarge`] or [`DecodeError::Invalid`].
pub fn decode(text: &str) -> Result<Frame, DecodeError> {
    if text.len() > MAX_FRAME_BYTES {
        return Err(DecodeError::TooLarge { len: text.len() });
    }
    serde_json::from_str(text).map_err(|e| DecodeError::Invalid(e.to_string()))
}
