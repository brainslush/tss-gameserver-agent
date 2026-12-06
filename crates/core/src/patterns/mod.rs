//! Log pattern engine: groups repeating log lines.

pub mod config;
pub mod drain;
mod grouper;
mod index;
pub mod mask;
mod noise;
mod script_error;
pub mod topk;

pub use config::{BadPatternValue, DrainParams, MIN_MAX_GROUPS, NoiseRule, PatternsConfig};
pub use drain::{Cluster, Drain};
pub use grouper::{Classified, Grouper, Widened, looks_like_error};
pub(crate) use index::cut;
pub use index::{
    BUCKET_SECS, CHECKPOINT_EVERY, FileIndex, GroupStats, Located, SAMPLE_BYTES, SAMPLES, Sample,
};
pub use mask::{MaskedToken, PLACEHOLDER, Token, mask};
pub use topk::TopK;
