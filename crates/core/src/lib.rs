//! Platform-independent agent logic: config and allowlist, inference, control rules, logs and patterns.

mod allowlist;
pub mod config;

pub use allowlist::{Allowlist, AllowlistError, MatchMode};
pub use config::{Config, ConfigError, Problem};
