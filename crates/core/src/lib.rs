//! Platform-independent agent logic: config and allowlist, inference, control rules, logs and patterns.

mod allowlist;
pub mod audit;
pub mod cmdline;
pub mod config;
pub mod control;
pub mod drift;
pub mod firedaemon_xml;
pub mod grouping;
pub mod inference;
pub mod logs;
pub mod parfile;
pub mod patterns;
pub mod rpt;
pub mod server_cfg;
pub mod state;
pub mod time;
pub mod topology;

pub use allowlist::{Allowlist, AllowlistError, MatchMode};
pub use config::{Config, ConfigError, Problem};
