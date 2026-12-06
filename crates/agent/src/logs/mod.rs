//! Serving logs: the registry of log indexes (current files kept up to date, old files built
//! on demand, under one memory cap) and reading host files through `agent_core::logs`.

mod registry;
mod source;

pub use registry::{INDEXING_WAIT, LogKey, Opened, Registry, RegistryTasks, SlotInfo, SlotState};
pub use source::HostSource;

pub(crate) use registry::group_stub;
