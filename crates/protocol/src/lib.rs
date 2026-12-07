//! Wire types shared by the agent and tss-page: handshake, requests, responses and pushes.
//!
//! Compatibility rule: within one major [`ProtocolVersion`], changes are additive only. New
//! fields get `#[serde(default)]`; new kinds land in the `Unknown` variants of older peers.

mod codec;
mod control;
mod frame;
mod handshake;
mod ids;
mod logs;
mod state;
mod time;
mod version;

pub use codec::{DecodeError, MAX_FRAME_BYTES, decode, encode};
pub use control::{Action, ControlError, OperationAction, OperationResult, OperationStep, Target};
pub use frame::{Actor, Frame, Push, RefuseReason, Request, Response};
pub use handshake::{HexError, Nonce, SIGNATURE_DOMAIN, Signature, signature_payload};
pub use ids::{
    AccountId, DisplayName, FileId, GroupId, IdError, InstanceId, RequestId, ServiceId,
    SubscriptionId,
};
pub use logs::{
    Anchor, Direction, Entry, Filter, LogError, LogFileInfo, LogKind, LogRef, Milestone,
    MilestoneMark, Page, PageLimit, PageLimitError, PatternGroup, PlaceholderValues, SearchPage,
    SearchQuery, Severity, TailEnd, TimelinePage, TimelineRow, ValueCount,
};
pub use state::{
    A2sInfo, DriftWarning, HcState, InstanceStatus, RunState, ServiceRole, ServiceState,
    ServiceStatus, Snapshot,
};
pub use time::UnixMillis;
pub use version::ProtocolVersion;
