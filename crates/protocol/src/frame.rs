//! The frames on the wire: handshake, requests, responses and pushes.

use serde::{Deserialize, Serialize};

use crate::control::{Action, ControlError, OperationAction, OperationResult, Target};
use crate::logs::{
    Anchor, Direction, Entry, Filter, LogError, LogFileInfo, LogRef, MilestoneMark, Page,
    PatternGroup, SearchPage, SearchQuery, TailEnd, TimelinePage,
};
use crate::state::{A2sInfo, DriftWarning, ServiceStatus, Snapshot};
use crate::{
    AccountId, DisplayName, InstanceId, Nonce, ProtocolVersion, RequestId, ServiceId, Signature,
    SubscriptionId,
};

/// Who asked for a request, for the agent's audit log. The agent trusts tss-page for this.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Actor {
    pub account_id: AccountId,
    pub display_name: DisplayName,
}

/// Why tss-page refused or closed the connection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum RefuseReason {
    VersionMismatch {
        server: ProtocolVersion,
    },
    BadSignature,
    /// A newer authenticated agent connection took over.
    Replaced,
    #[serde(other)]
    Unknown,
}

/// One message on the WebSocket.
///
/// Handshake: agent `Hello` → page `Challenge` → agent `ChallengeResponse` → page `Welcome`
/// or `Refused`. Then the page sends `Request`s, the agent answers each with a `Response`
/// carrying the same id, and sends `Push`es on its own.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Frame {
    Hello {
        version: ProtocolVersion,
        agent_build: String,
    },
    Challenge {
        version: ProtocolVersion,
        nonce: Nonce,
    },
    ChallengeResponse {
        signature: Signature,
    },
    Welcome,
    Refused {
        reason: RefuseReason,
    },
    Request {
        id: RequestId,
        actor: Actor,
        body: Request,
    },
    Response {
        id: RequestId,
        body: Response,
    },
    Push {
        body: Push,
    },
}

/// What tss-page asks the agent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Request {
    Snapshot,
    Control {
        service: ServiceId,
        action: Action,
    },
    /// Stop the headless clients and the server, start the server, then the headless clients.
    RestartInstance {
        instance: InstanceId,
    },
    ListLogs {
        service: ServiceId,
    },
    Problems {
        log: LogRef,
        #[serde(default)]
        filter: Filter,
    },
    Timeline {
        log: LogRef,
        #[serde(default)]
        filter: Filter,
        page: Page,
        /// Which way the page runs from `page.cursor`; ignored with an `anchor`.
        #[serde(default)]
        direction: Direction,
        /// Centre the page on this place instead of starting at `page.cursor`: the page holds
        /// the anchor's row, marked by [`TimelinePage::anchor_row`], with rows before it.
        #[serde(default)]
        anchor: Option<Anchor>,
        /// Rows of context before the anchor's row, within `page.limit`; ignored without an
        /// `anchor`.
        #[serde(default)]
        before: u32,
    },
    /// The entries behind a folded timeline row.
    Expand {
        log: LogRef,
        first_index: u64,
        /// The last entry index of the fold; without it, the raw-consecutive run.
        #[serde(default)]
        last_index: Option<u64>,
        page: Page,
    },
    /// The entries with index in `from..=to`, answered by [`Response::Expanded`].
    Entries {
        log: LogRef,
        from: u64,
        to: u64,
        page: Page,
    },
    /// Where the milestones sit in the file.
    Milestones {
        log: LogRef,
    },
    Search {
        log: LogRef,
        query: SearchQuery,
        #[serde(default)]
        filter: Filter,
        page: Page,
    },
    /// Redacted raw text, for download.
    Raw {
        log: LogRef,
        offset: u64,
        len: u32,
    },
    Tail {
        log: LogRef,
    },
    Untail {
        subscription: SubscriptionId,
    },
    /// A request kind from a newer minor version; answer [`Response::Unsupported`].
    #[serde(other)]
    Unknown,
}

/// The agent's answer to one request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Response {
    Snapshot {
        snapshot: Snapshot,
    },
    /// The action was accepted; its progress arrives as state pushes, its end as one
    /// [`Push::OperationFinished`].
    ControlAccepted,
    ControlRejected {
        error: ControlError,
    },
    Logs {
        files: Vec<LogFileInfo>,
    },
    Problems {
        groups: Vec<PatternGroup>,
        /// Groups dropped to fit the size budget.
        #[serde(default)]
        omitted: u64,
    },
    Timeline {
        page: TimelinePage,
    },
    /// The answer to [`Request::Milestones`]: the milestones of the file, ascending by
    /// entry, `ServerStart` first for a server's log, as many from the start as fit a frame.
    Milestones {
        marks: Vec<MilestoneMark>,
        /// Marks dropped from the end to fit the size budget.
        #[serde(default)]
        omitted: u64,
    },
    Expanded {
        entries: Vec<Entry>,
        next: Option<u64>,
    },
    SearchHits {
        page: SearchPage,
    },
    Raw {
        text: String,
        eof: bool,
        /// Offset to continue from; `None` at the end of the file.
        #[serde(default)]
        next: Option<u64>,
    },
    Tailing {
        subscription: SubscriptionId,
        /// Index of the first entry the subscription will push; `None` when the file has no
        /// index yet (never opened, or still indexing), and the page relies on its own gap
        /// detection.
        #[serde(default)]
        from: Option<u64>,
    },
    Untailed,
    LogError {
        error: LogError,
    },
    /// The agent doesn't know this request kind; update the agent.
    Unsupported,
    Internal {
        message: String,
    },
    #[serde(other)]
    Unknown,
}

/// What the agent sends on its own.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Push {
    StateChanged {
        status: ServiceStatus,
    },
    Drift {
        warnings: Vec<DriftWarning>,
    },
    /// An accepted control operation ended (sent once per accepted request).
    OperationFinished {
        action: OperationAction,
        target: Target,
        actor: Actor,
        result: OperationResult,
    },
    /// An instance's A2S answer changed, or it started or stopped answering.
    A2sChanged {
        instance: InstanceId,
        a2s: Option<A2sInfo>,
    },
    Tail {
        subscription: SubscriptionId,
        entries: Vec<Entry>,
    },
    /// A tail subscription ended; no more `Tail` pushes follow for it.
    TailEnded {
        subscription: SubscriptionId,
        reason: TailEnd,
    },
    #[serde(other)]
    Unknown,
}
