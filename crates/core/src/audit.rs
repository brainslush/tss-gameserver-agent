//! The agent's audit lines (spec §8): one JSON object per line in `audit.jsonl`.

use std::time::SystemTime;

use agent_protocol::{
    Actor, ControlError, OperationAction, OperationResult, OperationStep, ServiceId, Target,
};
use serde::Serialize;

use crate::control::Op;
use crate::time::iso_utc_ms;

#[derive(Serialize)]
struct Line<'a> {
    ts: String,
    actor: &'a Actor,
    action: OperationAction,
    target: Target,
    result: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<&'a ControlError>,
    #[serde(skip_serializing_if = "Option::is_none")]
    step: Option<&'a OperationStep>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<&'a ControlError>,
    #[serde(skip_serializing_if = "<[_]>::is_empty")]
    skipped: &'a [ServiceId],
}

impl<'a> Line<'a> {
    fn new(at: SystemTime, actor: &'a Actor, op: &Op, result: &'static str) -> Self {
        Self {
            ts: iso_utc_ms(at),
            actor,
            action: op.action(),
            target: op.target(),
            result,
            reason: None,
            step: None,
            error: None,
            skipped: &[],
        }
    }

    fn render(&self) -> String {
        serde_json::to_string(self).unwrap_or_default()
    }
}

/// The line written when a control request is answered.
#[must_use]
pub fn request_line(
    at: SystemTime,
    actor: &Actor,
    op: &Op,
    result: Result<(), &ControlError>,
) -> String {
    match result {
        Ok(()) => Line::new(at, actor, op, "accepted").render(),
        Err(reason) => Line {
            reason: Some(reason),
            ..Line::new(at, actor, op, "rejected")
        }
        .render(),
    }
}

/// The line written when an accepted operation ends.
#[must_use]
pub fn outcome_line(
    at: SystemTime,
    actor: &Actor,
    op: &Op,
    result: &OperationResult,
    skipped: &[ServiceId],
) -> String {
    let line = match result {
        OperationResult::Succeeded => Line::new(at, actor, op, "succeeded"),
        OperationResult::Failed { step, error } => Line {
            step: Some(step),
            error: Some(error),
            ..Line::new(at, actor, op, "failed")
        },
        OperationResult::Unknown => Line::new(at, actor, op, "unknown"),
    };
    Line { skipped, ..line }.render()
}
