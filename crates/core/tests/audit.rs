//! Audit lines (spec §8).
#![expect(clippy::unwrap_used, reason = "test inputs are valid literals")]

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use agent_core::audit::{outcome_line, request_line};
use agent_core::control::Op;
use agent_protocol::{
    AccountId, Action, Actor, ControlError, DisplayName, InstanceId, OperationResult,
    OperationStep, ServiceId,
};

fn t0() -> SystemTime {
    UNIX_EPOCH + Duration::from_hours(498_999)
}

fn actor() -> Actor {
    Actor {
        account_id: AccountId::try_from("u").unwrap(),
        display_name: DisplayName::try_from("d").unwrap(),
    }
}

fn start_hc2() -> Op {
    Op::Control {
        service: ServiceId::try_from("TSS-HC2").unwrap(),
        action: Action::Start,
    }
}

fn restart_combat() -> Op {
    Op::RestartInstance {
        instance: InstanceId::try_from("tss-combat").unwrap(),
    }
}

#[test]
fn accepted_line() {
    assert_eq!(
        request_line(t0(), &actor(), &start_hc2(), Ok(())),
        r#"{"ts":"2026-12-04T15:00:00.000Z","actor":{"account_id":"u","display_name":"d"},"action":"start","target":{"kind":"service","service":"TSS-HC2"},"result":"accepted"}"#
    );
}

#[test]
fn rejected_line() {
    assert_eq!(
        request_line(t0(), &actor(), &restart_combat(), Err(&ControlError::Busy)),
        r#"{"ts":"2026-12-04T15:00:00.000Z","actor":{"account_id":"u","display_name":"d"},"action":"restart_instance","target":{"kind":"instance","instance":"tss-combat"},"result":"rejected","reason":{"reason":"busy"}}"#
    );
}

#[test]
fn failed_line_with_skipped() {
    let result = OperationResult::Failed {
        step: OperationStep::WaitListening {
            service: ServiceId::try_from("TSS Combat Server").unwrap(),
        },
        error: ControlError::Failed {
            message: "server not Listening after 3 min".into(),
        },
    };
    let skipped = [ServiceId::try_from("TSS-HC2").unwrap()];
    assert_eq!(
        outcome_line(t0(), &actor(), &restart_combat(), &result, &skipped),
        r#"{"ts":"2026-12-04T15:00:00.000Z","actor":{"account_id":"u","display_name":"d"},"action":"restart_instance","target":{"kind":"instance","instance":"tss-combat"},"result":"failed","step":{"kind":"wait_listening","service":"TSS Combat Server"},"error":{"reason":"failed","message":"server not Listening after 3 min"},"skipped":["TSS-HC2"]}"#
    );
}

#[test]
fn succeeded_line() {
    assert_eq!(
        outcome_line(
            t0(),
            &actor(),
            &start_hc2(),
            &OperationResult::Succeeded,
            &[]
        ),
        r#"{"ts":"2026-12-04T15:00:00.000Z","actor":{"account_id":"u","display_name":"d"},"action":"start","target":{"kind":"service","service":"TSS-HC2"},"result":"succeeded"}"#
    );
}
