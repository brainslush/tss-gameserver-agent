//! Control requests through the handler: admission, operations, pushes and the audit file.
#![allow(clippy::unwrap_used, reason = "tests")]

mod harness;

use agent_host::mock::StartBehavior;
use agent_protocol::{
    Action, ControlError, HcState, OperationAction, OperationResult, OperationStep, Push, Request,
    Response, RunState, ServiceState, Target,
};
use harness::{
    Controlled, actor, config_with_global_limit, controlled, controlled_on, controlled_with,
    finished, id, next_state, secs, state_of,
};

fn result_of(push: &Push) -> &OperationResult {
    match push {
        Push::OperationFinished { result, .. } => result,
        other => panic!("not an outcome: {other:?}"),
    }
}

fn failed(step: OperationStep, message: &str) -> OperationResult {
    OperationResult::Failed {
        step,
        error: ControlError::Failed {
            message: message.into(),
        },
    }
}

#[tokio::test(start_paused = true)]
async fn start_hc2_succeeds_and_is_audited() {
    let mut c = controlled().await;
    let hc2 = id("TSS-HC2");
    assert_eq!(
        c.control("TSS-HC2", Action::Start).await,
        Response::ControlAccepted
    );
    assert_eq!(
        next_state(&mut c.m.rx, &hc2, secs(2)).await.0,
        RunState::Hc(HcState::Starting)
    );
    assert_eq!(
        next_state(&mut c.m.rx, &hc2, secs(2)).await.0,
        RunState::Hc(HcState::Waiting)
    );
    let done = finished(&mut c.m.rx, secs(2)).await;
    assert_eq!(
        done,
        Push::OperationFinished {
            action: OperationAction::Start,
            target: Target::Service {
                service: hc2.clone()
            },
            actor: actor(),
            result: OperationResult::Succeeded,
        }
    );
    assert_eq!(
        next_state(&mut c.m.rx, &hc2, secs(60)).await.0,
        RunState::Hc(HcState::Connected)
    );
    let lines = c.audit_lines();
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert_eq!(lines[0]["result"], "accepted");
    assert_eq!(lines[0]["actor"]["display_name"], "Hapo");
    assert_eq!(lines[1]["result"], "succeeded");
}

#[tokio::test(start_paused = true)]
async fn two_quick_starts_one_accepted() {
    let mut c = controlled().await;
    let (a, b) = tokio::join!(
        c.control("TSS-HC2", Action::Start),
        c.control("TSS-HC2", Action::Start)
    );
    let mut answers = [a, b];
    answers.sort_by_key(|r| format!("{r:?}"));
    assert_eq!(
        answers,
        [
            Response::ControlAccepted,
            Response::ControlRejected {
                error: ControlError::Busy
            }
        ]
    );
    finished(&mut c.m.rx, secs(5)).await;
    assert_eq!(
        c.control("TSS-HC2", Action::Start).await,
        Response::ControlRejected {
            error: ControlError::AlreadyRunning
        }
    );
}

#[tokio::test(start_paused = true)]
async fn operation_survives_a_dropped_request() {
    let mut c = controlled().await;
    let handler = std::sync::Arc::clone(&c.handler);
    let task = tokio::spawn(async move {
        use agent::dispatch::Handler;
        handler
            .handle(
                actor(),
                Request::Control {
                    service: id("TSS-HC2"),
                    action: Action::Start,
                },
            )
            .await
    });
    assert_eq!(task.await.unwrap(), Response::ControlAccepted);
    // A reconnect: the old connection's push receiver is gone, a new one subscribes.
    let mut rx = c.m.pushes.subscribe();
    c.m.rx = c.m.pushes.subscribe();
    assert_eq!(
        c.control("TSS-HC2", Action::Start).await,
        Response::ControlRejected {
            error: ControlError::Busy
        }
    );
    let done = finished(&mut rx, secs(5)).await;
    assert_eq!(result_of(&done), &OperationResult::Succeeded);
    // Exactly once.
    let again = tokio::time::timeout(secs(70), async {
        loop {
            if let Push::OperationFinished { .. } = rx.recv().await.unwrap() {
                return;
            }
        }
    })
    .await;
    assert!(again.is_err());
}

#[tokio::test(start_paused = true)]
async fn restart_instance_runs_in_order() {
    restart_in_order(controlled().await).await;
}

#[tokio::test(start_paused = true)]
async fn restart_instance_with_unreadable_start_times_waits_for_listening() {
    // The old run's markers must not make the new run look Listening at once.
    restart_in_order(controlled_with(|h| h.hide_start_times(true)).await).await;
}

async fn restart_in_order(mut c: harness::Controlled) {
    let server = id("TSS Combat Server");
    let hc1 = id("TSS-HC1");
    let hc2 = id("TSS-HC2");
    assert_eq!(c.restart_instance().await, Response::ControlAccepted);
    let mut order = Vec::new();
    let done = loop {
        let push = c.m.rx.recv().await.unwrap();
        match &push {
            Push::StateChanged { status } => order.push((status.service.clone(), status.state)),
            Push::OperationFinished { .. } => break push,
            _ => {}
        }
    };
    assert_eq!(result_of(&done), &OperationResult::Succeeded);
    let pos = |service: &agent_protocol::ServiceId, state: RunState| {
        order
            .iter()
            .position(|(s, st)| s == service && *st == state)
            .unwrap_or_else(|| panic!("{service} never {state:?}: {order:?}"))
    };
    let hc1_stopped = pos(&hc1, RunState::Hc(HcState::Stopped));
    let server_stopping = pos(&server, RunState::Server(ServiceState::Stopping));
    let server_stopped = pos(&server, RunState::Server(ServiceState::Stopped));
    let server_listening = pos(&server, RunState::Server(ServiceState::Listening));
    let hc1_starting = order
        .iter()
        .rposition(|(s, st)| s == &hc1 && *st == RunState::Hc(HcState::Starting))
        .unwrap();
    let hc2_starting = pos(&hc2, RunState::Hc(HcState::Starting));
    assert!(hc1_stopped < server_stopping, "{order:?}");
    assert!(server_stopped < server_listening, "{order:?}");
    assert!(server_listening < hc1_starting, "{order:?}");
    assert!(server_listening < hc2_starting, "{order:?}");
    // HC2 was stopped: it had no stop step.
    assert!(
        !order
            .iter()
            .any(|(s, st)| s == &hc2 && *st == RunState::Hc(HcState::Stopping))
    );
}

#[tokio::test(start_paused = true)]
async fn restart_instance_port_taken_fails_at_check_port() {
    let mut c = controlled().await;
    c.m.host.bind_foreign_udp(2330);
    assert_eq!(c.restart_instance().await, Response::ControlAccepted);
    let done = finished(&mut c.m.rx, secs(30)).await;
    assert_eq!(
        result_of(&done),
        &OperationResult::Failed {
            step: OperationStep::CheckPort { port: 2330 },
            error: ControlError::PortInUse { port: 2330 },
        }
    );
    tokio::time::sleep(secs(60)).await;
    assert_eq!(
        state_of(&c.m.monitor, &id("TSS Combat Server")),
        RunState::Server(ServiceState::Stopped)
    );
    assert_eq!(
        state_of(&c.m.monitor, &id("TSS-HC2")),
        RunState::Hc(HcState::Stopped)
    );
    let lines = c.audit_lines();
    assert_eq!(lines[1]["result"], "failed");
    assert_eq!(lines[1]["step"]["kind"], "check_port");
}

#[tokio::test(start_paused = true)]
async fn stopped_server_start_with_port_taken_is_rejected() {
    let mut c = controlled().await;
    let server = id("TSS Combat Server");
    assert_eq!(
        c.control("TSS Combat Server", Action::Stop).await,
        Response::ControlAccepted
    );
    finished(&mut c.m.rx, secs(30)).await;
    c.m.host.bind_foreign_udp(2330);
    assert_eq!(
        c.control("TSS Combat Server", Action::Start).await,
        Response::ControlRejected {
            error: ControlError::PortInUse { port: 2330 }
        }
    );
    assert_eq!(
        state_of(&c.m.monitor, &server),
        RunState::Server(ServiceState::Stopped)
    );
    let lines = c.audit_lines();
    assert_eq!(lines.last().unwrap()["result"], "rejected");
    assert_eq!(lines.last().unwrap()["reason"]["reason"], "port_in_use");
}

#[tokio::test(start_paused = true)]
async fn start_that_stops_again_fails() {
    let mut c = controlled().await;
    let hc2 = id("TSS-HC2");
    c.m.host.set_start_behavior(&hc2, StartBehavior::Fails);
    assert_eq!(
        c.control("TSS-HC2", Action::Start).await,
        Response::ControlAccepted
    );
    let done = finished(&mut c.m.rx, secs(10)).await;
    assert_eq!(
        result_of(&done),
        &failed(
            OperationStep::Start {
                service: hc2.clone()
            },
            "stopped while starting"
        )
    );
    c.m.host.set_start_behavior(&hc2, StartBehavior::Normal);
    assert_eq!(
        c.control("TSS-HC2", Action::Start).await,
        Response::ControlAccepted
    );
}

#[tokio::test(start_paused = true)]
async fn start_that_hangs_times_out_after_60_s() {
    let mut c = controlled().await;
    let hc2 = id("TSS-HC2");
    c.m.host.set_start_behavior(&hc2, StartBehavior::Hangs);
    let t0 = tokio::time::Instant::now();
    assert_eq!(
        c.control("TSS-HC2", Action::Start).await,
        Response::ControlAccepted
    );
    let done = finished(&mut c.m.rx, secs(70)).await;
    assert_eq!(
        result_of(&done),
        &failed(
            OperationStep::Start { service: hc2 },
            "not running after 60 s"
        )
    );
    let took = t0.elapsed();
    assert!(took >= secs(60) && took < secs(62), "{took:?}");
}

#[tokio::test(start_paused = true)]
async fn unknown_service_is_not_allowed() {
    let c = controlled().await;
    assert_eq!(
        c.control("ASG-HC1", Action::Start).await,
        Response::ControlRejected {
            error: ControlError::NotAllowed
        }
    );
    let lines = c.audit_lines();
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0]["result"], "rejected");
    assert_eq!(lines[0]["target"]["service"], "ASG-HC1");
}

#[tokio::test(start_paused = true)]
async fn snapshot_request_answers_from_the_table() {
    let c = controlled().await;
    let Response::Snapshot { snapshot } = c.request(Request::Snapshot).await else {
        panic!("not a snapshot");
    };
    assert_eq!(snapshot.agent_build, "test");
    assert_eq!(snapshot.instances[0].services.len(), 3);
}

#[tokio::test(start_paused = true)]
async fn log_requests_are_answered() {
    let c = controlled().await;
    let listed = c
        .request(Request::ListLogs {
            service: id("TSS-HC1"),
        })
        .await;
    assert!(
        matches!(&listed, Response::Logs { files } if !files.is_empty()),
        "{listed:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn stop_waits_for_stopped() {
    let mut c = controlled().await;
    let t0 = tokio::time::Instant::now();
    assert_eq!(
        c.control("TSS-HC1", Action::Stop).await,
        Response::ControlAccepted
    );
    let done = finished(&mut c.m.rx, secs(10)).await;
    assert_eq!(result_of(&done), &OperationResult::Succeeded);
    // The mock stays stop-pending for 4 s.
    assert!(t0.elapsed() >= secs(4));
    assert_eq!(
        state_of(&c.m.monitor, &id("TSS-HC1")),
        RunState::Hc(HcState::Stopped)
    );
}

/// The fixture under a global limit of 1, with the server stopped and the window empty again.
async fn one_per_minute_with_the_server_stopped() -> Controlled {
    let mut c = controlled_on(|_| {}, &config_with_global_limit(1)).await;
    assert_eq!(
        c.control("TSS Combat Server", Action::Stop).await,
        Response::ControlAccepted
    );
    finished(&mut c.m.rx, secs(30)).await;
    tokio::time::sleep(secs(61)).await;
    c
}

/// Meets the mock's port gate from a blocking thread.
async fn meet(gate: &std::sync::Arc<std::sync::Barrier>) {
    let gate = std::sync::Arc::clone(gate);
    tokio::task::spawn_blocking(move || {
        gate.wait();
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn concurrent_admissions_respect_the_global_limit() {
    let c = one_per_minute_with_the_server_stopped().await;
    let gate = std::sync::Arc::new(std::sync::Barrier::new(2));
    c.m.host.hold_port_checks(std::sync::Arc::clone(&gate));
    // The server's start is admitted and waits in its port check...
    let handler = std::sync::Arc::clone(&c.handler);
    let server = tokio::spawn(async move {
        use agent::dispatch::Handler;
        handler
            .handle(
                actor(),
                Request::Control {
                    service: id("TSS Combat Server"),
                    action: Action::Start,
                },
            )
            .await
    });
    meet(&gate).await;
    // ...while a start of another service asks for the one slot left in the minute.
    let hc2 = c.control("TSS-HC2", Action::Start).await;
    meet(&gate).await;
    let server = server.await.unwrap();
    assert_eq!(server, Response::ControlAccepted);
    assert_eq!(
        hc2,
        Response::ControlRejected {
            error: ControlError::RateLimited
        }
    );
}

#[tokio::test(start_paused = true)]
async fn a_port_rejection_frees_the_rate_slot() {
    let c = one_per_minute_with_the_server_stopped().await;
    c.m.host.bind_foreign_udp(2330);
    assert_eq!(
        c.control("TSS Combat Server", Action::Start).await,
        Response::ControlRejected {
            error: ControlError::PortInUse { port: 2330 }
        }
    );
    assert_eq!(
        c.control("TSS-HC2", Action::Start).await,
        Response::ControlAccepted
    );
}
