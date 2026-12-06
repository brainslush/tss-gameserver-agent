//! Control admission and operation plans (spec §6).
#![expect(clippy::unwrap_used, reason = "test inputs are valid literals")]

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use agent_core::control::{Admitted, Current, Op, PORT_UNKNOWN, RateWindow, Step, Until, admit};
use agent_core::state::Scm;
use agent_core::topology::Topology;
use agent_core::{Allowlist, Config, MatchMode};
use agent_protocol::{Action, ControlError, InstanceId, OperationAction, ServiceId, Target};

const AGENT: &str = include_str!("../../../fixtures/config/agent.toml");
const DISCOVERED: &str = include_str!("../../../fixtures/config/discovered.toml");

fn id(s: &str) -> ServiceId {
    ServiceId::try_from(s).unwrap()
}

fn server() -> ServiceId {
    id("TSS Combat Server")
}
fn hc1() -> ServiceId {
    id("TSS-HC1")
}
fn hc2() -> ServiceId {
    id("TSS-HC2")
}
fn combat() -> InstanceId {
    InstanceId::try_from("tss-combat").unwrap()
}

fn t(secs: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(1_796_396_400 + secs)
}

fn topo() -> Topology {
    Topology::from_config(&Config::parse(AGENT, Some(DISCOVERED)).unwrap())
}

fn cur(scm: Scm) -> Current {
    Current {
        scm,
        disabled: false,
    }
}

/// The fixture host: server and HC1 running, HC2 stopped.
fn current() -> BTreeMap<ServiceId, Current> {
    BTreeMap::from([
        (server(), cur(Scm::Running)),
        (hc1(), cur(Scm::Running)),
        (hc2(), cur(Scm::Stopped)),
    ])
}

struct Case {
    topo: Topology,
    allowlist: Allowlist,
    window: RateWindow,
    busy: BTreeSet<ServiceId>,
    current: BTreeMap<ServiceId, Current>,
}

impl Case {
    fn new() -> Self {
        Self {
            topo: topo(),
            allowlist: Config::parse(AGENT, None).unwrap().allowlist().clone(),
            window: RateWindow::new(),
            busy: BTreeSet::new(),
            current: current(),
        }
    }

    fn admit(&self, op: &Op) -> Result<Admitted, ControlError> {
        let limits = Config::parse(AGENT, None).unwrap().rate_limits();
        admit(
            op,
            &self.topo,
            &self.allowlist,
            limits,
            &self.window,
            &self.busy,
            &self.current,
        )
    }
}

fn control(service: ServiceId, action: Action) -> Op {
    Op::Control { service, action }
}

fn restart_instance() -> Op {
    Op::RestartInstance { instance: combat() }
}

#[test]
fn op_names_its_action_and_target() {
    assert_eq!(
        control(hc2(), Action::Start).action(),
        OperationAction::Start
    );
    assert_eq!(
        control(hc2(), Action::Start).target(),
        Target::Service { service: hc2() }
    );
    assert_eq!(
        restart_instance().action(),
        OperationAction::RestartInstance
    );
    assert_eq!(
        restart_instance().target(),
        Target::Instance { instance: combat() }
    );
}

#[test]
fn hc_start_has_no_port_check() {
    let a = Case::new().admit(&control(hc2(), Action::Start)).unwrap();
    assert_eq!(a.port_check, None);
    assert_eq!(a.touched, vec![hc2()]);
    assert_eq!(
        a.steps,
        vec![Step::Start {
            service: hc2(),
            until: Until::RunningOrStopped
        }]
    );
}

#[test]
fn stopped_server_start_checks_its_port() {
    let mut case = Case::new();
    case.current.insert(server(), cur(Scm::Stopped));
    let a = case.admit(&control(server(), Action::Start)).unwrap();
    assert_eq!(a.port_check, Some(2330));
}

#[test]
fn stop_plan() {
    let a = Case::new().admit(&control(hc1(), Action::Stop)).unwrap();
    assert_eq!(a.steps, vec![Step::Stop(vec![hc1()])]);
}

#[test]
fn unknown_service_or_instance_is_not_allowed() {
    let case = Case::new();
    assert_eq!(
        case.admit(&control(id("ASG-HC1"), Action::Start))
            .unwrap_err(),
        ControlError::NotAllowed
    );
    assert_eq!(
        case.admit(&Op::RestartInstance {
            instance: InstanceId::try_from("asg").unwrap()
        })
        .unwrap_err(),
        ControlError::NotAllowed
    );
}

#[test]
fn service_without_current_facts_is_not_allowed() {
    let mut case = Case::new();
    case.current.remove(&hc2());
    assert_eq!(
        case.admit(&control(hc2(), Action::Start)).unwrap_err(),
        ControlError::NotAllowed
    );
}

#[test]
fn order_not_allowed_before_rate_limited() {
    let mut case = Case::new();
    for i in 0..20 {
        case.window.record(t(i), &[hc1()]);
    }
    assert_eq!(
        case.admit(&control(id("ASG-HC1"), Action::Start))
            .unwrap_err(),
        ControlError::NotAllowed
    );
    assert_eq!(
        case.admit(&control(hc2(), Action::Start)).unwrap_err(),
        ControlError::RateLimited
    );
}

#[test]
fn per_service_limit() {
    let mut case = Case::new();
    for i in 0..6 {
        case.window.record(t(i), &[hc2()]);
    }
    assert_eq!(
        case.admit(&control(hc2(), Action::Start)).unwrap_err(),
        ControlError::RateLimited
    );
    assert!(case.admit(&control(hc1(), Action::Stop)).is_ok());
}

#[test]
fn rate_limit_ignores_entries_older_than_a_minute() {
    let mut window = RateWindow::new();
    window.record(t(0), &[hc2()]);
    window.record(t(30), &[hc2(), hc1()]);
    assert_eq!(window.per_service(&hc2()), 2);
    assert_eq!(window.total(), 3);
    window.prune(t(61));
    assert_eq!(window.per_service(&hc2()), 1);
    assert_eq!(window.total(), 2);
}

#[test]
fn admit_refuses_a_service_outside_the_allowlist() {
    // The topology knows HC2; a narrower allowlist doesn't permit it.
    let mut case = Case::new();
    case.allowlist = Allowlist::new(
        MatchMode::Glob,
        &["TSS*".to_owned()],
        &["TSS-HC2".to_owned()],
    )
    .unwrap();
    assert!(case.topo.service(&hc2()).is_some());
    assert_eq!(
        case.admit(&control(hc2(), Action::Start)).unwrap_err(),
        ControlError::NotAllowed
    );
    assert_eq!(
        case.admit(&restart_instance()).unwrap_err(),
        ControlError::NotAllowed
    );
    assert!(case.admit(&control(hc1(), Action::Stop)).is_ok());
}

#[test]
fn rate_window_forget_removes_exactly_the_record() {
    let mut window = RateWindow::new();
    window.record(t(0), &[hc2()]);
    window.record(t(1), &[hc2(), hc1()]);
    window.record(t(1), &[hc2()]);
    window.forget(t(1), &[hc2(), hc1()]);
    assert_eq!(window.total(), 2);
    assert_eq!(window.per_service(&hc2()), 2);
    assert_eq!(window.per_service(&hc1()), 0);
    window.forget(t(5), &[hc2()]);
    assert_eq!(window.total(), 2);
    window.prune(t(61));
    assert_eq!(window.total(), 1);
}

#[test]
fn global_limit_counts_each_touched_service() {
    let mut case = Case::new();
    for i in 0..19 {
        case.window.record(t(i), &[id(&format!("X{}", i % 5))]);
    }
    assert!(case.admit(&control(hc2(), Action::Start)).is_ok());
    assert_eq!(
        case.admit(&restart_instance()).unwrap_err(),
        ControlError::RateLimited
    );
}

#[test]
fn busy_beats_disabled_and_already() {
    let mut case = Case::new();
    case.busy.insert(hc1());
    assert_eq!(
        case.admit(&control(hc1(), Action::Start)).unwrap_err(),
        ControlError::Busy
    );
    assert_eq!(
        case.admit(&restart_instance()).unwrap_err(),
        ControlError::Busy
    );
}

#[test]
fn restart_of_pending_service_is_busy() {
    let mut case = Case::new();
    case.current.insert(hc1(), cur(Scm::StopPending));
    assert_eq!(
        case.admit(&control(hc1(), Action::Restart)).unwrap_err(),
        ControlError::Busy
    );
    assert_eq!(
        case.admit(&control(hc1(), Action::Stop)).unwrap_err(),
        ControlError::Busy
    );
    assert_eq!(
        case.admit(&restart_instance()).unwrap_err(),
        ControlError::Busy
    );
    case.current.insert(hc1(), cur(Scm::StartPending));
    assert_eq!(
        case.admit(&control(hc1(), Action::Start)).unwrap_err(),
        ControlError::AlreadyRunning
    );
}

#[test]
fn disabled_service_cannot_start_or_restart() {
    let mut case = Case::new();
    case.current.insert(
        hc2(),
        Current {
            scm: Scm::Stopped,
            disabled: true,
        },
    );
    for action in [Action::Start, Action::Restart] {
        assert_eq!(
            case.admit(&control(hc2(), action)).unwrap_err(),
            ControlError::Disabled
        );
    }
    assert_eq!(
        case.admit(&control(hc2(), Action::Stop)).unwrap_err(),
        ControlError::AlreadyStopped
    );
}

#[test]
fn already_running_and_already_stopped() {
    let case = Case::new();
    assert_eq!(
        case.admit(&control(hc1(), Action::Start)).unwrap_err(),
        ControlError::AlreadyRunning
    );
    assert_eq!(
        case.admit(&control(hc2(), Action::Stop)).unwrap_err(),
        ControlError::AlreadyStopped
    );
}

#[test]
fn restart_of_stopped_service_starts_it() {
    let a = Case::new().admit(&control(hc2(), Action::Restart)).unwrap();
    assert_eq!(
        a.steps,
        vec![Step::Start {
            service: hc2(),
            until: Until::RunningOrStopped
        }]
    );
}

#[test]
fn restart_of_running_server_checks_the_port_after_the_stop() {
    let a = Case::new()
        .admit(&control(server(), Action::Restart))
        .unwrap();
    assert_eq!(a.port_check, None);
    assert_eq!(
        a.steps,
        vec![
            Step::Stop(vec![server()]),
            Step::CheckPort(2330),
            Step::Start {
                service: server(),
                until: Until::RunningOrStopped
            }
        ]
    );
}

#[test]
fn restart_instance_skips_disabled_hc_and_stopped_members() {
    let mut case = Case::new();
    case.current.insert(
        hc2(),
        Current {
            scm: Scm::Stopped,
            disabled: true,
        },
    );
    let a = case.admit(&restart_instance()).unwrap();
    assert_eq!(a.skipped, vec![hc2()]);
    assert_eq!(a.touched, vec![server(), hc1()]);
    assert_eq!(
        a.steps,
        vec![
            Step::Stop(vec![hc1()]),
            Step::Stop(vec![server()]),
            Step::CheckPort(2330),
            Step::Start {
                service: server(),
                until: Until::Listening
            },
            Step::StartAll(vec![hc1()]),
        ]
    );
}

#[test]
fn restart_instance_with_everything_stopped_only_starts() {
    let mut case = Case::new();
    case.current.insert(server(), cur(Scm::Stopped));
    case.current.insert(hc1(), cur(Scm::Stopped));
    let a = case.admit(&restart_instance()).unwrap();
    assert_eq!(
        a.steps,
        vec![
            Step::CheckPort(2330),
            Step::Start {
                service: server(),
                until: Until::Listening
            },
            Step::StartAll(vec![hc1(), hc2()]),
        ]
    );
    assert_eq!(a.touched, vec![server(), hc1(), hc2()]);
}

#[test]
fn restart_instance_disabled_server_is_disabled() {
    let mut case = Case::new();
    case.current.insert(
        server(),
        Current {
            scm: Scm::Stopped,
            disabled: true,
        },
    );
    assert_eq!(
        case.admit(&restart_instance()).unwrap_err(),
        ControlError::Disabled
    );
}

#[test]
fn server_without_discovered_entry_cannot_start_but_can_stop() {
    let mut case = Case::new();
    case.topo = Topology::from_config(&Config::parse(AGENT, None).unwrap());
    case.current.insert(server(), cur(Scm::Stopped));
    assert_eq!(
        case.admit(&control(server(), Action::Start)).unwrap_err(),
        ControlError::Failed {
            message: PORT_UNKNOWN.into()
        }
    );
    case.current.insert(server(), cur(Scm::Running));
    assert!(case.admit(&control(server(), Action::Stop)).is_ok());
    assert_eq!(
        case.admit(&restart_instance()).unwrap_err(),
        ControlError::Failed {
            message: PORT_UNKNOWN.into()
        }
    );
}
