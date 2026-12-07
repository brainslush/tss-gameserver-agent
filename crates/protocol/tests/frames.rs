//! Wire-level tests: round trips, forward compatibility, size limit and the pinned wire shape.
#![expect(
    clippy::unwrap_used,
    reason = "strategy helpers build values that are valid by construction"
)]

use agent_protocol::*;
use proptest::prelude::*;

fn text() -> impl Strategy<Value = String> {
    "[a-zA-Z0-9 _.-]{1,40}"
}
fn service() -> impl Strategy<Value = ServiceId> {
    text().prop_map(|s| ServiceId::try_from(s).unwrap())
}
fn instance() -> impl Strategy<Value = InstanceId> {
    text().prop_map(|s| InstanceId::try_from(s).unwrap())
}
fn file() -> impl Strategy<Value = FileId> {
    "[a-z0-9_-]{1,40}\\.rpt".prop_map(|s| FileId::try_from(s).unwrap())
}
fn time() -> impl Strategy<Value = UnixMillis> {
    any::<i64>().prop_map(UnixMillis::new)
}
fn actor() -> impl Strategy<Value = Actor> {
    (text(), text()).prop_map(|(a, d)| Actor {
        account_id: AccountId::try_from(a).unwrap(),
        display_name: DisplayName::try_from(d).unwrap(),
    })
}
fn log_ref() -> impl Strategy<Value = LogRef> {
    (
        service(),
        prop_oneof![Just(LogKind::Rpt), Just(LogKind::Console)],
        file(),
    )
        .prop_map(|(service, kind, file)| LogRef {
            service,
            kind,
            file,
        })
}
fn severity() -> impl Strategy<Value = Severity> {
    prop_oneof![
        Just(Severity::Error),
        Just(Severity::Warning),
        Just(Severity::Info),
        Just(Severity::Noise)
    ]
}
fn filter() -> impl Strategy<Value = Filter> {
    (
        prop::collection::vec(severity(), 0..3),
        prop::collection::vec(any::<u32>().prop_map(GroupId::new), 0..3),
        prop::option::of(time()),
        prop::option::of(time()),
    )
        .prop_map(|(severities, groups, from, to)| Filter {
            severities,
            groups,
            from,
            to,
        })
}
fn page() -> impl Strategy<Value = Page> {
    (prop::option::of(any::<u64>()), 1u32..=500).prop_map(|(cursor, limit)| Page {
        cursor,
        limit: PageLimit::try_from(limit).unwrap(),
    })
}
fn action() -> impl Strategy<Value = Action> {
    prop_oneof![
        Just(Action::Start),
        Just(Action::Stop),
        Just(Action::Restart)
    ]
}
fn direction() -> impl Strategy<Value = Direction> {
    prop_oneof![Just(Direction::Forward), Just(Direction::Backward)]
}
fn anchor() -> impl Strategy<Value = Anchor> {
    prop_oneof![
        any::<u64>().prop_map(|index| Anchor::Index { index }),
        time().prop_map(|at| Anchor::Time { at }),
    ]
}
fn milestone() -> impl Strategy<Value = Milestone> {
    prop_oneof![
        Just(Milestone::ServerStart),
        Just(Milestone::Listening),
        Just(Milestone::InBrowser),
        Just(Milestone::MissionLoaded),
        Just(Milestone::CleanShutdown),
    ]
}
fn request() -> impl Strategy<Value = Request> {
    prop_oneof![
        Just(Request::Snapshot),
        (service(), action()).prop_map(|(service, action)| Request::Control { service, action }),
        instance().prop_map(|instance| Request::RestartInstance { instance }),
        service().prop_map(|service| Request::ListLogs { service }),
        (log_ref(), filter()).prop_map(|(log, filter)| Request::Problems { log, filter }),
        (
            log_ref(),
            filter(),
            page(),
            direction(),
            prop::option::of(anchor()),
            any::<u32>()
        )
            .prop_map(
                |(log, filter, page, direction, anchor, before)| Request::Timeline {
                    log,
                    filter,
                    page,
                    direction,
                    anchor,
                    before
                }
            ),
        (log_ref(), any::<u64>(), any::<u64>(), page()).prop_map(|(log, from, to, page)| {
            Request::Entries {
                log,
                from,
                to,
                page,
            }
        }),
        log_ref().prop_map(|log| Request::Milestones { log }),
        (log_ref(), text(), any::<bool>(), filter(), page()).prop_map(
            |(log, pattern, regex, filter, page)| Request::Search {
                log,
                query: SearchQuery { pattern, regex },
                filter,
                page
            }
        ),
        (log_ref(), any::<u64>(), any::<u32>()).prop_map(|(log, offset, len)| Request::Raw {
            log,
            offset,
            len
        }),
        log_ref().prop_map(|log| Request::Tail { log }),
    ]
}
fn entry() -> impl Strategy<Value = Entry> {
    (
        any::<u64>(),
        prop::option::of(time()),
        any::<u32>(),
        severity(),
        text(),
    )
        .prop_map(|(index, at, group, severity, text)| Entry {
            index,
            at,
            group: GroupId::new(group),
            severity,
            text,
        })
}
fn status() -> impl Strategy<Value = ServiceStatus> {
    (
        service(),
        instance(),
        prop_oneof![
            Just(RunState::Server(ServiceState::InBrowser)),
            Just(RunState::Hc(HcState::GhostSuspected))
        ],
        time(),
        prop::option::of(any::<u32>()),
    )
        .prop_map(
            |(service, instance, state, since, game_pid)| ServiceStatus {
                service,
                instance,
                role: match state {
                    RunState::Server(_) => ServiceRole::Server,
                    RunState::Hc(_) => ServiceRole::HeadlessClient,
                },
                state,
                since,
                game_pid,
            },
        )
}
fn response() -> impl Strategy<Value = Response> {
    prop_oneof![
        Just(Response::ControlAccepted),
        any::<u16>().prop_map(|port| Response::ControlRejected {
            error: ControlError::PortInUse { port }
        }),
        prop::collection::vec(entry(), 0..4).prop_map(|entries| Response::Expanded {
            entries,
            next: None
        }),
        (any::<u32>(), text(), any::<u64>()).prop_map(|(id, template, count)| {
            Response::Problems {
                groups: vec![PatternGroup {
                    id: GroupId::new(id),
                    template,
                    severity: Severity::Error,
                    count,
                    first: None,
                    last: None,
                    first_index: Some(count),
                    last_index: None,
                    buckets: vec![1, 2, 3],
                    samples: vec![],
                    values: vec![],
                }],
                omitted: count % 7,
            }
        }),
        Just(Response::LogError {
            error: LogError::FileGone
        }),
        Just(Response::LogError {
            error: LogError::Unreadable
        }),
        (
            prop::collection::vec(
                (milestone(), any::<u64>(), prop::option::of(time())).prop_map(
                    |(milestone, index, at)| MilestoneMark {
                        milestone,
                        index,
                        at
                    }
                ),
                0..4
            ),
            any::<u64>(),
        )
            .prop_map(|(marks, omitted)| Response::Milestones { marks, omitted }),
        (
            prop::collection::vec(
                (text(), severity(), any::<u64>()).prop_map(|(t, severity, n)| {
                    TimelineRow::Folded {
                        group: GroupId::new(1),
                        count: n,
                        first_index: 0,
                        last_index: n,
                        first: None,
                        last: None,
                        template: Some(t),
                        severity: Some(severity),
                    }
                }),
                0..3
            ),
            prop::option::of(any::<u64>()),
            prop::option::of(any::<u64>()),
            prop::option::of((any::<u64>(), any::<u64>())),
            prop::option::of(any::<u32>())
        )
            .prop_map(
                |(rows, next, prev, bounds, anchor_row)| Response::Timeline {
                    page: TimelinePage {
                        rows,
                        next,
                        prev,
                        bounds,
                        anchor_row
                    }
                }
            ),
        (any::<u64>(), prop::option::of(any::<u64>())).prop_map(|(s, from)| Response::Tailing {
            subscription: SubscriptionId::new(s),
            from
        }),
        Just(Response::Unsupported),
    ]
}
fn step() -> impl Strategy<Value = OperationStep> {
    prop_oneof![
        service().prop_map(|service| OperationStep::Stop { service }),
        any::<u16>().prop_map(|port| OperationStep::CheckPort { port }),
        service().prop_map(|service| OperationStep::Start { service }),
        service().prop_map(|service| OperationStep::WaitListening { service }),
    ]
}
fn finished() -> impl Strategy<Value = Push> {
    (
        prop_oneof![
            Just(OperationAction::Start),
            Just(OperationAction::Stop),
            Just(OperationAction::Restart),
            Just(OperationAction::RestartInstance),
        ],
        prop_oneof![
            service().prop_map(|service| Target::Service { service }),
            instance().prop_map(|instance| Target::Instance { instance }),
        ],
        actor(),
        prop_oneof![
            Just(OperationResult::Succeeded),
            (step(), text()).prop_map(|(step, message)| OperationResult::Failed {
                step,
                error: ControlError::Failed { message }
            }),
        ],
    )
        .prop_map(|(action, target, actor, result)| Push::OperationFinished {
            action,
            target,
            actor,
            result,
        })
}
fn a2s_changed() -> impl Strategy<Value = Push> {
    (
        instance(),
        prop::option::of(
            (text(), text(), text(), any::<u16>(), any::<u16>()).prop_map(
                |(name, map, mission, players, max_players)| A2sInfo {
                    name,
                    map,
                    mission,
                    players,
                    max_players,
                },
            ),
        ),
    )
        .prop_map(|(instance, a2s)| Push::A2sChanged { instance, a2s })
}
fn frame() -> impl Strategy<Value = Frame> {
    prop_oneof![
        any::<[u8; 32]>().prop_map(|n| Frame::Challenge {
            version: ProtocolVersion::CURRENT,
            nonce: Nonce::new(n)
        }),
        prop::collection::vec(any::<u8>(), 64).prop_map(|s| Frame::ChallengeResponse {
            signature: Signature::new(s.try_into().unwrap())
        }),
        (any::<u64>(), actor(), request()).prop_map(|(id, actor, body)| Frame::Request {
            id: RequestId::new(id),
            actor,
            body
        }),
        (any::<u64>(), response()).prop_map(|(id, body)| Frame::Response {
            id: RequestId::new(id),
            body
        }),
        status().prop_map(|status| Frame::Push {
            body: Push::StateChanged { status }
        }),
        finished().prop_map(|body| Frame::Push { body }),
        a2s_changed().prop_map(|body| Frame::Push { body }),
        (any::<u64>(), prop::collection::vec(entry(), 0..4)).prop_map(|(s, entries)| {
            Frame::Push {
                body: Push::Tail {
                    subscription: SubscriptionId::new(s),
                    entries,
                },
            }
        }),
    ]
}

proptest! {
    #[test]
    fn every_frame_round_trips(f in frame()) {
        prop_assert_eq!(decode(&encode(&f)).unwrap(), f);
    }
}

#[test]
fn request_wire_shape_is_pinned() {
    let f = Frame::Request {
        id: RequestId::new(7),
        actor: Actor {
            account_id: AccountId::try_from("u1").unwrap(),
            display_name: DisplayName::try_from("Hapo").unwrap(),
        },
        body: Request::Control {
            service: ServiceId::try_from("TSS-HC1").unwrap(),
            action: Action::Start,
        },
    };
    assert_eq!(
        encode(&f),
        r#"{"type":"request","id":7,"actor":{"account_id":"u1","display_name":"Hapo"},"body":{"kind":"control","service":"TSS-HC1","action":"start"}}"#
    );
}

#[test]
fn unknown_request_kind_parses_as_unknown() {
    let text = r#"{"type":"request","id":1,"actor":{"account_id":"u","display_name":"d"},"body":{"kind":"kick_player","player":"x"}}"#;
    let Frame::Request { body, .. } = decode(text).unwrap() else {
        panic!("not a request");
    };
    assert_eq!(body, Request::Unknown);
}

#[test]
fn unknown_push_and_enum_values_parse_as_unknown() {
    let push = decode(r#"{"type":"push","body":{"kind":"metrics","cpu":3}}"#).unwrap();
    assert_eq!(
        push,
        Frame::Push {
            body: Push::Unknown
        }
    );

    let state: ServiceState = serde_json::from_str(r#""hibernating""#).unwrap();
    assert_eq!(state, ServiceState::Unknown);
    let error: ControlError = serde_json::from_str(r#"{"reason":"maintenance"}"#).unwrap();
    assert_eq!(error, ControlError::Unknown);
    let step: OperationStep = serde_json::from_str(r#"{"kind":"reboot_host"}"#).unwrap();
    assert_eq!(step, OperationStep::Unknown);
    let result: OperationResult = serde_json::from_str(r#"{"outcome":"partial"}"#).unwrap();
    assert_eq!(result, OperationResult::Unknown);
    let target: Target = serde_json::from_str(r#"{"kind":"host"}"#).unwrap();
    assert_eq!(target, Target::Unknown);
}

#[test]
fn a2s_info_without_mission_still_parses() {
    let json = r#"{"name":"n","map":"","players":0,"max_players":64}"#;
    let info: A2sInfo = serde_json::from_str(json).unwrap();
    assert_eq!(info.mission, "");
}

#[test]
fn operation_finished_wire_shape_is_pinned() {
    let push = Push::OperationFinished {
        action: OperationAction::RestartInstance,
        target: Target::Instance {
            instance: InstanceId::try_from("tss-combat").unwrap(),
        },
        actor: Actor {
            account_id: AccountId::try_from("u").unwrap(),
            display_name: DisplayName::try_from("d").unwrap(),
        },
        result: OperationResult::Failed {
            step: OperationStep::CheckPort { port: 2330 },
            error: ControlError::PortInUse { port: 2330 },
        },
    };
    assert_eq!(
        serde_json::to_string(&push).unwrap(),
        r#"{"kind":"operation_finished","action":"restart_instance","target":{"kind":"instance","instance":"tss-combat"},"actor":{"account_id":"u","display_name":"d"},"result":{"outcome":"failed","step":{"kind":"check_port","port":2330},"error":{"reason":"port_in_use","port":2330}}}"#
    );
}

#[test]
fn version_is_1_4() {
    assert_eq!(
        ProtocolVersion::CURRENT,
        ProtocolVersion { major: 1, minor: 4 }
    );
    assert_eq!(ProtocolVersion::CURRENT.to_string(), "1.4");
    assert!(ProtocolVersion::CURRENT.compatible(ProtocolVersion { major: 1, minor: 3 }));
}

#[test]
fn timeline_request_from_1_3_parses_forward_without_anchor() {
    let text = r#"{"kind":"timeline","log":{"service":"a","kind":"rpt","file":"x.rpt"},"page":{"limit":50}}"#;
    match serde_json::from_str::<Request>(text).unwrap() {
        Request::Timeline {
            direction,
            anchor,
            before,
            ..
        } => {
            assert_eq!(direction, Direction::Forward);
            assert_eq!(anchor, None);
            assert_eq!(before, 0);
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn folded_row_from_1_3_parses_without_label() {
    let text = r#"{"row":"folded","group":1,"count":3,"first_index":0,"last_index":2}"#;
    match serde_json::from_str::<TimelineRow>(text).unwrap() {
        TimelineRow::Folded {
            template, severity, ..
        } => {
            assert_eq!(template, None);
            assert_eq!(severity, None);
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn pattern_group_from_1_3_parses_without_positions() {
    let text = r#"{"id":1,"template":"t","severity":"error","count":3}"#;
    let group: PatternGroup = serde_json::from_str(text).unwrap();
    assert_eq!((group.first_index, group.last_index), (None, None));
}

#[test]
fn timeline_page_from_1_3_parses_without_navigation() {
    let page: TimelinePage = serde_json::from_str(r#"{"rows":[],"next":4}"#).unwrap();
    assert_eq!(
        (page.prev, page.bounds, page.anchor_row),
        (None, None, None)
    );
}

#[test]
fn tailing_from_1_3_parses_without_from() {
    match serde_json::from_str::<Response>(r#"{"kind":"tailing","subscription":3}"#).unwrap() {
        Response::Tailing { from, .. } => assert_eq!(from, None),
        other => panic!("{other:?}"),
    }
}

#[test]
fn milestones_without_omitted_parse() {
    match serde_json::from_str::<Response>(r#"{"kind":"milestones","marks":[]}"#).unwrap() {
        Response::Milestones { marks, omitted } => assert_eq!((marks.len(), omitted), (0, 0)),
        other => panic!("{other:?}"),
    }
}

#[test]
fn unreadable_round_trips() {
    let json = serde_json::to_string(&LogError::Unreadable).unwrap();
    assert_eq!(json, r#"{"reason":"unreadable"}"#);
    assert_eq!(
        serde_json::from_str::<LogError>(&json).unwrap(),
        LogError::Unreadable
    );
}

#[test]
fn anchor_wire_shape_is_pinned() {
    assert_eq!(
        serde_json::to_string(&Anchor::Index { index: 5 }).unwrap(),
        r#"{"anchor":"index","index":5}"#
    );
    assert_eq!(
        serde_json::to_string(&Direction::Backward).unwrap(),
        r#""backward""#
    );
}

#[test]
fn tail_ended_round_trips() {
    let frame = Frame::Push {
        body: Push::TailEnded {
            subscription: SubscriptionId::new(7),
            reason: TailEnd::Rotated {
                next: FileId::try_from("next.rpt").unwrap(),
            },
        },
    };
    assert_eq!(decode(&encode(&frame)).unwrap(), frame);
    let gone = Push::TailEnded {
        subscription: SubscriptionId::new(1),
        reason: TailEnd::FileGone,
    };
    let json = serde_json::to_string(&gone).unwrap();
    assert_eq!(serde_json::from_str::<Push>(&json).unwrap(), gone);
}

#[test]
fn unknown_tail_end_is_unknown() {
    let end: TailEnd = serde_json::from_str(r#"{"reason":"something_new"}"#).unwrap();
    assert_eq!(end, TailEnd::Unknown);
}

#[test]
fn v1_2_expand_and_raw_decode() {
    let expand = r#"{"kind":"expand","log":{"service":"a","kind":"rpt","file":"x.rpt"},"first_index":3,"page":{"limit":10}}"#;
    match serde_json::from_str::<Request>(expand).unwrap() {
        Request::Expand { last_index, .. } => assert_eq!(last_index, None),
        other => panic!("{other:?}"),
    }
    match serde_json::from_str::<Response>(r#"{"kind":"raw","text":"x","eof":true}"#).unwrap() {
        Response::Raw { next, eof, .. } => assert!(eof && next.is_none()),
        other => panic!("{other:?}"),
    }
    match serde_json::from_str::<Response>(r#"{"kind":"problems","groups":[]}"#).unwrap() {
        Response::Problems { omitted, .. } => assert_eq!(omitted, 0),
        other => panic!("{other:?}"),
    }
}

#[test]
fn indexing_round_trips() {
    let error = LogError::Indexing { percent: 42 };
    let json = serde_json::to_string(&error).unwrap();
    assert_eq!(json, r#"{"reason":"indexing","percent":42}"#);
    assert_eq!(serde_json::from_str::<LogError>(&json).unwrap(), error);
}

#[test]
fn pattern_group_without_values_parses() {
    let text = r#"{"id":1,"template":"Slow network for player name=<*>","severity":"error","count":3,"first":null,"last":null,"buckets":[1,2],"samples":[]}"#;
    let group: PatternGroup = serde_json::from_str(text).unwrap();
    assert_eq!(group.values, vec![]);
}

#[test]
fn pattern_group_values_round_trip() {
    let group = PatternGroup {
        id: GroupId::new(1),
        template: "Slow network for player name=<*>".to_owned(),
        severity: Severity::Error,
        count: 3,
        first: None,
        last: None,
        first_index: None,
        last_index: None,
        buckets: vec![],
        samples: vec![],
        values: vec![PlaceholderValues {
            position: 0,
            top: vec![ValueCount {
                value: "Player1".to_owned(),
                count: 3,
                exact: true,
            }],
        }],
    };
    let text = serde_json::to_string(&group).unwrap();
    assert!(text.contains(
        r#""values":[{"position":0,"top":[{"value":"Player1","count":3,"exact":true}]}]"#
    ));
    assert_eq!(serde_json::from_str::<PatternGroup>(&text).unwrap(), group);
}

#[test]
fn extra_fields_are_ignored() {
    let text = r#"{"type":"request","id":2,"new_top":1,"actor":{"account_id":"u","display_name":"d","roles":["x"]},"body":{"kind":"list_logs","service":"TSS-HC1","since":5}}"#;
    let Frame::Request { body, .. } = decode(text).unwrap() else {
        panic!("not a request");
    };
    assert_eq!(
        body,
        Request::ListLogs {
            service: ServiceId::try_from("TSS-HC1").unwrap()
        }
    );
}

#[test]
fn oversized_frame_is_refused_before_parsing() {
    let text = "x".repeat(MAX_FRAME_BYTES + 1);
    assert_eq!(
        decode(&text),
        Err(DecodeError::TooLarge {
            len: MAX_FRAME_BYTES + 1
        })
    );
}

#[test]
fn invalid_ids_inside_frames_fail() {
    let text = r#"{"type":"request","id":3,"actor":{"account_id":"u","display_name":"d"},"body":{"kind":"tail","log":{"service":"TSS-HC1","kind":"rpt","file":"..\\server.cfg"}}}"#;
    assert!(matches!(decode(text), Err(DecodeError::Invalid(_))));
}

#[test]
fn page_limit_outside_range_fails() {
    assert!(serde_json::from_str::<Page>(r#"{"limit":0}"#).is_err());
    assert!(serde_json::from_str::<Page>(r#"{"limit":501}"#).is_err());
    assert!(serde_json::from_str::<Page>(r#"{"limit":500}"#).is_ok());
}
