mod common;

use std::time::{Duration, Instant};

use common::*;
use luwe_audio_mic_gate::clock::{BoottimeClock, MonotonicClock};
use luwe_audio_mic_gate::config::{GateSpec, SourceGates};
use luwe_audio_mic_gate::gate::GateObservation;
use luwe_audio_mic_gate::grants::{DeviceGrant, GrantRecord, GRANT_RECORD_VERSION};
use luwe_audio_mic_gate::ids::Reference;
use luwe_audio_mic_gate::protocol::{encode_watch, GateState, ParsedWatch};
use luwe_audio_mic_gate::server::ConnectionClose;
use luwe_audio_mic_gate::socket::send_packet;

const WAIT: Duration = Duration::from_secs(3);
const LONG_AGE_NS: u64 = 2_000_000_000;
const FAST_REFRESH_NS: u64 = 40_000_000;

fn single_gate_sources() -> Vec<SourceGates> {
    vec![source_gates(SOURCE_HEX, vec![sysfs_gate("a")])]
}

fn open_grants() -> GrantRecord {
    standard_grant()
}

fn deployment(label: &str, sources: Vec<SourceGates>, grants: GrantRecord) -> TestDeployment {
    TestDeployment::new(label, sources, grants, LONG_AGE_NS, FAST_REFRESH_NS)
}

#[test]
fn subscription_publishes_initial_readback_then_refreshes_and_tracks_changes() {
    let deployment = deployment("basic", single_gate_sources(), open_grants());
    let gate_spec = sysfs_gate("a");
    let connection = deployment.connect();
    let before_watch = BoottimeClock.now_ns().expect("boottime");
    send_watch(fd_of(&connection), &standard_watch());

    let first = read_state(fd_of(&connection), WAIT);
    assert_eq!(first.sequence, 1);
    assert_eq!(first.state, GateState::Open);
    assert_eq!(first.card, standard_watch().card);
    assert_eq!(first.endpoint, standard_watch().endpoint);
    assert_eq!(first.source, standard_watch().source);
    assert_eq!(
        first.publisher_generation.to_hex(),
        PUBLISHER_GENERATION_HEX
    );
    assert!(first.observed_at_ns >= before_watch);
    assert!(first.observed_at_ns <= BoottimeClock.now_ns().expect("boottime"));

    let second = read_state(fd_of(&connection), WAIT);
    assert_eq!(second.sequence, 2);
    assert_eq!(second.state, GateState::Open);
    assert!(second.observed_at_ns >= first.observed_at_ns);
    assert!(
        deployment.gate.read_count() >= 2,
        "refresh must re-read the gate instead of re-timestamping a cached value"
    );

    deployment.gate.set(&gate_spec, GateObservation::Blocked);
    let mut sequence = second.sequence;
    let blocked = loop {
        let state = read_state(fd_of(&connection), WAIT);
        assert_eq!(state.sequence, sequence + 1);
        assert!(state.observed_at_ns >= second.observed_at_ns);
        sequence = state.sequence;
        if state.state == GateState::Blocked {
            break state;
        }
    };
    assert_eq!(blocked.state, GateState::Blocked);

    deployment.gate.set(&gate_spec, GateObservation::Open);
    let reopened = loop {
        let state = read_state(fd_of(&connection), WAIT);
        assert_eq!(state.sequence, sequence + 1);
        sequence = state.sequence;
        if state.state == GateState::Open {
            break state;
        }
    };
    assert_eq!(reopened.state, GateState::Open);
}

#[test]
fn sequence_restarts_at_one_for_each_new_connection() {
    let deployment = deployment("restart-seq", single_gate_sources(), open_grants());
    let first_connection = deployment.connect();
    send_watch(fd_of(&first_connection), &standard_watch());
    let first = read_state(fd_of(&first_connection), WAIT);
    assert_eq!(first.sequence, 1);
    let second = read_state(fd_of(&first_connection), WAIT);
    assert_eq!(second.sequence, 2);
    drop(first_connection);

    let second_connection = deployment.connect();
    send_watch(fd_of(&second_connection), &standard_watch());
    let restarted = read_state(fd_of(&second_connection), WAIT);
    assert_eq!(restarted.sequence, 1);
}

#[test]
fn unmatched_targets_close_without_publishing_evidence() {
    let deployment = deployment("unmatched", single_gate_sources(), open_grants());
    let cases = vec![
        watch_for(CARD_GENERATION, ENDPOINT_GENERATION2, SOURCE_HEX),
        watch_for(CARD_GENERATION2, ENDPOINT_GENERATION, SOURCE_HEX),
        watch_for(CARD_GENERATION, ENDPOINT_GENERATION, OTHER_SOURCE_HEX),
        ParsedWatch {
            card: standard_watch().card,
            endpoint: Reference::capture_endpoint(
                id(OTHER_ENDPOINT_ID),
                id(OTHER_ENDPOINT_GENERATION),
            ),
            source: id(SOURCE_HEX),
        },
    ];
    for watch in cases {
        let connection = deployment.connect();
        send_watch(fd_of(&connection), &watch);
        drain_until_closed_without_packet(fd_of(&connection), WAIT);
    }
}

#[test]
fn non_128_bit_references_never_obtain_evidence() {
    let deployment = deployment("refs", single_gate_sources(), open_grants());
    let valid: serde_json::Value =
        serde_json::from_slice(&encode_watch(&standard_watch())).expect("watch json");
    let mut legacy_card = valid.clone();
    legacy_card["card"]["id"] = serde_json::Value::String("card-58".into());
    let mut legacy_generation = valid.clone();
    legacy_generation["endpoint"]["generation"] = serde_json::Value::String("pw-62-5-p1".into());
    let mut uppercase = valid;
    uppercase["card"]["id"] = serde_json::Value::String("A".repeat(32));
    for value in [legacy_card, legacy_generation, uppercase] {
        let connection = deployment.connect();
        send_packet(
            fd_of(&connection),
            &serde_json::to_vec(&value).expect("json"),
        )
        .expect("send watch");
        drain_until_closed_without_packet(fd_of(&connection), WAIT);
    }
}

#[test]
fn empty_source_wiring_or_empty_grants_close_every_watch_fail_closed() {
    let no_wiring = deployment("unwired", Vec::new(), open_grants());
    let connection = no_wiring.connect();
    send_watch(fd_of(&connection), &standard_watch());
    drain_until_closed_without_packet(fd_of(&connection), WAIT);

    let no_grants = deployment(
        "no-grants",
        single_gate_sources(),
        GrantRecord {
            v: GRANT_RECORD_VERSION,
            grants: vec![],
        },
    );
    let connection = no_grants.connect();
    send_watch(fd_of(&connection), &standard_watch());
    drain_until_closed_without_packet(fd_of(&connection), WAIT);
}

#[test]
fn unwired_none_gate_publishes_only_unknown_and_never_claims_open() {
    let sources = vec![source_gates(SOURCE_HEX, vec![GateSpec::None])];
    let deployment = deployment("none-gate", sources, open_grants());
    let connection = deployment.connect();
    send_watch(fd_of(&connection), &standard_watch());
    let first = read_state(fd_of(&connection), WAIT);
    assert_eq!(first.sequence, 1);
    assert_eq!(first.state, GateState::Unknown);
    for expected in 2..=5 {
        let next = read_state(fd_of(&connection), WAIT);
        assert_eq!(next.sequence, expected);
        assert_eq!(next.state, GateState::Unknown);
    }
}

#[test]
fn multiple_gates_aggregate_blocked_unknown_and_open() {
    let sources = vec![source_gates(
        SOURCE_HEX,
        vec![sysfs_gate("a"), sysfs_gate("b")],
    )];
    let deployment = deployment("aggregate", sources, open_grants());
    let gate_a = sysfs_gate("a");
    let gate_b = sysfs_gate("b");
    let connection = deployment.connect();
    send_watch(fd_of(&connection), &standard_watch());
    assert_eq!(read_state(fd_of(&connection), WAIT).state, GateState::Open);

    deployment.gate.set(&gate_b, GateObservation::Blocked);
    assert_eq!(
        wait_for_state(fd_of(&connection), GateState::Blocked),
        GateState::Blocked
    );

    deployment.gate.set(&gate_b, GateObservation::Open);
    deployment.gate.set(&gate_a, GateObservation::Unreadable);
    assert_eq!(
        wait_for_state(fd_of(&connection), GateState::Unknown),
        GateState::Unknown
    );

    deployment.gate.set(&gate_a, GateObservation::Open);
    assert_eq!(
        wait_for_state(fd_of(&connection), GateState::Open),
        GateState::Open
    );
}

#[test]
fn endpoints_on_the_same_card_follow_their_own_physical_gates() {
    let sources = vec![
        source_gates(SOURCE_HEX, vec![sysfs_gate("a")]),
        source_gates(OTHER_SOURCE_HEX, vec![sysfs_gate("b")]),
    ];
    let grants = GrantRecord {
        v: GRANT_RECORD_VERSION,
        grants: vec![
            device_grant(
                GRANT_HEX,
                SOURCE_HEX,
                CARD_GENERATION,
                vec![(ENDPOINT_ID, ENDPOINT_GENERATION)],
            ),
            device_grant(
                GRANT2_HEX,
                OTHER_SOURCE_HEX,
                CARD_GENERATION,
                vec![(OTHER_ENDPOINT_ID, OTHER_ENDPOINT_GENERATION)],
            ),
        ],
    };
    let deployment = deployment("same-card", sources, grants);
    deployment
        .gate
        .set(&sysfs_gate("a"), GateObservation::Blocked);
    let first_connection = deployment.connect();
    let second_connection = deployment.connect();
    send_watch(fd_of(&first_connection), &standard_watch());
    send_watch(fd_of(&second_connection), &other_endpoint_watch());
    let first = read_state(fd_of(&first_connection), WAIT);
    let second = read_state(fd_of(&second_connection), WAIT);
    assert_eq!(first.endpoint.id, id(ENDPOINT_ID));
    assert_eq!(first.state, GateState::Blocked);
    assert_eq!(second.endpoint.id, id(OTHER_ENDPOINT_ID));
    assert_eq!(second.state, GateState::Open);
}

#[test]
fn one_physical_switch_publishes_for_every_covered_endpoint() {
    let sources = vec![source_gates(SOURCE_HEX, vec![sysfs_gate("shared")])];
    let grants = GrantRecord {
        v: GRANT_RECORD_VERSION,
        grants: vec![device_grant(
            GRANT_HEX,
            SOURCE_HEX,
            CARD_GENERATION,
            vec![
                (ENDPOINT_ID, ENDPOINT_GENERATION),
                (OTHER_ENDPOINT_ID, OTHER_ENDPOINT_GENERATION),
            ],
        )],
    };
    let deployment = deployment("shared-switch", sources, grants);
    let mut second_watch = standard_watch();
    second_watch.endpoint =
        Reference::capture_endpoint(id(OTHER_ENDPOINT_ID), id(OTHER_ENDPOINT_GENERATION));
    let first_connection = deployment.connect();
    let second_connection = deployment.connect();
    send_watch(fd_of(&first_connection), &standard_watch());
    send_watch(fd_of(&second_connection), &second_watch);
    assert_eq!(
        read_state(fd_of(&first_connection), WAIT).state,
        GateState::Open
    );
    assert_eq!(
        read_state(fd_of(&second_connection), WAIT).state,
        GateState::Open
    );

    deployment
        .gate
        .set(&sysfs_gate("shared"), GateObservation::Blocked);
    assert_eq!(
        wait_for_state(fd_of(&first_connection), GateState::Blocked),
        GateState::Blocked
    );
    assert_eq!(
        wait_for_state(fd_of(&second_connection), GateState::Blocked),
        GateState::Blocked
    );
}

#[test]
fn malformed_watch_attached_fd_and_second_packet_close_without_evidence_or_leaks() {
    let deployment = deployment("malformed", single_gate_sources(), open_grants());

    let bad_json = deployment.connect();
    send_packet(fd_of(&bad_json), b"{\"v\":1,\"op\":\"watch\"}").expect("send malformed");
    drain_until_closed_without_packet(fd_of(&bad_json), WAIT);

    let wrong_op = deployment.connect();
    send_packet(fd_of(&wrong_op), b"{\"v\":1,\"op\":\"open\",\"card\":{},\"endpoint\":{},\"source\":\"00112233445566778899aabbccddeeff\"}")
        .expect("send wrong op");
    drain_until_closed_without_packet(fd_of(&wrong_op), WAIT);

    let pipe = create_pipe();
    let inode = pipe_inode(pipe[0]);
    let baseline = open_descriptors_for_pipe(inode);
    assert_eq!(baseline, 2);
    let with_fd = deployment.connect();
    raw_send_fd(
        fd_of(&with_fd),
        &encode_watch(&standard_watch()),
        Some(pipe[0]),
    );
    drain_until_closed_without_packet(fd_of(&with_fd), WAIT);
    assert_eq!(
        open_descriptors_for_pipe(inode),
        baseline,
        "publisher retained a descriptor delivered by a rejected packet"
    );
    close_raw(pipe[0]);
    close_raw(pipe[1]);

    let second_packet = deployment.connect();
    send_watch(fd_of(&second_packet), &standard_watch());
    let _ = read_state(fd_of(&second_packet), WAIT);
    send_watch(fd_of(&second_packet), &standard_watch());
    drain_until_closed(fd_of(&second_packet), WAIT);
}

#[test]
fn grant_revocation_stops_old_evidence_even_when_static_config_and_gate_stay_open() {
    let deployment = deployment("grant-revoked", single_gate_sources(), open_grants());
    let connection = deployment.connect();
    send_watch(fd_of(&connection), &standard_watch());
    let first = read_state(fd_of(&connection), WAIT);
    assert_eq!(first.state, GateState::Open);
    let second = read_state(fd_of(&connection), WAIT);
    assert_eq!(second.state, GateState::Open);

    // Static deployment config and the physical gate remain untouched and open.
    deployment.write_grants(&GrantRecord {
        v: GRANT_RECORD_VERSION,
        grants: vec![],
    });
    drain_until_closed(fd_of(&connection), WAIT);
    let closed = deployment
        .recorder
        .wait_for(
            |event| {
                matches!(
                    event,
                    ObservedEvent::Closed {
                        reason: ConnectionClose::GrantsChanged,
                        ..
                    }
                )
            },
            WAIT,
        )
        .expect("grant removal closes the old subscription");
    let _ = closed;
    let events_after_close = deployment.recorder.events();
    let close_index = events_after_close
        .iter()
        .position(|event| {
            matches!(
                event,
                ObservedEvent::Closed {
                    reason: ConnectionClose::GrantsChanged,
                    ..
                }
            )
        })
        .expect("close event");
    std::thread::sleep(Duration::from_millis(150));
    let later_events = deployment.recorder.events();
    assert!(
        later_events[close_index + 1..]
            .iter()
            .all(|event| !matches!(event, ObservedEvent::Published { .. })),
        "publisher refreshed old evidence after the current grant was withdrawn"
    );

    let stale_connection = deployment.connect();
    send_watch(fd_of(&stale_connection), &standard_watch());
    drain_until_closed_without_packet(fd_of(&stale_connection), WAIT);

    // New generation appears in the protected grant record only; static config
    // and gate wiring stay unchanged.
    deployment.write_grants(&GrantRecord {
        v: GRANT_RECORD_VERSION,
        grants: vec![DeviceGrant {
            grant: id(GRANT2_HEX),
            source: id(SOURCE_HEX),
            card: Reference::audio_card(id(CARD_ID), id(CARD_GENERATION2)),
            endpoints: vec![Reference::capture_endpoint(
                id(ENDPOINT_ID),
                id(ENDPOINT_GENERATION2),
            )],
        }],
    });
    let current_watch = watch_for(CARD_GENERATION2, ENDPOINT_GENERATION2, SOURCE_HEX);
    let current_connection = deployment.connect();
    send_watch(fd_of(&current_connection), &current_watch);
    let current = read_state(fd_of(&current_connection), WAIT);
    assert_eq!(current.sequence, 1);
    assert_eq!(current.state, GateState::Open);
    assert_eq!(current.endpoint.generation, id(ENDPOINT_GENERATION2));
}

#[test]
fn missing_or_invalid_grant_record_closes_evidence_until_a_current_record_returns() {
    let deployment = deployment("grant-missing", single_gate_sources(), open_grants());
    let connection = deployment.connect();
    send_watch(fd_of(&connection), &standard_watch());
    let _ = read_state(fd_of(&connection), WAIT);

    std::fs::remove_file(&deployment.grants_path).expect("remove grants");
    let closed = deployment
        .recorder
        .wait_for(
            |event| {
                matches!(
                    event,
                    ObservedEvent::Closed {
                        reason: ConnectionClose::GrantsUnavailable,
                        ..
                    }
                )
            },
            WAIT,
        )
        .expect("missing grant record closes subscription");
    let _ = closed;
    drain_until_closed(fd_of(&connection), WAIT);

    let unwired_connection = deployment.connect();
    send_watch(fd_of(&unwired_connection), &standard_watch());
    drain_until_closed_without_packet(fd_of(&unwired_connection), WAIT);

    deployment.write_grants(&open_grants());
    let current_connection = deployment.connect();
    send_watch(fd_of(&current_connection), &standard_watch());
    let current = read_state(fd_of(&current_connection), WAIT);
    assert_eq!(current.sequence, 1);
    assert_eq!(current.state, GateState::Open);
}

#[test]
fn config_change_closes_active_subscription_and_requires_new_watch() {
    let deployment = deployment("config-change", single_gate_sources(), open_grants());
    let connection = deployment.connect();
    send_watch(fd_of(&connection), &standard_watch());
    let first = read_state(fd_of(&connection), WAIT);
    assert_eq!(first.sequence, 1);

    deployment.gate.set(&sysfs_gate("b"), GateObservation::Open);
    let mut updated = deployment.config.clone();
    updated.sources = vec![source_gates(SOURCE_HEX, vec![sysfs_gate("b")])];
    deployment.write_config(&updated);

    drain_until_closed(fd_of(&connection), WAIT);
    assert!(deployment
        .recorder
        .wait_for(
            |event| matches!(
                event,
                ObservedEvent::Closed {
                    reason: ConnectionClose::ConfigChanged,
                    ..
                }
            ),
            WAIT
        )
        .is_some());

    let current_connection = deployment.connect();
    send_watch(fd_of(&current_connection), &standard_watch());
    let current = read_state(fd_of(&current_connection), WAIT);
    assert_eq!(current.sequence, 1);
    assert_eq!(current.state, GateState::Open);
}

#[test]
fn wrong_consumer_uid_closes_before_any_evidence() {
    let dir = std::env::temp_dir().join(unique_name("luwe-mg-wrong-uid"));
    std::fs::create_dir_all(&dir).expect("dir");
    let socket_path = dir.join("control.sock");
    let grants_path = dir.join("grants.json");
    let mut config = standard_config(
        &socket_path,
        &grants_path,
        single_gate_sources(),
        LONG_AGE_NS,
        FAST_REFRESH_NS,
    );
    config.consumer.uid = current_uid() + 555;
    let deployment = TestDeployment::from_config_and_grants(&dir, config, open_grants());
    let connection = deployment.connect();
    send_watch(fd_of(&connection), &standard_watch());
    drain_until_closed_without_packet(fd_of(&connection), WAIT);
}

#[test]
fn consumer_main_pid_mismatch_closes_before_any_evidence() {
    let deployment = deployment("wrong-pid", single_gate_sources(), open_grants());
    deployment.manager.set_active(
        CONSUMER_UNIT,
        CONSUMER_GENERATION_HEX,
        std::process::id() + 1,
    );
    let connection = deployment.connect();
    send_watch(fd_of(&connection), &standard_watch());
    drain_until_closed_without_packet(fd_of(&connection), WAIT);
}

#[test]
fn consumer_instance_change_closes_the_subscription_until_resubscribed() {
    let deployment = deployment("consumer-change", single_gate_sources(), open_grants());
    let connection = deployment.connect();
    send_watch(fd_of(&connection), &standard_watch());
    let first = read_state(fd_of(&connection), WAIT);
    assert_eq!(first.sequence, 1);

    deployment
        .manager
        .set_active(CONSUMER_UNIT, CONSUMER_GENERATION2_HEX, std::process::id());
    drain_until_closed(fd_of(&connection), WAIT);

    let next_connection = deployment.connect();
    send_watch(fd_of(&next_connection), &standard_watch());
    let state = read_state(fd_of(&next_connection), WAIT);
    assert_eq!(state.sequence, 1);
    assert_eq!(state.state, GateState::Open);
}

#[test]
fn consumer_process_exit_closes_subscription_and_new_instance_resubscribes() {
    let deployment = deployment("consumer-exit", single_gate_sources(), open_grants());

    let mut first_process = spawn_watcher_after_delay(&deployment, &standard_watch(), "0.2");
    let first_pid = first_process.id();
    deployment
        .manager
        .set_active(CONSUMER_UNIT, CONSUMER_GENERATION_HEX, first_pid);
    let first_packet = read_watcher_state(&mut first_process, WAIT);
    assert_eq!(first_packet.sequence, 1);
    assert_eq!(first_packet.state, GateState::Open);
    assert!(deployment
        .recorder
        .wait_for(
            |event| matches!(
                event,
                ObservedEvent::Published { peer, .. } if peer.pid == first_pid
            ),
            WAIT
        )
        .is_some());

    first_process.kill().expect("kill first consumer");
    let _ = first_process.wait();
    let closed = deployment
        .recorder
        .wait_for(
            |event| {
                matches!(
                    event,
                    ObservedEvent::Closed {
                        peer,
                        reason: ConnectionClose::ConsumerProcessExited,
                        ..
                    } if peer.pid == first_pid
                )
            },
            WAIT,
        )
        .unwrap_or_else(|| {
            panic!(
                "consumer process exit closes its subscription; events={:?}",
                deployment.recorder.events()
            )
        });
    let _ = closed;
    let events = deployment.recorder.events();
    let close_index = events
        .iter()
        .position(|event| {
            matches!(
                event,
                ObservedEvent::Closed {
                    peer,
                    reason: ConnectionClose::ConsumerProcessExited,
                    ..
                } if peer.pid == first_pid
            )
        })
        .expect("close event index");
    std::thread::sleep(Duration::from_millis(150));
    assert!(
        deployment.recorder.events()[close_index + 1..]
            .iter()
            .all(|event| !matches!(
                event,
                ObservedEvent::Published { peer, .. } if peer.pid == first_pid
            )),
        "publisher kept emitting evidence for the exited process"
    );

    let mut second_process = spawn_watcher_after_delay(&deployment, &standard_watch(), "0.2");
    let second_pid = second_process.id();
    deployment
        .manager
        .set_active(CONSUMER_UNIT, CONSUMER_GENERATION2_HEX, second_pid);
    let second_packet = read_watcher_state(&mut second_process, WAIT);
    assert_eq!(second_packet.sequence, 1);
    assert_eq!(second_packet.state, GateState::Open);
    second_process.kill().expect("kill second consumer");
    let _ = second_process.wait();
}

#[test]
fn authority_instance_change_fails_closed_and_stops_the_daemon() {
    let deployment = deployment("authority-change", single_gate_sources(), open_grants());
    let connection = deployment.connect();
    send_watch(fd_of(&connection), &standard_watch());
    let _ = read_state(fd_of(&connection), WAIT);

    deployment.manager.set_active(
        AUTHORITY_UNIT,
        "abcdef0123456789abcdef0123456789",
        AUTHORITY_PID,
    );
    drain_until_closed(fd_of(&connection), WAIT);
    let result = deployment.stop();
    assert!(
        result.is_err(),
        "authority instance change must terminate fail-closed"
    );
}

fn wait_for_state(fd: i32, wanted: GateState) -> GateState {
    let deadline = Instant::now() + WAIT;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        assert!(
            !remaining.is_zero(),
            "timed out waiting for state {wanted:?}"
        );
        let state = read_state(fd, remaining.max(Duration::from_millis(1)));
        if state.state == wanted {
            return state.state;
        }
    }
}
