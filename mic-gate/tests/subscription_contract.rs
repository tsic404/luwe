mod common;

use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use common::*;
use luwe_audio_mic_gate::clock::MonotonicClock;
use luwe_audio_mic_gate::config::{DeploymentConfig, GateSpec, SourceGates};
use luwe_audio_mic_gate::gate::{GateObservation, PhysicalGate};
use luwe_audio_mic_gate::grants::{GrantRecord, GRANT_RECORD_VERSION};
use luwe_audio_mic_gate::protocol::GateState;
use luwe_audio_mic_gate::subscription::{
    observe_gates, resolve_endpoint_gates, CloseReason, Subscription, SubscriptionLimits,
    SubscriptionStep,
};

struct StepClock {
    now: AtomicU64,
    step_ns: u64,
}

impl StepClock {
    fn new(start: u64, step_ns: u64) -> Self {
        Self {
            now: AtomicU64::new(start),
            step_ns,
        }
    }

    fn read_time(&self) -> u64 {
        self.now.fetch_add(self.step_ns, Ordering::SeqCst)
    }
}

impl MonotonicClock for StepClock {
    fn now_ns(&self) -> Option<u64> {
        Some(self.read_time())
    }
}

struct CountingGate {
    observation: std::sync::Mutex<GateObservation>,
    reads: AtomicU64,
}

impl CountingGate {
    fn new(observation: GateObservation) -> Self {
        Self {
            observation: std::sync::Mutex::new(observation),
            reads: AtomicU64::new(0),
        }
    }

    fn set(&self, observation: GateObservation) {
        *self.observation.lock().expect("gate lock") = observation;
    }

    fn reads(&self) -> u64 {
        self.reads.load(Ordering::SeqCst)
    }
}

impl PhysicalGate for CountingGate {
    fn read(&self, _spec: &GateSpec) -> GateObservation {
        self.reads.fetch_add(1, Ordering::SeqCst);
        *self.observation.lock().expect("gate lock")
    }
}

fn config_with(sources: Vec<SourceGates>) -> DeploymentConfig {
    let mut config = standard_config(
        Path::new("/run/luwe/audio-mic-gate/control.sock"),
        Path::new("/etc/luwe/audio-mic-gate/grants.json"),
        sources,
        1_000,
        400,
    );
    config.publisher.uid = 1001;
    config.consumer.uid = 1002;
    config
}

#[test]
fn observe_gates_samples_before_and_after_a_fresh_read() {
    let gate = CountingGate::new(GateObservation::Open);
    let clock = StepClock::new(1_000, 25);
    let observation = observe_gates(&[sysfs_gate("a")], &gate, &clock).expect("observation");
    assert_eq!(observation.observed_at_ns, 1_000);
    assert_eq!(observation.observed_finished_ns, 1_025);
    assert_eq!(observation.state, GateState::Open);
    assert_eq!(gate.reads(), 1);
}

#[test]
fn slow_readback_past_max_age_is_rejected_before_publishing() {
    let gate = CountingGate::new(GateObservation::Open);
    let clock = StepClock::new(500, 1_200);
    let observation = observe_gates(&[sysfs_gate("a")], &gate, &clock).expect("observation");
    let result = Subscription::begin(
        standard_watch(),
        SubscriptionLimits {
            max_age_ns: 1_000,
            refresh_ns: 400,
        },
        id(PUBLISHER_GENERATION_HEX),
        500,
        observation,
    );
    assert!(matches!(result, Err(CloseReason::EvidenceExpired)));
}

#[test]
fn refresh_uses_a_new_readback_timestamp_instead_of_a_cached_time() {
    let gate = CountingGate::new(GateObservation::Open);
    let clock = StepClock::new(1_000, 10);
    let initial = observe_gates(&[sysfs_gate("a")], &gate, &clock).expect("observation");
    let (mut subscription, first) = Subscription::begin(
        standard_watch(),
        SubscriptionLimits {
            max_age_ns: 1_000,
            refresh_ns: 400,
        },
        id(PUBLISHER_GENERATION_HEX),
        1_000,
        initial,
    )
    .expect("begin");
    assert_eq!(first.sequence, 1);
    assert_eq!(first.observed_at_ns, 1_000);

    let early = observe_gates(&[sysfs_gate("a")], &gate, &clock).expect("observation");
    assert_eq!(
        subscription.advance(early.observed_finished_ns, early),
        SubscriptionStep::Idle
    );
    let refreshed = loop {
        let observation = observe_gates(&[sysfs_gate("a")], &gate, &clock).expect("observation");
        let now = observation.observed_finished_ns;
        match subscription.advance(now, observation) {
            SubscriptionStep::Idle => continue,
            SubscriptionStep::Publish(packet) => break packet,
            SubscriptionStep::Close(reason) => panic!("unexpected close: {reason:?}"),
        }
    };
    assert_eq!(refreshed.sequence, 2);
    assert_eq!(refreshed.state, GateState::Open);
    assert!(refreshed.observed_at_ns > first.observed_at_ns);
    assert!(gate.reads() >= 3);
}

#[test]
fn unreadable_gate_publishes_unknown_immediately_and_recovers_only_with_new_proof() {
    let gate = CountingGate::new(GateObservation::Open);
    let clock = StepClock::new(10_000, 5);
    let initial = observe_gates(&[sysfs_gate("a")], &gate, &clock).expect("observation");
    let (mut subscription, first) = Subscription::begin(
        standard_watch(),
        SubscriptionLimits {
            max_age_ns: 1_000,
            refresh_ns: 400,
        },
        id(PUBLISHER_GENERATION_HEX),
        10_000,
        initial,
    )
    .expect("begin");
    assert_eq!(first.state, GateState::Open);

    gate.set(GateObservation::Unreadable);
    let lost = observe_gates(&[sysfs_gate("a")], &gate, &clock).expect("observation");
    let now = lost.observed_finished_ns;
    let packet = match subscription.advance(now, lost) {
        SubscriptionStep::Publish(packet) => packet,
        other => panic!("expected immediate unknown publication, got {other:?}"),
    };
    assert_eq!(packet.state, GateState::Unknown);
    assert_eq!(packet.sequence, 2);

    gate.set(GateObservation::Open);
    let recovered = observe_gates(&[sysfs_gate("a")], &gate, &clock).expect("observation");
    let now = recovered.observed_finished_ns;
    let packet = match subscription.advance(now, recovered) {
        SubscriptionStep::Publish(packet) => packet,
        other => panic!("expected recovery publication, got {other:?}"),
    };
    assert_eq!(packet.state, GateState::Open);
    assert_eq!(packet.sequence, 3);
    assert!(packet.observed_at_ns > first.observed_at_ns);
}

#[test]
fn resolution_uses_current_grant_and_static_source_wiring_only() {
    let sources = vec![
        source_gates(SOURCE_HEX, vec![sysfs_gate("a"), sysfs_gate("b")]),
        source_gates(OTHER_SOURCE_HEX, vec![sysfs_gate("c")]),
    ];
    let config = config_with(sources);
    config.validate().expect("config");
    let grants = standard_grant();
    let gates = resolve_endpoint_gates(&config, &grants, &standard_watch()).expect("resolved");
    assert_eq!(gates.len(), 2);
    assert!(gates.contains(&sysfs_gate("a")));
    assert!(gates.contains(&sysfs_gate("b")));
    assert!(!gates.contains(&sysfs_gate("c")));

    let mut wrong_source = standard_watch();
    wrong_source.source = id(OTHER_SOURCE_HEX);
    assert!(resolve_endpoint_gates(&config, &grants, &wrong_source).is_none());

    let mut wrong_generation = standard_watch();
    wrong_generation.endpoint.generation = id(ENDPOINT_GENERATION2);
    assert!(resolve_endpoint_gates(&config, &grants, &wrong_generation).is_none());

    let empty_grants = GrantRecord {
        v: GRANT_RECORD_VERSION,
        grants: vec![],
    };
    assert!(resolve_endpoint_gates(&config, &empty_grants, &standard_watch()).is_none());

    let unwired_config = config_with(vec![]);
    assert!(resolve_endpoint_gates(&unwired_config, &grants, &standard_watch()).is_none());
}

#[test]
fn unwired_gate_state_is_unknown_for_a_matched_endpoint() {
    let config = config_with(vec![source_gates(SOURCE_HEX, vec![GateSpec::None])]);
    let grants = standard_grant();
    let gates = resolve_endpoint_gates(&config, &grants, &standard_watch()).expect("resolved");
    let gate = CountingGate::new(GateObservation::Unreadable);
    let clock = StepClock::new(1_000, 1);
    let observation = observe_gates(&gates, &gate, &clock).expect("observation");
    assert_eq!(observation.state, GateState::Unknown);
}
