mod common;

use std::fs;
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::*;
use luwe_audio_mic_gate::backend_channel::{
    parse_backend_reply, BackendReply, MAX_BACKEND_PACKET_BYTES,
};
use luwe_audio_mic_gate::catalog::{
    Candidate, CandidateCard, CandidateHardwareEndpoint, CandidateSoftwareEndpoint,
    CandidateUpstreamInput,
};
use luwe_audio_mic_gate::config::{
    PeerIdentity, ProducerDeploymentConfig, RegistrarDeploymentConfig, SocketConfig,
};
use luwe_audio_mic_gate::device_grants::{
    DeviceGrant, DeviceGrantRecord, DeviceInput, InputCapability, ProtectedFileDeviceGrants,
};
use luwe_audio_mic_gate::graph_bindings::load_protected_graph_bindings;
use luwe_audio_mic_gate::graph_change::{
    apply_managed_graph_change, run_managed_graph_change_entry, ChangeGateClient,
};
use luwe_audio_mic_gate::graph_producer::{
    proc_backend_opened_devices, BackendAuthorization, GraphProducer, KernelDeviceIdentity,
    ProducerError, ProducerIdentity, StreamOpenProof, StreamProofContext,
};
use luwe_audio_mic_gate::ids::{OsIdGenerator, Reference};
use luwe_audio_mic_gate::registrar::{GraphRegistrar, RegistrarDeps, RegistrarIdentity};
use luwe_audio_mic_gate::socket::{
    connect_seqpacket, enable_passcred, poll_fds, recv_packet_with_limit, send_packet, RecvOutcome,
};
use luwe_audio_mic_gate::strict_json::Nullable;

const CARD1_DEVICE: &str = "/dev/zero";
const MIC1_DEVICE: &str = "/dev/full";
const LINE_DEVICE: &str = "/dev/random";
const CARD2_DEVICE: &str = "/dev/urandom";
const MIC2_DEVICE: &str = "/dev/ptmx";

const SECOND_DEVICE_HEX: &str = "c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2";
const SECOND_CARD_INSTANCE: &str = "b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9";
const SECOND_CARD_INPUT_INSTANCE: &str = "b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7";
const NEW_GRANT_HEX: &str = "e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1";
const NEW_DEVICE_HEX: &str = "c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4";

fn kernel_identity(path: &str) -> KernelDeviceIdentity {
    let file = fs::File::open(path).expect("open host fixture device");
    KernelDeviceIdentity::from_fd(&file).expect("host fixture kernel identity")
}

fn authorization_entry(
    grant: &str,
    device_instance: &str,
    card_node: &str,
    inputs: &[(&str, &str)],
) -> serde_json::Value {
    serde_json::json!({
        "grant": grant,
        "device_instance": device_instance,
        "card_node": card_node,
        "card_device": kernel_identity(card_node),
        "inputs": inputs
            .iter()
            .map(|(actual_input, node_path)| serde_json::json!({
                "actual_input": actual_input,
                "node_path": node_path,
                "node_device": kernel_identity(node_path),
                "direction": "capture",
            }))
            .collect::<Vec<_>>(),
    })
}

fn default_authorization() -> serde_json::Value {
    serde_json::json!([
        authorization_entry(
            GRANT_HEX,
            DEVICE_INSTANCE_HEX,
            CARD1_DEVICE,
            &[(INPUT_MIC1_HEX, MIC1_DEVICE), (INPUT_LINE_HEX, LINE_DEVICE)],
        ),
        authorization_entry(
            GRANT2_HEX,
            SECOND_DEVICE_HEX,
            CARD2_DEVICE,
            &[(INPUT_MIC2_HEX, MIC2_DEVICE)],
        ),
    ])
}

fn two_card_grants() -> DeviceGrantRecord {
    DeviceGrantRecord {
        v: 1,
        grants: vec![
            DeviceGrant {
                grant: id(GRANT_HEX),
                device_instance: id(DEVICE_INSTANCE_HEX),
                inputs: vec![
                    DeviceInput {
                        actual_input: id(INPUT_MIC1_HEX),
                        capability: InputCapability::Microphone,
                        source: Nullable(Some(id(SOURCE_HEX))),
                    },
                    DeviceInput {
                        actual_input: id(INPUT_LINE_HEX),
                        capability: InputCapability::NonMicrophoneCapture,
                        source: Nullable(None),
                    },
                ],
            },
            DeviceGrant {
                grant: id(GRANT2_HEX),
                device_instance: id(SECOND_DEVICE_HEX),
                inputs: vec![DeviceInput {
                    actual_input: id(INPUT_MIC2_HEX),
                    capability: InputCapability::Microphone,
                    source: Nullable(Some(id(OTHER_SOURCE_HEX))),
                }],
            },
        ],
    }
}

fn two_card_candidate(graph_revision: u64) -> Candidate {
    let first_card = graph_key(CARD_GRAPH_INSTANCE);
    let second_card = graph_key(SECOND_CARD_INSTANCE);
    Candidate {
        group_generation: id(GROUP_HEX),
        graph_revision,
        cards: vec![
            CandidateCard {
                graph_card: first_card.clone(),
                grant: id(GRANT_HEX),
            },
            CandidateCard {
                graph_card: second_card.clone(),
                grant: id(GRANT2_HEX),
            },
        ],
        hardware_endpoints: vec![
            CandidateHardwareEndpoint {
                graph_endpoint: graph_key(MIC1_GRAPH_INSTANCE),
                graph_card: first_card.clone(),
                actual_input: id(INPUT_MIC1_HEX),
            },
            CandidateHardwareEndpoint {
                graph_endpoint: graph_key(LINE_GRAPH_INSTANCE),
                graph_card: first_card,
                actual_input: id(INPUT_LINE_HEX),
            },
            CandidateHardwareEndpoint {
                graph_endpoint: graph_key(SECOND_CARD_INPUT_INSTANCE),
                graph_card: second_card,
                actual_input: id(INPUT_MIC2_HEX),
            },
        ],
        software_endpoints: vec![
            CandidateSoftwareEndpoint {
                graph_endpoint: graph_key(SW1_GRAPH_INSTANCE),
                endpoint_ref: Reference::capture_endpoint(id(SW1_REF_ID), id(SW1_REF_GENERATION)),
                upstream_inputs: vec![CandidateUpstreamInput {
                    actual_input: id(INPUT_MIC1_HEX),
                    source: Nullable(Some(id(SOURCE_HEX))),
                }],
            },
            CandidateSoftwareEndpoint {
                graph_endpoint: graph_key(SW2_GRAPH_INSTANCE),
                endpoint_ref: Reference::capture_endpoint(id(SW2_REF_ID), id(SW2_REF_GENERATION)),
                upstream_inputs: Vec::new(),
            },
        ],
    }
}

fn default_graph(
    first_card: u64,
    first_input: u64,
    second_card: u64,
    second_input: u64,
    profile: &str,
) -> serde_json::Value {
    serde_json::json!([
        {
            "id": 50,
            "type": "PipeWire:Interface:Device",
            "info": {
                "props": {
                    "object.serial": first_card,
                    "device.path": CARD1_DEVICE,
                    "api.alsa.card": "0",
                    "device.api": "alsa"
                },
                "params": {"Profile": [{"index": 0, "name": profile}]}
            }
        },
        {
            "id": 51,
            "type": "PipeWire:Interface:Node",
            "info": {
                "state": "running",
                "props": {
                    "object.serial": first_input,
                    "device.id": 50,
                    "media.class": "Audio/Source",
                    "device.path": MIC1_DEVICE,
                    "api.alsa.card": "0",
                    "api.alsa.device": "0",
                    "api.alsa.pcm": "capture"
                },
                "params": {"Props": {"profile": profile}}
            }
        },
        {
            "id": 52,
            "type": "PipeWire:Interface:Node",
            "info": {
                "state": "running",
                "props": {
                    "object.serial": 250,
                    "device.id": 50,
                    "media.class": "Audio/Source",
                    "device.path": LINE_DEVICE,
                    "api.alsa.card": "0",
                    "api.alsa.device": "1",
                    "api.alsa.pcm": "capture"
                },
                "params": {"Props": {"profile": profile}}
            }
        },
        {
            "id": 60,
            "type": "PipeWire:Interface:Device",
            "info": {
                "props": {
                    "object.serial": second_card,
                    "device.path": CARD2_DEVICE,
                    "api.alsa.card": "1",
                    "device.api": "alsa"
                },
                "params": {"Profile": [{"index": 0, "name": "other"}]}
            }
        },
        {
            "id": 61,
            "type": "PipeWire:Interface:Node",
            "info": {
                "state": "running",
                "props": {
                    "object.serial": second_input,
                    "device.id": 60,
                    "media.class": "Audio/Source",
                    "device.path": MIC2_DEVICE,
                    "api.alsa.card": "1",
                    "api.alsa.device": "0",
                    "api.alsa.pcm": "capture"
                },
                "params": {"Props": {"profile": "other"}}
            }
        }
    ])
}

fn spawn_backend_fixture(devices: &[&str]) -> Child {
    let mut script = String::new();
    for (index, device) in devices.iter().enumerate() {
        script.push_str(&format!("exec {}<'{device}'; ", index + 3));
    }
    script.push_str("exec sleep 120");
    Command::new("sh")
        .args(["-c", &script])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn managed backend fixture process")
}

fn wait_for_backend_devices(child: &Child, expected: &[KernelDeviceIdentity]) {
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        if let Ok(opened) = proc_backend_opened_devices(child.id()) {
            if expected.iter().all(|identity| opened.contains(identity)) {
                return;
            }
        }
        assert!(
            Instant::now() < deadline,
            "backend fixture did not open its devices"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

struct ProducerHarness {
    dir: PathBuf,
    graph_path: PathBuf,
    authorization_path: PathBuf,
    probe_path: PathBuf,
    producer_config: ProducerDeploymentConfig,
    deployment: TestDeployment,
    shutdown: Arc<AtomicBool>,
    registrar_thread: Option<std::thread::JoinHandle<()>>,
    producer: Option<GraphProducer>,
    backend: Option<Child>,
}

impl ProducerHarness {
    fn new(label: &str) -> Self {
        Self::new_with_stream_proof(label, None)
    }

    fn new_with_stream_proof(label: &str, stream_proof: Option<Arc<dyn StreamOpenProof>>) -> Self {
        let deployment = TestDeployment::new(
            label,
            vec![source_gates(SOURCE_HEX, vec![sysfs_gate("producer")])],
            two_card_grants(),
            2_000_000_000,
            500_000_000,
        );
        deployment
            .manager
            .set_active(PRODUCER_UNIT, PRODUCER_GENERATION_HEX, std::process::id());
        let dir = std::env::temp_dir().join(unique_name(&format!("luwe-producer-{label}")));
        fs::create_dir_all(&dir).expect("producer dir");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o750)).expect("producer dir mode");
        let control = dir.join("control");
        fs::create_dir_all(&control).expect("control dir");
        fs::set_permissions(&control, fs::Permissions::from_mode(0o750)).expect("control mode");
        let graph_path = dir.join("graph.json");
        let authorization_path = dir.join("authorization.json");
        let probe_path = dir.join("probe.sh");
        fs::write(
            &probe_path,
            format!("#!/bin/sh\nexec cat '{}'\n", graph_path.display()),
        )
        .expect("probe script");
        fs::set_permissions(&probe_path, fs::Permissions::from_mode(0o755)).expect("probe mode");

        let group = current_group_name();
        let uid = current_uid();
        let registrar_config = RegistrarDeploymentConfig {
            registrar: PeerIdentity {
                unit: REGISTRAR_UNIT.into(),
                uid,
            },
            backend: PeerIdentity {
                unit: PRODUCER_UNIT.into(),
                uid,
            },
            graph_bindings_path: deployment
                .graph_bindings_path
                .to_string_lossy()
                .into_owned(),
            device_grants_path: deployment.device_grants_path.to_string_lossy().into_owned(),
            observation_max_age_ns: 5_000_000_000,
            backend_socket: SocketConfig {
                path: control.join("backend.sock").to_string_lossy().into_owned(),
                group: group.clone(),
            },
        };
        let producer_config = ProducerDeploymentConfig {
            producer: PeerIdentity {
                unit: PRODUCER_UNIT.into(),
                uid,
            },
            pipewire: PeerIdentity {
                unit: BACKEND_UNIT.into(),
                uid,
            },
            audiod: PeerIdentity {
                unit: CONSUMER_UNIT.into(),
                uid,
            },
            registrar: PeerIdentity {
                unit: REGISTRAR_UNIT.into(),
                uid,
            },
            backend_socket: registrar_config.backend_socket.clone(),
            change_gate: SocketConfig {
                path: control.join("change.sock").to_string_lossy().into_owned(),
                group,
            },
            pipewire_runtime_dir: dir.to_string_lossy().into_owned(),
            graph_probe_command: probe_path.to_string_lossy().into_owned(),
            graph_probe_timeout_ms: 500,
            device_grants_path: registrar_config.device_grants_path.clone(),
            graph_bindings_path: registrar_config.graph_bindings_path.clone(),
            backend_authorization_path: authorization_path.to_string_lossy().into_owned(),
        };
        let backend = spawn_backend_fixture(&[
            CARD1_DEVICE,
            MIC1_DEVICE,
            LINE_DEVICE,
            CARD2_DEVICE,
            MIC2_DEVICE,
        ]);
        deployment
            .manager
            .set_active(BACKEND_UNIT, BACKEND_GENERATION_HEX, backend.id());
        let expected: Vec<KernelDeviceIdentity> = [
            CARD1_DEVICE,
            MIC1_DEVICE,
            LINE_DEVICE,
            CARD2_DEVICE,
            MIC2_DEVICE,
        ]
        .iter()
        .map(|device| kernel_identity(device))
        .collect();
        wait_for_backend_devices(&backend, &expected);

        let shutdown = Arc::new(AtomicBool::new(false));
        let deps = RegistrarDeps {
            device_grants: Box::new(ProtectedFileDeviceGrants::new(
                &registrar_config.device_grants_path,
                uid,
            )),
            manager: deployment.manager.clone(),
            id_generator: Arc::new(OsIdGenerator),
            observer: None,
        };
        let registrar = GraphRegistrar::start(
            deps,
            registrar_config.clone(),
            RegistrarIdentity {
                self_pid: std::process::id(),
                self_uid: uid,
            },
            id(GROUP_HEX),
        )
        .expect("registrar starts");
        let registrar_shutdown = shutdown.clone();
        let registrar_thread = std::thread::spawn(move || {
            let _ = registrar.run_until(registrar_shutdown);
        });
        let identity = ProducerIdentity {
            self_pid: std::process::id(),
            self_uid: uid,
        };
        let producer = match stream_proof {
            Some(proof) => GraphProducer::start_with_stream_proof(
                deployment.manager.clone(),
                producer_config.clone(),
                uid,
                identity,
                id(GROUP_HEX),
                proof,
            ),
            None => GraphProducer::start(
                deployment.manager.clone(),
                producer_config.clone(),
                uid,
                identity,
                id(GROUP_HEX),
            ),
        }
        .expect("producer starts");
        let harness = Self {
            dir,
            graph_path,
            authorization_path,
            probe_path,
            producer_config,
            deployment,
            shutdown,
            registrar_thread: Some(registrar_thread),
            producer: Some(producer),
            backend: Some(backend),
        };
        harness.write_authorization(&default_authorization());
        harness.write_graph(&default_graph(100, 200, 300, 400, "old"));
        harness
    }

    fn producer(&mut self) -> &mut GraphProducer {
        self.producer.as_mut().expect("producer present")
    }

    fn take_producer(&mut self) -> GraphProducer {
        self.producer.take().expect("producer present")
    }

    fn write_authorization(&self, entries: &serde_json::Value) {
        let bytes = serde_json::to_vec(&serde_json::json!({
            "v": 1,
            "group_generation": GROUP_HEX,
            "entries": entries,
        }))
        .expect("authorization json");
        let authorization =
            BackendAuthorization::from_json(&bytes).expect("valid authorization fixture");
        authorization
            .publish_protected(&self.authorization_path, current_uid())
            .expect("publish protected authorization");
    }

    fn write_graph(&self, graph: &serde_json::Value) {
        fs::write(
            &self.graph_path,
            serde_json::to_vec_pretty(graph).expect("graph json"),
        )
        .expect("write graph");
    }

    fn write_graph_profile(&self, profile: &str) {
        self.write_graph(&default_graph(100, 200, 300, 400, profile));
    }

    fn write_probe(&self, script: &str) {
        fs::write(&self.probe_path, script).expect("write probe script");
        fs::set_permissions(&self.probe_path, fs::Permissions::from_mode(0o755))
            .expect("probe mode");
    }

    fn replace_backend(&mut self, devices: &[&str]) {
        if let Some(mut backend) = self.backend.take() {
            let _ = backend.kill();
            let _ = backend.wait();
        }
        let backend = spawn_backend_fixture(devices);
        let expected: Vec<KernelDeviceIdentity> = devices
            .iter()
            .map(|device| kernel_identity(device))
            .collect();
        wait_for_backend_devices(&backend, &expected);
        self.deployment
            .manager
            .set_active(BACKEND_UNIT, BACKEND_GENERATION_HEX, backend.id());
        self.backend = Some(backend);
    }

    fn record(&self) -> Option<luwe_audio_mic_gate::graph_bindings::GraphBindingRecord> {
        load_protected_graph_bindings(&self.deployment.graph_bindings_path, current_uid()).ok()
    }

    fn await_authority_bindings(&self) {
        let expected = self.record().expect("record exists");
        assert!(self
            .deployment
            .recorder
            .wait_for(
                |event| matches!(
                    event,
                    ObservedEvent::AuthorityGraphBindingsLoaded(record) if record == &expected
                ),
                Duration::from_secs(3),
            )
            .is_some());
    }

    fn send_gate_seal(&mut self, cards: Vec<u64>, inputs: Vec<u64>) -> BackendReply {
        let socket = connect_seqpacket(self.producer().change_gate_path()).expect("connect gate");
        enable_passcred(socket.as_raw_fd()).expect("passcred");
        let payload = serde_json::to_vec(&serde_json::json!({
            "v": 1,
            "op": "seal",
            "id": id("abababababababababababababababab").to_hex(),
            "cards": cards,
            "inputs": inputs,
        }))
        .expect("seal json");
        send_packet(socket.as_raw_fd(), &payload).expect("send gate seal");
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        loop {
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            assert!(!remaining.is_zero(), "gate reply timed out");
            self.producer()
                .poll_change_gate(20)
                .expect("producer gate poll");
            let mut entry = [libc::pollfd {
                fd: socket.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            }];
            poll_fds(&mut entry, 10).expect("poll gate");
            match recv_packet_with_limit(socket.as_raw_fd(), MAX_BACKEND_PACKET_BYTES)
                .expect("recv gate reply")
            {
                RecvOutcome::WouldBlock => continue,
                RecvOutcome::Packet(packet) => {
                    return parse_backend_reply(&packet.payload).expect("parse gate reply");
                }
                RecvOutcome::Closed => panic!("gate closed without reply"),
            }
        }
    }
}

impl Drop for ProducerHarness {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
        if let Some(thread) = self.registrar_thread.take() {
            let _ = thread.join();
        }
        if let Some(mut backend) = self.backend.take() {
            let _ = backend.kill();
            let _ = backend.wait();
        }
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn send_gate_seal_direct(path: &Path, cards: Vec<u64>, inputs: Vec<u64>) -> BackendReply {
    let socket = connect_seqpacket(path).expect("connect gate");
    enable_passcred(socket.as_raw_fd()).expect("passcred");
    let payload = serde_json::to_vec(&serde_json::json!({
        "v": 1,
        "op": "seal",
        "id": id("cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd").to_hex(),
        "cards": cards,
        "inputs": inputs,
    }))
    .expect("seal json");
    send_packet(socket.as_raw_fd(), &payload).expect("send gate seal");
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        assert!(!remaining.is_zero(), "gate reply timed out");
        let mut entry = [libc::pollfd {
            fd: socket.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        }];
        poll_fds(&mut entry, 20).expect("poll gate");
        match recv_packet_with_limit(socket.as_raw_fd(), MAX_BACKEND_PACKET_BYTES)
            .expect("recv gate reply")
        {
            RecvOutcome::WouldBlock => continue,
            RecvOutcome::Packet(packet) => {
                return parse_backend_reply(&packet.payload).expect("parse gate reply");
            }
            RecvOutcome::Closed => panic!("gate closed without reply"),
        }
    }
}

#[test]
fn managed_backend_producer_chain_registers_record_and_authority_accepts_candidate() {
    let mut harness = ProducerHarness::new("chain");
    let reply = harness
        .producer()
        .probe_and_report()
        .expect("producer reports observation");
    assert_eq!(reply, BackendReply::Observed);

    let record = harness.record().expect("graph binding record produced");
    assert_eq!(record.registrar_generation, id(REGISTRAR_GENERATION_HEX));
    assert_eq!(record.cards.len(), 2);
    assert_eq!(record.inputs.len(), 3);
    assert_eq!(
        record
            .cards
            .iter()
            .find(|card| card.serial == 100)
            .expect("first card")
            .grant,
        id(GRANT_HEX)
    );
    assert_eq!(
        record
            .cards
            .iter()
            .find(|card| card.serial == 300)
            .expect("second card")
            .grant,
        id(GRANT2_HEX)
    );

    harness.await_authority_bindings();
    let snapshot = harness
        .deployment
        .submit_candidate(&two_card_candidate(1))
        .expect("candidate through production record");
    assert_eq!(snapshot.cards.len(), 2);
    assert_eq!(snapshot.endpoints.len(), 5);
    harness.deployment.await_publisher_catalog(1);
}

#[test]
fn producer_pre_change_seal_runs_before_the_actual_graph_change() {
    let mut harness = ProducerHarness::new("prechange");
    assert_eq!(
        harness
            .producer()
            .probe_and_report()
            .expect("initial report"),
        BackendReply::Observed
    );
    let before = harness.record().expect("record");
    let first_generation = before
        .cards
        .iter()
        .find(|card| card.serial == 100)
        .expect("first card")
        .binding_generation;
    let unrelated_generation = before
        .cards
        .iter()
        .find(|card| card.serial == 300)
        .expect("second card")
        .binding_generation;

    let reply = harness.send_gate_seal(vec![100], Vec::new());
    assert!(
        matches!(reply, BackendReply::Sealed(_)),
        "seal reply: {reply:?}"
    );
    let sealed = harness.record().expect("intermediate record");
    assert!(sealed.cards.iter().all(|card| card.serial != 100));
    assert!(sealed.inputs.iter().all(|input| input.card_serial != 100));
    let preserved = sealed
        .cards
        .iter()
        .find(|card| card.serial == 300)
        .expect("unrelated card stays");
    assert_eq!(preserved.binding_generation, unrelated_generation);

    // The producer keeps polling while the actual change has not happened.
    // Re-observing the unswitched graph must not restore the sealed binding.
    assert_eq!(
        harness
            .producer()
            .probe_and_report()
            .expect("old observation"),
        BackendReply::Observed
    );
    let still_sealed = harness.record().expect("still sealed record");
    assert!(
        still_sealed.cards.iter().all(|card| card.serial != 100),
        "an unswitched old observation must not restore the sealed binding"
    );
    assert!(still_sealed
        .inputs
        .iter()
        .all(|input| input.card_serial != 100));

    harness.write_graph_profile("new");
    assert_eq!(
        harness
            .producer()
            .probe_and_report()
            .expect("post-change report"),
        BackendReply::Observed
    );
    let after = harness.record().expect("record");
    let renewed = after
        .cards
        .iter()
        .find(|card| card.serial == 100)
        .expect("first card renewed");
    assert_eq!(renewed.serial, 100);
    assert_eq!(renewed.grant, id(GRANT_HEX));
    assert_ne!(renewed.binding_generation, first_generation);
    assert_eq!(
        after
            .cards
            .iter()
            .find(|card| card.serial == 300)
            .expect("second card")
            .binding_generation,
        unrelated_generation
    );
}

#[test]
fn producer_unplug_removes_binding_immediately_and_replug_needs_new_instance() {
    let mut harness = ProducerHarness::new("unplug");
    assert_eq!(
        harness
            .producer()
            .probe_and_report()
            .expect("initial report"),
        BackendReply::Observed
    );
    let before = harness.record().expect("record");

    let entries: Vec<serde_json::Value> = serde_json::from_value(default_authorization()).unwrap();
    harness.write_authorization(&serde_json::json!([entries[0]]));
    assert_eq!(
        harness
            .producer()
            .probe_and_report()
            .expect("unplug report"),
        BackendReply::Observed
    );
    let unplugged = harness.record().expect("record");
    assert!(unplugged.cards.iter().all(|card| card.serial != 300));

    harness.write_authorization(&default_authorization());
    assert!(matches!(
        harness.producer().probe_and_report(),
        Err(ProducerError::Registrar(_))
    ));
    let still_unplugged = harness.record().expect("record");
    assert!(still_unplugged.cards.iter().all(|card| card.serial != 300));

    let mut new_grants = two_card_grants();
    new_grants.grants[1].grant = id(NEW_GRANT_HEX);
    new_grants.grants[1].device_instance = id(NEW_DEVICE_HEX);
    harness.deployment.write_device_grants(&new_grants);
    let entries: Vec<serde_json::Value> = serde_json::from_value(default_authorization()).unwrap();
    let mut second = entries[1].clone();
    second["grant"] = serde_json::json!(NEW_GRANT_HEX);
    second["device_instance"] = serde_json::json!(NEW_DEVICE_HEX);
    harness.write_authorization(&serde_json::json!([entries[0], second]));
    assert_eq!(
        harness
            .producer()
            .probe_and_report()
            .expect("replug report"),
        BackendReply::Observed
    );
    let replugged = harness.record().expect("record");
    let new_card = replugged
        .cards
        .iter()
        .find(|card| card.serial == 300)
        .expect("replugged card");
    assert_eq!(new_card.grant, id(NEW_GRANT_HEX));
    assert_eq!(new_card.device_instance, id(NEW_DEVICE_HEX));
    assert_ne!(
        new_card.binding_generation,
        before
            .cards
            .iter()
            .find(|card| card.serial == 300)
            .expect("old card")
            .binding_generation
    );
}

#[test]
fn ordinary_graph_names_and_unopened_nodes_cannot_replace_grant_association() {
    let mut harness = ProducerHarness::new("names");
    // No backend process holds the granted device open, even though every
    // graph property, name, serial and ALSA number matches.
    harness.replace_backend(&[]);
    assert_eq!(
        harness
            .producer()
            .probe_and_report()
            .expect("unopened report"),
        BackendReply::Observed
    );
    assert!(
        harness
            .record()
            .map(|record| record.cards.is_empty() && record.inputs.is_empty())
            .unwrap_or(true),
        "ordinary graph properties without a real backend open cannot sign a binding"
    );

    // A regular file cannot stand in for the granted character device.
    harness.replace_backend(&[
        CARD1_DEVICE,
        MIC1_DEVICE,
        LINE_DEVICE,
        CARD2_DEVICE,
        MIC2_DEVICE,
    ]);
    let regular_file = harness.dir.join("not-a-device-node");
    fs::write(&regular_file, b"regular").expect("regular file");
    let mut fake_card = authorization_entry(
        GRANT_HEX,
        DEVICE_INSTANCE_HEX,
        CARD1_DEVICE,
        &[(INPUT_MIC1_HEX, MIC1_DEVICE)],
    );
    fake_card["card_node"] = serde_json::json!(regular_file.to_string_lossy());
    harness.write_authorization(&serde_json::json!([fake_card]));
    assert_eq!(
        harness.producer().probe_and_report().expect("regular file"),
        BackendReply::Observed
    );
    assert!(
        harness
            .record()
            .map(|record| record.cards.is_empty())
            .unwrap_or(true),
        "a regular file cannot prove an opened granted device"
    );

    // A grant that was never issued cannot register either.
    harness.write_authorization(&serde_json::json!([authorization_entry(
        "99999999999999999999999999999999",
        DEVICE_INSTANCE_HEX,
        CARD1_DEVICE,
        &[],
    )]));
    assert!(matches!(
        harness.producer().probe_and_report(),
        Ok(BackendReply::Observed)
    ));
    assert!(harness
        .record()
        .map(|record| record.cards.is_empty())
        .unwrap_or(true));

    harness.write_authorization(&default_authorization());
    assert_eq!(
        harness.producer().probe_and_report().expect("valid report"),
        BackendReply::Observed
    );
    assert_eq!(harness.record().expect("record").cards.len(), 2);
}

#[test]
fn same_card_number_with_a_different_device_instance_cannot_replace_the_open_binding() {
    let mut harness = ProducerHarness::new("instance");
    assert_eq!(
        harness
            .producer()
            .probe_and_report()
            .expect("initial report"),
        BackendReply::Observed
    );
    let before = harness.record().expect("record");
    let unrelated_generation = before
        .cards
        .iter()
        .find(|card| card.serial == 300)
        .expect("second card")
        .binding_generation;

    // Same ALSA card number `0` and same graph serial `100`, but the
    // authorization names a different kernel device instance for that node.
    let mut wrong_instance = authorization_entry(
        GRANT_HEX,
        DEVICE_INSTANCE_HEX,
        CARD1_DEVICE,
        &[(INPUT_MIC1_HEX, MIC1_DEVICE)],
    );
    wrong_instance["card_device"] = serde_json::to_value(kernel_identity(MIC1_DEVICE)).unwrap();
    let entries: Vec<serde_json::Value> = serde_json::from_value(default_authorization()).unwrap();
    harness.write_authorization(&serde_json::json!([wrong_instance, entries[1]]));
    assert_eq!(
        harness
            .producer()
            .probe_and_report()
            .expect("instance mismatch"),
        BackendReply::Observed
    );
    let after = harness.record().expect("record");
    assert!(
        after.cards.iter().all(|card| card.serial != 100),
        "same card number with another device instance must not keep the binding"
    );
    assert_eq!(
        after
            .cards
            .iter()
            .find(|card| card.serial == 300)
            .expect("unrelated card stays")
            .binding_generation,
        unrelated_generation
    );

    // The backend holding the device open is part of the proof: remove the
    // backend's open of the granted node while all ordinary properties match.
    let mut unopened = ProducerHarness::new("instance-open");
    assert_eq!(
        unopened.producer().probe_and_report().expect("initial"),
        BackendReply::Observed
    );
    unopened.replace_backend(&[MIC1_DEVICE, LINE_DEVICE, CARD2_DEVICE, MIC2_DEVICE]);
    assert_eq!(
        unopened
            .producer()
            .probe_and_report()
            .expect("no card1 open"),
        BackendReply::Observed
    );
    let after = unopened.record().expect("record");
    assert!(after.cards.iter().all(|card| card.serial != 100));
    assert!(after.cards.iter().any(|card| card.serial == 300));
}

#[test]
fn input_without_a_real_parent_card_cannot_register() {
    let mut harness = ProducerHarness::new("parent");
    assert_eq!(
        harness
            .producer()
            .probe_and_report()
            .expect("initial report"),
        BackendReply::Observed
    );
    let before = harness.record().expect("record");
    let unrelated_generation = before
        .cards
        .iter()
        .find(|card| card.serial == 300)
        .expect("second card")
        .binding_generation;

    // Drop the node's real parent device id while keeping every ordinary
    // path/property match.
    let mut graph = default_graph(100, 200, 300, 400, "old");
    graph[1]["info"]["props"]
        .as_object_mut()
        .expect("input props")
        .remove("device.id");
    harness.write_graph(&graph);
    assert_eq!(
        harness
            .producer()
            .probe_and_report()
            .expect("missing parent id"),
        BackendReply::Observed
    );
    let after = harness.record().expect("record");
    assert!(
        after.inputs.iter().all(|input| input.serial != 200),
        "an input without its real parent card id must not register"
    );
    assert!(after.inputs.iter().any(|input| input.serial == 250));
    assert!(after.inputs.iter().any(|input| input.serial == 400));
    assert_eq!(
        after
            .cards
            .iter()
            .find(|card| card.serial == 300)
            .expect("unrelated card stays")
            .binding_generation,
        unrelated_generation
    );

    // Dropping the card device's own id removes every input under that card.
    let mut graph = default_graph(100, 200, 300, 400, "old");
    graph[0]["id"] = serde_json::Value::Null;
    graph[0]["info"]["props"]
        .as_object_mut()
        .expect("card props")
        .remove("id");
    harness.write_graph(&graph);
    assert_eq!(
        harness
            .producer()
            .probe_and_report()
            .expect("missing card id"),
        BackendReply::Observed
    );
    let after = harness.record().expect("record");
    assert!(after.inputs.iter().all(|input| input.card_serial != 100));

    // A candidate that relies on the missing input binding is not proven.
    assert!(after.inputs.iter().all(|input| input.serial != 200));
    harness.write_graph(&default_graph(100, 200, 300, 400, "old"));
    assert_eq!(
        harness.producer().probe_and_report().expect("restored"),
        BackendReply::Observed
    );
    assert_eq!(harness.record().expect("record").inputs.len(), 3);
}

#[test]
fn stalled_graph_probe_withdraws_evidence_and_recovers_and_serves_the_gate() {
    let mut harness = ProducerHarness::new("stalled");
    assert_eq!(
        harness
            .producer()
            .probe_and_report()
            .expect("initial report"),
        BackendReply::Observed
    );
    assert!(harness.record().is_some());
    harness.write_probe("#!/bin/sh\nexec sleep 30\n");
    let started = Instant::now();
    assert_eq!(
        harness
            .producer()
            .probe_and_report()
            .expect("bounded probe reports unavailable"),
        BackendReply::Withdrawn
    );
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "the graph probe deadline must bound the synchronous path"
    );
    assert!(
        harness.record().is_none(),
        "a stalled graph probe must withdraw the current binding evidence"
    );

    harness.write_probe(&format!(
        "#!/bin/sh\nexec cat '{}'\n",
        harness.graph_path.display()
    ));
    assert_eq!(
        harness.producer().probe_and_report().expect("recovered"),
        BackendReply::Observed
    );
    assert_eq!(harness.record().expect("record").cards.len(), 2);

    // While a probe is stuck, the managed switch gate must still answer.
    harness.write_probe("#!/bin/sh\nexec sleep 30\n");
    let gate_path = harness.producer().change_gate_path().to_path_buf();
    let producer = harness.take_producer();
    let shutdown = harness.shutdown.clone();
    let producer_thread = std::thread::spawn(move || {
        let _ = producer.run_until(shutdown);
    });
    std::thread::sleep(Duration::from_millis(120));
    let reply = send_gate_seal_direct(&gate_path, vec![100], Vec::new());
    assert!(
        matches!(reply, BackendReply::Sealed(_)),
        "a stuck graph probe must not block the seal gate: {reply:?}"
    );
    harness.shutdown.store(true, Ordering::Relaxed);
    let _ = producer_thread.join();
}

#[test]
fn same_path_and_device_number_with_a_recreated_node_inode_cannot_register() {
    let mut harness = ProducerHarness::new("inode");
    assert_eq!(
        harness
            .producer()
            .probe_and_report()
            .expect("initial report"),
        BackendReply::Observed
    );
    let entries: Vec<serde_json::Value> = serde_json::from_value(default_authorization()).unwrap();
    let mut changed = entries[0].clone();
    let inode = changed["inputs"][0]["node_device"]["node_inode"]
        .as_u64()
        .expect("node inode");
    changed["inputs"][0]["node_device"]["node_inode"] = serde_json::json!(inode + 1);
    harness.write_authorization(&serde_json::json!([changed, entries[1]]));
    assert_eq!(
        harness
            .producer()
            .probe_and_report()
            .expect("recreated node inode"),
        BackendReply::Observed
    );
    let after = harness.record().expect("record");
    assert!(
        after.inputs.iter().all(|input| input.serial != 200),
        "same path and device number with a recreated node lifecycle inode must not register"
    );
    assert!(after.inputs.iter().any(|input| input.serial == 250));
    assert!(after.inputs.iter().any(|input| input.serial == 400));
}

struct RejectedObjectUse {
    serial: u64,
}

impl StreamOpenProof for RejectedObjectUse {
    fn object_uses_open(&self, context: &StreamProofContext<'_>) -> Result<bool, ProducerError> {
        Ok(context.node_serial != self.serial)
    }
}

#[test]
fn backend_holding_a_device_without_the_object_using_it_cannot_register() {
    let mut harness = ProducerHarness::new_with_stream_proof(
        "object-open",
        Some(Arc::new(RejectedObjectUse { serial: 200 })),
    );
    assert_eq!(
        harness.producer().probe_and_report().expect("report"),
        BackendReply::Observed
    );
    let record = harness.record().expect("record");
    assert!(
        record.inputs.iter().all(|input| input.serial != 200),
        "a backend open not used by the graph object must not sign the input"
    );
    assert!(record.cards.iter().any(|card| card.serial == 100));
    assert!(record.inputs.iter().any(|input| input.serial == 250));
    assert!(record.inputs.iter().any(|input| input.serial == 400));
}

#[test]
fn suspended_graph_object_does_not_sign_with_a_held_backend_open() {
    let mut harness = ProducerHarness::new("suspended-object");
    assert_eq!(
        harness
            .producer()
            .probe_and_report()
            .expect("initial report"),
        BackendReply::Observed
    );
    let mut graph = default_graph(100, 200, 300, 400, "old");
    graph[1]["info"]["state"] = serde_json::json!("suspended");
    harness.write_graph(&graph);
    assert_eq!(
        harness
            .producer()
            .probe_and_report()
            .expect("suspended object report"),
        BackendReply::Observed
    );
    let record = harness.record().expect("record");
    assert!(
        record.inputs.iter().all(|input| input.serial != 200),
        "a suspended graph object must not use the backend open to sign a binding"
    );
    assert!(record.cards.iter().any(|card| card.serial == 100));
    assert!(record.inputs.iter().any(|input| input.serial == 250));
    assert!(record.inputs.iter().any(|input| input.serial == 400));
}

#[test]
fn unrelated_graph_property_change_keeps_the_sealed_binding_until_a_real_profile_switch() {
    let mut harness = ProducerHarness::new("seal-unrelated");
    assert_eq!(
        harness
            .producer()
            .probe_and_report()
            .expect("initial report"),
        BackendReply::Observed
    );
    let before = harness.record().expect("record");
    let first_generation = before
        .cards
        .iter()
        .find(|card| card.serial == 100)
        .expect("first card")
        .binding_generation;
    let unrelated_generation = before
        .cards
        .iter()
        .find(|card| card.serial == 300)
        .expect("second card")
        .binding_generation;
    let reply = harness.send_gate_seal(vec![100], Vec::new());
    assert!(
        matches!(reply, BackendReply::Sealed(_)),
        "seal reply: {reply:?}"
    );

    let mut graph = default_graph(100, 200, 300, 400, "old");
    graph[0]["info"]["props"]["device.description"] = serde_json::json!("renamed card");
    graph[1]["info"]["props"]["node.nick"] = serde_json::json!("renamed node");
    graph[1]["info"]["params"]["Props"]["volume"] = serde_json::json!(0.25);
    harness.write_graph(&graph);
    assert_eq!(
        harness
            .producer()
            .probe_and_report()
            .expect("unrelated property change"),
        BackendReply::Observed
    );
    let sealed = harness.record().expect("sealed record");
    assert!(
        sealed.cards.iter().all(|card| card.serial != 100),
        "an unrelated graph property/parameter change must not unseal the affected card"
    );
    assert!(sealed.inputs.iter().all(|input| input.card_serial != 100));
    assert_eq!(
        sealed
            .cards
            .iter()
            .find(|card| card.serial == 300)
            .expect("unrelated card")
            .binding_generation,
        unrelated_generation
    );

    harness.write_graph_profile("new");
    assert_eq!(
        harness
            .producer()
            .probe_and_report()
            .expect("real profile switch"),
        BackendReply::Observed
    );
    let after = harness.record().expect("renewed record");
    let renewed = after
        .cards
        .iter()
        .find(|card| card.serial == 100)
        .expect("renewed card");
    assert_ne!(renewed.binding_generation, first_generation);
    assert_eq!(
        after
            .cards
            .iter()
            .find(|card| card.serial == 300)
            .expect("unrelated card")
            .binding_generation,
        unrelated_generation
    );
}

#[test]
fn production_change_entry_seals_before_applying_and_keeps_unrelated_bindings() {
    let mut harness = ProducerHarness::new("change-entry");
    assert_eq!(
        harness
            .producer()
            .probe_and_report()
            .expect("initial report"),
        BackendReply::Observed
    );
    let before = harness.record().expect("record");
    let first_generation = before
        .cards
        .iter()
        .find(|card| card.serial == 100)
        .expect("first card")
        .binding_generation;
    let unrelated_generation = before
        .cards
        .iter()
        .find(|card| card.serial == 300)
        .expect("second card")
        .binding_generation;

    let bindings_path = harness.deployment.graph_bindings_path.clone();
    let graph_path = harness.graph_path.clone();
    let next_graph_path = harness.dir.join("next-graph.json");
    fs::write(
        &next_graph_path,
        serde_json::to_vec_pretty(&default_graph(100, 200, 300, 400, "new")).expect("graph json"),
    )
    .expect("next graph");
    let apply_script = harness.dir.join("apply-change.sh");
    fs::write(
        &apply_script,
        format!(
            "#!/bin/sh\nif grep -q '\"serial\": 100' '{}'; then echo 'sealed card still present' >&2; exit 3; fi\ncp '{}' '{}'\n",
            bindings_path.display(),
            next_graph_path.display(),
            graph_path.display()
        ),
    )
    .expect("apply script");
    fs::set_permissions(&apply_script, fs::Permissions::from_mode(0o755)).expect("apply mode");

    let config = harness.producer_config.clone();
    let producer = harness.take_producer();
    let shutdown = harness.shutdown.clone();
    let producer_thread = std::thread::spawn(move || {
        let _ = producer.run_until(shutdown);
    });

    let failed = run_managed_graph_change_entry(
        &config,
        &[100],
        &[],
        &[
            "/bin/sh".to_string(),
            "-c".to_string(),
            "exit 3".to_string(),
        ],
    );
    assert!(failed.is_err(), "a failed apply must be reported");
    let still_sealed = harness.record().expect("sealed record");
    assert!(
        still_sealed.cards.iter().all(|card| card.serial != 100),
        "a failed switch must keep the affected binding sealed"
    );

    run_managed_graph_change_entry(
        &config,
        &[100],
        &[],
        &[apply_script.to_string_lossy().into_owned()],
    )
    .expect("production change entry applies after the seal");
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if let Some(record) = harness.record() {
            let renewed = record
                .cards
                .iter()
                .find(|card| card.serial == 100)
                .is_some_and(|card| card.binding_generation != first_generation);
            let unrelated_kept = record
                .cards
                .iter()
                .find(|card| card.serial == 300)
                .is_some_and(|card| card.binding_generation == unrelated_generation);
            if renewed && unrelated_kept {
                break;
            }
        }
        assert!(
            Instant::now() < deadline,
            "production change entry did not register the new profile generation"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    harness.shutdown.store(true, Ordering::Relaxed);
    let _ = producer_thread.join();
}

#[test]
fn production_loop_withdraws_a_stalled_probe_serves_the_gate_and_recovers() {
    let mut harness = ProducerHarness::new("loop-stall");
    assert_eq!(
        harness
            .producer()
            .probe_and_report()
            .expect("initial report"),
        BackendReply::Observed
    );
    assert!(harness.record().is_some());
    harness.write_probe("#!/bin/sh\nexec sleep 30\n");
    let gate_path = harness.producer().change_gate_path().to_path_buf();
    let producer = harness.take_producer();
    let shutdown = harness.shutdown.clone();
    let producer_thread = std::thread::spawn(move || {
        let _ = producer.run_until(shutdown);
    });
    let deadline = Instant::now() + Duration::from_secs(3);
    while harness.record().is_some() {
        assert!(
            Instant::now() < deadline,
            "a stalled production probe must withdraw evidence within its deadline"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    let reply = send_gate_seal_direct(&gate_path, vec![100], Vec::new());
    assert!(
        matches!(reply, BackendReply::Sealed(_)),
        "a stalled probe must not block the seal gate: {reply:?}"
    );
    harness.write_probe(&format!(
        "#!/bin/sh\nexec cat '{}'\n",
        harness.graph_path.display()
    ));
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if let Some(record) = harness.record() {
            if record.cards.iter().any(|card| card.serial == 100) {
                break;
            }
        }
        assert!(
            Instant::now() < deadline,
            "a working probe must recover after the stall"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    harness.shutdown.store(true, Ordering::Relaxed);
    let _ = producer_thread.join();
}

#[test]
fn production_loop_reaps_a_probe_that_closes_stdout_without_exiting() {
    let mut harness = ProducerHarness::new("loop-eof");
    assert_eq!(
        harness
            .producer()
            .probe_and_report()
            .expect("initial report"),
        BackendReply::Observed
    );
    let pid_file = harness.dir.join("probe.pid");
    harness.write_probe(&format!(
        "#!/bin/sh\necho $$ > '{}'\nexec 1>&-\nexec sleep 30\n",
        pid_file.display()
    ));
    let gate_path = harness.producer().change_gate_path().to_path_buf();
    let producer = harness.take_producer();
    let shutdown = harness.shutdown.clone();
    let producer_thread = std::thread::spawn(move || {
        let _ = producer.run_until(shutdown);
    });
    let deadline = Instant::now() + Duration::from_secs(3);
    while harness.record().is_some() {
        assert!(
            Instant::now() < deadline,
            "a probe that closes stdout and stays alive must withdraw at its deadline"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    let pid = fs::read_to_string(&pid_file)
        .expect("probe pid file")
        .trim()
        .parse::<u32>()
        .expect("probe pid");
    let deadline = Instant::now() + Duration::from_secs(2);
    while std::path::Path::new(&format!("/proc/{pid}")).exists() {
        assert!(
            Instant::now() < deadline,
            "a live probe that closed stdout was not killed and reaped at the deadline"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    let reply = send_gate_seal_direct(&gate_path, vec![100], Vec::new());
    assert!(
        matches!(reply, BackendReply::Sealed(_)),
        "an EOF probe must not block the seal gate: {reply:?}"
    );
    harness.write_probe(&format!(
        "#!/bin/sh\nexec cat '{}'\n",
        harness.graph_path.display()
    ));
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if let Some(record) = harness.record() {
            if record.cards.iter().any(|card| card.serial == 100) {
                break;
            }
        }
        assert!(
            Instant::now() < deadline,
            "a working probe must recover after the EOF probe"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    harness.shutdown.store(true, Ordering::Relaxed);
    let _ = producer_thread.join();
}

#[test]
fn producer_chain_partial_binding_change_withdraws_only_affected_publisher_evidence() {
    let mut harness = ProducerHarness::new("publisher");
    assert_eq!(
        harness
            .producer()
            .probe_and_report()
            .expect("initial report"),
        BackendReply::Observed
    );
    harness.await_authority_bindings();
    let first = harness
        .deployment
        .submit_candidate(&two_card_candidate(1))
        .expect("first catalog");
    harness.deployment.await_publisher_catalog(first.revision);

    harness.write_graph_profile("new");
    assert_eq!(
        harness
            .producer()
            .probe_and_report()
            .expect("changed report"),
        BackendReply::Observed
    );
    assert!(harness
        .deployment
        .recorder
        .wait_for(
            |event| matches!(
                event,
                ObservedEvent::CatalogPublished(snapshot)
                    if snapshot.revision > first.revision && snapshot.cards.len() == 1
            ),
            Duration::from_secs(3),
        )
        .is_some());
    let published = harness
        .deployment
        .recorder
        .events()
        .into_iter()
        .find_map(|event| match event {
            ObservedEvent::CatalogPublished(snapshot) if snapshot.cards.len() == 1 => {
                Some(snapshot)
            }
            _ => None,
        })
        .expect("reduced snapshot");
    assert_eq!(published.cards[0].grant, id(GRANT2_HEX));
    assert!(
        published.endpoints.iter().all(|endpoint| endpoint
            .graph_card
            .as_ref()
            .map(|card| card != &graph_key(CARD_GRAPH_INSTANCE))
            .unwrap_or(true)),
        "affected card paths must be removed while unrelated paths stay"
    );
}

#[test]
fn managed_change_entry_seals_then_applies_and_keeps_unrelated_bindings() {
    let mut harness = ProducerHarness::new("managed-change");
    assert_eq!(
        harness.producer().probe_and_report().expect("initial"),
        BackendReply::Observed
    );
    let before = harness.record().expect("record");
    let affected_generation = before
        .cards
        .iter()
        .find(|card| card.serial == 100)
        .expect("first card")
        .binding_generation;
    let unrelated_generation = before
        .cards
        .iter()
        .find(|card| card.serial == 300)
        .expect("second card")
        .binding_generation;
    let gate_path = harness.producer().change_gate_path().to_path_buf();
    let bindings_path = harness.deployment.graph_bindings_path.clone();
    let uid = current_uid();
    let group = current_group_name();
    let producer = harness.take_producer();
    let shutdown = harness.shutdown.clone();
    let producer_thread = std::thread::spawn(move || {
        let _ = producer.run_until(shutdown);
    });

    let mut gate = ChangeGateClient::connect(&gate_path, uid, &group).expect("connect gate");
    let mut applied = false;
    apply_managed_graph_change(&mut gate, &bindings_path, uid, &[100], &[], || {
        applied = true;
        harness.write_graph_profile("changed");
        Ok(())
    })
    .expect("managed change applies after the seal");
    assert!(applied);

    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if let Some(record) = harness.record() {
            let renewed = record
                .cards
                .iter()
                .find(|card| card.serial == 100)
                .is_some_and(|card| card.binding_generation != affected_generation);
            let unrelated_kept = record
                .cards
                .iter()
                .find(|card| card.serial == 300)
                .is_some_and(|card| card.binding_generation == unrelated_generation);
            if renewed && unrelated_kept {
                break;
            }
        }
        assert!(
            Instant::now() < deadline,
            "managed change entry did not register the new profile generation"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    harness.shutdown.store(true, Ordering::Relaxed);
    let _ = producer_thread.join();
}
