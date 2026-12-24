#![allow(dead_code)]

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::{BufRead, BufReader};
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use luwe_audio_mic_gate::clock::{BoottimeClock, MonotonicClock};
use luwe_audio_mic_gate::config::{
    AuthorityConfig, ConsumerIdentity, DeploymentConfig, GateSpec, ProtectedFileConfig,
    PublisherIdentity, SocketConfig, SourceGates,
};
use luwe_audio_mic_gate::gate::{GateObservation, PhysicalGate};
use luwe_audio_mic_gate::grants::{DeviceGrant, GrantRecord, GRANT_RECORD_VERSION};
use luwe_audio_mic_gate::ids::{OpaqueId, Reference};
use luwe_audio_mic_gate::instance::{InstanceError, SystemManager, UnitInstance};
use luwe_audio_mic_gate::protocol::{encode_watch, parse_state, ParsedWatch, StatePacket};
use luwe_audio_mic_gate::server::{
    ConnectionClose, PublisherObserver, RuntimeIdentity, Server, ServerDeps, ServerError,
};
use luwe_audio_mic_gate::socket::{
    connect_seqpacket, poll_fds, recv_packet, send_packet, PeerCredentials, RecvOutcome,
};

pub const AUTHORITY_UNIT: &str = "luwe-audio-mic-gate.service";
pub const CONSUMER_UNIT: &str = "luwe-audiod.service";
pub const SOURCE_HEX: &str = "00112233445566778899aabbccddeeff";
pub const OTHER_SOURCE_HEX: &str = "11112233445566778899aabbccddeeff";
pub const GRANT_HEX: &str = "ffeeddccbbaa99887766554433221100";
pub const GRANT2_HEX: &str = "ffeeddccbbaa99887766554433221101";
pub const PUBLISHER_GENERATION_HEX: &str = "0102030405060708090a0b0c0d0e0f10";
pub const CONSUMER_GENERATION_HEX: &str = "aabbccddeeff00112233445566778899";
pub const CONSUMER_GENERATION2_HEX: &str = "1234567890abcdef1234567890abcdef";
pub const AUTHORITY_PID: u32 = 4242;
pub const CARD_ID: &str = "0102030405060708090a0b0c0d0e0f10";
pub const CARD_GENERATION: &str = "2122232425262728292a2b2c2d2e2f30";
pub const CARD_GENERATION2: &str = "2122232425262728292a2b2c2d2e2f31";
pub const ENDPOINT_ID: &str = "1112131415161718191a1b1c1d1e1f20";
pub const ENDPOINT_GENERATION: &str = "3132333435363738393a3b3c3d3e3f40";
pub const ENDPOINT_GENERATION2: &str = "3132333435363738393a3b3c3d3e3f41";
pub const OTHER_ENDPOINT_ID: &str = "5152535455565758595a5b5c5d5e5f60";
pub const OTHER_ENDPOINT_GENERATION: &str = "6162636465666768696a6b6c6d6e6f70";

pub fn id(text: &str) -> OpaqueId {
    OpaqueId::parse(text).expect("128-bit identifier")
}

pub fn current_uid() -> u32 {
    unsafe { libc::geteuid() }
}

pub fn current_group_name() -> String {
    let group_id = unsafe { libc::getegid() };
    let entry = unsafe { libc::getgrgid(group_id) };
    assert!(!entry.is_null(), "current group must exist");
    let name = unsafe { std::ffi::CStr::from_ptr((*entry).gr_name) };
    name.to_string_lossy().into_owned()
}

pub fn unique_name(label: &str) -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    format!(
        "{label}-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    )
}

pub fn sysfs_gate(label: &str) -> GateSpec {
    GateSpec::Sysfs {
        path: format!("/sys/devices/platform/luwe-mic-switch-{label}/state"),
        open: "0".into(),
        blocked: "1".into(),
    }
}

pub fn standard_watch() -> ParsedWatch {
    ParsedWatch {
        card: Reference::audio_card(id(CARD_ID), id(CARD_GENERATION)),
        endpoint: Reference::capture_endpoint(id(ENDPOINT_ID), id(ENDPOINT_GENERATION)),
        source: id(SOURCE_HEX),
    }
}

pub fn other_endpoint_watch() -> ParsedWatch {
    ParsedWatch {
        card: Reference::audio_card(id(CARD_ID), id(CARD_GENERATION)),
        endpoint: Reference::capture_endpoint(id(OTHER_ENDPOINT_ID), id(OTHER_ENDPOINT_GENERATION)),
        source: id(OTHER_SOURCE_HEX),
    }
}

pub fn watch_for(
    card_generation: &str,
    endpoint_generation: &str,
    source_hex: &str,
) -> ParsedWatch {
    ParsedWatch {
        card: Reference::audio_card(id(CARD_ID), id(card_generation)),
        endpoint: Reference::capture_endpoint(id(ENDPOINT_ID), id(endpoint_generation)),
        source: id(source_hex),
    }
}

pub fn source_gates(source_hex: &str, gates: Vec<GateSpec>) -> SourceGates {
    SourceGates {
        source: id(source_hex),
        gates,
    }
}

pub fn device_grant(
    grant_hex: &str,
    source_hex: &str,
    card_generation: &str,
    endpoints: Vec<(&str, &str)>,
) -> DeviceGrant {
    DeviceGrant {
        grant: id(grant_hex),
        source: id(source_hex),
        card: Reference::audio_card(id(CARD_ID), id(card_generation)),
        endpoints: endpoints
            .into_iter()
            .map(|(endpoint_id, generation)| {
                Reference::capture_endpoint(id(endpoint_id), id(generation))
            })
            .collect(),
    }
}

pub fn standard_grant() -> GrantRecord {
    GrantRecord {
        v: GRANT_RECORD_VERSION,
        grants: vec![device_grant(
            GRANT_HEX,
            SOURCE_HEX,
            CARD_GENERATION,
            vec![(ENDPOINT_ID, ENDPOINT_GENERATION)],
        )],
    }
}

pub fn standard_config(
    socket_path: &Path,
    grants_path: &Path,
    sources: Vec<SourceGates>,
    max_age_ns: u64,
    refresh_ns: u64,
) -> DeploymentConfig {
    DeploymentConfig {
        socket: SocketConfig {
            path: socket_path.to_string_lossy().into_owned(),
            group: current_group_name(),
        },
        authority: AuthorityConfig {
            unit: AUTHORITY_UNIT.into(),
        },
        publisher: PublisherIdentity {
            uid: current_uid() + 1,
        },
        consumer: ConsumerIdentity {
            unit: CONSUMER_UNIT.into(),
            uid: current_uid(),
        },
        max_age_ns,
        refresh_ns,
        grants_path: grants_path.to_string_lossy().into_owned(),
        sources,
    }
}

pub struct FixtureGate {
    reads: AtomicUsize,
    observations: Mutex<BTreeMap<GateSpec, GateObservation>>,
}

impl FixtureGate {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            reads: AtomicUsize::new(0),
            observations: Mutex::new(BTreeMap::new()),
        })
    }

    pub fn set(&self, spec: &GateSpec, observation: GateObservation) {
        self.observations
            .lock()
            .expect("gate lock")
            .insert(spec.clone(), observation);
    }

    pub fn read_count(&self) -> usize {
        self.reads.load(Ordering::SeqCst)
    }
}

impl PhysicalGate for FixtureGate {
    fn read(&self, spec: &GateSpec) -> GateObservation {
        self.reads.fetch_add(1, Ordering::SeqCst);
        self.observations
            .lock()
            .expect("gate lock")
            .get(spec)
            .copied()
            .unwrap_or(GateObservation::Unreadable)
    }
}

pub struct FixtureManager {
    units: Mutex<HashMap<String, UnitInstance>>,
    failing: Mutex<HashSet<String>>,
}

impl FixtureManager {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            units: Mutex::new(HashMap::new()),
            failing: Mutex::new(HashSet::new()),
        })
    }

    pub fn set_active(&self, unit: &str, generation_hex: &str, main_pid: u32) {
        self.units.lock().expect("units lock").insert(
            unit.to_string(),
            UnitInstance {
                invocation_id: Some(id(generation_hex)),
                main_pid,
                is_active: true,
            },
        );
    }

    pub fn set_inactive(&self, unit: &str) {
        self.units.lock().expect("units lock").insert(
            unit.to_string(),
            UnitInstance {
                invocation_id: None,
                main_pid: 0,
                is_active: false,
            },
        );
    }

    pub fn set_failing(&self, unit: &str, failing: bool) {
        let mut failing_units = self.failing.lock().expect("failing lock");
        if failing {
            failing_units.insert(unit.to_string());
        } else {
            failing_units.remove(unit);
        }
    }
}

impl SystemManager for FixtureManager {
    fn unit_instance(&self, unit: &str) -> Result<UnitInstance, InstanceError> {
        if self.failing.lock().expect("failing lock").contains(unit) {
            return Err(InstanceError(format!("{unit} lookup failed")));
        }
        self.units
            .lock()
            .expect("units lock")
            .get(unit)
            .cloned()
            .ok_or_else(|| InstanceError(format!("{unit} is unknown")))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ObservedEvent {
    Published {
        peer: PeerCredentials,
        packet: StatePacket,
    },
    Closed {
        peer: PeerCredentials,
        target: Option<Reference>,
        reason: ConnectionClose,
    },
}

pub struct Recorder {
    events: Mutex<Vec<ObservedEvent>>,
    changed: Condvar,
}

impl Recorder {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            events: Mutex::new(Vec::new()),
            changed: Condvar::new(),
        })
    }

    pub fn events(&self) -> Vec<ObservedEvent> {
        self.events.lock().expect("recorder lock").clone()
    }

    pub fn wait_for(
        &self,
        predicate: impl Fn(&ObservedEvent) -> bool,
        timeout: Duration,
    ) -> Option<ObservedEvent> {
        let deadline = Instant::now() + timeout;
        let mut events = self.events.lock().expect("recorder lock");
        loop {
            if let Some(event) = events.iter().find(|event| predicate(event)) {
                return Some(event.clone());
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return None;
            }
            let (guard, _) = self
                .changed
                .wait_timeout(events, remaining)
                .expect("recorder wait");
            events = guard;
        }
    }
}

impl PublisherObserver for Recorder {
    fn published(&self, peer: PeerCredentials, packet: &StatePacket) {
        self.events
            .lock()
            .expect("recorder lock")
            .push(ObservedEvent::Published {
                peer,
                packet: packet.clone(),
            });
        self.changed.notify_all();
    }

    fn closed(&self, peer: PeerCredentials, target: Option<&Reference>, reason: ConnectionClose) {
        self.events
            .lock()
            .expect("recorder lock")
            .push(ObservedEvent::Closed {
                peer,
                target: target.cloned(),
                reason,
            });
        self.changed.notify_all();
    }
}

pub struct TestDeployment {
    pub dir: PathBuf,
    pub config: DeploymentConfig,
    pub grants: GrantRecord,
    pub socket_path: PathBuf,
    pub grants_path: PathBuf,
    pub gate: Arc<FixtureGate>,
    pub manager: Arc<FixtureManager>,
    pub clock: Arc<dyn MonotonicClock>,
    pub recorder: Arc<Recorder>,
    shutdown: Arc<AtomicBool>,
    thread: Option<JoinHandle<Result<(), ServerError>>>,
}

impl TestDeployment {
    pub fn new(
        label: &str,
        sources: Vec<SourceGates>,
        grants: GrantRecord,
        max_age_ns: u64,
        refresh_ns: u64,
    ) -> Self {
        let dir = std::env::temp_dir().join(unique_name(&format!("luwe-mg-{label}")));
        fs::create_dir_all(&dir).expect("test dir");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("dir mode");
        let socket_path = dir.join("control.sock");
        let grants_path = dir.join("grants.json");
        let config = standard_config(&socket_path, &grants_path, sources, max_age_ns, refresh_ns);
        Self::from_config_and_grants(&dir, config, grants)
    }

    pub fn from_config_and_grants(
        dir: &Path,
        config: DeploymentConfig,
        grants: GrantRecord,
    ) -> Self {
        let socket_path = PathBuf::from(&config.socket.path);
        let grants_path = PathBuf::from(&config.grants_path);
        let config_path = dir.join("deployment.json");
        fs::write(
            &config_path,
            serde_json::to_vec_pretty(&config).expect("config json"),
        )
        .expect("write config");
        fs::set_permissions(&config_path, fs::Permissions::from_mode(0o644)).expect("config mode");
        fs::write(
            &grants_path,
            serde_json::to_vec_pretty(&grants).expect("grants json"),
        )
        .expect("write grants");
        fs::set_permissions(&grants_path, fs::Permissions::from_mode(0o644)).expect("grants mode");

        let gate = FixtureGate::new();
        for source in &config.sources {
            for spec in &source.gates {
                if matches!(spec, GateSpec::Sysfs { .. }) {
                    gate.set(spec, GateObservation::Open);
                }
            }
        }
        let manager = FixtureManager::new();
        manager.set_active(AUTHORITY_UNIT, PUBLISHER_GENERATION_HEX, AUTHORITY_PID);
        manager.set_active(CONSUMER_UNIT, CONSUMER_GENERATION_HEX, std::process::id());
        let clock: Arc<dyn MonotonicClock> = Arc::new(BoottimeClock);
        let recorder = Recorder::new();
        let identity = RuntimeIdentity {
            self_pid: AUTHORITY_PID,
            self_uid: config.publisher.uid,
        };
        let deps = ServerDeps {
            config: Box::new(ProtectedFileConfig::new(&config_path, current_uid())),
            protected_owner_uid: current_uid(),
            gate: gate.clone(),
            clock: Arc::clone(&clock),
            manager: manager.clone(),
            observer: Some(recorder.clone()),
        };
        let server = Server::start(deps, identity).expect("server starts");
        let shutdown = Arc::new(AtomicBool::new(false));
        let thread_shutdown = Arc::clone(&shutdown);
        let thread = thread::spawn(move || server.run_until(thread_shutdown));
        Self {
            dir: dir.to_path_buf(),
            config,
            grants,
            socket_path,
            grants_path,
            gate,
            manager,
            clock,
            recorder,
            shutdown,
            thread: Some(thread),
        }
    }

    pub fn config_path(&self) -> PathBuf {
        self.dir.join("deployment.json")
    }

    pub fn write_config(&self, config: &DeploymentConfig) {
        let temporary = self.dir.join("deployment.json.tmp");
        fs::write(
            &temporary,
            serde_json::to_vec_pretty(config).expect("config json"),
        )
        .expect("write config");
        fs::set_permissions(&temporary, fs::Permissions::from_mode(0o644)).expect("config mode");
        fs::rename(&temporary, self.config_path()).expect("replace config");
    }

    pub fn write_grants(&self, grants: &GrantRecord) {
        let temporary = self.grants_path.with_extension("tmp");
        fs::write(
            &temporary,
            serde_json::to_vec_pretty(grants).expect("grants json"),
        )
        .expect("write grants");
        fs::set_permissions(&temporary, fs::Permissions::from_mode(0o644)).expect("grants mode");
        fs::rename(&temporary, &self.grants_path).expect("replace grants");
    }

    pub fn connect(&self) -> OwnedFd {
        connect_seqpacket(&self.socket_path).expect("connect to publisher")
    }

    fn stop_inner(&mut self) -> Result<(), ServerError> {
        self.shutdown.store(true, Ordering::Relaxed);
        let result = match self.thread.take() {
            Some(thread) => thread.join().expect("server thread panicked"),
            None => Ok(()),
        };
        let _ = fs::remove_dir_all(&self.dir);
        result
    }

    pub fn stop(mut self) -> Result<(), ServerError> {
        self.stop_inner()
    }
}

impl Drop for TestDeployment {
    fn drop(&mut self) {
        if self.thread.is_some() {
            let _ = self.stop_inner();
        }
    }
}

pub enum ClientEvent {
    Packet(Vec<u8>),
    Closed,
    Timeout,
}

pub fn send_watch(fd: RawFd, watch: &ParsedWatch) {
    send_packet(fd, &encode_watch(watch)).expect("send watch");
}

pub fn next_client_event(fd: RawFd, timeout: Duration) -> ClientEvent {
    let deadline = Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return ClientEvent::Timeout;
        }
        let mut poll_entry = [libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        }];
        let ready = poll_fds(&mut poll_entry, remaining.as_millis().max(1) as i32)
            .expect("poll client socket");
        if ready == 0 || poll_entry[0].revents == 0 {
            return ClientEvent::Timeout;
        }
        match recv_packet(fd) {
            Ok(RecvOutcome::WouldBlock) => continue,
            Ok(RecvOutcome::Closed) => return ClientEvent::Closed,
            Ok(RecvOutcome::Packet(packet)) => {
                assert!(packet.fds.is_empty(), "v1 publisher must not send fds");
                return ClientEvent::Packet(packet.payload);
            }
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe
                ) =>
            {
                return ClientEvent::Closed
            }
            Err(error) => panic!("receive from publisher: {error}"),
        }
    }
}

pub fn read_state(fd: RawFd, timeout: Duration) -> StatePacket {
    match next_client_event(fd, timeout) {
        ClientEvent::Packet(bytes) => {
            parse_state(&bytes).expect("publisher emits a valid v1 state packet")
        }
        ClientEvent::Closed => panic!("publisher closed the connection instead of publishing"),
        ClientEvent::Timeout => panic!("timed out waiting for a state packet"),
    }
}

pub fn drain_until_closed_without_packet(fd: RawFd, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        assert!(
            !remaining.is_zero(),
            "publisher kept an invalid subscription open"
        );
        match next_client_event(fd, remaining.max(Duration::from_millis(1))) {
            ClientEvent::Closed => return,
            ClientEvent::Packet(_) => {
                panic!("publisher sent evidence for an invalid subscription")
            }
            ClientEvent::Timeout => continue,
        }
    }
}

pub fn drain_until_closed(fd: RawFd, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        assert!(
            !remaining.is_zero(),
            "publisher did not close an invalidated subscription"
        );
        match next_client_event(fd, remaining.max(Duration::from_millis(1))) {
            ClientEvent::Closed => return,
            ClientEvent::Packet(_) => continue,
            ClientEvent::Timeout => continue,
        }
    }
}

pub fn raw_send_fd(fd: RawFd, payload: &[u8], attached: Option<RawFd>) {
    let mut iovec = libc::iovec {
        iov_base: payload.as_ptr() as *mut libc::c_void,
        iov_len: payload.len(),
    };
    let mut control = [0u8; 64];
    let mut header: libc::msghdr = unsafe { std::mem::zeroed() };
    header.msg_iov = &mut iovec;
    header.msg_iovlen = 1;
    if let Some(attached_fd) = attached {
        let cmsg_space =
            unsafe { libc::CMSG_SPACE(std::mem::size_of::<libc::c_int>() as u32) as usize };
        assert!(cmsg_space <= control.len());
        header.msg_control = control.as_mut_ptr() as *mut libc::c_void;
        header.msg_controllen = cmsg_space;
        unsafe {
            let cmsg = libc::CMSG_FIRSTHDR(&header);
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<libc::c_int>() as u32) as usize;
            let data = libc::CMSG_DATA(cmsg);
            std::ptr::copy_nonoverlapping(
                &attached_fd as *const libc::c_int as *const u8,
                data,
                std::mem::size_of::<libc::c_int>(),
            );
        }
    }
    let sent = unsafe { libc::sendmsg(fd, &header, libc::MSG_NOSIGNAL) };
    assert!(
        sent >= 0,
        "raw send failed: {}",
        std::io::Error::last_os_error()
    );
}

pub fn fd_of(socket: &OwnedFd) -> RawFd {
    socket.as_raw_fd()
}

pub fn create_pipe() -> [RawFd; 2] {
    let mut descriptors = [0 as libc::c_int; 2];
    let result = unsafe { libc::pipe2(descriptors.as_mut_ptr(), libc::O_CLOEXEC) };
    assert_eq!(result, 0);
    descriptors
}

pub fn close_raw(fd: RawFd) {
    unsafe {
        libc::close(fd);
    }
}

pub fn pipe_inode(fd: RawFd) -> u64 {
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    assert_eq!(unsafe { libc::fstat(fd, &mut stat) }, 0);
    stat.st_ino as u64
}

pub fn open_descriptors_for_pipe(inode: u64) -> usize {
    let target = format!("pipe:[{inode}]");
    let mut count = 0;
    let entries = fs::read_dir("/proc/self/fd").expect("read fd table");
    for entry in entries.flatten() {
        if let Ok(link) = fs::read_link(entry.path()) {
            if link.to_string_lossy() == target {
                count += 1;
            }
        }
    }
    count
}

pub fn watcher_binary() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_luwe-audio-mic-gate-watch"))
}

pub fn spawn_watcher(deployment: &TestDeployment, watch: &ParsedWatch) -> Child {
    Command::new(watcher_binary())
        .args([
            "--socket",
            &deployment.socket_path.to_string_lossy(),
            "--card-id",
            &watch.card.id.to_hex(),
            "--card-generation",
            &watch.card.generation.to_hex(),
            "--endpoint-id",
            &watch.endpoint.id.to_hex(),
            "--endpoint-generation",
            &watch.endpoint.generation.to_hex(),
            "--source",
            &watch.source.to_hex(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn watcher child")
}

pub fn spawn_watcher_after_delay(
    deployment: &TestDeployment,
    watch: &ParsedWatch,
    delay_seconds: &str,
) -> Child {
    let watcher = watcher_binary();
    Command::new("sh")
        .args(["-c", &format!("sleep {delay_seconds}; exec \"$@\""), "sh"])
        .arg(&watcher)
        .args([
            "--socket",
            &deployment.socket_path.to_string_lossy(),
            "--card-id",
            &watch.card.id.to_hex(),
            "--card-generation",
            &watch.card.generation.to_hex(),
            "--endpoint-id",
            &watch.endpoint.id.to_hex(),
            "--endpoint-generation",
            &watch.endpoint.generation.to_hex(),
            "--source",
            &watch.source.to_hex(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn delayed watcher child")
}

pub fn read_watcher_state(child: &mut Child, timeout: Duration) -> StatePacket {
    let stdout = child.stdout.take().expect("watcher stdout");
    let (sender, receiver) = std::sync::mpsc::channel();
    thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        let result = reader.read_line(&mut line);
        let _ = sender.send(result.map(|_| line));
    });
    match receiver.recv_timeout(timeout) {
        Ok(Ok(line)) => {
            let value: serde_json::Value =
                serde_json::from_str(line.trim()).expect("watcher JSON line");
            parse_state(
                &serde_json::to_vec(value.get("packet").expect("packet field"))
                    .expect("packet json"),
            )
            .expect("valid state packet")
        }
        Ok(Err(error)) => panic!("watcher read failed: {error}"),
        Err(_) => {
            let _ = child.kill();
            panic!("timed out waiting for watcher state");
        }
    }
}
