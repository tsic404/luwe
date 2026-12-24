use std::ffi::CString;
use std::fmt;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use crate::clock::MonotonicClock;
use crate::config::{socket_path, ConfigError, ConfigSource, DeploymentConfig, GateSpec};
use crate::gate::PhysicalGate;
use crate::grants::{GrantRecord, GrantSource, ProtectedFileGrants};
use crate::ids::{OpaqueId, Reference};
use crate::instance::{InstanceError, SystemManager, UnitInstance};
use crate::process::{bind_process, ProcessBinding};
use crate::protocol::{parse_watch, ParsedWatch, StatePacket};
use crate::socket::{
    accept_peer, bind_seqpacket_listener, message_subject_matches, poll_fds, recv_packet,
    send_packet, PeerCredentials, RecvOutcome,
};
use crate::subscription::{
    observe_gates, resolve_endpoint_gates, CloseReason, Subscription, SubscriptionLimits,
    SubscriptionStep,
};

const WATCH_TIMEOUT_NS: u64 = 5_000_000_000;
const CONFIG_CHECK_INTERVAL_NS: u64 = 100_000_000;
const INSTANCE_CHECK_INTERVAL_NS: u64 = 250_000_000;
const PEER_EXIT_GRACE: Duration = Duration::from_millis(20);
const MIN_TICK_INTERVAL_NS: u64 = 10_000_000;
const MAX_TICK_INTERVAL_NS: u64 = 50_000_000;
const MAX_POLL_TIMEOUT_MS: i32 = 1000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimeIdentity {
    pub self_pid: u32,
    pub self_uid: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionClose {
    WatchTimeout,
    PeerNotAuthorized,
    ProtocolViolation,
    DescriptorRejected,
    MessageSubjectMismatch,
    ConsumerProcessExited,
    ConsumerInstanceChanged,
    ConsumerUnavailable,
    GrantsChanged,
    GrantsUnavailable,
    ConfigChanged,
    ConfigInvalid,
    CouldNotBindProcess,
    WatchUnmatched,
    InvalidObservation,
    EvidenceExpired,
    ClockRegression,
    SequenceExhausted,
    SendFailed,
    ClosedByPeer,
}

impl ConnectionClose {
    pub fn as_str(self) -> &'static str {
        match self {
            ConnectionClose::WatchTimeout => "watch_timeout",
            ConnectionClose::PeerNotAuthorized => "peer_not_authorized",
            ConnectionClose::ProtocolViolation => "protocol_violation",
            ConnectionClose::DescriptorRejected => "descriptor_rejected",
            ConnectionClose::MessageSubjectMismatch => "message_subject_mismatch",
            ConnectionClose::ConsumerProcessExited => "consumer_process_exited",
            ConnectionClose::ConsumerInstanceChanged => "consumer_instance_changed",
            ConnectionClose::ConsumerUnavailable => "consumer_unavailable",
            ConnectionClose::GrantsChanged => "grants_changed",
            ConnectionClose::GrantsUnavailable => "grants_unavailable",
            ConnectionClose::ConfigChanged => "config_changed",
            ConnectionClose::ConfigInvalid => "config_invalid",
            ConnectionClose::CouldNotBindProcess => "could_not_bind_process",
            ConnectionClose::WatchUnmatched => "watch_unmatched",
            ConnectionClose::InvalidObservation => "invalid_observation",
            ConnectionClose::EvidenceExpired => "evidence_expired",
            ConnectionClose::ClockRegression => "clock_regression",
            ConnectionClose::SequenceExhausted => "sequence_exhausted",
            ConnectionClose::SendFailed => "send_failed",
            ConnectionClose::ClosedByPeer => "closed_by_peer",
        }
    }
}

/// Protected diagnostics boundary. Production logs exact published packets and
/// close reasons to the journal; tests record events without parsing stderr.
pub trait PublisherObserver: Send + Sync {
    fn published(&self, peer: PeerCredentials, packet: &StatePacket);
    fn closed(&self, peer: PeerCredentials, target: Option<&Reference>, reason: ConnectionClose);
}

pub struct ServerDeps {
    pub config: Box<dyn ConfigSource>,
    pub protected_owner_uid: u32,
    pub gate: Arc<dyn PhysicalGate>,
    pub clock: Arc<dyn MonotonicClock>,
    pub manager: Arc<dyn SystemManager>,
    pub observer: Option<Arc<dyn PublisherObserver>>,
}

#[derive(Debug)]
pub enum ServerError {
    Config(ConfigError),
    Instance(InstanceError),
    Identity(String),
    AuthorityNotCurrent { unit: String, detail: String },
    AuthorityInstanceChanged,
    Socket(io::Error),
    RestartRequired(&'static str),
    Poll(io::Error),
}

impl fmt::Display for ServerError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ServerError::Config(error) => write!(formatter, "{error}"),
            ServerError::Instance(error) => write!(formatter, "{error}"),
            ServerError::Identity(detail) => write!(formatter, "{detail}"),
            ServerError::AuthorityNotCurrent { unit, detail } => {
                write!(
                    formatter,
                    "authority unit {unit} is not the current instance: {detail}"
                )
            }
            ServerError::AuthorityInstanceChanged => {
                formatter.write_str("publisher authority unit instance changed; restart required")
            }
            ServerError::Socket(error) => write!(formatter, "control socket failure: {error}"),
            ServerError::RestartRequired(detail) => write!(formatter, "{detail}"),
            ServerError::Poll(error) => write!(formatter, "poll failed: {error}"),
        }
    }
}

impl std::error::Error for ServerError {}

struct Connection {
    socket: OwnedFd,
    peer: PeerCredentials,
    process: ProcessBinding,
    consumer_generation: OpaqueId,
    state: ConnectionState,
}

enum ConnectionState {
    AwaitingWatch {
        deadline_ns: u64,
    },
    Active {
        subscription: Box<Subscription>,
        watch: ParsedWatch,
        gates: Vec<GateSpec>,
        config_epoch: u64,
    },
}

impl Connection {
    fn endpoint(&self) -> Option<&Reference> {
        match &self.state {
            ConnectionState::AwaitingWatch { .. } => None,
            ConnectionState::Active { watch, .. } => Some(&watch.endpoint),
        }
    }
}

struct ConfigNotify {
    descriptor: OwnedFd,
}

impl ConfigNotify {
    fn for_path(path: &Path) -> Option<Self> {
        let parent = path.parent()?;
        let raw_fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
        if raw_fd < 0 {
            return None;
        }
        let descriptor = unsafe { OwnedFd::from_raw_fd(raw_fd) };
        let parent_c = CString::new(parent.as_os_str().as_bytes()).ok()?;
        let mask = libc::IN_CLOSE_WRITE
            | libc::IN_MOVED_TO
            | libc::IN_MOVED_FROM
            | libc::IN_CREATE
            | libc::IN_DELETE
            | libc::IN_ATTRIB;
        let watch_descriptor =
            unsafe { libc::inotify_add_watch(descriptor.as_raw_fd(), parent_c.as_ptr(), mask) };
        if watch_descriptor < 0 {
            return None;
        }
        Some(Self { descriptor })
    }

    fn raw_fd(&self) -> RawFd {
        self.descriptor.as_raw_fd()
    }

    fn drain(&self) {
        let mut buffer = [0u8; 4096];
        loop {
            let read = unsafe {
                libc::read(
                    self.descriptor.as_raw_fd(),
                    buffer.as_mut_ptr() as *mut libc::c_void,
                    buffer.len(),
                )
            };
            if read <= 0 {
                break;
            }
        }
    }
}

pub struct Server {
    deps: ServerDeps,
    identity: RuntimeIdentity,
    listener: OwnedFd,
    config: DeploymentConfig,
    is_config_valid: bool,
    config_epoch: u64,
    generation: OpaqueId,
    grants_source: ProtectedFileGrants,
    grants_record: Option<GrantRecord>,
    is_grants_valid: bool,
    consumer_instance: Option<UnitInstance>,
    connections: Vec<Connection>,
    last_config_check_ns: u64,
    last_instance_check_ns: u64,
    config_notify: Option<ConfigNotify>,
    grants_notify: Option<ConfigNotify>,
}

impl Server {
    pub fn start(mut deps: ServerDeps, identity: RuntimeIdentity) -> Result<Self, ServerError> {
        let config = deps.config.load().map_err(ServerError::Config)?;
        if config.publisher.uid != identity.self_uid {
            return Err(ServerError::Identity(format!(
                "publisher uid {} does not match the running identity {}",
                config.publisher.uid, identity.self_uid
            )));
        }
        let generation = verify_self_instance(deps.manager.as_ref(), &config, &identity)?;
        let listener = bind_seqpacket_listener(&socket_path(&config), &config.socket.group)
            .map_err(ServerError::Socket)?;
        let watch_path = deps.config.watch_path().map(Path::to_path_buf);
        let config_notify = watch_path.and_then(|path| ConfigNotify::for_path(&path));
        let grants_notify = ConfigNotify::for_path(Path::new(&config.grants_path));
        let consumer_instance = query_consumer(deps.manager.as_ref(), &config);
        let mut grants_source =
            ProtectedFileGrants::new(PathBuf::from(&config.grants_path), deps.protected_owner_uid);
        let (grants_record, is_grants_valid) = match grants_source.load() {
            Ok(record) => (Some(record), true),
            Err(error) => {
                eprintln!("luwe-audio-mic-gate: current grant record unavailable: {error}");
                (None, false)
            }
        };
        Ok(Self {
            deps,
            identity,
            listener,
            config,
            is_config_valid: true,
            config_epoch: 1,
            generation,
            grants_source,
            grants_record,
            is_grants_valid,
            consumer_instance,
            connections: Vec::new(),
            last_config_check_ns: 0,
            last_instance_check_ns: 0,
            config_notify,
            grants_notify,
        })
    }

    pub fn run(self) -> Result<(), ServerError> {
        self.run_until(Arc::new(AtomicBool::new(false)))
    }

    pub fn run_until(mut self, shutdown: Arc<AtomicBool>) -> Result<(), ServerError> {
        let clock = Arc::clone(&self.deps.clock);
        loop {
            if shutdown.load(Ordering::Relaxed) {
                return Ok(());
            }
            let now = clock.now_ns();
            if let Some(now) = now {
                if now.saturating_sub(self.last_config_check_ns) >= CONFIG_CHECK_INTERVAL_NS {
                    self.last_config_check_ns = now;
                    self.reload_config()?;
                }
                self.reload_grants();
                if !self.connections.is_empty()
                    && now.saturating_sub(self.last_instance_check_ns) >= INSTANCE_CHECK_INTERVAL_NS
                {
                    self.last_instance_check_ns = now;
                    self.recheck_instances()?;
                }
                self.tick_connections(now);
            } else {
                self.close_all(ConnectionClose::ClockRegression);
            }
            let timeout_ms = self.poll_timeout_ms(now);
            let mut poll_fds_vec = Vec::new();
            poll_fds_vec.push(libc::pollfd {
                fd: self.listener.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            });
            let mut notify_indices = Vec::new();
            if let Some(notify) = &self.config_notify {
                poll_fds_vec.push(libc::pollfd {
                    fd: notify.raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                });
                notify_indices.push((poll_fds_vec.len() - 1, false));
            }
            if let Some(notify) = &self.grants_notify {
                poll_fds_vec.push(libc::pollfd {
                    fd: notify.raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                });
                notify_indices.push((poll_fds_vec.len() - 1, true));
            }
            let connection_start = poll_fds_vec.len();
            let connection_socket_fds: Vec<RawFd> = self
                .connections
                .iter()
                .map(|connection| connection.socket.as_raw_fd())
                .collect();
            for connection in &self.connections {
                poll_fds_vec.push(libc::pollfd {
                    fd: connection.socket.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                });
            }
            let process_start = poll_fds_vec.len();
            for connection in &self.connections {
                poll_fds_vec.push(libc::pollfd {
                    fd: connection.process.raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                });
            }
            let ready = poll_fds(&mut poll_fds_vec, timeout_ms).map_err(ServerError::Poll)?;
            if ready == 0 {
                continue;
            }
            for (index, is_grants) in notify_indices {
                if poll_fds_vec[index].revents & libc::POLLIN != 0 {
                    if is_grants {
                        if let Some(notify) = &self.grants_notify {
                            notify.drain();
                        }
                        self.reload_grants();
                    } else {
                        if let Some(notify) = &self.config_notify {
                            notify.drain();
                        }
                        self.reload_config()?;
                        self.reload_grants();
                        self.last_config_check_ns =
                            clock.now_ns().unwrap_or(self.last_config_check_ns);
                    }
                }
            }
            let socket_events: Vec<(RawFd, i16)> = poll_fds_vec[connection_start..process_start]
                .iter()
                .filter(|entry| entry.revents != 0)
                .map(|entry| (entry.fd, entry.revents))
                .collect();
            for (offset, socket_fd) in connection_socket_fds.iter().enumerate() {
                if poll_fds_vec[process_start + offset].revents != 0 {
                    self.close_connection_fd(*socket_fd, ConnectionClose::ConsumerProcessExited);
                }
            }
            for (fd, revents) in socket_events {
                if revents & libc::POLLIN != 0 {
                    self.handle_readable_connection(fd);
                }
                if revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0 {
                    self.close_peer_fd(fd);
                }
            }
            if poll_fds_vec[0].revents & libc::POLLIN != 0 {
                self.accept_pending()?;
            }
        }
    }

    fn reload_config(&mut self) -> Result<(), ServerError> {
        match self.deps.config.load() {
            Ok(new_config) => {
                if new_config.socket != self.config.socket
                    || new_config.authority != self.config.authority
                {
                    self.close_all(ConnectionClose::ConfigChanged);
                    return Err(ServerError::RestartRequired(
                        "socket or authority unit changed; restart the publisher",
                    ));
                }
                if !self.is_config_valid || new_config != self.config {
                    let grants_path_changed = new_config.grants_path != self.config.grants_path;
                    self.config = new_config;
                    if grants_path_changed {
                        self.grants_source = ProtectedFileGrants::new(
                            PathBuf::from(&self.config.grants_path),
                            self.deps.protected_owner_uid,
                        );
                        self.grants_notify =
                            ConfigNotify::for_path(Path::new(&self.config.grants_path));
                        self.grants_record = None;
                        self.is_grants_valid = false;
                    }
                    self.is_config_valid = true;
                    self.config_epoch += 1;
                    self.close_all(ConnectionClose::ConfigChanged);
                }
            }
            Err(error) => {
                if self.is_config_valid {
                    eprintln!("luwe-audio-mic-gate: protected config rejected: {error}");
                    self.is_config_valid = false;
                    self.config_epoch += 1;
                    self.close_all(ConnectionClose::ConfigInvalid);
                }
            }
        }
        Ok(())
    }

    fn reload_grants(&mut self) {
        match self.grants_source.load() {
            Ok(record) => {
                let changed = !self.is_grants_valid || self.grants_record.as_ref() != Some(&record);
                self.grants_record = Some(record);
                self.is_grants_valid = true;
                if changed {
                    self.close_all(ConnectionClose::GrantsChanged);
                }
            }
            Err(error) => {
                if self.is_grants_valid {
                    eprintln!("luwe-audio-mic-gate: current grant record rejected: {error}");
                    self.is_grants_valid = false;
                    self.grants_record = None;
                    self.close_all(ConnectionClose::GrantsUnavailable);
                }
            }
        }
    }

    fn recheck_instances(&mut self) -> Result<(), ServerError> {
        let own = self
            .deps
            .manager
            .unit_instance(&self.config.authority.unit)
            .map_err(ServerError::Instance)?;
        if own.active_generation() != Some(self.generation)
            || own.main_pid != self.identity.self_pid
        {
            self.close_all(ConnectionClose::ConfigChanged);
            return Err(ServerError::AuthorityInstanceChanged);
        }
        self.sync_consumer_identity();
        Ok(())
    }

    fn sync_consumer_identity(&mut self) {
        let consumer = query_consumer(self.deps.manager.as_ref(), &self.config);
        let uid = self.config.consumer.uid;
        match consumer {
            Some(instance) => {
                let changed = self.consumer_instance.as_ref() != Some(&instance);
                if changed {
                    self.close_all(ConnectionClose::ConsumerInstanceChanged);
                }
                let main_pid = instance.main_pid;
                let generation = instance.active_generation();
                self.consumer_instance = Some(instance);
                let mut retained = Vec::new();
                let observer = self.deps.observer.clone();
                for connection in self.connections.drain(..) {
                    if connection.peer.uid == uid
                        && connection.peer.pid == main_pid
                        && Some(connection.consumer_generation) == generation
                    {
                        retained.push(connection);
                    } else {
                        notify_closed(
                            &observer,
                            &connection,
                            ConnectionClose::ConsumerInstanceChanged,
                        );
                    }
                }
                self.connections = retained;
            }
            None => {
                self.close_all(ConnectionClose::ConsumerUnavailable);
                self.consumer_instance = None;
            }
        }
    }

    fn accept_pending(&mut self) -> Result<(), ServerError> {
        let own = self
            .deps
            .manager
            .unit_instance(&self.config.authority.unit)
            .map_err(ServerError::Instance)?;
        if own.active_generation() != Some(self.generation)
            || own.main_pid != self.identity.self_pid
        {
            self.close_all(ConnectionClose::ConfigChanged);
            return Err(ServerError::AuthorityInstanceChanged);
        }
        self.sync_consumer_identity();
        loop {
            match accept_peer(&self.listener) {
                Ok((socket, peer)) => {
                    let Some(now) = self.deps.clock.now_ns() else {
                        continue;
                    };
                    if !self.is_config_valid
                        || peer.uid != self.config.consumer.uid
                        || peer.pid == 0
                    {
                        self.notify_raw_closed(peer, None, ConnectionClose::PeerNotAuthorized);
                        continue;
                    }
                    let Some(instance) = self.consumer_instance.as_ref() else {
                        self.notify_raw_closed(peer, None, ConnectionClose::PeerNotAuthorized);
                        continue;
                    };
                    if peer.pid != instance.main_pid {
                        self.notify_raw_closed(peer, None, ConnectionClose::PeerNotAuthorized);
                        continue;
                    }
                    let Some(generation) = instance.active_generation() else {
                        self.notify_raw_closed(peer, None, ConnectionClose::PeerNotAuthorized);
                        continue;
                    };
                    let process = match bind_process(peer.pid) {
                        Ok(binding) if binding.is_alive() => binding,
                        _ => {
                            self.notify_raw_closed(
                                peer,
                                None,
                                ConnectionClose::CouldNotBindProcess,
                            );
                            continue;
                        }
                    };
                    self.connections.push(Connection {
                        socket,
                        peer,
                        process,
                        consumer_generation: generation,
                        state: ConnectionState::AwaitingWatch {
                            deadline_ns: now.saturating_add(WATCH_TIMEOUT_NS),
                        },
                    });
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) => {
                    eprintln!("luwe-audio-mic-gate: accept failed: {error}");
                    break;
                }
            }
        }
        Ok(())
    }

    fn tick_connections(&mut self, now: u64) {
        let file_descriptors: Vec<RawFd> = self
            .connections
            .iter()
            .map(|connection| connection.socket.as_raw_fd())
            .collect();
        for fd in file_descriptors {
            let Some(index) = self
                .connections
                .iter()
                .position(|connection| connection.socket.as_raw_fd() == fd)
            else {
                continue;
            };
            let mut connection = self.connections.swap_remove(index);
            match self.advance_connection(&mut connection, now) {
                None => self.connections.push(connection),
                Some(reason) => self.notify_closed(&connection, reason),
            }
        }
    }

    fn advance_connection(
        &mut self,
        connection: &mut Connection,
        now: u64,
    ) -> Option<ConnectionClose> {
        match &mut connection.state {
            ConnectionState::AwaitingWatch { deadline_ns } => {
                if now < *deadline_ns {
                    None
                } else {
                    Some(ConnectionClose::WatchTimeout)
                }
            }
            ConnectionState::Active {
                subscription,
                watch,
                gates,
                config_epoch,
            } => {
                if !self.is_config_valid {
                    return Some(ConnectionClose::ConfigInvalid);
                }
                if *config_epoch != self.config_epoch {
                    return Some(ConnectionClose::ConfigChanged);
                }
                if !self.is_grants_valid {
                    return Some(ConnectionClose::GrantsUnavailable);
                }
                let Some(grants) = self.grants_record.as_ref() else {
                    return Some(ConnectionClose::GrantsUnavailable);
                };
                if !connection.process.is_alive() {
                    return Some(ConnectionClose::ConsumerProcessExited);
                }
                let Some(consumer) = self.consumer_instance.as_ref() else {
                    return Some(ConnectionClose::ConsumerUnavailable);
                };
                if consumer.main_pid != connection.peer.pid
                    || Some(connection.consumer_generation) != consumer.active_generation()
                    || connection.peer.uid != self.config.consumer.uid
                {
                    return Some(ConnectionClose::ConsumerInstanceChanged);
                }
                let current_gates = resolve_endpoint_gates(&self.config, grants, watch);
                if current_gates.as_deref() != Some(gates.as_slice()) {
                    return Some(ConnectionClose::GrantsChanged);
                }
                let clock = Arc::clone(&self.deps.clock);
                let Some(observation) =
                    observe_gates(gates, self.deps.gate.as_ref(), clock.as_ref())
                else {
                    return Some(ConnectionClose::ClockRegression);
                };
                let Some(now_after) = clock.now_ns() else {
                    return Some(ConnectionClose::ClockRegression);
                };
                let effective_now = now_after.max(now);
                match subscription.advance(effective_now, observation) {
                    SubscriptionStep::Idle => None,
                    SubscriptionStep::Publish(packet) => {
                        if send_packet(connection.socket.as_raw_fd(), &packet.to_json_bytes())
                            .is_err()
                        {
                            return Some(ConnectionClose::SendFailed);
                        }
                        self.notify_published(connection.peer, &packet);
                        None
                    }
                    SubscriptionStep::Close(reason) => Some(map_subscription_close(reason)),
                }
            }
        }
    }

    fn handle_readable_connection(&mut self, fd: RawFd) {
        let Some(index) = self
            .connections
            .iter()
            .position(|connection| connection.socket.as_raw_fd() == fd)
        else {
            return;
        };
        let mut connection = self.connections.swap_remove(index);
        match self.process_connection_packet(&mut connection) {
            None => self.connections.push(connection),
            Some(reason) => self.notify_closed(&connection, reason),
        }
    }

    fn close_connection_fd(&mut self, fd: RawFd, reason: ConnectionClose) {
        if let Some(index) = self
            .connections
            .iter()
            .position(|connection| connection.socket.as_raw_fd() == fd)
        {
            let connection = self.connections.swap_remove(index);
            self.notify_closed(&connection, reason);
        }
    }

    fn close_peer_fd(&mut self, fd: RawFd) {
        if let Some(index) = self
            .connections
            .iter()
            .position(|connection| connection.socket.as_raw_fd() == fd)
        {
            let connection = self.connections.swap_remove(index);
            let reason = if connection.process.is_alive_after(PEER_EXIT_GRACE) {
                ConnectionClose::ClosedByPeer
            } else {
                ConnectionClose::ConsumerProcessExited
            };
            self.notify_closed(&connection, reason);
        }
    }

    fn process_connection_packet(
        &mut self,
        connection: &mut Connection,
    ) -> Option<ConnectionClose> {
        let received = match recv_packet(connection.socket.as_raw_fd()) {
            Ok(outcome) => outcome,
            Err(error) => {
                if error.kind() == io::ErrorKind::WouldBlock {
                    return None;
                }
                if error.kind() == io::ErrorKind::ConnectionReset
                    || error.kind() == io::ErrorKind::BrokenPipe
                {
                    return Some(self.peer_close_reason(connection));
                }
                eprintln!("luwe-audio-mic-gate: receive failed: {error}");
                return Some(if error.kind() == io::ErrorKind::InvalidData {
                    ConnectionClose::DescriptorRejected
                } else {
                    ConnectionClose::ProtocolViolation
                });
            }
        };
        let packet = match received {
            RecvOutcome::WouldBlock => return None,
            RecvOutcome::Closed => return Some(self.peer_close_reason(connection)),
            RecvOutcome::Packet(packet) => packet,
        };
        if !packet.fds.is_empty() {
            return Some(ConnectionClose::DescriptorRejected);
        }
        if !message_subject_matches(&connection.peer, packet.credentials.as_ref()) {
            return Some(ConnectionClose::MessageSubjectMismatch);
        }
        if !matches!(connection.state, ConnectionState::AwaitingWatch { .. }) {
            return Some(ConnectionClose::ProtocolViolation);
        }
        if !self.is_config_valid {
            return Some(ConnectionClose::ConfigInvalid);
        }
        let Ok(watch) = parse_watch(&packet.payload) else {
            return Some(ConnectionClose::ProtocolViolation);
        };
        if !connection.process.is_alive() {
            return Some(ConnectionClose::ConsumerProcessExited);
        }
        let Some(consumer) = query_consumer(self.deps.manager.as_ref(), &self.config) else {
            return Some(ConnectionClose::ConsumerUnavailable);
        };
        if consumer.main_pid != connection.peer.pid
            || Some(connection.consumer_generation) != consumer.active_generation()
            || connection.peer.uid != self.config.consumer.uid
        {
            return Some(ConnectionClose::ConsumerInstanceChanged);
        }
        if !self.is_grants_valid {
            return Some(ConnectionClose::GrantsUnavailable);
        }
        let Some(grants) = self.grants_record.as_ref() else {
            return Some(ConnectionClose::GrantsUnavailable);
        };
        let Some(gates) = resolve_endpoint_gates(&self.config, grants, &watch) else {
            return Some(ConnectionClose::WatchUnmatched);
        };
        let clock = Arc::clone(&self.deps.clock);
        let Some(watch_received_at_ns) = clock.now_ns() else {
            return Some(ConnectionClose::ClockRegression);
        };
        let Some(observation) = observe_gates(&gates, self.deps.gate.as_ref(), clock.as_ref())
        else {
            return Some(ConnectionClose::ClockRegression);
        };
        let limits = SubscriptionLimits {
            max_age_ns: self.config.max_age_ns,
            refresh_ns: self.config.refresh_ns,
        };
        match Subscription::begin(
            watch.clone(),
            limits,
            self.generation,
            watch_received_at_ns,
            observation,
        ) {
            Ok((subscription, initial_packet)) => {
                if send_packet(
                    connection.socket.as_raw_fd(),
                    &initial_packet.to_json_bytes(),
                )
                .is_err()
                {
                    return Some(ConnectionClose::SendFailed);
                }
                self.notify_published(connection.peer, &initial_packet);
                connection.state = ConnectionState::Active {
                    subscription: Box::new(subscription),
                    watch,
                    gates,
                    config_epoch: self.config_epoch,
                };
                None
            }
            Err(reason) => Some(map_subscription_close(reason)),
        }
    }

    fn close_all(&mut self, reason: ConnectionClose) {
        let observer = self.deps.observer.clone();
        for connection in self.connections.drain(..) {
            notify_closed(&observer, &connection, reason);
        }
    }

    fn peer_close_reason(&self, connection: &Connection) -> ConnectionClose {
        if connection.process.is_alive_after(PEER_EXIT_GRACE) {
            ConnectionClose::ClosedByPeer
        } else {
            ConnectionClose::ConsumerProcessExited
        }
    }

    fn notify_published(&self, peer: PeerCredentials, packet: &StatePacket) {
        notify_published(&self.deps.observer, peer, packet);
    }

    fn notify_closed(&self, connection: &Connection, reason: ConnectionClose) {
        notify_closed(&self.deps.observer, connection, reason);
    }

    fn notify_raw_closed(
        &self,
        peer: PeerCredentials,
        target: Option<&Reference>,
        reason: ConnectionClose,
    ) {
        notify_closed_target(&self.deps.observer, peer, target, reason);
    }

    fn poll_timeout_ms(&self, now: Option<u64>) -> i32 {
        let mut timeout_ns = CONFIG_CHECK_INTERVAL_NS;
        if let Some(now) = now {
            timeout_ns = timeout_ns.min(
                CONFIG_CHECK_INTERVAL_NS
                    .saturating_sub(now.saturating_sub(self.last_config_check_ns)),
            );
            if !self.connections.is_empty() {
                timeout_ns = timeout_ns.min(
                    INSTANCE_CHECK_INTERVAL_NS
                        .saturating_sub(now.saturating_sub(self.last_instance_check_ns)),
                );
                if self
                    .connections
                    .iter()
                    .any(|connection| matches!(connection.state, ConnectionState::Active { .. }))
                {
                    timeout_ns = timeout_ns.min(self.tick_interval_ns());
                }
                for connection in &self.connections {
                    if let ConnectionState::AwaitingWatch { deadline_ns } = connection.state {
                        timeout_ns = timeout_ns.min(deadline_ns.saturating_sub(now));
                    }
                }
            }
        }
        let milliseconds = timeout_ns
            .div_ceil(1_000_000)
            .clamp(1, MAX_POLL_TIMEOUT_MS as u64);
        milliseconds as i32
    }

    fn tick_interval_ns(&self) -> u64 {
        (self.config.refresh_ns / 4).clamp(MIN_TICK_INTERVAL_NS, MAX_TICK_INTERVAL_NS)
    }
}

fn map_subscription_close(reason: CloseReason) -> ConnectionClose {
    match reason {
        CloseReason::ObservedBeforeWatch | CloseReason::InvalidObservation => {
            ConnectionClose::InvalidObservation
        }
        CloseReason::EvidenceExpired => ConnectionClose::EvidenceExpired,
        CloseReason::ClockRegression => ConnectionClose::ClockRegression,
        CloseReason::SequenceExhausted => ConnectionClose::SequenceExhausted,
    }
}

fn notify_published(
    observer: &Option<Arc<dyn PublisherObserver>>,
    peer: PeerCredentials,
    packet: &StatePacket,
) {
    if let Some(observer) = observer {
        observer.published(peer, packet);
    }
}

fn notify_closed(
    observer: &Option<Arc<dyn PublisherObserver>>,
    connection: &Connection,
    reason: ConnectionClose,
) {
    notify_closed_target(observer, connection.peer, connection.endpoint(), reason);
}

fn notify_closed_target(
    observer: &Option<Arc<dyn PublisherObserver>>,
    peer: PeerCredentials,
    target: Option<&Reference>,
    reason: ConnectionClose,
) {
    if let Some(observer) = observer {
        observer.closed(peer, target, reason);
    }
}

fn verify_self_instance(
    manager: &dyn SystemManager,
    config: &DeploymentConfig,
    identity: &RuntimeIdentity,
) -> Result<OpaqueId, ServerError> {
    let instance = manager
        .unit_instance(&config.authority.unit)
        .map_err(ServerError::Instance)?;
    let Some(generation) = instance.active_generation() else {
        return Err(ServerError::AuthorityNotCurrent {
            unit: config.authority.unit.clone(),
            detail: "unit is not active".into(),
        });
    };
    if instance.main_pid != identity.self_pid {
        return Err(ServerError::AuthorityNotCurrent {
            unit: config.authority.unit.clone(),
            detail: format!(
                "MainPID {} does not match running pid {}",
                instance.main_pid, identity.self_pid
            ),
        });
    }
    Ok(generation)
}

fn query_consumer(manager: &dyn SystemManager, config: &DeploymentConfig) -> Option<UnitInstance> {
    match manager.unit_instance(&config.consumer.unit) {
        Ok(instance)
            if instance.is_active && instance.invocation_id.is_some() && instance.main_pid != 0 =>
        {
            Some(instance)
        }
        _ => None,
    }
}
