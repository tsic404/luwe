use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs::{File, OpenOptions};
use std::io::Read;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::backend_channel::{
    encode_backend_reply, encode_observe_request, encode_seal_request, encode_unavailable_request,
    parse_change_gate_seal, BackendClient, BackendClientError, BackendReject, BackendReply,
    BackendSealRequest, MAX_BACKEND_PACKET_BYTES,
};
use crate::config::{
    read_protected_bytes, write_protected_file, ConfigError, ProducerDeploymentConfig,
};
use crate::device_grants::{load_protected_device_grants, DeviceGrantRecord, InputCapability};
use crate::ids::OpaqueId;
use crate::instance::{InstanceError, SystemManager};
use crate::process::{bind_process, process_parent_pid, ProcessBinding};
use crate::proven_bindings::{
    BindingDirection, ProvenBindingRecord, ProvenCardBinding, ProvenInputBinding,
};
use crate::socket::{
    accept_peer, bind_seqpacket_listener, enable_passcred, message_subject_matches, poll_fds,
    recv_packet_with_limit, send_packet, PeerCredentials, RecvOutcome,
};
use crate::strict_json::{has_object_record_shape, parse_unique_value, Nullable};

pub const BACKEND_AUTHORIZATION_VERSION: u64 = 1;
pub const PRODUCER_OBSERVE_INTERVAL: Duration = Duration::from_millis(100);
pub const MAX_GRAPH_PROBE_BYTES: usize = 4 * 1024 * 1024;

/// Kernel identity of one actually opened character device. The managed
/// producer derives it from `fstat` on the opened descriptor and the kernel
/// `/sys/dev/char/<major>:<minor>` instance path, never from graph attributes.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KernelDeviceIdentity {
    pub major: u32,
    pub minor: u32,
    pub sysfs_path: String,
    pub node_inode: u64,
}

impl KernelDeviceIdentity {
    pub fn from_fd(file: &File) -> Result<Self, ProducerError> {
        let metadata = file
            .metadata()
            .map_err(|error| ProducerError::Probe(format!("device stat failed: {error}")))?;
        if !metadata.file_type().is_char_device() {
            return Err(ProducerError::Probe(
                "granted node is not a character device".into(),
            ));
        }
        let rdev = metadata.rdev();
        let major = libc::major(rdev);
        let minor = libc::minor(rdev);
        let link = PathBuf::from(format!("/sys/dev/char/{major}:{minor}"));
        let canonical = std::fs::canonicalize(&link).map_err(|error| {
            ProducerError::Probe(format!("kernel device identity unavailable: {error}"))
        })?;
        let Some(sysfs_path) = canonical.to_str().map(ToOwned::to_owned) else {
            return Err(ProducerError::Probe(
                "kernel device identity is not UTF-8".into(),
            ));
        };
        if !sysfs_path.starts_with("/sys/devices/") {
            return Err(ProducerError::Probe(
                "kernel device identity is not a real /sys/devices instance".into(),
            ));
        }
        Ok(Self {
            major,
            minor,
            sysfs_path,
            node_inode: metadata.ino(),
        })
    }

    fn validate(&self, field: &'static str) -> Result<(), ConfigError> {
        let parsed = Path::new(&self.sysfs_path);
        let canonical = parsed.is_absolute()
            && parsed
                .components()
                .all(|component| matches!(component, Component::RootDir | Component::Normal(_)))
            && self.sysfs_path.starts_with("/sys/devices/");
        if !canonical {
            return Err(ConfigError::Invalid {
                field,
                reason:
                    "sysfs_path must be a canonical kernel device instance path under /sys/devices"
                        .into(),
            });
        }
        if self.node_inode == 0 {
            return Err(ConfigError::Invalid {
                field,
                reason: "node_inode must name the opened device node's lifecycle inode".into(),
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackendAuthorizationInput {
    pub actual_input: OpaqueId,
    pub node_path: String,
    pub node_device: KernelDeviceIdentity,
    pub direction: BindingDirection,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackendAuthorizationEntry {
    pub grant: OpaqueId,
    pub device_instance: OpaqueId,
    pub card_node: String,
    pub card_device: KernelDeviceIdentity,
    pub inputs: Vec<BackendAuthorizationInput>,
}

/// The protected authorization result the M-R1 managed device policy hands to
/// the managed graph backend when it grants actual ALSA objects. The opaque
/// grant identifiers travel with the concrete ALSA nodes the policy opened.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackendAuthorization {
    pub v: u64,
    pub group_generation: OpaqueId,
    pub entries: Vec<BackendAuthorizationEntry>,
}

impl BackendAuthorization {
    pub fn from_json(bytes: &[u8]) -> Result<Self, ConfigError> {
        let value = parse_unique_value(bytes)
            .map_err(|error| ConfigError::Json(error.message().to_string()))?;
        if !has_object_record_shape(&value, &["entries"])
            || !value["entries"].as_array().is_some_and(|entries| {
                entries.iter().all(|entry| {
                    has_object_record_shape(entry, &["inputs"])
                        && entry["inputs"]
                            .as_array()
                            .is_some_and(|inputs| inputs.iter().all(|input| input.is_object()))
                })
            })
        {
            return Err(ConfigError::Json(
                "backend authorization must be a JSON object with object entry and input arrays"
                    .into(),
            ));
        }
        let record: Self =
            serde_json::from_value(value).map_err(|error| ConfigError::Json(error.to_string()))?;
        record.validate()?;
        Ok(record)
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.v != BACKEND_AUTHORIZATION_VERSION {
            return Err(ConfigError::Invalid {
                field: "v",
                reason: format!(
                    "backend authorization version must be {BACKEND_AUTHORIZATION_VERSION}"
                ),
            });
        }
        let mut grants = BTreeSet::new();
        let mut instances = BTreeSet::new();
        let mut inputs = BTreeSet::new();
        for (index, entry) in self.entries.iter().enumerate() {
            if !grants.insert(entry.grant) {
                return Err(ConfigError::Invalid {
                    field: "entries",
                    reason: format!("entries[{index}].grant is repeated"),
                });
            }
            if !instances.insert(entry.device_instance) {
                return Err(ConfigError::Invalid {
                    field: "entries",
                    reason: format!("entries[{index}].device_instance is repeated"),
                });
            }
            validate_node_path("entries.card_node", &entry.card_node)?;
            entry.card_device.validate("entries.card_device")?;
            for (input_index, input) in entry.inputs.iter().enumerate() {
                if !inputs.insert(input.actual_input) {
                    return Err(ConfigError::Invalid {
                        field: "entries",
                        reason: format!(
                            "entries[{index}].inputs[{input_index}].actual_input is repeated"
                        ),
                    });
                }
                if input.direction != BindingDirection::Capture {
                    return Err(ConfigError::Invalid {
                        field: "entries",
                        reason: format!(
                            "entries[{index}].inputs[{input_index}].direction must be capture"
                        ),
                    });
                }
                validate_node_path("entries.inputs.node_path", &input.node_path)?;
                input.node_device.validate("entries.inputs.node_device")?;
            }
        }
        Ok(())
    }

    /// Atomically publish the protected authorization result the M-R1 managed
    /// device policy hands to the managed graph backend. The authorization
    /// carries the issued `grant`, `device_instance`, opened ALSA node paths
    /// and their kernel device identities; it is never a device grant itself.
    pub fn publish_protected(
        &self,
        path: &Path,
        expected_owner_uid: u32,
    ) -> Result<(), ConfigError> {
        self.validate()?;
        let mut payload = serde_json::to_vec_pretty(self)
            .map_err(|error| ConfigError::Json(error.to_string()))?;
        payload.push(b'\n');
        write_protected_file(path, expected_owner_uid, 0o640, &payload)
    }
}

fn validate_node_path(field: &'static str, path: &str) -> Result<(), ConfigError> {
    let parsed = Path::new(path);
    if !parsed.is_absolute() || parsed.components().collect::<std::path::PathBuf>() != parsed {
        return Err(ConfigError::Invalid {
            field,
            reason: "must be an absolute normalized device node path".into(),
        });
    }
    Ok(())
}

#[derive(Debug)]
pub enum ProducerError {
    Identity(String),
    Instance(InstanceError),
    Config(ConfigError),
    Probe(String),
    Channel(String),
    Registrar(BackendClientError),
}

impl std::fmt::Display for ProducerError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ProducerError::Identity(detail) => formatter.write_str(detail),
            ProducerError::Instance(error) => write!(formatter, "{error}"),
            ProducerError::Config(error) => write!(formatter, "{error}"),
            ProducerError::Probe(detail) => write!(formatter, "graph probe failed: {detail}"),
            ProducerError::Channel(detail) => write!(formatter, "change gate failed: {detail}"),
            ProducerError::Registrar(error) => {
                write!(formatter, "registrar channel failed: {error}")
            }
        }
    }
}

impl std::error::Error for ProducerError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProducerIdentity {
    pub self_pid: u32,
    pub self_uid: u32,
}

struct OpenedNode {
    _file: File,
    path: String,
    identity: KernelDeviceIdentity,
    card: Option<u32>,
    device: Option<u32>,
}

struct GraphDevice {
    id: Option<u64>,
    serial: u64,
    alsa_card: Option<u32>,
    device_path: Option<String>,
    profile_facts: Vec<u8>,
}

struct GraphNode {
    serial: u64,
    media_class: Option<String>,
    device_id: Option<u64>,
    alsa_card: Option<u32>,
    alsa_device: Option<u32>,
    alsa_pcm: Option<String>,
    device_path: Option<String>,
    state: Option<String>,
    profile_facts: Vec<u8>,
}

struct GraphModel {
    devices: Vec<GraphDevice>,
    nodes: Vec<GraphNode>,
}

impl GraphModel {
    fn parse(bytes: &[u8]) -> Result<Self, ConfigError> {
        let value = parse_unique_value(bytes)
            .map_err(|error| ConfigError::Json(error.message().to_string()))?;
        let items = value
            .as_array()
            .ok_or_else(|| ConfigError::Json("graph probe output must be a JSON array".into()))?;
        let mut devices = Vec::new();
        let mut nodes = Vec::new();
        for item in items {
            let Some(object) = item.as_object() else {
                continue;
            };
            let object_type = object
                .get("type")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let info = object.get("info").and_then(Value::as_object);
            let props = info
                .and_then(|info| info.get("props"))
                .and_then(Value::as_object)
                .or_else(|| object.get("props").and_then(Value::as_object));
            let Some(props) = props else {
                continue;
            };
            let Some(serial) = prop_u64(props, "object.serial") else {
                continue;
            };
            let params = info.and_then(|info| info.get("params")).cloned();
            let state = info
                .and_then(|info| info.get("state"))
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            let id = object.get("id").and_then(Value::as_u64);
            if object_type.contains("Device") {
                let device_path = prop_string(props, "device.path");
                let alsa_card = prop_u32(props, "api.alsa.card");
                devices.push(GraphDevice {
                    id,
                    serial,
                    alsa_card,
                    profile_facts: device_profile_facts(
                        device_path.as_deref(),
                        alsa_card,
                        params.as_ref(),
                    ),
                    device_path,
                });
            } else if object_type.contains("Node") {
                let media_class = prop_string(props, "media.class");
                let device_id = prop_u64(props, "device.id");
                let alsa_card = prop_u32(props, "api.alsa.card");
                let alsa_device = prop_u32(props, "api.alsa.device");
                let alsa_pcm = prop_string(props, "api.alsa.pcm");
                let device_path = prop_string(props, "device.path");
                nodes.push(GraphNode {
                    serial,
                    profile_facts: node_profile_facts(
                        media_class.as_deref(),
                        device_id,
                        alsa_card,
                        alsa_device,
                        alsa_pcm.as_deref(),
                        device_path.as_deref(),
                        params.as_ref(),
                    ),
                    media_class,
                    device_id,
                    alsa_card,
                    alsa_device,
                    alsa_pcm,
                    device_path,
                    state,
                });
            }
        }
        Ok(Self { devices, nodes })
    }

    fn match_device(&self, opened: &OpenedNode) -> Option<&GraphDevice> {
        let matches: Vec<&GraphDevice> = self
            .devices
            .iter()
            .filter(|device| {
                device.device_path.as_deref() == Some(opened.path.as_str())
                    && opened
                        .card
                        .map(|card| device.alsa_card == Some(card))
                        .unwrap_or(true)
            })
            .collect();
        (matches.len() == 1).then(|| matches[0])
    }

    fn match_input(&self, device: &GraphDevice, opened: &OpenedNode) -> Option<&GraphNode> {
        let parent_id = device.id?;
        let matches: Vec<&GraphNode> = self
            .nodes
            .iter()
            .filter(|node| {
                let is_source = node
                    .media_class
                    .as_deref()
                    .is_some_and(|class| class.starts_with("Audio/Source"));
                if !is_source {
                    return false;
                }
                if node.device_id != Some(parent_id) {
                    return false;
                }
                if node.device_path.as_deref() != Some(opened.path.as_str()) {
                    return false;
                }
                if let Some(card) = opened.card {
                    if node.alsa_card != Some(card) {
                        return false;
                    }
                }
                if let Some(device_index) = opened.device {
                    if node.alsa_device != Some(device_index)
                        || node.alsa_pcm.as_deref() != Some("capture")
                    {
                        return false;
                    }
                }
                true
            })
            .collect();
        (matches.len() == 1).then(|| matches[0])
    }
}

fn profile_params(params: Option<&Value>) -> Value {
    let mut profiles: Vec<String> = Vec::new();
    let mut props_profile: Option<String> = None;
    if let Some(params) = params.and_then(Value::as_object) {
        if let Some(entries) = params.get("Profile").and_then(Value::as_array) {
            let active: Vec<&Value> = entries
                .iter()
                .filter(|entry| entry.get("active").and_then(Value::as_bool) == Some(true))
                .collect();
            let chosen = if active.is_empty() {
                entries.iter().collect()
            } else {
                active
            };
            for entry in chosen {
                if let Some(name) = entry.get("name").and_then(Value::as_str) {
                    profiles.push(name.to_string());
                }
            }
        }
        if let Some(props) = params.get("Props").and_then(Value::as_object) {
            if let Some(name) = props.get("profile").and_then(Value::as_str) {
                props_profile = Some(name.to_string());
            }
        }
    }
    serde_json::json!({
        "profiles": profiles,
        "props_profile": props_profile,
    })
}

fn device_profile_facts(
    device_path: Option<&str>,
    alsa_card: Option<u32>,
    params: Option<&Value>,
) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "device_path": device_path,
        "alsa_card": alsa_card,
        "profile": profile_params(params),
    }))
    .unwrap_or_default()
}

fn node_profile_facts(
    media_class: Option<&str>,
    device_id: Option<u64>,
    alsa_card: Option<u32>,
    alsa_device: Option<u32>,
    alsa_pcm: Option<&str>,
    device_path: Option<&str>,
    params: Option<&Value>,
) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "media_class": media_class,
        "device_id": device_id,
        "alsa_card": alsa_card,
        "alsa_device": alsa_device,
        "alsa_pcm": alsa_pcm,
        "device_path": device_path,
        "profile": profile_params(params),
    }))
    .unwrap_or_default()
}

fn prop_u64(props: &serde_json::Map<String, Value>, key: &str) -> Option<u64> {
    match props.get(key) {
        Some(Value::Number(number)) => number.as_u64(),
        Some(Value::String(text)) => text.parse().ok(),
        _ => None,
    }
}

fn prop_u32(props: &serde_json::Map<String, Value>, key: &str) -> Option<u32> {
    prop_u64(props, key).and_then(|value| u32::try_from(value).ok())
}

fn prop_string(props: &serde_json::Map<String, Value>, key: &str) -> Option<String> {
    props
        .get(key)
        .and_then(Value::as_str)
        .map(ToOwned::to_owned)
}

fn parse_alsa_node_name(path: &str) -> Option<(u32, Option<u32>)> {
    let name = Path::new(path).file_name().and_then(OsStr::to_str)?;
    if let Some(rest) = name.strip_prefix("controlC") {
        return Some((rest.parse::<u32>().ok()?, None));
    }
    if let Some(rest) = name.strip_prefix("pcmC") {
        let (card_text, rest) = rest.split_once('D')?;
        let (device_text, direction) = rest.split_at(rest.len().checked_sub(1)?);
        if direction != "c" {
            return None;
        }
        return Some((
            card_text.parse::<u32>().ok()?,
            Some(device_text.parse::<u32>().ok()?),
        ));
    }
    None
}

fn open_node(path: &str, expected: &KernelDeviceIdentity) -> Option<OpenedNode> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .ok()?;
    let metadata = file.metadata().ok()?;
    if !metadata.file_type().is_char_device() {
        return None;
    }
    let identity = KernelDeviceIdentity::from_fd(&file).ok()?;
    if &identity != expected {
        return None;
    }
    let (card, device) = match parse_alsa_node_name(path) {
        Some((card, device)) => {
            if identity.major != 116 {
                return None;
            }
            (Some(card), device)
        }
        None => {
            if path.starts_with("/dev/snd/") {
                return None;
            }
            (None, None)
        }
    };
    Some(OpenedNode {
        _file: file,
        path: path.to_string(),
        identity,
        card,
        device,
    })
}

/// Collect the kernel device identities actually held open by the managed
/// PipeWire backend process. This is the backend-owned open proof: the
/// producer never trusts an ordinary graph attribute or its own reopen alone.
pub fn proc_backend_opened_devices(pid: u32) -> Result<Vec<KernelDeviceIdentity>, ProducerError> {
    let binding = bind_process(pid)
        .map_err(|error| ProducerError::Probe(format!("backend process unavailable: {error}")))?;
    if !binding.is_alive() {
        return Err(ProducerError::Probe(
            "managed PipeWire backend process is not alive".into(),
        ));
    }
    let directory = PathBuf::from(format!("/proc/{pid}/fd"));
    let entries = std::fs::read_dir(&directory)
        .map_err(|error| ProducerError::Probe(format!("backend fd table unavailable: {error}")))?;
    let mut identities: BTreeSet<KernelDeviceIdentity> = BTreeSet::new();
    for entry in entries.flatten() {
        let Ok(metadata) = std::fs::metadata(entry.path()) else {
            continue;
        };
        if !metadata.file_type().is_char_device() {
            continue;
        }
        let rdev = metadata.rdev();
        let major = libc::major(rdev);
        let minor = libc::minor(rdev);
        let Ok(canonical) = std::fs::canonicalize(format!("/sys/dev/char/{major}:{minor}")) else {
            continue;
        };
        let Some(sysfs_path) = canonical.to_str().map(ToOwned::to_owned) else {
            continue;
        };
        if sysfs_path.starts_with("/sys/devices/") {
            identities.insert(KernelDeviceIdentity {
                major,
                minor,
                sysfs_path,
                node_inode: metadata.ino(),
            });
        }
    }
    Ok(identities.into_iter().collect())
}

pub struct StreamProofContext<'a> {
    pub pipewire_pid: u32,
    pub opened_path: &'a str,
    pub identity: &'a KernelDeviceIdentity,
    pub node_serial: u64,
    pub alsa_card: Option<u32>,
    pub alsa_device: Option<u32>,
    pub alsa_pcm: Option<&'a str>,
    pub node_state: Option<&'a str>,
}

pub trait StreamOpenProof: Send + Sync {
    fn object_uses_open(&self, context: &StreamProofContext<'_>) -> Result<bool, ProducerError>;
}

/// Production proof that the graph object actually uses the backend's opened
/// device: the node must not be suspended/errored, the managed backend PID
/// must hold an fd for the exact authorized device node (same lifecycle
/// inode), and for an ALSA capture node the kernel PCM substream must be OPEN
/// with `owner_pid` equal to that backend PID.
pub struct ProcStreamOpenProof {
    proc_root: PathBuf,
}

impl ProcStreamOpenProof {
    pub fn system() -> Self {
        Self {
            proc_root: PathBuf::from("/proc"),
        }
    }

    pub fn with_proc_root(proc_root: impl Into<PathBuf>) -> Self {
        Self {
            proc_root: proc_root.into(),
        }
    }

    fn backend_holds_node(
        &self,
        pid: u32,
        path: &str,
        identity: &KernelDeviceIdentity,
    ) -> Result<bool, ProducerError> {
        let fd_dir = self.proc_root.join(pid.to_string()).join("fd");
        let entries = match std::fs::read_dir(&fd_dir) {
            Ok(entries) => entries,
            Err(_) => return Ok(false),
        };
        for entry in entries.flatten() {
            let Ok(target) = std::fs::read_link(entry.path()) else {
                continue;
            };
            if target != Path::new(path) {
                continue;
            }
            let fd_name = entry.file_name();
            let fdinfo = self
                .proc_root
                .join(pid.to_string())
                .join("fdinfo")
                .join(&fd_name);
            let Ok(info) = std::fs::read_to_string(&fdinfo) else {
                continue;
            };
            let inode = info.lines().find_map(|line| {
                let (key, value) = line.split_once(':')?;
                (key.trim() == "ino")
                    .then(|| value.trim().parse::<u64>().ok())
                    .flatten()
            });
            if inode == Some(identity.node_inode) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn capture_stream_is_open_owned_by(
        &self,
        pid: u32,
        card: u32,
        device: u32,
    ) -> Result<bool, ProducerError> {
        let dir = self
            .proc_root
            .join("asound")
            .join(format!("card{card}"))
            .join(format!("pcm{device}c"));
        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(_) => return Ok(false),
        };
        for entry in entries.flatten() {
            let Some(name) = entry.file_name().to_str().map(ToOwned::to_owned) else {
                continue;
            };
            if !name.starts_with("sub") {
                continue;
            }
            let Ok(status) = std::fs::read_to_string(entry.path().join("status")) else {
                continue;
            };
            let mut open = false;
            let mut owner = None;
            for line in status.lines() {
                let Some((key, value)) = line.split_once(':') else {
                    continue;
                };
                match key.trim() {
                    "state" => open = value.trim() == "OPEN",
                    "owner_pid" => owner = value.trim().parse::<u32>().ok(),
                    _ => {}
                }
            }
            if open && owner == Some(pid) {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

impl StreamOpenProof for ProcStreamOpenProof {
    fn object_uses_open(&self, context: &StreamProofContext<'_>) -> Result<bool, ProducerError> {
        if !matches!(context.node_state, Some("running") | Some("idle")) {
            return Ok(false);
        }
        if !self.backend_holds_node(context.pipewire_pid, context.opened_path, context.identity)? {
            return Ok(false);
        }
        let (Some(card), Some(device), Some("capture")) =
            (context.alsa_card, context.alsa_device, context.alsa_pcm)
        else {
            // Non-ALSA fixture nodes have no kernel PCM stream; the exact
            // opened device node and lifecycle inode are the open proof.
            return Ok(true);
        };
        self.capture_stream_is_open_owned_by(context.pipewire_pid, card, device)
    }
}

fn revision_id(parts: &[&[u8]]) -> OpaqueId {
    let mut hash: u128 = 0x6c62_272e_07bb_0142_62b8_2175_6295_c58d;
    for part in parts {
        for byte in *part {
            hash ^= u128::from(*byte);
            hash = hash.wrapping_mul(0x0000_0000_0100_0000_0000_0000_0000_013b);
        }
        hash ^= u128::from(u8::MAX);
        hash = hash.wrapping_mul(0x0000_0000_0100_0000_0000_0000_0000_013b);
    }
    OpaqueId::from_bytes(hash.to_be_bytes())
}

struct GateConnection {
    socket: OwnedFd,
    peer: PeerCredentials,
    process: ProcessBinding,
}

enum ObservationContext {
    Ready(ObservationInputs),
    Unavailable { backend_generation: OpaqueId },
}

struct ObservationInputs {
    backend_generation: OpaqueId,
    pipewire_pid: u32,
    grants: DeviceGrantRecord,
    authorization: BackendAuthorization,
}

pub struct GraphProducer {
    manager: Arc<dyn SystemManager>,
    config: ProducerDeploymentConfig,
    owner_uid: u32,
    identity: ProducerIdentity,
    group_generation: OpaqueId,
    listener: OwnedFd,
    connections: Vec<GateConnection>,
    registrar: Option<BackendClient>,
    held_fds: Vec<File>,
    last_reported: Option<ProvenBindingRecord>,
    stream_proof: Arc<dyn StreamOpenProof>,
}

impl GraphProducer {
    pub fn start(
        manager: Arc<dyn SystemManager>,
        config: ProducerDeploymentConfig,
        owner_uid: u32,
        identity: ProducerIdentity,
        group_generation: OpaqueId,
    ) -> Result<Self, ProducerError> {
        Self::start_with_stream_proof(
            manager,
            config,
            owner_uid,
            identity,
            group_generation,
            Arc::new(ProcStreamOpenProof::system()),
        )
    }

    pub fn start_with_stream_proof(
        manager: Arc<dyn SystemManager>,
        config: ProducerDeploymentConfig,
        owner_uid: u32,
        identity: ProducerIdentity,
        group_generation: OpaqueId,
        stream_proof: Arc<dyn StreamOpenProof>,
    ) -> Result<Self, ProducerError> {
        if config.producer.uid != identity.self_uid {
            return Err(ProducerError::Identity(format!(
                "producer uid {} does not match the running identity {}",
                config.producer.uid, identity.self_uid
            )));
        }
        let _ = verify_own_unit(manager.as_ref(), &config, identity)?;
        let listener = bind_seqpacket_listener(
            Path::new(&config.change_gate.path),
            &config.change_gate.group,
        )
        .map_err(|error| ProducerError::Channel(error.to_string()))?;
        Ok(Self {
            manager,
            config,
            owner_uid,
            identity,
            group_generation,
            listener,
            connections: Vec::new(),
            registrar: None,
            held_fds: Vec::new(),
            last_reported: None,
            stream_proof,
        })
    }

    pub fn change_gate_path(&self) -> &Path {
        Path::new(&self.config.change_gate.path)
    }

    pub fn run_until(mut self, shutdown: Arc<AtomicBool>) -> Result<(), ProducerError> {
        let mut last_report = Instant::now()
            .checked_sub(PRODUCER_OBSERVE_INTERVAL)
            .unwrap_or_else(Instant::now);
        loop {
            if shutdown.load(Ordering::Relaxed) {
                return Ok(());
            }
            self.poll_change_gate(50)?;
            if Instant::now().duration_since(last_report) >= PRODUCER_OBSERVE_INTERVAL {
                last_report = Instant::now();
                if let Err(error) = self.probe_and_report_interleaved() {
                    eprintln!("luwe-audio-graph-producer: observation failed: {error}");
                    self.withdraw_current();
                }
            }
        }
    }

    fn probe_timeout(&self) -> Duration {
        Duration::from_millis(self.config.graph_probe_timeout_ms)
    }

    /// Run one bounded observation while still serving seal requests on the
    /// change gate, so a stuck graph probe cannot block the managed switch
    /// boundary. On probe failure the observation is withdrawn, never kept.
    fn probe_and_report_interleaved(&mut self) -> Result<BackendReply, ProducerError> {
        let context = match self.observation_context()? {
            ObservationContext::Unavailable { backend_generation } => {
                return self.report_unavailable(backend_generation);
            }
            ObservationContext::Ready(context) => context,
        };
        let mut probe = match GraphProbe::spawn(
            &self.config.graph_probe_command,
            &self.config.pipewire_runtime_dir,
            self.probe_timeout(),
        ) {
            Ok(probe) => probe,
            Err(error) => {
                eprintln!("luwe-audio-graph-producer: graph probe spawn failed: {error}");
                return self.report_unavailable(context.backend_generation);
            }
        };
        let bytes = loop {
            self.poll_change_gate(0)?;
            match probe.poll(5) {
                Ok(Some(bytes)) => break bytes,
                Ok(None) => continue,
                Err(error) => {
                    eprintln!("luwe-audio-graph-producer: graph probe failed: {error}");
                    return self.report_unavailable(context.backend_generation);
                }
            }
        };
        self.observe_probe_output(context, bytes)
    }

    fn withdraw_current(&mut self) {
        self.held_fds.clear();
        self.last_reported = None;
        match self.observation_context() {
            Ok(ObservationContext::Ready(context)) => {
                let _ = self.report_unavailable(context.backend_generation);
            }
            Ok(ObservationContext::Unavailable { backend_generation }) => {
                let _ = self.report_unavailable(backend_generation);
            }
            Err(_) => {}
        }
    }

    /// Run the production observation path without gate polling. The
    /// caller must use [`GraphProducer::probe_and_report_interleaved`] in
    /// production so seal requests are served during a stuck probe.
    pub fn probe_and_report(&mut self) -> Result<BackendReply, ProducerError> {
        let context = match self.observation_context()? {
            ObservationContext::Unavailable { backend_generation } => {
                return self.report_unavailable(backend_generation);
            }
            ObservationContext::Ready(context) => context,
        };
        let graph = match probe_graph_bounded(
            &self.config.graph_probe_command,
            &self.config.pipewire_runtime_dir,
            self.probe_timeout(),
        ) {
            Ok(graph) => graph,
            Err(error) => {
                eprintln!("luwe-audio-graph-producer: graph probe failed: {error}");
                let reply = self.report_unavailable(context.backend_generation)?;
                return Ok(reply);
            }
        };
        self.observe_graph(context, graph)
    }

    fn observation_context(&self) -> Result<ObservationContext, ProducerError> {
        let backend_generation =
            verify_own_unit(self.manager.as_ref(), &self.config, self.identity)?;
        let Some(pipewire) = self
            .manager
            .unit_instance(&self.config.pipewire.unit)
            .ok()
            .filter(|instance| {
                instance.is_active
                    && instance.main_pid != 0
                    && instance.active_generation().is_some()
            })
        else {
            return Ok(ObservationContext::Unavailable { backend_generation });
        };
        let grants = match load_protected_device_grants(
            Path::new(&self.config.device_grants_path),
            self.owner_uid,
        ) {
            Ok(grants) => grants,
            Err(_) => return Ok(ObservationContext::Unavailable { backend_generation }),
        };
        let authorization = match read_protected_bytes(
            Path::new(&self.config.backend_authorization_path),
            self.owner_uid,
        )
        .and_then(|bytes| BackendAuthorization::from_json(&bytes))
        {
            Ok(authorization) if authorization.group_generation == self.group_generation => {
                authorization
            }
            _ => return Ok(ObservationContext::Unavailable { backend_generation }),
        };
        Ok(ObservationContext::Ready(ObservationInputs {
            backend_generation,
            pipewire_pid: pipewire.main_pid,
            grants,
            authorization,
        }))
    }

    fn observe_graph(
        &mut self,
        context: ObservationInputs,
        graph: GraphModel,
    ) -> Result<BackendReply, ProducerError> {
        let opened = match proc_backend_opened_devices(context.pipewire_pid) {
            Ok(opened) => opened,
            Err(error) => {
                eprintln!("luwe-audio-graph-producer: backend open proof failed: {error}");
                let reply = self.report_unavailable(context.backend_generation)?;
                return Ok(reply);
            }
        };
        let (observation, held_fds) = match build_observation(
            &context,
            &graph,
            &opened,
            self.group_generation,
            self.stream_proof.as_ref(),
        ) {
            Ok(result) => result,
            Err(error) => {
                eprintln!("luwe-audio-graph-producer: object open proof failed: {error}");
                let reply = self.report_unavailable(context.backend_generation)?;
                return Ok(reply);
            }
        };
        self.held_fds = held_fds;
        self.send_observation(observation)
    }

    fn observe_probe_output(
        &mut self,
        context: ObservationInputs,
        bytes: Vec<u8>,
    ) -> Result<BackendReply, ProducerError> {
        let graph = match GraphModel::parse(&bytes) {
            Ok(graph) => graph,
            Err(error) => {
                eprintln!("luwe-audio-graph-producer: graph probe output invalid: {error}");
                let reply = self.report_unavailable(context.backend_generation)?;
                return Ok(reply);
            }
        };
        self.observe_graph(context, graph)
    }

    fn send_observation(
        &mut self,
        observation: ProvenBindingRecord,
    ) -> Result<BackendReply, ProducerError> {
        self.ensure_registrar();
        let Some(client) = self.registrar.as_mut() else {
            return Err(ProducerError::Registrar(BackendClientError::Closed));
        };
        match client.request(&encode_observe_request(&observation)) {
            Ok(reply) => {
                if matches!(reply, BackendReply::Observed) {
                    self.last_reported = Some(observation);
                }
                Ok(reply)
            }
            Err(error @ BackendClientError::Rejected(_)) => Err(ProducerError::Registrar(error)),
            Err(error) => {
                self.registrar = None;
                Err(ProducerError::Registrar(error))
            }
        }
    }

    /// Poll and serve the protected pre-change seal gate for the managed graph
    /// change path. The caller must receive `sealed` before applying a change.
    pub fn poll_change_gate(&mut self, timeout_ms: i32) -> Result<(), ProducerError> {
        let mut entries: Vec<libc::pollfd> = Vec::with_capacity(1 + self.connections.len());
        entries.push(libc::pollfd {
            fd: self.listener.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        });
        for connection in &self.connections {
            entries.push(libc::pollfd {
                fd: connection.socket.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            });
        }
        let ready = poll_fds(&mut entries, timeout_ms)
            .map_err(|error| ProducerError::Channel(error.to_string()))?;
        if ready == 0 {
            return Ok(());
        }
        if entries[0].revents & libc::POLLIN != 0 {
            self.accept_gate_connections()?;
        }
        let events: Vec<(i32, i16)> = entries[1..]
            .iter()
            .map(|entry| (entry.fd, entry.revents))
            .collect();
        for (fd, revents) in events {
            if revents & libc::POLLIN != 0 {
                self.pump_gate_connection(fd)?;
            } else if revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0 {
                self.drop_gate_connection(fd);
            }
        }
        Ok(())
    }

    fn accept_gate_connections(&mut self) -> Result<(), ProducerError> {
        loop {
            match accept_peer(&self.listener) {
                Ok((socket, peer)) => {
                    if peer.uid != self.config.audiod.uid {
                        continue;
                    }
                    let audiod = match self.manager.unit_instance(&self.config.audiod.unit) {
                        Ok(instance) if instance.is_active && instance.main_pid != 0 => instance,
                        _ => continue,
                    };
                    if audiod.main_pid != peer.pid
                        && process_parent_pid(peer.pid) != Some(audiod.main_pid)
                    {
                        continue;
                    }
                    if enable_passcred(socket.as_raw_fd()).is_err() {
                        continue;
                    }
                    let process = match bind_process(peer.pid) {
                        Ok(process) if process.is_alive() => process,
                        _ => continue,
                    };
                    self.connections.push(GateConnection {
                        socket,
                        peer,
                        process,
                    });
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(error) => {
                    return Err(ProducerError::Channel(error.to_string()));
                }
            }
        }
        Ok(())
    }

    fn pump_gate_connection(&mut self, fd: i32) -> Result<(), ProducerError> {
        let Some(index) = self
            .connections
            .iter()
            .position(|connection| connection.socket.as_raw_fd() == fd)
        else {
            return Ok(());
        };
        let received = match recv_packet_with_limit(fd, MAX_BACKEND_PACKET_BYTES) {
            Ok(outcome) => outcome,
            Err(_) => {
                self.drop_gate_connection(fd);
                return Ok(());
            }
        };
        let packet = match received {
            RecvOutcome::WouldBlock => return Ok(()),
            RecvOutcome::Closed => {
                self.drop_gate_connection(fd);
                return Ok(());
            }
            RecvOutcome::Packet(packet) => packet,
        };
        let reply = if !packet.fds.is_empty()
            || !message_subject_matches(&self.connections[index].peer, packet.credentials.as_ref())
            || !self.connections[index].process.is_alive()
        {
            self.drop_gate_connection(fd);
            return Ok(());
        } else {
            self.handle_gate_seal_request(&packet.payload)?
        };
        if send_packet(fd, &encode_backend_reply(&reply)).is_err() {
            self.drop_gate_connection(fd);
        }
        Ok(())
    }

    fn drop_gate_connection(&mut self, fd: i32) {
        if let Some(index) = self
            .connections
            .iter()
            .position(|connection| connection.socket.as_raw_fd() == fd)
        {
            self.connections.swap_remove(index);
        }
    }

    fn handle_gate_seal_request(&mut self, payload: &[u8]) -> Result<BackendReply, ProducerError> {
        let (id, cards, inputs) = match parse_change_gate_seal(payload) {
            Ok(parsed) => parsed,
            Err(_) => {
                return Ok(BackendReply::Rejected {
                    id: None,
                    reason: BackendReject::InvalidArgument,
                })
            }
        };
        let backend_generation =
            match verify_own_unit(self.manager.as_ref(), &self.config, self.identity) {
                Ok(generation) => generation,
                Err(_) => {
                    return Ok(BackendReply::Rejected {
                        id: Some(id),
                        reason: BackendReject::Unavailable,
                    })
                }
            };
        self.ensure_registrar();
        let Some(client) = self.registrar.as_mut() else {
            return Ok(BackendReply::Rejected {
                id: Some(id),
                reason: BackendReject::Unavailable,
            });
        };
        let request = BackendSealRequest {
            id,
            group_generation: self.group_generation,
            backend_generation,
            cards,
            inputs,
        };
        match client.request(&encode_seal_request(&request)) {
            Ok(BackendReply::Sealed(id)) => Ok(BackendReply::Sealed(id)),
            Ok(BackendReply::Rejected { reason, .. }) => Ok(BackendReply::Rejected {
                id: Some(id),
                reason,
            }),
            Ok(BackendReply::Observed) | Ok(BackendReply::Withdrawn) => {
                Ok(BackendReply::Rejected {
                    id: Some(id),
                    reason: BackendReject::Unavailable,
                })
            }
            Err(BackendClientError::Rejected(reason)) => Ok(BackendReply::Rejected {
                id: Some(id),
                reason,
            }),
            Err(_) => {
                self.registrar = None;
                Ok(BackendReply::Rejected {
                    id: Some(id),
                    reason: BackendReject::Unavailable,
                })
            }
        }
    }

    fn ensure_registrar(&mut self) {
        if self.registrar.is_some() {
            return;
        }
        let Ok(client) = BackendClient::connect(
            Path::new(&self.config.backend_socket.path),
            self.config.registrar.uid,
            &self.config.backend_socket.group,
        ) else {
            return;
        };
        let Ok(registrar) = self.manager.unit_instance(&self.config.registrar.unit) else {
            return;
        };
        if !registrar.is_active || registrar.main_pid != client.peer().pid {
            return;
        }
        self.registrar = Some(client);
    }

    fn report_unavailable(
        &mut self,
        backend_generation: OpaqueId,
    ) -> Result<BackendReply, ProducerError> {
        self.held_fds.clear();
        self.ensure_registrar();
        let Some(client) = self.registrar.as_mut() else {
            return Err(ProducerError::Registrar(BackendClientError::Closed));
        };
        match client.request(&encode_unavailable_request(
            self.group_generation,
            backend_generation,
        )) {
            Ok(reply) => {
                self.last_reported = None;
                Ok(reply)
            }
            Err(error) => {
                self.registrar = None;
                Err(ProducerError::Registrar(error))
            }
        }
    }
}

fn verify_own_unit(
    manager: &dyn SystemManager,
    config: &ProducerDeploymentConfig,
    identity: ProducerIdentity,
) -> Result<OpaqueId, ProducerError> {
    let instance = manager
        .unit_instance(&config.producer.unit)
        .map_err(ProducerError::Instance)?;
    let Some(generation) = instance.active_generation() else {
        return Err(ProducerError::Identity(
            "producer unit is not active".into(),
        ));
    };
    if instance.main_pid != identity.self_pid {
        return Err(ProducerError::Identity(format!(
            "producer MainPID {} does not match running pid {}",
            instance.main_pid, identity.self_pid
        )));
    }
    Ok(generation)
}

struct GraphProbe {
    child: std::process::Child,
    stdout: std::process::ChildStdout,
    output: Vec<u8>,
    deadline: Instant,
    stdout_eof: bool,
}

impl GraphProbe {
    fn spawn(command: &str, runtime_dir: &str, timeout: Duration) -> Result<Self, ProducerError> {
        let mut child = Command::new(command)
            .env("PIPEWIRE_RUNTIME_DIR", runtime_dir)
            .env("XDG_RUNTIME_DIR", runtime_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|error| ProducerError::Probe(error.to_string()))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| ProducerError::Probe("graph probe stdout unavailable".into()))?;
        let flags = unsafe { libc::fcntl(stdout.as_raw_fd(), libc::F_GETFL) };
        if flags >= 0 {
            unsafe {
                libc::fcntl(stdout.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK);
            }
        }
        Ok(Self {
            child,
            stdout,
            output: Vec::new(),
            deadline: Instant::now() + timeout,
            stdout_eof: false,
        })
    }

    fn poll(&mut self, timeout_ms: i32) -> Result<Option<Vec<u8>>, ProducerError> {
        let remaining = self.deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            self.terminate();
            return Err(ProducerError::Probe(
                "graph probe did not finish before its deadline".into(),
            ));
        }
        if let Ok(Some(status)) = self.child.try_wait() {
            self.drain_output();
            if !status.success() {
                return Err(ProducerError::Probe(format!(
                    "graph probe exited with {status}"
                )));
            }
            return Ok(Some(std::mem::take(&mut self.output)));
        }
        let wait_ms = timeout_ms
            .max(0)
            .min(remaining.as_millis().min(i32::MAX as u128) as i32);
        if self.stdout_eof {
            // The probe closed stdout but has not exited. Wait only within
            // the caller's poll interval so the change gate stays responsive;
            // the deadline check above kills and reaps the live process.
            std::thread::sleep(Duration::from_millis(wait_ms.clamp(0, 5) as u64));
            return Ok(None);
        }
        let mut entries = [libc::pollfd {
            fd: self.stdout.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        }];
        let ready = poll_fds(&mut entries, wait_ms).map_err(|error| {
            self.terminate();
            ProducerError::Probe(error.to_string())
        })?;
        if ready > 0 && entries[0].revents != 0 {
            loop {
                let mut buffer = [0u8; 8192];
                match self.stdout.read(&mut buffer) {
                    Ok(0) => {
                        self.stdout_eof = true;
                        break;
                    }
                    Ok(count) => {
                        self.output.extend_from_slice(&buffer[..count]);
                        if self.output.len() > MAX_GRAPH_PROBE_BYTES {
                            self.terminate();
                            return Err(ProducerError::Probe(
                                "graph probe output exceeds the size limit".into(),
                            ));
                        }
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(error) => {
                        self.terminate();
                        return Err(ProducerError::Probe(error.to_string()));
                    }
                }
            }
        }
        if let Ok(Some(status)) = self.child.try_wait() {
            self.drain_output();
            if !status.success() {
                return Err(ProducerError::Probe(format!(
                    "graph probe exited with {status}"
                )));
            }
            return Ok(Some(std::mem::take(&mut self.output)));
        }
        Ok(None)
    }

    fn drain_output(&mut self) {
        loop {
            let mut buffer = [0u8; 8192];
            match self.stdout.read(&mut buffer) {
                Ok(0) => break,
                Ok(count) => {
                    self.output.extend_from_slice(&buffer[..count]);
                    if self.output.len() > MAX_GRAPH_PROBE_BYTES {
                        break;
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(_) => break,
            }
        }
    }

    fn terminate(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn probe_graph_bounded(
    command: &str,
    runtime_dir: &str,
    timeout: Duration,
) -> Result<GraphModel, ProducerError> {
    let mut probe = GraphProbe::spawn(command, runtime_dir, timeout)?;
    loop {
        if let Some(bytes) = probe.poll(50)? {
            return GraphModel::parse(&bytes).map_err(ProducerError::Config);
        }
    }
}

fn build_observation(
    context: &ObservationInputs,
    graph: &GraphModel,
    backend_opened: &[KernelDeviceIdentity],
    group_generation: OpaqueId,
    stream_proof: &dyn StreamOpenProof,
) -> Result<(ProvenBindingRecord, Vec<File>), ProducerError> {
    let mut cards = Vec::new();
    let mut inputs = Vec::new();
    let mut held_fds = Vec::new();
    let mut used_serials: BTreeSet<u64> = BTreeSet::new();
    for entry in &context.authorization.entries {
        let Some(grant) = context.grants.grant(entry.grant) else {
            continue;
        };
        if grant.device_instance != entry.device_instance {
            continue;
        }
        let Some(opened_card) = open_node(&entry.card_node, &entry.card_device) else {
            continue;
        };
        if !backend_opened.contains(&opened_card.identity) {
            // The authorization result must be backed by an actual open held
            // by the managed PipeWire backend process.
            continue;
        };
        let Some(device) = graph.match_device(&opened_card) else {
            continue;
        };
        if !used_serials.insert(device.serial) {
            continue;
        }
        let mut matched_inputs = Vec::new();
        for input in &entry.inputs {
            let Some(grant_input) = grant.input(input.actual_input) else {
                continue;
            };
            let expected_source = match grant_input.capability {
                InputCapability::Microphone => grant_input.source.clone(),
                InputCapability::NonMicrophoneCapture => Nullable(None),
            };
            if grant_input.source != expected_source {
                continue;
            }
            let Some(opened_input) = open_node(&input.node_path, &input.node_device) else {
                continue;
            };
            if !backend_opened.contains(&opened_input.identity) {
                continue;
            };
            let Some(node) = graph.match_input(device, &opened_input) else {
                continue;
            };
            let context = StreamProofContext {
                pipewire_pid: context.pipewire_pid,
                opened_path: &opened_input.path,
                identity: &opened_input.identity,
                node_serial: node.serial,
                alsa_card: opened_input.card,
                alsa_device: opened_input.device,
                alsa_pcm: node.alsa_pcm.as_deref(),
                node_state: node.state.as_deref(),
            };
            if !stream_proof.object_uses_open(&context)? {
                continue;
            }
            matched_inputs.push((input, node, opened_input, grant_input.source.clone()));
        }
        let mut card_revision_parts: Vec<&[u8]> = vec![&device.profile_facts];
        for (_, node, _, _) in &matched_inputs {
            card_revision_parts.push(&node.profile_facts);
        }
        let card_revision = revision_id(&card_revision_parts);
        held_fds.push(opened_card._file);
        cards.push(ProvenCardBinding {
            serial: device.serial,
            grant: entry.grant,
            device_instance: entry.device_instance,
            profile_revision: card_revision,
        });
        for (input, node, opened_input, source) in matched_inputs {
            if !used_serials.insert(node.serial) {
                continue;
            }
            let input_revision =
                revision_id(&[card_revision.to_hex().as_bytes(), &node.profile_facts]);
            held_fds.push(opened_input._file);
            inputs.push(ProvenInputBinding {
                serial: node.serial,
                card_serial: device.serial,
                actual_input: input.actual_input,
                direction: BindingDirection::Capture,
                source,
                profile_revision: input_revision,
            });
        }
    }
    cards.sort_by_key(|card| card.serial);
    inputs.sort_by_key(|input| input.serial);
    let record = ProvenBindingRecord {
        v: 1,
        group_generation,
        backend_generation: context.backend_generation,
        cards,
        inputs,
    };
    Ok((record, held_fds))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Stdio;

    #[test]
    fn kernel_device_identity_uses_the_real_fd_and_rejects_regular_files() {
        let device = File::open("/dev/zero").expect("open /dev/zero");
        let identity = KernelDeviceIdentity::from_fd(&device).expect("kernel identity");
        assert_eq!((identity.major, identity.minor), (1, 5));
        assert_eq!(identity.sysfs_path, "/sys/devices/virtual/mem/zero");

        let other = File::open("/dev/full").expect("open /dev/full");
        let other_identity = KernelDeviceIdentity::from_fd(&other).expect("kernel identity");
        assert_ne!(identity, other_identity);

        let regular_path = std::env::temp_dir().join(unique_regular_file());
        std::fs::write(&regular_path, b"not a device").expect("write regular file");
        let regular = File::open(&regular_path).expect("open regular file");
        assert!(KernelDeviceIdentity::from_fd(&regular).is_err());
        let _ = std::fs::remove_file(&regular_path);
    }

    #[test]
    fn proc_backend_opened_devices_reports_only_held_devices() {
        let mut child = Command::new("sh")
            .args(["-c", "exec 3</dev/zero; exec 4</dev/full; exec sleep 30"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn fixture");
        let expected: Vec<KernelDeviceIdentity> = ["/dev/zero", "/dev/full"]
            .iter()
            .map(|path| {
                let file = File::open(path).expect("open fixture device");
                KernelDeviceIdentity::from_fd(&file).expect("kernel identity")
            })
            .collect();
        let deadline = Instant::now() + Duration::from_secs(2);
        let opened = loop {
            let opened = proc_backend_opened_devices(child.id()).expect("proc fds");
            if expected.iter().all(|identity| opened.contains(identity)) {
                break opened;
            }
            assert!(Instant::now() < deadline, "fixture device fds not visible");
            std::thread::sleep(Duration::from_millis(10));
        };
        assert!(opened
            .iter()
            .all(|identity| identity.major != 1 || !matches!(identity.minor, 8 | 9)));
        let _ = child.kill();
        let _ = child.wait();
    }

    #[test]
    fn proc_stream_open_proof_ties_authorized_inode_and_live_owner_to_object() {
        let root = std::env::temp_dir().join(format!(
            "luwe-proc-proof-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("time")
                .as_nanos()
        ));
        let pid = 4242u32;
        let pid_dir = root.join(pid.to_string());
        std::fs::create_dir_all(pid_dir.join("fd")).expect("fd dir");
        std::fs::create_dir_all(pid_dir.join("fdinfo")).expect("fdinfo dir");
        std::os::unix::fs::symlink("/dev/snd/pcmC0D0c", pid_dir.join("fd").join("3"))
            .expect("fd link");
        std::fs::write(pid_dir.join("fdinfo").join("3"), "ino:\t801\n").expect("fdinfo");
        let sub = root.join("asound/card0/pcm0c/sub0");
        std::fs::create_dir_all(&sub).expect("asound sub");
        std::fs::write(sub.join("status"), "state: OPEN\nowner_pid   : 4242\n").expect("status");
        let identity = KernelDeviceIdentity {
            major: 116,
            minor: 3,
            sysfs_path: "/sys/devices/fake/card0/pcmC0D0c".into(),
            node_inode: 801,
        };
        let context = |node_state: &'static str| StreamProofContext {
            pipewire_pid: pid,
            opened_path: "/dev/snd/pcmC0D0c",
            identity: &identity,
            node_serial: 200,
            alsa_card: Some(0),
            alsa_device: Some(0),
            alsa_pcm: Some("capture"),
            node_state: Some(node_state),
        };
        let proof = ProcStreamOpenProof::with_proc_root(&root);
        assert!(proof.object_uses_open(&context("running")).expect("proof"));
        assert!(
            proof.object_uses_open(&context("idle")).expect("idle"),
            "an idle node keeps its opened device and must still sign"
        );
        assert!(!proof
            .object_uses_open(&context("suspended"))
            .expect("suspended"));

        std::fs::write(pid_dir.join("fdinfo").join("3"), "ino:\t999\n").expect("fdinfo");
        assert!(
            !proof
                .object_uses_open(&context("running"))
                .expect("inode proof"),
            "same path and device number with another node lifecycle inode must not sign"
        );
        std::fs::write(pid_dir.join("fdinfo").join("3"), "ino:\t801\n").expect("fdinfo");

        std::fs::write(sub.join("status"), "state: OPEN\nowner_pid   : 9999\n").expect("status");
        assert!(
            !proof
                .object_uses_open(&context("running"))
                .expect("owner proof"),
            "another process owning the PCM stream must not sign the object"
        );

        std::fs::write(sub.join("status"), "state: CLOSED\nowner_pid   : 4242\n").expect("status");
        assert!(!proof
            .object_uses_open(&context("running"))
            .expect("closed proof"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn proc_stream_open_proof_reads_real_alsa_owner_when_dummy_card_is_available() {
        let Ok(device) = File::open("/dev/snd/pcmC0D0c") else {
            eprintln!("skipping real ALSA stream proof: /dev/snd/pcmC0D0c is unavailable");
            return;
        };
        let identity = KernelDeviceIdentity::from_fd(&device).expect("kernel identity");
        let (card, device_index) = parse_alsa_node_name("/dev/snd/pcmC0D0c").expect("ALSA path");
        let mut child = Command::new("sh")
            .args(["-c", "exec 3</dev/snd/pcmC0D0c; exec sleep 30"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn ALSA holder");
        let context = StreamProofContext {
            pipewire_pid: child.id(),
            opened_path: "/dev/snd/pcmC0D0c",
            identity: &identity,
            node_serial: 200,
            alsa_card: Some(card),
            alsa_device: device_index,
            alsa_pcm: Some("capture"),
            node_state: Some("running"),
        };
        let proof = ProcStreamOpenProof::system();
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            if proof.object_uses_open(&context).expect("real ALSA proof") {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "real ALSA owner proof did not observe the backend open"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        let _ = child.kill();
        let _ = child.wait();
        let deadline = Instant::now() + Duration::from_secs(2);
        while proof.object_uses_open(&context).expect("closed ALSA proof") {
            assert!(
                Instant::now() < deadline,
                "closed ALSA PCM stream must stop signing"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn unique_regular_file() -> String {
        format!(
            "luwe-kernel-identity-{}-{}.bin",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("time")
                .as_nanos()
        )
    }
}
