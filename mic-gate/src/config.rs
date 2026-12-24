use std::collections::BTreeMap;
use std::fmt;
use std::fs::OpenOptions;
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::gate::is_allowed_hardware_gate_path;
use crate::ids::OpaqueId;

pub const DEFAULT_CONFIG_PATH: &str = "/etc/luwe/audio-mic-gate.json";
pub const DEFAULT_GRANTS_PATH: &str = "/etc/luwe/audio-mic-gate/grants.json";
pub const MAX_CONFIG_BYTES: usize = 256 * 1024;
const MAX_UNIX_SOCKET_PATH_BYTES: usize = 107;
const MAX_FILE_PATH_BYTES: usize = 256;
const MAX_TOKEN_BYTES: usize = 64;
const MAX_GROUP_NAME_BYTES: usize = 64;
const MAX_UNIT_NAME_BYTES: usize = 255;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeploymentConfig {
    pub socket: SocketConfig,
    pub authority: AuthorityConfig,
    pub publisher: PublisherIdentity,
    pub consumer: ConsumerIdentity,
    pub max_age_ns: u64,
    pub refresh_ns: u64,
    pub grants_path: String,
    pub sources: Vec<SourceGates>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SocketConfig {
    pub path: String,
    pub group: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorityConfig {
    pub unit: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublisherIdentity {
    pub uid: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsumerIdentity {
    pub unit: String,
    pub uid: u32,
}

/// Static physical gate wiring for one actual microphone source. Current card
/// and endpoint generations live in the protected grant record, never here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceGates {
    pub source: OpaqueId,
    pub gates: Vec<GateSpec>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum GateSpec {
    None,
    Sysfs {
        path: String,
        open: String,
        blocked: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigError {
    Io(String),
    NotRegularFile,
    WrongOwner { expected: u32, actual: u32 },
    ParentWrongOwner { expected: u32, actual: u32 },
    WritableByOthers(u32),
    TooLarge,
    Json(String),
    Invalid { field: &'static str, reason: String },
}

impl fmt::Display for ConfigError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConfigError::Io(message) => write!(formatter, "protected file read failed: {message}"),
            ConfigError::NotRegularFile => {
                formatter.write_str("protected file must be a regular file, not a symlink or directory")
            }
            ConfigError::WrongOwner { expected, actual } => write!(
                formatter,
                "protected file must be owned by uid {expected}, found uid {actual}"
            ),
            ConfigError::ParentWrongOwner { expected, actual } => write!(
                formatter,
                "protected file parent directory must be owned by uid {expected}, found uid {actual}"
            ),
            ConfigError::WritableByOthers(mode) => write!(
                formatter,
                "protected file must not be group- or world-writable (mode {mode:04o})"
            ),
            ConfigError::TooLarge => formatter.write_str("protected file exceeds the size limit"),
            ConfigError::Json(message) => write!(formatter, "config JSON is invalid: {message}"),
            ConfigError::Invalid { field, reason } => {
                write!(formatter, "config field {field} is invalid: {reason}")
            }
        }
    }
}

impl std::error::Error for ConfigError {}

fn invalid(field: &'static str, reason: impl Into<String>) -> ConfigError {
    ConfigError::Invalid {
        field,
        reason: reason.into(),
    }
}

impl DeploymentConfig {
    pub fn from_json(bytes: &[u8]) -> Result<Self, ConfigError> {
        let config: Self =
            serde_json::from_slice(bytes).map_err(|err| ConfigError::Json(err.to_string()))?;
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        validate_socket_path(&self.socket.path)?;
        validate_group_name(&self.socket.group)?;
        validate_unit_name("authority.unit", &self.authority.unit)?;
        validate_unit_name("consumer.unit", &self.consumer.unit)?;
        if self.publisher.uid == self.consumer.uid {
            return Err(invalid(
                "publisher.uid",
                "publisher and consumer must be distinct system identities",
            ));
        }
        if self.max_age_ns == 0 {
            return Err(invalid("max_age_ns", "must be a positive integer"));
        }
        if self.refresh_ns == 0 || self.refresh_ns > self.max_age_ns / 2 {
            return Err(invalid(
                "refresh_ns",
                "must be positive and at most half of max_age_ns so refresh completes before expiry",
            ));
        }
        validate_file_path("grants_path", &self.grants_path)?;
        if self.grants_path == self.socket.path {
            return Err(invalid(
                "grants_path",
                "must not share the control socket path",
            ));
        }
        let mut seen_sources: BTreeMap<OpaqueId, ()> = BTreeMap::new();
        for (index, source) in self.sources.iter().enumerate() {
            let label = format!("sources[{index}]");
            if seen_sources.insert(source.source, ()).is_some() {
                return Err(invalid(
                    "sources",
                    format!("{label}.source is listed more than once"),
                ));
            }
            if source.gates.is_empty() {
                return Err(invalid(
                    "sources",
                    format!("{label}.gates must not be empty"),
                ));
            }
            let mut seen_gates = BTreeMap::new();
            for gate in &source.gates {
                validate_gate(gate)?;
                if seen_gates.insert(gate, ()).is_some() {
                    return Err(invalid(
                        "sources",
                        format!("{label}.gates contains a duplicate physical gate"),
                    ));
                }
            }
        }
        Ok(())
    }

    pub fn source_gates(&self, source: OpaqueId) -> Option<&[GateSpec]> {
        self.sources
            .iter()
            .find(|entry| entry.source == source)
            .map(|entry| entry.gates.as_slice())
    }
}

fn validate_socket_path(path: &str) -> Result<(), ConfigError> {
    validate_absolute_normal_path("socket.path", path, MAX_UNIX_SOCKET_PATH_BYTES)?;
    for forbidden in ["/proc/", "/sys/", "/dev/"] {
        if path.starts_with(forbidden) {
            return Err(invalid(
                "socket.path",
                "must not live on a kernel pseudo filesystem",
            ));
        }
    }
    if Path::new(path).parent().is_none() {
        return Err(invalid(
            "socket.path",
            "must name a file inside a directory",
        ));
    }
    Ok(())
}

fn validate_file_path(field: &'static str, path: &str) -> Result<(), ConfigError> {
    validate_absolute_normal_path(field, path, MAX_FILE_PATH_BYTES)?;
    for forbidden in ["/proc/", "/sys/", "/dev/"] {
        if path.starts_with(forbidden) {
            return Err(invalid(
                field,
                "must not live on a kernel pseudo filesystem",
            ));
        }
    }
    if Path::new(path).parent().is_none() {
        return Err(invalid(field, "must name a file inside a directory"));
    }
    Ok(())
}

fn validate_absolute_normal_path(
    field: &'static str,
    path: &str,
    max_bytes: usize,
) -> Result<(), ConfigError> {
    if path.is_empty() || path.len() > max_bytes {
        return Err(invalid(
            field,
            format!("must be non-empty and at most {max_bytes} bytes"),
        ));
    }
    if path.chars().any(|ch| ch.is_control()) {
        return Err(invalid(field, "must not contain control characters"));
    }
    let parsed = Path::new(path);
    if !parsed.is_absolute() {
        return Err(invalid(field, "must be an absolute path"));
    }
    for component in parsed.components() {
        match component {
            Component::RootDir | Component::Normal(_) => {}
            _ => {
                return Err(invalid(
                    field,
                    "must not contain relative or parent directory components",
                ))
            }
        }
    }
    Ok(())
}

fn validate_group_name(group: &str) -> Result<(), ConfigError> {
    if group.is_empty()
        || group.len() > MAX_GROUP_NAME_BYTES
        || !group
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.'))
    {
        return Err(invalid(
            "socket.group",
            "must be a valid group name without whitespace or path separators",
        ));
    }
    Ok(())
}

fn validate_unit_name(field: &'static str, unit: &str) -> Result<(), ConfigError> {
    if unit.is_empty()
        || unit.len() > MAX_UNIT_NAME_BYTES
        || !unit.ends_with(".service")
        || !unit.chars().all(|ch| {
            ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.' | '@' | ':' | '\\')
        })
    {
        return Err(invalid(
            field,
            "must be a systemd service unit name ending in .service",
        ));
    }
    Ok(())
}

fn validate_gate(gate: &GateSpec) -> Result<(), ConfigError> {
    match gate {
        GateSpec::None => Ok(()),
        GateSpec::Sysfs {
            path,
            open,
            blocked,
        } => {
            validate_absolute_normal_path("sources.gates.path", path, 256)?;
            if !is_allowed_hardware_gate_path(path) {
                return Err(invalid(
                    "sources.gates.path",
                    "must be a read-only hardware/firmware attribute under /sys/devices or /sys/bus, not a sound, virtual or user path",
                ));
            }
            validate_token("sources.gates.open", open)?;
            validate_token("sources.gates.blocked", blocked)?;
            if open == blocked {
                return Err(invalid(
                    "sources.gates.blocked",
                    "open and blocked tokens must differ",
                ));
            }
            Ok(())
        }
    }
}

fn validate_token(field: &'static str, token: &str) -> Result<(), ConfigError> {
    if token.is_empty()
        || token.len() > MAX_TOKEN_BYTES
        || token != token.trim()
        || token
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return Err(invalid(
            field,
            "must be one non-empty token without surrounding whitespace",
        ));
    }
    Ok(())
}

pub(crate) fn read_protected_bytes(
    path: &Path,
    expected_owner_uid: u32,
) -> Result<Vec<u8>, ConfigError> {
    let parent = path
        .parent()
        .ok_or_else(|| ConfigError::Io("protected file has no parent directory".into()))?;
    let parent_metadata =
        std::fs::symlink_metadata(parent).map_err(|err| ConfigError::Io(err.to_string()))?;
    if !parent_metadata.is_dir() {
        return Err(ConfigError::Io(
            "protected file parent is not a directory".into(),
        ));
    }
    if parent_metadata.uid() != expected_owner_uid {
        return Err(ConfigError::ParentWrongOwner {
            expected: expected_owner_uid,
            actual: parent_metadata.uid(),
        });
    }
    if parent_metadata.mode() & 0o022 != 0 {
        return Err(ConfigError::WritableByOthers(
            parent_metadata.mode() & 0o7777,
        ));
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|err| ConfigError::Io(err.to_string()))?;
    let metadata = file
        .metadata()
        .map_err(|err| ConfigError::Io(err.to_string()))?;
    if !metadata.file_type().is_file() {
        return Err(ConfigError::NotRegularFile);
    }
    if metadata.uid() != expected_owner_uid {
        return Err(ConfigError::WrongOwner {
            expected: expected_owner_uid,
            actual: metadata.uid(),
        });
    }
    if metadata.mode() & 0o022 != 0 {
        return Err(ConfigError::WritableByOthers(metadata.mode() & 0o7777));
    }
    let mut bytes = Vec::new();
    file.take((MAX_CONFIG_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|err| ConfigError::Io(err.to_string()))?;
    if bytes.len() > MAX_CONFIG_BYTES {
        return Err(ConfigError::TooLarge);
    }
    Ok(bytes)
}

pub fn load_protected_config(
    path: &Path,
    expected_owner_uid: u32,
) -> Result<DeploymentConfig, ConfigError> {
    let bytes = read_protected_bytes(path, expected_owner_uid)?;
    DeploymentConfig::from_json(&bytes)
}

pub trait ConfigSource: Send {
    fn load(&mut self) -> Result<DeploymentConfig, ConfigError>;

    fn watch_path(&self) -> Option<&Path> {
        None
    }
}

pub struct ProtectedFileConfig {
    path: PathBuf,
    expected_owner_uid: u32,
}

impl ProtectedFileConfig {
    pub fn new(path: impl Into<PathBuf>, expected_owner_uid: u32) -> Self {
        Self {
            path: path.into(),
            expected_owner_uid,
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl ConfigSource for ProtectedFileConfig {
    fn load(&mut self) -> Result<DeploymentConfig, ConfigError> {
        load_protected_config(&self.path, self.expected_owner_uid)
    }

    fn watch_path(&self) -> Option<&Path> {
        Some(&self.path)
    }
}

pub fn sample_config_json() -> String {
    let config = DeploymentConfig {
        socket: SocketConfig {
            path: "/run/luwe/audio-mic-gate/control.sock".into(),
            group: "luwe-audiod".into(),
        },
        authority: AuthorityConfig {
            unit: "luwe-audio-mic-gate.service".into(),
        },
        publisher: PublisherIdentity { uid: 1001 },
        consumer: ConsumerIdentity {
            unit: "luwe-audiod.service".into(),
            uid: 1002,
        },
        max_age_ns: 2_000_000_000,
        refresh_ns: 500_000_000,
        grants_path: DEFAULT_GRANTS_PATH.into(),
        sources: vec![SourceGates {
            source: OpaqueId::parse("00112233445566778899aabbccddeeff").expect("source"),
            gates: vec![GateSpec::None],
        }],
    };
    serde_json::to_string_pretty(&config).expect("sample config serializes")
}

pub fn socket_path(config: &DeploymentConfig) -> PathBuf {
    PathBuf::from(&config.socket.path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    fn valid_config() -> DeploymentConfig {
        DeploymentConfig::from_json(sample_config_json().as_bytes()).expect("sample config")
    }

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "luwe-mic-gate-cfg-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("time")
                .as_nanos()
        ));
        fs::create_dir_all(&dir).expect("temp dir");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("mode");
        dir
    }

    #[test]
    fn sample_config_is_valid_and_has_no_implicit_fields() {
        let config = valid_config();
        assert_eq!(config.max_age_ns, 2_000_000_000);
        assert_eq!(config.sources.len(), 1);
        assert_eq!(config.grants_path, DEFAULT_GRANTS_PATH);
        let value = serde_json::to_value(&config).expect("json");
        let object = value.as_object().expect("object");
        assert_eq!(object.len(), 8);
        assert!(object.contains_key("grants_path"));
        assert!(object.contains_key("max_age_ns"));
        assert!(object.contains_key("refresh_ns"));
        assert!(object.contains_key("sources"));
    }

    #[test]
    fn config_requires_positive_age_and_refresh_at_most_half_of_it() {
        let mut config = valid_config();
        config.max_age_ns = 0;
        assert!(config.validate().is_err());
        config.max_age_ns = 1_000;
        config.refresh_ns = 501;
        assert!(config.validate().is_err());
        config.refresh_ns = 0;
        assert!(config.validate().is_err());
        config.refresh_ns = 500;
        config.validate().expect("half of max_age_ns is accepted");
    }

    #[test]
    fn config_rejects_pseudo_filesystem_and_relative_paths() {
        for path in [
            "/proc/control.sock",
            "/sys/control.sock",
            "/dev/shm/control.sock",
            "relative.sock",
            "/run/luwe/../tmp/control.sock",
        ] {
            let mut config = valid_config();
            config.socket.path = path.into();
            assert!(config.validate().is_err(), "socket path {path} accepted");
        }
        for path in [
            "/proc/grants.json",
            "/sys/grants.json",
            "/dev/shm/grants.json",
            "grants.json",
        ] {
            let mut config = valid_config();
            config.grants_path = path.into();
            assert!(config.validate().is_err(), "grants path {path} accepted");
        }
        let mut config = valid_config();
        config.grants_path = config.socket.path.clone();
        assert!(config.validate().is_err());
    }

    #[test]
    fn config_rejects_missing_or_extra_fields() {
        for field in ["max_age_ns", "grants_path", "sources"] {
            let mut value = serde_json::to_value(valid_config()).expect("json");
            value.as_object_mut().expect("object").remove(field);
            assert!(
                DeploymentConfig::from_json(&serde_json::to_vec(&value).expect("json")).is_err(),
                "missing {field} accepted"
            );
        }
        let mut value = serde_json::to_value(valid_config()).expect("json");
        value["defaults"] = serde_json::json!({"state": "open"});
        assert!(DeploymentConfig::from_json(&serde_json::to_vec(&value).expect("json")).is_err());
    }

    #[test]
    fn config_rejects_same_identity_for_publisher_and_consumer() {
        let mut config = valid_config();
        config.consumer.uid = config.publisher.uid;
        assert!(config.validate().is_err());
    }

    #[test]
    fn config_rejects_alsa_sound_tree_and_virtual_gate_paths() {
        for path in [
            "/sys/class/sound/card0/controlC0",
            "/sys/devices/pci0000:00/0000:00:1f.3/sound/card0/mute",
            "/sys/devices/virtual/misc/micmute",
            "/proc/asound/card0/switch",
            "/dev/snd/controlC0",
        ] {
            let mut config = valid_config();
            config.sources[0].gates = vec![GateSpec::Sysfs {
                path: path.into(),
                open: "0".into(),
                blocked: "1".into(),
            }];
            assert!(config.validate().is_err(), "gate path {path} was accepted");
        }
    }

    #[test]
    fn config_rejects_duplicate_sources_gates_and_equal_tokens() {
        let mut config = valid_config();
        config.sources.push(config.sources[0].clone());
        assert!(config.validate().is_err());

        let mut config = valid_config();
        config.sources[0].gates = vec![GateSpec::None, GateSpec::None];
        assert!(config.validate().is_err());

        let mut config = valid_config();
        config.sources[0].gates = vec![GateSpec::Sysfs {
            path: "/sys/devices/platform/luwe-mic-switch/state".into(),
            open: "1".into(),
            blocked: "1".into(),
        }];
        assert!(config.validate().is_err());
    }

    #[test]
    fn source_gates_lookup_returns_every_gate_for_the_source_only() {
        let mut config = valid_config();
        let other_source = OpaqueId::parse("11112233445566778899aabbccddeeff").expect("source");
        config.sources[0].gates = vec![
            GateSpec::None,
            GateSpec::Sysfs {
                path: "/sys/devices/platform/luwe-mic-switch/state".into(),
                open: "0".into(),
                blocked: "1".into(),
            },
        ];
        config.sources.push(SourceGates {
            source: other_source,
            gates: vec![GateSpec::None],
        });
        config.validate().expect("multiple sources");
        let source = config.sources[0].source;
        let gates = config.source_gates(source).expect("gates");
        assert_eq!(gates.len(), 2);
        assert_eq!(
            config.source_gates(other_source),
            Some(&[GateSpec::None][..])
        );
        let unknown = OpaqueId::parse("22223333445566778899aabbccddeeff").expect("source");
        assert_eq!(config.source_gates(unknown), None);
    }

    #[test]
    fn protected_config_file_checks_owner_mode_parent_and_symlinks() {
        let dir = temp_dir("protected");
        let path = dir.join("config.json");
        fs::write(&path, sample_config_json()).expect("write");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).expect("mode");
        let owner = fs::metadata(&path).expect("metadata").uid();
        load_protected_config(&path, owner).expect("protected config");
        assert!(matches!(
            load_protected_config(&path, owner + 1),
            Err(ConfigError::WrongOwner { .. }) | Err(ConfigError::ParentWrongOwner { .. })
        ));
        fs::set_permissions(&path, fs::Permissions::from_mode(0o664)).expect("mode");
        assert!(matches!(
            load_protected_config(&path, owner),
            Err(ConfigError::WritableByOthers(_))
        ));
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).expect("mode");
        let link = dir.join("link.json");
        std::os::unix::fs::symlink(&path, &link).expect("symlink");
        assert!(matches!(
            load_protected_config(&link, owner),
            Err(ConfigError::Io(_)) | Err(ConfigError::NotRegularFile)
        ));
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o777)).expect("mode");
        assert!(matches!(
            load_protected_config(&path, owner),
            Err(ConfigError::WritableByOthers(_))
        ));
        let _ = fs::remove_dir_all(&dir);
    }
}
