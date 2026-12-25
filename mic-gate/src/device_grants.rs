use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::config::{read_protected_bytes, ConfigError};
use crate::ids::OpaqueId;
use crate::strict_json::{parse_unique_value, Nullable};

pub const DEVICE_GRANT_RECORD_VERSION: u64 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InputCapability {
    Microphone,
    NonMicrophoneCapture,
}

/// A current managed device grant. Each grant names one actual device instance
/// and the capture inputs whose capability the device authority proved.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceInput {
    pub actual_input: OpaqueId,
    pub capability: InputCapability,
    pub source: Nullable<OpaqueId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceGrant {
    pub grant: OpaqueId,
    pub device_instance: OpaqueId,
    pub inputs: Vec<DeviceInput>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceGrantRecord {
    pub v: u64,
    pub grants: Vec<DeviceGrant>,
}

impl DeviceGrantRecord {
    pub fn from_json(bytes: &[u8]) -> Result<Self, ConfigError> {
        let value = parse_unique_value(bytes)
            .map_err(|error| ConfigError::Json(error.message().to_string()))?;
        let record: Self =
            serde_json::from_value(value).map_err(|error| ConfigError::Json(error.to_string()))?;
        record.validate()?;
        Ok(record)
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.v != DEVICE_GRANT_RECORD_VERSION {
            return Err(invalid(
                "v",
                format!("device grant record version must be {DEVICE_GRANT_RECORD_VERSION}"),
            ));
        }
        let mut grants: BTreeMap<OpaqueId, &DeviceGrant> = BTreeMap::new();
        let mut devices: BTreeSet<OpaqueId> = BTreeSet::new();
        let mut inputs: BTreeMap<OpaqueId, &DeviceInput> = BTreeMap::new();
        for (index, grant) in self.grants.iter().enumerate() {
            let label = "grants";
            if grants.insert(grant.grant, grant).is_some() {
                return Err(invalid(label, format!("grants[{index}].grant is repeated")));
            }
            if !devices.insert(grant.device_instance) {
                return Err(invalid(
                    label,
                    format!("grants[{index}].device_instance is already granted"),
                ));
            }
            for (input_index, input) in grant.inputs.iter().enumerate() {
                if inputs.insert(input.actual_input, input).is_some() {
                    return Err(invalid(
                        label,
                        format!(
                            "grants[{index}].inputs[{input_index}].actual_input is not globally unique"
                        ),
                    ));
                }
                match input.capability {
                    InputCapability::Microphone => {
                        if input.source.is_none() {
                            return Err(invalid(
                                label,
                                format!(
                                    "grants[{index}].inputs[{input_index}].source must not be null for a microphone input"
                                ),
                            ));
                        }
                    }
                    InputCapability::NonMicrophoneCapture => {
                        if !input.source.is_none() {
                            return Err(invalid(
                                label,
                                format!(
                                    "grants[{index}].inputs[{input_index}].source must be null for a non-microphone capture input"
                                ),
                            ));
                        }
                    }
                }
            }
        }
        Ok(())
    }

    pub fn grant(&self, grant: OpaqueId) -> Option<&DeviceGrant> {
        self.grants.iter().find(|entry| entry.grant == grant)
    }

    pub fn grant_for_input(&self, actual_input: OpaqueId) -> Option<(&DeviceGrant, &DeviceInput)> {
        self.grants
            .iter()
            .find_map(|grant| grant.input(actual_input).map(|input| (grant, input)))
    }
}

impl DeviceGrant {
    pub fn input(&self, actual_input: OpaqueId) -> Option<&DeviceInput> {
        self.inputs
            .iter()
            .find(|input| input.actual_input == actual_input)
    }
}

fn invalid(field: &'static str, reason: impl Into<String>) -> ConfigError {
    ConfigError::Invalid {
        field,
        reason: reason.into(),
    }
}

pub fn load_protected_device_grants(
    path: &Path,
    expected_owner_uid: u32,
) -> Result<DeviceGrantRecord, ConfigError> {
    let bytes = read_protected_bytes(path, expected_owner_uid)?;
    DeviceGrantRecord::from_json(&bytes)
}

pub trait DeviceGrantSource: Send {
    fn load(&mut self) -> Result<DeviceGrantRecord, ConfigError>;
}

pub struct ProtectedFileDeviceGrants {
    path: PathBuf,
    expected_owner_uid: u32,
}

impl ProtectedFileDeviceGrants {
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

impl DeviceGrantSource for ProtectedFileDeviceGrants {
    fn load(&mut self) -> Result<DeviceGrantRecord, ConfigError> {
        load_protected_device_grants(&self.path, self.expected_owner_uid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(text: &str) -> OpaqueId {
        OpaqueId::parse(text).expect("identifier")
    }

    fn record() -> DeviceGrantRecord {
        DeviceGrantRecord {
            v: DEVICE_GRANT_RECORD_VERSION,
            grants: vec![DeviceGrant {
                grant: id("11111111111111111111111111111111"),
                device_instance: id("22222222222222222222222222222222"),
                inputs: vec![
                    DeviceInput {
                        actual_input: id("33333333333333333333333333333333"),
                        capability: InputCapability::Microphone,
                        source: Nullable(Some(id("44444444444444444444444444444444"))),
                    },
                    DeviceInput {
                        actual_input: id("55555555555555555555555555555555"),
                        capability: InputCapability::NonMicrophoneCapture,
                        source: Nullable(None),
                    },
                ],
            }],
        }
    }

    #[test]
    fn valid_device_grants_round_trip_and_lookup() {
        let record = record();
        let bytes = serde_json::to_vec(&record).expect("json");
        let decoded = DeviceGrantRecord::from_json(&bytes).expect("decode");
        assert_eq!(decoded, record);
        let grant = decoded
            .grant(id("11111111111111111111111111111111"))
            .expect("grant");
        assert_eq!(
            grant.device_instance,
            id("22222222222222222222222222222222")
        );
        let (owner, input) = decoded
            .grant_for_input(id("33333333333333333333333333333333"))
            .expect("input");
        assert_eq!(owner.grant, id("11111111111111111111111111111111"));
        assert_eq!(input.capability, InputCapability::Microphone);
    }

    #[test]
    fn capability_requires_the_matching_explicit_source_nullability() {
        let mut mic = record();
        mic.grants[0].inputs[0].source = Nullable(None);
        assert!(mic.validate().is_err());

        let mut line = record();
        line.grants[0].inputs[1].source = Nullable(Some(id("66666666666666666666666666666666")));
        assert!(line.validate().is_err());

        let mut omitted = serde_json::to_value(record()).expect("json");
        omitted["grants"][0]["inputs"][1]
            .as_object_mut()
            .expect("object")
            .remove("source");
        assert!(
            DeviceGrantRecord::from_json(&serde_json::to_vec(&omitted).expect("json")).is_err()
        );
    }

    #[test]
    fn duplicate_grants_devices_and_inputs_are_rejected() {
        let mut duplicate_grant = record();
        let mut copy = duplicate_grant.grants[0].clone();
        copy.device_instance = id("77777777777777777777777777777777");
        duplicate_grant.grants.push(copy);
        assert!(duplicate_grant.validate().is_err());

        let mut duplicate_device = record();
        let mut copy = duplicate_device.grants[0].clone();
        copy.grant = id("88888888888888888888888888888888");
        copy.inputs.clear();
        duplicate_device.grants.push(copy);
        assert!(duplicate_device.validate().is_err());

        let mut duplicate_input = record();
        let copy = duplicate_input.grants[0].inputs[0].clone();
        duplicate_input.grants[0].inputs.push(copy);
        assert!(duplicate_input.validate().is_err());
    }

    #[test]
    fn empty_or_wrong_version_records_fail_closed() {
        let empty = DeviceGrantRecord {
            v: DEVICE_GRANT_RECORD_VERSION,
            grants: vec![],
        };
        empty
            .validate()
            .expect("empty record is valid but proves nothing");
        let mut wrong = record();
        wrong.v = 2;
        assert!(wrong.validate().is_err());
    }
}
