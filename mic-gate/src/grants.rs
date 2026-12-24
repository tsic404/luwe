use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::config::{read_protected_bytes, ConfigError};
use crate::ids::{OpaqueId, Reference, AUDIO_CARD_KIND, CAPTURE_ENDPOINT_KIND};
use crate::protocol::ParsedWatch;

pub const GRANT_RECORD_VERSION: u64 = 1;

/// Protected record of the deployment's current device grants and actual
/// microphone source mapping. The managed device / audio authority updates it;
/// the publisher never treats a missing or stale record as proof.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantRecord {
    pub v: u64,
    pub grants: Vec<DeviceGrant>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceGrant {
    pub grant: OpaqueId,
    pub source: OpaqueId,
    pub card: Reference,
    pub endpoints: Vec<Reference>,
}

fn invalid(field: &'static str, reason: impl Into<String>) -> ConfigError {
    ConfigError::Invalid {
        field,
        reason: reason.into(),
    }
}

impl GrantRecord {
    pub fn from_json(bytes: &[u8]) -> Result<Self, ConfigError> {
        let record: Self =
            serde_json::from_slice(bytes).map_err(|err| ConfigError::Json(err.to_string()))?;
        record.validate()?;
        Ok(record)
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.v != GRANT_RECORD_VERSION {
            return Err(invalid(
                "v",
                format!("grant record version must be {GRANT_RECORD_VERSION}"),
            ));
        }
        let mut seen_grants: BTreeMap<OpaqueId, ()> = BTreeMap::new();
        let mut endpoint_owners: BTreeMap<&Reference, OpaqueId> = BTreeMap::new();
        for (index, grant) in self.grants.iter().enumerate() {
            let label = format!("grants[{index}]");
            if seen_grants.insert(grant.grant, ()).is_some() {
                return Err(invalid("grants", format!("{label}.grant is repeated")));
            }
            if grant.card.kind != AUDIO_CARD_KIND || !grant.card.is_well_formed() {
                return Err(invalid(
                    "grants",
                    format!("{label}.card must be a well-formed {AUDIO_CARD_KIND} reference"),
                ));
            }
            if grant.endpoints.is_empty() {
                return Err(invalid(
                    "grants",
                    format!("{label}.endpoints must not be empty"),
                ));
            }
            for endpoint in &grant.endpoints {
                if endpoint.kind != CAPTURE_ENDPOINT_KIND || !endpoint.is_well_formed() {
                    return Err(invalid(
                        "grants",
                        format!(
                            "{label}.endpoints must contain well-formed {CAPTURE_ENDPOINT_KIND} references"
                        ),
                    ));
                }
                if endpoint_owners.insert(endpoint, grant.grant).is_some() {
                    return Err(invalid(
                        "grants",
                        format!(
                            "{label}.endpoints repeats a capture endpoint already owned by another grant"
                        ),
                    ));
                }
            }
        }
        Ok(())
    }

    /// A watch is current only when a current grant carries the exact card,
    /// endpoint generation and source. Any conflicting source for the endpoint
    /// is treated as unmatched rather than picking one.
    pub fn matches_watch(&self, watch: &ParsedWatch) -> bool {
        let mut matched = false;
        for grant in &self.grants {
            if grant.card != watch.card {
                continue;
            }
            if !grant
                .endpoints
                .iter()
                .any(|endpoint| endpoint == &watch.endpoint)
            {
                continue;
            }
            if grant.source != watch.source {
                return false;
            }
            matched = true;
        }
        matched
    }
}

pub fn load_protected_grants(
    path: &Path,
    expected_owner_uid: u32,
) -> Result<GrantRecord, ConfigError> {
    let bytes = read_protected_bytes(path, expected_owner_uid)?;
    GrantRecord::from_json(&bytes)
}

pub trait GrantSource: Send {
    fn load(&mut self) -> Result<GrantRecord, ConfigError>;
}

pub struct ProtectedFileGrants {
    path: PathBuf,
    expected_owner_uid: u32,
}

impl ProtectedFileGrants {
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

impl GrantSource for ProtectedFileGrants {
    fn load(&mut self) -> Result<GrantRecord, ConfigError> {
        load_protected_grants(&self.path, self.expected_owner_uid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(hex: &str) -> OpaqueId {
        OpaqueId::parse(hex).expect("identifier")
    }

    fn watch(card_gen: &str, endpoint_gen: &str, source: &str) -> ParsedWatch {
        ParsedWatch {
            card: Reference::audio_card(id("0102030405060708090a0b0c0d0e0f10"), id(card_gen)),
            endpoint: Reference::capture_endpoint(
                id("1112131415161718191a1b1c1d1e1f20"),
                id(endpoint_gen),
            ),
            source: id(source),
        }
    }

    fn record() -> GrantRecord {
        GrantRecord {
            v: GRANT_RECORD_VERSION,
            grants: vec![DeviceGrant {
                grant: id("ffeeddccbbaa99887766554433221100"),
                source: id("00112233445566778899aabbccddeeff"),
                card: Reference::audio_card(
                    id("0102030405060708090a0b0c0d0e0f10"),
                    id("2122232425262728292a2b2c2d2e2f30"),
                ),
                endpoints: vec![Reference::capture_endpoint(
                    id("1112131415161718191a1b1c1d1e1f20"),
                    id("3132333435363738393a3b3c3d3e3f40"),
                )],
            }],
        }
    }

    #[test]
    fn current_grant_matches_exact_card_endpoint_generation_and_source() {
        let record = record();
        assert!(record.matches_watch(&watch(
            "2122232425262728292a2b2c2d2e2f30",
            "3132333435363738393a3b3c3d3e3f40",
            "00112233445566778899aabbccddeeff"
        )));
        assert!(!record.matches_watch(&watch(
            "2122232425262728292a2b2c2d2e2f30",
            "3132333435363738393a3b3c3d3e3f41",
            "00112233445566778899aabbccddeeff"
        )));
        assert!(!record.matches_watch(&watch(
            "2122232425262728292a2b2c2d2e2f30",
            "3132333435363738393a3b3c3d3e3f40",
            "11112233445566778899aabbccddeeff"
        )));
    }

    #[test]
    fn empty_or_revoked_record_matches_no_watch() {
        let empty = GrantRecord {
            v: GRANT_RECORD_VERSION,
            grants: vec![],
        };
        empty.validate().expect("empty record is valid but unwired");
        assert!(!empty.matches_watch(&watch(
            "2122232425262728292a2b2c2d2e2f30",
            "3132333435363738393a3b3c3d3e3f40",
            "00112233445566778899aabbccddeeff"
        )));
    }

    #[test]
    fn one_switch_grant_may_cover_multiple_endpoints() {
        let mut record = record();
        let second_endpoint = Reference::capture_endpoint(
            id("5152535455565758595a5b5c5d5e5f60"),
            id("6162636465666768696a6b6c6d6e6f70"),
        );
        record.grants[0].endpoints.push(second_endpoint);
        record.validate().expect("shared switch grant");
        let mut second_watch = watch(
            "2122232425262728292a2b2c2d2e2f30",
            "6162636465666768696a6b6c6d6e6f70",
            "00112233445566778899aabbccddeeff",
        );
        second_watch.endpoint.id = id("5152535455565758595a5b5c5d5e5f60");
        assert!(record.matches_watch(&second_watch));
    }

    #[test]
    fn validation_rejects_conflicting_sources_and_cards_for_one_endpoint() {
        let mut conflicting_source = record();
        let mut second = conflicting_source.grants[0].clone();
        second.grant = id("99999999999999999999999999999999");
        second.source = id("11112233445566778899aabbccddeeff");
        conflicting_source.grants.push(second);
        assert!(conflicting_source.validate().is_err());

        let mut conflicting_card = record();
        let mut second = conflicting_card.grants[0].clone();
        second.grant = id("99999999999999999999999999999999");
        second.card.generation = id("a1a2a3a4a5a6a7a8a9aaabacadaeafb0");
        conflicting_card.grants.push(second);
        assert!(conflicting_card.validate().is_err());
    }

    #[test]
    fn validation_rejects_one_endpoint_owned_by_two_grants() {
        let mut duplicated_endpoint = record();
        let mut second = duplicated_endpoint.grants[0].clone();
        second.grant = id("99999999999999999999999999999999");
        duplicated_endpoint.grants.push(second);
        assert!(duplicated_endpoint.validate().is_err());
    }

    #[test]
    fn validation_rejects_bad_version_duplicates_and_malformed_references() {
        let mut bad_version = record();
        bad_version.v = 2;
        assert!(bad_version.validate().is_err());

        let mut duplicate_grant = record();
        duplicate_grant
            .grants
            .push(duplicate_grant.grants[0].clone());
        assert!(duplicate_grant.validate().is_err());

        let mut empty_endpoints = record();
        empty_endpoints.grants[0].endpoints = vec![];
        assert!(empty_endpoints.validate().is_err());
    }

    #[test]
    fn non_128_bit_references_are_rejected_when_parsing_grants() {
        let raw = r#"{
          "v": 1,
          "grants": [{
            "grant": "ffeeddccbbaa99887766554433221100",
            "source": "00112233445566778899aabbccddeeff",
            "card": {"kind": "audio_card", "id": "card-58", "generation": "2122232425262728292a2b2c2d2e2f30"},
            "endpoints": [{"kind": "capture_endpoint", "id": "1112131415161718191a1b1c1d1e1f20", "generation": "3132333435363738393a3b3c3d3e3f40"}]
          }]
        }"#;
        assert!(matches!(
            GrantRecord::from_json(raw.as_bytes()),
            Err(ConfigError::Json(_))
        ));
    }
}
