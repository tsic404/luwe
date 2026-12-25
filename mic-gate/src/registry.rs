use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;

use crate::catalog::{
    Candidate, CardEntry, CatalogSnapshot, EndpointEntry, EndpointKind, GraphKey,
};
use crate::device_grants::{DeviceGrantRecord, InputCapability};
use crate::ids::{IdGenerator, OpaqueId, Reference};
use crate::strict_json::Nullable;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegistrationError {
    InvalidArgument(String),
    NotAuthorized(String),
    StaleRevision,
    Conflict(String),
    Exhausted,
}

impl fmt::Display for RegistrationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RegistrationError::InvalidArgument(reason) => {
                write!(formatter, "invalid candidate: {reason}")
            }
            RegistrationError::NotAuthorized(reason) => {
                write!(formatter, "candidate is not provable: {reason}")
            }
            RegistrationError::StaleRevision => {
                formatter.write_str("candidate graph revision is stale")
            }
            RegistrationError::Conflict(reason) => {
                write!(formatter, "candidate conflicts: {reason}")
            }
            RegistrationError::Exhausted => {
                formatter.write_str("authority could not allocate a fresh identifier")
            }
        }
    }
}

impl std::error::Error for RegistrationError {}

pub struct SubmissionPlan {
    pub snapshot: CatalogSnapshot,
    commit: Option<CommitState>,
}

impl SubmissionPlan {
    pub fn is_idempotent(&self) -> bool {
        self.commit.is_none()
    }
}

struct CommitState {
    snapshot: CatalogSnapshot,
    last_candidate: Candidate,
    last_graph_revision: u64,
    last_audiod_generation: OpaqueId,
    used_values: BTreeSet<OpaqueId>,
    software_identities: BTreeMap<OpaqueId, SoftwareIdentity>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SoftwareIdentity {
    graph_endpoint: GraphKey,
    generations: BTreeSet<OpaqueId>,
}

pub struct AuthorityRegistry {
    id_generator: Arc<dyn IdGenerator>,
    snapshot: Option<CatalogSnapshot>,
    last_revision: u64,
    last_candidate: Option<Candidate>,
    last_audiod_generation: Option<OpaqueId>,
    last_graph_revision: Option<u64>,
    used_values: BTreeSet<OpaqueId>,
    software_identities: BTreeMap<OpaqueId, SoftwareIdentity>,
}

impl AuthorityRegistry {
    pub fn new(id_generator: Arc<dyn IdGenerator>) -> Self {
        Self {
            id_generator,
            snapshot: None,
            last_revision: 0,
            last_candidate: None,
            last_audiod_generation: None,
            last_graph_revision: None,
            used_values: BTreeSet::new(),
            software_identities: BTreeMap::new(),
        }
    }

    pub fn current(&self) -> Option<&CatalogSnapshot> {
        self.snapshot.as_ref()
    }

    pub fn withdraw(&mut self) -> Option<CatalogSnapshot> {
        self.last_candidate = None;
        self.snapshot.take()
    }

    pub fn plan_submission(
        &self,
        audiod_generation: OpaqueId,
        candidate: &Candidate,
        device_grants: &DeviceGrantRecord,
    ) -> Result<SubmissionPlan, RegistrationError> {
        candidate
            .validate_shape()
            .map_err(|error| RegistrationError::InvalidArgument(error.to_string()))?;

        let same_instance = self.last_audiod_generation == Some(audiod_generation);
        if same_instance {
            if let Some(last_revision) = self.last_graph_revision {
                if candidate.graph_revision < last_revision {
                    return Err(RegistrationError::StaleRevision);
                }
                if candidate.graph_revision == last_revision {
                    if let Some(snapshot) = &self.snapshot {
                        if self.last_candidate.as_ref() == Some(candidate) {
                            return Ok(SubmissionPlan {
                                snapshot: snapshot.clone(),
                                commit: None,
                            });
                        }
                        return Err(RegistrationError::Conflict(
                            "a different candidate already owns this graph revision".into(),
                        ));
                    }
                }
            }
        }

        let previous = if same_instance {
            self.snapshot.as_ref()
        } else {
            None
        };
        let mut used_values = self.used_values.clone();
        let mut software_identities = self.software_identities.clone();
        let next_revision = self
            .last_revision
            .checked_add(1)
            .ok_or(RegistrationError::Exhausted)?;

        let mut cards: Vec<CardEntry> = Vec::with_capacity(candidate.cards.len());
        let mut card_by_graph: BTreeMap<GraphKey, (Reference, OpaqueId)> = BTreeMap::new();
        for candidate_card in &candidate.cards {
            if device_grants.grant(candidate_card.grant).is_none() {
                return Err(RegistrationError::NotAuthorized(format!(
                    "card grant {} is not a current managed device grant",
                    candidate_card.grant
                )));
            }
            let previous_card = previous.and_then(|snapshot| {
                snapshot
                    .cards
                    .iter()
                    .find(|card| card.graph_card == candidate_card.graph_card)
            });
            let card_ref = match previous_card {
                Some(previous_card) if previous_card.grant == candidate_card.grant => {
                    previous_card.card_ref.clone()
                }
                Some(previous_card) => {
                    let generation = self.fresh_value(&mut used_values)?;
                    Reference::audio_card(previous_card.card_ref.id, generation)
                }
                None => {
                    let id = self.fresh_value(&mut used_values)?;
                    let generation = self.fresh_value(&mut used_values)?;
                    Reference::audio_card(id, generation)
                }
            };
            let entry = CardEntry {
                card_ref: card_ref.clone(),
                graph_card: candidate_card.graph_card.clone(),
                grant: candidate_card.grant,
            };
            card_by_graph.insert(entry.graph_card.clone(), (card_ref, candidate_card.grant));
            cards.push(entry);
        }

        #[derive(Clone)]
        struct ResolvedHardware {
            endpoint_ref: Reference,
            kind: EndpointKind,
            source: Option<OpaqueId>,
        }
        let mut endpoints: Vec<EndpointEntry> = Vec::new();
        let mut hardware_by_input: BTreeMap<OpaqueId, ResolvedHardware> = BTreeMap::new();

        for candidate_endpoint in &candidate.hardware_endpoints {
            let Some((card_ref, card_grant)) =
                card_by_graph.get(&candidate_endpoint.graph_card).cloned()
            else {
                return Err(RegistrationError::InvalidArgument(
                    "hardware endpoint references a card outside the candidate".into(),
                ));
            };
            let Some(device_grant) = device_grants.grant(card_grant) else {
                return Err(RegistrationError::NotAuthorized(format!(
                    "card grant {card_grant} is not current"
                )));
            };
            let Some(input) = device_grant.input(candidate_endpoint.actual_input) else {
                return Err(RegistrationError::NotAuthorized(format!(
                    "actual input {} is not proven by card grant {card_grant}",
                    candidate_endpoint.actual_input
                )));
            };
            let (kind, source) = match input.capability {
                InputCapability::Microphone => {
                    let Some(source) = input.source.as_ref() else {
                        return Err(RegistrationError::NotAuthorized(
                            "microphone input has no current source".into(),
                        ));
                    };
                    (EndpointKind::HardwareMicrophone, Some(*source))
                }
                InputCapability::NonMicrophoneCapture => {
                    (EndpointKind::HardwareNonMicrophone, None)
                }
            };
            let previous_endpoint = previous.and_then(|snapshot| {
                snapshot.endpoints.iter().find(|endpoint| {
                    endpoint.graph_endpoint == candidate_endpoint.graph_endpoint
                        && endpoint.kind != EndpointKind::Software
                })
            });
            let endpoint_ref = match previous_endpoint {
                Some(previous_endpoint)
                    if previous_endpoint
                        .card_ref
                        .as_ref()
                        .map(|card_ref| card_ref.id)
                        == Some(card_ref.id) =>
                {
                    let unchanged = previous_endpoint.card_ref.as_ref() == Some(&card_ref)
                        && previous_endpoint.graph_card.as_ref()
                            == Some(&candidate_endpoint.graph_card)
                        && previous_endpoint.kind == kind
                        && previous_endpoint.source.as_ref() == source.as_ref();
                    if unchanged {
                        previous_endpoint.endpoint_ref.clone()
                    } else {
                        let generation = self.fresh_value(&mut used_values)?;
                        Reference::capture_endpoint(previous_endpoint.endpoint_ref.id, generation)
                    }
                }
                _ => {
                    let id = self.fresh_value(&mut used_values)?;
                    let generation = self.fresh_value(&mut used_values)?;
                    Reference::capture_endpoint(id, generation)
                }
            };
            let resolved = ResolvedHardware {
                endpoint_ref: endpoint_ref.clone(),
                kind,
                source,
            };
            hardware_by_input.insert(candidate_endpoint.actual_input, resolved);
            endpoints.push(EndpointEntry {
                endpoint_ref,
                graph_endpoint: candidate_endpoint.graph_endpoint.clone(),
                kind,
                card_ref: Nullable(Some(card_ref)),
                graph_card: Nullable(Some(candidate_endpoint.graph_card.clone())),
                source: Nullable(source),
                upstream_microphones: Vec::new(),
            });
        }

        for candidate_endpoint in &candidate.software_endpoints {
            let mut upstream_microphones: BTreeSet<Reference> = BTreeSet::new();
            for edge in &candidate_endpoint.upstream_inputs {
                let Some(proven) = hardware_by_input.get(&edge.actual_input) else {
                    return Err(RegistrationError::NotAuthorized(format!(
                        "software upstream input {} has no proven hardware endpoint in this candidate",
                        edge.actual_input
                    )));
                };
                if edge.source.as_ref() != proven.source.as_ref() {
                    return Err(RegistrationError::NotAuthorized(format!(
                        "software upstream input {} source does not match the proven device source",
                        edge.actual_input
                    )));
                }
                if proven.kind == EndpointKind::HardwareMicrophone {
                    upstream_microphones.insert(proven.endpoint_ref.clone());
                }
            }
            let upstream_microphones: Vec<Reference> = upstream_microphones.into_iter().collect();
            let previous_software = previous.and_then(|snapshot| {
                snapshot.endpoints.iter().find(|endpoint| {
                    endpoint.graph_endpoint == candidate_endpoint.graph_endpoint
                        && endpoint.kind == EndpointKind::Software
                })
            });
            let endpoint_ref = match previous_software {
                Some(previous_software) => {
                    if candidate_endpoint.endpoint_ref.id != previous_software.endpoint_ref.id {
                        return Err(RegistrationError::Conflict(
                            "a software endpoint graph key must keep its endpoint_ref id".into(),
                        ));
                    }
                    if candidate_endpoint.endpoint_ref == previous_software.endpoint_ref {
                        if upstream_microphones != previous_software.upstream_microphones.clone() {
                            return Err(RegistrationError::Conflict(
                                "changed software upstream relation must use a new endpoint_ref generation"
                                    .into(),
                            ));
                        }
                        candidate_endpoint.endpoint_ref.clone()
                    } else {
                        if upstream_microphones == previous_software.upstream_microphones.clone() {
                            return Err(RegistrationError::Conflict(
                                "unchanged software endpoint must keep its endpoint_ref".into(),
                            ));
                        }
                        if used_values.contains(&candidate_endpoint.endpoint_ref.generation) {
                            return Err(RegistrationError::Conflict(
                                "software endpoint generation was already used".into(),
                            ));
                        }
                        used_values.insert(candidate_endpoint.endpoint_ref.generation);
                        let identity = software_identities
                            .get_mut(&candidate_endpoint.endpoint_ref.id)
                            .ok_or_else(|| {
                                RegistrationError::Conflict(
                                    "software endpoint identity was not registered".into(),
                                )
                            })?;
                        if identity.graph_endpoint != candidate_endpoint.graph_endpoint {
                            return Err(RegistrationError::Conflict(
                                "software endpoint id is bound to another graph endpoint".into(),
                            ));
                        }
                        identity
                            .generations
                            .insert(candidate_endpoint.endpoint_ref.generation);
                        candidate_endpoint.endpoint_ref.clone()
                    }
                }
                None => {
                    let id = candidate_endpoint.endpoint_ref.id;
                    let generation = candidate_endpoint.endpoint_ref.generation;
                    if let Some(identity) = software_identities.get_mut(&id) {
                        if identity.graph_endpoint != candidate_endpoint.graph_endpoint {
                            return Err(RegistrationError::Conflict(
                                "software endpoint id is bound to another graph endpoint".into(),
                            ));
                        }
                        if !identity.generations.contains(&generation) {
                            if used_values.contains(&generation) {
                                return Err(RegistrationError::Conflict(
                                    "software endpoint generation was already used".into(),
                                ));
                            }
                            used_values.insert(generation);
                            identity.generations.insert(generation);
                        }
                    } else {
                        if used_values.contains(&id) || used_values.contains(&generation) {
                            return Err(RegistrationError::Conflict(
                                "new software endpoint must use a fresh endpoint_ref".into(),
                            ));
                        }
                        used_values.insert(id);
                        used_values.insert(generation);
                        software_identities.insert(
                            id,
                            SoftwareIdentity {
                                graph_endpoint: candidate_endpoint.graph_endpoint.clone(),
                                generations: BTreeSet::from([generation]),
                            },
                        );
                    }
                    candidate_endpoint.endpoint_ref.clone()
                }
            };
            endpoints.push(EndpointEntry {
                endpoint_ref,
                graph_endpoint: candidate_endpoint.graph_endpoint.clone(),
                kind: EndpointKind::Software,
                card_ref: Nullable(None),
                graph_card: Nullable(None),
                source: Nullable(None),
                upstream_microphones,
            });
        }

        let snapshot = CatalogSnapshot {
            group_generation: candidate.group_generation,
            graph_revision: candidate.graph_revision,
            revision: next_revision,
            cards,
            endpoints,
        };
        snapshot
            .validate()
            .map_err(|error| RegistrationError::Conflict(error.to_string()))?;

        Ok(SubmissionPlan {
            snapshot: snapshot.clone(),
            commit: Some(CommitState {
                snapshot,
                last_candidate: candidate.clone(),
                last_graph_revision: candidate.graph_revision,
                last_audiod_generation: audiod_generation,
                used_values,
                software_identities,
            }),
        })
    }

    pub fn commit(&mut self, plan: SubmissionPlan) {
        let Some(state) = plan.commit else {
            return;
        };
        self.last_revision = state.snapshot.revision;
        self.snapshot = Some(state.snapshot);
        self.last_candidate = Some(state.last_candidate);
        self.last_graph_revision = Some(state.last_graph_revision);
        self.last_audiod_generation = Some(state.last_audiod_generation);
        self.used_values = state.used_values;
        self.software_identities = state.software_identities;
    }

    fn fresh_value(&self, used: &mut BTreeSet<OpaqueId>) -> Result<OpaqueId, RegistrationError> {
        for _ in 0..128 {
            let value = self
                .id_generator
                .next()
                .map_err(|_| RegistrationError::Exhausted)?;
            if !used.contains(&value) {
                used.insert(value);
                return Ok(value);
            }
        }
        Err(RegistrationError::Exhausted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::{
        CandidateCard, CandidateHardwareEndpoint, CandidateSoftwareEndpoint, CandidateUpstreamInput,
    };
    use crate::device_grants::{DeviceGrant, DeviceInput};
    use crate::ids::IdError;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct SequenceIdGenerator {
        next: AtomicU64,
    }

    impl SequenceIdGenerator {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                next: AtomicU64::new(1),
            })
        }
    }

    impl IdGenerator for SequenceIdGenerator {
        fn next(&self) -> Result<OpaqueId, IdError> {
            let value = self.next.fetch_add(1, Ordering::SeqCst) as u8;
            Ok(OpaqueId::from_bytes([value; 16]))
        }
    }

    fn id(text: &str) -> OpaqueId {
        OpaqueId::parse(text).expect("identifier")
    }

    const GROUP: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const GRANT1: &str = "11111111111111111111111111111111";
    const GRANT2: &str = "22222222222222222222222222222222";
    const DEVICE1: &str = "33333333333333333333333333333333";
    const DEVICE2: &str = "44444444444444444444444444444444";
    const INPUT_MIC1: &str = "55555555555555555555555555555555";
    const INPUT_LINE1: &str = "66666666666666666666666666666666";
    const INPUT_MIC2: &str = "77777777777777777777777777777777";
    const SOURCE1: &str = "88888888888888888888888888888888";
    const SOURCE2: &str = "99999999999999999999999999999999";
    const SOFTWARE_REF_ID: &str = "b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1";
    const SOFTWARE_REF_GEN: &str = "c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2";
    const SOFTWARE_REF2_ID: &str = "d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3";
    const SOFTWARE_REF2_GEN: &str = "e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4";

    fn graph_key(instance: &str) -> GraphKey {
        GraphKey {
            group_generation: id(GROUP),
            instance: id(instance),
        }
    }

    fn device_grants() -> DeviceGrantRecord {
        DeviceGrantRecord {
            v: 1,
            grants: vec![
                DeviceGrant {
                    grant: id(GRANT1),
                    device_instance: id(DEVICE1),
                    inputs: vec![
                        DeviceInput {
                            actual_input: id(INPUT_MIC1),
                            capability: InputCapability::Microphone,
                            source: Nullable(Some(id(SOURCE1))),
                        },
                        DeviceInput {
                            actual_input: id(INPUT_LINE1),
                            capability: InputCapability::NonMicrophoneCapture,
                            source: Nullable(None),
                        },
                    ],
                },
                DeviceGrant {
                    grant: id(GRANT2),
                    device_instance: id(DEVICE2),
                    inputs: vec![DeviceInput {
                        actual_input: id(INPUT_MIC2),
                        capability: InputCapability::Microphone,
                        source: Nullable(Some(id(SOURCE2))),
                    }],
                },
            ],
        }
    }

    fn candidate(graph_revision: u64) -> Candidate {
        Candidate {
            group_generation: id(GROUP),
            graph_revision,
            cards: vec![
                CandidateCard {
                    graph_card: graph_key("00000000000000000000000000000061"),
                    grant: id(GRANT1),
                },
                CandidateCard {
                    graph_card: graph_key("00000000000000000000000000000062"),
                    grant: id(GRANT2),
                },
            ],
            hardware_endpoints: vec![
                CandidateHardwareEndpoint {
                    graph_endpoint: graph_key("00000000000000000000000000000071"),
                    graph_card: graph_key("00000000000000000000000000000061"),
                    actual_input: id(INPUT_MIC1),
                },
                CandidateHardwareEndpoint {
                    graph_endpoint: graph_key("00000000000000000000000000000072"),
                    graph_card: graph_key("00000000000000000000000000000061"),
                    actual_input: id(INPUT_LINE1),
                },
                CandidateHardwareEndpoint {
                    graph_endpoint: graph_key("00000000000000000000000000000073"),
                    graph_card: graph_key("00000000000000000000000000000062"),
                    actual_input: id(INPUT_MIC2),
                },
            ],
            software_endpoints: vec![
                CandidateSoftwareEndpoint {
                    graph_endpoint: graph_key("00000000000000000000000000000081"),
                    endpoint_ref: Reference::capture_endpoint(
                        id(SOFTWARE_REF_ID),
                        id(SOFTWARE_REF_GEN),
                    ),
                    upstream_inputs: vec![CandidateUpstreamInput {
                        actual_input: id(INPUT_MIC1),
                        source: Nullable(Some(id(SOURCE1))),
                    }],
                },
                CandidateSoftwareEndpoint {
                    graph_endpoint: graph_key("00000000000000000000000000000082"),
                    endpoint_ref: Reference::capture_endpoint(
                        id(SOFTWARE_REF2_ID),
                        id(SOFTWARE_REF2_GEN),
                    ),
                    upstream_inputs: Vec::new(),
                },
            ],
        }
    }

    fn registry() -> AuthorityRegistry {
        AuthorityRegistry::new(SequenceIdGenerator::new())
    }

    fn submit(
        registry: &mut AuthorityRegistry,
        audiod_generation: OpaqueId,
        candidate: &Candidate,
    ) -> Result<CatalogSnapshot, RegistrationError> {
        let plan = registry.plan_submission(audiod_generation, candidate, &device_grants())?;
        let snapshot = plan.snapshot.clone();
        registry.commit(plan);
        Ok(snapshot)
    }

    #[test]
    fn first_candidate_classifies_kinds_and_builds_an_upstream_microphone_set() {
        let mut registry = registry();
        let audiod = id("abababababababababababababababab");
        let snapshot = submit(&mut registry, audiod, &candidate(1)).expect("accepted");
        snapshot.validate().expect("valid catalog");
        assert_eq!(snapshot.group_generation, id(GROUP));
        assert_eq!(snapshot.graph_revision, 1);
        assert_eq!(snapshot.revision, 1);
        assert_eq!(snapshot.cards.len(), 2);
        assert_eq!(snapshot.endpoints.len(), 5);

        let mic = snapshot
            .endpoints
            .iter()
            .find(|endpoint| {
                endpoint.graph_endpoint == graph_key("00000000000000000000000000000071")
            })
            .expect("mic endpoint");
        assert_eq!(mic.kind, EndpointKind::HardwareMicrophone);
        assert_eq!(mic.source.as_ref(), Some(&id(SOURCE1)));
        assert_eq!(
            mic.card_ref.as_ref().expect("card").id,
            snapshot.cards[0].card_ref.id
        );

        let line = snapshot
            .endpoints
            .iter()
            .find(|endpoint| {
                endpoint.graph_endpoint == graph_key("00000000000000000000000000000072")
            })
            .expect("line endpoint");
        assert_eq!(line.kind, EndpointKind::HardwareNonMicrophone);
        assert!(line.source.is_none());

        let software = snapshot
            .endpoints
            .iter()
            .find(|endpoint| {
                endpoint.graph_endpoint == graph_key("00000000000000000000000000000081")
            })
            .expect("software endpoint");
        assert_eq!(software.kind, EndpointKind::Software);
        assert_eq!(
            software.upstream_microphones,
            vec![mic.endpoint_ref.clone()]
        );
        assert!(software.card_ref.is_none());
        assert!(software.graph_card.is_none());
        assert!(software.source.is_none());

        let software_without_microphone = snapshot
            .endpoints
            .iter()
            .find(|endpoint| {
                endpoint.graph_endpoint == graph_key("00000000000000000000000000000082")
            })
            .expect("second software endpoint");
        assert!(software_without_microphone.upstream_microphones.is_empty());
    }

    #[test]
    fn retransmitting_the_same_candidate_is_idempotent_and_changed_content_conflicts() {
        let mut registry = registry();
        let audiod = id("abababababababababababababababab");
        let first = submit(&mut registry, audiod, &candidate(4)).expect("accepted");
        let same = registry
            .plan_submission(audiod, &candidate(4), &device_grants())
            .expect("idempotent plan");
        assert!(same.is_idempotent());
        assert_eq!(same.snapshot, first);
        assert_eq!(registry.current().expect("current").revision, 1);

        let mut changed = candidate(4);
        changed.hardware_endpoints.pop();
        assert!(matches!(
            registry.plan_submission(audiod, &changed, &device_grants()),
            Err(RegistrationError::Conflict(_))
        ));
        assert!(matches!(
            registry.plan_submission(audiod, &candidate(3), &device_grants()),
            Err(RegistrationError::StaleRevision)
        ));
    }

    #[test]
    fn unchanged_objects_keep_refs_across_revisions_while_regrant_changes_generations() {
        let mut registry = registry();
        let audiod = id("abababababababababababababababab");
        let first = submit(&mut registry, audiod, &candidate(1)).expect("first");
        let second = submit(&mut registry, audiod, &candidate(2)).expect("second");
        assert_eq!(second.revision, 2);
        assert_eq!(first.cards, second.cards);
        assert_eq!(first.endpoints, second.endpoints);

        let mut regranted = device_grants();
        regranted.grants[0].grant = id("12121212121212121212121212121212");
        regranted.grants[0].inputs[0].source =
            Nullable(Some(id("89898989898989898989898989898989")));
        let mut next = candidate(3);
        next.cards[0].grant = id("12121212121212121212121212121212");
        next.software_endpoints[0].upstream_inputs[0].source =
            Nullable(Some(id("89898989898989898989898989898989")));
        next.software_endpoints[0].endpoint_ref.generation = id("f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5");
        let plan = registry
            .plan_submission(audiod, &next, &regranted)
            .expect("regrant plan");
        let third = plan.snapshot.clone();
        registry.commit(plan);
        assert_eq!(third.revision, 3);
        assert_eq!(third.cards[0].card_ref.id, first.cards[0].card_ref.id);
        assert_ne!(
            third.cards[0].card_ref.generation,
            first.cards[0].card_ref.generation
        );
        assert_eq!(
            third.endpoints[0].endpoint_ref.id,
            first.endpoints[0].endpoint_ref.id
        );
        assert_ne!(
            third.endpoints[0].endpoint_ref.generation,
            first.endpoints[0].endpoint_ref.generation
        );
        assert_eq!(
            third.endpoints[0].source.as_ref(),
            Some(&id("89898989898989898989898989898989"))
        );
    }

    #[test]
    fn rebuilt_graph_objects_get_new_refs_instead_of_reusing_retired_ones() {
        let mut registry = registry();
        let audiod = id("abababababababababababababababab");
        let first = submit(&mut registry, audiod, &candidate(1)).expect("first");
        let mut rebuilt = candidate(2);
        rebuilt.hardware_endpoints[0].graph_endpoint =
            graph_key("00000000000000000000000000000091");
        rebuilt.software_endpoints[0].endpoint_ref.generation =
            id("f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6");
        let second = submit(&mut registry, audiod, &rebuilt).expect("rebuilt");
        assert_ne!(
            first.endpoints[0].endpoint_ref.id,
            second.endpoints[0].endpoint_ref.id
        );
        assert_ne!(
            first.endpoints[0].endpoint_ref.generation,
            second.endpoints[0].endpoint_ref.generation
        );
    }

    #[test]
    fn unproven_grants_inputs_and_software_upstreams_are_rejected() {
        let registry = registry();
        let audiod = id("abababababababababababababababab");

        let mut unknown_grant = candidate(1);
        unknown_grant.cards[0].grant = id("f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0");
        assert!(matches!(
            registry.plan_submission(audiod, &unknown_grant, &device_grants()),
            Err(RegistrationError::NotAuthorized(_))
        ));

        let mut input_from_other_grant = candidate(1);
        input_from_other_grant.hardware_endpoints[0].actual_input = id(INPUT_MIC2);
        input_from_other_grant.hardware_endpoints.pop();
        assert!(matches!(
            registry.plan_submission(audiod, &input_from_other_grant, &device_grants()),
            Err(RegistrationError::NotAuthorized(_))
        ));

        let mut software_without_hardware = candidate(1);
        software_without_hardware.software_endpoints[0].upstream_inputs[0].actual_input =
            id("f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1");
        assert!(matches!(
            registry.plan_submission(audiod, &software_without_hardware, &device_grants()),
            Err(RegistrationError::NotAuthorized(_))
        ));

        let mut software_wrong_source = candidate(1);
        software_wrong_source.software_endpoints[0].upstream_inputs[0].source =
            Nullable(Some(id(SOURCE2)));
        assert!(matches!(
            registry.plan_submission(audiod, &software_wrong_source, &device_grants()),
            Err(RegistrationError::NotAuthorized(_))
        ));
    }

    #[test]
    fn software_relation_changes_require_a_new_generation_and_new_objects_need_fresh_refs() {
        let mut registry = registry();
        let audiod = id("abababababababababababababababab");
        let first = submit(&mut registry, audiod, &candidate(1)).expect("first");

        let mut changed_relation = candidate(2);
        changed_relation.software_endpoints[0].upstream_inputs[0].actual_input = id(INPUT_LINE1);
        changed_relation.software_endpoints[0].upstream_inputs[0].source = Nullable(None);
        changed_relation.software_endpoints[0]
            .endpoint_ref
            .generation = id("c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3");
        let plan = registry
            .plan_submission(audiod, &changed_relation, &device_grants())
            .expect("relation change with new generation");
        let second = plan.snapshot.clone();
        registry.commit(plan);
        assert_eq!(
            second.endpoints[3].endpoint_ref.id,
            first.endpoints[3].endpoint_ref.id
        );
        assert!(second.endpoints[3].upstream_microphones.is_empty());
        assert_ne!(
            second.endpoints[3].endpoint_ref.generation,
            first.endpoints[3].endpoint_ref.generation
        );

        let mut changed_without_generation = candidate(3);
        changed_without_generation.software_endpoints[0].endpoint_ref =
            first.endpoints[3].endpoint_ref.clone();
        changed_without_generation.software_endpoints[0].upstream_inputs[0].actual_input =
            id(INPUT_LINE1);
        changed_without_generation.software_endpoints[0].upstream_inputs[0].source = Nullable(None);
        assert!(matches!(
            registry.plan_submission(audiod, &changed_without_generation, &device_grants()),
            Err(RegistrationError::Conflict(_))
        ));

        let mut reused_ref = candidate(4);
        reused_ref.software_endpoints[0].graph_endpoint =
            graph_key("00000000000000000000000000000092");
        assert!(matches!(
            registry.plan_submission(audiod, &reused_ref, &device_grants()),
            Err(RegistrationError::Conflict(_))
        ));
    }

    #[test]
    fn withdrawal_stops_using_the_snapshot_and_requires_a_new_registration() {
        let mut registry = registry();
        let audiod = id("abababababababababababababababab");
        let first = submit(&mut registry, audiod, &candidate(1)).expect("first");
        assert_eq!(registry.withdraw(), Some(first));
        assert!(registry.current().is_none());
        let next = submit(&mut registry, audiod, &candidate(1)).expect("re-register");
        assert_eq!(next.revision, 2);
        assert_ne!(
            next.cards[0].card_ref.id,
            id("01010101010101010101010101010101")
        );
    }
}
