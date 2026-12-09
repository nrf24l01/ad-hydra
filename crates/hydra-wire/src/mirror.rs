//! Domain/protobuf conversions for the Guard mirror contract.
//!
//! Mirroring is diagnostics only and lives on the Guard wire only; the canonical proxy contract
//! has no mirror surface. These conversions are strict: an unknown enum value, a missing variant
//! or an unrepresentable budget is a typed error, never a silent widening or a default.
//!
//! `Core` builds a [`hydra_domain::mirroring::MirrorPolicy`] from an authenticated actor and its
//! own audit record, validates it against stored destinations and the approved allowlist, and only
//! then converts it to these wire messages. Guard revalidates the received snapshot against its
//! locally trusted allowlist before applying.

use crate::guard;
use hydra_domain::Transport;
use hydra_domain::capture::CaptureDirection;
use hydra_domain::mirroring::{
    ApprovedCollector, ApprovedCollectorAllowlist, CollectorAuth, CollectorEndpoint,
    MAX_MIRROR_ID_BYTES, MAX_MIRROR_NAME_BYTES, MirrorActor, MirrorActorKind, MirrorCaptureLevel,
    MirrorCredentialRef, MirrorDestination, MirrorDestinationKind, MirrorPolicy,
    MirrorPolicyLimits, MirrorPolicySpec, MirrorRedaction, MirrorSelection, MirrorSnapshot,
};
use std::net::SocketAddr;

/// Typed failure for a mirror message that cannot be represented safely.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MirrorConversionError {
    InvalidId(&'static str),
    InvalidName,
    InvalidActor(String),
    InvalidCaptureLevel(i32),
    InvalidTransport(i32),
    InvalidDirection(i32),
    InvalidRedaction,
    InvalidArchiveId(String),
    InvalidCollectorId(String),
    InvalidCollectorEndpoint(String),
    InvalidCredentialReference(String),
    InvalidPort(u32),
    InvalidActorKind(i32),
    UnknownVariant(&'static str),
    Address(String),
}

impl std::fmt::Display for MirrorConversionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidId(field) => write!(f, "invalid mirror {field} id"),
            Self::InvalidName => write!(f, "invalid mirror name"),
            Self::InvalidActor(reason) => write!(f, "invalid mirror actor: {reason}"),
            Self::InvalidCaptureLevel(code) => write!(f, "unknown mirror capture level {code}"),
            Self::InvalidTransport(code) => write!(f, "unknown mirror transport {code}"),
            Self::InvalidDirection(code) => write!(f, "unknown mirror direction {code}"),
            Self::InvalidRedaction => write!(f, "invalid or empty mirror redaction"),
            Self::InvalidArchiveId(value) => write!(f, "invalid managed archive id {value:?}"),
            Self::InvalidCollectorId(value) => write!(f, "invalid collector id {value:?}"),
            Self::InvalidCollectorEndpoint(reason) => {
                write!(f, "invalid collector endpoint: {reason}")
            }
            Self::InvalidCredentialReference(reason) => {
                write!(f, "invalid credential reference: {reason}")
            }
            Self::InvalidPort(port) => write!(f, "invalid mirror port {port}"),
            Self::InvalidActorKind(code) => write!(f, "unknown mirror actor kind {code}"),
            Self::UnknownVariant(what) => write!(f, "missing {what} variant"),
            Self::Address(reason) => write!(f, "invalid address: {reason}"),
        }
    }
}

impl std::error::Error for MirrorConversionError {}

fn check_id(value: &str, field: &'static str) -> Result<(), MirrorConversionError> {
    if value.is_empty() || value.len() > MAX_MIRROR_ID_BYTES {
        Err(MirrorConversionError::InvalidId(field))
    } else {
        Ok(())
    }
}

fn check_name(value: &str) -> Result<(), MirrorConversionError> {
    if value.trim().is_empty() || value.len() > MAX_MIRROR_NAME_BYTES {
        Err(MirrorConversionError::InvalidName)
    } else {
        Ok(())
    }
}

// --- actors ---------------------------------------------------------------

pub fn actor_to_wire(actor: &MirrorActor) -> guard::MirrorActor {
    guard::MirrorActor {
        kind: match actor.kind {
            MirrorActorKind::User => guard::MirrorActorKind::User as i32,
            MirrorActorKind::LocalCli => guard::MirrorActorKind::LocalCli as i32,
            MirrorActorKind::System => guard::MirrorActorKind::System as i32,
        },
        id: actor.id.clone(),
    }
}

pub fn actor_from_wire(actor: &guard::MirrorActor) -> Result<MirrorActor, MirrorConversionError> {
    let kind = match guard::MirrorActorKind::try_from(actor.kind) {
        Ok(guard::MirrorActorKind::User) => MirrorActorKind::User,
        Ok(guard::MirrorActorKind::LocalCli) => MirrorActorKind::LocalCli,
        Ok(guard::MirrorActorKind::System) => MirrorActorKind::System,
        Ok(guard::MirrorActorKind::Unspecified) => {
            return Err(MirrorConversionError::InvalidActor(
                "actor kind is unspecified".into(),
            ));
        }
        Err(_) => return Err(MirrorConversionError::InvalidActorKind(actor.kind)),
    };
    Ok(MirrorActor {
        kind,
        id: actor.id.clone(),
    })
}

// --- capture level / redaction / selection --------------------------------

pub fn capture_level_to_wire(level: MirrorCaptureLevel) -> i32 {
    match level {
        MirrorCaptureLevel::MetadataOnly => guard::MirrorCaptureLevel::MetadataOnly as i32,
        MirrorCaptureLevel::Preview => guard::MirrorCaptureLevel::Preview as i32,
        MirrorCaptureLevel::FullFrame => guard::MirrorCaptureLevel::FullFrame as i32,
    }
}

pub fn capture_level_from_wire(code: i32) -> Result<MirrorCaptureLevel, MirrorConversionError> {
    match guard::MirrorCaptureLevel::try_from(code) {
        Ok(guard::MirrorCaptureLevel::MetadataOnly) => Ok(MirrorCaptureLevel::MetadataOnly),
        Ok(guard::MirrorCaptureLevel::Preview) => Ok(MirrorCaptureLevel::Preview),
        Ok(guard::MirrorCaptureLevel::FullFrame) => Ok(MirrorCaptureLevel::FullFrame),
        _ => Err(MirrorConversionError::InvalidCaptureLevel(code)),
    }
}

pub fn redaction_to_wire(redaction: &MirrorRedaction) -> guard::MirrorRedaction {
    use guard::mirror_redaction::Kind;
    guard::MirrorRedaction {
        kind: Some(match redaction {
            MirrorRedaction::MetadataOnly => Kind::MetadataOnly(true),
            MirrorRedaction::CapturedPrefix { max_bytes } => {
                Kind::CapturedPrefixMaxBytes(*max_bytes)
            }
            MirrorRedaction::RawCaptured => Kind::RawCaptured(true),
        }),
    }
}

pub fn redaction_from_wire(
    redaction: &guard::MirrorRedaction,
) -> Result<MirrorRedaction, MirrorConversionError> {
    use guard::mirror_redaction::Kind;
    match redaction.kind.as_ref() {
        Some(Kind::MetadataOnly(true)) => Ok(MirrorRedaction::MetadataOnly),
        Some(Kind::CapturedPrefixMaxBytes(bytes)) => {
            Ok(MirrorRedaction::CapturedPrefix { max_bytes: *bytes })
        }
        Some(Kind::RawCaptured(true)) => Ok(MirrorRedaction::RawCaptured),
        _ => Err(MirrorConversionError::InvalidRedaction),
    }
}

pub fn selection_to_wire(selection: &MirrorSelection) -> guard::MirrorSelection {
    guard::MirrorSelection {
        service_ids: selection.service_ids.clone(),
        directions: selection
            .directions
            .iter()
            .map(|direction| match direction {
                CaptureDirection::ClientToServer => crate::v1::Direction::ClientToServer as i32,
                CaptureDirection::ServerToClient => crate::v1::Direction::ServerToClient as i32,
            })
            .collect(),
        transport: match selection.transport {
            None => crate::v1::Transport::Unspecified as i32,
            Some(Transport::Tcp) => crate::v1::Transport::Tcp as i32,
            Some(Transport::Udp) => crate::v1::Transport::Udp as i32,
        },
        local_ports: selection
            .local_ports
            .iter()
            .map(|p| u32::from(*p))
            .collect(),
        remote_ports: selection
            .remote_ports
            .iter()
            .map(|p| u32::from(*p))
            .collect(),
    }
}

pub fn selection_from_wire(
    selection: &guard::MirrorSelection,
) -> Result<MirrorSelection, MirrorConversionError> {
    let mut directions = Vec::with_capacity(selection.directions.len());
    for code in &selection.directions {
        let direction = match crate::v1::Direction::try_from(*code) {
            Ok(crate::v1::Direction::ClientToServer) => CaptureDirection::ClientToServer,
            Ok(crate::v1::Direction::ServerToClient) => CaptureDirection::ServerToClient,
            _ => return Err(MirrorConversionError::InvalidDirection(*code)),
        };
        directions.push(direction);
    }
    let transport = match crate::v1::Transport::try_from(selection.transport) {
        Ok(crate::v1::Transport::Unspecified) => None,
        Ok(crate::v1::Transport::Tcp) => Some(Transport::Tcp),
        Ok(crate::v1::Transport::Udp) => Some(Transport::Udp),
        _ => return Err(MirrorConversionError::InvalidTransport(selection.transport)),
    };
    let ports = |raw: &[u32]| -> Result<Vec<u16>, MirrorConversionError> {
        raw.iter()
            .map(|port| u16::try_from(*port).map_err(|_| MirrorConversionError::InvalidPort(*port)))
            .collect()
    };
    Ok(MirrorSelection {
        service_ids: selection.service_ids.clone(),
        directions,
        transport,
        local_ports: ports(&selection.local_ports)?,
        remote_ports: ports(&selection.remote_ports)?,
    })
}

pub fn limits_to_wire(limits: &MirrorPolicyLimits) -> guard::MirrorPolicyLimits {
    guard::MirrorPolicyLimits {
        queue_bytes: limits.queue_bytes,
        queue_records: limits.queue_records,
        retention_bytes: limits.retention_bytes,
        retention_records: limits.retention_records,
        retention_ms: limits.retention_ms,
        connect_timeout_ms: limits.connect_timeout_ms,
        write_timeout_ms: limits.write_timeout_ms,
        drain_timeout_ms: limits.drain_timeout_ms,
    }
}

pub fn limits_from_wire(limits: &guard::MirrorPolicyLimits) -> MirrorPolicyLimits {
    MirrorPolicyLimits {
        queue_bytes: limits.queue_bytes,
        queue_records: limits.queue_records,
        retention_bytes: limits.retention_bytes,
        retention_records: limits.retention_records,
        retention_ms: limits.retention_ms,
        connect_timeout_ms: limits.connect_timeout_ms,
        write_timeout_ms: limits.write_timeout_ms,
        drain_timeout_ms: limits.drain_timeout_ms,
    }
}

// --- policy ---------------------------------------------------------------

pub fn policy_spec_to_wire(spec: &MirrorPolicySpec) -> guard::MirrorPolicySpec {
    guard::MirrorPolicySpec {
        name: spec.name.clone(),
        enabled: spec.enabled,
        selection: Some(selection_to_wire(&spec.selection)),
        capture_level: capture_level_to_wire(spec.capture_level),
        redaction: Some(redaction_to_wire(&spec.redaction)),
        destination_id: spec.destination_id.clone(),
        limits: Some(limits_to_wire(&spec.limits)),
    }
}

pub fn policy_spec_from_wire(
    spec: &guard::MirrorPolicySpec,
) -> Result<MirrorPolicySpec, MirrorConversionError> {
    check_name(&spec.name)?;
    Ok(MirrorPolicySpec {
        name: spec.name.clone(),
        enabled: spec.enabled,
        selection: selection_from_wire(
            spec.selection
                .as_ref()
                .ok_or(MirrorConversionError::UnknownVariant("selection"))?,
        )?,
        capture_level: capture_level_from_wire(spec.capture_level)?,
        redaction: redaction_from_wire(
            spec.redaction
                .as_ref()
                .ok_or(MirrorConversionError::InvalidRedaction)?,
        )?,
        destination_id: spec.destination_id.clone(),
        limits: limits_from_wire(
            spec.limits
                .as_ref()
                .ok_or(MirrorConversionError::UnknownVariant("limits"))?,
        ),
    })
}

pub fn policy_to_wire(policy: &MirrorPolicy) -> guard::MirrorPolicy {
    guard::MirrorPolicy {
        id: policy.id.clone(),
        spec: Some(policy_spec_to_wire(&policy.spec)),
        desired_revision: policy.desired_revision,
        applied_revision: policy.applied_revision,
        raw_content_approved: policy.raw_content_approved,
        created_by: Some(actor_to_wire(&policy.created_by)),
        updated_by: Some(actor_to_wire(&policy.updated_by)),
        created_at_ms: policy.created_at_ms,
        updated_at_ms: policy.updated_at_ms,
    }
}

pub fn policy_from_wire(
    policy: &guard::MirrorPolicy,
) -> Result<MirrorPolicy, MirrorConversionError> {
    check_id(&policy.id, "policy")?;
    Ok(MirrorPolicy {
        id: policy.id.clone(),
        spec: policy_spec_from_wire(
            policy
                .spec
                .as_ref()
                .ok_or(MirrorConversionError::UnknownVariant("policy spec"))?,
        )?,
        desired_revision: policy.desired_revision,
        applied_revision: policy.applied_revision,
        raw_content_approved: policy.raw_content_approved,
        created_by: actor_from_wire(
            policy
                .created_by
                .as_ref()
                .ok_or(MirrorConversionError::UnknownVariant("created_by"))?,
        )?,
        updated_by: actor_from_wire(
            policy
                .updated_by
                .as_ref()
                .ok_or(MirrorConversionError::UnknownVariant("updated_by"))?,
        )?,
        created_at_ms: policy.created_at_ms,
        updated_at_ms: policy.updated_at_ms,
    })
}

// --- destination ----------------------------------------------------------

pub fn destination_kind_to_wire(kind: &MirrorDestinationKind) -> guard::MirrorDestinationKind {
    use guard::mirror_destination_kind::Kind;
    guard::MirrorDestinationKind {
        kind: Some(match kind {
            MirrorDestinationKind::ManagedArchive { archive_id } => {
                Kind::ManagedArchiveId(archive_id.clone())
            }
            MirrorDestinationKind::ApprovedCollector { collector_id } => {
                Kind::ApprovedCollectorId(collector_id.clone())
            }
        }),
    }
}

pub fn destination_kind_from_wire(
    kind: &guard::MirrorDestinationKind,
) -> Result<MirrorDestinationKind, MirrorConversionError> {
    use guard::mirror_destination_kind::Kind;
    match kind.kind.as_ref() {
        Some(Kind::ManagedArchiveId(archive_id)) => Ok(MirrorDestinationKind::ManagedArchive {
            archive_id: archive_id.clone(),
        }),
        Some(Kind::ApprovedCollectorId(collector_id)) => {
            Ok(MirrorDestinationKind::ApprovedCollector {
                collector_id: collector_id.clone(),
            })
        }
        None => Err(MirrorConversionError::UnknownVariant("destination kind")),
    }
}

pub fn destination_to_wire(destination: &MirrorDestination) -> guard::MirrorDestination {
    guard::MirrorDestination {
        id: destination.id.clone(),
        name: destination.name.clone(),
        kind: Some(destination_kind_to_wire(&destination.kind)),
        enabled: destination.enabled,
        credential_ref: destination
            .credential_ref
            .as_ref()
            .map(|reference| reference.as_str().to_owned()),
        owner: Some(actor_to_wire(&destination.owner)),
        created_at_ms: destination.created_at_ms,
        updated_at_ms: destination.updated_at_ms,
    }
}

pub fn destination_from_wire(
    destination: &guard::MirrorDestination,
) -> Result<MirrorDestination, MirrorConversionError> {
    check_id(&destination.id, "destination")?;
    check_name(&destination.name)?;
    let credential_ref = match &destination.credential_ref {
        Some(value) => Some(MirrorCredentialRef::parse(value).map_err(|error| {
            MirrorConversionError::InvalidCredentialReference(error.to_string())
        })?),
        None => None,
    };
    Ok(MirrorDestination {
        id: destination.id.clone(),
        name: destination.name.clone(),
        kind: destination_kind_from_wire(
            destination
                .kind
                .as_ref()
                .ok_or(MirrorConversionError::UnknownVariant("destination kind"))?,
        )?,
        enabled: destination.enabled,
        credential_ref,
        owner: actor_from_wire(
            destination
                .owner
                .as_ref()
                .ok_or(MirrorConversionError::UnknownVariant("destination owner"))?,
        )?,
        created_at_ms: destination.created_at_ms,
        updated_at_ms: destination.updated_at_ms,
    })
}

// --- approved collector allowlist ----------------------------------------

pub fn collector_endpoint_to_wire(endpoint: &CollectorEndpoint) -> guard::CollectorEndpoint {
    use guard::collector_endpoint::Kind;
    guard::CollectorEndpoint {
        kind: Some(match endpoint {
            CollectorEndpoint::Unix { path } => Kind::UnixPath(path.clone()),
            CollectorEndpoint::Tcp { address } => Kind::TcpAddress(address.to_string()),
        }),
    }
}

pub fn collector_endpoint_from_wire(
    endpoint: &guard::CollectorEndpoint,
) -> Result<CollectorEndpoint, MirrorConversionError> {
    use guard::collector_endpoint::Kind;
    match endpoint.kind.as_ref() {
        Some(Kind::UnixPath(path)) => Ok(CollectorEndpoint::Unix { path: path.clone() }),
        Some(Kind::TcpAddress(value)) => {
            let address: SocketAddr = value
                .parse()
                .map_err(|_| MirrorConversionError::Address(value.clone()))?;
            Ok(CollectorEndpoint::Tcp { address })
        }
        None => Err(MirrorConversionError::UnknownVariant("collector endpoint")),
    }
}

pub fn collector_auth_to_wire(auth: &CollectorAuth) -> guard::CollectorAuth {
    use guard::collector_auth::Kind;
    guard::CollectorAuth {
        kind: Some(match auth {
            CollectorAuth::UnixLocalSocket { expected_uid } => {
                Kind::UnixLocalSocket(guard::UnixLocalSocketAuth {
                    expected_uid: *expected_uid,
                })
            }
            CollectorAuth::HmacSharedSecret { credential_ref } => {
                Kind::HmacSharedSecret(guard::HmacSharedSecretAuth {
                    credential_ref: credential_ref.as_str().to_owned(),
                })
            }
            CollectorAuth::LabNoAuth => Kind::LabNoAuth(true),
        }),
    }
}

pub fn collector_auth_from_wire(
    auth: &guard::CollectorAuth,
) -> Result<CollectorAuth, MirrorConversionError> {
    use guard::collector_auth::Kind;
    match auth.kind.as_ref() {
        Some(Kind::UnixLocalSocket(local)) => Ok(CollectorAuth::UnixLocalSocket {
            expected_uid: local.expected_uid,
        }),
        Some(Kind::HmacSharedSecret(hmac)) => Ok(CollectorAuth::HmacSharedSecret {
            credential_ref: MirrorCredentialRef::parse(&hmac.credential_ref).map_err(|error| {
                MirrorConversionError::InvalidCredentialReference(error.to_string())
            })?,
        }),
        Some(Kind::LabNoAuth(true)) => Ok(CollectorAuth::LabNoAuth),
        _ => Err(MirrorConversionError::UnknownVariant("collector auth")),
    }
}

pub fn allowlist_to_wire(
    allowlist: &ApprovedCollectorAllowlist,
) -> guard::ApprovedCollectorAllowlist {
    guard::ApprovedCollectorAllowlist {
        lab_mode: allowlist.lab_mode,
        collectors: allowlist.collectors.iter().map(collector_to_wire).collect(),
    }
}

pub fn collector_to_wire(collector: &ApprovedCollector) -> guard::ApprovedCollector {
    guard::ApprovedCollector {
        collector_id: collector.collector_id.clone(),
        endpoint: Some(collector_endpoint_to_wire(&collector.endpoint)),
        auth: Some(collector_auth_to_wire(&collector.auth)),
        enabled: collector.enabled,
    }
}

pub fn collector_from_wire(
    collector: &guard::ApprovedCollector,
) -> Result<ApprovedCollector, MirrorConversionError> {
    if collector.collector_id.is_empty() {
        return Err(MirrorConversionError::InvalidCollectorId(
            collector.collector_id.clone(),
        ));
    }
    Ok(ApprovedCollector {
        collector_id: collector.collector_id.clone(),
        endpoint: collector_endpoint_from_wire(
            collector
                .endpoint
                .as_ref()
                .ok_or(MirrorConversionError::UnknownVariant("collector endpoint"))?,
        )?,
        auth: collector_auth_from_wire(
            collector
                .auth
                .as_ref()
                .ok_or(MirrorConversionError::UnknownVariant("collector auth"))?,
        )?,
        enabled: collector.enabled,
    })
}

pub fn allowlist_from_wire(
    allowlist: &guard::ApprovedCollectorAllowlist,
) -> Result<ApprovedCollectorAllowlist, MirrorConversionError> {
    Ok(ApprovedCollectorAllowlist {
        lab_mode: allowlist.lab_mode,
        collectors: allowlist
            .collectors
            .iter()
            .map(collector_from_wire)
            .collect::<Result<Vec<_>, _>>()?,
    })
}

// --- snapshot -------------------------------------------------------------

pub fn snapshot_to_wire(snapshot: &MirrorSnapshot) -> guard::MirrorSnapshot {
    guard::MirrorSnapshot {
        revision: snapshot.revision,
        policies: snapshot.policies.iter().map(policy_to_wire).collect(),
        destinations: snapshot
            .destinations
            .iter()
            .map(destination_to_wire)
            .collect(),
        allowlist: Some(allowlist_to_wire(&snapshot.allowlist)),
    }
}

pub fn snapshot_from_wire(
    snapshot: &guard::MirrorSnapshot,
) -> Result<MirrorSnapshot, MirrorConversionError> {
    Ok(MirrorSnapshot {
        revision: snapshot.revision,
        policies: snapshot
            .policies
            .iter()
            .map(policy_from_wire)
            .collect::<Result<Vec<_>, _>>()?,
        destinations: snapshot
            .destinations
            .iter()
            .map(destination_from_wire)
            .collect::<Result<Vec<_>, _>>()?,
        allowlist: allowlist_from_wire(
            snapshot
                .allowlist
                .as_ref()
                .ok_or(MirrorConversionError::UnknownVariant("allowlist"))?,
        )?,
    })
}

#[cfg(test)]
mod tests;
