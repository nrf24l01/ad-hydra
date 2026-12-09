//! REST request/response schemas for mirroring.
//!
//! These are HTTP shapes, not domain entities. Crucially they contain **no** actor, id, revision or
//! raw-approval field: a create/update body cannot smuggle provenance or an approval that Core owns.
//! `deny_unknown_fields` rejects an attempt to pass one instead of silently ignoring it.

use super::service::Error;
use hydra_domain::Transport;
use hydra_domain::capture::CaptureDirection;
use hydra_domain::mirroring::{
    ApprovedCollector, MirrorCaptureLevel, MirrorDestination, MirrorDestinationKind, MirrorPolicy,
    MirrorPolicyLimits, MirrorPolicySpec, MirrorRedaction, MirrorSelection,
};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

/// Create/update a destination.
#[derive(Clone, Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DestinationInput {
    pub name: String,
    /// `managed_archive` (with `archive_id`) or `approved_collector` (with `collector_id`).
    pub kind: DestinationKindInput,
    #[serde(default)]
    pub enabled: bool,
    /// Opaque credential lookup reference (`env:NAME`); never key material.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_ref: Option<String>,
}

#[derive(Clone, Debug, Deserialize, ToSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum DestinationKindInput {
    /// A managed archive identified by a canonical UUID; never a filesystem path.
    ManagedArchive { archive_id: String },
    /// An operator-approved collector identity from the global allowlist.
    ApprovedCollector { collector_id: String },
}

impl DestinationInput {
    pub(super) fn into_destination(
        self,
        id: String,
        owner: hydra_domain::mirroring::MirrorActor,
        now: u64,
    ) -> Result<MirrorDestination, Error> {
        let kind = match self.kind {
            DestinationKindInput::ManagedArchive { archive_id } => {
                MirrorDestinationKind::ManagedArchive { archive_id }
            }
            DestinationKindInput::ApprovedCollector { collector_id } => {
                MirrorDestinationKind::ApprovedCollector { collector_id }
            }
        };
        let credential_ref = self
            .credential_ref
            .map(|value| hydra_domain::mirroring::MirrorCredentialRef::parse(&value))
            .transpose()?;
        Ok(MirrorDestination {
            id,
            name: self.name,
            kind,
            enabled: self.enabled,
            credential_ref,
            owner,
            created_at_ms: now,
            updated_at_ms: now,
        })
    }
}

/// The literal selection dimensions an operator may set.
#[derive(Clone, Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SelectionInput {
    pub service_ids: Vec<String>,
    pub directions: Vec<DirectionInput>,
    #[serde(default)]
    pub transport: Option<TransportInput>,
    #[serde(default)]
    pub local_ports: Vec<u16>,
    #[serde(default)]
    pub remote_ports: Vec<u16>,
}

#[derive(Clone, Copy, Debug, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum DirectionInput {
    ClientToServer,
    ServerToClient,
}

impl From<DirectionInput> for CaptureDirection {
    fn from(value: DirectionInput) -> Self {
        match value {
            DirectionInput::ClientToServer => CaptureDirection::ClientToServer,
            DirectionInput::ServerToClient => CaptureDirection::ServerToClient,
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum TransportInput {
    Tcp,
    Udp,
}

impl From<TransportInput> for Transport {
    fn from(value: TransportInput) -> Self {
        match value {
            TransportInput::Tcp => Transport::Tcp,
            TransportInput::Udp => Transport::Udp,
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum CaptureLevelInput {
    MetadataOnly,
    Preview,
    FullFrame,
}

impl From<CaptureLevelInput> for MirrorCaptureLevel {
    fn from(value: CaptureLevelInput) -> Self {
        match value {
            CaptureLevelInput::MetadataOnly => MirrorCaptureLevel::MetadataOnly,
            CaptureLevelInput::Preview => MirrorCaptureLevel::Preview,
            CaptureLevelInput::FullFrame => MirrorCaptureLevel::FullFrame,
        }
    }
}

#[derive(Clone, Debug, Deserialize, ToSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum RedactionInput {
    MetadataOnly,
    CapturedPrefix {
        max_bytes: u32,
    },
    /// Requires a separate Core-owned audited approval; a create/update body cannot grant it.
    RawCaptured,
}

#[derive(Clone, Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct LimitsInput {
    pub queue_bytes: u64,
    pub queue_records: u32,
    pub retention_bytes: u64,
    pub retention_records: u32,
    pub retention_ms: u64,
    pub connect_timeout_ms: u32,
    pub write_timeout_ms: u32,
    pub drain_timeout_ms: u32,
}

impl From<LimitsInput> for MirrorPolicyLimits {
    fn from(value: LimitsInput) -> Self {
        Self {
            queue_bytes: value.queue_bytes,
            queue_records: value.queue_records,
            retention_bytes: value.retention_bytes,
            retention_records: value.retention_records,
            retention_ms: value.retention_ms,
            connect_timeout_ms: value.connect_timeout_ms,
            write_timeout_ms: value.write_timeout_ms,
            drain_timeout_ms: value.drain_timeout_ms,
        }
    }
}

/// Create/update a policy. `expected_revision` is only read on update; create ignores it.
#[derive(Clone, Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PolicyInput {
    pub name: String,
    #[serde(default)]
    pub enabled: bool,
    pub selection: SelectionInput,
    pub capture_level: CaptureLevelInput,
    pub redaction: RedactionInput,
    pub destination_id: String,
    pub limits: LimitsInput,
    /// Optimistic concurrency on update. Omitted means 0 (create only).
    #[serde(default)]
    pub expected_revision: u64,
}

impl PolicyInput {
    pub(super) fn into_spec(self) -> Result<MirrorPolicySpec, Error> {
        let selection = MirrorSelection {
            service_ids: self.selection.service_ids,
            directions: self
                .selection
                .directions
                .into_iter()
                .map(Into::into)
                .collect(),
            transport: self.selection.transport.map(Into::into),
            local_ports: self.selection.local_ports,
            remote_ports: self.selection.remote_ports,
        };
        let redaction = match self.redaction {
            RedactionInput::MetadataOnly => MirrorRedaction::MetadataOnly,
            RedactionInput::CapturedPrefix { max_bytes } => {
                MirrorRedaction::CapturedPrefix { max_bytes }
            }
            RedactionInput::RawCaptured => MirrorRedaction::RawCaptured,
        };
        let spec = MirrorPolicySpec {
            name: self.name,
            enabled: self.enabled,
            selection,
            capture_level: self.capture_level.into(),
            redaction,
            destination_id: self.destination_id,
            limits: self.limits.into(),
        };
        // Deliberately do NOT call `spec.validate()` here: that runs the approval-gated
        // `validate_capture(false)` and would reject an audited `FullFrame + CapturedPrefix>128`
        // (or `RawCaptured`) even for a policy whose `raw_content_approved` Core already recorded.
        // The authoritative, approval-aware validation is `validate_policy` -> `policy.validate`,
        // which uses the stored `raw_content_approved`; structural errors still surface there as a
        // structured 400.
        Ok(spec)
    }
}

/// Toggle a policy. Independent of service and filter state.
#[derive(Clone, Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ToggleInput {
    pub enabled: bool,
    pub expected_revision: u64,
}

/// Record or clear the Core-owned raw-content approval.
#[derive(Clone, Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RawApprovalInput {
    pub approved: bool,
}

/// Bounded status envelope for the mirroring page.
#[derive(Clone, Debug, Serialize, ToSchema)]
pub struct MirrorStatusView {
    pub desired_revision: u64,
    pub applied_revision: u64,
    /// Whether at least one policy is enabled. This is NOT "mirroring is applied": an enabled but
    /// pending/not-yet-acknowledged policy still reports `applied_revision < desired_revision`.
    pub has_enabled_policy: bool,
    pub policies: Vec<PolicyView>,
    pub destinations: Vec<DestinationView>,
}

#[derive(Clone, Debug, Serialize, ToSchema)]
pub struct PolicyView {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub destination_id: String,
    pub selection: SelectionView,
    pub capture_level: String,
    pub redaction: RedactionView,
    /// The actually persisted bounded budgets. Present so an edit form can round-trip the stored
    /// values instead of silently resetting them to defaults on an unrelated change.
    pub limits: LimitsView,
    pub desired_revision: u64,
    pub applied_revision: Option<u64>,
    pub raw_content_approved: bool,
    pub created_by: String,
    pub updated_by: String,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

/// Read model for the persisted policy limits. Same field set/names as [`LimitsInput`] so a client
/// can copy a stored policy's limits straight back into a PUT body without losing any value.
#[derive(Clone, Debug, Serialize, ToSchema)]
pub struct LimitsView {
    pub queue_bytes: u64,
    pub queue_records: u32,
    pub retention_bytes: u64,
    pub retention_records: u32,
    pub retention_ms: u64,
    pub connect_timeout_ms: u32,
    pub write_timeout_ms: u32,
    pub drain_timeout_ms: u32,
}

impl From<MirrorPolicyLimits> for LimitsView {
    fn from(limits: MirrorPolicyLimits) -> Self {
        Self {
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
}

#[derive(Clone, Debug, Serialize, ToSchema)]
pub struct SelectionView {
    pub service_ids: Vec<String>,
    pub directions: Vec<String>,
    pub transport: Option<String>,
    pub local_ports: Vec<u16>,
    pub remote_ports: Vec<u16>,
}

#[derive(Clone, Debug, Serialize, ToSchema)]
pub struct RedactionView {
    pub kind: String,
    pub max_bytes: Option<u32>,
}

#[derive(Clone, Debug, Serialize, ToSchema)]
pub struct DestinationView {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub target_id: String,
    pub enabled: bool,
    pub credential_configured: bool,
    pub owner: String,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

impl From<MirrorPolicy> for PolicyView {
    fn from(policy: MirrorPolicy) -> Self {
        let redaction = match &policy.spec.redaction {
            MirrorRedaction::MetadataOnly => RedactionView {
                kind: "metadata_only".into(),
                max_bytes: None,
            },
            MirrorRedaction::CapturedPrefix { max_bytes } => RedactionView {
                kind: "captured_prefix".into(),
                max_bytes: Some(*max_bytes),
            },
            MirrorRedaction::RawCaptured => RedactionView {
                kind: "raw_captured".into(),
                max_bytes: None,
            },
        };
        Self {
            id: policy.id,
            name: policy.spec.name,
            enabled: policy.spec.enabled,
            destination_id: policy.spec.destination_id,
            selection: SelectionView {
                service_ids: policy.spec.selection.service_ids,
                directions: policy
                    .spec
                    .selection
                    .directions
                    .iter()
                    .map(|d| d.as_str().to_owned())
                    .collect(),
                transport: policy.spec.selection.transport.map(|t| match t {
                    Transport::Tcp => "tcp".into(),
                    Transport::Udp => "udp".into(),
                }),
                local_ports: policy.spec.selection.local_ports,
                remote_ports: policy.spec.selection.remote_ports,
            },
            capture_level: capture_level_name(policy.spec.capture_level),
            redaction,
            limits: LimitsView::from(policy.spec.limits),
            desired_revision: policy.desired_revision,
            applied_revision: policy.applied_revision,
            raw_content_approved: policy.raw_content_approved,
            created_by: policy.created_by.id,
            updated_by: policy.updated_by.id,
            created_at_ms: policy.created_at_ms,
            updated_at_ms: policy.updated_at_ms,
        }
    }
}

impl From<MirrorDestination> for DestinationView {
    fn from(destination: MirrorDestination) -> Self {
        let (kind, target_id) = match &destination.kind {
            MirrorDestinationKind::ManagedArchive { archive_id } => {
                ("managed_archive", archive_id.clone())
            }
            MirrorDestinationKind::ApprovedCollector { collector_id } => {
                ("approved_collector", collector_id.clone())
            }
        };
        Self {
            id: destination.id,
            name: destination.name,
            kind: kind.into(),
            target_id,
            enabled: destination.enabled,
            // Never return the credential value itself; only whether one is configured.
            credential_configured: destination.credential_ref.is_some(),
            owner: destination.owner.id,
            created_at_ms: destination.created_at_ms,
            updated_at_ms: destination.updated_at_ms,
        }
    }
}

fn capture_level_name(level: MirrorCaptureLevel) -> String {
    match level {
        MirrorCaptureLevel::MetadataOnly => "metadata_only".into(),
        MirrorCaptureLevel::Preview => "preview".into(),
        MirrorCaptureLevel::FullFrame => "full_frame".into(),
    }
}

/// Operator-provided approved collectors (configuration, not HTTP). Used to bind the allowlist.
#[derive(Clone, Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct AllowlistInput {
    #[serde(default)]
    pub lab_mode: bool,
    #[serde(default)]
    pub collectors: Vec<ApprovedCollectorInput>,
}

#[derive(Clone, Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ApprovedCollectorInput {
    pub collector_id: String,
    pub endpoint: CollectorEndpointInput,
    pub auth: CollectorAuthInput,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Clone, Debug, Deserialize, ToSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum CollectorEndpointInput {
    Unix { path: String },
    Tcp { address: String },
}

#[derive(Clone, Debug, Deserialize, ToSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum CollectorAuthInput {
    UnixLocalSocket {
        /// The approved peer uid of the collector process (`SO_PEERCRED`). Required: the frozen
        /// domain allowlist rejects a `None` uid rather than silently trusting any peer. Use the
        /// explicit `lab_no_auth` loopback collector for unauthenticated local diagnostics.
        expected_uid: u32,
    },
    HmacSharedSecret {
        credential_ref: String,
    },
    LabNoAuth,
}

impl TryFrom<AllowlistInput> for hydra_domain::mirroring::ApprovedCollectorAllowlist {
    type Error = Error;

    fn try_from(input: AllowlistInput) -> Result<Self, Error> {
        let mut collectors = Vec::with_capacity(input.collectors.len());
        for collector in input.collectors {
            let endpoint = match collector.endpoint {
                CollectorEndpointInput::Unix { path } => {
                    hydra_domain::mirroring::CollectorEndpoint::Unix { path }
                }
                CollectorEndpointInput::Tcp { address } => {
                    let address = address.parse().map_err(|_| {
                        Error::Internal(anyhow::anyhow!("invalid collector TCP address"))
                    })?;
                    hydra_domain::mirroring::CollectorEndpoint::Tcp { address }
                }
            };
            let auth = match collector.auth {
                CollectorAuthInput::UnixLocalSocket { expected_uid } => {
                    hydra_domain::mirroring::CollectorAuth::UnixLocalSocket {
                        expected_uid: Some(expected_uid),
                    }
                }
                CollectorAuthInput::HmacSharedSecret { credential_ref } => {
                    hydra_domain::mirroring::CollectorAuth::HmacSharedSecret {
                        credential_ref: hydra_domain::mirroring::MirrorCredentialRef::parse(
                            &credential_ref,
                        )?,
                    }
                }
                CollectorAuthInput::LabNoAuth => hydra_domain::mirroring::CollectorAuth::LabNoAuth,
            };
            collectors.push(ApprovedCollector {
                collector_id: collector.collector_id,
                endpoint,
                auth,
                enabled: collector.enabled,
            });
        }
        let allowlist = hydra_domain::mirroring::ApprovedCollectorAllowlist {
            lab_mode: input.lab_mode,
            collectors,
        };
        allowlist.validate()?;
        Ok(allowlist)
    }
}
