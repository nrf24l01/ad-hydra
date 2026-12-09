//! Diagnostic mirroring policy model.
//!
//! This module is the **pure** shared model for the diagnostic mirroring subsystem described by
//! `SPEC.md` §15 and `docs/HYDRA_MULTI_BACKEND_SPEC.md` §7. It contains no Tokio, database,
//! filesystem, network or tonic code: Core uses it for policy/destination validation and Guard
//! uses it for the same validation before it applies a revision.
//!
//! Ownership (normative):
//!
//! * Core owns `MirrorPolicy`, destinations, desired/applied revisions, actor attribution, audit
//!   and aggregated status. Core never consumes the packet-rate mirror stream.
//! * The active data plane (Guard for guard-backed services) owns the queue, workers, collector
//!   connections and bounded archive bytes.
//! * A mirror is **diagnostics only**. It is not forwarding, not flag substitution, not a response
//!   selector and not a filtering mode.
//!
//! Safety defaults:
//!
//! * Mirroring is disabled by default.
//! * Payload bytes are cleared by default (`MetadataOnly`); a bounded captured prefix or raw
//!   captured bytes are explicit, documented exposure and raw capture additionally requires
//!   [`MirrorPolicy::raw_content_approved`] recorded by Core after audit.
//! * Destinations are references to operator-configured approved collectors or managed archive
//!   UUIDs. A policy cannot declare an endpoint or filesystem path.
//! * Credentials are opaque references, never key material. [`MirrorCredentialRef`] redacts
//!   itself in `Debug`/`Display` so it cannot leak through logs.
//!
//! Actor fields are attribution, not credentials. Core must never copy `created_by`,
//! `updated_by`, `raw_content_approved` or the resource `id` from an HTTP body; it builds them
//! from the authenticated actor and its own audit record. `MirrorPolicySpec` deliberately has no
//! actor or approval field so a create/update DTO cannot smuggle one in.

use crate::Transport;
use crate::capture::CaptureDirection;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::{IpAddr, SocketAddr};

/// Maximum number of policies in one snapshot. Also the Guard-side policy cap.
pub const MAX_MIRROR_POLICIES: usize = 32;
/// Maximum number of destinations in one snapshot.
pub const MAX_MIRROR_DESTINATIONS: usize = 32;
/// Maximum service ids in one selection.
pub const MAX_POLICY_SERVICES: usize = 64;
/// Maximum literal ports in one selection dimension.
pub const MAX_SELECTION_PORTS: usize = 32;
/// Maximum captured payload bytes in one mirror record.
pub const MAX_MIRROR_RECORD_BYTES: u32 = 64 * 1024;
/// The eBPF capture ABI's bounded preview. A `Preview` capture level never exceeds this.
pub const PREVIEW_CAPTURE_BYTES: u32 = 128;
/// Global in-memory mirror queue budget for one Guard process (all policies together).
///
/// This is a bound, not a promised consumption or throughput figure.
pub const MAX_MIRROR_QUEUE_BYTES: u64 = 8 * 1024 * 1024;
/// Global in-memory mirror queue record budget for one Guard process.
pub const MAX_MIRROR_QUEUE_RECORDS: u64 = 65_536;
/// Global on-disk mirror retention budget for one Guard process.
pub const MAX_MIRROR_RETENTION_BYTES: u64 = 4 * 1024 * 1024 * 1024;
/// Global on-disk mirror record-count budget for one Guard process.
pub const MAX_MIRROR_RETENTION_RECORDS: u64 = 1_000_000;
/// Maximum retention age.
pub const MAX_MIRROR_RETENTION_MS: u64 = 7 * 24 * 60 * 60 * 1000;
/// Maximum connect/write/drain timeout.
pub const MAX_MIRROR_TIMEOUT_MS: u32 = 60_000;
/// Minimum connect/write/drain timeout.
pub const MIN_MIRROR_TIMEOUT_MS: u32 = 50;
/// Maximum bytes in a mirror resource id.
pub const MAX_MIRROR_ID_BYTES: usize = 128;
/// Maximum bytes in a mirror resource name.
pub const MAX_MIRROR_NAME_BYTES: usize = 200;
/// Maximum bytes in a collector id.
pub const MAX_COLLECTOR_ID_BYTES: usize = 128;
/// Maximum bytes in a Unix collector socket path (`sun_path` is 108 bytes on Linux).
pub const MAX_COLLECTOR_PATH_BYTES: usize = 100;

/// Stable machine-readable validation code.
///
/// Core maps these to HTTP error bodies and the frontend uses the string form; the values are
/// stable and must not be renumbered or renamed silently.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MirrorErrorCode {
    InvalidId,
    DuplicateId,
    InvalidName,
    InvalidRevision,
    InvalidTimestamp,
    InvalidActor,
    InvalidServiceScope,
    EmptySelection,
    InvalidDirection,
    InvalidTransport,
    InvalidPort,
    InvalidCaptureLevel,
    InvalidRedaction,
    RawContentNotApproved,
    InvalidBudget,
    BudgetExceeded,
    InvalidTimeout,
    TooManyPolicies,
    TooManyDestinations,
    UnknownDestination,
    DisabledDestination,
    DuplicateScope,
    InvalidArchiveId,
    InvalidCredentialReference,
    InvalidCollectorEndpoint,
    CollectorNotApproved,
    CollectorAuthRequired,
    CollectorAuthUnsupported,
    SinkUnavailable,
    LabModeRequired,
    OpposingDestination,
    UnsupportedSelection,
}

impl MirrorErrorCode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InvalidId => "invalid_id",
            Self::DuplicateId => "duplicate_id",
            Self::InvalidName => "invalid_name",
            Self::InvalidRevision => "invalid_revision",
            Self::InvalidTimestamp => "invalid_timestamp",
            Self::InvalidActor => "invalid_actor",
            Self::InvalidServiceScope => "invalid_service_scope",
            Self::EmptySelection => "empty_selection",
            Self::InvalidDirection => "invalid_direction",
            Self::InvalidTransport => "invalid_transport",
            Self::InvalidPort => "invalid_port",
            Self::InvalidCaptureLevel => "invalid_capture_level",
            Self::InvalidRedaction => "invalid_redaction",
            Self::RawContentNotApproved => "raw_content_not_approved",
            Self::InvalidBudget => "invalid_budget",
            Self::BudgetExceeded => "budget_exceeded",
            Self::InvalidTimeout => "invalid_timeout",
            Self::TooManyPolicies => "too_many_policies",
            Self::TooManyDestinations => "too_many_destinations",
            Self::UnknownDestination => "unknown_destination",
            Self::DisabledDestination => "disabled_destination",
            Self::DuplicateScope => "duplicate_scope",
            Self::InvalidArchiveId => "invalid_archive_id",
            Self::InvalidCredentialReference => "invalid_credential_reference",
            Self::InvalidCollectorEndpoint => "invalid_collector_endpoint",
            Self::CollectorNotApproved => "collector_not_approved",
            Self::CollectorAuthRequired => "collector_auth_required",
            Self::CollectorAuthUnsupported => "collector_auth_unsupported",
            Self::SinkUnavailable => "sink_unavailable",
            Self::LabModeRequired => "lab_mode_required",
            Self::OpposingDestination => "opposing_destination",
            Self::UnsupportedSelection => "unsupported_selection",
        }
    }
}

/// A structured validation failure with a stable code and a bounded human message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MirrorValidationError {
    pub code: MirrorErrorCode,
    pub message: String,
}

/// Upper bound for a validation error message. Truncation is UTF-8 safe.
pub const MAX_ERROR_MESSAGE_BYTES: usize = 512;

/// Strip control characters and bound the message **at a char boundary**.
///
/// `String::truncate` panics when the byte index is not a UTF-8 boundary; an untrusted value with
/// multi-byte characters (for example a `€` repeated past the bound) must never panic validation.
fn bound_message(mut message: String) -> String {
    message.retain(|c| !c.is_control());
    if message.len() > MAX_ERROR_MESSAGE_BYTES {
        let mut end = MAX_ERROR_MESSAGE_BYTES;
        while end > 0 && !message.is_char_boundary(end) {
            end -= 1;
        }
        message.truncate(end);
    }
    message
}

impl MirrorValidationError {
    pub fn new(code: MirrorErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: bound_message(message.into()),
        }
    }
}

impl fmt::Display for MirrorValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code.as_str(), self.message)
    }
}

impl std::error::Error for MirrorValidationError {}

fn invalid(code: MirrorErrorCode, message: impl Into<String>) -> MirrorValidationError {
    MirrorValidationError::new(code, message)
}

fn check_id(value: &str, what: &str) -> Result<(), MirrorValidationError> {
    if value.is_empty() || value.len() > MAX_MIRROR_ID_BYTES {
        return Err(invalid(
            MirrorErrorCode::InvalidId,
            format!("{what} id must be 1..={MAX_MIRROR_ID_BYTES} bytes"),
        ));
    }
    if !value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
    {
        return Err(invalid(
            MirrorErrorCode::InvalidId,
            format!("{what} id contains an unsupported character"),
        ));
    }
    Ok(())
}

fn check_name(value: &str, what: &str) -> Result<(), MirrorValidationError> {
    if value.trim().is_empty() || value.len() > MAX_MIRROR_NAME_BYTES {
        return Err(invalid(
            MirrorErrorCode::InvalidName,
            format!("{what} name must be 1..={MAX_MIRROR_NAME_BYTES} bytes"),
        ));
    }
    if value.chars().any(char::is_control) {
        return Err(invalid(
            MirrorErrorCode::InvalidName,
            format!("{what} name contains a control character"),
        ));
    }
    Ok(())
}

/// Actor attribution supplied by Core from an authenticated session or CLI bootstrap.
///
/// This is provenance metadata only. It never authorises a request and is never read from an
/// HTTP body.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum MirrorActorKind {
    User,
    LocalCli,
    System,
}

impl MirrorActorKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::LocalCli => "local_cli",
            Self::System => "system",
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MirrorActor {
    pub kind: MirrorActorKind,
    pub id: String,
}

impl MirrorActor {
    pub fn user(id: impl Into<String>) -> Self {
        Self {
            kind: MirrorActorKind::User,
            id: id.into(),
        }
    }

    pub fn local_cli(id: impl Into<String>) -> Self {
        Self {
            kind: MirrorActorKind::LocalCli,
            id: id.into(),
        }
    }

    pub fn system(id: impl Into<String>) -> Self {
        Self {
            kind: MirrorActorKind::System,
            id: id.into(),
        }
    }

    pub fn validate(&self) -> Result<(), MirrorValidationError> {
        if self.id.is_empty() || self.id.len() > MAX_MIRROR_ID_BYTES {
            return Err(invalid(
                MirrorErrorCode::InvalidActor,
                "actor id must be 1..=128 bytes",
            ));
        }
        if self.id.chars().any(char::is_control) {
            return Err(invalid(
                MirrorErrorCode::InvalidActor,
                "actor id contains a control character",
            ));
        }
        Ok(())
    }
}

/// Completeness of the captured observation copied into a mirror record.
///
/// This is deliberately separate from any verdict/enforcement state: partial capture never becomes
/// a definitive negative inspection result.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum MirrorCompleteness {
    /// All bytes declared by the capture scope are present.
    Complete,
    /// A bounded prefix was captured; bytes beyond it were not observed.
    Partial,
    /// A known gap exists in the captured stream.
    Gap,
    /// The payload could not be decoded/attributed.
    Opaque,
    /// Completeness is unknown; never treated as complete.
    Unknown,
}

impl MirrorCompleteness {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::Partial => "partial",
            Self::Gap => "gap",
            Self::Opaque => "opaque",
            Self::Unknown => "unknown",
        }
    }

    pub fn code(self) -> u8 {
        match self {
            Self::Complete => 1,
            Self::Partial => 2,
            Self::Gap => 3,
            Self::Opaque => 4,
            Self::Unknown => 5,
        }
    }

    pub fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::Complete),
            2 => Some(Self::Partial),
            3 => Some(Self::Gap),
            4 => Some(Self::Opaque),
            5 => Some(Self::Unknown),
            _ => None,
        }
    }
}

/// Which services/directions a policy selects.
///
/// Only literal predicates are modelled in the first release. An unknown predicate kind is
/// rejected by the API layer (`deny_unknown_fields` on this struct) and must never be silently
/// widened to "match everything".
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq, Hash)]
#[serde(deny_unknown_fields)]
pub struct MirrorSelection {
    /// Explicit source service ids. Never empty and never a wildcard.
    pub service_ids: Vec<String>,
    /// Directions to mirror. Never empty.
    pub directions: Vec<CaptureDirection>,
    /// Optional exact transport predicate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport: Option<Transport>,
    /// Optional literal local-port predicate. Empty means any local port.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub local_ports: Vec<u16>,
    /// Optional literal remote-port predicate. Empty means any remote port.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remote_ports: Vec<u16>,
}

impl MirrorSelection {
    pub fn validate(&self) -> Result<(), MirrorValidationError> {
        if self.service_ids.is_empty() {
            return Err(invalid(
                MirrorErrorCode::EmptySelection,
                "a mirror selection must name at least one source service",
            ));
        }
        if self.service_ids.len() > MAX_POLICY_SERVICES {
            return Err(invalid(
                MirrorErrorCode::InvalidServiceScope,
                format!("a mirror selection may name at most {MAX_POLICY_SERVICES} services"),
            ));
        }
        let mut services = HashSet::new();
        for service_id in &self.service_ids {
            check_id(service_id, "service")?;
            if !services.insert(service_id.as_str()) {
                return Err(invalid(
                    MirrorErrorCode::DuplicateId,
                    format!("service id {service_id:?} is selected twice"),
                ));
            }
        }
        if self.directions.is_empty() {
            return Err(invalid(
                MirrorErrorCode::EmptySelection,
                "a mirror selection must name at least one direction",
            ));
        }
        let mut directions = HashSet::new();
        for direction in &self.directions {
            if !directions.insert(*direction) {
                return Err(invalid(
                    MirrorErrorCode::InvalidDirection,
                    "a direction is selected twice",
                ));
            }
        }
        validate_ports(&self.local_ports, "local")?;
        validate_ports(&self.remote_ports, "remote")?;
        Ok(())
    }

    /// Pure selection predicate used by the Guard engine.
    pub fn matches(
        &self,
        service_id: &str,
        direction: CaptureDirection,
        transport: Transport,
        local_port: u16,
        remote_port: u16,
    ) -> bool {
        self.service_ids.iter().any(|id| id == service_id)
            && self.directions.contains(&direction)
            && self.transport.is_none_or(|value| value == transport)
            && (self.local_ports.is_empty() || self.local_ports.contains(&local_port))
            && (self.remote_ports.is_empty() || self.remote_ports.contains(&remote_port))
    }
}

fn validate_ports(ports: &[u16], what: &str) -> Result<(), MirrorValidationError> {
    if ports.len() > MAX_SELECTION_PORTS {
        return Err(invalid(
            MirrorErrorCode::InvalidPort,
            format!("at most {MAX_SELECTION_PORTS} {what} ports may be selected"),
        ));
    }
    let mut seen = HashSet::new();
    for port in ports {
        if *port == 0 {
            return Err(invalid(
                MirrorErrorCode::InvalidPort,
                format!("{what} port 0 is not a service port"),
            ));
        }
        if !seen.insert(*port) {
            return Err(invalid(
                MirrorErrorCode::InvalidPort,
                format!("{what} port {port} is selected twice"),
            ));
        }
    }
    Ok(())
}

/// How much of an observation may be copied into a mirror record.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum MirrorCaptureLevel {
    /// Metadata only; no payload bytes are copied.
    MetadataOnly,
    /// At most the eBPF ABI preview (`PREVIEW_CAPTURE_BYTES`).
    Preview,
    /// The whole bounded captured frame, up to `MAX_MIRROR_RECORD_BYTES`.
    FullFrame,
}

impl MirrorCaptureLevel {
    pub fn max_payload_bytes(self) -> usize {
        match self {
            Self::MetadataOnly => 0,
            Self::Preview => PREVIEW_CAPTURE_BYTES as usize,
            Self::FullFrame => MAX_MIRROR_RECORD_BYTES as usize,
        }
    }
}

/// What happens to captured payload bytes before they leave the data plane.
///
/// `CapturedPrefix` and `RawCaptured` are **bounded exposure**, not sanitisation. The subsystem
/// cannot promise that an arbitrary unparsed binary payload contains no flag or secret, so the
/// only always-safe mode is the default `MetadataOnly`.
///
/// Any payload-emitting mode above the eBPF preview bound (`PREVIEW_CAPTURE_BYTES`) requires the
/// audited [`MirrorPolicy::raw_content_approved`] flag, whether it is labelled `CapturedPrefix` or
/// `RawCaptured`. A `Preview`-bounded prefix of at most 128 bytes is approval-free.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, Hash)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum MirrorRedaction {
    /// Default. The mirror record stores no payload bytes; the source length and the source
    /// capture completeness are preserved unchanged. Omission is signalled by the record's
    /// `payload_included = false`, never by relabelling a complete capture as partial.
    MetadataOnly,
    /// Emit at most `max_bytes` of the captured prefix verbatim. More than
    /// `PREVIEW_CAPTURE_BYTES` requires audited raw-content approval.
    CapturedPrefix { max_bytes: u32 },
    /// Emit the whole captured frame verbatim. Requires audited raw-content approval.
    RawCaptured,
}

/// Bounded queue, retention and timeout budgets for one policy.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MirrorPolicyLimits {
    /// In-memory queue budget for this policy.
    pub queue_bytes: u64,
    /// In-memory queue record budget for this policy.
    pub queue_records: u32,
    /// On-disk archive byte budget for this policy (collector destinations do not use it).
    pub retention_bytes: u64,
    /// On-disk archive record budget for this policy.
    pub retention_records: u32,
    /// On-disk archive age budget.
    pub retention_ms: u64,
    pub connect_timeout_ms: u32,
    pub write_timeout_ms: u32,
    pub drain_timeout_ms: u32,
}

impl Default for MirrorPolicyLimits {
    fn default() -> Self {
        Self {
            queue_bytes: 1024 * 1024,
            queue_records: 4096,
            retention_bytes: 256 * 1024 * 1024,
            retention_records: 100_000,
            retention_ms: 60 * 60 * 1000,
            connect_timeout_ms: 500,
            write_timeout_ms: 1000,
            drain_timeout_ms: 2000,
        }
    }
}

impl MirrorPolicyLimits {
    pub fn validate(&self) -> Result<(), MirrorValidationError> {
        if !(64 * 1024..=MAX_MIRROR_QUEUE_BYTES).contains(&self.queue_bytes) {
            return Err(invalid(
                MirrorErrorCode::InvalidBudget,
                format!("queue_bytes must be 65536..={MAX_MIRROR_QUEUE_BYTES} for one policy"),
            ));
        }
        if self.queue_records < 16 || u64::from(self.queue_records) > MAX_MIRROR_QUEUE_RECORDS {
            return Err(invalid(
                MirrorErrorCode::InvalidBudget,
                format!("queue_records must be 16..={MAX_MIRROR_QUEUE_RECORDS}"),
            ));
        }
        if !(1024 * 1024..=MAX_MIRROR_RETENTION_BYTES).contains(&self.retention_bytes) {
            return Err(invalid(
                MirrorErrorCode::InvalidBudget,
                format!(
                    "retention_bytes must be 1048576..={MAX_MIRROR_RETENTION_BYTES} for one policy"
                ),
            ));
        }
        if self.retention_records == 0
            || u64::from(self.retention_records) > MAX_MIRROR_RETENTION_RECORDS
        {
            return Err(invalid(
                MirrorErrorCode::InvalidBudget,
                format!("retention_records must be 1..={MAX_MIRROR_RETENTION_RECORDS}"),
            ));
        }
        if !(1000..=MAX_MIRROR_RETENTION_MS).contains(&self.retention_ms) {
            return Err(invalid(
                MirrorErrorCode::InvalidBudget,
                format!("retention_ms must be 1000..={MAX_MIRROR_RETENTION_MS}"),
            ));
        }
        for (name, value) in [
            ("connect_timeout_ms", self.connect_timeout_ms),
            ("write_timeout_ms", self.write_timeout_ms),
            ("drain_timeout_ms", self.drain_timeout_ms),
        ] {
            if !(MIN_MIRROR_TIMEOUT_MS..=MAX_MIRROR_TIMEOUT_MS).contains(&value) {
                return Err(invalid(
                    MirrorErrorCode::InvalidTimeout,
                    format!("{name} must be {MIN_MIRROR_TIMEOUT_MS}..={MAX_MIRROR_TIMEOUT_MS} ms"),
                ));
            }
        }
        Ok(())
    }
}

/// The mutable part of a mirror policy. It intentionally has no id, actor, revision or raw-content
/// approval field: Core owns those and builds a [`MirrorPolicy`] from a verified actor.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MirrorPolicySpec {
    pub name: String,
    /// Defaults to `false`; mirroring is opt-in.
    #[serde(default)]
    pub enabled: bool,
    pub selection: MirrorSelection,
    pub capture_level: MirrorCaptureLevel,
    pub redaction: MirrorRedaction,
    /// Destination resource id. Never an endpoint or filesystem path.
    pub destination_id: String,
    pub limits: MirrorPolicyLimits,
}

impl MirrorPolicySpec {
    pub fn validate(&self) -> Result<(), MirrorValidationError> {
        self.validate_capture(false)
    }

    fn validate_capture(&self, raw_approved: bool) -> Result<(), MirrorValidationError> {
        check_name(&self.name, "policy")?;
        self.selection.validate()?;
        check_id(&self.destination_id, "destination")?;
        self.limits.validate()?;

        if self.capture_level == MirrorCaptureLevel::MetadataOnly
            && self.redaction != MirrorRedaction::MetadataOnly
        {
            return Err(invalid(
                MirrorErrorCode::InvalidRedaction,
                "a metadata-only capture level cannot emit payload bytes",
            ));
        }
        match self.redaction {
            MirrorRedaction::MetadataOnly => {}
            MirrorRedaction::CapturedPrefix { max_bytes } => {
                if max_bytes == 0 {
                    return Err(invalid(
                        MirrorErrorCode::InvalidRedaction,
                        "captured prefix length must be positive",
                    ));
                }
                if u64::from(max_bytes) > self.capture_level.max_payload_bytes() as u64 {
                    return Err(invalid(
                        MirrorErrorCode::InvalidRedaction,
                        format!(
                            "captured prefix {max_bytes} exceeds the {:?} capture bound of {}",
                            self.capture_level,
                            self.capture_level.max_payload_bytes()
                        ),
                    ));
                }
                // Audited raw-content gate. Any emitted prefix beyond the eBPF preview bound is
                // the same exposure as raw capture, regardless of the `captured_prefix` label, so
                // it requires the same explicit audited approval. `Preview + CapturedPrefix(<=128)`
                // stays approval-free because it is bounded to the ABI preview.
                if max_bytes > PREVIEW_CAPTURE_BYTES && !raw_approved {
                    return Err(invalid(
                        MirrorErrorCode::RawContentNotApproved,
                        format!(
                            "a captured prefix of {max_bytes} bytes exceeds the \
                             {PREVIEW_CAPTURE_BYTES}-byte preview bound and requires an explicit \
                             audited raw-content approval recorded by Core"
                        ),
                    ));
                }
            }
            MirrorRedaction::RawCaptured => {
                if self.capture_level != MirrorCaptureLevel::FullFrame {
                    return Err(invalid(
                        MirrorErrorCode::InvalidRedaction,
                        "raw capture requires the full-frame capture level",
                    ));
                }
                if !raw_approved {
                    return Err(invalid(
                        MirrorErrorCode::RawContentNotApproved,
                        "raw captured content requires an explicit audited approval recorded by Core",
                    ));
                }
            }
        }
        Ok(())
    }

    /// Payload bytes this policy would emit from a captured prefix of `captured_len` bytes.
    pub fn emitted_payload_len(&self, captured_len: usize) -> usize {
        let captured = captured_len.min(self.capture_level.max_payload_bytes());
        match self.redaction {
            MirrorRedaction::MetadataOnly => 0,
            MirrorRedaction::CapturedPrefix { max_bytes } => captured.min(max_bytes as usize),
            MirrorRedaction::RawCaptured => captured,
        }
    }
}

/// A managed local archive id: a canonical lowercase UUID, never a path.
pub fn is_managed_archive_id(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    for (index, byte) in bytes.iter().enumerate() {
        match index {
            8 | 13 | 18 | 23 => {
                if *byte != b'-' {
                    return false;
                }
            }
            _ => {
                if !byte.is_ascii_hexdigit() || byte.is_ascii_uppercase() {
                    return false;
                }
            }
        }
    }
    // Version 1..=5 and RFC 4122 variant.
    matches!(bytes[14], b'1'..=b'5') && matches!(bytes[19], b'8' | b'9' | b'a' | b'b')
}

/// An opaque credential reference, for example `env:HYDRA_MIRROR_COLLECTOR`.
///
/// The value is a lookup key, not key material. It is serialized because Core must store it, but
/// `Debug` and `Display` redact it so it cannot leak into logs. The data plane resolves it through
/// an injected secret resolver.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct MirrorCredentialRef(String);

impl MirrorCredentialRef {
    pub fn parse(value: &str) -> Result<Self, MirrorValidationError> {
        let (scheme, rest) = value.split_once(':').ok_or_else(|| {
            invalid(
                MirrorErrorCode::InvalidCredentialReference,
                "a credential reference must have a scheme prefix such as env:",
            )
        })?;
        if scheme.is_empty()
            || scheme.len() > 32
            || !scheme
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
            || !scheme.as_bytes()[0].is_ascii_lowercase()
        {
            return Err(invalid(
                MirrorErrorCode::InvalidCredentialReference,
                "credential reference scheme is invalid",
            ));
        }
        if rest.is_empty() || rest.len() > 127 {
            return Err(invalid(
                MirrorErrorCode::InvalidCredentialReference,
                "credential reference name must be 1..=127 bytes",
            ));
        }
        if !rest
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':'))
        {
            return Err(invalid(
                MirrorErrorCode::InvalidCredentialReference,
                "credential reference contains an unsupported character",
            ));
        }
        let upper = value.to_ascii_uppercase();
        if upper.contains("PRIVATE") || upper.contains("BEGIN") || value.contains('=') {
            return Err(invalid(
                MirrorErrorCode::InvalidCredentialReference,
                "credential references must not contain key material",
            ));
        }
        Ok(Self(value.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for MirrorCredentialRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MirrorCredentialRef(<redacted>)")
    }
}

impl fmt::Display for MirrorCredentialRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted credential reference>")
    }
}

impl Serialize for MirrorCredentialRef {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for MirrorCredentialRef {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        Self::parse(&value).map_err(serde::de::Error::custom)
    }
}

/// What a mirror destination is. The policy/destination never carries an endpoint or path.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum MirrorDestinationKind {
    /// Bounded archive under the data plane's managed root, keyed by a UUID.
    ManagedArchive { archive_id: String },
    /// An operator-approved collector identity from the global allowlist.
    ApprovedCollector { collector_id: String },
}

/// An independently managed mirror destination.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MirrorDestination {
    pub id: String,
    pub name: String,
    pub kind: MirrorDestinationKind,
    #[serde(default)]
    pub enabled: bool,
    /// Credential lookup reference; never key material. Only valid for collector destinations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_ref: Option<MirrorCredentialRef>,
    pub owner: MirrorActor,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

impl MirrorDestination {
    pub fn validate(&self) -> Result<(), MirrorValidationError> {
        check_id(&self.id, "destination")?;
        check_name(&self.name, "destination")?;
        self.owner.validate()?;
        if self.updated_at_ms < self.created_at_ms {
            return Err(invalid(
                MirrorErrorCode::InvalidTimestamp,
                "destination updated_at_ms precedes created_at_ms",
            ));
        }
        if let Some(reference) = &self.credential_ref {
            // Validate the shape again in case the value was constructed in code.
            MirrorCredentialRef::parse(reference.as_str())?;
        }
        match &self.kind {
            MirrorDestinationKind::ManagedArchive { archive_id } => {
                if !is_managed_archive_id(archive_id) {
                    return Err(invalid(
                        MirrorErrorCode::InvalidArchiveId,
                        "archive_id must be a canonical lowercase UUID; paths are not accepted",
                    ));
                }
                if self.credential_ref.is_some() {
                    return Err(invalid(
                        MirrorErrorCode::InvalidCredentialReference,
                        "a managed archive destination does not use collector credentials",
                    ));
                }
            }
            MirrorDestinationKind::ApprovedCollector { collector_id } => {
                if collector_id.is_empty() || collector_id.len() > MAX_COLLECTOR_ID_BYTES {
                    return Err(invalid(
                        MirrorErrorCode::InvalidCollectorEndpoint,
                        "collector id must be 1..=128 bytes",
                    ));
                }
                if !collector_id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
                {
                    return Err(invalid(
                        MirrorErrorCode::InvalidCollectorEndpoint,
                        "collector id contains an unsupported character",
                    ));
                }
            }
        }
        Ok(())
    }

    pub fn archive_id(&self) -> Option<&str> {
        match &self.kind {
            MirrorDestinationKind::ManagedArchive { archive_id } => Some(archive_id),
            MirrorDestinationKind::ApprovedCollector { .. } => None,
        }
    }

    pub fn collector_id(&self) -> Option<&str> {
        match &self.kind {
            MirrorDestinationKind::ApprovedCollector { collector_id } => Some(collector_id),
            MirrorDestinationKind::ManagedArchive { .. } => None,
        }
    }
}

/// Where an approved collector listens. Supplied by operator configuration, never by a policy.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CollectorEndpoint {
    Unix { path: String },
    Tcp { address: SocketAddr },
}

impl CollectorEndpoint {
    pub fn validate(&self) -> Result<(), MirrorValidationError> {
        match self {
            Self::Unix { path } => {
                if path.is_empty()
                    || path.len() > MAX_COLLECTOR_PATH_BYTES
                    || !path.starts_with('/')
                    || path.chars().any(char::is_control)
                    || path.contains('\0')
                {
                    return Err(invalid(
                        MirrorErrorCode::InvalidCollectorEndpoint,
                        "a Unix collector path must be an absolute path of at most 100 bytes",
                    ));
                }
                if std::path::Path::new(path)
                    .components()
                    .any(|component| matches!(component, std::path::Component::ParentDir))
                {
                    return Err(invalid(
                        MirrorErrorCode::InvalidCollectorEndpoint,
                        "a Unix collector path must not contain '..'",
                    ));
                }
            }
            Self::Tcp { address } => {
                if address.port() == 0 {
                    return Err(invalid(
                        MirrorErrorCode::InvalidCollectorEndpoint,
                        "collector TCP port must be 1..=65535",
                    ));
                }
                if address.ip().is_unspecified() || address.ip().is_multicast() {
                    return Err(invalid(
                        MirrorErrorCode::InvalidCollectorEndpoint,
                        "collector TCP address must be a concrete unicast address",
                    ));
                }
                if is_broadcast(address.ip()) {
                    return Err(invalid(
                        MirrorErrorCode::InvalidCollectorEndpoint,
                        "collector TCP address must not be a broadcast address",
                    ));
                }
            }
        }
        Ok(())
    }

    pub fn is_loopback(&self) -> bool {
        match self {
            Self::Unix { .. } => true,
            Self::Tcp { address } => address.ip().is_loopback(),
        }
    }
}

fn is_broadcast(address: IpAddr) -> bool {
    matches!(address, IpAddr::V4(v4) if v4 == std::net::Ipv4Addr::BROADCAST)
}

/// How a local collector connection is authenticated.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CollectorAuth {
    /// Same-machine Unix socket authenticated by the **peer uid** (`SO_PEERCRED`) of the
    /// connected process.
    ///
    /// `expected_uid` is required for a production Unix collector: the data plane reads the peer
    /// credentials after connecting and rejects a different uid. `None` is rejected by allowlist
    /// validation rather than silently trusting any peer. The socket path must also be a private
    /// (not group/world accessible) Unix socket under a managed directory, checked before connect
    /// as defence in depth. The explicit unauthenticated path is [`Self::LabNoAuth`].
    UnixLocalSocket {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_uid: Option<u32>,
    },
    /// HMAC-framed records with a referenced shared secret.
    ///
    /// Modelled for the API, but **not implemented** in the first release: no reviewed crypto
    /// dependency exists in the Guard crate yet, so validation rejects it instead of inventing
    /// cryptography. It must never be advertised as available.
    HmacSharedSecret { credential_ref: MirrorCredentialRef },
    /// Explicit lab-only, unauthenticated loopback collector. Requires `lab_mode` and a
    /// metadata-only policy.
    LabNoAuth,
}

impl CollectorAuth {
    pub fn is_unauthenticated(&self) -> bool {
        matches!(self, Self::LabNoAuth)
    }
}

/// One operator-approved collector binding.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ApprovedCollector {
    pub collector_id: String,
    pub endpoint: CollectorEndpoint,
    pub auth: CollectorAuth,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_true() -> bool {
    true
}

/// The global explicit allowlist of approved collectors.
///
/// This is supplied by operator/Core configuration. A `MirrorPolicy` or an HTTP create/update body
/// can never add an entry, so user input cannot declare itself approved. Guard keeps its own local
/// copy and revalidates every snapshot against it.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ApprovedCollectorAllowlist {
    #[serde(default)]
    pub lab_mode: bool,
    #[serde(default)]
    pub collectors: Vec<ApprovedCollector>,
}

impl ApprovedCollectorAllowlist {
    pub fn validate(&self) -> Result<(), MirrorValidationError> {
        if self.collectors.len() > MAX_MIRROR_DESTINATIONS {
            return Err(invalid(
                MirrorErrorCode::TooManyDestinations,
                format!("at most {MAX_MIRROR_DESTINATIONS} approved collectors are allowed"),
            ));
        }
        let mut ids = HashSet::new();
        for collector in &self.collectors {
            if collector.collector_id.is_empty()
                || collector.collector_id.len() > MAX_COLLECTOR_ID_BYTES
                || !collector
                    .collector_id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
            {
                return Err(invalid(
                    MirrorErrorCode::InvalidCollectorEndpoint,
                    "approved collector id must be 1..=128 alphanumeric/._- bytes",
                ));
            }
            if !ids.insert(collector.collector_id.as_str()) {
                return Err(invalid(
                    MirrorErrorCode::DuplicateId,
                    format!(
                        "collector id {:?} is approved twice",
                        collector.collector_id
                    ),
                ));
            }
            collector.endpoint.validate()?;
            match &collector.auth {
                CollectorAuth::UnixLocalSocket { expected_uid } => {
                    if !matches!(collector.endpoint, CollectorEndpoint::Unix { .. }) {
                        return Err(invalid(
                            MirrorErrorCode::InvalidCollectorEndpoint,
                            "Unix local-socket authentication requires a Unix endpoint",
                        ));
                    }
                    if expected_uid.is_none() {
                        return Err(invalid(
                            MirrorErrorCode::CollectorAuthRequired,
                            "a Unix local-socket collector must declare the approved peer uid; \
                             use the explicit lab_no_auth loopback collector for unauthenticated \
                             local diagnostics",
                        ));
                    }
                }
                CollectorAuth::HmacSharedSecret { credential_ref } => {
                    MirrorCredentialRef::parse(credential_ref.as_str())?;
                    return Err(invalid(
                        MirrorErrorCode::CollectorAuthUnsupported,
                        "HMAC collector authentication is modelled but not implemented in this \
                         release; use a Unix local-socket collector or the managed archive",
                    ));
                }
                CollectorAuth::LabNoAuth => {
                    if matches!(collector.endpoint, CollectorEndpoint::Unix { .. }) {
                        return Err(invalid(
                            MirrorErrorCode::CollectorAuthUnsupported,
                            "lab_no_auth is only supported for a loopback TCP collector; a Unix \
                             collector must use unix_local_socket with an approved peer uid",
                        ));
                    }
                    if !self.lab_mode {
                        return Err(invalid(
                            MirrorErrorCode::LabModeRequired,
                            "an unauthenticated collector requires explicit lab_mode",
                        ));
                    }
                    if !collector.endpoint.is_loopback() {
                        return Err(invalid(
                            MirrorErrorCode::CollectorAuthRequired,
                            "an unauthenticated collector must be a loopback or Unix endpoint",
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    /// Resolve an enabled approved collector by identity.
    pub fn authorize(
        &self,
        collector_id: &str,
    ) -> Result<&ApprovedCollector, MirrorValidationError> {
        self.collectors
            .iter()
            .find(|collector| collector.collector_id == collector_id && collector.enabled)
            .ok_or_else(|| {
                invalid(
                    MirrorErrorCode::CollectorNotApproved,
                    format!("collector {collector_id:?} is not in the enabled approved allowlist"),
                )
            })
    }

    /// Revalidate that a collector identity is bound to exactly this endpoint/auth pair.
    ///
    /// Guard calls this with its local configuration; a snapshot cannot redirect an approved
    /// identity to a different endpoint.
    pub fn authorize_endpoint(
        &self,
        collector_id: &str,
        endpoint: &CollectorEndpoint,
        auth: &CollectorAuth,
    ) -> Result<&ApprovedCollector, MirrorValidationError> {
        let approved = self.authorize(collector_id)?;
        if &approved.endpoint != endpoint || &approved.auth != auth {
            return Err(invalid(
                MirrorErrorCode::CollectorNotApproved,
                format!(
                    "collector {collector_id:?} endpoint/auth does not match the local approved \
                     binding"
                ),
            ));
        }
        Ok(approved)
    }

    /// Reject a collector endpoint that is also a mirrored source service endpoint.
    ///
    /// This is the "opposing host" rule: a diagnostic collector must not be the service it
    /// observes, and the data plane must not mirror a service into itself.
    pub fn validate_opposing(&self, opposing: &[SocketAddr]) -> Result<(), MirrorValidationError> {
        for collector in &self.collectors {
            if let CollectorEndpoint::Tcp { address } = &collector.endpoint
                && opposing.contains(address)
            {
                return Err(invalid(
                    MirrorErrorCode::OpposingDestination,
                    format!(
                        "collector {:?} endpoint {address} is also a mirrored service endpoint",
                        collector.collector_id
                    ),
                ));
            }
        }
        Ok(())
    }
}

/// A full mirror policy resource.
///
/// `raw_content_approved` is a Core-owned audited flag. It must never be copied from an HTTP
/// request body; Core sets it only after recording the operator's explicit approval.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MirrorPolicy {
    pub id: String,
    pub spec: MirrorPolicySpec,
    pub desired_revision: u64,
    /// Last revision the owning data plane reported as applied. `None` until it applies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub applied_revision: Option<u64>,
    /// Core-owned audited opt-in for [`MirrorRedaction::RawCaptured`].
    #[serde(default)]
    pub raw_content_approved: bool,
    pub created_by: MirrorActor,
    pub updated_by: MirrorActor,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

impl MirrorPolicy {
    /// Build a policy from a validated spec and a verified actor. Core owns the id and clock.
    pub fn new(
        id: impl Into<String>,
        spec: MirrorPolicySpec,
        actor: MirrorActor,
        now_ms: u64,
    ) -> Self {
        Self {
            id: id.into(),
            spec,
            desired_revision: 1,
            applied_revision: None,
            raw_content_approved: false,
            created_by: actor.clone(),
            updated_by: actor,
            created_at_ms: now_ms,
            updated_at_ms: now_ms,
        }
    }

    /// Replace the spec and bump the desired revision. Actor is the verified updater.
    ///
    /// If the change alters raw exposure (redaction, capture level, selection or the destination
    /// that receives the bytes), a previously recorded raw-content approval is cleared so Core must
    /// re-audit it; a name-only edit keeps the approval. Any destination change is treated as
    /// potentially expanding the recipient set (for example a private archive → an approved
    /// collector), so it is cleared conservatively rather than assuming the new recipient is
    /// equivalent.
    pub fn revise(&mut self, spec: MirrorPolicySpec, actor: MirrorActor, now_ms: u64) {
        let exposure_changed = spec.redaction != self.spec.redaction
            || spec.capture_level != self.spec.capture_level
            || spec.selection != self.spec.selection
            || spec.destination_id != self.spec.destination_id;
        if exposure_changed {
            self.raw_content_approved = false;
        }
        self.spec = spec;
        self.desired_revision = self.desired_revision.saturating_add(1);
        self.updated_by = actor;
        self.updated_at_ms = now_ms;
    }

    /// Record Core's audited raw-content approval. Not a user-writable setter.
    pub fn record_raw_content_approval(&mut self, approved: bool) {
        self.raw_content_approved = approved;
    }

    pub fn validate(
        &self,
        destinations: &[MirrorDestination],
    ) -> Result<(), MirrorValidationError> {
        check_id(&self.id, "policy")?;
        if self.desired_revision == 0 {
            return Err(invalid(
                MirrorErrorCode::InvalidRevision,
                "policy desired_revision must be at least 1",
            ));
        }
        if self.updated_at_ms < self.created_at_ms {
            return Err(invalid(
                MirrorErrorCode::InvalidTimestamp,
                "policy updated_at_ms precedes created_at_ms",
            ));
        }
        self.created_by.validate()?;
        self.updated_by.validate()?;
        self.spec.validate_capture(self.raw_content_approved)?;

        let destination = destinations
            .iter()
            .find(|destination| destination.id == self.spec.destination_id)
            .ok_or_else(|| {
                invalid(
                    MirrorErrorCode::UnknownDestination,
                    format!(
                        "policy {:?} references unknown destination {:?}",
                        self.id, self.spec.destination_id
                    ),
                )
            })?;
        if !destination.enabled {
            return Err(invalid(
                MirrorErrorCode::DisabledDestination,
                format!("destination {:?} is disabled", destination.id),
            ));
        }
        Ok(())
    }

    pub fn enabled(&self) -> bool {
        self.spec.enabled
    }
}

/// One revisioned mirror configuration snapshot applied to a data plane.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MirrorSnapshot {
    pub revision: u64,
    pub policies: Vec<MirrorPolicy>,
    pub destinations: Vec<MirrorDestination>,
    /// Core's approved collector bindings. Guard revalidates them against its local allowlist.
    #[serde(default)]
    pub allowlist: ApprovedCollectorAllowlist,
}

impl MirrorSnapshot {
    /// Validate against the snapshot's own allowlist (Core-side validation).
    pub fn validate(&self) -> Result<(), MirrorValidationError> {
        self.validate_against(&self.allowlist, &[])
    }

    /// Validate against a locally trusted allowlist and the source service endpoints known to the
    /// data plane.
    pub fn validate_against(
        &self,
        local: &ApprovedCollectorAllowlist,
        opposing: &[SocketAddr],
    ) -> Result<(), MirrorValidationError> {
        if self.revision == 0 {
            return Err(invalid(
                MirrorErrorCode::InvalidRevision,
                "a mirror snapshot revision must be at least 1",
            ));
        }
        if self.policies.len() > MAX_MIRROR_POLICIES {
            return Err(invalid(
                MirrorErrorCode::TooManyPolicies,
                format!("at most {MAX_MIRROR_POLICIES} mirror policies are allowed"),
            ));
        }
        if self.destinations.len() > MAX_MIRROR_DESTINATIONS {
            return Err(invalid(
                MirrorErrorCode::TooManyDestinations,
                format!("at most {MAX_MIRROR_DESTINATIONS} mirror destinations are allowed"),
            ));
        }

        let mut policy_ids = HashSet::new();
        for policy in &self.policies {
            if !policy_ids.insert(policy.id.as_str()) {
                return Err(invalid(
                    MirrorErrorCode::DuplicateId,
                    format!("policy id {:?} appears twice", policy.id),
                ));
            }
        }
        let mut destination_ids = HashSet::new();
        for destination in &self.destinations {
            destination.validate()?;
            if !destination_ids.insert(destination.id.as_str()) {
                return Err(invalid(
                    MirrorErrorCode::DuplicateId,
                    format!("destination id {:?} appears twice", destination.id),
                ));
            }
        }

        self.allowlist.validate()?;
        if self.allowlist.lab_mode && !local.lab_mode {
            return Err(invalid(
                MirrorErrorCode::LabModeRequired,
                "a snapshot cannot enable lab mode that the local configuration does not allow",
            ));
        }
        // Every collector the snapshot wants to use must already be approved locally with the
        // exact same endpoint/auth binding. A snapshot can narrow but never widen the allowlist.
        for collector in &self.allowlist.collectors {
            local.authorize_endpoint(
                &collector.collector_id,
                &collector.endpoint,
                &collector.auth,
            )?;
        }
        local.validate_opposing(opposing)?;

        let mut queue_bytes = 0u64;
        let mut queue_records = 0u64;
        let mut retention_bytes = 0u64;
        let mut retention_records = 0u64;
        let mut scopes = HashSet::new();
        // Exactly one enabled policy may own one managed archive UUID. Two active writers over the
        // same directory would run independent retention and could delete each other's records;
        // the first release makes that an explicit rejection instead of silent data loss.
        let mut archive_owners: HashMap<&str, &str> = HashMap::new();
        for policy in &self.policies {
            policy.validate(&self.destinations)?;
            if !policy.enabled() {
                continue;
            }
            queue_bytes = queue_bytes
                .checked_add(policy.spec.limits.queue_bytes)
                .ok_or_else(|| {
                    invalid(
                        MirrorErrorCode::BudgetExceeded,
                        "mirror queue byte budget overflow",
                    )
                })?;
            queue_records = queue_records
                .checked_add(u64::from(policy.spec.limits.queue_records))
                .ok_or_else(|| {
                    invalid(
                        MirrorErrorCode::BudgetExceeded,
                        "mirror queue record budget overflow",
                    )
                })?;
            retention_bytes = retention_bytes
                .checked_add(policy.spec.limits.retention_bytes)
                .ok_or_else(|| {
                    invalid(
                        MirrorErrorCode::BudgetExceeded,
                        "mirror retention byte budget overflow",
                    )
                })?;
            retention_records = retention_records
                .checked_add(u64::from(policy.spec.limits.retention_records))
                .ok_or_else(|| {
                    invalid(
                        MirrorErrorCode::BudgetExceeded,
                        "mirror retention record budget overflow",
                    )
                })?;
            if !scopes.insert((
                policy.spec.selection.clone(),
                policy.spec.destination_id.clone(),
            )) {
                return Err(invalid(
                    MirrorErrorCode::DuplicateScope,
                    format!(
                        "two enabled policies mirror the same selection to destination {:?}",
                        policy.spec.destination_id
                    ),
                ));
            }
            // An unauthenticated lab collector may only receive metadata-only records.
            let destination = self
                .destinations
                .iter()
                .find(|destination| destination.id == policy.spec.destination_id)
                .expect("policy validation checked the destination");
            if let Some(archive_id) = destination.archive_id()
                && let Some(owner) = archive_owners.insert(archive_id, policy.id.as_str())
            {
                return Err(invalid(
                    MirrorErrorCode::DuplicateScope,
                    format!(
                        "enabled policies {owner:?} and {:?} target the same managed archive \
                         {archive_id:?}; one managed archive has exactly one active owner",
                        policy.id
                    ),
                ));
            }
            if let Some(collector_id) = destination.collector_id() {
                let collector = self.allowlist.authorize(collector_id)?;
                if collector.auth.is_unauthenticated()
                    && policy.spec.redaction != MirrorRedaction::MetadataOnly
                {
                    return Err(invalid(
                        MirrorErrorCode::CollectorAuthRequired,
                        "an unauthenticated lab collector may only receive metadata-only records",
                    ));
                }
            }
        }
        if queue_bytes > MAX_MIRROR_QUEUE_BYTES {
            return Err(invalid(
                MirrorErrorCode::BudgetExceeded,
                format!(
                    "enabled policies request {queue_bytes} queue bytes, above the \
                     {MAX_MIRROR_QUEUE_BYTES}-byte Guard budget"
                ),
            ));
        }
        if queue_records > MAX_MIRROR_QUEUE_RECORDS {
            return Err(invalid(
                MirrorErrorCode::BudgetExceeded,
                format!(
                    "enabled policies request {queue_records} queue records, above the \
                     {MAX_MIRROR_QUEUE_RECORDS}-record Guard budget"
                ),
            ));
        }
        if retention_bytes > MAX_MIRROR_RETENTION_BYTES {
            return Err(invalid(
                MirrorErrorCode::BudgetExceeded,
                format!(
                    "enabled policies request {retention_bytes} retention bytes, above the \
                     {MAX_MIRROR_RETENTION_BYTES}-byte Guard budget"
                ),
            ));
        }
        if retention_records > MAX_MIRROR_RETENTION_RECORDS {
            return Err(invalid(
                MirrorErrorCode::BudgetExceeded,
                format!(
                    "enabled policies request {retention_records} retention records, above the \
                     {MAX_MIRROR_RETENTION_RECORDS}-record Guard budget"
                ),
            ));
        }
        Ok(())
    }

    pub fn enabled_policies(&self) -> impl Iterator<Item = &MirrorPolicy> {
        self.policies.iter().filter(|policy| policy.enabled())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn actor() -> MirrorActor {
        MirrorActor::user("alice")
    }

    fn destination(id: &str, collector: &str) -> MirrorDestination {
        MirrorDestination {
            id: id.into(),
            name: "collector".into(),
            kind: MirrorDestinationKind::ApprovedCollector {
                collector_id: collector.into(),
            },
            enabled: true,
            credential_ref: None,
            owner: actor(),
            created_at_ms: 1,
            updated_at_ms: 1,
        }
    }

    fn archive_destination(id: &str) -> MirrorDestination {
        MirrorDestination {
            id: id.into(),
            name: "archive".into(),
            kind: MirrorDestinationKind::ManagedArchive {
                archive_id: "6f1c2d3e-4a5b-4c6d-8e7f-9012345678ab".into(),
            },
            enabled: true,
            credential_ref: None,
            owner: actor(),
            created_at_ms: 1,
            updated_at_ms: 1,
        }
    }

    fn allowlist() -> ApprovedCollectorAllowlist {
        ApprovedCollectorAllowlist {
            lab_mode: false,
            collectors: vec![ApprovedCollector {
                collector_id: "lab".into(),
                endpoint: CollectorEndpoint::Unix {
                    path: "/run/hydra-guard/mirror.sock".into(),
                },
                auth: CollectorAuth::UnixLocalSocket {
                    expected_uid: Some(1000),
                },
                enabled: true,
            }],
        }
    }

    fn spec(destination_id: &str) -> MirrorPolicySpec {
        MirrorPolicySpec {
            name: "diag".into(),
            enabled: true,
            selection: MirrorSelection {
                service_ids: vec!["svc".into()],
                directions: vec![CaptureDirection::ClientToServer],
                transport: Some(Transport::Tcp),
                local_ports: vec![],
                remote_ports: vec![],
            },
            capture_level: MirrorCaptureLevel::MetadataOnly,
            redaction: MirrorRedaction::MetadataOnly,
            destination_id: destination_id.into(),
            limits: MirrorPolicyLimits::default(),
        }
    }

    fn snapshot() -> MirrorSnapshot {
        MirrorSnapshot {
            revision: 1,
            policies: vec![MirrorPolicy::new("p1", spec("d1"), actor(), 1000)],
            destinations: vec![destination("d1", "lab")],
            allowlist: allowlist(),
        }
    }

    #[test]
    fn defaults_are_safe_and_off() {
        let spec = spec("d1");
        assert!(
            !MirrorPolicySpec {
                enabled: false,
                ..spec.clone()
            }
            .enabled
        );
        assert_eq!(spec.capture_level, MirrorCaptureLevel::MetadataOnly);
        assert_eq!(spec.redaction, MirrorRedaction::MetadataOnly);
        assert_eq!(spec.emitted_payload_len(4096), 0);
        let policy = MirrorPolicy::new("p1", spec, actor(), 1);
        assert!(!policy.raw_content_approved);
        assert_eq!(policy.desired_revision, 1);
        assert_eq!(policy.applied_revision, None);
    }

    #[test]
    fn metadata_only_clears_payload_even_when_capture_is_full() {
        let mut spec = spec("d1");
        spec.capture_level = MirrorCaptureLevel::FullFrame;
        assert_eq!(spec.emitted_payload_len(4096), 0);
    }

    #[test]
    fn captured_prefix_is_bounded_by_capture_level() {
        let mut spec = spec("d1");
        spec.capture_level = MirrorCaptureLevel::Preview;
        spec.redaction = MirrorRedaction::CapturedPrefix { max_bytes: 64 };
        assert_eq!(spec.emitted_payload_len(4096), 64);
        assert!(spec.validate().is_ok());
        spec.redaction = MirrorRedaction::CapturedPrefix { max_bytes: 129 };
        assert_eq!(
            spec.validate().unwrap_err().code,
            MirrorErrorCode::InvalidRedaction
        );
    }

    #[test]
    fn raw_capture_requires_audited_approval_and_full_frames() {
        let mut spec = spec("d1");
        spec.redaction = MirrorRedaction::RawCaptured;
        spec.capture_level = MirrorCaptureLevel::FullFrame;
        assert_eq!(
            spec.validate().unwrap_err().code,
            MirrorErrorCode::RawContentNotApproved
        );
        let mut policy = MirrorPolicy::new("p1", spec.clone(), actor(), 1);
        policy.record_raw_content_approval(true);
        assert!(policy.validate(&[destination("d1", "lab")]).is_ok());
        spec.capture_level = MirrorCaptureLevel::Preview;
        let mut policy = MirrorPolicy::new("p1", spec, actor(), 1);
        policy.record_raw_content_approval(true);
        assert_eq!(
            policy
                .validate(&[destination("d1", "lab")])
                .unwrap_err()
                .code,
            MirrorErrorCode::InvalidRedaction
        );
    }

    #[test]
    fn policy_spec_rejects_actor_and_approval_fields_from_a_request_body() {
        let value = serde_json::json!({
            "name": "diag",
            "enabled": true,
            "selection": {
                "service_ids": ["svc"],
                "directions": ["client_to_server"]
            },
            "capture_level": "metadata_only",
            "redaction": {"kind": "metadata_only"},
            "destination_id": "d1",
            "limits": MirrorPolicyLimits::default(),
            "created_by": {"kind": "user", "id": "mallory"},
            "raw_content_approved": true
        });
        assert!(serde_json::from_value::<MirrorPolicySpec>(value).is_err());
    }

    #[test]
    fn selection_is_literal_and_matches_exactly() {
        let mut selection = MirrorSelection {
            service_ids: vec!["svc".into()],
            directions: vec![CaptureDirection::ClientToServer],
            transport: Some(Transport::Tcp),
            local_ports: vec![8080],
            remote_ports: vec![],
        };
        assert!(selection.matches(
            "svc",
            CaptureDirection::ClientToServer,
            Transport::Tcp,
            8080,
            5555
        ));
        assert!(!selection.matches(
            "other",
            CaptureDirection::ClientToServer,
            Transport::Tcp,
            8080,
            5555
        ));
        assert!(!selection.matches(
            "svc",
            CaptureDirection::ServerToClient,
            Transport::Tcp,
            8080,
            5555
        ));
        assert!(!selection.matches(
            "svc",
            CaptureDirection::ClientToServer,
            Transport::Udp,
            8080,
            5555
        ));
        assert!(!selection.matches(
            "svc",
            CaptureDirection::ClientToServer,
            Transport::Tcp,
            8081,
            5555
        ));
        selection.local_ports.clear();
        selection.directions.clear();
        assert_eq!(
            selection.validate().unwrap_err().code,
            MirrorErrorCode::EmptySelection
        );
    }

    #[test]
    fn selection_rejects_unknown_predicate_fields() {
        let value = serde_json::json!({
            "service_ids": ["svc"],
            "directions": ["client_to_server"],
            "payload_regex": "flag"
        });
        assert!(serde_json::from_value::<MirrorSelection>(value).is_err());
    }

    #[test]
    fn archive_ids_are_uuids_never_paths() {
        assert!(is_managed_archive_id(
            "6f1c2d3e-4a5b-4c6d-8e7f-9012345678ab"
        ));
        for bad in [
            "",
            "../archive",
            "/var/lib/hydra/guard/mirror",
            "6f1c2d3e4a5b4c6d8e7f9012345678ab",
            "6F1C2D3E-4A5B-4C6D-8E7F-9012345678AB",
            "6f1c2d3e-4a5b-0c6d-8e7f-9012345678ab",
            "6f1c2d3e-4a5b-4c6d-0e7f-9012345678ab",
        ] {
            assert!(!is_managed_archive_id(bad), "{bad:?}");
        }
    }

    #[test]
    fn destination_rejects_paths_and_credentials_on_archives() {
        let mut d = archive_destination("d1");
        assert!(d.validate().is_ok());
        d.kind = MirrorDestinationKind::ManagedArchive {
            archive_id: "../../etc".into(),
        };
        assert_eq!(
            d.validate().unwrap_err().code,
            MirrorErrorCode::InvalidArchiveId
        );
        d = archive_destination("d1");
        d.credential_ref = Some(MirrorCredentialRef::parse("env:KEY").unwrap());
        assert_eq!(
            d.validate().unwrap_err().code,
            MirrorErrorCode::InvalidCredentialReference
        );
    }

    #[test]
    fn credential_references_reject_key_material_and_redact_debug() {
        let reference = MirrorCredentialRef::parse("env:HYDRA_MIRROR_KEY").unwrap();
        assert_eq!(reference.as_str(), "env:HYDRA_MIRROR_KEY");
        assert_eq!(format!("{reference:?}"), "MirrorCredentialRef(<redacted>)");
        assert_eq!(format!("{reference}"), "<redacted credential reference>");
        for bad in [
            "HYDRA_MIRROR_KEY",
            "env:",
            "ENV:KEY",
            "env:PRIVATE_KEY",
            "env:BEGIN",
            "env:abc=",
            "env:has space",
            "file:/etc/hydra/key",
        ] {
            assert!(
                MirrorCredentialRef::parse(bad).is_err(),
                "{bad:?} must be rejected"
            );
        }
    }

    #[test]
    fn approved_identity_must_match_the_local_endpoint_binding() {
        let local = allowlist();
        let approved = local.authorize("lab").unwrap();
        assert_eq!(
            approved.endpoint,
            CollectorEndpoint::Unix {
                path: "/run/hydra-guard/mirror.sock".into()
            }
        );
        let other = CollectorEndpoint::Unix {
            path: "/run/other.sock".into(),
        };
        assert_eq!(
            local
                .authorize_endpoint(
                    "lab",
                    &other,
                    &CollectorAuth::UnixLocalSocket {
                        expected_uid: Some(1000)
                    }
                )
                .unwrap_err()
                .code,
            MirrorErrorCode::CollectorNotApproved
        );
        assert_eq!(
            local.authorize("not-approved").unwrap_err().code,
            MirrorErrorCode::CollectorNotApproved
        );
    }

    #[test]
    fn collector_endpoints_reject_multicast_unspecified_and_broadcast() {
        for address in [
            "0.0.0.0:9000",
            "224.0.0.1:9000",
            "255.255.255.255:9000",
            "239.1.1.1:9000",
        ] {
            let endpoint = CollectorEndpoint::Tcp {
                address: address.parse().unwrap(),
            };
            assert!(endpoint.validate().is_err(), "{address} must be rejected");
        }
        let endpoint = CollectorEndpoint::Tcp {
            address: "127.0.0.1:9000".parse().unwrap(),
        };
        assert!(endpoint.validate().is_ok());
        let endpoint = CollectorEndpoint::Unix {
            path: "/run/hydra/../etc/sock".into(),
        };
        assert!(endpoint.validate().is_err());
    }

    #[test]
    fn unauthenticated_collector_needs_lab_mode_and_loopback() {
        let mut list = ApprovedCollectorAllowlist {
            lab_mode: false,
            collectors: vec![ApprovedCollector {
                collector_id: "lab".into(),
                endpoint: CollectorEndpoint::Tcp {
                    address: "127.0.0.1:9000".parse().unwrap(),
                },
                auth: CollectorAuth::LabNoAuth,
                enabled: true,
            }],
        };
        assert_eq!(
            list.validate().unwrap_err().code,
            MirrorErrorCode::LabModeRequired
        );
        list.lab_mode = true;
        assert!(list.validate().is_ok());
        list.collectors[0].endpoint = CollectorEndpoint::Tcp {
            address: "203.0.113.9:9000".parse().unwrap(),
        };
        assert_eq!(
            list.validate().unwrap_err().code,
            MirrorErrorCode::CollectorAuthRequired
        );
    }

    #[test]
    fn hmac_collector_auth_is_modelled_but_rejected_as_unsupported() {
        let list = ApprovedCollectorAllowlist {
            lab_mode: false,
            collectors: vec![ApprovedCollector {
                collector_id: "remote".into(),
                endpoint: CollectorEndpoint::Tcp {
                    address: "203.0.113.9:9000".parse().unwrap(),
                },
                auth: CollectorAuth::HmacSharedSecret {
                    credential_ref: MirrorCredentialRef::parse("env:COLLECTOR_KEY").unwrap(),
                },
                enabled: true,
            }],
        };
        assert_eq!(
            list.validate().unwrap_err().code,
            MirrorErrorCode::CollectorAuthUnsupported
        );
    }

    #[test]
    fn opposing_destination_is_rejected() {
        let mut list = allowlist();
        list.collectors[0].endpoint = CollectorEndpoint::Tcp {
            address: "192.0.2.10:9000".parse().unwrap(),
        };
        list.collectors[0].auth = CollectorAuth::UnixLocalSocket { expected_uid: None };
        assert_eq!(
            list.validate().unwrap_err().code,
            MirrorErrorCode::InvalidCollectorEndpoint
        );
        list.collectors[0].auth = CollectorAuth::LabNoAuth;
        list.lab_mode = true;
        let opposing = vec!["192.0.2.10:9000".parse().unwrap()];
        assert_eq!(
            list.validate_opposing(&opposing).unwrap_err().code,
            MirrorErrorCode::OpposingDestination
        );
    }

    #[test]
    fn snapshot_budgets_are_global_not_per_policy_times_count() {
        let mut snapshot = snapshot();
        snapshot.policies[0].spec.limits.queue_bytes = MAX_MIRROR_QUEUE_BYTES;
        // A second policy would exceed the global 8 MiB queue budget.
        let mut second = snapshot.policies[0].clone();
        second.id = "p2".into();
        second.spec.destination_id = "d2".into();
        second.spec.selection.service_ids = vec!["svc2".into()];
        snapshot.policies.push(second);
        snapshot.destinations.push(destination("d2", "lab"));
        assert_eq!(
            snapshot.validate().unwrap_err().code,
            MirrorErrorCode::BudgetExceeded
        );
    }

    #[test]
    fn snapshot_rejects_duplicate_scope_to_the_same_destination() {
        let mut snapshot = snapshot();
        let mut second = snapshot.policies[0].clone();
        second.id = "p2".into();
        snapshot.policies.push(second);
        assert_eq!(
            snapshot.validate().unwrap_err().code,
            MirrorErrorCode::DuplicateScope
        );
    }

    #[test]
    fn snapshot_revalidates_against_the_local_allowlist() {
        let mut base = snapshot();
        base.allowlist.collectors[0].endpoint = CollectorEndpoint::Unix {
            path: "/run/evil.sock".into(),
        };
        assert_eq!(
            base.validate_against(&allowlist(), &[]).unwrap_err().code,
            MirrorErrorCode::CollectorNotApproved
        );
        let mut lab_snapshot = snapshot();
        lab_snapshot.allowlist.lab_mode = true;
        assert_eq!(
            lab_snapshot
                .validate_against(&allowlist(), &[])
                .unwrap_err()
                .code,
            MirrorErrorCode::LabModeRequired
        );
    }

    #[test]
    fn disabled_destination_is_rejected() {
        let mut snapshot = snapshot();
        snapshot.destinations[0].enabled = false;
        assert_eq!(
            snapshot.validate().unwrap_err().code,
            MirrorErrorCode::DisabledDestination
        );
    }

    #[test]
    fn snapshot_round_trips_without_secret_material() {
        let mut snapshot = snapshot();
        snapshot.destinations[0].credential_ref =
            Some(MirrorCredentialRef::parse("env:MIRROR_KEY").unwrap());
        let json = serde_json::to_string(&snapshot).unwrap();
        assert!(!json.contains("PRIVATE"));
        assert!(json.contains("env:MIRROR_KEY"));
        let decoded: MirrorSnapshot = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, snapshot);
    }

    // ---- B1: audited raw-content gate is not bypassable via CapturedPrefix ----

    fn prefix_spec(capture: MirrorCaptureLevel, max_bytes: u32) -> MirrorPolicySpec {
        let mut spec = spec("d1");
        spec.capture_level = capture;
        spec.redaction = MirrorRedaction::CapturedPrefix { max_bytes };
        spec
    }

    #[test]
    fn b1_preview_prefix_up_to_the_preview_bound_is_approval_free() {
        for max_bytes in [1, 64, PREVIEW_CAPTURE_BYTES] {
            let spec = prefix_spec(MirrorCaptureLevel::Preview, max_bytes);
            assert!(
                spec.validate().is_ok(),
                "Preview + CapturedPrefix({max_bytes}) must stay approval-free"
            );
        }
    }

    #[test]
    fn b1_full_frame_prefix_above_the_preview_bound_requires_approval() {
        for max_bytes in [PREVIEW_CAPTURE_BYTES + 1, 4096, MAX_MIRROR_RECORD_BYTES] {
            let spec = prefix_spec(MirrorCaptureLevel::FullFrame, max_bytes);
            assert_eq!(
                spec.validate().unwrap_err().code,
                MirrorErrorCode::RawContentNotApproved,
                "FullFrame + CapturedPrefix({max_bytes}) must require audited approval"
            );
        }
    }

    #[test]
    fn b1_full_frame_prefix_at_or_below_preview_is_approval_free() {
        for max_bytes in [1, PREVIEW_CAPTURE_BYTES] {
            let spec = prefix_spec(MirrorCaptureLevel::FullFrame, max_bytes);
            assert!(spec.validate().is_ok());
        }
    }

    #[test]
    fn b1_approved_full_frame_prefix_is_accepted_and_bounded() {
        let mut policy = MirrorPolicy::new(
            "p1",
            prefix_spec(MirrorCaptureLevel::FullFrame, MAX_MIRROR_RECORD_BYTES),
            actor(),
            1,
        );
        assert_eq!(
            policy
                .validate(&[destination("d1", "lab")])
                .unwrap_err()
                .code,
            MirrorErrorCode::RawContentNotApproved
        );
        policy.record_raw_content_approval(true);
        assert!(policy.validate(&[destination("d1", "lab")]).is_ok());
        // The client frame is still a bounded capture; the policy never claims more than the
        // captured prefix it was given.
        assert_eq!(
            policy
                .spec
                .emitted_payload_len(MAX_MIRROR_RECORD_BYTES as usize),
            MAX_MIRROR_RECORD_BYTES as usize
        );
        assert_eq!(policy.spec.emitted_payload_len(100), 100);
    }

    #[test]
    fn b1_preview_prefix_above_the_capture_bound_is_still_invalid() {
        let spec = prefix_spec(MirrorCaptureLevel::Preview, PREVIEW_CAPTURE_BYTES + 1);
        assert_eq!(
            spec.validate().unwrap_err().code,
            MirrorErrorCode::InvalidRedaction
        );
    }

    // ---- B4: one active archive owner per managed archive UUID ----

    fn archive_spec(destination_id: &str, service_id: &str) -> MirrorPolicySpec {
        let mut spec = spec(destination_id);
        spec.selection.service_ids = vec![service_id.into()];
        spec
    }

    #[test]
    fn b4_two_enabled_policies_cannot_share_one_archive_uuid() {
        // Different destination ids, same archive UUID.
        let mut d2 = archive_destination("d2");
        d2.kind = MirrorDestinationKind::ManagedArchive {
            archive_id: "6f1c2d3e-4a5b-4c6d-8e7f-9012345678ab".into(),
        };
        let snapshot = MirrorSnapshot {
            revision: 1,
            policies: vec![
                MirrorPolicy::new("p1", archive_spec("d1", "svc-a"), actor(), 1),
                MirrorPolicy::new("p2", archive_spec("d2", "svc-b"), actor(), 1),
            ],
            destinations: vec![archive_destination("d1"), d2],
            allowlist: ApprovedCollectorAllowlist::default(),
        };
        assert_eq!(
            snapshot.validate().unwrap_err().code,
            MirrorErrorCode::DuplicateScope
        );
    }

    #[test]
    fn b4_disabled_policies_and_unused_catalog_entries_may_share_the_uuid() {
        let mut d2 = archive_destination("d2");
        d2.kind = MirrorDestinationKind::ManagedArchive {
            archive_id: "6f1c2d3e-4a5b-4c6d-8e7f-9012345678ab".into(),
        };
        let mut disabled = archive_spec("d2", "svc-b");
        disabled.enabled = false;
        let snapshot = MirrorSnapshot {
            revision: 1,
            policies: vec![
                MirrorPolicy::new("p1", archive_spec("d1", "svc-a"), actor(), 1),
                MirrorPolicy::new("p2", disabled, actor(), 1),
            ],
            destinations: vec![archive_destination("d1"), d2],
            allowlist: ApprovedCollectorAllowlist::default(),
        };
        assert!(snapshot.validate().is_ok());
    }

    #[test]
    fn b4_same_destination_with_distinct_selections_is_still_one_archive_owner() {
        let snapshot = MirrorSnapshot {
            revision: 1,
            policies: vec![
                MirrorPolicy::new("p1", archive_spec("d1", "svc-a"), actor(), 1),
                MirrorPolicy::new("p2", archive_spec("d1", "svc-b"), actor(), 1),
            ],
            destinations: vec![archive_destination("d1")],
            allowlist: ApprovedCollectorAllowlist::default(),
        };
        assert_eq!(
            snapshot.validate().unwrap_err().code,
            MirrorErrorCode::DuplicateScope
        );
    }

    // ---- I1: a Unix collector must name the approved peer uid ----

    #[test]
    fn i1_unix_collector_without_expected_uid_is_rejected() {
        let list = ApprovedCollectorAllowlist {
            lab_mode: false,
            collectors: vec![ApprovedCollector {
                collector_id: "local".into(),
                endpoint: CollectorEndpoint::Unix {
                    path: "/run/hydra-guard/mirror.sock".into(),
                },
                auth: CollectorAuth::UnixLocalSocket { expected_uid: None },
                enabled: true,
            }],
        };
        assert_eq!(
            list.validate().unwrap_err().code,
            MirrorErrorCode::CollectorAuthRequired
        );
    }

    #[test]
    fn i1_lab_no_auth_remains_the_explicit_unauthenticated_path() {
        let list = ApprovedCollectorAllowlist {
            lab_mode: true,
            collectors: vec![ApprovedCollector {
                collector_id: "lab".into(),
                endpoint: CollectorEndpoint::Tcp {
                    address: "127.0.0.1:9000".parse().unwrap(),
                },
                auth: CollectorAuth::LabNoAuth,
                enabled: true,
            }],
        };
        assert!(list.validate().is_ok());
    }

    // ---- UTF-8 safe error bounding ----

    #[test]
    fn utf8_validation_error_bounds_at_a_char_boundary() {
        let error = MirrorValidationError::new(MirrorErrorCode::InvalidName, "€".repeat(400));
        assert!(error.message.len() <= MAX_ERROR_MESSAGE_BYTES);
        assert!(error.message.is_char_boundary(error.message.len()));
        // Mixed ASCII + multi-byte at the boundary must not panic.
        let mixed = format!("{}{}", "a".repeat(511), "€".repeat(10));
        let error = MirrorValidationError::new(MirrorErrorCode::InvalidName, mixed);
        assert!(error.message.len() <= MAX_ERROR_MESSAGE_BYTES);
        // Control characters are stripped.
        let error = MirrorValidationError::new(MirrorErrorCode::InvalidName, "a\u{0}\nb\tc");
        assert_eq!(error.message, "abc");
    }

    // ---- Raw approval is re-audited when exposure changes ----

    #[test]
    fn raw_approval_is_cleared_when_exposure_changes() {
        let mut policy = MirrorPolicy::new(
            "p1",
            prefix_spec(MirrorCaptureLevel::FullFrame, 4096),
            actor(),
            1,
        );
        policy.record_raw_content_approval(true);
        let mut renamed = policy.spec.clone();
        renamed.name = "renamed".into();
        policy.revise(renamed, actor(), 2);
        assert!(
            policy.raw_content_approved,
            "a name-only edit keeps the audited approval"
        );
        let mut widened = policy.spec.clone();
        widened.redaction = MirrorRedaction::CapturedPrefix { max_bytes: 8192 };
        policy.revise(widened, actor(), 3);
        assert!(
            !policy.raw_content_approved,
            "a change in raw exposure clears the approval for re-audit"
        );
    }

    #[test]
    fn destination_change_clears_raw_approval() {
        // A destination change can expand the recipient set (private archive -> approved
        // collector), so a previously audited raw approval must be re-audited.
        let mut policy = MirrorPolicy::new(
            "p1",
            prefix_spec(MirrorCaptureLevel::FullFrame, 4096),
            actor(),
            1,
        );
        policy.record_raw_content_approval(true);
        let mut moved = policy.spec.clone();
        moved.destination_id = "collector".into();
        policy.revise(moved, actor(), 2);
        assert!(
            !policy.raw_content_approved,
            "a destination change clears the approval conservatively"
        );
    }

    #[test]
    fn lab_no_auth_unix_collector_is_rejected() {
        let list = ApprovedCollectorAllowlist {
            lab_mode: true,
            collectors: vec![ApprovedCollector {
                collector_id: "u".into(),
                endpoint: CollectorEndpoint::Unix {
                    path: "/run/hydra-guard/mirror.sock".into(),
                },
                auth: CollectorAuth::LabNoAuth,
                enabled: true,
            }],
        };
        assert_eq!(
            list.validate().unwrap_err().code,
            MirrorErrorCode::CollectorAuthUnsupported
        );
    }
}
