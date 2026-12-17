//! Mirroring business logic: validation, actor provenance, audit and Guard apply.
//!
//! Core owns `MirrorPolicy`, destinations, revisions, actor attribution, audit and aggregated
//! status. It never opens a service path, never relays packet-rate traffic and never stores mirror
//! payload. The domain model in `hydra_domain::mirroring` is the single validator; this module
//! adapts an authenticated actor and the database to it and never duplicates a rule.
//!
//! Invariants enforced here:
//!
//! * `created_by`/`updated_by` come from the authenticated actor, never from the request body;
//! * `id`, revisions and `raw_content_approved` are server-owned;
//! * a policy is validated against its destination and the approved allowlist before it is stored;
//! * every snapshot-affecting mutation advances one global monotonic revision (repository) and is
//!   audited **in the same transaction**;
//! * a rejected Guard apply is recorded as a status row and does not advance `applied_revision`.

use super::dto::{DestinationInput, PolicyInput};
use super::repository::{
    AuditRecord, DestinationDelete, DestinationWrite, MirrorRevision, PolicyUpsert, Repository,
    SentPolicy, StatusEntry,
};
use crate::modules::audit::Actor;
use crate::modules::auth::AuthState;
use hydra_domain::mirroring::{
    ApprovedCollectorAllowlist, MirrorActor, MirrorActorKind, MirrorDestination,
    MirrorDestinationKind, MirrorErrorCode, MirrorPolicy, MirrorSnapshot, MirrorValidationError,
};
use sha2::{Digest, Sha256};
use std::sync::Arc;

/// Errors surfaced to HTTP with a stable code.
#[derive(Debug)]
pub enum Error {
    NotFound,
    /// A stored revision did not match `expected_revision`.
    Conflict {
        current: u64,
    },
    /// Domain validation rejected the input; the code is stable and API-visible.
    Invalid(MirrorValidationError),
    /// A referenced destination does not exist or is disabled.
    UnknownDestination(String),
    /// The destination is still referenced by these policies (delete, or a routing/disable edit).
    DestinationInUse(Vec<String>),
    Auth(crate::modules::auth::AuthFailure),
    Internal(anyhow::Error),
}

impl From<anyhow::Error> for Error {
    fn from(error: anyhow::Error) -> Self {
        Self::Internal(error)
    }
}

impl From<MirrorValidationError> for Error {
    fn from(error: MirrorValidationError) -> Self {
        Self::Invalid(error)
    }
}

/// The mirroring feature.
#[derive(Clone)]
pub struct Mirroring {
    pub auth: AuthState,
    repository: Arc<Repository>,
    /// The approved-collector allowlist, from operator configuration (never HTTP). A policy or an
    /// HTTP body can never widen it. An empty allowlist approves no collector (managed archives
    /// remain usable); collector destinations are unsupported until an operator configures it.
    allowlist: ApprovedCollectorAllowlist,
}

impl Mirroring {
    /// Open the feature with the operator-approved collector allowlist.
    ///
    /// The allowlist is validated at startup so a malformed operator config is a clear error rather
    /// than a silently-empty (or silently-widened) trust set.
    pub async fn open(
        auth: AuthState,
        allowlist: ApprovedCollectorAllowlist,
    ) -> anyhow::Result<Self> {
        allowlist
            .validate()
            .map_err(|error| anyhow::anyhow!("invalid mirror collector allowlist: {error}"))?;
        let repository = Repository::open(auth.db.clone()).await?;
        // A changed operator allowlist is a snapshot-affecting change (review I3): reconcile its
        // digest now so a narrowed/widened allowlist bumps the global revision and is pushed to a
        // running Guard. Idempotent when unchanged.
        repository
            .reconcile_allowlist(allowlist_digest(&allowlist))
            .await?;
        Ok(Self {
            auth,
            repository: Arc::new(repository),
            allowlist,
        })
    }

    pub fn repository(&self) -> &Repository {
        &self.repository
    }

    pub async fn revision(&self) -> anyhow::Result<MirrorRevision> {
        self.repository.revision().await
    }

    /// Advance Core's desired revision past a Guard-reported applied revision (review I2), so a
    /// running Guard ahead of a freshly seeded counter accepts the next full-config send instead of
    /// rejecting it as stale forever. Trusts only the Guard's own protected-UDS report.
    pub async fn adopt_guard_applied(&self, guard_applied: u64) -> anyhow::Result<u64> {
        self.repository.adopt_guard_applied(guard_applied).await
    }

    pub async fn destinations(&self) -> anyhow::Result<Vec<MirrorDestination>> {
        self.repository.list_destinations().await
    }

    pub async fn policies(&self) -> anyhow::Result<Vec<MirrorPolicy>> {
        self.repository.list_policies().await
    }

    pub async fn status_history(&self, limit: u32) -> anyhow::Result<Vec<StatusEntry>> {
        self.repository.status_history(limit).await
    }

    fn to_actor(actor: &Actor) -> MirrorActor {
        let kind = match actor.kind.as_str() {
            "local_cli" => MirrorActorKind::LocalCli,
            "system" => MirrorActorKind::System,
            _ => MirrorActorKind::User,
        };
        MirrorActor {
            kind,
            id: actor.id.clone(),
        }
    }

    fn audit(
        actor: &Actor,
        action: &str,
        target: &str,
        request_id: &str,
        metadata: serde_json::Value,
    ) -> AuditRecord {
        AuditRecord::new(actor.clone(), action, target, request_id, metadata)
    }

    /// Create a destination. `id` is server-generated; actor fields are the authenticated identity.
    pub async fn create_destination(
        &self,
        input: DestinationInput,
        actor: Actor,
        request_id: String,
    ) -> Result<MirrorDestination, Error> {
        let owner = Self::to_actor(&actor);
        let now = now_ms();
        let id = uuid::Uuid::new_v4().to_string();
        let destination = input.into_destination(id, owner, now)?;
        destination.validate()?;
        let audit = Self::audit(
            &actor,
            "mirror.destination.create",
            &destination.id,
            &request_id,
            serde_json::json!({"kind": destination.kind_name(), "enabled": destination.enabled}),
        );
        self.repository
            .create_destination(destination.clone(), audit)
            .await
            .map_err(Error::Internal)?;
        Ok(destination)
    }

    /// Update a destination in place.
    ///
    /// `credential_ref` omitted in the body keeps the stored reference (review M3): an unrelated
    /// rename must not silently erase it. Changing the routing target (`kind`/`target_id`) or
    /// disabling the destination while a policy still references it is refused (review M4) so no
    /// policy is silently redirected or disabled and unrelated mirroring keeps applying.
    pub async fn update_destination(
        &self,
        id: String,
        input: DestinationInput,
        actor: Actor,
        request_id: String,
    ) -> Result<MirrorDestination, Error> {
        let existing = self
            .repository
            .destination(id.clone())
            .await
            .map_err(Error::Internal)?
            .ok_or(Error::NotFound)?;
        let keep_credential = input.credential_ref.is_none();
        let owner = Self::to_actor(&actor);
        let mut destination = input.into_destination(id, owner, existing.created_at_ms)?;
        // The domain destination carries a single `owner`: preserve the original creator; the
        // updater's provenance is the audit record.
        destination.owner = existing.owner.clone();
        destination.created_at_ms = existing.created_at_ms;
        destination.updated_at_ms = now_ms();
        if keep_credential {
            destination.credential_ref = existing.credential_ref.clone();
        }
        destination.validate()?;
        let routing_changed =
            existing.kind != destination.kind || (existing.enabled && !destination.enabled);
        let audit = Self::audit(
            &actor,
            "mirror.destination.update",
            &destination.id,
            &request_id,
            serde_json::json!({"kind": destination.kind_name(), "enabled": destination.enabled}),
        );
        match self
            .repository
            .update_destination(destination.clone(), routing_changed, audit)
            .await
            .map_err(Error::Internal)?
        {
            DestinationWrite::Applied => Ok(destination),
            DestinationWrite::InUse(ids) => Err(Error::DestinationInUse(ids)),
        }
    }

    pub async fn delete_destination(
        &self,
        id: String,
        actor: Actor,
        request_id: String,
    ) -> Result<(), Error> {
        let audit = Self::audit(
            &actor,
            "mirror.destination.delete",
            &id,
            &request_id,
            serde_json::json!({}),
        );
        match self
            .repository
            .delete_destination(id.clone(), audit)
            .await
            .map_err(Error::Internal)?
        {
            DestinationDelete::Deleted => Ok(()),
            DestinationDelete::NotFound => Err(Error::NotFound),
            DestinationDelete::InUse(ids) => Err(Error::DestinationInUse(ids)),
        }
    }

    /// Create a policy from a validated spec. `applied_revision` starts `None`: nothing is applied
    /// until a real Guard acknowledges it.
    pub async fn create_policy(
        &self,
        input: PolicyInput,
        actor: Actor,
        request_id: String,
    ) -> Result<MirrorPolicy, Error> {
        let spec = input.into_spec()?;
        let owner = Self::to_actor(&actor);
        let now = now_ms();
        let id = uuid::Uuid::new_v4().to_string();
        let mut policy = MirrorPolicy::new(id, spec, owner, now);
        self.validate_for_persist(&mut policy).await?;
        let audit = Self::audit(
            &actor,
            "mirror.policy.create",
            &policy.id,
            &request_id,
            serde_json::json!({"enabled": policy.spec.enabled, "capture_level": policy.spec.capture_level_name()}),
        );
        match self
            .repository
            .upsert_policy(policy.clone(), None, audit)
            .await
            .map_err(Error::Internal)?
        {
            PolicyUpsert::Applied => Ok(policy),
            // A freshly generated id never conflicts; treat it as an internal inconsistency.
            PolicyUpsert::Conflict => Err(Error::Internal(anyhow::anyhow!(
                "new mirror policy unexpectedly conflicted"
            ))),
        }
    }

    /// Update a policy. `expected_revision` is the optimistic token; the write is a SQL
    /// compare-and-swap so two concurrent updates at the same expected revision cannot both win
    /// (review M2).
    pub async fn update_policy(
        &self,
        id: String,
        input: PolicyInput,
        expected_revision: u64,
        actor: Actor,
        request_id: String,
    ) -> Result<MirrorPolicy, Error> {
        let mut policy = self
            .repository
            .policy(id.clone())
            .await
            .map_err(Error::Internal)?
            .ok_or(Error::NotFound)?;
        if policy.desired_revision != expected_revision {
            return Err(Error::Conflict {
                current: policy.desired_revision,
            });
        }
        let spec = input.into_spec()?;
        let owner = Self::to_actor(&actor);
        let now = now_ms();
        // Raw-capture approval is a separate, audited Core decision and is never carried by the
        // spec. It stays as stored unless explicitly toggled through the dedicated route.
        policy.revise(spec, owner, now);
        self.validate_for_persist(&mut policy).await?;
        let audit = Self::audit(
            &actor,
            "mirror.policy.update",
            &policy.id,
            &request_id,
            serde_json::json!({"desired_revision": policy.desired_revision, "enabled": policy.spec.enabled}),
        );
        self.commit_policy_update(policy, expected_revision, audit)
            .await
    }

    /// Toggle a policy's `enabled` independently of service/filter state. Bumps the desired
    /// revision; the global snapshot revision advances so the Guard applies it on its next
    /// reconcile. Does not change applied state.
    pub async fn set_enabled(
        &self,
        id: String,
        enabled: bool,
        expected_revision: u64,
        actor: Actor,
        request_id: String,
    ) -> Result<MirrorPolicy, Error> {
        let mut policy = self
            .repository
            .policy(id.clone())
            .await
            .map_err(Error::Internal)?
            .ok_or(Error::NotFound)?;
        if policy.desired_revision != expected_revision {
            return Err(Error::Conflict {
                current: policy.desired_revision,
            });
        }
        let mut spec = policy.spec.clone();
        spec.enabled = enabled;
        let owner = Self::to_actor(&actor);
        let now = now_ms();
        policy.revise(spec, owner, now);
        self.validate_for_persist(&mut policy).await?;
        let audit = Self::audit(
            &actor,
            if enabled {
                "mirror.policy.enable"
            } else {
                "mirror.policy.disable"
            },
            &policy.id,
            &request_id,
            serde_json::json!({"desired_revision": policy.desired_revision}),
        );
        self.commit_policy_update(policy, expected_revision, audit)
            .await
    }

    /// Persist a revised policy under the expected-revision CAS and map a lost race to a conflict.
    async fn commit_policy_update(
        &self,
        policy: MirrorPolicy,
        expected_revision: u64,
        audit: AuditRecord,
    ) -> Result<MirrorPolicy, Error> {
        match self
            .repository
            .upsert_policy(policy.clone(), Some(expected_revision), audit)
            .await
            .map_err(Error::Internal)?
        {
            PolicyUpsert::Applied => Ok(policy),
            PolicyUpsert::Conflict => {
                let current = self
                    .repository
                    .policy(policy.id.clone())
                    .await
                    .map_err(Error::Internal)?
                    .map_or(expected_revision, |stored| stored.desired_revision);
                Err(Error::Conflict { current })
            }
        }
    }

    /// Record Core's audited raw-content approval. A separate route because it is a distinct,
    /// higher-exposure decision that is never part of a normal create/update body.
    pub async fn set_raw_approval(
        &self,
        id: String,
        approved: bool,
        actor: Actor,
        request_id: String,
    ) -> Result<MirrorPolicy, Error> {
        let current = self
            .repository
            .policy(id.clone())
            .await
            .map_err(Error::Internal)?
            .ok_or(Error::NotFound)?;
        // Validate the *resulting* state (approval applied to the current stored spec) before the
        // write. A revoke must always be available to stop a previously active copy, so it tolerates
        // both a missing raw approval and a deauthorized collector (it becomes pending/suspended —
        // the safe direction). Granting approval on an unapproved collector remains a hard error.
        let mut next = current.clone();
        next.record_raw_content_approval(approved);
        match self.validate_policy(&next).await {
            Ok(()) => {}
            Err(Error::Invalid(error))
                if error.code == MirrorErrorCode::RawContentNotApproved
                    || (!approved && error.code == MirrorErrorCode::CollectorNotApproved) => {}
            Err(other) => return Err(other),
        }
        // The exact stored spec we validated; the atomic update only applies if it is still current
        // (optimistic guard), so approval can never resurrect a stale exposure/destination.
        let expected_spec_json =
            serde_json::to_string(&current.spec).map_err(|e| Error::Internal(e.into()))?;
        let spec_sha256 = hex_sha256(expected_spec_json.as_bytes());
        // Audit metadata proves *what* was approved: the global/policy revision and the exact spec
        // digest. It carries no raw payload or secret.
        let global_revision = self
            .repository
            .revision()
            .await
            .map_err(Error::Internal)?
            .desired;
        let audit = Self::audit(
            &actor,
            "mirror.policy.raw_approval",
            &current.id,
            &request_id,
            serde_json::json!({
                "approved": approved,
                "policy_desired_revision": current.desired_revision,
                "global_revision": global_revision,
                "spec_sha256": spec_sha256,
            }),
        );
        let updated = self
            .repository
            .set_raw_approval(
                id,
                approved,
                expected_spec_json,
                Self::to_actor(&actor),
                now_ms(),
                audit,
            )
            .await
            .map_err(Error::Internal)?
            .ok_or(Error::Conflict {
                current: current.desired_revision,
            })?;
        Ok(updated)
    }

    pub async fn delete_policy(
        &self,
        id: String,
        actor: Actor,
        request_id: String,
    ) -> Result<(), Error> {
        let audit = Self::audit(
            &actor,
            "mirror.policy.delete",
            &id,
            &request_id,
            serde_json::json!({}),
        );
        if !self
            .repository
            .delete_policy(id.clone(), audit)
            .await
            .map_err(Error::Internal)?
        {
            return Err(Error::NotFound);
        }
        Ok(())
    }

    /// Validate a policy and mark it pending when its only defect is a missing raw approval.
    ///
    /// A policy whose **only** defect is `RawContentNotApproved` is stored *pending*: visible to the
    /// operator, `raw_content_approved=false`, `applied_revision` cleared (review M1), and excluded
    /// from the applied snapshot until the dedicated `/raw-approval` route approves it. Any other
    /// validation error is a hard rejection — nothing unsupported is silently accepted.
    async fn validate_for_persist(&self, policy: &mut MirrorPolicy) -> Result<(), Error> {
        match self.validate_policy(policy).await {
            Ok(()) => {}
            Err(Error::Invalid(error)) if error.code == MirrorErrorCode::RawContentNotApproved => {
                policy.applied_revision = None;
            }
            Err(other) => return Err(other),
        }
        Ok(())
    }

    /// Validate one policy against the stored destinations and the operator allowlist.
    ///
    /// Collector authorization is required only when the policy would be **emitted** (enabled): a
    /// disabled policy is never sent to a Guard, so it needs no live approval, and disabling must
    /// always be available to stop a previously active copy even after the collector is removed from
    /// the allowlist. Create/update *into* an enabled unapproved collector is still a hard error.
    async fn validate_policy(&self, policy: &MirrorPolicy) -> Result<(), Error> {
        let destinations = self
            .repository
            .list_destinations()
            .await
            .map_err(Error::Internal)?;
        if !destinations
            .iter()
            .any(|d| d.id == policy.spec.destination_id)
        {
            return Err(Error::UnknownDestination(
                policy.spec.destination_id.clone(),
            ));
        }
        policy.validate(&destinations)?;
        if policy.spec.enabled
            && let Some(destination) = destinations
                .iter()
                .find(|d| d.id == policy.spec.destination_id)
            && let MirrorDestinationKind::ApprovedCollector { collector_id } = &destination.kind
        {
            self.allowlist
                .authorize(collector_id)
                .map_err(Error::Invalid)?;
        }
        Ok(())
    }

    /// Whether a stored policy is an **enabled collector policy whose collector is no longer in the
    /// current operator allowlist** — the recognized *suspension* state (review B1). Such a policy is
    /// kept in the DB (operator visibility/history) but omitted from the sent snapshot so the Guard
    /// receives a valid clearing snapshot that stops the copy while unrelated policies keep applying.
    fn is_allowlist_suspended(
        &self,
        policy: &MirrorPolicy,
        destinations: &[MirrorDestination],
    ) -> bool {
        if !policy.spec.enabled {
            return false;
        }
        destinations
            .iter()
            .find(|d| d.id == policy.spec.destination_id)
            .is_some_and(|destination| match &destination.kind {
                MirrorDestinationKind::ApprovedCollector { collector_id } => {
                    self.allowlist.authorize(collector_id).is_err()
                }
                MirrorDestinationKind::ManagedArchive { .. } => false,
            })
    }

    /// Ids of policies currently suspended because their collector is no longer approved. Used for a
    /// sanitized status/audit row; it is a read-only projection, never a mutation.
    pub async fn suspended_policy_ids(&self) -> anyhow::Result<Vec<String>> {
        let policies = self.repository.list_policies().await?;
        let destinations = self.repository.list_destinations().await?;
        Ok(policies
            .into_iter()
            .filter(|policy| self.is_allowlist_suspended(policy, &destinations))
            .map(|policy| policy.id)
            .collect())
    }

    /// Build the validated snapshot Core would send to a Guard.
    ///
    /// Two states are **deliberate** omissions, both the safe direction (withdraw, never widen):
    /// * a policy whose only defect is a missing audited raw-content approval
    ///   (`RawContentNotApproved`) — *pending*;
    /// * an enabled collector policy whose collector is no longer in the operator allowlist — *suspended*
    ///   (review B1). Omitting it while carrying the narrowed allowlist yields a valid clearing
    ///   snapshot the Guard accepts, so the old copy stops; the policy stays in the DB for operator
    ///   visibility and is not silently deleted/approved/switched.
    ///
    /// Any other invalid policy is **kept** and surfaces as an explicit error from `validate_against`
    /// — Core never silently drops an unsupported or broken configuration.
    pub async fn snapshot(&self) -> Result<MirrorSnapshot, Error> {
        self.snapshot_with_omitted()
            .await
            .map(|(snapshot, _)| snapshot)
    }

    /// Like [`snapshot`], but also returns the identities of the policies that were **deliberately
    /// omitted** (pending approval or allowlist-suspended), captured from the **same atomic read** as
    /// the snapshot. The reconcile carries these to the acknowledgement so a successful clearing ACK
    /// can clear their stale applied claim without recomputing current state (review B2).
    pub async fn snapshot_with_omitted(&self) -> Result<(MirrorSnapshot, Vec<SentPolicy>), Error> {
        let mut snapshot = self
            .repository
            .snapshot(self.allowlist.clone())
            .await
            .map_err(Error::Internal)?;
        let destinations = snapshot.destinations.clone();
        // Everything present before filtering is either emitted or omitted; the difference is the
        // exact omitted membership (id + desired token) of this atomic snapshot.
        let all: Vec<SentPolicy> = snapshot
            .policies
            .iter()
            .map(|policy| SentPolicy {
                id: policy.id.clone(),
                desired_revision: policy.desired_revision,
            })
            .collect();
        snapshot.policies.retain(|policy| {
            // Recognized pending-approval state: stored, not applied, not an error.
            if matches!(
                policy.validate(&destinations),
                Err(error) if error.code == MirrorErrorCode::RawContentNotApproved
            ) {
                return false;
            }
            // Recognized allowlist suspension: omit so the Guard accepts a clearing snapshot.
            if self.is_allowlist_suspended(policy, &destinations) {
                return false;
            }
            // Anything else stays so `validate_against` reports it explicitly.
            true
        });
        snapshot.validate_against(&self.allowlist, &[])?;
        let emitted: std::collections::HashSet<&str> =
            snapshot.policies.iter().map(|p| p.id.as_str()).collect();
        let omitted = all
            .into_iter()
            .filter(|policy| !emitted.contains(policy.id.as_str()))
            .collect();
        Ok((snapshot, omitted))
    }

    /// Record a Guard's acknowledgement of an exact sent snapshot.
    ///
    /// `sent` is the membership (id + desired-revision token) that was transmitted, captured at send
    /// time by the reconcile loop — never recomputed here. Only an `applied` result advances the
    /// global applied revision, and only for sent policies whose token is still current (review C2).
    pub async fn record_apply_result(
        &self,
        global_revision: u64,
        sent: Vec<SentPolicy>,
        omitted: Vec<SentPolicy>,
        applied: bool,
        error_code: String,
        error_message: String,
    ) -> anyhow::Result<()> {
        if applied {
            self.repository
                .record_applied(global_revision, sent, omitted)
                .await?;
        }
        self.repository
            .record_status(global_revision, applied, error_code, error_message)
            .await
    }

    /// Record a suspension status row only when it differs from the latest one (same revision +
    /// code), so a persistent suspension does not flood the bounded history every tick (review B3).
    /// Called only while an apply is actually pending, so a successful clearing is never contradicted.
    pub async fn record_suspension_status(
        &self,
        revision: u64,
        suspended: &[String],
    ) -> anyhow::Result<()> {
        const CODE: &str = "collector_suspended";
        if let Some((last_revision, last_code)) = self.repository.latest_status().await?
            && last_revision == revision
            && last_code == CODE
        {
            return Ok(());
        }
        self.repository
            .record_status(
                revision,
                false,
                CODE.into(),
                format!(
                    "suspended (collector no longer approved), omitted from snapshot: {}",
                    suspended.join(", ")
                ),
            )
            .await
    }
}

/// Milliseconds since the Unix epoch as a `u64` (the domain model uses `u64` timestamps).
///
/// The clock falls back to 0 only when the system clock is before the Unix epoch (which also means
/// a caller cannot distinguish a real 1970 timestamp from a broken clock — intentional: there is no
/// silent zero substitution for a healthy clock).
pub(super) fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
}

/// Canonical digest of the validated operator allowlist (typed identities/endpoints only, no raw
/// credential values — `MirrorCredentialRef` is an opaque reference). Collectors are sorted by their
/// stable `collector_id` so a semantically-irrelevant reorder does not bump the revision (review §5).
/// Used to detect an allowlist change that must advance the global revision (review I3).
fn allowlist_digest(allowlist: &ApprovedCollectorAllowlist) -> String {
    let mut canonical = allowlist.clone();
    canonical
        .collectors
        .sort_by(|a, b| a.collector_id.cmp(&b.collector_id));
    let bytes = serde_json::to_vec(&canonical).unwrap_or_default();
    hex_sha256(&bytes)
}

/// Lowercase hex SHA-256 of a byte slice (used only for the audited spec digest, never a secret).
fn hex_sha256(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

#[cfg(test)]
mod tests;

/// Stable kind label for audit metadata (kept private to the module).
trait DestinationKindName {
    fn kind_name(&self) -> &'static str;
}

impl DestinationKindName for MirrorDestination {
    fn kind_name(&self) -> &'static str {
        match self.kind {
            MirrorDestinationKind::ManagedArchive { .. } => "managed_archive",
            MirrorDestinationKind::ApprovedCollector { .. } => "approved_collector",
        }
    }
}

trait CaptureLevelLabel {
    fn capture_level_name(&self) -> &'static str;
}

impl CaptureLevelLabel for hydra_domain::mirroring::MirrorPolicySpec {
    fn capture_level_name(&self) -> &'static str {
        match self.capture_level {
            hydra_domain::mirroring::MirrorCaptureLevel::MetadataOnly => "metadata_only",
            hydra_domain::mirroring::MirrorCaptureLevel::Preview => "preview",
            hydra_domain::mirroring::MirrorCaptureLevel::FullFrame => "full_frame",
        }
    }
}
