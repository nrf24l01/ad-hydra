//! Mirror policy/destination persistence.
//!
//! SQL only: no HTTP, no gRPC. The service layer above owns validation and the Guard apply; this
//! module owns the durable mutation, the audit row **and** the global snapshot revision, all in one
//! SQLite transaction so a state change and its audit commit (or roll back) together and every
//! snapshot-affecting change advances a single monotonic revision (Core review C1/C2/M6).
//!
//! The stored `spec_json` is the validated [`MirrorPolicySpec`] (the pure domain model); actor
//! columns are written from the authenticated actor, never from request input. A destination
//! `target_id` is a managed archive UUID or an approved collector id, never a filesystem path or a
//! caller-supplied endpoint.

use crate::infrastructure::db::Database;
use hydra_domain::mirroring::{
    MirrorActor, MirrorActorKind, MirrorDestination, MirrorDestinationKind, MirrorPolicy,
    MirrorPolicySpec, MirrorSnapshot,
};
use rusqlite::{OptionalExtension, Row, Transaction, params};
use serde::Serialize;

/// A destination as stored, before actor reconstruction.
struct DestinationRow {
    id: String,
    name: String,
    kind: String,
    target_id: String,
    enabled: bool,
    credential_ref: Option<String>,
    created_by: String,
    created_by_kind: String,
    created_at_ms: i64,
    updated_at_ms: i64,
}

fn actor(kind: &str, id: &str) -> MirrorActor {
    let kind = match kind {
        "local_cli" => MirrorActorKind::LocalCli,
        "system" => MirrorActorKind::System,
        _ => MirrorActorKind::User,
    };
    MirrorActor {
        kind,
        id: id.to_owned(),
    }
}

impl DestinationRow {
    fn into_domain(self) -> anyhow::Result<MirrorDestination> {
        let kind = match self.kind.as_str() {
            "managed_archive" => MirrorDestinationKind::ManagedArchive {
                archive_id: self.target_id,
            },
            "approved_collector" => MirrorDestinationKind::ApprovedCollector {
                collector_id: self.target_id,
            },
            other => anyhow::bail!("unknown mirror destination kind {other}"),
        };
        let credential_ref = self
            .credential_ref
            .map(|value| hydra_domain::mirroring::MirrorCredentialRef::parse(&value))
            .transpose()
            .map_err(|error| anyhow::anyhow!("stored credential reference is invalid: {error}"))?;
        Ok(MirrorDestination {
            id: self.id,
            name: self.name,
            kind,
            enabled: self.enabled,
            credential_ref,
            // The domain destination has a single `owner`; it is the creator, while the updated_by
            // columns remain the persisted audit provenance.
            owner: actor(self.created_by_kind.as_str(), self.created_by.as_str()),
            created_at_ms: u64::try_from(self.created_at_ms).unwrap_or(0),
            updated_at_ms: u64::try_from(self.updated_at_ms).unwrap_or(0),
        })
    }
}

/// A policy as stored, before actor/spec reconstruction.
struct PolicyRow {
    id: String,
    name: String,
    spec_json: String,
    desired_revision: i64,
    applied_revision: Option<i64>,
    raw_content_approved: bool,
    created_by: String,
    created_by_kind: String,
    updated_by: String,
    updated_by_kind: String,
    created_at_ms: i64,
    updated_at_ms: i64,
}

impl PolicyRow {
    fn into_domain(self) -> anyhow::Result<MirrorPolicy> {
        let mut spec: MirrorPolicySpec = serde_json::from_str(&self.spec_json)?;
        // The dedicated `name` column is the canonical display name; keep the spec in sync.
        spec.name = self.name;
        Ok(MirrorPolicy {
            id: self.id,
            spec,
            desired_revision: u64::try_from(self.desired_revision).unwrap_or(0),
            applied_revision: self
                .applied_revision
                .and_then(|value| u64::try_from(value).ok()),
            raw_content_approved: self.raw_content_approved,
            created_by: actor(&self.created_by_kind, &self.created_by),
            updated_by: actor(&self.updated_by_kind, &self.updated_by),
            created_at_ms: u64::try_from(self.created_at_ms).unwrap_or(0),
            updated_at_ms: u64::try_from(self.updated_at_ms).unwrap_or(0),
        })
    }
}

fn destination_from_row(row: &Row<'_>) -> rusqlite::Result<DestinationRow> {
    Ok(DestinationRow {
        id: row.get(0)?,
        name: row.get(1)?,
        kind: row.get(2)?,
        target_id: row.get(3)?,
        enabled: row.get(4)?,
        credential_ref: row.get(5)?,
        created_by: row.get(6)?,
        created_by_kind: row.get(7)?,
        created_at_ms: row.get(8)?,
        updated_at_ms: row.get(9)?,
    })
}

fn policy_from_row(row: &Row<'_>) -> rusqlite::Result<PolicyRow> {
    Ok(PolicyRow {
        id: row.get(0)?,
        name: row.get(1)?,
        // Column 2 is `enabled`, 3 is destination_id; both are denormalised into the policy and
        // validated there. `enabled` is mirrored into the column too so the status query is cheap.
        spec_json: row.get(4)?,
        desired_revision: row.get(5)?,
        applied_revision: row.get(6)?,
        raw_content_approved: row.get(7)?,
        created_by: row.get(8)?,
        created_by_kind: row.get(9)?,
        updated_by: row.get(10)?,
        updated_by_kind: row.get(11)?,
        created_at_ms: row.get(12)?,
        updated_at_ms: row.get(13)?,
    })
}

const DESTINATION_COLUMNS: &str = "id,name,kind,target_id,enabled,credential_ref,created_by,created_by_kind,created_at_ms,updated_at_ms";
/// Write-only updater provenance columns (audited separately; not part of the read model).
const DESTINATION_WRITE_COLUMNS: &str = "id,name,kind,target_id,enabled,credential_ref,created_by,created_by_kind,updated_by,updated_by_kind,created_at_ms,updated_at_ms";
const POLICY_COLUMNS: &str = "id,name,enabled,destination_id,spec_json,desired_revision,applied_revision,raw_content_approved,created_by,created_by_kind,updated_by,updated_by_kind,created_at_ms,updated_at_ms";

/// The stored desired/applied revision of the whole mirror configuration.
#[derive(Clone, Copy, Debug, Default, Serialize, PartialEq, Eq)]
pub struct MirrorRevision {
    /// Global monotonic snapshot revision (what is sent to a Guard).
    pub desired: u64,
    /// Last global revision a Guard acknowledged for the exact snapshot it was sent.
    pub applied: u64,
    pub mirror_enabled: bool,
}

/// One audit row to commit inside the same transaction as the state change.
#[derive(Clone, Debug)]
pub struct AuditRecord {
    pub actor: crate::modules::audit::Actor,
    pub action: String,
    pub target: String,
    pub request_id: String,
    pub metadata: serde_json::Value,
}

impl AuditRecord {
    pub fn new(
        actor: crate::modules::audit::Actor,
        action: impl Into<String>,
        target: impl Into<String>,
        request_id: impl Into<String>,
        metadata: serde_json::Value,
    ) -> Self {
        Self {
            actor,
            action: action.into(),
            target: target.into(),
            request_id: request_id.into(),
            metadata,
        }
    }
}

/// One policy exactly as it was sent to a Guard: its id and the `desired_revision` token it carried.
/// An ACK marks applied only for rows still at that token (unchanged since the send).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SentPolicy {
    pub id: String,
    pub desired_revision: u64,
}

/// Outcome of a policy upsert.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyUpsert {
    Applied,
    /// The `expected_revision` CAS did not match the stored revision.
    Conflict,
}

/// Outcome of a destination create/update.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DestinationWrite {
    Applied,
    /// Routing was changed on a destination still referenced by these policies.
    InUse(Vec<String>),
}

/// Outcome of a destination delete.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DestinationDelete {
    Deleted,
    NotFound,
    /// Still referenced by these policies.
    InUse(Vec<String>),
}

/// Advance the global snapshot revision inside `tx` and return the new value.
fn bump_revision(tx: &Transaction<'_>) -> rusqlite::Result<i64> {
    tx.execute(
        "UPDATE mirror_config SET revision=revision+1 WHERE id=1",
        [],
    )?;
    tx.query_row("SELECT revision FROM mirror_config WHERE id=1", [], |row| {
        row.get(0)
    })
}

/// Write the audit row in the same transaction as the mutation (Core review M6).
fn write_audit(tx: &Transaction<'_>, audit: &AuditRecord) -> anyhow::Result<()> {
    crate::modules::audit::append_change(
        tx,
        &audit.actor,
        &audit.action,
        &audit.target,
        &audit.request_id,
        true,
        crate::modules::auth::now(),
        &audit.metadata,
    )
}

fn destination_columns(destination: &MirrorDestination) -> (&'static str, String) {
    match &destination.kind {
        MirrorDestinationKind::ManagedArchive { archive_id } => {
            ("managed_archive", archive_id.clone())
        }
        MirrorDestinationKind::ApprovedCollector { collector_id } => {
            ("approved_collector", collector_id.clone())
        }
    }
}

fn write_destination_row(
    tx: &Transaction<'_>,
    destination: &MirrorDestination,
) -> anyhow::Result<()> {
    let (kind, target_id) = destination_columns(destination);
    let credential_ref = destination
        .credential_ref
        .as_ref()
        .map(|reference| reference.as_str().to_owned());
    tx.execute(
        &format!(
            "INSERT INTO mirror_destinations({DESTINATION_WRITE_COLUMNS}) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12) \
             ON CONFLICT(id) DO UPDATE SET name=excluded.name,kind=excluded.kind,target_id=excluded.target_id,enabled=excluded.enabled,credential_ref=excluded.credential_ref,updated_by=excluded.updated_by,updated_by_kind=excluded.updated_by_kind,updated_at_ms=excluded.updated_at_ms"
        ),
        params![
            destination.id,
            destination.name,
            kind,
            target_id,
            destination.enabled,
            credential_ref,
            destination.owner.id,
            destination.owner.kind.as_str(),
            destination.owner.id,
            destination.owner.kind.as_str(),
            destination.created_at_ms as i64,
            destination.updated_at_ms as i64,
        ],
    )?;
    Ok(())
}

fn referencing_policy_ids(
    tx: &Transaction<'_>,
    destination_id: &str,
) -> rusqlite::Result<Vec<String>> {
    let mut statement =
        tx.prepare("SELECT id FROM mirror_policies WHERE destination_id=?1 ORDER BY id")?;
    let ids = statement
        .query_map([destination_id], |row| row.get::<_, String>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(ids)
}

pub struct Repository {
    db: Database,
}

impl Repository {
    pub async fn open(db: Database) -> anyhow::Result<Self> {
        // Mirroring schema depends on nothing else, so it migrates on open.
        db.migrate(
            32,
            include_str!("../../../../../migrations/0032_mirroring.sql"),
        )
        .await?;
        // Global monotonic snapshot revision (review C1/C2). A separate migration so an existing
        // 0032 database gains the counter without re-running the policy schema.
        db.migrate(
            34,
            include_str!("../../../../../migrations/0034_mirror_config_revision.sql"),
        )
        .await?;
        Ok(Self { db })
    }

    /// Reconcile the operator allowlist digest (review I3).
    ///
    /// A changed allowlist is a snapshot-affecting change: if the configured digest differs from the
    /// stored one, bump the global revision and store the new digest **in one transaction**, so a
    /// narrowed/widened allowlist is pushed to a running Guard instead of silently lingering. Called
    /// once at startup after the allowlist is validated. Idempotent: an unchanged digest is a no-op.
    pub async fn reconcile_allowlist(&self, digest: String) -> anyhow::Result<()> {
        let digest = digest.chars().take(64).collect::<String>();
        self.db
            .run(move |db| {
                let tx = db.transaction()?;
                let stored: String = tx.query_row(
                    "SELECT allowlist_sha256 FROM mirror_config WHERE id=1",
                    [],
                    |row| row.get(0),
                )?;
                if stored != digest {
                    tx.execute(
                        "UPDATE mirror_config SET allowlist_sha256=?1 WHERE id=1",
                        [&digest],
                    )?;
                    let revision = bump_revision(&tx)?;
                    // A system (not user) audit row: an operator allowlist change moved the global
                    // revision. No fake JWT actor; no secret (digest only).
                    let audit = AuditRecord::new(
                        crate::modules::audit::Actor {
                            kind: "system".into(),
                            id: "mirror-allowlist".into(),
                        },
                        "mirror.config.system_adjust",
                        "mirror_config",
                        "startup",
                        serde_json::json!({
                            "change": "allowlist_digest",
                            "allowlist_sha256": digest,
                            "global_revision": revision,
                        }),
                    );
                    write_audit(&tx, &audit)?;
                }
                tx.commit()?;
                Ok(())
            })
            .await
    }

    /// Ensure the local desired revision is strictly greater than a Guard-reported applied revision.
    ///
    /// A running Guard upgraded from the old per-policy scheme can hold `applied = k` above the
    /// freshly seeded counter (review I2). Rather than resending a lower revision the Guard would
    /// reject, advance Core's desired revision to `k + 1` **transactionally** so the next send is a
    /// full current-config snapshot the Guard accepts. This trusts only the Guard's own report over
    /// the protected UDS, never an arbitrary network peer, and is idempotent when already ahead.
    pub async fn adopt_guard_applied(&self, guard_applied: u64) -> anyhow::Result<u64> {
        let target = guard_applied.saturating_add(1);
        self.db
            .run(move |db| {
                let tx = db.transaction()?;
                let current: i64 =
                    tx.query_row("SELECT revision FROM mirror_config WHERE id=1", [], |row| {
                        row.get(0)
                    })?;
                let current = u64::try_from(current).unwrap_or(1);
                if target > current {
                    let target = target.min(i64::MAX as u64) as i64;
                    tx.execute("UPDATE mirror_config SET revision=?1 WHERE id=1", [target])?;
                    tx.commit()?;
                    Ok(target as u64)
                } else {
                    tx.rollback()?;
                    Ok(current)
                }
            })
            .await
    }

    pub async fn list_destinations(&self) -> anyhow::Result<Vec<MirrorDestination>> {
        let rows = self
            .db
            .run(|db| {
                let mut statement = db.prepare(&format!(
                    "SELECT {DESTINATION_COLUMNS} FROM mirror_destinations ORDER BY id"
                ))?;
                let rows = statement
                    .query_map([], destination_from_row)?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(rows)
            })
            .await?;
        rows.into_iter().map(DestinationRow::into_domain).collect()
    }

    pub async fn destination(&self, id: String) -> anyhow::Result<Option<MirrorDestination>> {
        let row = self
            .db
            .run(move |db| {
                Ok(db
                    .query_row(
                        &format!(
                            "SELECT {DESTINATION_COLUMNS} FROM mirror_destinations WHERE id=?1"
                        ),
                        [id],
                        destination_from_row,
                    )
                    .optional()?)
            })
            .await?;
        row.map(DestinationRow::into_domain).transpose()
    }

    /// Create a destination: write the row, advance the global revision and audit, one transaction.
    pub async fn create_destination(
        &self,
        destination: MirrorDestination,
        audit: AuditRecord,
    ) -> anyhow::Result<()> {
        self.db
            .run(move |db| {
                let tx = db.transaction()?;
                write_destination_row(&tx, &destination)?;
                bump_revision(&tx)?;
                write_audit(&tx, &audit)?;
                tx.commit()?;
                Ok(())
            })
            .await
    }

    /// Update a destination. When `routing_changed` (kind/target change or disable) and the
    /// destination is still referenced, the update is refused so unrelated mirroring keeps working
    /// and no policy is silently redirected or disabled (review M4).
    pub async fn update_destination(
        &self,
        destination: MirrorDestination,
        routing_changed: bool,
        audit: AuditRecord,
    ) -> anyhow::Result<DestinationWrite> {
        self.db
            .run(move |db| {
                let tx = db.transaction()?;
                if routing_changed {
                    let ids = referencing_policy_ids(&tx, &destination.id)?;
                    if !ids.is_empty() {
                        tx.rollback()?;
                        return Ok(DestinationWrite::InUse(ids));
                    }
                }
                write_destination_row(&tx, &destination)?;
                bump_revision(&tx)?;
                write_audit(&tx, &audit)?;
                tx.commit()?;
                Ok(DestinationWrite::Applied)
            })
            .await
    }

    /// Delete a destination that no policy references; otherwise report the referencing policies.
    pub async fn delete_destination(
        &self,
        id: String,
        audit: AuditRecord,
    ) -> anyhow::Result<DestinationDelete> {
        self.db
            .run(move |db| {
                let tx = db.transaction()?;
                let exists: i64 = tx.query_row(
                    "SELECT COUNT(*) FROM mirror_destinations WHERE id=?1",
                    [&id],
                    |row| row.get(0),
                )?;
                if exists == 0 {
                    tx.rollback()?;
                    return Ok(DestinationDelete::NotFound);
                }
                let ids = referencing_policy_ids(&tx, &id)?;
                if !ids.is_empty() {
                    tx.rollback()?;
                    return Ok(DestinationDelete::InUse(ids));
                }
                tx.execute("DELETE FROM mirror_destinations WHERE id=?1", [id])?;
                bump_revision(&tx)?;
                write_audit(&tx, &audit)?;
                tx.commit()?;
                Ok(DestinationDelete::Deleted)
            })
            .await
    }

    pub async fn list_policies(&self) -> anyhow::Result<Vec<MirrorPolicy>> {
        let rows = self
            .db
            .run(|db| {
                let mut statement = db.prepare(&format!(
                    "SELECT {POLICY_COLUMNS} FROM mirror_policies ORDER BY id"
                ))?;
                let rows = statement
                    .query_map([], policy_from_row)?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(rows)
            })
            .await?;
        rows.into_iter().map(PolicyRow::into_domain).collect()
    }

    pub async fn policy(&self, id: String) -> anyhow::Result<Option<MirrorPolicy>> {
        let row = self
            .db
            .run(move |db| {
                Ok(db
                    .query_row(
                        &format!("SELECT {POLICY_COLUMNS} FROM mirror_policies WHERE id=?1"),
                        [id],
                        policy_from_row,
                    )
                    .optional()?)
            })
            .await?;
        row.map(PolicyRow::into_domain).transpose()
    }

    /// Insert or update a policy, advance the global revision and audit, one transaction.
    ///
    /// Two distinct paths (review I4):
    /// * `expected == None` is a **create**: a plain `INSERT`. If the id already exists it fails
    ///   loudly rather than silently overwriting.
    /// * `expected == Some(token)` is an **update/toggle/approve**: a plain `UPDATE ... WHERE id=?1
    ///   AND desired_revision=?token`. It can never insert, so it cannot resurrect a concurrently
    ///   deleted policy; `changed == 0` is a `Conflict` (the row is gone or the token moved).
    ///
    /// `applied_revision` is persisted from the row, so a policy that becomes pending (the service
    /// clears it to `None`) actually loses its stale applied claim (review M1).
    pub async fn upsert_policy(
        &self,
        policy: MirrorPolicy,
        expected: Option<u64>,
        audit: AuditRecord,
    ) -> anyhow::Result<PolicyUpsert> {
        let spec_json = serde_json::to_string(&policy.spec)?;
        anyhow::ensure!(spec_json.len() <= 65536, "mirror spec too large");
        let expected = expected.map(|value| value.min(i64::MAX as u64) as i64);
        self.db
            .run(move |db| {
                let tx = db.transaction()?;
                let changed = match expected {
                    None => tx.execute(
                        &format!(
                            "INSERT INTO mirror_policies({POLICY_COLUMNS}) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)"
                        ),
                        params![
                            policy.id,
                            policy.spec.name,
                            policy.spec.enabled,
                            policy.spec.destination_id,
                            spec_json,
                            policy.desired_revision as i64,
                            policy.applied_revision.map(|r| r as i64),
                            policy.raw_content_approved,
                            policy.created_by.id,
                            policy.created_by.kind.as_str(),
                            policy.updated_by.id,
                            policy.updated_by.kind.as_str(),
                            policy.created_at_ms as i64,
                            policy.updated_at_ms as i64,
                        ],
                    )?,
                    Some(exp) => tx.execute(
                        "UPDATE mirror_policies SET name=?2,enabled=?3,destination_id=?4,spec_json=?5,desired_revision=?6,applied_revision=?7,raw_content_approved=?8,updated_by=?9,updated_by_kind=?10,updated_at_ms=?11 \
                         WHERE id=?1 AND desired_revision=?12",
                        params![
                            policy.id,
                            policy.spec.name,
                            policy.spec.enabled,
                            policy.spec.destination_id,
                            spec_json,
                            policy.desired_revision as i64,
                            policy.applied_revision.map(|r| r as i64),
                            policy.raw_content_approved,
                            policy.updated_by.id,
                            policy.updated_by.kind.as_str(),
                            policy.updated_at_ms as i64,
                            exp,
                        ],
                    )?,
                };
                if changed == 0 {
                    tx.rollback()?;
                    return Ok(PolicyUpsert::Conflict);
                }
                bump_revision(&tx)?;
                write_audit(&tx, &audit)?;
                tx.commit()?;
                Ok(PolicyUpsert::Applied)
            })
            .await
    }

    pub async fn delete_policy(&self, id: String, audit: AuditRecord) -> anyhow::Result<bool> {
        self.db
            .run(move |db| {
                let tx = db.transaction()?;
                let changed = tx.execute("DELETE FROM mirror_policies WHERE id=?1", [id])?;
                if changed == 0 {
                    tx.rollback()?;
                    return Ok(false);
                }
                bump_revision(&tx)?;
                write_audit(&tx, &audit)?;
                tx.commit()?;
                Ok(true)
            })
            .await
    }

    /// Atomically record a raw-content approval decision.
    ///
    /// Never rewrites the stored `spec_json`/`destination_id`, so it cannot resurrect a stale
    /// exposure or destination. The `expected_spec_json` optimistic guard applies the write only if
    /// the spec the caller validated is still stored (a concurrent change yields `None`). The global
    /// revision is bumped so the change reaches the Guard (a revoke becomes a clearing snapshot), and
    /// a revoke clears `applied_revision`.
    pub async fn set_raw_approval(
        &self,
        id: String,
        approved: bool,
        expected_spec_json: String,
        updated_by: MirrorActor,
        now_ms: u64,
        audit: AuditRecord,
    ) -> anyhow::Result<Option<MirrorPolicy>> {
        let actor_id = updated_by.id;
        let actor_kind = updated_by.kind.as_str().to_owned();
        let now = now_ms.min(i64::MAX as u64) as i64;
        let row = self
            .db
            .run(move |db| {
                let tx = db.transaction()?;
                let changed = tx.execute(
                    "UPDATE mirror_policies SET raw_content_approved=?2, \
                       desired_revision=desired_revision+1, \
                       applied_revision=CASE WHEN ?2=0 THEN NULL ELSE applied_revision END, \
                       updated_by=?3, updated_by_kind=?4, updated_at_ms=?5 \
                     WHERE id=?1 AND spec_json=?6",
                    params![id, approved, actor_id, actor_kind, now, expected_spec_json],
                )?;
                if changed == 0 {
                    tx.rollback()?;
                    return Ok(None);
                }
                bump_revision(&tx)?;
                write_audit(&tx, &audit)?;
                let row = tx.query_row(
                    &format!("SELECT {POLICY_COLUMNS} FROM mirror_policies WHERE id=?1"),
                    [&id],
                    policy_from_row,
                )?;
                tx.commit()?;
                Ok(Some(row))
            })
            .await?;
        row.map(PolicyRow::into_domain).transpose()
    }

    /// Record a Guard acknowledgement of an exact sent snapshot.
    ///
    /// Advances the global applied revision (monotonic, never regressing) and marks each sent policy
    /// applied **only if its stored `desired_revision` still equals the token that was sent** — a
    /// policy created/edited/revoked since the send is left untouched, so it is never falsely
    /// reported applied (review C2).
    pub async fn record_applied(
        &self,
        global_revision: u64,
        sent: Vec<SentPolicy>,
        omitted: Vec<SentPolicy>,
    ) -> anyhow::Result<()> {
        let revision = global_revision.min(i64::MAX as u64) as i64;
        self.db
            .run(move |db| {
                let tx = db.transaction()?;
                tx.execute(
                    "UPDATE mirror_config SET applied_revision=MAX(applied_revision,?1) WHERE id=1",
                    [revision],
                )?;
                for policy in &sent {
                    let token = policy.desired_revision.min(i64::MAX as u64) as i64;
                    tx.execute(
                        "UPDATE mirror_policies SET applied_revision=?1 WHERE id=?2 AND desired_revision=?1",
                        params![token, policy.id],
                    )?;
                }
                // A policy that was omitted from the acknowledged snapshot (suspended/pending) must
                // not keep a stale applied claim (review B2). Clear it ONLY when its stored version
                // is still the exact token captured at send — a stale ACK never clears a newer
                // version's applied state, and a concurrent edit/reapprove is not clobbered.
                for policy in &omitted {
                    let token = policy.desired_revision.min(i64::MAX as u64) as i64;
                    tx.execute(
                        "UPDATE mirror_policies SET applied_revision=NULL WHERE id=?1 AND desired_revision=?2",
                        params![policy.id, token],
                    )?;
                }
                tx.commit()?;
                Ok(())
            })
            .await
    }

    /// The most recent bounded status row's `(revision, error_code)`, if any. Used to dedupe the
    /// repeated suspension status row so it does not flood the bounded history every tick (review B3).
    pub async fn latest_status(&self) -> anyhow::Result<Option<(u64, String)>> {
        self.db
            .run(|db| {
                Ok(db
                    .query_row(
                        "SELECT revision,error_code FROM mirror_status_history ORDER BY id DESC LIMIT 1",
                        [],
                        |row| {
                            Ok((
                                u64::try_from(row.get::<_, i64>(0)?).unwrap_or(0),
                                row.get::<_, String>(1)?,
                            ))
                        },
                    )
                    .optional()?)
            })
            .await
    }

    pub async fn revision(&self) -> anyhow::Result<MirrorRevision> {
        self.db
            .run(|db| {
                let (desired, applied): (i64, i64) = db.query_row(
                    "SELECT revision,applied_revision FROM mirror_config WHERE id=1",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )?;
                let enabled: i64 = db.query_row(
                    "SELECT COUNT(*) FROM mirror_policies WHERE enabled=1",
                    [],
                    |row| row.get(0),
                )?;
                Ok(MirrorRevision {
                    desired: u64::try_from(desired).unwrap_or(1),
                    applied: u64::try_from(applied).unwrap_or(0),
                    mirror_enabled: enabled > 0,
                })
            })
            .await
    }

    /// Build the raw snapshot (all policies/destinations + the global revision) in **one** SQLite
    /// read transaction, so `revision` is the revision of exactly those rows (review I1). Validation
    /// and the pending-approval exemption are applied by the service.
    pub async fn snapshot(
        &self,
        allowlist: hydra_domain::mirroring::ApprovedCollectorAllowlist,
    ) -> anyhow::Result<MirrorSnapshot> {
        let (policies, destinations, revision) = self
            .db
            .run(|db| {
                let tx = db.transaction()?;
                let policies = {
                    let mut statement = tx.prepare(&format!(
                        "SELECT {POLICY_COLUMNS} FROM mirror_policies ORDER BY id"
                    ))?;
                    statement
                        .query_map([], policy_from_row)?
                        .collect::<Result<Vec<_>, _>>()?
                };
                let destinations = {
                    let mut statement = tx.prepare(&format!(
                        "SELECT {DESTINATION_COLUMNS} FROM mirror_destinations ORDER BY id"
                    ))?;
                    statement
                        .query_map([], destination_from_row)?
                        .collect::<Result<Vec<_>, _>>()?
                };
                let revision: i64 =
                    tx.query_row("SELECT revision FROM mirror_config WHERE id=1", [], |row| {
                        row.get(0)
                    })?;
                tx.commit()?;
                Ok((policies, destinations, revision))
            })
            .await?;
        let policies = policies
            .into_iter()
            .map(PolicyRow::into_domain)
            .collect::<anyhow::Result<Vec<_>>>()?;
        let destinations = destinations
            .into_iter()
            .map(DestinationRow::into_domain)
            .collect::<anyhow::Result<Vec<_>>>()?;
        Ok(MirrorSnapshot {
            revision: u64::try_from(revision).unwrap_or(1),
            policies,
            destinations,
            allowlist,
        })
    }

    /// Append one bounded applied-status row (retention: the newest 200 are kept).
    pub async fn record_status(
        &self,
        revision: u64,
        applied: bool,
        error_code: String,
        error_message: String,
    ) -> anyhow::Result<()> {
        let at_ms = crate::modules::auth::now();
        self.db
            .run(move |db| {
                let tx = db.transaction()?;
                tx.execute(
                    "INSERT INTO mirror_status_history(revision,applied,error_code,error_message,at_ms) VALUES(?1,?2,?3,?4,?5)",
                    params![
                        revision.min(i64::MAX as u64) as i64,
                        applied,
                        error_code.chars().take(64).collect::<String>(),
                        error_message.chars().take(512).collect::<String>(),
                        at_ms,
                    ],
                )?;
                tx.execute(
                    "DELETE FROM mirror_status_history WHERE id NOT IN (SELECT id FROM mirror_status_history ORDER BY id DESC LIMIT 200)",
                    [],
                )?;
                tx.commit()?;
                Ok(())
            })
            .await
    }

    /// Bounded status history, newest first.
    pub async fn status_history(&self, limit: u32) -> anyhow::Result<Vec<StatusEntry>> {
        let limit = i64::from(limit.clamp(1, 200));
        self.db
            .run(move |db| {
                let mut statement = db.prepare(
                    "SELECT revision,applied,error_code,error_message,at_ms FROM mirror_status_history ORDER BY id DESC LIMIT ?1",
                )?;
                let rows = statement
                    .query_map([limit], |row| {
                        Ok(StatusEntry {
                            revision: u64::try_from(row.get::<_, i64>(0)?).unwrap_or(0),
                            applied: row.get(1)?,
                            error_code: row.get(2)?,
                            error_message: row.get(3)?,
                            at_ms: row.get(4)?,
                        })
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(rows)
            })
            .await
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct StatusEntry {
    pub revision: u64,
    pub applied: bool,
    pub error_code: String,
    pub error_message: String,
    pub at_ms: i64,
}
