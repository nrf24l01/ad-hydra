//! Per-backend registry and routing seams (milestone M1).
//!
//! The registry is the single place that answers "which data plane owns this service" and "what
//! revision has each data plane applied". It exists so that an optional, unavailable backend
//! (Guard) can never mark an unrelated backend (Proxy) failed, and so that Core's control plane
//! keeps per-backend desired/applied state instead of one shared number.
//!
//! Everything here is pure routing plus the one writer per acknowledgement outcome, so the same
//! SQL cannot drift between the HTTP acknowledgement path and this module.

use crate::infrastructure::db::Database;
use hydra_domain::{BackendKind, RuleSnapshot, Service, ServiceSnapshot};
use rusqlite::OptionalExtension;
use std::collections::HashSet;

#[cfg(test)]
mod tests;

/// Desired/applied state of one data plane.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BackendStatus {
    pub kind: BackendKind,
    pub desired_revision: u64,
    pub applied_revision: u64,
    pub connected: bool,
    /// A row exists for this backend. `false` means the backend has never been configured, which
    /// is not the same as "connected and healthy".
    pub configured: bool,
    pub last_error: Option<String>,
}

/// Exhaustive split of a snapshot by the backend that owns each service.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Routing {
    pub proxy: Vec<String>,
    pub guard: Vec<String>,
}

/// Route every service to its backend. This is the seam a future apply loop uses: the Proxy apply
/// takes [`Routing::proxy`], the Guard apply takes [`Routing::guard`], and neither can silently
/// acquire the other's services.
pub fn route(snapshot: &ServiceSnapshot) -> Routing {
    let mut routing = Routing::default();
    for service in &snapshot.services {
        match service.backend_kind() {
            BackendKind::Proxy => routing.proxy.push(service.id.clone()),
            BackendKind::Guard => routing.guard.push(service.id.clone()),
        }
    }
    routing
}

/// Services owned by one backend, in snapshot order.
pub fn services_for(snapshot: &ServiceSnapshot, kind: BackendKind) -> Vec<&Service> {
    snapshot
        .services
        .iter()
        .filter(|service| service.backend_kind() == kind)
        .collect()
}

/// The snapshot as one data plane may see it: same revision, only that backend's services.
///
/// This is the production seam that keeps a Guard service out of the Proxy's request. The revision
/// is preserved so an acknowledgement still names the snapshot it applied.
pub fn snapshot_for(snapshot: &ServiceSnapshot, kind: BackendKind) -> ServiceSnapshot {
    ServiceSnapshot {
        revision: snapshot.revision,
        services: services_for(snapshot, kind).into_iter().cloned().collect(),
    }
}

/// True when every service in the snapshot is proxy-backed, i.e. one Proxy ACK applies the whole
/// snapshot. A mixed snapshot is never fully applied by the Proxy alone.
pub fn is_fully_proxy(snapshot: &ServiceSnapshot) -> bool {
    snapshot
        .services
        .iter()
        .all(|service| service.backend_kind() == BackendKind::Proxy)
}

/// Rules a single data plane may receive: only those whose entire service scope belongs to it.
///
/// A rule that names any service of another backend is excluded whole, because the receiving
/// backend would reject it as an unknown service. Excluding it (rather than sending a partial
/// scope) keeps the rule's semantics intact; it simply stays unapplied until its owning backend is
/// available.
pub fn rules_for(
    rules: &RuleSnapshot,
    snapshot: &ServiceSnapshot,
    kind: BackendKind,
) -> RuleSnapshot {
    let owned: HashSet<&str> = snapshot
        .services
        .iter()
        .filter(|service| service.backend_kind() == kind)
        .map(|service| service.id.as_str())
        .collect();
    RuleSnapshot {
        revision: rules.revision,
        rules: rules
            .rules
            .iter()
            .filter(|rule| rule.service_ids().all(|id| owned.contains(id)))
            .cloned()
            .collect(),
    }
}

/// True when some rule is scoped to a backend other than Proxy, i.e. the Proxy cannot apply the
/// complete rule set on its own.
pub fn has_non_proxy_rule_scope(rules: &RuleSnapshot, snapshot: &ServiceSnapshot) -> bool {
    let kept: HashSet<String> = rules_for(rules, snapshot, BackendKind::Proxy)
        .rules
        .iter()
        .map(|rule| rule.id.clone())
        .collect();
    rules.rules.iter().any(|rule| !kept.contains(&rule.id))
}

/// The one writer for a successful acknowledgement.
///
/// `applied_revision` only ever moves forward and a success clears the last error.
pub(crate) fn record_applied_tx(
    connection: &rusqlite::Connection,
    kind: BackendKind,
    revision: i64,
    now: i64,
) -> anyhow::Result<()> {
    connection.execute(
        "INSERT INTO backend_instances (kind, desired_revision, applied_revision, connected, last_error, updated_ms) \
         VALUES (?1, ?2, ?2, 1, NULL, ?3) \
         ON CONFLICT(kind) DO UPDATE SET \
           applied_revision=MAX(applied_revision, excluded.applied_revision), \
           desired_revision=MAX(desired_revision, excluded.desired_revision), \
           connected=1, last_error=NULL, updated_ms=excluded.updated_ms",
        rusqlite::params![kind.as_str(), revision, now],
    )?;
    Ok(())
}

/// The one writer for a backend-specific failure. It touches only that backend's row.
///
/// A failure means "this backend could not serve revision `desired_revision`". The desired revision
/// therefore advances monotonically (the operator did ask for it), while the applied revision keeps
/// whatever last actually succeeded — a failure never invents or regresses applied state.
pub(crate) fn record_error(
    connection: &rusqlite::Connection,
    kind: BackendKind,
    desired_revision: i64,
    error: &str,
    now: i64,
) -> anyhow::Result<()> {
    connection.execute(
        "INSERT INTO backend_instances (kind, desired_revision, applied_revision, connected, last_error, updated_ms) \
         VALUES (?1, ?2, 0, 0, ?3, ?4) \
         ON CONFLICT(kind) DO UPDATE SET \
           desired_revision=MAX(desired_revision, excluded.desired_revision), \
           connected=0, last_error=excluded.last_error, updated_ms=excluded.updated_ms",
        rusqlite::params![kind.as_str(), desired_revision, error, now],
    )?;
    Ok(())
}

/// The one writer for "this backend cannot serve this revision in this build". The desired revision
/// moves forward; the applied revision is never invented. Used on the synchronous SQL path; the
/// async Guard reconcile uses [`record_desired_failure`] instead.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn record_unavailable(
    connection: &rusqlite::Connection,
    kind: BackendKind,
    desired_revision: i64,
    error: &str,
    now: i64,
) -> anyhow::Result<()> {
    connection.execute(
        "INSERT INTO backend_instances (kind, desired_revision, applied_revision, connected, last_error, updated_ms) \
         VALUES (?1, ?2, 0, 0, ?3, ?4) \
         ON CONFLICT(kind) DO UPDATE SET \
           desired_revision=MAX(desired_revision, excluded.desired_revision), \
           connected=0, last_error=excluded.last_error, updated_ms=excluded.updated_ms",
        rusqlite::params![kind.as_str(), desired_revision, error, now],
    )?;
    Ok(())
}

/// One durable write outcome, carried back to the caller so a status view reports the value that
/// actually committed rather than the value it hoped to write.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RecordedOutcome {
    pub applied_revision: u64,
}

/// Record a successful Guard acknowledgement: desired and applied advance together, the backend is
/// connected, and the last error clears. Only a Guard's own accepted apply produces this — an
/// absent Guard never does.
pub async fn record_applied(
    db: &Database,
    kind: BackendKind,
    revision: u64,
    instance_id: &str,
) -> RecordedOutcome {
    let instance = instance_id.chars().take(128).collect::<String>();
    let revision_i64 = revision.min(i64::MAX as u64) as i64;
    let result = db
        .run(move |db| {
            let tx = db.transaction()?;
            record_applied_tx(&tx, kind, revision_i64, crate::modules::auth::now())?;
            // Instance identity is a separate annotation; keep it only for Guard and only when the
            // Guard actually reported one, so an old build never gains a fabricated id.
            if matches!(kind, BackendKind::Guard) && !instance.is_empty() {
                tx.execute(
                    "UPDATE backend_instances SET last_instance_id=?2 WHERE kind=?1",
                    rusqlite::params![kind.as_str(), instance],
                )?;
            }
            tx.commit()?;
            Ok(())
        })
        .await;
    match result {
        Ok(()) => RecordedOutcome {
            applied_revision: revision,
        },
        Err(error) => {
            tracing::warn!(%error, "failed to record backend apply");
            RecordedOutcome::default()
        }
    }
}

/// Record a live-but-connected backend at an already-known applied revision (for example a Guard
/// that reports it already applied the desired revision). Never advances applied past what the
/// backend reported.
pub async fn record_connected(
    db: &Database,
    kind: BackendKind,
    desired_revision: u64,
    applied_revision: u64,
) -> RecordedOutcome {
    let desired = desired_revision.min(i64::MAX as u64) as i64;
    let applied = applied_revision.min(i64::MAX as u64) as i64;
    let result = db
        .run(move |db| {
            db.execute(
                "INSERT INTO backend_instances (kind, desired_revision, applied_revision, connected, last_error, updated_ms) \
                 VALUES (?1, ?2, ?3, 1, NULL, ?4) \
                 ON CONFLICT(kind) DO UPDATE SET \
                   desired_revision=MAX(desired_revision, excluded.desired_revision), \
                   applied_revision=MAX(applied_revision, excluded.applied_revision), \
                   connected=1, last_error=NULL, updated_ms=excluded.updated_ms",
                rusqlite::params![kind.as_str(), desired, applied, crate::modules::auth::now()],
            )?;
            Ok(())
        })
        .await;
    match result {
        Ok(()) => RecordedOutcome { applied_revision },
        Err(error) => {
            tracing::warn!(%error, "failed to record backend connection");
            RecordedOutcome::default()
        }
    }
}

/// Record that a configured backend could not serve the desired revision. The desired revision
/// advances (the operator asked for it); the applied revision keeps the last real success and is
/// never invented.
pub async fn record_desired_failure(
    db: &Database,
    kind: BackendKind,
    desired_revision: u64,
    error: &str,
) -> RecordedOutcome {
    let desired = desired_revision.min(i64::MAX as u64) as i64;
    let error = error.chars().take(2048).collect::<String>();
    let result = db
        .run(move |db| {
            record_error(db, kind, desired, &error, crate::modules::auth::now())?;
            let applied: Option<i64> = db
                .query_row(
                    "SELECT applied_revision FROM backend_instances WHERE kind=?1",
                    [kind.as_str()],
                    |row| row.get::<_, i64>(0),
                )
                .optional()?;
            Ok(applied.unwrap_or(0))
        })
        .await;
    match result {
        Ok(applied) => RecordedOutcome {
            applied_revision: u64::try_from(applied).unwrap_or(0),
        },
        Err(error) => {
            tracing::warn!(%error, "failed to record backend failure");
            RecordedOutcome::default()
        }
    }
}

pub struct Registry {
    db: Database,
}

impl Registry {
    /// Open the registry, adding its migration on an existing installation.
    pub async fn new(db: Database) -> anyhow::Result<Self> {
        db.migrate(
            30,
            include_str!("../../../../../migrations/0030_backend_instances.sql"),
        )
        .await?;
        db.migrate(
            33,
            include_str!("../../../../../migrations/0033_backend_instance_identity.sql"),
        )
        .await?;
        Ok(Self { db })
    }

    /// Open the registry on an already-migrated database, for a hot path that must not run DDL.
    pub fn attach(db: Database) -> Self {
        Self { db }
    }

    /// Per-backend status. Only backends with a row are returned, so an installation without Guard
    /// reports Proxy alone instead of inventing a connected Guard.
    pub async fn status(&self) -> anyhow::Result<Vec<BackendStatus>> {
        self.db
            .run(|db| {
                let mut statement = db.prepare(
                    "SELECT kind, desired_revision, applied_revision, connected, last_error \
                     FROM backend_instances ORDER BY kind",
                )?;
                let rows = statement.query_map([], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, bool>(3)?,
                        row.get::<_, Option<String>>(4)?,
                    ))
                })?;
                let mut status = Vec::new();
                for row in rows {
                    let (kind, desired, applied, connected, last_error) = row?;
                    let kind = match kind.as_str() {
                        "proxy" => BackendKind::Proxy,
                        "guard" => BackendKind::Guard,
                        other => anyhow::bail!("unknown backend kind {other}"),
                    };
                    status.push(BackendStatus {
                        kind,
                        desired_revision: u64::try_from(desired).unwrap_or(0),
                        applied_revision: u64::try_from(applied).unwrap_or(0),
                        connected,
                        configured: true,
                        last_error,
                    });
                }
                Ok(status)
            })
            .await
    }
}
