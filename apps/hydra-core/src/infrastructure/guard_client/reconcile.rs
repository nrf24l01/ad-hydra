//! Guard control-plane reconcile loop.
//!
//! The loop is idempotent and revision-aware:
//!
//! * desired-guard-revision is the snapshot Core stores;
//! * applied-guard-revision is what the Guard's own `GetStatus` reports;
//! * a snapshot is applied only when the two differ;
//! * a rejected apply records a structured error and keeps the last applied revision, never
//!   inventing success;
//! * an absent socket is "not installed" and is retried with bounded backoff.

use super::{GuardCaptureAck, guard_request};
use crate::infrastructure::backends::{self, RecordedOutcome};
use crate::modules::mirroring::repository::SentPolicy;
use crate::modules::services::Control;
use hydra_domain::BackendKind;
use hydra_wire::hydra::guard::v1 as guard;
use std::{
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio_util::sync::CancellationToken;

/// What one reconcile tick observed, for status and tests.
///
/// `status` is the Guard's own message when it was reachable, so the view can show its capture
/// counters, attachments and TCX probe result without a second round trip.
#[derive(Clone, Debug, Default)]
pub struct GuardTick {
    pub connected: bool,
    pub desired_revision: u64,
    pub applied_revision: u64,
    pub applied_snapshot: bool,
    pub error: Option<String>,
    pub status: Option<guard::GuardStatus>,
}

/// Supervise the Guard connection until shutdown.
///
/// Never returns an error: an unreachable Guard is a reported degraded state, not a control-plane
/// failure.
pub async fn reconcile(
    socket: PathBuf,
    view: Arc<tokio::sync::RwLock<crate::api::GuardView>>,
    shutdown: CancellationToken,
    control: Control,
    mirroring: crate::modules::mirroring::Mirroring,
) {
    let mut tick = tokio::time::interval(Duration::from_secs(2));
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => return,
            _ = tick.tick() => {
                let outcome = tick_once(&socket, &control).await;
                let mut current = view.write().await;
                current.record(outcome);
                drop(current);
                // Mirror configuration is applied after services so a service is never observed
                // before its mirror policy exists. A mirror apply failure is recorded in history
                // and never blocks service reconcile.
                let _ = apply_mirror(&socket, &mirroring).await;
            }
            _ = control.changed.notified() => {
                // A desired change retries immediately instead of waiting for the next tick, so a
                // just-configured Guard service is not paused behind a 2 s timer.
                let outcome = tick_once(&socket, &control).await;
                let mut current = view.write().await;
                current.record(outcome);
                drop(current);
                let _ = apply_mirror(&socket, &mirroring).await;
            }
        }
    }
}

/// Reconcile the desired mirror snapshot to the Guard, if the Guard is reachable.
///
/// The sent snapshot's global revision and exact membership are captured here and carried to the
/// acknowledgement, so Core records applied state for **exactly what was transmitted** — never a
/// recomputed current snapshot (review C2). Core never claims the Guard applied anything it did not.
pub async fn apply_mirror(
    socket: &std::path::Path,
    mirroring: &crate::modules::mirroring::Mirroring,
) -> anyhow::Result<()> {
    // `snapshot.revision` is the global revision of *exactly* these rows (one read transaction,
    // review I1). It is the sole identity used for the send, the needs-apply decision and the
    // acknowledgement — there is no second, later revision read that could stamp a newer number on
    // older content.
    let (snapshot, omitted) = match mirroring.snapshot_with_omitted().await {
        Ok(pair) => pair,
        Err(error) => {
            // A genuinely unsupported/invalid configuration is an explicit rejection, not a Guard
            // failure: no RPC is sent. Record a sanitized status row keyed by the *known* desired
            // revision (never a fabricated 0) so the operator can correlate it.
            record_snapshot_error(mirroring, &error).await;
            return Ok(());
        }
    };
    let channel = match super::connect(socket).await {
        Ok(channel) => channel,
        Err(_) => return Ok(()), // Guard not installed / not reachable: nothing to apply.
    };
    let status = match super::status(channel.clone()).await {
        Ok(status) => status,
        Err(_) => return Ok(()),
    };
    // A running Guard upgraded from the old scheme can hold a higher applied revision (review I2).
    // Advance Core's desired revision once so the next send is a full current-config snapshot the
    // Guard accepts, then re-read the atomic snapshot so revision and content stay consistent.
    let (snapshot, omitted) = if status.applied_mirror_revision > snapshot.revision {
        mirroring
            .adopt_guard_applied(status.applied_mirror_revision)
            .await?;
        match mirroring.snapshot_with_omitted().await {
            Ok(pair) => pair,
            Err(error) => {
                record_snapshot_error(mirroring, &error).await;
                return Ok(());
            }
        }
    } else {
        (snapshot, omitted)
    };
    let revision = snapshot.revision;
    // The global revision only advances on a real mutation, so "already at this revision" is a
    // stable no-op: no per-tick churn (fixes the empty-config churn, review m2).
    if !needs_apply(status.applied_mirror_revision, revision) {
        return Ok(());
    }
    // While an apply is pending, surface any recognized allowlist suspension explicitly (sanitized),
    // deduped by revision+code so a persistent suspension does not flood history (review B3). It sits
    // after the needs_apply gate so a successful clearing is never contradicted by a later "not
    // applied" row, and it is skipped entirely when the Guard is unreachable (early return above).
    if let Ok(suspended) = mirroring.suspended_policy_ids().await
        && !suspended.is_empty()
    {
        let _ = mirroring
            .record_suspension_status(revision, &suspended)
            .await;
    }
    // The exact membership transmitted, captured from the same atomic snapshot.
    let sent = capture_send(&snapshot);
    let result = super::apply_mirror(
        channel,
        revision,
        snapshot,
        crate::infrastructure::capture_consumer::system_actor(),
        uuid::Uuid::new_v4().to_string(),
    )
    .await;
    match result {
        Ok(result) => {
            // Only an acknowledgement of the *exact* revision we sent marks the sent membership
            // applied. A mismatch is recorded honestly as not-applied, never as success.
            let acked_exact = result.applied && result.applied_revision == revision;
            let (code, message) = if result.applied && !acked_exact {
                (
                    "mirror_ack_revision_mismatch".to_owned(),
                    format!(
                        "guard acknowledged revision {} but {} was sent",
                        result.applied_revision, revision
                    ),
                )
            } else {
                (result.error_code, result.error_message)
            };
            mirroring
                .record_apply_result(revision, sent, omitted, acked_exact, code, message)
                .await?;
        }
        Err(error) => {
            tracing::debug!(%error, "mirror apply request failed");
            mirroring
                .record_apply_result(
                    revision,
                    sent,
                    omitted,
                    false,
                    "mirror_apply_failed".into(),
                    "guard apply request failed".into(),
                )
                .await?;
        }
    }
    Ok(())
}

/// Whether a mirror apply is needed: the Guard's applied revision differs from Core's desired.
///
/// A pure helper so the no-churn decision (review m2/R9) is unit-testable without a Guard.
pub fn needs_apply(guard_applied: u64, desired: u64) -> bool {
    guard_applied != desired
}

/// The exact membership a snapshot would transmit to the Guard: each emitted policy's id and the
/// `desired_revision` token it carries. This is the production capture step used by `apply_mirror`,
/// extracted so the send/ACK membership can be tested without a Guard socket (review §5).
pub fn capture_send(snapshot: &hydra_domain::mirroring::MirrorSnapshot) -> Vec<SentPolicy> {
    snapshot
        .policies
        .iter()
        .map(|policy| SentPolicy {
            id: policy.id.clone(),
            desired_revision: policy.desired_revision,
        })
        .collect()
}

/// Record a sanitized status row for a snapshot that could not be built, keyed by the desired
/// revision (read best-effort; falls back to 0 only if even that read fails).
async fn record_snapshot_error(
    mirroring: &crate::modules::mirroring::Mirroring,
    error: &crate::modules::mirroring::Error,
) {
    let revision = mirroring.revision().await.map(|r| r.desired).unwrap_or(0);
    let (code, message) = sanitize_snapshot_error(error);
    let _ = mirroring
        .record_apply_result(revision, Vec::new(), Vec::new(), false, code, message)
        .await;
}

/// Map a snapshot validation error to a stable code + bounded, secret-free message.
fn sanitize_snapshot_error(error: &crate::modules::mirroring::Error) -> (String, String) {
    match error {
        crate::modules::mirroring::Error::Invalid(invalid) => {
            (invalid.code.as_str().to_owned(), invalid.message.clone())
        }
        _ => (
            "invalid_mirror_snapshot".to_owned(),
            "stored mirror configuration is invalid".to_owned(),
        ),
    }
}

/// One reconcile attempt. Public so the app and tests share exactly one code path.
pub async fn tick_once(socket: &std::path::Path, control: &Control) -> GuardTick {
    let desired = match control.desired().await {
        Ok(desired) => desired,
        Err(error) => {
            return GuardTick {
                error: Some(format!("read desired snapshot: {error}")),
                ..Default::default()
            };
        }
    };
    let desired_revision = desired.services.revision;
    // A snapshot with no guard-backed service still needs to tell a *running* Guard to apply
    // nothing, but an absent Guard must not be invented. `guard_request` is empty in that case and
    // the Guard will accept it as a no-op apply.
    let has_guard_services = !guard_request(&desired.services).services.is_empty();
    let channel = match super::connect(socket).await {
        Ok(channel) => channel,
        Err(error) => {
            let outcome = if has_guard_services {
                // A configured Guard service with no reachable Guard is unavailable, never applied.
                backends::record_desired_failure(
                    &control.db,
                    BackendKind::Guard,
                    desired_revision,
                    "guard backend is not connected",
                )
                .await
            } else {
                // No Guard service is configured: leave the row absent rather than inventing one.
                RecordedOutcome::default()
            };
            return GuardTick {
                connected: false,
                desired_revision,
                applied_revision: outcome.applied_revision,
                error: Some(format!("guard backend is not connected: {error}")),
                ..Default::default()
            };
        }
    };
    let status = match super::status(channel.clone()).await {
        Ok(status) => status,
        Err(error) => {
            let error = format!("guard status failed: {error}");
            if has_guard_services {
                let _ = backends::record_desired_failure(
                    &control.db,
                    BackendKind::Guard,
                    desired_revision,
                    &error,
                )
                .await;
            }
            return GuardTick {
                connected: false,
                desired_revision,
                error: Some(error),
                ..Default::default()
            };
        }
    };
    let applied_revision = status.applied_services_revision;
    let program_error = super::programs::sync(control, channel.clone(), &status)
        .await
        .err()
        .map(|e| format!("Python program sync: {e}"));
    // The Guard's own rule-hit attribution feeds the Filters "Hits" column;
    // nothing else advances `control_attribution` now. Fold on EVERY tick with
    // a live status — steady state included — so hits accrued between config
    // edits are persisted, not only those around an apply. `observe_counters`
    // no-ops when the epoch and counts are unchanged, so this is cheap.
    if !status.rule_hits.is_empty() {
        let _ = control
            .observe_counters(status.epoch_id.clone(), status.rule_hits.clone())
            .await;
    }
    // A Guard that already applied this desired revision is not re-applied: the loop is
    // idempotent and a re-apply would churn its revision and last-known-good state.
    if applied_revision >= desired_revision {
        // Services are current, but a filter-only change bumps the rule revision
        // without touching services; push rules when the Guard's applied rule
        // revision lags. Same-revision applies short-circuit on the Guard.
        let rules_error = if status.applied_rules_revision < desired.rules.revision {
            match super::apply_rule_snapshot(
                channel.clone(),
                &desired.rules,
                &desired.services,
                crate::infrastructure::capture_consumer::system_actor(),
                uuid::Uuid::new_v4().to_string(),
            )
            .await
            {
                Ok(result) if result.applied => None,
                Ok(result) => Some(if result.error_code.is_empty() {
                    "guard rule apply rejected".to_string()
                } else {
                    format!(
                        "guard rule apply rejected: {}: {}",
                        result.error_code, result.error_message
                    )
                }),
                Err(error) => Some(format!("guard rule apply failed: {error}")),
            }
        } else {
            None
        };
        let _ = backends::record_connected(
            &control.db,
            BackendKind::Guard,
            desired_revision,
            applied_revision,
        )
        .await;
        // The steady-state Guard is the shared ACK too: its applied revisions
        // (both current) advance the control-plane columns the list reads.
        let _ = control
            .ack_revisions(
                Some(applied_revision),
                Some(status.applied_rules_revision),
                rules_error.clone(),
            )
            .await;
        return GuardTick {
            connected: true,
            desired_revision,
            applied_revision,
            applied_snapshot: false,
            error: rules_error
                .or(program_error)
                .or_else(|| (!status.last_error.is_empty()).then(|| status.last_error.clone())),
            status: Some(status),
        };
    }
    let result = super::apply_services(
        channel.clone(),
        &desired.services,
        crate::infrastructure::capture_consumer::system_actor(),
        uuid::Uuid::new_v4().to_string(),
    )
    .await;
    // Rules apply after services: a rule compile against a not-yet-applied
    // scope would be refused as unknown-service. A rule apply failure is
    // recorded but never rolls back an applied service snapshot.
    let rules_result = if result.as_ref().is_ok_and(|r| r.applied) {
        Some(
            super::apply_rule_snapshot(
                channel,
                &desired.rules,
                &desired.services,
                crate::infrastructure::capture_consumer::system_actor(),
                uuid::Uuid::new_v4().to_string(),
            )
            .await,
        )
    } else {
        None
    };
    match result {
        Ok(result) => {
            let mut error = (!result.applied).then(|| {
                format!(
                    "{}: {}",
                    if result.error_code.is_empty() {
                        "apply_rejected"
                    } else {
                        &result.error_code
                    },
                    result.error_message
                )
            });
            // A rule apply failure is surfaced, never swallowed: the operator
            // must see that a saved filter is not active on the Guard.
            let mut rules_outcome: Option<Option<u64>> = None;
            if let Some(ref rule_result) = rules_result {
                match rule_result {
                    Ok(applied) if applied.applied => {
                        rules_outcome = Some(Some(applied.applied_revision))
                    }
                    Ok(_) => rules_outcome = Some(None),
                    Err(rule_error) => {
                        let failure = format!("guard rule apply failed: {rule_error}");
                        error = Some(match error {
                            Some(existing) => format!("{existing}; {failure}"),
                            None => failure,
                        });
                        rules_outcome = Some(None);
                    }
                }
            }
            error = error.or(program_error);
            let outcome = if result.applied {
                backends::record_applied(
                    &control.db,
                    BackendKind::Guard,
                    result.applied_revision,
                    &status.instance_id,
                )
                .await
            } else {
                backends::record_desired_failure(
                    &control.db,
                    BackendKind::Guard,
                    desired_revision,
                    error.as_deref().unwrap_or("apply rejected"),
                )
                .await
            };
            // The Guard's ACK is the shared ACK in the single-plane product:
            // advance the control-plane applied columns the list projection
            // reads (services from the service ACK, rules from the rule ACK).
            // On any failure nothing advances; the structured error is
            // recorded when it changed.
            let rules_acked = rules_outcome.flatten();
            let services_acked = result
                .applied
                .then_some(result.applied_revision)
                .filter(|_| rules_outcome.as_ref().is_none_or(|acked| acked.is_some()));
            let _ = control
                .ack_revisions(services_acked, rules_acked, error.clone())
                .await;
            GuardTick {
                connected: true,
                desired_revision,
                applied_revision: outcome.applied_revision,
                applied_snapshot: result.applied,
                error: error
                    .or_else(|| (!status.last_error.is_empty()).then(|| status.last_error.clone())),
                status: Some(status),
            }
        }
        Err(error) => {
            let error = format!("guard apply failed: {error}");
            let outcome = backends::record_desired_failure(
                &control.db,
                BackendKind::Guard,
                desired_revision,
                &error,
            )
            .await;
            let _ = control.ack_revisions(None, None, Some(error.clone())).await;
            GuardTick {
                connected: true,
                desired_revision,
                applied_revision: outcome.applied_revision,
                error: Some(error),
                // The apply RPC failed after a successful status; the Guard's last observed status
                // is still useful and honest to show.
                status: None,
                ..Default::default()
            }
        }
    }
}

/// Start the durable Guard capture consumer beside the reconcile loop.
///
/// It runs its own socket, its own `hydra.guard.v1` transport session, its own ack adapter, and
/// its own epoch selection (`capture_epoch_for(Guard)`), resuming from Core's committed Guard
/// cursor.
pub fn spawn_capture_consumer(
    socket: PathBuf,
    traffic: crate::modules::traffic::Traffic,
    shutdown: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            if shutdown.is_cancelled() {
                return;
            }
            match super::connect(&socket).await {
                Ok(channel) => {
                    let consumer =
                        crate::infrastructure::capture_consumer::capture::CaptureConsumer::new(
                            traffic.clone(),
                            Arc::new(super::session::GuardCaptureSession::new(socket.clone())),
                            Arc::new(GuardCaptureAck::new(channel)),
                            shutdown.clone(),
                            crate::infrastructure::capture_consumer::capture::ConsumerConfig::default(),
                        );
                    consumer.run().await;
                }
                Err(error) => {
                    tracing::debug!(%error, "guard capture consumer connect failed; retrying");
                    tokio::select! {
                        _ = shutdown.cancelled() => return,
                        _ = tokio::time::sleep(Duration::from_secs(1)) => {}
                    }
                }
            }
        }
    })
}

/// A tiny clock helper so a tick's timestamp is measured, not inferred from an interval.
pub fn now() -> Instant {
    Instant::now()
}
