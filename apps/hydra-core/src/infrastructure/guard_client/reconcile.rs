//! Guard control-plane reconcile loop.
//!
//! The loop is idempotent and revision-aware:
//!
//! * desired-guard-revision is the snapshot Core stores;
//! * the apply gate is the Guard's own **apply acknowledgement**, not its later status polls:
//!   once the Guard acks applying the desired revision, Core sends no further applies at that
//!   revision until configuration changes, the flag pattern changes, or the connection is
//!   re-established;
//! * a configuration change (revision bump) and a flag-pattern change (unchanged revision)
//!   each send exactly one apply, then stop;
//! * a re-established connection after a disconnect sends exactly one resync apply;
//! * a failed or not-applied apply is retried with bounded exponential backoff — never once
//!   per tick, never a hot loop;
//! * an unreachable Guard is "not installed" (reported degraded, retried per tick) and a
//!   rejected apply records a structured error, never inventing success.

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
    /// True only when this tick actually attempted the services apply RPC. A steady-state
    /// tick (or a skipped apply) reports `false` so the loop never mistakes "nothing to do"
    /// for "apply failed".
    pub apply_attempted: bool,
    pub error: Option<String>,
    pub status: Option<guard::GuardStatus>,
}

/// Whether this reconcile tick may send a services apply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApplyDecision {
    /// Converged or backing off: never send a services apply this tick.
    Skip,
    /// Send a services apply only when the Guard's reported applied revision differs
    /// from Core's desired revision.
    Gate,
    /// Send a services apply even at an unchanged revision (flag-pattern change or
    /// post-disconnect resync).
    Force,
}

/// Live shared handle to the one system flag pattern (relay substitution).
/// Saving Settings updates it, which wakes the reconcile loop so the pattern
/// is pushed to Guard immediately — at an unchanged services revision.
pub type FlagPatternHandle = Arc<tokio::sync::watch::Receiver<Option<String>>>;

/// Create the shared flag-pattern channel (app wiring).
pub fn flag_pattern_channel(
    initial: Option<String>,
) -> (
    Arc<tokio::sync::watch::Sender<Option<String>>>,
    FlagPatternHandle,
) {
    let (sender, receiver) = tokio::sync::watch::channel(initial);
    (Arc::new(sender), Arc::new(receiver))
}

/// Tunable timings for the reconcile loop (production defaults; tests shrink them).
#[derive(Clone, Copy, Debug)]
pub struct ReconcileConfig {
    /// Steady-state status tick interval.
    pub tick: Duration,
    /// First retry delay after a failed apply attempt.
    pub backoff_initial: Duration,
    /// Upper bound on the retry delay: a failing apply is retried with bounded
    /// backoff, never as a hot loop.
    pub backoff_max: Duration,
    /// Minimum spacing between mirror-apply attempts after a mirror
    /// rejection (e.g. `mirror_unavailable`): the Guard mirror engine is
    /// often unavailable by configuration, and a per-tick retry would churn
    /// history and Guard RPCs forever.
    pub mirror_retry: Duration,
}

impl Default for ReconcileConfig {
    fn default() -> Self {
        Self {
            tick: Duration::from_secs(2),
            backoff_initial: Duration::from_secs(2),
            backoff_max: Duration::from_secs(30),
            mirror_retry: Duration::from_secs(60),
        }
    }
}

/// The retry delay after the nth failed apply attempt: exponential from
/// `backoff_initial`, capped at `backoff_max`. A pure helper so the bounded-backoff
/// contract is unit-testable.
pub fn backoff_delay(config: &ReconcileConfig, attempts: u32) -> Duration {
    let shift = attempts.saturating_sub(1).min(16);
    config
        .backoff_initial
        .checked_mul(1u32 << shift)
        .unwrap_or(config.backoff_max)
        .min(config.backoff_max)
}

/// What one mirror-apply attempt did, for the bounded retry in [`run_loop`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MirrorApplyOutcome {
    /// The Guard acked the exact revision: converged, any backoff clears.
    Applied,
    /// The apply was attempted and rejected (or the RPC failed): the next
    /// attempt waits at least `ReconcileConfig::mirror_retry`.
    Failed,
    /// Nothing was attempted (Guard unreachable, mirroring disabled by
    /// configuration, already applied at this revision): no backoff change.
    Skipped,
}

/// Supervise the Guard connection until shutdown (production timings).
///
/// Never returns an error: an unreachable Guard is a reported degraded state, not a control-plane
/// failure.
pub async fn reconcile(
    socket: PathBuf,
    view: Arc<tokio::sync::RwLock<crate::api::GuardView>>,
    shutdown: CancellationToken,
    control: Control,
    mirroring: crate::modules::mirroring::Mirroring,
    flag_pattern: FlagPatternHandle,
) {
    run_loop(
        socket,
        view,
        shutdown,
        control,
        mirroring,
        flag_pattern,
        ReconcileConfig::default(),
    )
    .await
}

/// The reconcile loop with injectable timings so tests can drive many ticks quickly.
///
/// Apply contract (measured, never inferred):
///
/// * at steady state — desired revision == the last revision the Guard **acked**
///   applying, no pending pattern change, no pending reconnect — Core sends NO
///   apply requests, whatever the Guard's later status polls report;
/// * a configuration change (revision bump or flag-pattern change at an unchanged
///   revision) sends exactly one apply, then stops;
/// * a re-established connection after a disconnect sends one fresh resync apply;
/// * a failed or not-applied apply is retried with bounded exponential backoff,
///   never once per tick.
pub async fn run_loop(
    socket: PathBuf,
    view: Arc<tokio::sync::RwLock<crate::api::GuardView>>,
    shutdown: CancellationToken,
    control: Control,
    mirroring: crate::modules::mirroring::Mirroring,
    flag_pattern: FlagPatternHandle,
    config: ReconcileConfig,
) {
    let mut tick = tokio::time::interval(config.tick);
    // A private clone of the receiver: `changed()` needs `&mut`, which the
    // shared `Arc` does not give.
    let mut flag_pattern = (*flag_pattern).clone();
    // The pattern the Guard actually ACKED receiving (last successful apply), and
    // the latest observed value. A settings save pushes a different value, which
    // forces exactly one services apply at an unchanged revision.
    let mut sent_pattern = flag_pattern.borrow().clone();
    let mut current_pattern = sent_pattern.clone();
    // Set when the observed pattern differs from the acked one; cleared only by a
    // successful apply (a failed push is retried, not lost).
    let mut pattern_pending = false;
    // The desired revision the Guard last ACKED applying on the current connection
    // era. `None` until the first successful apply of this Core process. This is the
    // steady-state gate: once Some(rev) and desired == rev, nothing re-applies until
    // configuration changes, the pattern changes, or the connection is re-established.
    let mut acked_revision: Option<u64> = None;
    // Reconnect detection: a disconnected→connected transition after a first
    // connection schedules exactly one fresh resync apply.
    let mut ever_connected = false;
    let mut was_connected = false;
    let mut reconnect_pending = false;
    // Bounded backoff after a failed apply attempt (RPC error or "not applied"):
    // no apply is sent before this deadline; the delay doubles per consecutive
    // failure up to `backoff_max`.
    let mut backoff_until: Option<Instant> = None;
    // A partial failure needs one Force re-apply once the backoff expires.
    let mut partial_failure = false;
    let mut backoff_attempts: u32 = 0;
    // Bounded mirror-apply retry: after a mirror rejection (e.g. the Guard
    // mirror engine unavailable by configuration) the next attempt waits at
    // least `config.mirror_retry`. While the Guard reports mirroring disabled
    // the apply is skipped entirely. Identical consecutive rejections update
    // ONE history row (repository `record_status`), so a long outage never
    // floods the bounded apply history.
    let mut mirror_backoff_until: Option<Instant> = None;
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => return,
            _ = tick.tick() => {}
            _ = control.changed.notified() => {}
            _ = flag_pattern.changed() => {
                current_pattern = flag_pattern.borrow().clone();
                if current_pattern != sent_pattern {
                    pattern_pending = true;
                }
            }
        }
        let backoff_active = backoff_until.is_some_and(|until| Instant::now() < until);
        let desired_revision = control
            .desired()
            .await
            .map(|desired| desired.services.revision)
            .unwrap_or(0);
        let decision = if backoff_active {
            ApplyDecision::Skip
        } else if pattern_pending || reconnect_pending || partial_failure {
            // A partial failure (kernel applied, a later stage failed) left the
            // Guard's applied revision equal to the desired one: only a Force
            // re-applies the whole snapshot (the Guard clears its fingerprint on
            // a partial failure, so the same-revision apply runs in full).
            ApplyDecision::Force
        } else if acked_revision != Some(desired_revision) {
            ApplyDecision::Gate
        } else {
            ApplyDecision::Skip
        };
        let outcome = tick_once(&socket, &control, current_pattern.as_deref(), decision).await;
        // Connection tracking: a re-established connection after a disconnect must
        // resync exactly once (the Guard may have restarted without its applied state).
        if outcome.connected {
            if ever_connected && !was_connected {
                reconnect_pending = true;
            }
            ever_connected = true;
            was_connected = true;
        } else {
            was_connected = false;
        }
        if outcome.connected && decision != ApplyDecision::Skip {
            if outcome.applied_snapshot {
                // Success: the Guard acked applying exactly the desired snapshot.
                acked_revision = Some(outcome.desired_revision);
                sent_pattern = current_pattern.clone();
                pattern_pending = false;
                reconnect_pending = false;
                partial_failure = false;
                backoff_until = None;
                backoff_attempts = 0;
            } else if outcome.apply_attempted {
                // Failed or refused apply: bounded backoff before the next attempt.
                backoff_attempts = backoff_attempts.saturating_add(1);
                backoff_until = Some(Instant::now() + backoff_delay(&config, backoff_attempts));
                // A partial failure (kernel applied, a later stage failed) is
                // reported with the applied revision equal to the desired one;
                // Gate alone would then never retry. Remember it.
                if outcome.applied_revision == outcome.desired_revision {
                    partial_failure = true;
                }
            }
        }
        let mut current = view.write().await;
        current.record(outcome);
        drop(current);
        // Mirror configuration is applied after services so a service is never observed
        // before its mirror policy exists. A mirror apply failure is recorded in history
        // (one deduplicated rejection row) and never blocks service reconcile.
        if mirror_backoff_until.is_none_or(|until| Instant::now() >= until) {
            match apply_mirror(&socket, &mirroring).await {
                MirrorApplyOutcome::Failed => {
                    mirror_backoff_until = Some(Instant::now() + config.mirror_retry);
                }
                MirrorApplyOutcome::Applied => mirror_backoff_until = None,
                MirrorApplyOutcome::Skipped => {}
            }
        }
    }
}

/// Reconcile the desired mirror snapshot to the Guard, if the Guard is reachable.
///
/// The sent snapshot's global revision and exact membership are captured here and carried to the
/// acknowledgement, so Core records applied state for **exactly what was transmitted** — never a
/// recomputed current snapshot (review C2). Core never claims the Guard applied anything it did not.
///
/// Returns what the attempt did so [`run_loop`] can apply the bounded mirror
/// retry: a rejection waits at least `mirror_retry` before the next attempt,
/// and a Guard that reports mirroring disabled is never attempted at all.
pub async fn apply_mirror(
    socket: &std::path::Path,
    mirroring: &crate::modules::mirroring::Mirroring,
) -> MirrorApplyOutcome {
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
            return MirrorApplyOutcome::Failed;
        }
    };
    let channel = match super::connect(socket).await {
        Ok(channel) => channel,
        Err(_) => return MirrorApplyOutcome::Skipped, // Guard not installed / not reachable.
    };
    let status = match super::status(channel.clone()).await {
        Ok(status) => status,
        Err(_) => return MirrorApplyOutcome::Skipped,
    };
    // Mirroring disabled on the Guard (no engine, or disabled by configuration):
    // never attempted, never retried, no apply-history row.
    if !status.mirror_enabled {
        return MirrorApplyOutcome::Skipped;
    }
    // A running Guard upgraded from the old scheme can hold a higher applied revision (review I2).
    // Advance Core's desired revision once so the next send is a full current-config snapshot the
    // Guard accepts, then re-read the atomic snapshot so revision and content stay consistent.
    let (snapshot, omitted) = if status.applied_mirror_revision > snapshot.revision {
        if let Err(error) = mirroring
            .adopt_guard_applied(status.applied_mirror_revision)
            .await
        {
            tracing::debug!(%error, "mirror applied-revision adoption failed");
            return MirrorApplyOutcome::Failed;
        }
        match mirroring.snapshot_with_omitted().await {
            Ok(pair) => pair,
            Err(error) => {
                record_snapshot_error(mirroring, &error).await;
                return MirrorApplyOutcome::Failed;
            }
        }
    } else {
        (snapshot, omitted)
    };
    let revision = snapshot.revision;
    // The global revision only advances on a real mutation, so "already at this revision" is a
    // stable no-op: no per-tick churn (fixes the empty-config churn, review m2).
    if !needs_apply(status.applied_mirror_revision, revision) {
        return MirrorApplyOutcome::Skipped;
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
            if let Err(error) = mirroring
                .record_apply_result(revision, sent, omitted, acked_exact, code, message)
                .await
            {
                tracing::debug!(%error, "mirror apply-result recording failed");
                return MirrorApplyOutcome::Failed;
            }
            if acked_exact {
                MirrorApplyOutcome::Applied
            } else {
                MirrorApplyOutcome::Failed
            }
        }
        Err(error) => {
            tracing::debug!(%error, "mirror apply request failed");
            if let Err(record_error) = mirroring
                .record_apply_result(
                    revision,
                    sent,
                    omitted,
                    false,
                    "mirror_apply_failed".into(),
                    "guard apply request failed".into(),
                )
                .await
            {
                tracing::debug!(%record_error, "mirror apply-result recording failed");
            }
            MirrorApplyOutcome::Failed
        }
    }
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
///
/// `flag_pattern` is sent with every services snapshot; [`ApplyDecision::Force`]
/// re-sends the snapshot at an unchanged revision (a pattern update from Settings
/// or a reconnect resync).
pub async fn tick_once(
    socket: &std::path::Path,
    control: &Control,
    flag_pattern: Option<&str>,
    decision: ApplyDecision,
) -> GuardTick {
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
    // idempotent and a re-apply would churn its revision and last-known-good state. `Skip`
    // and `Gate` both defer to that rule; only `Force` (pattern change, reconnect resync)
    // applies at an unchanged revision. `Gate` applies on any *difference*, including a
    // Guard whose applied revision is ahead of Core's desired (a restored Core database):
    // the desired plan must be applied again, never reported as already applied.
    let apply_services_now = match decision {
        ApplyDecision::Skip => false,
        ApplyDecision::Gate => applied_revision != desired_revision,
        ApplyDecision::Force => true,
    };
    if !apply_services_now {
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
            apply_attempted: false,
            error: rules_error
                .or(program_error)
                .or_else(|| (!status.last_error.is_empty()).then(|| status.last_error.clone())),
            status: Some(status),
        };
    }
    let result = super::apply_services(
        channel.clone(),
        &desired.services,
        flag_pattern,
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
                apply_attempted: true,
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
                apply_attempted: true,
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
