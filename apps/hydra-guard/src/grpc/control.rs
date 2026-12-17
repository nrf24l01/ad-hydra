//! `GuardControl` implementation.
//!
//! Applies a validated snapshot transactionally, reports honest status, and
//! advances the durable ACK floor only after Core's committed request. No
//! handler fabricates an applied revision or a connected backend.

use super::Rpc;
use super::snapshot::{Rejection, services_fingerprint, validate_request};
use crate::capture::KernelCounters;
use crate::capture::mirroring::stats::MirrorHealth;
use crate::capture::task::LiveSnapshot;
use crate::enforcement::KernelStatus;
use crate::telemetry::PipelineStats;
use crate::telemetry::spool::path_hash;
use hydra_wire::guard::guard_control_server::GuardControl;
use hydra_wire::guard::{
    AttachmentState, GuardAttachment, GuardCaptureStatus, GuardStatus, GuardStatusRequest,
    InlineCounters, TcxProbeState,
};
use hydra_wire::v1::{self, ApplyResult};
use tonic::{Request, Response, Status};

/// Wire budget for `ApplyResult.error_message`: the control channel encodes at
/// most 256 KiB per message, and a kernel load failure embeds the full BPF
/// verifier log. 64 KiB keeps a meaningful verifier prefix while leaving the
/// rest of the reply ample room; the full text is in the journal via
/// `State::set_error`.
const MAX_APPLY_ERROR_BYTES: usize = 64 * 1024;

#[tonic::async_trait]
impl GuardControl for Rpc {
    async fn store_python_program(
        &self,
        request: Request<v1::StorePythonProgramRequest>,
    ) -> Result<Response<v1::PythonProgramResult>, Status> {
        let req = request.into_inner();
        check_provenance(req.actor.as_ref(), &req.request_id)?;
        let pool = self
            .rules
            .as_ref()
            .and_then(|r| r.python_checker())
            .ok_or_else(|| Status::failed_precondition("Python filters disabled"))?
            .pool;
        Ok(program_result(
            self,
            pool.store(&req.filter_id, &req.source, req.validate_only)
                .await,
            !req.validate_only,
        ))
    }

    async fn remove_python_program(
        &self,
        request: Request<v1::RemovePythonProgramRequest>,
    ) -> Result<Response<v1::PythonProgramResult>, Status> {
        let req = request.into_inner();
        check_provenance(req.actor.as_ref(), &req.request_id)?;
        let pool = self
            .rules
            .as_ref()
            .and_then(|r| r.python_checker())
            .ok_or_else(|| Status::failed_precondition("Python filters disabled"))?
            .pool;
        Ok(program_result(self, pool.remove(&req.filter_id), true))
    }

    async fn get_status(
        &self,
        _: Request<GuardStatusRequest>,
    ) -> Result<Response<GuardStatus>, Status> {
        let kernel = self.state.kernel_status();
        let spool = self.spool.as_ref();
        // Every figure is read live: the spool status, the pipeline counters,
        // the shared capture gauges and the kernel per-CPU counters. Nothing is
        // a snapshot frozen at service construction.
        let pipeline = self
            .pipeline
            .as_ref()
            .map(|p| p.stats())
            .unwrap_or_default();
        let live = self.live.as_ref().map(|l| l.snapshot()).unwrap_or_default();
        let counters_reading = self.supervisor.as_ref().and_then(|s| s.kernel_counters());
        let spool_degraded = spool.is_some_and(|spool| spool.status().degraded);
        // A userspace drain loss or an **in-scope** kernel loss counter means
        // capture is not complete for its scope; surface it as a degraded
        // capture health. Ambient out-of-scope frames (`ambient_non_ip`, and
        // `scope_miss`, which names packets that never matched a scope) are
        // reported but never severity-driving. An **unreadable** counter map is
        // unavailable, never a healthy zero, and degrades capture because
        // completeness cannot be proven without it.
        let degraded = capture_degraded(
            spool_degraded,
            live.drain_loss_total(),
            counters_reading.as_ref(),
        );
        // The applied mirror revision is what the engine actually applied; the
        // persisted desired value is never reported as applied.
        let applied_mirror_revision = self
            .mirror
            .as_ref()
            .map_or(0, |engine| engine.status().applied_revision);
        let mirror_enabled = self
            .mirror
            .as_ref()
            .is_some_and(|engine| engine.status().health != MirrorHealth::Disabled);
        let (counters_available, counters_unavailable_reason) =
            counter_availability(counters_reading.as_ref());
        let capture_status = GuardCaptureStatus {
            durable: spool.is_some_and(|spool| spool.status().durable_seq > 0),
            spool_epoch_id: spool.map_or_else(String::new, |spool| spool.epoch().to_owned()),
            durable_sequence: spool.map_or(0, |spool| spool.status().durable_seq),
            acked_floor: spool.map_or(0, |spool| spool.status().acked_floor),
            degraded,
            halted: spool.is_some_and(|spool| spool.status().halted),
            spool_path_hash: self
                .spool_path
                .as_deref()
                .map(path_hash)
                .unwrap_or_default(),
            spool_bytes: spool.map_or(0, |spool| spool.status().bytes),
            abi_version: u32::from(kernel.abi_version.unwrap_or(crate::capture::ABI_VERSION)),
            kernel_object_sha256: kernel.object_sha256.clone().unwrap_or_default(),
            tcx_probe: probe_state(&kernel),
            cleanup_verified: false,
            attachments: attachment_rows(&kernel),
            loss: loss_map(
                &pipeline,
                counters_reading
                    .as_ref()
                    .and_then(|r| r.as_ref().ok().copied()),
                &live,
            ),
            dropped_events: pipeline.dropped_admission
                + pipeline.mirror_dropped
                + live.drain_loss_total(),
            // Explicit counter availability and activation facts (additive
            // capture health fields; see guard.proto 16-20).
            counters_available,
            counters_unavailable_reason,
            kernel_scope_published: kernel.scope_published,
            kernel_capture_bytes: kernel.capture_bytes.unwrap_or(0),
            kernel_literal_drops: counters_reading
                .as_ref()
                .and_then(|r| r.as_ref().ok())
                .map_or(0, |c| c.literal_drops),
            apply_gaps: self.supervisor.as_ref().map_or(0, |s| s.apply_gaps()),
        };
        let checker = self.rules.as_ref().and_then(|r| r.python_checker());
        // INLINE is advertised only while an activation is actually live: a
        // compiled-in but never-activated or degraded lifecycle must not
        // claim a packet-decision mode it is not currently enforcing with.
        let inline_live = self
            .inline
            .as_ref()
            .is_some_and(|lifecycle| lifecycle.is_live());
        // An unavailable inventory must not hide revisions, counters or connectivity.
        let inventory = checker.as_ref().map(|c| c.pool.hashes()).transpose();
        let mut last_error = self.state.last_error();
        if inventory.is_err() && last_error.is_empty() {
            last_error = "Python program inventory unavailable".into();
        }
        Ok(Response::new(GuardStatus {
            capture_networks: tokio::task::spawn_blocking(super::networks::discover)
                .await
                .unwrap_or_default(),
            python_inventory_unavailable: inventory.is_err(),
            python_programs: inventory.ok().flatten().unwrap_or_default(),
            python_enabled: checker.is_some(),
            instance_id: self.state.instance_id.clone(),
            epoch_id: spool.map_or_else(String::new, |spool| spool.epoch().to_owned()),
            started_at: Some(self.state.started_at),
            applied_services_revision: self.state.applied_services_revision(),
            applied_mirror_revision,
            supported_inspection_modes: if inline_live {
                vec![
                    v1::InspectionMode::Observe as i32,
                    v1::InspectionMode::Inline as i32,
                ]
            } else {
                vec![v1::InspectionMode::Observe as i32]
            },
            inline_counters: self
                .inline
                .as_ref()
                .and_then(|lifecycle| lifecycle.counters())
                .as_ref()
                .map(inline_counters),
            kernel_available: kernel.available,
            capture: Some(capture_status),
            // Current table size, never a lifetime total.
            active_flows: live.active_flows,
            rejected_flows: pipeline.dropped_flow_events,
            dropped_telemetry_events: pipeline.dropped_admission,
            last_error,
            // Derived from the engine's actual health, not a stale persisted
            // toggle that could disagree with `GetMirrorStatus`.
            mirror_enabled,
            build_version: crate::BUILD_VERSION.into(),
            applied_rules_revision: self.rules.as_ref().map_or(0, |c| c.applied_revision()),
            relay: self
                .relay_rows()
                .await
                .into_iter()
                .map(|row| hydra_wire::guard::RelayListenerStatus {
                    service_id: row.service_id,
                    port: u32::from(row.port),
                    state: row.state,
                    error_code: row.error_code,
                    redirect_installed: row.redirect_installed,
                    redirect_port: u32::from(row.redirect_port),
                })
                .collect(),
            rule_hits: self
                .rules
                .as_ref()
                .map(|c| c.stats().to_maps().0)
                .unwrap_or_default()
                .into_iter()
                .collect(),
            rule_unknown: self
                .rules
                .as_ref()
                .map(|c| c.stats().to_maps().1)
                .unwrap_or_default()
                .into_iter()
                .collect(),
        }))
    }

    async fn apply_service_snapshot(
        &self,
        request: Request<v1::ApplyServiceSnapshotRequest>,
    ) -> Result<Response<ApplyResult>, Status> {
        let snapshot = request.into_inner();
        check_provenance(snapshot.actor.as_ref(), &snapshot.request_id)?;
        // If a later activation stage (relay listeners, INLINE packet path)
        // fails, the kernel scope has already applied: the revision stays and
        // the partial state is reported honestly (`applied: false` with the
        // applied revision, plus `apply_error` on Core). Reverting only the
        // number would leave the kernel running the new plan while the state
        // claimed the old one, with rules compiled against a rejected plan.
        self.state.set_desired_services_revision(snapshot.revision);
        let validated = match validate_request(&snapshot, self.inline_enabled) {
            Ok(validated) => validated,
            Err(rejection) => {
                return Ok(Response::new(rejected(
                    self.state.applied_services_revision(),
                    rejection,
                )));
            }
        };
        // O1 idempotency: a snapshot re-sent at the applied revision is compared
        // by canonical content. Identical content is a no-op for the kernel
        // scope, INLINE and relay (only a flag-pattern change still takes
        // effect, without cycling the inline engine); different content under
        // the applied revision is a typed `revision_conflict`, never a silent
        // re-apply or teardown. A newer revision falls through and applies as
        // today.
        if snapshot.revision != 0 && snapshot.revision == self.state.applied_services_revision() {
            match services_fingerprint(&validated.plan) {
                Ok(fingerprint)
                    if self.state.applied_services_fingerprint().as_deref()
                        == Some(fingerprint.as_slice()) =>
                {
                    return Ok(self
                        .reapply_identical_snapshot(&snapshot, &validated.plan, validated.revision)
                        .await);
                }
                Ok(_) if self.state.applied_services_fingerprint().is_some() => {
                    return Ok(Response::new(ApplyResult {
                        applied_revision: self.state.applied_services_revision(),
                        applied: false,
                        error_code: "revision_conflict".into(),
                        error_message:
                            "service snapshot revision is already applied with different services"
                                .into(),
                        applied_at: Some(super::now()),
                    }));
                }
                // No recorded fingerprint (applied before this change): fall
                // through and apply as before rather than guessing identity.
                _ => {}
            }
        }
        // Relay plan (DECISIONS065): services carrying a relay destination are
        // served by the relay listeners, not by the kernel capture scope. The
        // flag pattern arrives on every snapshot and is also updatable at an
        // unchanged services revision. Redirect ports are allocated
        // deterministically inside the configured range (DECISIONS067); a
        // fresh apply does not reuse the persisted map, so an operator-changed
        // range takes effect at the next apply.
        let pattern = Some(snapshot.flag_pattern.as_str()).filter(|p| !p.is_empty());
        // The currently applied relay specs are what each port was bound for;
        // a re-pointed destination takes a new port instead of racing the
        // stale listener (audit #31).
        let previous_relay = self.state.relay().0;
        let (kernel_plan, relay_plan) = match self.relay.as_ref() {
            Some(relay) => crate::relay::RelaySpec::partition(
                &validated.plan,
                relay.ports(),
                &std::collections::BTreeMap::new(),
                &previous_relay,
            ),
            None => crate::relay::RelaySpec::partition(
                &validated.plan,
                crate::relay::RedirectPorts::default(),
                &std::collections::BTreeMap::new(),
                &previous_relay,
            ),
        };
        let kernel_snapshot = crate::grpc::snapshot::ValidatedSnapshot {
            revision: validated.revision,
            plan: kernel_plan,
        };
        // Kernel scope first: a kernel refusal leaves the relay plan untouched.
        let kernel_result = if kernel_snapshot.plan.is_empty() {
            // A real detach when a supervisor exists (a relay-only snapshot
            // removes any previously attached kernel scope and advances the
            // applied revision); a relay-only snapshot on a build without a
            // supervisor needs no kernel at all.
            match self.supervisor.as_ref() {
                Some(supervisor) => supervisor.apply(&kernel_snapshot).await,
                None => Ok(crate::capture::supervisor::ApplyReport {
                    revision: validated.revision,
                    started: false,
                }),
            }
        } else {
            match self.supervisor.as_ref() {
                Some(supervisor) => supervisor.apply(&kernel_snapshot).await,
                // No supervisor means capture was not constructed (objectless
                // build or capture disabled). Refuse instead of recording a
                // fake applied revision.
                None => {
                    return Ok(Response::new(ApplyResult {
                        applied_revision: self.state.applied_services_revision(),
                        applied: false,
                        error_code: "kernel_unavailable".into(),
                        error_message: "the capture supervisor is not available".into(),
                        applied_at: Some(super::now()),
                    }));
                }
            }
        };
        let report = match kernel_result {
            Ok(report) => report,
            Err(error) => {
                return Ok(Response::new(ApplyResult {
                    // The actual applied revision, never the rejected request's.
                    applied_revision: self.state.applied_services_revision(),
                    applied: false,
                    error_code: error.code.into(),
                    error_message: crate::state::runtime::bounded_error_text(
                        error.message,
                        MAX_APPLY_ERROR_BYTES,
                    ),
                    applied_at: Some(super::now()),
                }));
            }
        };
        // Relay listeners second (commit-or-restore inside the manager): a
        // relay failure reports `applied: false` with the actually applied
        // revision, exactly like an INLINE activation failure.
        if let Some(relay) = self.relay.as_ref() {
            if let Err(error) = relay.apply(relay_plan, pattern, validated.revision).await {
                // The kernel scope already applied: reverting only the revision
                // number would leave the kernel running the new plan while the
                // state claims the old one. Keep the applied revision and report
                // the partial state honestly; Core records `apply_error` and the
                // console shows it until a later apply succeeds in full.
                let message = crate::state::runtime::bounded_error_text(
                    format!("kernel scope applied; relay stage failed: {error}"),
                    MAX_APPLY_ERROR_BYTES,
                );
                self.state.set_error(Some(message.clone()));
                self.state.set_applied_services_fingerprint(None);
                return Ok(Response::new(ApplyResult {
                    applied_revision: report.revision,
                    applied: false,
                    error_code: error.code.into(),
                    error_message: message,
                    applied_at: Some(super::now()),
                }));
            }
        } else if !relay_plan.is_empty() {
            self.state.set_error(Some(
                "kernel scope applied; the relay manager is not available".into(),
            ));
            self.state.set_applied_services_fingerprint(None);
            return Ok(Response::new(ApplyResult {
                applied_revision: report.revision,
                applied: false,
                error_code: "relay_unavailable".into(),
                error_message: "the relay manager is not available".into(),
                applied_at: Some(super::now()),
            }));
        }
        // The INLINE packet decision path activates after the kernel scope
        // applied. Its activation is part of the apply's honesty: a service
        // that requested inline but whose queue could not be installed is not
        // "applied".
        if let Some(inline) = self.inline.as_ref() {
            let scopes =
                crate::enforcement::inline::InlineScope::from_plan(&validated.plan.services);
            match inline.update(&scopes) {
                Ok(_facts) if !scopes.is_empty() => {
                    tracing::info!(
                        services = scopes.len(),
                        "inline activation applied as part of the service snapshot"
                    );
                }
                Ok(_) => {}
                Err(error) => {
                    tracing::warn!(
                        code = %error.code,
                        "inline activation failed as part of the service snapshot"
                    );
                    // The kernel scope applied, but the packet decision path
                    // did not activate. The live state must say so: record the
                    // failure where `get_status` surfaces it, restore the
                    // previously applied revision (Core retries the snapshot
                    // while the applied revision lags the desired one), and
                    // report `applied: false` with that revision (never the
                    // rejected request's).
                    let message = crate::state::runtime::bounded_error_text(
                        format!("kernel scope applied; inline stage failed: {error}"),
                        MAX_APPLY_ERROR_BYTES,
                    );
                    self.state.set_error(Some(message.clone()));
                    // Kernel truth over bookkeeping: the revision stays, the
                    // partial state is reported (see the relay stage above).
                    self.state.set_applied_services_fingerprint(None);
                    return Ok(Response::new(inline_activation_failure(
                        report.revision,
                        "inline_activation_failed",
                        &message,
                    )));
                }
            }
        }
        // The applied content is recorded so a later identical re-apply of
        // this revision is recognised as idempotent (O1). A canonicalisation
        // failure must never silently enable a later teardown: the fingerprint
        // is cleared and the next same-revision apply falls through to a full
        // apply.
        match services_fingerprint(&validated.plan) {
            Ok(fingerprint) => self
                .state
                .set_applied_services_fingerprint(Some(fingerprint)),
            Err(error) => {
                tracing::warn!(
                    %error,
                    "the applied services content could not be fingerprinted"
                );
                self.state.set_applied_services_fingerprint(None);
            }
        }
        Ok(Response::new(ApplyResult {
            applied_revision: report.revision,
            applied: true,
            error_code: String::new(),
            error_message: String::new(),
            applied_at: Some(super::now()),
        }))
    }

    async fn apply_rule_snapshot(
        &self,
        request: Request<v1::ApplyRuleSnapshotRequest>,
    ) -> Result<Response<ApplyResult>, Status> {
        let snapshot = request.into_inner();
        check_provenance(snapshot.actor.as_ref(), &snapshot.request_id)?;
        // Rules compile against the *applied* scope: a rule for a service this
        // Guard has not applied is an unknown service, not a pending one.
        let Some(supervisor) = self.supervisor.as_ref() else {
            return Ok(Response::new(ApplyResult {
                applied_revision: self.rules.as_ref().map_or(0, |c| c.applied_revision()),
                applied: false,
                error_code: "scope_unavailable".into(),
                error_message: "no applied service scope to compile rules against".into(),
                applied_at: Some(super::now()),
            }));
        };
        let Some(rules) = self.rules.as_ref() else {
            return Ok(Response::new(ApplyResult {
                applied_revision: 0,
                applied: false,
                error_code: "rules_unavailable".into(),
                error_message: "the rule coordinator is not available".into(),
                applied_at: Some(super::now()),
            }));
        };
        match supervisor.apply_rules(rules, &snapshot).await {
            Ok(revision) => Ok(Response::new(ApplyResult {
                applied_revision: revision,
                applied: true,
                error_code: String::new(),
                error_message: String::new(),
                applied_at: Some(super::now()),
            })),
            Err(rejection) => Ok(Response::new(ApplyResult {
                applied_revision: rules.applied_revision(),
                applied: false,
                error_code: rejection.code.into(),
                error_message: crate::state::runtime::bounded_error_text(
                    rejection.message,
                    MAX_APPLY_ERROR_BYTES,
                ),
                applied_at: Some(super::now()),
            })),
        }
    }

    async fn ack_capture(
        &self,
        request: Request<v1::AckCaptureRequest>,
    ) -> Result<Response<v1::AckCaptureReply>, Status> {
        let request = request.into_inner();
        check_provenance(request.actor.as_ref(), &request.request_id)?;
        let spool = self
            .spool
            .as_ref()
            .ok_or_else(|| Status::failed_precondition("guard capture spool is unavailable"))?;
        if request.proxy_epoch_id != spool.epoch() {
            return Err(Status::failed_precondition(
                "ack epoch does not match the Guard source epoch",
            ));
        }
        let floor = spool
            .ack(&request.proxy_epoch_id, request.through_sequence)
            .await
            .map_err(|error| Status::internal(format!("ack failed: {error}")))?;
        if let Some(pipeline) = self.pipeline.as_ref() {
            pipeline.acknowledge(floor);
        }
        Ok(Response::new(v1::AckCaptureReply {
            acknowledged_through: floor,
            proxy_epoch_id: spool.epoch().to_owned(),
        }))
    }

    async fn apply_mirror_snapshot(
        &self,
        request: Request<hydra_wire::guard::MirrorApplyRequest>,
    ) -> Result<Response<ApplyResult>, Status> {
        let request = request.into_inner();
        check_provenance(request.actor.as_ref(), &request.request_id)?;
        let Some(snapshot) = request.snapshot.as_ref() else {
            return Err(Status::invalid_argument("mirror snapshot is required"));
        };
        // Revision 0 is never a valid snapshot revision. Refuse it here, before
        // the engine, so a failed capability can never be reported as applied.
        if request.revision == 0 || snapshot.revision == 0 {
            return Ok(Response::new(ApplyResult {
                applied_revision: self.state.applied_mirror_revision(),
                applied: false,
                error_code: "invalid_revision".into(),
                error_message: "mirror revision must be at least 1".into(),
                applied_at: Some(super::now()),
            }));
        }
        let Some(engine) = self.mirror.as_ref() else {
            // No engine means mirroring was not constructed; refuse rather than
            // report an applied revision nothing applied.
            return Ok(Response::new(ApplyResult {
                applied_revision: self.state.applied_mirror_revision(),
                applied: false,
                error_code: "mirror_unavailable".into(),
                error_message: format!(
                    "the diagnostic mirror engine is not available; desired revision {} was not applied",
                    snapshot.revision
                ),
                applied_at: Some(super::now()),
            }));
        };
        let outcome = super::mirror::apply(engine, request.revision, snapshot);
        let current = self.state.applied_mirror_revision();
        let applied_revision = outcome.applied_revision(current);
        match &outcome {
            // Only a positive revision that the engine actually applied is a
            // success. A zero revision is never treated as applied.
            super::mirror::MirrorApply::Applied { revision } if *revision > 0 => {
                self.state.set_mirror(*revision, true);
                self.state.set_desired_mirror_revision(*revision);
                Ok(Response::new(ApplyResult {
                    applied_revision,
                    applied: true,
                    error_code: String::new(),
                    error_message: String::new(),
                    applied_at: Some(super::now()),
                }))
            }
            super::mirror::MirrorApply::Applied { revision } => Ok(Response::new(ApplyResult {
                applied_revision: current,
                applied: false,
                error_code: "not_applied".into(),
                error_message: format!(
                    "mirror revision {revision} was not applied; applied revision stays {current}"
                ),
                applied_at: Some(super::now()),
            })),
            super::mirror::MirrorApply::Unchanged { revision } if *revision > 0 => {
                self.state.set_mirror(*revision, true);
                self.state.set_desired_mirror_revision(*revision);
                Ok(Response::new(ApplyResult {
                    applied_revision,
                    applied: true,
                    error_code: String::new(),
                    error_message: String::new(),
                    applied_at: Some(super::now()),
                }))
            }
            super::mirror::MirrorApply::Unchanged { revision } => Ok(Response::new(ApplyResult {
                applied_revision: current,
                applied: false,
                error_code: "not_applied".into(),
                error_message: format!(
                    "mirror revision {revision} was not applied; applied revision stays {current}"
                ),
                applied_at: Some(super::now()),
            })),
            super::mirror::MirrorApply::Stale {
                revision,
                applied_revision,
            } => Ok(Response::new(ApplyResult {
                applied_revision: *applied_revision,
                applied: false,
                error_code: "stale_revision".into(),
                error_message: format!(
                    "desired mirror revision {revision} is older than applied {applied_revision}"
                ),
                applied_at: Some(super::now()),
            })),
            super::mirror::MirrorApply::Rejected(error) => Ok(Response::new(ApplyResult {
                // The actual applied revision, never the rejected request's.
                applied_revision: current,
                applied: false,
                error_code: error.code.into(),
                error_message: format!(
                    "desired revision {} rejected: {}; applied revision stays {current}",
                    snapshot.revision, error.message
                ),
                applied_at: Some(super::now()),
            })),
        }
    }

    async fn get_mirror_status(
        &self,
        _: Request<hydra_wire::guard::MirrorStatusRequest>,
    ) -> Result<Response<hydra_wire::guard::MirrorStatus>, Status> {
        let status = match self.mirror.as_ref() {
            Some(engine) => super::mirror::status(engine),
            None => hydra_wire::guard::MirrorStatus {
                applied_revision: self.state.applied_mirror_revision(),
                enabled: false,
                ..Default::default()
            },
        };
        Ok(Response::new(status))
    }
}

fn program_result(
    rpc: &Rpc,
    result: Result<String, &str>,
    apply: bool,
) -> Response<v1::PythonProgramResult> {
    let mut reply = v1::PythonProgramResult {
        applied_revision: rpc.rules.as_ref().map_or(0, |r| r.applied_revision()),
        ..Default::default()
    };
    match result {
        Ok(hash) => {
            reply.applied = apply;
            reply.sha256 = hash;
        }
        Err(reason) => {
            reply.error_code = match reason {
                "busy" | "storage_error" | "worker_exited" | "spawn_failed" | "timeout" => {
                    "python_program_unavailable"
                }
                _ => "python_program_invalid",
            }
            .into();
            reply.error_message = reason.into();
        }
    }
    Response::new(reply)
}

fn rejected(applied: u64, rejection: Rejection) -> ApplyResult {
    ApplyResult {
        // The actual applied revision; a rejected request did not apply.
        applied_revision: applied,
        applied: false,
        error_code: rejection.code.into(),
        error_message: rejection.message,
        applied_at: Some(super::now()),
    }
}

/// The reply for an INLINE activation failure after the kernel scope applied:
/// `applied: false`, the actually applied revision and a bounded message.
fn inline_activation_failure(
    applied_revision: u64,
    code: &'static str,
    message: &str,
) -> ApplyResult {
    ApplyResult {
        applied_revision,
        applied: false,
        error_code: code.into(),
        error_message: message.to_owned(),
        applied_at: Some(super::now()),
    }
}

impl Rpc {
    /// An `ApplyServiceSnapshotRequest` whose revision equals the applied one
    /// and whose canonical services/relay/framing content is identical. The
    /// kernel scope, INLINE and relay are NOT torn down or re-bound; only a
    /// changed flag pattern still takes effect, through the relay's diff apply
    /// (kept listeners keep running) and without touching INLINE.
    async fn reapply_identical_snapshot(
        &self,
        snapshot: &v1::ApplyServiceSnapshotRequest,
        plan: &crate::config::scope::ScopePlan,
        revision: u64,
    ) -> Response<ApplyResult> {
        let applied_pattern = self.state.relay().1;
        let pattern = Some(snapshot.flag_pattern.as_str()).filter(|p| !p.is_empty());
        // The relay is live when a listener in the plan is actually running;
        // an identical snapshot after a lease failure must re-apply, not
        // short-circuit on the unchanged revision. `status_rows` is async and
        // cheap (an in-memory snapshot).
        let relay_rows = match self.relay.as_ref() {
            Some(relay) => relay.status_rows().await,
            None => Vec::new(),
        };
        // Re-partitioning the plan gives the listeners this snapshot would
        // have; every one of them must be running on the Guard now.
        let previous_relay = self.state.relay().0;
        let relay_specs = self.relay.as_ref().map_or(Vec::new(), |relay| {
            crate::relay::RelaySpec::partition(
                plan,
                relay.ports(),
                &std::collections::BTreeMap::new(),
                &previous_relay,
            )
            .1
        });
        let relay_live = relay_specs.iter().all(|spec| {
            relay_rows
                .iter()
                .any(|row| row.service_id == spec.service_id && row.state == "running")
        });
        if let Some(relay) = self.relay.as_ref()
            && (!relay_live || pattern != Some(applied_pattern.as_str()))
        {
            tracing::info!(
                revision,
                relay_live,
                "relay substitution update or INLINE liveness restore at an unchanged services \
                 revision"
            );
            let (_kernel_plan, relay_plan) = crate::relay::RelaySpec::partition(
                plan,
                relay.ports(),
                &std::collections::BTreeMap::new(),
                &previous_relay,
            );
            if let Err(error) = relay.apply(relay_plan, pattern, revision).await {
                // The substitution update failed; the applied services plan is
                // untouched and stays live. Report it honestly without
                // resetting the applied revision (nothing was torn down).
                let message = crate::state::runtime::bounded_error_text(
                    error.to_string(),
                    MAX_APPLY_ERROR_BYTES,
                );
                self.state.set_error(Some(message.clone()));
                return Response::new(ApplyResult {
                    applied_revision: self.state.applied_services_revision(),
                    applied: false,
                    error_code: error.code.into(),
                    error_message: message,
                    applied_at: Some(super::now()),
                });
            }
        }
        // An identical snapshot after an INLINE lease failure or degradation
        // must restore the packet decision path: the plan is the same, but
        // "applied" with a dead engine is enforcement in name only.
        if let Some(inline) = self.inline.as_ref() {
            let scopes = crate::enforcement::inline::InlineScope::from_plan(&plan.services);
            if !scopes.is_empty() && !inline.is_live() {
                match inline.update(&scopes) {
                    Ok(_facts) => tracing::info!(
                        revision,
                        "INLINE liveness restored by the identical re-apply"
                    ),
                    Err(error) => {
                        tracing::warn!(
                            code = %error.code,
                            "INLINE restore during the identical re-apply failed"
                        );
                        let message = crate::state::runtime::bounded_error_text(
                            format!("kernel scope applied; inline stage failed: {error}"),
                            MAX_APPLY_ERROR_BYTES,
                        );
                        self.state.set_error(Some(message.clone()));
                        self.state.set_applied_services_fingerprint(None);
                        return Response::new(inline_activation_failure(
                            revision,
                            "inline_activation_failed",
                            &message,
                        ));
                    }
                }
            }
        }
        Response::new(ApplyResult {
            applied_revision: revision,
            applied: true,
            error_code: String::new(),
            error_message: String::new(),
            applied_at: Some(super::now()),
        })
    }
}

fn probe_state(kernel: &KernelStatus) -> i32 {
    if !kernel.available {
        return TcxProbeState::Unsupported as i32;
    }
    if !kernel.probe_attempted {
        // A loaded kernel with no probe is "not attempted", not "failed".
        return TcxProbeState::Unspecified as i32;
    }
    if kernel.tcx_probe {
        TcxProbeState::Ok as i32
    } else {
        TcxProbeState::Failed as i32
    }
}

fn attachment_rows(kernel: &KernelStatus) -> Vec<GuardAttachment> {
    match &kernel.attachment {
        Some(info) => vec![GuardAttachment {
            interface: info.interface.clone(),
            ingress: AttachmentState::Attached as i32,
            egress: AttachmentState::Attached as i32,
            pinned: info.pinned,
        }],
        None => Vec::new(),
    }
}

fn loss_map(
    pipeline: &PipelineStats,
    counters: Option<KernelCounters>,
    live: &LiveSnapshot,
) -> std::collections::HashMap<String, u64> {
    let mut loss = std::collections::HashMap::new();
    for (reason, count) in [
        ("admission_oversize", pipeline.oversize),
        ("admission_queue_full", pipeline.queued_full),
        ("admission_busy", pipeline.admission_busy),
        ("admission_quota_full", pipeline.quota_full),
        ("history_rejected", pipeline.history_rejected),
        ("mirror_dropped", pipeline.mirror_dropped),
        ("dropped_flow_events", pipeline.dropped_flow_events),
        // Userspace drain loss: records the kernel captured but this process
        // rejected or could not attribute to the active scope.
        ("userspace_stale_scope", live.drain_stale_scope),
        ("userspace_decode_rejected", live.drain_decode_rejected),
        ("userspace_unsupported_shape", live.drain_unsupported_shape),
    ] {
        if count > 0 {
            loss.insert(reason.to_string(), count);
        }
    }
    if let Some(counters) = counters {
        for (reason, count) in [
            ("kernel_scope_miss", counters.scope_miss),
            ("kernel_unsupported_shape", counters.unsupported_shape),
            ("kernel_config_invalid", counters.config_invalid),
            ("kernel_reserve_failed", counters.reserve_failures),
            ("kernel_preview_truncated", counters.truncations),
            ("kernel_payload_read_failed", counters.payload_read_failures),
            // Counted and visible, but out of scope: reported, never
            // severity-driving (see `capture_degraded`).
            ("kernel_ambient_non_ip", counters.ambient_non_ip),
        ] {
            if count > 0 {
                loss.insert(reason.to_string(), count);
            }
        }
    }
    loss
}

/// Whether capture health is degraded.
///
/// `ambient_non_ip` is intentionally not a term: an out-of-scope non-IP frame
/// (ARP, IPv6 ND) was never capturable and must not make a live link read as
/// degraded forever. `scope_miss` is not a term either: it names packets that
/// matched no configured scope (ambient traffic, or no scope published), never
/// provable in-scope loss. In-scope kernel loss, userspace drain loss, spool
/// degradation and an **unreadable counter map** (which destroys the evidence
/// either way) do.
fn capture_degraded(
    spool_degraded: bool,
    drain_loss_total: u64,
    counters: Option<&Result<KernelCounters, crate::enforcement::KernelError>>,
) -> bool {
    spool_degraded
        || drain_loss_total > 0
        || match counters {
            // No supervisor: no counters by construction; there is no capture
            // to prove complete, so this alone does not degrade.
            None => false,
            Some(Ok(counters)) => counters.indicates_loss(),
            // Unreadable counter map: unavailable, never a healthy zero, and
            // degrades because completeness cannot be proven. The stable
            // objectless-build code is the one exception: nothing is deployed
            // to degrade, and `kernel_available=false` already says so.
            Some(Err(error)) => error.code != "kernel_counters_unavailable",
        }
}

/// Counter availability for the status reply. `false` always carries a reason:
/// "the kernel counter map could not be read", or "this build has no kernel" —
/// never a silent collapse to a measured zero.
fn counter_availability(
    counters: Option<&Result<KernelCounters, crate::enforcement::KernelError>>,
) -> (bool, String) {
    match counters {
        Some(Ok(_)) => (true, String::new()),
        Some(Err(error)) => (false, format!("{}: {}", error.code, error.message)),
        None => (
            false,
            "built without --features kernel; no eBPF object is embedded".into(),
        ),
    }
}

/// Project the lifecycle's named counters onto the wire. Every counter is
/// copied by name so a new reason is never collapsed into an existing one.
fn inline_counters(counters: &std::collections::BTreeMap<&'static str, u64>) -> InlineCounters {
    let get = |name: &str| counters.get(name).copied().unwrap_or(0);
    InlineCounters {
        dropped: get("dropped"),
        accepts: get("accepted"),
        scope_miss: get("scope_miss"),
        incomplete_allow: get("incomplete_allow"),
        incomplete_deny: get("incomplete_deny"),
        unavailable_allow: get("unavailable_allow"),
        parse_failed_allow: get("parse_failed_allow"),
        admission_full: get("admission_full"),
        verdict_errors: get("verdict_errors"),
        queue_overflow: get("kernel_overflow"),
        checker_fail_allow: get("checker_fail_allow"),
        checker_fail_deny: get("checker_fail_deny"),
        unavailable_deny: get("unavailable_deny"),
    }
}

#[allow(clippy::result_large_err)] // tonic 0.12 handler signatures use tonic::Status.
pub(super) fn check_provenance(actor: Option<&v1::Actor>, request_id: &str) -> Result<(), Status> {
    let actor = actor.ok_or_else(|| Status::invalid_argument("actor required"))?;
    if request_id.is_empty()
        || request_id.len() > 128
        || !(1..=4).contains(&actor.r#type)
        || actor.user_id.len() > 128
        || actor.username.len() > 128
    {
        return Err(Status::invalid_argument("invalid provenance"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn unavailable_deny_is_reported_not_silently_dropped() {
        let mut counters: BTreeMap<&'static str, u64> = BTreeMap::new();
        counters.insert("unavailable_allow", 3);
        counters.insert("unavailable_deny", 5);
        let wire = inline_counters(&counters);
        assert_eq!(wire.unavailable_allow, 3);
        assert_eq!(wire.unavailable_deny, 5);
        assert_eq!(wire.dropped, 0);
    }

    #[test]
    fn inline_activation_failure_reports_applied_false_with_the_live_revision() {
        let reply = inline_activation_failure(7, "inline_activation_failed", "queue bind failed");
        assert!(!reply.applied);
        assert_eq!(reply.applied_revision, 7);
        assert_eq!(reply.error_code, "inline_activation_failed");
        assert_eq!(reply.error_message, "queue bind failed");
    }

    #[test]
    /// A failed or unreadable kernel counter map is **unavailable**, never a
    /// healthy zero: it must degrade capture because completeness cannot be
    /// proven. The objectless build has no counters by construction: honest.
    fn unreadable_kernel_counters_are_unavailable_and_degrade() {
        let reading: Option<Result<KernelCounters, crate::enforcement::KernelError>> =
            Some(Err(crate::enforcement::KernelError::new(
                "kernel_counter_read",
                "counter slot 5: map read failed",
            )));
        assert!(capture_degraded(false, 0, reading.as_ref()));
        // The objectless build reports `kernel_counters_unavailable`: no kernel
        // is deployed, `kernel_available=false` says so, and this alone does
        // not degrade.
        let objectless = Some(Err::<KernelCounters, crate::enforcement::KernelError>(
            crate::enforcement::KernelError::new(
                "kernel_counters_unavailable",
                "this kernel backend has no counters",
            ),
        ));
        assert!(!capture_degraded(false, 0, objectless.as_ref()));
        assert!(!capture_degraded(false, 0, None));
        let counters = KernelCounters {
            scope_miss: 1,
            ..KernelCounters::default()
        };
        let reading = Some(Ok(counters));
        assert!(!capture_degraded(false, 0, reading.as_ref()));
        let lossy = KernelCounters {
            unsupported_shape: 1,
            ..KernelCounters::default()
        };
        let reading = Some(Ok(lossy));
        assert!(capture_degraded(false, 0, reading.as_ref()));
    }

    #[test]
    /// The status fields distinguish "counters unavailable" (with a reason)
    /// from a measured zero, and activation facts from build capabilities.
    fn counter_availability_and_activation_facts_are_reported() {
        let (available, reason) = counter_availability(Some(&Err::<
            KernelCounters,
            crate::enforcement::KernelError,
        >(
            crate::enforcement::KernelError::new("kernel_map_missing", "COUNTERS"),
        )));
        assert!(!available);
        assert!(reason.contains("kernel_map_missing"));
        let (available, reason) = counter_availability(Some(&Ok(KernelCounters::default())));
        assert!(available);
        assert_eq!(reason, "");
        let (available, reason) = counter_availability(None);
        assert!(!available, "no supervisor means no counters at all");
        assert!(
            reason.contains("kernel"),
            "the reason names the build, got {reason:?}"
        );
    }

    #[test]
    fn provenance_is_validated_the_same_way_as_the_proxy() {
        assert!(check_provenance(None, "r").is_err());
        assert!(
            check_provenance(
                Some(&v1::Actor {
                    r#type: 1,
                    user_id: "u".into(),
                    username: "u".into(),
                    ..Default::default()
                }),
                ""
            )
            .is_err()
        );
        assert!(
            check_provenance(
                Some(&v1::Actor {
                    r#type: 1,
                    user_id: "u".into(),
                    username: "u".into(),
                    ..Default::default()
                }),
                "r"
            )
            .is_ok()
        );
    }

    #[test]
    fn unavailable_kernel_reports_no_tcx_probe() {
        let kernel = KernelStatus {
            available: false,
            tcx_probe: false,
            ..KernelStatus::default()
        };
        assert_eq!(probe_state(&kernel), TcxProbeState::Unsupported as i32);
        // A loaded kernel with no probe is "not attempted", not "failed".
        let not_attempted = KernelStatus {
            available: true,
            probe_attempted: false,
            tcx_probe: false,
            ..KernelStatus::default()
        };
        assert_eq!(
            probe_state(&not_attempted),
            TcxProbeState::Unspecified as i32
        );
        let failed = KernelStatus {
            available: true,
            probe_attempted: true,
            tcx_probe: false,
            ..KernelStatus::default()
        };
        assert_eq!(probe_state(&failed), TcxProbeState::Failed as i32);
        let ok = KernelStatus {
            available: true,
            probe_attempted: true,
            tcx_probe: true,
            ..KernelStatus::default()
        };
        assert_eq!(probe_state(&ok), TcxProbeState::Ok as i32);
    }

    #[test]
    fn loss_map_reports_each_reason_separately() {
        let pipeline = PipelineStats {
            oversize: 2,
            queued_full: 3,
            admission_busy: 4,
            ..PipelineStats::default()
        };
        let live = LiveSnapshot {
            drain_stale_scope: 5,
            drain_decode_rejected: 6,
            ..LiveSnapshot::default()
        };
        let loss = loss_map(&pipeline, None, &live);
        assert_eq!(loss.get("admission_oversize"), Some(&2));
        assert_eq!(loss.get("admission_queue_full"), Some(&3));
        // Contention keeps its own reason: it is never folded into a queue
        // overflow.
        assert_eq!(loss.get("admission_busy"), Some(&4));
        assert_eq!(loss.get("userspace_stale_scope"), Some(&5));
        assert_eq!(loss.get("userspace_decode_rejected"), Some(&6));
        assert!(!loss.contains_key("admission_quota_full"));

        let counters = KernelCounters {
            scope_miss: 4,
            ..KernelCounters::default()
        };
        let loss = loss_map(&pipeline, Some(counters), &live);
        assert_eq!(loss.get("kernel_scope_miss"), Some(&4));
        // scope_miss is observable but is not provable in-scope loss; a genuine
        // in-scope failure slot still is.
        assert!(!counters.indicates_loss());
        let lossy = KernelCounters {
            scope_miss: 4,
            reserve_failures: 1,
            ..KernelCounters::default()
        };
        assert!(lossy.indicates_loss());
    }

    #[test]
    fn ambient_non_ip_is_reported_but_never_degrades_capture() {
        let ambient = KernelCounters {
            ambient_non_ip: 9,
            ..KernelCounters::default()
        };
        // Observable: the ambient count appears in the loss map...
        let loss = loss_map(
            &PipelineStats::default(),
            Some(ambient),
            &LiveSnapshot::default(),
        );
        assert_eq!(loss.get("kernel_ambient_non_ip"), Some(&9));
        // ...but it is not in-scope loss and does not degrade capture.
        assert!(!ambient.indicates_loss());
        let reading = Ok::<_, crate::enforcement::KernelError>(ambient);
        assert!(!capture_degraded(false, 0, Some(&reading)));

        // In-scope unsupported shapes still degrade, fail closed.
        let in_scope = KernelCounters {
            ambient_non_ip: 9,
            unsupported_shape: 1,
            ..KernelCounters::default()
        };
        assert!(in_scope.indicates_loss());
        let reading = Ok::<_, crate::enforcement::KernelError>(in_scope);
        assert!(capture_degraded(false, 0, Some(&reading)));

        // A userspace drain loss and a degraded spool are unaffected.
        let reading = Ok::<_, crate::enforcement::KernelError>(ambient);
        assert!(capture_degraded(false, 1, Some(&reading)));
        assert!(capture_degraded(true, 0, None));
    }
}
#[cfg(test)]
#[test]
fn address_picker_rejects_unsuitable_addresses_and_duplicate_aliases() {
    let pairs = super::networks::choices([
        ("lo", [127, 0, 0, 1]),
        ("a", [169, 254, 1, 2]),
        ("b", [0; 4]),
        ("bad name", [192, 0, 2, 1]),
        ("eth0", [192, 0, 2, 1]),
        ("eth0", [192, 0, 2, 1]),
    ]);
    assert_eq!(pairs.len(), 1);
    assert_eq!(pairs[0].interface, "eth0");
    assert_eq!(pairs[0].address, "192.0.2.1");
}
