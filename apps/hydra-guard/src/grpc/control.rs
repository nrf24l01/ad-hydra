//! `GuardControl` implementation.
//!
//! Applies a validated snapshot transactionally, reports honest status, and
//! advances the durable ACK floor only after Core's committed request. No
//! handler fabricates an applied revision or a connected backend.

use super::Rpc;
use super::snapshot::{Rejection, validate_request};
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
        let counters = self.supervisor.as_ref().and_then(|s| s.kernel_counters());
        let spool_degraded = spool.is_some_and(|spool| spool.status().degraded);
        // A userspace drain loss or an **in-scope** kernel loss counter means
        // capture is not complete for its scope; surface it as a degraded
        // capture health. Ambient out-of-scope frames (`ambient_non_ip`) are
        // reported but never severity-driving.
        let degraded = capture_degraded(spool_degraded, live.drain_loss_total(), counters);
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
            loss: loss_map(&pipeline, counters, &live),
            dropped_events: pipeline.dropped_admission
                + pipeline.mirror_dropped
                + live.drain_loss_total(),
        };
        let checker = self.rules.as_ref().and_then(|r| r.python_checker());
        // An unavailable inventory must not hide revisions, counters or connectivity.
        let inventory = checker.as_ref().map(|c| c.pool.hashes()).transpose();
        let mut last_error = self.state.last_error();
        if inventory.is_err() && last_error.is_empty() {
            last_error = "Python program inventory unavailable".into();
        }
        Ok(Response::new(GuardStatus {
            python_inventory_unavailable: inventory.is_err(),
            python_programs: inventory.ok().flatten().unwrap_or_default(),
            python_enabled: checker.is_some(),
            instance_id: self.state.instance_id.clone(),
            epoch_id: spool.map_or_else(String::new, |spool| spool.epoch().to_owned()),
            started_at: Some(self.state.started_at),
            applied_services_revision: self.state.applied_services_revision(),
            applied_mirror_revision,
            supported_inspection_modes: if self.inline_enabled {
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
                .map(|counters| InlineCounters {
                    dropped: counters.get("dropped").copied().unwrap_or(0),
                    accepts: counters.get("accepted").copied().unwrap_or(0),
                    scope_miss: counters.get("scope_miss").copied().unwrap_or(0),
                    incomplete_allow: counters.get("incomplete_allow").copied().unwrap_or(0),
                    incomplete_deny: counters.get("incomplete_deny").copied().unwrap_or(0),
                    unavailable_allow: counters.get("unavailable_allow").copied().unwrap_or(0),
                    parse_failed_allow: counters.get("parse_failed_allow").copied().unwrap_or(0),
                    admission_full: counters.get("admission_full").copied().unwrap_or(0),
                    verdict_errors: counters.get("verdict_errors").copied().unwrap_or(0),
                    queue_overflow: counters.get("kernel_overflow").copied().unwrap_or(0),
                    checker_fail_allow: counters.get("checker_fail_allow").copied().unwrap_or(0),
                    checker_fail_deny: counters.get("checker_fail_deny").copied().unwrap_or(0),
                }),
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
        let Some(supervisor) = self.supervisor.as_ref() else {
            // No supervisor means capture was not constructed (objectless build
            // or capture disabled). Refuse instead of recording a fake applied
            // revision.
            return Ok(Response::new(ApplyResult {
                applied_revision: self.state.applied_services_revision(),
                applied: false,
                error_code: "kernel_unavailable".into(),
                error_message: "the capture supervisor is not available".into(),
                applied_at: Some(super::now()),
            }));
        };
        match supervisor.apply(&validated).await {
            Ok(report) => {
                // The INLINE packet decision path activates after the kernel
                // scope applied. Its activation is part of the apply's
                // honesty: a service that requested inline but whose queue
                // could not be installed is not "applied".
                if let Some(inline) = self.inline.as_ref() {
                    let scopes = crate::enforcement::inline::InlineScope::from_plan(
                        &validated.plan.services,
                    );
                    match inline.update(&scopes) {
                        Ok(_facts) => {}
                        Err(error) => {
                            tracing::warn!(%error, "inline activation failed");
                            return Ok(Response::new(ApplyResult {
                                applied_revision: self.state.applied_services_revision(),
                                applied: false,
                                error_code: "inline_activation_failed".into(),
                                error_message: crate::state::runtime::bounded_error_text(
                                    error.to_string(),
                                    MAX_APPLY_ERROR_BYTES,
                                ),
                                applied_at: Some(super::now()),
                            }));
                        }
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
            Err(error) => Ok(Response::new(ApplyResult {
                // The actual applied revision, never the rejected request's.
                applied_revision: self.state.applied_services_revision(),
                applied: false,
                error_code: error.code.into(),
                // Bounded: a kernel load failure embeds the full verifier log
                // (hundreds of KiB) and would blow the 256 KiB control encode
                // budget, turning a precise failure into an undecodable reply.
                // The full text is already in the journal via `State::set_error`.
                error_message: crate::state::runtime::bounded_error_text(
                    error.message,
                    MAX_APPLY_ERROR_BYTES,
                ),
                applied_at: Some(super::now()),
            })),
        }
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
        let plan = supervisor.current_plan();
        match rules.apply(&snapshot, &plan) {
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
/// degraded forever. In-scope kernel loss, userspace drain loss and spool
/// degradation still do.
fn capture_degraded(
    spool_degraded: bool,
    drain_loss_total: u64,
    counters: Option<KernelCounters>,
) -> bool {
    spool_degraded || drain_loss_total > 0 || counters.is_some_and(KernelCounters::indicates_loss)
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
            reserve_failures: 1,
            ..KernelCounters::default()
        };
        let loss = loss_map(&pipeline, Some(counters), &live);
        assert_eq!(loss.get("kernel_scope_miss"), Some(&4));
        assert_eq!(loss.get("kernel_reserve_failed"), Some(&1));
        assert!(counters.indicates_loss());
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
        assert!(!capture_degraded(false, 0, Some(ambient)));

        // In-scope unsupported shapes still degrade, fail closed.
        let in_scope = KernelCounters {
            ambient_non_ip: 9,
            unsupported_shape: 1,
            ..KernelCounters::default()
        };
        assert!(in_scope.indicates_loss());
        assert!(capture_degraded(false, 0, Some(in_scope)));

        // A userspace drain loss and a degraded spool are unaffected.
        assert!(capture_degraded(false, 1, Some(ambient)));
        assert!(capture_degraded(true, 0, None));
    }
}
