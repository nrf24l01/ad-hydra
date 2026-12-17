//! Unit tests for the gRPC handlers that exercise real service state.
//!
//! No socket is opened and no network call is made: the handlers are invoked
//! directly, which is allowed by the local-execution restriction (unit tests
//! only, no server, no listener).

use super::Rpc;
use crate::capture::kernel::UnavailableKernel;
use crate::capture::supervisor::{CaptureSupervisor, KernelFactory, fixed_resolver};
use crate::capture::testing::{FakeCounters, FakeKernel, FakeScript, ScriptedFactory, record};
use crate::flows::{TCP_FLAG_ACK, TCP_FLAG_SYN, Transport};
use crate::relay::{RedirectPorts, RelayError, RelayManager, RelayNft};
use crate::state::State;
use crate::state::ids::{DeterministicIdentity, IdSource};
use crate::telemetry::encode::ClockAnchor;
use crate::telemetry::spool::{SpoolConfig, open as open_spool};
use crate::telemetry::{CapturePipeline, NullMirror};
use hydra_wire::guard::GuardStatusRequest;
use hydra_wire::guard::guard_control_server::GuardControl;
use hydra_wire::guard::guard_diagnostics_server::GuardDiagnostics;
use hydra_wire::guard::guard_telemetry_server::GuardTelemetry;
use hydra_wire::v1;
use std::sync::Arc;
use tokio::sync::Semaphore;
use tokio_stream::StreamExt;
use tokio_util::sync::CancellationToken;

fn actor() -> v1::Actor {
    v1::Actor {
        r#type: 1,
        user_id: "u".into(),
        username: "u".into(),
        ..Default::default()
    }
}

fn rpc() -> Rpc {
    Rpc {
        state: Arc::new(State::new(
            "guard-instance",
            Box::new(UnavailableKernel::new()),
        )),
        shutdown: CancellationToken::new(),
        telemetry: Arc::new(Semaphore::new(1)),
        relay: None,
        spool: None,
        spool_path: None,
        pipeline: None,
        mirror: None,
        live: None,
        supervisor: None,
        rules: None,
        inline: None,
        inline_enabled: false,
    }
}

fn temp_dir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "hydra-guard-grpc-{name}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn scripted_records() -> Vec<crate::capture::KernelRecord> {
    payload_records(b"PING")
}

fn payload_records(payload: &[u8]) -> Vec<crate::capture::KernelRecord> {
    let ts = crate::capture::monotonic_ns() + 5_000_000_000;
    vec![
        record(3, Transport::Tcp, 1, TCP_FLAG_SYN, 1000, &[], 0, ts),
        record(
            3,
            Transport::Tcp,
            1,
            TCP_FLAG_ACK,
            1001,
            payload,
            payload.len() as u16,
            ts,
        ),
    ]
}

/// Build an `Rpc` backed by the real supervisor + pipeline + spool and a
/// scripted kernel. This is the production composition minus the UDS server.
fn supervised_rpc(script: FakeScript) -> (Rpc, Arc<CapturePipeline>, std::path::PathBuf) {
    supervised_rpc_with(script, vec![FakeScript::ok(Vec::new())])
}

fn supervised_rpc_with(
    script: FakeScript,
    reload: Vec<FakeScript>,
) -> (Rpc, Arc<CapturePipeline>, std::path::PathBuf) {
    let dir = temp_dir("e2e");
    let spool = open_spool(&SpoolConfig {
        path: dir.join("spool"),
        quota_bytes: 8 * 1024 * 1024,
    })
    .unwrap();
    let identity = DeterministicIdentity::new(IdSource::new_run("inst", spool.epoch()));
    let pipeline = Arc::new(CapturePipeline::new(
        identity,
        ClockAnchor {
            mono_ns: 0,
            wall_ms: 1_765_000_000_000,
        },
        spool.clone(),
        crate::history::HistoryStore::new(crate::history::HistoryConfig::default()).unwrap(),
        Arc::new(NullMirror),
        128,
    ));
    let counters = Arc::new(FakeCounters::default());
    let state = Arc::new(State::new(
        "inst",
        Box::new(FakeKernel::new(counters.clone(), script)),
    ));
    let factory: KernelFactory = ScriptedFactory::new(counters.clone(), reload).kernel_factory();
    let supervisor = CaptureSupervisor::new(
        state.clone(),
        pipeline.clone(),
        crate::flows::Limits::default(),
        CancellationToken::new(),
        factory,
        fixed_resolver(3),
        None,
    );
    let rpc = Rpc::new(state, CancellationToken::new())
        .with_capture(spool, dir.join("spool"), pipeline.clone())
        .with_supervisor(supervisor);
    (rpc, pipeline, dir)
}

fn guard_service(revision: u64) -> v1::ApplyServiceSnapshotRequest {
    v1::ApplyServiceSnapshotRequest {
        revision,
        actor: Some(actor()),
        request_id: "apply-1".into(),
        flag_pattern: String::new(),
        services: vec![v1::ServiceConfig {
            id: "svc".into(),
            transport: v1::Transport::Tcp as i32,
            enabled: true,
            protocol_id: "raw".into(),
            backend: Some(v1::ServiceBackend {
                kind: v1::BackendKind::Guard as i32,
                inspection_mode: v1::InspectionMode::Observe as i32,
                guard: Some(v1::GuardScope {
                    interfaces: vec!["lab0".into()],
                    local_addresses: vec!["10.213.77.1".into()],
                    service_ports: vec![21080],
                    on_unavailable: v1::UnavailablePolicy::Allow as i32,
                }),
            }),
            ..Default::default()
        }],
    }
}

#[tokio::test]
async fn python_inventory_failure_preserves_status_and_recovers_after_reset() {
    use crate::inspection::python::{PythonPool, PythonPoolConfig};
    let dir = temp_dir("inventory");
    let root = dir.join("programs");
    let mut rpc = rpc();
    let rules = Arc::new(crate::inspection::rules::RuleCoordinator::new());
    rules.set_python_pool(Arc::new(
        PythonPool::new(PythonPoolConfig {
            program_root: root.clone(),
            deadline_ms: 500,
        })
        .unwrap(),
    ));
    rules.stats().hit("active");
    rpc.rules = Some(rules);
    let status = async || {
        rpc.get_status(tonic::Request::new(GuardStatusRequest {}))
            .await
            .unwrap()
            .into_inner()
    };
    std::fs::write(&root, b"not a directory").unwrap();
    let failed = status().await;
    assert!(failed.python_inventory_unavailable);
    assert_eq!(failed.rule_hits["active"], 1);
    assert!(failed.last_error.contains("program inventory unavailable"));
    std::fs::remove_file(&root).unwrap();
    let restored = status().await;
    assert!(!restored.python_inventory_unavailable);
    assert!(restored.last_error.is_empty());
    assert!(restored.python_programs.is_empty());
    assert!(root.is_dir());
    for i in 0..17 {
        std::fs::write(root.join(format!("{i}.py")), b"").unwrap();
    }
    let full = status().await;
    assert!(full.python_inventory_unavailable);
    assert!(full.last_error.contains("program inventory unavailable"));
    assert!(full.python_programs.is_empty());
    assert_eq!(full.rule_hits["active"], 1);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn python_program_save_validation_status_and_removal() {
    if !std::path::Path::new("/usr/bin/bwrap").exists() {
        return;
    }
    use crate::inspection::python::{PythonPool, PythonPoolConfig};
    use sha2::{Digest, Sha256};
    let dir = temp_dir("program");
    let root = dir.join("programs");
    let mut rpc = rpc();
    let rules = Arc::new(crate::inspection::rules::RuleCoordinator::new());
    rules.set_python_pool(Arc::new(
        PythonPool::new(PythonPoolConfig {
            program_root: root.clone(),
            deadline_ms: 500,
        })
        .unwrap(),
    ));
    rpc.rules = Some(rules);
    let store = async |id: &str, source: &str, validate_only: bool| {
        rpc.store_python_program(tonic::Request::new(v1::StorePythonProgramRequest {
            filter_id: id.into(),
            source: source.into(),
            actor: Some(actor()),
            request_id: "save".into(),
            validate_only,
        }))
        .await
        .unwrap()
        .into_inner()
    };
    let code = "from hydra_filters import DROP\ndef raw_filter(p): return DROP";
    let path = root.join("one.py");
    assert!(!store("../bad", code, false).await.applied);
    assert!(!store("one", &"x".repeat(65537), false).await.applied);
    assert!(store("one", code, true).await.error_code.is_empty());
    assert!(!path.exists());
    assert!(store("one", code, false).await.applied);
    let err = store("one", "def check(x): return True", false).await;
    assert_eq!(err.error_code, "python_program_invalid");
    assert_eq!(err.error_message, "no_handler");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), code);
    let status = async || {
        rpc.get_status(tonic::Request::new(GuardStatusRequest {}))
            .await
            .unwrap()
            .into_inner()
    };
    assert_eq!(
        status().await.python_programs["one"],
        format!("{:x}", Sha256::digest(code))
    );
    rpc.remove_python_program(tonic::Request::new(v1::RemovePythonProgramRequest {
        filter_id: "one".into(),
        actor: Some(actor()),
        request_id: "remove".into(),
    }))
    .await
    .unwrap();
    assert!(!path.exists());
    assert!(status().await.python_programs.is_empty());
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn status_is_honest_on_an_objectless_build() {
    let rpc = rpc();
    let status = rpc
        .get_status(tonic::Request::new(GuardStatusRequest {}))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(status.instance_id, "guard-instance");
    assert!(status.python_programs.is_empty());
    assert!(!status.python_enabled);
    assert!(!status.kernel_available);
    assert_eq!(
        status.supported_inspection_modes,
        vec![v1::InspectionMode::Observe as i32]
    );
    assert!(
        !status
            .supported_inspection_modes
            .contains(&(v1::InspectionMode::StrictResponse as i32))
    );
    assert_eq!(status.applied_services_revision, 0);
    let capture = status.capture.unwrap();
    assert!(!capture.durable);
    assert_eq!(
        capture.tcx_probe,
        hydra_wire::guard::TcxProbeState::Unsupported as i32
    );
    assert!(!capture.cleanup_verified);
    assert!(capture.attachments.is_empty());
    assert!(capture.kernel_object_sha256.is_empty());
}

/// A service snapshot request with one Guard service whose inspection mode and
/// optional relay destination are chosen by the caller.
fn guard_service_mode(
    revision: u64,
    mode: v1::InspectionMode,
    relay: Option<v1::RelayConfig>,
) -> v1::ApplyServiceSnapshotRequest {
    v1::ApplyServiceSnapshotRequest {
        revision,
        actor: Some(actor()),
        request_id: "apply-1".into(),
        flag_pattern: String::new(),
        services: vec![v1::ServiceConfig {
            id: "svc".into(),
            transport: v1::Transport::Tcp as i32,
            enabled: true,
            protocol_id: "raw".into(),
            backend: Some(v1::ServiceBackend {
                kind: v1::BackendKind::Guard as i32,
                inspection_mode: mode as i32,
                guard: Some(v1::GuardScope {
                    interfaces: vec!["lab0".into()],
                    local_addresses: vec!["10.213.77.1".into()],
                    service_ports: vec![21080],
                    on_unavailable: v1::UnavailablePolicy::Allow as i32,
                }),
            }),
            relay,
            ..Default::default()
        }],
    }
}

/// A second service carrying a relay destination, so a snapshot exercises both
/// the kernel/INLINE plane and the relay listeners in one apply.
fn relay_service(revision: u64) -> v1::ApplyServiceSnapshotRequest {
    let mut request = guard_service_mode(revision, v1::InspectionMode::Observe, None);
    let mut service = request.services.pop().unwrap();
    service.id = "relay-svc".into();
    if let Some(backend) = service.backend.as_mut()
        && let Some(guard) = backend.guard.as_mut()
    {
        guard.service_ports = vec![21090];
    }
    service.relay = Some(v1::RelayConfig {
        host: "192.0.2.10".into(),
        port: 21081,
        substitute: v1::FlagSubstitution::None as i32,
    });
    let mut inline = guard_service_mode(revision, v1::InspectionMode::Inline, None);
    let inline_service = inline.services.pop().unwrap();
    request.services = vec![inline_service, service];
    request
}

/// A lease fake without nft: expiry bookkeeping in memory.
#[derive(Default)]
struct StatusFakeLease {
    held_until: std::sync::Mutex<Option<u64>>,
}

impl crate::enforcement::inline::lifecycle::LeaseStore for StatusFakeLease {
    fn expiry(
        &self,
        _instance: &str,
    ) -> Result<Option<u64>, crate::enforcement::inline::backend::InlineError> {
        Ok(*self.held_until.lock().unwrap())
    }
    fn write(
        &self,
        _instance: &str,
        expiry: u64,
        _refresh: u64,
    ) -> Result<(), crate::enforcement::inline::backend::InlineError> {
        *self.held_until.lock().unwrap() = Some(expiry);
        Ok(())
    }
}

/// A relay nft fake without nft: batches recorded, scripted failures. The
/// apply flow issues a tolerated `remove` batch before every install, so a
/// scripted failure targets batches after `fail_from` (1 = the install).
#[derive(Default)]
struct StatusFakeRelayNft {
    fail_from: std::sync::atomic::AtomicUsize,
    batches: std::sync::Mutex<Vec<serde_json::Value>>,
}

impl RelayNft for std::sync::Arc<StatusFakeRelayNft> {
    fn install(&self, batch: &serde_json::Value) -> Result<(), RelayError> {
        let count = {
            let mut batches = self.batches.lock().unwrap();
            batches.push(batch.clone());
            batches.len()
        };
        if self
            .fail_from
            .load(std::sync::atomic::Ordering::SeqCst)
            .checked_sub(1)
            .is_some_and(|allowed| count > allowed)
        {
            return Err(RelayError {
                code: "relay_nft_failed",
                message: "scripted nft failure".into(),
            });
        }
        Ok(())
    }
    fn remove_table(&self, _instance: &str) -> Result<(), RelayError> {
        Ok(())
    }
    fn owned_tables(&self) -> Result<Vec<String>, RelayError> {
        Ok(Vec::new())
    }
}

/// A supervised rpc that also carries a fake-backed INLINE lifecycle and a
/// fake-nft relay manager: the production composition minus the host effects.
fn full_rpc(
    inline_fail_binds: usize,
    relay_fail_from: usize,
    redirect_port_min: u16,
) -> (
    Rpc,
    crate::enforcement::inline::backend::fake::FakeBackend,
    Arc<StatusFakeRelayNft>,
) {
    let (mut rpc, _pipeline, dir) = supervised_rpc(FakeScript::ok(Vec::new()));
    let backend = crate::enforcement::inline::backend::fake::FakeBackend::with_facts(
        crate::enforcement::inline::backend::QueueFacts {
            queue_num: 100,
            reply_queue_num: 101,
            bound: true,
            queue_max_len: 128,
            copy_range_bytes: 4096,
        },
    );
    let inline_backend = backend.clone();
    let lifecycle = crate::enforcement::inline::lifecycle::InlineLifecycle::with_lease(
        "guard-instance",
        crate::config::InlineConfig {
            enabled: true,
            ..crate::config::InlineConfig::default()
        },
        Box::new(move || {
            Box::new(inline_backend.clone())
                as Box<dyn crate::enforcement::inline::backend::InlineBackend>
        }),
        Arc::new(StatusFakeLease::default()),
    );
    if inline_fail_binds > 0 {
        backend.state.lock().unwrap().fail_binds = inline_fail_binds;
    }
    rpc.inline = Some(lifecycle);
    rpc.inline_enabled = true;
    let nft = Arc::new(StatusFakeRelayNft::default());
    if relay_fail_from > 0 {
        nft.fail_from
            .store(relay_fail_from, std::sync::atomic::Ordering::SeqCst);
    }
    rpc.relay = Some(RelayManager::new(
        crate::telemetry::relay::RelayTelemetry::default(),
        CancellationToken::new(),
        rpc.state.clone(),
        None,
        Box::new(nft.clone()),
        "guard-instance",
        RedirectPorts {
            min: redirect_port_min,
            max: redirect_port_min.saturating_add(63),
        },
    ));
    let _ = dir;
    (rpc, backend, nft)
}

#[tokio::test]
async fn apply_is_refused_without_a_kernel_and_never_fakes_applied() {
    let rpc = rpc();
    let result = rpc
        .apply_service_snapshot(tonic::Request::new(guard_service(2)))
        .await
        .unwrap()
        .into_inner();
    assert!(!result.applied);
    assert_eq!(result.error_code, "kernel_unavailable");
    assert_eq!(result.applied_revision, 0);
    assert_eq!(rpc.state.desired_services_revision(), 2);
    assert_eq!(rpc.state.applied_services_revision(), 0);
}

#[tokio::test]
async fn an_unsupported_mode_is_refused_before_the_kernel_gate() {
    let rpc = rpc();
    let mut request = guard_service(3);
    request.services[0]
        .backend
        .as_mut()
        .unwrap()
        .inspection_mode = v1::InspectionMode::StrictResponse as i32;
    let result = rpc
        .apply_service_snapshot(tonic::Request::new(request))
        .await
        .unwrap()
        .into_inner();
    assert!(!result.applied);
    // STRICT_RESPONSE is refused by the domain capability check and by Guard's
    // mode gate; the important invariant is that it is never applied.
    assert!(
        matches!(
            result.error_code.as_str(),
            "unsupported_mode" | "invalid_snapshot"
        ),
        "{result:?}"
    );
    assert_eq!(rpc.state.applied_services_revision(), 0);
}

#[tokio::test]
async fn ack_without_a_spool_is_a_failed_precondition_not_a_success() {
    let rpc = rpc();
    let error = rpc
        .ack_capture(tonic::Request::new(v1::AckCaptureRequest {
            proxy_epoch_id: "epoch".into(),
            through_sequence: 4,
            actor: Some(v1::Actor {
                r#type: 1,
                user_id: "u".into(),
                username: "u".into(),
                ..Default::default()
            }),
            request_id: "r".into(),
        }))
        .await
        .unwrap_err();
    assert_eq!(error.code(), tonic::Code::FailedPrecondition);
}

#[tokio::test]
async fn telemetry_without_a_spool_is_a_failed_precondition() {
    let rpc = rpc();
    let error = rpc
        .stream_telemetry(tonic::Request::new(v1::StreamTelemetryRequest {
            max_events_per_batch: 0,
            capture_protocol_version: 1,
            spool_epoch_id: String::new(),
            after_sequence: 0,
        }))
        .await
        .unwrap_err();
    assert_eq!(error.code(), tonic::Code::FailedPrecondition);
}

#[tokio::test]
async fn capture_body_without_capture_is_a_failed_precondition() {
    let rpc = rpc();
    let error = rpc
        .get_capture_body(tonic::Request::new(v1::GetCaptureBodyRequest {
            flow_id: "f".into(),
            message_id: "m".into(),
            generation: None,
            offset: 0,
            limit: 1024,
            actor: Some(v1::Actor {
                r#type: 1,
                user_id: "u".into(),
                username: "u".into(),
                ..Default::default()
            }),
            request_id: "r".into(),
        }))
        .await
        .unwrap_err();
    assert_eq!(error.code(), tonic::Code::FailedPrecondition);
}

#[tokio::test]
async fn capture_body_requires_provenance_and_a_bounded_limit() {
    let rpc = rpc();
    let missing_actor = rpc
        .get_capture_body(tonic::Request::new(v1::GetCaptureBodyRequest {
            flow_id: "f".into(),
            message_id: "m".into(),
            generation: None,
            offset: 0,
            limit: 1024,
            actor: None,
            request_id: "r".into(),
        }))
        .await
        .unwrap_err();
    assert_eq!(missing_actor.code(), tonic::Code::InvalidArgument);
}

#[tokio::test]
async fn flow_history_is_not_fabricated() {
    let rpc = rpc();
    let error = rpc
        .get_flow_history(tonic::Request::new(v1::GetFlowHistoryRequest {
            flow_id: "f".into(),
        }))
        .await
        .unwrap_err();
    assert_eq!(error.code(), tonic::Code::FailedPrecondition);
}

#[tokio::test]
async fn mirror_revision_zero_is_never_reported_applied() {
    let rpc = rpc();
    // No engine, revision 0: the RPC must refuse with the actual (unapplied)
    // revision and a typed code, never a success.
    let result = rpc
        .apply_mirror_snapshot(tonic::Request::new(hydra_wire::guard::MirrorApplyRequest {
            revision: 0,
            request_id: "r".into(),
            actor: Some(v1::Actor {
                r#type: 1,
                user_id: "u".into(),
                username: "u".into(),
                ..Default::default()
            }),
            snapshot: Some(hydra_wire::guard::MirrorSnapshot {
                revision: 0,
                ..Default::default()
            }),
        }))
        .await
        .unwrap()
        .into_inner();
    assert!(!result.applied);
    assert_eq!(result.error_code, "invalid_revision");
    assert_eq!(result.applied_revision, 0);
    assert_eq!(rpc.state.applied_mirror_revision(), 0);
}

#[tokio::test]
async fn mirror_apply_without_an_engine_is_refused_with_the_desired_revision() {
    let rpc = rpc();
    let result = rpc
        .apply_mirror_snapshot(tonic::Request::new(hydra_wire::guard::MirrorApplyRequest {
            revision: 3,
            request_id: "r".into(),
            actor: Some(v1::Actor {
                r#type: 1,
                user_id: "u".into(),
                username: "u".into(),
                ..Default::default()
            }),
            snapshot: Some(hydra_wire::guard::MirrorSnapshot {
                revision: 3,
                ..Default::default()
            }),
        }))
        .await
        .unwrap()
        .into_inner();
    assert!(!result.applied);
    assert_eq!(result.error_code, "mirror_unavailable");
    assert_eq!(result.applied_revision, 0);
    assert!(result.error_message.contains('3'));
}

#[tokio::test]
async fn mirror_is_reported_off_until_wired() {
    use hydra_wire::guard::guard_control_server::GuardControl;
    let rpc = rpc();
    let status = rpc
        .get_mirror_status(tonic::Request::new(
            hydra_wire::guard::MirrorStatusRequest {},
        ))
        .await
        .unwrap()
        .into_inner();
    assert!(!status.enabled);
    assert_eq!(status.applied_revision, 0);
}

#[tokio::test]
async fn apply_snapshot_starts_capture_and_a_record_reaches_the_spool() {
    let (rpc, pipeline, dir) = supervised_rpc(FakeScript::ok(scripted_records()));
    let result = rpc
        .apply_service_snapshot(tonic::Request::new(guard_service(1)))
        .await
        .unwrap()
        .into_inner();
    assert!(result.applied, "{result:?}");
    assert_eq!(result.applied_revision, 1);

    let spool = pipeline.spool().clone();
    let mut events = Vec::new();
    for _ in 0..200 {
        if spool.status().durable_seq >= 2 {
            events = spool
                .replay(spool.epoch(), 0, 16)
                .await
                .unwrap()
                .into_iter()
                .flat_map(|batch| batch.events)
                .collect();
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let ping = events
        .iter()
        .find_map(|event| match &event.payload {
            Some(v1::event::Payload::Capture(capture)) => Some(capture.clone()),
            _ => None,
        })
        .expect("a capture message reached the durable spool");
    assert_eq!(ping.preview, b"PING");
    assert_eq!(ping.generation, 4);

    // The same message is readable as a body through the real RPC: the stored
    // generation succeeds, a wrong generation or flow is refused.
    let body_request = |generation: Option<u64>, flow_id: &str| v1::GetCaptureBodyRequest {
        flow_id: flow_id.into(),
        message_id: ping.message_id.clone(),
        generation,
        offset: 0,
        limit: 4096,
        actor: Some(actor()),
        request_id: "body".into(),
    };
    let body = rpc
        .get_capture_body(tonic::Request::new(body_request(
            Some(ping.generation),
            &ping.flow_id,
        )))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(body.data, b"PING");
    assert_eq!(body.generation, ping.generation);
    let wrong_gen = rpc
        .get_capture_body(tonic::Request::new(body_request(
            Some(ping.generation + 1),
            &ping.flow_id,
        )))
        .await
        .unwrap_err();
    assert_eq!(wrong_gen.code(), tonic::Code::FailedPrecondition);
    let wrong_flow = rpc
        .get_capture_body(tonic::Request::new(body_request(
            Some(ping.generation),
            "another-flow",
        )))
        .await
        .unwrap_err();
    assert_eq!(wrong_flow.code(), tonic::Code::NotFound);

    // Status reads the live spool, not a frozen startup snapshot.
    let status = rpc
        .get_status(tonic::Request::new(GuardStatusRequest {}))
        .await
        .unwrap()
        .into_inner();
    let capture = status.capture.expect("capture status");
    assert!(capture.durable, "durable_sequence advanced");
    assert_eq!(capture.durable_sequence, 2);

    // Detach via an empty snapshot: no attachment, applied revision advances.
    let empty = v1::ApplyServiceSnapshotRequest {
        revision: 9,
        actor: Some(actor()),
        request_id: "apply-empty".into(),
        services: Vec::new(),
        flag_pattern: String::new(),
    };
    let result = rpc
        .apply_service_snapshot(tonic::Request::new(empty))
        .await
        .unwrap()
        .into_inner();
    assert!(result.applied);
    assert_eq!(result.applied_revision, 9);
    std::fs::remove_dir_all(dir).ok();
}

/// I2: a record older than the retained scope cutover (stale_scope) and a record
/// that fails normalisation (decode_rejected) are fed through the real
/// `handle_records` drain path, sharing the RPC's live gauges, and surfaced by the
/// same `GetStatus` call with capture marked degraded.
#[tokio::test]
async fn userspace_drain_loss_is_surfaced_in_status() {
    let (rpc, pipeline, dir) = supervised_rpc(FakeScript::ok(Vec::new()));
    let live = rpc
        .live
        .clone()
        .expect("supervisor-backed rpc exposes live gauges");

    // Index A active since t=1000, replaced by B at t=2000. A record with
    // timestamp < 1000 predates the retained cutover history -> stale_scope.
    let index_a = crate::config::scope::ScopePlan {
        services: vec![crate::config::scope::ScopeService {
            service_id: "svc".into(),
            transport: Transport::Tcp,
            interface: "lab0".into(),
            local_address: "10.213.77.1".parse().unwrap(),
            ports: vec![21080],
            on_unavailable: Default::default(),
            inspection_mode: hydra_domain::InspectionMode::Observe,
            decoder: None,
            relay: None,
        }],
    }
    .index(&std::collections::HashMap::from([(
        "lab0".to_string(),
        3u32,
    )]))
    .unwrap();
    let handle = crate::capture::parking_lot_scope::ScopeHandle::new(index_a, 1_000);
    handle.replace(crate::config::scope::ScopeIndex::default(), 2_000);

    let mut task = crate::capture::task::CaptureTask::from_limits(
        pipeline.identity(),
        crate::flows::Limits::default(),
        pipeline.clone(),
    )
    .unwrap()
    .with_live(live);

    // Stale: captured before the first cutover (timestamp 500 < 1000).
    let stale = record(3, Transport::Tcp, 1, TCP_FLAG_ACK, 1, b"old", 3, 500);
    // Rejected: direction says egress but the addresses say ingress.
    let bad = record(3, Transport::Tcp, 2, TCP_FLAG_ACK, 2, b"bad", 3, 1_500);
    let accepted = task.handle_records(vec![Ok(stale), Ok(bad)], &handle, 1);
    assert_eq!(accepted, 0, "neither record produces a message");

    let status = rpc
        .get_status(tonic::Request::new(GuardStatusRequest {}))
        .await
        .unwrap()
        .into_inner();
    let capture = status.capture.expect("capture status");
    assert!(
        capture
            .loss
            .get("userspace_stale_scope")
            .copied()
            .unwrap_or(0)
            >= 1,
        "stale_scope loss surfaced: {:?}",
        capture.loss
    );
    assert!(
        capture
            .loss
            .get("userspace_decode_rejected")
            .copied()
            .unwrap_or(0)
            >= 1,
        "decode_rejected loss surfaced: {:?}",
        capture.loss
    );
    assert!(
        capture.degraded,
        "capture is degraded when userspace drops records"
    );
    std::fs::remove_dir_all(dir).ok();
}

/// C1 (production handler): apply PING -> empty detach -> apply PONG. The second
/// apply must start a fresh capturing task whose body is readable, proving the
/// detach did not permanently cancel capture.
#[tokio::test]
async fn apply_captures_again_after_a_detach() {
    let (rpc, pipeline, dir) = supervised_rpc_with(
        FakeScript::ok(payload_records(b"PING")),
        vec![FakeScript::ok(payload_records(b"PONG"))],
    );

    // rev1: PING.
    let first = rpc
        .apply_service_snapshot(tonic::Request::new(guard_service(1)))
        .await
        .unwrap()
        .into_inner();
    assert!(first.applied, "{first:?}");
    let mut ping_seen = false;
    for _ in 0..300 {
        if pipeline.spool().status().durable_seq >= 2 {
            ping_seen = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(ping_seen, "PING became durable");

    // rev2: empty detach.
    let empty = v1::ApplyServiceSnapshotRequest {
        revision: 2,
        actor: Some(actor()),
        request_id: "detach".into(),
        services: Vec::new(),
        flag_pattern: String::new(),
    };
    let detached = rpc
        .apply_service_snapshot(tonic::Request::new(empty))
        .await
        .unwrap()
        .into_inner();
    assert!(detached.applied);
    assert_eq!(detached.applied_revision, 2);

    // rev3: re-apply; a fresh task must capture PONG.
    let third = rpc
        .apply_service_snapshot(tonic::Request::new(guard_service(3)))
        .await
        .unwrap()
        .into_inner();
    assert!(third.applied, "{third:?}");
    assert_eq!(third.applied_revision, 3);

    let mut pong = None;
    for _ in 0..300 {
        let batches = pipeline
            .spool()
            .replay(pipeline.spool().epoch(), 0, 32)
            .await
            .unwrap();
        if let Some(capture) =
            batches
                .into_iter()
                .flat_map(|batch| batch.events)
                .find_map(|event| match event.payload {
                    Some(v1::event::Payload::Capture(capture)) if capture.preview == b"PONG" => {
                        Some(capture)
                    }
                    _ => None,
                })
        {
            pong = Some(capture);
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let pong = pong.expect("PONG captured after the detach");

    // The captured PONG is readable as a body through the same RPC.
    let body = rpc
        .get_capture_body(tonic::Request::new(v1::GetCaptureBodyRequest {
            flow_id: pong.flow_id.clone(),
            message_id: pong.message_id.clone(),
            generation: Some(pong.generation),
            offset: 0,
            limit: 4096,
            actor: Some(actor()),
            request_id: "body".into(),
        }))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(body.data, b"PONG");
    std::fs::remove_dir_all(dir).ok();
}

// ---------------------------------------------------------------------------
// GuardTelemetry stream contract on a real durable spool.
//
// These are in-memory/in-process unit tests: the handler is invoked directly and
// the returned stream is drained from its bounded channel. No socket, listener,
// network call or Core process is involved.
// ---------------------------------------------------------------------------

/// Build an `Rpc` whose only capture dependency is a real durable spool. The
/// telemetry handler reads that spool directly, so no supervisor or pipeline is
/// needed to exercise the stream contract.
fn spool_rpc(
    name: &str,
    events: usize,
) -> (
    Rpc,
    Arc<hydra_capture::CaptureSpool>,
    std::path::PathBuf,
    CancellationToken,
) {
    let dir = temp_dir(name);
    let spool = open_spool(&SpoolConfig {
        path: dir.join("spool"),
        quota_bytes: 8 * 1024 * 1024,
    })
    .unwrap();
    for _ in 0..events {
        assert_eq!(
            spool.try_admit(spool_event()),
            hydra_capture::AdmissionOutcome::Admitted,
            "test event must be admitted"
        );
    }
    let shutdown = CancellationToken::new();
    let mut rpc = Rpc::new(
        Arc::new(State::new(
            "guard-instance",
            Box::new(UnavailableKernel::new()),
        )),
        shutdown.clone(),
    );
    rpc.spool = Some(spool.clone());
    rpc.spool_path = Some(dir.join("spool"));
    (rpc, spool, dir, shutdown)
}

fn spool_event() -> v1::Event {
    v1::Event {
        event_id: uuid::Uuid::new_v4().to_string(),
        occurred_at: Some(prost_types::Timestamp {
            seconds: 1_700_000_000,
            nanos: 0,
        }),
        service_id: "svc".into(),
        flow_id: "flow-1".into(),
        payload: Some(v1::event::Payload::Capture(v1::CaptureMessage {
            message_id: uuid::Uuid::new_v4().to_string(),
            state: 3,
            revision: 1,
            ..Default::default()
        })),
        ..Default::default()
    }
}

fn telemetry_request(epoch: &str, after: u64) -> v1::StreamTelemetryRequest {
    v1::StreamTelemetryRequest {
        max_events_per_batch: 0,
        capture_protocol_version: 1,
        spool_epoch_id: epoch.into(),
        after_sequence: after,
    }
}

/// Drain a telemetry stream until at least `min_events` events arrived. The
/// deadline keeps a stalled stream a test failure instead of a hang.
async fn read_batches(
    stream: &mut super::telemetry::TelemetryStream,
    min_events: usize,
) -> Vec<v1::EventBatch> {
    let mut batches = Vec::new();
    let mut seen = 0usize;
    while seen < min_events {
        let next = tokio::time::timeout(std::time::Duration::from_secs(5), stream.next())
            .await
            .expect("telemetry stream yielded a batch before the deadline");
        match next {
            Some(Ok(batch)) => {
                seen += batch.events.len();
                batches.push(batch);
            }
            Some(Err(error)) => panic!("telemetry stream error: {error}"),
            None => panic!("telemetry stream ended before {min_events} events"),
        }
    }
    batches
}

fn sequences(batches: &[v1::EventBatch]) -> Vec<u64> {
    batches
        .iter()
        .flat_map(|batch| batch.events.iter().map(|event| event.capture_sequence))
        .collect()
}

async fn wait_durable(spool: &hydra_capture::CaptureSpool, through: u64) {
    for _ in 0..200 {
        if spool.status().durable_seq >= through {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    panic!(
        "spool did not reach durable sequence {through}: {:?}",
        spool.status()
    );
}

/// TB-02 contract case 3: a stale non-empty epoch (Core holds the committed
/// epoch of a spool that was reset/replaced) must be served as the source's
/// *current* epoch starting at sequence 0, never refused with a permanent
/// FAILED_PRECONDITION and never resumed from the client's stale cursor. Core's
/// existing consumer turns the delivered epoch change into `spool_epoch_change`.
#[tokio::test]
async fn a_stale_nonempty_epoch_is_served_as_the_current_epoch_from_zero() {
    let (rpc, spool, dir, shutdown) = spool_rpc("stale-epoch", 3);
    let current = spool.epoch().to_owned();
    let mut stream = rpc
        .stream_telemetry(tonic::Request::new(telemetry_request(
            "epoch-from-a-replaced-spool",
            7,
        )))
        .await
        .expect("a stale epoch is an epoch change, not a permanent refusal")
        .into_inner();
    let batches = read_batches(&mut stream, 3).await;
    assert!(
        batches.iter().all(|batch| batch.proxy_epoch_id == current),
        "every delivered batch is stamped with the current source epoch"
    );
    assert_eq!(
        sequences(&batches),
        vec![1, 2, 3],
        "the stale cursor is discarded, not reused"
    );
    // Status advertises the same current epoch the stream adopted: the readiness
    // source and the served stream never disagree about the source epoch.
    let status = rpc
        .get_status(tonic::Request::new(GuardStatusRequest {}))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(status.epoch_id, current);
    assert_eq!(
        status.capture.expect("capture status").spool_epoch_id,
        current
    );
    shutdown.cancel();
    std::fs::remove_dir_all(dir).ok();
}

/// The stale cursor can be arbitrarily large (or simply ahead of a reset
/// spool). It must not skip the new epoch's retained records or clamp them away.
#[tokio::test]
async fn a_stale_epoch_ignores_an_arbitrarily_large_stale_cursor() {
    let (rpc, spool, dir, shutdown) = spool_rpc("stale-epoch-huge", 2);
    let current = spool.epoch().to_owned();
    let mut stream = rpc
        .stream_telemetry(tonic::Request::new(telemetry_request(
            "epoch-from-a-replaced-spool",
            u64::MAX,
        )))
        .await
        .expect("a stale epoch with a huge cursor is still an epoch change")
        .into_inner();
    let batches = read_batches(&mut stream, 2).await;
    assert!(batches.iter().all(|batch| batch.proxy_epoch_id == current));
    assert_eq!(sequences(&batches), vec![1, 2]);
    shutdown.cancel();
    std::fs::remove_dir_all(dir).ok();
}

/// TB-02 contract case 1: a matching epoch resumes exactly at the committed
/// cursor and delivers the current epoch.
#[tokio::test]
async fn a_matching_epoch_resumes_at_the_committed_cursor() {
    let (rpc, spool, dir, shutdown) = spool_rpc("matching-epoch", 4);
    let current = spool.epoch().to_owned();
    let mut stream = rpc
        .stream_telemetry(tonic::Request::new(telemetry_request(&current, 2)))
        .await
        .expect("a matching epoch opens")
        .into_inner();
    let batches = read_batches(&mut stream, 2).await;
    assert!(batches.iter().all(|batch| batch.proxy_epoch_id == current));
    assert_eq!(
        sequences(&batches),
        vec![3, 4],
        "a same-epoch resume keeps the client cursor"
    );
    shutdown.cancel();
    std::fs::remove_dir_all(dir).ok();
}

/// TB-02 contract case 2: a fresh Core sends an empty epoch and adopts the
/// current source epoch from the start without an invented loss.
#[tokio::test]
async fn an_empty_epoch_adopts_the_current_epoch_from_zero() {
    let (rpc, spool, dir, shutdown) = spool_rpc("empty-epoch-fresh", 3);
    let current = spool.epoch().to_owned();
    let mut stream = rpc
        .stream_telemetry(tonic::Request::new(telemetry_request("", 0)))
        .await
        .expect("an empty epoch opens")
        .into_inner();
    let batches = read_batches(&mut stream, 3).await;
    assert!(batches.iter().all(|batch| batch.proxy_epoch_id == current));
    assert_eq!(sequences(&batches), vec![1, 2, 3]);
    shutdown.cancel();
    std::fs::remove_dir_all(dir).ok();
}

/// A Core cursor below the spool's ACK floor (a restored Core database against
/// a live Guard) must receive an explicit loss for the trimmed range before
/// records resume: Core only moves its cursor over contiguous records or an
/// explicit loss, so a silent clamp would wedge replay forever.
#[tokio::test]
async fn a_cursor_below_the_acked_floor_is_reported_as_an_explicit_loss() {
    let (rpc, spool, dir, shutdown) = spool_rpc("floor-loss", 4);
    let current = spool.epoch().to_owned();
    // A previous Core committed through 3; the spool's floor covers 1..=3.
    for _ in 0..200 {
        if spool.status().durable_seq >= 4 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let acked = spool.ack(&current, 3).await.unwrap();
    assert_eq!(acked, 3);
    let mut stream = rpc
        .stream_telemetry(tonic::Request::new(telemetry_request(&current, 1)))
        .await
        .expect("a matching epoch with a low cursor opens")
        .into_inner();
    let batches = read_batches(&mut stream, 1).await;
    let loss = batches
        .iter()
        .flat_map(|batch| batch.events.iter())
        .find_map(|event| match event.payload.as_ref() {
            Some(v1::event::Payload::Loss(loss)) => Some(loss.clone()),
            _ => None,
        })
        .expect("the trimmed prefix is reported before records resume");
    assert_eq!(
        (
            loss.first_sequence,
            loss.last_sequence,
            loss.reason.as_str()
        ),
        (2, 3, "spool_floor_advanced"),
        "{loss:?}"
    );
    shutdown.cancel();
    std::fs::remove_dir_all(dir).ok();
}

/// Existing empty-epoch semantics are preserved: the cursor is honoured, it is
/// not silently forced back to zero.
#[tokio::test]
async fn an_empty_epoch_still_resumes_at_the_requested_cursor() {
    let (rpc, spool, dir, shutdown) = spool_rpc("empty-epoch-resume", 4);
    let current = spool.epoch().to_owned();
    let mut stream = rpc
        .stream_telemetry(tonic::Request::new(telemetry_request("", 1)))
        .await
        .expect("an empty epoch with a cursor opens")
        .into_inner();
    let batches = read_batches(&mut stream, 3).await;
    assert!(batches.iter().all(|batch| batch.proxy_epoch_id == current));
    assert_eq!(sequences(&batches), vec![2, 3, 4]);
    shutdown.cancel();
    std::fs::remove_dir_all(dir).ok();
}

/// TB-02 contract case 4: an ACK naming a stale epoch must still be refused by
/// the spool boundary, while the current epoch is still ACKable. A stale cursor
/// in the stream must never become an ACK against the new epoch.
#[tokio::test]
async fn acking_a_stale_epoch_is_still_refused() {
    let (rpc, spool, dir, shutdown) = spool_rpc("stale-ack", 2);
    let current = spool.epoch().to_owned();
    wait_durable(&spool, 2).await;
    let stale = rpc
        .ack_capture(tonic::Request::new(v1::AckCaptureRequest {
            proxy_epoch_id: "epoch-from-a-replaced-spool".into(),
            through_sequence: 1,
            actor: Some(actor()),
            request_id: "ack-stale".into(),
        }))
        .await
        .unwrap_err();
    assert_eq!(stale.code(), tonic::Code::FailedPrecondition);
    let accepted = rpc
        .ack_capture(tonic::Request::new(v1::AckCaptureRequest {
            proxy_epoch_id: current.clone(),
            through_sequence: 1,
            actor: Some(actor()),
            request_id: "ack-current".into(),
        }))
        .await
        .expect("the current epoch ACK is still accepted")
        .into_inner();
    assert_eq!(accepted.acknowledged_through, 1);
    assert_eq!(accepted.proxy_epoch_id, current);
    shutdown.cancel();
    std::fs::remove_dir_all(dir).ok();
}

/// TB-02 contract case 5: an unsupported capture protocol version is still
/// rejected before the epoch is considered.
#[tokio::test]
async fn an_unsupported_capture_protocol_version_is_still_refused() {
    let (rpc, _spool, dir, shutdown) = spool_rpc("bad-version", 1);
    let mut request = telemetry_request("", 0);
    request.capture_protocol_version = crate::CAPTURE_PROTOCOL_VERSION + 1;
    let error = match rpc.stream_telemetry(tonic::Request::new(request)).await {
        Ok(_) => panic!("an unsupported capture protocol version must be refused"),
        Err(error) => error,
    };
    assert_eq!(error.code(), tonic::Code::FailedPrecondition);
    shutdown.cancel();
    std::fs::remove_dir_all(dir).ok();
}

/// The single-consumer guard is unchanged: a second concurrent stream is still
/// refused so the durable timeline cannot be split into duplicate rows.
#[tokio::test]
async fn a_second_concurrent_telemetry_consumer_is_still_refused() {
    let (rpc, _spool, dir, shutdown) = spool_rpc("single-consumer", 1);
    let first = rpc
        .stream_telemetry(tonic::Request::new(telemetry_request("", 0)))
        .await;
    assert!(first.is_ok(), "the first consumer opens");
    let second = rpc
        .stream_telemetry(tonic::Request::new(telemetry_request("", 0)))
        .await;
    let error = match second {
        Ok(_) => panic!("a second concurrent consumer must be refused"),
        Err(error) => error,
    };
    assert_eq!(error.code(), tonic::Code::AlreadyExists);
    drop(first);
    shutdown.cancel();
    std::fs::remove_dir_all(dir).ok();
}

// ---------------------------------------------------------------------------
// INLINE lifecycle apply honesty (lab defect A): the first apply on a fresh
// lifecycle activates inline and relay, and a failed activation must be
// retried by Core, which requires the Guard to report the snapshot as NOT
// applied (the applied revision restored), never as current.
// ---------------------------------------------------------------------------

/// The first apply on a fresh lifecycle activates INLINE and the relay
/// listeners immediately: no further desired change is needed.
#[tokio::test]
async fn first_apply_activates_inline_and_relay_without_further_change() {
    let (rpc, backend, _nft) = full_rpc(0, 0, 31000);
    let result = rpc
        .apply_service_snapshot(tonic::Request::new(relay_service(1)))
        .await
        .unwrap()
        .into_inner();
    assert!(result.applied, "the first apply must apply: {result:?}");
    let lifecycle = rpc.inline.as_ref().expect("inline lifecycle attached");
    assert!(
        lifecycle.is_live(),
        "the first apply must activate inline immediately"
    );
    assert_eq!(
        backend.state.lock().unwrap().installed_plans.len(),
        1,
        "exactly one activation"
    );
    let rows = rpc.relay_rows().await;
    assert!(
        rows.iter().any(|row| row.state == "running"),
        "the relay listener must be running after the first apply, got {rows:?}"
    );
    let status = rpc
        .get_status(tonic::Request::new(GuardStatusRequest {}))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(
        status.supported_inspection_modes,
        vec![
            v1::InspectionMode::Observe as i32,
            v1::InspectionMode::Inline as i32
        ]
    );
    assert!(status.inline_counters.is_some());
}

/// A failed INLINE activation after the kernel scope applied reports the
/// PARTIAL state honestly: the kernel scope really runs the new plan, so the
/// applied revision stays and the failure is carried as `applied: false` with
/// a stage error. The content fingerprint is cleared, so Core's Force retry of
/// the same revision runs a full apply instead of the identical no-op.
#[tokio::test]
async fn a_failed_inline_activation_reports_the_partial_state() {
    let (rpc, _backend, _nft) = full_rpc(1, 0, 31100);
    let result = rpc
        .apply_service_snapshot(tonic::Request::new(relay_service(1)))
        .await
        .unwrap()
        .into_inner();
    assert!(!result.applied);
    assert_eq!(result.error_code, "inline_activation_failed");
    assert_eq!(
        result.applied_revision, 1,
        "the kernel scope applied: the revision is the truth, never reverted"
    );
    assert!(
        result.error_message.contains("kernel scope applied"),
        "the message names the stage that failed: {result:?}"
    );
    assert_eq!(
        rpc.state.applied_services_fingerprint(),
        None,
        "no fingerprint: a Core retry of the same revision applies in full"
    );
}

// ---------------------------------------------------------------------------
// Service-snapshot idempotency (lab defect O1): an identical snapshot
// re-applied must be a no-op for kernel scope, INLINE and relay; a same-
// revision snapshot with different content is a typed conflict; a flag-
// pattern-only update at the same revision takes effect without cycling the
// inline engine.
// ---------------------------------------------------------------------------

/// An identical snapshot re-applied is a no-op: no inline release/rebind and
/// no relay churn, `applied: true` with the applied revision.
#[tokio::test]
async fn identical_snapshot_reapply_is_a_no_op() {
    let (rpc, backend, _nft) = full_rpc(0, 0, 31300);
    let first = rpc
        .apply_service_snapshot(tonic::Request::new(relay_service(1)))
        .await
        .unwrap()
        .into_inner();
    assert!(first.applied, "the first apply must apply: {first:?}");
    let events_before = backend.state.lock().unwrap().events.clone();
    let plans_before = backend.state.lock().unwrap().installed_plans.len();
    let second = rpc
        .apply_service_snapshot(tonic::Request::new(relay_service(1)))
        .await
        .unwrap()
        .into_inner();
    assert!(
        second.applied,
        "an identical re-apply replies applied: {second:?}"
    );
    assert_eq!(
        second.applied_revision, 1,
        "the applied revision is unchanged"
    );
    assert_eq!(
        backend.state.lock().unwrap().events,
        events_before,
        "an identical re-apply must not release/rebind the inline queue"
    );
    assert_eq!(
        backend.state.lock().unwrap().installed_plans.len(),
        plans_before,
        "an identical re-apply must not rebind the inline engine"
    );
    let rows = rpc.relay_rows().await;
    assert!(
        rows.iter().all(|row| row.state == "running"),
        "the relay listeners keep running untouched, got {rows:?}"
    );
}

/// A same-revision snapshot with different content is refused with the typed
/// `revision_conflict` code (mirrors the rule-snapshot behaviour).
#[tokio::test]
async fn same_revision_with_different_content_is_rejected() {
    let (rpc, _backend, _nft) = full_rpc(0, 0, 31400);
    let first = rpc
        .apply_service_snapshot(tonic::Request::new(relay_service(1)))
        .await
        .unwrap()
        .into_inner();
    assert!(first.applied, "the first apply must apply: {first:?}");
    let mut changed = relay_service(1);
    changed.services[0]
        .backend
        .as_mut()
        .unwrap()
        .guard
        .as_mut()
        .unwrap()
        .local_addresses = vec!["10.213.77.2".into()];
    let second = rpc
        .apply_service_snapshot(tonic::Request::new(changed))
        .await
        .unwrap()
        .into_inner();
    assert!(!second.applied, "different content must not re-apply");
    assert_eq!(second.error_code, "revision_conflict", "{second:?}");
    assert_eq!(second.applied_revision, 1);
}

/// A flag-pattern-only update at the same revision takes effect without
/// cycling the inline engine.
#[tokio::test]
async fn flag_pattern_update_at_same_revision_applies_without_inline_churn() {
    let (rpc, backend, _nft) = full_rpc(0, 0, 31500);
    let first = rpc
        .apply_service_snapshot(tonic::Request::new(relay_service(1)))
        .await
        .unwrap()
        .into_inner();
    assert!(first.applied, "the first apply must apply: {first:?}");
    let events_before = backend.state.lock().unwrap().events.clone();
    let mut update = relay_service(1);
    update.flag_pattern = "FLAG_[0-9]{4}".into();
    let second = rpc
        .apply_service_snapshot(tonic::Request::new(update))
        .await
        .unwrap()
        .into_inner();
    assert!(second.applied, "the pattern update must apply: {second:?}");
    assert_eq!(second.applied_revision, 1);
    assert_eq!(
        backend.state.lock().unwrap().events,
        events_before,
        "a flag-pattern update must not cycle the inline engine"
    );
    assert_eq!(
        rpc.relay
            .as_ref()
            .expect("relay manager attached")
            .pattern_source()
            .await,
        "FLAG_[0-9]{4}",
        "the new flag pattern must be live for the relay substitution"
    );
}
/// A failed relay activation after the kernel scope applied behaves the same:
/// the snapshot is not applied and the applied revision is restored.
#[tokio::test]
async fn a_failed_relay_activation_reports_the_partial_state() {
    let (rpc, _backend, _nft) = full_rpc(0, 1, 31200);
    let result = rpc
        .apply_service_snapshot(tonic::Request::new(relay_service(1)))
        .await
        .unwrap()
        .into_inner();
    assert!(!result.applied);
    assert_eq!(result.error_code, "relay_nft_failed");
    assert_eq!(
        result.applied_revision, 1,
        "the kernel scope applied: the revision is the truth, never reverted"
    );
    assert_eq!(
        rpc.state.applied_services_fingerprint(),
        None,
        "no fingerprint: a Core retry of the same revision applies in full"
    );
}

/// The diagnostics body read pages the WHOLE retained prefix: a page bound
/// (`limit`) selects one offset..offset+limit slice of the stored preview, it
/// never truncates the stored view. The old behavior cut the stored preview to
/// `min(limit, sample_max_bytes)` and answered `eof` at that cut, so any
/// whole-packet message larger than the page could never be read past the
/// first cut — Core's reply validation (eof must equal `end >= total_len`)
/// rejected every page of a 60 KiB message as `invalid_range` and the UI's
/// "Show bytes" always answered 503.
#[tokio::test]
async fn the_body_read_pages_the_whole_retained_prefix() {
    let (rpc, pipeline, dir) = supervised_rpc(FakeScript::ok(Vec::new()));
    // 120 bytes: the supervised_rpc pipeline's preview cap is 128 bytes.
    let payload: Arc<[u8]> = (0..120u32)
        .map(|i| (i % 251) as u8)
        .collect::<Vec<u8>>()
        .into();
    let message = crate::flows::table::MessageEvent {
        flow_id: "body-flow".into(),
        message_id: "body-flow:2:1".into(),
        service_id: "svc".into(),
        key: crate::flows::key::FlowKey {
            ifindex: 1,
            transport: Transport::Tcp,
            local: "192.0.2.1:24001".parse().unwrap(),
            remote: "192.0.2.2:40000".parse().unwrap(),
        },
        generation: 1,
        direction: crate::flows::Direction::ClientToServer,
        ordinal: 1,
        payload_len: payload.len() as u32,
        payload: payload.clone(),
        truncated_bytes: 0,
        coverage: crate::flows::Coverage::CompleteForScope,
        state: crate::flows::table::MessageState::Partial,
        reason: "",
        occurred_at_ns: 0,
    };
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let report = pipeline.publish(&[crate::flows::FlowEvent::Message(message)], now_ms);
    assert_eq!(report.loss_events, 0);
    assert_eq!(pipeline.history_stats().entries, 1, "preview stored");

    let request = |offset: u64, limit: u32| v1::GetCaptureBodyRequest {
        flow_id: "body-flow".into(),
        message_id: "body-flow:2:1".into(),
        generation: None,
        offset,
        limit,
        actor: Some(actor()),
        request_id: "paging".into(),
    };

    // Page 1: exactly `limit` bytes, honestly NOT the end.
    let page1 = rpc
        .get_capture_body(tonic::Request::new(request(0, 16)))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(page1.data.as_slice(), &payload[..16]);
    assert_eq!(page1.total_len, 120);
    assert!(
        !page1.eof,
        "a 16-byte page of a 120-byte prefix must not claim eof, got {page1:?}"
    );

    // Page 2 continues the paging walk.
    let page2 = rpc
        .get_capture_body(tonic::Request::new(request(16, 16)))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(page2.data.as_slice(), &payload[16..32]);
    assert!(!page2.eof);

    // The last page reaches the true end of the retained prefix.
    let last = rpc
        .get_capture_body(tonic::Request::new(request(104, 16)))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(last.data.as_slice(), &payload[104..]);
    assert!(last.eof);

    // A page bound above the prefix serves the whole prefix and eof.
    let whole = rpc
        .get_capture_body(tonic::Request::new(request(0, 4096)))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(whole.data.as_slice(), payload.as_ref());
    assert!(whole.eof);

    // Offset past the retained prefix is refused, not served as empty.
    let past = rpc
        .get_capture_body(tonic::Request::new(request(121, 16)))
        .await
        .unwrap_err();
    assert_eq!(past.code(), tonic::Code::OutOfRange);
    let _ = dir;
}

/// A whole-packet (60 KiB) message pages in 32 KiB diagnostics chunks: two
/// reads reassemble the retained prefix instead of failing every read.
#[tokio::test]
async fn a_whole_packet_message_pages_in_diagnostics_chunks() {
    // A dedicated pipeline with a whole-packet preview cap: the supervised
    // helper's 128-byte cap would cut the fixture itself.
    let dir = temp_dir("e2e");
    let spool = open_spool(&SpoolConfig {
        path: dir.join("spool"),
        quota_bytes: 8 * 1024 * 1024,
    })
    .unwrap();
    let identity = DeterministicIdentity::new(IdSource::new_run("inst", spool.epoch()));
    let pipeline = Arc::new(CapturePipeline::new(
        identity,
        ClockAnchor {
            mono_ns: 0,
            wall_ms: 1_765_000_000_000,
        },
        spool.clone(),
        crate::history::HistoryStore::new(crate::history::HistoryConfig::default()).unwrap(),
        Arc::new(NullMirror),
        crate::capture::MAX_PREVIEW_BYTES,
    ));
    let counters = Arc::new(FakeCounters::default());
    let state = Arc::new(State::new(
        "inst",
        Box::new(FakeKernel::new(
            counters.clone(),
            FakeScript::ok(Vec::new()),
        )),
    ));
    let rpc = Rpc::new(state, CancellationToken::new()).with_capture(
        spool,
        dir.join("spool"),
        pipeline.clone(),
    );
    let payload: Arc<[u8]> = (0..60 * 1024u32)
        .map(|i| (i % 251) as u8)
        .collect::<Vec<u8>>()
        .into();
    let message = crate::flows::table::MessageEvent {
        flow_id: "big-flow".into(),
        message_id: "big-flow:2:1".into(),
        service_id: "svc".into(),
        key: crate::flows::key::FlowKey {
            ifindex: 1,
            transport: Transport::Tcp,
            local: "192.0.2.1:24002".parse().unwrap(),
            remote: "192.0.2.2:40001".parse().unwrap(),
        },
        generation: 1,
        direction: crate::flows::Direction::ServerToClient,
        ordinal: 1,
        payload_len: payload.len() as u32,
        payload: payload.clone(),
        truncated_bytes: 0,
        coverage: crate::flows::Coverage::CompleteForScope,
        state: crate::flows::table::MessageState::Partial,
        reason: "",
        occurred_at_ns: 0,
    };
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    pipeline.publish(&[crate::flows::FlowEvent::Message(message)], now_ms);
    assert_eq!(pipeline.history_stats().entries, 1);

    let request = |offset: u64, limit: u32| v1::GetCaptureBodyRequest {
        flow_id: "big-flow".into(),
        message_id: "big-flow:2:1".into(),
        generation: None,
        offset,
        limit,
        actor: Some(actor()),
        request_id: "paging".into(),
    };
    let first = rpc
        .get_capture_body(tonic::Request::new(request(0, 32 * 1024)))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(first.data.len(), 32 * 1024);
    assert!(!first.eof, "the first 32 KiB chunk is not the end");
    let second = rpc
        .get_capture_body(tonic::Request::new(request(32 * 1024, 32 * 1024)))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(second.data.len(), 60 * 1024 - 32 * 1024);
    assert!(second.eof);
    let mut reassembled = first.data.clone();
    reassembled.extend_from_slice(&second.data);
    assert_eq!(reassembled.as_slice(), payload.as_ref());
    let _ = dir;
}
