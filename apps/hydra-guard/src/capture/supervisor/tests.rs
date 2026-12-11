//! Unit tests for the capture supervisor. No socket, interface, BPF load or
//! network is used: the kernel backend and ring are scripted, but the pipeline,
//! flow table and durable spool are the real production types.

use super::*;
use crate::capture::testing::{FakeCounters, FakeKernel, FakeScript, ScriptedFactory, record};
use crate::flows::{TCP_FLAG_ACK, TCP_FLAG_SYN, Transport};
use crate::state::ids::{DeterministicIdentity, IdSource};
use crate::telemetry::encode::ClockAnchor;
use crate::telemetry::spool::{SpoolConfig, open as open_spool};
use crate::telemetry::{CapturePipeline, NullMirror};
use std::sync::atomic::Ordering;

fn temp_dir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "hydra-guard-sup-{name}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn pipeline(dir: &std::path::Path) -> Arc<CapturePipeline> {
    let spool = open_spool(&SpoolConfig {
        path: dir.join("spool"),
        quota_bytes: 8 * 1024 * 1024,
    })
    .unwrap();
    let identity = DeterministicIdentity::new(IdSource::new_run("inst", spool.epoch()));
    Arc::new(CapturePipeline::new(
        identity,
        ClockAnchor {
            mono_ns: 0,
            wall_ms: 1_765_000_000_000,
        },
        spool,
        crate::history::HistoryStore::new(crate::history::HistoryConfig::default()).unwrap(),
        Arc::new(NullMirror),
        128,
    ))
}

/// A kernel timestamp comfortably after the supervisor's cutover, so the record
/// resolves to the current scope.
fn ts() -> u64 {
    crate::capture::monotonic_ns() + 5_000_000_000
}

fn validated(port: u16, revision: u64) -> ValidatedSnapshot {
    ValidatedSnapshot {
        revision,
        plan: crate::config::scope::ScopePlan {
            services: vec![crate::config::scope::ScopeService {
                service_id: "svc".into(),
                transport: Transport::Tcp,
                interface: "lab0".into(),
                local_address: "10.213.77.1".parse().unwrap(),
                ports: vec![port],
                inspection_mode: hydra_domain::InspectionMode::Observe,
            }],
        },
    }
}

fn empty(revision: u64) -> ValidatedSnapshot {
    ValidatedSnapshot {
        revision,
        plan: crate::config::scope::ScopePlan::default(),
    }
}

/// SYN + one payload message, so a script produces two durable events.
fn payload(payload: &[u8]) -> Vec<crate::capture::KernelRecord> {
    let t = ts();
    vec![
        record(3, Transport::Tcp, 1, TCP_FLAG_SYN, 1000, &[], 0, t),
        record(
            3,
            Transport::Tcp,
            1,
            TCP_FLAG_ACK,
            1001,
            payload,
            payload.len() as u16,
            t,
        ),
    ]
}

/// Build a supervisor whose initial backend uses `initial`, and whose factory
/// hands out `scripts` on each reload (detach / degraded teardown).
fn supervisor_with(
    pipeline: Arc<CapturePipeline>,
    counters: Arc<FakeCounters>,
    initial: FakeScript,
    scripts: Vec<FakeScript>,
) -> (Arc<State>, Arc<CaptureSupervisor>) {
    let state = Arc::new(State::new(
        "inst",
        Box::new(FakeKernel::new(counters.clone(), initial)),
    ));
    let factory = ScriptedFactory::new(counters.clone(), scripts).kernel_factory();
    let sup = CaptureSupervisor::new(
        state.clone(),
        pipeline,
        crate::flows::Limits::default(),
        CancellationToken::new(),
        factory,
        fixed_resolver(3),
        None,
    );
    (state, sup)
}

async fn wait_durable(
    spool: &hydra_capture::CaptureSpool,
    at_least: u64,
) -> Vec<hydra_wire::v1::Event> {
    for _ in 0..300 {
        if spool.status().durable_seq >= at_least {
            let batches = spool.replay(spool.epoch(), 0, 32).await.unwrap();
            return batches.into_iter().flat_map(|b| b.events).collect();
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    Vec::new()
}

fn capture_payloads(events: &[hydra_wire::v1::Event]) -> Vec<Vec<u8>> {
    events
        .iter()
        .filter_map(|event| match &event.payload {
            Some(hydra_wire::v1::event::Payload::Capture(capture)) => Some(capture.preview.clone()),
            _ => None,
        })
        .collect()
}

#[tokio::test]
async fn apply_starts_one_task_and_a_record_reaches_the_spool() {
    let dir = temp_dir("apply");
    let pipeline = pipeline(&dir);
    let counters = Arc::new(FakeCounters::default());
    let (state, sup) = supervisor_with(
        pipeline.clone(),
        counters.clone(),
        FakeScript::ok(payload(b"PING")),
        Vec::new(),
    );

    let report = sup.apply(&validated(21080, 1)).await.unwrap();
    assert!(report.started);
    assert_eq!(state.applied_services_revision(), 1);
    assert_eq!(counters.probe.load(Ordering::SeqCst), 1, "probe once");
    assert_eq!(counters.attach.load(Ordering::SeqCst), 1, "attach once");
    assert_eq!(counters.taken.load(Ordering::SeqCst), 1, "one ring taken");

    let events = wait_durable(pipeline.spool(), 2).await;
    assert!(capture_payloads(&events).iter().any(|p| p == b"PING"));

    sup.detach(2).await.unwrap();
    assert_eq!(state.applied_services_revision(), 2);
    assert_eq!(
        counters.shutdown.load(Ordering::SeqCst),
        1,
        "old backend shut down"
    );
    assert!(state.kernel_status().attachment.is_none());
    std::fs::remove_dir_all(dir).ok();
}

#[tokio::test]
async fn a_failed_probe_does_not_advance_the_applied_revision() {
    let dir = temp_dir("probe-fail");
    let pipeline = pipeline(&dir);
    let counters = Arc::new(FakeCounters::default());
    let (state, sup) = supervisor_with(
        pipeline.clone(),
        counters.clone(),
        FakeScript::ok(payload(b"PING")).failing_probe(),
        Vec::new(),
    );
    let error = sup.apply(&validated(21080, 1)).await.unwrap_err();
    assert_eq!(error.code, "tcx_probe_failed");
    assert_eq!(state.applied_services_revision(), 0);
    assert_eq!(
        counters.attach.load(Ordering::SeqCst),
        0,
        "no attach after failed probe"
    );
    // The failure is reflected in status.
    assert!(state.last_error().contains("tcx_probe_failed"));
    std::fs::remove_dir_all(dir).ok();
}

#[tokio::test]
async fn a_second_apply_replaces_the_scope_without_a_second_source() {
    let dir = temp_dir("replace");
    let pipeline = pipeline(&dir);
    let counters = Arc::new(FakeCounters::default());
    let (state, sup) = supervisor_with(
        pipeline.clone(),
        counters.clone(),
        FakeScript::ok(payload(b"PING")),
        Vec::new(),
    );
    sup.apply(&validated(21080, 1)).await.unwrap();
    let second = sup.apply(&validated(21090, 2)).await.unwrap();
    assert!(!second.started, "the running task is reused");
    assert_eq!(
        counters.probe.load(Ordering::SeqCst),
        1,
        "probe not repeated"
    );
    assert_eq!(counters.taken.load(Ordering::SeqCst), 1, "ring not retaken");
    assert_eq!(
        counters.attach.load(Ordering::SeqCst),
        2,
        "links re-attached"
    );
    assert_eq!(state.applied_services_revision(), 2);
    sup.shutdown().await;
    std::fs::remove_dir_all(dir).ok();
}

#[tokio::test]
async fn an_empty_apply_detaches_and_reports_its_revision() {
    let dir = temp_dir("detach");
    let pipeline = pipeline(&dir);
    let counters = Arc::new(FakeCounters::default());
    let (state, sup) = supervisor_with(
        pipeline.clone(),
        counters.clone(),
        FakeScript::ok(payload(b"PING")),
        Vec::new(),
    );
    sup.apply(&validated(21080, 1)).await.unwrap();
    let report = sup.apply(&empty(5)).await.unwrap();
    assert!(!report.started);
    assert_eq!(state.applied_services_revision(), 5);
    assert_eq!(counters.shutdown.load(Ordering::SeqCst), 1);
    assert!(state.kernel_status().attachment.is_none());
    sup.apply(&empty(6)).await.unwrap();
    assert_eq!(state.applied_services_revision(), 6);
    std::fs::remove_dir_all(dir).ok();
}

/// C1: a detach must not permanently cancel capture. apply → empty → apply must
/// start a fresh task whose records are durable.
#[tokio::test]
async fn apply_after_detach_starts_a_fresh_capturing_task() {
    let dir = temp_dir("c1");
    let pipeline = pipeline(&dir);
    let counters = Arc::new(FakeCounters::default());
    let (state, sup) = supervisor_with(
        pipeline.clone(),
        counters.clone(),
        FakeScript::ok(payload(b"PING")),
        vec![FakeScript::ok(payload(b"PONG"))],
    );

    sup.apply(&validated(21080, 1)).await.unwrap();
    let first = wait_durable(pipeline.spool(), 2).await;
    assert!(capture_payloads(&first).iter().any(|p| p == b"PING"));

    // Detach: the task is stopped and the child token is cancelled.
    sup.apply(&empty(2)).await.unwrap();
    assert_eq!(state.applied_services_revision(), 2);

    // Re-apply: a fresh task must start and capture, not a pre-cancelled one.
    let report = sup.apply(&validated(21080, 3)).await.unwrap();
    assert!(report.started, "a new task is started after a detach");
    assert_eq!(state.applied_services_revision(), 3);

    let after = wait_durable(pipeline.spool(), 4).await;
    let payloads = capture_payloads(&after);
    assert!(payloads.iter().any(|p| p == b"PING"));
    assert!(
        payloads.iter().any(|p| p == b"PONG"),
        "the task started after detach captured: {payloads:?}"
    );
    sup.shutdown().await;
    std::fs::remove_dir_all(dir).ok();
}

/// I1: concurrent detach/apply must serialize; a later apply must still capture.
#[tokio::test]
async fn concurrent_detach_and_apply_never_leave_a_dead_task() {
    let dir = temp_dir("i1");
    let pipeline = pipeline(&dir);
    let counters = Arc::new(FakeCounters::default());
    let (state, sup) = supervisor_with(
        pipeline.clone(),
        counters.clone(),
        FakeScript::ok(payload(b"PING")),
        vec![
            FakeScript::ok(payload(b"PONG1")),
            FakeScript::ok(payload(b"PONG2")),
            FakeScript::ok(payload(b"PONG3")),
        ],
    );

    // Start from a running task.
    sup.apply(&validated(21080, 1)).await.unwrap();
    let _ = wait_durable(pipeline.spool(), 2).await;

    // Race an empty detach against a non-empty re-apply. The lifecycle lock
    // serializes them, so the result is one complete transition, never a task
    // bound to a backend another transition is destroying.
    let empty_rev = empty(2);
    let reapply_rev = validated(21080, 3);
    let (d, r) = tokio::join!(sup.apply(&empty_rev), sup.apply(&reapply_rev));
    d.expect("detach completes");
    r.expect("reapply completes");

    // A final apply must capture a fresh record (no stale starting=false).
    let before = pipeline.spool().status().durable_seq;
    sup.apply(&validated(21080, 4)).await.unwrap();
    let mut reached = false;
    for _ in 0..300 {
        if pipeline.spool().status().durable_seq > before {
            reached = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(
        reached,
        "a record is durable after concurrent detach/apply; applied={}",
        state.applied_services_revision()
    );
    sup.shutdown().await;
    std::fs::remove_dir_all(dir).ok();
}

/// I4: a re-apply whose rollback also fails must invalidate the applied
/// revision, leave no attachment, and allow a later apply to capture.
#[tokio::test]
async fn a_degraded_rollback_invalidates_applied_and_allows_recovery() {
    let dir = temp_dir("i4");
    let pipeline = pipeline(&dir);
    let counters = Arc::new(FakeCounters::default());
    // Attach #1 (rev1) succeeds; attach #2 (rev2) and #3 (rollback) fail.
    let initial = FakeScript::ok(payload(b"PING")).failing_attach_at(&[2, 3]);
    let (state, sup) = supervisor_with(
        pipeline.clone(),
        counters.clone(),
        initial,
        vec![FakeScript::ok(payload(b"RECOVER"))],
    );

    sup.apply(&validated(21080, 1)).await.unwrap();
    assert_eq!(state.applied_services_revision(), 1);
    let _ = wait_durable(pipeline.spool(), 2).await;

    // A different plan (port) forces a real re-attach so the scripted failure
    // fires; the failing plan never captures, so its record port is irrelevant.
    let error = sup.apply(&validated(21090, 2)).await.unwrap_err();
    assert_eq!(error.code, "rollback_failed", "{error:?}");
    // No stale applied revision, no attachment, and the failure is recorded.
    assert_eq!(state.applied_services_revision(), 0);
    assert!(state.kernel_status().attachment.is_none());
    assert!(state.last_error().contains("rollback_failed"));

    // A later apply starts a fresh task and captures.
    let report = sup.apply(&validated(21080, 3)).await.unwrap();
    assert!(report.started);
    let events = wait_durable(pipeline.spool(), 4).await;
    assert!(
        capture_payloads(&events).iter().any(|p| p == b"RECOVER"),
        "capture recovers after a degraded rollback"
    );
    sup.shutdown().await;
    std::fs::remove_dir_all(dir).ok();
}
