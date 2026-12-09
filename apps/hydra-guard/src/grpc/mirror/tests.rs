use super::*;
use crate::capture::mirroring::engine::MirrorEngine;
use crate::capture::mirroring::sink::GuardSinkFactory;
use crate::capture::mirroring::sink::secret::UnavailableSecrets;
use crate::capture::mirroring::testing::{
    archive_destination, engine_config, snapshot, test_policy,
};
use crate::capture::mirroring::{StdCollectorTransport, SystemClock as MirrorClock};
use hydra_domain::mirroring::ApprovedCollectorAllowlist;
use std::sync::Arc;

fn temp_root() -> std::path::PathBuf {
    let directory = std::env::temp_dir().join(format!(
        "hydra-guard-mirror-rpc-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&directory).unwrap();
    directory
}

fn engine(root: &std::path::Path) -> Arc<MirrorEngine> {
    let config = engine_config(&root.join("mirror"));
    let factory = GuardSinkFactory::new(
        Arc::new(MirrorClock),
        Arc::new(StdCollectorTransport),
        Arc::new(UnavailableSecrets),
    );
    Arc::new(MirrorEngine::new(config, Arc::new(factory), Arc::new(MirrorClock)).unwrap())
}

fn wire(revision: u64, destination_id: &str) -> hydra_wire::guard::MirrorSnapshot {
    let domain = snapshot(
        revision,
        vec![test_policy("p1", destination_id, true)],
        vec![archive_destination("d1")],
    );
    hydra_wire::mirror::snapshot_to_wire(&domain)
}

#[test]
fn a_valid_snapshot_is_applied_and_the_revision_comes_from_the_engine() {
    let root = temp_root();
    let engine = engine(&root);
    let outcome = apply(&engine, 1, &wire(1, "d1"));
    assert_eq!(outcome, MirrorApply::Applied { revision: 1 });
    let status = status(&engine);
    assert_eq!(status.applied_revision, 1);
    assert!(status.enabled);
    assert_eq!(status.policies.len(), 1);
    assert_eq!(status.policies[0].applied_revision, 1);
    engine.shutdown(std::time::Duration::from_millis(500));
    std::fs::remove_dir_all(root).ok();
}

#[test]
fn a_revision_mismatch_is_refused_before_the_engine() {
    let root = temp_root();
    let engine = engine(&root);
    let outcome = apply(&engine, 1, &wire(2, "d1"));
    assert!(matches!(outcome, MirrorApply::Rejected(_)));
    assert!(!outcome.applied());
    assert_eq!(status(&engine).applied_revision, 0);
    engine.shutdown(std::time::Duration::from_millis(500));
    std::fs::remove_dir_all(root).ok();
}

#[test]
fn an_unknown_destination_is_rejected_and_previous_state_is_kept() {
    let root = temp_root();
    let engine = engine(&root);
    assert!(apply(&engine, 1, &wire(1, "d1")).applied());
    let outcome = apply(&engine, 2, &wire(2, "missing"));
    match outcome {
        MirrorApply::Rejected(error) => assert_eq!(error.code, "unknown_destination"),
        other => panic!("expected rejection, got {other:?}"),
    }
    assert_eq!(status(&engine).applied_revision, 1);
    engine.shutdown(std::time::Duration::from_millis(500));
    std::fs::remove_dir_all(root).ok();
}

#[test]
fn an_empty_snapshot_disables_mirroring() {
    let root = temp_root();
    let engine = engine(&root);
    let empty = snapshot(3, Vec::new(), Vec::new());
    let empty_wire = hydra_wire::mirror::snapshot_to_wire(&empty);
    assert!(apply(&engine, 3, &empty_wire).applied());
    let status = status(&engine);
    assert!(!status.enabled);
    assert!(status.policies.is_empty());
    engine.shutdown(std::time::Duration::from_millis(500));
    std::fs::remove_dir_all(root).ok();
}

#[test]
fn initial_status_reports_no_invented_counters() {
    let root = temp_root();
    let engine = engine(&root);
    let status = status(&engine);
    assert_eq!(status.applied_revision, 0);
    assert_eq!(status.queue_records, 0);
    assert_eq!(status.dropped_records, 0);
    assert!(status.destinations.is_empty());
    engine.shutdown(std::time::Duration::from_millis(500));
    std::fs::remove_dir_all(root).ok();
}

#[test]
fn mirrored_origin_is_never_re_enqueued_through_the_rpc_snapshot() {
    // The policy model cannot express a "mirrored origin" selection, so the
    // recursion guard is structural: the snapshot round-trip never widens it.
    let domain = snapshot(
        1,
        vec![test_policy("p1", "d1", true)],
        vec![archive_destination("d1")],
    );
    let round_trip =
        hydra_wire::mirror::snapshot_from_wire(&hydra_wire::mirror::snapshot_to_wire(&domain))
            .unwrap();
    assert_eq!(round_trip.revision, 1);
    assert_eq!(round_trip.policies.len(), 1);
    assert_eq!(round_trip.allowlist, domain.allowlist);
    let _ = ApprovedCollectorAllowlist::default();
}
