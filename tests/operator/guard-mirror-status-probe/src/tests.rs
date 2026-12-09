//! Pure unit tests for the read-only Guard mirror-status probe.
//!
//! These tests never open a socket, connect to a Guard, bind a listener, create
//! a network namespace, mount anything or execute a real RPC. They cover
//! argument parsing, approved-path validation, the socket-token authority
//! binding, filesystem refusal semantics, atomic no-clobber output,
//! `last_error` sanitization, capture health/loss projection, capability
//! advertisement, bracket/identity drift, expectation pins, counter preservation
//! and error classification. The single UDS round-trip test is `#[ignore]` and
//! is VM-only (NOT RUN on the build host).

use crate::cli::{ArgError, parse_args};
use crate::error::{Category, ProbeError, error_json};
use crate::output::{write_measurement, write_measurement_for_test};
use crate::path::{
    ApprovedOutput, Authority, FsError, PathError, authorize_socket, authorize_socket_under,
    check_lab_root_filesystem, check_output_filesystem, check_root_prefix_filesystem,
    check_socket_filesystem_with_parent_mode, current_euid, forge_output_for_test, validate_output,
    validate_output_under,
};
use crate::project::{
    Meta, ProjectError, Sample, Timing, classify_last_error, format_rfc3339_utc, is_uuid, project,
};
use crate::transport::{GuardControl, collect, fs_error, output_fs_error};
use hydra_wire::guard::{
    GuardCaptureStatus, GuardStatus, MirrorDestinationStatus, MirrorPolicyStatus, MirrorStatus,
    TcxProbeState,
};
use hydra_wire::v1::InspectionMode;
use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

const EPOCH_A: &str = "11111111-1111-4111-8111-111111111111";
const EPOCH_B: &str = "22222222-2222-4222-8222-222222222222";
const OBJECT_SHA: &str = "e0e1ccc390de58a8b8afa05aea804c07daa6bf14945e6a22d30b4434320f7e62";
const TOKEN: &str = "run-20261205";
const OTHER_TOKEN: &str = "other-20261205";
const SOCKET: &str = "/root/hydra-mirror-saturation-run-20261205/run/guard.sock";
const OUTPUT: &str =
    "/root/hydra-mirror-saturation-evidence-run-20261205/artifacts/mirror-status/sample-3.json";

// ---------------------------------------------------------------------------
// Fixtures and temporary owned files (no sockets, no listeners).
// ---------------------------------------------------------------------------

fn nanos() -> u128 {
    std::time::SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos()
}

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "guard-mirror-status-probe-test-{}-{}-{}",
        std::process::id(),
        name,
        nanos()
    ));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn set_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("chmod");
}

fn capture() -> GuardCaptureStatus {
    GuardCaptureStatus {
        durable: true,
        spool_epoch_id: EPOCH_A.into(),
        durable_sequence: 42,
        acked_floor: 7,
        degraded: false,
        halted: false,
        spool_path_hash: "SECRET-PATH-HASH".into(),
        spool_bytes: 4096,
        abi_version: 1,
        kernel_object_sha256: OBJECT_SHA.into(),
        tcx_probe: TcxProbeState::Ok as i32,
        cleanup_verified: false,
        attachments: Vec::new(),
        loss: HashMap::new(),
        dropped_events: 0,
    }
}

fn guard_status() -> GuardStatus {
    GuardStatus {
        instance_id: "guard-mirror-abc123".into(),
        epoch_id: EPOCH_A.into(),
        started_at: None,
        applied_services_revision: 4,
        applied_mirror_revision: 9,
        supported_inspection_modes: vec![InspectionMode::Observe as i32],
        kernel_available: true,
        capture: Some(capture()),
        active_flows: 3,
        rejected_flows: 0,
        dropped_telemetry_events: 12,
        last_error: "SECRET-GUARD-ERROR".into(),
        mirror_enabled: true,
        build_version: "hydra-guard/0.1.0".into(),
    }
}

fn policy(id: &str) -> MirrorPolicyStatus {
    MirrorPolicyStatus {
        id: id.into(),
        enabled: true,
        applied_revision: 9,
        state: "applied".into(),
        queue_bytes: 65_536,
        queue_records: 16,
        emitted_records: 100,
        emitted_bytes: 12_800,
        dropped_records: 3,
        filtered_records: 1,
        last_error: String::new(),
    }
}

fn mirror_status() -> MirrorStatus {
    MirrorStatus {
        applied_revision: 9,
        enabled: true,
        policies: vec![policy("pol-a"), policy("pol-b")],
        destinations: Vec::new(),
        queue_bytes: 131_072,
        queue_records: 32,
        dropped_records: 3,
        last_error: String::new(),
    }
}

fn fixture_sample() -> Sample {
    Sample {
        status_before: guard_status(),
        mirror: mirror_status(),
        status_after: guard_status(),
    }
}

fn meta<'a>(expect_policy_ids: &'a [String]) -> Meta<'a> {
    Meta {
        socket_path: SOCKET,
        sequence: 3,
        expect_instance: None,
        expect_applied_revision: None,
        expect_policy_ids,
        observed_at: "2026-12-05T00:00:00.000Z".into(),
        timing: Timing {
            status_before_ms: 1,
            mirror_status_ms: 2,
            status_after_ms: 1,
            total_ms: 4,
        },
        caller_euid: 0,
        probe_binary_sha256: Some("ab".repeat(32)),
    }
}

fn projected(sample: &Sample) -> crate::project::Measurement {
    project(sample, meta(&[])).expect("fixture projects")
}

// ---------------------------------------------------------------------------
// CLI parsing.
// ---------------------------------------------------------------------------

fn args(items: &[&str]) -> Vec<String> {
    items.iter().map(|item| item.to_string()).collect()
}

#[test]
fn parse_minimal_uses_defaults() {
    let parsed = parse_args(args(&[
        "--socket",
        SOCKET,
        "--output",
        OUTPUT,
        "--sequence",
        "3",
    ]))
    .expect("minimal parses");
    assert_eq!(parsed.socket, SOCKET);
    assert_eq!(parsed.output, OUTPUT);
    assert_eq!(parsed.sequence, 3);
    assert_eq!(parsed.timeout_ms, 1000);
    assert_eq!(parsed.expect_instance, None);
    assert_eq!(parsed.expect_applied_revision, None);
    assert!(parsed.expect_policy_ids.is_empty());
}

#[test]
fn parse_accepts_every_documented_option() {
    let parsed = parse_args(args(&[
        "--socket",
        SOCKET,
        "--output",
        OUTPUT,
        "--sequence",
        "999",
        "--timeout-ms",
        "2000",
        "--expect-instance",
        "guard-mirror-abc123",
        "--expect-applied-revision",
        "9",
        "--expect-policy-id",
        "pol-a",
        "--expect-policy-id",
        "pol:b",
    ]))
    .expect("full parse");
    assert_eq!(parsed.timeout_ms, 2000);
    assert_eq!(
        parsed.expect_instance.as_deref(),
        Some("guard-mirror-abc123")
    );
    assert_eq!(parsed.expect_applied_revision, Some(9));
    assert_eq!(parsed.expect_policy_ids, vec!["pol-a", "pol:b"]);
}

#[test]
fn parse_requires_socket_output_and_sequence() {
    assert_eq!(
        parse_args(args(&["--output", OUTPUT, "--sequence", "0"])),
        Err(ArgError::MissingSocket)
    );
    assert_eq!(
        parse_args(args(&["--socket", SOCKET, "--sequence", "0"])),
        Err(ArgError::MissingOutput)
    );
    assert_eq!(
        parse_args(args(&["--socket", SOCKET, "--output", OUTPUT])),
        Err(ArgError::MissingValue("--sequence"))
    );
}

#[test]
fn parse_rejects_unknown_and_duplicate_flags() {
    assert_eq!(
        parse_args(args(&[
            "--socket",
            SOCKET,
            "--output",
            OUTPUT,
            "--sequence",
            "0",
            "--apply",
        ])),
        Err(ArgError::UnknownArg)
    );
    assert_eq!(
        parse_args(args(&[
            "--socket",
            SOCKET,
            "--socket",
            SOCKET,
            "--output",
            OUTPUT,
            "--sequence",
            "0",
        ])),
        Err(ArgError::Duplicate("--socket"))
    );
    assert_eq!(
        parse_args(args(&["--socket", SOCKET, "--output"])),
        Err(ArgError::MissingValue("--output"))
    );
}

#[test]
fn timeout_out_of_range_is_refused_not_clamped() {
    for bad in ["99", "2001", "0", "-1", "abc", ""] {
        assert_eq!(
            parse_args(args(&[
                "--socket",
                SOCKET,
                "--output",
                OUTPUT,
                "--sequence",
                "0",
                "--timeout-ms",
                bad,
            ])),
            Err(ArgError::BadTimeout),
            "timeout {bad} must be refused"
        );
    }
    for good in ["100", "1000", "2000"] {
        let parsed = parse_args(args(&[
            "--socket",
            SOCKET,
            "--output",
            OUTPUT,
            "--sequence",
            "0",
            "--timeout-ms",
            good,
        ]))
        .expect("in-range timeout");
        assert_eq!(parsed.timeout_ms, good.parse::<u64>().unwrap());
    }
}

#[test]
fn instance_pin_is_bounded_and_identifier_only() {
    for bad in ["", "a/b", "a b", "a\nb", "ünïcode"] {
        assert_eq!(
            parse_args(args(&[
                "--socket",
                SOCKET,
                "--output",
                OUTPUT,
                "--sequence",
                "0",
                "--expect-instance",
                bad,
            ])),
            Err(ArgError::BadInstance),
            "instance {bad:?} must be refused"
        );
    }
    let long = "a".repeat(129);
    assert_eq!(
        parse_args(args(&[
            "--socket",
            SOCKET,
            "--output",
            OUTPUT,
            "--sequence",
            "0",
            "--expect-instance",
            &long,
        ])),
        Err(ArgError::BadInstance)
    );
    let max = "a".repeat(128);
    assert!(
        parse_args(args(&[
            "--socket",
            SOCKET,
            "--output",
            OUTPUT,
            "--sequence",
            "0",
            "--expect-instance",
            &max,
        ]))
        .is_ok()
    );
}

#[test]
fn sequence_is_bounded() {
    for bad in ["1000", "-1", "abc"] {
        assert_eq!(
            parse_args(args(&[
                "--socket",
                SOCKET,
                "--output",
                OUTPUT,
                "--sequence",
                bad,
            ])),
            Err(ArgError::BadSequence)
        );
    }
    assert!(
        parse_args(args(&[
            "--socket",
            SOCKET,
            "--output",
            OUTPUT,
            "--sequence",
            "999"
        ]))
        .is_ok()
    );
}

#[test]
fn policy_pins_are_bounded_unique_and_valid() {
    let mut items = vec![
        "--socket".to_string(),
        SOCKET.to_string(),
        "--output".to_string(),
        OUTPUT.to_string(),
        "--sequence".to_string(),
        "0".to_string(),
    ];
    for id in ["p1", "p2", "p3", "p4", "p5"] {
        items.push("--expect-policy-id".into());
        items.push(id.into());
    }
    assert_eq!(parse_args(items), Err(ArgError::TooManyPolicyIds));

    assert_eq!(
        parse_args(args(&[
            "--socket",
            SOCKET,
            "--output",
            OUTPUT,
            "--sequence",
            "0",
            "--expect-policy-id",
            "bad id",
        ])),
        Err(ArgError::BadPolicyId)
    );
    assert_eq!(
        parse_args(args(&[
            "--socket",
            SOCKET,
            "--output",
            OUTPUT,
            "--sequence",
            "0",
            "--expect-policy-id",
            "dup",
            "--expect-policy-id",
            "dup",
        ])),
        Err(ArgError::DuplicatePolicyId)
    );
    assert_eq!(
        parse_args(args(&[
            "--socket",
            SOCKET,
            "--output",
            OUTPUT,
            "--sequence",
            "0",
            "--expect-policy-id",
            &"p".repeat(129),
        ])),
        Err(ArgError::BadPolicyId)
    );
}

#[test]
fn applied_revision_pin_must_be_a_positive_integer() {
    for bad in ["0", "-1", "abc"] {
        assert_eq!(
            parse_args(args(&[
                "--socket",
                SOCKET,
                "--output",
                OUTPUT,
                "--sequence",
                "0",
                "--expect-applied-revision",
                bad,
            ])),
            Err(ArgError::BadRevision)
        );
    }
    assert!(
        parse_args(args(&[
            "--socket",
            SOCKET,
            "--output",
            OUTPUT,
            "--sequence",
            "0",
            "--expect-applied-revision",
            "1",
        ]))
        .is_ok()
    );
}

#[test]
fn usage_documents_only_read_only_capabilities() {
    let usage = crate::cli::USAGE;
    assert!(usage.contains("--socket"));
    assert!(usage.contains("--output"));
    assert!(usage.contains("--sequence"));
    assert!(usage.contains("--expect-policy-id"));
    // No relaxation flag for the mode gate exists.
    for forbidden in [
        "--apply",
        "--ack",
        "--stream",
        "--endpoint",
        "--root",
        "--allow-strict",
        "--allow-mode",
    ] {
        assert!(
            !usage.contains(forbidden),
            "usage must not offer {forbidden}"
        );
    }
}

// ---------------------------------------------------------------------------
// Approved path validation.
// ---------------------------------------------------------------------------

#[test]
fn canonical_socket_and_output_are_accepted() {
    let authority = authorize_socket(SOCKET).expect("socket");
    assert_eq!(authority.token_for_test(), TOKEN);
    assert_eq!(
        authority.lab_root(),
        Path::new("/root/hydra-mirror-saturation-run-20261205")
    );
    let output = validate_output(OUTPUT, &authority, 3).expect("output");
    assert_eq!(output.sequence(), 3);
    assert_eq!(output.file_name(), "sample-3.json");
    assert_eq!(
        output.mirror_status_root(),
        Path::new("/root/hydra-mirror-saturation-evidence-run-20261205/artifacts/mirror-status")
    );
}

#[test]
fn non_canonical_sockets_are_refused() {
    let cases: &[(&str, PathError)] = &[
        ("", PathError::Empty),
        ("relative/guard.sock", PathError::NotAbsolute),
        (
            "unix:///root/hydra-mirror-saturation-a/run/guard.sock",
            PathError::Url,
        ),
        (
            "/root/hydra-mirror-saturation-a/run/../run/guard.sock",
            PathError::Traversal,
        ),
        (
            "/root/hydra-mirror-saturation-a//run/guard.sock",
            PathError::NotNormalized,
        ),
        (
            "/root/hydra-mirror-saturation-a/run/",
            PathError::NotNormalized,
        ),
        (
            "/root/hydra-mirror-saturation-a/run/guard.sock\n",
            PathError::NotNormalized,
        ),
        (
            "/tmp/hydra-mirror-saturation-a/run/guard.sock",
            PathError::WrongRoot,
        ),
        (
            "/root/hydra-guard-mirror-a/run/guard.sock",
            PathError::BadLabDir,
        ),
        (
            "/root/hydra-mirror-saturation-a/guard/guard.sock",
            PathError::BadLayout,
        ),
        (
            "/root/hydra-mirror-saturation-a/guard.sock",
            PathError::BadLayout,
        ),
        (
            "/root/hydra-mirror-saturation-a/run/other.sock",
            PathError::BadLayout,
        ),
        (
            "/root/hydra-mirror-saturation-a/run/nested/guard.sock",
            PathError::BadLayout,
        ),
        (
            "/root/hydra-mirror-saturation-/run/guard.sock",
            PathError::BadToken,
        ),
        (
            "/root/hydra-mirror-saturation-./run/guard.sock",
            PathError::BadToken,
        ),
        (
            "/root/hydra-mirror-saturation-../run/guard.sock",
            PathError::BadToken,
        ),
    ];
    for (raw, expected) in cases {
        assert_eq!(
            authorize_socket_under(raw, "/root"),
            Err(expected.clone()),
            "socket {raw:?}"
        );
    }
    let long = format!(
        "/root/hydra-mirror-saturation-{}/run/guard.sock",
        "a".repeat(65)
    );
    assert_eq!(
        authorize_socket_under(&long, "/root"),
        Err(PathError::BadToken)
    );
    let control = "/root/hydra-mirror-saturation-a\u{1}/run/guard.sock";
    assert_eq!(
        authorize_socket_under(control, "/root"),
        Err(PathError::NotNormalized)
    );
}

#[test]
fn non_canonical_outputs_are_refused() {
    let authority = authorize_socket(SOCKET).expect("socket");
    let cases: &[(&str, PathError)] = &[
        ("", PathError::Empty),
        (
            "artifacts/mirror-status/sample-3.json",
            PathError::NotAbsolute,
        ),
        (
            "https://example/root/hydra-mirror-saturation-evidence-run-20261205/artifacts/mirror-status/sample-3.json",
            PathError::Url,
        ),
        (
            "/tmp/hydra-mirror-saturation-evidence-run-20261205/artifacts/mirror-status/sample-3.json",
            PathError::WrongRoot,
        ),
        // Another token: a cross-lab output is impossible.
        (
            "/root/hydra-mirror-saturation-evidence-other/artifacts/mirror-status/sample-3.json",
            PathError::WrongEvidenceDir,
        ),
        // Not the evidence prefix at all.
        (
            "/root/hydra-mirror-saturation-run-20261205/artifacts/mirror-status/sample-3.json",
            PathError::WrongEvidenceDir,
        ),
        // Forbidden directories inside this lab.
        (
            "/root/hydra-mirror-saturation-evidence-run-20261205/bin/sample-3.json",
            PathError::BadOutputLayout,
        ),
        (
            "/root/hydra-mirror-saturation-evidence-run-20261205/config/sample-3.json",
            PathError::BadOutputLayout,
        ),
        (
            "/root/hydra-mirror-saturation-evidence-run-20261205/spool/sample-3.json",
            PathError::BadOutputLayout,
        ),
        (
            "/root/hydra-mirror-saturation-evidence-run-20261205/artifacts/sample-3.json",
            PathError::BadOutputLayout,
        ),
        // Extra nesting.
        (
            "/root/hydra-mirror-saturation-evidence-run-20261205/artifacts/mirror-status/extra/sample-3.json",
            PathError::BadOutputLayout,
        ),
        // Wrong name shape.
        (
            "/root/hydra-mirror-saturation-evidence-run-20261205/artifacts/mirror-status/status.json",
            PathError::BadOutputName,
        ),
        (
            "/root/hydra-mirror-saturation-evidence-run-20261205/artifacts/mirror-status/sample-3.JSON",
            PathError::BadOutputName,
        ),
        // Right shape, wrong sequence.
        (
            "/root/hydra-mirror-saturation-evidence-run-20261205/artifacts/mirror-status/sample-4.json",
            PathError::SequenceMismatch,
        ),
        (
            "/root/hydra-mirror-saturation-evidence-run-20261205/artifacts/mirror-status/sample-03.json",
            PathError::BadOutputName,
        ),
    ];
    for (raw, expected) in cases {
        assert_eq!(
            validate_output(raw, &authority, 3),
            Err(expected.clone()),
            "output {raw:?}"
        );
    }
}

#[test]
fn lab_root_and_root_prefix_modes_are_checked() {
    let root = temp_dir("lab-root");
    let lab = root.join("hydra-mirror-saturation-a");
    std::fs::create_dir(&lab).expect("lab");
    set_mode(&lab, 0o700);
    assert_eq!(check_lab_root_filesystem(&lab, current_euid()), Ok(()));
    // Wrong owner is refused without needing chown.
    assert_eq!(
        check_lab_root_filesystem(&lab, current_euid().wrapping_add(1)),
        Err(FsError::WrongOwner)
    );
    set_mode(&lab, 0o755);
    assert_eq!(
        check_lab_root_filesystem(&lab, current_euid()),
        Err(FsError::LabRootMode)
    );
    set_mode(&lab, 0o770);
    assert_eq!(
        check_lab_root_filesystem(&lab, current_euid()),
        Err(FsError::LabRootMode)
    );

    // The root prefix must be real, owned by the expected uid and not
    // group/world writable.
    set_mode(&root, 0o755);
    assert_eq!(check_root_prefix_filesystem(&root, current_euid()), Ok(()));
    set_mode(&root, 0o775);
    assert_eq!(
        check_root_prefix_filesystem(&root, current_euid()),
        Err(FsError::RootPrefixMode)
    );
    set_mode(&root, 0o757);
    assert_eq!(
        check_root_prefix_filesystem(&root, current_euid()),
        Err(FsError::RootPrefixMode)
    );
    set_mode(&root, 0o755);
    assert_eq!(
        check_root_prefix_filesystem(&root, current_euid().wrapping_add(1)),
        Err(FsError::WrongOwner)
    );
}

#[test]
fn socket_filesystem_refusals() {
    let root = temp_dir("socket-fs");
    let run = root.join("run");
    std::fs::create_dir(&run).expect("run");
    set_mode(&run, 0o700);
    let regular = run.join("guard.sock");
    std::fs::write(&regular, b"not a socket").expect("regular file");
    assert_eq!(
        check_socket_filesystem_with_parent_mode(&regular, current_euid(), 0o700),
        Err(FsError::NotSocket)
    );

    set_mode(&run, 0o755);
    assert_eq!(
        check_socket_filesystem_with_parent_mode(&regular, current_euid(), 0o700),
        Err(FsError::ParentMode)
    );
    set_mode(&run, 0o700);

    assert_eq!(
        check_socket_filesystem_with_parent_mode(&regular, current_euid().wrapping_add(1), 0o700),
        Err(FsError::WrongOwner)
    );

    let missing = run.join("absent.sock");
    assert_eq!(
        check_socket_filesystem_with_parent_mode(&missing, current_euid(), 0o700),
        Err(FsError::NotFound)
    );

    let link = root.join("link");
    std::os::unix::fs::symlink(&run, &link).expect("symlink");
    assert_eq!(
        check_socket_filesystem_with_parent_mode(&link.join("guard.sock"), current_euid(), 0o700),
        Err(FsError::Symlink)
    );
}

// ---------------------------------------------------------------------------
// Output directory checks and atomic no-clobber publishing.
// ---------------------------------------------------------------------------

/// A fixture root plus an authority whose socket path lives under it, so the
/// writer's socket re-authorization and root-prefix check can run without ever
/// creating a socket.
fn fixture(root: &Path, token: &str) -> (Authority, ApprovedOutput, u64) {
    let lab = root.join(format!("hydra-mirror-saturation-{token}"));
    let run = lab.join("run");
    std::fs::create_dir_all(&run).expect("lab dirs");
    set_mode(&lab, 0o700);
    set_mode(&run, 0o700);
    let socket_raw = run.join("guard.sock");
    let authority = authorize_socket_under(
        socket_raw.to_str().expect("utf8"),
        root.to_str().expect("utf8"),
    )
    .expect("authority");
    let sequence = 3;
    let evidence = root.join(format!("hydra-mirror-saturation-evidence-{token}"));
    let artifacts = evidence.join("artifacts");
    let mirror = artifacts.join("mirror-status");
    std::fs::create_dir_all(&mirror).expect("evidence dirs");
    set_mode(&evidence, 0o700);
    set_mode(&artifacts, 0o700);
    set_mode(&mirror, 0o700);
    let raw = mirror.join(format!("sample-{sequence}.json"));
    let output = validate_output_under(
        raw.to_str().expect("utf8"),
        root.to_str().expect("utf8"),
        &authority,
        sequence,
    )
    .expect("approved output");
    (authority, output, sequence)
}

#[test]
fn output_fs_accepts_private_directories() {
    let root = temp_dir("out-ok");
    let (_authority, output, _sequence) = fixture(&root, TOKEN);
    assert_eq!(check_output_filesystem(&output, current_euid()), Ok(()));
}

#[test]
fn output_fs_refuses_non_private_directories() {
    let root = temp_dir("out-modes");
    let (_authority, output, _sequence) = fixture(&root, TOKEN);
    set_mode(output.evidence_root(), 0o755);
    assert_eq!(
        check_output_filesystem(&output, current_euid()),
        Err(FsError::EvidenceRootMode)
    );
    set_mode(output.evidence_root(), 0o700);

    set_mode(output.artifacts_root(), 0o750);
    assert_eq!(
        check_output_filesystem(&output, current_euid()),
        Err(FsError::ArtifactsMode)
    );
    set_mode(output.artifacts_root(), 0o700);

    set_mode(output.mirror_status_root(), 0o770);
    assert_eq!(
        check_output_filesystem(&output, current_euid()),
        Err(FsError::MirrorStatusMode)
    );
    set_mode(output.mirror_status_root(), 0o700);
    assert_eq!(check_output_filesystem(&output, current_euid()), Ok(()));
}

#[test]
fn output_fs_refuses_wrong_owner_and_existing_targets() {
    let root = temp_dir("out-exists");
    let (_authority, output, _sequence) = fixture(&root, TOKEN);
    assert_eq!(
        check_output_filesystem(&output, current_euid().wrapping_add(1)),
        Err(FsError::WrongOwner)
    );
    std::fs::write(output.path(), b"previous").expect("existing file");
    assert_eq!(
        check_output_filesystem(&output, current_euid()),
        Err(FsError::OutputExists)
    );

    let root = temp_dir("out-symlink-target");
    let (_authority, output, _sequence) = fixture(&root, TOKEN);
    let elsewhere = root.join("elsewhere.json");
    std::fs::write(&elsewhere, b"keep").expect("elsewhere");
    std::os::unix::fs::symlink(&elsewhere, output.path()).expect("symlink");
    assert_eq!(
        check_output_filesystem(&output, current_euid()),
        Err(FsError::OutputExists)
    );

    let root = temp_dir("out-symlink-ancestor");
    let (_authority, output, _sequence) = fixture(&root, TOKEN);
    let moved = output.mirror_status_root().with_extension("moved");
    std::fs::rename(output.mirror_status_root(), &moved).expect("move");
    std::os::unix::fs::symlink(&moved, output.mirror_status_root()).expect("symlink");
    assert_eq!(
        check_output_filesystem(&output, current_euid()),
        Err(FsError::Symlink)
    );
}

fn temp_leftovers(dir: &Path) -> usize {
    std::fs::read_dir(dir)
        .expect("read dir")
        .filter_map(Result::ok)
        .filter(|entry| entry.file_name().to_string_lossy().contains(".tmp."))
        .count()
}

#[test]
fn write_creates_a_0600_file_without_temp_leftovers() {
    use std::os::unix::fs::MetadataExt;
    let root = temp_dir("write-ok");
    let (authority, output, _sequence) = fixture(&root, TOKEN);
    write_measurement_for_test(&authority, &output, b"{\"success\":true}").expect("write");
    let meta = std::fs::metadata(output.path()).expect("metadata");
    assert_eq!(meta.mode() & 0o777, 0o600);
    // One link only: the temp name was removed after the atomic publish.
    assert_eq!(meta.nlink(), 1);
    assert_eq!(std::fs::read(output.path()).unwrap(), b"{\"success\":true}");
    assert_eq!(temp_leftovers(output.mirror_status_root()), 0);
}

#[test]
fn write_never_overwrites_an_existing_file() {
    let root = temp_dir("write-existing");
    let (authority, output, _sequence) = fixture(&root, TOKEN);
    std::fs::write(output.path(), b"first").expect("first");
    assert_eq!(
        write_measurement_for_test(&authority, &output, b"second"),
        Err("output_exists")
    );
    assert_eq!(std::fs::read(output.path()).unwrap(), b"first");
    assert_eq!(temp_leftovers(output.mirror_status_root()), 0);
}

#[test]
fn write_never_replaces_a_directory_target() {
    let root = temp_dir("write-dir");
    let (authority, output, _sequence) = fixture(&root, TOKEN);
    std::fs::create_dir(output.path()).expect("dir target");
    assert_eq!(
        write_measurement_for_test(&authority, &output, b"second"),
        Err("output_exists")
    );
    assert!(output.path().is_dir());
    assert_eq!(temp_leftovers(output.mirror_status_root()), 0);
}

/// I2: a forged `ApprovedOutput` that is internally consistent for another
/// token must be refused when the writer is given socket authority A.
#[test]
fn write_refuses_a_consistently_forged_cross_token_output() {
    let root = temp_dir("write-forged");
    let (authority, output, sequence) = fixture(&root, TOKEN);
    let root_text = root.to_str().expect("utf8");

    // The forged evidence lab exists and is private, so only the token binding
    // can refuse it.
    let forged = forge_output_for_test(root_text, OTHER_TOKEN, OTHER_TOKEN, sequence);
    std::fs::create_dir_all(forged.mirror_status_root()).expect("forged dirs");
    set_mode(forged.evidence_root(), 0o700);
    set_mode(forged.artifacts_root(), 0o700);
    set_mode(forged.mirror_status_root(), 0o700);

    assert_eq!(
        write_measurement_for_test(&authority, &forged, b"{}"),
        Err("output_token_mismatch")
    );
    assert!(!forged.path().exists(), "no cross-token file may appear");
    assert!(!output.path().exists(), "no file may appear either");
    assert_eq!(temp_leftovers(forged.mirror_status_root()), 0);
}

/// I2: an output whose own metadata is inconsistent (socket token A, path under
/// B) is refused by the path re-derivation.
#[test]
fn write_refuses_an_inconsistent_forged_output() {
    let root = temp_dir("write-forged-inconsistent");
    let (authority, output, sequence) = fixture(&root, TOKEN);
    let root_text = root.to_str().expect("utf8");
    let forged = forge_output_for_test(root_text, OTHER_TOKEN, TOKEN, sequence);
    std::fs::create_dir_all(forged.mirror_status_root()).expect("forged dirs");
    set_mode(forged.evidence_root(), 0o700);
    set_mode(forged.artifacts_root(), 0o700);
    set_mode(forged.mirror_status_root(), 0o700);
    assert_eq!(
        write_measurement_for_test(&authority, &forged, b"{}"),
        Err("output_revalidation_failed")
    );
    assert!(!forged.path().exists());
    assert!(!output.path().exists());
}

/// The production entry point must refuse a non-root caller before it touches
/// anything. It is the only place that requires euid 0.
#[test]
fn the_production_writer_refuses_a_non_root_caller_before_touching_the_target() {
    if current_euid() == 0 {
        // Running the suite as root would make this assertion meaningless; the
        // VM smoke checklist covers the root path.
        return;
    }
    let root = temp_dir("write-non-root");
    let (authority, output, _sequence) = fixture(&root, TOKEN);
    assert_eq!(
        write_measurement(&authority, &output, b"{}"),
        Err("requires_root")
    );
    assert!(!output.path().exists(), "no file may be created");
    assert_eq!(temp_leftovers(output.mirror_status_root()), 0);
}

/// I3: an evidence-directory filesystem refusal is an `output` category error,
/// not a `socket_filesystem` one, so an operator looks at the right directory.
#[test]
fn output_filesystem_errors_are_categorized_as_output() {
    let mapping = [
        (
            output_fs_error(FsError::EvidenceRootMode),
            "output",
            "evidence_root_not_0700",
        ),
        (
            output_fs_error(FsError::ArtifactsMode),
            "output",
            "artifacts_not_0700",
        ),
        (
            output_fs_error(FsError::MirrorStatusMode),
            "output",
            "mirror_status_dir_not_0700",
        ),
        (
            output_fs_error(FsError::OutputExists),
            "output",
            "output_exists",
        ),
        (
            output_fs_error(FsError::WrongOwner),
            "output",
            "wrong_owner",
        ),
        (output_fs_error(FsError::Symlink), "output", "symlink"),
    ];
    for (error, category, code) in mapping {
        assert_eq!(error.category(), category, "category for {code}");
        assert_eq!(error.code(), code);
        assert_eq!(error.category.exit_code(), 3);
    }
    // The socket mapper is unchanged and distinct.
    assert_eq!(fs_error(FsError::NotSocket).category(), "socket_filesystem");
    assert_eq!(fs_error(FsError::LabRootMode).code(), "lab_root_not_0700");
    assert_ne!(
        output_fs_error(FsError::WrongOwner).category(),
        fs_error(FsError::WrongOwner).category()
    );
}

// ---------------------------------------------------------------------------
// Capture health, ACK/durable and the bounded loss map (C1).
// ---------------------------------------------------------------------------

fn with_capture(mutate: impl FnOnce(&mut GuardCaptureStatus), mirror: MirrorStatus) -> Sample {
    let mut status = guard_status();
    mutate(status.capture.as_mut().expect("capture"));
    Sample {
        status_before: status.clone(),
        mirror,
        status_after: status,
    }
}

#[test]
fn a_healthy_capture_is_reported_healthy_and_baseline_eligible() {
    let measurement = projected(&fixture_sample());
    assert_eq!(measurement.status, "healthy");
    assert!(measurement.capture_health.healthy);
    assert_eq!(measurement.capture_health.health, "healthy");
    assert_eq!(
        measurement.capture_health.completeness,
        "complete_for_scope"
    );
    assert!(measurement.capture_health.reasons.is_empty());
    assert!(measurement.m3_gate.eligible_for_baseline);
    assert!(measurement.m3_gate.reasons.is_empty());
    assert!(!measurement.capture_health.halted);
    assert!(!measurement.capture_health.degraded);
    // The ACK watermark and the durable sequence are both present and ordered.
    assert_eq!(measurement.bracket.before.capture.acked_floor, 7);
    assert_eq!(measurement.bracket.before.durable_sequence, 42);
    assert!(measurement.bracket.before.capture.ack_within_durable);
}

#[test]
fn a_halted_capture_is_a_nonzero_capture_error_not_a_measurement() {
    let sample = with_capture(|capture| capture.halted = true, mirror_status());
    let error = project(&sample, meta(&[])).expect_err("halted must fail");
    assert_eq!(error, ProjectError::CaptureHalted);
    assert_eq!(error.code(), "capture_halted");
    assert_eq!(error.category(), Category::Capture);
    assert_eq!(error.category().exit_code(), 3);
    // A halted sample never produces a success object.
    assert_eq!(
        error_json(&ProbeError::new(error.category(), error.code())),
        r#"{"success":false,"error":{"category":"capture","code":"capture_halted"}}"#
    );
}

#[test]
fn a_degraded_capture_is_a_valid_but_explicitly_unhealthy_sample() {
    // `degraded` is set by the Guard for spool degradation, userspace drain loss
    // and kernel loss. It must never be hidden.
    let sample = with_capture(
        |capture| {
            capture.degraded = true;
            capture.loss.insert("kernel_scope_miss".into(), 4);
            capture.dropped_events = 4;
        },
        mirror_status(),
    );
    let measurement = project(&sample, meta(&[])).expect("degraded still measures");
    assert!(measurement.success, "the RPC sample itself was valid");
    assert_eq!(measurement.status, "unhealthy");
    assert!(!measurement.capture_health.healthy);
    assert_eq!(measurement.capture_health.health, "degraded");
    assert!(measurement.capture_health.degraded);
    assert!(!measurement.capture_health.halted);
    assert_eq!(
        measurement.capture_health.reasons,
        vec!["capture_degraded", "capture_loss_recorded"]
    );
    assert!(!measurement.m3_gate.eligible_for_baseline);
    assert_eq!(
        measurement.m3_gate.reasons,
        vec!["capture_degraded", "capture_loss_recorded"]
    );
    // The mirror counters are still real measurements, not zeroed.
    assert_eq!(measurement.mirror.applied_revision, 9);
    assert_eq!(measurement.mirror.policy_count, 2);
}

#[test]
fn recorded_loss_alone_makes_the_capture_unhealthy() {
    let sample = with_capture(
        |capture| {
            capture.loss.insert("admission_quota_full".into(), 12);
            capture.dropped_events = 12;
        },
        mirror_status(),
    );
    let measurement = project(&sample, meta(&[])).expect("loss still measures");
    assert_eq!(measurement.status, "unhealthy");
    assert!(!measurement.capture_health.healthy);
    assert_eq!(measurement.capture_health.health, "incomplete");
    assert_eq!(
        measurement.capture_health.reasons,
        vec!["capture_loss_recorded"]
    );
    assert!(!measurement.m3_gate.eligible_for_baseline);
    let entry = &measurement.bracket.before.capture.loss[0];
    assert_eq!(entry.code, Some("admission_quota_full"));
    assert_eq!(entry.count, 12);
    assert!(entry.recognized);
    assert_eq!(entry.code_sha256, None);
}

#[test]
fn every_proto_loss_reason_is_recognized_and_preserved() {
    let mut expected: Vec<&str> = crate::KNOWN_LOSS_CODES.to_vec();
    expected.sort_unstable();
    let sample = with_capture(
        |capture| {
            for (index, code) in crate::KNOWN_LOSS_CODES.iter().enumerate() {
                capture.loss.insert((*code).to_string(), index as u64 + 1);
            }
            capture.dropped_events = 999;
            capture.degraded = true;
        },
        mirror_status(),
    );
    let measurement = project(&sample, meta(&[])).expect("projects");
    let capture = &measurement.bracket.before.capture;
    assert_eq!(capture.loss_count, crate::KNOWN_LOSS_CODES.len());
    assert_eq!(capture.loss_recognized_count, crate::KNOWN_LOSS_CODES.len());
    assert_eq!(capture.loss_unrecognized_count, 0);
    assert!(!capture.loss_truncated);
    assert_eq!(capture.loss_omitted_count, 0);
    let mut emitted: Vec<&str> = capture
        .loss
        .iter()
        .map(|entry| entry.code.expect("recognised code"))
        .collect();
    emitted.sort_unstable();
    assert_eq!(emitted, expected);
    // Counts are preserved exactly per reason.
    for (index, code) in crate::KNOWN_LOSS_CODES.iter().enumerate() {
        let entry = capture
            .loss
            .iter()
            .find(|entry| entry.code == Some(*code))
            .expect("entry present");
        assert_eq!(entry.count, index as u64 + 1, "count for {code}");
    }
}

#[test]
fn dropped_events_is_not_equated_with_the_loss_map_sum() {
    let sample = with_capture(
        |capture| {
            capture.loss.insert("kernel_scope_miss".into(), 5);
            capture.loss.insert("mirror_dropped".into(), 7);
            // Deliberately not the sum (12): the product computes
            // `dropped_events` from different aggregates.
            capture.dropped_events = 40;
        },
        mirror_status(),
    );
    let measurement = project(&sample, meta(&[])).expect("projects");
    let json = serde_json::to_value(&measurement).expect("json");
    let capture = &json["bracket"]["before"]["capture"];
    assert_eq!(json["bracket"]["before"]["dropped_events"], 40);
    assert_eq!(capture["loss_count"], 2);
    // There is no derived total anywhere in the object.
    for forbidden in ["loss_total", "loss_sum", "sum_loss", "loss_bytes"] {
        assert!(
            !json.to_string().contains(forbidden),
            "must not derive {forbidden}"
        );
    }
    assert_eq!(
        measurement.interpretation.capture_loss_aggregation,
        "dropped_events_is_not_sum_of_loss_map"
    );
}

#[test]
fn an_unrecognized_loss_reason_keeps_its_count_and_hides_its_text() {
    let secret = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZG1pbiJ9.c2VjcmV0LXNpZ25hdHVyZQ";
    let sample = with_capture(
        |capture| {
            capture.loss.insert(secret.to_string(), 3);
        },
        mirror_status(),
    );
    let measurement = project(&sample, meta(&[])).expect("projects");
    let capture = &measurement.bracket.before.capture;
    assert_eq!(capture.loss_count, 1);
    assert_eq!(capture.loss_omitted_count, 0, "not filtered, just opaque");
    assert_eq!(capture.loss_unrecognized_count, 1);
    let entry = &capture.loss[0];
    assert_eq!(entry.code, None);
    assert_eq!(entry.count, 3, "the count is preserved");
    assert!(!entry.recognized);
    assert_eq!(entry.code_sha256.as_deref().map(str::len), Some(64));
    assert_eq!(capture.completeness, "partial");
    // The reason text never reaches the output.
    let json = serde_json::to_string(&measurement).expect("json");
    assert!(!json.contains(secret));
    assert!(!json.contains("eyJ"));
    assert!(!json.contains("signature"));
    assert!(!measurement.capture_health.healthy);
    assert!(
        measurement
            .capture_health
            .reasons
            .contains(&"loss_reason_unrecognized")
    );
}

#[test]
fn an_oversized_loss_map_is_capped_and_declared_incomplete() {
    let sample = with_capture(
        |capture| {
            for index in 0..(crate::MAX_LOSS_ENTRIES + 1) {
                capture
                    .loss
                    .insert(format!("unknown_reason_{index:03}"), index as u64 + 1);
            }
        },
        mirror_status(),
    );
    let measurement = project(&sample, meta(&[])).expect("projects");
    let capture = &measurement.bracket.before.capture;
    assert_eq!(capture.loss_count, crate::MAX_LOSS_ENTRIES);
    assert!(capture.loss_truncated);
    assert_eq!(capture.loss_omitted_count, 1);
    assert_eq!(capture.completeness, "partial");
    // Never truncated to zero: every retained entry still carries a count.
    assert!(capture.loss.iter().all(|entry| entry.count >= 1));
    assert!(
        measurement
            .capture_health
            .reasons
            .contains(&"loss_map_truncated")
    );
    assert!(!measurement.capture_health.healthy);
    assert!(!measurement.m3_gate.eligible_for_baseline);
}

#[test]
fn capture_counters_may_advance_without_breaking_the_identity_bracket() {
    let mut sample = fixture_sample();
    let before = sample.status_before.capture.as_mut().unwrap();
    before.spool_bytes = 4096;
    before.dropped_events = 12;
    before.durable_sequence = 42;
    let after = sample.status_after.capture.as_mut().unwrap();
    after.spool_bytes = 8192;
    after.dropped_events = 20;
    after.durable_sequence = 50;
    let measurement = project(&sample, meta(&[])).expect("live sample stays valid");
    assert!(measurement.bracket.consistent);
    assert!(measurement.bracket.capture_advanced.spool_bytes_increased);
    assert!(
        measurement
            .bracket
            .capture_advanced
            .dropped_events_increased
    );
    assert!(
        measurement
            .bracket
            .capture_advanced
            .durable_sequence_increased
    );
    assert!(!measurement.mirror.consistency.atomic_snapshot);
}

#[test]
fn a_capture_health_flip_mid_sample_is_identity_drift() {
    let mut sample = fixture_sample();
    sample.status_after.capture.as_mut().unwrap().degraded = true;
    assert_eq!(
        project(&sample, meta(&[])).map(|_| ()),
        Err(ProjectError::IdentityCaptureHealthChanged)
    );
}

#[test]
fn an_ack_ahead_of_durable_is_recorded_not_corrected() {
    let sample = with_capture(
        |capture| {
            capture.acked_floor = 100;
            capture.durable_sequence = 42;
        },
        mirror_status(),
    );
    let measurement = project(&sample, meta(&[])).expect("still a valid sample");
    assert!(!measurement.bracket.before.capture.ack_within_durable);
    assert!(!measurement.capture_health.ack_within_durable_before);
    assert_eq!(measurement.bracket.before.capture.acked_floor, 100);
    assert_eq!(measurement.bracket.before.durable_sequence, 42);
    assert!(
        measurement
            .capture_health
            .reasons
            .contains(&"ack_ahead_of_durable_observed")
    );
    // Recorded truth: the sample is not a clean baseline, but the counters are
    // not discarded and the values are not "fixed".
    assert!(!measurement.m3_gate.eligible_for_baseline);
    assert_eq!(measurement.status, "healthy");
}

#[test]
fn every_capture_proto_field_reaches_the_projection() {
    let mut status = guard_status();
    let capture = status.capture.as_mut().expect("capture");
    capture.durable = true;
    capture.spool_epoch_id = EPOCH_A.into();
    capture.durable_sequence = 42;
    capture.acked_floor = 7;
    capture.degraded = false;
    capture.halted = false;
    capture.spool_path_hash = "SECRET-PATH-HASH".into();
    capture.spool_bytes = 4096;
    capture.abi_version = 3;
    capture.kernel_object_sha256 = OBJECT_SHA.into();
    capture.tcx_probe = TcxProbeState::Ok as i32;
    capture.cleanup_verified = true;
    capture.attachments = Vec::new();
    capture.loss = HashMap::new();
    capture.dropped_events = 0;
    let sample = Sample {
        status_before: status.clone(),
        mirror: mirror_status(),
        status_after: status,
    };
    let measurement = project(&sample, meta(&[])).expect("projects");
    let identity = &measurement.bracket.before;
    // 1 durable, 2 spool_epoch_id, 3 durable_sequence, 8 spool_bytes,
    // 10 kernel_object_sha256, 15 dropped_events
    assert!(identity.capture_durable);
    assert_eq!(identity.spool_epoch_id, EPOCH_A);
    assert_eq!(identity.durable_sequence, 42);
    assert_eq!(identity.spool_bytes, 4096);
    assert_eq!(identity.kernel_object_sha256, OBJECT_SHA);
    assert_eq!(identity.dropped_events, 0);
    // 4 acked_floor, 5 degraded, 6 halted, 9 abi_version, 11 tcx_probe,
    // 12 cleanup_verified, 13 attachments, 14 loss
    assert_eq!(identity.capture.acked_floor, 7);
    assert!(!identity.capture.degraded);
    assert!(!identity.capture.halted);
    assert_eq!(identity.capture.abi_version, 3);
    assert_eq!(identity.capture.tcx_probe, "ok");
    assert!(identity.capture.cleanup_verified);
    assert_eq!(identity.capture.attachment_count, 0);
    assert_eq!(identity.capture.loss_count, 0);
    // 7 spool_path_hash: presence only, never the value.
    assert!(identity.capture.spool_path_hash_present);
    let json = serde_json::to_string(&measurement).expect("json");
    assert!(!json.contains("SECRET-PATH-HASH"));
}

#[test]
fn too_many_capture_attachments_are_refused() {
    let mut status = guard_status();
    status.capture.as_mut().unwrap().attachments = (0..=crate::MAX_ATTACHMENTS)
        .map(|_| hydra_wire::guard::GuardAttachment::default())
        .collect();
    let sample = Sample {
        status_before: status.clone(),
        mirror: mirror_status(),
        status_after: status,
    };
    assert_eq!(
        project(&sample, meta(&[])).map(|_| ()),
        Err(ProjectError::TooManyAttachments)
    );
}

// ---------------------------------------------------------------------------
// Capability advertisement: only OBSERVE is authorised (C2).
// ---------------------------------------------------------------------------

fn with_modes(modes: Vec<i32>) -> Sample {
    let mut status = guard_status();
    status.supported_inspection_modes = modes;
    Sample {
        status_before: status.clone(),
        mirror: mirror_status(),
        status_after: status,
    }
}

#[test]
fn observe_only_is_the_accepted_advertisement() {
    let measurement = project(&with_modes(vec![InspectionMode::Observe as i32]), meta(&[]))
        .expect("observe is authorised");
    assert_eq!(measurement.bracket.before.mode, "observe");
    assert_eq!(
        measurement.bracket.before.supported_inspection_modes,
        vec!["observe"]
    );
}

#[test]
fn strict_response_is_never_published_as_supported() {
    let sample = with_modes(vec![InspectionMode::StrictResponse as i32]);
    let error = project(&sample, meta(&[])).expect_err("strict must be refused");
    assert_eq!(error, ProjectError::UnsupportedMode);
    assert_eq!(error.code(), "status_unsupported_mode");
    assert_eq!(error.category(), Category::Status);

    // Nor when it is advertised alongside observe.
    let sample = with_modes(vec![
        InspectionMode::Observe as i32,
        InspectionMode::StrictResponse as i32,
    ]);
    assert_eq!(
        project(&sample, meta(&[])).map(|_| ()),
        Err(ProjectError::UnsupportedMode)
    );
}

#[test]
fn unspecified_shadow_and_fast_are_refused() {
    for mode in [
        InspectionMode::Unspecified,
        InspectionMode::Shadow,
        InspectionMode::Fast,
    ] {
        assert_eq!(
            project(&with_modes(vec![mode as i32]), meta(&[])).map(|_| ()),
            Err(ProjectError::UnsupportedMode),
            "{mode:?} must be refused"
        );
    }
    // 0 is the enum placeholder, not a supported mode.
    assert_eq!(
        project(&with_modes(vec![0]), meta(&[])).map(|_| ()),
        Err(ProjectError::UnsupportedMode)
    );
}

#[test]
fn unknown_duplicate_and_empty_mode_lists_are_refused() {
    // An integer outside the enum.
    assert_eq!(
        project(&with_modes(vec![99]), meta(&[])).map(|_| ()),
        Err(ProjectError::UnknownMode)
    );
    // Duplicates.
    assert_eq!(
        project(
            &with_modes(vec![
                InspectionMode::Observe as i32,
                InspectionMode::Observe as i32
            ]),
            meta(&[])
        )
        .map(|_| ()),
        Err(ProjectError::CapabilityAdvertisementInvalid)
    );
    // Empty.
    assert_eq!(
        project(&with_modes(Vec::new()), meta(&[])).map(|_| ()),
        Err(ProjectError::CapabilityAdvertisementInvalid)
    );
    // Over the structural cap.
    assert_eq!(
        project(
            &with_modes(vec![InspectionMode::Observe as i32; crate::MAX_MODES + 1]),
            meta(&[])
        )
        .map(|_| ()),
        Err(ProjectError::CapabilityAdvertisementInvalid)
    );
}

#[test]
fn a_successful_object_never_mentions_strict_response() {
    let json = serde_json::to_string(&projected(&fixture_sample())).expect("json");
    assert!(!json.contains("strict_response"));
    assert!(!json.contains("strict"));
    assert!(!json.contains("shadow"));
    assert!(!json.contains("unspecified"));
    assert!(json.contains("\"mode\":\"observe\""));
}

// ---------------------------------------------------------------------------
// Projection, sanitization and bracket/identity rules.
// ---------------------------------------------------------------------------

#[test]
fn empty_snapshot_reports_no_engine_without_inventing_counters() {
    let sample = Sample {
        status_before: {
            let mut status = guard_status();
            status.applied_mirror_revision = 0;
            status.mirror_enabled = false;
            status
        },
        mirror: MirrorStatus::default(),
        status_after: {
            let mut status = guard_status();
            status.applied_mirror_revision = 0;
            status.mirror_enabled = false;
            status
        },
    };
    let measurement = project(&sample, meta(&[])).expect("projects");
    assert!(measurement.mirror.no_engine);
    assert!(!measurement.mirror.enabled);
    assert_eq!(measurement.mirror.applied_revision, 0);
    assert_eq!(measurement.mirror.policy_count, 0);
    assert!(measurement.mirror.policies.is_empty());
    assert!(measurement.mirror.destinations.is_empty());
    assert!(measurement.mirror.reason_counts_unavailable);
    assert!(!measurement.mirror.last_error_present);
    assert_eq!(measurement.mirror.last_error_class, "none");
    assert!(
        measurement
            .mirror
            .consistency
            .mirror_revision_matches_status_before
    );
    assert!(measurement.mirror.consistency.mirror_enabled_matches_status);
    assert!(!measurement.mirror.consistency.atomic_snapshot);
}

#[test]
fn active_snapshot_preserves_counters_and_units_exactly() {
    let mut sample = fixture_sample();
    sample.mirror.policies[0].emitted_bytes = u64::MAX;
    sample.mirror.policies[1].dropped_records = u64::MAX - 1;
    sample.mirror.queue_bytes = u64::MAX;
    sample.mirror.dropped_records = 77;
    let measurement = project(&sample, meta(&[])).expect("projects");
    let mirror = &measurement.mirror;
    assert!(!mirror.no_engine);
    assert_eq!(mirror.applied_revision, 9);
    assert_eq!(mirror.queue_bytes, u64::MAX);
    assert_eq!(mirror.queue_records, 32);
    assert_eq!(mirror.dropped_records, 77);
    assert_eq!(mirror.policy_count, 2);
    assert_eq!(mirror.policies[0].emitted_bytes, u64::MAX);
    assert_eq!(mirror.policies[1].dropped_records, u64::MAX - 1);
    assert_eq!(mirror.policies[0].queue_bytes, 65_536);
    assert_eq!(
        measurement.units.mirror.queue_bytes,
        "retained_queue_bytes_encoded_wire_plus_512_per_record"
    );
    assert_eq!(measurement.units.mirror.emitted_bytes, "wire_bytes");
    assert_eq!(measurement.units.timing, "milliseconds");
    assert_eq!(measurement.units.capture.spool_bytes, "bytes");
    assert_eq!(measurement.units.capture.acked_floor, "records");
    assert_eq!(measurement.units.capture.loss, "events");
}

#[test]
fn last_error_is_classified_and_never_emitted_raw() {
    let cases: &[(&str, &str, Option<u32>)] = &[
        ("", "none", None),
        (
            "collector connect/write deadline exceeded",
            "collector_deadline",
            None,
        ),
        (
            "collector I/O error (os error 111)",
            "collector_io_os_error",
            Some(111),
        ),
        (
            "collector I/O error (ConnectionRefused)",
            "collector_other",
            None,
        ),
        (
            "collector address failed (errno 22)",
            "collector_unavailable",
            None,
        ),
        (
            "collector connect failed (collector I/O error (os error 111))",
            "collector_unavailable",
            None,
        ),
        (
            "collector peer uid does not match the approved uid",
            "collector_unavailable",
            None,
        ),
        (
            "a Unix collector requires an approved peer uid",
            "collector_unavailable",
            None,
        ),
        (
            "unauthenticated collector must be loopback",
            "collector_unavailable",
            None,
        ),
        (
            "HMAC collector transport is not implemented in this release",
            "collector_unavailable",
            None,
        ),
        (
            "HMAC collector authentication is not implemented in this release",
            "collector_unavailable",
            None,
        ),
        (
            "collector socket must not be a symlink",
            "collector_unavailable",
            None,
        ),
        ("collector accepted zero bytes", "collector_other", None),
        ("mirror queue byte budget overflow", "engine_other", None),
        (
            "requested queue 99 above the local Guard budget",
            "engine_other",
            None,
        ),
        ("some unexpected text", "unrecognized", None),
    ];
    for (raw, class, os_error) in cases {
        let classified = classify_last_error(raw).expect("classifiable");
        assert_eq!(classified.class, *class, "class for {raw:?}");
        assert_eq!(classified.os_error, *os_error, "os error for {raw:?}");
        assert_eq!(classified.present, !raw.is_empty());
        assert_eq!(classified.len, raw.len());
        if raw.is_empty() {
            assert_eq!(classified.sha256, None);
        } else {
            assert_eq!(classified.sha256.as_deref().map(str::len), Some(64));
        }
    }
}

#[test]
fn an_oversized_last_error_is_refused_not_truncated() {
    let long = "x".repeat(crate::MAX_LAST_ERROR_BYTES + 1);
    assert_eq!(
        classify_last_error(&long).map(|_| ()),
        Err(ProjectError::LastErrorOversized)
    );
    // Exactly at the bound is accepted.
    let at_bound = "x".repeat(crate::MAX_LAST_ERROR_BYTES);
    let classified = classify_last_error(&at_bound).expect("at bound");
    assert_eq!(classified.len, crate::MAX_LAST_ERROR_BYTES);

    let mut sample = fixture_sample();
    sample.mirror.last_error = long;
    assert_eq!(
        project(&sample, meta(&[])).map(|_| ()),
        Err(ProjectError::LastErrorOversized)
    );
}

#[test]
fn a_leaky_error_string_cannot_reach_the_serialized_output() {
    let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZG1pbiJ9.c2VjcmV0LXNpZ25hdHVyZQ";
    let mut sample = fixture_sample();
    sample.mirror.last_error = format!("collector connect failed (token={jwt})");
    sample.mirror.policies[0].last_error = format!("bearer {jwt}");
    let measurement = project(&sample, meta(&[])).expect("projects");
    let json = serde_json::to_string(&measurement).expect("json");
    for secret in ["eyJ", jwt, "bearer", "signature", "token="] {
        assert!(
            !json.contains(secret),
            "serialized output must not contain {secret:?}"
        );
    }
    assert_eq!(measurement.mirror.last_error_class, "collector_unavailable");
    assert!(measurement.mirror.last_error_len > 0);
    assert_eq!(
        measurement
            .mirror
            .last_error_sha256
            .as_deref()
            .map(str::len),
        Some(64)
    );
    assert_eq!(
        measurement.mirror.policies[0].last_error_class,
        "unrecognized"
    );
}

#[test]
fn bracket_identity_changes_fail_closed() {
    type IdentityCase = (fn(&mut GuardStatus), ProjectError);
    let cases: &[IdentityCase] = &[
        (
            |status| status.instance_id = "guard-mirror-other".into(),
            ProjectError::IdentityInstanceChanged,
        ),
        (
            // Both copies move together: a real epoch rotation, not a
            // disagreeing status.
            |status| {
                status.epoch_id = EPOCH_B.into();
                status.capture.as_mut().unwrap().spool_epoch_id = EPOCH_B.into();
            },
            ProjectError::IdentityEpochChanged,
        ),
        (
            |status| {
                status.capture.as_mut().unwrap().kernel_object_sha256 = "ab".repeat(32);
            },
            ProjectError::IdentityKernelDigestChanged,
        ),
        (
            |status| status.kernel_available = false,
            ProjectError::IdentityKernelAvailabilityChanged,
        ),
        (
            |status| {
                status.supported_inspection_modes = vec![InspectionMode::Observe as i32];
                status.applied_services_revision = 5;
            },
            ProjectError::IdentityServicesRevisionChanged,
        ),
        (
            |status| status.applied_mirror_revision = 10,
            ProjectError::IdentityMirrorRevisionChanged,
        ),
        (
            |status| status.mirror_enabled = false,
            ProjectError::IdentityMirrorEnabledChanged,
        ),
        (
            |status| status.build_version = "hydra-guard/0.2.0".into(),
            ProjectError::IdentityBuildVersionChanged,
        ),
        (
            |status| status.capture.as_mut().unwrap().durable = false,
            ProjectError::IdentityCaptureDurabilityChanged,
        ),
        (
            |status| status.capture.as_mut().unwrap().halted = true,
            ProjectError::CaptureHalted,
        ),
    ];
    for (mutate, expected) in cases {
        let mut sample = fixture_sample();
        mutate(&mut sample.status_after);
        assert_eq!(
            project(&sample, meta(&[])).map(|_| ()),
            Err(*expected),
            "expected {expected:?}"
        );
    }
}

#[test]
fn expectations_are_enforced_and_recorded() {
    let measurement = project(&fixture_sample(), meta(&[])).expect("projects");
    assert_eq!(measurement.expect.instance, None);
    assert_eq!(measurement.expect.instance_match, None);
    assert_eq!(measurement.expect.applied_revision_match, None);
    assert_eq!(measurement.expect.policy_ids_match, None);

    let expected_ids = vec!["pol-a".to_string(), "pol-b".to_string()];
    let mut pinned = meta(&expected_ids);
    pinned.expect_instance = Some("guard-mirror-abc123");
    pinned.expect_applied_revision = Some(9);
    let measurement = project(&fixture_sample(), pinned).expect("pinned projects");
    assert_eq!(measurement.expect.instance_match, Some(true));
    assert_eq!(measurement.expect.applied_revision_match, Some(true));
    assert_eq!(measurement.expect.policy_ids_match, Some(true));

    let mut bad = meta(&[]);
    bad.expect_instance = Some("guard-mirror-other");
    assert_eq!(
        project(&fixture_sample(), bad).map(|_| ()),
        Err(ProjectError::ExpectedInstanceMismatch)
    );

    let mut bad = meta(&[]);
    bad.expect_applied_revision = Some(10);
    assert_eq!(
        project(&fixture_sample(), bad).map(|_| ()),
        Err(ProjectError::ExpectedRevisionMismatch)
    );

    let missing = vec!["pol-a".to_string(), "pol-c".to_string()];
    assert_eq!(
        project(&fixture_sample(), meta(&missing)).map(|_| ()),
        Err(ProjectError::ExpectedPolicyMissing)
    );
    let unexpected = vec!["pol-a".to_string()];
    assert_eq!(
        project(&fixture_sample(), meta(&unexpected)).map(|_| ()),
        Err(ProjectError::ExpectedPolicyUnexpected)
    );
}

#[test]
fn the_policy_cap_matches_the_product_maximum() {
    // Pinned against the domain crate's own constant, so a drift on either side
    // is caught here rather than silently widening the probe.
    assert_eq!(
        crate::MAX_POLICIES,
        hydra_domain::mirroring::MAX_MIRROR_POLICIES
    );
    assert_eq!(crate::MAX_POLICIES, 32);

    let mut sample = fixture_sample();
    sample.mirror.policies = (0..=crate::MAX_POLICIES)
        .map(|index| policy(&format!("pol-{index}")))
        .collect();
    assert_eq!(
        project(&sample, meta(&[])).map(|_| ()),
        Err(ProjectError::TooManyPolicies)
    );
    // Exactly at the product maximum is a complete measurement.
    sample.mirror.policies.truncate(crate::MAX_POLICIES);
    let measurement = project(&sample, meta(&[])).expect("cap projects");
    assert_eq!(measurement.mirror.policy_count, crate::MAX_POLICIES);
    assert_eq!(measurement.mirror.policies.len(), crate::MAX_POLICIES);
}

#[test]
fn duplicate_and_malformed_policy_ids_are_refused() {
    let mut sample = fixture_sample();
    sample.mirror.policies[1].id = "pol-a".into();
    assert_eq!(
        project(&sample, meta(&[])).map(|_| ()),
        Err(ProjectError::DuplicatePolicyId)
    );

    for bad in ["", "bad id", &"a".repeat(129)] {
        let mut sample = fixture_sample();
        sample.mirror.policies[0].id = bad.to_string();
        assert_eq!(
            project(&sample, meta(&[])).map(|_| ()),
            Err(ProjectError::BadPolicyId),
            "policy id {bad:?}"
        );
    }
}

#[test]
fn unknown_policy_state_and_unexpected_destinations_are_refused() {
    let mut sample = fixture_sample();
    sample.mirror.policies[0].state = "invented".into();
    assert_eq!(
        project(&sample, meta(&[])).map(|_| ()),
        Err(ProjectError::UnknownPolicyState)
    );

    let mut sample = fixture_sample();
    sample.mirror.destinations = vec![MirrorDestinationStatus {
        id: "dest-a".into(),
        state: "healthy".into(),
        last_error: String::new(),
    }];
    assert_eq!(
        project(&sample, meta(&[])).map(|_| ()),
        Err(ProjectError::UnexpectedDestinations)
    );
}

#[test]
fn malformed_status_fields_are_refused() {
    let mut sample = fixture_sample();
    sample.status_before.capture = None;
    assert_eq!(
        project(&sample, meta(&[])).map(|_| ()),
        Err(ProjectError::MissingCapture)
    );

    let mut sample = fixture_sample();
    sample.status_before.instance_id = String::new();
    assert_eq!(
        project(&sample, meta(&[])).map(|_| ()),
        Err(ProjectError::MissingInstance)
    );

    let mut sample = fixture_sample();
    sample.status_before.instance_id = "a".repeat(129);
    assert_eq!(
        project(&sample, meta(&[])).map(|_| ()),
        Err(ProjectError::OversizedInstance)
    );

    let mut sample = fixture_sample();
    sample.status_before.instance_id = "bad instance".into();
    assert_eq!(
        project(&sample, meta(&[])).map(|_| ()),
        Err(ProjectError::BadInstance)
    );

    let mut sample = fixture_sample();
    sample.status_before.build_version = "bad version!".into();
    assert_eq!(
        project(&sample, meta(&[])).map(|_| ()),
        Err(ProjectError::BadBuildVersion)
    );

    let mut sample = fixture_sample();
    sample
        .status_before
        .capture
        .as_mut()
        .unwrap()
        .kernel_object_sha256 = String::new();
    assert_eq!(
        project(&sample, meta(&[])).map(|_| ()),
        Err(ProjectError::MissingKernelDigest)
    );

    let mut sample = fixture_sample();
    sample
        .status_before
        .capture
        .as_mut()
        .unwrap()
        .kernel_object_sha256 = "not-a-digest".into();
    assert_eq!(
        project(&sample, meta(&[])).map(|_| ()),
        Err(ProjectError::BadKernelDigest)
    );

    let mut sample = fixture_sample();
    sample
        .status_before
        .capture
        .as_mut()
        .unwrap()
        .kernel_object_sha256 = "rejected:unsupported".into();
    assert_eq!(
        project(&sample, meta(&[])).map(|_| ()),
        Err(ProjectError::KernelRejected)
    );

    let mut sample = fixture_sample();
    sample
        .status_before
        .capture
        .as_mut()
        .unwrap()
        .kernel_object_sha256 = "load_failed:eperm".into();
    assert_eq!(
        project(&sample, meta(&[])).map(|_| ()),
        Err(ProjectError::KernelLoadFailed)
    );
}

#[test]
fn epoch_rules_allow_absent_but_refuse_bad_or_disagreeing_epochs() {
    let mut sample = fixture_sample();
    sample.status_before.epoch_id = String::new();
    sample
        .status_before
        .capture
        .as_mut()
        .unwrap()
        .spool_epoch_id = String::new();
    sample.status_after.epoch_id = String::new();
    sample.status_after.capture.as_mut().unwrap().spool_epoch_id = String::new();
    let measurement = project(&sample, meta(&[])).expect("absent epoch projects");
    assert!(!measurement.bracket.before.epoch_present);
    assert_eq!(measurement.bracket.before.epoch_id, "");

    let mut sample = fixture_sample();
    sample.status_before.epoch_id = "not-a-uuid".into();
    assert_eq!(
        project(&sample, meta(&[])).map(|_| ()),
        Err(ProjectError::EpochNotUuid)
    );

    let mut sample = fixture_sample();
    sample
        .status_before
        .capture
        .as_mut()
        .unwrap()
        .spool_epoch_id = EPOCH_B.into();
    assert_eq!(
        project(&sample, meta(&[])).map(|_| ()),
        Err(ProjectError::EpochDisagreement)
    );

    assert!(is_uuid(EPOCH_A));
    assert!(!is_uuid("11111111-1111-4111-8111-11111111111"));
    assert!(!is_uuid("11111111-1111-4111-8111-11111111111z"));
}

#[test]
fn a_bad_probe_digest_is_an_internal_refusal() {
    let mut bad = meta(&[]);
    bad.probe_binary_sha256 = Some("not-hex".into());
    assert_eq!(
        project(&fixture_sample(), bad).map(|_| ()),
        Err(ProjectError::BadProbeDigest)
    );
    assert_eq!(ProjectError::BadProbeDigest.category(), Category::Internal);
}

#[test]
fn rfc3339_formatting_is_utc_milliseconds() {
    assert_eq!(format_rfc3339_utc(UNIX_EPOCH), "1970-01-01T00:00:00.000Z");
    assert_eq!(
        format_rfc3339_utc(UNIX_EPOCH + Duration::from_millis(1_700_000_000_123)),
        "2023-11-14T22:13:20.123Z"
    );
}

// ---------------------------------------------------------------------------
// The fixed three-call sequence and its deadlines (pure fake client).
// ---------------------------------------------------------------------------

struct FakeGuard {
    log: Vec<&'static str>,
    statuses: VecDeque<Result<GuardStatus, ProbeError>>,
    mirrors: VecDeque<Result<MirrorStatus, ProbeError>>,
    delay: Option<Duration>,
}

impl FakeGuard {
    fn new() -> Self {
        Self {
            log: Vec::new(),
            statuses: VecDeque::new(),
            mirrors: VecDeque::new(),
            delay: None,
        }
    }
}

impl GuardControl for FakeGuard {
    async fn get_status(&mut self, _timeout: Duration) -> Result<GuardStatus, ProbeError> {
        self.log.push("GetStatus");
        if let Some(delay) = self.delay {
            tokio::time::sleep(delay).await;
        }
        self.statuses
            .pop_front()
            .unwrap_or_else(|| Ok(guard_status()))
    }

    async fn get_mirror_status(&mut self, _timeout: Duration) -> Result<MirrorStatus, ProbeError> {
        self.log.push("GetMirrorStatus");
        if let Some(delay) = self.delay {
            tokio::time::sleep(delay).await;
        }
        self.mirrors
            .pop_front()
            .unwrap_or_else(|| Ok(mirror_status()))
    }
}

#[tokio::test]
async fn the_fixed_three_call_order_is_used() {
    let mut client = FakeGuard::new();
    let (sample, timing) = collect(&mut client, Duration::from_millis(1000))
        .await
        .expect("collect");
    assert_eq!(
        client.log,
        vec!["GetStatus", "GetMirrorStatus", "GetStatus"]
    );
    assert_eq!(sample.mirror.applied_revision, 9);
    assert_eq!(
        sample.status_before.instance_id,
        sample.status_after.instance_id
    );
    assert!(timing.total_ms >= timing.status_before_ms);
}

#[tokio::test]
async fn an_rpc_failure_is_mapped_and_stops_the_sequence() {
    let mut client = FakeGuard::new();
    client
        .mirrors
        .push_back(Err(ProbeError::new(Category::Rpc, "permission_denied")));
    let error = collect(&mut client, Duration::from_millis(1000))
        .await
        .expect_err("must fail");
    assert_eq!(error, ProbeError::new(Category::Rpc, "permission_denied"));
    assert_eq!(client.log, vec!["GetStatus", "GetMirrorStatus"]);
}

#[tokio::test]
async fn an_unsupported_advertised_mode_fails_before_the_mirror_rpc() {
    // The first `GetStatus` is validated before the mirror surface is read, so a
    // Guard advertising STRICT_RESPONSE costs exactly one call.
    let mut client = FakeGuard::new();
    let mut bad = guard_status();
    bad.supported_inspection_modes = vec![InspectionMode::StrictResponse as i32];
    client.statuses.push_back(Ok(bad));
    let error = collect(&mut client, Duration::from_millis(1000))
        .await
        .expect_err("unsupported mode must fail");
    assert_eq!(
        error,
        ProbeError::new(Category::Status, "status_unsupported_mode")
    );
    assert_eq!(client.log, vec!["GetStatus"]);
}

#[tokio::test]
async fn a_halted_capture_fails_before_the_mirror_rpc() {
    let mut client = FakeGuard::new();
    let mut halted = guard_status();
    halted.capture.as_mut().unwrap().halted = true;
    client.statuses.push_back(Ok(halted));
    let error = collect(&mut client, Duration::from_millis(1000))
        .await
        .expect_err("halted capture must fail");
    assert_eq!(error, ProbeError::new(Category::Capture, "capture_halted"));
    assert_eq!(client.log, vec!["GetStatus"]);
}

#[tokio::test(start_paused = true)]
async fn a_single_slow_rpc_is_a_rpc_timeout() {
    let mut client = FakeGuard::new();
    client.delay = Some(Duration::from_secs(30));
    let error = collect(&mut client, Duration::from_millis(1000))
        .await
        .expect_err("must time out");
    assert_eq!(error, ProbeError::new(Category::Rpc, "rpc_timeout"));
    assert_eq!(client.log, vec!["GetStatus"]);
}

#[tokio::test(start_paused = true)]
async fn the_hard_sample_deadline_bounds_all_three_calls() {
    // Comfortably below the per-RPC timeout, so the sample budget (not the
    // per-call budget) is the limit that fires. This keeps the assertion
    // deterministic at the boundary.
    let mut client = FakeGuard::new();
    client.delay = Some(Duration::from_millis(4_800));
    let error = collect(&mut client, Duration::from_millis(4_900))
        .await
        .expect_err("must exceed the sample deadline");
    assert_eq!(
        error,
        ProbeError::new(Category::Rpc, "sample_deadline_exceeded")
    );
    assert_eq!(client.log, vec!["GetStatus", "GetMirrorStatus"]);
}

#[test]
fn tonic_status_codes_are_sanitized() {
    let status = tonic::Status::unavailable("secret server text");
    let error = crate::transport::classify_status(&status);
    assert_eq!(error, ProbeError::new(Category::Rpc, "unavailable"));
    assert!(!error.code().contains("secret"));

    let status = tonic::Status::unauthenticated("peer says no");
    assert_eq!(
        crate::transport::classify_status(&status),
        ProbeError::new(Category::Rpc, "unauthenticated")
    );
}

#[tokio::test]
async fn the_transport_refuses_a_non_root_caller_before_any_socket_access() {
    if current_euid() == 0 {
        return;
    }
    // The path is pure-valid but does not exist on this host. The root gate must
    // fire first, so this cannot open, stat or connect anything.
    let plan = crate::transport::Plan {
        socket: authorize_socket(SOCKET).expect("approved socket"),
        output: None,
        expect_instance: None,
        expect_applied_revision: None,
        expect_policy_ids: Vec::new(),
        sequence: 0,
        timeout: Duration::from_millis(1000),
        probe_binary_sha256: None,
    };
    let error = crate::transport::measure(&plan)
        .await
        .expect_err("non-root must be refused");
    assert_eq!(
        error,
        ProbeError::new(Category::SocketFilesystem, "requires_root")
    );
}

// ---------------------------------------------------------------------------
// Error object, RPC scope and schema/example agreement.
// ---------------------------------------------------------------------------

#[test]
fn error_json_is_exactly_success_and_error() {
    let json = error_json(&ProbeError::new(Category::Usage, "bad_timeout"));
    assert_eq!(
        json,
        r#"{"success":false,"error":{"category":"usage","code":"bad_timeout"}}"#
    );
    let value: serde_json::Value = serde_json::from_str(&json).expect("json");
    let object = value.as_object().expect("object");
    assert_eq!(object.len(), 2);
    assert_eq!(object["success"], serde_json::Value::Bool(false));
    assert_eq!(object["error"]["category"], "usage");
    assert_eq!(object["error"]["code"], "bad_timeout");
    // The sanitized failure carries no protocol version, no server text and no
    // path, so it cannot be confused with a measurement.
    assert!(!json.contains("guard-mirror-status-probe/1"));
}

#[test]
fn exit_codes_split_usage_from_runtime_refusals() {
    assert_eq!(Category::Usage.exit_code(), 2);
    assert_eq!(Category::SocketPath.exit_code(), 2);
    assert_eq!(Category::OutputPath.exit_code(), 2);
    assert_eq!(Category::SocketFilesystem.exit_code(), 3);
    assert_eq!(Category::Connect.exit_code(), 3);
    assert_eq!(Category::Rpc.exit_code(), 3);
    assert_eq!(Category::Status.exit_code(), 3);
    assert_eq!(Category::Expectation.exit_code(), 3);
    assert_eq!(Category::Bracket.exit_code(), 3);
    assert_eq!(Category::Capture.exit_code(), 3);
    assert_eq!(Category::Output.exit_code(), 3);
    assert_eq!(Category::Internal.exit_code(), 3);
}

/// The probe must not even contain a client call for any other RPC. The
/// forbidden names are assembled at run time so this test file itself is not a
/// false positive for the source scan.
#[test]
fn only_the_two_read_only_calls_exist_in_the_sources() {
    let forbidden = [
        concat!("Stream", "Telemetry"),
        concat!("Ack", "Capture"),
        concat!("ApplyService", "Snapshot"),
        concat!("ApplyMirror", "Snapshot"),
        concat!("GetFlow", "History"),
        concat!("GetCapture", "Body"),
        concat!("Apply", "Filter"),
        concat!("Update", "Service"),
        concat!("Mirror", "Apply"),
    ];
    let sources = [
        include_str!("lib.rs"),
        include_str!("cli.rs"),
        include_str!("error.rs"),
        include_str!("output.rs"),
        include_str!("path.rs"),
        include_str!("project.rs"),
        include_str!("transport.rs"),
        include_str!("main.rs"),
    ];
    for source in sources {
        for name in forbidden {
            assert!(!source.contains(name), "source must not mention {name}");
        }
    }
    let transport = include_str!("transport.rs");
    assert_eq!(transport.matches(".get_status(request)").count(), 1);
    assert_eq!(transport.matches(".get_mirror_status(request)").count(), 1);
    assert!(transport.contains("GuardControl/GetStatus"));
    assert!(transport.contains("GuardControl/GetMirrorStatus"));
}

fn value_at<'a>(value: &'a serde_json::Value, path: &[&str]) -> &'a serde_json::Value {
    let mut current = value;
    for key in path {
        let next = match key.parse::<usize>() {
            Ok(index) => current.get(index),
            Err(_) => current.get(*key),
        };
        current = next.unwrap_or_else(|| panic!("missing key {key} in {path:?}"));
    }
    current
}

fn keys(value: &serde_json::Value) -> std::collections::BTreeSet<String> {
    value.as_object().expect("object").keys().cloned().collect()
}

#[test]
fn examples_match_the_projection_key_sets() {
    let measurement = projected(&fixture_sample());
    let actual = serde_json::to_value(&measurement).expect("json");
    let examples = [
        include_str!("../examples/synthetic-active.json"),
        include_str!("../examples/synthetic-empty.json"),
        include_str!("../examples/synthetic-degraded.json"),
    ];
    let paths: &[&[&str]] = &[
        &[],
        &["rpc"],
        &["timing"],
        &["provenance"],
        &["expect"],
        &["bracket"],
        &["bracket", "before"],
        &["bracket", "before", "capture"],
        &["bracket", "after"],
        &["bracket", "capture_advanced"],
        &["capture_health"],
        &["m3_gate"],
        &["mirror"],
        &["mirror", "consistency"],
        &["interpretation"],
        &["units"],
        &["units", "mirror"],
        &["units", "capture"],
    ];
    for example in examples {
        let expected: serde_json::Value = serde_json::from_str(example).expect("example json");
        for path in paths {
            assert_eq!(
                keys(value_at(&expected, path)),
                keys(value_at(&actual, path)),
                "key set mismatch at {path:?}"
            );
        }
    }
    // The policy and loss object shapes are fixed too.
    let expected: serde_json::Value =
        serde_json::from_str(include_str!("../examples/synthetic-active.json")).expect("json");
    assert_eq!(
        keys(value_at(&expected, &["mirror", "policies", "0"])),
        keys(value_at(&actual, &["mirror", "policies", "0"]))
    );
    // A loss entry only appears in the degraded example; compare its shape with
    // a real loss projection.
    let degraded: serde_json::Value =
        serde_json::from_str(include_str!("../examples/synthetic-degraded.json")).expect("json");
    let loss_actual = serde_json::to_value(&{
        let sample = with_capture(
            |capture| {
                capture.loss.insert("kernel_scope_miss".into(), 1);
                capture.degraded = true;
            },
            mirror_status(),
        );
        project(&sample, meta(&[])).expect("loss fixture")
    })
    .expect("json");
    assert_eq!(
        keys(value_at(
            &degraded,
            &["bracket", "before", "capture", "loss", "0"]
        )),
        keys(value_at(
            &loss_actual,
            &["bracket", "before", "capture", "loss", "0"]
        ))
    );
    // The synthetic error example is the error schema's only shape.
    let error: serde_json::Value =
        serde_json::from_str(include_str!("../examples/synthetic-error.json")).expect("json");
    assert_eq!(
        keys(&error),
        ["success", "error"]
            .into_iter()
            .map(str::to_string)
            .collect::<std::collections::BTreeSet<_>>()
    );
}

#[test]
fn the_measurement_stays_inside_the_output_bound() {
    let mut sample = fixture_sample();
    sample.mirror.policies = (0..crate::MAX_POLICIES)
        .map(|index| policy(&format!("pol-{index}")))
        .collect();
    for entry in &mut sample.mirror.policies {
        entry.last_error = format!("collector I/O error (os error {})", 100 + entry.id.len());
    }
    for (index, code) in crate::KNOWN_LOSS_CODES.iter().enumerate() {
        sample
            .status_before
            .capture
            .as_mut()
            .unwrap()
            .loss
            .insert((*code).to_string(), index as u64 + 1);
    }
    let measurement = project(&sample, meta(&[])).expect("projects");
    let json = serde_json::to_vec(&measurement).expect("json");
    assert!(
        json.len() <= crate::MAX_OUTPUT_BYTES,
        "serialized {} bytes exceeds {}",
        json.len(),
        crate::MAX_OUTPUT_BYTES
    );
}

// ---------------------------------------------------------------------------
// VM-only UDS round-trip (compiled, never run on the build host).
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "VM-only: requires a real Guard UDS and is never run on the build host"]
async fn uds_roundtrip_get_mirror_status_is_vm_only() {
    let socket_raw = std::env::var("GUARD_MIRROR_PROBE_UDS").expect("GUARD_MIRROR_PROBE_UDS");
    let output_raw = std::env::var("GUARD_MIRROR_PROBE_OUTPUT").expect("GUARD_MIRROR_PROBE_OUTPUT");
    let authority = authorize_socket(&socket_raw).expect("approved socket path");
    let output = validate_output(&output_raw, &authority, 0).expect("approved output path");
    let plan = crate::transport::Plan {
        socket: authority,
        output: Some(output),
        expect_instance: None,
        expect_applied_revision: None,
        expect_policy_ids: Vec::new(),
        sequence: 0,
        timeout: Duration::from_millis(1000),
        probe_binary_sha256: None,
    };
    let measurement = crate::transport::measure(&plan)
        .await
        .expect("three-call sample");
    assert!(measurement.success);
}
