//! Pure unit tests for the read-only Guard status probe.
//!
//! These tests never open a socket, connect to a Guard, bind a listener, create
//! a network namespace, mount anything, or execute a real GetStatus. They cover
//! argument parsing, approved-path validation, filesystem refusal semantics,
//! status projection/sanitization and error classification. The single UDS
//! round-trip test is `#[ignore]` and is a VM-only test (NOT RUN on the build
//! host).

use crate::cli::{ArgError, Point, parse_args};
use crate::error::{Category, ProbeError, error_json};
use crate::path::{
    ApprovedOutput, FsError, PathError, check_lab_root_filesystem, check_output_filesystem,
    check_socket_filesystem, current_euid, validate_output, validate_output_under, validate_socket,
};
use crate::project::{MAX_LOSS_ENTRIES, Meta, ProjectError, format_rfc3339_utc, project};
use hydra_wire::guard::{GuardCaptureStatus, GuardStatus, TcxProbeState};
use hydra_wire::v1::InspectionMode;
use std::path::PathBuf;
use std::time::{Duration, UNIX_EPOCH};

const EPOCH_A: &str = "11111111-1111-4111-8111-111111111111";
const EPOCH_B: &str = "22222222-2222-4222-8222-222222222222";
const OBJECT_SHA: &str = "013e95e4b61d0f7d8c5cdee698c56b7b9c28767a08e0d8fac2af096b36dab410";

// ---------------------------------------------------------------------------
// Test fixtures (temporary owned files only; no sockets).
// ---------------------------------------------------------------------------

fn nanos() -> u128 {
    std::time::SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos()
}

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "guard-status-probe-test-{}-{}-{}",
        std::process::id(),
        name,
        nanos()
    ));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn set_mode(path: &std::path::Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("chmod");
}

fn fake_status() -> GuardStatus {
    GuardStatus {
        instance_id: "guard-resilience-abc123".into(),
        epoch_id: EPOCH_A.into(),
        started_at: None,
        applied_services_revision: 1,
        applied_mirror_revision: 0,
        supported_inspection_modes: vec![InspectionMode::Observe as i32],
        kernel_available: true,
        capture: Some(GuardCaptureStatus {
            durable: true,
            spool_epoch_id: EPOCH_A.into(),
            durable_sequence: 42,
            acked_floor: 0,
            degraded: false,
            halted: false,
            spool_path_hash: "SECRET-PATH-HASH".into(),
            spool_bytes: 1024,
            abi_version: 1,
            kernel_object_sha256: OBJECT_SHA.into(),
            tcx_probe: TcxProbeState::Ok as i32,
            cleanup_verified: false,
            attachments: Vec::new(),
            loss: std::collections::HashMap::from([("admission_quota_full".to_string(), 12u64)]),
            dropped_events: 12,
        }),
        active_flows: 3,
        rejected_flows: 0,
        dropped_telemetry_events: 12,
        last_error: "SECRET-ERROR-TEXT".into(),
        mirror_enabled: false,
        build_version: "0.1.0".into(),
    }
}

fn meta<'a>(
    point: Point,
    expected_instance: Option<&'a str>,
    expected_epoch: Option<&'a str>,
) -> Meta<'a> {
    Meta {
        socket_path: "/root/hydra-guard-resilience-test/run/guard.sock",
        point,
        expected_instance,
        expected_epoch,
        observed_at: "2026-12-05T00:00:00.000Z".into(),
        monotonic_elapsed_ms: 7,
        peer_euid: 0,
        probe_binary_sha256: Some("ab".repeat(32)),
    }
}

// ---------------------------------------------------------------------------
// CLI parsing.
// ---------------------------------------------------------------------------

fn args(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| s.to_string()).collect()
}

#[test]
fn parse_t0_without_expected_is_allowed() {
    let parsed = parse_args(args(&[
        "--point",
        "t0",
        "--socket",
        "/root/hydra-guard-resilience-abc/run/guard.sock",
    ]))
    .expect("t0 parses");
    assert_eq!(parsed.point, Point::T0);
    assert_eq!(parsed.expect_instance, None);
    assert_eq!(parsed.expect_epoch, None);
    assert_eq!(parsed.timeout_ms, 2000);
}

#[test]
fn parse_t1_requires_expected_instance_and_epoch() {
    let missing_both = parse_args(args(&[
        "--point",
        "t1",
        "--socket",
        "/root/hydra-guard-resilience-abc/run/guard.sock",
    ]));
    assert_eq!(missing_both, Err(ArgError::MissingExpectedInstance));

    let missing_epoch = parse_args(args(&[
        "--point",
        "t1",
        "--socket",
        "/root/hydra-guard-resilience-abc/run/guard.sock",
        "--expect-instance",
        "guard-resilience-abc",
    ]));
    assert_eq!(missing_epoch, Err(ArgError::MissingExpectedEpoch));
}

#[test]
fn parse_t2_requires_expected_pins() {
    let missing = parse_args(args(&[
        "--point",
        "t2",
        "--socket",
        "/root/hydra-guard-resilience-abc/run/guard.sock",
    ]));
    assert_eq!(missing, Err(ArgError::MissingExpectedInstance));
}

#[test]
fn parse_accepts_full_t1_pin() {
    let parsed = parse_args(args(&[
        "--point",
        "t1",
        "--socket",
        "/root/hydra-guard-resilience-abc/guard/guard.sock",
        "--expect-instance",
        "guard-resilience-abc",
        "--expect-epoch",
        EPOCH_A,
        "--timeout-ms",
        "900",
        "--output",
        "/root/hydra-guard-resilience-abc/artifacts/status-t1.json",
    ]))
    .expect("t1 parses");
    assert_eq!(parsed.point, Point::T1);
    assert_eq!(parsed.expect_epoch.as_deref(), Some(EPOCH_A));
    assert_eq!(parsed.timeout_ms, 900);
    assert_eq!(
        parsed.output.as_deref(),
        Some("/root/hydra-guard-resilience-abc/artifacts/status-t1.json")
    );
}

#[test]
fn parse_rejects_unknown_point() {
    assert_eq!(
        parse_args(args(&[
            "--point",
            "t9",
            "--socket",
            "/root/hydra-guard-resilience-abc/run/guard.sock",
        ])),
        Err(ArgError::UnknownPoint)
    );
}

#[test]
fn parse_rejects_unknown_arg_and_missing_value() {
    assert_eq!(
        parse_args(args(&[
            "--point",
            "t0",
            "--socket",
            "/root/hydra-guard-resilience-abc/run/guard.sock",
            "--bogus",
        ])),
        Err(ArgError::UnknownArg)
    );
    assert_eq!(
        parse_args(args(&["--point"])),
        Err(ArgError::MissingValue("--point"))
    );
}

#[test]
fn parse_clamps_timeout_to_the_bounded_window() {
    let low = parse_args(args(&[
        "--point",
        "t0",
        "--socket",
        "/root/hydra-guard-resilience-abc/run/guard.sock",
        "--timeout-ms",
        "1",
    ]))
    .expect("low clamps");
    assert_eq!(low.timeout_ms, 100);

    let high = parse_args(args(&[
        "--point",
        "t0",
        "--socket",
        "/root/hydra-guard-resilience-abc/run/guard.sock",
        "--timeout-ms",
        "999999",
    ]))
    .expect("high clamps");
    assert_eq!(high.timeout_ms, 5000);
}

#[test]
fn parse_rejects_non_numeric_timeout() {
    assert_eq!(
        parse_args(args(&[
            "--point",
            "t0",
            "--socket",
            "/root/hydra-guard-resilience-abc/run/guard.sock",
            "--timeout-ms",
            "soon",
        ])),
        Err(ArgError::BadTimeout)
    );
}

#[test]
fn parse_rejects_bad_epoch_and_instance() {
    let bad_epoch = parse_args(args(&[
        "--point",
        "t1",
        "--socket",
        "/root/hydra-guard-resilience-abc/run/guard.sock",
        "--expect-instance",
        "guard-resilience-abc",
        "--expect-epoch",
        "not-a-uuid",
    ]));
    assert_eq!(bad_epoch, Err(ArgError::BadEpoch));

    let bad_instance = parse_args(args(&[
        "--point",
        "t1",
        "--socket",
        "/root/hydra-guard-resilience-abc/run/guard.sock",
        "--expect-instance",
        "bad instance!",
        "--expect-epoch",
        EPOCH_A,
    ]));
    assert_eq!(bad_instance, Err(ArgError::BadInstance));
}

#[test]
fn parse_rejects_duplicate_flag() {
    assert_eq!(
        parse_args(args(&[
            "--point",
            "t0",
            "--point",
            "t1",
            "--socket",
            "/root/hydra-guard-resilience-abc/run/guard.sock",
        ])),
        Err(ArgError::Duplicate("--point"))
    );
}

// ---------------------------------------------------------------------------
// Pure approved-path validation.
// ---------------------------------------------------------------------------

#[test]
fn socket_accepts_both_documented_layouts() {
    let run =
        validate_socket("/root/hydra-guard-resilience-abc/run/guard.sock").expect("run layout");
    assert_eq!(
        run.lab_root,
        PathBuf::from("/root/hydra-guard-resilience-abc")
    );

    let guard =
        validate_socket("/root/hydra-guard-resilience-abc/guard/guard.sock").expect("guard layout");
    assert_eq!(
        guard.lab_root,
        PathBuf::from("/root/hydra-guard-resilience-abc")
    );
}

#[test]
fn socket_accepts_bounded_date_and_token_ids() {
    validate_socket("/root/hydra-guard-resilience-20261205T120000Z-deadbeef/run/guard.sock")
        .expect("date/token id");
}

#[test]
fn socket_rejects_relative_and_url() {
    assert_eq!(
        validate_socket("hydra-guard-resilience-abc/run/guard.sock"),
        Err(PathError::NotAbsolute)
    );
    assert_eq!(
        validate_socket("http://127.0.0.1:50052/guard.sock"),
        Err(PathError::Url)
    );
    assert_eq!(
        validate_socket("unix:///root/hydra-guard-resilience-abc/run/guard.sock"),
        Err(PathError::Url)
    );
}

#[test]
fn socket_rejects_traversal_and_non_normalized_paths() {
    assert_eq!(
        validate_socket("/root/hydra-guard-resilience-abc/run/../guard.sock"),
        Err(PathError::Traversal)
    );
    assert_eq!(
        validate_socket("/root/hydra-guard-resilience-abc/./run/guard.sock"),
        Err(PathError::NotNormalized)
    );
    assert_eq!(
        validate_socket("/root/hydra-guard-resilience-abc//run/guard.sock"),
        Err(PathError::NotNormalized)
    );
}

#[test]
fn socket_rejects_arbitrary_root_and_layout() {
    assert_eq!(
        validate_socket("/tmp/hydra-guard-resilience-abc/run/guard.sock"),
        Err(PathError::WrongRoot)
    );
    assert_eq!(
        validate_socket("/root/other/run/guard.sock"),
        Err(PathError::BadLabDir)
    );
    assert_eq!(
        validate_socket("/root/hydra-guard-resilience-abc/run/other.sock"),
        Err(PathError::BadLayout)
    );
    assert_eq!(
        validate_socket("/root/hydra-guard-resilience-abc/guard.sock"),
        Err(PathError::BadLayout)
    );
}

#[test]
fn socket_rejects_bad_lab_directory_ids() {
    assert_eq!(
        validate_socket("/root/hydra-guard-resilience-/run/guard.sock"),
        Err(PathError::BadLabDir)
    );
    assert_eq!(
        validate_socket("/root/hydra-guard-resilience-a b/run/guard.sock"),
        Err(PathError::BadLabDir)
    );
}

/// A temporary lab fixture with a private lab root and `artifacts` directory.
struct Lab {
    root: PathBuf,
    lab: PathBuf,
    artifacts: PathBuf,
}

fn lab_fixture(name: &str) -> Lab {
    let root = temp_dir(name);
    let lab = root.join("hydra-guard-resilience-lab");
    let artifacts = lab.join("artifacts");
    std::fs::create_dir_all(&artifacts).expect("create lab");
    set_mode(&lab, 0o700);
    set_mode(&artifacts, 0o700);
    Lab {
        root,
        lab,
        artifacts,
    }
}

impl Lab {
    fn root_str(&self) -> &str {
        self.root.to_str().unwrap()
    }

    fn output(&self, name: &str) -> ApprovedOutput {
        let raw = self.artifacts.join(name);
        validate_output_under(raw.to_str().unwrap(), self.root_str(), &self.lab)
            .expect("valid output")
    }
}

#[test]
fn output_accepts_the_lab_artifacts_status_name() {
    let lab = lab_fixture("output-accept");
    let out = lab.output("status-t0.json");
    assert_eq!(out.path, lab.artifacts.join("status-t0.json"));
    assert_eq!(out.artifacts_root, lab.artifacts);
    assert_eq!(out.file_name, "status-t0.json");
    std::fs::remove_dir_all(&lab.root).ok();
}

#[test]
fn output_rejects_a_different_lab_under_the_same_root() {
    let lab = lab_fixture("output-crosslab");
    let other = lab
        .root
        .join("hydra-guard-resilience-other/artifacts/status-t0.json");
    assert_eq!(
        validate_output_under(other.to_str().unwrap(), lab.root_str(), &lab.lab),
        Err(PathError::WrongLab)
    );
    std::fs::remove_dir_all(&lab.root).ok();
}

#[test]
fn output_rejects_bin_guard_run_config_and_spool_paths() {
    let lab = lab_fixture("output-forbidden-dirs");
    for relative in [
        "bin/guard-status-probe",
        "bin/status-t0.json",
        "guard/guard.toml",
        "guard/spool/state.json",
        "run/status-t0.json",
        "status-t0.json",
    ] {
        let raw = lab.lab.join(relative);
        assert_eq!(
            validate_output_under(raw.to_str().unwrap(), lab.root_str(), &lab.lab),
            Err(PathError::BadArtifactsLayout),
            "must reject {relative}"
        );
    }
    std::fs::remove_dir_all(&lab.root).ok();
}

#[test]
fn output_rejects_bad_filenames_but_allows_json_status_names() {
    let lab = lab_fixture("output-names");
    assert!(
        lab.output_allowed("status-t0.json").is_none(),
        "status-t0.json accepted"
    );
    assert!(lab.output_allowed("status_t1.json").is_none());
    assert!(lab.output_allowed("probe-t2.json").is_none());
    // Path-shape failures are refused before the filename rule.
    assert_eq!(
        lab.output_allowed(""),
        Some(PathError::NotNormalized),
        "empty filename"
    );
    assert_eq!(
        lab.output_allowed(".."),
        Some(PathError::Traversal),
        "parent component"
    );
    assert_eq!(
        lab.output_allowed("sub/status-t0.json"),
        Some(PathError::BadArtifactsLayout),
        "nested directory"
    );
    assert_eq!(
        lab.output_allowed("stat\u{1}us.json"),
        Some(PathError::NotNormalized),
        "control character"
    );
    // Name-style failures.
    let mut bad: Vec<String> = [
        "status",
        "status.txt",
        ".hidden.json",
        "status t0.json",
        "status-t0.JSON",
        "status-t0.json.tmp",
    ]
    .iter()
    .map(|name| (*name).to_string())
    .collect();
    bad.push("a".repeat(70));
    for name in bad {
        assert_eq!(
            lab.output_allowed(&name),
            Some(PathError::BadOutputName),
            "must reject filename {name:?}"
        );
    }
    std::fs::remove_dir_all(&lab.root).ok();
}

impl Lab {
    /// Validate a bare filename; `None` means accepted.
    fn output_allowed(&self, name: &str) -> Option<PathError> {
        let raw = format!("{}/artifacts/{name}", self.lab.to_str().unwrap());
        validate_output_under(&raw, self.root_str(), &self.lab).err()
    }
}

#[test]
fn output_production_entry_takes_the_socket_lab() {
    // The production entry point derives the lab from the validated socket, so
    // a cross-lab output is refused before any filesystem access.
    let socket = validate_socket("/root/hydra-guard-resilience-abc/run/guard.sock").unwrap();
    validate_output(
        "/root/hydra-guard-resilience-abc/artifacts/status-t0.json",
        &socket,
    )
    .expect("socket lab artifacts output");
    assert_eq!(
        validate_output(
            "/root/hydra-guard-resilience-other/artifacts/status-t0.json",
            &socket
        ),
        Err(PathError::WrongLab)
    );
    assert_eq!(
        validate_output(
            "/root/hydra-guard-resilience-abc/bin/guard-status-probe",
            &socket
        ),
        Err(PathError::BadArtifactsLayout)
    );
}

// ---------------------------------------------------------------------------
// Filesystem refusal semantics (temporary owned files; no sockets).
// ---------------------------------------------------------------------------

#[test]
fn fs_missing_socket_reports_not_found() {
    let dir = temp_dir("missing");
    set_mode(&dir, 0o700);
    let socket = dir.join("guard.sock");
    assert_eq!(
        check_socket_filesystem(&socket, current_euid()),
        Err(FsError::NotFound)
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn fs_regular_file_reports_not_socket() {
    let dir = temp_dir("regular");
    set_mode(&dir, 0o700);
    let socket = dir.join("guard.sock");
    std::fs::write(&socket, b"not a socket").unwrap();
    assert_eq!(
        check_socket_filesystem(&socket, current_euid()),
        Err(FsError::NotSocket)
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn fs_symlink_socket_reports_symlink() {
    let dir = temp_dir("symlink-socket");
    set_mode(&dir, 0o700);
    let real = dir.join("real");
    std::fs::write(&real, b"x").unwrap();
    let socket = dir.join("guard.sock");
    std::os::unix::fs::symlink(&real, &socket).unwrap();
    assert_eq!(
        check_socket_filesystem(&socket, current_euid()),
        Err(FsError::Symlink)
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn fs_symlink_ancestor_reports_symlink() {
    let dir = temp_dir("symlink-ancestor");
    set_mode(&dir, 0o700);
    let real = dir.join("real");
    std::fs::create_dir(&real).unwrap();
    set_mode(&real, 0o700);
    let link = dir.join("link");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let socket = link.join("guard.sock");
    assert_eq!(
        check_socket_filesystem(&socket, current_euid()),
        Err(FsError::Symlink)
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn fs_parent_mode_must_be_0700() {
    let dir = temp_dir("parent-mode");
    set_mode(&dir, 0o755);
    let socket = dir.join("guard.sock");
    assert_eq!(
        check_socket_filesystem(&socket, current_euid()),
        Err(FsError::ParentMode)
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn fs_wrong_owner_is_refused() {
    let dir = temp_dir("wrong-owner");
    set_mode(&dir, 0o700);
    let socket = dir.join("guard.sock");
    let other = current_euid().wrapping_add(1);
    assert_eq!(
        check_socket_filesystem(&socket, other),
        Err(FsError::WrongOwner)
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn fs_lab_root_0700_is_accepted() {
    let dir = temp_dir("lab-root-ok");
    set_mode(&dir, 0o700);
    assert_eq!(check_lab_root_filesystem(&dir, current_euid()), Ok(()));
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn fs_lab_root_world_writable_is_refused() {
    let dir = temp_dir("lab-root-world");
    set_mode(&dir, 0o777);
    assert_eq!(
        check_lab_root_filesystem(&dir, current_euid()),
        Err(FsError::LabRootMode)
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn fs_lab_root_wrong_owner_is_refused() {
    let dir = temp_dir("lab-root-owner");
    set_mode(&dir, 0o700);
    assert_eq!(
        check_lab_root_filesystem(&dir, current_euid().wrapping_add(1)),
        Err(FsError::WrongOwner)
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn fs_lab_root_symlink_is_refused() {
    let dir = temp_dir("lab-root-symlink");
    set_mode(&dir, 0o700);
    let link = dir.join("link");
    std::os::unix::fs::symlink(&dir, &link).unwrap();
    assert_eq!(
        check_lab_root_filesystem(&link, current_euid()),
        Err(FsError::Symlink)
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn fs_parent_0700_then_missing_socket_is_not_found() {
    let dir = temp_dir("parent-ok-missing");
    set_mode(&dir, 0o700);
    let socket = dir.join("guard.sock");
    // Parent checks pass, so the failure is the missing socket, not the parent.
    assert_eq!(
        check_socket_filesystem(&socket, current_euid()),
        Err(FsError::NotFound)
    );
    std::fs::remove_dir_all(&dir).ok();
}

// ---------------------------------------------------------------------------
// Output filesystem refusal (owned temp directories; no sockets).
// ---------------------------------------------------------------------------

#[test]
fn output_fs_accepts_private_artifacts_dir() {
    let lab = lab_fixture("output-fs-ok");
    let out = lab.output("status-t0.json");
    assert_eq!(check_output_filesystem(&out, current_euid()), Ok(()));
    std::fs::remove_dir_all(&lab.root).ok();
}

#[test]
fn output_fs_refuses_world_readable_artifacts_dir() {
    let lab = lab_fixture("output-fs-mode");
    set_mode(&lab.artifacts, 0o755);
    let out = lab.output("status-t0.json");
    assert_eq!(
        check_output_filesystem(&out, current_euid()),
        Err(FsError::ArtifactsMode)
    );
    std::fs::remove_dir_all(&lab.root).ok();
}

#[test]
fn output_fs_refuses_wrong_owner_artifacts_dir() {
    let lab = lab_fixture("output-fs-owner");
    let out = lab.output("status-t0.json");
    assert_eq!(
        check_output_filesystem(&out, current_euid().wrapping_add(1)),
        Err(FsError::WrongOwner)
    );
    std::fs::remove_dir_all(&lab.root).ok();
}

#[test]
fn output_fs_refuses_existing_regular_target() {
    let lab = lab_fixture("output-fs-existing-regular");
    let out = lab.output("status-t0.json");
    std::fs::write(&out.path, b"ORIGINAL").unwrap();
    assert_eq!(
        check_output_filesystem(&out, current_euid()),
        Err(FsError::OutputExists)
    );
    std::fs::remove_dir_all(&lab.root).ok();
}

#[test]
fn output_fs_refuses_existing_directory_target() {
    let lab = lab_fixture("output-fs-existing-dir");
    let out = lab.output("status-t0.json");
    std::fs::create_dir(&out.path).unwrap();
    assert_eq!(
        check_output_filesystem(&out, current_euid()),
        Err(FsError::OutputExists)
    );
    std::fs::remove_dir_all(&lab.root).ok();
}

#[test]
fn output_fs_refuses_existing_symlink_target() {
    let lab = lab_fixture("output-fs-existing-symlink");
    let out = lab.output("status-t0.json");
    let real = lab.artifacts.join("real");
    std::fs::write(&real, b"x").unwrap();
    std::os::unix::fs::symlink(&real, &out.path).unwrap();
    assert_eq!(
        check_output_filesystem(&out, current_euid()),
        Err(FsError::OutputExists)
    );
    std::fs::remove_dir_all(&lab.root).ok();
}

#[test]
fn output_fs_refuses_symlinked_artifacts_ancestor() {
    let lab = lab_fixture("output-fs-symlink-ancestor");
    let elsewhere = lab.lab.join("elsewhere");
    std::fs::create_dir(&elsewhere).unwrap();
    set_mode(&elsewhere, 0o700);
    std::fs::remove_dir(&lab.artifacts).unwrap();
    std::os::unix::fs::symlink(&elsewhere, &lab.artifacts).unwrap();
    let out = lab.output("status-t0.json");
    // `lab.output` only validates strings; the filesystem check must refuse the
    // symlinked `artifacts` directory.
    assert_eq!(
        check_output_filesystem(&out, current_euid()),
        Err(FsError::Symlink)
    );
    std::fs::remove_dir_all(&lab.root).ok();
}

// ---------------------------------------------------------------------------
// No-clobber atomic write primitive (owned temp directories; no sockets).
// ---------------------------------------------------------------------------

fn temp_leftovers(artifacts: &std::path::Path) -> usize {
    std::fs::read_dir(artifacts)
        .map(|entries| {
            entries
                .filter_map(Result::ok)
                .filter(|entry| entry.file_name().to_string_lossy().contains(".tmp."))
                .count()
        })
        .unwrap_or(0)
}

#[test]
fn write_creates_0600_fresh_file_without_temp_leftovers() {
    let lab = lab_fixture("write-ok");
    let out = lab.output("status-t0.json");
    // Allow filesystem timestamp granularity: the file must be recent, not
    // exactly after a nanosecond-precision capture.
    let fresh_floor = std::time::SystemTime::now()
        .checked_sub(std::time::Duration::from_secs(5))
        .expect("clock");
    crate::output::write_measurement_for_test(&out, b"{\"synthetic\":true}\n").expect("write");
    let meta = std::fs::metadata(&out.path).expect("written");
    assert_eq!(
        std::os::unix::fs::PermissionsExt::mode(&meta.permissions()) & 0o777,
        0o600,
        "output must be 0600"
    );
    assert!(meta.is_file());
    assert!(
        meta.modified().expect("mtime") >= fresh_floor,
        "output mtime must be fresh"
    );
    assert_eq!(temp_leftovers(&lab.artifacts), 0, "temp must be cleaned up");
    assert_eq!(std::fs::read(&out.path).unwrap(), b"{\"synthetic\":true}\n");
    std::fs::remove_dir_all(&lab.root).ok();
}

#[test]
fn write_never_overwrites_an_existing_file() {
    let lab = lab_fixture("write-existing");
    let out = lab.output("status-t0.json");
    std::fs::write(&out.path, b"ORIGINAL-BYTES").unwrap();
    let error = crate::output::write_measurement_for_test(&out, b"NEW-BYTES").unwrap_err();
    assert_eq!(error, "output_exists");
    assert_eq!(
        std::fs::read(&out.path).unwrap(),
        b"ORIGINAL-BYTES",
        "existing bytes must be unchanged"
    );
    assert_eq!(temp_leftovers(&lab.artifacts), 0, "temp must be cleaned up");
    std::fs::remove_dir_all(&lab.root).ok();
}

#[test]
fn write_never_replaces_an_existing_symlink_or_directory() {
    let lab = lab_fixture("write-existing-other");
    let out = lab.output("status-t0.json");
    std::fs::create_dir(&out.path).unwrap();
    assert_eq!(
        crate::output::write_measurement_for_test(&out, b"x").unwrap_err(),
        "output_exists"
    );
    std::fs::remove_dir(&out.path).unwrap();
    let real = lab.artifacts.join("real");
    std::fs::write(&real, b"REAL").unwrap();
    std::os::unix::fs::symlink(&real, &out.path).unwrap();
    assert_eq!(
        crate::output::write_measurement_for_test(&out, b"x").unwrap_err(),
        "output_exists"
    );
    assert_eq!(std::fs::read(&real).unwrap(), b"REAL");
    std::fs::remove_dir_all(&lab.root).ok();
}

#[test]
fn write_refuses_a_forged_cross_lab_output() {
    let lab = lab_fixture("write-forged-crosslab");
    let other = lab.root.join("hydra-guard-resilience-other/artifacts");
    std::fs::create_dir_all(&other).unwrap();
    set_mode(&other, 0o700);
    set_mode(&lab.root.join("hydra-guard-resilience-other"), 0o700);
    // Forged `ApprovedOutput`: path in another lab, lab_root claimed as ours.
    let forged = ApprovedOutput {
        path: other.join("status-t0.json"),
        lab_root: lab.lab.clone(),
        artifacts_root: other.clone(),
        file_name: "status-t0.json".into(),
    };
    let error = crate::output::write_measurement_for_test(&forged, b"x").unwrap_err();
    assert_eq!(error, "output_revalidation_failed");
    assert!(
        !other.join("status-t0.json").exists(),
        "no file may be created in the other lab"
    );
    std::fs::remove_dir_all(&lab.root).ok();
}

#[test]
fn write_refuses_a_non_artifacts_directory_target() {
    let lab = lab_fixture("write-bin");
    let bin = lab.lab.join("bin");
    std::fs::create_dir(&bin).unwrap();
    set_mode(&bin, 0o700);
    let forged = ApprovedOutput {
        path: bin.join("guard-status-probe"),
        lab_root: lab.lab.clone(),
        artifacts_root: bin.clone(),
        file_name: "guard-status-probe".into(),
    };
    assert_eq!(
        crate::output::write_measurement_for_test(&forged, b"x").unwrap_err(),
        "output_revalidation_failed"
    );
    assert!(!bin.join("guard-status-probe").exists());
    std::fs::remove_dir_all(&lab.root).ok();
}

#[test]
fn write_refuses_a_symlinked_artifacts_ancestor_at_write_time() {
    let lab = lab_fixture("write-symlink-ancestor");
    let elsewhere = lab.lab.join("elsewhere");
    std::fs::create_dir(&elsewhere).unwrap();
    set_mode(&elsewhere, 0o700);
    std::fs::remove_dir(&lab.artifacts).unwrap();
    std::os::unix::fs::symlink(&elsewhere, &lab.artifacts).unwrap();
    let out = ApprovedOutput {
        path: lab.artifacts.join("status-t0.json"),
        lab_root: lab.lab.clone(),
        artifacts_root: lab.artifacts.clone(),
        file_name: "status-t0.json".into(),
    };
    assert_eq!(
        crate::output::write_measurement_for_test(&out, b"x").unwrap_err(),
        "symlink"
    );
    assert_eq!(temp_leftovers(&elsewhere), 0, "nothing may be written");
    std::fs::remove_dir_all(&lab.root).ok();
}

#[test]
fn write_failure_is_an_error_not_a_success_object() {
    let lab = lab_fixture("write-failure-shape");
    let out = lab.output("status-t0.json");
    std::fs::write(&out.path, b"KEEP").unwrap();
    let error = crate::output::write_measurement_for_test(&out, b"x").unwrap_err();
    // The CLI maps this to `{"success":false,...}`; the primitive must be Err.
    assert!(matches!(error, "output_exists"));
    assert_eq!(std::fs::read(&out.path).unwrap(), b"KEEP");
    std::fs::remove_dir_all(&lab.root).ok();
}

// ---------------------------------------------------------------------------
// Status projection / sanitization.
// ---------------------------------------------------------------------------

#[test]
fn project_emits_allowed_fields_and_drops_secrets() {
    let measurement = project(&fake_status(), meta(Point::T0, None, None)).expect("projects");
    let json = serde_json::to_string(&measurement).unwrap();
    assert!(!json.contains("SECRET"), "secret text leaked: {json}");
    assert!(!json.contains("last_error"));
    assert!(!json.contains("spool_path_hash"));
    assert!(json.contains("\"instance_id\""));
    assert!(json.contains("\"epoch_id\""));
    assert!(json.contains("\"capture\""));
    assert!(json.contains("\"probe_protocol_version\":\"guard-status-probe/1\""));
    assert!(measurement.success);
}

#[test]
fn project_rejects_missing_capture() {
    let mut status = fake_status();
    status.capture = None;
    assert_eq!(
        project(&status, meta(Point::T0, None, None)),
        Err(ProjectError::MissingCapture)
    );
}

#[test]
fn project_rejects_missing_or_bad_epoch() {
    let mut status = fake_status();
    status.epoch_id = String::new();
    assert_eq!(
        project(&status, meta(Point::T0, None, None)),
        Err(ProjectError::MissingEpoch)
    );

    let mut status = fake_status();
    status.epoch_id = "not-a-uuid".into();
    assert_eq!(
        project(&status, meta(Point::T0, None, None)),
        Err(ProjectError::BadEpoch)
    );
}

#[test]
fn project_rejects_epoch_disagreement() {
    let mut status = fake_status();
    status.capture.as_mut().unwrap().spool_epoch_id = EPOCH_B.into();
    assert_eq!(
        project(&status, meta(Point::T0, None, None)),
        Err(ProjectError::EpochDisagreement)
    );
}

#[test]
fn project_rejects_missing_instance_and_oversized_instance() {
    let mut status = fake_status();
    status.instance_id = String::new();
    assert_eq!(
        project(&status, meta(Point::T0, None, None)),
        Err(ProjectError::MissingInstance)
    );

    let mut status = fake_status();
    status.instance_id = "x".repeat(129);
    assert_eq!(
        project(&status, meta(Point::T0, None, None)),
        Err(ProjectError::OversizedInstance)
    );
}

#[test]
fn project_rejects_non_identifier_instance() {
    let mut status = fake_status();
    status.instance_id = "guard-resilience-\u{2603}".into();
    assert_eq!(
        project(&status, meta(Point::T0, None, None)),
        Err(ProjectError::BadInstance)
    );
}

#[test]
fn project_maps_mode_and_tcx_and_digest() {
    let measurement = project(&fake_status(), meta(Point::T0, None, None)).expect("projects");
    assert_eq!(measurement.mode, "observe");
    assert_eq!(measurement.supported_inspection_modes, vec!["observe"]);
    assert!(measurement.capability.kernel_available);
    assert_eq!(measurement.capability.tcx_probe, "ok");
    assert_eq!(measurement.capability.kernel_object_sha256, OBJECT_SHA);
    assert_eq!(measurement.capture.dropped_events, 12);
    assert_eq!(measurement.capture.durable_sequence, 42);
    assert_eq!(measurement.capture.acked_floor, 0);
    assert_eq!(measurement.capture.spool_bytes, 1024);
}

#[test]
fn project_rejects_unknown_mode_and_tcx() {
    let mut status = fake_status();
    status.supported_inspection_modes = vec![99];
    assert_eq!(
        project(&status, meta(Point::T0, None, None)),
        Err(ProjectError::UnknownMode)
    );

    let mut status = fake_status();
    status.capture.as_mut().unwrap().tcx_probe = 99;
    assert_eq!(
        project(&status, meta(Point::T0, None, None)),
        Err(ProjectError::UnknownTcx)
    );
}

#[test]
fn project_rejects_bad_digest_but_allows_empty_when_kernel_unavailable() {
    let mut status = fake_status();
    status.capture.as_mut().unwrap().kernel_object_sha256 = "xyz".into();
    assert_eq!(
        project(&status, meta(Point::T0, None, None)),
        Err(ProjectError::BadDigest)
    );

    let mut status = fake_status();
    status.kernel_available = false;
    status.capture.as_mut().unwrap().kernel_object_sha256 = String::new();
    let measurement = project(&status, meta(Point::T0, None, None)).expect("empty digest allowed");
    assert_eq!(measurement.capability.kernel_object_sha256, "");
}

#[test]
fn project_classifies_rejected_and_load_failed_kernel_digests() {
    let mut rejected = fake_status();
    rejected.kernel_available = false;
    rejected.capture.as_mut().unwrap().kernel_object_sha256 = "rejected:object_sha_mismatch".into();
    assert_eq!(
        project(&rejected, meta(Point::T0, None, None)),
        Err(ProjectError::KernelRejected)
    );

    let mut load_failed = fake_status();
    load_failed.kernel_available = false;
    load_failed.capture.as_mut().unwrap().kernel_object_sha256 =
        "load_failed:permission denied".into();
    assert_eq!(
        project(&load_failed, meta(Point::T0, None, None)),
        Err(ProjectError::KernelLoadFailed)
    );

    // A giant untrusted value is still classified by prefix and never echoed.
    let mut giant = fake_status();
    giant.kernel_available = false;
    giant.capture.as_mut().unwrap().kernel_object_sha256 =
        format!("rejected:{}", "A".repeat(200_000));
    let error = project(&giant, meta(Point::T0, None, None)).unwrap_err();
    assert_eq!(error, ProjectError::KernelRejected);
    assert!(!error.code().contains('A'));
}

#[test]
fn project_rejects_an_oversized_build_version_and_bad_probe_digest() {
    let mut status = fake_status();
    status.build_version = "v".repeat(65);
    assert_eq!(
        project(&status, meta(Point::T0, None, None)),
        Err(ProjectError::BadBuildVersion)
    );

    let mut status = fake_status();
    status.build_version = "hydra-guard/0.1.0\nSECRET".into();
    assert_eq!(
        project(&status, meta(Point::T0, None, None)),
        Err(ProjectError::BadBuildVersion)
    );

    let probe_meta = Meta {
        probe_binary_sha256: Some("NOTHEX".into()),
        ..meta(Point::T0, None, None)
    };
    assert_eq!(
        project(&fake_status(), probe_meta),
        Err(ProjectError::BadProbeDigest)
    );
}

#[test]
fn project_rejects_bad_loss_key() {
    let mut status = fake_status();
    status
        .capture
        .as_mut()
        .unwrap()
        .loss
        .insert("Bad Key!".into(), 1);
    assert_eq!(
        project(&status, meta(Point::T0, None, None)),
        Err(ProjectError::BadLossKey)
    );
}

#[test]
fn project_preserves_u64_max_and_absent_loss_is_absent() {
    let mut status = fake_status();
    let capture = status.capture.as_mut().unwrap();
    capture.durable_sequence = u64::MAX;
    capture.loss.clear();
    let measurement = project(&status, meta(Point::T0, None, None)).expect("projects");
    let value = serde_json::to_value(&measurement).unwrap();
    assert_eq!(
        value["capture"]["durable_sequence"].as_u64(),
        Some(u64::MAX)
    );
    assert!(
        value["capture"]["loss"].as_object().unwrap().is_empty(),
        "absent loss reasons must not become zero entries"
    );
}

#[test]
fn project_truncates_loss_explicitly_not_silently() {
    let mut status = fake_status();
    let loss = &mut status.capture.as_mut().unwrap().loss;
    loss.clear();
    for i in 0..100 {
        loss.insert(format!("reason_{i:03}"), i as u64);
    }
    let measurement = project(&status, meta(Point::T0, None, None)).expect("projects");
    assert_eq!(measurement.capture.loss.len(), MAX_LOSS_ENTRIES);
    assert!(measurement.capture.loss_truncated);
    assert_eq!(measurement.capture.loss_omitted_count, 36);
}

#[test]
fn project_requires_expected_pins_for_t1_and_t2() {
    assert_eq!(
        project(&fake_status(), meta(Point::T1, None, Some(EPOCH_A))),
        Err(ProjectError::MissingExpectedInstance)
    );
    assert_eq!(
        project(
            &fake_status(),
            meta(Point::T2, Some("guard-resilience-abc"), None)
        ),
        Err(ProjectError::MissingExpectedEpoch)
    );
}

#[test]
fn project_checks_expected_pins() {
    let ok = project(
        &fake_status(),
        meta(Point::T1, Some("guard-resilience-abc123"), Some(EPOCH_A)),
    )
    .expect("matching pins");
    assert_eq!(ok.instance_match, Some(true));
    assert_eq!(ok.epoch_match, Some(true));

    assert_eq!(
        project(
            &fake_status(),
            meta(Point::T1, Some("guard-resilience-other"), Some(EPOCH_A))
        ),
        Err(ProjectError::InstanceMismatch)
    );
    assert_eq!(
        project(
            &fake_status(),
            meta(Point::T1, Some("guard-resilience-abc123"), Some(EPOCH_B))
        ),
        Err(ProjectError::EpochMismatch)
    );
}

#[test]
fn project_t0_without_pins_reports_null_matches() {
    let measurement = project(&fake_status(), meta(Point::T0, None, None)).expect("projects");
    assert_eq!(measurement.expected_instance_id, None);
    assert_eq!(measurement.expected_epoch_id, None);
    assert_eq!(measurement.instance_match, None);
    assert_eq!(measurement.epoch_match, None);
}

#[test]
fn project_units_are_exact() {
    let measurement = project(&fake_status(), meta(Point::T0, None, None)).expect("projects");
    let value = serde_json::to_value(&measurement).unwrap();
    assert_eq!(value["units"]["monotonic_elapsed_ms"], "milliseconds");
    assert_eq!(value["units"]["capture"]["durable_sequence"], "records");
    assert_eq!(value["units"]["capture"]["acked_floor"], "records");
    assert_eq!(value["units"]["capture"]["spool_bytes"], "bytes");
    assert_eq!(value["units"]["capture"]["dropped_events"], "events");
    assert_eq!(value["units"]["capture"]["loss"], "events");
}

#[test]
fn project_emits_success_and_rpc_status() {
    let measurement = project(&fake_status(), meta(Point::T0, None, None)).expect("projects");
    let value = serde_json::to_value(&measurement).unwrap();
    assert_eq!(value["success"], true);
    assert_eq!(value["rpc"]["status"], "ok");
    assert_eq!(value["rpc"]["code"], 0);
    assert_eq!(value["rpc"]["category"], "ok");
    assert_eq!(value["provenance"]["job"], "guard-status-probe/1");
    assert_eq!(value["provenance"]["source"], "sat1-guard-status-readonly");
    assert_eq!(value["peer_euid"], 0);
}

// ---------------------------------------------------------------------------
// Error output sanitization.
// ---------------------------------------------------------------------------

#[test]
fn error_json_is_category_and_code_only() {
    let error = ProbeError::new(Category::SocketPath, "not_approved");
    assert_eq!(
        error_json(&error),
        r#"{"success":false,"probe_protocol_version":"guard-status-probe/1","error":{"category":"socket_path","code":"not_approved"}}"#
    );
    assert!(!error_json(&error).contains("SECRET"));
}

#[test]
fn rpc_classification_is_sanitized() {
    let cases = [
        (tonic::Code::Unavailable, "unavailable"),
        (tonic::Code::DeadlineExceeded, "deadline_exceeded"),
        (tonic::Code::PermissionDenied, "permission_denied"),
        (tonic::Code::Unauthenticated, "unauthenticated"),
        (tonic::Code::NotFound, "not_found"),
        (tonic::Code::Unimplemented, "unimplemented"),
        (tonic::Code::ResourceExhausted, "resource_exhausted"),
        (tonic::Code::InvalidArgument, "invalid_argument"),
        (tonic::Code::Internal, "internal"),
        (tonic::Code::Unknown, "rpc_error"),
    ];
    for (code, expected) in cases {
        let status = tonic::Status::new(code, "SECRET-SERVER-MESSAGE");
        let error = crate::transport::classify_status(&status);
        assert_eq!(error.code, expected);
        assert!(!error_json(&error).contains("SECRET"));
        assert!(!error_json(&error).contains("SECRET-SERVER-MESSAGE"));
    }
}

// ---------------------------------------------------------------------------
// UTC timestamp formatting.
// ---------------------------------------------------------------------------

#[test]
fn rfc3339_formats_epoch_and_known_instants() {
    assert_eq!(format_rfc3339_utc(UNIX_EPOCH), "1970-01-01T00:00:00.000Z");
    assert_eq!(
        format_rfc3339_utc(UNIX_EPOCH + Duration::from_secs(1_709_251_199)),
        "2024-02-29T23:59:59.000Z"
    );
    assert_eq!(
        format_rfc3339_utc(UNIX_EPOCH + Duration::from_secs(1_796_474_096)),
        "2026-12-05T12:34:56.000Z"
    );
}

// ---------------------------------------------------------------------------
// Documented schema/example consistency.
// ---------------------------------------------------------------------------

fn keys(value: &serde_json::Value) -> std::collections::BTreeSet<String> {
    value.as_object().expect("object").keys().cloned().collect()
}

fn get_path<'a>(value: &'a serde_json::Value, path: &[&str]) -> &'a serde_json::Value {
    let mut current = value;
    for key in path {
        current = &current[*key];
    }
    current
}

#[test]
fn synthetic_examples_match_the_projection_key_sets() {
    let measurement = project(&fake_status(), meta(Point::T0, None, None)).expect("projects");
    let expected = serde_json::to_value(&measurement).unwrap();
    for example in [
        include_str!("../examples/synthetic-t0.json"),
        include_str!("../examples/synthetic-t1.json"),
        include_str!("../examples/synthetic-t2.json"),
    ] {
        let value: serde_json::Value = serde_json::from_str(example).expect("example JSON");
        assert_eq!(keys(&value), keys(&expected), "top-level key mismatch");
        let paths: [&[&str]; 6] = [
            &["rpc"],
            &["provenance"],
            &["capability"],
            &["capture"],
            &["units"],
            &["units", "capture"],
        ];
        for path in paths {
            assert_eq!(
                keys(get_path(&value, path)),
                keys(get_path(&expected, path)),
                "nested key mismatch at {path:?}"
            );
        }
    }

    let error: serde_json::Value =
        serde_json::from_str(include_str!("../examples/synthetic-error.json")).unwrap();
    let produced: serde_json::Value = serde_json::from_str(&error_json(&ProbeError::new(
        Category::SocketPath,
        "wrong_root",
    )))
    .unwrap();
    assert_eq!(error, produced);
}

// ---------------------------------------------------------------------------
// VM-only UDS round-trip (compiled, never run on the build host).
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "VM-only: requires a real Guard UDS and is never run on the build host"]
async fn uds_roundtrip_get_status_is_vm_only() {
    let raw = std::env::var("GUARD_STATUS_PROBE_UDS").expect("GUARD_STATUS_PROBE_UDS");
    let socket = validate_socket(&raw).expect("approved socket path");
    let plan = crate::transport::Plan {
        socket,
        point: Point::T0,
        expect_instance: None,
        expect_epoch: None,
        timeout: Duration::from_millis(2000),
        probe_binary_sha256: None,
    };
    let measurement = crate::transport::measure(&plan).await.expect("GetStatus");
    assert!(measurement.success);
}
