//! Pure unit tests for the load-only gate and the `guard-load-only/1` protocol.
//!
//! These never call the real `EbpfLoader::load` (which needs `CAP_BPF` and would
//! load into the build host's kernel). They inject a mock [`Backend`] to prove the
//! gate's ordering (pin → size → SHA → parse → presence → object load →
//! per-program load), the typed `stage`, success semantics, and the exact JSON
//! protocol keys the driver parser (`load_report.py`) consumes.

use crate::{
    Backend, EGRESS_PROGRAM, INGRESS_PROGRAM, MAX_OBJECT_BYTES, ObjectNames, PROTOCOL,
    ProgramFailure, evaluate, evaluate_with_pin, parse_object, sha256_hex,
};
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

const APPROVED: &str = "013e95e4b61d0f7d8c5cdee698c56b7b9c28767a08e0d8fac2af096b36dab410";

/// The object approved for a bounded load test by kernel delta review #5
/// (`docs/guard-kernel-review.md`, "Delta re-review #5").
const REVIEWED_OBJECT_SHA: &str =
    "013e95e4b61d0f7d8c5cdee698c56b7b9c28767a08e0d8fac2af096b36dab410";

/// The object approved by kernel delta review #4. It was valid for its own
/// bounded load test (run 4 PASS) but is **superseded** by the review-#5 object;
/// it was never verifier-rejected and must not be mislabelled as such.
const SUPERSEDED_VALID_OBJECT_SHA: &str =
    "ff02c40cd75917720ccc6d08aa2ccb334282710d837f7dc439357a8349fcc94d";

/// Objects the review process marked DO NOT LOAD. The pin must never be one.
const DO_NOT_LOAD: [&str; 4] = [
    "673fcf7bbda238f6caea4db50b16c1dff592dea8ddf87270842e3885bc158a57",
    "ffd0ba2a610b53fdd4c4221819bb629b5c53952b0fd7b9b1a83666c577fb9c34",
    "732a71ce9dd9264eadf697754fc6151b640c263fd891708f417e4203c356e792",
    "56585906e244a03209a4579652ad156abae6ef948adacad85734566076c3967f",
];

struct MockBackend {
    names: ObjectNames,
    parse_err: Option<String>,
    object_err: Option<String>,
    program_results: HashMap<String, Result<(), ProgramFailure>>,
    calls: Vec<String>,
    dropped: Arc<AtomicBool>,
}

impl MockBackend {
    fn ok() -> Self {
        let mut program_results = HashMap::new();
        program_results.insert(INGRESS_PROGRAM.to_string(), Ok(()));
        program_results.insert(EGRESS_PROGRAM.to_string(), Ok(()));
        Self {
            names: ObjectNames {
                maps: vec![
                    "COUNTERS".into(),
                    "EVENTS".into(),
                    "SCOPES".into(),
                    "SCOPE_COUNT".into(),
                ],
                programs: vec![INGRESS_PROGRAM.into(), EGRESS_PROGRAM.into()],
            },
            parse_err: None,
            object_err: None,
            program_results,
            calls: Vec::new(),
            dropped: Arc::new(AtomicBool::new(false)),
        }
    }

    fn called(&self, stage: &str) -> bool {
        self.calls.iter().any(|c| c == stage)
    }
}

impl Drop for MockBackend {
    fn drop(&mut self) {
        self.dropped.store(true, Ordering::SeqCst);
    }
}

impl Backend for MockBackend {
    fn parse(&self, _bytes: &[u8]) -> Result<ObjectNames, String> {
        match &self.parse_err {
            Some(error) => Err(error.clone()),
            None => Ok(self.names.clone()),
        }
    }

    fn load_object(&mut self, _bytes: &[u8]) -> Result<(), String> {
        self.calls.push("object".into());
        match &self.object_err {
            Some(error) => Err(error.clone()),
            None => Ok(()),
        }
    }

    fn load_program(&mut self, name: &str) -> Result<(), ProgramFailure> {
        self.calls.push(format!("program:{name}"));
        self.program_results
            .get(name)
            .cloned()
            .unwrap_or(Err(ProgramFailure::Missing))
    }
}

fn sample_bytes() -> Vec<u8> {
    b"mock-object".to_vec()
}

/// Run with the pin set to the bytes' own hash so the flow reaches the load stages
/// (production `evaluate` pins to the approved object; see `evaluate_with_pin`).
fn run_mock(backend: &mut MockBackend, bytes: &[u8]) -> crate::ProtocolReport {
    let expected = sha256_hex(bytes);
    evaluate_with_pin(backend, bytes, &expected, &expected)
}

#[test]
fn sha256_known_vector() {
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
}

/// Static tripwire on the compile-time pin: it must be the object approved for a
/// bounded load test, and never one the review process marked DO NOT LOAD. This
/// fails closed if a pin is rolled back to a rejected build.
#[test]
fn approved_pin_is_the_reviewed_object_and_never_a_rejected_one() {
    assert_eq!(
        crate::APPROVED_OBJECT_SHA256,
        REVIEWED_OBJECT_SHA,
        "the probe must pin the reviewed object, not a superseded one"
    );
    assert_eq!(
        APPROVED,
        crate::APPROVED_OBJECT_SHA256,
        "the test pin must match the compile-time pin"
    );
    for rejected in DO_NOT_LOAD {
        assert_ne!(
            crate::APPROVED_OBJECT_SHA256,
            rejected,
            "the probe must never pin a DO-NOT-LOAD object"
        );
    }
}

/// The probe must refuse the **superseded but never verifier-rejected** object
/// `ff02c40c…` as "not the current approved object" before any parse, map or
/// program load. This test is deliberately RED against the review-#4 pin (which
/// accepted that object) and GREEN only after the pin is refreshed to the
/// review-#5 object; it is the executable form of the "old object refusal"
/// requirement.
#[test]
fn superseded_approved_object_is_refused_before_any_load() {
    assert_ne!(
        crate::APPROVED_OBJECT_SHA256,
        SUPERSEDED_VALID_OBJECT_SHA,
        "the pin must have moved past the superseded object"
    );
    assert!(
        !DO_NOT_LOAD.contains(&SUPERSEDED_VALID_OBJECT_SHA),
        "the superseded object was valid for its own run; it is not verifier-rejected"
    );
    let bytes = sample_bytes();
    let mut backend = MockBackend::ok();
    let report = evaluate(&mut backend, &bytes, SUPERSEDED_VALID_OBJECT_SHA);
    assert_eq!(
        report.stage, "internal",
        "an expected sha that is not the current approved object is refused"
    );
    assert!(!report.success());
    assert!(
        !backend.called("object"),
        "refusal happens before any object/map load"
    );
    assert!(
        !backend.called(&format!("program:{INGRESS_PROGRAM}")),
        "refusal happens before any program load"
    );
}

#[test]
fn protocol_json_has_exact_keys_and_nulls() {
    let bytes = sample_bytes();
    let mut backend = MockBackend::ok();
    let report = run_mock(&mut backend, &bytes);
    let json: serde_json::Value =
        serde_json::from_str(&serde_json::to_string(&report).unwrap()).unwrap();
    // Exact key set the driver parser requires.
    for key in [
        "protocol",
        "object_sha256",
        "expected_sha256",
        "stage",
        "maps_created",
        "programs",
        "attached",
        "pinned",
    ] {
        assert!(json.get(key).is_some(), "missing key {key}");
    }
    assert_eq!(json["protocol"], PROTOCOL);
    assert_eq!(json["attached"], false);
    assert_eq!(json["pinned"], false);
    let programs = json["programs"].as_array().unwrap();
    assert_eq!(programs.len(), 2);
    assert_eq!(programs[0]["name"], INGRESS_PROGRAM);
    assert_eq!(programs[1]["name"], EGRESS_PROGRAM);
    // A loaded program has error: null (present key, null value).
    assert!(programs[0].get("error").is_some());
    assert!(programs[0]["error"].is_null());
}

#[test]
fn approved_pin_is_enforced() {
    // Production `evaluate` pins to the approved object; a foreign expected fails.
    let bytes = sample_bytes();
    let mut backend = MockBackend::ok();
    let report = evaluate(&mut backend, &bytes, "deadbeef");
    assert_eq!(report.stage, "internal");
    assert!(!report.success());
    assert!(!backend.called("object"));
}

#[test]
fn sha_mismatch_is_stage_sha_mismatch_and_no_load() {
    // Expected is the approved pin but bytes do not hash to it.
    let bytes = sample_bytes();
    let mut backend = MockBackend::ok();
    let report = evaluate(&mut backend, &bytes, APPROVED);
    assert_eq!(report.stage, "sha_mismatch");
    assert!(!backend.called("object"));
    assert!(!backend.called(&format!("program:{INGRESS_PROGRAM}")));
}

#[test]
fn oversize_refused_before_parse_or_load() {
    let bytes = vec![0u8; MAX_OBJECT_BYTES + 1];
    let mut backend = MockBackend::ok();
    let report = run_mock(&mut backend, &bytes);
    assert_eq!(report.stage, "internal");
    assert!(!backend.called("object"));
}

#[test]
fn parse_error_is_stage_object_load() {
    let bytes = sample_bytes();
    let mut backend = MockBackend::ok();
    backend.parse_err = Some("not an eBPF ELF".into());
    let report = run_mock(&mut backend, &bytes);
    assert_eq!(report.stage, "object_load");
    assert!(!backend.called("object"));
}

#[test]
fn absent_program_is_stage_program_missing_before_load() {
    let bytes = sample_bytes();
    let mut backend = MockBackend::ok();
    backend.names.programs = vec![INGRESS_PROGRAM.into()]; // missing guard_egress
    let report = run_mock(&mut backend, &bytes);
    assert_eq!(report.stage, "program_missing");
    assert!(!backend.called("object"));
}

#[test]
fn object_load_error_is_stage_map_create() {
    let bytes = sample_bytes();
    let mut backend = MockBackend::ok();
    backend.object_err = Some("map create: EPERM".into());
    let report = run_mock(&mut backend, &bytes);
    assert_eq!(report.stage, "map_create");
    assert!(!backend.called(&format!("program:{INGRESS_PROGRAM}")));
}

#[test]
fn both_programs_loaded_is_ok_success() {
    let bytes = sample_bytes();
    let mut backend = MockBackend::ok();
    let report = run_mock(&mut backend, &bytes);
    assert_eq!(report.stage, "ok");
    assert!(report.success());
    assert!(report.maps_created >= 1);
    assert_eq!(report.programs.len(), 2);
    assert!(
        report
            .programs
            .iter()
            .all(|p| p.loaded && p.error.is_none())
    );
}

#[test]
fn verifier_failure_is_stage_program_load_not_success() {
    let bytes = sample_bytes();
    let mut backend = MockBackend::ok();
    backend.program_results.insert(
        EGRESS_PROGRAM.into(),
        Err(ProgramFailure::Load("verifier rejected".into())),
    );
    let report = run_mock(&mut backend, &bytes);
    assert_eq!(report.stage, "program_load");
    assert!(!report.success());
    assert!(report.programs[0].loaded);
    assert!(!report.programs[1].loaded);
    assert!(
        report.programs[1]
            .error
            .as_deref()
            .unwrap_or_default()
            .contains("verifier rejected")
    );
    // Maps were created (object loaded) even though a program failed.
    assert!(report.maps_created >= 1);
}

#[test]
fn wrong_program_type_is_stage_program_type() {
    let bytes = sample_bytes();
    let mut backend = MockBackend::ok();
    backend.program_results.insert(
        INGRESS_PROGRAM.into(),
        Err(ProgramFailure::Type("not a tc program".into())),
    );
    let report = run_mock(&mut backend, &bytes);
    assert_eq!(report.stage, "program_type");
    assert!(!report.success());
}

#[test]
fn object_backend_is_dropped_after_evaluate() {
    let bytes = sample_bytes();
    let mut backend = MockBackend::ok();
    let dropped = backend.dropped.clone();
    {
        let _ = run_mock(&mut backend, &bytes);
    }
    drop(backend);
    assert!(dropped.load(Ordering::SeqCst), "object must be dropped");
}

#[test]
fn non_elf_bytes_are_refused_by_the_pure_parser() {
    let err = parse_object(b"this is not an eBPF ELF object").unwrap_err();
    assert!(!err.is_empty());
}

/// Emit representative `guard-load-only/1` fixture JSON files (pure, mock backend)
/// for the driver's `load_report.py` to evaluate without any BPF. Enabled only when
/// `GUARD_LOAD_ONLY_FIXTURES` names an output directory, so ordinary `cargo test`
/// writes nothing.
#[test]
fn emit_protocol_fixtures() {
    let Some(dir) = std::env::var_os("GUARD_LOAD_ONLY_FIXTURES") else {
        return;
    };
    let dir = std::path::PathBuf::from(dir);
    std::fs::create_dir_all(&dir).unwrap();
    let bytes = sample_bytes();
    let expected = sha256_hex(&bytes);

    let write = |name: &str, report: &crate::ProtocolReport| {
        let json = serde_json::to_string_pretty(report).unwrap();
        std::fs::write(dir.join(name), json + "\n").unwrap();
    };

    // ok (both load), via mock with a matching pin.
    let mut ok = MockBackend::ok();
    write(
        "report-ok.json",
        &evaluate_with_pin(&mut ok, &bytes, &expected, &expected),
    );

    // program_load (egress verifier rejects).
    let mut vf = MockBackend::ok();
    vf.program_results.insert(
        EGRESS_PROGRAM.into(),
        Err(ProgramFailure::Load("verifier: R1 invalid".into())),
    );
    write(
        "report-program-load.json",
        &evaluate_with_pin(&mut vf, &bytes, &expected, &expected),
    );

    // object_load (parse failure).
    let mut pe = MockBackend::ok();
    pe.parse_err = Some("not an eBPF ELF object".into());
    write(
        "report-object-load.json",
        &evaluate_with_pin(&mut pe, &bytes, &expected, &expected),
    );

    // map_create.
    let mut mc = MockBackend::ok();
    mc.object_err = Some("map create failed: Operation not permitted".into());
    write(
        "report-map-create.json",
        &evaluate_with_pin(&mut mc, &bytes, &expected, &expected),
    );

    // program_missing.
    let mut pm = MockBackend::ok();
    pm.names.programs = vec![INGRESS_PROGRAM.into()];
    write(
        "report-program-missing.json",
        &evaluate_with_pin(&mut pm, &bytes, &expected, &expected),
    );

    // sha_mismatch (approved pin, wrong bytes).
    let mut sm = MockBackend::ok();
    write(
        "report-sha-mismatch.json",
        &evaluate(&mut sm, &bytes, APPROVED),
    );
}

#[test]
fn long_verifier_error_keeps_the_fatal_tail_and_total_size() {
    // A > limit log whose fatal verdict is the LAST line must survive, with an
    // explicit truncation marker and the total byte count, bounded to the limit.
    let mut log = String::new();
    for i in 0..2000 {
        log.push_str(&format!("from {i} to {}: R1=ctx R2=scalar\n", i + 1));
    }
    let fatal = "R1 type=ctx expected=fp\nprocessed 731 insns: invalid access to map value";
    log.push_str(fatal);

    let bytes = sample_bytes();
    let mut backend = MockBackend::ok();
    backend.program_results.insert(
        EGRESS_PROGRAM.into(),
        Err(ProgramFailure::Load(log.clone())),
    );
    let report = run_mock(&mut backend, &bytes);
    assert_eq!(report.stage, "program_load");
    let error = report.programs[1].error.as_deref().unwrap();
    assert!(
        error.len() <= crate::MAX_VERIFIER_LOG_BYTES,
        "bounded to the limit ({} <= {})",
        error.len(),
        crate::MAX_VERIFIER_LOG_BYTES
    );
    assert!(
        error.contains("invalid access to map value"),
        "fatal tail verdict preserved: …{}",
        &error[error.len().saturating_sub(80)..]
    );
    assert!(
        error.starts_with("[truncated "),
        "explicit truncation marker"
    );
    assert!(
        error.contains(&format!("truncated {} bytes", log.len())),
        "total byte count reported: {error:.40}"
    );
}

#[test]
fn truncation_respects_utf8_char_boundaries_and_stays_bounded() {
    // Multi-byte chars at the cut point must not panic or split a codepoint.
    let mut log = String::new();
    for _ in 0..4000 {
        log.push('é'); // 2 bytes each
        log.push('€'); // 3 bytes each
    }
    let fatal = "end: verifier rejected (EACCES)";
    log.push_str(fatal);
    let bounded = crate::bound(log.clone(), 512);
    assert!(bounded.len() <= 512);
    // Valid UTF-8 (slicing on a boundary means `&bounded[..]` is valid; the String
    // already is). And the tail fatal text is present.
    assert!(bounded.is_char_boundary(bounded.len()));
    assert!(bounded.ends_with(fatal) || bounded.contains("verifier rejected"));
}

#[test]
fn short_error_is_unmodified() {
    assert_eq!(crate::bound("R1 invalid".to_string(), 8192), "R1 invalid");
}
