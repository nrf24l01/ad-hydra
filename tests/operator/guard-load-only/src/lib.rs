//! Guard eBPF **load-only** verifier gate (test tool).
//!
//! Runs the exact Aya 0.16 loader the production Guard uses against the embedded
//! Guard object: `EbpfLoader::load` (parse + create the four legacy maps) and then
//! `SchedClassifier::load()` for `guard_ingress` and `guard_egress`, which triggers
//! the kernel verifier (`BPF_PROG_LOAD`). It performs **no** attach, **no** pin, no
//! netlink/qdisc and no network mutation. It is not a product command.
//!
//! Why this exists: team1 run-1 used `bpftool`/libbpf, which refuses the object's
//! legacy `maps` section in *userspace* before any syscall — a test-loader
//! incompatibility, not a verifier verdict. Aya (the production loader) supports
//! legacy maps, so this tool reproduces the real production load path. See
//! `docs/guard-loader-compatibility.md` and `docs/guard-aya-load-probe.md`.
//!
//! ## Report protocol (stdout, consumed by `load_report.py`)
//!
//! The helper prints exactly one JSON object (`guard-load-only/1`) to **stdout**;
//! diagnostics go to stderr. Keys (see `tests/operator/guard-team1/load_report.py`):
//! `protocol`, `object_sha256`, `expected_sha256`, `stage`, `maps_created`,
//! `programs` (`[{name, loaded, error}]`), `attached` (false), `pinned` (false).
//!
//! Safety: object SHA-256 and size are checked **before** any BPF syscall. All
//! handles drop on every path (the loaded `Ebpf` and its map/program fds close on
//! `Drop`). Ordinary Rust here forbids `unsafe`.

#![forbid(unsafe_code)]

use serde::Serialize;
use sha2::{Digest, Sha256};

/// The single approved Guard kernel object this gate accepts.
///
/// Approved by kernel delta review #5 for a bounded load test only
/// (`docs/guard-kernel-review.md`, "Delta re-review #5"). It is not a
/// runtime-acceptance claim.
pub const APPROVED_OBJECT_SHA256: &str =
    "013e95e4b61d0f7d8c5cdee698c56b7b9c28767a08e0d8fac2af096b36dab410";
/// Program names the object must export (validated before load).
pub const INGRESS_PROGRAM: &str = "guard_ingress";
pub const EGRESS_PROGRAM: &str = "guard_egress";
/// Hard bound on the object size (the reviewed object is 182 368 B).
pub const MAX_OBJECT_BYTES: usize = 1024 * 1024;
/// Hard bound on a captured verifier log kept in the report.
pub const MAX_VERIFIER_LOG_BYTES: usize = 8 * 1024;
/// The report protocol version string.
pub const PROTOCOL: &str = "guard-load-only/1";

/// Map and program names recovered by the pure object parse (no syscalls).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ObjectNames {
    pub maps: Vec<String>,
    pub programs: Vec<String>,
}

/// One program entry in the report. `error` serializes as `null` when absent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ProgramOutcome {
    pub name: String,
    pub loaded: bool,
    pub error: Option<String>,
}

/// The `guard-load-only/1` report. Field names/order match the driver parser.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ProtocolReport {
    pub protocol: String,
    pub object_sha256: String,
    pub expected_sha256: String,
    /// Typed failure point: `ok` | `sha_mismatch` | `object_load` | `map_create`
    /// | `program_missing` | `program_type` | `program_load` | `internal`.
    pub stage: String,
    pub maps_created: usize,
    pub programs: Vec<ProgramOutcome>,
    /// Always false: this tool never attaches.
    pub attached: bool,
    /// Always false: this tool never pins.
    pub pinned: bool,
}

impl ProtocolReport {
    /// Success requires stage `ok` **and** both required programs loaded.
    pub fn success(&self) -> bool {
        self.stage == "ok"
            && self.programs.len() == 2
            && self.programs.iter().all(|program| program.loaded)
    }

    fn base(object_sha256: String, expected_sha256: String, stage: &str) -> Self {
        Self {
            protocol: PROTOCOL.to_string(),
            object_sha256,
            expected_sha256,
            stage: stage.to_string(),
            maps_created: 0,
            programs: Vec::new(),
            attached: false,
            pinned: false,
        }
    }

    fn with_programs(mut self, programs: Vec<ProgramOutcome>) -> Self {
        self.programs = programs;
        self
    }
}

/// A program-load (verifier) failure, classified.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProgramFailure {
    /// The program name is not present in the loaded object.
    Missing,
    /// The program exists but is not a `SchedClassifier`.
    Type(String),
    /// `BPF_PROG_LOAD` / verifier rejected the program (bounded message).
    Load(String),
}

/// The object-loading backend. Abstracted so the control flow (SHA/size/parse/
/// presence/load/drop) is unit-tested with an injected mock and **never** runs a
/// real `Ebpf::load` on the build host.
pub trait Backend {
    /// Pure parse (no syscalls): recover map and program names.
    fn parse(&self, bytes: &[u8]) -> Result<ObjectNames, String>;
    /// Parse + create maps via the real loader (`EbpfLoader::load`). Needs `CAP_BPF`.
    fn load_object(&mut self, bytes: &[u8]) -> Result<(), String>;
    /// Load one program via `SchedClassifier::load()` (kernel verifier).
    fn load_program(&mut self, name: &str) -> Result<(), ProgramFailure>;
}

/// Evaluate the load-only gate and produce a `guard-load-only/1` report.
///
/// This is the production control flow, in order: approved-pin check, size bound,
/// SHA-256 (all **before** any BPF syscall), pure parse, required-program presence,
/// object load (parse + map create), then per-program `BPF_PROG_LOAD`. Every
/// failure returns a report with a typed `stage` (never a panic, never a false
/// pass). The `Err`-free signature lets the CLI always emit a parseable report.
pub fn evaluate<B: Backend>(
    backend: &mut B,
    bytes: &[u8],
    expected_sha256: &str,
) -> ProtocolReport {
    evaluate_with_pin(backend, bytes, expected_sha256, APPROVED_OBJECT_SHA256)
}

/// Like [`evaluate`] but with an explicit approved pin. Production always passes
/// [`APPROVED_OBJECT_SHA256`]; tests pass the bytes' own hash to exercise the load
/// stages with synthetic bytes and a mock backend.
pub fn evaluate_with_pin<B: Backend>(
    backend: &mut B,
    bytes: &[u8],
    expected_sha256: &str,
    approved_pin: &str,
) -> ProtocolReport {
    let actual = sha256_hex(bytes);

    // 0. The expected pin must be the approved object (fails closed).
    if expected_sha256 != approved_pin {
        return ProtocolReport::base(actual, expected_sha256.to_string(), "internal")
            .with_programs(failed_both("expected sha is not the approved object"));
    }
    // 1. Size bound (before parse/load; hashing already done and is not a syscall).
    if bytes.len() > MAX_OBJECT_BYTES {
        return ProtocolReport::base(actual, expected_sha256.to_string(), "internal")
            .with_programs(failed_both("object exceeds the size bound"));
    }
    // 2. SHA-256 must match (before any BPF syscall).
    if actual != expected_sha256 {
        return ProtocolReport::base(actual, expected_sha256.to_string(), "sha_mismatch")
            .with_programs(failed_both("object sha256 mismatch"));
    }
    // 3. Pure parse (no syscalls). A parse failure is an object-open failure.
    let names = match backend.parse(bytes) {
        Ok(names) => names,
        Err(reason) => {
            return ProtocolReport::base(actual, expected_sha256.to_string(), "object_load")
                .with_programs(failed_both(&bound(reason, MAX_VERIFIER_LOG_BYTES)));
        }
    };
    // 4. Required programs must be present (refused before any map/program load).
    for required in [INGRESS_PROGRAM, EGRESS_PROGRAM] {
        if !names.programs.iter().any(|name| name == required) {
            return ProtocolReport::base(actual, expected_sha256.to_string(), "program_missing")
                .with_programs(failed_both(&format!(
                    "object does not export required program {required:?}"
                )));
        }
    }
    // 5. Object load: parse (again, in the real loader) + create the maps. Needs
    //    CAP_BPF; a failure here is map creation (the pure parse already passed).
    if let Err(reason) = backend.load_object(bytes) {
        return ProtocolReport::base(actual, expected_sha256.to_string(), "map_create")
            .with_programs(failed_both(&bound(reason, MAX_VERIFIER_LOG_BYTES)));
    }
    // 6. Load both programs (kernel verifier). The object drops at end of scope,
    //    closing every map/program fd; nothing is attached or pinned.
    let maps_created = names.maps.len();
    let mut programs = Vec::with_capacity(2);
    for name in [INGRESS_PROGRAM, EGRESS_PROGRAM] {
        let outcome = match backend.load_program(name) {
            Ok(()) => ProgramOutcome {
                name: name.to_string(),
                loaded: true,
                error: None,
            },
            Err(failure) => ProgramOutcome {
                name: name.to_string(),
                loaded: false,
                error: Some(program_failure_message(failure)),
            },
        };
        programs.push(outcome);
    }
    let stage = stage_from_programs(&programs);
    ProtocolReport {
        maps_created,
        ..ProtocolReport::base(actual, expected_sha256.to_string(), stage).with_programs(programs)
    }
}

/// Classify the aggregate program result into a report stage.
fn stage_from_programs(programs: &[ProgramOutcome]) -> &'static str {
    if programs.iter().all(|program| program.loaded) {
        return "ok";
    }
    // A missing program at the load stage means the object lacked it after load.
    if programs
        .iter()
        .any(|program| program.error.as_deref() == Some(MISSING_MARKER))
    {
        return "program_missing";
    }
    if programs.iter().any(|program| {
        program
            .error
            .as_deref()
            .is_some_and(|e| e.starts_with("not a SchedClassifier"))
    }) {
        return "program_type";
    }
    "program_load"
}

const MISSING_MARKER: &str = "program not present in object";

fn program_failure_message(failure: ProgramFailure) -> String {
    match failure {
        ProgramFailure::Missing => MISSING_MARKER.to_string(),
        ProgramFailure::Type(reason) => {
            format!(
                "not a SchedClassifier: {}",
                bound(reason, MAX_VERIFIER_LOG_BYTES)
            )
        }
        ProgramFailure::Load(reason) => bound(reason, MAX_VERIFIER_LOG_BYTES),
    }
}

fn failed_both(reason: &str) -> Vec<ProgramOutcome> {
    [INGRESS_PROGRAM, EGRESS_PROGRAM]
        .into_iter()
        .map(|name| ProgramOutcome {
            name: name.to_string(),
            loaded: false,
            error: Some(reason.to_string()),
        })
        .collect()
}

/// Convenience entry point using the real Aya backend (what the CLI calls).
pub fn load_only(bytes: &[u8], expected_sha256: &str) -> ProtocolReport {
    evaluate(&mut backend::AyaBackend::new(), bytes, expected_sha256)
}

/// Pure object parse (no syscalls), independent of any backend.
pub fn parse_object(bytes: &[u8]) -> Result<ObjectNames, String> {
    backend::parse_object_names(bytes)
}

/// Lowercase hex SHA-256 of a byte slice.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Bound a captured error string, keeping the **tail** (the verifier's fatal verdict
/// line is emitted last). If it exceeds `max`, prepend an explicit truncation marker
/// with the total byte count and limit, and keep the last `max` bytes on a UTF-8
/// char boundary. The whole returned string is `<= max`.
pub(crate) fn bound(text: String, max: usize) -> String {
    if text.len() <= max {
        return text;
    }
    let total = text.len();
    let marker = format!("[truncated {total} bytes; showing tail, limit {max}]\n");
    if marker.len() >= max {
        // Pathological max smaller than the marker: keep only the tail on a boundary.
        return tail_on_boundary(&text, max).to_string();
    }
    let budget = max - marker.len();
    let mut out = String::with_capacity(max);
    out.push_str(&marker);
    out.push_str(tail_on_boundary(&text, budget));
    out
}

/// The longest valid UTF-8 suffix of `text` of at most `budget` bytes.
fn tail_on_boundary(text: &str, budget: usize) -> &str {
    if budget == 0 {
        return "";
    }
    if text.len() <= budget {
        return text;
    }
    let mut start = text.len() - budget;
    while start < text.len() && !text.is_char_boundary(start) {
        start += 1;
    }
    &text[start..]
}

pub mod backend;

#[cfg(test)]
mod tests;
