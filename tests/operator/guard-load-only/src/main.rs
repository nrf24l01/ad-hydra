//! `guard-load-only <object-path> <expected-sha256>`
//!
//! Load-only verifier gate for the approved Guard eBPF object. Reads the object
//! (bounded), then loads it through Aya 0.16 (maps + both programs via
//! `SchedClassifier::load`). **No** attach, **no** pin, **no** netlink/qdisc.
//!
//! stdout is exactly one `guard-load-only/1` JSON object (consumed by
//! `tests/operator/guard-team1/load_report.py`); all diagnostics go to stderr.
//! Exit code: `0` iff `stage == "ok"` and both programs loaded; non-zero on any
//! failure, always consistent with the report.

use guard_load_only::{APPROVED_OBJECT_SHA256, MAX_OBJECT_BYTES, load_only};
use std::io::Read;
use std::process::ExitCode;

const USAGE: &str = "usage: guard-load-only <object-path> <expected-sha256>\n\
     expected-sha256 must equal the approved object \
     013e95e4b61d0f7d8c5cdee698c56b7b9c28767a08e0d8fac2af096b36dab410\n\
     Emits a guard-load-only/1 JSON report on stdout.";

fn main() -> ExitCode {
    let positional: Vec<String> = std::env::args().skip(1).collect();
    if positional.len() != 2 || positional.iter().any(|a| a == "-h" || a == "--help") {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    }
    let (path, expected) = (&positional[0], &positional[1]);

    let bytes = match read_bounded(path, MAX_OBJECT_BYTES) {
        Ok(bytes) => bytes,
        Err(error) => {
            // A read error is not a load report; emit nothing on stdout, fail closed.
            eprintln!("guard-load-only: cannot read {path}: {error}");
            return ExitCode::from(2);
        }
    };

    if expected != APPROVED_OBJECT_SHA256 {
        // Surface the approved pin on stderr; the report carries stage=internal.
        eprintln!(
            "guard-load-only: expected {expected} is not the approved {APPROVED_OBJECT_SHA256}"
        );
    }

    let report = load_only(&bytes, expected);
    // The only stdout write: one JSON object. No other text.
    match serde_json::to_string(&report) {
        Ok(json) => println!("{json}"),
        Err(error) => {
            eprintln!("guard-load-only: cannot serialize report: {error}");
            return ExitCode::from(2);
        }
    }
    if report.success() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// Read at most `max + 1` bytes so an oversized file is detected without slurping
/// it whole; the caller's size check then refuses it before any BPF syscall.
fn read_bounded(path: &str, max: usize) -> std::io::Result<Vec<u8>> {
    let file = std::fs::File::open(path)?;
    let mut bytes = Vec::new();
    file.take(max as u64 + 1).read_to_end(&mut bytes)?;
    Ok(bytes)
}
