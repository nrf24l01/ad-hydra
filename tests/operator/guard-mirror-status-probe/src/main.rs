//! `guard-mirror-status-probe` — transient READ-ONLY Guard mirror-status sample.
//!
//! On success exactly one JSON measurement object is written to `--output`
//! (mode `0600`, never replacing an existing file). Nothing is printed to
//! stdout on success: there is no stdout sample mode.
//!
//! On failure stdout is exactly one sanitized
//! `{"success":false,"error":{"category","code"}}` object. Diagnostics never
//! contain a server message, socket byte or secret.
//!
//! Exit codes: `0` success, `2` usage/approved-path refusal, `3` connect/RPC/
//! status/expectation/bracket/capture/output refusal. Every non-zero exit is a
//! failure; there is no fallback counter object.

#![forbid(unsafe_code)]

use guard_mirror_status_probe::error::{Category, ProbeError};
use guard_mirror_status_probe::{cli, error, output, path, transport};
use sha2::{Digest, Sha256};
use std::io::Write;
use std::process::ExitCode;
use std::time::Duration;

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    if argv.iter().any(|arg| arg == "-h" || arg == "--help") {
        print!("{}", cli::USAGE);
        return ExitCode::SUCCESS;
    }
    if argv.iter().any(|arg| arg == "--version") {
        println!("{}", guard_mirror_status_probe::PROTOCOL_VERSION);
        return ExitCode::SUCCESS;
    }

    let args = match cli::parse_args(argv) {
        Ok(args) => args,
        Err(error) => return fail(ProbeError::new(Category::Usage, error.code())),
    };
    // One validated socket. Its token is the sole authority for the output
    // evidence directory, so `--output` can never name another lab.
    let authority = match path::authorize_socket(&args.socket) {
        Ok(authority) => authority,
        Err(error) => return fail(ProbeError::new(Category::SocketPath, error.code())),
    };
    let measurement_output = match path::validate_output(&args.output, &authority, args.sequence) {
        Ok(output) => output,
        Err(error) => return fail(ProbeError::new(Category::OutputPath, error.code())),
    };

    let plan = transport::Plan {
        socket: authority.clone(),
        output: Some(measurement_output.clone()),
        expect_instance: args.expect_instance,
        expect_applied_revision: args.expect_applied_revision,
        expect_policy_ids: args.expect_policy_ids,
        sequence: args.sequence,
        timeout: Duration::from_millis(args.timeout_ms),
        probe_binary_sha256: self_sha256(),
    };
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(_) => {
            return fail(ProbeError::new(Category::Internal, "runtime_init_failed"));
        }
    };
    let measurement = match runtime.block_on(transport::measure(&plan)) {
        Ok(measurement) => measurement,
        Err(error) => return fail(error),
    };
    let json = match serde_json::to_vec(&measurement) {
        Ok(json) => json,
        Err(_) => return fail(ProbeError::new(Category::Internal, "serialize_failed")),
    };
    if json.len() > guard_mirror_status_probe::MAX_OUTPUT_BYTES {
        return fail(ProbeError::new(Category::Output, "output_too_large"));
    }
    // The writer re-authorizes the socket and proves the output was derived
    // from the same token; it never trusts `measurement_output` alone.
    match output::write_measurement(&authority, &measurement_output, &json) {
        Ok(()) => ExitCode::SUCCESS,
        Err(code) => fail(ProbeError::new(Category::Output, code)),
    }
}

fn fail(error: ProbeError) -> ExitCode {
    // Never unwind on a closed/full stdout redirect: the failure path must be
    // panic-free and still classify the exit code.
    let _ = writeln!(std::io::stdout(), "{}", error::error_json(&error));
    ExitCode::from(error.category.exit_code())
}

/// Best-effort self hash for provenance. A failure is `null`, never a fabricated
/// digest; the artifact manifest is the authoritative build identity.
fn self_sha256() -> Option<String> {
    let path = std::fs::read_link("/proc/self/exe").ok()?;
    let file = std::fs::File::open(path).ok()?;
    let mut reader = std::io::BufReader::new(file);
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    let mut total = 0usize;
    loop {
        let read = std::io::Read::read(&mut reader, &mut buffer).ok()?;
        if read == 0 {
            break;
        }
        total += read;
        if total > 64 * 1024 * 1024 {
            return None;
        }
        hasher.update(&buffer[..read]);
    }
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    Some(out)
}
