//! `guard-status-probe` — transient READ-ONLY Guard `GetStatus` measurement.
//!
//! stdout is exactly one JSON object on success (or one sanitized
//! `{success:false,error:{category,code}}` object on failure). Diagnostics never
//! contain a server message, socket bytes or a secret.
//!
//! Exit codes: `0` success, `2` usage/approved-path refusal, `3` connect/RPC/
//! status/expectation/output refusal. Every non-zero exit is a failure; there is
//! no fallback counter object.

#![forbid(unsafe_code)]

use guard_status_probe::error::{Category, ProbeError};
use guard_status_probe::{cli, error, output, path, transport};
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
        println!("{}", guard_status_probe::PROTOCOL_VERSION);
        return ExitCode::SUCCESS;
    }

    let args = match cli::parse_args(argv) {
        Ok(args) => args,
        Err(error) => return fail(ProbeError::new(Category::Usage, error.code())),
    };
    // One validated socket. Its lab root is the sole authority for the output
    // location, so `--output` can never name a different lab.
    let socket = match path::validate_socket(&args.socket) {
        Ok(socket) => socket,
        Err(error) => return fail(ProbeError::new(Category::SocketPath, error.code())),
    };
    let measurement_output = match args
        .output
        .as_deref()
        .map(|raw| path::validate_output(raw, &socket))
        .transpose()
    {
        Ok(output) => output,
        Err(error) => return fail(ProbeError::new(Category::OutputPath, error.code())),
    };

    let plan = transport::Plan {
        socket,
        point: args.point,
        expect_instance: args.expect_instance,
        expect_epoch: args.expect_epoch,
        timeout: Duration::from_millis(args.timeout_ms),
        probe_binary_sha256: self_sha256(),
    };
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(_) => return fail(ProbeError::new(Category::Internal, "runtime_init_failed")),
    };
    let measurement = match runtime.block_on(transport::measure(&plan)) {
        Ok(measurement) => measurement,
        Err(error) => return fail(error),
    };
    let json = match serde_json::to_vec(&measurement) {
        Ok(json) => json,
        Err(_) => return fail(ProbeError::new(Category::Internal, "serialize_failed")),
    };
    if json.len() > guard_status_probe::MAX_OUTPUT_BYTES {
        return fail(ProbeError::new(Category::Output, "output_too_large"));
    }
    let published = match measurement_output.as_ref() {
        None => stdout_report(&json),
        Some(approved) => output::write_measurement(approved, &json),
    };
    match published {
        Ok(()) => ExitCode::SUCCESS,
        Err(code) => fail(ProbeError::new(Category::Output, code)),
    }
}

fn fail(error: ProbeError) -> ExitCode {
    // Never unwind on a closed/full stdout redirect: the failure path must be
    // panic-free and still classify the exit code.
    let _ = writeln!(std::io::stdout(), "{}", error::error_json(&error));
    let exit = match error.category {
        Category::Usage | Category::SocketPath | Category::OutputPath => 2,
        _ => 3,
    };
    ExitCode::from(exit)
}

fn stdout_report(json: &[u8]) -> Result<(), &'static str> {
    let mut stdout = std::io::stdout().lock();
    stdout.write_all(json).map_err(|_| "stdout_write_failed")?;
    stdout.write_all(b"\n").map_err(|_| "stdout_write_failed")?;
    Ok(())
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
