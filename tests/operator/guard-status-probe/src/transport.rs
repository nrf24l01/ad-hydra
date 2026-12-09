//! The only transport: a tonic Unix-domain-socket client that calls exactly
//! `hydra.guard.v1.GuardControl/GetStatus`.
//!
//! The connector is the same `Endpoint::connect_with_connector` +
//! `service_fn(UnixStream)` pattern Core uses. No TCP, HTTP URL, Proxy client or
//! other RPC is reachable from this crate.

use crate::cli::Point;
use crate::error::{Category, ProbeError};
use crate::path::{self, ApprovedSocket, FsError};
use crate::project::{self, Measurement, Meta};
use hydra_wire::guard::GuardStatusRequest;
use hydra_wire::guard::guard_control_client::GuardControlClient;
use hyper_util::rt::TokioIo;
use std::time::{Duration, Instant, SystemTime};
use tokio::net::UnixStream;
use tonic::transport::Endpoint;
use tower::service_fn;

/// A fully validated measurement plan.
pub struct Plan {
    pub socket: ApprovedSocket,
    pub point: Point,
    pub expect_instance: Option<String>,
    pub expect_epoch: Option<String>,
    pub timeout: Duration,
    pub probe_binary_sha256: Option<String>,
}

/// Connect, call GetStatus once, and project the result.
///
/// The connection is refused unless the process is root and the socket
/// filesystem identity matches the approved lab shape. Every failure is a
/// sanitized [`ProbeError`]; no raw server message or socket byte is returned.
pub async fn measure(plan: &Plan) -> Result<Measurement, ProbeError> {
    if path::current_euid() != 0 {
        return Err(ProbeError::new(Category::SocketFilesystem, "requires_root"));
    }
    // Re-run the pure approval check on the actual path: `Plan` and
    // `ApprovedSocket` are constructible by a library caller, so the transport
    // does not trust the type alone.
    let raw = plan
        .socket
        .path
        .to_str()
        .ok_or_else(|| ProbeError::new(Category::SocketPath, "not_utf8"))?;
    // Re-derive the approved socket from the actual path: `Plan` and
    // `ApprovedSocket` are constructible by a library caller, so the transport
    // does not trust the caller's `lab_root` or validation state.
    let approved = path::validate_socket_under(raw, crate::ROOT_PREFIX)
        .map_err(|error| ProbeError::new(Category::SocketPath, error.code()))?;
    path::check_lab_root_filesystem(&approved.lab_root, 0).map_err(fs_error)?;
    path::check_socket_filesystem(&approved.path, 0).map_err(fs_error)?;

    let socket_path = approved.path.clone();
    let endpoint = Endpoint::from_static("http://[::]:50052")
        .connect_timeout(plan.timeout)
        .timeout(plan.timeout);
    let channel = endpoint
        .connect_with_connector(service_fn(move |_| {
            let path = socket_path.clone();
            async move { UnixStream::connect(path).await.map(TokioIo::new) }
        }))
        .await
        .map_err(|_| ProbeError::new(Category::Connect, "connect_failed"))?;

    let mut client = GuardControlClient::new(channel)
        .max_decoding_message_size(crate::MAX_DECODE_BYTES)
        .max_encoding_message_size(1024);
    let mut request = tonic::Request::new(GuardStatusRequest {});
    request.set_timeout(plan.timeout);

    let started = Instant::now();
    let response = tokio::time::timeout(plan.timeout, client.get_status(request))
        .await
        .map_err(|_| ProbeError::new(Category::Rpc, "rpc_timeout"))?
        .map_err(|status| classify_status(&status))?;
    let observed = SystemTime::now();
    let elapsed_ms = started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;

    let socket = approved
        .path
        .to_str()
        .ok_or_else(|| ProbeError::new(Category::SocketPath, "not_utf8"))?;
    let meta = Meta {
        socket_path: socket,
        point: plan.point,
        expected_instance: plan.expect_instance.as_deref(),
        expected_epoch: plan.expect_epoch.as_deref(),
        observed_at: project::format_rfc3339_utc(observed),
        monotonic_elapsed_ms: elapsed_ms,
        peer_euid: path::current_euid(),
        probe_binary_sha256: plan.probe_binary_sha256.clone(),
    };
    project::project(&response.into_inner(), meta)
        .map_err(|error| ProbeError::new(error.category(), error.code()))
}

fn fs_error(error: FsError) -> ProbeError {
    ProbeError::new(Category::SocketFilesystem, error.code())
}

/// Map a tonic status to a sanitized code. The status message is deliberately
/// discarded.
pub fn classify_status(status: &tonic::Status) -> ProbeError {
    let code = match status.code() {
        tonic::Code::Unavailable => "unavailable",
        tonic::Code::DeadlineExceeded => "deadline_exceeded",
        tonic::Code::PermissionDenied => "permission_denied",
        tonic::Code::Unauthenticated => "unauthenticated",
        tonic::Code::NotFound => "not_found",
        tonic::Code::Unimplemented => "unimplemented",
        tonic::Code::ResourceExhausted => "resource_exhausted",
        tonic::Code::InvalidArgument => "invalid_argument",
        tonic::Code::Internal => "internal",
        _ => "rpc_error",
    };
    ProbeError::new(Category::Rpc, code)
}
