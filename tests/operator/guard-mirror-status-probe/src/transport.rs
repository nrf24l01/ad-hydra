//! The only transport: a tonic Unix-domain-socket client that calls exactly
//!
//! ```text
//! hydra.guard.v1.GuardControl/GetStatus
//! hydra.guard.v1.GuardControl/GetMirrorStatus   (empty MirrorStatusRequest)
//! hydra.guard.v1.GuardControl/GetStatus
//! ```
//!
//! in that order, under one hard sample deadline. The connector is the same
//! `Endpoint::connect_with_connector` + `service_fn(UnixStream)` pattern Core
//! uses. No TCP, HTTP URL, Proxy client or other RPC is reachable from this
//! crate.
//!
//! The fixed three-call order holds when every response is valid. A malformed
//! first `GetStatus` (for example an unsupported advertised mode) fails after
//! one call by design: there is no point reading the mirror surface of a Guard
//! whose capability advertisement is already wrong.

use crate::error::{Category, ProbeError};
use crate::path::{self, ApprovedOutput, Authority, FsError};
use crate::project::{self, Measurement, Meta, Sample, Timing};
use hydra_wire::guard::guard_control_client::GuardControlClient;
use hydra_wire::guard::{GuardStatus, GuardStatusRequest, MirrorStatus, MirrorStatusRequest};
use hyper_util::rt::TokioIo;
use std::future::Future;
use std::time::{Duration, SystemTime};
use tokio::net::UnixStream;
// `tokio::time::Instant` is the same monotonic clock outside a paused test
// runtime and lets the pure deadline tests run on a paused clock.
use tokio::time::Instant;
use tonic::transport::{Channel, Endpoint};
use tower::service_fn;

/// The two read-only calls this probe is allowed to make. Implemented by the
/// real tonic client and by pure test fakes; nothing else is reachable.
// The future is not `Send`-bounded because the probe runs on a
// `current_thread` runtime. This trait is intentionally not object-safe.
#[allow(async_fn_in_trait)]
pub trait GuardControl {
    async fn get_status(&mut self, timeout: Duration) -> Result<GuardStatus, ProbeError>;
    async fn get_mirror_status(&mut self, timeout: Duration) -> Result<MirrorStatus, ProbeError>;
}

/// A fully validated measurement plan.
pub struct Plan {
    /// The socket authority. Its token is the only authority for the output
    /// location; the writer re-checks the output against it.
    pub socket: Authority,
    pub output: Option<ApprovedOutput>,
    pub expect_instance: Option<String>,
    pub expect_applied_revision: Option<u64>,
    pub expect_policy_ids: Vec<String>,
    pub sequence: u64,
    pub timeout: Duration,
    pub probe_binary_sha256: Option<String>,
}

/// Connect, run the three fixed calls and project the result.
///
/// Every refusal is a sanitized [`ProbeError`]; no raw server message, socket
/// byte or path from the server is returned.
pub async fn measure(plan: &Plan) -> Result<Measurement, ProbeError> {
    if path::current_euid() != 0 {
        return Err(ProbeError::new(Category::SocketFilesystem, "requires_root"));
    }
    // Re-authorize the socket from its actual path: `Plan` is constructible by a
    // library caller, so the transport does not trust the `Authority` value.
    let raw = plan
        .socket
        .socket_path()
        .to_str()
        .ok_or_else(|| ProbeError::new(Category::SocketPath, "not_utf8"))?;
    let approved = path::authorize_socket_under(raw, crate::ROOT_PREFIX)
        .map_err(|error| ProbeError::new(Category::SocketPath, error.code()))?;
    path::check_root_prefix_filesystem(
        std::path::Path::new(crate::ROOT_PREFIX),
        crate::ALLOWED_CORE_UID,
    )
    .map_err(fs_error)?;
    path::check_lab_root_filesystem(approved.lab_root(), crate::ALLOWED_CORE_UID)
        .map_err(fs_error)?;
    path::check_socket_filesystem(approved.socket_path(), crate::ALLOWED_CORE_UID)
        .map_err(fs_error)?;

    // The output target is checked *before* connecting: a sample is never
    // collected only to be thrown away because the evidence path was already
    // used or is not private. The output must be bound to THIS socket token.
    if let Some(output) = plan.output.as_ref() {
        let raw = output
            .path()
            .to_str()
            .ok_or_else(|| ProbeError::new(Category::OutputPath, "not_utf8"))?;
        let revalidated =
            path::validate_output_under(raw, crate::ROOT_PREFIX, &approved, plan.sequence)
                .map_err(|error| ProbeError::new(Category::OutputPath, error.code()))?;
        if revalidated != *output {
            return Err(ProbeError::new(
                Category::OutputPath,
                "output_token_mismatch",
            ));
        }
        path::check_output_filesystem(&revalidated, crate::ALLOWED_CORE_UID)
            .map_err(output_fs_error)?;
    }

    let socket_path = approved.socket_path().to_path_buf();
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

    let mut client = TonicGuard::new(channel);
    let (sample, timing) = collect(&mut client, plan.timeout).await?;

    let observed = SystemTime::now();
    let socket = approved
        .socket_path()
        .to_str()
        .ok_or_else(|| ProbeError::new(Category::SocketPath, "not_utf8"))?;
    let meta = Meta {
        socket_path: socket,
        sequence: plan.sequence,
        expect_instance: plan.expect_instance.as_deref(),
        expect_applied_revision: plan.expect_applied_revision,
        expect_policy_ids: &plan.expect_policy_ids,
        observed_at: project::format_rfc3339_utc(observed),
        timing,
        caller_euid: path::current_euid(),
        probe_binary_sha256: plan.probe_binary_sha256.clone(),
    };
    project::project(&sample, meta).map_err(|error| ProbeError::new(error.category(), error.code()))
}

/// Run the three calls in the fixed order under the hard sample deadline.
///
/// `per_rpc` bounds a single call; [`crate::MAX_SAMPLE_DEADLINE_MS`] bounds all
/// three together. Each call is wrapped in its own timeout so a stuck server
/// cannot extend the sample.
pub async fn collect<C: GuardControl>(
    client: &mut C,
    per_rpc: Duration,
) -> Result<(Sample, Timing), ProbeError> {
    let started = Instant::now();
    let limit = Duration::from_millis(crate::MAX_SAMPLE_DEADLINE_MS);

    let call_started = Instant::now();
    let status_before = bounded(started, limit, per_rpc, client.get_status(per_rpc)).await?;
    let status_before_ms = elapsed_ms(call_started);
    // Refuse an unusable Guard before reading its mirror surface: a bad
    // capability advertisement or a halted capture is decided here.
    project::precheck(&status_before)
        .map_err(|error| ProbeError::new(error.category(), error.code()))?;

    let call_started = Instant::now();
    let mirror = bounded(started, limit, per_rpc, client.get_mirror_status(per_rpc)).await?;
    let mirror_status_ms = elapsed_ms(call_started);

    let call_started = Instant::now();
    let status_after = bounded(started, limit, per_rpc, client.get_status(per_rpc)).await?;
    let status_after_ms = elapsed_ms(call_started);

    Ok((
        Sample {
            status_before,
            mirror,
            status_after,
        },
        Timing {
            status_before_ms,
            mirror_status_ms,
            status_after_ms,
            total_ms: elapsed_ms(started),
        },
    ))
}

/// Bound one call by both the per-RPC timeout and the remaining sample budget.
async fn bounded<T>(
    started: Instant,
    limit: Duration,
    per_rpc: Duration,
    future: impl Future<Output = Result<T, ProbeError>>,
) -> Result<T, ProbeError> {
    let elapsed = started.elapsed();
    if elapsed >= limit {
        return Err(ProbeError::new(Category::Rpc, "sample_deadline_exceeded"));
    }
    let remaining = limit - elapsed;
    let budget = per_rpc.min(remaining);
    match tokio::time::timeout(budget, future).await {
        Ok(result) => result,
        Err(_) if budget < per_rpc => {
            Err(ProbeError::new(Category::Rpc, "sample_deadline_exceeded"))
        }
        Err(_) => Err(ProbeError::new(Category::Rpc, "rpc_timeout")),
    }
}

fn elapsed_ms(started: Instant) -> u64 {
    started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64
}

/// A socket/lab filesystem refusal.
pub(crate) fn fs_error(error: FsError) -> ProbeError {
    ProbeError::new(Category::SocketFilesystem, error.code())
}

/// An evidence-directory filesystem refusal. Deliberately a distinct category
/// so an operator looks at the output directory, not the socket.
pub(crate) fn output_fs_error(error: FsError) -> ProbeError {
    ProbeError::new(Category::Output, error.code())
}

/// The real tonic client over one Unix socket.
pub struct TonicGuard {
    client: GuardControlClient<Channel>,
}

impl TonicGuard {
    pub fn new(channel: Channel) -> Self {
        Self {
            client: GuardControlClient::new(channel)
                .max_decoding_message_size(crate::MAX_DECODE_BYTES)
                .max_encoding_message_size(1024),
        }
    }
}

impl GuardControl for TonicGuard {
    async fn get_status(&mut self, timeout: Duration) -> Result<GuardStatus, ProbeError> {
        let mut request = tonic::Request::new(GuardStatusRequest {});
        request.set_timeout(timeout);
        self.client
            .get_status(request)
            .await
            .map(|response| response.into_inner())
            .map_err(|status| classify_status(&status))
    }

    async fn get_mirror_status(&mut self, timeout: Duration) -> Result<MirrorStatus, ProbeError> {
        let mut request = tonic::Request::new(MirrorStatusRequest {});
        request.set_timeout(timeout);
        self.client
            .get_mirror_status(request)
            .await
            .map(|response| response.into_inner())
            .map_err(|status| classify_status(&status))
    }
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
