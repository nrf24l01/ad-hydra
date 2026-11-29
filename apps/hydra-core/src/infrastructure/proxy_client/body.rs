//! Bounded capture-body reads over the Proxy diagnostics socket.
//!
//! Deliberately a separate module from `proxy_client::mod`: the body fetch is
//! one narrow capability, and the process-wide client wiring is migrated by a
//! different change. `mod.rs` only needs `pub mod body;`.

use hydra_wire::v1;
use std::time::Duration;
use tonic::{Request, transport::Channel};

/// Deadline for one bounded chunk. It is independent of the relay path: a slow
/// local disk read must never be able to hold a request open indefinitely.
const BODY_TIMEOUT: Duration = Duration::from_secs(5);

/// Read one bounded chunk of the committed raw prefix.
///
/// The Proxy never returns more than one chunk, so this is a single
/// request/response and never a stream. Errors are returned as `Status` so the
/// caller can map Proxy conditions (pending, generation mismatch, evicted) to
/// its own typed errors without losing the code.
#[allow(clippy::result_large_err)] // tonic client boundary yields Status by value.
pub async fn capture_body(
    channel: Channel,
    body: v1::GetCaptureBodyRequest,
) -> Result<v1::GetCaptureBodyReply, tonic::Status> {
    let mut request = Request::new(body);
    request.set_timeout(BODY_TIMEOUT);
    hydra_wire::v1::proxy_diagnostics_client::ProxyDiagnosticsClient::new(channel)
        .get_capture_body(request)
        .await
        .map(|reply| reply.into_inner())
}
