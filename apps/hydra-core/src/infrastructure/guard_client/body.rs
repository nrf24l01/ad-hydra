//! Bounded capture-body reads over the Guard diagnostics socket.
//!
//! The Guard serves at most one page of its raw capture prefix per call, using
//! the same wire request/reply shape as the Proxy. This is deliberately a
//! separate module from `guard_client::mod`: one narrow capability, mirroring
//! The bounded body fetch mirrors the wire `GetCaptureBody` contract.

use hydra_wire::hydra::guard::v1 as guard;
use hydra_wire::v1;
use std::time::Duration;
use tonic::{Request, transport::Channel};

/// Deadline for one bounded chunk, identical to the proxy body client.
const BODY_TIMEOUT: Duration = Duration::from_secs(5);

/// Decode bound for one `GetCaptureBody` reply. The proxy client allows
/// 320 KiB for a 256 KiB page; the Guard serves the same bound, so both sides
/// of the wire must agree on the envelope size.
const REPLY_DECODE_LIMIT: usize = 320 * 1024;

/// Read one bounded chunk of the Guard-owned raw capture prefix.
///
/// Errors are returned as `Status` so the caller can map Guard conditions
/// (pending, generation mismatch, evicted) with the same classifier used for
/// the proxy path.
#[allow(clippy::result_large_err)] // tonic client boundary yields Status by value.
pub async fn capture_body(
    channel: Channel,
    body: v1::GetCaptureBodyRequest,
) -> Result<v1::GetCaptureBodyReply, tonic::Status> {
    let mut request = Request::new(body);
    request.set_timeout(BODY_TIMEOUT);
    guard::guard_diagnostics_client::GuardDiagnosticsClient::new(channel)
        .max_decoding_message_size(REPLY_DECODE_LIMIT)
        .get_capture_body(request)
        .await
        .map(|reply| reply.into_inner())
}
