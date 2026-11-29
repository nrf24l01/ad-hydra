#[cfg(test)]
mod capture_ack_tests;
mod capture_body;
#[cfg(test)]
mod capture_status_tests;
mod control;
mod diagnostics;
mod telemetry;
#[cfg(test)]
mod telemetry_batching_tests;
use crate::state::State;
use std::sync::Arc;

/// Wire bound for one `ProxyDiagnostics` *response*.
///
/// `GetCaptureBody` serves at most `MAX_BODY_CHUNK` (256 KiB) of raw bytes per
/// call, which is the user-facing page limit and stays unchanged. The protobuf
/// envelope adds a field tag, a 3-byte length prefix and a few small metadata
/// fields, so a full 256 KiB page cannot fit a 256 KiB transport cap: tonic
/// refuses to encode it and the caller sees a spurious failure for the exact
/// page size the client is told to request.
///
/// This bound therefore covers the raw page plus that bounded metadata with
/// headroom. It is scoped to diagnostics responses only; the telemetry
/// `EventBatch` cap is a separate, unrelated budget and must not be widened.
pub const DIAGNOSTICS_ENCODING_LIMIT: usize = 320 * 1024;

#[derive(Clone)]
pub struct Rpc {
    pub diagnostics: Arc<tokio::sync::Semaphore>,
    pub protocols: Arc<crate::inspection::protocols::Protocols>,
    pub state: Arc<State>,
    pub shutdown: tokio_util::sync::CancellationToken,
}
