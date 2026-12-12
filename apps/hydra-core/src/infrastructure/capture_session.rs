//! Backend-neutral durable capture transport seam.
//!
//! The shared [`crate::infrastructure::capture_consumer::capture::CaptureConsumer`] owns every
//! correctness rule of the durable path (epoch selection, reorder window, definitive gap proof,
//! commit-then-ACK, resync). What differs per data plane is only *how* a stream is obtained: the
//! Proxy speaks `hydra.proxy.v1`, the Guard speaks `hydra.guard.v1` on its own protected socket.
//!
//! Each adapter supplies that transport (`readiness` + `open`) and, with readiness, its producer
//! identity, and nothing else. The consumer never names a generated gRPC client, so adding a
//! data plane cannot silently reuse another plane's contract (the defect this seam fixes).
//!
//! Dependency direction: this module depends only on the domain/wire contract and the traffic
//! module's `CaptureSource`; the Proxy and Guard adapters depend on it, never on each other.

use crate::modules::traffic::CaptureSource;
use hydra_wire::v1;
use std::{future::Future, pin::Pin};
use tokio_stream::Stream;

/// Capture protocol version Core requires for the durable path. Both data planes reuse the same
/// canonical `StreamTelemetryRequest`, so this is a contract constant, not a Proxy-only one.
pub const CAPTURE_PROTOCOL_VERSION: u32 = 1;

/// Boxed session future, so the seam needs no async-trait dependency (same style as `CaptureAck`).
pub type SessionFuture<'a, T> = Pin<Box<dyn Future<Output = anyhow::Result<T>> + Send + 'a>>;

/// A boxed event-batch stream.
///
/// The adapters hand over the generated tonic client stream; exposing the `Stream` trait object
/// (instead of `tonic::Streaming`) keeps the consumer generic and lets a test inject a scripted
/// stream without a socket, an HTTP/2 body or a data plane.
pub type CaptureStream =
    Pin<Box<dyn Stream<Item = Result<v1::EventBatch, tonic::Status>> + Send + 'static>>;

/// Whether the producer can currently serve its durable spool, and who is serving it.
///
/// Readiness is a property of the *producer's own* status contract: the Proxy advertises a capture
/// protocol version, the Guard advertises a spool epoch, a halt flag and its instance identity.
/// Neither is derived from the other plane, and a not-ready producer is waited for, never replaced
/// with the lossy live stream.
///
/// The source is resolved by the **same** status observation that proved readiness, so the consumer
/// cannot stamp an identity it never observed and there is no `readiness()`/`source()` ordering
/// invariant to maintain. A not-ready result carries no source: there is nothing safe to stamp.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CaptureReadiness {
    pub ready: bool,
    /// The producer identity observed with this readiness result; `None` when not ready.
    pub source: Option<CaptureSource>,
}

impl CaptureReadiness {
    pub fn ready(source: CaptureSource) -> Self {
        Self {
            ready: true,
            source: Some(source),
        }
    }

    pub const fn not_ready() -> Self {
        Self {
            ready: false,
            source: None,
        }
    }
}

/// One durable capture transport for one data plane.
pub trait CaptureSession: Send + Sync {
    /// Whether the producer can serve the durable stream right now, and the identity that must be
    /// stamped onto every batch this session commits.
    ///
    /// The producer identity is returned here, with the readiness observation that established it,
    /// rather than through a separate accessor. A producer that advertises no usable identity is
    /// not consumable and must not be replaced with a synthetic one.
    fn readiness(&self) -> SessionFuture<'_, CaptureReadiness>;

    /// Open the durable stream at `epoch`/`after`.
    ///
    /// `epoch == None` means Core has no committed epoch for this source yet and asks the producer
    /// to serve its current one; Core never guesses a sequence in that case.
    fn open(
        &self,
        epoch: Option<String>,
        after: u64,
        max_batch_events: u32,
    ) -> SessionFuture<'_, CaptureStream>;
}
