//! Guard-backed capture session: `hydra.guard.v1` durable transport.
//!
//! The Guard exposes the same canonical `StreamTelemetryRequest`/`EventBatch` shapes on its own
//! service, so only the client (and the readiness source) differs from the Proxy adapter. Readiness
//! comes from the Guard's own capture status — a non-empty spool epoch and a non-halted spool. The
//! Guard has no `capture_protocol_version` field, and none is invented here.

use super::{connect, request};
use crate::infrastructure::capture_session::{
    CAPTURE_PROTOCOL_VERSION, CaptureReadiness, CaptureSession, CaptureStream, SessionFuture,
};
use crate::modules::traffic::CaptureSource;
use hydra_wire::hydra::guard::v1 as guard;
use hydra_wire::v1;
use std::path::PathBuf;

/// Guard readiness and source identity from the Guard's own status contract.
///
/// A Guard without a constructed spool (`capture == None`), without an epoch, or with a halted
/// spool cannot serve the durable stream; Core waits instead of consuming a partial/lossy view.
///
/// A ready Guard must also advertise its instance identity: ADR-041 §7.3 requires every reference
/// to carry backend instance identity, so a ready status with an empty `instance_id` is a contract
/// violation, not a producer that may be stamped with a placeholder. It is reported as an error
/// (visible at WARN once per failure streak) and no stream is opened.
pub fn readiness(status: &guard::GuardStatus) -> anyhow::Result<CaptureReadiness> {
    let capture_ready = status
        .capture
        .as_ref()
        .is_some_and(|capture| !capture.spool_epoch_id.is_empty() && !capture.halted);
    if !capture_ready {
        return Ok(CaptureReadiness::not_ready());
    }
    anyhow::ensure!(
        !status.instance_id.is_empty(),
        "Guard advertised capture readiness without a backend instance id"
    );
    Ok(CaptureReadiness::ready(CaptureSource::guard(
        bounded_instance_id(&status.instance_id),
    )))
}

/// The instance id is identity metadata, not a credential; bound it to the same 128 characters
/// `backends::record_applied` persists, so a malformed producer cannot grow the stored value.
const MAX_INSTANCE_ID_CHARS: usize = 128;

fn bounded_instance_id(instance_id: &str) -> String {
    instance_id.chars().take(MAX_INSTANCE_ID_CHARS).collect()
}

/// Durable capture transport for `hydra-guard`.
pub struct GuardCaptureSession {
    socket: PathBuf,
}

impl GuardCaptureSession {
    pub fn new(socket: PathBuf) -> Self {
        Self { socket }
    }
}

impl CaptureSession for GuardCaptureSession {
    fn readiness(&self) -> SessionFuture<'_, CaptureReadiness> {
        Box::pin(async move {
            let channel = connect(&self.socket).await?;
            let status = super::status(channel).await?;
            readiness(&status)
        })
    }

    fn open(
        &self,
        epoch: Option<String>,
        after: u64,
        max_batch_events: u32,
    ) -> SessionFuture<'_, CaptureStream> {
        Box::pin(async move {
            let channel = connect(&self.socket).await?;
            let stream = guard::guard_telemetry_client::GuardTelemetryClient::new(channel)
                .stream_telemetry(request(v1::StreamTelemetryRequest {
                    max_events_per_batch: max_batch_events,
                    capture_protocol_version: CAPTURE_PROTOCOL_VERSION,
                    spool_epoch_id: epoch.unwrap_or_default(),
                    after_sequence: after,
                }))
                .await?
                .into_inner();
            Ok(Box::pin(stream) as CaptureStream)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn status(epoch: &str, halted: bool) -> guard::GuardStatus {
        guard::GuardStatus {
            instance_id: "guard-instance".into(),
            capture: Some(guard::GuardCaptureStatus {
                spool_epoch_id: epoch.into(),
                halted,
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    /// Guard readiness must come from the Guard capture status (epoch + halt), never from the
    /// Proxy's `capture_protocol_version` — a field the Guard contract does not have.
    #[test]
    fn guard_readiness_uses_capture_status_not_proxy_version() {
        assert!(
            !readiness(&guard::GuardStatus::default()).unwrap().ready,
            "a Guard without a capture status is not ready"
        );
        assert!(
            !readiness(&status("", false)).unwrap().ready,
            "an empty spool epoch cannot serve a durable stream"
        );
        assert!(
            !readiness(&status("e2e", true)).unwrap().ready,
            "a halted spool must not be consumed"
        );
        assert!(
            readiness(&status("e2e", false)).unwrap().ready,
            "an epoch plus a non-halted spool is ready"
        );
    }

    /// The identity the Guard advertises on its status is the identity the session hands to the
    /// consumer, so the durable `capture_source` can name the producer (ADR-041 §7.3).
    #[test]
    fn guard_readiness_carries_the_advertised_instance() {
        let ready = readiness(&status("e2e", false)).unwrap();
        assert!(ready.ready);
        let source = ready.source.expect("a ready Guard has a source");
        assert_eq!(
            source.kind,
            crate::modules::traffic::CaptureSourceKind::Guard
        );
        assert_eq!(source.as_str(), "guard");
        assert_eq!(source.instance_id, "guard-instance");

        // Not-ready results carry no source at all, so there is nothing to stamp.
        assert_eq!(readiness(&status("e2e", true)).unwrap().source, None);
        assert_eq!(
            readiness(&guard::GuardStatus::default()).unwrap().source,
            None
        );
    }

    /// A ready Guard that advertises no instance id violates the identity contract. Core fails the
    /// session instead of inventing a placeholder or committing unattributed rows.
    #[test]
    fn guard_readiness_rejects_an_empty_advertised_instance() {
        let mut empty = status("e2e", false);
        empty.instance_id.clear();
        let error = readiness(&empty).unwrap_err();
        assert!(
            error.to_string().contains("instance id"),
            "the error names the missing identity: {error}"
        );
    }

    /// The stored value is bounded to the same 128 characters `record_applied` persists.
    #[test]
    fn guard_readiness_bounds_the_advertised_instance() {
        let mut long = status("e2e", false);
        long.instance_id = "i".repeat(200);
        let source = readiness(&long).unwrap().source.expect("a ready Guard");
        assert_eq!(source.instance_id.chars().count(), 128);
        assert_eq!(source.instance_id, "i".repeat(128));
    }
}
