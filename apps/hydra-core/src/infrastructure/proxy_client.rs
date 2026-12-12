//! Thin remaining adapter over the neutral capture-consumer machinery.
//!
//! The plane-neutral consumer machinery lives in [`crate::infrastructure::capture_consumer`].
//! This shim keeps only what still has callers: the UDS channel dialer, the diagnostics body
//! fetch re-export, and the offline CLI apply path. Every remaining consumer of the dialer is
//! slated for removal with the proxy surface (see `DECISIONS.md` for this delivery).

pub use crate::infrastructure::capture_consumer::{body, connect, system_actor};
use anyhow::ensure;
use hydra_domain::ServiceSnapshot;
use hydra_wire::v1::{self, proxy_control_client::ProxyControlClient};
use std::{path::Path, time::Duration};
use tonic::{Request, transport::Channel};

fn request<T>(value: T) -> Request<T> {
    let mut request = Request::new(value);
    request.set_timeout(Duration::from_secs(3));
    request
}

pub async fn apply(
    channel: Channel,
    snapshot: &ServiceSnapshot,
    actor: v1::Actor,
    request_id: String,
) -> anyhow::Result<v1::ApplyResult> {
    // The CLI path has no rule set, so only the service half needs scoping.
    let owned =
        crate::infrastructure::backends::snapshot_for(snapshot, hydra_domain::BackendKind::Proxy);
    let mut r = v1::ApplyServiceSnapshotRequest::from(&owned);
    r.request_id = request_id;
    r.actor = Some(actor);
    Ok(ProxyControlClient::new(channel)
        .apply_service_snapshot(request(r))
        .await?
        .into_inner())
}

/// Load and validate a snapshot file (plane-neutral; kept for the CLI apply path).
pub async fn load_snapshot(path: &Path) -> anyhow::Result<ServiceSnapshot> {
    ensure!(
        tokio::fs::metadata(path).await?.len() <= 256 * 1024,
        "snapshot exceeds 256 KiB"
    );
    let snapshot: ServiceSnapshot = serde_json::from_slice(&tokio::fs::read(path).await?)?;
    snapshot.validate().map_err(anyhow::Error::msg)?;
    Ok(snapshot)
}
