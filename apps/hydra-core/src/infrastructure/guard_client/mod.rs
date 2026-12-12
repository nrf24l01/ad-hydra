//! Guard data-plane adapter (milestone M2).
//!
//! This is the Core-side twin of the neutral [`crate::infrastructure::capture_consumer`]
//! machinery: it speaks the `hydra.guard.v1` contract over the Guard's protected Unix socket,
//! applies its own scoped service snapshot, and reports honest status. It never imports `hydra-guard`,
//! never writes Guard state, and never fabricates an "applied" revision: an absent Guard is
//! reported as *not installed*, and a Guard that rejects a snapshot leaves its previous applied
//! revision in place.
//!
//! Dependency direction preserved: Core → wire only. The `hydra.guard.v1` client types come from
//! `hydra-wire`, exactly like the proxy client types.

use anyhow::{Context, ensure};
use hydra_domain::{BackendKind, ServiceSnapshot};
use hydra_wire::hydra::guard::v1 as guard;
use hydra_wire::v1;
use hyper_util::rt::TokioIo;
use std::{
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::net::UnixStream;
use tonic::{
    Request,
    transport::{Channel, Endpoint},
};
use tower::service_fn;

pub mod body;
pub(crate) mod programs;

/// Connect to the Guard UDS. Failure is a normal "not installed" condition, never a control-plane
/// failure: the caller decides whether to retry.
pub async fn connect(socket: &Path) -> anyhow::Result<Channel> {
    let path = socket.to_path_buf();
    Endpoint::from_static("http://[::]:50052")
        .connect_timeout(Duration::from_secs(2))
        .connect_with_connector(service_fn(move |_| {
            let path = path.clone();
            async move { UnixStream::connect(path).await.map(TokioIo::new) }
        }))
        .await
        .context("connect to Guard UDS")
}

fn request<T>(value: T) -> Request<T> {
    let mut request = Request::new(value);
    request.set_timeout(Duration::from_secs(3));
    request
}

/// Live Guard status. This is the only source of truth for the Guard's applied revision; a Core
/// desired revision is never reported as applied on the Guard's behalf.
pub async fn status(channel: Channel) -> anyhow::Result<guard::GuardStatus> {
    Ok(
        guard::guard_control_client::GuardControlClient::new(channel)
            .get_status(request(guard::GuardStatusRequest {}))
            .await?
            .into_inner(),
    )
}

/// The Guard request Core actually sends: only guard-backed services, with the revision preserved.
///
/// This is the mirror image of the old `proxy_request` scoping (see git history): a proxy service
/// is *excluded* so a Guard never observes a service it does not own, and the shared revision
/// names the snapshot the Guard acknowledges.
pub fn guard_request(snapshot: &ServiceSnapshot) -> v1::ApplyServiceSnapshotRequest {
    let owned = crate::infrastructure::backends::snapshot_for(snapshot, BackendKind::Guard);
    v1::ApplyServiceSnapshotRequest::from(&owned)
}

/// Apply the desired snapshot's guard-scoped services. An empty guard scope is a valid "apply
/// nothing" request (for example the last guard service was removed) and still names the revision
/// so the Guard can record that it applied it.
pub async fn apply_services(
    channel: Channel,
    snapshot: &ServiceSnapshot,
    actor: v1::Actor,
    request_id: String,
) -> anyhow::Result<v1::ApplyResult> {
    let mut wire = guard_request(snapshot);
    wire.request_id = request_id;
    wire.actor = Some(actor);
    Ok(
        guard::guard_control_client::GuardControlClient::new(channel)
            .apply_service_snapshot(request(wire))
            .await?
            .into_inner(),
    )
}

/// Apply the guard-scoped rule snapshot. Rules compile on the Guard against its
/// applied service scope; a rule naming a non-guard service never leaves Core
/// (`backends::rules_for` partitions by backend).
pub async fn apply_rule_snapshot(
    channel: Channel,
    rules: &hydra_domain::RuleSnapshot,
    services: &ServiceSnapshot,
    actor: v1::Actor,
    request_id: String,
) -> anyhow::Result<v1::ApplyResult> {
    let scoped = crate::infrastructure::backends::rules_for(rules, services, BackendKind::Guard);
    let mut wire = v1::ApplyRuleSnapshotRequest::from(&scoped);
    wire.request_id = request_id;
    wire.actor = Some(actor);
    Ok(
        guard::guard_control_client::GuardControlClient::new(channel)
            .apply_rule_snapshot(request(wire))
            .await?
            .into_inner(),
    )
}

/// Apply a validated mirror snapshot. Core owns the revision and actor; the Guard revalidates
/// against its own allowlist before applying.
pub async fn apply_mirror(
    channel: Channel,
    revision: u64,
    snapshot: hydra_domain::mirroring::MirrorSnapshot,
    actor: v1::Actor,
    request_id: String,
) -> anyhow::Result<v1::ApplyResult> {
    ensure!(revision >= 1, "mirror revision must be at least 1");
    ensure!(
        snapshot.revision == revision,
        "mirror snapshot revision disagrees with the request"
    );
    let wire = guard::MirrorApplyRequest {
        revision,
        request_id,
        actor: Some(actor),
        snapshot: Some(hydra_wire::mirror::snapshot_to_wire(&snapshot)),
    };
    Ok(
        guard::guard_control_client::GuardControlClient::new(channel)
            .apply_mirror_snapshot(request(wire))
            .await?
            .into_inner(),
    )
}

/// Bounded applied mirror status from the Guard (counters only, never payload).
pub async fn mirror_status(channel: Channel) -> anyhow::Result<guard::MirrorStatus> {
    Ok(
        guard::guard_control_client::GuardControlClient::new(channel)
            .get_mirror_status(request(guard::MirrorStatusRequest {}))
            .await?
            .into_inner(),
    )
}

/// Real durable-capture ACK for a Guard source. Advances the Guard spool floor only after Core's
/// SQLite transaction committed (the caller guarantees the ordering).
pub struct GuardCaptureAck {
    channel: Channel,
    actor: v1::Actor,
}

impl GuardCaptureAck {
    pub fn new(channel: Channel) -> Self {
        Self {
            channel,
            actor: crate::infrastructure::capture_consumer::system_actor(),
        }
    }
}

impl crate::infrastructure::capture_consumer::capture::CaptureAck for GuardCaptureAck {
    fn ack(
        &self,
        epoch: String,
        through_sequence: u64,
    ) -> crate::infrastructure::capture_consumer::capture::AckFuture<'_> {
        Box::pin(async move {
            let reply = guard::guard_control_client::GuardControlClient::new(self.channel.clone())
                .ack_capture(request(v1::AckCaptureRequest {
                    proxy_epoch_id: epoch,
                    through_sequence,
                    actor: Some(self.actor.clone()),
                    request_id: uuid::Uuid::new_v4().to_string(),
                }))
                .await?
                .into_inner();
            anyhow::ensure!(
                reply.acknowledged_through >= through_sequence || through_sequence == 0,
                "guard capture ack floor regressed below the committed sequence"
            );
            Ok(())
        })
    }
}

/// A resolved Guard source: the live status the consumer and the status UI both need.
#[derive(Clone, Debug)]
pub struct GuardSource {
    pub status: guard::GuardStatus,
}

/// Describe a reachable Guard. Returns `Ok(None)` when the socket is simply absent, which is the
/// honest "not installed" state and never a fabricated connected backend.
pub async fn probe(socket: &Path) -> anyhow::Result<Option<GuardSource>> {
    if tokio::fs::metadata(socket).await.is_err() {
        return Ok(None);
    }
    let channel = connect(socket).await?;
    let status = status(channel).await?;
    Ok(Some(GuardSource { status }))
}

/// The Guard socket path is configuration, not a constant: the default is the deployment
/// convention, and a test may pass its own temporary path.
pub fn default_socket() -> PathBuf {
    PathBuf::from("/run/hydra-guard/guard.sock")
}

pub mod reconcile;
pub mod session;

#[cfg(test)]
mod session_tests;

#[cfg(test)]
mod tests;
