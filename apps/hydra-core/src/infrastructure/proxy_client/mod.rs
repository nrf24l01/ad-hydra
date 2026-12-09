pub mod body;
pub mod capture;
pub mod critical;
pub mod session;
use anyhow::{Context, ensure};
use hydra_domain::ServiceSnapshot;
use hydra_wire::v1::{
    self, proxy_control_client::ProxyControlClient, proxy_telemetry_client::ProxyTelemetryClient,
};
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

pub async fn connect(socket: &Path) -> anyhow::Result<Channel> {
    let path = socket.to_path_buf();
    Endpoint::from_static("http://[::]:50051")
        .connect_timeout(Duration::from_secs(2))
        .connect_with_connector(service_fn(move |_| {
            let path = path.clone();
            async move { UnixStream::connect(path).await.map(TokioIo::new) }
        }))
        .await
        .context("connect to Proxy UDS")
}
fn request<T>(value: T) -> Request<T> {
    let mut request = Request::new(value);
    request.set_timeout(Duration::from_secs(3));
    request
}
pub async fn status(channel: Channel) -> anyhow::Result<v1::ProxyStatus> {
    Ok(ProxyControlClient::new(channel)
        .get_status(request(v1::GetStatusRequest {}))
        .await?
        .into_inner())
}
/// The request Core actually sends to `hydra-proxy`.
///
/// Only proxy-backed services and proxy-scoped rules are converted. A Guard service has no proxy
/// listener/upstream, so sending it would make a pre-M1 Proxy reject the whole snapshot with
/// `invalid numeric listen endpoint`, and it would persist Guard configuration into the Proxy's
/// last-known-good file that an older Proxy cannot parse on rollback. The revision is preserved so
/// the acknowledgement still names the snapshot it applied.
pub(crate) fn proxy_request(
    services: &ServiceSnapshot,
    rules: &hydra_domain::RuleSnapshot,
) -> (
    v1::ApplyServiceSnapshotRequest,
    v1::ApplyRuleSnapshotRequest,
) {
    use crate::infrastructure::backends;
    let owned = backends::snapshot_for(services, hydra_domain::BackendKind::Proxy);
    let scoped = backends::rules_for(rules, services, hydra_domain::BackendKind::Proxy);
    (
        v1::ApplyServiceSnapshotRequest::from(&owned),
        v1::ApplyRuleSnapshotRequest::from(&scoped),
    )
}

pub async fn apply(
    channel: Channel,
    snapshot: &ServiceSnapshot,
    actor: v1::Actor,
    request_id: String,
) -> anyhow::Result<v1::ApplyResult> {
    // The CLI path has no rule set, so only the service half needs scoping.
    let (mut r, _) = proxy_request(snapshot, &hydra_domain::RuleSnapshot::default());
    r.request_id = request_id;
    r.actor = Some(actor);
    Ok(ProxyControlClient::new(channel)
        .apply_service_snapshot(request(r))
        .await?
        .into_inner())
}
pub async fn events(channel: Channel) -> anyhow::Result<tonic::Streaming<v1::EventBatch>> {
    // The lifecycle/legacy stream stays on protocol version 0 on purpose: the
    // Proxy answers a capture-capable subscriber with the durable spool stream
    // *instead of* the live broadcast, so claiming version 1 here would silently
    // drop `flow_opened`/`flow_closed`/`rule_hit`. Capture is consumed by
    // `capture::CaptureConsumer` on its own version-1 stream.
    Ok(ProxyTelemetryClient::new(channel)
        .stream_telemetry(v1::StreamTelemetryRequest {
            max_events_per_batch: 64,
            ..Default::default()
        })
        .await?
        .into_inner())
}

/// Real durable-capture ACK: advances the Proxy spool floor only after Core's
/// SQLite transaction committed (the caller guarantees the ordering).
pub struct ProxyCaptureAck {
    channel: Channel,
    actor: v1::Actor,
}

impl ProxyCaptureAck {
    pub fn new(channel: Channel) -> Self {
        Self {
            channel,
            actor: system_actor(),
        }
    }
}

impl capture::CaptureAck for ProxyCaptureAck {
    fn ack(&self, epoch: String, through_sequence: u64) -> capture::AckFuture<'_> {
        Box::pin(async move {
            let reply = ProxyControlClient::new(self.channel.clone())
                .ack_capture(request(v1::AckCaptureRequest {
                    proxy_epoch_id: epoch,
                    through_sequence,
                    actor: Some(self.actor.clone()),
                    request_id: uuid::Uuid::new_v4().to_string(),
                }))
                .await?
                .into_inner();
            // A floor below the request means the spool trimmed differently; it
            // is not data loss, but a foreign epoch is a real inconsistency.
            anyhow::ensure!(
                reply.acknowledged_through >= through_sequence || through_sequence == 0,
                "capture ack floor regressed below the committed sequence"
            );
            Ok(())
        })
    }
}
pub async fn load_snapshot(path: &Path) -> anyhow::Result<ServiceSnapshot> {
    ensure!(
        tokio::fs::metadata(path).await?.len() <= 256 * 1024,
        "snapshot exceeds 256 KiB"
    );
    let snapshot: ServiceSnapshot = serde_json::from_slice(&tokio::fs::read(path).await?)?;
    snapshot.validate().map_err(anyhow::Error::msg)?;
    Ok(snapshot)
}
pub async fn reconcile(
    socket: PathBuf,
    mut history_policy: tokio::sync::watch::Receiver<(u64, i32)>,
    view: crate::api::SharedView,
    shutdown: tokio_util::sync::CancellationToken,
    control: crate::modules::services::Control,
    traffic: crate::modules::traffic::Traffic,
    flags: crate::modules::flags::Flags,
) {
    loop {
        let result = session(
            &socket,
            &view,
            &shutdown,
            &control,
            &traffic,
            &flags,
            &mut history_policy,
        )
        .await;
        view.write().await.connected = false;
        if let Err(error) = result {
            tracing::warn!(%error,"proxy disconnected; retrying");
        }
        tokio::select! {_=shutdown.cancelled()=>break,_=tokio::time::sleep(Duration::from_secs(1))=>{}}
    }
}

/// Spawn the durable capture consumer beside the control/telemetry session.
///
/// It is a separate stream and a separate task on purpose: capture delivery must
/// never block, or be blocked by, control-plane reconciliation. It resumes from
/// Core's committed cursor and only ACKs a batch after that batch's SQLite
/// transaction committed.
///
/// The transport is injected (`ProxyCaptureSession`), exactly like the ACK: the
/// shared consumer never names a data-plane gRPC client, so a Guard socket cannot
/// be opened with the Proxy contract.
pub fn spawn_capture_consumer(
    socket: PathBuf,
    traffic: crate::modules::traffic::Traffic,
    shutdown: tokio_util::sync::CancellationToken,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            if shutdown.is_cancelled() {
                return;
            }
            // Reconnect creates a fresh channel, so a rotated Proxy socket is
            // picked up with the same version-1 request and committed cursor.
            match connect(&socket).await {
                Ok(channel) => {
                    let consumer = capture::CaptureConsumer::new(
                        traffic.clone(),
                        std::sync::Arc::new(session::ProxyCaptureSession::new(socket.clone())),
                        std::sync::Arc::new(ProxyCaptureAck::new(channel)),
                        shutdown.clone(),
                        capture::ConsumerConfig::default(),
                    );
                    // `run` supervises its own reconnects and returns only on
                    // shutdown; returning early means the socket is gone.
                    consumer.run().await;
                }
                Err(error) => {
                    tracing::debug!(%error, "capture consumer connect failed; retrying");
                    tokio::select! {
                        _ = shutdown.cancelled() => return,
                        _ = tokio::time::sleep(Duration::from_secs(1)) => {}
                    }
                }
            }
        }
    })
}
async fn sync(channel: Channel, control: &crate::modules::services::Control) -> anyhow::Result<()> {
    let desired = control.desired().await?;
    let result = apply_config(channel, &desired.services, &desired.rules).await?;
    let error = if result.applied {
        None
    } else {
        Some(result.error_message)
    };
    control
        .mark_services(desired.services.revision, error.clone())
        .await?;
    control.mark_rules(desired.rules.revision, error).await?;
    Ok(())
}
async fn session(
    socket: &Path,
    view: &crate::api::SharedView,
    shutdown: &tokio_util::sync::CancellationToken,
    control: &crate::modules::services::Control,
    traffic: &crate::modules::traffic::Traffic,
    flags: &crate::modules::flags::Flags,
    history_policy: &mut tokio::sync::watch::Receiver<(u64, i32)>,
) -> anyhow::Result<()> {
    let channel = connect(socket).await?;
    let (history_bytes, compression_level) = *history_policy.borrow_and_update();
    configure_history(channel.clone(), history_bytes, compression_level).await?;
    sync(channel.clone(), control).await?;
    let mut stream = events(channel.clone()).await?;
    let mut critical =
        hydra_wire::v1::proxy_telemetry_client::ProxyTelemetryClient::new(channel.clone())
            .stream_critical(v1::StreamCriticalRequest::default())
            .await?
            .into_inner();
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    loop {
        tokio::select! {
            _=shutdown.cancelled()=>return Ok(()),
            changed=history_policy.changed()=>{changed.context("history policy closed")?;let (bytes,level)=*history_policy.borrow_and_update();configure_history(channel.clone(),bytes,level).await?;},
            _=control.changed.notified()=>sync(channel.clone(),control).await?,
            _=tick.tick()=>{
                let status=status(channel.clone()).await?;
                let (history_bytes,compression_level)=*history_policy.borrow();
                if status.history_per_service_bytes!=history_bytes || (status.history_compression_level > 0 && status.history_compression_level!=compression_level) { configure_history(channel.clone(),history_bytes,compression_level).await?; }
                control.observe_counters(status.proxy_epoch_id.clone(),status.rule_hit_counts.clone()).await?;
                let desired=control.desired().await?;
                if status.applied_services_revision!=desired.services.revision || status.applied_rules_revision!=desired.rules.revision {
                    sync(channel.clone(),control).await?;
                }
                let mut current=view.write().await;let events=current.events_received;let indexing_dropped=current.indexing_dropped;
                *current=crate::api::ProxyView::from_status(status);current.events_received=events;current.indexing_dropped=indexing_dropped;
            },
            next=critical.message()=>{
                let batch=next?.context("critical stream closed")?;
                critical::commit(flags,traffic,&batch).await?;
                let through_sequence=batch.first_sequence+batch.events.len() as u64-1;
                hydra_wire::v1::proxy_telemetry_client::ProxyTelemetryClient::new(channel.clone()).ack_critical(v1::AckCriticalRequest{proxy_epoch_id:batch.proxy_epoch_id,through_sequence}).await?;
            },
            next=stream.message()=>{
                let batch=next?.context("telemetry stream closed")?;
                view.write().await.events_received+=batch.events.len() as u64;
                match traffic.ingest(batch.clone()).await {
                    Ok(result) if result.rejected>0 => {
                        // Per-event poison is committed with the batch: it is counted,
                        // never retried and never allowed to wedge the stream.
                        let mut v=view.write().await;let old=v.indexing_dropped;v.indexing_dropped=v.indexing_dropped.saturating_add(result.rejected as u64);
                        if old==0 || old/1000!=v.indexing_dropped/1000 {tracing::warn!(rejected=result.rejected,dropped=v.indexing_dropped,"traffic events rejected as poison; normal telemetry lost");}
                    }
                    Ok(_)=>{}
                    Err(error)=>{
                        let mut v=view.write().await;let old=v.indexing_dropped;v.indexing_dropped=v.indexing_dropped.saturating_add(batch.events.len() as u64);
                        if old==0 || old/1000!=v.indexing_dropped/1000 {tracing::warn!(%error,dropped=v.indexing_dropped,"traffic indexing failed; normal telemetry lost");}
                    }
                }

            },
        }
    }
}
pub fn system_actor() -> v1::Actor {
    v1::Actor {
        r#type: 2,
        username: "hydra-core".into(),
        ..Default::default()
    }
}

pub async fn apply_config(
    channel: Channel,
    services: &ServiceSnapshot,
    rules: &hydra_domain::RuleSnapshot,
) -> anyhow::Result<v1::ApplyResult> {
    let id = uuid::Uuid::new_v4().to_string();
    // One choke point: every Proxy request is built here, so Guard configuration can never leak
    // into a Proxy snapshot or a Proxy last-known-good file.
    let (mut services, mut rules) = proxy_request(services, rules);
    services.request_id = id.clone();
    services.actor = Some(system_actor());
    rules.request_id = id;
    rules.actor = services.actor.clone();
    Ok(ProxyControlClient::new(channel)
        .apply_config_snapshot(request(v1::ApplyConfigSnapshotRequest {
            services: Some(services),
            rules: Some(rules),
        }))
        .await?
        .into_inner())
}

async fn configure_history(
    channel: Channel,
    bytes: u64,
    compression_level: i32,
) -> anyhow::Result<()> {
    let response = ProxyControlClient::new(channel)
        .configure_history(request(v1::ConfigureHistoryRequest {
            per_service_bytes: bytes,
            compression_level,
            actor: Some(system_actor()),
            request_id: uuid::Uuid::new_v4().to_string(),
        }))
        .await?
        .into_inner();
    ensure!(
        response.per_service_bytes == bytes,
        "proxy history policy was not applied"
    );
    ensure!(
        response.compression_level == 0 || response.compression_level == compression_level,
        "proxy history compression level was not applied"
    );
    Ok(())
}

#[cfg(test)]
mod proxy_request_tests;
