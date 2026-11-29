use crate::{
    config::Limits,
    inspection::domain_value,
    telemetry::{Flow, Telemetry},
    transport::{RelayBase, RelayTransport},
};
use hydra_domain::{Action, Service};
use hydra_protocol_sdk::Direction;
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Instant,
};
use tokio::{net::UdpSocket, sync::watch, task::JoinSet};
use tokio_util::sync::CancellationToken;
#[cfg(test)]
#[path = "udp_tests.rs"]
mod tests;
/// Decoder values go in first: host-owned network metadata, the datagram size and
/// the raw window are inserted last so a decoder cannot shadow them.
fn merged_datagram_fields(
    mut decoder: std::collections::BTreeMap<String, hydra_domain::FieldValue>,
    network: std::collections::BTreeMap<String, hydra_domain::FieldValue>,
    size: usize,
    bytes: &[u8],
) -> std::collections::BTreeMap<String, hydra_domain::FieldValue> {
    decoder.extend(network);
    decoder.insert(
        "packet.size".into(),
        hydra_domain::FieldValue::Uint(size as u64),
    );
    decoder.insert(
        "stream.text".into(),
        hydra_domain::FieldValue::String(String::from_utf8_lossy(bytes).into_owned()),
    );
    decoder
}
struct Session {
    socket: Arc<UdpSocket>,
    context: Arc<Context>,
    task: tokio::task::AbortHandle,
}
impl Drop for Session {
    fn drop(&mut self) {
        self.task.abort();
    }
}
struct Context {
    base: RelayBase,
    flow: Flow,
    last: AtomicU64,
    start: Instant,
    /// One datagram is one message; the pipeline never concatenates datagrams.
    capture: Option<Arc<crate::inspection::capture::relay::FlowCapture>>,
}
impl RelayTransport for Context {
    fn base(&self) -> &RelayBase {
        &self.base
    }
}
impl std::ops::Deref for Context {
    type Target = RelayBase;
    fn deref(&self) -> &Self::Target {
        &self.base
    }
}
impl Context {
    fn activity(&self) {
        self.last
            .store(self.start.elapsed().as_millis() as u64, Ordering::Relaxed);
    }
    fn inspection_fields(
        &self,
        direction: &str,
        bytes: &[u8],
        decoded: std::collections::BTreeMap<String, hydra_domain::FieldValue>,
    ) -> std::collections::BTreeMap<String, hydra_domain::FieldValue> {
        let mut fields = self.base.inspected_fields(direction, decoded, bytes.len());
        fields.insert(
            "stream.text".into(),
            hydra_domain::FieldValue::String(String::from_utf8_lossy(bytes).into_owned()),
        );
        fields
    }
    /// Capture one observed datagram as one message.
    ///
    /// Called with the bytes **as they arrived on the socket**, before any
    /// forwarding/flag-substitution rewrite, so the stored artifact is what
    /// actually crossed the wire — the same contract TCP capture follows.
    /// One datagram is one message in its direction; datagrams are never
    /// concatenated.
    fn capture_datagram(&self, direction: Direction, bytes: &[u8]) {
        let Some(capture) = &self.capture else {
            return;
        };
        capture.on_datagram(
            match direction {
                Direction::ClientToServer => {
                    hydra_domain::capture::CaptureDirection::ClientToServer
                }
                Direction::ServerToClient => {
                    hydra_domain::capture::CaptureDirection::ServerToClient
                }
            },
            bytes,
        );
    }
    fn inspect(&self, direction: Direction, bytes: &[u8]) -> bool {
        // Retain observed bytes before enforcement, matching TCP history.
        self.flow.record_history(direction, bytes);
        let size_fields = self
            .flow
            .body_sizes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .datagram(direction, bytes.len());
        let mut live_fields = self.network_fields(if direction == Direction::ClientToServer {
            "client_to_server"
        } else {
            "server_to_client"
        });
        live_fields.extend(size_fields);
        if matches!(
            self.telemetry
                .evaluate_stream_sizes(&self.config, &self.flow.id, &live_fields),
            Some(Action::DropDatagram)
        ) {
            self.telemetry
                .drop_udp(&self.telemetry.budget(&self.config));
            return true;
        }
        self.flow.scan(direction, bytes);
        let mut decoder = self.decoder.lock().unwrap_or_else(|e| e.into_inner());
        let result = match decoder.as_mut() {
            Some(d) if d.is_stream_decoder() => Some(d.feed_datagram(direction, bytes)),
            _ => None,
        };
        if matches!(result, Some(Err(_))) {
            *decoder = None;
            self.telemetry.decoder_error(
                &self.config.id,
                &self.flow.id,
                "protocol_decoder_disabled",
            );
        }
        drop(decoder);
        let mut evaluated = false;
        if let Some(Ok(messages)) = result {
            for mut message in messages {
                self.flow
                    .body_sizes
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .annotate(&mut message, "datagram");
                evaluated = true;
                let decoded = message
                    .fields
                    .iter()
                    .map(|(k, v)| (k.clone(), domain_value(v)))
                    .collect();
                let fields = self.inspection_fields(
                    if direction == Direction::ClientToServer {
                        "client_to_server"
                    } else {
                        "server_to_client"
                    },
                    bytes,
                    decoded,
                );
                let raw_payload = message.protocol == "raw";
                let message_id = if raw_payload {
                    String::new()
                } else {
                    self.telemetry
                        .message(&self.config.id, &self.flow.id, message, bytes.len())
                };
                if !raw_payload {
                    self.flow.reported_message.store(true, Ordering::Relaxed);
                }
                let action = self.telemetry.evaluate(
                    &self.config,
                    &self.flow.id,
                    &fields,
                    false,
                    &message_id,
                );
                if matches!(action, Some(Action::DropDatagram)) {
                    self.telemetry
                        .drop_udp(&self.telemetry.budget(&self.config));
                    return true;
                }
            }
        }
        if !evaluated
            && matches!(
                self.telemetry.evaluate(
                    &self.config,
                    &self.flow.id,
                    &merged_datagram_fields(
                        // The fallback still has complete datagram byte metadata,
                        // even when a stateful decoder emits no parsed message.
                        live_fields,
                        Default::default(),
                        bytes.len(),
                        bytes,
                    ),
                    false,
                    ""
                ),
                Some(Action::DropDatagram)
            )
        {
            self.telemetry
                .drop_udp(&self.telemetry.budget(&self.config));
            return true;
        }
        false
    }
}
pub async fn listen(
    listener: Arc<UdpSocket>,
    mut service: watch::Receiver<Option<Service>>,
    limits: Limits,
    telemetry: Arc<Telemetry>,
    shutdown: CancellationToken,
) {
    if listener.writable().await.is_err() {
        return;
    }
    let start = Instant::now();
    let mut sessions: HashMap<SocketAddr, Session> = HashMap::new();
    let mut replies = JoinSet::new();
    // One extra byte detects oversized datagrams instead of forwarding a truncated prefix.
    let mut buf = vec![0u8; 65536];
    let mut tick = tokio::time::interval(limits.udp_idle().min(std::time::Duration::from_secs(1)));
    loop {
        tokio::select! {
         biased;
         _=shutdown.cancelled()=>break,
         changed=service.changed()=>{sessions.clear();if changed.is_err()||service.borrow().is_none(){break}},
         _=tick.tick()=>{let now=start.elapsed().as_millis() as u64;sessions.retain(|_,s|!s.task.is_finished()&&now.saturating_sub(s.context.last.load(Ordering::Relaxed))<s.context.flow.protection.as_ref().map_or(limits.udp_idle_ms,|l|l.0.idle(limits.udp_idle_ms)));},
         _=replies.join_next(),if !replies.is_empty()=>{},
         received=listener.recv_from(&mut buf)=>{
          let(n,client)=match received{Ok(v)=>v,Err(error)=>{tracing::warn!(%error,"UDP receive failed");continue}};
          let Some(config)=service.borrow().clone()else{break};
          let budget=telemetry.budget(&config);
          if !budget.transfer(n,true){telemetry.drop_udp(&budget);continue}
          if n>65535{telemetry.drop_udp(&budget);continue}
          if let std::collections::hash_map::Entry::Vacant(entry)=sessions.entry(client){
           let Some(config)=service.borrow().clone()else{break};
           let Ok(permit)=telemetry.permits.clone().try_acquire_owned()else{budget.reject();telemetry.rejected.fetch_add(1,Ordering::Relaxed);telemetry.drop_udp(&budget);continue};
           let Some(lease)=budget.admit(false)else{telemetry.rejected.fetch_add(1,Ordering::Relaxed);telemetry.drop_udp(&budget);continue};
           let bind=if config.effective_upstream().is_ipv4(){"0.0.0.0:0"}else{"[::]:0"};
           let socket=match UdpSocket::bind(bind).await{Ok(s)=>Arc::new(s),Err(_)=>{telemetry.drop_udp(&budget);continue}};
           if socket.connect(config.effective_upstream()).await.is_err()||socket.writable().await.is_err(){telemetry.drop_udp(&budget);continue}
           let mut flow=telemetry.open(&config,client,permit);
           flow.protection=Some(lease);
           let decoder=telemetry.protocols.read().unwrap_or_else(|e|e.into_inner()).as_ref().and_then(|p|match p.session(&config.id,&config.protocol_id){Ok(s)=>Some(s),Err(_)=>{telemetry.decoder_error(&config.id,&flow.id,"decoder_initialization_failed");None}});
           let capture=crate::inspection::capture::relay::FlowCapture::new(&telemetry,&config,&flow.id);
           let context=Arc::new(Context{base:RelayBase::new(config,client,telemetry.clone(),Arc::new(Mutex::new(decoder))),flow,last:AtomicU64::new(start.elapsed().as_millis() as u64),start,capture});
           let task=replies.spawn(reply(socket.clone(),listener.clone(),context.clone()));
           entry.insert(Session{socket,context,task});
          }
          if let Some(s)=sessions.get(&client){
           s.context.activity();s.context.capture_datagram(Direction::ClientToServer,&buf[..n]);if s.context.inspect(Direction::ClientToServer,&buf[..n]){continue}
           if !telemetry.request_checks.allow(&config,&buf[..n]).await {telemetry.drop_udp(&budget);continue}
           let payload=match rewrite(&s.context,&buf[..n],false).await {Ok(v)=>v,Err(_)=>{telemetry.drop_udp(&budget);continue}};
           match s.socket.try_send(&payload){Ok(sent)if sent==n=>{s.context.flow.forwarded(n,true);},_=>{telemetry.drop_udp(&budget);}}
          }
         }
        }
    }
    for session in sessions.values() {
        if let Some(capture) = &session.context.capture {
            capture.finish_all("eof");
        }
    }
    sessions.clear();
    replies.shutdown().await;
}
async fn reply(socket: Arc<UdpSocket>, listener: Arc<UdpSocket>, context: Arc<Context>) {
    let mut buf = vec![0u8; 65536];
    while let Ok(n) = socket.recv(&mut buf).await {
        if !context
            .flow
            .protection
            .as_ref()
            .is_none_or(|lease| lease.0.transfer(n, true))
        {
            context
                .telemetry
                .drop_udp(&context.telemetry.budget(&context.config));
            continue;
        }
        context.activity();
        if n > 65535 {
            context
                .telemetry
                .drop_udp(&context.telemetry.budget(&context.config));
            continue;
        }
        // Capture the upstream datagram before any rewrite: with flag
        // substitution enabled the rewritten payload is not what the upstream
        // sent, and the capture artifact must be the observed bytes.
        context.capture_datagram(Direction::ServerToClient, &buf[..n]);
        let payload = match rewrite(&context, &buf[..n], true).await {
            Ok(v) => v,
            Err(_) => {
                context
                    .telemetry
                    .drop_udp(&context.telemetry.budget(&context.config));
                continue;
            }
        };
        if context.inspect(Direction::ServerToClient, &payload) {
            continue;
        }
        match listener.try_send_to(&payload, context.client) {
            Ok(sent) if sent == n => {
                context.flow.forwarded(n, false);
            }
            _ => {
                context
                    .telemetry
                    .drop_udp(&context.telemetry.budget(&context.config));
            }
        }
    }
}

async fn rewrite<'a>(
    context: &Context,
    bytes: &'a [u8],
    reverse: bool,
) -> anyhow::Result<std::borrow::Cow<'a, [u8]>> {
    if context.config.forwarding.is_none() {
        return Ok(std::borrow::Cow::Borrowed(bytes));
    }
    let store = context
        .telemetry
        .forwarding
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
        .ok_or_else(|| anyhow::anyhow!("forwarding store unavailable"))?;
    let format = store.format(&context.config)?;
    let mut frame = hydra_rewrite::Frame::payload(bytes.to_vec(), 0);
    if let Err(error) = store
        .rewrite(
            &crate::forwarding::namespace(&context.config),
            &format,
            &mut frame,
            reverse,
        )
        .await
    {
        store.errors.fetch_add(1, Ordering::Relaxed);
        tracing::warn!(service_id=%context.config.id,"UDP forwarding mapping failed");
        return Err(error);
    }
    Ok(std::borrow::Cow::Owned(frame.wire))
}
