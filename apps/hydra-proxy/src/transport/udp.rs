use crate::{
    config::Limits,
    inspection::domain_value,
    telemetry::{Flow, Telemetry, UdpDrop},
    transport::{RelayBase, RelayTransport},
};
use hydra_domain::{Action, Service};
// The `nix::getsockopt_impl!` expansion refers to `libc` unqualified.
use hydra_protocol_sdk::Direction;
use nix::libc;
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
    /// Requests forwarded upstream whose reply has not been read yet.
    ///
    /// The idle eviction path refuses to remove a mapping with a non-zero
    /// count, so an answered request is never evicted before its reply.
    in_flight: AtomicU64,
    /// Send time (ms since `start`) of the **oldest** outstanding request.
    ///
    /// `0` means "nothing outstanding". Lossy UDP can lose a reply forever, so
    /// this timestamp bounds how long a mapping may pin its socket, flow permit
    /// and table slot: once it is older than the reply deadline the mapping is
    /// retired and the outstanding requests are counted as lost. Without it one
    /// missing reply would leak a permit for the life of the process.
    oldest_in_flight: AtomicU64,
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

    /// Mark one forwarded request as answered (saturating at zero).
    ///
    /// Every reply path calls this exactly once per datagram read from the
    /// upstream, so a mapping is only evictable once its exchange is complete.
    /// UDP has no request/reply correlation, so replies are accounted FIFO: the
    /// last outstanding request clears the oldest-request timestamp.
    fn reply_done(&self) {
        let mut current = self.in_flight.load(Ordering::Acquire);
        loop {
            if current == 0 {
                // A reply for a retired mapping (or an unsolicited datagram):
                // nothing to decrement, and it must never resurrect the mapping.
                return;
            }
            let next = current - 1;
            match self.in_flight.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    if next == 0 {
                        self.oldest_in_flight.store(0, Ordering::Release);
                    }
                    return;
                }
                Err(actual) => current = actual,
            }
        }
    }

    /// Record that one request is now awaiting its reply upstream.
    ///
    /// The first outstanding request stamps the oldest-send time; later ones
    /// only bump the count, so the deadline is measured from the oldest
    /// unanswered request and a chatty client cannot extend it indefinitely.
    fn request_sent(&self) {
        let mut current = self.in_flight.load(Ordering::Acquire);
        loop {
            match self.in_flight.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    if current == 0 {
                        self.oldest_in_flight
                            .store(self.start.elapsed().as_millis() as u64, Ordering::Release);
                    }
                    return;
                }
                Err(actual) => current = actual,
            }
        }
    }

    /// Milliseconds the oldest outstanding request has been unanswered.
    ///
    /// `None` when nothing is outstanding.
    fn oldest_in_flight_age(&self) -> Option<u64> {
        if self.in_flight.load(Ordering::Acquire) == 0 {
            return None;
        }
        let oldest = self.oldest_in_flight.load(Ordering::Acquire);
        if oldest == 0 {
            return None;
        }
        Some((self.start.elapsed().as_millis() as u64).saturating_sub(oldest))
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
/// Bounded inbound queue: slot count and byte budget.
///
/// The receive loop must never wait on session creation, rule evaluation,
/// capture admission or forwarding. A new client's first datagram used to
/// `bind`/`connect`/`writable().await` inline on the receive loop, so the
/// socket was not drained for the whole session setup and the kernel silently
/// discarded whatever arrived in that window (measured: 57 of 2560 datagrams at
/// 128 concurrent clients, `dropped_udp_datagrams` delta 0).
const UDP_QUEUE_SLOTS: usize = 512;
/// Hard byte bound for queued datagrams, independent of the slot count so a
/// flood of maximum-size datagrams cannot grow the queue without limit.
const UDP_QUEUE_BYTES: usize = 8 * 1024 * 1024;

/// One datagram handed from the receive loop to the processor.
struct Inbound {
    client: SocketAddr,
    bytes: Vec<u8>,
}

pub async fn listen(
    listener: Arc<UdpSocket>,
    service: watch::Receiver<Option<Service>>,
    limits: Limits,
    telemetry: Arc<Telemetry>,
    shutdown: CancellationToken,
) {
    listen_with_reply_deadline(
        listener,
        service,
        limits,
        telemetry,
        shutdown,
        UDP_REPLY_DEADLINE_MS,
    )
    .await
}

/// `listen` with an explicit reply deadline (tests use a short one).
pub(crate) async fn listen_with_reply_deadline(
    listener: Arc<UdpSocket>,
    service: watch::Receiver<Option<Service>>,
    limits: Limits,
    telemetry: Arc<Telemetry>,
    shutdown: CancellationToken,
    reply_deadline_ms: u64,
) {
    if listener.writable().await.is_err() {
        return;
    }
    let (sender, receiver) = tokio::sync::mpsc::channel::<Inbound>(UDP_QUEUE_SLOTS);
    let queued_bytes = Arc::new(AtomicU64::new(0));

    // The processor owns the session map, the reply tasks and every per-datagram
    // await, so the receive loop below only ever copies and enqueues.
    let processor = tokio::spawn(process(
        listener.clone(),
        receiver,
        service.clone(),
        limits.clone(),
        telemetry.clone(),
        shutdown.clone(),
        queued_bytes.clone(),
        reply_deadline_ms,
    ));

    // One extra byte detects oversized datagrams instead of forwarding a truncated prefix.
    let mut buf = vec![0u8; 65536];
    loop {
        let received = tokio::select! {
            biased;
            _ = shutdown.cancelled() => break,
            received = listener.recv_from(&mut buf) => received,
        };
        admit_datagram(
            received,
            &buf,
            &listener,
            &service,
            &telemetry,
            &queued_bytes,
            &sender,
        );
        // Drain everything already queued on the socket before yielding: a
        // burst of 128 new clients arrives faster than one datagram per wake,
        // and each skipped drain is a chance for the kernel receive queue to
        // overflow. Bounded per wake so the other arms still get polled.
        for _ in 0..UDP_DRAIN_BATCH {
            match listener.try_recv_from(&mut buf) {
                Ok(received) => admit_datagram(
                    Ok(received),
                    &buf,
                    &listener,
                    &service,
                    &telemetry,
                    &queued_bytes,
                    &sender,
                ),
                Err(_) => break,
            }
        }
    }
    // Closing the queue lets the processor drain what is already accepted and
    // then close every direction honestly.
    drop(sender);
    let _ = processor.await;
}

/// Datagrams drained per wake after the first readiness event.
const UDP_DRAIN_BATCH: usize = 64;
/// How long one unanswered upstream request may pin its mapping.
///
/// Protocol reality: a UDP request/response exchange that a real application is
/// still waiting for resolves in well under a second on a LAN and within a few
/// seconds across the internet; DNS and TFTP-class protocols retransmit from
/// ~1 s and give up by ~5-8 s. Five seconds is therefore a generous upper bound
/// on "this reply is still coming": past it the reply is lost, not slow. The
/// value is deliberately not a config knob — a larger value only lengthens how
/// long a lost reply can hold a socket, a flow permit and a table slot.
///
/// The deadline is evaluated on the maintenance tick (at most 1 s), so a
/// mapping retires within deadline + 1 s of its oldest unanswered request.
const UDP_REPLY_DEADLINE_MS: u64 = 5_000;

/// How often the kernel's per-socket receive-drop counter is sampled.
const KERNEL_DROP_SAMPLE: std::time::Duration = std::time::Duration::from_millis(250);

/// Reserve `bytes` from the queue byte budget, saturating at the bound.
///
/// A CAS loop instead of the deprecated `fetch_update`, so the budget can never
/// be exceeded by a racing receiver.
fn try_reserve_bytes(queued: &AtomicU64, bytes: u64) -> bool {
    let mut current = queued.load(Ordering::Acquire);
    loop {
        if current + bytes > UDP_QUEUE_BYTES as u64 {
            return false;
        }
        match queued.compare_exchange_weak(
            current,
            current + bytes,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => return true,
            Err(actual) => current = actual,
        }
    }
}

/// Admit one received datagram to the bounded inbound queue.
///
/// Every refusal path counts against a reason, so a datagram can never be
/// discarded here without moving `dropped_udp_datagrams`.
#[allow(clippy::too_many_arguments)] // One call site; explicit beats a bundle struct.
fn admit_datagram(
    received: std::io::Result<(usize, SocketAddr)>,
    buf: &[u8],
    listener: &Arc<UdpSocket>,
    service: &watch::Receiver<Option<Service>>,
    telemetry: &Arc<Telemetry>,
    queued_bytes: &AtomicU64,
    sender: &tokio::sync::mpsc::Sender<Inbound>,
) {
    let (n, client) = match received {
        Ok(value) => value,
        Err(error) => {
            tracing::warn!(%error, "UDP receive failed");
            return;
        }
    };
    if n > 65535 {
        // The oversized datagram is counted against whichever service is
        // current; it is never forwarded or queued.
        if let Some(config) = service.borrow().clone() {
            telemetry.drop_udp_reason(&telemetry.budget(&config), UdpDrop::Oversize, 1);
        }
        return;
    }
    // Admit against the byte budget first, then the slot count.
    if !try_reserve_bytes(queued_bytes, n as u64) {
        if let Some(config) = service.borrow().clone() {
            telemetry.drop_udp_reason(&telemetry.budget(&config), UdpDrop::QueueFull, 1);
        }
        return;
    }
    let _ = listener;
    if sender
        .try_send(Inbound {
            client,
            bytes: buf[..n].to_vec(),
        })
        .is_err()
    {
        queued_bytes.fetch_sub(n as u64, Ordering::AcqRel);
        if let Some(config) = service.borrow().clone() {
            telemetry.drop_udp_reason(&telemetry.budget(&config), UdpDrop::QueueFull, 1);
        }
    }
}

/// Linux `SO_MEMINFO`. `libc` exposes the field offsets but not the option.
const SO_MEMINFO: std::os::raw::c_int = 55;
/// `SO_MEMINFO` returns this many `u32` slots (`SK_MEMINFO_VARS`).
const SK_MEMINFO_VARS: usize = 9;

/// A safe `getsockopt(SO_MEMINFO)` wrapper.
///
/// `nix` generates the `unsafe` FFI internally; this crate forbids `unsafe`,
/// and the workspace lints must not be relaxed for one accounting syscall.
#[derive(Clone, Copy)]
struct SocketMeminfo;

nix::getsockopt_impl!(
    SocketMeminfo,
    nix::libc::SOL_SOCKET,
    SO_MEMINFO,
    [u32; SK_MEMINFO_VARS],
    nix::sys::socket::sockopt::GetStruct<[u32; SK_MEMINFO_VARS]>
);

/// Datagrams the kernel discarded because the socket receive queue was full.
///
/// A datagram dropped here never reaches `recv_from`, so no per-datagram code
/// can see it. Linux reports the count per socket through `SO_MEMINFO`
/// (`SK_MEMINFO_DROPS`), which is the only way to make that loss visible in
/// `dropped_udp_datagrams` instead of leaving it unexplained.
fn kernel_receive_drops(socket: &UdpSocket) -> Option<u64> {
    use nix::sys::socket::getsockopt;
    let info = getsockopt(socket, SocketMeminfo).ok()?;
    info.get(nix::libc::SK_MEMINFO_DROPS as usize)
        .copied()
        .map(u64::from)
}

/// Count any kernel receive-queue drops since the previous sample.
fn sample_kernel_drops(
    listener: &UdpSocket,
    telemetry: &Arc<Telemetry>,
    service: &watch::Receiver<Option<Service>>,
    previous: &mut u64,
) {
    let Some(total) = kernel_receive_drops(listener) else {
        return;
    };
    let delta = total.saturating_sub(*previous);
    *previous = total;
    if delta == 0 {
        return;
    }
    if let Some(config) = service.borrow().clone() {
        telemetry.drop_udp_reason(&telemetry.budget(&config), UdpDrop::ReceiveOverflow, delta);
    }
}

/// Per-datagram processing: session lifecycle, inspection, capture and
/// forwarding. Single task, so datagram order per client is unchanged.
#[allow(clippy::too_many_arguments)] // One call site; explicit beats a bundle struct.
async fn process(
    listener: Arc<UdpSocket>,
    mut inbound: tokio::sync::mpsc::Receiver<Inbound>,
    mut service: watch::Receiver<Option<Service>>,
    limits: Limits,
    telemetry: Arc<Telemetry>,
    shutdown: CancellationToken,
    queued_bytes: Arc<AtomicU64>,
    reply_deadline_ms: u64,
) {
    let start = Instant::now();
    let mut sessions: HashMap<SocketAddr, Session> = HashMap::new();
    let mut replies = JoinSet::new();
    let mut tick = tokio::time::interval(limits.udp_idle().min(std::time::Duration::from_secs(1)));
    // Kernel receive-queue drops are sampled on their own cheap cadence, so the
    // status total stays within a fraction of a second of reality without a
    // syscall per datagram.
    let mut sample = tokio::time::interval(KERNEL_DROP_SAMPLE);
    sample.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut kernel_drops = 0u64;
    loop {
        tokio::select! {
         biased;
         _=shutdown.cancelled()=>break,
         _=sample.tick()=>{
             sample_kernel_drops(&listener,&telemetry,&service,&mut kernel_drops);
         },
         changed=service.changed()=>{
             // A service revision change invalidates every mapping. Count any
             // datagram still outstanding before dropping the sessions, so the
             // reset is never a silent loss.
             reset_sessions(&mut sessions, &telemetry, "service_changed");
             if changed.is_err()||service.borrow().is_none(){break}
         },
         _=tick.tick()=>{
             let now=start.elapsed().as_millis() as u64;
             let idle=limits.udp_idle_ms;
             // Two passes: decide, then mutate. `retain` cannot report what it
             // removed, and every removal must be accounted.
             let mut retire=Vec::new();
             let mut evict=Vec::new();
             for (client,s) in sessions.iter(){
                 let in_flight=s.context.in_flight.load(Ordering::Acquire);
                 if in_flight>0 {
                     // A pending reply pins the mapping, but only until the
                     // reply deadline: lossy UDP must not leak a socket, a flow
                     // permit and a table slot for a reply that will never come.
                     if s.context.oldest_in_flight_age().is_some_and(|age|age>=reply_deadline_ms) {
                         retire.push(*client);
                     }
                     continue
                 }
                 let finished=s.task.is_finished();
                 let expired=now.saturating_sub(s.context.last.load(Ordering::Relaxed))
                     >= s.context.flow.protection.as_ref().map_or(idle,|l|l.0.idle(idle));
                 if should_evict(finished,expired,in_flight) { evict.push(*client); }
             }
             for client in evict { sessions.remove(&client); }
             for client in retire {
                 if let Some(dead)=sessions.remove(&client) {
                     let lost=dead.context.in_flight.swap(0,Ordering::AcqRel);
                     dead.context.oldest_in_flight.store(0,Ordering::Release);
                     // Dropping the session aborts its reply reader and drops the
                     // flow, which releases the permit. A reply that arrives later
                     // is delivered to the client (it is still its datagram) but
                     // cannot resurrect this mapping: `reply_done` on a zero count
                     // is a no-op, so the request is counted exactly once.
                     if lost>0 {
                         telemetry.drop_udp_reason(
                             &telemetry.budget(&dead.context.config),
                             UdpDrop::ReplyTimeout,
                             lost,
                         );
                     }
                     if let Some(capture)=&dead.context.capture { capture.finish_all("timeout"); }
                 }
             }
         },
         _=replies.join_next(),if !replies.is_empty()=>{},
         item=inbound.recv()=>{
             let Some(item)=item else { break };
             queued_bytes.fetch_sub(item.bytes.len() as u64, Ordering::AcqRel);
             let Some(config)=service.borrow().clone()else{break};
             let budget=telemetry.budget(&config);
             if !budget.transfer(item.bytes.len(),true){
                 telemetry.drop_udp_reason(&budget,UdpDrop::RateLimited,1);
                 continue
             }
             if let std::collections::hash_map::Entry::Vacant(entry)=sessions.entry(item.client){
              let Ok(permit)=telemetry.permits.clone().try_acquire_owned()else{
                  budget.reject();telemetry.rejected.fetch_add(1,Ordering::Relaxed);
                  telemetry.drop_udp_reason(&budget,UdpDrop::Rejected,1);continue
              };
              let Some(lease)=budget.admit(false)else{
                  telemetry.rejected.fetch_add(1,Ordering::Relaxed);
                  telemetry.drop_udp_reason(&budget,UdpDrop::Rejected,1);continue
              };
              let bind=if config.effective_upstream().is_ipv4(){"0.0.0.0:0"}else{"[::]:0"};
              let socket=match UdpSocket::bind(bind).await{
                  Ok(s)=>Arc::new(s),
                  Err(_)=>{telemetry.drop_udp_reason(&budget,UdpDrop::Io,1);continue}
              };
              if socket.connect(config.effective_upstream()).await.is_err()||socket.writable().await.is_err(){
                  telemetry.drop_udp_reason(&budget,UdpDrop::Io,1);continue
              }
              let mut flow=telemetry.open(&config,item.client,permit);
              flow.protection=Some(lease);
              let decoder=telemetry.protocols.read().unwrap_or_else(|e|e.into_inner()).as_ref().and_then(|p|match p.session(&config.id,&config.protocol_id){Ok(s)=>Some(s),Err(_)=>{telemetry.decoder_error(&config.id,&flow.id,"decoder_initialization_failed");None}});
              let capture=crate::inspection::capture::relay::FlowCapture::new(&telemetry,&config,&flow.id);
              let context=Arc::new(Context{base:RelayBase::new(config.clone(),item.client,telemetry.clone(),Arc::new(Mutex::new(decoder))),flow,last:AtomicU64::new(start.elapsed().as_millis() as u64),start,in_flight:AtomicU64::new(0),oldest_in_flight:AtomicU64::new(0),capture});
              let task=replies.spawn(reply(socket.clone(),listener.clone(),context.clone()));
              entry.insert(Session{socket,context,task});
             }
             let Some(s)=sessions.get(&item.client)else{
                 // The mapping vanished between admission and processing. Count
                 // it instead of forwarding a datagram nobody can answer.
                 telemetry.drop_udp_reason(&budget,UdpDrop::MappingLost,1);
                 continue
             };
             if s.task.is_finished() {
                 // The reply reader is gone, so forwarding would produce an
                 // unanswerable request. Drop this session now (a new one is
                 // created for the next datagram) and account for it.
                 telemetry.drop_udp_reason(&budget,UdpDrop::MappingLost,1);
                 if let Some(dead)=sessions.remove(&item.client) {
                     let lost=dead.context.in_flight.swap(0,Ordering::AcqRel);
                     telemetry.drop_udp_reason(&budget,UdpDrop::MappingLost,lost);
                 }
                 continue
             }
             s.context.activity();
             s.context.capture_datagram(Direction::ClientToServer,&item.bytes);
             if s.context.inspect(Direction::ClientToServer,&item.bytes){continue}
             if !telemetry.request_checks.allow(&config,&item.bytes).await {
                 telemetry.drop_udp_reason(&budget,UdpDrop::Policy,1);continue
             }
             let payload=match rewrite(&s.context,&item.bytes,false).await {
                 Ok(v)=>v,
                 Err(_)=>{telemetry.drop_udp_reason(&budget,UdpDrop::Policy,1);continue}
             };
             // Mark the request in flight *before* it can be answered, so the
             // eviction path can never remove a mapping with a pending reply.
             // The first outstanding request also stamps the reply deadline.
             s.context.request_sent();
             match s.socket.try_send(&payload){
                 Ok(sent)if sent==item.bytes.len()=>{s.context.flow.forwarded(item.bytes.len(),true);},
                 _=>{
                     s.context.in_flight.fetch_sub(1,Ordering::AcqRel);
                     telemetry.drop_udp_reason(&budget,UdpDrop::SendFailed,1);
                 }
             }
         }
        }
    }
    // Final sample: a burst that overflowed the queue in the last window must
    // still be counted before the listener stops.
    sample_kernel_drops(&listener, &telemetry, &service, &mut kernel_drops);
    reset_sessions(&mut sessions, &telemetry, "shutdown");
    sessions.clear();
    replies.shutdown().await;
}

/// Whether an idle/finished mapping may be removed.
///
/// A mapping with a reply still in flight is not idle-evicted: removing it would
/// abort the reply task and drop an answered request. It is retried on the next
/// tick, so the table stays bounded (the idle timeout applies as soon as the
/// reply lands) without cutting off a live exchange. The separate, bounded
/// reply deadline in the maintenance tick is what retires a mapping whose reply
/// never arrives, so "pinned while in flight" is never unbounded.
fn should_evict(finished: bool, expired: bool, in_flight: u64) -> bool {
    (finished || expired) && in_flight == 0
}

/// Drop every mapping, counting the datagrams still outstanding.
fn reset_sessions(
    sessions: &mut HashMap<SocketAddr, Session>,
    telemetry: &Arc<Telemetry>,
    reason: &'static str,
) {
    for session in sessions.values() {
        let lost = session.context.in_flight.swap(0, Ordering::AcqRel);
        session.context.oldest_in_flight.store(0, Ordering::Release);
        if lost > 0 {
            telemetry.drop_udp_reason(
                &telemetry.budget(&session.context.config),
                UdpDrop::MappingLost,
                lost,
            );
        }
        if let Some(capture) = &session.context.capture {
            capture.finish_all("eof");
        }
    }
    let _ = reason;
    sessions.clear();
}

async fn reply(socket: Arc<UdpSocket>, listener: Arc<UdpSocket>, context: Arc<Context>) {
    let mut buf = vec![0u8; 65536];
    loop {
        let n = match socket.recv(&mut buf).await {
            Ok(n) => n,
            Err(error) => {
                // The reader is gone (for example an ICMP port-unreachable on
                // the connected socket). Any request still in flight can never
                // be answered, so count it here and let the processor retire
                // the mapping instead of forwarding into a black hole.
                let lost = context.in_flight.swap(0, Ordering::AcqRel);
                context.telemetry.drop_udp_reason(
                    &context.telemetry.budget(&context.config),
                    UdpDrop::MappingLost,
                    lost,
                );
                tracing::debug!(%error, "UDP reply reader ended");
                return;
            }
        };
        if !context
            .flow
            .protection
            .as_ref()
            .is_none_or(|lease| lease.0.transfer(n, true))
        {
            context.reply_done();
            context.telemetry.drop_udp_reason(
                &context.telemetry.budget(&context.config),
                UdpDrop::RateLimited,
                1,
            );
            continue;
        }
        context.activity();
        if n > 65535 {
            context.reply_done();
            context.telemetry.drop_udp_reason(
                &context.telemetry.budget(&context.config),
                UdpDrop::Oversize,
                1,
            );
            continue;
        }
        // Capture the upstream datagram before any rewrite: with flag
        // substitution enabled the rewritten payload is not what the upstream
        // sent, and the capture artifact must be the observed bytes.
        context.capture_datagram(Direction::ServerToClient, &buf[..n]);
        let payload = match rewrite(&context, &buf[..n], true).await {
            Ok(v) => v,
            Err(_) => {
                context.reply_done();
                context.telemetry.drop_udp_reason(
                    &context.telemetry.budget(&context.config),
                    UdpDrop::Policy,
                    1,
                );
                continue;
            }
        };
        if context.inspect(Direction::ServerToClient, &payload) {
            context.reply_done();
            continue;
        }
        let sent = listener.try_send_to(&payload, context.client);
        context.reply_done();
        match sent {
            Ok(sent) if sent == n => {
                context.flow.forwarded(n, false);
            }
            _ => {
                context.telemetry.drop_udp_reason(
                    &context.telemetry.budget(&context.config),
                    UdpDrop::SendFailed,
                    1,
                );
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
