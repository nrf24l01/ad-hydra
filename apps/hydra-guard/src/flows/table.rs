//! Bounded flow table, TCP sequence tracking and UDP datagram boundaries.
//!
//! The table owns *identity and coverage*, not verdicts. It never merges a TCP
//! stream into a synthetic full message: each observed segment is emitted as a
//! truthful bounded prefix, while sequence tracking decides whether the next
//! segment is new, a retransmission/overlap, out of order, or a proven gap.
//! Raw payload is copied once (at most the kernel preview) and shared through
//! `Arc<[u8]>`; the table never performs I/O, allocation proportional to the
//! original packet length, or awaits.
//!
//! Optionally (`Limits::stream_window_bytes` > 0, operator configuration
//! `capture.stream_window_bytes`), every contiguous TCP emission also extends
//! a per-direction sliding window over the captured stream and emits its
//! current content as a derived `stream_window` message event. Window events
//! make cross-segment content inspection possible without claiming the stream
//! is a complete message: their state is always `Partial`, the payload is
//! byte-exact captured data, and the evicted byte count is reported truthfully.
//! A proven sequence gap resets the window.

use super::coverage::{Coverage, CoverageAccum};
use super::key::{Direction, FlowKey, Identity, Transport};
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

pub const TCP_FLAG_FIN: u8 = 0x01;
pub const TCP_FLAG_SYN: u8 = 0x02;
pub const TCP_FLAG_RST: u8 = 0x04;
pub const TCP_FLAG_ACK: u8 = 0x10;

/// Bounds approved by the capture design. The table rejects a larger value so a
/// config typo cannot make kernel/userspace state unbounded.
pub const MAX_FLOWS: usize = 256;
pub const MAX_OUT_OF_ORDER_SEGMENTS: usize = 32;
pub const MAX_REASSEMBLY_WINDOW: u32 = 64 * 1024;
pub const MAX_GLOBAL_PENDING_BYTES: usize = 4 * 1024 * 1024;
/// Upper bound of the per-direction contiguous stream window. The window is a
/// bounded derived view for cross-segment inspection, never stream reassembly.
pub const MAX_STREAM_WINDOW_BYTES: u32 = 16 * 1024;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Limits {
    pub max_flows: usize,
    pub tcp_idle_ns: u64,
    pub udp_idle_ns: u64,
    pub out_of_order_segments: usize,
    pub reassembly_window: u32,
    pub global_pending_bytes: usize,
    /// Per-flow per-direction sliding window over the contiguous captured
    /// stream. `0` disables window events; otherwise `1..=MAX_STREAM_WINDOW_BYTES`.
    /// The table-level default is `0` (off): window events are derived views
    /// consumed by content inspection, so the operator configuration opts in
    /// (`capture.stream_window_bytes`, default 4096). Enabling never changes
    /// the per-segment emission semantics below.
    pub stream_window_bytes: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_flows: MAX_FLOWS,
            tcp_idle_ns: 300_000_000_000,
            udp_idle_ns: 30_000_000_000,
            out_of_order_segments: MAX_OUT_OF_ORDER_SEGMENTS,
            reassembly_window: MAX_REASSEMBLY_WINDOW,
            global_pending_bytes: MAX_GLOBAL_PENDING_BYTES,
            stream_window_bytes: 0,
        }
    }
}

impl Limits {
    pub fn validate(&self) -> Result<(), String> {
        if self.max_flows == 0 || self.max_flows > MAX_FLOWS {
            return Err(format!("max_flows must be 1..={MAX_FLOWS}"));
        }
        if self.out_of_order_segments == 0 || self.out_of_order_segments > MAX_OUT_OF_ORDER_SEGMENTS
        {
            return Err(format!(
                "out_of_order_segments must be 1..={MAX_OUT_OF_ORDER_SEGMENTS}"
            ));
        }
        if self.reassembly_window == 0 || self.reassembly_window > MAX_REASSEMBLY_WINDOW {
            return Err(format!(
                "reassembly_window must be 1..={MAX_REASSEMBLY_WINDOW}"
            ));
        }
        if self.global_pending_bytes == 0 || self.global_pending_bytes > MAX_GLOBAL_PENDING_BYTES {
            return Err(format!(
                "global_pending_bytes must be 1..={MAX_GLOBAL_PENDING_BYTES}"
            ));
        }
        if self.stream_window_bytes > MAX_STREAM_WINDOW_BYTES {
            return Err(format!(
                "stream_window_bytes must be 0..={MAX_STREAM_WINDOW_BYTES} (0 disables the window)"
            ));
        }
        if self.tcp_idle_ns == 0 || self.udp_idle_ns == 0 {
            return Err("idle timeouts must be positive".into());
        }
        Ok(())
    }
}

/// One decoded kernel observation. `payload` is the bounded captured prefix;
/// `payload_len` is the original payload length. The invariant
/// `payload.len() + truncated_bytes == payload_len` is checked by the table.
#[derive(Clone, Debug)]
pub struct Observation {
    pub key: FlowKey,
    pub direction: Direction,
    pub service_id: String,
    pub tcp_flags: u8,
    pub seq: u32,
    pub payload: Arc<[u8]>,
    pub payload_len: u32,
    pub truncated_bytes: u32,
    pub timestamp_ns: u64,
    /// True when the ABI marked the protocol/shape opaque.
    pub opaque: bool,
}

impl Observation {
    pub fn is_tcp(&self) -> bool {
        self.key.transport == Transport::Tcp
    }

    fn syn(&self) -> bool {
        self.is_tcp() && self.tcp_flags & TCP_FLAG_SYN != 0
    }

    fn syn_only(&self) -> bool {
        self.syn() && self.tcp_flags & TCP_FLAG_ACK == 0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MessageState {
    /// A whole UDP datagram, including a zero-byte datagram.
    CompleteDatagram,
    /// A truthful prefix of a TCP stream or a truncated datagram.
    Partial,
    /// Bytes are missing or the flow start was not observed.
    Incomplete,
    /// The kernel/userspace boundary could not classify the payload.
    Opaque,
}

#[derive(Clone, Debug)]
pub struct OpenedEvent {
    pub flow_id: String,
    pub service_id: String,
    pub key: FlowKey,
    pub generation: u32,
    pub started_at_ns: u64,
    pub start_observed: bool,
}

#[derive(Clone, Debug)]
pub struct MessageEvent {
    pub flow_id: String,
    pub message_id: String,
    pub service_id: String,
    pub key: FlowKey,
    pub generation: u32,
    pub direction: Direction,
    pub ordinal: u32,
    pub payload: Arc<[u8]>,
    pub payload_len: u32,
    pub truncated_bytes: u32,
    pub coverage: Coverage,
    pub state: MessageState,
    pub reason: &'static str,
    pub occurred_at_ns: u64,
}

#[derive(Clone, Debug)]
pub struct LossEvent {
    pub flow_id: String,
    pub service_id: String,
    pub direction: Direction,
    pub loss_ordinal: u32,
    pub count: u64,
    pub reason: &'static str,
    pub occurred_at_ns: u64,
    pub coverage: Coverage,
}

#[derive(Clone, Debug)]
pub struct ClosedEvent {
    pub flow_id: String,
    pub service_id: String,
    pub key: FlowKey,
    pub generation: u32,
    pub reason: &'static str,
    pub bytes_client_to_server: u64,
    pub bytes_server_to_client: u64,
    pub records_client_to_server: u64,
    pub records_server_to_client: u64,
    pub opened_at_ns: u64,
    pub closed_at_ns: u64,
    pub coverage: Coverage,
}

#[derive(Clone, Debug)]
pub struct DroppedEvent {
    pub reason: &'static str,
    pub key: Option<FlowKey>,
}

#[derive(Clone, Debug)]
pub enum FlowEvent {
    Opened(OpenedEvent),
    Message(MessageEvent),
    Loss(LossEvent),
    Closed(ClosedEvent),
    Dropped(DroppedEvent),
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TableStats {
    pub active: usize,
    pub total: u64,
    pub closed: u64,
    pub evicted: u64,
    pub dropped: u64,
    pub pending_bytes: usize,
}

struct PendingSegment {
    seq: u32,
    payload: Arc<[u8]>,
    payload_len: u32,
    truncated_bytes: u32,
    timestamp_ns: u64,
    opaque: bool,
}

/// Bounded sliding window over the *contiguous captured* bytes of one TCP
/// direction. This is a derived inspection view beside the reassembler, never
/// a synthetic full-message claim: `content` holds the most recent
/// `stream_window_bytes` captured bytes, `evicted` counts the bytes the window
/// has slid past. Uncaptured bytes (truncated previews) never enter the
/// window, so the content is always byte-exact captured stream data. A proven
/// sequence gap resets the window; the post-gap segment starts a new epoch.
struct StreamWindow {
    content: Vec<u8>,
    evicted: u64,
}

impl StreamWindow {
    fn new() -> Self {
        Self {
            content: Vec::new(),
            evicted: 0,
        }
    }

    /// Reset the window: a sequence gap proved the previous bytes
    /// disconnected from what follows.
    fn clear(&mut self) {
        self.content.clear();
        self.evicted = 0;
    }

    /// Append newly contiguous captured bytes, evicting from the front beyond
    /// `limit`. The caller only invokes this when new bytes exist, so every
    /// call extends the window.
    fn push(&mut self, bytes: &[u8], limit: usize) {
        self.content.extend_from_slice(bytes);
        let excess = self.content.len().saturating_sub(limit);
        if excess > 0 {
            self.content.drain(..excess);
            self.evicted = self.evicted.saturating_add(excess as u64);
        }
    }

    fn len(&self) -> usize {
        self.content.len()
    }
}

struct DirectionState {
    ordinal: u32,
    loss_ordinal: u32,
    next_seq: u32,
    seq_initialized: bool,
    pending: Vec<PendingSegment>,
    window: StreamWindow,
    coverage: CoverageAccum,
    bytes: u64,
    records: u64,
    first_seen_ns: u64,
    last_seen_ns: u64,
}

impl DirectionState {
    fn new(timestamp_ns: u64) -> Self {
        Self {
            ordinal: 0,
            loss_ordinal: 0,
            next_seq: 0,
            seq_initialized: false,
            pending: Vec::new(),
            window: StreamWindow::new(),
            coverage: CoverageAccum::default(),
            bytes: 0,
            records: 0,
            first_seen_ns: timestamp_ns,
            last_seen_ns: timestamp_ns,
        }
    }
}

struct Flow {
    flow_id: String,
    service_id: String,
    key: FlowKey,
    generation: u32,
    opened_at_ns: u64,
    last_seen_ns: u64,
    start_observed: bool,
    initial_syn_seq: Option<u32>,
    closed: bool,
    fin: [bool; 2],
    directions: [DirectionState; 2],
}

impl Flow {
    fn direction(&mut self, direction: Direction) -> &mut DirectionState {
        &mut self.directions[direction.index()]
    }

    fn coverage(&self) -> Coverage {
        let a = self.directions[0].coverage.coverage();
        let b = self.directions[1].coverage.coverage();
        a.worst(b)
    }

    fn pending_bytes(&self) -> usize {
        self.directions
            .iter()
            .flat_map(|d| d.pending.iter())
            .map(|p| p.payload.len())
            .sum()
    }
}

/// Bounded flow table. One instance is owned by the capture task; no method is
/// async and none blocks.
pub struct FlowTable {
    identity: Arc<dyn Identity>,
    limits: Limits,
    flows: HashMap<FlowKey, Flow>,
    tombstones: HashMap<FlowKey, u32>,
    tombstone_order: VecDeque<FlowKey>,
    stats: TableStats,
}

impl FlowTable {
    pub fn new(identity: Arc<dyn Identity>, limits: Limits) -> Result<Self, String> {
        limits.validate()?;
        Ok(Self {
            identity,
            limits,
            flows: HashMap::new(),
            tombstones: HashMap::new(),
            tombstone_order: VecDeque::new(),
            stats: TableStats::default(),
        })
    }

    pub fn stats(&self) -> TableStats {
        // The pending account must equal the bytes actually retained by the
        // table; a drift here would eventually force permanent gaps.
        debug_assert_eq!(
            self.stats.pending_bytes,
            self.flows.values().map(Flow::pending_bytes).sum::<usize>(),
            "pending_bytes account drifted from retained payloads"
        );
        TableStats {
            active: self.flows.values().filter(|f| !f.closed).count(),
            pending_bytes: self.stats.pending_bytes,
            ..self.stats
        }
    }

    /// Bytes currently retained for out-of-order reassembly, recomputed from the
    /// flows. Used by tests to prove the account does not drift.
    pub fn recomputed_pending_bytes(&self) -> usize {
        self.flows.values().map(Flow::pending_bytes).sum()
    }

    /// Observe one decoded packet. The returned events are already in stream
    /// order: at most one `Opened` precedes the first `Message`, and a `Loss`
    /// precedes the message that follows the missing range.
    pub fn observe(&mut self, obs: Observation) -> Vec<FlowEvent> {
        let mut events = Vec::new();
        if obs.payload.len() as u64 + u64::from(obs.truncated_bytes) != u64::from(obs.payload_len) {
            self.stats.dropped = self.stats.dropped.saturating_add(1);
            events.push(FlowEvent::Dropped(DroppedEvent {
                reason: "inconsistent_capture_lengths",
                key: Some(obs.key.clone()),
            }));
            return events;
        }
        if obs.payload.len() > crate::capture::MAX_PREVIEW_BYTES {
            self.stats.dropped = self.stats.dropped.saturating_add(1);
            events.push(FlowEvent::Dropped(DroppedEvent {
                reason: "preview_too_large",
                key: Some(obs.key.clone()),
            }));
            return events;
        }

        // An expired flow is closed before the new packet is interpreted, so a
        // reused tuple always gets a new generation.
        if self
            .flows
            .get(&obs.key)
            .is_some_and(|flow| !flow.closed && self.expired(flow, obs.timestamp_ns))
        {
            let mut closed = self.close_key(&obs.key, "idle", obs.timestamp_ns);
            events.append(&mut closed);
        }

        if obs.is_tcp() && obs.syn_only() {
            let reuse = match self.flows.get_mut(&obs.key) {
                None => false,
                Some(flow) if flow.closed => true,
                Some(flow) => {
                    // A retransmitted SYN for the same connection must not create
                    // a second generation.
                    let retransmit = flow.start_observed
                        && flow.initial_syn_seq == Some(obs.seq)
                        && flow.directions.iter().all(|d| d.records == 0);
                    if retransmit {
                        flow.last_seen_ns = obs.timestamp_ns;
                        return events;
                    }
                    true
                }
            };
            if reuse {
                if self.flows.contains_key(&obs.key) {
                    let mut closed = self.close_key(&obs.key, "tuple_reuse", obs.timestamp_ns);
                    events.append(&mut closed);
                }
                self.remove_flow(&obs.key);
            }
            if self.flows.len() >= self.limits.max_flows {
                let mut evicted = self.evict_one(obs.timestamp_ns);
                events.append(&mut evicted);
            }
            let generation = self.next_generation(&obs.key);
            let flow = self.new_flow(&obs, generation, true);
            events.push(FlowEvent::Opened(OpenedEvent {
                flow_id: flow.flow_id.clone(),
                service_id: flow.service_id.clone(),
                key: flow.key.clone(),
                generation: flow.generation,
                started_at_ns: flow.opened_at_ns,
                start_observed: true,
            }));
            self.stats.total = self.stats.total.saturating_add(1);
            self.flows.insert(obs.key.clone(), flow);
        } else if !self.flows.contains_key(&obs.key) {
            if self.flows.len() >= self.limits.max_flows {
                let mut evicted = self.evict_one(obs.timestamp_ns);
                events.append(&mut evicted);
            }
            let generation = self.next_generation(&obs.key);
            let start_observed = obs.key.transport == Transport::Udp;
            let flow = self.new_flow(&obs, generation, start_observed);
            events.push(FlowEvent::Opened(OpenedEvent {
                flow_id: flow.flow_id.clone(),
                service_id: flow.service_id.clone(),
                key: flow.key.clone(),
                generation: flow.generation,
                started_at_ns: flow.opened_at_ns,
                start_observed,
            }));
            self.stats.total = self.stats.total.saturating_add(1);
            self.flows.insert(obs.key.clone(), flow);
        } else if self.flows.get(&obs.key).is_some_and(|flow| flow.closed) {
            // A late TCP packet after FIN/RST is not a new connection; only a
            // SYN (handled above) starts one. A UDP tuple has no handshake, so
            // the next datagram after idle expiry reuses the tuple with a new
            // generation.
            if obs.is_tcp() {
                return events;
            }
            self.remove_flow(&obs.key);
            let generation = self.next_generation(&obs.key);
            let flow = self.new_flow(&obs, generation, true);
            events.push(FlowEvent::Opened(OpenedEvent {
                flow_id: flow.flow_id.clone(),
                service_id: flow.service_id.clone(),
                key: flow.key.clone(),
                generation: flow.generation,
                started_at_ns: flow.opened_at_ns,
                start_observed: true,
            }));
            self.stats.total = self.stats.total.saturating_add(1);
            self.flows.insert(obs.key.clone(), flow);
        } else if self
            .flows
            .get(&obs.key)
            .is_some_and(|flow| flow.service_id != obs.service_id)
        {
            let mut closed = self.close_key(&obs.key, "scope_changed", obs.timestamp_ns);
            events.append(&mut closed);
            self.remove_flow(&obs.key);
            let generation = self.next_generation(&obs.key);
            let flow = self.new_flow(&obs, generation, false);
            events.push(FlowEvent::Opened(OpenedEvent {
                flow_id: flow.flow_id.clone(),
                service_id: flow.service_id.clone(),
                key: flow.key.clone(),
                generation: flow.generation,
                started_at_ns: flow.opened_at_ns,
                start_observed: false,
            }));
            self.stats.total = self.stats.total.saturating_add(1);
            self.flows.insert(obs.key.clone(), flow);
        }

        let identity = self.identity.clone();
        let limits = self.limits.clone();
        let global_pending = self.stats.pending_bytes;
        let Some(flow) = self.flows.get_mut(&obs.key) else {
            return events;
        };
        flow.last_seen_ns = obs.timestamp_ns;
        if obs.syn_only() {
            flow.start_observed = true;
            if flow.initial_syn_seq.is_none() {
                flow.initial_syn_seq = Some(obs.seq);
            }
        }
        let start_observed = flow.start_observed;
        {
            let dir = flow.direction(obs.direction);
            dir.last_seen_ns = obs.timestamp_ns;
            if obs.syn_only() {
                dir.coverage.note_start_observed();
            }
            if obs.opaque {
                dir.coverage.note_opaque();
            }
            if !start_observed && obs.payload_len > 0 && !dir.seq_initialized {
                dir.coverage.note_midstream();
            }
        }

        let payload_seq = if obs.syn() {
            obs.seq.wrapping_add(1)
        } else {
            obs.seq
        };

        if obs.is_tcp() {
            if obs.payload_len > 0 {
                let (mut produced, pending_delta) = process_segment(
                    flow,
                    obs.direction,
                    payload_seq,
                    obs.payload.clone(),
                    obs.payload_len,
                    obs.truncated_bytes,
                    obs.timestamp_ns,
                    obs.opaque,
                    &identity,
                    &limits,
                    global_pending,
                );
                events.append(&mut produced);
                self.stats.pending_bytes = adjust_pending(self.stats.pending_bytes, pending_delta);
            } else {
                // An ACK-only packet establishes the next expected sequence.
                let d = flow.direction(obs.direction);
                if !d.seq_initialized {
                    d.next_seq = payload_seq;
                    d.seq_initialized = true;
                }
            }
        } else {
            // Every UDP datagram is exactly one semantic message, including a
            // zero-byte datagram. UDP has no sequence space: the kernel reports
            // `seq = 0` for every datagram, so UDP payloads must never enter the
            // TCP reassembler (it would trim, absorb or drop datagrams and could
            // then assert completeness over bytes it discarded). The captured
            // prefix and the original datagram length are passed through
            // unchanged; `emit_message` derives `CompleteDatagram` vs `Partial`
            // from `truncated_bytes`, so no cursor state is touched here.
            let flow_id = flow.flow_id.clone();
            let service_id = flow.service_id.clone();
            let key = flow.key.clone();
            let generation = flow.generation;
            let d = flow.direction(obs.direction);
            let mut message = emit_message(
                d,
                &flow_id,
                &service_id,
                &key,
                generation,
                obs.direction,
                obs.payload.clone(),
                obs.payload_len,
                obs.truncated_bytes,
                obs.timestamp_ns,
                obs.opaque,
                false,
                &identity,
                limits.stream_window_bytes,
            );
            events.append(&mut message);
        }

        if obs.is_tcp() {
            if obs.tcp_flags & TCP_FLAG_RST != 0 {
                let mut closed = self.close_key(&obs.key, "reset", obs.timestamp_ns);
                events.append(&mut closed);
            } else if obs.tcp_flags & TCP_FLAG_FIN != 0 {
                let dir_index = obs.direction.index();
                flow.fin[dir_index] = true;
                // FIN consumes one sequence number after any payload.
                let d = flow.direction(obs.direction);
                if d.seq_initialized {
                    d.next_seq = d.next_seq.wrapping_add(1);
                } else {
                    d.next_seq = payload_seq.wrapping_add(1);
                    d.seq_initialized = true;
                }
                if flow.fin[0] && flow.fin[1] {
                    let mut closed = self.close_key(&obs.key, "fin", obs.timestamp_ns);
                    events.append(&mut closed);
                }
            }
        }
        events
    }

    /// Close idle flows. The caller runs this on a control-path timer, never on
    /// the packet path.
    pub fn tick(&mut self, now_ns: u64) -> Vec<FlowEvent> {
        let keys: Vec<FlowKey> = self
            .flows
            .iter()
            .filter(|(_, flow)| !flow.closed && self.expired(flow, now_ns))
            .map(|(key, _)| key.clone())
            .collect();
        let mut events = Vec::new();
        for key in keys {
            let mut closed = self.close_key(&key, "idle", now_ns);
            events.append(&mut closed);
        }
        events
    }

    fn expired(&self, flow: &Flow, now_ns: u64) -> bool {
        let idle = match flow.key.transport {
            Transport::Tcp => self.limits.tcp_idle_ns,
            Transport::Udp => self.limits.udp_idle_ns,
        };
        now_ns.saturating_sub(flow.last_seen_ns) > idle
    }

    fn next_generation(&self, key: &FlowKey) -> u32 {
        self.tombstones.get(key).copied().unwrap_or(0)
    }

    fn new_flow(&self, obs: &Observation, generation: u32, start_observed: bool) -> Flow {
        let mut directions = [
            DirectionState::new(obs.timestamp_ns),
            DirectionState::new(obs.timestamp_ns),
        ];
        if start_observed {
            for direction in &mut directions {
                direction.coverage.note_start_observed();
            }
        }
        Flow {
            flow_id: self.identity.flow_id(&obs.key, generation),
            service_id: obs.service_id.clone(),
            key: obs.key.clone(),
            generation,
            opened_at_ns: obs.timestamp_ns,
            last_seen_ns: obs.timestamp_ns,
            start_observed,
            initial_syn_seq: obs.syn_only().then_some(obs.seq),
            closed: false,
            fin: [false; 2],
            directions,
        }
    }

    fn remove_flow(&mut self, key: &FlowKey) {
        if let Some(flow) = self.flows.remove(key) {
            self.stats.pending_bytes = self
                .stats
                .pending_bytes
                .saturating_sub(flow.pending_bytes());
            self.tombstones
                .insert(key.clone(), flow.generation.saturating_add(1));
            self.tombstone_order.push_back(key.clone());
            while self.tombstone_order.len() > self.limits.max_flows * 4 {
                if let Some(old) = self.tombstone_order.pop_front() {
                    self.tombstones.remove(&old);
                }
            }
        }
    }

    fn evict_one(&mut self, now_ns: u64) -> Vec<FlowEvent> {
        let candidate = self
            .flows
            .iter()
            .filter(|(_, flow)| flow.closed)
            .min_by_key(|(_, flow)| flow.last_seen_ns)
            .map(|(key, _)| key.clone())
            .or_else(|| {
                self.flows
                    .iter()
                    .filter(|(_, flow)| self.expired(flow, now_ns))
                    .min_by_key(|(_, flow)| flow.last_seen_ns)
                    .map(|(key, _)| key.clone())
            })
            .or_else(|| {
                self.flows
                    .iter()
                    .min_by_key(|(_, flow)| flow.last_seen_ns)
                    .map(|(key, _)| key.clone())
            });
        let Some(key) = candidate else {
            self.stats.dropped = self.stats.dropped.saturating_add(1);
            return vec![FlowEvent::Dropped(DroppedEvent {
                reason: "flow_table_full",
                key: None,
            })];
        };
        let events = self.close_key(&key, "table_pressure", now_ns);
        self.stats.evicted = self.stats.evicted.saturating_add(1);
        self.remove_flow(&key);
        events
    }

    fn close_key(&mut self, key: &FlowKey, reason: &'static str, now_ns: u64) -> Vec<FlowEvent> {
        let identity = self.identity.clone();
        let Some(flow) = self.flows.get_mut(key) else {
            return Vec::new();
        };
        if flow.closed {
            return Vec::new();
        }
        let mut events = Vec::new();
        // Any segment still waiting for a predecessor is a proven gap at close.
        // Release its bytes from the global account as it is discarded.
        let mut released_pending = 0usize;
        for direction in Direction::ALL {
            let pending_len = flow.direction(direction).pending.len();
            if pending_len > 0 {
                released_pending += flow
                    .direction(direction)
                    .pending
                    .iter()
                    .map(|p| p.payload.len())
                    .sum::<usize>();
                flow.direction(direction).coverage.note_gap();
                flow.direction(direction).loss_ordinal =
                    flow.direction(direction).loss_ordinal.saturating_add(1);
                events.push(FlowEvent::Loss(LossEvent {
                    flow_id: flow.flow_id.clone(),
                    service_id: flow.service_id.clone(),
                    direction,
                    loss_ordinal: flow.direction(direction).loss_ordinal,
                    count: pending_len as u64,
                    reason: "sequence_gap_at_close",
                    occurred_at_ns: now_ns,
                    coverage: Coverage::Gap,
                }));
                flow.direction(direction).pending.clear();
            }
        }
        let _ = identity;
        flow.closed = true;
        self.stats.pending_bytes = self.stats.pending_bytes.saturating_sub(released_pending);
        self.stats.closed = self.stats.closed.saturating_add(1);
        events.push(FlowEvent::Closed(ClosedEvent {
            flow_id: flow.flow_id.clone(),
            service_id: flow.service_id.clone(),
            key: flow.key.clone(),
            generation: flow.generation,
            reason,
            bytes_client_to_server: flow.directions[0].bytes,
            bytes_server_to_client: flow.directions[1].bytes,
            records_client_to_server: flow.directions[0].records,
            records_server_to_client: flow.directions[1].records,
            opened_at_ns: flow.opened_at_ns,
            closed_at_ns: now_ns,
            coverage: flow.coverage(),
        }));
        events
    }
}

fn adjust_pending(current: usize, delta: isize) -> usize {
    if delta >= 0 {
        current.saturating_add(delta as usize)
    } else {
        current.saturating_sub(delta.unsigned_abs())
    }
}

/// Process one payload-bearing TCP segment. Returns events plus the change in
/// pending reassembly bytes (positive when buffered, negative when released).
#[allow(clippy::too_many_arguments)]
fn process_segment(
    flow: &mut Flow,
    direction: Direction,
    seq: u32,
    payload: Arc<[u8]>,
    payload_len: u32,
    truncated_bytes: u32,
    timestamp_ns: u64,
    opaque: bool,
    identity: &Arc<dyn Identity>,
    limits: &Limits,
    global_pending: usize,
) -> (Vec<FlowEvent>, isize) {
    let mut events = Vec::new();
    let mut delta = 0isize;
    let flow_id = flow.flow_id.clone();
    let service_id = flow.service_id.clone();
    let generation = flow.generation;
    let key = flow.key.clone();
    let d = flow.direction(direction);
    if !d.seq_initialized {
        d.next_seq = seq;
        d.seq_initialized = true;
    }

    if seq == d.next_seq {
        let mut message = emit_message(
            d,
            &flow_id,
            &service_id,
            &key,
            generation,
            direction,
            payload,
            payload_len,
            truncated_bytes,
            timestamp_ns,
            opaque,
            false,
            identity,
            limits.stream_window_bytes,
        );
        events.append(&mut message);
        d.next_seq = d.next_seq.wrapping_add(payload_len);
        let (mut flushed, released) = flush_pending(
            d,
            &flow_id,
            &service_id,
            &key,
            generation,
            direction,
            identity,
            limits,
        );
        delta -= released as isize;
        events.append(&mut flushed);
    } else if seq_lt(seq, d.next_seq) {
        let skip = d.next_seq.wrapping_sub(seq);
        if skip >= payload_len {
            // Entire segment is a retransmission. If it extends past the known
            // next sequence, advance over the already-known prefix only.
            return (events, delta);
        }
        let skip_usize = skip as usize;
        if skip_usize >= payload.len() {
            // The captured prefix is entirely duplicate; the original tail was
            // never captured, so there is no new byte to emit.
            d.next_seq = seq.wrapping_add(payload_len);
            return (events, delta);
        }
        let trimmed: Arc<[u8]> = Arc::from(&payload[skip_usize..]);
        let trimmed_len = payload_len - skip;
        let mut message = emit_message(
            d,
            &flow_id,
            &service_id,
            &key,
            generation,
            direction,
            trimmed,
            trimmed_len,
            truncated_bytes,
            timestamp_ns,
            opaque,
            false,
            identity,
            limits.stream_window_bytes,
        );
        events.append(&mut message);
        d.next_seq = seq.wrapping_add(payload_len);
        let (mut flushed, released) = flush_pending(
            d,
            &flow_id,
            &service_id,
            &key,
            generation,
            direction,
            identity,
            limits,
        );
        delta -= released as isize;
        events.append(&mut flushed);
    } else {
        let ahead = seq.wrapping_sub(d.next_seq);
        let would_exceed_global =
            global_pending.saturating_add(payload.len()) > limits.global_pending_bytes;
        if ahead > limits.reassembly_window
            || d.pending.len() >= limits.out_of_order_segments
            || would_exceed_global
        {
            // Proven gap: no later segment can fill this range within the
            // bounded window. Report it explicitly, jump forward, and emit the
            // current segment rather than silently discarding it.
            d.coverage.note_gap();
            d.loss_ordinal = d.loss_ordinal.saturating_add(1);
            let count = u64::from(ahead.max(1));
            events.push(FlowEvent::Loss(LossEvent {
                flow_id: flow_id.clone(),
                service_id: service_id.clone(),
                direction,
                loss_ordinal: d.loss_ordinal,
                count,
                reason: "sequence_gap",
                occurred_at_ns: timestamp_ns,
                coverage: Coverage::Gap,
            }));
            // The buffered segments are proven lost; release their bytes from
            // the global account before discarding them.
            let cleared: usize = d.pending.iter().map(|p| p.payload.len()).sum();
            d.pending.clear();
            delta -= cleared as isize;
            // The window content is disconnected from what follows: reset it
            // so the post-gap segment starts a fresh window epoch.
            d.window.clear();
            d.next_seq = seq;
            let mut message = emit_message(
                d,
                &flow_id,
                &service_id,
                &key,
                generation,
                direction,
                payload,
                payload_len,
                truncated_bytes,
                timestamp_ns,
                opaque,
                true,
                identity,
                limits.stream_window_bytes,
            );
            events.append(&mut message);
            d.next_seq = d.next_seq.wrapping_add(payload_len);
            let (mut flushed, released) = flush_pending(
                d,
                &flow_id,
                &service_id,
                &key,
                generation,
                direction,
                identity,
                limits,
            );
            delta -= released as isize;
            events.append(&mut flushed);
        } else {
            // Bounded out-of-order buffer. Duplicate sequence numbers are
            // discarded; a later overlapping segment is trimmed at flush time.
            if d.pending.iter().any(|p| p.seq == seq) {
                return (events, delta);
            }
            d.pending.push(PendingSegment {
                seq,
                payload: payload.clone(),
                payload_len,
                truncated_bytes,
                timestamp_ns,
                opaque,
            });
            d.pending
                .sort_by_key(|p| p.seq.wrapping_sub(d.next_seq) as i32);
            d.coverage.note_pending(true);
            delta += payload.len() as isize;
        }
    }
    (events, delta)
}

#[allow(clippy::too_many_arguments)]
fn flush_pending(
    d: &mut DirectionState,
    flow_id: &str,
    service_id: &str,
    key: &FlowKey,
    generation: u32,
    direction: Direction,
    identity: &Arc<dyn Identity>,
    limits: &Limits,
) -> (Vec<FlowEvent>, usize) {
    let mut events = Vec::new();
    let mut released = 0usize;
    // A buffered segment may overlap the current cursor after a gap jump. Trim
    // the already-known prefix and emit only the new tail.
    while let Some(index) = d.pending.iter().position(|p| {
        seq_lt(p.seq, d.next_seq) && seq_lt(d.next_seq, p.seq.wrapping_add(p.payload_len))
    }) {
        let pending = d.pending.remove(index);
        released = released.saturating_add(pending.payload.len());
        let skip = d.next_seq.wrapping_sub(pending.seq) as usize;
        if skip < pending.payload.len() {
            let trimmed: Arc<[u8]> = Arc::from(&pending.payload[skip..]);
            let trimmed_len = pending.payload_len - skip as u32;
            let mut message = emit_message(
                d,
                flow_id,
                service_id,
                key,
                generation,
                direction,
                trimmed,
                trimmed_len,
                pending.truncated_bytes,
                pending.timestamp_ns,
                pending.opaque,
                false,
                identity,
                limits.stream_window_bytes,
            );
            events.append(&mut message);
        }
        d.next_seq = pending.seq.wrapping_add(pending.payload_len);
    }
    while let Some(index) = d.pending.iter().position(|p| p.seq == d.next_seq) {
        let pending = d.pending.remove(index);
        released = released.saturating_add(pending.payload.len());
        let mut message = emit_message(
            d,
            flow_id,
            service_id,
            key,
            generation,
            direction,
            pending.payload,
            pending.payload_len,
            pending.truncated_bytes,
            pending.timestamp_ns,
            pending.opaque,
            false,
            identity,
            limits.stream_window_bytes,
        );
        events.append(&mut message);
        d.next_seq = d.next_seq.wrapping_add(pending.payload_len);
    }
    // A buffered segment entirely behind the cursor is a retransmission after a
    // jump; the range it covered was already reported as a gap.
    let mut discarded = 0usize;
    d.pending.retain(|p| {
        if seq_lt(p.seq, d.next_seq) {
            discarded = discarded.saturating_add(p.payload.len());
            false
        } else {
            true
        }
    });
    released = released.saturating_add(discarded);
    d.coverage.note_pending(!d.pending.is_empty());
    (events, released)
}

#[allow(clippy::too_many_arguments)]
fn emit_message(
    d: &mut DirectionState,
    flow_id: &str,
    service_id: &str,
    key: &FlowKey,
    generation: u32,
    direction: Direction,
    payload: Arc<[u8]>,
    payload_len: u32,
    truncated_bytes: u32,
    timestamp_ns: u64,
    opaque: bool,
    after_gap: bool,
    identity: &Arc<dyn Identity>,
    window_limit: u32,
) -> Vec<FlowEvent> {
    let ordinal = d.ordinal;
    if ordinal == u32::MAX {
        d.coverage.note_gap();
        d.loss_ordinal = d.loss_ordinal.saturating_add(1);
        return vec![FlowEvent::Loss(LossEvent {
            flow_id: flow_id.to_owned(),
            service_id: service_id.to_owned(),
            direction,
            loss_ordinal: d.loss_ordinal,
            count: 1,
            reason: "message_ordinal_exhausted",
            occurred_at_ns: timestamp_ns,
            coverage: Coverage::Gap,
        })];
    }
    d.ordinal = ordinal.saturating_add(1);
    d.records = d.records.saturating_add(1);
    d.bytes = d.bytes.saturating_add(u64::from(payload_len));
    d.first_seen_ns = d.first_seen_ns.min(timestamp_ns);
    d.last_seen_ns = d.last_seen_ns.max(timestamp_ns);
    d.coverage.note_record(truncated_bytes);
    let coverage = d.coverage.coverage();
    let state = if opaque {
        MessageState::Opaque
    } else if key.transport == Transport::Udp {
        if truncated_bytes > 0 {
            MessageState::Partial
        } else {
            MessageState::CompleteDatagram
        }
    } else if after_gap || d.coverage.has_gap() {
        MessageState::Incomplete
    } else {
        // A captured TCP prefix is always a partial stream observation; it is
        // never presented as a whole message.
        MessageState::Partial
    };
    let reason = if opaque {
        "opaque_protocol"
    } else if after_gap {
        "sequence_gap"
    } else if truncated_bytes > 0 {
        "capture_truncated"
    } else if key.transport == Transport::Tcp {
        "tcp_stream_prefix"
    } else {
        "complete_datagram"
    };
    let message_id = identity.message_id(flow_id, direction, ordinal);
    let payload_for_window = payload.clone();
    let mut events = vec![FlowEvent::Message(MessageEvent {
        flow_id: flow_id.to_owned(),
        message_id,
        service_id: service_id.to_owned(),
        key: key.clone(),
        generation,
        direction,
        ordinal,
        payload,
        payload_len,
        truncated_bytes,
        coverage,
        state,
        reason,
        occurred_at_ns: timestamp_ns,
    })];

    // Stream window snapshot: every contiguous TCP emission extends the
    // per-direction window, and the window's current content is emitted as a
    // derived view for cross-segment inspection. UDP is excluded (datagrams
    // are already complete units); the ordinal exhaustion path never reaches
    // here. The window event consumes its own ordinal so message ids stay
    // unique, but never touches records/bytes/coverage: it is a view of bytes
    // the segment events already accounted for.
    if key.transport == Transport::Tcp && window_limit > 0 {
        let window_payload = {
            let window = &mut d.window;
            window.push(&payload_for_window, window_limit as usize);
            Arc::from(window.content.as_slice())
        };
        let ordinal = d.ordinal;
        if ordinal != u32::MAX {
            d.ordinal = ordinal.saturating_add(1);
            let evicted = u32::try_from(d.window.evicted).unwrap_or(u32::MAX);
            let window_len = d.window.len() as u32;
            events.push(FlowEvent::Message(MessageEvent {
                flow_id: flow_id.to_owned(),
                message_id: identity.message_id(flow_id, direction, ordinal),
                service_id: service_id.to_owned(),
                key: key.clone(),
                generation,
                direction,
                ordinal,
                payload: window_payload,
                // Window content plus the bytes slid out of it: the
                // `payload.len() + truncated_bytes == payload_len` shape is
                // preserved for the window epoch.
                payload_len: window_len.saturating_add(evicted),
                truncated_bytes: evicted,
                coverage,
                state: MessageState::Partial,
                reason: "stream_window",
                occurred_at_ns: timestamp_ns,
            }));
        }
    }
    events
}

/// Wrapping TCP sequence comparison: true when `a` precedes `b`.
fn seq_lt(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}
