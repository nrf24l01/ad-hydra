//! Relay-side capture pipeline: L1 framing, bounded store admission and worker
//! scheduling, one pipeline per flow direction.
//!
//! Invariants:
//!
//! - The relay never awaits capture. `on_bytes` only runs L1 framing (O(new
//!   bytes)), non-blocking store admission and non-blocking worker submission.
//!   Disk writes, fsync and L2 parsing stay on the store/worker threads.
//! - Raw bytes stay visible independently of framing and parsing. A framing
//!   failure keeps accumulating every following byte up to the message cap
//!   through an unframed accumulator, so an `opaque` message shows the whole
//!   observed prefix, not just the bytes that failed the header block.
//! - Directions are independent: each pipeline owns its framer, accumulator,
//!   counters and terminal state. One direction's failure never touches the
//!   other.
//! - Request methods are delivered to the response direction at request header
//!   completion (before the request is forwarded), through a bounded relay
//!   link. A missing method makes the response `opaque` (`method_unknown`);
//!   HEAD is never guessed.
//! - Tunnel signals are directional. The **request** direction learns the
//!   response's final status (`established` for CONNECT 2xx / 101, `failed` for
//!   a non-2xx CONNECT). The **response** direction is never told "pending": it
//!   must keep framing HTTP until it has seen that final status itself.
//! - Exactly one writer publishes a message's capture events: the bounded
//!   worker facade. Milestones and finals use `observe`/`observe_final`; a
//!   message L1 cannot reparse (`opaque`/`incomplete`/raw) uses
//!   `observe_terminal`, so the producer revision, the per-message serial and
//!   the terminal barrier stay intact and a queued milestone can never
//!   overwrite a terminal with a lower revision.
//! - Capture is observational: it never changes relay bytes and never touches
//!   the enforcement decoder, its buffers or its framing policy.

use super::store::{AppendOutcome, CaptureStore, MessageHandle};
use super::workers::{CaptureWorkers, TerminalOutcome};
use hydra_domain::capture::{
    CAPTURE_PIPELINE_OPEN_MAX, CaptureDirection, CaptureMessageId, CapturePlacement, CaptureState,
};
use hydra_protocol_runtime::http_stream::{
    BodyFraming, BoundaryFramer, BoundarySink, FramingState, MessageEnd, ParseCompletion, StartLine,
};
use hydra_protocol_sdk::ParsedMessage;
use std::{
    collections::VecDeque,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU8, Ordering},
    },
};

/// Per-direction outcome of one capture decode step.
///
/// Capture decoding is a separate structure from the enforcement decoder: a
/// failure here is reported for this direction only and never disables the
/// other direction or changes relay bytes.
#[allow(dead_code)] // Produced by `CapturePipeline::outcome`; the status consumer is Task 13.
#[derive(Clone, Debug, Default)]
pub struct DecodeOutcome {
    /// Messages whose L1 framing completed in this step.
    pub messages: Vec<ParsedMessage>,
    /// Framing state of this direction after the step.
    pub direction_state: FramingState,
    /// Terminal reason when this direction stopped semantic framing.
    pub reason: Option<&'static str>,
}

/// Directional tunnel signals carried from the response to the request side.
const TUNNEL_NONE: u8 = 0;
const TUNNEL_ESTABLISHED: u8 = 1;
const TUNNEL_FAILED: u8 = 2;

/// Cross-direction relay link: bounded request methods plus the request-side
/// tunnel signal.
///
/// The request pipeline records a method at header completion (inside
/// [`BoundarySink::message_started`], before the header block is forwarded) and
/// the response pipeline drains it before its next feed. The queue is bounded
/// by L1's `METHOD_QUEUE_MAX`; overflow makes the response `opaque` with
/// `method_queue_limit` instead of guessing HEAD.
///
/// The tunnel signal is **one-way and one-directional**: only the response
/// pipeline sets it (after it has seen a final status), and only the request
/// pipeline consumes it. The response direction must never be moved into a
/// tunnel before it has framed its own response message, which is exactly what
/// a shared "pending" flag used to do to a CONNECT.
#[derive(Debug, Default)]
pub struct CaptureLink {
    methods: Mutex<VecDeque<String>>,
    request_tunnel: AtomicU8,
}

const LINK_METHOD_MAX: usize = 128;

impl CaptureLink {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn note_method(&self, method: &str) -> bool {
        let mut methods = self.methods.lock().unwrap_or_else(|e| e.into_inner());
        if methods.len() >= LINK_METHOD_MAX {
            return false;
        }
        methods.push_back(method.to_owned());
        true
    }

    fn take_methods(&self) -> Vec<String> {
        let mut methods = self.methods.lock().unwrap_or_else(|e| e.into_inner());
        methods.drain(..).collect()
    }

    fn note_request_tunnel(&self, signal: u8) {
        self.request_tunnel.store(signal, Ordering::Release);
    }

    fn take_request_tunnel(&self) -> u8 {
        self.request_tunnel.swap(TUNNEL_NONE, Ordering::AcqRel)
    }
}

/// Both direction pipelines for one flow, plus the cross-direction link.
///
/// Each direction has its own framer, accumulator and counters; the shared
/// bounded link only carries request methods and the request-side tunnel
/// signal. The two relay direction tasks (TCP) or the receive/reply tasks (UDP)
/// take one mutex each, so capture work never serializes the two directions
/// against each other for longer than one `on_bytes` call.
pub struct FlowCapture {
    up: Mutex<CapturePipeline>,
    down: Mutex<CapturePipeline>,
}

impl FlowCapture {
    /// Build both pipelines when capture is enabled and the store is running.
    /// Returns `None` when capture is off, so the relay runs exactly as before.
    pub fn new(
        telemetry: &Arc<crate::telemetry::Telemetry>,
        service: &hydra_domain::Service,
        flow_id: &str,
    ) -> Option<Arc<Self>> {
        let (store, workers) = telemetry.capture_runtime()?;
        let link = CaptureLink::new();
        let up = CapturePipeline::new(
            store.clone(),
            workers.clone(),
            service,
            flow_id,
            CaptureDirection::ClientToServer,
            true,
        )
        .with_link(link.clone());
        let down = CapturePipeline::new(
            store,
            workers,
            service,
            flow_id,
            CaptureDirection::ServerToClient,
            true,
        )
        .with_link(link);
        Some(Arc::new(Self {
            up: Mutex::new(up),
            down: Mutex::new(down),
        }))
    }

    fn pipeline(&self, direction: CaptureDirection) -> &Mutex<CapturePipeline> {
        match direction {
            CaptureDirection::ClientToServer => &self.up,
            CaptureDirection::ServerToClient => &self.down,
        }
    }

    /// TCP read: frame and admit bytes for one direction.
    pub fn on_bytes(&self, direction: CaptureDirection, bytes: &[u8]) {
        self.pipeline(direction)
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .on_bytes(bytes);
    }

    /// UDP: one datagram is one message in that direction.
    pub fn on_datagram(&self, direction: CaptureDirection, bytes: &[u8]) {
        self.pipeline(direction)
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .on_datagram(bytes);
    }

    /// Close one direction: `eof` is a clean half-close, anything else aborts.
    pub fn finish(&self, direction: CaptureDirection, reason: &'static str) {
        self.pipeline(direction)
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .finish(reason);
    }

    /// Per-direction counters. Task 13 exposes them through `ProxyStatus`; until
    /// then only the relay tests read them.
    #[cfg(test)]
    pub fn counters(&self, direction: CaptureDirection) -> PipelineCounters {
        self.pipeline(direction)
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .counters()
    }

    /// Close both directions on flow teardown.
    pub fn finish_all(&self, reason: &'static str) {
        self.finish(CaptureDirection::ClientToServer, reason);
        self.finish(CaptureDirection::ServerToClient, reason);
    }
}

/// Live counters for diagnostics and tests.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PipelineCounters {
    /// Raw bytes handed to the store for this direction.
    pub stored_bytes: u64,
    /// Raw bytes observed on the relay for this direction.
    pub observed_bytes: u64,
    /// Bytes dropped because the store was unavailable, capped or backpressured.
    pub unstored_bytes: u64,
    /// Messages that could not be admitted to the store at all.
    pub store_failures: u64,
    /// Terminal events routed through the worker facade (ordered, revision-tracked).
    pub terminal_publications: u64,
    /// Tunnel payload bytes counted but not stored as HTTP.
    pub tunnel_bytes: u64,
}

struct OpenMessage {
    id: CaptureMessageId,
    handle: Option<MessageHandle>,
    start: Option<StartLine>,
    framing: BodyFraming,
    /// Raw bytes attributed to this message so far.
    wire: u64,
    /// Admitted (stored) prefix for this message.
    admitted: u64,
    body_seen: u64,
    /// The store refused further bytes (cap, backpressure, unavailable).
    store_broken: Option<&'static str>,
    /// A milestone/final job exists for this message; workers publish it.
    submitted: bool,
    /// L1 terminal reason and whether it was an abort (reset/EOF-incomplete).
    terminal: Option<(&'static str, bool)>,
    /// Byte offset where L1 stopped framing this message (`opaque` only).
    opaque_offset: Option<u64>,
    /// Offset inside the current relay read at which this message's bytes start.
    ///
    /// An unframed opaque tail must be sliced from *this* message's own bytes.
    /// Using a per-read "bytes before" figure breaks as soon as the previous
    /// message completes inside the same read and the next one fails: the
    /// figure then belongs to the old message and the tail would duplicate its
    /// bytes into the new message's stored prefix.
    read_base: usize,
    /// This message's `wire` at the start of the current read.
    wire_at_read_start: u64,
}

/// One capture pipeline per flow direction.
pub struct CapturePipeline {
    store: Arc<CaptureStore>,
    workers: Arc<CaptureWorkers>,
    service_id: String,
    /// The service's configured protocol id, reported verbatim on every capture
    /// event. A raw/utf8/WASM service must never be published as HTTP.
    protocol_id: String,
    flow_id: String,
    direction: CaptureDirection,
    enabled: bool,
    /// Native HTTP: L2 can reparse the whole prefix. Raw/WASM/UTF-8/framing
    /// profiles are captured but never claim an entire parse.
    framing_supported: bool,
    /// Taken out for the duration of a `feed`/`finish` call so the framer and
    /// the sink (this pipeline) can be borrowed at the same time.
    framer: Option<BoundaryFramer>,
    link: Option<Arc<CaptureLink>>,
    open: Option<OpenMessage>,
    /// Ordinal offset for datagram mode, where each datagram restarts framing.
    ordinal_offset: u32,
    /// Ordinals consumed in the current framer generation (datagram mode).
    framer_ordinals: u32,
    /// Mirror of the methods handed to the response framer, so the pipeline can
    /// tell a CONNECT response without reading framer internals.
    response_methods: VecDeque<String>,
    /// Bytes of the current relay read already delivered to a message. This is
    /// the offset at which the next message's bytes start, which is what an
    /// unframed opaque tail must be sliced from.
    read_delivered: usize,
    open_messages: usize,
    finished: bool,
    counters: PipelineCounters,
    last_reason: Option<&'static str>,
}

impl CapturePipeline {
    /// One pipeline for one flow direction.
    ///
    /// `enabled` is the validated capture configuration; a disabled pipeline
    /// consumes nothing and forwards every byte unchanged.
    pub fn new(
        store: Arc<CaptureStore>,
        workers: Arc<CaptureWorkers>,
        service: &hydra_domain::Service,
        flow_id: &str,
        direction: CaptureDirection,
        enabled: bool,
    ) -> Self {
        Self {
            store,
            workers,
            service_id: service.id.clone(),
            protocol_id: service.protocol_id.clone(),
            flow_id: flow_id.to_owned(),
            direction,
            enabled,
            // Match the enforcement decoder's native HTTP set, so a service
            // configured as `http1` is framed as HTTP here too.
            framing_supported: matches!(service.protocol_id.as_str(), "http" | "http1" | "http1.1"),
            framer: Some(BoundaryFramer::new(direction)),
            link: None,
            open: None,
            ordinal_offset: 0,
            framer_ordinals: 0,
            response_methods: VecDeque::new(),
            read_delivered: 0,
            open_messages: 0,
            finished: false,
            counters: PipelineCounters::default(),
            last_reason: None,
        }
    }

    /// Attach the cross-direction method/tunnel link.
    pub fn with_link(mut self, link: Arc<CaptureLink>) -> Self {
        self.link = Some(link);
        self
    }

    #[cfg(test)]
    pub fn counters(&self) -> PipelineCounters {
        self.counters
    }

    #[cfg(test)]
    #[allow(dead_code)] // Part of the pipeline's inspection surface; tests read it selectively.
    pub fn direction(&self) -> CaptureDirection {
        self.direction
    }

    #[cfg(test)]
    #[allow(dead_code)]
    pub fn enabled(&self) -> bool {
        self.enabled
    }

    /// Relay read: frame and admit bytes. Never awaits, never blocks on disk.
    pub fn on_bytes(&mut self, bytes: &[u8]) {
        if !self.enabled || self.finished || bytes.is_empty() {
            return;
        }
        self.counters.observed_bytes = self
            .counters
            .observed_bytes
            .saturating_add(bytes.len() as u64);
        self.drain_link();
        self.read_delivered = 0;
        if !self.framing_supported {
            // Raw/WASM/UTF-8/framing profiles: one opaque accumulator per
            // direction. No message boundary is invented.
            self.accumulate(bytes);
            return;
        }
        // A message that was already open starts its part of this read at 0; a
        // message created inside this read records its own start offset.
        if let Some(open) = self.open.as_mut() {
            open.read_base = 0;
            open.wire_at_read_start = open.wire;
        }
        let pending_before = self.framer_pending_bytes();
        // Feed in bounded steps: L1 caps one `feed` at 64 messages / 256 KiB
        // and returns the consumed count, so the rest is fed again rather than
        // dropped or mistaken for an opaque tail.
        let mut offset = 0usize;
        while offset < bytes.len() {
            let state = self.framer_state();
            if matches!(state, FramingState::TunnelPending | FramingState::Tunnel) {
                // Post-upgrade payload: observed and counted, never reparsed as
                // HTTP and never queued for the store as a message.
                self.count_tunnel((bytes.len() - offset) as u64);
                break;
            }
            if matches!(state, FramingState::Opaque | FramingState::Done) {
                // Framing ended for this direction. Post-terminal bytes are
                // still observed: an opaque tail is accumulated so the raw
                // prefix stays complete.
                self.accumulate(&bytes[offset..]);
                break;
            }
            let mut framer = self
                .framer
                .take()
                .unwrap_or_else(|| BoundaryFramer::new(self.direction));
            let outcome = framer.feed(&bytes[offset..], self);
            self.framer = Some(framer);
            if outcome.consumed == 0 {
                // No progress is not possible in a non-terminal state; keep the
                // bytes visible instead of spinning or dropping them.
                self.accumulate(&bytes[offset..]);
                break;
            }
            offset = offset.saturating_add(outcome.consumed);
        }
        // L1 consumes bytes it will not attribute to any message when it enters
        // `TunnelPending`/`Tunnel` inside a feed. Count them from its pending
        // counter so a same-read upgrade is not undercounted.
        let pending_after = self.framer_pending_bytes();
        self.count_tunnel(pending_after.saturating_sub(pending_before));
        // L1 reports the bytes it consumed but stops attributing them to the
        // message at the failure point. Every remaining observed byte of *this*
        // message still belongs to its raw prefix, so an unframed accumulator
        // takes them. The slice is relative to this message's own start, never
        // to the previous message in the same read.
        if self.framer_state() == FramingState::Opaque
            && let Some(open) = self.open.as_ref()
        {
            let delivered = open.wire.saturating_sub(open.wire_at_read_start) as usize;
            let tail_start = open.read_base.saturating_add(delivered);
            if tail_start < bytes.len() {
                let tail = bytes[tail_start..].to_vec();
                self.accumulate(&tail);
            }
        }
    }

    /// UDP: one datagram is one message, never concatenated with the next.
    pub fn on_datagram(&mut self, bytes: &[u8]) {
        if !self.enabled || bytes.is_empty() {
            return;
        }
        self.on_bytes(bytes);
        self.finish("eof");
        // Restart framing for the next datagram while keeping ordinals
        // monotonic per direction.
        self.ordinal_offset = self.ordinal_offset.saturating_add(self.framer_ordinals);
        self.framer_ordinals = 0;
        self.framer = Some(BoundaryFramer::new(self.direction));
        self.finished = false;
        self.open = None;
        self.last_reason = None;
    }

    /// Direction close: clean EOF or an abort (reset/timeout/shutdown/policy).
    pub fn finish(&mut self, reason: &'static str) {
        if !self.enabled || self.finished {
            return;
        }
        self.finished = true;
        let clean = reason == "eof";
        if self.framing_supported {
            let mut framer = self
                .framer
                .take()
                .unwrap_or_else(|| BoundaryFramer::new(self.direction));
            if clean {
                framer.finish(self);
            } else {
                framer.abort(reason, self);
            }
            self.framer = Some(framer);
        }
        // An open message at close time is published here: it has no L2 job
        // (unframed protocol, opaque tail, store refusal) or it is a framed
        // message whose final pass reports the EOF class.
        if let Some(open) = self.open.take() {
            self.open_messages = self.open_messages.saturating_sub(1);
            match open.terminal {
                // L1 could not frame the message at all: there is no trustworthy
                // framing to reparse with, so the honest terminal is `opaque`.
                Some((terminal, false)) => {
                    self.publish_terminal(
                        &open,
                        TerminalOutcome::new(CaptureState::Opaque, terminal)
                            .with_opaque_offset(open.opaque_offset),
                    );
                    self.last_reason = Some(terminal);
                }
                // A framed message that was cut short: the final job reports it
                // as aborted, never as a clean final.
                Some((terminal, true)) if open.submitted => {
                    self.submit_final(&open, None, ParseCompletion::Aborted);
                    self.last_reason = Some(terminal);
                }
                Some((terminal, true)) => {
                    self.publish_terminal(
                        &open,
                        TerminalOutcome::new(CaptureState::Aborted, terminal),
                    );
                    self.last_reason = Some(terminal);
                }
                None if open.submitted => {
                    self.submit_final(
                        &open,
                        None,
                        if clean {
                            ParseCompletion::CleanEof
                        } else {
                            ParseCompletion::Aborted
                        },
                    );
                }
                None => {
                    // A store refusal is the reason, not a generic label.
                    let (state, reason) = if let Some(reason) = open.store_broken {
                        (CaptureState::Incomplete, reason)
                    } else if self.framing_supported {
                        (CaptureState::Incomplete, "incomplete")
                    } else {
                        (CaptureState::Opaque, "unsupported_protocol")
                    };
                    self.publish_terminal(&open, TerminalOutcome::new(state, reason));
                }
            }
        }
        // A clean EOF must not erase a reason this direction already recorded.
        if !clean && self.last_reason.is_none() {
            self.last_reason = Some(reason);
        }
    }

    /// Terminal framing reason observed for this direction, if any.
    ///
    /// Part of the per-direction `DecodeOutcome` contract; the relay surfaces it
    /// through diagnostics once the status fields exist (Task 13).
    #[cfg(test)]
    #[allow(dead_code)]
    pub fn outcome(&self) -> DecodeOutcome {
        DecodeOutcome {
            messages: Vec::new(),
            direction_state: self.framer_state(),
            reason: self.last_reason,
        }
    }

    fn drain_link(&mut self) {
        let Some(link) = self.link.clone() else {
            return;
        };
        if self.direction == CaptureDirection::ServerToClient {
            let mut framer = self
                .framer
                .take()
                .unwrap_or_else(|| BoundaryFramer::new(self.direction));
            for method in link.take_methods() {
                if self.response_methods.len() < LINK_METHOD_MAX {
                    self.response_methods.push_back(method.clone());
                }
                // L1 owns the upgrade decision for the request it framed; this
                // link only carries the method name for HEAD/CONNECT
                // correlation, so it never claims an upgrade flag of its own.
                let note = framer.note_request_method(&method, false);
                if note == hydra_protocol_runtime::http_stream::MethodNote::Full {
                    // The framer records the overflow itself and makes the next
                    // response `opaque` with `method_queue_limit`.
                    tracing::debug!(flow = %self.flow_id, "capture method queue full");
                }
            }
            self.framer = Some(framer);
        }
        if self.direction == CaptureDirection::ClientToServer {
            // Only the request direction consumes the tunnel decision, and only
            // after the response has seen its final status.
            match link.take_request_tunnel() {
                TUNNEL_ESTABLISHED => {
                    if let Some(framer) = self.framer.as_mut() {
                        framer.tunnel_established();
                    }
                }
                TUNNEL_FAILED => {
                    if let Some(framer) = self.framer.as_mut() {
                        framer.tunnel_failed();
                    }
                }
                _ => {}
            }
        }
    }

    fn framer_state(&self) -> FramingState {
        self.framer
            .as_ref()
            .map(BoundaryFramer::state)
            .unwrap_or(FramingState::Idle)
    }

    fn framer_pending_bytes(&self) -> u64 {
        self.framer
            .as_ref()
            .map(BoundaryFramer::pending_bytes)
            .unwrap_or(0)
    }

    fn count_tunnel(&mut self, bytes: impl Into<u64>) {
        let bytes = bytes.into();
        if bytes == 0 {
            return;
        }
        self.counters.tunnel_bytes = self.counters.tunnel_bytes.saturating_add(bytes);
    }

    fn mapped_ordinal(&self, ordinal: u32) -> u32 {
        self.ordinal_offset.saturating_add(ordinal)
    }

    fn begin_message(&mut self, ordinal: u32, start: Option<StartLine>, first: &[u8]) {
        self.framer_ordinals = self.framer_ordinals.max(ordinal.saturating_add(1));
        let id = CaptureMessageId::new(&self.flow_id, self.direction, self.mapped_ordinal(ordinal));
        let mut store_broken = None;
        let handle = if first.is_empty() {
            None
        } else {
            match self.store.begin(id.clone(), &self.service_id, first) {
                Ok(handle) => Some(handle),
                Err(error) => {
                    // The store's own refusal reason is the honest terminal
                    // reason for this message; capture degrades, relay does not.
                    self.counters.store_failures = self.counters.store_failures.saturating_add(1);
                    tracing::debug!(reason = error.reason, "capture store refused message");
                    store_broken = Some(error.reason);
                    None
                }
            }
        };
        let admitted = handle.as_ref().map(|handle| handle.generation).unwrap_or(0);
        self.open_messages = self.open_messages.saturating_add(1);
        self.counters.stored_bytes = self.counters.stored_bytes.saturating_add(admitted);
        self.open = Some(OpenMessage {
            id,
            handle,
            start,
            framing: BodyFraming::None,
            wire: first.len() as u64,
            admitted,
            body_seen: 0,
            store_broken,
            submitted: false,
            terminal: None,
            opaque_offset: None,
            read_base: self.read_delivered,
            wire_at_read_start: 0,
        });
        self.read_delivered = self.read_delivered.saturating_add(first.len());
        if !first.is_empty() {
            self.observe_milestone();
        }
    }

    /// Append raw bytes to the current accumulator, creating an unframed one
    /// when the framer never started a message.
    fn accumulate(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        if self.open.is_none() {
            let ordinal = self.framer_ordinals;
            self.begin_message(ordinal, None, bytes);
            return;
        }
        let Self {
            store,
            open,
            counters,
            ..
        } = self;
        let Some(message) = open.as_mut() else {
            return;
        };
        message.wire = message.wire.saturating_add(bytes.len() as u64);
        self.read_delivered = self.read_delivered.saturating_add(bytes.len());
        if message.store_broken.is_some() {
            counters.unstored_bytes = counters.unstored_bytes.saturating_add(bytes.len() as u64);
            return;
        }
        let Some(handle) = message.handle.as_ref() else {
            message.store_broken = Some("store_unavailable");
            counters.unstored_bytes = counters.unstored_bytes.saturating_add(bytes.len() as u64);
            return;
        };
        let mut grow = |prefix_len: u64, counters: &mut PipelineCounters| {
            counters.stored_bytes = counters
                .stored_bytes
                .saturating_add(prefix_len.saturating_sub(message.admitted));
            message.admitted = prefix_len;
        };
        match store.append(handle, bytes) {
            Ok(AppendOutcome::Appended { prefix_len }) => grow(prefix_len, counters),
            Ok(AppendOutcome::OverCap { prefix_len }) => {
                grow(prefix_len, counters);
                counters.unstored_bytes =
                    counters.unstored_bytes.saturating_add(bytes.len() as u64);
                message.store_broken = Some("message_cap");
            }
            Ok(AppendOutcome::Backpressured) => {
                // The store may have admitted several pieces before the queue
                // filled, and `Backpressured` carries no length. Never retry the
                // chunk; read the factual admitted prefix so the published
                // `prefix_len`/`body_ref` cannot understate it.
                if let Ok(admitted) = store.admitted_prefix(handle) {
                    grow(admitted, counters);
                }
                counters.unstored_bytes =
                    counters.unstored_bytes.saturating_add(bytes.len() as u64);
                message.store_broken = Some("append_queue_full");
            }
            Err(error) => {
                if let Ok(admitted) = store.admitted_prefix(handle) {
                    grow(admitted, counters);
                }
                counters.unstored_bytes =
                    counters.unstored_bytes.saturating_add(bytes.len() as u64);
                message.store_broken = Some(error.reason);
            }
        }
        self.observe_milestone();
    }

    fn observe_milestone(&mut self) {
        if !self.framing_supported {
            return;
        }
        let Some(message) = self.open.as_mut() else {
            return;
        };
        // A message whose terminal state is already known must not create new
        // milestone work: the terminal job owns the last word.
        if message.terminal.is_some() {
            return;
        }
        let Some(start) = message.start.clone() else {
            return;
        };
        if message.store_broken.is_some() || message.admitted == 0 {
            return;
        }
        // The completed-awaiting-L2 bound: milestones are skipped while this
        // direction already has the maximum number of open messages. Finals are
        // never skipped (the worker queue bounds them).
        if self.open_messages > CAPTURE_PIPELINE_OPEN_MAX {
            return;
        }
        // Milestones do not know the body framing yet (L1 reports it at
        // completion). A close-delimited hint parses the observed prefix; the
        // published event is always `partial`, never `final`.
        self.workers.observe(
            message.id.clone(),
            self.service_id.clone(),
            message.wire,
            start,
            milestone_framing(message.start.as_ref()),
            message
                .handle
                .as_ref()
                .map(|handle| handle.placement)
                .unwrap_or(CapturePlacement::Ram),
        );
        message.submitted = true;
    }

    fn submit_final(
        &mut self,
        message: &OpenMessage,
        framing: Option<BodyFraming>,
        completion: ParseCompletion,
    ) {
        let Some(start) = message.start.clone() else {
            self.publish_terminal(
                message,
                TerminalOutcome::new(CaptureState::Incomplete, "store_unavailable"),
            );
            return;
        };
        if message.admitted == 0 {
            self.publish_terminal(
                message,
                TerminalOutcome::new(CaptureState::Incomplete, "store_unavailable"),
            );
            return;
        }
        self.workers.observe_final(
            message.id.clone(),
            self.service_id.clone(),
            message.admitted,
            message.wire,
            start,
            framing.unwrap_or(message.framing),
            message
                .handle
                .as_ref()
                .map(|handle| handle.placement)
                .unwrap_or(CapturePlacement::Ram),
            completion,
        );
    }

    /// Route an L1-decided terminal state through the worker facade.
    ///
    /// Never publishes inline: the worker owns the per-message serial, the
    /// producer revision and the terminal barrier, so a queued milestone can
    /// neither overwrite this event nor publish after it with a higher
    /// revision.
    fn publish_terminal(&mut self, message: &OpenMessage, outcome: TerminalOutcome) {
        let start = message.start.clone().unwrap_or_else(|| StartLine {
            message_type: if self.framing_supported {
                "message"
            } else {
                "raw"
            },
            ..StartLine::default()
        });
        // The event must name the service's real protocol and only claim a
        // whole-prefix reparse when this pipeline is native HTTP. A raw/UTF-8/
        // WASM service keeps its raw bytes visible but never looks like HTTP.
        let outcome = outcome.with_protocol(
            native_protocol_id(&self.protocol_id),
            self.framing_supported,
        );
        self.workers.observe_terminal(
            message.id.clone(),
            self.service_id.clone(),
            message.admitted,
            message.wire,
            start,
            message.framing,
            message
                .handle
                .as_ref()
                .map(|handle| handle.placement)
                .unwrap_or(CapturePlacement::Ram),
            outcome,
        );
        self.counters.terminal_publications = self.counters.terminal_publications.saturating_add(1);
    }

    fn complete_message(&mut self, end: &MessageEnd) {
        let Some(mut message) = self.open.take() else {
            return;
        };
        self.open_messages = self.open_messages.saturating_sub(1);
        message.framing = end.framing;
        message.body_seen = end.body_bytes;
        let start = message.start.clone();
        if start.is_some() && self.framing_supported {
            // A delimited body is fully framed at completion, so `Open` is the
            // right completion. A close-delimited body reaches EOF inside
            // `finish`, which supplies the EOF class.
            self.submit_final(&message, Some(end.framing), ParseCompletion::Open);
        } else {
            let reason = if self.framing_supported {
                "incomplete"
            } else {
                "unsupported_protocol"
            };
            self.publish_terminal(
                &message,
                TerminalOutcome::new(CaptureState::Incomplete, reason),
            );
        }
        self.apply_tunnel_transition(start.as_ref());
    }

    /// Tunnels end HTTP framing for a direction; payload bytes stay counted and
    /// visible but are never reparsed as a new message.
    ///
    /// L1 owns every local transition: a completed CONNECT or `Upgrade` request
    /// already leaves the request framer in `TunnelPending`, a CONNECT 2xx
    /// leaves the response framer in `Tunnel`, and a 101 leaves it in
    /// `TunnelPending`. This function only (a) promotes the response framer on a
    /// 101 and (b) tells the **request** direction what the final status decided.
    fn apply_tunnel_transition(&mut self, start: Option<&StartLine>) {
        let Some(start) = start else {
            return;
        };
        if self.direction == CaptureDirection::ClientToServer {
            // The request direction waits for the response's decision.
            return;
        }
        let status = start.status.unwrap_or(0);
        if status < 200 {
            // A 1xx informational response never consumes the request method.
            return;
        }
        let method = self.response_methods.pop_front();
        let connect = method
            .as_deref()
            .is_some_and(|method| method.eq_ignore_ascii_case("CONNECT"));
        if status == 101 {
            if let Some(framer) = self.framer.as_mut() {
                framer.tunnel_established();
            }
            self.note_request_tunnel(TUNNEL_ESTABLISHED);
        } else if connect {
            if (200..300).contains(&status) {
                // L1 already moved this framer to `Tunnel`.
                self.note_request_tunnel(TUNNEL_ESTABLISHED);
            } else {
                // A rejected CONNECT returns the request direction to normal
                // HTTP parsing: the next request must frame, not be swallowed.
                self.note_request_tunnel(TUNNEL_FAILED);
            }
        }
    }

    fn note_request_tunnel(&self, signal: u8) {
        if let Some(link) = &self.link {
            link.note_request_tunnel(signal);
        }
    }
}

/// Map a configured service protocol id to the bounded id reported on a
/// terminal capture event.
///
/// The worker API takes a `&'static str` and itself collapses any unbounded id
/// to `raw` with no reparse claim, so an unknown plugin id is reported as
/// `raw` here rather than being mislabelled as HTTP. Only native HTTP keeps
/// `entire_parse_supported = true`.
fn native_protocol_id(protocol_id: &str) -> &'static str {
    match protocol_id {
        "http" | "http1" | "http1.1" => "http",
        "utf8" | "utf-8" | "text" => "utf8",
        _ => "raw",
    }
}

fn milestone_framing(start: Option<&StartLine>) -> BodyFraming {
    let no_body_response = start
        .and_then(|start| start.status)
        .is_some_and(|status| (100..200).contains(&status) || status == 204 || status == 304);
    if no_body_response {
        BodyFraming::None
    } else {
        BodyFraming::CloseDelimited
    }
}

impl BoundarySink for CapturePipeline {
    fn message_started(&mut self, ordinal: u32, start: &StartLine, header_block: &[u8]) {
        // Pin the flow to a probe slot here, at request header completion: this is the
        // earliest point the probe path is known and the latest point before the final
        // job can be enqueued. Off by default, and a no-op for every non-probe flow.
        crate::inspection::capture::probe_trace::ProbeTrace::global()
            .pin(&self.flow_id, start.target.as_deref());
        self.begin_message(ordinal, Some(start.clone()), header_block);
        if self.direction == CaptureDirection::ClientToServer
            && let Some(link) = &self.link
        {
            // Delivered at header completion, before the request is forwarded:
            // the response can never be framed without it. No tunnel signal is
            // sent here — the request framer already knows it sent a CONNECT or
            // an upgrade, and the response must stay HTTP until its own final
            // status.
            let method = start.method.clone().unwrap_or_default();
            link.note_method(&method);
        }
    }

    fn message_bytes(&mut self, ordinal: u32, bytes: &[u8]) {
        if self.open.is_none() {
            self.begin_message(ordinal, None, bytes);
            return;
        }
        self.accumulate(bytes);
    }

    fn message_complete(&mut self, _ordinal: u32, end: &MessageEnd) {
        self.complete_message(end);
    }

    fn message_aborted(&mut self, _ordinal: u32, reason: &'static str, observed: u64) {
        if let Some(message) = self.open.as_mut() {
            message.terminal = Some((reason, true));
            message.wire = message.wire.max(observed);
        }
    }

    fn message_opaque(&mut self, _ordinal: u32, reason: &'static str, offset: u64) {
        if let Some(message) = self.open.as_mut() {
            message.terminal = Some((reason, false));
            message.wire = message.wire.max(offset);
            // `opaque_offset` is where opaque framing starts.
            //
            // - A header-level failure never framed a start line, so the whole
            //   message is opaque from byte 0.
            // - A body-level failure had a valid start line; L1's terminal
            //   offset is the point where framing stopped, so that is the real
            //   start of the untrusted region (never a fabricated 0).
            message.opaque_offset = Some(if message.start.is_some() { offset } else { 0 });
        }
    }
}

impl Drop for CapturePipeline {
    fn drop(&mut self) {
        // A dropped direction (service reload, task abort) still closes its
        // open message honestly instead of leaving a `started` row forever.
        self.finish("reset");
    }
}

#[cfg(test)]
mod tests;
