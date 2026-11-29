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
//!   counters and opaque flag. One direction's failure never touches the other.
//! - Request methods are delivered to the response direction at request header
//!   completion (before the request is forwarded), through a bounded relay
//!   link. A missing method makes the response `opaque` (`method_unknown`);
//!   HEAD is never guessed.
//! - Exactly one writer publishes a message's capture events: L2 workers when a
//!   start line was framed (milestones and finals), otherwise this pipeline
//!   publishes the terminal `opaque`/`incomplete` event itself.
//! - Capture is observational: it never changes relay bytes and never touches
//!   the enforcement decoder, its buffers or its framing policy.

use super::store::{AppendOutcome, CaptureStore, MessageHandle};
use super::workers::{CaptureEvent, CapturePublisher, CaptureWorkers};
use hydra_domain::capture::{
    CAPTURE_PIPELINE_OPEN_MAX, CaptureBodyRef, CaptureCounters, CaptureDirection, CaptureMessage,
    CaptureMessageId, CapturePlacement, CaptureState, PreviewMode,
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

/// Cross-direction relay link: bounded request methods plus tunnel signals.
///
/// The request pipeline records a method at header completion (inside
/// [`BoundarySink::message_started`], before the header block is forwarded) and
/// the response pipeline drains it before its next feed. The queue is bounded
/// by L1's `METHOD_QUEUE_MAX`; overflow makes the response `opaque` with
/// `method_queue_limit` instead of guessing HEAD.
#[derive(Debug, Default)]
pub struct CaptureLink {
    methods: Mutex<VecDeque<(String, bool)>>,
    tunnel: AtomicU8,
}

const LINK_METHOD_MAX: usize = 128;
const TUNNEL_NONE: u8 = 0;
const TUNNEL_PENDING: u8 = 1;
const TUNNEL_ESTABLISHED: u8 = 2;
const TUNNEL_FAILED: u8 = 3;

impl CaptureLink {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn note_method(&self, method: &str, connect: bool) {
        let mut methods = self.methods.lock().unwrap_or_else(|e| e.into_inner());
        if methods.len() < LINK_METHOD_MAX {
            methods.push_back((method.to_owned(), connect));
        }
    }

    fn take_methods(&self) -> Vec<(String, bool)> {
        let mut methods = self.methods.lock().unwrap_or_else(|e| e.into_inner());
        methods.drain(..).collect()
    }

    fn note_tunnel(&self, signal: u8) {
        self.tunnel.store(signal, Ordering::Release);
    }

    fn take_tunnel(&self) -> u8 {
        self.tunnel.swap(TUNNEL_NONE, Ordering::AcqRel)
    }
}

/// Both direction pipelines for one flow, plus the cross-direction link.
///
/// Each direction has its own framer, accumulator and counters; the shared
/// bounded link only carries request methods and tunnel signals. The two relay
/// direction tasks (TCP) or the receive/reply tasks (UDP) take one mutex each,
/// so capture work never serializes the two directions against each other for
/// longer than one `on_bytes` call.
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
        let sink = crate::telemetry::CaptureSink::new(telemetry);
        let link = CaptureLink::new();
        let up = CapturePipeline::new(
            store.clone(),
            workers.clone(),
            service,
            flow_id,
            CaptureDirection::ClientToServer,
            true,
        )
        .with_sink(sink.clone())
        .with_link(link.clone());
        let down = CapturePipeline::new(
            store,
            workers,
            service,
            flow_id,
            CaptureDirection::ServerToClient,
            true,
        )
        .with_sink(sink)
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
    /// Terminal events published directly because no L2 job was scheduled.
    pub direct_publications: u64,
    /// Tunnel payload bytes counted but not stored as HTTP.
    pub tunnel_bytes: u64,
}

struct OpenMessage {
    id: CaptureMessageId,
    handle: Option<MessageHandle>,
    start: Option<StartLine>,
    framing: BodyFraming,
    wire: u64,
    admitted: u64,
    body_seen: u64,
    /// The store refused further bytes (cap, backpressure, unavailable).
    store_broken: Option<&'static str>,
    /// A milestone/final job exists for this message; workers publish it.
    submitted: bool,
    /// L1 terminal reason and whether it was an abort (reset/EOF-incomplete).
    terminal: Option<(&'static str, bool)>,
}

/// One capture pipeline per flow direction.
pub struct CapturePipeline {
    store: Arc<CaptureStore>,
    workers: Arc<CaptureWorkers>,
    sink: Option<Arc<dyn CapturePublisher>>,
    service_id: String,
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
    /// tell a CONNECT/upgrade response without reading framer internals.
    response_methods: VecDeque<String>,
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
            sink: None,
            service_id: service.id.clone(),
            flow_id: flow_id.to_owned(),
            direction,
            enabled,
            framing_supported: service.protocol_id == "http",
            framer: Some(BoundaryFramer::new(direction)),
            link: None,
            open: None,
            ordinal_offset: 0,
            framer_ordinals: 0,
            response_methods: VecDeque::new(),
            open_messages: 0,
            finished: false,
            counters: PipelineCounters::default(),
            last_reason: None,
        }
    }

    /// Attach the bounded publication sink used for messages that have no L2
    /// job (unframed protocols and header-level failures).
    pub fn with_sink(mut self, sink: Arc<dyn CapturePublisher>) -> Self {
        self.sink = Some(sink);
        self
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
    pub fn direction(&self) -> CaptureDirection {
        self.direction
    }

    #[cfg(test)]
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
        if !self.framing_supported {
            // Raw/WASM/UTF-8/framing profiles: one opaque accumulator per
            // direction. No message boundary is invented.
            self.accumulate(bytes);
            return;
        }
        // Bytes this message had already received before this read, so the
        // undelivered opaque tail can be measured below.
        let wire_before = self.open.as_ref().map(|open| open.wire).unwrap_or(0);
        // Feed in bounded steps: L1 caps one `feed` at 64 messages / 256 KiB
        // and returns the consumed count, so the rest is fed again rather than
        // dropped or mistaken for an opaque tail.
        let mut offset = 0usize;
        while offset < bytes.len() {
            let state = self.framer_state();
            if matches!(state, FramingState::TunnelPending | FramingState::Tunnel) {
                // Post-upgrade payload: observed and counted, never reparsed as
                // HTTP and never queued for the store as a message.
                self.counters.tunnel_bytes = self
                    .counters
                    .tunnel_bytes
                    .saturating_add((bytes.len() - offset) as u64);
                break;
            }
            if matches!(state, FramingState::Opaque | FramingState::Done) {
                // Framing ended for this direction. Post-terminal bytes are
                // still observed: tunnel payload is counted, an opaque tail is
                // accumulated so the raw prefix stays complete.
                if state == FramingState::Tunnel {
                    self.counters.tunnel_bytes = self
                        .counters
                        .tunnel_bytes
                        .saturating_add((bytes.len() - offset) as u64);
                } else {
                    self.accumulate(&bytes[offset..]);
                }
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
        // L1 reports the bytes it consumed but stops attributing them to the
        // message at the failure point. Every remaining observed byte still
        // belongs to the raw prefix, so an unframed accumulator takes them.
        if self.framer_state() == FramingState::Opaque
            && let Some(open) = self.open.as_mut()
        {
            let delivered = open.wire.saturating_sub(wire_before);
            if delivered < bytes.len() as u64 {
                let tail = bytes[delivered as usize..].to_vec();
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
        // An unframed accumulator (opaque tail or non-HTTP protocol) is
        // published here: it has no L2 job, so this pipeline is its only writer.
        if let Some(open) = self.open.take() {
            self.open_messages = self.open_messages.saturating_sub(1);
            match open.terminal {
                // L1 could not frame the message at all: there is no trustworthy
                // framing to reparse with, so this pipeline publishes the honest
                // `opaque` terminal itself (raw bytes stay in the store).
                Some((terminal, false)) => {
                    self.publish_direct(&open, CaptureState::Opaque, terminal);
                    self.last_reason = Some(terminal);
                }
                // A framed message that was cut short: the final job reports it
                // as aborted, never as a clean final.
                Some((terminal, true)) if open.submitted => {
                    self.submit_final(&open, None, ParseCompletion::Aborted);
                    self.last_reason = Some(terminal);
                }
                Some((terminal, true)) => {
                    self.publish_direct(&open, CaptureState::Aborted, terminal);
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
                    if let Some(reason) = open.store_broken {
                        self.publish_direct(&open, CaptureState::Incomplete, reason);
                    } else {
                        let reason = if self.framing_supported {
                            "incomplete"
                        } else {
                            "unsupported_protocol"
                        };
                        let state = if self.framing_supported {
                            CaptureState::Incomplete
                        } else {
                            CaptureState::Opaque
                        };
                        self.publish_direct(&open, state, reason);
                    }
                }
            }
        }
        self.last_reason = if clean { None } else { Some(reason) };
    }

    /// Terminal framing reason observed for this direction, if any.
    ///
    /// Part of the per-direction `DecodeOutcome` contract; the relay surfaces it
    /// through diagnostics once the status fields exist (Task 13).
    #[cfg(test)]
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
            for (method, connect) in link.take_methods() {
                if self.response_methods.len() < LINK_METHOD_MAX {
                    self.response_methods.push_back(method.clone());
                }
                let note = framer.note_request_method(&method, connect);
                if note == hydra_protocol_runtime::http_stream::MethodNote::Full {
                    // The framer records the overflow itself and makes the next
                    // response `opaque` with `method_queue_limit`.
                    tracing::debug!(flow = %self.flow_id, "capture method queue full");
                }
            }
            self.framer = Some(framer);
        }
        match link.take_tunnel() {
            TUNNEL_PENDING => {
                if let Some(framer) = self.framer.as_mut() {
                    framer.tunnel_pending();
                }
            }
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

    fn framer_state(&self) -> FramingState {
        self.framer
            .as_ref()
            .map(BoundaryFramer::state)
            .unwrap_or(FramingState::Idle)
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
        });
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
        if message.store_broken.is_some() {
            counters.unstored_bytes = counters.unstored_bytes.saturating_add(bytes.len() as u64);
            return;
        }
        let Some(handle) = message.handle.as_ref() else {
            message.store_broken = Some("store_unavailable");
            counters.unstored_bytes = counters.unstored_bytes.saturating_add(bytes.len() as u64);
            return;
        };
        match store.append(handle, bytes) {
            Ok(AppendOutcome::Appended { prefix_len }) => {
                counters.stored_bytes = counters
                    .stored_bytes
                    .saturating_add(prefix_len.saturating_sub(message.admitted));
                message.admitted = prefix_len;
            }
            Ok(AppendOutcome::OverCap { prefix_len }) => {
                counters.stored_bytes = counters
                    .stored_bytes
                    .saturating_add(prefix_len.saturating_sub(message.admitted));
                counters.unstored_bytes =
                    counters.unstored_bytes.saturating_add(bytes.len() as u64);
                message.admitted = prefix_len;
                message.store_broken = Some("message_cap");
            }
            Ok(AppendOutcome::Backpressured) => {
                // Never retry a partially admitted chunk: the stored prefix is
                // exactly what the store accepted.
                counters.unstored_bytes =
                    counters.unstored_bytes.saturating_add(bytes.len() as u64);
                message.store_broken = Some("append_queue_full");
            }
            Err(error) => {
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
            self.publish_direct(message, CaptureState::Incomplete, "store_unavailable");
            return;
        };
        let final_len = message.admitted;
        if final_len == 0 {
            self.publish_direct(message, CaptureState::Incomplete, "store_unavailable");
            return;
        }
        let framing = framing.unwrap_or(message.framing);
        self.workers.observe_final(
            message.id.clone(),
            self.service_id.clone(),
            final_len,
            message.wire,
            start,
            framing,
            message
                .handle
                .as_ref()
                .map(|handle| handle.placement)
                .unwrap_or(CapturePlacement::Ram),
            completion,
        );
    }

    /// Publish a terminal event for a message no L2 job owns.
    fn publish_direct(&mut self, message: &OpenMessage, state: CaptureState, reason: &'static str) {
        let Some(sink) = self.sink.clone() else {
            return;
        };
        // The admitted length is the generation this pipeline handed to the
        // store; the store's own counters only add placement and durability.
        let prefix_len = message.admitted;
        let (durable, placement) = match message.handle.as_ref() {
            Some(handle) => {
                // Make the store record terminal without claiming durability, so
                // retention and eviction treat the message as finished while its
                // bytes stay readable.
                self.store.abort(handle, reason);
                match self.store.status(handle) {
                    Ok(status) => (status.durable_prefix, status.placement),
                    Err(_) => (0, handle.placement),
                }
            }
            None => (0, CapturePlacement::Ram),
        };
        let message_type = message
            .start
            .as_ref()
            .map(|start| start.message_type.to_owned())
            .unwrap_or_else(|| {
                if self.framing_supported {
                    "message".to_owned()
                } else {
                    "raw".to_owned()
                }
            });
        let body_ref = message.handle.as_ref().map(|handle| CaptureBodyRef {
            store_id: handle.store_id.clone(),
            message_id: message.id.as_string(),
            generation: prefix_len,
            prefix_len,
            placement,
        });
        let event = CaptureEvent {
            event_id: uuid::Uuid::new_v4().to_string(),
            message: CaptureMessage {
                message_id: message.id.as_string(),
                flow_id: self.flow_id.clone(),
                service_id: self.service_id.clone(),
                direction: self.direction,
                protocol_id: if self.framing_supported {
                    "http".to_owned()
                } else {
                    "raw".to_owned()
                },
                message_type,
                state,
                revision: 1,
                generation: prefix_len,
                prefix_len,
                ordinal: message.id.ordinal,
                entire_parse: false,
                entire_parse_supported: self.framing_supported,
                headers: Vec::new(),
                trailers: Vec::new(),
                headers_truncated: false,
                trailers_truncated: false,
                preview_mode: PreviewMode::None,
                preview: Vec::new(),
                preview_offset: 0,
                preview_truncated: false,
                fields: Default::default(),
                fields_truncated: false,
                reason: reason.to_owned(),
                opaque_offset: (state == CaptureState::Opaque).then_some(0),
                counters: CaptureCounters {
                    wire_bytes: message.wire,
                    durable_prefix: durable,
                    body_bytes_seen: message.body_seen,
                    ..CaptureCounters::default()
                },
                placement,
                body_ref,
            },
            terminal: true,
        };
        sink.publish(event);
        self.counters.direct_publications = self.counters.direct_publications.saturating_add(1);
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
            self.publish_direct(&message, CaptureState::Incomplete, reason);
        }
        self.apply_tunnel_transition(start.as_ref());
    }

    /// Tunnels end HTTP framing for a direction; payload bytes stay counted and
    /// visible but are never reparsed as a new message.
    ///
    /// - A CONNECT/upgrade request completes: its own direction stops framing
    ///   (post-request bytes are tunnel payload).
    /// - A 101 response, or a 2xx answer to CONNECT, completes: both directions
    ///   become `tunnel`.
    fn apply_tunnel_transition(&mut self, start: Option<&StartLine>) {
        let Some(start) = start else {
            return;
        };
        if self.direction == CaptureDirection::ClientToServer {
            let connect = start
                .method
                .as_deref()
                .is_some_and(|method| method.eq_ignore_ascii_case("CONNECT"));
            if connect {
                if let Some(framer) = self.framer.as_mut() {
                    framer.tunnel_pending();
                }
            }
            return;
        }
        let status = start.status.unwrap_or(0);
        if status >= 200 {
            let method = self.response_methods.pop_front();
            let connect = method
                .as_deref()
                .is_some_and(|method| method.eq_ignore_ascii_case("CONNECT"));
            if status == 101 || (connect && (200..300).contains(&status)) {
                if let Some(framer) = self.framer.as_mut() {
                    framer.tunnel_pending();
                    framer.tunnel_established();
                }
                if let Some(link) = &self.link {
                    link.note_tunnel(TUNNEL_ESTABLISHED);
                }
            }
        }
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
        self.begin_message(ordinal, Some(start.clone()), header_block);
        if self.direction == CaptureDirection::ClientToServer {
            let method = start.method.clone().unwrap_or_default();
            let connect = method.eq_ignore_ascii_case("CONNECT");
            if let Some(link) = &self.link {
                // Delivered at header completion, before the request is
                // forwarded: the response can never be framed without it.
                link.note_method(&method, connect);
                if connect {
                    link.note_tunnel(TUNNEL_PENDING);
                }
            }
        } else if start.status == Some(101)
            && let Some(link) = &self.link
        {
            link.note_tunnel(TUNNEL_PENDING);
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
