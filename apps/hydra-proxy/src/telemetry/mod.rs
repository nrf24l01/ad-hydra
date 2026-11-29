#[cfg(test)]
#[path = "capture_shutdown_tests.rs"]
mod capture_shutdown_tests;
pub mod capture_spool;
pub mod critical;
use crate::inspection::capture::store::CaptureStore;
use crate::inspection::capture::workers::CaptureWorkers;
use hydra_domain::{Service, Transport};
use hydra_wire::v1::{self, event::Payload};
use prost::Message as _;
use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::SystemTime,
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, broadcast};

/// Why a UDP datagram was discarded.
///
/// The total is `Telemetry::udp_dropped`, which is the status field
/// `dropped_udp_datagrams`; the per-reason split is kept for diagnostics and
/// tests so a drop can never be attributed to the wrong stage. `status()` is
/// the observable total; a per-reason status field would need a proto change.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UdpDrop {
    /// The bounded inbound queue (count or byte budget) was full.
    QueueFull,
    /// The client's session/mapping was gone or reset while its datagram (or
    /// its pending reply) was still outstanding.
    MappingLost,
    /// The socket refused the datagram (`try_send`/`try_send_to` would block or
    /// returned a short write).
    SendFailed,
    /// A rule or the size policy dropped the datagram.
    Policy,
    /// The datagram exceeded the 65,535-byte UDP payload bound.
    Oversize,
    /// The service's rate/byte budget refused the datagram.
    RateLimited,
    /// The flow cap or the service's concurrency cap refused a new session.
    Rejected,
    /// A receive/send error on the socket itself.
    Io,
    /// The kernel discarded the datagram because the socket receive queue was
    /// full before userspace could read it (`SK_MEMINFO_DROPS`). This is the
    /// only drop that happens before `recv_from` returns, so it must be
    /// sampled from the socket rather than observed per datagram.
    ReceiveOverflow,
    /// An upstream reply never arrived within the bounded reply deadline, so the
    /// mapping was retired and its outstanding requests were counted here. This
    /// is what keeps a lost reply from pinning a socket, a flow permit and a
    /// table slot forever.
    ReplyTimeout,
    /// A reply was read from the upstream but its mapping retired before it could
    /// be forwarded. The request is lost for this reason rather than as a
    /// timeout, and it is counted exactly once.
    ReplyAbandoned,
}

impl UdpDrop {
    pub const ALL: [Self; 11] = [
        Self::QueueFull,
        Self::MappingLost,
        Self::SendFailed,
        Self::Policy,
        Self::Oversize,
        Self::RateLimited,
        Self::Rejected,
        Self::Io,
        Self::ReceiveOverflow,
        Self::ReplyTimeout,
        Self::ReplyAbandoned,
    ];

    /// Stable reason label (tests and diagnostics).
    #[allow(dead_code)] // The status total is the observable field; labels are for tests/logs.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::QueueFull => "queue_full",
            Self::MappingLost => "mapping_lost",
            Self::SendFailed => "send_failed",
            Self::Policy => "policy",
            Self::Oversize => "oversize",
            Self::RateLimited => "rate_limited",
            Self::Rejected => "rejected",
            Self::Io => "io",
            Self::ReceiveOverflow => "receive_overflow",
            Self::ReplyTimeout => "reply_timeout",
            Self::ReplyAbandoned => "reply_abandoned",
        }
    }

    fn index(self) -> usize {
        match self {
            Self::QueueFull => 0,
            Self::MappingLost => 1,
            Self::SendFailed => 2,
            Self::Policy => 3,
            Self::Oversize => 4,
            Self::RateLimited => 5,
            Self::Rejected => 6,
            Self::Io => 7,
            Self::ReceiveOverflow => 8,
            Self::ReplyTimeout => 9,
            Self::ReplyAbandoned => 10,
        }
    }
}

/// Per-reason UDP drop counters.
#[derive(Debug, Default)]
pub struct UdpDropCounters([AtomicU64; UdpDrop::ALL.len()]);

impl UdpDropCounters {
    /// One reason's count.
    #[allow(dead_code)] // Diagnostics surface; the status field is the total.
    pub fn get(&self, reason: UdpDrop) -> u64 {
        self.0[reason.index()].load(Ordering::Relaxed)
    }

    /// Every reason with its count, for diagnostics and tests.
    #[allow(dead_code)] // Diagnostics surface; the status field is the total.
    pub fn snapshot(&self) -> Vec<(&'static str, u64)> {
        UdpDrop::ALL
            .iter()
            .map(|reason| (reason.as_str(), self.get(*reason)))
            .collect()
    }

    fn add(&self, reason: UdpDrop, count: u64) {
        if count > 0 {
            self.0[reason.index()].fetch_add(count, Ordering::Relaxed);
        }
    }
}

pub fn timestamp() -> prost_types::Timestamp {
    SystemTime::now().into()
}

/// The process-wide capture store and its reparse worker pool.
pub struct CaptureRuntime {
    pub store: Arc<CaptureStore>,
    pub workers: Arc<CaptureWorkers>,
}

pub struct Telemetry {
    pub(crate) request_checks: Arc<crate::request_checks::Checks>,
    pub forwarding: std::sync::RwLock<Option<Arc<crate::forwarding::Store>>>,
    pub budgets: std::sync::RwLock<
        std::collections::HashMap<String, Arc<crate::transport::protection::Budget>>,
    >,
    pub samples: std::sync::RwLock<Option<Arc<crate::samples::SampleRing>>>,
    pub history: std::sync::RwLock<Option<Arc<crate::history::HistoryStore>>>,
    pub flows: std::sync::Mutex<std::collections::BTreeSet<String>>,
    pub scanner: std::sync::RwLock<Option<Arc<crate::inspection::flags::Scanner>>>,
    pub critical: std::sync::RwLock<Option<Arc<critical::CriticalSpool>>>,
    pub protocols: std::sync::RwLock<Option<Arc<crate::inspection::protocols::Protocols>>>,
    /// Capture store and reparse workers. `None` unless capture is enabled in
    /// the validated proxy config; the relay then runs exactly as before.
    pub capture: std::sync::RwLock<Option<Arc<CaptureRuntime>>>,
    /// Durable capture-event spool. Installed by the Task 10/11 wiring; when it
    /// is absent, capture publication is live-only and makes no durability
    /// claim.
    pub capture_spool:
        std::sync::RwLock<Option<Arc<crate::telemetry::capture_spool::CaptureSpool>>>,
    pub hit_counts: std::sync::Mutex<std::collections::BTreeMap<String, u64>>,
    pub rules: std::sync::RwLock<Arc<hydra_filter_engine::CompiledSnapshot>>,
    pub epoch: String,
    pub started_at: prost_types::Timestamp,
    pub active: AtomicU64,
    pub dropped: AtomicU64,
    pub rejected: AtomicU64,
    pub udp_dropped: AtomicU64,
    /// Per-reason split of `udp_dropped`; the total stays the status field.
    pub udp_drops: UdpDropCounters,
    /// Capture events dropped or refused (capability gate, projection, budget).
    pub capture_unsupported: AtomicU64,
    pub capture_dropped: AtomicU64,
    /// Live capture-capable telemetry subscribers. Capture events are published
    /// only while this is non-zero; otherwise they are counted and dropped
    /// locally instead of pretending Core will persist them.
    capture_capable: AtomicU64,
    /// Capture was configured on but could not be opened; the relay runs without
    /// it and the status must say so instead of reporting zeroes as healthy.
    capture_unavailable: AtomicBool,
    pub events: broadcast::Sender<v1::Event>,
    pub permits: Arc<Semaphore>,
    pub subscribers: Arc<Semaphore>,
}
impl Telemetry {
    #[cfg(test)]
    pub fn new(max_flows: usize) -> Arc<Self> {
        Self::with_request_checks(max_flows, Default::default())
    }

    pub(crate) fn with_request_checks(
        max_flows: usize,
        request_checks: crate::request_checks::Checks,
    ) -> Arc<Self> {
        let (events, _) = broadcast::channel(1024);
        Arc::new(Self {
            request_checks: Arc::new(request_checks),
            forwarding: Default::default(),
            budgets: Default::default(),
            samples: std::sync::RwLock::new(None),
            history: std::sync::RwLock::new(None),
            flows: std::sync::Mutex::new(Default::default()),
            scanner: std::sync::RwLock::new(None),
            critical: std::sync::RwLock::new(None),
            protocols: std::sync::RwLock::new(None),
            capture: std::sync::RwLock::new(None),
            capture_spool: std::sync::RwLock::new(None),
            hit_counts: std::sync::Mutex::new(Default::default()),
            rules: std::sync::RwLock::new(Arc::new(
                hydra_filter_engine::CompiledSnapshot::compile(
                    hydra_domain::RuleSnapshot::default(),
                    &[],
                )
                .expect("empty rules"),
            )),
            epoch: uuid::Uuid::new_v4().to_string(),
            started_at: timestamp(),
            active: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
            rejected: AtomicU64::new(0),
            udp_dropped: AtomicU64::new(0),
            udp_drops: UdpDropCounters::default(),
            capture_unsupported: AtomicU64::new(0),
            capture_dropped: AtomicU64::new(0),
            capture_capable: AtomicU64::new(0),
            capture_unavailable: AtomicBool::new(false),
            events,
            permits: Arc::new(Semaphore::new(max_flows)),
            subscribers: Arc::new(Semaphore::new(4)),
        })
    }
    /// Count `count` discarded datagrams against one reason.
    ///
    /// Every discard in the UDP path goes through here, so the status total
    /// `dropped_udp_datagrams` is the sum of all reasons and a datagram can
    /// never vanish without moving that counter.
    pub fn drop_udp_reason(
        &self,
        budget: &crate::transport::protection::Budget,
        reason: UdpDrop,
        count: u64,
    ) {
        if count == 0 {
            return;
        }
        for _ in 0..count {
            budget.dropped_datagram();
        }
        self.udp_dropped.fetch_add(count, Ordering::Relaxed);
        self.udp_drops.add(reason, count);
    }

    /// Count one discarded datagram.
    pub fn drop_udp(&self, budget: &crate::transport::protection::Budget) {
        self.drop_udp_reason(budget, UdpDrop::Policy, 1);
    }

    /// Per-reason drop snapshot (diagnostics/tests).
    ///
    /// The status-observable total is `udp_dropped` (`dropped_udp_datagrams`);
    /// a per-reason status field would need a proto change, which this task
    /// must not make.
    #[allow(dead_code)]
    pub fn udp_drop_snapshot(&self) -> Vec<(&'static str, u64)> {
        self.udp_drops.snapshot()
    }
    pub fn configure_protection(&self, services: &[Service]) {
        let mut budgets = self.budgets.write().unwrap_or_else(|e| e.into_inner());
        budgets.retain(|id, b| services.iter().any(|s| s.id == *id) || Arc::strong_count(b) > 1);
        for service in services {
            budgets
                .entry(service.id.clone())
                .or_insert_with(|| crate::transport::protection::Budget::new(&service.id))
                .configure(service.protection.clone());
        }
    }
    pub fn budget(&self, service: &Service) -> Arc<crate::transport::protection::Budget> {
        if let Some(b) = self
            .budgets
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&service.id)
        {
            return b.clone();
        }
        let mut budgets = self.budgets.write().unwrap_or_else(|e| e.into_inner());
        budgets
            .entry(service.id.clone())
            .or_insert_with(|| {
                let b = crate::transport::protection::Budget::new(&service.id);
                b.configure(service.protection.clone());
                b
            })
            .clone()
    }
    /// Record that capture was configured but is not running.
    pub fn mark_capture_unavailable(&self) {
        self.capture_unavailable.store(true, Ordering::Release);
    }

    /// True when capture is configured but could not be started.
    ///
    /// The status owner (Task 8 `control.rs`) must report this instead of
    /// `capture_protocol_version = 1`; `capture_runtime()` already returns
    /// `None` in that case, so a status built from it is honest either way.
    #[allow(dead_code)] // Consumed by the status wiring that reads it explicitly.
    pub fn capture_unavailable(&self) -> bool {
        self.capture_unavailable.load(Ordering::Acquire)
    }

    /// Install the capture runtime (store + reparse workers) once at startup.
    pub fn install_capture(&self, runtime: Arc<CaptureRuntime>) {
        *self.capture.write().unwrap_or_else(|e| e.into_inner()) = Some(runtime);
    }

    /// The running capture store and workers, if capture is enabled.
    ///
    /// Task 8 (bounded body fetch) reads raw prefixes through the returned
    /// store; it is stable for the process lifetime, not per flow.
    pub fn capture_runtime(&self) -> Option<(Arc<CaptureStore>, Arc<CaptureWorkers>)> {
        self.capture
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|runtime| (runtime.store.clone(), runtime.workers.clone()))
    }

    /// Take the durable spool out for an off-runtime shutdown.
    ///
    /// Its writer thread joins on `Drop`, so it must be removed from the shared
    /// telemetry and dropped on a blocking thread together with the runtime.
    pub fn take_capture_spool(&self) -> Option<Arc<crate::telemetry::capture_spool::CaptureSpool>> {
        self.capture_spool
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .take()
    }

    /// Take the capture runtime out for an off-runtime shutdown.
    ///
    /// Dropping the store/worker graph joins threads, so it must never run on a
    /// Tokio worker thread or while relay tasks are still using it.
    pub fn take_capture(&self) -> Option<Arc<CaptureRuntime>> {
        self.capture
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .take()
    }

    /// Install the durable capture-event spool (Task 10/11 wiring).
    #[allow(dead_code)]
    pub fn install_capture_spool(&self, spool: Arc<crate::telemetry::capture_spool::CaptureSpool>) {
        *self
            .capture_spool
            .write()
            .unwrap_or_else(|e| e.into_inner()) = Some(spool);
    }

    /// The installed durable spool, if any. Task 11 reads it for status/replay.
    #[allow(dead_code)]
    pub fn capture_spool(&self) -> Option<Arc<crate::telemetry::capture_spool::CaptureSpool>> {
        self.capture_spool
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Stable store handle for the bounded body-fetch RPC (Task 8).
    pub fn capture_store(&self) -> Option<Arc<CaptureStore>> {
        self.capture
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|runtime| runtime.store.clone())
    }

    /// Bounded, synchronous capture sink. Holds a weak telemetry handle so the
    /// store/worker graph cannot keep the process alive in a cycle.
    pub fn capture_sink(
        self: &Arc<Self>,
    ) -> Arc<dyn crate::inspection::capture::workers::CapturePublisher> {
        CaptureSink::new(self)
    }

    pub fn apply_history_services(&self, services: &[Service]) {
        if let Some(history) = self
            .history
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
        {
            history.apply_services(services);
        }
    }
    /// Record a single capture-capable subscriber (the brief's
    /// `set_capture_capable`).
    ///
    /// The capability is set from `StreamTelemetryRequest.capture_protocol_version`
    /// by the telemetry stream: an older Core never receives capture events, so
    /// the Proxy counts them as unsupported instead of dropping them silently.
    /// Because several subscribers can coexist, the stream uses the counted
    /// [`Telemetry::capture_stream_opened`]/[`Telemetry::capture_stream_closed`]
    /// pair; this setter is the single-subscriber form.
    #[allow(dead_code)] // Single-subscriber form; the stream uses the counted pair.
    pub fn set_capture_capable(&self, capable: bool) {
        self.capture_capable
            .store(u64::from(capable), Ordering::Release);
    }

    pub fn capture_capable(&self) -> bool {
        self.capture_capable.load(Ordering::Acquire) > 0
    }

    /// A telemetry subscriber that declared capture support connected.
    pub fn capture_stream_opened(&self) {
        self.capture_capable.fetch_add(1, Ordering::AcqRel);
    }

    /// That subscriber disconnected; other subscribers keep capture enabled.
    pub fn capture_stream_closed(&self) {
        let mut current = self.capture_capable.load(Ordering::Acquire);
        while current > 0 {
            match self.capture_capable.compare_exchange_weak(
                current,
                current - 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return,
                Err(actual) => current = actual,
            }
        }
    }

    /// Publish one capture event on the live telemetry path.
    ///
    /// Returns `false` when Core is not capture-capable; the event is counted
    /// as `capture_unsupported` and never buffered here. A projection that
    /// cannot fit Core's per-event budget is counted as `capture_dropped` rather
    /// than poisoning a whole batch. Live-only: durable spool replay is a later
    /// task and is not claimed here.
    pub fn capture(&self, event: crate::inspection::capture::workers::CaptureEvent) -> bool {
        let Some(projected) = project_capture(&event.message) else {
            self.capture_dropped.fetch_add(1, Ordering::Relaxed);
            return false;
        };
        let wire = v1::Event {
            event_id: event.event_id,
            occurred_at: Some(timestamp()),
            service_id: event.message.service_id.clone(),
            flow_id: event.message.flow_id.clone(),
            payload: Some(Payload::Capture(projected)),
            ..Default::default()
        };
        // The durable spool is the single delivery channel for capture events
        // when it is installed: Core consumes it by sequence, so a second live
        // copy would be a duplicate row. Without a spool (tests, an instance
        // started before the spool existed) the live broadcast is used and the
        // event stays explicitly live-only (`capture_sequence = 0`).
        if let Some(spool) = self
            .capture_spool
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
        {
            return match spool.try_admit(wire) {
                crate::telemetry::capture_spool::AdmissionOutcome::Admitted => true,
                _ => {
                    self.capture_dropped.fetch_add(1, Ordering::Relaxed);
                    false
                }
            };
        }
        if !self.capture_capable() {
            self.capture_unsupported.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        if self.events.send(wire).is_err() {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        true
    }

    pub fn decoder_error(&self, service: &str, flow: &str, reason: &str) {
        self.emit(
            service,
            flow,
            Payload::Loss(v1::EventLoss {
                count: 1,
                reason: reason.into(),
                ..Default::default()
            }),
        );
    }
    pub fn replace_rules(&self, compiled: hydra_filter_engine::CompiledSnapshot) {
        let ids: std::collections::BTreeSet<_> = compiled.rule_ids().map(str::to_owned).collect();
        let mut counts = self.hit_counts.lock().unwrap_or_else(|e| e.into_inner());
        counts.retain(|id, _| ids.contains(id));
        for id in ids {
            counts.entry(id).or_insert(0);
        }
        drop(counts);
        *self.rules.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(compiled);
    }
    pub fn evaluate(
        &self,
        service: &Service,
        flow_id: &str,
        fields: &std::collections::BTreeMap<String, hydra_domain::FieldValue>,
        safe_http: bool,
        message_id: &str,
    ) -> Option<hydra_domain::Action> {
        let rules = self.rules.read().unwrap_or_else(|e| e.into_inner()).clone();
        let result = rules.evaluate(&hydra_domain::EvaluationContext {
            service_id: &service.id,
            transport: service.transport,
            fields,
            now_ms: crate::state::now().saturating_mul(1000),
            safe_http,
        });
        self.record_evaluation(service, flow_id, message_id, result)
    }
    pub fn evaluate_stream_sizes(
        &self,
        service: &Service,
        flow_id: &str,
        fields: &std::collections::BTreeMap<String, hydra_domain::FieldValue>,
    ) -> Option<hydra_domain::Action> {
        let rules = self.rules.read().unwrap_or_else(|e| e.into_inner()).clone();
        let result = rules.evaluate_stream_sizes(&hydra_domain::EvaluationContext {
            service_id: &service.id,
            transport: service.transport,
            fields,
            now_ms: crate::state::now().saturating_mul(1000),
            safe_http: false,
        });
        self.record_evaluation(service, flow_id, "", result)
    }
    fn record_evaluation(
        &self,
        service: &Service,
        flow_id: &str,
        message_id: &str,
        result: hydra_domain::Evaluation,
    ) -> Option<hydra_domain::Action> {
        if result.state_exhausted {
            self.decoder_error(&service.id, flow_id, "rate_limit_state_exhausted");
        }
        for hit in result.hits {
            if let Some(count) = self
                .hit_counts
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get_mut(&hit.rule_id)
            {
                *count = count.saturating_add(1);
            }
            self.emit(
                &service.id,
                flow_id,
                Payload::RuleHit(v1::RuleHit {
                    blocked: hit.blocked,
                    rule_id: hit.rule_id,
                    action: hydra_wire::rules::action_code(&hit.action),
                    mode: if hit.mode == hydra_domain::Mode::Shadow {
                        1
                    } else {
                        2
                    },
                    message_id: message_id.into(),
                }),
            );
        }
        result.action
    }
    pub fn message(
        &self,
        service: &str,
        flow: &str,
        message: hydra_protocol_sdk::ParsedMessage,
        size: usize,
    ) -> String {
        let message_id = uuid::Uuid::new_v4().to_string();
        let direction = message.direction;
        let fields = message
            .fields
            .iter()
            .map(|(k, v)| {
                (
                    k.clone(),
                    hydra_wire::rules::value_to_wire(&crate::inspection::domain_value(v)),
                )
            })
            .collect();
        if let Some(scanner) = self
            .scanner
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
        {
            let values = message
                .fields
                .iter()
                .map(|(k, v)| (k.clone(), crate::inspection::domain_value(v)))
                .collect();
            self.findings(
                service,
                flow,
                &message_id,
                direction,
                scanner.scan_fields(&values),
            );
        }
        self.emit(
            service,
            flow,
            Payload::Message(v1::ParsedMessage {
                message_id: message_id.clone(),
                protocol_id: message.protocol,
                message_type: message.message_type,
                direction: match message.direction {
                    hydra_protocol_sdk::Direction::ClientToServer => 1,
                    hydra_protocol_sdk::Direction::ServerToClient => 2,
                },
                fields: Some(v1::FieldObject { fields }),
                original_size: size.min(u32::MAX as usize) as u32,
                sample_id: String::new(),
                truncated: false,
            }),
        );
        message_id
    }
    pub fn findings(
        &self,
        service: &str,
        flow: &str,
        message: &str,
        direction: hydra_protocol_sdk::Direction,
        values: Vec<String>,
    ) {
        if values.len() == 256 {
            self.decoder_error(service, flow, "flag_findings_limit");
        }
        for _value in values {
            self.emit(
                service,
                flow,
                Payload::Flag(v1::FlagFinding {
                    finding_id: uuid::Uuid::new_v4().to_string(),
                    flag_value: String::new(),
                    source_kind: "own_exposed".into(),
                    message_id: message.into(),
                    direction: if direction == hydra_protocol_sdk::Direction::ClientToServer {
                        1
                    } else {
                        2
                    },
                }),
            );
        }
    }
    pub fn emit(&self, service: &str, flow: &str, payload: Payload) {
        let event = v1::Event {
            event_id: uuid::Uuid::new_v4().to_string(),
            occurred_at: Some(timestamp()),
            service_id: service.into(),
            flow_id: flow.into(),
            payload: Some(payload),
            ..Default::default()
        };
        if matches!(event.payload, Some(Payload::Flag(_))) {
            if let Some(spool) = self
                .critical
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .as_ref()
            {
                spool.try_emit(event);
            } else {
                self.dropped.fetch_add(1, Ordering::Relaxed);
            }
            return;
        }
        if self.events.send(event).is_err() {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
    pub fn open(
        self: &Arc<Self>,
        service: &Service,
        client: SocketAddr,
        permit: OwnedSemaphorePermit,
    ) -> Flow {
        let id = uuid::Uuid::new_v4().to_string();
        let history = if service.retain_history {
            self.history
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .as_ref()
                .and_then(|store| {
                    if service.transport == Transport::Udp {
                        store.begin_udp(id.clone(), service.id.clone(), service.protocol_id.clone())
                    } else {
                        store.begin(id.clone(), service.id.clone(), service.protocol_id.clone())
                    }
                })
        } else {
            None
        };
        let history_truncated = service.retain_history && history.is_none();
        let flow = Flow {
            protection: None,
            scanner: std::sync::Mutex::new(
                self.scanner
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .as_ref()
                    .map(|s| s.session()),
            ),
            transport: service.transport,
            id,
            service: service.id.clone(),
            telemetry: self.clone(),
            up: AtomicU64::new(0),
            down: AtomicU64::new(0),
            body_sizes: std::sync::Mutex::new(crate::inspection::body_size::BodySizes::default()),
            reported_message: std::sync::atomic::AtomicBool::new(false),
            reason: "closed".into(),
            history: std::sync::Mutex::new(history),
            history_truncated: std::sync::atomic::AtomicBool::new(history_truncated),
            _permit: permit,
        };
        self.flows
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(flow.id.clone());
        self.active.fetch_add(1, Ordering::Relaxed);
        self.emit(
            &flow.service,
            &flow.id,
            Payload::FlowOpened(v1::FlowOpened {
                transport: match service.transport {
                    Transport::Tcp => 1,
                    Transport::Udp => 2,
                },
                client: Some(endpoint(client)),
                upstream: Some(endpoint(service.effective_upstream())),
            }),
        );
        flow
    }
}
fn endpoint(addr: SocketAddr) -> v1::Endpoint {
    v1::Endpoint {
        ip: addr.ip().to_string(),
        port: addr.port().into(),
    }
}
pub struct Flow {
    pub protection: Option<crate::transport::protection::Lease>,
    scanner: std::sync::Mutex<Option<crate::inspection::flags::FlagSession>>,
    transport: Transport,
    pub id: String,
    service: String,
    telemetry: Arc<Telemetry>,
    pub up: AtomicU64,
    pub down: AtomicU64,
    pub body_sizes: std::sync::Mutex<crate::inspection::body_size::BodySizes>,
    pub reported_message: std::sync::atomic::AtomicBool,
    pub reason: String,
    history: std::sync::Mutex<Option<crate::history::HistoryWriter>>,
    history_truncated: std::sync::atomic::AtomicBool,
    _permit: OwnedSemaphorePermit,
}
impl Flow {
    pub fn forwarded(&self, bytes: usize, up: bool) {
        if up {
            self.up.fetch_add(bytes as u64, Ordering::Relaxed);
        } else {
            self.down.fetch_add(bytes as u64, Ordering::Relaxed);
        }
        if let Some(lease) = &self.protection {
            lease.0.forwarded(bytes, up);
        }
    }

    pub fn record_history(&self, direction: hydra_protocol_sdk::Direction, bytes: &[u8]) {
        if let Some(history) = self
            .history
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_mut()
        {
            history.record(direction, bytes);
        }
    }
    pub fn scan(&self, direction: hydra_protocol_sdk::Direction, bytes: &[u8]) {
        if let Some(samples) = self
            .telemetry
            .samples
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
        {
            samples.try_capture(&self.id, bytes);
        }
        let values = if self.transport == Transport::Udp {
            self.telemetry
                .scanner
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .as_ref()
                .map(|s| s.scan(bytes))
                .unwrap_or_default()
        } else {
            self.scanner
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .as_mut()
                .map(|s| s.feed(direction, bytes))
                .unwrap_or_default()
        };
        self.telemetry
            .findings(&self.service, &self.id, "", direction, values);
    }
}
impl Drop for Flow {
    fn drop(&mut self) {
        if !self.reported_message.load(Ordering::Relaxed) {
            let sizes = self.body_sizes.get_mut().unwrap_or_else(|e| e.into_inner());
            for direction in [
                hydra_protocol_sdk::Direction::ClientToServer,
                hydra_protocol_sdk::Direction::ServerToClient,
            ] {
                if let Some((message, size)) = sizes.summary(
                    direction,
                    if self.transport == Transport::Udp {
                        "datagram"
                    } else {
                        "stream"
                    },
                ) {
                    self.telemetry
                        .message(&self.service, &self.id, message, size);
                }
            }
        }
        let history_truncated = self
            .history
            .get_mut()
            .unwrap_or_else(|e| e.into_inner())
            .take()
            .is_some_and(|history| {
                history.finish(
                    SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_millis()
                        .min(i64::MAX as u128) as i64,
                    self.up.load(Ordering::Relaxed),
                    self.down.load(Ordering::Relaxed),
                )
            })
            || self.history_truncated.load(Ordering::Relaxed);
        self.telemetry
            .flows
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.id);
        self.telemetry.active.fetch_sub(1, Ordering::Relaxed);
        self.telemetry.emit(
            &self.service,
            &self.id,
            Payload::FlowClosed(v1::FlowClosed {
                bytes_client_to_server: self.up.load(Ordering::Relaxed),
                bytes_server_to_client: self.down.load(Ordering::Relaxed),
                reason: self.reason.clone(),
                history_truncated,
            }),
        );
    }
}

/// Core's per-event field budget (`traffic::repository::field`). An event above
/// it is rejected as a whole batch by Core, so a capture projection must stay
/// under it or be dropped here with an explicit counter.
pub(crate) const CORE_EVENT_BUDGET: usize = 49_152;

/// Largest header block a capture event carries (12 KiB capture-content budget,
/// distinct from L1's 16 KiB framing cap).
const CAPTURE_HEADER_BYTES_BUDGET: usize = 12 * 1024;
/// Largest number of ordered header/trailer fields in one event.
const CAPTURE_FIELD_COUNT_BUDGET: usize = 64;

/// Project a domain capture message onto the bounded wire shape.
///
/// Raw bytes never travel in the event: the projection carries `body_ref` plus
/// a bounded preview. Headers, trailers, typed fields and the preview are
/// truncated (with their `*_truncated` flags) until the encoded event fits
/// Core's budget. Returns `None` only if the fixed part alone cannot fit, which
/// is a programming error rather than a data condition.
pub(crate) fn project_capture(
    message: &hydra_domain::capture::CaptureMessage,
) -> Option<v1::CaptureMessage> {
    let mut capture = hydra_wire::capture::to_proto(message);
    let mut header_bytes = capture
        .headers
        .iter()
        .map(|field| field.name.len() + field.value.len())
        .sum::<usize>();
    if capture.headers.len() > CAPTURE_FIELD_COUNT_BUDGET
        || header_bytes > CAPTURE_HEADER_BYTES_BUDGET
    {
        let mut kept = Vec::with_capacity(CAPTURE_FIELD_COUNT_BUDGET);
        let mut used = 0usize;
        for field in capture.headers.drain(..) {
            let len = field.name.len() + field.value.len();
            if kept.len() >= CAPTURE_FIELD_COUNT_BUDGET
                || used.saturating_add(len) > CAPTURE_HEADER_BYTES_BUDGET
            {
                continue;
            }
            used = used.saturating_add(len);
            kept.push(field);
        }
        capture.headers = kept;
        capture.headers_truncated = true;
        header_bytes = used;
    }
    if capture.trailers.len() > CAPTURE_FIELD_COUNT_BUDGET {
        capture.trailers.truncate(CAPTURE_FIELD_COUNT_BUDGET);
        capture.trailers_truncated = true;
    }
    let _ = header_bytes;
    if capture.encoded_len() <= CORE_EVENT_BUDGET {
        return Some(capture);
    }
    // Supplemental data goes first, in reverse priority: typed fields, then
    // trailers, then headers, then the preview. The raw reference stays.
    if capture.fields.is_some() {
        capture.fields = None;
        capture.fields_truncated = true;
        if capture.encoded_len() <= CORE_EVENT_BUDGET {
            return Some(capture);
        }
    }
    if !capture.trailers.is_empty() {
        capture.trailers.clear();
        capture.trailers_truncated = true;
        if capture.encoded_len() <= CORE_EVENT_BUDGET {
            return Some(capture);
        }
    }
    while !capture.headers.is_empty() {
        capture.headers.pop();
        capture.headers_truncated = true;
        if capture.encoded_len() <= CORE_EVENT_BUDGET {
            return Some(capture);
        }
    }
    if !capture.preview.is_empty() {
        capture.preview.clear();
        capture.preview_truncated = true;
        if capture.encoded_len() <= CORE_EVENT_BUDGET {
            return Some(capture);
        }
    }
    None
}

/// Bounded, synchronous capture sink for the relay and reparse workers.
///
/// Publication is an enqueue onto the existing bounded telemetry broadcast; it
/// never awaits, never touches disk and never blocks on Core. The telemetry
/// handle is weak so the store/worker graph cannot form a reference cycle.
pub struct CaptureSink {
    telemetry: std::sync::Weak<Telemetry>,
}

impl CaptureSink {
    pub fn new(telemetry: &Arc<Telemetry>) -> Arc<Self> {
        Arc::new(Self {
            telemetry: Arc::downgrade(telemetry),
        })
    }
}

impl crate::inspection::capture::workers::CapturePublisher for CaptureSink {
    fn publish(&self, event: crate::inspection::capture::workers::CaptureEvent) {
        if let Some(telemetry) = self.telemetry.upgrade() {
            telemetry.capture(event);
        }
    }
}
