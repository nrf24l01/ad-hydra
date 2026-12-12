//! NFQUEUE INLINE packet enforcement.
//!
//! INLINE is a *packet-level* decision path: nft selectors place scoped packets
//! into an owned NFQUEUE, and the queue worker evaluates the queued transport
//! payload against the applied INLINE rules and submits exactly one verdict
//! per ticket. Non-claims, documented here and in the UI text:
//!
//! * **No first-response guarantee.** The verdict applies to this packet only;
//!   an earlier packet of the same flow may already have been released.
//! * **TCP retransmission re-inspection.** A dropped TCP segment may be
//!   retransmitted and will be inspected again; INLINE is not connection
//!   termination (`DropPacket` is never `DropConnection`).
//! * **Fragments/GSO-truncated payloads are typed incomplete** and follow the
//!   rule's `on_incomplete` disposition instead of the expression outcome.
//! * **Fail-open.** Backend unavailability or admission overflow releases
//!   packets with an honest counter, never silently; the nft rules use the
//!   `bypass` flag so an unbound queue accepts traffic.
//!
//! Capture TCX programs are untouched by this module; it never rewrites a
//! packet and never modifies qdiscs, routes or foreign firewall state. The
//! owned nft table is `hydra_inline_<instance>`; `remove_all` deletes exactly
//! that table.

pub mod backend;
pub mod lifecycle;
pub mod queue;
pub mod ruleset;

#[cfg(test)]
mod tests;

use crate::config::scope::ScopeService;
use crate::inspection::rules::RuleCoordinator;
use backend::{InlineBackend, InlineError, InlineVerdict, QueueFacts};
use hydra_domain::FieldValue;
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

/// Hard bound: at most two queues are evaluated concurrently. One queue
/// serves the client-to-service selectors and one the service-to-client
/// selectors; the bound documents the maximum the two-direction slice uses.
pub const MAX_CONCURRENT_QUEUES: usize = 2;

/// One scoped service selector inside the queue worker.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InlineScope {
    pub service_id: String,
    pub transport: crate::flows::Transport,
    pub local: IpAddr,
    pub ports: Vec<u16>,
}

impl InlineScope {
    /// Build the INLINE scopes of a validated plan. Services in other modes
    /// never enter the packet decision path.
    pub fn from_plan(services: &[ScopeService]) -> Vec<Self> {
        services
            .iter()
            .filter(|service| service.inspection_mode == hydra_domain::InspectionMode::Inline)
            .map(|service| Self {
                service_id: service.service_id.clone(),
                transport: service.transport,
                local: service.local_address,
                ports: service.ports.clone(),
            })
            .collect()
    }
}

/// Engine bounds, mirrored from the validated `[inline]` configuration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InlineEngineConfig {
    /// The client-to-service direction queue (`queue_start`). Queue identity
    /// decides direction attribution, so the engine must know both numbers.
    pub queue_num: u16,
    /// The service-to-client direction queue (`queue_start + 1`).
    pub reply_queue_num: u16,
    /// Total payload bytes a single admitted packet may occupy. A packet whose
    /// payload exceeds this is released immediately (fail-open) and counted:
    /// evaluating it could not be bounded, so no expression outcome over it
    /// would be honest. Cross-packet bounding is the kernel queue-length
    /// bound (`queue_len_default`), not a userspace admission counter.
    pub payload_budget_bytes: u64,
}

impl InlineEngineConfig {
    pub fn from_config(config: &crate::config::InlineConfig) -> Self {
        Self {
            queue_num: config.queue_start,
            reply_queue_num: config.queue_start.saturating_add(1),
            payload_budget_bytes: config.payload_budget_bytes,
        }
    }
}

/// Honest packet-path counters. Every failure releases the packet and counts,
/// never silently drops without a verdict.
#[derive(Default)]
pub struct InlineCounters {
    pub received: AtomicU64,
    pub scope_miss: AtomicU64,
    pub parse_failed_allow: AtomicU64,
    pub admission_full: AtomicU64,
    pub unavailable_allow: AtomicU64,
    pub incomplete_deny: AtomicU64,
    pub incomplete_allow: AtomicU64,
    /// Packets released fail-open because a governing python rule's checker
    /// answered Unknown and the rule's `on_error` is allow. Never silent.
    pub checker_fail_allow: AtomicU64,
    /// Packets dropped fail-closed because a governing python rule's checker
    /// answered Unknown and the rule's `on_error` is deny.
    pub checker_fail_deny: AtomicU64,
    pub dropped: AtomicU64,
    pub accepted: AtomicU64,
    pub submitted: AtomicU64,
    pub verdict_errors: AtomicU64,
    /// Packets the kernel dropped from a full queue before userspace ever saw
    /// them. A real loss, never recoverable; surfaced in status.
    pub kernel_overflow: AtomicU64,
}

impl InlineCounters {
    pub fn snapshot(&self) -> BTreeMap<&'static str, u64> {
        [
            ("received", self.received.load(Ordering::Relaxed)),
            ("scope_miss", self.scope_miss.load(Ordering::Relaxed)),
            (
                "parse_failed_allow",
                self.parse_failed_allow.load(Ordering::Relaxed),
            ),
            (
                "admission_full",
                self.admission_full.load(Ordering::Relaxed),
            ),
            (
                "unavailable_allow",
                self.unavailable_allow.load(Ordering::Relaxed),
            ),
            (
                "incomplete_deny",
                self.incomplete_deny.load(Ordering::Relaxed),
            ),
            (
                "incomplete_allow",
                self.incomplete_allow.load(Ordering::Relaxed),
            ),
            (
                "checker_fail_allow",
                self.checker_fail_allow.load(Ordering::Relaxed),
            ),
            (
                "checker_fail_deny",
                self.checker_fail_deny.load(Ordering::Relaxed),
            ),
            ("dropped", self.dropped.load(Ordering::Relaxed)),
            ("accepted", self.accepted.load(Ordering::Relaxed)),
            ("submitted", self.submitted.load(Ordering::Relaxed)),
            (
                "verdict_errors",
                self.verdict_errors.load(Ordering::Relaxed),
            ),
            (
                "kernel_overflow",
                self.kernel_overflow.load(Ordering::Relaxed),
            ),
        ]
        .into_iter()
        .collect()
    }
}

/// The INLINE decision engine. It owns the backend, evaluates queued packets
/// against the applied compiled snapshot and submits exactly one verdict per
/// ticket. No method is async; the worker loop drives it from a blocking
/// thread.
pub struct InlineEngine {
    backend: Box<dyn InlineBackend>,
    rules: Option<Arc<RuleCoordinator>>,
    scopes: Vec<InlineScope>,
    config: InlineEngineConfig,
    counters: InlineCounters,
}

impl InlineEngine {
    pub fn new(
        backend: Box<dyn InlineBackend>,
        rules: Option<Arc<RuleCoordinator>>,
        scopes: Vec<InlineScope>,
        config: InlineEngineConfig,
    ) -> Self {
        Self {
            backend,
            rules,
            scopes,
            config,
            counters: InlineCounters::default(),
        }
    }

    pub fn counters(&self) -> &InlineCounters {
        &self.counters
    }

    pub fn scopes(&self) -> &[InlineScope] {
        &self.scopes
    }

    /// Process one queued packet end to end: decide and submit the verdict.
    /// The return value mirrors the submitted verdict; submission errors are
    /// counted (`verdict_errors`) because the kernel retransmit/fail-open
    /// behaviour still applies.
    pub fn process_packet(&mut self, packet: queue::QueuedPacket) -> InlineVerdict {
        self.counters.received.fetch_add(1, Ordering::Relaxed);
        let verdict = self.decide(&packet);
        self.submit(packet.ticket, verdict);
        verdict
    }

    /// Decide one packet. Every path returns a verdict; none panics or blocks.
    /// The worker is synchronous and single-threaded, so cross-packet
    /// bounding is the kernel queue length; the userspace admission bound is
    /// per packet: one payload, at most `payload_budget_bytes`.
    fn decide(&mut self, packet: &queue::QueuedPacket) -> InlineVerdict {
        if packet.skb.len() as u64 > self.config.payload_budget_bytes {
            self.counters.admission_full.fetch_add(1, Ordering::Relaxed);
            return InlineVerdict::Accept;
        }
        self.decide_admitted(packet)
    }

    fn decide_admitted(&mut self, packet: &queue::QueuedPacket) -> InlineVerdict {
        let envelope = match queue::parse_envelope(&packet.skb) {
            Ok(envelope) => envelope,
            Err(_) => {
                // A packet whose envelope cannot be parsed (non-first IPv4
                // fragment, malformed header) can never be matched to a scope.
                // Releasing it with a counter is the honest fail-open; the
                // kernel `bypass` flag has the same semantics for queues
                // without a bound listener.
                self.counters
                    .parse_failed_allow
                    .fetch_add(1, Ordering::Relaxed);
                return InlineVerdict::Accept;
            }
        };
        let (scope, direction) = if packet.queue_num == self.config.reply_queue_num {
            // Reply-direction packets were scoped by their nft selectors (a
            // conntrack reply of a DNAT'd connection, or a locally generated
            // service reply): attribute them to the single active scope
            // without envelope address matching. Activation enforces exactly
            // one scope, so queue identity is unambiguous.
            let scope = if self.scopes.len() == 1 {
                Some(&self.scopes[0])
            } else {
                None
            };
            match scope {
                Some(scope) => (scope, crate::flows::Direction::ServerToClient),
                None => {
                    self.counters.scope_miss.fetch_add(1, Ordering::Relaxed);
                    return InlineVerdict::Accept;
                }
            }
        } else {
            match self.match_scope_to_local(&envelope) {
                Some(matched) => matched,
                None => {
                    self.counters.scope_miss.fetch_add(1, Ordering::Relaxed);
                    return InlineVerdict::Accept;
                }
            }
        };

        let incomplete =
            packet.gso || (packet.skb.len() as u32) < packet.original_len || envelope.incomplete;
        let Some(snapshot) = self.rules.as_ref().and_then(|rules| rules.compiled()) else {
            // No applied snapshot: fail-open with an honest counter. The
            // coordinator is shared with the capture path, so this also covers
            // the window before Core's first rule apply.
            self.counters
                .unavailable_allow
                .fetch_add(1, Ordering::Relaxed);
            return InlineVerdict::Accept;
        };

        let fields = evaluation_fields(&envelope, incomplete, direction);
        let context = hydra_domain::EvaluationContext {
            service_id: &scope.service_id,
            transport: match scope.transport {
                crate::flows::Transport::Tcp => hydra_domain::Transport::Tcp,
                crate::flows::Transport::Udp => hydra_domain::Transport::Udp,
            },
            fields: &fields,
            now_ms: crate::capture::task::now_ms(),
            safe_http: false,
        };

        if incomplete {
            // GSO-offloaded or copy-range truncated: no expression outcome over
            // the visible bytes is reliable, so the spec's completeness
            // contract decides.
            let deny = snapshot.packet_incomplete_fallback(&context);
            if deny {
                self.counters
                    .incomplete_deny
                    .fetch_add(1, Ordering::Relaxed);
                return InlineVerdict::Drop;
            }
            self.counters
                .incomplete_allow
                .fetch_add(1, Ordering::Relaxed);
            return InlineVerdict::Accept;
        }

        let evaluation = snapshot.evaluate_packet(&context);
        let coordinator_stats = self.rules.as_ref().map(|rules| rules.stats());
        for hit in &evaluation.hits {
            if let Some(stats) = coordinator_stats.as_ref() {
                stats.hit(&hit.rule_id);
            }
        }
        if let Some(hydra_domain::Action::DropPacket) = evaluation.action
            && evaluation.hits.iter().any(|h| h.blocked)
        {
            return InlineVerdict::Drop;
        }
        if evaluation.action.is_some() {
            // A terminal regex decision (explicit allow, or a drop action the
            // packet path cannot enforce) ends evaluation: python rules run
            // only when no regex rule decided, preserving precedence.
            return InlineVerdict::Accept;
        }
        self.decide_python(&snapshot, &context)
    }

    /// Decide by the snapshot's python rules when the pure engine made no
    /// terminal decision. Blocking by design: the worker thread is held for
    /// at most `governing rules × pool deadline`; packets arriving meanwhile
    /// wait in the kernel queue, whose length is bounded and whose overflow
    /// is counted (`kernel_overflow`).
    ///
    /// A checker Match maps onto the rule's action exactly like a regex hit;
    /// NoMatch continues to the next rule; any Unknown (timeout, missing
    /// program, pool unavailable, spawn failure) applies that rule's
    /// `inspection.on_error` disposition and is always counted — a fail-open
    /// release is never silent.
    fn decide_python(
        &self,
        snapshot: &hydra_filter_engine::CompiledSnapshot,
        context: &hydra_domain::EvaluationContext<'_>,
    ) -> InlineVerdict {
        // Only enforce rules that still govern *this packet* may decide:
        // mode/expiry/scope/direction gating matches the regex packet path
        // (`python_rule_ids_for_packet`). The telemetry path's mode-agnostic
        // accessor (`python_rule_ids_for`) must never feed a verdict.
        let rule_ids = snapshot.python_rule_ids_for_packet(context);
        if rule_ids.is_empty() {
            return InlineVerdict::Accept;
        }
        let payload = match context.fields.get("raw.bytes") {
            Some(hydra_domain::FieldValue::Bytes(bytes)) => bytes.as_slice(),
            _ => return InlineVerdict::Accept,
        };
        let stats = self.rules.as_ref().map(|rules| rules.stats());
        // A missing coordinator or pool is the capture path's `no_pool`
        // unknown; the first governing rule's disposition still decides and
        // counts, so a disabled pool never silently skips rules.
        let checker = self.rules.as_ref().and_then(|rules| rules.python_checker());
        for rule_id in rule_ids {
            let outcome = match checker.as_ref() {
                Some(checker) => checker.check_blocking(&crate::inspection::python::raw_request(rule_id, payload)),
                None => crate::inspection::python::PythonOutcome::Unknown("no_pool"),
            };
            match outcome {
                crate::inspection::python::PythonOutcome::Match => {
                    if let Some(stats) = stats.as_ref() {
                        stats.hit(rule_id);
                    }
                    // First match decides, identical to the regex mapping.
                    return match snapshot.rule_action(rule_id) {
                        Some(hydra_domain::Action::DropPacket) => InlineVerdict::Drop,
                        _ => InlineVerdict::Accept,
                    };
                }
                crate::inspection::python::PythonOutcome::NoMatch => {}
                crate::inspection::python::PythonOutcome::Unknown(reason) => {
                    if let Some(stats) = stats.as_ref() {
                        stats.unknown(&format!("{rule_id}:{reason}"));
                    }
                    let deny = snapshot.rule_inspection(rule_id).is_some_and(|spec| {
                        spec.on_error == hydra_domain::InspectionFallback::Deny
                    });
                    if deny {
                        self.counters
                            .checker_fail_deny
                            .fetch_add(1, Ordering::Relaxed);
                        return InlineVerdict::Drop;
                    }
                    self.counters
                        .checker_fail_allow
                        .fetch_add(1, Ordering::Relaxed);
                    return InlineVerdict::Accept;
                }
            }
        }
        InlineVerdict::Accept
    }

    /// Match the envelope to one INLINE scope in the client-to-service
    /// direction: the queued packet's destination must be the configured
    /// service endpoint. Service-to-client packets arrive on the dedicated
    /// reply queue and are attributed without address matching, so a client
    /// ephemeral source port can never collide into a scope.
    fn match_scope_to_local(
        &self,
        envelope: &queue::PacketEnvelope,
    ) -> Option<(&InlineScope, crate::flows::Direction)> {
        for scope in &self.scopes {
            if scope.transport.as_str() != envelope.transport_kind {
                continue;
            }
            if envelope.dst == scope.local && scope.ports.contains(&envelope.dst_port) {
                return Some((scope, crate::flows::Direction::ClientToServer));
            }
        }
        None
    }

    /// Submit the verdict. Submission and receipt are counted separately:
    /// `submitted` counts what the engine handed to the backend, `received`
    /// counts what the kernel queued.
    fn submit(&mut self, ticket: u32, verdict: InlineVerdict) {
        match self.backend.verdict(ticket, verdict) {
            Ok(()) => {
                self.counters.submitted.fetch_add(1, Ordering::Relaxed);
                match verdict {
                    InlineVerdict::Accept => {
                        self.counters.accepted.fetch_add(1, Ordering::Relaxed);
                    }
                    InlineVerdict::Drop => {
                        self.counters.dropped.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
            Err(_) => {
                self.counters.verdict_errors.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Take one packet from the queue, if one is ready. Non-blocking: the
    /// worker polls this between shutdown checks.
    pub fn recv(&mut self) -> Result<Option<queue::QueuedPacket>, InlineError> {
        self.backend.recv()
    }

    /// Install the selectors for one activation through the backend.
    pub fn install(&mut self, plan: &ruleset::SelectorPlan) -> Result<QueueFacts, InlineError> {
        self.backend.install_selectors(plan)
    }

    /// Remove every selector. Idempotent through the backend contract.
    pub fn remove_all(&mut self) -> Result<(), InlineError> {
        self.backend.remove_all()
    }

    /// Probe the queue mechanism without installing anything.
    pub fn probe(&mut self) -> Result<QueueFacts, InlineError> {
        self.backend.probe()
    }
}

/// Evaluation fields for one queued packet. `raw.bytes` is the captured
/// transport payload; packet-local metadata fields mirror the shared contract.
fn evaluation_fields(
    envelope: &queue::PacketEnvelope,
    incomplete: bool,
    direction: crate::flows::Direction,
) -> BTreeMap<String, FieldValue> {
    let mut fields = BTreeMap::new();
    fields.insert(
        "raw.bytes".to_owned(),
        FieldValue::Bytes(envelope.payload_bytes().to_vec()),
    );
    fields.insert("raw.truncated".to_owned(), FieldValue::Bool(incomplete));
    fields.insert(
        "direction".to_owned(),
        FieldValue::String(direction.as_str().to_owned()),
    );
    fields.insert(
        "network.src_ip".to_owned(),
        FieldValue::String(envelope.src.to_string()),
    );
    fields.insert(
        "network.src_port".to_owned(),
        FieldValue::Uint(u64::from(envelope.src_port)),
    );
    fields.insert(
        "network.dst_ip".to_owned(),
        FieldValue::String(envelope.dst.to_string()),
    );
    fields.insert(
        "network.dst_port".to_owned(),
        FieldValue::Uint(u64::from(envelope.dst_port)),
    );
    fields.insert(
        "transport.kind".to_owned(),
        FieldValue::String(envelope.transport_kind.to_owned()),
    );
    fields
}
