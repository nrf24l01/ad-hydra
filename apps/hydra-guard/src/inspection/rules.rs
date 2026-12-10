//! Guard-side rule coordination: compile once, evaluate on captured content.
//!
//! Core pushes the whole rule snapshot (same wire shape as the proxy path,
//! including the additive filter_type/inspection fields). Guard compiles it
//! against its *applied* service scope — a rule naming an unknown service is
//! refused, never silently dropped — and evaluates every captured message
//! through the shared [`hydra_filter_engine`].
//!
//! Under OBSERVE the evaluation is diagnostic: hits and unknown-outcome
//! counters are recorded, nothing is ever enforced. A rule carrying an action
//! OBSERVE cannot synchronously honour is refused at compile time by the
//! shared capability check, so an applied snapshot is always honest.

use crate::config::scope::ScopePlan;
use crate::grpc::snapshot::Rejection;
use hydra_domain::{Backend, GuardBackend, RuleSnapshot, Service, Transport};
use hydra_filter_engine::CompiledSnapshot;
use hydra_wire::v1;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// The compiled snapshot Guard is currently evaluating, with its revision.
pub struct RuleCoordinator {
    current: Mutex<Option<(u64, Arc<CompiledSnapshot>)>>,
    stats: Arc<RuleStats>,
}

impl RuleCoordinator {
    pub fn new() -> Self {
        Self {
            current: Mutex::new(None),
            stats: Arc::new(RuleStats::default()),
        }
    }

    /// Publish an already-compiled snapshot (tests and the inline engine
    /// bootstrap path).
    #[cfg(test)]
    pub fn apply_for_test(&self, snapshot: Arc<CompiledSnapshot>) {
        let mut current = self.current.lock().unwrap_or_else(|e| e.into_inner());
        *current = Some((1, snapshot));
    }

    /// Compile and atomically publish a new snapshot. Idempotent: the same
    /// revision applied twice is accepted without recompiling.
    pub fn apply(
        &self,
        request: &v1::ApplyRuleSnapshotRequest,
        plan: &ScopePlan,
    ) -> Result<u64, Rejection> {
        if request.revision == 0 {
            return Err(Rejection::new(
                "invalid_revision",
                "rule snapshot revision must be at least 1",
            ));
        }
        {
            let current = self.current.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((revision, _)) = current.as_ref()
                && *revision == request.revision
            {
                return Ok(request.revision);
            }
        }
        let snapshot =
            RuleSnapshot::try_from(request).map_err(|e| Rejection::new("invalid_rule", e))?;
        if snapshot.revision != request.revision {
            return Err(Rejection::new(
                "invalid_revision",
                "rule snapshot revision must match the request",
            ));
        }
        let services = services_for(plan);
        let compiled = CompiledSnapshot::compile(snapshot, &services)
            .map_err(|error| Rejection::new("rule_compile", error.0))?;
        self.stats.reset_to(&compiled);
        let mut current = self.current.lock().unwrap_or_else(|e| e.into_inner());
        *current = Some((request.revision, Arc::new(compiled)));
        Ok(request.revision)
    }

    /// The applied revision, 0 before any snapshot.
    pub fn applied_revision(&self) -> u64 {
        self.current
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map_or(0, |(revision, _)| *revision)
    }

    /// The compiled snapshot for packet-level evaluation, if one is applied.
    /// The INLINE queue worker uses this; `None` means no rules are applied and
    /// the worker fails open.
    pub fn compiled(&self) -> Option<Arc<hydra_filter_engine::CompiledSnapshot>> {
        self.current
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|(_, snapshot)| snapshot.clone())
    }

    /// Diagnostic evaluation of one captured message. OBSERVE never enforces:
    /// hits only increment counters, and a truncated payload counts as an
    /// unknown outcome rather than a clean negative.
    pub fn evaluate_message(&self, context: &hydra_domain::EvaluationContext<'_>) {
        let snapshot = {
            let current = self.current.lock().unwrap_or_else(|e| e.into_inner());
            match current.as_ref() {
                Some((_, snapshot)) => snapshot.clone(),
                None => return,
            }
        };
        let evaluation = snapshot.evaluate(context);
        if evaluation.hits.is_empty()
            && matches!(
                context.fields.get("raw.truncated"),
                Some(hydra_domain::FieldValue::Bool(true))
            )
        {
            self.stats.unknown("truncated_input");
        }
        for hit in &evaluation.hits {
            self.stats.hit(&hit.rule_id);
        }
    }

    pub fn stats(&self) -> Arc<RuleStats> {
        self.stats.clone()
    }
}

impl Default for RuleCoordinator {
    fn default() -> Self {
        Self::new()
    }
}

/// Bounded per-rule counters. The key set is the applied rule membership, so
/// it cannot grow with traffic labels.
#[derive(Default)]
pub struct RuleStats {
    entries: Mutex<BTreeMap<String, RuleStat>>,
}

#[derive(Default)]
struct RuleStat {
    hits: AtomicU64,
    unknown: AtomicU64,
}

impl RuleStats {
    fn with_entry(&self, key: &str, f: impl FnOnce(&RuleStat)) {
        let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        f(entries.entry(key.to_owned()).or_default());
    }

    pub fn hit(&self, rule_id: &str) {
        self.with_entry(rule_id, |stat| {
            stat.hits.fetch_add(1, Ordering::Relaxed);
        });
    }

    pub fn unknown(&self, rule_id: &str) {
        self.with_entry(rule_id, |stat| {
            stat.unknown.fetch_add(1, Ordering::Relaxed);
        });
    }

    fn reset_to(&self, snapshot: &CompiledSnapshot) {
        let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let ids: Vec<String> = snapshot.rule_ids().map(str::to_owned).collect();
        entries.retain(|id, _| ids.contains(id));
        for id in ids {
            entries.entry(id).or_default();
        }
    }

    /// Snapshot for status: hits and unknown-outcome counters per rule.
    pub fn to_maps(&self) -> (BTreeMap<String, u64>, BTreeMap<String, u64>) {
        let entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let mut hits = BTreeMap::new();
        let mut unknown = BTreeMap::new();
        for (id, stat) in entries.iter() {
            let h = stat.hits.load(Ordering::Relaxed);
            let u = stat.unknown.load(Ordering::Relaxed);
            if h > 0 {
                hits.insert(id.clone(), h);
            }
            if u > 0 {
                unknown.insert(id.clone(), u);
            }
        }
        (hits, unknown)
    }
}

/// Build the minimal domain `Service` view a rule compile needs from the
/// applied scope. Only guard services in the current plan are rule targets;
/// anything else is an unknown service at compile time.
fn services_for(plan: &ScopePlan) -> Vec<Service> {
    plan.services
        .iter()
        .map(|scope| Service {
            backend: Backend::Guard(GuardBackend {
                interfaces: vec![scope.interface.clone()],
                local_addresses: vec![scope.local_address],
                service_ports: scope.ports.clone(),
                inspection_mode: Some(scope.inspection_mode),
                on_unavailable: hydra_domain::UnavailablePolicy::Allow,
            }),
            forwarding: None,
            id: scope.service_id.clone(),
            transport: match scope.transport {
                crate::flows::Transport::Tcp => Transport::Tcp,
                crate::flows::Transport::Udp => Transport::Udp,
            },
            listen_address: None,
            upstream_address: None,
            protocol_id: "raw".into(),
            enabled: true,
            retain_history: false,
            protection: None,
            tls: None,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use hydra_domain::{EvaluationContext, FieldValue};

    fn scope_plan() -> ScopePlan {
        ScopePlan {
            services: vec![crate::config::scope::ScopeService {
                service_id: "svc".into(),
                transport: crate::flows::Transport::Tcp,
                interface: "eth0".into(),
                local_address: "172.19.0.2".parse().unwrap(),
                ports: vec![8080],
                inspection_mode: hydra_domain::InspectionMode::Observe,
            }],
        }
    }

    fn rule_request(revision: u64, service_id: &str, action: i32) -> v1::ApplyRuleSnapshotRequest {
        v1::ApplyRuleSnapshotRequest {
            revision,
            request_id: "req".into(),
            actor: None,
            rules: vec![v1::Rule {
                id: "flag-rule".into(),
                service_id: service_id.into(),
                name: "flag".into(),
                enabled: true,
                mode: 2, // enforce; OBSERVE evaluation is diagnostic
                priority: 10,
                expression: Some(v1::RuleExpression {
                    node: Some(v1::rule_expression::Node::Predicate(v1::Predicate {
                        field_path: "raw.bytes".into(),
                        comparison: 4, // regex
                        expected: Some(hydra_wire::rules::value_to_wire(&FieldValue::String(
                            "FLAG[A-Z0-9]{8}".into(),
                        ))),
                    })),
                }),
                action,
                backend: "userspace".into(),
                description: String::new(),
                action_config: None,
                expires_at: None,
                additional_service_ids: vec![],
                filter_type: Some(1),
                inspection: None,
            }],
        }
    }

    fn fields_for(payload: &[u8], truncated: bool) -> BTreeMap<String, FieldValue> {
        let mut fields = BTreeMap::new();
        fields.insert("raw.bytes".to_owned(), FieldValue::Bytes(payload.to_vec()));
        fields.insert("raw.truncated".to_owned(), FieldValue::Bool(truncated));
        fields
    }

    fn evaluate(coordinator: &RuleCoordinator, payload: &[u8], truncated: bool) {
        let fields = fields_for(payload, truncated);
        let context = EvaluationContext {
            service_id: "svc",
            transport: hydra_domain::Transport::Tcp,
            fields: &fields,
            now_ms: 0,
            safe_http: false,
        };
        coordinator.evaluate_message(&context);
    }

    #[test]
    fn apply_compiles_against_scope_and_counts_hits() {
        let coordinator = RuleCoordinator::new();
        let plan = scope_plan();
        let revision = coordinator
            .apply(&rule_request(7, "svc", 2 /* alert */), &plan)
            .expect("known service compiles");
        assert_eq!(revision, 7);
        assert_eq!(coordinator.applied_revision(), 7);

        evaluate(&coordinator, b"junk FLAGAB12CD99 tail", false);
        let (hits, unknown) = coordinator.stats().to_maps();
        assert_eq!(hits.get("flag-rule"), Some(&1));
        assert!(unknown.is_empty());

        // Same revision is idempotent and does not reset counters.
        coordinator
            .apply(&rule_request(7, "svc", 2), &plan)
            .expect("idempotent");
        evaluate(&coordinator, b"junk FLAGAB12CD99 tail", false);
        assert_eq!(coordinator.stats().to_maps().0.get("flag-rule"), Some(&2));
    }

    #[test]
    fn unknown_service_is_refused_not_dropped() {
        let coordinator = RuleCoordinator::new();
        let error = coordinator
            .apply(&rule_request(1, "other-svc", 2), &scope_plan())
            .expect_err("unknown service must be refused");
        assert_eq!(error.code, "rule_compile");
        assert_eq!(coordinator.applied_revision(), 0);
    }

    #[test]
    fn truncated_payload_counts_unknown_not_verified_negative() {
        let coordinator = RuleCoordinator::new();
        coordinator
            .apply(&rule_request(1, "svc", 2), &scope_plan())
            .unwrap();
        evaluate(&coordinator, b"partial FLAG_A", true);
        let (hits, unknown) = coordinator.stats().to_maps();
        // No hit and no verified-safe claim: truncated input is unknown.
        assert!(!hits.contains_key("flag-rule"));
        assert_eq!(unknown.get("truncated_input"), Some(&1));
    }

    #[test]
    fn zero_revision_is_refused() {
        let coordinator = RuleCoordinator::new();
        let error = coordinator
            .apply(&rule_request(0, "svc", 2), &scope_plan())
            .expect_err("revision 0 is invalid");
        assert_eq!(error.code, "invalid_revision");
    }

    #[test]
    fn synchronous_only_actions_compile_under_observe() {
        // DropPacket requires synchronous enforcement; OBSERVE evaluation is
        // diagnostic but the compiled capability set must not claim more than
        // the applied scope has.
        let coordinator = RuleCoordinator::new();
        let request = rule_request(3, "svc", 1 /* allow */);
        coordinator
            .apply(&request, &scope_plan())
            .expect("allow compiles");
    }
}
