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

/// One per-message diagnostic inspection record, attached to the capture
/// event and surfaced by Core as `inspection.hits`. Bounded by rule count.
#[derive(Clone, Debug)]
pub struct HitRecord {
    pub rule_id: String,
    /// Domain action name (`alert`, `drop_packet`, ...).
    pub action: String,
    pub outcome: &'static str,
    /// Unknown-outcome reason; empty on a hit.
    pub reason: String,
}

impl HitRecord {
    pub const HIT: &'static str = "hit";
    pub const UNKNOWN: &'static str = "unknown";
}

/// The compiled snapshot Guard is currently evaluating, with its revision.
pub struct RuleCoordinator {
    current: Mutex<Option<(u64, Arc<CompiledSnapshot>)>>,
    stats: Arc<RuleStats>,
    /// Bumped on every applied snapshot; python check tasks compare against
    /// it before recording so a replaced snapshot never receives stale counts.
    generation: Arc<std::sync::atomic::AtomicU64>,
    /// Bounded python checker pool handle for `filter_type: python` rules.
    /// `None` disables execution: python rules then evaluate to Unknown
    /// (counted per rule), never silently skipped.
    python: std::sync::Mutex<Option<crate::inspection::python::PythonChecker>>,
}

impl RuleCoordinator {
    pub fn new() -> Self {
        Self {
            current: Mutex::new(None),
            stats: Arc::new(RuleStats::default()),
            generation: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            python: std::sync::Mutex::new(None),
        }
    }

    /// Attach the python checker pool. Idempotent; the last pool wins. The
    /// runtime handle is captured here — the call site runs inside the
    /// runtime (`main.rs` blocks on the whole app), so the INLINE worker's
    /// plain thread can later run checks to completion via `block_on`.
    pub fn set_python_pool(&self, pool: Arc<crate::inspection::python::PythonPool>) {
        let handle = tokio::runtime::Handle::try_current().ok();
        *self.python.lock().unwrap_or_else(|e| e.into_inner()) =
            Some(crate::inspection::python::PythonChecker { pool, handle });
    }

    /// A clonable blocking-checker handle for the INLINE packet path. `None`
    /// means no pool was configured: python rules stay counted unknowns.
    pub fn python_checker(&self) -> Option<crate::inspection::python::PythonChecker> {
        self.python
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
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
        self.generation
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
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
    ///
    /// Returns the per-message diagnostic records for rules the pure engine
    /// decided synchronously (regex rules). Python-rule outcomes are recorded
    /// as counters only (their checks run off-task); a truncated payload is a
    /// global unknown counter, not a per-rule record.
    pub fn evaluate_message(
        &self,
        context: &hydra_domain::EvaluationContext<'_>,
    ) -> Vec<HitRecord> {
        let snapshot = {
            let current = self.current.lock().unwrap_or_else(|e| e.into_inner());
            match current.as_ref() {
                Some((_, snapshot)) => snapshot.clone(),
                None => return Vec::new(),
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
        let mut records = Vec::with_capacity(evaluation.hits.len());
        for hit in &evaluation.hits {
            self.stats.hit(&hit.rule_id);
            records.push(HitRecord {
                rule_id: hit.rule_id.clone(),
                action: hit.action.name().to_owned(),
                outcome: HitRecord::HIT,
                reason: String::new(),
            });
        }
        self.dispatch_python(&snapshot, context);
        records
    }

    /// Hand every python rule governing this message's service to the checker
    /// pool. Runs off the calling task; results are guarded by the generation
    /// counter so a replaced snapshot never receives stale counts.
    fn dispatch_python(
        &self,
        snapshot: &Arc<CompiledSnapshot>,
        context: &hydra_domain::EvaluationContext<'_>,
    ) {
        let rule_ids = snapshot
            .python_rule_ids_for(context.service_id, &context.transport)
            .into_iter()
            .map(str::to_owned)
            .collect::<Vec<_>>();
        if rule_ids.is_empty() {
            return;
        }
        let Some(mut request) = super::python::raw_request(context) else {
            return;
        };
        let pool = self
            .python
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|checker| Arc::clone(&checker.pool));
        let generation = Arc::clone(&self.generation);
        let spawn_generation = generation.load(std::sync::atomic::Ordering::Relaxed);
        let stats = Arc::clone(&self.stats);
        // Checks run off the calling task. Outside a runtime (sync tests,
        // non-tokio hosts) the pool cannot be reached at all, so the honest
        // disposition is the same as "no pool configured".
        let _task = match tokio::runtime::Handle::try_current() {
            Ok(handle) => handle.spawn(async move {
                // A snapshot applied while checks are in flight replaces the
                // stat key set; recording into it would misattribute outcomes.
                if generation.load(std::sync::atomic::Ordering::Relaxed) != spawn_generation {
                    return;
                }
                let Some(pool) = pool else {
                    for id in &rule_ids {
                        stats.unknown(&format!("{id}:no_pool"));
                    }
                    return;
                };
                for id in &rule_ids {
                    request.metadata.rule_id.clone_from(id);
                    let outcome = pool.check(&request).await;
                    if generation.load(std::sync::atomic::Ordering::Relaxed) != spawn_generation {
                        return;
                    }
                    match outcome {
                        crate::inspection::python::PythonOutcome::Match => stats.hit(id),
                        crate::inspection::python::PythonOutcome::NoMatch => {}
                        crate::inspection::python::PythonOutcome::Unknown(reason) => {
                            if generation.load(std::sync::atomic::Ordering::Relaxed)
                                == spawn_generation
                            {
                                stats.unknown(&format!("{id}:{reason}"));
                            }
                        }
                    }
                }
            }),
            Err(_) => {
                for id in &rule_ids {
                    stats.unknown(&format!("{id}:no_pool"));
                }
                return;
            }
        };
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
            id: scope.service_id.clone(),
            transport: match scope.transport {
                crate::flows::Transport::Tcp => Transport::Tcp,
                crate::flows::Transport::Udp => Transport::Udp,
            },
            protocol_id: "raw".into(),
            enabled: true,
            retain_history: false,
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
        rule_request_with_type(revision, service_id, action, 1)
    }

    fn rule_request_with_type(
        revision: u64,
        service_id: &str,
        action: i32,
        filter_type: i32,
    ) -> v1::ApplyRuleSnapshotRequest {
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
                filter_type: Some(filter_type),
                inspection: None,
            }],
        }
    }

    /// Python rules are never evaluated by the pure engine: outside a runtime
    /// (no pool reachable) the outcome is a counted `no_pool` unknown, and the
    /// regex predicate — even though it would match — records no hit.
    #[test]
    fn python_rule_without_pool_is_counted_unknown_not_regex_evaluated() {
        let coordinator = RuleCoordinator::new();
        let plan = scope_plan();
        coordinator
            .apply(&rule_request_with_type(9, "svc", 2, 2 /* python */), &plan)
            .expect("python rule compiles");
        evaluate(&coordinator, b"junk FLAGAB12CD99 tail", false);
        let (hits, unknown) = coordinator.stats().to_maps();
        assert_eq!(hits.get("flag-rule"), None, "{hits:?}");
        assert_eq!(unknown.get("flag-rule:no_pool"), Some(&1), "{unknown:?}");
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

    /// A provisioned python program decides through the shared checker pool:
    /// a match records a hit, a clean negative records nothing, and the pure
    /// regex predicate never runs.
    #[tokio::test]
    async fn python_rule_decides_through_the_pool() {
        if !std::path::Path::new("/usr/bin/bwrap").is_file()
            || !std::path::Path::new("/usr/bin/python3").is_file()
        {
            eprintln!("Skipping: sandbox unavailable.");
            return;
        }
        let root = std::env::temp_dir().join(format!("hydra-rules-py-{}", uuid::Uuid::new_v4()));
        crate::inspection::python::prepare_program_root(&root).unwrap();
        std::fs::write(
            root.join("flag-rule.py"),
            "def raw_filter(p): return 'drop' if p.truncated and b'FLAGAB12CD99' in p.data else 'accept'",
        )
        .unwrap();
        let coordinator = RuleCoordinator::new();
        coordinator.set_python_pool(Arc::new(
            crate::inspection::python::PythonPool::new(
                crate::inspection::python::PythonPoolConfig {
                    program_root: root.clone(),
                    deadline_ms: 500,
                },
            )
            .unwrap(),
        ));
        let plan = scope_plan();
        coordinator
            .apply(&rule_request_with_type(9, "svc", 2, 2 /* python */), &plan)
            .expect("python rule compiles");

        evaluate(&coordinator, b"junk FLAGAB12CD99 tail", true);
        // The outcome is recorded from the spawned check task.
        let mut hits = None;
        for _ in 0..100 {
            hits = coordinator.stats().to_maps().0.get("flag-rule").copied();
            if hits == Some(1) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        assert_eq!(hits, Some(1));

        evaluate(&coordinator, b"nothing here", false);
        let (hits, unknown) = coordinator.stats().to_maps();
        assert_eq!(hits.get("flag-rule"), Some(&1));
        assert_eq!(unknown.get("flag-rule"), None, "{unknown:?}");
        std::fs::remove_dir_all(root).unwrap();
    }

    /// The INLINE worker reaches the pool through `python_checker`, which
    /// must carry the runtime handle captured at attach time so its blocking
    /// checks run on the plain worker thread.
    #[test]
    fn python_checker_is_none_without_a_pool_and_captures_the_runtime_handle() {
        let coordinator = RuleCoordinator::new();
        assert!(coordinator.python_checker().is_none());
        let root = std::env::temp_dir().join(format!("hydra-rules-ck-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let checker = runtime.block_on(async {
            coordinator.set_python_pool(Arc::new(
                crate::inspection::python::PythonPool::new(
                    crate::inspection::python::PythonPoolConfig {
                        program_root: root.clone(),
                        deadline_ms: 500,
                    },
                )
                .unwrap(),
            ));
            coordinator.python_checker().expect("checker attached")
        });
        // A missing program is a typed unknown through the blocking path —
        // proving the handle is usable from a plain (non-runtime) thread.
        let outcome = std::thread::spawn(move || {
            checker.check_blocking(&hydra_request_checkers::Request {
                metadata: hydra_request_checkers::Metadata {
                    rule_id: "absent-rule".into(),
                    kind: "raw".into(),
                    ..Default::default()
                },
                payload: vec![],
            })
        })
        .join()
        .unwrap();
        assert_eq!(
            outcome,
            crate::inspection::python::PythonOutcome::Unknown("no_program")
        );
        runtime.shutdown_timeout(std::time::Duration::from_secs(1));
        std::fs::remove_dir_all(root).unwrap();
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
