//! INLINE activation lifecycle: lease acquisition, queue worker, teardown.
//!
//! One activation at a time. `update` deactivates the previous selector set
//! before installing the new one, so there is never a mixture of two plans.
//! The lease is an nft counter refreshed every 500 ms with a 3 s TTL: a
//! crashed Guard leaves a stale lease that a replacement steals only after
//! the TTL passes, so two live instances can never both hold the queue.
//!
//! The worker is deliberately single-threaded and bounded: two direction
//! queues, one loop, verdict submitted before the next recv. Under overload
//! the kernel queue bound (128 by default) back-pressures and packets are
//! lost at the queue with the `kernel_overflow` counter — an honest loss,
//! never an unbounded in-flight set.

use super::backend::{InlineBackend, InlineError, QueueFacts};
use super::ruleset::{self, SelectorPlan};
use super::{InlineEngine, InlineEngineConfig, InlineScope};
use crate::config::InlineConfig;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Lease TTL. Refresh cadence is a third of this.
pub const LEASE_TTL_SECS: u64 = 3;
pub const LEASE_REFRESH_MS: u64 = 500;

struct InlineState {
    engine: Option<InlineEngine>,
    active: bool,
    queue_num: u16,
    next_lease_refresh: Option<SystemTime>,
    refresh_count: u64,
}

/// Lifecycle handle shared with the RPC layer and the worker task.
pub struct InlineLifecycle {
    state: Mutex<InlineState>,
    shutdown: tokio_util::sync::CancellationToken,
    instance: String,
    queue_cfg: InlineConfig,
    backend_factory: Box<dyn Fn() -> Box<dyn InlineBackend> + Send + Sync>,
    /// Rule snapshot source. Attached by the app after construction (the
    /// coordinator is created with `Rpc`); an engine built before it is set
    /// fail-opens per packet with `unavailable_allow`, which the status
    /// counters make visible rather than silent.
    rules: std::sync::OnceLock<Arc<crate::inspection::rules::RuleCoordinator>>,
    /// Updates that were refused or failed; surfaced for honest status.
    pub failed_updates: AtomicU64,
    pub activations: AtomicU64,
}

/// The production backend factory. Only available in builds with the
/// `inline` feature; without it, configuration validation refuses to enable
/// inline and no lifecycle is constructed.
fn real_backend(instance: &str, queue_cfg: &InlineConfig) -> Box<dyn InlineBackend> {
    #[cfg(feature = "inline")]
    {
        Box::new(super::backend::NfqBackend::new(instance, queue_cfg))
    }
    #[cfg(not(feature = "inline"))]
    {
        let _ = (instance, queue_cfg);
        unreachable!("inline lifecycle requires the inline feature")
    }
}

impl InlineLifecycle {
    pub fn new(instance: &str, queue_cfg: InlineConfig) -> Arc<Self> {
        let instance_owned = instance.to_owned();
        let factory_cfg = queue_cfg.clone();
        Self::with_factory(
            instance,
            queue_cfg,
            Box::new(move || real_backend(&instance_owned, &factory_cfg)),
        )
    }

    /// Injection point for tests: build the lifecycle around a chosen backend
    /// factory.
    pub fn with_factory(
        instance: &str,
        queue_cfg: InlineConfig,
        factory: Box<dyn Fn() -> Box<dyn InlineBackend> + Send + Sync>,
    ) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(InlineState {
                engine: None,
                active: false,
                queue_num: queue_cfg.queue_start,
                next_lease_refresh: None,
                refresh_count: 0,
            }),
            shutdown: tokio_util::sync::CancellationToken::new(),
            instance: instance.to_owned(),
            queue_cfg,
            rules: std::sync::OnceLock::new(),
            backend_factory: factory,
            failed_updates: AtomicU64::new(0),
            activations: AtomicU64::new(0),
        })
    }

    /// Attach the rule snapshot source. Idempotent; the first coordinator wins.
    pub fn set_rules(&self, rules: Arc<crate::inspection::rules::RuleCoordinator>) {
        let _ = self.rules.set(rules);
    }

    /// Apply a new set of INLINE scopes. Empty scopes deactivate. Returns the
    /// queue facts of the new activation, or a typed error.
    pub fn update(&self, scopes: &[InlineScope]) -> Result<QueueFacts, InlineError> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        // Always tear the previous activation down first: no mixed plans.
        let _teardown = self.deactivate_locked(&mut state);
        if scopes.is_empty() {
            return Ok(QueueFacts {
                queue_num: state.queue_num,
                reply_queue_num: self.queue_cfg.queue_start.saturating_add(1),
                bound: false,
                queue_max_len: self.queue_cfg.queue_len_default,
                copy_range_bytes: self.queue_cfg.copy_range_bytes.min(u16::MAX as u32),
            });
        }
        if scopes.len() > 1 {
            return Err(InlineError::new(
                "too_many_inline_scopes",
                format!(
                    "exactly one inline scope per activation is supported (reply-direction \
                     packets are attributed to the single scope by queue identity); got {}",
                    scopes.len()
                ),
            ));
        }
        // Steal-check the lease before touching the queue.
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        match ruleset::lease_expiry(&self.instance) {
            Ok(Some(expiry)) if expiry > now => {
                return Err(InlineError::new(
                    "lease_held",
                    format!("another activation holds the inline lease for {expiry} more s"),
                ));
            }
            Ok(_) => {}
            // A failing `nft list` here (missing binary, transient error) is
            // not fatal on its own: the install below performs the real
            // permission and availability check, so the honest refusal comes
            // from there, not from a read that may fail for several reasons.
            Err(error) => {
                tracing::debug!(%error, "inline lease read failed; continuing to install");
            }
        }
        let plan = SelectorPlan::build(scopes, state.queue_num, &self.instance);
        let mut engine = InlineEngine::new(
            (self.backend_factory)(),
            self.rules.get().cloned(),
            scopes.to_vec(),
            InlineEngineConfig::from_config(&self.queue_cfg),
        );
        let facts = engine.install(&plan).inspect_err(|_error| {
            // Nothing is installed on failure (the backend rolls back its
            // own writes), but the stale lease counter may remain from a
            // crash.
            let _ = ruleset::remove_plan(&self.instance);
        })?;
        state.engine = Some(engine);
        state.active = true;
        state.next_lease_refresh = Some(SystemTime::now());
        self.activations.fetch_add(1, Ordering::Relaxed);
        Ok(facts)
    }

    /// Tear the activation down. Idempotent and best-effort: every failure is
    /// logged, never panics, and the postcondition "no owned table" is
    /// attempted on every call.
    fn deactivate_locked(&self, state: &mut InlineState) -> Result<(), InlineError> {
        state.active = false;
        state.next_lease_refresh = None;
        let result = match state.engine.as_mut() {
            Some(engine) => engine.remove_all(),
            None => ruleset::remove_plan(&self.instance),
        };
        if let Err(error) = &result {
            tracing::warn!(%error, "inline teardown failed; retrying remove is safe");
        }
        result
    }

    /// Best-effort shutdown of a live activation.
    pub fn deactivate(&self) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let _ = self.deactivate_locked(&mut state);
    }

    /// Worker loop: recv, decide, submit, refresh the lease. Runs until the
    /// shutdown token fires or the activation is torn down by `update`.
    /// Errors are logged with counters, never propagated as a crash: the
    /// fail-open contract belongs to the engine, and a dead worker would
    /// leave the kernel queue full instead.
    pub fn run_worker(&self) {
        loop {
            if self.shutdown.is_cancelled() {
                self.deactivate();
                return;
            }
            // Lease refresh phase: no engine borrow is held, so the lease
            // write can deactivate cleanly on failure.
            {
                let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
                let due = state
                    .next_lease_refresh
                    .is_some_and(|next| SystemTime::now() >= next);
                if due {
                    let now = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs();
                    state.refresh_count += 1;
                    let refresh = state.refresh_count;
                    if let Err(error) =
                        ruleset::write_lease_expiry(&self.instance, now + LEASE_TTL_SECS, refresh)
                    {
                        tracing::warn!(%error, "inline lease refresh failed; deactivating");
                        let _ = self.deactivate_locked(&mut state);
                    } else {
                        state.next_lease_refresh =
                            Some(SystemTime::now() + Duration::from_millis(LEASE_REFRESH_MS));
                    }
                }
            }
            // Packet phase: recv, decide, submit. The lock is held across one
            // packet's evaluation; the worker is deliberately single-threaded.
            let wait = {
                let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
                match state.engine.as_mut() {
                    Some(engine) => match engine.recv() {
                        Ok(Some(packet)) => {
                            engine.process_packet(packet);
                            None
                        }
                        Ok(None) => Some(Duration::from_millis(2)),
                        Err(error) => {
                            if error.code == "queue_overflow" {
                                // The kernel dropped queued packets before
                                // userspace saw them: a real, unrecoverable
                                // loss, surfaced in status counters.
                                engine
                                    .counters()
                                    .kernel_overflow
                                    .fetch_add(1, Ordering::Relaxed);
                            }
                            tracing::debug!(%error, "inline recv error");
                            Some(Duration::from_millis(20))
                        }
                    },
                    None => Some(Duration::from_millis(50)),
                }
            };
            if let Some(wait) = wait {
                std::thread::sleep(wait);
                if self.shutdown.is_cancelled() {
                    self.deactivate();
                    return;
                }
            }
        }
    }

    /// Cancel the worker and tear down. Called from app shutdown.
    pub fn shutdown(&self) {
        self.shutdown.cancel();
    }

    /// Counters of the current engine, if one is active.
    pub fn counters(&self) -> Option<std::collections::BTreeMap<&'static str, u64>> {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state
            .engine
            .as_ref()
            .map(|engine| engine.counters().snapshot())
    }

    /// The queue facts of the current activation, if any.
    pub fn facts(&self) -> Option<QueueFacts> {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.engine.as_ref().map(|_engine| QueueFacts {
            queue_num: state.queue_num,
            reply_queue_num: self.queue_cfg.queue_start.saturating_add(1),
            bound: true,
            queue_max_len: self.queue_cfg.queue_len_default,
            copy_range_bytes: self.queue_cfg.copy_range_bytes.min(u16::MAX as u32),
        })
    }
}

/// Spawn the blocking worker for a lifecycle handle.
pub fn spawn_worker(lifecycle: Arc<InlineLifecycle>) -> tokio::task::JoinHandle<()> {
    tokio::task::spawn_blocking(move || lifecycle.run_worker())
}
