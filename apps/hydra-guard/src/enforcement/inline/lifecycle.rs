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

/// The activation lease storage. The production implementation stores the
/// expiry in the owned nft table's lease counter; tests inject a fake.
pub trait LeaseStore: Send + Sync {
    /// The stored lease expiry (unix seconds), if any.
    fn expiry(&self, instance: &str) -> Result<Option<u64>, InlineError>;
    /// Publish a new expiry and refresh sequence number atomically.
    fn write(&self, instance: &str, expiry: u64, refresh: u64) -> Result<(), InlineError>;
}

/// Production lease: the `lease` counter of the owned nft table.
pub struct NftLease;

impl LeaseStore for NftLease {
    fn expiry(&self, instance: &str) -> Result<Option<u64>, InlineError> {
        ruleset::lease_expiry(instance)
    }

    fn write(&self, instance: &str, expiry: u64, refresh: u64) -> Result<(), InlineError> {
        ruleset::write_lease_expiry(instance, expiry, refresh)
    }
}

/// The installed `hydra_inline_*` tables, as the startup sweep sees them.
/// Production reads the real nft state; tests inject a fake so the sweep is
/// verifiable without host privileges.
pub trait TableInventory: Send + Sync {
    /// Every installed table name under the product-owned
    /// `hydra_inline_` prefix — this product's own tables only, from this or
    /// any previous Guard process. Foreign tables are never listed.
    fn owned_tables(&self) -> Result<Vec<String>, InlineError>;
    /// Remove one owned table by its instance suffix. Idempotent.
    fn remove_table(&self, instance: &str) -> Result<(), InlineError>;
}

/// Production inventory over the real nft state.
pub struct NftTables;

impl TableInventory for NftTables {
    fn owned_tables(&self) -> Result<Vec<String>, InlineError> {
        ruleset::owned_inline_tables()
    }

    fn remove_table(&self, instance: &str) -> Result<(), InlineError> {
        ruleset::remove_plan(instance)
    }
}

struct InlineState {
    active: bool,
    queue_num: u16,
    /// The plan of the currently (or last successfully) activated selectors.
    /// Kept so a failed update can restore exactly the prior state.
    active_plan: Option<SelectorPlan>,
    /// The expiry we last wrote ourselves; a lease read back at exactly this
    /// value is our own live lease, never a foreign holder's.
    last_lease_expiry: Option<u64>,
    /// Explicit degraded status when a teardown or rollback failed and no
    /// honest live state can be claimed.
    degraded: Option<InlineError>,
    next_lease_refresh: Option<SystemTime>,
    refresh_count: u64,
}

/// Lifecycle handle shared with the RPC layer and the worker task.
pub struct InlineLifecycle {
    /// Lifecycle metadata (active flag, plan, lease bookkeeping).
    state: Mutex<InlineState>,
    /// The engine, in its own lock: the worker holds it across one packet's
    /// evaluation (which may block on a python checker deadline), so `update`
    /// on the control path is decoupled from packet-path waits for state
    /// reads and only ever waits for one bounded packet decision.
    engine: Mutex<Option<InlineEngine>>,
    shutdown: tokio_util::sync::CancellationToken,
    instance: String,
    queue_cfg: InlineConfig,
    backend_factory: Box<dyn Fn() -> Box<dyn InlineBackend> + Send + Sync>,
    lease: Arc<dyn LeaseStore>,
    /// The installed-table inventory the startup sweep uses. Set at
    /// construction; tests may replace it before the first sweep.
    tables: std::sync::OnceLock<Arc<dyn TableInventory>>,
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
        Self::with_lease(instance, queue_cfg, factory, Arc::new(NftLease))
    }

    /// Injection point for tests that also replace the lease store.
    pub fn with_lease(
        instance: &str,
        queue_cfg: InlineConfig,
        factory: Box<dyn Fn() -> Box<dyn InlineBackend> + Send + Sync>,
        lease: Arc<dyn LeaseStore>,
    ) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(InlineState {
                active: false,
                queue_num: queue_cfg.queue_start,
                active_plan: None,
                last_lease_expiry: None,
                degraded: None,
                next_lease_refresh: None,
                refresh_count: 0,
            }),
            engine: Mutex::new(None),
            shutdown: tokio_util::sync::CancellationToken::new(),
            instance: instance.to_owned(),
            queue_cfg,
            rules: std::sync::OnceLock::new(),
            backend_factory: factory,
            lease,
            tables: std::sync::OnceLock::new(),
            failed_updates: AtomicU64::new(0),
            activations: AtomicU64::new(0),
        })
    }

    /// Injection point for tests: replace the nft table inventory the startup
    /// sweep reads. Must be called before the first `cleanup_stale_tables`.
    pub fn set_table_inventory(self: &Arc<Self>, inventory: Arc<dyn TableInventory>) {
        let _ = self.tables.set(inventory);
    }

    fn inventory(&self) -> Arc<dyn TableInventory> {
        self.tables
            .get()
            .cloned()
            .unwrap_or_else(|| Arc::new(NftTables))
    }

    /// Attach the rule snapshot source. Idempotent; the first coordinator wins.
    pub fn set_rules(&self, rules: Arc<crate::inspection::rules::RuleCoordinator>) {
        let _ = self.rules.set(rules);
    }

    /// Apply a new set of INLINE scopes. Empty scopes deactivate. Returns the
    /// queue facts of the new activation, or a typed error.
    ///
    /// Race-free commit-or-restore: the previous activation is torn down in
    /// the order the kernel requires — worker stops receiving on the old
    /// queue socket, the socket is closed so the kernel releases the queue
    /// instance, the old table is removed — and only then is the new plan
    /// installed (which binds the fresh sockets). If the install fails, the
    /// previous plan is restored, and when even the restore fails the
    /// lifecycle reports an explicit degraded status instead of pretending
    /// the old state is live. Every refusal happens in a preflight before
    /// any teardown.
    pub fn update(&self, scopes: &[InlineScope]) -> Result<QueueFacts, InlineError> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        // Preflight 1: shape validation. No backend touch before this passes.
        if scopes.len() > 1 {
            self.failed_updates.fetch_add(1, Ordering::Relaxed);
            return Err(InlineError::new(
                "too_many_inline_scopes",
                format!(
                    "exactly one inline scope per activation is supported (reply-direction \
                     packets are attributed to the single scope by queue identity); got {}",
                    scopes.len()
                ),
            ));
        }
        if scopes.is_empty() {
            tracing::info!(
                queue = self.queue_cfg.queue_start,
                "inline deactivation requested"
            );
            let _teardown = self.deactivate_locked(&mut state);
            return Ok(self.idle_facts());
        }
        tracing::info!(
            services = scopes.len(),
            queue = self.queue_cfg.queue_start,
            reply_queue = self.queue_cfg.queue_start.saturating_add(1),
            "inline activation requested"
        );
        // Preflight 2: lease steal check. A lease we wrote ourselves is ours
        // (the refresh rewrites the same expiry), anything else live is a
        // foreign holder.
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        match self.lease.expiry(&self.instance) {
            Ok(Some(expiry)) if expiry > now && Some(expiry) != state.last_lease_expiry => {
                self.failed_updates.fetch_add(1, Ordering::Relaxed);
                return Err(InlineError::new(
                    "lease_held",
                    format!("another activation holds the inline lease for {expiry} more s"),
                ));
            }
            Ok(_) => {}
            // A failing read here is not fatal on its own: the install below
            // performs the real permission and availability check.
            Err(error) => {
                tracing::debug!(
                    code = %error.code,
                    "inline lease read failed; continuing to install"
                );
            }
        }

        // Preflight 3 — race-free teardown of the previous activation. The
        // kernel refuses a bind (`EPERM`) while the queue instance is still
        // owned by another netlink socket (lab defect 1), so the OLD socket
        // is fully closed before the new engine binds the same numbers:
        // (a) take the old engine out of the mutex, which stops the worker
        // from receiving on the old queue socket; (b) drain outstanding
        // packets and close the sockets (release_queue), releasing the
        // kernel queue instance; (c) remove the old nft table; only then
        // (d) bind the new socket and install the new plan.
        if let Some(mut previous) = self.engine.lock().unwrap_or_else(|e| e.into_inner()).take() {
            if let Err(error) = previous.release_queue() {
                tracing::warn!(code = %error.code, "previous inline queue release failed");
            } else {
                tracing::info!(queue = self.queue_cfg.queue_start, "inline queue released");
            }
            if let Err(error) = previous.remove_table() {
                tracing::warn!(
                    code = %error.code,
                    "previous inline table removal failed; retrying"
                );
                let _ = self.remove_table_best_effort();
            } else {
                tracing::info!(
                    instance = %self.instance,
                    "inline table removed"
                );
            }
            // `previous` drops here: its sockets close, and the kernel
            // releases the queue instance. The new bind below retries
            // briefly on EPERM in case the release propagation lags.
        }
        let plan = SelectorPlan::build(scopes, state.queue_num, &self.instance);
        let mut engine = InlineEngine::new(
            (self.backend_factory)(),
            self.rules.get().cloned(),
            scopes.to_vec(),
            InlineEngineConfig::from_config(&self.queue_cfg),
        );
        if let Err(error) = engine.install(&plan) {
            self.failed_updates.fetch_add(1, Ordering::Relaxed);
            return Err(self.rollback_locked(&mut state, error));
        }
        // Publish our lease immediately: without it another instance could
        // activate until the first worker refresh (500 ms). A failure here is
        // not fatal — the worker refresh retries and deactivates if it keeps
        // failing — but it is logged, never silent.
        let expiry = now + LEASE_TTL_SECS;
        state.refresh_count += 1;
        match self
            .lease
            .write(&self.instance, expiry, state.refresh_count)
        {
            Ok(()) => state.last_lease_expiry = Some(expiry),
            Err(error) => {
                tracing::warn!(code = %error.code, "initial inline lease write failed")
            }
        }

        // Commit: the old engine is fully torn down and the new plan (table
        // and both queue sockets) is live. There is never a window with two
        // bound queue sockets, and never a mixture of two plans.
        *self.engine.lock().unwrap_or_else(|e| e.into_inner()) = Some(engine);
        state.active = true;
        state.active_plan = Some(plan);
        state.next_lease_refresh = Some(SystemTime::now());
        state.degraded = None;
        self.activations.fetch_add(1, Ordering::Relaxed);
        tracing::info!(
            services = scopes.len(),
            queue = self.queue_cfg.queue_start,
            reply_queue = self.queue_cfg.queue_start.saturating_add(1),
            "inline activation live"
        );
        Ok(QueueFacts {
            bound: true,
            queue_num: self.queue_cfg.queue_start,
            reply_queue_num: self.queue_cfg.queue_start.saturating_add(1),
            queue_max_len: self.queue_cfg.queue_len_default,
            copy_range_bytes: self.queue_cfg.copy_range_bytes.min(u16::MAX as u32),
        })
    }

    /// Restore the previous activation after a failed install. When the
    /// rollback itself fails, the lifecycle degrades explicitly: no engine is
    /// bound and no live facts are claimed.
    fn rollback_locked(&self, state: &mut InlineState, error: InlineError) -> InlineError {
        let Some(plan) = state.active_plan.clone() else {
            // Nothing was previously active: clear any leftovers and report.
            let _ = self.remove_table_best_effort();
            return error;
        };
        let mut engine = InlineEngine::new(
            (self.backend_factory)(),
            self.rules.get().cloned(),
            plan.scopes
                .iter()
                .map(|s| InlineScope {
                    service_id: s.service_id.clone(),
                    transport: s.transport,
                    local: s.local,
                    ports: s.ports.clone(),
                    on_unavailable: s.on_unavailable,
                })
                .collect(),
            InlineEngineConfig::from_config(&self.queue_cfg),
        );
        match engine.install(&plan) {
            Ok(_facts) => {
                *self.engine.lock().unwrap_or_else(|e| e.into_inner()) = Some(engine);
                tracing::warn!(
                    code = %error,
                    "inline install failed; the previous selector set was restored"
                );
                error
            }
            Err(restore_error) => {
                let _ = self.remove_table_best_effort();
                *self.engine.lock().unwrap_or_else(|e| e.into_inner()) = None;
                state.active = false;
                state.next_lease_refresh = None;
                state.degraded = Some(InlineError::new(
                    "restore_failed",
                    format!(
                        "inline install failed ({code}) and restoring the previous selectors \
                         failed too ({restore_error}); no queue is bound",
                        code = error.code,
                    ),
                ));
                tracing::warn!(
                    code = %restore_error,
                    install_error = %error,
                    "inline restore failed; degraded until the next successful update"
                );
                error
            }
        }
    }

    /// Idle (no activation) queue facts: honest unbound defaults.
    fn idle_facts(&self) -> QueueFacts {
        QueueFacts {
            queue_num: self.queue_cfg.queue_start,
            reply_queue_num: self.queue_cfg.queue_start.saturating_add(1),
            bound: false,
            queue_max_len: self.queue_cfg.queue_len_default,
            copy_range_bytes: self.queue_cfg.copy_range_bytes.min(u16::MAX as u32),
        }
    }

    /// Best-effort removal of the owned table through a fresh backend
    /// handle. Used where no engine exists but the table may still: the
    /// backend's `remove_table` is unconditional, idempotent and routed
    /// through the same contract as every other backend interaction.
    fn remove_table_best_effort(&self) -> Result<(), InlineError> {
        let mut cleaner = (self.backend_factory)();
        cleaner.remove_table()
    }

    /// Startup cleanup: remove EVERY Guard-owned `hydra_inline_*` table left
    /// by any previous Guard process (lab defect B). One removal per table;
    /// a missing table is tolerated, foreign tables (`hydra_relay_*`,
    /// anything else) are never listed. A previous process may have run under
    /// a different instance id (a crashed first boot that never persisted its
    /// identity), so sweeping by owned prefix — not by this process's own
    /// name — is what guarantees the invariant "never two owned tables".
    /// Bounded, non-secret logging records removed / none and every failure.
    pub fn cleanup_stale_tables(&self) -> Result<(), InlineError> {
        let inventory = self.inventory();
        let names = match inventory.owned_tables() {
            Ok(names) => names,
            Err(error) => {
                tracing::warn!(
                    code = %error.code,
                    "inline startup stale-table cleanup: owned tables could not be listed"
                );
                return Err(error);
            }
        };
        if names.is_empty() {
            tracing::info!("inline startup stale-table cleanup: none");
            return Ok(());
        }
        // A table whose lease is still unexpired belongs to a LIVE Guard
        // instance (a second process started against the same nft state, or a
        // supervisor restart racing the old one). Removing it would tear the
        // running activation's rules out from under it — split-brain (audit
        // #32). Leave it; its own owner refreshes or expires it.
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let mut skipped_live = 0usize;
        let mut stale: Vec<String> = Vec::new();
        for name in names {
            let instance = name
                .strip_prefix(ruleset::TABLE_PREFIX)
                .unwrap_or(&name)
                .to_owned();
            let live = ruleset::lease_expiry(&instance)
                .ok()
                .flatten()
                .is_some_and(|expiry| expiry > now);
            if live {
                skipped_live += 1;
                tracing::warn!(
                    table = %name,
                    "inline startup stale-table cleanup: lease still unexpired; left for its owner"
                );
                continue;
            }
            stale.push(name);
        }
        if stale.is_empty() {
            tracing::info!(
                skipped_live,
                "inline startup stale-table cleanup: only live leases present"
            );
            return Ok(());
        }
        let mut names = stale;
        let mut removed = 0usize;
        let mut first_error: Option<InlineError> = None;
        for name in std::mem::take(&mut names) {
            let instance = name
                .strip_prefix(ruleset::TABLE_PREFIX)
                .unwrap_or(&name)
                .to_owned();
            match inventory.remove_table(&instance) {
                Ok(()) => {
                    removed += 1;
                    tracing::info!(table = %name, "inline startup stale-table cleanup: removed");
                }
                Err(error) => {
                    tracing::warn!(
                        code = %error.code,
                        table = %name,
                        "inline startup stale-table cleanup: remove failed"
                    );
                    first_error.get_or_insert(error);
                }
            }
        }
        tracing::info!(
            removed,
            skipped_live,
            "inline startup stale-table cleanup done"
        );
        first_error.map_or(Ok(()), Err)
    }

    /// Startup cleanup of THIS process's own table (kept for the narrow case
    /// where only the owned name must be dropped). Idempotent.
    pub fn cleanup_stale_table(&self) -> Result<(), InlineError> {
        let result = self.remove_table_best_effort();
        match &result {
            Ok(()) => tracing::info!(instance = %self.instance, "inline table removed"),
            Err(error) => tracing::warn!(
                code = %error.code,
                "inline startup own-table cleanup failed"
            ),
        }
        result
    }

    /// Tear the current engine down and clear it. Idempotent and best-effort:
    /// a failure is returned (the caller decides between degraded status and a
    /// logged note) and the postcondition "no owned table" is attempted on
    /// every call. The engine is always cleared: a failed teardown is never
    /// lazily rebound.
    fn teardown_engine_locked(&self, state: &mut InlineState) -> Result<(), InlineError> {
        state.active = false;
        state.next_lease_refresh = None;
        let engine = self.engine.lock().unwrap_or_else(|e| e.into_inner()).take();
        let result = match engine {
            Some(mut engine) => engine.remove_all(),
            None => self.remove_table_best_effort(),
        };
        if let Err(error) = &result {
            tracing::warn!(
                code = %error.code,
                "inline teardown failed; retrying remove is safe"
            );
            let _ = self.remove_table_best_effort();
        } else {
            tracing::info!(queue = self.queue_cfg.queue_start, "inline queue released");
            tracing::info!(instance = %self.instance, "inline table removed");
        }
        result
    }

    /// Tear the activation down. Idempotent and best-effort: a teardown
    /// failure is recorded as an explicit degraded status.
    fn deactivate_locked(&self, state: &mut InlineState) -> Result<(), InlineError> {
        let result = self.teardown_engine_locked(state);
        if let Err(error) = &result {
            state.degraded = Some(error.clone());
            tracing::warn!(
                code = %error.code,
                "inline deactivation failed; the lifecycle is degraded until the next update"
            );
        }
        result
    }

    /// Best-effort shutdown of a live activation.
    pub fn deactivate(&self) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let _ = self.deactivate_locked(&mut state);
    }

    /// One lease-refresh step: when a refresh is due, rewrite the lease; on a
    /// write failure deactivate. Separated from the worker loop so tests can
    /// drive a single tick deterministically.
    fn lease_refresh_tick(&self) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let due = state
            .next_lease_refresh
            .is_some_and(|next| SystemTime::now() >= next);
        if !due {
            return;
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        state.refresh_count += 1;
        let refresh = state.refresh_count;
        let expiry = now + LEASE_TTL_SECS;
        match self.lease.write(&self.instance, expiry, refresh) {
            Ok(()) => {
                state.last_lease_expiry = Some(expiry);
                state.next_lease_refresh =
                    Some(SystemTime::now() + Duration::from_millis(LEASE_REFRESH_MS));
            }
            Err(error) => {
                tracing::warn!(
                    code = %error.code,
                    "inline lease refresh failed; deactivating"
                );
                let _ = self.deactivate_locked(&mut state);
            }
        }
    }

    /// Worker loop: recv, decide, submit, refresh the lease. Runs until the
    /// shutdown token fires or the activation is torn down by `update`.
    /// Errors are logged with counters, never propagated as a crash: the
    /// fail-open contract belongs to the engine, and a dead worker would
    /// leave the kernel queue full instead.
    ///
    /// Lock discipline: the lease-refresh phase holds only the state lock, the
    /// packet phase holds only the engine lock, so a control-path `update`
    /// never waits behind lease bookkeeping and a bounded packet decision
    /// never blocks lease refresh indefinitely.
    pub fn run_worker(&self) {
        loop {
            if self.shutdown.is_cancelled() {
                self.deactivate();
                return;
            }
            // Lease refresh phase.
            self.lease_refresh_tick();
            // Packet phase: recv, decide, submit.
            let wait = {
                let engine = self.engine.lock().unwrap_or_else(|e| e.into_inner());
                let mut engine = engine;
                match engine.as_mut() {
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
        let engine = self.engine.lock().unwrap_or_else(|e| e.into_inner());
        engine.as_ref().map(|engine| engine.counters().snapshot())
    }

    /// The queue facts of the current activation, if one is bound. No engine
    /// means no facts: a torn-down or degraded lifecycle never claims a bound
    /// queue.
    pub fn facts(&self) -> Option<QueueFacts> {
        let engine = self.engine.lock().unwrap_or_else(|e| e.into_inner());
        engine.as_ref().map(|_engine| QueueFacts {
            queue_num: self.queue_cfg.queue_start,
            reply_queue_num: self.queue_cfg.queue_start.saturating_add(1),
            bound: true,
            queue_max_len: self.queue_cfg.queue_len_default,
            copy_range_bytes: self.queue_cfg.copy_range_bytes.min(u16::MAX as u32),
        })
    }

    /// Whether an activation is live right now: an engine is bound and the
    /// lifecycle may honestly claim INLINE state. `supported_inspection_modes`
    /// advertises INLINE only on this, never on mere compile-time presence.
    pub fn is_live(&self) -> bool {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.active
            && state.degraded.is_none()
            && self
                .engine
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_some()
    }

    /// The explicit degraded status, if the lifecycle is currently unable to
    /// claim honest live state (failed teardown or failed rollback).
    pub fn degraded(&self) -> Option<InlineError> {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .degraded
            .clone()
    }
}

/// Spawn the blocking worker for a lifecycle handle.
pub fn spawn_worker(lifecycle: Arc<InlineLifecycle>) -> tokio::task::JoinHandle<()> {
    tokio::task::spawn_blocking(move || lifecycle.run_worker())
}

#[cfg(test)]
mod tests {
    //! Task 3 regressions: a rejected update preserves the active state, a
    //! failed install restores the previous plan or degrades explicitly, a
    //! failed teardown is degraded and never lazily rebound, and a failed
    //! verdict submission is owned without duplicate submissions.
    use super::super::{InlineEngine, InlineScope};
    use super::*;
    use crate::config::InlineConfig;
    use crate::enforcement::inline::backend::InlineBackend;
    use crate::enforcement::inline::backend::fake::FakeBackend;
    use std::sync::Mutex as StdMutex;

    fn inline_scope(service_id: &str) -> InlineScope {
        InlineScope {
            service_id: service_id.to_owned(),
            transport: crate::flows::Transport::Tcp,
            local: "10.213.77.1".parse().unwrap(),
            ports: vec![21080],
            on_unavailable: Default::default(),
        }
    }

    fn facts() -> super::super::backend::QueueFacts {
        super::super::backend::QueueFacts {
            queue_num: 100,
            reply_queue_num: 101,
            bound: true,
            queue_max_len: 128,
            copy_range_bytes: 4096,
        }
    }

    fn inline_config() -> InlineConfig {
        InlineConfig {
            enabled: true,
            ..InlineConfig::default()
        }
    }

    /// Lease store fake: expiry/rewrite without nft.
    #[derive(Default)]
    struct FakeLease {
        held_until: StdMutex<Option<u64>>,
        writes: StdMutex<Vec<(u64, u64)>>,
    }

    impl LeaseStore for FakeLease {
        fn expiry(&self, _instance: &str) -> Result<Option<u64>, InlineError> {
            Ok(*self.held_until.lock().unwrap())
        }
        fn write(&self, _instance: &str, expiry: u64, refresh: u64) -> Result<(), InlineError> {
            self.writes.lock().unwrap().push((expiry, refresh));
            *self.held_until.lock().unwrap() = Some(expiry);
            Ok(())
        }
    }

    fn lifecycle(backend: &FakeBackend, lease: Arc<dyn LeaseStore>) -> Arc<InlineLifecycle> {
        InlineLifecycle::with_lease(
            "inst1",
            inline_config(),
            Box::new({
                let backend = backend.clone();
                move || Box::new(backend.clone()) as Box<dyn InlineBackend>
            }),
            lease,
        )
    }

    fn now() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    }

    /// Lab defect 1 regression: two consecutive `update` calls must both
    /// report a live activation, and the fake must record that the OLD queue
    /// socket was released ("release") and the old table removed before the
    /// NEW bind ("bind") — the kernel refuses a bind while the queue is
    /// still owned by the previous netlink socket.
    #[test]
    fn re_activation_releases_the_old_queue_before_the_new_bind() {
        let backend = FakeBackend::with_facts(facts());
        let lease: Arc<dyn LeaseStore> = Arc::new(FakeLease::default());
        let lc = lifecycle(&backend, lease);
        lc.update(&[inline_scope("a")]).expect("first activation");
        lc.update(&[inline_scope("b")]).expect("second activation");

        // Both activations are live; the second one replaced the first.
        assert!(lc.facts().expect("activation is live").bound);
        assert_eq!(lc.activations.load(Ordering::Relaxed), 2);
        assert_eq!(lc.failed_updates.load(Ordering::Relaxed), 0);
        assert_eq!(lc.degraded(), None);

        // Ordered teardown: old socket released and old table removed before
        // the new socket bound. The second "bind" is the new activation's.
        let events = backend.state.lock().unwrap().events.clone();
        assert_eq!(events, vec!["bind", "release", "table_removed", "bind"]);

        // The committed plan survives reads, a lease refresh tick and a
        // later refused update — never removed after commit.
        assert!(lc.counters().is_some());
        lc.state.lock().unwrap().next_lease_refresh =
            Some(SystemTime::now() - Duration::from_millis(1));
        lc.lease_refresh_tick();
        assert!(lc.facts().expect("refresh kept the activation").bound);
        let error = lc
            .update(&[inline_scope("a"), inline_scope("b")])
            .expect_err("two scopes are refused");
        assert_eq!(error.code, "too_many_inline_scopes");
        let state = backend.state.lock().unwrap();
        let last = state.installed_plans.last().expect("plan survived");
        assert_eq!(last.scopes[0].service_id, "b", "the new plan is live");
        drop(state);
        assert!(lc.facts().expect("still live after refusals").bound);
        assert_eq!(lc.degraded(), None);
    }

    /// A bind failure (another socket holds the queue) keeps the previous
    /// plan active: the refused update is counted and the prior activation
    /// stays live with its own plan.
    #[test]
    fn bind_failure_keeps_previous_plan_active() {
        let backend = FakeBackend::with_facts(facts());
        let lease: Arc<dyn LeaseStore> = Arc::new(FakeLease::default());
        let lc = lifecycle(&backend, lease);
        lc.update(&[inline_scope("a")]).expect("first activation");

        // The kernel refuses the next bind once (the queue is still held —
        // by a previous socket or a foreign process).
        backend.state.lock().unwrap().fail_binds = 1;
        let error = lc
            .update(&[inline_scope("b")])
            .expect_err("bind must fail while the queue is held");
        assert_eq!(error.code, "queue_bind_failed");
        assert_eq!(lc.failed_updates.load(Ordering::Relaxed), 1);

        // The previous activation is restored and still live.
        assert!(lc.facts().expect("prior activation is live").bound);
        assert_eq!(lc.degraded(), None);
        let state = backend.state.lock().unwrap();
        let last = state.installed_plans.last().expect("prior plan restored");
        assert_eq!(last.scopes[0].service_id, "a");
        drop(state);

        // Once the holder is gone, the update succeeds.
        lc.update(&[inline_scope("b")])
            .expect("rebind after holder left");
        assert!(lc.facts().expect("new activation live").bound);
    }

    /// A `deactivate` followed by an `update` rebinds successfully: the old
    /// socket was released and the table removed, so the fresh bind cannot
    /// race with the lifecycle's own previous queue.
    #[test]
    fn deactivate_then_update_rebinds_successfully() {
        let backend = FakeBackend::with_facts(facts());
        let lease: Arc<dyn LeaseStore> = Arc::new(FakeLease::default());
        let lc = lifecycle(&backend, lease);
        lc.update(&[inline_scope("a")]).expect("first activation");
        lc.deactivate();
        assert!(lc.facts().is_none(), "deactivated: nothing bound");

        lc.update(&[inline_scope("a")])
            .expect("rebind after deactivate");
        assert!(lc.facts().expect("rebound activation is live").bound);
        assert_eq!(lc.activations.load(Ordering::Relaxed), 2);
        assert_eq!(lc.degraded(), None);
        let events = backend.state.lock().unwrap().events.clone();
        assert_eq!(events, vec!["bind", "release", "table_removed", "bind"]);
    }

    /// Lab defect 2 regression: after a simulated crash (an owned table left
    /// behind by a dropped lifecycle), a fresh lifecycle's startup cleanup
    /// removes the leftover and the following install is exactly ONE rule
    /// set — never the crashed table's rules stacked under the new ones.
    #[test]
    fn startup_cleanup_after_simulated_crash_installs_exactly_one_rule_set() {
        let backend = FakeBackend::with_facts(facts());
        let lease = Arc::new(FakeLease::default());
        let crashed = lifecycle(&backend, lease.clone());
        crashed
            .update(&[inline_scope("a")])
            .expect("crashed activation");
        // Simulate SIGKILL: the lifecycle is dropped without deactivate. The
        // process death closes its sockets (the kernel releases the queue
        // instance) but the fake's installed plan — the leftover table —
        // survives.
        drop(crashed);
        backend.state.lock().unwrap().queue_held = false;
        // The crashed process's lease expired long ago.
        *lease.held_until.lock().unwrap() = Some(now() - 60);

        let fresh = lifecycle(&backend, lease);
        fresh.cleanup_stale_table().expect("stale table removed");
        fresh
            .update(&[inline_scope("a")])
            .expect("fresh activation");
        let state = backend.state.lock().unwrap();
        assert_eq!(
            state.installed_plans.len(),
            1,
            "exactly one rule set after startup cleanup, got {:?}",
            state
                .installed_plans
                .iter()
                .map(|p| p.scopes[0].service_id.clone())
                .collect::<Vec<_>>()
        );
    }

    /// A failed verdict submission is counted exactly once and never tears
    /// the activation down: the queue stays bound and the lifecycle claims
    /// live facts.
    #[test]
    fn failed_verdict_counts_once_and_activation_stays_alive() {
        let backend = FakeBackend::with_facts(facts());
        let lease: Arc<dyn LeaseStore> = Arc::new(FakeLease::default());
        let lc = lifecycle(&backend, lease);
        lc.update(&[inline_scope("a")]).expect("activation");

        backend.state.lock().unwrap().fail_verdicts = 1;
        let verdict = {
            let mut engine = lc.engine.lock().unwrap_or_else(|e| e.into_inner());
            engine.as_mut().expect("activation engine").process_packet(
                super::super::queue::QueuedPacket {
                    ticket: 7,
                    queue_num: 100,
                    skb: Vec::new(),
                    original_len: 0,
                    gso: false,
                },
            )
        };
        assert_eq!(verdict, super::super::backend::InlineVerdict::Accept);

        let snapshot = lc.counters().expect("live counters");
        assert_eq!(snapshot["verdict_errors"], 1, "counted exactly once");
        assert_eq!(snapshot["submitted"], 0);
        assert!(
            lc.facts()
                .expect("activation survived the verdict failure")
                .bound,
            "a failed verdict must never deactivate the activation"
        );
        assert_eq!(lc.degraded(), None);
        assert_eq!(backend.state.lock().unwrap().removed, 0);
    }

    /// An explicit empty-scope update is the only update path that removes
    /// the owned table: the activation ends honestly with no bound queue.
    #[test]
    fn empty_scope_update_is_the_only_update_that_removes() {
        let backend = FakeBackend::with_facts(facts());
        let lease: Arc<dyn LeaseStore> = Arc::new(FakeLease::default());
        let lc = lifecycle(&backend, lease);
        lc.update(&[inline_scope("a")]).expect("activation");

        let result = lc.update(&[]).expect("empty update deactivates");
        assert!(!result.bound);
        assert!(lc.facts().is_none());
        assert_eq!(lc.counters(), None);
        let state = backend.state.lock().unwrap();
        assert_eq!(state.removed, 1, "the owned table was removed exactly once");
        assert!(state.installed_plans.is_empty());
        drop(state);
        assert_eq!(lc.activations.load(Ordering::Relaxed), 1);
        assert_eq!(lc.degraded(), None);
    }

    /// Validation and lease refusals happen before any teardown: the previous
    /// activation, its plan and its revision survive untouched.
    #[test]
    fn rejected_update_preserves_active_state() {
        let backend = FakeBackend::with_facts(facts());
        let lease = Arc::new(FakeLease::default());
        let lc = lifecycle(&backend, lease.clone());
        lc.update(&[inline_scope("a")]).expect("first activation");

        // Validation refusal.
        let error = lc
            .update(&[inline_scope("a"), inline_scope("b")])
            .expect_err("two scopes are refused");
        assert_eq!(error.code, "too_many_inline_scopes");

        // Lease refusal (a foreign holder inside the TTL).
        *lease.held_until.lock().unwrap() = Some(now() + 60);
        let error = lc.update(&[inline_scope("a")]).expect_err("lease held");
        assert_eq!(error.code, "lease_held");

        // The prior activation is still live and unchanged.
        assert!(lc.facts().expect("activation survived").bound);
        let state = backend.state.lock().unwrap();
        assert_eq!(state.installed_plans.len(), 1);
        assert_eq!(state.installed_plans[0].scopes[0].service_id, "a");
        drop(state);
        assert_eq!(lc.activations.load(Ordering::Relaxed), 1);
        assert_eq!(lc.failed_updates.load(Ordering::Relaxed), 2);
        assert_eq!(lc.degraded(), None);
    }

    /// A failed install after a valid activation restores the previous plan
    /// (commit-or-restore); the refused revision is never published.
    #[test]
    fn failed_install_restores_prior_plan() {
        let backend = FakeBackend::with_facts(facts());
        let lease: Arc<dyn LeaseStore> = Arc::new(FakeLease::default());
        let lc = lifecycle(&backend, lease);
        lc.update(&[inline_scope("a")]).expect("first activation");

        backend.state.lock().unwrap().fail_installs = 1;
        let error = lc
            .update(&[inline_scope("b")])
            .expect_err("injected install failure");
        assert_eq!(error.code, "install_failed");

        // Prior plan restored and still the live activation.
        let state = backend.state.lock().unwrap();
        let last = state.installed_plans.last().unwrap();
        assert_eq!(last.scopes[0].service_id, "a", "prior plan was restored");
        drop(state);
        assert!(lc.facts().expect("prior activation is live again").bound);
        assert_eq!(lc.activations.load(Ordering::Relaxed), 1);
        assert_eq!(lc.failed_updates.load(Ordering::Relaxed), 1);
        assert_eq!(lc.degraded(), None);
    }

    /// When the rollback itself fails, the lifecycle reports an explicit
    /// degraded status instead of pretending the old activation is live, and
    /// the next successful update rebinds fresh (no lazy reuse of a dead
    /// engine).
    #[test]
    fn failed_install_with_failed_restore_degrades_explicitly() {
        let backend = FakeBackend::with_facts(facts());
        let lease: Arc<dyn LeaseStore> = Arc::new(FakeLease::default());
        let lc = lifecycle(&backend, lease);
        lc.update(&[inline_scope("a")]).expect("first activation");

        backend.state.lock().unwrap().fail_installs = 2;
        let error = lc
            .update(&[inline_scope("b")])
            .expect_err("install and restore both fail");
        assert_eq!(error.code, "install_failed");
        assert_eq!(
            lc.degraded().map(|d| d.code),
            Some("restore_failed"),
            "rollback failure must be an explicit degraded status"
        );
        assert!(
            lc.facts().is_none(),
            "no live facts may be claimed while no engine is bound"
        );
        assert_eq!(lc.counters(), None);

        // A later successful update rebinds from scratch.
        backend.state.lock().unwrap().fail_installs = 0;
        lc.update(&[inline_scope("a")]).expect("fresh activation");
        assert_eq!(lc.degraded(), None);
        assert!(lc.facts().expect("fresh bind").bound);
    }

    /// A teardown failure is an explicit degraded status, the dead engine is
    /// cleared (never lazily rebound), and deactivation remains idempotent.
    #[test]
    fn teardown_failure_degrades_and_never_lazily_rebinds() {
        let backend = FakeBackend::with_facts(facts());
        let lease: Arc<dyn LeaseStore> = Arc::new(FakeLease::default());
        let lc = lifecycle(&backend, lease);
        lc.update(&[inline_scope("a")]).expect("activation");

        backend.state.lock().unwrap().unavailable = true;
        lc.deactivate();
        assert!(
            lc.degraded().is_some(),
            "failed teardown must surface as degraded, not silent"
        );
        assert!(
            lc.facts().is_none(),
            "dead engine must not be kept for lazy rebind"
        );
        assert_eq!(lc.counters(), None);

        // Recovery: once the backend works again the lifecycle is clean.
        backend.state.lock().unwrap().unavailable = false;
        lc.update(&[inline_scope("a")]).expect("reactivation");
        assert_eq!(lc.degraded(), None);
    }

    /// A verdict submission failure is owned by the engine (counted, ticket
    /// dropped) and never retried or duplicated: the successful later ticket
    /// appears exactly once.
    #[test]
    fn failed_verdict_is_owned_without_duplicate_submission() {
        let backend = FakeBackend::new();
        let mut engine = InlineEngine::new(
            Box::new(backend.clone()),
            None,
            vec![inline_scope("svc")],
            super::super::InlineEngineConfig::from_config(&inline_config()),
        );
        backend.state.lock().unwrap().fail_verdicts = 1;
        let verdict = engine.process_packet(super::super::queue::QueuedPacket {
            ticket: 1,
            queue_num: 100,
            skb: Vec::new(),
            original_len: 0,
            gso: false,
        });
        assert_eq!(verdict, super::super::backend::InlineVerdict::Accept);
        let snapshot = engine.counters().snapshot();
        assert_eq!(snapshot["verdict_errors"], 1);
        assert_eq!(snapshot["submitted"], 0);

        engine.process_packet(super::super::queue::QueuedPacket {
            ticket: 2,
            queue_num: 100,
            skb: Vec::new(),
            original_len: 0,
            gso: false,
        });
        let verdicts = backend.state.lock().unwrap().verdicts.clone();
        assert_eq!(
            verdicts,
            vec![(2, super::super::backend::InlineVerdict::Accept)],
            "ticket 1 was dropped exactly once, ticket 2 submitted exactly once"
        );
    }

    // -------------------------------------------------------------------------
    // Lab defect B: the Guard must never leave two owned `hydra_inline_*`
    // tables. Table ownership is by name, so tests observe the fake's table
    // set and the startup sweep through an injected inventory.
    // -------------------------------------------------------------------------

    /// A fake inventory of the installed `hydra_inline_*` tables: the
    /// startup sweep's list and removal, recorded for assertions.
    struct FakeInventory {
        installed: StdMutex<Vec<String>>,
        removed: StdMutex<Vec<String>>,
    }

    impl FakeInventory {
        fn with(installed: &[&str]) -> Arc<Self> {
            Arc::new(Self {
                installed: StdMutex::new(installed.iter().map(|s| s.to_string()).collect()),
                removed: StdMutex::new(Vec::new()),
            })
        }
    }

    impl super::TableInventory for FakeInventory {
        fn owned_tables(&self) -> Result<Vec<String>, InlineError> {
            Ok(self.installed.lock().unwrap().clone())
        }
        fn remove_table(&self, instance: &str) -> Result<(), InlineError> {
            let name = super::super::ruleset::table_name(instance);
            self.installed.lock().unwrap().retain(|n| *n != name);
            self.removed.lock().unwrap().push(instance.to_owned());
            Ok(())
        }
    }

    /// A previous process that ran under a DIFFERENT instance id (a crashed
    /// first boot that never persisted its identity) leaves its table behind.
    /// The startup sweep must remove every Guard-owned table — including the
    /// foreign-instance one — so at most one owned table ever exists.
    #[test]
    fn startup_sweep_removes_every_owned_table_from_previous_processes() {
        let backend = FakeBackend::with_facts(facts());
        let lease = Arc::new(FakeLease::default());
        let lc = lifecycle(&backend, lease);
        let inventory = FakeInventory::with(&["hydra_inline_previous-uuid", "hydra_inline_inst1"]);
        lc.set_table_inventory(inventory.clone());
        lc.cleanup_stale_tables().expect("sweep succeeded");
        assert!(
            inventory.installed.lock().unwrap().is_empty(),
            "every owned table must be removed at startup"
        );
        let removed = inventory.removed.lock().unwrap().clone();
        assert!(removed.contains(&"previous-uuid".to_string()));
        assert!(removed.contains(&"inst1".to_string()));
    }

    /// Two applies whose service sets differ leave exactly one owned table:
    /// the previous instance's table is removed before the new one installs.
    #[test]
    fn two_applies_with_different_service_sets_leave_exactly_one_owned_table() {
        let backend = FakeBackend::named("inst1", facts());
        let lease = Arc::new(FakeLease::default());
        let lc = lifecycle(&backend, lease);
        lc.update(&[inline_scope("a")]).expect("first activation");
        lc.update(&[inline_scope("b")]).expect("second activation");
        let state = backend.state.lock().unwrap();
        assert_eq!(
            state.tables.len(),
            1,
            "exactly one owned table must survive a service-set change, got {:?}",
            state.tables
        );
        assert_eq!(state.tables.iter().next().unwrap(), "hydra_inline_inst1");
    }

    /// Deactivation leaves no owned table behind.
    #[test]
    fn deactivate_leaves_no_owned_table() {
        let backend = FakeBackend::named("inst1", facts());
        let lease = Arc::new(FakeLease::default());
        let lc = lifecycle(&backend, lease);
        lc.update(&[inline_scope("a")]).expect("activation");
        assert_eq!(backend.state.lock().unwrap().tables.len(), 1);
        lc.deactivate();
        assert!(
            backend.state.lock().unwrap().tables.is_empty(),
            "deactivation must leave no owned table"
        );
    }

    // -------------------------------------------------------------------------
    // Lab defect C: the lifecycle is observable. Bounded, non-secret info
    // lines cover activation requested/live, queue released, table removed
    // and every failure with its typed code.
    // -------------------------------------------------------------------------

    /// A test-only recorded event vector: a minimal subscriber that records
    /// every event's message and fields into a shared vector, immune to
    /// cross-test dispatcher interference and to formatting changes.
    #[derive(Default, Clone)]
    struct RecordedEvents(Arc<StdMutex<Vec<String>>>);

    struct RecordedVisitor(Arc<StdMutex<Vec<String>>>);

    impl tracing::field::Visit for RecordedVisitor {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            self.0
                .lock()
                .unwrap()
                .push(format!("{}={:?}", field.name(), value));
        }
        fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
            self.0
                .lock()
                .unwrap()
                .push(format!("{}={}", field.name(), value));
        }
    }

    impl tracing::Subscriber for RecordedEvents {
        fn enabled(&self, meta: &tracing::Metadata<'_>) -> bool {
            meta.level() <= &tracing::Level::INFO
        }
        fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}
        fn event(&self, event: &tracing::Event<'_>) {
            let shared = self.0.clone();
            let mut visitor = RecordedVisitor(shared);
            event.record(&mut visitor);
        }
        fn enter(&self, _span: &tracing::span::Id) {}
        fn exit(&self, _span: &tracing::span::Id) {}
        fn register_callsite(
            &self,
            meta: &'static tracing::Metadata<'static>,
        ) -> tracing::subscriber::Interest {
            if self.enabled(meta) {
                tracing::subscriber::Interest::always()
            } else {
                tracing::subscriber::Interest::never()
            }
        }
    }

    /// The lifecycle logs activation requested/live, queue released, table
    /// removed and the typed failure code — at info/warn, never silent.
    #[test]
    fn lifecycle_logs_activation_release_removal_and_failures() {
        let backend = FakeBackend::named("inst1", facts());
        let lease = Arc::new(FakeLease::default());
        let lc = lifecycle(&backend, lease);
        let recorded = RecordedEvents::default();
        // Install the recorder as the process-wide default dispatcher: callsite
        // interest is cached globally per process, so a thread-local
        // dispatcher races against the other tests' plain threads and loses.
        // As the global default it re-registers every callsite once, making
        // the recording deterministic.
        let _ = tracing::subscriber::set_global_default(recorded.clone());
        tracing::callsite::rebuild_interest_cache();
        {
            lc.update(&[inline_scope("a")])
                .expect("first activation logged");
            lc.update(&[inline_scope("b")])
                .expect("re-activation logged");
            backend.state.lock().unwrap().fail_binds = 1;
            let error = lc.update(&[inline_scope("c")]).expect_err("failure logged");
            assert_eq!(error.code, "queue_bind_failed");
            lc.deactivate();
        }
        let text = recorded.0.lock().unwrap().join("\n");
        for expected in [
            "inline activation requested",
            "inline activation live",
            "inline queue released",
            "inline table removed",
            "queue_bind_failed",
        ] {
            assert!(
                text.contains(expected),
                "log must contain {expected:?}, got:\n{text}"
            );
        }
        // Non-secret: the service scope addresses never appear in the log.
        assert!(
            !text.contains("10.213.77.1"),
            "the activation log must not carry scope addresses"
        );
    }
    /// Regression pin for the 2026-12-13 SIGTERM hang: `app::run` must cancel the
    /// inline worker's token at process shutdown. The worker is a blocking task,
    /// so a tokio runtime drop waits for it — with a never-cancelled token the
    /// worker looped forever and every SIGTERM left the process hanging (the lab's
    /// stop then degraded to SIGKILL, whose dead TCX programs delayed the next
    /// start's attach by many seconds).
    #[tokio::test]
    async fn the_worker_terminates_when_shutdown_is_requested() {
        let lifecycle = InlineLifecycle::with_lease(
            "worker-shutdown-test",
            InlineConfig {
                enabled: true,
                ..InlineConfig::default()
            },
            Box::new(|| Box::new(FakeBackend::default()) as Box<dyn InlineBackend>),
            Arc::new(NftLease),
        );
        let handle = spawn_worker(lifecycle.clone());
        // Give the worker one idle loop, then request shutdown.
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        lifecycle.shutdown();
        let joined = tokio::time::timeout(std::time::Duration::from_secs(5), handle).await;
        assert!(
            joined.is_ok(),
            "the inline worker must terminate after shutdown() — a never-\
         terminating blocking task hangs the runtime drop and every SIGTERM"
        );
        // Deactivation ran: the lifecycle is no longer live after shutdown.
        assert!(
            !lifecycle.is_live(),
            "shutdown must deactivate the queue worker"
        );
    }
}
