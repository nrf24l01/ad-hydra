//! Capture lifecycle supervisor.
//!
//! One object owns the running capture task and the userspace scope handle. The
//! startup path, a Core `ApplyServiceSnapshot`, and an empty (detach) snapshot
//! all go through [`CaptureSupervisor`], so the kernel maps/links, the userspace
//! scope index and the drain task are always changed together — never one
//! without the others.
//!
//! Guarantees:
//!
//! * A non-empty snapshot probes (once per kernel session), publishes the scope
//!   maps, attaches the two TCX links, starts exactly one drain task, and only
//!   then advances the applied revision.
//! * A re-apply with a running task replaces the kernel scope and the userspace
//!   index (with a monotonic cutover) without spawning a second task or taking a
//!   second ring.
//! * An empty snapshot stops the task, unpublishes the scope, drops the links and
//!   the object, clears the index, and reports the empty revision — a real
//!   detach, not a `CaptureUnavailable` fake.
//! * Any failure leaves the previous applied state in place (the attachment
//!   manager rolls the kernel back) and never advances the applied revision.

use crate::capture::parking_lot_scope::ScopeHandle;
use crate::capture::task::{CaptureTask, LiveStats};
use crate::capture::{KernelCounters, ScopeIndex};
use crate::enforcement::{AttachPlan, Attachment, KernelBackend, KernelError};
use crate::grpc::snapshot::{Rejection, ValidatedSnapshot, single_attach};
use crate::state::State;
use crate::state::StateStore;
use crate::telemetry::CapturePipeline;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;

/// A running capture task and everything needed to stop it deterministically.
///
/// `shutdown` is a **per-task child** of the supervisor's process token. Stopping
/// this handle cancels only this task; the supervisor token stays live so a later
/// apply can start a fresh task. Process shutdown cancels the parent, which
/// terminates every child.
pub struct CaptureHandle {
    pub shutdown: CancellationToken,
    pub published: Arc<AtomicU64>,
    join: Option<tokio::task::JoinHandle<()>>,
}

impl CaptureHandle {
    /// Cancel this task's child token and wait for it with a bounded timeout. The
    /// task only awaits ring readiness between bounded batches, so this is prompt.
    pub async fn stop(mut self) {
        self.shutdown.cancel();
        if let Some(join) = self.join.take()
            && tokio::time::timeout(std::time::Duration::from_secs(5), join)
                .await
                .is_err()
        {
            tracing::warn!("capture task did not stop within 5 s");
        }
    }
}

/// A typed supervisor failure. `code` is stable and safe to surface to Core.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SupervisorError {
    pub code: &'static str,
    pub message: String,
}

impl SupervisorError {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    fn from_kernel(error: KernelError) -> Self {
        Self::new(error.code, error.message)
    }

    fn from_rejection(rejection: Rejection) -> Self {
        Self::new(rejection.code, rejection.message)
    }

    fn from_scope_rejection(rejection: crate::config::scope::ScopeRejection) -> Self {
        Self::new(rejection.code, rejection.message)
    }
}

impl std::fmt::Display for SupervisorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ApplyReport {
    pub revision: u64,
    /// True when this apply started the drain task (first attach).
    pub started: bool,
}

/// Factory for a fresh kernel backend. Used when a detach drops the object and a
/// later apply must load a new one (the EVENTS ring is owned by the task that was
/// stopped, so it cannot be reused).
pub type KernelFactory = Arc<dyn Fn() -> Box<dyn KernelBackend> + Send + Sync>;
/// Resolve a configured interface name to a kernel index.
pub type InterfaceResolver = Arc<dyn Fn(&str) -> Option<u32> + Send + Sync>;

struct Inner {
    task: Option<CaptureHandle>,
}

pub struct CaptureSupervisor {
    state: Arc<State>,
    pipeline: Arc<CapturePipeline>,
    limits: crate::flows::Limits,
    shutdown: CancellationToken,
    scope: Arc<ScopeHandle>,
    live: Arc<LiveStats>,
    factory: KernelFactory,
    resolve: InterfaceResolver,
    store: Option<StateStore>,
    inner: Mutex<Inner>,
}

impl CaptureSupervisor {
    pub fn new(
        state: Arc<State>,
        pipeline: Arc<CapturePipeline>,
        limits: crate::flows::Limits,
        shutdown: CancellationToken,
        factory: KernelFactory,
        resolve: InterfaceResolver,
        store: Option<StateStore>,
    ) -> Arc<Self> {
        Arc::new(Self {
            state,
            pipeline,
            limits,
            shutdown,
            scope: Arc::new(ScopeHandle::default()),
            live: Arc::new(LiveStats::default()),
            factory,
            resolve,
            store,
            inner: Mutex::new(Inner { task: None }),
        })
    }

    pub fn scope(&self) -> Arc<ScopeHandle> {
        self.scope.clone()
    }

    /// The currently applied scope plan. Rules compile against exactly this
    /// set: a rule naming a service outside it is an unknown service.
    pub fn current_plan(&self) -> crate::config::scope::ScopePlan {
        self.state.plan().unwrap_or_default()
    }

    pub fn live(&self) -> Arc<LiveStats> {
        self.live.clone()
    }

    pub fn kernel_counters(&self) -> Option<KernelCounters> {
        self.state.read_counters()
    }

    /// Apply a validated snapshot. An empty plan is a real detach.
    ///
    /// The lifecycle lock is held across the **entire** transition (kernel probe,
    /// map publish, link attach, ring take, task spawn, index swap, state save),
    /// so a concurrent apply/detach is serialized and can never bind a task to a
    /// backend another transition is destroying.
    pub async fn apply(
        &self,
        validated: &ValidatedSnapshot,
    ) -> Result<ApplyReport, SupervisorError> {
        let result = self.apply_inner(validated).await;
        // Every failure is reflected in status; the immediate `ApplyResult`
        // already carries the same typed code.
        if let Err(error) = &result {
            self.state.set_error(Some(error.to_string()));
        }
        result
    }

    async fn apply_inner(
        &self,
        validated: &ValidatedSnapshot,
    ) -> Result<ApplyReport, SupervisorError> {
        let mut inner = self.inner.lock().await;
        if validated.plan.is_empty() {
            self.detach_locked(&mut inner, validated.revision).await?;
            return Ok(ApplyReport {
                revision: validated.revision,
                started: false,
            });
        }

        // An unavailable kernel is the primary, honest refusal: report it before
        // touching interface resolution or any map/link.
        if !self.state.kernel_status().available {
            return Err(SupervisorError::new(
                "kernel_unavailable",
                self.state.kernel_status().detail,
            ));
        }

        // Resolve every configured interface once; a missing one is a typed
        // refusal before any kernel change.
        let mut ifindices: HashMap<String, u32> = HashMap::new();
        for interface in validated.plan.interfaces() {
            let index = (self.resolve)(interface).ok_or_else(|| {
                SupervisorError::new(
                    "unknown_interface",
                    format!("interface {interface} does not resolve to a kernel index"),
                )
            })?;
            ifindices.insert(interface.to_owned(), index);
        }
        let attach: AttachPlan =
            single_attach(validated, &ifindices).map_err(SupervisorError::from_rejection)?;

        let starting = inner.task.is_none();
        if starting {
            // Probe first: a kernel without TCX is refused before any link.
            self.state
                .with_kernel_mut(|kernel| kernel.probe(&attach))
                .map_err(SupervisorError::from_kernel)?;
        }

        let outcome = self.state.apply_plan(attach);
        if !outcome.applied {
            let error = outcome
                .error
                .clone()
                .unwrap_or_else(|| KernelError::new("apply_failed", "scope apply failed"));
            if outcome.degraded {
                // I4: the new plan failed AND restoring the previous plan also
                // failed, so no attachment is live. Tear the running task down
                // and invalidate the applied revision; never leave `applied`
                // naming a plan with no attachment.
                self.teardown_locked(&mut inner).await;
                self.state.set_plan(None);
                self.state.set_applied_services_revision(0);
                self.state.set_error(Some(error.to_string()));
                self.save_state(0).await;
            }
            return Err(SupervisorError::from_kernel(error));
        }

        // The kernel maps/links are live; take the ring and start the task before
        // swapping the userspace index, so no packet is normalised without a
        // running producer.
        let cutover = crate::capture::monotonic_ns();
        if starting {
            let source = match self
                .state
                .with_kernel_mut(|kernel| kernel.take_capture_source())
            {
                Ok(Some(source)) => source,
                Ok(None) => {
                    // Links are live but there is no producer; detach so we do
                    // not leave an attachment with no capture behind it.
                    self.teardown_locked(&mut inner).await;
                    self.state.set_plan(None);
                    self.state.set_applied_services_revision(0);
                    let error = SupervisorError::new(
                        "kernel_unavailable",
                        "the kernel backend produced no capture source",
                    );
                    self.state.set_error(Some(error.to_string()));
                    self.save_state(0).await;
                    return Err(error);
                }
                Err(error) => {
                    self.teardown_locked(&mut inner).await;
                    self.state.set_plan(None);
                    self.state.set_applied_services_revision(0);
                    let error = SupervisorError::from_kernel(error);
                    self.state.set_error(Some(error.to_string()));
                    self.save_state(0).await;
                    return Err(error);
                }
            };
            let task = CaptureTask::from_limits(
                self.pipeline.identity(),
                self.limits.clone(),
                self.pipeline.clone(),
            )
            .map_err(|error| SupervisorError::new("flow_limits", error))?
            .with_live(self.live.clone());
            // C1: each task gets its own child token. Stopping it cancels only
            // this child; the supervisor token stays live for later applies.
            let task_token = self.shutdown.child_token();
            inner.task = Some(spawn_capture(task, source, self.scope.clone(), task_token));
        }

        let index: ScopeIndex = validated
            .plan
            .index(&ifindices)
            .map_err(SupervisorError::from_scope_rejection)?;
        self.scope.replace(index, cutover);
        self.state.set_plan(Some(validated.plan.clone()));
        // Applied revision moves only now: kernel and userspace both live.
        self.state.set_applied_services_revision(validated.revision);
        self.state.set_error(None);
        self.save_state(validated.revision).await;
        Ok(ApplyReport {
            revision: validated.revision,
            started: starting,
        })
    }

    /// Detach: stop the task, unpublish the scope, drop the links and the object,
    /// clear the index. Reloads a fresh backend for a later apply.
    pub async fn detach(&self, revision: u64) -> Result<(), SupervisorError> {
        let mut inner = self.inner.lock().await;
        self.detach_locked(&mut inner, revision).await
    }

    async fn detach_locked(&self, inner: &mut Inner, revision: u64) -> Result<(), SupervisorError> {
        self.teardown_locked(inner).await;
        self.state.set_plan(None);
        self.state.set_applied_services_revision(revision);
        self.state.set_error(None);
        self.save_state(revision).await;
        Ok(())
    }

    /// Stop the running task and drop the kernel attachment, leaving a fresh
    /// backend installed for a later apply. The caller must hold the lifecycle
    /// lock so no concurrent transition observes a half-torn-down backend.
    async fn teardown_locked(&self, inner: &mut Inner) {
        let task = inner.task.take();
        if let Some(task) = task {
            task.stop().await;
        }
        // Shuts the old manager down (unpublish + drop links + drop object) and
        // installs a fresh backend.
        self.state.set_attachment_backend((self.factory)());
        self.scope
            .replace(ScopeIndex::default(), crate::capture::monotonic_ns());
    }

    /// Stop the drain task and release the kernel attachment (process shutdown).
    ///
    /// Cancelling the parent token terminates any live child even if the handle
    /// is not the one being stopped, and the explicit stop joins the task.
    pub async fn shutdown(&self) {
        self.shutdown.cancel();
        let mut inner = self.inner.lock().await;
        let task = inner.task.take();
        if let Some(task) = task {
            task.stop().await;
        }
        self.state.shutdown();
    }

    async fn save_state(&self, revision: u64) {
        if let Some(store) = &self.store {
            let persisted = self.state.persisted(revision);
            if let Err(error) = store.save(&persisted).await {
                tracing::error!(%error, "guard could not persist last-known-good state");
            }
        }
    }
}

/// Spawn the drain loop for the given source.
///
/// In the default objectless build `CaptureSource` is uninhabited, so this
/// function is never reached and its parameters are unused; the allow keeps that
/// honest instead of adding a fake source.
#[allow(unused_variables)]
fn spawn_capture(
    task: CaptureTask,
    source: crate::capture::kernel::CaptureSource,
    scope: Arc<ScopeHandle>,
    shutdown: CancellationToken,
) -> CaptureHandle {
    let published = Arc::new(AtomicU64::new(0));
    let published_task = published.clone();
    let handle_shutdown = shutdown.clone();
    let join = tokio::spawn(async move {
        match source {
            #[cfg(feature = "kernel")]
            crate::capture::kernel::CaptureSource::Aya(ring) => {
                crate::capture::kernel::aya::run(
                    task,
                    ring,
                    scope,
                    handle_shutdown,
                    published_task,
                )
                .await;
            }
            #[cfg(test)]
            crate::capture::kernel::CaptureSource::Scripted(scripted) => {
                let next = |source: &mut crate::capture::testing::ScriptedCapture| {
                    let batch = source.take_batch(crate::capture::task::DRAIN_BATCH);
                    async move {
                        if batch.is_empty() {
                            // Block so an empty scripted source never spins; the
                            // loop's `select!` still observes shutdown.
                            std::future::pending::<()>().await;
                        }
                        batch
                    }
                };
                crate::capture::task::run_loop(
                    task,
                    scripted,
                    scope,
                    handle_shutdown,
                    next,
                    published_task,
                )
                .await;
            }
        }
    });
    CaptureHandle {
        shutdown,
        published,
        join: Some(join),
    }
}

/// The default interface resolver: read the kernel index from sysfs. This is a
/// control-path read, never a packet-path one.
pub fn interface_index(interface: &str) -> Option<u32> {
    std::fs::read_to_string(format!("/sys/class/net/{interface}/ifindex"))
        .ok()
        .and_then(|text| text.trim().parse().ok())
}

/// A resolver that maps every name to a fixed index. Test-only.
#[cfg(test)]
pub fn fixed_resolver(index: u32) -> InterfaceResolver {
    Arc::new(move |_| Some(index))
}

// Keep the `Attachment` import used in every build so the ownership contract is
// visible where the handle is defined.
const _: fn(&dyn Attachment) -> crate::enforcement::AttachmentInfo = |a| a.info();

#[cfg(test)]
mod tests;
