//! Guard control-plane state: identity, applied revision, capture health.
//!
//! Everything here is process state owned by Guard. It keeps desired and applied
//! revisions separate: [`State::applied_services_revision`] changes only after a
//! snapshot was actually attached, never when Core merely asked.

use crate::capture::KernelCounters;
use crate::capture::kernel::UnavailableKernel;
use crate::config::scope::ScopePlan;
use crate::enforcement::{AttachmentManager, KernelBackend, KernelStatus, Mode};
use crate::state::Persisted;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

/// Bound diagnostic error text for a wire reply. Kernel attach failures can
/// embed a full BPF verifier log (hundreds of KiB), which exceeds Guard's fixed
/// gRPC encode budgets; the caller logs the full text where appropriate and
/// sends only this bounded prefix. The marker states what was cut so a
/// truncated reply is never mistaken for the whole log.
#[must_use]
pub fn bounded_error_text(text: String, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text;
    }
    let mut end = max_bytes;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!(
        "{}… [truncated {} of {} bytes]",
        &text[..end],
        text.len() - max_bytes,
        text.len()
    )
}

pub struct State {
    pub instance_id: String,
    pub started_at: prost_types::Timestamp,
    desired_services_revision: AtomicU64,
    applied_services_revision: AtomicU64,
    applied_mirror_revision: AtomicU64,
    /// Last mirror revision Core desired, persisted as the LKG. It is **not**
    /// reported as applied: only the engine's own applied revision is.
    desired_mirror_revision: AtomicU64,
    mirror_enabled: Mutex<bool>,
    attachment: Mutex<AttachmentManager>,
    plan: Mutex<Option<ScopePlan>>,
    last_error: Mutex<Option<String>>,
}

impl State {
    pub fn new(instance_id: impl Into<String>, backend: Box<dyn KernelBackend>) -> Self {
        Self {
            instance_id: instance_id.into(),
            started_at: prost_types::Timestamp::from(std::time::SystemTime::now()),
            desired_services_revision: AtomicU64::new(0),
            applied_services_revision: AtomicU64::new(0),
            applied_mirror_revision: AtomicU64::new(0),
            desired_mirror_revision: AtomicU64::new(0),
            mirror_enabled: Mutex::new(false),
            attachment: Mutex::new(AttachmentManager::new(backend)),
            plan: Mutex::new(None),
            last_error: Mutex::new(None),
        }
    }

    pub fn default_backend(instance_id: impl Into<String>) -> Self {
        Self::new(instance_id, Box::new(UnavailableKernel::new()))
    }

    pub fn desired_services_revision(&self) -> u64 {
        self.desired_services_revision.load(Ordering::Acquire)
    }

    pub fn applied_services_revision(&self) -> u64 {
        self.applied_services_revision.load(Ordering::Acquire)
    }

    pub fn applied_mirror_revision(&self) -> u64 {
        self.applied_mirror_revision.load(Ordering::Acquire)
    }

    pub fn mirror_enabled(&self) -> bool {
        *self
            .mirror_enabled
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    pub fn desired_mirror_revision(&self) -> u64 {
        self.desired_mirror_revision.load(Ordering::Acquire)
    }

    /// Record the revision Core asked for. This is LKG intent, not applied state.
    pub fn set_desired_mirror_revision(&self, revision: u64) {
        self.desired_mirror_revision
            .store(revision, Ordering::Release);
    }

    /// Record a mirror snapshot the engine actually applied.
    pub fn set_mirror(&self, revision: u64, enabled: bool) {
        self.applied_mirror_revision
            .store(revision, Ordering::Release);
        *self
            .mirror_enabled
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = enabled;
    }

    pub fn set_desired_services_revision(&self, revision: u64) {
        self.desired_services_revision
            .store(revision, Ordering::Release);
    }

    pub fn set_applied_services_revision(&self, revision: u64) {
        self.applied_services_revision
            .store(revision, Ordering::Release);
    }

    pub fn set_plan(&self, plan: Option<ScopePlan>) {
        *self.plan.lock().unwrap_or_else(|e| e.into_inner()) = plan;
    }

    pub fn plan(&self) -> Option<ScopePlan> {
        self.plan.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Store a bounded diagnostic error. Kernel attach failures can embed a
    /// full BPF verifier log (hundreds of KiB); the status wire reply has a
    /// fixed encode budget, so the stored error is truncated and the full
    /// text is logged once instead.
    pub fn set_error(&self, error: Option<String>) {
        const MAX_LAST_ERROR_BYTES: usize = 4 * 1024;
        let bounded = error.map(|text| {
            if text.len() > MAX_LAST_ERROR_BYTES {
                tracing::error!(target: "hydra_guard::state", full_len = text.len(), "guard error (truncated in status, full text follows)\n{text}");
            }
            bounded_error_text(text, MAX_LAST_ERROR_BYTES)
        });
        *self.last_error.lock().unwrap_or_else(|e| e.into_inner()) = bounded;
    }

    pub fn last_error(&self) -> String {
        self.last_error
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .unwrap_or_default()
    }

    pub fn set_attachment_backend(&self, backend: Box<dyn KernelBackend>) {
        let mut manager = self.attachment.lock().unwrap_or_else(|e| e.into_inner());
        manager.shutdown();
        *manager = AttachmentManager::new(backend);
    }

    /// Apply a validated plan transactionally (kernel maps + links only).
    ///
    /// The applied revision is deliberately **not** set here: the supervisor
    /// sets it only after the userspace scope index is also live, so `applied`
    /// never names a plan that has no correct normalisation.
    pub fn apply_plan(
        &self,
        plan: crate::enforcement::AttachPlan,
    ) -> crate::enforcement::ApplyOutcome {
        let mut manager = self.attachment.lock().unwrap_or_else(|e| e.into_inner());
        let outcome = manager.apply(plan);
        if outcome.applied {
            self.set_error(None);
        } else {
            self.set_error(outcome.error.as_ref().map(|error| error.to_string()));
        }
        outcome
    }

    /// Restore a last-known-good plan at startup (kernel maps + links only).
    pub fn restore_plan(
        &self,
        plan: crate::enforcement::AttachPlan,
    ) -> crate::enforcement::ApplyOutcome {
        let mut manager = self.attachment.lock().unwrap_or_else(|e| e.into_inner());
        manager.restore(plan)
    }

    /// Read the kernel per-CPU counters, summed. `None` when the backend has no
    /// counters (objectless build) — never a fabricated zero-loss reading.
    pub fn read_counters(&self) -> Option<KernelCounters> {
        self.with_kernel_mut(|kernel| kernel.read_counters())
    }

    /// Run `f` with the kernel backend under the manager lock. Used only on the
    /// control path (probe, take capture source), never on a packet.
    pub fn with_kernel_mut<R>(&self, f: impl FnOnce(&mut dyn KernelBackend) -> R) -> R {
        let mut manager = self.attachment.lock().unwrap_or_else(|e| e.into_inner());
        f(manager.kernel_mut())
    }

    pub fn kernel_status(&self) -> KernelStatus {
        self.attachment
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .kernel_status()
    }

    pub fn applied_mode(&self) -> Option<Mode> {
        self.attachment
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .applied()
            .map(|plan| plan.mode)
    }

    pub fn shutdown(&self) {
        self.attachment
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .shutdown();
    }

    pub fn persisted(&self, applied_revision: u64) -> Persisted {
        let plan = self.plan().unwrap_or_default();
        let mut persisted = Persisted::from_plan(&self.instance_id, &plan, applied_revision);
        persisted.desired_revision = self.desired_services_revision();
        persisted.kernel_available = self.kernel_status().available;
        persisted.cleanup_verified = false;
        persisted.mirror = Some(crate::state::PersistedMirror {
            applied_revision: self.applied_mirror_revision(),
            desired_revision: self.desired_mirror_revision(),
            enabled: self.mirror_enabled(),
        });
        persisted
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn applied_revision_only_moves_after_a_real_apply() {
        let state = State::default_backend("instance-a");
        state.set_desired_services_revision(4);
        assert_eq!(state.applied_services_revision(), 0);
        let plan = crate::enforcement::AttachPlan {
            service_id: "svc".into(),
            interface: "lab0".into(),
            ifindex: 3,
            local_address: "10.213.77.1".parse().unwrap(),
            ports: vec![21080],
            transport: crate::flows::Transport::Tcp,
            mode: Mode::Observe,
        };
        let outcome = state.apply_plan(plan);
        assert!(!outcome.applied);
        assert_eq!(
            state.applied_services_revision(),
            0,
            "a refused apply never moves the applied revision"
        );
        assert_eq!(state.desired_services_revision(), 4);
        assert!(outcome.error.is_some());
    }

    #[test]
    fn mirror_revision_is_independent_of_services() {
        let state = State::default_backend("instance-a");
        state.set_mirror(7, true);
        assert_eq!(state.applied_mirror_revision(), 7);
        assert!(state.mirror_enabled());
        assert_eq!(state.applied_services_revision(), 0);
    }

    #[test]
    fn persisted_state_keeps_desired_and_applied_separate() {
        let state = State::default_backend("instance-a");
        state.set_desired_services_revision(9);
        let persisted = state.persisted(3);
        assert_eq!(persisted.desired_revision, 9);
        assert_eq!(persisted.applied_revision, 3);
        assert!(!persisted.cleanup_verified);
    }

    #[test]
    fn stored_error_is_bounded_for_the_status_reply() {
        let state = State::default_backend("instance-a");
        // A verifier-style error far beyond the 256 KiB status encode budget.
        let huge = "x".repeat(489_977);
        state.set_error(Some(huge));
        let stored = state.last_error();
        assert!(
            stored.len() < 8 * 1024,
            "stored error must stay well under the status encode limit, got {}",
            stored.len()
        );
        assert!(stored.contains("[truncated"));
        // Short errors pass through unchanged.
        state.set_error(Some("short failure".into()));
        assert_eq!(state.last_error(), "short failure");
        // Clearing works too.
        state.set_error(None);
        assert_eq!(state.last_error(), "");
    }

    #[test]
    fn apply_error_text_is_bounded_and_reports_the_cut() {
        // The verifier-log case: far beyond the apply reply's share of the
        // 256 KiB control encode budget.
        let huge = format!("kernel_program_load: {} end", "v ".repeat(60_000));
        let bounded = super::bounded_error_text(huge.clone(), 64 * 1024);
        assert!(
            bounded.len() < 66 * 1024,
            "bounded apply error must stay within budget, got {}",
            bounded.len()
        );
        assert!(bounded.starts_with("kernel_program_load:"));
        assert!(bounded.ends_with(&format!(
            "[truncated {} of {} bytes]",
            huge.len() - 64 * 1024,
            huge.len()
        )));
        // Short text is untouched.
        assert_eq!(
            super::bounded_error_text("short".into(), 64 * 1024),
            "short"
        );
        // The cut respects UTF-8 char boundaries.
        let multibyte = "é".repeat(40_000);
        let bounded = super::bounded_error_text(multibyte, 64 * 1024);
        assert!(bounded.contains("[truncated"));
    }
}
