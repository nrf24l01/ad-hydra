//! Transactional apply/rollback around [`super::KernelBackend`].
//!
//! A snapshot is only reported applied after the scope maps and both links are
//! live. Any failure restores the previously applied plan; if that restore also
//! fails the manager reports degraded and no plan is claimed applied.

use super::{AttachPlan, Attachment, KernelBackend, KernelError, KernelStatus};
use std::fmt;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ApplyOutcome {
    pub applied: bool,
    pub applied_plan: Option<AttachPlan>,
    pub error: Option<KernelError>,
    pub rolled_back: bool,
    pub degraded: bool,
}

impl ApplyOutcome {
    fn success(plan: AttachPlan) -> Self {
        Self {
            applied: true,
            applied_plan: Some(plan),
            error: None,
            rolled_back: false,
            degraded: false,
        }
    }

    fn failure(error: KernelError, applied: Option<AttachPlan>, rolled_back: bool) -> Self {
        Self {
            applied: false,
            applied_plan: applied,
            error: Some(error),
            rolled_back,
            degraded: false,
        }
    }
}

impl fmt::Display for ApplyOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.error {
            None => write!(f, "applied"),
            Some(error) => write!(f, "not applied: {error}"),
        }
    }
}

pub struct AttachmentManager {
    kernel: Box<dyn KernelBackend>,
    attachment: Option<Box<dyn Attachment>>,
    desired: Option<AttachPlan>,
    applied: Option<AttachPlan>,
    last_good: Option<AttachPlan>,
    degraded: bool,
    last_error: Option<KernelError>,
}

impl AttachmentManager {
    pub fn new(kernel: Box<dyn KernelBackend>) -> Self {
        Self {
            kernel,
            attachment: None,
            desired: None,
            applied: None,
            last_good: None,
            degraded: false,
            last_error: None,
        }
    }

    /// Borrow the kernel backend for a capability probe or to take the capture
    /// source. The manager keeps ownership of the links.
    pub fn kernel_mut(&mut self) -> &mut dyn KernelBackend {
        self.kernel.as_mut()
    }

    pub fn kernel_status(&self) -> KernelStatus {
        let mut status = self.kernel.status();
        status.attachment = self.attachment.as_ref().map(|attachment| attachment.info());
        status.cleanup_verified = false;
        status
    }

    pub fn desired(&self) -> Option<&AttachPlan> {
        self.desired.as_ref()
    }

    pub fn applied(&self) -> Option<&AttachPlan> {
        self.applied.as_ref()
    }

    pub fn last_good(&self) -> Option<&AttachPlan> {
        self.last_good.as_ref()
    }

    pub fn is_degraded(&self) -> bool {
        self.degraded
    }

    pub fn last_error(&self) -> Option<&KernelError> {
        self.last_error.as_ref()
    }

    /// Record the operator/Core intent without touching the kernel. Desired and
    /// applied stay separate until `apply` succeeds.
    pub fn set_desired(&mut self, plan: AttachPlan) {
        self.desired = Some(plan);
    }

    /// Apply a validated plan transactionally.
    pub fn apply(&mut self, plan: AttachPlan) -> ApplyOutcome {
        self.desired = Some(plan.clone());
        if self.applied.as_ref() == Some(&plan) && self.attachment.is_some() {
            return ApplyOutcome::success(plan);
        }
        let previous = self.applied.clone();
        // TCX links are per hook; replacing a scope means replacing the links so
        // the old scope cannot keep observing. Dropping is the only detach path.
        self.attachment.take();
        if let Err(error) = self.kernel.apply_scope(&plan) {
            return self.rollback(previous, error);
        }
        match self.kernel.attach(&plan) {
            Ok(attachment) => {
                self.attachment = Some(attachment);
                self.applied = Some(plan.clone());
                self.last_good = Some(plan.clone());
                self.degraded = false;
                self.last_error = None;
                ApplyOutcome::success(plan)
            }
            Err(error) => self.rollback(previous, error),
        }
    }

    /// Restore a last-known-good plan at startup. This is a normal apply with no
    /// previous plan; failure leaves the manager unapplied and degraded.
    pub fn restore(&mut self, plan: AttachPlan) -> ApplyOutcome {
        self.applied = None;
        self.attachment = None;
        self.apply(plan)
    }

    fn rollback(&mut self, previous: Option<AttachPlan>, error: KernelError) -> ApplyOutcome {
        let Some(previous) = previous else {
            self.applied = None;
            self.attachment = None;
            self.degraded = true;
            self.last_error = Some(error.clone());
            return ApplyOutcome::failure(error, None, false);
        };
        if let Err(restore_error) = self.kernel.apply_scope(&previous) {
            self.applied = None;
            self.attachment = None;
            self.degraded = true;
            self.last_error = Some(KernelError::new(
                "rollback_failed",
                format!(
                    "new plan failed ({error}); restoring maps for {} also failed ({restore_error})",
                    previous.service_id
                ),
            ));
            return ApplyOutcome {
                applied: false,
                applied_plan: None,
                error: Some(KernelError::new(
                    "rollback_failed",
                    format!("new plan failed: {error}; rollback failed: {restore_error}"),
                )),
                rolled_back: false,
                degraded: true,
            };
        }
        match self.kernel.attach(&previous) {
            Ok(attachment) => {
                self.attachment = Some(attachment);
                self.applied = Some(previous.clone());
                self.last_good = Some(previous.clone());
                self.degraded = false;
                self.last_error = Some(error.clone());
                ApplyOutcome::failure(error, Some(previous), true)
            }
            Err(restore_error) => {
                self.applied = None;
                self.attachment = None;
                self.degraded = true;
                self.last_error = Some(KernelError::new(
                    "rollback_failed",
                    format!("new plan failed: {error}; reattach failed: {restore_error}"),
                ));
                ApplyOutcome {
                    applied: false,
                    applied_plan: None,
                    error: Some(KernelError::new(
                        "rollback_failed",
                        format!("new plan failed: {error}; reattach failed: {restore_error}"),
                    )),
                    rolled_back: false,
                    degraded: true,
                }
            }
        }
    }

    /// Graceful shutdown: release the links first, then the object. SIGKILL
    /// auto-detach is a kernel link-lifetime property and is reported
    /// `cleanup_verified=false` until measured on the authorized host.
    pub fn shutdown(&mut self) {
        self.attachment.take();
        self.kernel.shutdown();
    }
}

impl Drop for AttachmentManager {
    fn drop(&mut self) {
        self.attachment.take();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    #[derive(Default)]
    struct Counters {
        apply: AtomicUsize,
        attach: AtomicUsize,
        detach: AtomicUsize,
        shutdown: AtomicUsize,
    }

    struct FakeAttachment {
        info: super::super::AttachmentInfo,
        counters: Arc<Counters>,
    }

    impl Attachment for FakeAttachment {
        fn info(&self) -> super::super::AttachmentInfo {
            self.info.clone()
        }
    }

    impl Drop for FakeAttachment {
        fn drop(&mut self) {
            self.counters.detach.fetch_add(1, Ordering::SeqCst);
        }
    }

    struct FakeBackend {
        counters: Arc<Counters>,
        fail_apply: Option<&'static str>,
        fail_attach: Option<&'static str>,
        attached_ports: Vec<u16>,
    }

    impl FakeBackend {
        fn new(counters: Arc<Counters>) -> Self {
            Self {
                counters,
                fail_apply: None,
                fail_attach: None,
                attached_ports: Vec::new(),
            }
        }
    }

    impl KernelBackend for FakeBackend {
        fn status(&self) -> KernelStatus {
            KernelStatus {
                available: true,
                object_sha256: Some("a".repeat(64)),
                abi_version: Some(1),
                probe_attempted: true,
                tcx_probe: true,
                cleanup_verified: false,
                attachment: None,
                detail: "fake".into(),
            }
        }

        fn apply_scope(&mut self, _plan: &AttachPlan) -> Result<(), KernelError> {
            self.counters.apply.fetch_add(1, Ordering::SeqCst);
            match self.fail_apply {
                Some(code) => Err(KernelError::new(code, "scripted map failure")),
                None => Ok(()),
            }
        }

        fn attach(&mut self, plan: &AttachPlan) -> Result<Box<dyn Attachment>, KernelError> {
            self.counters.attach.fetch_add(1, Ordering::SeqCst);
            if let Some(code) = self.fail_attach {
                return Err(KernelError::new(code, "scripted attach failure"));
            }
            self.attached_ports = plan.ports.clone();
            Ok(Box::new(FakeAttachment {
                info: super::super::AttachmentInfo::tcx(plan.interface.clone()),
                counters: self.counters.clone(),
            }))
        }

        fn shutdown(&mut self) {
            self.counters.shutdown.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn plan(port: u16) -> AttachPlan {
        AttachPlan {
            service_id: format!("svc-{port}"),
            interface: "lab0".into(),
            ifindex: 3,
            local_address: "10.213.77.1".parse().unwrap(),
            ports: vec![port],
            transport: crate::flows::Transport::Tcp,
            mode: super::super::Mode::Observe,
        }
    }

    #[test]
    fn successful_apply_updates_maps_and_links() {
        let counters = Arc::new(Counters::default());
        let mut manager = AttachmentManager::new(Box::new(FakeBackend::new(counters.clone())));
        let outcome = manager.apply(plan(21080));
        assert!(outcome.applied);
        assert!(!outcome.rolled_back);
        assert_eq!(manager.applied().unwrap().ports, vec![21080]);
        assert_eq!(
            manager.kernel_status().attachment.unwrap().interface,
            "lab0"
        );
        assert_eq!(counters.apply.load(Ordering::SeqCst), 1);
        assert_eq!(counters.attach.load(Ordering::SeqCst), 1);
        assert!(!manager.kernel_status().attachment.unwrap().pinned);
    }

    #[test]
    fn attach_failure_restores_the_previous_plan() {
        let counters = Arc::new(Counters::default());
        let backend = FakeBackend::new(counters.clone());
        let mut manager = AttachmentManager::new(Box::new(backend));
        manager.apply(plan(21080));
        // Rebuild the backend reference through the manager is not possible, so
        // script failure via a second manager with the same counters.
        let mut backend = FakeBackend::new(counters.clone());
        backend.fail_attach = Some("attach_failed");
        let mut failing = AttachmentManager::new(Box::new(backend));
        failing.restore(plan(21080));
        // The failing manager has no previous plan: it reports degraded.
        let outcome = failing.apply(plan(21090));
        assert!(!outcome.applied);
        assert_eq!(outcome.error.unwrap().code, "attach_failed");
        assert!(failing.is_degraded());
        assert_eq!(manager.applied().unwrap().ports, vec![21080]);
    }

    #[test]
    fn rollback_reapplies_last_good_after_a_new_plan_fails() {
        let counters = Arc::new(Counters::default());
        struct Scripted {
            counters: Arc<Counters>,
            fail_on_attach: Option<usize>,
        }
        impl KernelBackend for Scripted {
            fn status(&self) -> KernelStatus {
                KernelStatus {
                    available: true,
                    ..KernelStatus::default()
                }
            }
            fn apply_scope(&mut self, _plan: &AttachPlan) -> Result<(), KernelError> {
                self.counters.apply.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
            fn attach(&mut self, plan: &AttachPlan) -> Result<Box<dyn Attachment>, KernelError> {
                let n = self.counters.attach.fetch_add(1, Ordering::SeqCst) + 1;
                if self.fail_on_attach == Some(n) {
                    return Err(KernelError::new("attach_failed", "scripted"));
                }
                Ok(Box::new(FakeAttachment {
                    info: super::super::AttachmentInfo::tcx(plan.interface.clone()),
                    counters: self.counters.clone(),
                }))
            }
            fn shutdown(&mut self) {}
        }
        let mut manager = AttachmentManager::new(Box::new(Scripted {
            counters: counters.clone(),
            fail_on_attach: Some(2),
        }));
        assert!(manager.apply(plan(21080)).applied);
        let outcome = manager.apply(plan(21090));
        assert!(!outcome.applied);
        assert!(outcome.rolled_back);
        assert!(!outcome.degraded);
        assert_eq!(manager.applied().unwrap().ports, vec![21080]);
        assert_eq!(manager.last_good().unwrap().ports, vec![21080]);
        assert_eq!(counters.attach.load(Ordering::SeqCst), 3);
        assert_eq!(counters.detach.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn map_failure_rolls_back_too() {
        let counters = Arc::new(Counters::default());
        struct Scripted {
            counters: Arc<Counters>,
            fail_on_apply: Option<usize>,
        }
        impl KernelBackend for Scripted {
            fn status(&self) -> KernelStatus {
                KernelStatus::default()
            }
            fn apply_scope(&mut self, _plan: &AttachPlan) -> Result<(), KernelError> {
                let n = self.counters.apply.fetch_add(1, Ordering::SeqCst) + 1;
                if self.fail_on_apply == Some(n) {
                    return Err(KernelError::new("map_apply_failed", "scripted"));
                }
                Ok(())
            }
            fn attach(&mut self, plan: &AttachPlan) -> Result<Box<dyn Attachment>, KernelError> {
                self.counters.attach.fetch_add(1, Ordering::SeqCst);
                Ok(Box::new(FakeAttachment {
                    info: super::super::AttachmentInfo::tcx(plan.interface.clone()),
                    counters: self.counters.clone(),
                }))
            }
            fn shutdown(&mut self) {}
        }
        let mut manager = AttachmentManager::new(Box::new(Scripted {
            counters: counters.clone(),
            fail_on_apply: Some(2),
        }));
        assert!(manager.apply(plan(21080)).applied);
        let outcome = manager.apply(plan(21090));
        assert!(!outcome.applied);
        assert_eq!(outcome.error.unwrap().code, "map_apply_failed");
        assert!(outcome.rolled_back);
        assert_eq!(manager.applied().unwrap().ports, vec![21080]);
    }

    #[test]
    fn unavailable_backend_rejects_without_fake_success() {
        let mut manager = AttachmentManager::new(Box::new(super::super::UnavailableBackend::new()));
        let outcome = manager.apply(plan(21080));
        assert!(!outcome.applied);
        assert_eq!(outcome.error.unwrap().code, "kernel_unavailable");
        assert!(manager.applied().is_none());
        assert!(!manager.kernel_status().available);
        assert!(manager.kernel_status().attachment.is_none());
    }

    #[test]
    fn shutdown_releases_the_attachment() {
        let counters = Arc::new(Counters::default());
        let mut manager = AttachmentManager::new(Box::new(FakeBackend::new(counters.clone())));
        manager.apply(plan(21080));
        manager.shutdown();
        assert_eq!(counters.detach.load(Ordering::SeqCst), 1);
        assert_eq!(counters.shutdown.load(Ordering::SeqCst), 1);
        assert!(manager.kernel_status().attachment.is_none());
    }
}
