//! Enforcement mode and kernel-backend lifecycle.
//!
//! The first Guard slice is OBSERVE only. SHADOW, FAST and STRICT_RESPONSE are
//! refused with typed errors; none is silently downgraded. Attachments are
//! fd-owned TCX links, never pinned. Applying a new plan updates the real maps
//! and links only when the whole operation succeeds; on failure the manager
//! restores the last-known-good plan and reports whether that rollback worked.

pub mod manager;

pub mod inline;

pub use manager::{ApplyOutcome, AttachmentManager};

use std::fmt;

/// Modes the Guard userspace can actually honour today.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Mode {
    Observe,
    /// NFQUEUE packet INLINE. Parsed only in builds with the `inline`
    /// feature; snapshot validation additionally honours `[inline].enabled`.
    Inline,
}

impl Mode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Observe => "observe",
            Self::Inline => "inline",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ModeError {
    pub code: &'static str,
    pub requested: &'static str,
    pub message: String,
}

impl ModeError {
    pub fn unsupported(requested: &'static str) -> Self {
        Self {
            code: "unsupported_mode",
            requested,
            message: format!(
                "inspection_mode {requested} is not implemented; Guard supports observe only"
            ),
        }
    }
}

impl fmt::Display for ModeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

/// A kernel-side plan derived from the validated service scope. One interface
/// and one local endpoint in the first slice; the type is intentionally small so
/// a future multi-scope extension has to change a reviewed structure.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AttachPlan {
    pub service_id: String,
    pub interface: String,
    /// Resolved kernel interface index, captured once by the supervisor so the
    /// probe, map publish and both links target the same interface even if the
    /// name is renamed or reused between calls.
    pub ifindex: u32,
    pub local_address: std::net::IpAddr,
    pub ports: Vec<u16>,
    pub transport: crate::flows::Transport,
    pub mode: Mode,
}

impl AttachPlan {
    /// IP protocol number the kernel scope encoder expects.
    pub fn transport_number(&self) -> u8 {
        self.transport.number()
    }

    /// The kernel scope keys for this plan: one per configured port, each
    /// carrying the address family of the endpoint. The address bytes are
    /// family-aware (v4 in the first four bytes with a zero tail, v6 in all
    /// sixteen), so the family must follow the endpoint — a v6 endpoint with
    /// a hardcoded IPv4 family is rejected by the scope encoder as a
    /// non-zero IPv4 tail (found live: `scope_encode_failed` on the lab
    /// host's v6 netns test).
    pub fn scope_keys(&self) -> Vec<hydra_ebpf_common::ScopeKey> {
        let (family, addr) = match self.local_address {
            std::net::IpAddr::V4(v4) => {
                let mut bytes = [0u8; 16];
                bytes[..4].copy_from_slice(&v4.octets());
                (hydra_ebpf_common::FAMILY_IPV4, bytes)
            }
            std::net::IpAddr::V6(v6) => (hydra_ebpf_common::FAMILY_IPV6, v6.octets()),
        };
        self.ports
            .iter()
            .map(|port| hydra_ebpf_common::ScopeKey {
                ifindex: self.ifindex,
                port: *port,
                family,
                transport: self.transport_number(),
                addr,
            })
            .collect()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KernelError {
    pub code: &'static str,
    pub message: String,
}

impl KernelError {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    pub fn unavailable() -> Self {
        Self::new(
            "kernel_unavailable",
            "this Guard binary was built without the kernel feature; no eBPF object is embedded",
        )
    }
}

impl fmt::Display for KernelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for KernelError {}

/// Attachment identity reported to Core. `cleanup_verified` stays false until a
/// real `SIGKILL` detach test has been executed on the authorized host.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AttachmentInfo {
    pub interface: String,
    pub ingress: bool,
    pub egress: bool,
    pub pinned: bool,
    pub cleanup_verified: bool,
}

impl AttachmentInfo {
    pub fn tcx(interface: impl Into<String>) -> Self {
        Self {
            interface: interface.into(),
            ingress: true,
            egress: true,
            pinned: false,
            cleanup_verified: false,
        }
    }
}

/// An owned kernel attachment. Dropping it must release the link fds, which
/// detaches TCX; no method pins or re-parents the link.
pub trait Attachment: Send {
    fn info(&self) -> AttachmentInfo;
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct KernelStatus {
    pub available: bool,
    pub object_sha256: Option<String>,
    pub abi_version: Option<u16>,
    /// True once a TCX capability probe was actually attempted this boot.
    pub probe_attempted: bool,
    /// True when the attempted probe succeeded.
    pub tcx_probe: bool,
    pub cleanup_verified: bool,
    pub attachment: Option<AttachmentInfo>,
    pub detail: String,
}

/// Kernel operations used by the attachment manager. Implementations are the
/// default `Unavailable` backend and, with `--features kernel`, the Aya/TCX
/// backend. Tests use a scripted backend; no mock is compiled into production.
pub trait KernelBackend: Send {
    fn status(&self) -> KernelStatus;
    /// Publish the scope maps. This must not attach or modify qdiscs.
    fn apply_scope(&mut self, plan: &AttachPlan) -> Result<(), KernelError>;
    /// Attach exactly the configured ingress and egress TCX links.
    fn attach(&mut self, plan: &AttachPlan) -> Result<Box<dyn Attachment>, KernelError>;
    /// Create and immediately drop one TCX link to prove the kernel supports it.
    /// A backend without a probe must refuse rather than let a real attach run.
    fn probe(&mut self, _plan: &AttachPlan) -> Result<(), KernelError> {
        Err(KernelError::new(
            "tcx_probe_unsupported",
            "this kernel backend has no TCX capability probe",
        ))
    }
    /// Hand the ring to the capture task after a successful attach. `None` means
    /// this backend has no capture source (the objectless build).
    fn take_capture_source(
        &mut self,
    ) -> Result<Option<crate::capture::kernel::CaptureSource>, KernelError> {
        Ok(None)
    }
    /// Read the kernel per-CPU counters, summed. `None` means the backend has no
    /// counters (the objectless build) — not "zero loss".
    fn read_counters(&mut self) -> Option<crate::capture::KernelCounters> {
        None
    }
    /// Release the embedded object / map handles, if any.
    fn shutdown(&mut self);
}

/// Stable default: the ordinary build has no BPF object, nightly toolchain or
/// root requirement. It refuses an apply instead of pretending to observe.
pub struct UnavailableBackend {
    detail: String,
}

impl Default for UnavailableBackend {
    fn default() -> Self {
        Self {
            detail: "built without --features kernel".into(),
        }
    }
}

impl UnavailableBackend {
    pub fn new() -> Self {
        Self::default()
    }
}

impl KernelBackend for UnavailableBackend {
    fn status(&self) -> KernelStatus {
        KernelStatus {
            available: false,
            detail: self.detail.clone(),
            ..KernelStatus::default()
        }
    }

    fn apply_scope(&mut self, _plan: &AttachPlan) -> Result<(), KernelError> {
        Err(KernelError::unavailable())
    }

    fn attach(&mut self, _plan: &AttachPlan) -> Result<Box<dyn Attachment>, KernelError> {
        Err(KernelError::unavailable())
    }

    fn shutdown(&mut self) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scope_keys_carry_the_address_family_of_the_endpoint() {
        let mut plan = AttachPlan {
            service_id: "svc".into(),
            interface: "lab0".into(),
            ifindex: 7,
            local_address: "fd00::10".parse().unwrap(),
            ports: vec![49422],
            transport: crate::flows::Transport::Udp,
            mode: Mode::Observe,
        };
        let keys = plan.scope_keys();
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].family, hydra_ebpf_common::FAMILY_IPV6);
        let v6 = match plan.local_address {
            std::net::IpAddr::V6(v6) => v6,
            _ => unreachable!(),
        };
        assert_eq!(keys[0].addr, v6.octets());
        // A v4 endpoint keeps the v4 family and a zero tail.
        plan.local_address = "10.213.77.1".parse().unwrap();
        let keys = plan.scope_keys();
        assert_eq!(keys[0].family, hydra_ebpf_common::FAMILY_IPV4);
        assert!(keys[0].addr[4..].iter().all(|&b| b == 0));
        assert_eq!(keys[0].addr[..4], [10, 213, 77, 1]);
    }
}
