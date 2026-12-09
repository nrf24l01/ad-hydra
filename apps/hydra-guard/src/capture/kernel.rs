//! Kernel data-plane adapter.
//!
//! The ordinary build embeds no BPF object, needs no nightly toolchain and no
//! root; [`UnavailableKernel`] reports that honestly and refuses to attach. The
//! `kernel` feature embeds the object the kernel peer builds with
//! `scripts/build-ebpf.sh`, verifies its SHA-256 against the pinned value, and
//! uses Aya 0.16 with explicit TCX attachment.
//!
//! Invariants this module owns:
//!
//! * The object is trusted at the pinned path; there is no API to upload a
//!   different object.
//! * Attachment is TCX only, exactly the configured interface, ingress and
//!   egress; no qdisc/netlink fallback and no wildcard/link pin.
//! * Both links stay fd-owned by the process, so a graceful shutdown or a
//!   `SIGKILL` releases them. `cleanup_verified` remains false until the
//!   authorized host test measures it.

use super::{DecodeError, KernelRecord, RecordKind, SourceError, build_endpoint};
use crate::enforcement::{AttachPlan, Attachment, KernelBackend, KernelError, KernelStatus};

/// SHA-256 of the embedded object, as recorded by the kernel build.
pub const EMBEDDED_SHA256: Option<&str> = None;

/// Adapter status categories reported to Core.
pub const ABI_VERSION: u16 = super::ABI_VERSION;

/// A capability probe result, separate from "we tried to attach".
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProbeState {
    Unsupported,
    Failed,
    Ok,
}

impl ProbeState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unsupported => "unsupported",
            Self::Failed => "failed",
            Self::Ok => "ok",
        }
    }
}

/// The default no-object backend.
pub struct UnavailableKernel {
    detail: String,
}

impl Default for UnavailableKernel {
    fn default() -> Self {
        Self {
            detail: "built without --features kernel; no eBPF object is embedded".into(),
        }
    }
}

impl UnavailableKernel {
    pub fn new() -> Self {
        Self::default()
    }
}

impl KernelBackend for UnavailableKernel {
    fn status(&self) -> KernelStatus {
        KernelStatus {
            available: false,
            object_sha256: None,
            abi_version: Some(ABI_VERSION),
            probe_attempted: false,
            tcx_probe: false,
            cleanup_verified: false,
            attachment: None,
            detail: self.detail.clone(),
        }
    }

    fn apply_scope(&mut self, _plan: &AttachPlan) -> Result<(), KernelError> {
        Err(KernelError::unavailable())
    }

    fn attach(&mut self, _plan: &AttachPlan) -> Result<Box<dyn Attachment>, KernelError> {
        Err(KernelError::unavailable())
    }

    fn probe(&mut self, _plan: &AttachPlan) -> Result<(), KernelError> {
        // The objectless build has no TCX capability at all; report the same
        // honest `kernel_unavailable` code as apply/attach, not the generic
        // "no probe" default.
        Err(KernelError::unavailable())
    }

    fn shutdown(&mut self) {}

    fn take_capture_source(&mut self) -> Result<Option<CaptureSource>, KernelError> {
        // The objectless build must never claim a capture source.
        Ok(None)
    }
}

/// Decode one kernel ABI record from raw bytes. Shared by the kernel adapter and
/// tests so both exercise the same validation.
pub fn decode_record(bytes: &[u8]) -> Result<KernelRecord, DecodeError> {
    decode_abi_shared(bytes)
}

fn map_abi_error(error: hydra_ebpf_common::DecodeError) -> DecodeError {
    use hydra_ebpf_common::DecodeError as Abi;
    match error {
        Abi::UnsupportedAbiVersion(version) => DecodeError::AbiVersion(version),
        Abi::UnknownTransport(value) => DecodeError::UnknownTransport(value),
        Abi::UnknownDirection(value) => DecodeError::UnknownDirection(value),
        Abi::UnknownFamily(value) => DecodeError::UnknownFamily(value),
        Abi::ZeroIfindex => DecodeError::ZeroIfindex,
        Abi::ZeroPort => DecodeError::ZeroPort,
        Abi::CapturedLenTooLarge(value) => DecodeError::PreviewTooLarge(value),
        Abi::CapturedExceedsPayload => DecodeError::OriginalShorterThanCaptured,
        Abi::InconsistentLengths => DecodeError::OffsetOutsideOriginal,
        _ => DecodeError::CapturedLengthMismatch,
    }
}

/// Decode one 208-byte ABI record. Available in every build so the userspace
/// decoder can be unit-tested against the real ABI crate; the *source* of the
/// bytes is what the `kernel` feature adds.
fn decode_abi_shared(bytes: &[u8]) -> Result<KernelRecord, DecodeError> {
    let decoded = hydra_ebpf_common::decode(bytes).map_err(map_abi_error)?;
    let header = decoded.header();
    let kind = if header.kind == hydra_ebpf_common::KIND_CAPTURE {
        RecordKind::Packet
    } else {
        return Err(DecodeError::UnsupportedShape);
    };
    let src = build_endpoint(header.family, &header.src_addr, header.src_port)?;
    let dst = build_endpoint(header.family, &header.dst_addr, header.dst_port)?;
    Ok(KernelRecord {
        abi_version: header.abi_version,
        kind,
        transport: header.transport,
        direction: header.direction,
        family: header.family,
        tcp_flags: header.tcp_flags,
        ifindex: header.ifindex,
        src,
        dst,
        seq: header.seq,
        ack: header.ack,
        payload_offset: header.payload_offset,
        captured_len: header.captured_len,
        original_len: header.original_len,
        payload: decoded.payload().to_vec(),
        timestamp_ns: header.timestamp_ns,
        cpu: header.cpu,
    })
}

/// The ring source handed to the capture task.
///
/// The ordinary build has no kernel source at all, so it never starts a capture
/// loop; `--features kernel` supplies the real Aya ring. Keeping this as an enum
/// (rather than an `Option` of a feature-gated type) means the default build
/// compiles and reports "no source" without a stub that pretends to read.
pub enum CaptureSource {
    /// Aya ring buffer, drained through `AsyncFd` (no busy-spin).
    #[cfg(feature = "kernel")]
    Aya(crate::capture::kernel::aya::RingDrain),
    /// Test-only in-memory source. Never constructed by production code; it
    /// exists so the real supervisor/pipeline/gRPC composition can be driven
    /// end to end without a kernel, an interface or root.
    #[cfg(test)]
    Scripted(crate::capture::testing::ScriptedCapture),
}

/// Build the backend this build actually ships: unavailable by default, Aya
/// with `--features kernel`.
pub fn backend(config: crate::config::KernelConfig) -> Box<dyn KernelBackend> {
    #[cfg(feature = "kernel")]
    {
        Box::new(aya::AyaKernel::new(config))
    }
    #[cfg(not(feature = "kernel"))]
    {
        let _ = config;
        Box::new(UnavailableKernel::new())
    }
}

/// Verify the embedded object digest. A mismatch is a hard refusal, never a
/// warning, because loading a different object than the reviewed one would make
/// the ABI/pin claim untrue.
pub fn verify_digest(expected: Option<&str>, actual: Option<&str>) -> Result<(), KernelError> {
    let Some(expected) = expected else {
        return Ok(());
    };
    let Some(actual) = actual else {
        return Err(KernelError::new(
            "object_digest_missing",
            "an expected kernel object digest was configured but the build embeds none",
        ));
    };
    if !actual.eq_ignore_ascii_case(expected) {
        return Err(KernelError::new(
            "object_digest_mismatch",
            format!("embedded object digest {actual} does not match the configured pin"),
        ));
    }
    Ok(())
}

pub fn unsupported_source(code: &'static str, message: impl Into<String>) -> SourceError {
    SourceError::new(code, message)
}

#[cfg(feature = "kernel")]
pub mod aya;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unavailable_backend_is_honest() {
        let backend = UnavailableKernel::new();
        let status = backend.status();
        assert!(!status.available);
        assert!(status.object_sha256.is_none());
        assert!(!status.tcx_probe);
        assert!(!status.cleanup_verified);
        assert!(status.detail.contains("without --features kernel"));
    }

    #[test]
    fn digest_verification_refuses_mismatch() {
        assert!(verify_digest(None, Some("abc")).is_ok());
        assert!(verify_digest(Some("abc"), Some("abc")).is_ok());
        assert!(verify_digest(Some("abc"), Some("ABC")).is_ok());
        assert_eq!(
            verify_digest(Some("abc"), Some("abd")).unwrap_err().code,
            "object_digest_mismatch"
        );
        assert_eq!(
            verify_digest(Some("abc"), None).unwrap_err().code,
            "object_digest_missing"
        );
    }

    #[test]
    fn ordinary_build_rejects_an_apply_without_fake_success() {
        let mut backend = UnavailableKernel::new();
        let plan = AttachPlan {
            service_id: "svc".into(),
            interface: "lab0".into(),
            ifindex: 3,
            local_address: "10.213.77.1".parse().unwrap(),
            ports: vec![21080],
            transport: crate::flows::Transport::Tcp,
            mode: crate::enforcement::Mode::Observe,
        };
        assert_eq!(
            backend.apply_scope(&plan).unwrap_err().code,
            "kernel_unavailable"
        );
        match backend.attach(&plan) {
            Ok(_) => panic!("an objectless build must not attach"),
            Err(error) => assert_eq!(error.code, "kernel_unavailable"),
        }
    }
}
