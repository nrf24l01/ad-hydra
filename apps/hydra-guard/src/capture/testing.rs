//! Test-only ring sources and fixture helpers.
//!
//! These live behind `#[cfg(test)]`; no mock or test source is compiled into a
//! production binary.

use super::{KernelCounters, KernelRecord, RingSource, SourceError};
use std::collections::VecDeque;

/// An in-memory ring source with an explicit error injection point.
pub struct ScriptedRing {
    records: VecDeque<KernelRecord>,
    counters: KernelCounters,
    fail_after: Option<usize>,
}

impl ScriptedRing {
    pub fn new(records: Vec<KernelRecord>) -> Self {
        Self {
            records: records.into(),
            counters: KernelCounters::default(),
            fail_after: None,
        }
    }

    pub fn failing_after(mut self, count: usize) -> Self {
        self.fail_after = Some(count);
        self
    }
}

impl RingSource for ScriptedRing {
    fn next(&mut self) -> Result<Option<KernelRecord>, SourceError> {
        if let Some(remaining) = self.fail_after.as_mut() {
            if *remaining == 0 {
                return Err(SourceError::new("ring_failed", "scripted ring failure"));
            }
            *remaining -= 1;
        }
        Ok(self.records.pop_front())
    }

    fn counters(&mut self) -> KernelCounters {
        self.counters
    }
}

/// An in-memory capture source for the async supervisor tests.
///
/// It yields the queued records in bounded batches, then stays pending so the
/// drain loop blocks on it (the loop's `select!` still observes shutdown).
pub struct ScriptedCapture {
    records: VecDeque<KernelRecord>,
}

impl ScriptedCapture {
    pub fn new(records: Vec<KernelRecord>) -> Self {
        Self {
            records: records.into(),
        }
    }

    /// Pop up to `max` records for one drain batch.
    pub fn take_batch(&mut self, max: usize) -> Vec<Result<KernelRecord, super::DecodeError>> {
        let mut batch = Vec::new();
        while batch.len() < max {
            match self.records.pop_front() {
                Some(record) => batch.push(Ok(record)),
                None => break,
            }
        }
        batch
    }
}

use crate::enforcement::{
    AttachPlan, Attachment, AttachmentInfo, KernelBackend, KernelError, KernelStatus,
};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Counters shared with a test so it can observe the supervisor's calls.
#[derive(Default)]
pub struct FakeCounters {
    pub probe: AtomicUsize,
    pub apply: AtomicUsize,
    pub attach: AtomicUsize,
    pub shutdown: AtomicUsize,
    pub taken: AtomicUsize,
}

struct FakeAttachment;

impl Attachment for FakeAttachment {
    fn info(&self) -> AttachmentInfo {
        AttachmentInfo::tcx("lab0")
    }
}

/// One scripted backend behaviour.
pub struct FakeScript {
    pub records: Vec<KernelRecord>,
    pub probe_ok: bool,
    /// 1-based attach-call indices that must fail.
    pub attach_fail_at: Vec<usize>,
    /// 1-based apply_scope-call indices that must fail.
    pub apply_fail_at: Vec<usize>,
    pub counters_value: KernelCounters,
}

impl FakeScript {
    pub fn ok(records: Vec<KernelRecord>) -> Self {
        Self {
            records,
            probe_ok: true,
            attach_fail_at: Vec::new(),
            apply_fail_at: Vec::new(),
            counters_value: KernelCounters::default(),
        }
    }

    pub fn with_counters(mut self, counters: KernelCounters) -> Self {
        self.counters_value = counters;
        self
    }

    pub fn failing_probe(mut self) -> Self {
        self.probe_ok = false;
        self
    }

    pub fn failing_attach_at(mut self, calls: &[usize]) -> Self {
        self.attach_fail_at = calls.to_vec();
        self
    }

    pub fn failing_apply_at(mut self, calls: &[usize]) -> Self {
        self.apply_fail_at = calls.to_vec();
        self
    }
}

/// A scripted kernel backend. It reports `available`, counts every call, and
/// hands one scripted ring to the first `take_capture_source`. Per-instance call
/// counters let a single backend fail specific attach/apply attempts (I4).
pub struct FakeKernel {
    counters: Arc<FakeCounters>,
    script: FakeScript,
    taken: bool,
    attach_calls: usize,
    apply_calls: usize,
}

impl FakeKernel {
    pub fn new(counters: Arc<FakeCounters>, script: FakeScript) -> Self {
        Self {
            counters,
            script,
            taken: false,
            attach_calls: 0,
            apply_calls: 0,
        }
    }
}

impl KernelBackend for FakeKernel {
    fn status(&self) -> KernelStatus {
        KernelStatus {
            available: true,
            object_sha256: Some("f".repeat(64)),
            abi_version: Some(crate::capture::ABI_VERSION),
            probe_attempted: self.counters.probe.load(Ordering::SeqCst) > 0,
            tcx_probe: self.script.probe_ok,
            cleanup_verified: false,
            attachment: None,
            detail: "fake".into(),
        }
    }

    fn probe(&mut self, _plan: &AttachPlan) -> Result<(), KernelError> {
        self.counters.probe.fetch_add(1, Ordering::SeqCst);
        if self.script.probe_ok {
            Ok(())
        } else {
            Err(KernelError::new(
                "tcx_probe_failed",
                "scripted probe failure",
            ))
        }
    }

    fn apply_scope(&mut self, _plan: &AttachPlan) -> Result<(), KernelError> {
        self.counters.apply.fetch_add(1, Ordering::SeqCst);
        self.apply_calls += 1;
        if self.script.apply_fail_at.contains(&self.apply_calls) {
            return Err(KernelError::new("map_apply_failed", "scripted map failure"));
        }
        Ok(())
    }

    fn attach(&mut self, _plan: &AttachPlan) -> Result<Box<dyn Attachment>, KernelError> {
        self.counters.attach.fetch_add(1, Ordering::SeqCst);
        self.attach_calls += 1;
        if self.script.attach_fail_at.contains(&self.attach_calls) {
            return Err(KernelError::new(
                "tcx_attach_failed",
                "scripted attach failure",
            ));
        }
        Ok(Box::new(FakeAttachment))
    }

    fn take_capture_source(&mut self) -> Result<Option<super::kernel::CaptureSource>, KernelError> {
        self.counters.taken.fetch_add(1, Ordering::SeqCst);
        if self.taken {
            return Ok(None);
        }
        self.taken = true;
        Ok(Some(super::kernel::CaptureSource::Scripted(
            ScriptedCapture::new(self.script.records.clone()),
        )))
    }

    fn read_counters(&mut self) -> Option<KernelCounters> {
        Some(self.script.counters_value)
    }

    fn shutdown(&mut self) {
        self.counters.shutdown.fetch_add(1, Ordering::SeqCst);
    }
}

/// A factory that hands out one `FakeKernel` per call, popping the next scripted
/// behaviour. This models a backend reload after a detach: each fresh object has
/// its own ring/failure profile.
pub struct ScriptedFactory {
    counters: Arc<FakeCounters>,
    scripts: std::sync::Mutex<std::collections::VecDeque<FakeScript>>,
}

impl ScriptedFactory {
    pub fn new(counters: Arc<FakeCounters>, scripts: Vec<FakeScript>) -> Arc<Self> {
        Arc::new(Self {
            counters,
            scripts: std::sync::Mutex::new(scripts.into()),
        })
    }

    /// A `KernelFactory` closure. Each call pops the next script; when exhausted
    /// it returns an idle backend (empty ring, attach succeeds).
    pub fn kernel_factory(self: &Arc<Self>) -> crate::capture::supervisor::KernelFactory {
        let this = self.clone();
        Arc::new(move || {
            let script = this
                .scripts
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .pop_front()
                .unwrap_or_else(|| FakeScript::ok(Vec::new()));
            Box::new(FakeKernel::new(this.counters.clone(), script))
        })
    }
}

/// Build one decoded `KernelRecord` for the fixtures. `ts` is the kernel
/// monotonic timestamp the record carries.
#[allow(clippy::too_many_arguments)]
pub fn record(
    ifindex: u32,
    transport: super::Transport,
    direction: u8,
    flags: u8,
    seq: u32,
    payload: &[u8],
    payload_len: u16,
    ts: u64,
) -> KernelRecord {
    let src: std::net::SocketAddr = "10.213.77.2:40000".parse().unwrap();
    let dst: std::net::SocketAddr = "10.213.77.1:21080".parse().unwrap();
    KernelRecord {
        abi_version: super::ABI_VERSION,
        kind: super::RecordKind::Packet,
        transport: transport.number(),
        direction,
        family: 4,
        tcp_flags: flags,
        ifindex,
        src,
        dst,
        seq,
        ack: 0,
        payload_offset: 20,
        captured_len: payload.len() as u16,
        original_len: 20 + payload_len,
        payload: payload.to_vec(),
        timestamp_ns: ts,
        cpu: 0,
    }
}
