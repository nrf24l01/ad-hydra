//! Capture lifecycle: the single userspace task that drains the ring, updates
//! flows and publishes durable events.
//!
//! The loop is written against [`RingSource`] plus a [`CapturePipeline`], so its
//! ordering, loss accounting, idle expiry and cancellation are unit-tested with a
//! scripted source. The `kernel` feature supplies the real Aya/`AsyncFd` source.
//!
//! Properties this loop owns:
//!
//! * one ordered flow: `FlowOpened` is published before the messages of that
//!   flow, and `FlowClosed` after them;
//! * a bounded batch per iteration, so a busy ring cannot starve shutdown;
//! * an idle tick that closes expired flows (control work, never on a packet);
//! * explicit, separate counters for every drop path.

use crate::capture::{DrainStats, KernelCounters, RingSource, ScopeIndex, drain};
use crate::flows::{FlowEvent, FlowTable, Limits, Observation};
use crate::telemetry::CapturePipeline;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio_util::sync::CancellationToken;

/// Records decoded per drain iteration. Bounded so shutdown latency stays low.
pub const DRAIN_BATCH: usize = 64;
/// Idle-expiry control tick.
pub const TICK_INTERVAL_MS: u64 = 1_000;

/// Live, atomically shared capture figures read by `GuardStatus`.
///
/// These are gauges the capture task updates after every batch and idle tick, so
/// status never reports a lifetime total where a current count is claimed.
#[derive(Debug, Default)]
pub struct LiveStats {
    pub active_flows: AtomicU64,
    pub total_flows: AtomicU64,
    pub closed_flows: AtomicU64,
    pub pending_bytes: AtomicU64,
    pub events_published: AtomicU64,
    /// Userspace drain loss, aggregated monotonically across task replacements.
    ///
    /// Each capture task adds its own increments to these shared atomics, so a
    /// task that is stopped and replaced never resets (and never double-counts)
    /// the running total.
    pub drain_stale_scope: AtomicU64,
    pub drain_decode_rejected: AtomicU64,
    pub drain_unsupported_shape: AtomicU64,
    pub drain_records: AtomicU64,
    pub drain_normalized: AtomicU64,
}

impl LiveStats {
    pub fn snapshot(&self) -> LiveSnapshot {
        LiveSnapshot {
            active_flows: self.active_flows.load(Ordering::Relaxed),
            total_flows: self.total_flows.load(Ordering::Relaxed),
            closed_flows: self.closed_flows.load(Ordering::Relaxed),
            pending_bytes: self.pending_bytes.load(Ordering::Relaxed),
            events_published: self.events_published.load(Ordering::Relaxed),
            drain_stale_scope: self.drain_stale_scope.load(Ordering::Relaxed),
            drain_decode_rejected: self.drain_decode_rejected.load(Ordering::Relaxed),
            drain_unsupported_shape: self.drain_unsupported_shape.load(Ordering::Relaxed),
            drain_records: self.drain_records.load(Ordering::Relaxed),
            drain_normalized: self.drain_normalized.load(Ordering::Relaxed),
        }
    }

    /// Total userspace drain loss (records rejected after the kernel captured
    /// them). Any non-zero value means capture is not complete for its scope.
    pub fn drain_loss_total(&self) -> u64 {
        self.drain_stale_scope
            .load(Ordering::Relaxed)
            .saturating_add(self.drain_decode_rejected.load(Ordering::Relaxed))
            .saturating_add(self.drain_unsupported_shape.load(Ordering::Relaxed))
    }

    fn store(&self, stats: crate::flows::TableStats, published: u64) {
        self.active_flows
            .store(stats.active as u64, Ordering::Relaxed);
        self.total_flows.store(stats.total, Ordering::Relaxed);
        self.closed_flows.store(stats.closed, Ordering::Relaxed);
        self.pending_bytes
            .store(stats.pending_bytes as u64, Ordering::Relaxed);
        self.events_published.store(published, Ordering::Relaxed);
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LiveSnapshot {
    pub active_flows: u64,
    pub total_flows: u64,
    pub closed_flows: u64,
    pub pending_bytes: u64,
    pub events_published: u64,
    pub drain_stale_scope: u64,
    pub drain_decode_rejected: u64,
    pub drain_unsupported_shape: u64,
    pub drain_records: u64,
    pub drain_normalized: u64,
}

impl LiveSnapshot {
    pub fn drain_loss_total(&self) -> u64 {
        self.drain_stale_scope
            .saturating_add(self.drain_decode_rejected)
            .saturating_add(self.drain_unsupported_shape)
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CaptureCounters {
    pub drain: DrainStats,
    pub kernel: KernelCounters,
    pub events_published: u64,
    pub flow_events: u64,
    pub ticks: u64,
}

/// The loop's mutable, task-local state.
pub struct CaptureTask {
    table: FlowTable,
    pipeline: Arc<CapturePipeline>,
    counters: CaptureCounters,
    last_drain_error: Option<&'static str>,
    live: Arc<LiveStats>,
}

impl CaptureTask {
    pub fn new(table: FlowTable, pipeline: Arc<CapturePipeline>) -> Self {
        Self {
            table,
            pipeline,
            counters: CaptureCounters::default(),
            last_drain_error: None,
            live: Arc::new(LiveStats::default()),
        }
    }

    /// Share the live gauges with status reporting.
    pub fn with_live(mut self, live: Arc<LiveStats>) -> Self {
        self.live = live;
        self.refresh_live();
        self
    }

    pub fn live(&self) -> Arc<LiveStats> {
        self.live.clone()
    }

    fn refresh_live(&self) {
        self.live
            .store(self.table.stats(), self.counters.events_published);
    }

    pub fn from_limits(
        identity: Arc<dyn crate::flows::Identity>,
        limits: Limits,
        pipeline: Arc<CapturePipeline>,
    ) -> Result<Self, String> {
        Ok(Self::new(FlowTable::new(identity, limits)?, pipeline))
    }

    pub fn counters(&self) -> CaptureCounters {
        self.counters
    }

    pub fn table_stats(&self) -> crate::flows::TableStats {
        self.table.stats()
    }

    pub fn last_drain_error(&self) -> Option<&'static str> {
        self.last_drain_error
    }

    /// Apply one decoded observation: advance the flow table and publish every
    /// produced event in order.
    pub fn observe(&mut self, observation: Observation, now_ms: u64) -> usize {
        let events = self.table.observe(observation);
        let published = self.publish(&events, now_ms);
        self.refresh_live();
        published
    }

    fn publish(&mut self, events: &[FlowEvent], now_ms: u64) -> usize {
        if events.is_empty() {
            return 0;
        }
        let report = self.pipeline.publish(events, now_ms);
        self.counters.events_published = self
            .counters
            .events_published
            .saturating_add(report.admitted as u64);
        self.counters.flow_events = self
            .counters
            .flow_events
            .saturating_add(events.len() as u64);
        events.len()
    }

    /// Close idle flows. `now_ns` is the kernel `CLOCK_MONOTONIC` value — the
    /// same timebase as every observation timestamp — so a wall-clock jump or a
    /// unit mismatch cannot expire live flows. `now_ms` is only for history TTL.
    pub fn tick(&mut self, now_ns: u64, now_ms: u64) -> usize {
        self.counters.ticks = self.counters.ticks.saturating_add(1);
        let events = self.table.tick(now_ns);
        let published = self.publish(&events, now_ms);
        self.refresh_live();
        published
    }

    /// Apply one already-decoded batch. Shared by the synchronous test loop and
    /// the async Aya loop so both count and order identically.
    pub fn handle_records(
        &mut self,
        records: Vec<Result<crate::capture::KernelRecord, crate::capture::DecodeError>>,
        scope: &crate::capture::parking_lot_scope::ScopeHandle,
        now_ms: u64,
    ) -> usize {
        let mut accepted = 0usize;
        for record in records {
            match record {
                Ok(record) => {
                    self.counters.drain.records = self.counters.drain.records.saturating_add(1);
                    self.live.drain_records.fetch_add(1, Ordering::Relaxed);
                    // Resolve the scope active at the record's own kernel
                    // timestamp. A record queued across an apply is normalised
                    // with the scope that selected it; one older than the
                    // retained history is loss, not a relabel.
                    let Some(index) = scope.index_at(record.timestamp_ns) else {
                        self.counters.drain.stale_scope =
                            self.counters.drain.stale_scope.saturating_add(1);
                        self.live.drain_stale_scope.fetch_add(1, Ordering::Relaxed);
                        continue;
                    };
                    match crate::capture::normalize(&record, &index) {
                        Ok((observation, _)) => {
                            self.counters.drain.normalized =
                                self.counters.drain.normalized.saturating_add(1);
                            self.live.drain_normalized.fetch_add(1, Ordering::Relaxed);
                            accepted += self.observe(observation, now_ms);
                        }
                        Err(crate::capture::DecodeError::UnsupportedShape) => {
                            self.counters.drain.unsupported_shape =
                                self.counters.drain.unsupported_shape.saturating_add(1);
                            self.live
                                .drain_unsupported_shape
                                .fetch_add(1, Ordering::Relaxed);
                        }
                        Err(_) => {
                            self.counters.drain.decode_rejected =
                                self.counters.drain.decode_rejected.saturating_add(1);
                            self.live
                                .drain_decode_rejected
                                .fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
                Err(_) => {
                    self.counters.drain.decode_rejected =
                        self.counters.drain.decode_rejected.saturating_add(1);
                    self.live
                        .drain_decode_rejected
                        .fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        accepted
    }

    /// One drain iteration from a synchronous source. Returns how many records
    /// were consumed; `0` means the ring was empty.
    pub fn drain_once(
        &mut self,
        source: &mut dyn RingSource,
        scope: &ScopeIndex,
        now_ms: u64,
    ) -> usize {
        let mut observations = Vec::with_capacity(DRAIN_BATCH);
        let mut stats = self.counters.drain;
        let report = drain(source, scope, DRAIN_BATCH, &mut observations, &mut stats);
        // Mirror the delta into the shared gauges so status sees this path too.
        let before = self.counters.drain;
        self.live.drain_records.fetch_add(
            report.stats.records.saturating_sub(before.records),
            Ordering::Relaxed,
        );
        self.live.drain_normalized.fetch_add(
            report.stats.normalized.saturating_sub(before.normalized),
            Ordering::Relaxed,
        );
        self.live.drain_decode_rejected.fetch_add(
            report
                .stats
                .decode_rejected
                .saturating_sub(before.decode_rejected),
            Ordering::Relaxed,
        );
        self.live.drain_unsupported_shape.fetch_add(
            report
                .stats
                .unsupported_shape
                .saturating_sub(before.unsupported_shape),
            Ordering::Relaxed,
        );
        self.counters.drain = report.stats;
        self.counters.kernel = source.counters();
        self.last_drain_error = report.source_error;
        let mut published = 0;
        for observation in observations {
            published += self.observe(observation, now_ms);
        }
        let _ = published;
        report.drained
    }
}

/// Run the capture loop until `shutdown` is cancelled.
///
/// `next_batch` is a future that resolves when records are available (for the
/// Aya source, `AsyncFd::readable_mut`; for a test, a scripted source). The loop
/// **awaits** it, so an empty ring costs no CPU: there is no `yield_now` or busy
/// poll. Only the batch itself and the idle tick do work, and both are bounded.
pub async fn run_loop<S, B, Fut>(
    mut task: CaptureTask,
    mut source: S,
    scope: Arc<crate::capture::parking_lot_scope::ScopeHandle>,
    shutdown: CancellationToken,
    mut next_batch: B,
    published: Arc<AtomicU64>,
) where
    S: Send + 'static,
    B: FnMut(&mut S) -> Fut,
    Fut: std::future::Future<
            Output = Vec<Result<crate::capture::KernelRecord, crate::capture::DecodeError>>,
        >,
{
    let mut tick = tokio::time::interval(std::time::Duration::from_millis(TICK_INTERVAL_MS));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // Skip the immediate first tick so startup does not publish an empty
    // expiry pass before any flow can exist.
    tick.tick().await;
    loop {
        let wait = tokio::select! {
            _ = shutdown.cancelled() => break,
            _ = tick.tick() => {
                let count = task.tick(crate::capture::monotonic_ns(), now_ms());
                published.fetch_add(count as u64, Ordering::Relaxed);
                continue;
            }
            records = next_batch(&mut source) => records,
        };
        if wait.is_empty() {
            // The source woke but had nothing; awaiting again blocks, so this
            // cannot spin.
            continue;
        }
        let now_ms = now_ms();
        let accepted = task.handle_records(wait, &scope, now_ms);
        published.fetch_add(accepted as u64, Ordering::Relaxed);
    }
}

pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis().min(u64::MAX as u128) as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capture::kernel::decode_record;
    use crate::capture::{DecodeError, KernelRecord, SourceError};
    use crate::flows::key::CountingIdentity;
    use crate::flows::{Direction, FlowKey, Transport};
    use hydra_ebpf_common::{CaptureHeader, KIND_CAPTURE};
    use std::sync::Arc;

    fn pipeline(name: &str) -> (std::path::PathBuf, Arc<CapturePipeline>) {
        let directory = std::env::temp_dir().join(format!(
            "hydra-guard-task-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&directory).unwrap();
        let spool = crate::telemetry::spool::open(&crate::telemetry::spool::SpoolConfig {
            path: directory.join("spool"),
            quota_bytes: 8 * 1024 * 1024,
        })
        .unwrap();
        let identity = crate::state::ids::DeterministicIdentity::new(crate::state::ids::IdSource {
            instance_id: "task-instance".into(),
            epoch: spool.epoch().to_owned(),
            run_id: "task-run".into(),
        });
        let pipeline = Arc::new(CapturePipeline::new(
            identity,
            crate::telemetry::encode::ClockAnchor {
                mono_ns: 0,
                wall_ms: 1_765_000_000_000,
            },
            spool,
            crate::history::HistoryStore::new(crate::history::HistoryConfig::default()).unwrap(),
            Arc::new(crate::telemetry::NullMirror),
            128,
        ));
        (directory, pipeline)
    }

    fn scope() -> ScopeIndex {
        crate::config::scope::ScopePlan {
            services: vec![crate::config::scope::ScopeService {
                service_id: "svc".into(),
                transport: Transport::Tcp,
                interface: "lab0".into(),
                local_address: "10.213.77.1".parse().unwrap(),
                ports: vec![21080],
                inspection_mode: hydra_domain::InspectionMode::Observe,
            }],
        }
        .index(&std::collections::HashMap::from([(
            "lab0".to_string(),
            3u32,
        )]))
        .unwrap()
    }

    fn abi_record(flags: u8, seq: u32, payload: &[u8], payload_len: u16) -> Vec<u8> {
        let mut bytes = [0u8; hydra_ebpf_common::MAX_CAPTURE_BYTES];
        bytes[..payload.len()].copy_from_slice(payload);
        let mut address = [0u8; 16];
        address[..4].copy_from_slice(&[10, 213, 77, 2]);
        let mut local = [0u8; 16];
        local[..4].copy_from_slice(&[10, 213, 77, 1]);
        let header = CaptureHeader {
            abi_version: hydra_ebpf_common::ABI_VERSION,
            kind: KIND_CAPTURE,
            transport: hydra_ebpf_common::TRANSPORT_TCP,
            direction: hydra_ebpf_common::DIRECTION_INGRESS,
            family: hydra_ebpf_common::FAMILY_IPV4,
            tcp_flags: flags,
            reserved: 0,
            ifindex: 3,
            src_port: 40000,
            dst_port: 21080,
            src_addr: address,
            dst_addr: local,
            seq,
            ack: 0,
            captured_len: payload.len() as u16,
            original_len: 20 + payload_len,
            payload_offset: 20,
            payload_len,
            timestamp_ns: 5_000,
            cpu: 0,
            reserved2: 0,
        };
        let mut out = Vec::new();
        out.extend_from_slice(&header.abi_version.to_le_bytes());
        out.push(header.kind);
        out.push(header.transport);
        out.push(header.direction);
        out.push(header.family);
        out.push(header.tcp_flags);
        out.push(header.reserved);
        out.extend_from_slice(&header.ifindex.to_le_bytes());
        out.extend_from_slice(&header.src_port.to_le_bytes());
        out.extend_from_slice(&header.dst_port.to_le_bytes());
        out.extend_from_slice(&header.src_addr);
        out.extend_from_slice(&header.dst_addr);
        out.extend_from_slice(&header.seq.to_le_bytes());
        out.extend_from_slice(&header.ack.to_le_bytes());
        out.extend_from_slice(&header.captured_len.to_le_bytes());
        out.extend_from_slice(&header.original_len.to_le_bytes());
        out.extend_from_slice(&header.payload_offset.to_le_bytes());
        out.extend_from_slice(&header.payload_len.to_le_bytes());
        out.extend_from_slice(&header.timestamp_ns.to_le_bytes());
        out.extend_from_slice(&header.cpu.to_le_bytes());
        out.extend_from_slice(&header.reserved2.to_le_bytes());
        out.extend_from_slice(&bytes);
        out
    }

    struct Scripted {
        records: Vec<Vec<u8>>,
    }

    impl RingSource for Scripted {
        fn next(&mut self) -> Result<Option<KernelRecord>, SourceError> {
            if self.records.is_empty() {
                return Ok(None);
            }
            let bytes = self.records.remove(0);
            Ok(Some(decode_record(&bytes).expect("fixture decodes")))
        }

        fn counters(&mut self) -> KernelCounters {
            KernelCounters::default()
        }
    }

    fn task(pipeline: Arc<CapturePipeline>) -> CaptureTask {
        CaptureTask::from_limits(
            Arc::new(CountingIdentity::new()),
            Limits::default(),
            pipeline,
        )
        .unwrap()
    }

    #[test]
    fn a_syn_then_ping_publishes_open_before_message_and_keeps_the_payload() {
        let (directory, pipeline) = pipeline("order");
        let mut task = task(pipeline);
        let mut source = Scripted {
            records: vec![
                abi_record(crate::flows::TCP_FLAG_SYN, 1, &[], 0),
                abi_record(crate::flows::TCP_FLAG_ACK, 2, b"PING", 4),
            ],
        };
        let scope = scope();
        assert_eq!(task.drain_once(&mut source, &scope, 1_000), 2);
        let counters = task.counters();
        assert_eq!(counters.drain.normalized, 2);
        assert_eq!(counters.flow_events, 2, "FlowOpened + one CaptureMessage");
        assert_eq!(counters.events_published, 2);
        std::fs::remove_dir_all(directory).ok();
    }

    #[test]
    fn a_decode_failure_is_counted_not_published() {
        let (directory, pipeline) = pipeline("decode");
        let mut task = task(pipeline);
        struct Bad;
        impl RingSource for Bad {
            fn next(&mut self) -> Result<Option<KernelRecord>, SourceError> {
                Err(SourceError::new("ring_failed", "scripted"))
            }
            fn counters(&mut self) -> KernelCounters {
                KernelCounters::default()
            }
        }
        let mut source = Bad;
        assert_eq!(task.drain_once(&mut source, &scope(), 1), 0);
        assert_eq!(task.last_drain_error(), Some("ring_failed"));
        assert_eq!(task.counters().drain.decode_rejected, 1);
        std::fs::remove_dir_all(directory).ok();
    }

    #[test]
    fn out_of_scope_or_opaque_records_are_counted_separately() {
        let (directory, pipeline) = pipeline("unsupported");
        let mut task = task(pipeline);
        let mut udp = abi_record(0, 0, b"x", 1);
        // Rewrite transport to UDP (offset 3).
        udp[3] = hydra_ebpf_common::TRANSPORT_UDP;
        let mut source = Scripted { records: vec![udp] };
        assert_eq!(task.drain_once(&mut source, &scope(), 1), 1);
        assert_eq!(task.counters().drain.unsupported_shape, 1);
        assert_eq!(task.counters().drain.normalized, 0);
        std::fs::remove_dir_all(directory).ok();
    }

    #[test]
    fn idle_tick_closes_an_expired_flow() {
        let (directory, pipeline) = pipeline("idle");
        let mut task = CaptureTask::from_limits(
            Arc::new(CountingIdentity::new()),
            Limits {
                tcp_idle_ns: 1_000,
                ..Limits::default()
            },
            pipeline,
        )
        .unwrap();
        let observation = Observation {
            key: FlowKey {
                ifindex: 3,
                transport: Transport::Tcp,
                local: "10.213.77.1:21080".parse().unwrap(),
                remote: "10.213.77.2:40000".parse().unwrap(),
            },
            direction: Direction::ClientToServer,
            service_id: "svc".into(),
            tcp_flags: crate::flows::TCP_FLAG_SYN,
            seq: 1,
            payload: Arc::from(&[][..]),
            payload_len: 0,
            truncated_bytes: 0,
            timestamp_ns: 1,
            opaque: false,
        };
        assert_eq!(task.observe(observation, 1), 1);
        assert_eq!(task.table_stats().active, 1);
        // `tick` now takes the kernel monotonic nanosecond value directly.
        let closed = task.tick(1_002, 1_002);
        assert_eq!(closed, 1, "idle expiry publishes FlowClosed");
        assert_eq!(task.table_stats().active, 0);
        std::fs::remove_dir_all(directory).ok();
    }

    #[test]
    fn a_realistic_monotonic_tick_does_not_close_a_live_flow() {
        let (directory, pipeline) = pipeline("mono");
        let mut task = CaptureTask::from_limits(
            Arc::new(CountingIdentity::new()),
            Limits {
                tcp_idle_ns: 30_000_000_000,
                ..Limits::default()
            },
            pipeline,
        )
        .unwrap();
        let opened_ns = 1_700_000_000_000_000_000u64;
        let observation = Observation {
            key: FlowKey {
                ifindex: 3,
                transport: Transport::Tcp,
                local: "10.213.77.1:21080".parse().unwrap(),
                remote: "10.213.77.2:40000".parse().unwrap(),
            },
            direction: Direction::ClientToServer,
            service_id: "svc".into(),
            tcp_flags: crate::flows::TCP_FLAG_SYN,
            seq: 1,
            payload: Arc::from(&[][..]),
            payload_len: 0,
            truncated_bytes: 0,
            timestamp_ns: opened_ns,
            opaque: false,
        };
        assert_eq!(task.observe(observation, 1), 1);
        // One second later: not idle.
        assert_eq!(task.tick(opened_ns + 1_000_000_000, 2), 0);
        assert_eq!(task.table_stats().active, 1);
        // Just past the idle timeout: closed exactly once.
        assert_eq!(task.tick(opened_ns + 30_000_000_001, 3), 1);
        assert_eq!(task.table_stats().active, 0);
        assert_eq!(task.tick(opened_ns + 31_000_000_000, 4), 0);
        std::fs::remove_dir_all(directory).ok();
    }

    #[test]
    fn a_backward_wall_clock_jump_cannot_expire_a_flow() {
        // The tick uses monotonic ns only; the wall-clock value is irrelevant to
        // expiry. Passing a wild wall value must not close a live flow.
        let (directory, pipeline) = pipeline("backward-wall");
        let mut task = CaptureTask::from_limits(
            Arc::new(CountingIdentity::new()),
            Limits {
                tcp_idle_ns: 30_000_000_000,
                ..Limits::default()
            },
            pipeline,
        )
        .unwrap();
        let opened_ns = 5_000_000_000u64;
        let observation = Observation {
            key: FlowKey {
                ifindex: 3,
                transport: Transport::Tcp,
                local: "10.213.77.1:21080".parse().unwrap(),
                remote: "10.213.77.2:40000".parse().unwrap(),
            },
            direction: Direction::ClientToServer,
            service_id: "svc".into(),
            tcp_flags: crate::flows::TCP_FLAG_SYN,
            seq: 1,
            payload: Arc::from(&[][..]),
            payload_len: 0,
            truncated_bytes: 0,
            timestamp_ns: opened_ns,
            opaque: false,
        };
        task.observe(observation, 1);
        // now_ns is only +1 s, but now_ms is a huge wall value that would have
        // expired everything under the old bug.
        assert_eq!(task.tick(opened_ns + 1_000_000_000, 1_700_000_000_000), 0);
        assert_eq!(task.table_stats().active, 1);
        std::fs::remove_dir_all(directory).ok();
    }

    #[test]
    fn every_record_that_normalizes_reaches_the_durable_spool() {
        let (directory, pipeline) = pipeline("durable");
        let spool = pipeline.spool().clone();
        let mut task = task(pipeline);
        let mut source = Scripted {
            records: vec![
                abi_record(crate::flows::TCP_FLAG_SYN, 1, &[], 0),
                abi_record(crate::flows::TCP_FLAG_ACK, 2, b"PING", 4),
            ],
        };
        task.drain_once(&mut source, &scope(), 2_000);
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let batches = runtime.block_on(async {
            for _ in 0..200 {
                if spool.status().durable_seq >= 2 {
                    return spool.replay(spool.epoch(), 0, 16).await.unwrap();
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            spool.replay(spool.epoch(), 0, 16).await.unwrap()
        });
        let messages = batches
            .into_iter()
            .flat_map(|batch| batch.events)
            .filter(|event| {
                matches!(
                    event.payload,
                    Some(hydra_wire::v1::event::Payload::Capture(_))
                )
            })
            .count();
        assert_eq!(messages, 1);
        assert_eq!(spool.status().durable_seq, 2);
        std::fs::remove_dir_all(directory).ok();
    }

    fn scope_index(port: u16, service: &str) -> ScopeIndex {
        crate::config::scope::ScopePlan {
            services: vec![crate::config::scope::ScopeService {
                service_id: service.into(),
                transport: Transport::Tcp,
                interface: "lab0".into(),
                local_address: "10.213.77.1".parse().unwrap(),
                ports: vec![port],
                inspection_mode: hydra_domain::InspectionMode::Observe,
            }],
        }
        .index(&std::collections::HashMap::from([(
            "lab0".to_string(),
            3u32,
        )]))
        .unwrap()
    }

    fn record_to(dst_port: u16, seq: u32, payload: &[u8], ts: u64) -> KernelRecord {
        KernelRecord {
            abi_version: crate::capture::ABI_VERSION,
            kind: crate::capture::RecordKind::Packet,
            transport: 6,
            direction: 1,
            family: 4,
            tcp_flags: crate::flows::TCP_FLAG_ACK,
            ifindex: 3,
            src: "10.213.77.2:40000".parse().unwrap(),
            dst: format!("10.213.77.1:{dst_port}").parse().unwrap(),
            seq,
            ack: 0,
            payload_offset: 20,
            captured_len: payload.len() as u16,
            original_len: 20 + payload.len() as u16,
            payload: payload.to_vec(),
            timestamp_ns: ts,
            cpu: 0,
        }
    }

    #[test]
    fn a_scope_cutover_normalises_each_record_with_its_own_index() {
        let (directory, pipeline) = pipeline("scope-cutover");
        let mut task = task(pipeline);
        // Index A was active at t=1000; index B replaced it at t=2000.
        let handle =
            crate::capture::parking_lot_scope::ScopeHandle::new(scope_index(21080, "svc-a"), 1_000);
        handle.replace(scope_index(21090, "svc-b"), 2_000);

        // A record captured before the cutover resolves with index A.
        let before = record_to(21080, 1, b"a", 1_500);
        assert!(task.handle_records(vec![Ok(before)], &handle, 1) >= 1);
        assert_eq!(task.counters().drain.normalized, 1);
        // A record captured after the cutover resolves with index B (a new port
        // that only exists in the new index), not `UnsupportedShape`.
        let after = record_to(21090, 1, b"b", 3_000);
        assert!(task.handle_records(vec![Ok(after)], &handle, 2) >= 1);
        assert_eq!(task.counters().drain.normalized, 2);
        assert_eq!(task.counters().drain.stale_scope, 0);
        // A record older than the retained cutover history is loss, not a
        // relabel to the new service.
        let too_old = record_to(21080, 2, b"c", 500);
        assert_eq!(task.handle_records(vec![Ok(too_old)], &handle, 3), 0);
        assert_eq!(task.counters().drain.stale_scope, 1);
        std::fs::remove_dir_all(directory).ok();
    }

    #[test]
    fn unsupported_fixture_record_has_a_stable_error_code() {
        let mut bytes = abi_record(0, 0, b"x", 1);
        bytes[0] = 7;
        assert!(matches!(
            decode_record(&bytes),
            Err(DecodeError::AbiVersion(7))
        ));
    }
}

#[cfg(test)]
mod loop_tests {
    use super::*;
    use crate::capture::DecodeError;
    use std::sync::Arc;
    use std::sync::atomic::AtomicUsize;

    fn empty_pipeline() -> (std::path::PathBuf, Arc<CapturePipeline>) {
        let directory = std::env::temp_dir().join(format!(
            "hydra-guard-loop-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&directory).unwrap();
        let spool = crate::telemetry::spool::open(&crate::telemetry::spool::SpoolConfig {
            path: directory.join("spool"),
            quota_bytes: 8 * 1024 * 1024,
        })
        .unwrap();
        let identity = crate::state::ids::DeterministicIdentity::new(crate::state::ids::IdSource {
            instance_id: "loop".into(),
            epoch: spool.epoch().to_owned(),
            run_id: "loop-run".into(),
        });
        let pipeline = Arc::new(CapturePipeline::new(
            identity,
            crate::telemetry::encode::ClockAnchor {
                mono_ns: 0,
                wall_ms: 1_765_000_000_000,
            },
            spool,
            crate::history::HistoryStore::new(crate::history::HistoryConfig::default()).unwrap(),
            Arc::new(crate::telemetry::NullMirror),
            128,
        ));
        (directory, pipeline)
    }

    /// A source that resolves immediately with an empty batch the first N times,
    /// then cancels the loop. Proves the loop returns without spinning when the
    /// ring is empty.
    #[tokio::test]
    async fn an_empty_source_does_not_spin_and_shutdown_is_observed() {
        let (directory, pipeline) = empty_pipeline();
        let task = CaptureTask::from_limits(
            Arc::new(crate::flows::key::CountingIdentity::new()),
            crate::flows::Limits::default(),
            pipeline,
        )
        .unwrap();
        let shutdown = CancellationToken::new();
        let polls = Arc::new(AtomicUsize::new(0));
        let polls_in = polls.clone();
        let shutdown_in = shutdown.clone();
        let loop_shutdown = shutdown.clone();
        let published = Arc::new(AtomicU64::new(0));
        let published_in = published.clone();
        let handle = tokio::spawn(run_loop(
            task,
            (),
            Arc::new(crate::capture::parking_lot_scope::ScopeHandle::default()),
            loop_shutdown,
            move |_| {
                let polls = polls_in.clone();
                let shutdown = shutdown_in.clone();
                async move {
                    let n = polls.fetch_add(1, Ordering::Relaxed);
                    if n >= 3 {
                        shutdown.cancel();
                    }
                    Vec::<Result<crate::capture::KernelRecord, DecodeError>>::new()
                }
            },
            published_in,
        ));
        tokio::time::timeout(std::time::Duration::from_secs(5), handle)
            .await
            .expect("loop exits promptly on cancellation")
            .expect("loop task did not panic");
        assert!(
            polls.load(Ordering::Relaxed) >= 4,
            "cancellation is observed after the scripted polls"
        );
        assert_eq!(published.load(Ordering::Relaxed), 0);
        std::fs::remove_dir_all(directory).ok();
    }
}
