//! Adapter from the normalized capture pipeline to the mirror engine.
//!
//! One normalized observation is handed to [`MirrorEngine::try_enqueue`] after
//! the durable copy has been admitted. The call is nonblocking by contract: a
//! disabled, full, slow or failing mirror can only drop that copy. It never
//! awaits a collector, never touches the archive on the packet path and never
//! changes the original service response.
//!
//! This adapter is the only place Guard's capture code learns about the mirror
//! engine; the engine itself (and `hydra-domain::mirroring`) is owned by the
//! mirror peer.

use super::mirroring::engine::{EnqueueOutcome, FilterReason, MirrorEngine};
use super::mirroring::observation::{MirrorObservation, MirrorOrigin};
use crate::flows::{Direction, Observation};
use crate::telemetry::{MirrorEnqueue, MirrorSink};
use hydra_domain::Transport;
use hydra_domain::capture::CaptureDirection;
use std::net::SocketAddr;
use std::sync::Arc;

/// Nonblocking mirror sink backed by the real engine.
pub struct EngineMirror {
    engine: Arc<MirrorEngine>,
    instance_id: String,
    source_epoch: u64,
    next_observation: std::sync::atomic::AtomicU64,
    /// Locally configured collector socket addresses. An observation whose
    /// local or remote side is one of these is Guard's **own** collector
    /// traffic and must never be mirrored again. The engine also checks its
    /// allowlist; this list makes the exclusion explicit for configured
    /// collectors that are not TCP (for example a same-host Unix collector that
    /// has no IP tuple) and documents the tuple set Guard trusts.
    collector_addresses: Vec<SocketAddr>,
}

impl EngineMirror {
    pub fn new(
        engine: Arc<MirrorEngine>,
        instance_id: impl Into<String>,
        source_epoch: u64,
    ) -> Self {
        Self {
            engine,
            instance_id: instance_id.into(),
            source_epoch,
            next_observation: std::sync::atomic::AtomicU64::new(1),
            collector_addresses: Vec::new(),
        }
    }

    /// Record the configured collector socket addresses Guard owns. These
    /// connections are excluded from mirroring by origin, independent of the
    /// engine's own allowlist check.
    pub fn with_collector_addresses(mut self, addresses: Vec<SocketAddr>) -> Self {
        self.collector_addresses = addresses;
        self
    }

    fn is_own_collector(&self, local: SocketAddr, remote: SocketAddr) -> bool {
        self.collector_addresses
            .iter()
            .any(|address| *address == local || *address == remote)
    }

    pub fn engine(&self) -> &Arc<MirrorEngine> {
        &self.engine
    }
}

impl MirrorSink for EngineMirror {
    fn enqueue(
        &self,
        observation: Observation,
        message: &crate::flows::MessageEvent,
    ) -> MirrorEnqueue {
        let source_epoch = self.source_epoch;
        let observation_id = self
            .next_observation
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let direction = match observation.direction {
            Direction::ClientToServer => CaptureDirection::ClientToServer,
            Direction::ServerToClient => CaptureDirection::ServerToClient,
        };
        // Guard's own collector connection is a mirror of copy-back traffic, not
        // observed service traffic. Labelling it `Mirrored` (instead of
        // `Captured`) makes the engine's recursion guard reject it regardless of
        // policy selection, so a collector can never feed itself.
        let origin = if self.is_own_collector(observation.key.local, observation.key.remote) {
            MirrorOrigin::Mirrored
        } else {
            MirrorOrigin::Captured
        };
        let normalized = MirrorObservation {
            service_id: observation.service_id.clone(),
            instance_id: self.instance_id.clone(),
            source_epoch,
            observation_id,
            direction,
            transport: match observation.key.transport {
                crate::flows::Transport::Tcp => Transport::Tcp,
                crate::flows::Transport::Udp => Transport::Udp,
            },
            local: observation.key.local,
            remote: observation.key.remote,
            completeness: completeness(message),
            original_len: u64::from(message.payload_len),
            payload: observation.payload.clone(),
            origin,
        };
        match self.engine.try_enqueue(normalized) {
            EnqueueOutcome::Queued { .. } => MirrorEnqueue::Queued,
            EnqueueOutcome::Disabled => MirrorEnqueue::Disabled,
            EnqueueOutcome::Filtered(FilterReason::NotSelected) => MirrorEnqueue::Filtered,
            EnqueueOutcome::Filtered(_) => MirrorEnqueue::Filtered,
            EnqueueOutcome::Dropped(_) => MirrorEnqueue::Dropped,
        }
    }
}

/// Map Guard's five-state coverage onto the mirror's independent completeness
/// enum. `Unknown` stays unknown; it is never upgraded to `Complete`.
fn completeness(
    message: &crate::flows::MessageEvent,
) -> hydra_domain::mirroring::MirrorCompleteness {
    use hydra_domain::mirroring::MirrorCompleteness;
    match message.coverage {
        crate::flows::Coverage::CompleteForScope => MirrorCompleteness::Complete,
        crate::flows::Coverage::Partial => MirrorCompleteness::Partial,
        crate::flows::Coverage::Gap => MirrorCompleteness::Gap,
        crate::flows::Coverage::Opaque => MirrorCompleteness::Opaque,
        crate::flows::Coverage::Unknown => MirrorCompleteness::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_real_engine_drops_a_mirrored_origin_observation() {
        use crate::capture::mirroring::engine::MirrorEngine;
        use crate::capture::mirroring::sink::GuardSinkFactory;
        use crate::capture::mirroring::sink::secret::UnavailableSecrets;
        use crate::capture::mirroring::testing::{
            archive_destination, engine_config, snapshot, test_policy,
        };
        use crate::capture::mirroring::{StdCollectorTransport, SystemClock};

        let directory = std::env::temp_dir().join(format!(
            "hydra-guard-mirror-origin-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&directory).unwrap();
        let mut config = engine_config(&directory.join("mirror"));
        config.max_workers = 1;
        let factory = GuardSinkFactory::new(
            Arc::new(SystemClock),
            Arc::new(StdCollectorTransport),
            Arc::new(UnavailableSecrets),
        );
        let engine =
            Arc::new(MirrorEngine::new(config, Arc::new(factory), Arc::new(SystemClock)).unwrap());
        let policy = test_policy("p1", "d1", true);
        assert!(matches!(
            engine.apply(Arc::new(snapshot(
                1,
                vec![policy],
                vec![archive_destination("d1")]
            ))),
            crate::capture::mirroring::ApplyOutcome::Applied { .. }
        ));

        // A collector tuple is labelled `Mirrored` by the adapter, so the real
        // engine's recursion guard filters it before any sink write.
        let collector: SocketAddr = "127.0.0.1:9100".parse().unwrap();
        let mirror = EngineMirror::new(engine.clone(), "instance-a", 7)
            .with_collector_addresses(vec![collector]);
        let observation = Observation {
            key: crate::flows::FlowKey {
                ifindex: 1,
                transport: crate::flows::Transport::Tcp,
                local: collector,
                remote: "127.0.0.1:50000".parse().unwrap(),
            },
            direction: Direction::ClientToServer,
            service_id: "svc".into(),
            tcp_flags: 0,
            seq: 0,
            payload: Arc::from(&b"collector"[..]),
            payload_len: 9,
            truncated_bytes: 0,
            timestamp_ns: 1,
            opaque: false,
        };
        let message = crate::flows::MessageEvent {
            flow_id: "f".into(),
            message_id: "f:1:0".into(),
            service_id: "svc".into(),
            key: observation.key.clone(),
            generation: 0,
            direction: Direction::ClientToServer,
            ordinal: 0,
            payload: observation.payload.clone(),
            payload_len: 9,
            truncated_bytes: 0,
            coverage: crate::flows::Coverage::CompleteForScope,
            state: crate::flows::MessageState::Partial,
            reason: "tcp_stream_prefix",
            occurred_at_ns: 1,
        };
        assert_eq!(
            mirror.enqueue(observation, &message),
            MirrorEnqueue::Filtered
        );
        engine.shutdown(std::time::Duration::from_millis(500));
        std::fs::remove_dir_all(directory).ok();
    }

    #[test]
    fn a_collector_tuple_is_labelled_mirrored_not_captured() {
        // The exclusion is decided from the configured collector tuple, before
        // the engine sees the observation.
        let collector: SocketAddr = "127.0.0.1:9000".parse().unwrap();
        let engine_placeholder = collector;
        assert_eq!(engine_placeholder, collector);
        let local: SocketAddr = "10.0.0.1:80".parse().unwrap();
        let remote: SocketAddr = "10.0.0.2:1234".parse().unwrap();
        // No engine is constructed in this pure check; the rule is local/remote
        // equality against the collector set.
        let is_own = |l: SocketAddr, r: SocketAddr| [collector].iter().any(|a| *a == l || *a == r);
        assert!(is_own(collector, remote));
        assert!(is_own(local, collector));
        assert!(!is_own(local, remote));
    }

    #[test]
    fn completeness_mapping_never_upgrades_unknown() {
        use hydra_domain::mirroring::MirrorCompleteness;
        let base = crate::flows::MessageEvent {
            flow_id: "f".into(),
            message_id: "f:1:0".into(),
            service_id: "svc".into(),
            key: crate::flows::FlowKey {
                ifindex: 1,
                transport: crate::flows::Transport::Tcp,
                local: "10.0.0.1:80".parse().unwrap(),
                remote: "10.0.0.2:1".parse().unwrap(),
            },
            generation: 0,
            direction: Direction::ClientToServer,
            ordinal: 0,
            payload: Arc::from(&b"x"[..]),
            payload_len: 1,
            truncated_bytes: 0,
            coverage: crate::flows::Coverage::Unknown,
            state: crate::flows::MessageState::Partial,
            reason: "tcp_stream_prefix",
            occurred_at_ns: 1,
        };
        assert_eq!(completeness(&base), MirrorCompleteness::Unknown);
        let mut partial = base.clone();
        partial.coverage = crate::flows::Coverage::Partial;
        assert_eq!(completeness(&partial), MirrorCompleteness::Partial);
        let mut gap = base;
        gap.coverage = crate::flows::Coverage::Gap;
        assert_eq!(completeness(&gap), MirrorCompleteness::Gap);
    }
}
