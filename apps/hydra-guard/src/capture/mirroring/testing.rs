//! Test-only helpers: private temp dirs, deterministic sinks/transport and fixtures.
//!
//! No listener, socket, capture fixture or Guard server is created here. The fake collector
//! transport records bytes in memory so the wire format is tested without networking.

use hydra_domain::Transport;
use hydra_domain::capture::CaptureDirection;
use hydra_domain::mirroring::{
    ApprovedCollector, ApprovedCollectorAllowlist, CollectorAuth, CollectorEndpoint, MirrorActor,
    MirrorCaptureLevel, MirrorDestination, MirrorDestinationKind, MirrorPolicy, MirrorPolicyLimits,
    MirrorPolicySpec, MirrorRedaction, MirrorSelection, MirrorSnapshot,
};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use super::config::MirrorEngineConfig;
use super::observation::{MirrorObservation, MirrorOrigin};
use super::record::MirrorRecord;
use super::sink::collector::{CollectorConnection, CollectorTransport};
use super::sink::{MirrorSink, MirrorSinkFactory, SinkError, SinkErrorKind, SinkKind};
use super::stats::{SinkHealth, SinkState};

pub const TEST_ARCHIVE_ID: &str = "6f1c2d3e-4a5b-4c6d-8e7f-9012345678ab";

/// A private temporary directory removed on drop.
pub struct TempDir {
    path: PathBuf,
}

impl TempDir {
    pub fn new() -> Self {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "hydra-mirror-test-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::SeqCst)
        ));
        fs::create_dir_all(&path).expect("create test temp dir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut permissions = fs::metadata(&path).unwrap().permissions();
            permissions.set_mode(0o700);
            fs::set_permissions(&path, permissions).unwrap();
        }
        Self { path }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

pub fn test_allowlist() -> ApprovedCollectorAllowlist {
    ApprovedCollectorAllowlist {
        lab_mode: false,
        collectors: vec![ApprovedCollector {
            collector_id: "local".into(),
            endpoint: CollectorEndpoint::Unix {
                path: "/run/hydra-guard/mirror.sock".into(),
            },
            auth: CollectorAuth::UnixLocalSocket {
                expected_uid: Some(1000),
            },
            enabled: true,
        }],
    }
}

pub fn engine_config(root: &Path) -> MirrorEngineConfig {
    let mut config = MirrorEngineConfig::new(root);
    config.local_allowlist = test_allowlist();
    config
}

pub fn archive_destination(id: &str) -> MirrorDestination {
    archive_destination_with(id, TEST_ARCHIVE_ID)
}

pub fn archive_destination_with(id: &str, archive_id: &str) -> MirrorDestination {
    MirrorDestination {
        id: id.into(),
        name: "archive".into(),
        kind: MirrorDestinationKind::ManagedArchive {
            archive_id: archive_id.into(),
        },
        enabled: true,
        credential_ref: None,
        owner: MirrorActor::user("alice"),
        created_at_ms: 1,
        updated_at_ms: 1,
    }
}

pub fn collector_destination(id: &str, collector_id: &str) -> MirrorDestination {
    MirrorDestination {
        id: id.into(),
        name: "collector".into(),
        kind: MirrorDestinationKind::ApprovedCollector {
            collector_id: collector_id.into(),
        },
        enabled: true,
        credential_ref: None,
        owner: MirrorActor::user("alice"),
        created_at_ms: 1,
        updated_at_ms: 1,
    }
}

pub fn test_policy(id: &str, destination_id: &str, enabled: bool) -> MirrorPolicy {
    test_policy_with(
        id,
        destination_id,
        enabled,
        MirrorCaptureLevel::MetadataOnly,
        MirrorRedaction::MetadataOnly,
    )
}

pub fn test_policy_with(
    id: &str,
    destination_id: &str,
    enabled: bool,
    capture_level: MirrorCaptureLevel,
    redaction: MirrorRedaction,
) -> MirrorPolicy {
    MirrorPolicy::new(
        id,
        MirrorPolicySpec {
            name: format!("policy {id}"),
            enabled,
            selection: MirrorSelection {
                service_ids: vec!["svc".into()],
                directions: vec![CaptureDirection::ClientToServer],
                transport: None,
                local_ports: vec![],
                remote_ports: vec![],
            },
            capture_level,
            redaction,
            destination_id: destination_id.into(),
            limits: MirrorPolicyLimits::default(),
        },
        MirrorActor::user("alice"),
        1000,
    )
}

pub fn snapshot(
    revision: u64,
    policies: Vec<MirrorPolicy>,
    destinations: Vec<MirrorDestination>,
) -> MirrorSnapshot {
    MirrorSnapshot {
        revision,
        policies,
        destinations,
        allowlist: test_allowlist(),
    }
}

pub fn test_observation(service_id: &str, id: u64, payload: &[u8]) -> MirrorObservation {
    MirrorObservation {
        service_id: service_id.into(),
        instance_id: "guard-1".into(),
        source_epoch: 7,
        observation_id: id,
        direction: CaptureDirection::ClientToServer,
        transport: Transport::Tcp,
        local: "192.0.2.10:8080".parse().unwrap(),
        remote: "198.51.100.5:5555".parse().unwrap(),
        completeness: hydra_domain::mirroring::MirrorCompleteness::Complete,
        original_len: payload.len() as u64,
        payload: Arc::from(payload),
        origin: MirrorOrigin::Captured,
    }
}

/// In-memory collector transport. It records the handshake and framed records without opening a
/// socket, and can fail connects/writes deterministically.
#[derive(Clone, Default)]
pub struct FakeTransport {
    written: Arc<Mutex<Vec<u8>>>,
    pub fail_connect: Arc<AtomicBool>,
    pub fail_writes: Arc<AtomicBool>,
    connect_attempts: Arc<AtomicUsize>,
}

impl FakeTransport {
    pub fn written(&self) -> Vec<u8> {
        self.written
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone()
    }

    pub fn connect_attempts(&self) -> usize {
        self.connect_attempts.load(Ordering::SeqCst)
    }
}

impl CollectorTransport for FakeTransport {
    fn connect(
        &self,
        _endpoint: &CollectorEndpoint,
        _auth: &CollectorAuth,
        _timeout: Duration,
    ) -> Result<Box<dyn CollectorConnection>, SinkError> {
        self.connect_attempts.fetch_add(1, Ordering::SeqCst);
        if self.fail_connect.load(Ordering::SeqCst) {
            return Err(SinkError::new(
                SinkErrorKind::Unavailable,
                "fake collector connect failure",
            ));
        }
        Ok(Box::new(FakeConnection {
            written: Arc::clone(&self.written),
            fail_writes: Arc::clone(&self.fail_writes),
        }))
    }
}

struct FakeConnection {
    written: Arc<Mutex<Vec<u8>>>,
    fail_writes: Arc<AtomicBool>,
}

impl CollectorConnection for FakeConnection {
    fn write_frame(
        &mut self,
        frame: &[u8],
        _clock: &dyn crate::capture::mirroring::clock::MirrorClock,
        _deadline_ms: u64,
    ) -> Result<(), SinkError> {
        if self.fail_writes.load(Ordering::SeqCst) {
            return Err(SinkError::new(
                SinkErrorKind::Unavailable,
                "fake collector write failure",
            ));
        }
        self.written
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .extend_from_slice(frame);
        Ok(())
    }

    fn flush(&mut self) -> Result<(), SinkError> {
        Ok(())
    }
}

/// A deterministic slow writer used to exercise the **actual** absolute-deadline loop without
/// sleeping. It accepts at most `chunk` bytes per call and advances the manual monotonic clock by
/// `step_ms` per call.
pub struct SlowConnection {
    clock: Arc<crate::capture::mirroring::clock::ManualClock>,
    chunk: usize,
    step_ms: u64,
    written: usize,
    calls: usize,
}

impl SlowConnection {
    pub fn new(
        clock: Arc<crate::capture::mirroring::clock::ManualClock>,
        chunk: usize,
        step_ms: u64,
    ) -> Self {
        Self {
            clock,
            chunk,
            step_ms,
            written: 0,
            calls: 0,
        }
    }

    pub fn written(&self) -> usize {
        self.written
    }

    pub fn calls(&self) -> usize {
        self.calls
    }
}

impl super::sink::collector::RawWrite for SlowConnection {
    fn write_some(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.calls += 1;
        self.clock.advance(self.step_ms);
        let n = buf.len().min(self.chunk).max(1);
        self.written += n;
        Ok(n)
    }

    fn set_send_timeout(&mut self, _remaining: Duration) -> std::io::Result<()> {
        Ok(())
    }
}

impl CollectorConnection for SlowConnection {
    fn write_frame(
        &mut self,
        frame: &[u8],
        clock: &dyn crate::capture::mirroring::clock::MirrorClock,
        deadline_ms: u64,
    ) -> Result<(), SinkError> {
        super::sink::collector::write_all_deadline(self, clock, deadline_ms, frame)
    }

    fn flush(&mut self) -> Result<(), SinkError> {
        Ok(())
    }
}

/// A transport that hands out deterministic slow connections.
#[derive(Clone)]
pub struct SlowTransport {
    clock: Arc<crate::capture::mirroring::clock::ManualClock>,
    chunk: usize,
    step_ms: u64,
    connect_attempts: Arc<AtomicUsize>,
}

impl SlowTransport {
    pub fn new(
        clock: Arc<crate::capture::mirroring::clock::ManualClock>,
        chunk: usize,
        step_ms: u64,
    ) -> Self {
        Self {
            clock,
            chunk,
            step_ms,
            connect_attempts: Arc::new(AtomicUsize::new(0)),
        }
    }

    pub fn connect_attempts(&self) -> usize {
        self.connect_attempts.load(Ordering::SeqCst)
    }
}

impl CollectorTransport for SlowTransport {
    fn connect(
        &self,
        _endpoint: &CollectorEndpoint,
        _auth: &CollectorAuth,
        _timeout: Duration,
    ) -> Result<Box<dyn CollectorConnection>, SinkError> {
        self.connect_attempts.fetch_add(1, Ordering::SeqCst);
        Ok(Box::new(SlowConnection::new(
            Arc::clone(&self.clock),
            self.chunk,
            self.step_ms,
        )))
    }
}

/// In-memory sink with a deterministic gate for slow/full tests.
#[derive(Default)]
pub struct FakeSink {
    records: Mutex<Vec<Vec<u8>>>,
    failure: Mutex<Option<String>>,
    blocked: Mutex<bool>,
    gate: Condvar,
    started: Mutex<usize>,
    started_cv: Condvar,
    finished: Mutex<usize>,
    finished_cv: Condvar,
    health: Mutex<SinkHealth>,
}

impl FakeSink {
    pub fn block(&self) {
        *self
            .blocked
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = true;
    }

    pub fn unblock(&self) {
        *self
            .blocked
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = false;
        self.gate.notify_all();
    }

    pub fn fail_with(&self, message: impl Into<String>) {
        *self
            .failure
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = Some(message.into());
    }

    pub fn clear_failure(&self) {
        *self
            .failure
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = None;
    }

    pub fn record_count(&self) -> usize {
        self.records
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .len()
    }

    pub fn records(&self) -> Vec<Vec<u8>> {
        self.records
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone()
    }

    pub fn decoded(&self) -> Vec<MirrorRecord> {
        self.records()
            .iter()
            .map(|bytes| MirrorRecord::decode(bytes).expect("fake sink stored a valid record"))
            .collect()
    }

    /// Wait until at least `count` writes have started, without sleeping.
    pub fn wait_started(&self, count: usize, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let mut started = self
            .started
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        while *started < count {
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            let (guard, _) = self
                .started_cv
                .wait_timeout(started, deadline - now)
                .unwrap_or_else(|error| error.into_inner());
            started = guard;
        }
        true
    }

    /// Wait until at least `count` writes have completed (successfully or not).
    pub fn wait_finished(&self, count: usize, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let mut finished = self
            .finished
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        while *finished < count {
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            let (guard, _) = self
                .finished_cv
                .wait_timeout(finished, deadline - now)
                .unwrap_or_else(|error| error.into_inner());
            finished = guard;
        }
        true
    }

    /// Wait until at least `count` records have been stored.
    pub fn wait_records(&self, count: usize, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let mut records = self
            .records
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        while records.len() < count {
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            let (guard, _) = self
                .finished_cv
                .wait_timeout(records, deadline - now)
                .unwrap_or_else(|error| error.into_inner());
            records = guard;
        }
        true
    }

    fn mark_finished(&self) {
        let mut finished = self
            .finished
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        *finished += 1;
        self.finished_cv.notify_all();
    }
}

impl MirrorSink for FakeSink {
    fn write(&self, record: &MirrorRecord) -> Result<(), SinkError> {
        {
            let mut started = self
                .started
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            *started += 1;
            self.started_cv.notify_all();
        }
        {
            let mut blocked = self
                .blocked
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            while *blocked {
                blocked = self
                    .gate
                    .wait(blocked)
                    .unwrap_or_else(|error| error.into_inner());
            }
        }
        if let Some(message) = self
            .failure
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone()
        {
            let mut health = self
                .health
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            health.state = SinkState::Failing;
            health.last_error = Some(message.clone());
            self.mark_finished();
            return Err(SinkError::new(SinkErrorKind::Io, message));
        }
        let encoded = record.encode();
        {
            let mut records = self
                .records
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            records.push(encoded.clone());
            let mut health = self
                .health
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            health.state = SinkState::Ready;
            health.last_error = None;
            health.records = records.len() as u64;
            health.bytes = records.iter().map(|record| record.len() as u64).sum();
        }
        self.mark_finished();
        Ok(())
    }

    fn health(&self) -> SinkHealth {
        self.health
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone()
    }

    fn kind(&self) -> SinkKind {
        SinkKind::Archive
    }
}

#[derive(Clone, Default)]
pub struct FakeSinkFactory {
    sinks: Arc<Mutex<HashMap<String, Arc<FakeSink>>>>,
    failure: Arc<Mutex<Option<String>>>,
}

impl FakeSinkFactory {
    pub fn sink(&self, policy_id: &str) -> Arc<FakeSink> {
        self.sinks
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .get(policy_id)
            .cloned()
            .unwrap_or_else(|| panic!("no fake sink for policy {policy_id}"))
    }

    pub fn fail_creation(&self, message: impl Into<String>) {
        *self
            .failure
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = Some(message.into());
    }
}

impl MirrorSinkFactory for FakeSinkFactory {
    fn create(
        &self,
        policy: &MirrorPolicy,
        _destination: &MirrorDestination,
        _config: &MirrorEngineConfig,
    ) -> Result<Arc<dyn MirrorSink>, SinkError> {
        if let Some(message) = self
            .failure
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone()
        {
            return Err(SinkError::new(SinkErrorKind::Unavailable, message));
        }
        let sink = Arc::new(FakeSink::default());
        self.sinks
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .insert(policy.id.clone(), Arc::clone(&sink));
        Ok(sink)
    }
}
