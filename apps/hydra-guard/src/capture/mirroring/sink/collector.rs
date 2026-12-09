//! Approved diagnostic collector sink.
//!
//! The first release supports the managed archive and a same-machine Unix collector. A Unix
//! collector is authenticated by the **peer uid** (`SO_PEERCRED`) after connect, plus a private
//! socket path/mode check before connect as defence in depth. A remote authenticated transport
//! (HMAC/TLS) is modelled in the domain but rejected as unsupported because no reviewed crypto
//! dependency exists in the Guard crate yet; it is never silently downgraded to plaintext.
//!
//! The collector stream is one-way. Guard writes a handshake and length-framed diagnostic records
//! and never reads a collector response, so a collector can never become the original service
//! answer.
//!
//! Connect and write use **absolute deadlines** (monotonic), not a per-syscall timeout: a slow
//! reader cannot extend one frame beyond `write_timeout_ms`, and a stuck connect cannot leak a
//! helper thread (there are no helper threads; connect is nonblocking + poll).

use hydra_domain::mirroring::{CollectorAuth, CollectorEndpoint, MirrorPolicyLimits};
use std::fmt;
use std::io::Write;
use std::net::TcpStream;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use super::secret::SecretResolver;
use super::{MirrorSink, SinkError, SinkErrorKind, SinkKind};
use crate::capture::mirroring::clock::MirrorClock;
use crate::capture::mirroring::record::MirrorRecord;
use crate::capture::mirroring::stats::{SinkHealth, SinkState, sanitize_error};

#[cfg(unix)]
use std::os::unix::net::UnixStream;

#[cfg(unix)]
use super::unix::{connect_unix, io_message as unix_io_message};

pub const COLLECTOR_MAGIC: &[u8; 8] = b"HYMCOL1\0";
pub const COLLECTOR_PROTOCOL_VERSION: u16 = 1;

/// One connected collector stream. Only writes are exposed.
pub trait CollectorConnection: Send {
    /// Write exactly `frame` or fail. The implementation must not exceed the absolute
    /// `deadline_ms` (monotonic) across partial writes and must return `Timeout` when it expires.
    fn write_frame(
        &mut self,
        frame: &[u8],
        clock: &dyn MirrorClock,
        deadline_ms: u64,
    ) -> Result<(), SinkError>;

    fn flush(&mut self) -> Result<(), SinkError>;
}

/// Injection point for tests and for the Guard peer's platform transport.
pub trait CollectorTransport: Send + Sync {
    fn connect(
        &self,
        endpoint: &CollectorEndpoint,
        auth: &CollectorAuth,
        timeout: Duration,
    ) -> Result<Box<dyn CollectorConnection>, SinkError>;
}

/// A raw writer used by the absolute-deadline loop. Production sockets implement it; the unit
/// tests implement it with a deterministic clock so the **actual** loop is tested without sleeping.
pub(crate) trait RawWrite {
    fn write_some(&mut self, buf: &[u8]) -> std::io::Result<usize>;
    fn set_send_timeout(&mut self, remaining: Duration) -> std::io::Result<()>;
}

/// Write all of `frame` under one absolute monotonic deadline.
///
/// Before each partial write the remaining budget is installed as the socket send timeout, so a
/// single blocking `write` cannot overshoot the deadline; after it returns the loop re-checks the
/// clock. Expiry maps to a static `Timeout` error that never echoes a path or raw OS string.
pub(crate) fn write_all_deadline(
    writer: &mut dyn RawWrite,
    clock: &dyn MirrorClock,
    deadline_ms: u64,
    frame: &[u8],
) -> Result<(), SinkError> {
    let mut offset = 0;
    while offset < frame.len() {
        let now = clock.monotonic_ms();
        if now >= deadline_ms {
            return Err(timeout_error());
        }
        let remaining = Duration::from_millis(deadline_ms - now);
        writer
            .set_send_timeout(remaining)
            .map_err(|error| SinkError::new(SinkErrorKind::Io, io_message(&error)))?;
        match writer.write_some(&frame[offset..]) {
            Ok(0) => {
                return Err(SinkError::new(
                    SinkErrorKind::Io,
                    "collector accepted zero bytes",
                ));
            }
            Ok(written) => offset += written,
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                return Err(timeout_error());
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(SinkError::new(SinkErrorKind::Io, io_message(&error))),
        }
    }
    Ok(())
}

/// Static, sanitized timeout error.
pub(crate) fn timeout_error() -> SinkError {
    SinkError::new(
        SinkErrorKind::Timeout,
        "collector connect/write deadline exceeded",
    )
}

/// Static, sanitized I/O message that never includes a path or raw peer string.
fn io_message(error: &std::io::Error) -> String {
    match error.raw_os_error() {
        Some(code) => format!("collector I/O error (os error {code})"),
        None => format!("collector I/O error ({:?})", error.kind()),
    }
}

/// Standard TCP and Unix transport.
#[derive(Debug, Default)]
pub struct StdCollectorTransport;

impl CollectorTransport for StdCollectorTransport {
    fn connect(
        &self,
        endpoint: &CollectorEndpoint,
        auth: &CollectorAuth,
        timeout: Duration,
    ) -> Result<Box<dyn CollectorConnection>, SinkError> {
        if matches!(auth, CollectorAuth::HmacSharedSecret { .. }) {
            return Err(SinkError::unsupported(
                "HMAC collector transport is not implemented in this release",
            ));
        }
        match endpoint {
            CollectorEndpoint::Tcp { address } => {
                if auth.is_unauthenticated() && !address.ip().is_loopback() {
                    return Err(SinkError::new(
                        SinkErrorKind::Unavailable,
                        "unauthenticated collector must be loopback",
                    ));
                }
                let stream = TcpStream::connect_timeout(address, timeout).map_err(|error| {
                    SinkError::new(SinkErrorKind::Unavailable, io_message(&error))
                })?;
                let _ = stream.set_nodelay(true);
                Ok(Box::new(TcpConnection { stream }))
            }
            CollectorEndpoint::Unix { path } => {
                #[cfg(unix)]
                {
                    let expected_uid = match auth {
                        CollectorAuth::UnixLocalSocket { expected_uid } => *expected_uid,
                        _ => None,
                    };
                    check_local_socket(path, expected_uid)?;
                    let stream = connect_unix(path, expected_uid, timeout)?;
                    Ok(Box::new(UnixConnection { stream }))
                }
                #[cfg(not(unix))]
                {
                    let _ = path;
                    Err(SinkError::unsupported(
                        "Unix collectors are only supported on Unix platforms",
                    ))
                }
            }
        }
    }
}

struct TcpConnection {
    stream: TcpStream,
}

impl RawWrite for TcpConnection {
    fn write_some(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.stream.write(buf)
    }

    fn set_send_timeout(&mut self, remaining: Duration) -> std::io::Result<()> {
        self.stream.set_write_timeout(Some(remaining))
    }
}

impl CollectorConnection for TcpConnection {
    fn write_frame(
        &mut self,
        frame: &[u8],
        clock: &dyn MirrorClock,
        deadline_ms: u64,
    ) -> Result<(), SinkError> {
        write_all_deadline(self, clock, deadline_ms, frame)
    }

    fn flush(&mut self) -> Result<(), SinkError> {
        self.stream
            .flush()
            .map_err(|error| SinkError::new(SinkErrorKind::Io, io_message(&error)))
    }
}

#[cfg(unix)]
struct UnixConnection {
    stream: UnixStream,
}

#[cfg(unix)]
impl RawWrite for UnixConnection {
    fn write_some(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.stream.write(buf)
    }

    fn set_send_timeout(&mut self, remaining: Duration) -> std::io::Result<()> {
        self.stream.set_write_timeout(Some(remaining))
    }
}

#[cfg(unix)]
impl CollectorConnection for UnixConnection {
    fn write_frame(
        &mut self,
        frame: &[u8],
        clock: &dyn MirrorClock,
        deadline_ms: u64,
    ) -> Result<(), SinkError> {
        write_all_deadline(self, clock, deadline_ms, frame)
    }

    fn flush(&mut self) -> Result<(), SinkError> {
        self.stream
            .flush()
            .map_err(|error| SinkError::new(SinkErrorKind::Io, unix_io_message(&error)))
    }
}

#[cfg(unix)]
fn check_local_socket(path: &str, expected_uid: Option<u32>) -> Result<(), SinkError> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
    let metadata = std::fs::symlink_metadata(path)
        .map_err(|error| SinkError::new(SinkErrorKind::Unavailable, unix_io_message(&error)))?;
    if metadata.file_type().is_symlink() {
        return Err(SinkError::new(
            SinkErrorKind::Permission,
            "collector socket must not be a symlink",
        ));
    }
    if metadata.permissions().mode() & 0o077 != 0 {
        return Err(SinkError::new(
            SinkErrorKind::Permission,
            "collector socket is group/world accessible",
        ));
    }
    if !metadata.file_type().is_socket() {
        return Err(SinkError::new(
            SinkErrorKind::Permission,
            "collector path is not a Unix socket",
        ));
    }
    // The authoritative authentication is the post-connect peer uid; this owner check is an
    // early, non-racy rejection and a second signal.
    if let Some(uid) = expected_uid
        && metadata.uid() != uid
    {
        return Err(SinkError::new(
            SinkErrorKind::Permission,
            "collector socket owner does not match the approved uid",
        ));
    }
    Ok(())
}

struct CollectorState {
    connection: Option<Box<dyn CollectorConnection>>,
    next_attempt_ms: u64,
    backoff_ms: u64,
    forwarded_records: u64,
    forwarded_bytes: u64,
}

/// A collector sink. Connection is lazy and bounded by absolute deadlines.
pub struct CollectorSink {
    collector_id: String,
    endpoint: CollectorEndpoint,
    auth: CollectorAuth,
    limits: MirrorPolicyLimits,
    clock: Arc<dyn MirrorClock>,
    transport: Arc<dyn CollectorTransport>,
    _secrets: Arc<dyn SecretResolver>,
    state: Mutex<CollectorState>,
    health: Mutex<SinkHealth>,
}

impl fmt::Debug for CollectorSink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CollectorSink")
            .field("collector_id", &self.collector_id)
            .field("endpoint", &self.endpoint)
            .field("auth", &self.auth)
            .finish_non_exhaustive()
    }
}

impl CollectorSink {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        collector_id: String,
        endpoint: CollectorEndpoint,
        auth: CollectorAuth,
        limits: MirrorPolicyLimits,
        clock: Arc<dyn MirrorClock>,
        transport: Arc<dyn CollectorTransport>,
        secrets: Arc<dyn SecretResolver>,
    ) -> Result<Self, SinkError> {
        match &auth {
            CollectorAuth::HmacSharedSecret { .. } => {
                // Do not resolve the reference: the framing crypto is not implemented, so there is
                // no reason to load a secret or trigger a resolver side effect during apply.
                return Err(SinkError::unsupported(
                    "HMAC collector authentication is not implemented in this release",
                ));
            }
            CollectorAuth::UnixLocalSocket { expected_uid } => {
                if !matches!(endpoint, CollectorEndpoint::Unix { .. }) {
                    return Err(SinkError::new(
                        SinkErrorKind::Unsupported,
                        "Unix local-socket authentication requires a Unix endpoint",
                    ));
                }
                if expected_uid.is_none() {
                    return Err(SinkError::new(
                        SinkErrorKind::Permission,
                        "a Unix collector requires an approved peer uid",
                    ));
                }
            }
            CollectorAuth::LabNoAuth => {
                if matches!(endpoint, CollectorEndpoint::Unix { .. }) {
                    return Err(SinkError::new(
                        SinkErrorKind::Unsupported,
                        "lab_no_auth is only supported for a loopback TCP collector",
                    ));
                }
                if !endpoint.is_loopback() {
                    return Err(SinkError::new(
                        SinkErrorKind::Unsupported,
                        "unauthenticated collector must be loopback",
                    ));
                }
            }
        }
        Ok(Self {
            collector_id,
            endpoint,
            auth,
            limits,
            clock,
            transport,
            _secrets: secrets,
            state: Mutex::new(CollectorState {
                connection: None,
                next_attempt_ms: 0,
                backoff_ms: 0,
                forwarded_records: 0,
                forwarded_bytes: 0,
            }),
            // Configured and validated, but not yet proven by a successful write. Reporting
            // `Healthy` before the first connection would be a fake-health claim.
            health: Mutex::new(SinkHealth {
                state: SinkState::Degraded,
                last_error: None,
                records: 0,
                bytes: 0,
            }),
        })
    }

    fn lock(&self) -> MutexGuard<'_, CollectorState> {
        self.state.lock().unwrap_or_else(|error| error.into_inner())
    }

    fn health_lock(&self) -> MutexGuard<'_, SinkHealth> {
        self.health
            .lock()
            .unwrap_or_else(|error| error.into_inner())
    }

    fn note_error(&self, error: &SinkError) {
        let mut health = self.health_lock();
        health.state = SinkState::Failing;
        health.last_error = Some(sanitize_error(&error.message));
    }

    fn note_ready(&self, records: u64, bytes: u64) {
        let mut health = self.health_lock();
        health.state = SinkState::Ready;
        health.last_error = None;
        health.records = records;
        health.bytes = bytes;
    }

    fn backoff(&self, state: &mut CollectorState, now_ms: u64) {
        state.connection = None;
        state.backoff_ms = if state.backoff_ms == 0 {
            1000
        } else {
            state.backoff_ms.saturating_mul(2).min(30_000)
        };
        state.next_attempt_ms = now_ms.saturating_add(state.backoff_ms);
    }

    fn connect(&self, state: &mut CollectorState, now_ms: u64) -> Result<(), SinkError> {
        let connection = self.transport.connect(
            &self.endpoint,
            &self.auth,
            Duration::from_millis(u64::from(self.limits.connect_timeout_ms)),
        );
        let mut connection = match connection {
            Ok(connection) => connection,
            Err(error) => {
                self.backoff(state, now_ms);
                self.note_error(&error);
                return Err(error);
            }
        };
        let handshake = collector_handshake(&self.collector_id);
        let deadline = now_ms.saturating_add(u64::from(self.limits.write_timeout_ms));
        if let Err(error) = connection.write_frame(&handshake, self.clock.as_ref(), deadline) {
            self.backoff(state, now_ms);
            self.note_error(&error);
            return Err(error);
        }
        state.connection = Some(connection);
        state.backoff_ms = 0;
        state.next_attempt_ms = 0;
        Ok(())
    }

    /// Exposed for tests; never reads from the collector.
    pub fn collector_id(&self) -> &str {
        &self.collector_id
    }
}

impl MirrorSink for CollectorSink {
    fn write(&self, record: &MirrorRecord) -> Result<(), SinkError> {
        let now = self.clock.monotonic_ms();
        let mut state = self.lock();
        if now < state.next_attempt_ms {
            return Err(SinkError::new(
                SinkErrorKind::Unavailable,
                "collector is in bounded reconnect backoff",
            ));
        }
        if state.connection.is_none() {
            self.connect(&mut state, now)?;
        }
        let encoded = record.encode();
        let mut frame = Vec::with_capacity(4 + encoded.len());
        frame.extend_from_slice(&(encoded.len() as u32).to_be_bytes());
        frame.extend_from_slice(&encoded);
        let deadline = now.saturating_add(u64::from(self.limits.write_timeout_ms));
        let connection = state.connection.as_mut().ok_or_else(|| {
            SinkError::new(SinkErrorKind::Unavailable, "collector is not connected")
        })?;
        if let Err(error) = connection.write_frame(&frame, self.clock.as_ref(), deadline) {
            self.backoff(&mut state, now);
            self.note_error(&error);
            return Err(error);
        }
        state.forwarded_records = state.forwarded_records.saturating_add(1);
        state.forwarded_bytes = state.forwarded_bytes.saturating_add(frame.len() as u64);
        let (records, bytes) = (state.forwarded_records, state.forwarded_bytes);
        self.note_ready(records, bytes);
        Ok(())
    }

    fn flush(&self) -> Result<(), SinkError> {
        let mut state = self.lock();
        if let Some(connection) = state.connection.as_mut() {
            connection.flush()?;
        }
        Ok(())
    }

    fn health(&self) -> SinkHealth {
        self.health_lock().clone()
    }

    fn kind(&self) -> SinkKind {
        SinkKind::Collector
    }
}

/// The stable collector handshake. Followed by `u32` length-framed mirror records.
pub fn collector_handshake(collector_id: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(14 + collector_id.len());
    out.extend_from_slice(COLLECTOR_MAGIC);
    out.extend_from_slice(&COLLECTOR_PROTOCOL_VERSION.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&(collector_id.len() as u16).to_be_bytes());
    out.extend_from_slice(collector_id.as_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capture::mirroring::clock::ManualClock;
    use crate::capture::mirroring::record::tests_support::test_record;
    use crate::capture::mirroring::testing::{
        FakeTransport, SlowConnection, SlowTransport, TempDir,
    };
    use hydra_domain::mirroring::{MirrorCredentialRef, MirrorPolicyLimits};
    use std::sync::atomic::Ordering;

    fn sink(
        auth: CollectorAuth,
        transport: Arc<dyn CollectorTransport>,
        clock: Arc<ManualClock>,
    ) -> CollectorSink {
        CollectorSink::new(
            "local".into(),
            CollectorEndpoint::Unix {
                path: "/run/hydra-guard/mirror.sock".into(),
            },
            auth,
            MirrorPolicyLimits::default(),
            clock,
            transport,
            Arc::new(crate::capture::mirroring::sink::secret::UnavailableSecrets),
        )
        .unwrap()
    }

    #[test]
    fn writes_handshake_and_length_framed_binary_records() {
        let transport = Arc::new(FakeTransport::default());
        let clock = Arc::new(ManualClock::new(1));
        let sink = sink(
            CollectorAuth::UnixLocalSocket {
                expected_uid: Some(1000),
            },
            transport.clone(),
            clock,
        );
        sink.write(&test_record(1, b"\0\xffrecord")).unwrap();
        let bytes = transport.written();
        let handshake = collector_handshake("local");
        assert_eq!(&bytes[..handshake.len()], handshake.as_slice());
        let mut cursor = handshake.len();
        let len = u32::from_be_bytes(bytes[cursor..cursor + 4].try_into().unwrap()) as usize;
        cursor += 4;
        let record = MirrorRecord::decode(&bytes[cursor..cursor + len]).unwrap();
        assert_eq!(record.payload.as_ref(), b"\0\xffrecord");
        assert_eq!(sink.health().state, SinkState::Ready);
        assert_eq!(sink.health().records, 1);
    }

    #[test]
    fn connect_failure_backs_off_without_blocking() {
        let transport = Arc::new(FakeTransport::default());
        transport.fail_connect.store(true, Ordering::SeqCst);
        let clock = Arc::new(ManualClock::new(1_000));
        let sink = sink(
            CollectorAuth::UnixLocalSocket {
                expected_uid: Some(1000),
            },
            transport.clone(),
            clock.clone(),
        );
        assert!(sink.write(&test_record(1, b"x")).is_err());
        assert_eq!(transport.connect_attempts(), 1);
        // Bounded backoff: no new attempt at the same monotonic clock value.
        assert!(sink.write(&test_record(2, b"x")).is_err());
        assert_eq!(transport.connect_attempts(), 1);
        clock.advance(1_000);
        transport.fail_connect.store(false, Ordering::SeqCst);
        sink.write(&test_record(3, b"x")).unwrap();
        assert_eq!(transport.connect_attempts(), 2);
    }

    #[test]
    fn write_failure_is_recorded_and_retried_after_backoff() {
        let transport = Arc::new(FakeTransport::default());
        let clock = Arc::new(ManualClock::new(1_000));
        let sink = sink(
            CollectorAuth::UnixLocalSocket {
                expected_uid: Some(1000),
            },
            transport.clone(),
            clock.clone(),
        );
        transport.fail_writes.store(true, Ordering::SeqCst);
        assert!(sink.write(&test_record(1, b"x")).is_err());
        assert_eq!(sink.health().state, SinkState::Failing);
        assert!(sink.health().last_error.is_some());
        transport.fail_writes.store(false, Ordering::SeqCst);
        clock.advance(31_000);
        sink.write(&test_record(2, b"x")).unwrap();
        assert_eq!(sink.health().state, SinkState::Ready);
    }

    #[test]
    fn hmac_auth_is_rejected_as_unsupported() {
        let transport = Arc::new(FakeTransport::default());
        let clock = Arc::new(ManualClock::new(1));
        let result = CollectorSink::new(
            "remote".into(),
            CollectorEndpoint::Tcp {
                address: "203.0.113.9:9000".parse().unwrap(),
            },
            CollectorAuth::HmacSharedSecret {
                credential_ref: MirrorCredentialRef::parse("env:COLLECTOR_KEY").unwrap(),
            },
            MirrorPolicyLimits::default(),
            clock,
            transport,
            Arc::new(crate::capture::mirroring::sink::secret::UnavailableSecrets),
        );
        assert!(result.is_err());
    }

    #[test]
    fn unix_auth_without_uid_is_rejected_before_connect() {
        let transport = Arc::new(FakeTransport::default());
        let clock = Arc::new(ManualClock::new(1));
        let result = CollectorSink::new(
            "local".into(),
            CollectorEndpoint::Unix {
                path: "/run/hydra-guard/mirror.sock".into(),
            },
            CollectorAuth::UnixLocalSocket { expected_uid: None },
            MirrorPolicyLimits::default(),
            clock,
            transport,
            Arc::new(crate::capture::mirroring::sink::secret::UnavailableSecrets),
        );
        assert!(result.is_err());
    }

    #[test]
    fn lab_no_auth_over_unix_is_rejected_before_connect() {
        // LabNoAuth is only for a loopback TCP collector; a Unix collector must use
        // UnixLocalSocket with a required peer uid. Reject at sink construction, not at connect.
        let transport = Arc::new(FakeTransport::default());
        let clock = Arc::new(ManualClock::new(1));
        let result = CollectorSink::new(
            "local".into(),
            CollectorEndpoint::Unix {
                path: "/run/hydra-guard/mirror.sock".into(),
            },
            CollectorAuth::LabNoAuth,
            MirrorPolicyLimits::default(),
            clock,
            transport,
            Arc::new(crate::capture::mirroring::sink::secret::UnavailableSecrets),
        );
        assert!(result.is_err());
    }

    #[test]
    fn write_all_deadline_returns_static_timeout_on_a_slow_reader() {
        // The fake writer accepts 1 byte per call and advances the manual monotonic clock by 40 ms.
        let clock = Arc::new(ManualClock::new(0));
        let mut writer = SlowConnection::new(Arc::clone(&clock), 1, 40);
        let frame = vec![0u8; 1024];
        let error = write_all_deadline(&mut writer, clock.as_ref(), 100, &frame)
            .expect_err("slow writer must time out");
        assert_eq!(error.kind, SinkErrorKind::Timeout);
        assert_eq!(error.message, "collector connect/write deadline exceeded");
        // It stopped near the deadline instead of writing the whole frame.
        assert!(writer.written() < frame.len());
        assert!(writer.calls() <= 4, "calls={}", writer.calls());
    }

    #[test]
    fn write_all_deadline_writes_the_whole_frame_when_fast() {
        let clock = Arc::new(ManualClock::new(0));
        let mut writer = SlowConnection::new(Arc::clone(&clock), usize::MAX, 0);
        let frame = vec![0xAB; 4096];
        write_all_deadline(&mut writer, clock.as_ref(), 1000, &frame).unwrap();
        assert_eq!(writer.written(), frame.len());
    }

    #[test]
    fn slow_transport_timeout_drops_the_record_without_blocking() {
        let clock = Arc::new(ManualClock::new(0));
        let transport = Arc::new(SlowTransport::new(Arc::clone(&clock), 1, 40));
        let limits = MirrorPolicyLimits {
            write_timeout_ms: 100,
            ..MirrorPolicyLimits::default()
        };
        let sink = CollectorSink::new(
            "local".into(),
            CollectorEndpoint::Unix {
                path: "/run/hydra-guard/mirror.sock".into(),
            },
            CollectorAuth::UnixLocalSocket {
                expected_uid: Some(1000),
            },
            limits,
            clock.clone(),
            transport.clone(),
            Arc::new(crate::capture::mirroring::sink::secret::UnavailableSecrets),
        )
        .unwrap();
        let error = sink.write(&test_record(1, &[7u8; 512])).unwrap_err();
        assert_eq!(error.kind, SinkErrorKind::Timeout);
        assert_eq!(error.message, "collector connect/write deadline exceeded");
        // The producer call returned; the connection was dropped and backoff scheduled.
        assert!(transport.connect_attempts() >= 1);
        assert!(sink.health().last_error.is_some());
    }

    #[cfg(unix)]
    #[test]
    fn local_socket_metadata_is_checked_before_connect() {
        use std::os::unix::fs::PermissionsExt;
        let temp = TempDir::new();
        let path = temp.path().join("collector.sock");
        std::fs::write(&path, b"x").unwrap();
        let mut permissions = std::fs::metadata(&path).unwrap().permissions();
        permissions.set_mode(0o666);
        std::fs::set_permissions(&path, permissions).unwrap();
        let endpoint = CollectorEndpoint::Unix {
            path: path.to_string_lossy().into_owned(),
        };
        let error = StdCollectorTransport
            .connect(
                &endpoint,
                &CollectorAuth::UnixLocalSocket {
                    expected_uid: Some(1000),
                },
                Duration::from_millis(50),
            )
            .err()
            .expect("regular file must not be accepted as a socket");
        assert_eq!(error.kind, SinkErrorKind::Permission);
        let mut permissions = std::fs::metadata(&path).unwrap().permissions();
        permissions.set_mode(0o600);
        std::fs::set_permissions(&path, permissions).unwrap();
        let error = StdCollectorTransport
            .connect(
                &endpoint,
                &CollectorAuth::UnixLocalSocket {
                    expected_uid: Some(1000),
                },
                Duration::from_millis(50),
            )
            .err()
            .expect("regular file must not be accepted as a socket");
        assert!(error.message.contains("not a Unix socket"));
    }

    #[test]
    fn recorder_is_never_read() {
        // The trait exposes only writes, so this is a compile-time property; assert the
        // handshake is one-way and has no response parser.
        let handshake = collector_handshake("local");
        assert_eq!(&handshake[..8], COLLECTOR_MAGIC);
        assert_eq!(
            u16::from_be_bytes([handshake[8], handshake[9]]),
            COLLECTOR_PROTOCOL_VERSION
        );
    }
}
