//! Bounded mirror sinks.
//!
//! A sink is created by the engine during a validated `apply` and is written only by a mirror
//! worker thread. Nothing here runs on the capture caller's path.

pub mod archive;
pub mod collector;
pub mod secret;
#[cfg(unix)]
pub(crate) mod unix;

use hydra_domain::mirroring::{MirrorDestination, MirrorDestinationKind, MirrorPolicy};
use std::fmt;
use std::sync::Arc;

use super::clock::MirrorClock;
use super::config::MirrorEngineConfig;
use super::record::MirrorRecord;
use super::stats::{SinkHealth, sanitize_error};
use archive::ArchiveSink;
use collector::{CollectorSink, CollectorTransport};
use secret::SecretResolver;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SinkKind {
    Archive,
    Collector,
}

impl SinkKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Archive => "archive",
            Self::Collector => "collector",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SinkErrorKind {
    Io,
    Full,
    Permission,
    Timeout,
    Unavailable,
    InvalidRecord,
    Unsupported,
    Closed,
}

impl SinkErrorKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Io => "io",
            Self::Full => "full",
            Self::Permission => "permission",
            Self::Timeout => "timeout",
            Self::Unavailable => "unavailable",
            Self::InvalidRecord => "invalid_record",
            Self::Unsupported => "unsupported",
            Self::Closed => "closed",
        }
    }
}

/// A bounded, sanitized sink failure. Messages never contain credential material.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SinkError {
    pub kind: SinkErrorKind,
    pub message: String,
}

impl SinkError {
    pub fn new(kind: SinkErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: sanitize_error(&message.into()),
        }
    }

    pub fn io(kind: SinkErrorKind, error: std::io::Error) -> Self {
        Self::new(kind, error.to_string())
    }

    pub fn unsupported(message: impl Into<String>) -> Self {
        Self::new(SinkErrorKind::Unsupported, message)
    }
}

impl fmt::Display for SinkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.kind.as_str(), self.message)
    }
}

impl std::error::Error for SinkError {}

impl From<std::io::Error> for SinkError {
    fn from(error: std::io::Error) -> Self {
        Self::io(SinkErrorKind::Io, error)
    }
}

/// One destination writer.
pub trait MirrorSink: Send + Sync {
    fn write(&self, record: &MirrorRecord) -> Result<(), SinkError>;
    fn flush(&self) -> Result<(), SinkError> {
        Ok(())
    }
    fn health(&self) -> SinkHealth;
    fn kind(&self) -> SinkKind;
}

/// Creates sinks during `apply`. A failure rejects the whole snapshot before it is swapped in.
pub trait MirrorSinkFactory: Send + Sync {
    fn create(
        &self,
        policy: &MirrorPolicy,
        destination: &MirrorDestination,
        config: &MirrorEngineConfig,
    ) -> Result<Arc<dyn MirrorSink>, SinkError>;
}

/// Production factory: managed archive or an approved local collector.
#[derive(Clone)]
pub struct GuardSinkFactory {
    clock: Arc<dyn MirrorClock>,
    transport: Arc<dyn CollectorTransport>,
    secrets: Arc<dyn SecretResolver>,
}

impl GuardSinkFactory {
    pub fn new(
        clock: Arc<dyn MirrorClock>,
        transport: Arc<dyn CollectorTransport>,
        secrets: Arc<dyn SecretResolver>,
    ) -> Self {
        Self {
            clock,
            transport,
            secrets,
        }
    }
}

impl MirrorSinkFactory for GuardSinkFactory {
    fn create(
        &self,
        policy: &MirrorPolicy,
        destination: &MirrorDestination,
        config: &MirrorEngineConfig,
    ) -> Result<Arc<dyn MirrorSink>, SinkError> {
        match &destination.kind {
            MirrorDestinationKind::ManagedArchive { archive_id } => {
                let sink = ArchiveSink::new(
                    &config.archive_root,
                    archive_id,
                    policy.spec.limits,
                    config.archive,
                    Arc::clone(&self.clock),
                )?;
                Ok(Arc::new(sink))
            }
            MirrorDestinationKind::ApprovedCollector { collector_id } => {
                let approved = config
                    .local_allowlist
                    .authorize(collector_id)
                    .map_err(|error| SinkError::unsupported(error.to_string()))?;
                let sink = CollectorSink::new(
                    collector_id.clone(),
                    approved.endpoint.clone(),
                    approved.auth.clone(),
                    policy.spec.limits,
                    Arc::clone(&self.clock),
                    Arc::clone(&self.transport),
                    Arc::clone(&self.secrets),
                )?;
                Ok(Arc::new(sink))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capture::mirroring::clock::ManualClock;
    use crate::capture::mirroring::testing::TempDir;
    use hydra_domain::mirroring::{
        ApprovedCollector, ApprovedCollectorAllowlist, CollectorAuth, CollectorEndpoint,
        MirrorActor, MirrorCaptureLevel, MirrorDestination, MirrorDestinationKind,
        MirrorPolicyLimits, MirrorPolicySpec, MirrorRedaction, MirrorSelection,
    };

    fn policy(destination_id: &str) -> MirrorPolicy {
        MirrorPolicy::new(
            "p1",
            MirrorPolicySpec {
                name: "diag".into(),
                enabled: true,
                selection: MirrorSelection {
                    service_ids: vec!["svc".into()],
                    directions: vec![hydra_domain::capture::CaptureDirection::ClientToServer],
                    transport: None,
                    local_ports: vec![],
                    remote_ports: vec![],
                },
                capture_level: MirrorCaptureLevel::MetadataOnly,
                redaction: MirrorRedaction::MetadataOnly,
                destination_id: destination_id.into(),
                limits: MirrorPolicyLimits::default(),
            },
            MirrorActor::user("alice"),
            1,
        )
    }

    fn config(root: &std::path::Path) -> MirrorEngineConfig {
        let mut config = MirrorEngineConfig::new(root);
        config.local_allowlist = ApprovedCollectorAllowlist::default();
        config
    }

    #[test]
    fn factory_creates_a_managed_archive_sink() {
        let temp = TempDir::new();
        let config = config(temp.path());
        let factory = GuardSinkFactory::new(
            Arc::new(ManualClock::new(1)),
            Arc::new(collector::StdCollectorTransport),
            Arc::new(secret::UnavailableSecrets),
        );
        let destination = MirrorDestination {
            id: "d1".into(),
            name: "archive".into(),
            kind: MirrorDestinationKind::ManagedArchive {
                archive_id: "6f1c2d3e-4a5b-4c6d-8e7f-9012345678ab".into(),
            },
            enabled: true,
            credential_ref: None,
            owner: MirrorActor::user("alice"),
            created_at_ms: 1,
            updated_at_ms: 1,
        };
        let sink = factory
            .create(&policy("d1"), &destination, &config)
            .unwrap();
        assert_eq!(sink.kind(), SinkKind::Archive);
    }

    #[test]
    fn factory_rejects_an_unapproved_collector() {
        let temp = TempDir::new();
        let config = config(temp.path());
        let factory = GuardSinkFactory::new(
            Arc::new(ManualClock::new(1)),
            Arc::new(collector::StdCollectorTransport),
            Arc::new(secret::UnavailableSecrets),
        );
        let destination = MirrorDestination {
            id: "d1".into(),
            name: "collector".into(),
            kind: MirrorDestinationKind::ApprovedCollector {
                collector_id: "missing".into(),
            },
            enabled: true,
            credential_ref: None,
            owner: MirrorActor::user("alice"),
            created_at_ms: 1,
            updated_at_ms: 1,
        };
        assert!(
            factory
                .create(&policy("d1"), &destination, &config)
                .is_err()
        );
    }

    #[test]
    fn factory_creates_a_local_collector_sink() {
        let temp = TempDir::new();
        let mut config = config(temp.path());
        config.local_allowlist = ApprovedCollectorAllowlist {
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
        };
        let factory = GuardSinkFactory::new(
            Arc::new(ManualClock::new(1)),
            Arc::new(collector::StdCollectorTransport),
            Arc::new(secret::UnavailableSecrets),
        );
        let destination = MirrorDestination {
            id: "d1".into(),
            name: "collector".into(),
            kind: MirrorDestinationKind::ApprovedCollector {
                collector_id: "local".into(),
            },
            enabled: true,
            credential_ref: None,
            owner: MirrorActor::user("alice"),
            created_at_ms: 1,
            updated_at_ms: 1,
        };
        let sink = factory
            .create(&policy("d1"), &destination, &config)
            .unwrap();
        assert_eq!(sink.kind(), SinkKind::Collector);
    }
}
