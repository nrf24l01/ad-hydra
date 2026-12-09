//! Guard-local mirror trust configuration.
//!
//! The mirror engine revalidates every Core snapshot against **this** allowlist.
//! It is operator-owned (checked-in example + deployed config), never a request
//! body, so user input can never declare itself approved. A Core snapshot can
//! narrow what is here but never widen it.
//!
//! The collector entries reuse the shared `hydra_domain::mirroring` types, so
//! there is one definition of endpoint/auth validation rather than a second
//! parallel model. No secrets appear here: credentials are opaque `env:NAME`
//! references resolved by an injected resolver.

use anyhow::ensure;
use hydra_domain::mirroring::{
    ApprovedCollector, ApprovedCollectorAllowlist, CollectorEndpoint, MirrorSnapshot,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::path::PathBuf;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct MirrorTrustConfig {
    /// Explicit operator opt-in for the unauthenticated lab loopback collector.
    pub lab_mode: bool,
    /// Operator-approved collectors. A snapshot may reference these ids but can
    /// never add an entry.
    pub collectors: Vec<ApprovedCollector>,
    /// Managed archive root; must be absolute. The archive sink creates it 0700
    /// and writes only UUID-named files 0600.
    pub archive_root: PathBuf,
    /// Independent worker bound for the engine.
    pub workers: usize,
    /// Source service endpoints a collector must not be. The engine also checks
    /// the observed service endpoints passed at startup; this is the explicit
    /// operator list.
    pub opposing: Vec<SocketAddr>,
}

impl Default for MirrorTrustConfig {
    fn default() -> Self {
        Self {
            lab_mode: false,
            collectors: Vec::new(),
            archive_root: PathBuf::from("/var/lib/hydra/guard/mirror"),
            workers: 2,
            opposing: Vec::new(),
        }
    }
}

impl MirrorTrustConfig {
    pub fn validate(&self) -> anyhow::Result<()> {
        ensure!(
            (1..=8).contains(&self.workers),
            "mirror workers must be 1..=8"
        );
        ensure!(
            self.archive_root.is_absolute(),
            "mirror archive_root must be absolute"
        );
        ensure!(
            self.collectors.len() <= 32,
            "at most 32 approved collectors are allowed"
        );
        let mut ids = BTreeSet::new();
        for collector in &self.collectors {
            ensure!(
                !collector.collector_id.is_empty() && collector.collector_id.len() <= 128,
                "collector id must be 1..=128 bytes"
            );
            ensure!(
                ids.insert(collector.collector_id.clone()),
                "duplicate collector id {}",
                collector.collector_id
            );
            // A lab-only collector must be explicitly enabled as lab mode; a
            // Unix collector must never be unauthenticated.
            match (&collector.endpoint, &collector.auth) {
                (CollectorEndpoint::Tcp { .. }, _) if !self.lab_mode => {
                    return Err(anyhow::anyhow!(
                        "collector {} uses TCP; only explicit lab mode is supported for TCP",
                        collector.collector_id
                    ));
                }
                (
                    CollectorEndpoint::Unix { .. },
                    hydra_domain::mirroring::CollectorAuth::LabNoAuth,
                ) => {
                    return Err(anyhow::anyhow!(
                        "collector {} is a Unix socket and must not use lab_no_auth",
                        collector.collector_id
                    ));
                }
                _ => {}
            }
            if let CollectorEndpoint::Tcp { address } = &collector.endpoint {
                ensure!(
                    address.ip().is_loopback(),
                    "lab TCP collector {} must be loopback",
                    collector.collector_id
                );
                ensure!(
                    self.opposing.iter().all(|opposing| opposing != address),
                    "lab TCP collector {} is an observed service endpoint",
                    collector.collector_id
                );
            }
        }
        // Let the shared model own endpoint/auth/credential validation; a local
        // duplicate would be a second source of truth.
        let allowlist = self.allowlist()?;
        allowlist.validate().map_err(|error| {
            anyhow::anyhow!(
                "mirror allowlist is invalid ({}): {}",
                error.code.as_str(),
                error.message
            )
        })?;
        Ok(())
    }

    /// The trusted allowlist the engine revalidates snapshots against.
    pub fn allowlist(&self) -> anyhow::Result<ApprovedCollectorAllowlist> {
        Ok(ApprovedCollectorAllowlist {
            lab_mode: self.lab_mode,
            collectors: self.collectors.clone(),
        })
    }

    /// TCP collector addresses Guard owns. Observations of these tuples are
    /// labelled `Mirrored` so the engine's recursion guard drops them.
    pub fn collector_addresses(&self) -> Vec<SocketAddr> {
        self.collectors
            .iter()
            .filter(|collector| collector.enabled)
            .filter_map(|collector| match &collector.endpoint {
                CollectorEndpoint::Tcp { address } => Some(*address),
                CollectorEndpoint::Unix { .. } => None,
            })
            .collect()
    }

    /// Revalidate one Core snapshot against this local trust configuration and
    /// the observed service endpoints.
    pub fn validate_snapshot(
        &self,
        snapshot: &MirrorSnapshot,
        opposing: &[SocketAddr],
    ) -> Result<(), hydra_domain::mirroring::MirrorValidationError> {
        let allowlist = ApprovedCollectorAllowlist {
            lab_mode: self.lab_mode,
            collectors: self.collectors.clone(),
        };
        snapshot.validate_against(&allowlist, opposing)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hydra_domain::mirroring::{CollectorAuth, CollectorEndpoint};

    fn unix(id: &str) -> ApprovedCollector {
        ApprovedCollector {
            collector_id: id.into(),
            endpoint: CollectorEndpoint::Unix {
                path: "/run/hydra-guard/collector.sock".into(),
            },
            auth: CollectorAuth::UnixLocalSocket {
                expected_uid: Some(995),
            },
            enabled: true,
        }
    }

    fn base() -> MirrorTrustConfig {
        MirrorTrustConfig {
            archive_root: "/var/lib/hydra/guard/mirror".into(),
            workers: 2,
            ..MirrorTrustConfig::default()
        }
    }

    #[test]
    fn a_unix_allowlist_builds_the_trusted_type() {
        let config = MirrorTrustConfig {
            collectors: vec![unix("local")],
            ..base()
        };
        config.validate().unwrap();
        let allowlist = config.allowlist().unwrap();
        assert_eq!(allowlist.collectors.len(), 1);
        assert_eq!(allowlist.collectors[0].collector_id, "local");
        assert!(!allowlist.lab_mode);
    }

    #[test]
    fn lab_tcp_requires_explicit_lab_mode_and_loopback() {
        let collector = ApprovedCollector {
            collector_id: "lab".into(),
            endpoint: CollectorEndpoint::Tcp {
                address: "127.0.0.1:9000".parse().unwrap(),
            },
            auth: CollectorAuth::LabNoAuth,
            enabled: true,
        };
        let without_mode = MirrorTrustConfig {
            collectors: vec![collector.clone()],
            ..base()
        };
        assert!(without_mode.validate().is_err());
        let with_mode = MirrorTrustConfig {
            lab_mode: true,
            collectors: vec![collector.clone()],
            ..base()
        };
        assert!(with_mode.validate().is_ok());
        let remote = ApprovedCollector {
            endpoint: CollectorEndpoint::Tcp {
                address: "203.0.113.10:9000".parse().unwrap(),
            },
            ..collector
        };
        let remote_config = MirrorTrustConfig {
            lab_mode: true,
            collectors: vec![remote],
            ..base()
        };
        assert!(remote_config.validate().is_err());
    }

    #[test]
    fn an_opposing_service_endpoint_is_refused() {
        let collector = ApprovedCollector {
            collector_id: "lab".into(),
            endpoint: CollectorEndpoint::Tcp {
                address: "127.0.0.1:9000".parse().unwrap(),
            },
            auth: CollectorAuth::LabNoAuth,
            enabled: true,
        };
        let config = MirrorTrustConfig {
            lab_mode: true,
            collectors: vec![collector],
            opposing: vec!["127.0.0.1:9000".parse().unwrap()],
            ..base()
        };
        assert!(config.validate().is_err());
    }

    #[test]
    fn a_unix_collector_requires_an_explicit_owner_uid() {
        // The shared domain validator owns this rule: a Unix collector must
        // declare its approved peer uid, so an absent uid is refused at config
        // load rather than producing an ambiguous trust boundary at apply time.
        let mut collector = unix("local");
        collector.auth = CollectorAuth::UnixLocalSocket { expected_uid: None };
        let config = MirrorTrustConfig {
            collectors: vec![collector],
            ..base()
        };
        let error = config.validate().unwrap_err().to_string();
        assert!(
            error.contains("collector_auth_required") || error.contains("uid"),
            "{error}"
        );
    }

    #[test]
    fn a_unix_collector_cannot_use_lab_no_auth() {
        let mut collector = unix("local");
        collector.auth = CollectorAuth::LabNoAuth;
        let config = MirrorTrustConfig {
            collectors: vec![collector],
            ..base()
        };
        assert!(config.validate().is_err());
    }

    #[test]
    fn duplicate_ids_and_relative_archive_root_are_refused() {
        let config = MirrorTrustConfig {
            collectors: vec![unix("same"), unix("same")],
            ..base()
        };
        assert!(config.validate().is_err());
        let config = MirrorTrustConfig {
            archive_root: "relative/mirror".into(),
            ..base()
        };
        assert!(config.validate().is_err());
    }

    #[test]
    fn collector_addresses_only_include_enabled_tcp_collectors() {
        let config = MirrorTrustConfig {
            lab_mode: true,
            collectors: vec![
                unix("local"),
                ApprovedCollector {
                    collector_id: "lab".into(),
                    endpoint: CollectorEndpoint::Tcp {
                        address: "127.0.0.1:9100".parse().unwrap(),
                    },
                    auth: CollectorAuth::LabNoAuth,
                    enabled: true,
                },
            ],
            ..base()
        };
        assert_eq!(
            config.collector_addresses(),
            vec!["127.0.0.1:9100".parse::<SocketAddr>().unwrap()]
        );
    }
}
