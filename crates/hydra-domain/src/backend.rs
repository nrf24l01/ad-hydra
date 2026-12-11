//! Typed backend model for a service.
//!
//! A service is either served by the existing buffered `hydra-proxy` or observed/enforced by the
//! optional `hydra-guard` data plane. `backend_kind` is deliberately separate from
//! `inspection_mode`: a kind is *where* the traffic is handled, a mode is *what guarantee* is
//! claimed, and the two are validated independently.
//!
//! Compatibility contract (milestone M1):
//!
//! * A service document written before this model existed has no `backend` key, has both proxy
//!   endpoints, and must deserialize to `BackendKind::Proxy` and serialize back unchanged.
//! * A Guard service must never need a meaningless listener or upstream address, so the proxy
//!   endpoints are optional at this level and required by proxy validation.
//! * An unsupported combination is a structured error, never a silent downgrade.

use crate::Transport;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};

/// Where a service's traffic is handled.
#[derive(
    Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq, Hash, PartialOrd, Ord,
)]
#[serde(rename_all = "snake_case")]
pub enum BackendKind {
    /// Existing buffered `hydra-proxy` relay.
    #[default]
    Proxy,
    /// Optional `hydra-guard` kernel-backed observation/enforcement plane.
    Guard,
}

impl BackendKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Proxy => "proxy",
            Self::Guard => "guard",
        }
    }
}

/// What guarantee a backend claims for a service.
///
/// `StrictResponse` exists so the wire can carry the operator's intent and be rejected explicitly;
/// it is not an implemented capability (see [`Capability::for_backend`]).
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum InspectionMode {
    /// Observe and report; no intentional enforcement.
    Observe,
    /// Report hypothetical verdicts; no intentional block.
    Shadow,
    /// Synchronous enforcement of supported packet/network predicates.
    Fast,
    /// Held-response suppression. **Unavailable**: no scope has passed the acceptance gates.
    StrictResponse,
    /// Synchronous NFQUEUE packet INLINE enforcement inside hydra-guard.
    /// Packet/datagram scopes only; never claims first-response prevention.
    Inline,
}

impl InspectionMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Observe => "observe",
            Self::Shadow => "shadow",
            Self::Fast => "fast",
            Self::StrictResponse => "strict_response",
            Self::Inline => "inline",
        }
    }

    /// Whether this mode may be offered to an operator today.
    pub fn is_available(self) -> bool {
        !matches!(self, Self::StrictResponse)
    }
}

/// Configured behaviour when the data plane cannot honour the service.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum UnavailablePolicy {
    /// Keep the original service reachable (observation is best effort).
    #[default]
    Allow,
    /// Refuse rather than silently run without the requested inspection.
    Deny,
}

/// What a backend can actually do. Capabilities are asserted per service/backend/action tuple, so
/// a backend string alone is never treated as proof that an action is enforceable.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Capability {
    /// Address/port/transport metadata predicates.
    PacketMetadata,
    /// A literal check confined to bytes of the current packet.
    PacketLocalLiteral,
    /// Arbitrary regex over a reconstructed stream (never synchronous on Guard).
    StreamRegex,
    /// Isolated Python/WASM request checker (never runs in the kernel).
    PythonChecker,
    /// Synthetic HTTP status response.
    SyntheticHttpStatus,
    /// Diagnostic tag/alert emission.
    DiagnosticTag,
    /// Capture completeness reporting (`complete_for_scope`/`partial`/`gap`/`opaque`/`unknown`).
    CaptureCompleteness,
    /// Enforcement that happens on the packet path for the current packet.
    SynchronousEnforcement,
    /// Buffered enforcement where full framing is available (the proxy's existing behaviour).
    BufferedEnforcement,
    /// Response-byte suppression before the check completes.
    ResponseSuppression,
}

impl Capability {
    /// The capability set for a backend and mode.
    ///
    /// This is the single source of truth used by Core validation and by the UI badge. It must
    /// never claim more than the data plane can honour: `strict_response` advertises no
    /// [`Capability::ResponseSuppression`] because the acceptance gates have not passed.
    pub fn for_backend(kind: BackendKind, mode: Option<InspectionMode>) -> &'static [Capability] {
        const PROXY: &[Capability] = &[
            Capability::PacketMetadata,
            Capability::StreamRegex,
            Capability::PythonChecker,
            Capability::SyntheticHttpStatus,
            Capability::DiagnosticTag,
            Capability::CaptureCompleteness,
            Capability::BufferedEnforcement,
        ];
        // Observation evaluates captured content (including regex) but never enforces, so it
        // advertises the evaluation capability and not an enforcement one.
        const GUARD_OBSERVE: &[Capability] = &[
            Capability::PacketMetadata,
            Capability::StreamRegex,
            Capability::DiagnosticTag,
            Capability::CaptureCompleteness,
        ];
        const GUARD_SHADOW: &[Capability] = &[
            Capability::PacketMetadata,
            Capability::PacketLocalLiteral,
            Capability::StreamRegex,
            Capability::DiagnosticTag,
            Capability::CaptureCompleteness,
        ];
        const GUARD_FAST: &[Capability] = &[
            Capability::PacketMetadata,
            Capability::PacketLocalLiteral,
            Capability::DiagnosticTag,
            Capability::CaptureCompleteness,
            Capability::SynchronousEnforcement,
        ];
        // Packet INLINE holds each queued packet in userspace before release:
        // byte regex on packet payload/datagram scopes plus synchronous
        // packet-level enforcement. Stream/message guarantees are absent.
        const GUARD_INLINE: &[Capability] = &[
            Capability::PacketMetadata,
            Capability::PacketLocalLiteral,
            Capability::StreamRegex,
            Capability::DiagnosticTag,
            Capability::CaptureCompleteness,
            Capability::SynchronousEnforcement,
        ];
        match (kind, mode) {
            (BackendKind::Proxy, _) => PROXY,
            (BackendKind::Guard, Some(InspectionMode::Observe)) => GUARD_OBSERVE,
            (BackendKind::Guard, Some(InspectionMode::Shadow)) => GUARD_SHADOW,
            (BackendKind::Guard, Some(InspectionMode::Fast)) => GUARD_FAST,
            (BackendKind::Guard, Some(InspectionMode::Inline)) => GUARD_INLINE,
            // STRICT_RESPONSE is intentionally identical to observation: it suppresses nothing
            // until the first-response/persistent-session/fault gates actually pass.
            (BackendKind::Guard, Some(InspectionMode::StrictResponse)) => GUARD_OBSERVE,
            // A guard service without an explicit mode is invalid at validation time; report the
            // weakest truthful set rather than guessing a stronger one.
            (BackendKind::Guard, None) => GUARD_OBSERVE,
        }
    }
}

/// Bounds for one Guard service. Chosen to keep kernel map and attachment state bounded; they are
/// validation limits, not measured performance claims.
pub const MAX_GUARD_INTERFACES: usize = 8;
pub const MAX_GUARD_LOCAL_ADDRESSES: usize = 16;
pub const MAX_GUARD_SERVICE_PORTS: usize = 32;
/// `IFNAMSIZ` is 16 including the terminating NUL.
pub const MAX_INTERFACE_NAME_BYTES: usize = 15;

/// Guard-specific configuration. A Guard service declares the interface it observes and the local
/// address/port scope on it; it has no listener or upstream to move.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GuardBackend {
    /// Interfaces the service is attached to. Never a wildcard.
    pub interfaces: Vec<String>,
    /// Local addresses that identify this service on those interfaces.
    pub local_addresses: Vec<IpAddr>,
    /// Local service ports in scope.
    pub service_ports: Vec<u16>,
    /// Requested guarantee. Must be explicit; there is no implicit default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inspection_mode: Option<InspectionMode>,
    #[serde(default)]
    pub on_unavailable: UnavailablePolicy,
}

impl GuardBackend {
    /// Both transports are supported for observation; per-mode framing limits are separate.
    pub fn transport_ok(&self, transport: Transport) -> bool {
        matches!(transport, Transport::Tcp | Transport::Udp)
    }

    fn validate(&self) -> Result<(), String> {
        if self.interfaces.is_empty() || self.interfaces.len() > MAX_GUARD_INTERFACES {
            return Err(format!(
                "guard backend needs 1..={MAX_GUARD_INTERFACES} interfaces"
            ));
        }
        for interface in &self.interfaces {
            if interface.is_empty()
                || interface.len() > MAX_INTERFACE_NAME_BYTES
                || interface.contains('/')
                || interface.chars().any(char::is_whitespace)
            {
                return Err(format!("invalid guard interface name {interface:?}"));
            }
        }
        if self.local_addresses.is_empty() || self.local_addresses.len() > MAX_GUARD_LOCAL_ADDRESSES
        {
            return Err(format!(
                "guard backend needs 1..={MAX_GUARD_LOCAL_ADDRESSES} local addresses"
            ));
        }
        for address in &self.local_addresses {
            // A Guard scope names concrete local addresses. A wildcard or multicast address would
            // claim every host or a group, which is exactly the wildcard interception this model
            // forbids; the proxy path rejects the same shapes for an upstream.
            if address.is_unspecified() || address.is_multicast() {
                return Err(format!(
                    "invalid guard local address {address}: a concrete unicast address is required"
                ));
            }
        }
        if self.service_ports.is_empty() || self.service_ports.len() > MAX_GUARD_SERVICE_PORTS {
            return Err(format!(
                "guard backend needs 1..={MAX_GUARD_SERVICE_PORTS} service ports"
            ));
        }
        if self.service_ports.contains(&0) {
            return Err("guard service ports must be 1..=65535".into());
        }
        let mode = self
            .inspection_mode
            .ok_or("guard backend requires an explicit inspection_mode")?;
        if !mode.is_available() {
            return Err(format!(
                "inspection_mode {} is unavailable: response suppression has not passed its \
                 first-response, persistent-session and fault acceptance gates",
                mode.as_str()
            ));
        }
        Ok(())
    }
}

/// The discriminated backend configuration of one service.
///
/// Serialized internally tagged by `kind`. A proxy backend with no extra settings is skipped on
/// serialization so pre-existing service documents keep their exact field set.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Backend {
    Proxy {
        /// The proxy has no inspection modes; a requested Guard mode here is an error.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        inspection_mode: Option<InspectionMode>,
    },
    Guard(GuardBackend),
}

impl Default for Backend {
    fn default() -> Self {
        Self::Proxy {
            inspection_mode: None,
        }
    }
}

impl Backend {
    pub fn kind(&self) -> BackendKind {
        match self {
            Self::Proxy { .. } => BackendKind::Proxy,
            Self::Guard(_) => BackendKind::Guard,
        }
    }

    /// True when this backend adds nothing to the legacy proxy document.
    pub fn is_plain_proxy(&self) -> bool {
        matches!(
            self,
            Self::Proxy {
                inspection_mode: None
            }
        )
    }

    pub fn guard(&self) -> Option<&GuardBackend> {
        match self {
            Self::Guard(guard) => Some(guard),
            Self::Proxy { .. } => None,
        }
    }

    pub fn inspection_mode(&self) -> Option<InspectionMode> {
        match self {
            Self::Proxy { inspection_mode } => *inspection_mode,
            Self::Guard(guard) => guard.inspection_mode,
        }
    }

    pub fn capabilities(&self) -> &'static [Capability] {
        Capability::for_backend(self.kind(), self.inspection_mode())
    }

    /// Validate this backend on its own. The enclosing service validation adds the rules that
    /// depend on the other fields (endpoints, TLS, forwarding, protection).
    pub fn validate(&self) -> Result<(), String> {
        match self {
            Self::Proxy { inspection_mode } => {
                if let Some(mode) = inspection_mode {
                    return Err(format!(
                        "proxy backend does not support inspection_mode {}; buffered enforcement \
                         is its only mode",
                        mode.as_str()
                    ));
                }
                Ok(())
            }
            Self::Guard(guard) => guard.validate(),
        }
    }
}

/// The proxy endpoints of a service, if it has any.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProxyEndpoints {
    pub listen: SocketAddr,
    pub upstream: SocketAddr,
}

impl ProxyEndpoints {
    pub fn from_optional(listen: Option<SocketAddr>, upstream: Option<SocketAddr>) -> Option<Self> {
        Some(Self {
            listen: listen?,
            upstream: upstream?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_proxy_backend_is_skipped_and_guard_is_not() {
        assert!(Backend::default().is_plain_proxy());
        assert!(
            !Backend::Guard(GuardBackend {
                interfaces: vec!["lab0".into()],
                local_addresses: vec!["192.0.2.10".parse().unwrap()],
                service_ports: vec![8080],
                inspection_mode: Some(InspectionMode::Observe),
                on_unavailable: UnavailablePolicy::Allow,
            })
            .is_plain_proxy()
        );
    }

    #[test]
    fn strict_response_is_never_advertised() {
        assert!(!InspectionMode::StrictResponse.is_available());
        assert!(
            !Capability::for_backend(BackendKind::Guard, Some(InspectionMode::StrictResponse))
                .contains(&Capability::ResponseSuppression)
        );
    }

    #[test]
    fn unavailable_policy_defaults_to_allow() {
        let guard: GuardBackend = serde_json::from_value(serde_json::json!({
            "interfaces": ["lab0"],
            "local_addresses": ["192.0.2.10"],
            "service_ports": [8080],
            "inspection_mode": "observe"
        }))
        .unwrap();
        assert_eq!(guard.on_unavailable, UnavailablePolicy::Allow);
    }
}
