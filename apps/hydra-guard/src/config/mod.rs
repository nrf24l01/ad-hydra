//! Guard configuration: load, validate and translate into a supported scope.
//!
//! The Guard config is deliberately narrower than the Proxy config. It has no
//! listener/upstream/TLS fields because Guard observes a service in place, and
//! it has no plugin/checker/forwarding settings because those are not part of
//! the OBSERVE slice. Unknown keys are rejected so a typo cannot silently
//! change what is observed.

pub mod mirror;
pub mod scope;

/// Guard's `[relay]` settings (DECISIONS067): the unprivileged redirect-port
/// range its relay listeners bind. Guard never binds a service port; it binds
/// a high redirect port and an owned nftables table redirects the service's
/// interface + port (+ address) there.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct RelayConfig {
    /// Lowest redirect port Guard may bind. Unprivileged (≥1024) by default.
    pub redirect_port_min: u16,
    /// Highest redirect port Guard may bind.
    pub redirect_port_max: u16,
}

/// The compiled default redirect-port range: high, unprivileged and far from
/// typical service ports.
pub const DEFAULT_REDIRECT_PORT_MIN: u16 = 20000;
pub const DEFAULT_REDIRECT_PORT_MAX: u16 = 29999;

impl Default for RelayConfig {
    fn default() -> Self {
        Self {
            redirect_port_min: DEFAULT_REDIRECT_PORT_MIN,
            redirect_port_max: DEFAULT_REDIRECT_PORT_MAX,
        }
    }
}

impl RelayConfig {
    pub fn validate(&self) -> anyhow::Result<()> {
        ensure!(
            (1024..=65535).contains(&self.redirect_port_min)
                && (1024..=65535).contains(&self.redirect_port_max),
            "[relay].redirect_port_* must be unprivileged ports 1024..=65535"
        );
        ensure!(
            self.redirect_port_min <= self.redirect_port_max,
            "[relay].redirect_port_min must not exceed redirect_port_max"
        );
        Ok(())
    }
}

use crate::flows::Limits as FlowLimits;
use anyhow::{Context, ensure};
use hydra_domain::ServiceSnapshot;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const DEFAULT_SOCKET: &str = "/run/hydra-guard/guard.sock";
pub const DEFAULT_STATE_FILE: &str = "/var/lib/hydra/guard/last-good.json";
pub const DEFAULT_SPOOL_PATH: &str = "/var/lib/hydra/guard/spool";
pub const MAX_CONFIG_BYTES: u64 = 256 * 1024;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct CaptureConfig {
    /// Capture is Guard's primary function; the compiled default is on. A
    /// missing kernel or spool is reported as an explicit unavailable state,
    /// never as a fake applied snapshot.
    pub enabled: bool,
    pub spool_path: PathBuf,
    pub spool_quota_bytes: u64,
    /// Bounded byte budget of the in-memory raw-preview history. The store is
    /// memory-only; there is no on-disk history root.
    pub history_bytes: u64,
    pub history_ttl_ms: u64,
    /// Maximum retained/served prefix. The kernel ABI v3 window covers the
    /// whole packet (65 536); this bounds what Guard keeps and advertises to
    /// Core (64..=65536). Lowering it is an operator decision, never a default.
    pub preview_bytes: u32,
    pub max_flows: usize,
    pub tcp_idle_ms: u64,
    pub udp_idle_ms: u64,
    pub out_of_order_segments: usize,
    pub reassembly_window_bytes: u32,
    pub global_pending_bytes: usize,
    /// Per-direction sliding window over the contiguous captured TCP stream,
    /// emitted as derived `stream_window` message events for cross-segment
    /// content inspection. `0` disables window events. Bounded by the flow
    /// table (`MAX_STREAM_WINDOW_BYTES`, 16 KiB).
    pub stream_window_bytes: u32,
    /// Python checker pool for `filter_type: python` rules. Default off: a
    /// python rule then evaluates to Unknown (counted), never silently
    /// skipped. Programs resolve to `<program_root>/<rule_id>.py`.
    #[serde(default)]
    pub python: PythonPoolSettings,
    /// Bounded sample read served to Core for the Streams body view.
    ///
    /// Deprecated compatibility field: accepted and validated so existing
    /// `guard.toml` files keep parsing, but body reads are no longer bounded
    /// by it — reads page the whole retained prefix (offset/limit pages of at
    /// most 32 KiB, `hydra_wire::DIAGNOSTICS_BODY_CHUNK`).
    #[serde(default = "default_sample_max_bytes")]
    sample_max_bytes: u32,
}

fn default_sample_max_bytes() -> u32 {
    4096
}

/// Settings for the Guard-local Python checker pool
/// (`crates/hydra-request-checkers` workers, ≤2 concurrent, 20 ms default
/// deadline). `program_root` empty disables the pool; python rules then
/// evaluate to Unknown (counted per rule), never silently.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct PythonPoolSettings {
    /// Private Guard-owned directory holding `<rule_id>.py` programs. Empty
    /// (default) disables python-rule execution.
    pub program_root: PathBuf,
    /// Per-check deadline in milliseconds.
    pub deadline_ms: u64,
}

impl Default for PythonPoolSettings {
    fn default() -> Self {
        Self {
            program_root: PathBuf::new(),
            deadline_ms: crate::inspection::python::DEFAULT_DEADLINE_MS,
        }
    }
}

impl PythonPoolSettings {
    pub fn enabled(&self) -> bool {
        !self.program_root.as_os_str().is_empty()
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        ensure!(
            (1..=1000).contains(&self.deadline_ms),
            "capture.python.deadline_ms must be 1..=1000"
        );
        Ok(())
    }
}

impl Default for CaptureConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            spool_path: PathBuf::from(DEFAULT_SPOOL_PATH),
            spool_quota_bytes: 64 * 1024 * 1024,
            history_bytes: 32 * 1024 * 1024,
            history_ttl_ms: 3_600_000,
            preview_bytes: crate::capture::MAX_PREVIEW_BYTES as u32,
            max_flows: 256,
            tcp_idle_ms: 300_000,
            udp_idle_ms: 30_000,
            out_of_order_segments: 32,
            reassembly_window_bytes: 64 * 1024,
            global_pending_bytes: 4 * 1024 * 1024,
            stream_window_bytes: 4096,
            python: PythonPoolSettings::default(),
            sample_max_bytes: 4096,
        }
    }
}

impl CaptureConfig {
    pub fn flow_limits(&self) -> FlowLimits {
        FlowLimits {
            max_flows: self.max_flows,
            tcp_idle_ns: self.tcp_idle_ms.saturating_mul(1_000_000),
            udp_idle_ns: self.udp_idle_ms.saturating_mul(1_000_000),
            out_of_order_segments: self.out_of_order_segments,
            reassembly_window: self.reassembly_window_bytes,
            global_pending_bytes: self.global_pending_bytes,
            stream_window_bytes: self.stream_window_bytes,
        }
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        ensure!(!self.spool_path.as_os_str().is_empty(), "spool path empty");
        self.python.validate()?;
        ensure!(
            (8 * 1024 * 1024..=512 * 1024 * 1024).contains(&self.spool_quota_bytes),
            "spool_quota_bytes must be 8 MiB..512 MiB"
        );
        ensure!(
            (1024 * 1024..=256 * 1024 * 1024).contains(&self.history_bytes),
            "history_bytes must be 1 MiB..256 MiB"
        );
        ensure!(
            (1000..=24 * 60 * 60 * 1000).contains(&self.history_ttl_ms),
            "history_ttl_ms must be 1 s..24 h"
        );
        ensure!(
            (64..=crate::capture::MAX_PREVIEW_BYTES as u32).contains(&self.preview_bytes),
            "preview_bytes must be 64..={}",
            crate::capture::MAX_PREVIEW_BYTES
        );
        ensure!(
            self.stream_window_bytes <= crate::flows::table::MAX_STREAM_WINDOW_BYTES,
            "stream_window_bytes must be 0..={} (0 disables the window)",
            crate::flows::table::MAX_STREAM_WINDOW_BYTES
        );
        ensure!(
            (1..=4096).contains(&self.sample_max_bytes),
            "sample_max_bytes must be 1..4096"
        );
        self.flow_limits().validate().map_err(anyhow::Error::msg)?;
        Ok(())
    }
}

/// NFQUEUE INLINE packet enforcement configuration. Every bound here is a
/// validation limit, not a measured performance claim. The real nft/netlink
/// backend only exists in builds with the `inline` feature.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct InlineConfig {
    pub enabled: bool,
    /// First NFQUEUE number used; each queue consumes one number.
    pub queue_start: u16,
    /// Kernel queue length applied to every queue (bounded, never unbounded).
    pub queue_len_default: u32,
    /// Upper bound for a configured queue length.
    pub queue_len_max: u32,
    /// Per-queue payload copy range in bytes (bounded by the nfq u16 copy range).
    pub copy_range_bytes: u32,
    /// Total payload bytes a single admitted packet may occupy (per-packet
    /// bound). Cross-packet bounding is the kernel queue length.
    pub payload_budget_bytes: u64,
}

impl Default for InlineConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            queue_start: 100,
            queue_len_default: 128,
            queue_len_max: 256,
            copy_range_bytes: u16::MAX.into(),
            // At most one NFQUEUE copy (<=65535 bytes) ever reaches userspace;
            // a bigger budget could never fire (audit #27). 64 KiB keeps the
            // bound real and reachable.
            payload_budget_bytes: 64 * 1024,
        }
    }
}

impl InlineConfig {
    pub fn validate(&self) -> anyhow::Result<()> {
        ensure!(
            self.queue_start <= 65534,
            "inline.queue_start must be <= 65534"
        );
        ensure!(
            (1..=self.queue_len_max).contains(&self.queue_len_default) && self.queue_len_max <= 256,
            "inline.queue_len_default must be 1..=queue_len_max and queue_len_max <= 256"
        );
        ensure!(
            (512..=65535).contains(&self.copy_range_bytes),
            "inline.copy_range_bytes must be 512..=65535"
        );
        ensure!(
            (64 * 1024..=4 * 1024 * 1024).contains(&self.payload_budget_bytes),
            "inline.payload_budget_bytes must be 64 KiB..4 MiB"
        );
        Ok(())
    }
}

/// Diagnostic mirroring. Default off; enabling it never changes service or
/// filter state and never forwards traffic. The engine itself (queues, workers,
/// collector connections, archive bytes) is owned by the mirror peer.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct MirrorConfig {
    pub enabled: bool,
    /// Managed archive root for the optional bounded local archive sink.
    pub archive_root: PathBuf,
    /// Workers writing mirror records. Bounded by the engine.
    pub workers: usize,
}

impl Default for MirrorConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            archive_root: PathBuf::from("/var/lib/hydra/guard/mirror"),
            workers: 2,
        }
    }
}

impl MirrorConfig {
    fn validate(&self) -> anyhow::Result<()> {
        ensure!(
            (1..=8).contains(&self.workers),
            "mirror workers must be 1..=8"
        );
        if self.enabled {
            ensure!(
                !self.archive_root.as_os_str().is_empty(),
                "mirror archive_root must not be empty when mirroring is enabled"
            );
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct KernelConfig {
    /// Optional pinned artifact identity. The build embeds the object and its
    /// sha256; an operator may require an exact match so a binary built from a
    /// different kernel source is refused instead of loaded.
    pub expected_object_sha256: Option<String>,
    /// Capture length published to the kernel `CONFIG` map at every apply, in
    /// bytes. Clamped to the ABI window (64..=65536), same range as
    /// `capture.preview_bytes`; the default is the ABI default (the whole
    /// packet).
    pub capture_bytes: u32,
}

impl Default for KernelConfig {
    fn default() -> Self {
        Self {
            expected_object_sha256: None,
            capture_bytes: hydra_ebpf_common::DEFAULT_CAPTURE_BYTES as u32,
        }
    }
}

impl KernelConfig {
    fn validate(&self) -> anyhow::Result<()> {
        if let Some(expected) = &self.expected_object_sha256 {
            ensure!(
                expected.len() == 64 && expected.chars().all(|c| c.is_ascii_hexdigit()),
                "expected_object_sha256 must be 64 hex characters"
            );
        }
        ensure!(
            (64..=crate::capture::MAX_PREVIEW_BYTES as u32).contains(&self.capture_bytes),
            "kernel capture_bytes must be 64..={}",
            crate::capture::MAX_PREVIEW_BYTES
        );
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub socket: PathBuf,
    pub socket_mode: u32,
    pub state_file: PathBuf,
    /// Core's uid allowed to connect to the Guard Unix socket. `None` means only
    /// the Guard process uid (developer/standalone mode), never a TCP fallback.
    pub allowed_core_uid: Option<u32>,
    /// Stable Guard instance identity. Generated and persisted on first start
    /// when absent; never accepted from a client.
    pub instance_id: Option<String>,
    pub capture: CaptureConfig,
    pub kernel: KernelConfig,
    pub mirror: MirrorConfig,
    /// NFQUEUE INLINE packet enforcement. Default off; enabling it requires the
    /// compiled `inline` feature and installs only the owned `hydra_inline_*`
    /// nft table. `capture` TCX programs are never modified by it.
    #[serde(default)]
    pub inline: InlineConfig,
    /// Relay redirect ports (DECISIONS067): the unprivileged high-port range
    /// Guard's relay listeners bind, with the owned `hydra_relay_*` nftables
    /// table redirecting service ports there. Guard never binds a service port.
    #[serde(default)]
    pub relay: RelayConfig,
    pub snapshot: ServiceSnapshot,
    /// Locally trusted approved-collector allowlist. Never accepted from a
    /// client; a Core snapshot is revalidated against it.
    #[serde(default)]
    pub mirror_trust: mirror::MirrorTrustConfig,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            socket: PathBuf::from(DEFAULT_SOCKET),
            socket_mode: 0o600,
            state_file: PathBuf::from(DEFAULT_STATE_FILE),
            allowed_core_uid: None,
            instance_id: None,
            capture: CaptureConfig::default(),
            kernel: KernelConfig::default(),
            mirror: MirrorConfig::default(),
            inline: InlineConfig::default(),
            relay: RelayConfig::default(),
            snapshot: ServiceSnapshot::default(),
            mirror_trust: mirror::MirrorTrustConfig::default(),
        }
    }
}

impl Config {
    /// Load a TOML or JSON config by extension. Both parse into the same typed
    /// structure; the extension is a deployment convenience, not a second
    /// schema.
    pub async fn load(path: &Path) -> anyhow::Result<Self> {
        let metadata = tokio::fs::metadata(path)
            .await
            .with_context(|| format!("stat {}", path.display()))?;
        ensure!(
            metadata.len() <= MAX_CONFIG_BYTES,
            "guard config exceeds 256 KiB"
        );
        let bytes = tokio::fs::read(path)
            .await
            .with_context(|| format!("read {}", path.display()))?;
        let config = Self::parse(path, &bytes)?;
        config.validate()?;
        Ok(config)
    }

    pub fn parse(path: &Path, bytes: &[u8]) -> anyhow::Result<Self> {
        ensure!(bytes.len() as u64 <= MAX_CONFIG_BYTES, "config too large");
        let text = std::str::from_utf8(bytes).context("config must be UTF-8")?;
        let is_toml = path
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("toml"));
        if is_toml {
            toml::from_str(text).context("invalid guard TOML config")
        } else {
            serde_json::from_str(text).context("invalid guard JSON config")
        }
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        ensure!(
            matches!(self.socket_mode, 0o600 | 0o660),
            "socket_mode must be 0600 or 0660"
        );
        ensure!(
            self.socket != self.state_file,
            "socket and state path must differ"
        );
        ensure!(!self.socket.as_os_str().is_empty(), "socket path empty");
        ensure!(!self.state_file.as_os_str().is_empty(), "state path empty");
        if let Some(instance) = &self.instance_id {
            ensure!(
                !instance.is_empty() && instance.len() <= 128,
                "instance_id must be 1..128 bytes"
            );
        }
        self.capture.validate()?;
        self.kernel.validate()?;
        self.mirror.validate()?;
        self.mirror_trust.validate()?;
        self.inline.validate()?;
        self.relay.validate()?;
        if self.inline.enabled && !cfg!(feature = "inline") {
            return Err(anyhow::anyhow!(
                "[inline].enabled requires a build with the inline feature"
            ));
        }
        if self.inline.enabled && !self.capture.enabled {
            // The inline engine's rule coordinator and checker pool are built
            // with the capture pipeline; without them every governing python
            // rule would decide from `no_pool` (fail-open or a fail-closed
            // blackhole) and every regex packet would fail open as
            // `unavailable_allow`. Refuse the combination instead of running
            // a silently inert or blackholing data plane.
            return Err(anyhow::anyhow!(
                "[inline].enabled requires [capture].enabled: the inline rule \
                 coordinator and checker pool are built with the capture pipeline"
            ));
        }
        if self.mirror.enabled {
            // The engine's archive root is its own managed directory; the trust
            // config must not silently point somewhere else.
            ensure!(
                self.mirror_trust.archive_root == self.mirror.archive_root,
                "mirror.archive_root and mirror_trust.archive_root must agree"
            );
        }
        // The domain validator remains the single source of service/backend
        // validity. Guard additionally checks that it can honour the requested
        // topology and mode; it never widens a rejected scope.
        self.snapshot.validate().map_err(anyhow::Error::msg)?;
        scope::validate_scope(
            &self.snapshot,
            self.inline.enabled && cfg!(feature = "inline"),
        )
        .map_err(|rejection| {
            anyhow::anyhow!(
                "unsupported guard scope ({}): {}",
                rejection.code,
                rejection.message
            )
        })?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_match_the_approved_bounds() {
        let capture = CaptureConfig::default();
        assert!(capture.enabled);
        assert!(!Config::default().mirror.enabled, "mirroring defaults off");
        assert_eq!(capture.spool_quota_bytes, 64 * 1024 * 1024);
        assert_eq!(capture.history_bytes, 32 * 1024 * 1024);
        assert_eq!(
            capture.preview_bytes,
            hydra_ebpf_common::MAX_CAPTURE_BYTES as u32
        );
        assert_eq!(
            capture.preview_bytes, 65_536,
            "the default is the whole packet"
        );
        assert_eq!(capture.max_flows, 256);
        assert_eq!(capture.out_of_order_segments, 32);
        assert_eq!(capture.reassembly_window_bytes, 64 * 1024);
        capture.validate().unwrap();
    }

    #[test]
    fn unknown_keys_are_rejected() {
        let error = Config::parse(
            Path::new("guard.toml"),
            b"socket = \"/tmp/guard.sock\"\nstate_file = \"/tmp/state.json\"\nunknown_key = 1\n",
        )
        .unwrap_err();
        assert!(error.to_string().contains("invalid guard TOML config"));
    }

    #[test]
    fn json_and_toml_parse_the_same_shape() {
        let toml = Config::parse(
            Path::new("guard.toml"),
            b"socket = \"/tmp/g.sock\"\nstate_file = \"/tmp/g.json\"\nsocket_mode = 384\n",
        )
        .unwrap();
        let json = Config::parse(
            Path::new("guard.json"),
            br#"{"socket":"/tmp/g.sock","state_file":"/tmp/g.json","socket_mode":384}"#,
        )
        .unwrap();
        assert_eq!(toml.socket, json.socket);
        assert_eq!(toml.capture.preview_bytes, json.capture.preview_bytes);
    }

    #[test]
    fn rejects_unsafe_socket_modes_and_equal_paths() {
        let unsafe_mode = Config {
            socket_mode: 0o666,
            ..Config::default()
        };
        assert!(unsafe_mode.validate().is_err());
        let same_path = Config::default();
        let mut equal = Config {
            state_file: same_path.socket.clone(),
            ..Config::default()
        };
        assert!(equal.validate().is_err());
        equal.state_file = "/tmp/other.json".into();
        assert!(equal.validate().is_ok());
    }

    /// RED (DECISIONS067): the redirect-port range must be unprivileged and
    /// ordered; the defaults are 20000..=29999.
    #[test]
    fn relay_redirect_ports_must_be_unprivileged_and_ordered() {
        let relay = RelayConfig::default();
        assert_eq!(relay.redirect_port_min, 20_000);
        assert_eq!(relay.redirect_port_max, 29_999);
        relay.validate().unwrap();
        let mut config = Config::default();
        config.relay.redirect_port_min = 80;
        assert!(config.validate().is_err());
        config.relay = RelayConfig::default();
        config.relay.redirect_port_max = 65_535;
        assert!(config.validate().is_ok());
        config.relay.redirect_port_max = 29_999;
        config.relay.redirect_port_min = 30_000;
        assert!(config.validate().is_err(), "min above max is refused");
        config.relay.redirect_port_min = 29_999;
        assert!(config.validate().is_ok());
    }

    #[test]
    fn rejects_out_of_range_capture_bounds() {
        let mut config = Config::default();
        // Above the ABI v3 window is invalid; 4096 and the window itself are valid.
        config.capture.preview_bytes = hydra_ebpf_common::MAX_CAPTURE_BYTES as u32 + 1;
        assert!(config.validate().is_err());
        config.capture.preview_bytes = 65_536;
        assert!(config.validate().is_ok());
        config.kernel.capture_bytes = 65_537;
        assert!(config.validate().is_err());
        config.kernel.capture_bytes = 65_536;
        assert!(config.validate().is_ok());
        config.capture.spool_quota_bytes = 1024;
        assert!(config.validate().is_err());
        config.capture.spool_quota_bytes = 64 * 1024 * 1024;
        config.capture.history_bytes = 1024;
        assert!(config.validate().is_err());
        config.capture.history_bytes = 32 * 1024 * 1024;
        config.capture.out_of_order_segments = 33;
        assert!(config.validate().is_err());
    }

    #[test]
    fn the_checked_in_example_config_parses_and_validates() {
        // `include_str!` resolves relative to this file, so the check works from
        // the crate root and from an isolated compile harness alike.
        let bytes = include_str!("../../../../config/guard.example.toml");
        let config = Config::parse(std::path::Path::new("guard.toml"), bytes.as_bytes())
            .expect("example config parses");
        config
            .validate()
            .expect("example config is a valid, supported Guard shape");
        assert!(matches!(config.socket_mode, 0o600 | 0o660));
        assert!(config.capture.enabled);
        assert_eq!(
            config.capture.preview_bytes,
            hydra_ebpf_common::MAX_CAPTURE_BYTES as u32
        );
        assert!(config.kernel.expected_object_sha256.is_none());
        assert!(config.snapshot.services.is_empty());
    }

    #[test]
    fn rejects_malformed_expected_sha() {
        let mut config = Config::default();
        config.kernel.expected_object_sha256 = Some("abc".into());
        assert!(config.validate().is_err());
        config.kernel.expected_object_sha256 = Some("a".repeat(64));
        assert!(config.validate().is_ok());
    }

    #[cfg(feature = "inline")]
    #[test]
    fn inline_requires_the_capture_pipeline() {
        // Without the capture pipeline there is no rule coordinator and no
        // checker pool: every governing python rule would decide from
        // `no_pool` and every regex packet would fail open as
        // `unavailable_allow`. The combination is refused, not degraded.
        let config = Config {
            inline: InlineConfig {
                enabled: true,
                ..InlineConfig::default()
            },
            capture: CaptureConfig {
                enabled: false,
                ..CaptureConfig::default()
            },
            ..Config::default()
        };
        let error = config.validate().unwrap_err();
        assert!(
            error
                .to_string()
                .contains("[inline].enabled requires [capture].enabled"),
            "{error}"
        );
        // Capture enabled stays valid (bounds permitting).
        let config = Config {
            inline: InlineConfig {
                enabled: true,
                ..InlineConfig::default()
            },
            ..Config::default()
        };
        config.validate().expect("inline with capture is valid");
    }
}
