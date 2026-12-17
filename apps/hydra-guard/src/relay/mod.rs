//! Relay listeners with fake-flag substitution (`apps/hydra-guard/src/relay/`).
//!
//! Model (DECISIONS067, 2026-12-13): Guard **never binds the service port**.
//! For every service configured as Relay, Guard (a) listens on an
//! unprivileged high *redirect* port — deterministic within the configured
//! `[relay]` range, stable across applies and restarts, and persisted with the
//! last-known-good plan — and (b) installs one nftables rule in the Guard-owned
//! `hydra_relay_<instance>` table that redirects packets arriving for the
//! service's interface + port (+ address) to that listener. The real service
//! keeps its port. The optional shared flag regex is replaced with same-length
//! fake values in the relayed bytes. This is an explicit, bounded product
//! change — **not** a proxy restoration: no rewrite crate, no HTTP framing, no
//! TLS, no response selection, no arbitrary-host execution, no packet
//! injection, no flag journal. The destination is exactly what the operator
//! configured for that service.
//!
//! Guarantees:
//!
//! * Apply diffs listeners and rules: kept ones keep running, added ones are
//!   bound, removed ones are stopped, the owned table is rebuilt atomically
//!   (delete-then-add, like the INLINE lifecycle). A bind or nft failure is a
//!   typed apply error naming the service and port and leaves the previous
//!   plan fully active (commit-or-restore).
//! * Stale owned relay tables are cleaned at startup and shutdown.
//! * The relay never blocks on Core, SQLite, the spool or telemetry: telemetry
//!   receives bounded, loss-counted copies and the relay continues.
//! * The plan (including redirect ports) is part of last-known-good
//!   configuration and is restored on restart.
//! * Every limit below is a hard bound, and no real flag value is ever logged,
//!   stored or journaled.

pub mod flags;
pub mod ruleset;

use crate::config::scope::ScopeService;
use crate::flows::{Direction, Transport};
use crate::state::{PersistedRedirectPorts, State, StateStore};
use crate::telemetry::relay::{RelayFlow, RelayTelemetry};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;

/// Total relayed TCP connections across all listeners.
pub const MAX_CONNECTIONS: usize = 256;
/// Upstream connect timeout per connection.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Idle timeout per direction (no bytes in this window closes the flow).
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(300);
/// Per-direction buffer size.
pub const BUFFER_BYTES: usize = 64 * 1024;
/// UDP client mappings expire after this idle time.
pub const UDP_IDLE: Duration = Duration::from_secs(60);
/// Maximum concurrent UDP client mappings per listener.
///
/// Each mapping holds one upstream socket, so the cap must leave room inside a
/// process fd budget (the default soft `RLIMIT_NOFILE` on the deployment host
/// is 1024, shared with capture spool files, listeners and the diagnostics
/// socket). Mappings idle-expire long before this backstop is reached; the cap
/// only bounds a simultaneous client flood.
pub const MAX_UDP_MAPPINGS: usize = 512;
/// Maximum UDP datagram payload (the protocol maximum).
pub const MAX_DATAGRAM_BYTES: usize = 65507;
/// Maximum listeners across the whole manager (bounded apply size).
pub const MAX_LISTENERS: usize = 128;

/// The configured redirect-port range relay listeners bind within.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RedirectPorts {
    pub min: u16,
    pub max: u16,
}

impl Default for RedirectPorts {
    fn default() -> Self {
        Self {
            min: crate::config::DEFAULT_REDIRECT_PORT_MIN,
            max: crate::config::DEFAULT_REDIRECT_PORT_MAX,
        }
    }
}

impl RedirectPorts {
    fn span(self) -> u16 {
        self.max - self.min + 1
    }

    fn contains(self, port: u16) -> bool {
        (self.min..=self.max).contains(&port)
    }
}

/// Stable FNV-1a over the service identity: the redirect-port base is a pure
/// function of (service id, transport, service port), so the same services in
/// the same configured range always get the same ports — across applies and
/// restarts, without any host state.
fn fnv1a(data: &[u8]) -> u32 {
    let mut hash: u32 = 0x811c_9dc5;
    for byte in data {
        hash ^= u32::from(*byte);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

/// Assign every spec its redirect port: persisted assignments (from the
/// last-known-good plan) win, then the deterministic FNV base with collision
/// probing, so allocation is stable and never reuses a port twice, a
/// persisted assignment or a service's own port.
pub fn assign_redirect_ports(
    mut specs: Vec<RelaySpec>,
    ports: RedirectPorts,
    persisted: &PersistedRedirectPorts,
    previous: &[RelaySpec],
) -> Vec<RelaySpec> {
    // Allocation order must be deterministic for the base ports to be stable.
    specs.sort_by(|a, b| {
        (&a.service_id, a.transport.as_str(), a.listen.port()).cmp(&(
            &b.service_id,
            b.transport.as_str(),
            b.listen.port(),
        ))
    });
    let span = ports.span();
    // Never bind a redirect port that is some relay service's real port: the
    // listeners bind wildcard, and a real service may hold that port.
    let mut reserved: std::collections::HashSet<u16> =
        specs.iter().map(|spec| spec.listen.port()).collect();
    for spec in &mut specs {
        // The persisted port is only reused when the destination is unchanged
        // (audit #31): an operator-changed destination keeping the old port
        // would race the stale listener holding it, fail with EADDRINUSE and
        // leave the OLD plan active. The applied specs are the truth a port
        // was bound for; the persisted table alone cannot see a re-point.
        let old_destination = previous
            .iter()
            .find(|old| {
                old.service_id == spec.service_id
                    && old.transport == spec.transport
                    && old.listen.port() == spec.listen.port()
            })
            .map(|old| (old.destination_host.as_str(), old.destination_port));
        let persisted_port = persisted
            .get(&spec.service_id)
            .and_then(|ports| ports.get(&spec.listen.port()).copied())
            .filter(|port| ports.contains(*port) && !reserved.contains(port))
            .filter(|_| {
                old_destination.is_none_or(|(host, port)| {
                    host == spec.destination_host && port == spec.destination_port
                })
            });
        let chosen = match persisted_port {
            Some(port) => port,
            None => {
                let hash = fnv1a(
                    format!(
                        "{}|{}|{}",
                        spec.service_id,
                        spec.transport.as_str(),
                        spec.listen.port()
                    )
                    .as_bytes(),
                );
                let mut candidate = ports.min + (hash % u32::from(span)) as u16;
                while reserved.contains(&candidate) {
                    candidate = if candidate >= ports.max {
                        ports.min
                    } else {
                        candidate + 1
                    };
                }
                candidate
            }
        };
        reserved.insert(chosen);
        spec.redirect_port = chosen;
    }
    specs
}

/// The nft control Guard needs for its owned relay table. Abstracted so the
/// unit tests exercise the apply lifecycle without host privileges.
pub trait RelayNft: Send + Sync {
    /// Install a batch (the whole-table delete-then-add is the caller's).
    fn install(&self, batch: &serde_json::Value) -> Result<(), RelayError>;
    /// Remove the owned table. Idempotent: a missing table is success.
    fn remove_table(&self, instance: &str) -> Result<(), RelayError>;
    /// Every Guard-owned relay table name currently installed.
    fn owned_tables(&self) -> Result<Vec<String>, RelayError>;
}

/// The real runner: the shared nft batch runner of the INLINE ruleset plus a
/// `nft -j list tables` probe for stale-table cleanup.
pub struct NftRelay;

fn from_inline_error(error: crate::enforcement::inline::backend::InlineError) -> RelayError {
    let code = match error.code {
        "nft_unavailable" => "relay_nft_unavailable",
        _ => "relay_nft_failed",
    };
    RelayError::new(code, error.message)
}

impl RelayNft for NftRelay {
    fn install(&self, batch: &serde_json::Value) -> Result<(), RelayError> {
        crate::enforcement::inline::ruleset::run_batch(batch).map_err(from_inline_error)
    }

    fn remove_table(&self, instance: &str) -> Result<(), RelayError> {
        // Idempotent: a missing table is the postcondition already holding.
        match self.install(&ruleset::remove_batch(instance)) {
            Ok(()) => Ok(()),
            Err(error)
                if error.message.contains("No such file or directory")
                    || error.message.to_lowercase().contains("no such table") =>
            {
                Ok(())
            }
            Err(error) => Err(error),
        }
    }

    fn owned_tables(&self) -> Result<Vec<String>, RelayError> {
        let output = std::process::Command::new("nft")
            .arg("-j")
            .arg("list")
            .arg("tables")
            .output()
            .map_err(|error| {
                RelayError::new("relay_nft_unavailable", format!("executing nft: {error}"))
            })?;
        if !output.status.success() {
            return Err(RelayError::new(
                "relay_nft_failed",
                format!(
                    "nft list tables: {}",
                    String::from_utf8_lossy(&output.stderr).trim()
                ),
            ));
        }
        let document: serde_json::Value =
            serde_json::from_slice(&output.stdout).map_err(|error| {
                RelayError::new("relay_nft_failed", format!("list output: {error}"))
            })?;
        let mut names = Vec::new();
        for entry in document
            .get("nftables")
            .and_then(serde_json::Value::as_array)
            .into_iter()
            .flatten()
        {
            if let Some(name) = entry
                .get("table")
                .and_then(|table| table.get("name"))
                .and_then(serde_json::Value::as_str)
                && name.starts_with(ruleset::TABLE_PREFIX)
            {
                names.push(name.to_owned());
            }
        }
        Ok(names)
    }
}

/// The live, compiled substitution pattern, shared with every running pump.
/// A pattern update affects connections started after the update; established
/// pumps keep their session (bounded state, no mid-stream re-scan).
type SharedPattern = Arc<tokio::sync::RwLock<Option<Arc<regex::bytes::Regex>>>>;

/// One relay listener the Guard should run: the service's interface port
/// redirected to a Guard listener on `redirect_port`, forwarding to the
/// operator-named destination.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelaySpec {
    pub service_id: String,
    pub transport: Transport,
    /// The service scope interface the service declares; the nftables rule
    /// matches `iifname` on it and nothing beyond it.
    pub interface: String,
    /// The service endpoint (address + service port) the redirect rule matches.
    /// Guard never binds this; the real service keeps its port.
    pub listen: SocketAddr,
    /// The unprivileged high port Guard's listener actually binds.
    pub redirect_port: u16,
    /// The operator-named destination; resolved at apply time.
    pub destination_host: String,
    pub destination_port: u16,
    pub substitute: hydra_domain::RelaySubstitution,
}

impl RelaySpec {
    /// Build the specs for one scope service: one listener per service port.
    /// An empty port list produces no listener (nothing to bind). Redirect
    /// ports are assigned by [`assign_redirect_ports`].
    pub fn from_scope(service: &ScopeService) -> Vec<RelaySpec> {
        let Some(relay) = service.relay.as_ref() else {
            return Vec::new();
        };
        service
            .ports
            .iter()
            .map(|port| RelaySpec {
                service_id: service.service_id.clone(),
                transport: service.transport,
                interface: service.interface.clone(),
                listen: SocketAddr::new(service.local_address, *port),
                redirect_port: 0,
                destination_host: relay.host.clone(),
                destination_port: relay.port,
                substitute: relay.substitute,
            })
            .collect()
    }

    /// Every relay spec of a plan, in plan order, with deterministic redirect
    /// ports honouring the persisted assignments.
    pub fn from_plan(
        plan: &crate::config::scope::ScopePlan,
        ports: RedirectPorts,
        persisted: &PersistedRedirectPorts,
        previous: &[RelaySpec],
    ) -> Vec<RelaySpec> {
        let specs: Vec<RelaySpec> = plan
            .services
            .iter()
            .flat_map(RelaySpec::from_scope)
            .collect();
        assign_redirect_ports(specs, ports, persisted, previous)
    }

    /// Split a validated scope plan into the kernel capture plan (capture-
    /// in-place services) and the relay plan (services with a relay
    /// destination). Relay services contribute no kernel scope: their traffic
    /// is observed by the relay listeners themselves.
    pub fn partition(
        plan: &crate::config::scope::ScopePlan,
        ports: RedirectPorts,
        persisted: &PersistedRedirectPorts,
        previous: &[RelaySpec],
    ) -> (crate::config::scope::ScopePlan, Vec<RelaySpec>) {
        let mut kernel = crate::config::scope::ScopePlan::default();
        let mut relay = Vec::new();
        for service in &plan.services {
            if service.is_relay() {
                relay.extend(RelaySpec::from_scope(service));
            } else {
                kernel.services.push(service.clone());
            }
        }
        (
            kernel,
            assign_redirect_ports(relay, ports, persisted, previous),
        )
    }

    /// The listener map key: transport + redirect port.
    fn key(&self) -> (Transport, u16) {
        (self.transport, self.redirect_port)
    }

    /// Whether an already-bound listener already serves this spec. The service
    /// address is deliberately not part of it: Guard binds a wildcard redirect
    /// port, so an address change only rewrites the nftables rule.
    fn listener_keeps(&self, existing: &RelaySpec) -> bool {
        self.service_id == existing.service_id
            && self.transport == existing.transport
            && self.redirect_port == existing.redirect_port
            && self.destination_host == existing.destination_host
            && self.destination_port == existing.destination_port
            && self.substitute == existing.substitute
    }

    /// The wildcard listener address Guard binds for this spec (the family of
    /// the service's address; a service address is always a concrete unicast
    /// address, so exactly one family).
    fn bind_address(&self) -> SocketAddr {
        let unspecified = match self.listen.ip() {
            std::net::IpAddr::V4(_) => std::net::Ipv4Addr::UNSPECIFIED.into(),
            std::net::IpAddr::V6(_) => std::net::Ipv6Addr::UNSPECIFIED.into(),
        };
        SocketAddr::new(unspecified, self.redirect_port)
    }
}

/// A typed apply failure. The message names the service and port; the code is
/// stable and surfaced to Core through `ApplyResult.error_code`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RelayError {
    pub code: &'static str,
    pub message: String,
}

impl RelayError {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

impl std::fmt::Display for RelayError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

/// Measured listener state for the status projection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListenerRow {
    pub service_id: String,
    pub port: u16,
    /// "running" | "failed".
    pub state: String,
    /// Bounded error code; empty when running.
    pub error_code: String,
    /// Whether the Guard-owned nftables redirect rule is installed for this
    /// listener (DECISIONS067). Measured apply state, never inferred.
    pub redirect_installed: bool,
    /// The high redirect port Guard actually listens on.
    pub redirect_port: u16,
}

#[derive(Clone, Debug)]
struct LiveRow(Arc<std::sync::Mutex<ListenerRow>>);

impl LiveRow {
    fn running(spec: &RelaySpec, redirect_installed: bool) -> Self {
        Self(Arc::new(std::sync::Mutex::new(ListenerRow {
            service_id: spec.service_id.clone(),
            port: spec.listen.port(),
            state: "running".into(),
            error_code: String::new(),
            redirect_installed,
            redirect_port: spec.redirect_port,
        })))
    }

    fn fail(&self, code: &str) {
        let mut row = self.0.lock().unwrap_or_else(|e| e.into_inner());
        row.state = "failed".into();
        row.error_code = code.to_owned();
    }

    fn set_redirect_installed(&self, installed: bool) {
        let mut row = self.0.lock().unwrap_or_else(|e| e.into_inner());
        row.redirect_installed = installed;
    }

    fn snapshot(&self) -> ListenerRow {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

struct ListenerHandle {
    spec: RelaySpec,
    cancel: CancellationToken,
    row: LiveRow,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl ListenerHandle {
    async fn stop(mut self) {
        self.cancel.cancel();
        for task in self.tasks.drain(..) {
            let _ = task.await;
        }
    }
}

#[derive(Default)]
struct Inner {
    listeners: HashMap<(Transport, u16), ListenerHandle>,
    pattern_source: String,
}

/// Owns the running relay listeners and the Guard-owned redirect table.
pub struct RelayManager {
    inner: tokio::sync::Mutex<Inner>,
    pattern: SharedPattern,
    telemetry: RelayTelemetry,
    connections: Arc<Semaphore>,
    shutdown: CancellationToken,
    state: Arc<State>,
    store: Option<StateStore>,
    nft: Box<dyn RelayNft>,
    /// The Guard instance identity naming the owned table.
    instance: String,
    ports: RedirectPorts,
}

impl RelayManager {
    pub fn new(
        telemetry: RelayTelemetry,
        shutdown: CancellationToken,
        state: Arc<State>,
        store: Option<StateStore>,
        nft: Box<dyn RelayNft>,
        instance: impl Into<String>,
        ports: RedirectPorts,
    ) -> Arc<Self> {
        Arc::new(Self {
            inner: tokio::sync::Mutex::new(Inner::default()),
            pattern: Arc::new(tokio::sync::RwLock::new(None)),
            telemetry,
            connections: Arc::new(Semaphore::new(MAX_CONNECTIONS)),
            shutdown,
            state,
            store,
            nft,
            instance: instance.into(),
            ports,
        })
    }

    /// The configured redirect-port range (control-path reads).
    pub fn ports(&self) -> RedirectPorts {
        self.ports
    }

    /// Delete every Guard-owned relay table that this instance does not own:
    /// leftovers from a crashed or renamed previous run. Called at startup
    /// before any listener is restored.
    pub async fn cleanup_stale_tables(&self) -> Result<(), RelayError> {
        let keep = ruleset::table_name(&self.instance);
        let stale = self
            .nft
            .owned_tables()?
            .into_iter()
            // Only this product's relay tables are eligible, and only in the
            // runner's own report; foreign tables are never deleted even if a
            // runner ever listed them.
            .filter(|name| name.starts_with(ruleset::TABLE_PREFIX) && *name != keep)
            .collect::<Vec<_>>();
        for name in stale {
            // Foreign tables are never touched: only `hydra_relay_*` names
            // reach here (prefix-filtered), and the delete carries the same
            // prefix.
            let instance = name
                .strip_prefix(ruleset::TABLE_PREFIX)
                .unwrap_or(name.as_str())
                .to_owned();
            self.nft.remove_table(&instance)?;
        }
        Ok(())
    }

    /// Measured listener rows for the status projection, in service order.
    pub async fn status_rows(&self) -> Vec<ListenerRow> {
        let inner = self.inner.lock().await;
        let mut rows: Vec<ListenerRow> = inner
            .listeners
            .values()
            .map(|handle| handle.row.snapshot())
            .collect();
        rows.sort_by(|a, b| (&a.service_id, a.port).cmp(&(&b.service_id, b.port)));
        rows
    }

    /// The flag pattern the relay currently substitutes with.
    pub async fn pattern_source(&self) -> String {
        self.inner.lock().await.pattern_source.clone()
    }

    /// Apply a relay plan with the given flag pattern, diffing listeners.
    ///
    /// Commit-or-restore: every new listener is bound **before** any running
    /// listener is stopped, so a bind failure leaves the previous plan fully
    /// active and returns a typed error naming the service and port. An
    /// invalid pattern is rejected before anything is touched.
    pub async fn apply(
        &self,
        specs: Vec<RelaySpec>,
        pattern: Option<&str>,
        revision: u64,
    ) -> Result<(), RelayError> {
        if specs.len() > MAX_LISTENERS {
            return Err(RelayError::new(
                "relay_too_many_listeners",
                format!("a relay plan is limited to {MAX_LISTENERS} listeners"),
            ));
        }
        // Validate and compile the pattern first: an invalid pattern must never
        // touch the running plan.
        let compiled = match pattern {
            Some("") | None => None,
            Some(source) => Some(Arc::new(
                flags::compile_pattern(source)
                    .map_err(|error| RelayError::new("invalid_flag_pattern", error))?,
            )),
        };
        // Resolve destinations up front: an unresolvable destination is a typed
        // apply error, not a half-applied plan.
        let mut desired: HashMap<(Transport, u16), (RelaySpec, SocketAddr)> = HashMap::new();
        for spec in &specs {
            let destination = format!("{}:{}", spec.destination_host, spec.destination_port);
            let mut addrs = tokio::net::lookup_host(destination.as_str())
                .await
                .map_err(|error| {
                    RelayError::new(
                        "relay_resolve_failed",
                        format!(
                            "service {}: cannot resolve relay destination {destination}: {error}",
                            spec.service_id
                        ),
                    )
                })?;
            let Some(destination) = addrs.next() else {
                return Err(RelayError::new(
                    "relay_resolve_failed",
                    format!(
                        "service {}: relay destination {destination} resolved to no address",
                        spec.service_id
                    ),
                ));
            };
            desired.insert(spec.key(), (spec.clone(), destination));
        }

        let mut inner = self.inner.lock().await;
        // Bind every new listener first. Kept listeners (same transport, same
        // redirect port, same destination and substitution) are untouched.
        let mut started: Vec<ListenerHandle> = Vec::new();
        for (spec, destination) in desired.values() {
            let kept = inner
                .listeners
                .get(&spec.key())
                .is_some_and(|handle| handle.spec.listener_keeps(spec));
            if kept {
                continue;
            }
            match self.bind(spec, *destination).await {
                Ok(handle) => started.push(handle),
                Err(error) => {
                    // Restore: stop only the listeners this apply started; the
                    // previous plan stays fully active.
                    for handle in started {
                        handle.stop().await;
                    }
                    return Err(error);
                }
            }
        }
        // All new listeners are bound. Now the rules: the owned table is
        // rebuilt atomically (delete-then-add), so either the whole new
        // redirect set is live or the previous one is restored. The previous
        // rules are captured first (the lock must not be re-taken inside the
        // failure path).
        let previous_specs = ruleset::rule_specs(
            &inner
                .listeners
                .values()
                .map(|handle| handle.spec.clone())
                .collect::<Vec<_>>(),
        );
        let rule_specs = ruleset::rule_specs(
            &desired
                .values()
                .map(|(spec, _)| spec)
                .cloned()
                .collect::<Vec<_>>(),
        );
        if let Err(error) = self.install_rules(&rule_specs, &previous_specs).await {
            for handle in started {
                handle.stop().await;
            }
            return Err(error);
        }
        // Commit. Stop removed and re-pointed ones.
        let kept_keys: std::collections::HashSet<_> = desired
            .iter()
            .filter(|(key, (spec, _))| {
                inner
                    .listeners
                    .get(*key)
                    .is_some_and(|handle| handle.spec.listener_keeps(spec))
            })
            .map(|(key, _)| *key)
            .collect();
        let mut removed = Vec::new();
        let mut kept: Vec<((Transport, u16), ListenerHandle)> = Vec::new();
        for (key, handle) in std::mem::take(&mut inner.listeners) {
            if kept_keys.contains(&key) {
                kept.push((key, handle));
            } else {
                removed.push(handle);
            }
        }
        for (key, handle) in kept {
            // The redirect rule is (re)installed; the row reports it as such.
            handle.row.set_redirect_installed(true);
            inner.listeners.insert(key, handle);
        }
        for handle in started {
            handle.row.set_redirect_installed(true);
            inner.listeners.insert(handle.spec.key(), handle);
        }
        for handle in removed {
            handle.stop().await;
        }
        *self.pattern.write().await = compiled;
        inner.pattern_source = pattern.unwrap_or_default().to_owned();
        // The relay plan is part of last-known-good configuration: record it in
        // State and persist. A save failure is logged, not fatal — the
        // listeners are live and honest in status.
        self.state.set_relay(specs, inner.pattern_source.clone());
        if let Some(store) = self.store.as_ref() {
            let persisted = self.state.persisted(revision);
            if let Err(error) = store.save(&persisted).await {
                tracing::error!(%error, "guard could not persist relay last-known-good state");
            }
        }
        Ok(())
    }

    /// Bind one listener socket on the wildcard redirect port and spawn its
    /// serving task. The socket bind is the only fallible step; the task itself
    /// runs until cancelled. Guard never binds the service port.
    async fn bind(
        &self,
        spec: &RelaySpec,
        destination: SocketAddr,
    ) -> Result<ListenerHandle, RelayError> {
        let cancel = self.shutdown.child_token();
        let row = LiveRow::running(spec, false);
        let name = format!("service {} port {}", spec.service_id, spec.listen.port());
        let bind = spec.bind_address();
        let bind_failure = |error: std::io::Error| {
            RelayError::new(
                "relay_bind_failed",
                format!("{name} (redirect {}): {error}", bind.port()),
            )
        };
        let handle = match spec.transport {
            Transport::Tcp => {
                let listener = tokio::net::TcpListener::bind(bind)
                    .await
                    .map_err(bind_failure)?;
                let task = tokio::spawn(run_tcp(
                    listener,
                    spec.clone(),
                    destination,
                    self.telemetry.clone(),
                    self.connections.clone(),
                    self.pattern.clone(),
                    row.clone(),
                    cancel.clone(),
                ));
                ListenerHandle {
                    spec: spec.clone(),
                    cancel,
                    row,
                    tasks: vec![task],
                }
            }
            Transport::Udp => {
                let socket = tokio::net::UdpSocket::bind(bind)
                    .await
                    .map_err(bind_failure)?;
                let task = tokio::spawn(run_udp(
                    Arc::new(socket),
                    spec.clone(),
                    destination,
                    self.telemetry.clone(),
                    self.pattern.clone(),
                    row.clone(),
                    cancel.clone(),
                ));
                ListenerHandle {
                    spec: spec.clone(),
                    cancel,
                    row,
                    tasks: vec![task],
                }
            }
        };
        Ok(handle)
    }

    /// Install the redirect rules for the given plan into the Guard-owned
    /// table, atomically (delete-then-add). On failure the previous plan's
    /// rules are restored so commit-or-restore covers the rules too. An empty
    /// plan removes the table entirely.
    async fn install_rules(
        &self,
        specs: &[ruleset::RelayRuleSpec],
        previous: &[ruleset::RelayRuleSpec],
    ) -> Result<(), RelayError> {
        // One atomic nft transaction: the table replace (remove + install) is
        // a single batch, so a plan change never leaves a window where the
        // rules are absent. An empty plan removes the table entirely.
        if specs.is_empty() {
            return self.nft.install(&ruleset::remove_batch(&self.instance));
        }
        let mut batch = ruleset::remove_batch(&self.instance);
        let plan = ruleset::plan_batch(&self.instance, specs);
        if let (Some(target), Some(nftables)) = (
            batch["nftables"].as_array_mut(),
            plan["nftables"].as_array(),
        ) {
            // The plan batch re-adds the table; skip the removal batch's
            // metainfo and keep the plan's own operations in order.
            target.extend(nftables.iter().skip(1).cloned());
        }
        match self.nft.install(&batch) {
            Ok(()) => Ok(()),
            Err(error) => {
                // The single batch failed atomically: either nothing changed
                // or the table is gone. Restore the previous plan's rules so
                // the still-running listeners are not left unredirected.
                if !previous.is_empty() {
                    let _ = self
                        .nft
                        .install(&ruleset::plan_batch(&self.instance, previous));
                }
                Err(error)
            }
        }
    }

    /// Stop every listener, remove the owned table and wait for the tasks
    /// (process shutdown).
    pub async fn shutdown(&self) {
        let mut inner = self.inner.lock().await;
        let handles: Vec<_> = inner.listeners.drain().map(|(_, h)| h).collect();
        for handle in handles {
            handle.stop().await;
        }
        if let Err(error) = self.nft.remove_table(&self.instance) {
            tracing::warn!(%error, "guard could not remove its relay table at shutdown");
        }
    }
}

/// Which direction a pump forwards.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PumpDirection {
    ClientToDestination,
    DestinationToClient,
}

impl PumpDirection {
    fn direction(self) -> Direction {
        match self {
            PumpDirection::ClientToDestination => Direction::ClientToServer,
            PumpDirection::DestinationToClient => Direction::ServerToClient,
        }
    }

    /// Whether the service's substitution setting applies to this direction.
    fn substituted(self, substitute: hydra_domain::RelaySubstitution) -> bool {
        match self {
            PumpDirection::ClientToDestination => substitute.substitutes_requests(),
            PumpDirection::DestinationToClient => substitute.substitutes_responses(),
        }
    }
}

/// One bounded copy loop over one relay direction. Returns the close reason.
async fn pump<T: AsyncReadExt + Unpin, W: AsyncWriteExt + Unpin>(
    mut read: T,
    mut write: W,
    direction: PumpDirection,
    session: Option<flags::Session>,
    telemetry: RelayTelemetry,
    flow: RelayFlow,
    cancel: CancellationToken,
) -> &'static str {
    let mut session = session;
    let mut buffer = vec![0u8; BUFFER_BYTES];
    loop {
        let read = tokio::select! {
            _ = cancel.cancelled() => return "shutdown",
            read = tokio::time::timeout(IDLE_TIMEOUT, read.read(&mut buffer)) => read,
        };
        let n = match read {
            Ok(Ok(0)) => {
                // Half-close: flush any retained substitution tail first, so a
                // flag ending exactly at EOF is still replaced.
                if let Some(session) = session.as_mut() {
                    let flushed = session.feed(&[], true);
                    if !flushed.is_empty() {
                        telemetry.bytes(&flow, direction.direction(), &flushed, false);
                        let _ = write.write_all(&flushed).await;
                    }
                }
                return if direction == PumpDirection::ClientToDestination {
                    "client_closed"
                } else {
                    "upstream_closed"
                };
            }
            Ok(Ok(n)) => n,
            Ok(Err(_)) => return "reset",
            Err(_elapsed) => return "idle_timeout",
        };
        let chunk = &buffer[..n];
        let forwarded: Vec<u8> = match session.as_mut() {
            Some(session) => session.feed(chunk, false),
            None => chunk.to_vec(),
        };
        // Bounded telemetry copy; never awaited against the data path.
        telemetry.bytes(&flow, direction.direction(), &forwarded, false);
        if write.write_all(&forwarded).await.is_err() {
            return "reset";
        }
    }
}

/// The substitution session for one direction, if the service's setting and the
/// live pattern both enable it. The pattern is read per connection, so a
/// pattern update applies to connections started after it.
async fn session_for(
    direction: PumpDirection,
    substitute: hydra_domain::RelaySubstitution,
    pattern: &SharedPattern,
) -> Option<flags::Session> {
    if !direction.substituted(substitute) {
        return None;
    }
    let guard = pattern.read().await;
    let regex = guard.as_ref()?;
    Some(flags::Session::new((**regex).clone()))
}

/// TCP accept loop for one relay listener.
#[allow(clippy::too_many_arguments)]
async fn run_tcp(
    listener: tokio::net::TcpListener,
    spec: RelaySpec,
    destination: SocketAddr,
    telemetry: RelayTelemetry,
    connections: Arc<Semaphore>,
    pattern: SharedPattern,
    row: LiveRow,
    cancel: CancellationToken,
) {
    loop {
        let accepted = tokio::select! {
            _ = cancel.cancelled() => return,
            accepted = listener.accept() => match accepted {
                Ok(accepted) => accepted,
                Err(_) => {
                    row.fail("relay_accept_failed");
                    return;
                }
            },
        };
        let (client, remote) = accepted;
        // Only nftables-redirected traffic is served. The nft rule keeps the
        // original destination in the socket's SO_ORIGINAL_DST; a client that
        // connected to the listener address directly (the redirect port on any
        // host, since the bind is wildcard) has the LISTENER there — refuse it
        // instead of running an unauthenticated forwarder.
        if original_dst(&client).map(|dst| dst == listener.local_addr().unwrap_or(spec.listen))
            == Some(true)
        {
            telemetry.flow_closed(
                &telemetry.make_flow(&spec.service_id, Transport::Tcp, spec.listen, remote),
                "direct_connection_refused",
            );
            continue;
        }
        // The global connection bound: a full relay parks new accepts here
        // (bounded backpressure), never drops them silently.
        let Ok(permit) = connections.clone().acquire_owned().await else {
            return;
        };
        let task_telemetry = telemetry.clone();
        let task_pattern = pattern.clone();
        let conn_cancel = cancel.child_token();
        let conn_spec = spec.clone();
        tokio::spawn(async move {
            let _permit = permit;
            serve_tcp_connection(
                client,
                remote,
                conn_spec,
                destination,
                task_telemetry,
                task_pattern,
                conn_cancel,
            )
            .await;
        });
    }
}

/// The destination the packet was originally addressed to, as the kernel
/// recorded it before the nftables redirect. `None` when it cannot be read
/// (no transparent redirect involved, or the option is unsupported).
fn original_dst(stream: &tokio::net::TcpStream) -> Option<SocketAddr> {
    use nix::sys::socket::{getsockopt, sockopt};
    // The nft redirect keeps the pre-redirect destination here (IPv4); the
    // redirect is only installed for IPv4 service addresses.
    let v4 = getsockopt(stream, sockopt::OriginalDst).ok()?;
    Some(SocketAddr::new(
        std::net::IpAddr::V4(std::net::Ipv4Addr::from(u32::from_be(v4.sin_addr.s_addr))),
        u16::from_be(v4.sin_port),
    ))
}

/// One relayed TCP connection: one upstream connection, two bounded pumps.
async fn serve_tcp_connection(
    client: tokio::net::TcpStream,
    remote: SocketAddr,
    spec: RelaySpec,
    destination: SocketAddr,
    telemetry: RelayTelemetry,
    pattern: SharedPattern,
    cancel: CancellationToken,
) {
    let flow = telemetry.make_flow(&spec.service_id, Transport::Tcp, spec.listen, remote);
    telemetry.flow_opened(&flow);
    let connect =
        tokio::time::timeout(CONNECT_TIMEOUT, tokio::net::TcpStream::connect(destination)).await;
    let Ok(Ok(upstream)) = connect else {
        let reason = if connect.is_err() {
            "connect_timeout"
        } else {
            "connect_failed"
        };
        telemetry.flow_closed(&flow, reason);
        return;
    };
    let (client_read, client_write) = tokio::io::split(client);
    let (upstream_read, upstream_write) = tokio::io::split(upstream);
    let requests = session_for(
        PumpDirection::ClientToDestination,
        spec.substitute,
        &pattern,
    )
    .await;
    let responses = session_for(
        PumpDirection::DestinationToClient,
        spec.substitute,
        &pattern,
    )
    .await;
    let to_upstream = tokio::spawn(pump(
        client_read,
        upstream_write,
        PumpDirection::ClientToDestination,
        requests,
        telemetry.clone(),
        flow.clone(),
        cancel.clone(),
    ));
    let to_client = tokio::spawn(pump(
        upstream_read,
        client_write,
        PumpDirection::DestinationToClient,
        responses,
        telemetry.clone(),
        flow.clone(),
        cancel.clone(),
    ));
    let reason = tokio::select! {
        reason = to_upstream => reason.unwrap_or("error"),
        reason = to_client => reason.unwrap_or("error"),
        _ = cancel.cancelled() => "shutdown",
    };
    // End the surviving direction promptly; its own pump observes the closed
    // socket and finishes with the byte counters already recorded.
    telemetry.flow_closed(&flow, reason);
}

struct UdpMapping {
    upstream: Arc<tokio::net::UdpSocket>,
    session: Option<flags::Session>,
    cancel: CancellationToken,
    /// Last client datagram time, for bounded LRU eviction at the cap.
    last_used: std::time::Instant,
    /// The flow's telemetry session: created once per mapping and shared by
    /// both directions, so every datagram of the flow gets an increasing
    /// ordinal and a distinct message id (Core keys its traffic row by
    /// `message_id`; a fresh flow per datagram would collide them all onto
    /// ordinal 0 and silently drop every row but the first).
    flow: RelayFlow,
}

/// UDP relay for one listener: bounded idle-expiring client mappings.
#[allow(clippy::too_many_arguments)]
async fn run_udp(
    listener: Arc<tokio::net::UdpSocket>,
    spec: RelaySpec,
    destination: SocketAddr,
    telemetry: RelayTelemetry,
    pattern: SharedPattern,
    row: LiveRow,
    cancel: CancellationToken,
) {
    let mut mappings: HashMap<SocketAddr, UdpMapping> = HashMap::new();
    let mut buffer = vec![0u8; MAX_DATAGRAM_BYTES];
    // Idle mappings are swept by age, not only by the cap: the lab (and any
    // traffic source that opens a new client port per exchange) would otherwise
    // accumulate one upstream socket per client address up to the cap, which
    // with a 1024 soft fd limit exhausts the process budget (accept, spool and
    // diagnostics then fail with EMFILE and Guard goes deaf while alive).
    let mut last_sweep = std::time::Instant::now();
    loop {
        let received = tokio::select! {
            _ = cancel.cancelled() => break,
            received = listener.recv_from(&mut buffer) => received,
        };
        let Ok((n, client)) = received else {
            row.fail("relay_recv_failed");
            break;
        };
        // Sweep idle mappings at most once per second (bounded work per recv).
        if last_sweep.elapsed() >= Duration::from_secs(1) {
            prune_idle_mappings(&mut mappings, UDP_IDLE, &telemetry);
            last_sweep = std::time::Instant::now();
        }
        // Get or create the client's upstream mapping.
        let mapping = match mappings.get_mut(&client) {
            Some(mapping) => {
                mapping.last_used = std::time::Instant::now();
                mapping
            }
            None => {
                // Bounded mapping table: the least-recently-used mapping is
                // expired early when the cap is reached, never grown without
                // bound.
                if mappings.len() >= MAX_UDP_MAPPINGS
                    && let Some(oldest) = mappings
                        .iter()
                        .min_by_key(|(_, mapping)| mapping.last_used)
                        .map(|(addr, _)| *addr)
                    && let Some(evicted) = mappings.remove(&oldest)
                {
                    evicted.cancel.cancel();
                    telemetry.flow_closed(&evicted.flow, "mapping_expired");
                }
                let bind_addr: SocketAddr = if destination.is_ipv4() {
                    "0.0.0.0:0".parse().unwrap()
                } else {
                    "[::]:0".parse().unwrap()
                };
                let upstream = match tokio::net::UdpSocket::bind(bind_addr).await {
                    Ok(socket) => Arc::new(socket),
                    Err(_) => {
                        row.fail("relay_upstream_bind_failed");
                        continue;
                    }
                };
                if upstream.connect(destination).await.is_err() {
                    row.fail("relay_upstream_connect_failed");
                    continue;
                }
                let session = session_for(
                    PumpDirection::DestinationToClient,
                    spec.substitute,
                    &pattern,
                )
                .await;
                let mapping_cancel = cancel.child_token();
                let upstream_clone = upstream.clone();
                let listener_clone = listener.clone();
                let telemetry_clone = telemetry.clone();
                // One flow session for the whole mapping, both directions:
                // ordinals and byte counters stay consistent per flow.
                let flow =
                    telemetry.make_flow(&spec.service_id, Transport::Udp, spec.listen, client);
                telemetry.flow_opened(&flow);
                tokio::spawn(return_path(
                    upstream_clone,
                    listener_clone,
                    client,
                    telemetry_clone,
                    flow.clone(),
                    session,
                    mapping_cancel.clone(),
                ));
                mappings.insert(
                    client,
                    UdpMapping {
                        upstream,
                        session: session_for(
                            PumpDirection::ClientToDestination,
                            spec.substitute,
                            &pattern,
                        )
                        .await,
                        cancel: mapping_cancel,
                        last_used: std::time::Instant::now(),
                        flow,
                    },
                );
                mappings.get_mut(&client).unwrap()
            }
        };
        // Whole datagram in, whole datagram out (≤ the protocol maximum).
        let chunk = &buffer[..n];
        let forwarded: Vec<u8> = match mapping.session.as_mut() {
            Some(session) => session.feed(chunk, true),
            None => chunk.to_vec(),
        };
        telemetry.bytes(&mapping.flow, Direction::ClientToServer, &forwarded, true);
        if mapping.upstream.send(&forwarded).await.is_err() {
            row.fail("relay_upstream_send_failed");
        }
    }
    for (_, mapping) in mappings.drain() {
        mapping.cancel.cancel();
    }
}

/// Remove mappings idle longer than `idle`, closing their upstream sockets.
/// Returns the number of expired mappings. Pure bookkeeping: each removed
/// mapping's return-path task is cancelled and its flow is closed with the
/// truthful `mapping_expired` reason.
fn prune_idle_mappings(
    mappings: &mut HashMap<SocketAddr, UdpMapping>,
    idle: Duration,
    telemetry: &RelayTelemetry,
) -> usize {
    let expired: Vec<SocketAddr> = mappings
        .iter()
        .filter(|(_, mapping)| mapping.last_used.elapsed() > idle)
        .map(|(addr, _)| *addr)
        .collect();
    for addr in &expired {
        if let Some(mapping) = mappings.remove(addr) {
            mapping.cancel.cancel();
            telemetry.flow_closed(&mapping.flow, "mapping_expired");
        }
    }
    expired.len()
}

/// The upstream -> client return path of one UDP mapping: one bounded task per
/// client mapping, ended by its idle timeout (the mapping's expiry). It shares
/// the mapping's flow session, so reply ordinals continue the flow's sequence.
async fn return_path(
    upstream: Arc<tokio::net::UdpSocket>,
    listener: Arc<tokio::net::UdpSocket>,
    client: SocketAddr,
    telemetry: RelayTelemetry,
    flow: RelayFlow,
    session: Option<flags::Session>,
    cancel: CancellationToken,
) {
    let mut buffer = vec![0u8; MAX_DATAGRAM_BYTES];
    let mut session = session;
    loop {
        let received = tokio::select! {
            _ = cancel.cancelled() => {
                telemetry.flow_closed(&flow, "listener_stopped");
                return;
            }
            received = tokio::time::timeout(UDP_IDLE, upstream.recv(&mut buffer)) => received,
        };
        match received {
            Err(_elapsed) => {
                telemetry.flow_closed(&flow, "mapping_expired");
                return;
            }
            Ok(Err(_)) => {
                telemetry.flow_closed(&flow, "error");
                return;
            }
            Ok(Ok(0)) => continue,
            Ok(Ok(n)) => {
                let chunk = &buffer[..n];
                let forwarded: Vec<u8> = match session.as_mut() {
                    Some(session) => session.feed(chunk, true),
                    None => chunk.to_vec(),
                };
                telemetry.bytes(&flow, Direction::ServerToClient, &forwarded, true);
                if listener.send_to(&forwarded, client).await.is_err() {
                    telemetry.flow_closed(&flow, "error");
                    return;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;
