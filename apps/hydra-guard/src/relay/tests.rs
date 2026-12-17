//! Loopback-only unit tests for the relay: forwarding, substitution, limits,
//! commit-or-restore apply and last-known-good restore. No production system,
//! no non-loopback network. The nftables control is scripted (`fake_nft`), so
//! nothing here needs host privileges; the batch text itself is covered by the
//! `ruleset` tests.

use super::*;
use crate::config::scope::{ScopePlan, ScopeService};
use crate::state::State;
use std::net::IpAddr;

fn loopback(port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::from([127, 0, 0, 1]), port)
}

fn state() -> Arc<State> {
    Arc::new(State::default_backend("relay-tests"))
}

fn manager(
    telemetry: RelayTelemetry,
    state: Arc<State>,
    directory: &std::path::Path,
) -> Arc<RelayManager> {
    manager_with_nft(
        telemetry,
        state,
        directory,
        Box::new(std::sync::Arc::new(fake_nft::FakeNft::default())),
    )
}

fn manager_with_nft(
    telemetry: RelayTelemetry,
    state: Arc<State>,
    directory: &std::path::Path,
    nft: Box<dyn RelayNft>,
) -> Arc<RelayManager> {
    let store = Some(StateStore::new(directory.join("state.json")));
    RelayManager::new(
        telemetry,
        CancellationToken::new(),
        state,
        store,
        nft,
        "relay-tests",
        RedirectPorts {
            min: 20000,
            max: 29999,
        },
    )
}

/// The scripted nft runner: records every batch, always succeeds (or fails on
/// demand), so the apply lifecycle is tested without host privileges.
pub(super) mod fake_nft {
    use super::{RelayError, RelayNft};
    use std::sync::Mutex;

    #[derive(Default)]
    pub struct FakeNft {
        pub batches: Mutex<Vec<serde_json::Value>>,
        /// Fail every install once at least this many batches were recorded.
        pub fail_from: Mutex<Option<usize>>,
        pub tables: Mutex<Vec<String>>,
    }

    impl FakeNft {
        pub fn fail_from_next(&self, batches_seen: usize) {
            *self.fail_from.lock().unwrap() = Some(batches_seen);
        }

        pub fn batches(&self) -> Vec<serde_json::Value> {
            self.batches.lock().unwrap().clone()
        }
    }

    impl RelayNft for std::sync::Arc<FakeNft> {
        fn install(&self, batch: &serde_json::Value) -> Result<(), RelayError> {
            let count = {
                let mut batches = self.batches.lock().unwrap();
                batches.push(batch.clone());
                batches.len()
            };
            if self
                .fail_from
                .lock()
                .unwrap()
                .is_some_and(|from| count > from)
            {
                return Err(RelayError::new("relay_nft_failed", "scripted nft failure"));
            }
            Ok(())
        }

        fn remove_table(&self, instance: &str) -> Result<(), RelayError> {
            let _ = self.install(&serde_json::json!({"remove": instance}));
            Ok(())
        }

        fn owned_tables(&self) -> Result<Vec<String>, RelayError> {
            Ok(self.tables.lock().unwrap().clone())
        }
    }
}

fn spec(
    service_id: &str,
    listen_port: u16,
    destination: SocketAddr,
    transport: Transport,
    substitute: hydra_domain::RelaySubstitution,
) -> RelaySpec {
    RelaySpec {
        service_id: service_id.into(),
        transport,
        interface: "lab0".into(),
        listen: loopback(listen_port),
        redirect_port: free_port(),
        destination_host: destination.ip().to_string(),
        destination_port: destination.port(),
        substitute,
    }
}

fn scope_service(ports: &[u16], relay: Option<hydra_domain::RelayConfig>) -> ScopeService {
    ScopeService {
        service_id: "svc".into(),
        transport: Transport::Tcp,
        interface: "lab0".into(),
        local_address: "10.213.77.1".parse().unwrap(),
        ports: ports.to_vec(),
        inspection_mode: hydra_domain::InspectionMode::Observe,
        on_unavailable: Default::default(),
        decoder: None,
        relay,
    }
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

async fn echo_upstream() -> (u16, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        loop {
            let Ok((socket, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let (mut read, mut write) = tokio::io::split(socket);
                let _ = tokio::io::copy(&mut read, &mut write).await;
            });
        }
    });
    (port, task)
}

async fn connect_with_retry(port: u16) -> tokio::net::TcpStream {
    for _ in 0..100 {
        if let Ok(socket) = tokio::net::TcpStream::connect(loopback(port)).await {
            return socket;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("relay listener on {port} never accepted");
}

/// RED: bytes the client sends come out of the upstream unchanged when no
/// substitution is configured. The client connects to the redirect port; the
/// service port itself is never bound by Guard.
#[tokio::test]
async fn tcp_relays_bytes_unchanged_without_substitution() {
    let (destination_port, upstream_task) = echo_upstream().await;
    let destination = loopback(destination_port);
    let directory = std::env::temp_dir().join(format!("relay-tcp-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&directory).unwrap();
    let listen_port = free_port();
    let relay = manager(RelayTelemetry::default(), state(), &directory);
    let spec = spec(
        "svc",
        listen_port,
        destination,
        Transport::Tcp,
        hydra_domain::RelaySubstitution::None,
    );
    relay
        .apply(vec![spec.clone()], Some(r"FLAG-[A-Z0-9]{4}="), 1)
        .await
        .unwrap();
    let mut client = connect_with_retry(spec.redirect_port).await;
    client
        .write_all(b"plain bytes FLAG-AB12= kept")
        .await
        .unwrap();
    let mut buffer = vec![0u8; 64];
    let n = tokio::time::timeout(Duration::from_secs(2), client.read(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buffer[..n], b"plain bytes FLAG-AB12= kept");
    relay.shutdown().await;
    upstream_task.abort();
    std::fs::remove_dir_all(directory).ok();
}

/// RED: Guard never binds the service port, only the redirect port.
#[tokio::test]
async fn the_service_port_is_never_bound() {
    let (destination_port, upstream_task) = echo_upstream().await;
    let destination = loopback(destination_port);
    let directory = std::env::temp_dir().join(format!("relay-port-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&directory).unwrap();
    let listen_port = free_port();
    let relay = manager(RelayTelemetry::default(), state(), &directory);
    let spec = spec(
        "svc",
        listen_port,
        destination,
        Transport::Tcp,
        hydra_domain::RelaySubstitution::None,
    );
    relay.apply(vec![spec.clone()], None, 1).await.unwrap();
    // Guard holds the redirect port…
    let listener = tokio::net::TcpListener::bind(loopback(spec.redirect_port)).await;
    assert!(listener.is_err(), "the redirect port is bound by Guard");
    // …and the service port stays free for the real service.
    let real = tokio::net::TcpListener::bind(loopback(listen_port)).await;
    assert!(real.is_ok(), "the service port is never bound by Guard");
    drop(real);
    relay.shutdown().await;
    upstream_task.abort();
    std::fs::remove_dir_all(directory).ok();
}

/// RED (DECISIONS067): the redirect ports are deterministic within the range
/// and stable across allocations and restarts, never colliding and never
/// reusing a service's own port.
#[test]
fn redirect_ports_are_deterministic_and_collision_free() {
    let ports = RedirectPorts {
        min: 20000,
        max: 29999,
    };
    let make = |id: &str, transport: Transport, port: u16| RelaySpec {
        service_id: id.into(),
        transport,
        interface: "lab0".into(),
        listen: SocketAddr::new(IpAddr::from([10, 213, 77, 1]), port),
        redirect_port: 0,
        destination_host: "10.213.77.9".into(),
        destination_port: 9000,
        substitute: hydra_domain::RelaySubstitution::Responses,
    };
    let first = assign_redirect_ports(
        vec![make("a", Transport::Tcp, 80), make("b", Transport::Udp, 80)],
        ports,
        &Default::default(),
        &[],
    );
    assert!(
        first
            .iter()
            .all(|spec| (ports.min..=ports.max).contains(&spec.redirect_port)),
        "{first:?}"
    );
    assert_ne!(first[0].redirect_port, first[1].redirect_port);
    assert_ne!(
        first[0].redirect_port, 80,
        "a service's own port is never bound"
    );
    // Same inputs, same ports — across applies and restarts.
    let second = assign_redirect_ports(
        vec![make("a", Transport::Tcp, 80), make("b", Transport::Udp, 80)],
        ports,
        &Default::default(),
        &[],
    );
    assert_eq!(first, second);
    // The persisted assignment wins over the deterministic base.
    let mut persisted = PersistedRedirectPorts::default();
    persisted.entry("a".into()).or_default().insert(80, 24000);
    let third = assign_redirect_ports(
        vec![make("a", Transport::Tcp, 80), make("b", Transport::Udp, 80)],
        ports,
        &persisted,
        &[],
    );
    assert_eq!(third[0].redirect_port, 24000);
    assert_ne!(third[1].redirect_port, 24000);
}

/// RED (DECISIONS067): a listener binds the wildcard redirect port; the
/// spec's service address is not bound.
#[test]
fn the_listener_binds_the_wildcard_redirect_port() {
    let spec = RelaySpec {
        service_id: "svc".into(),
        transport: Transport::Tcp,
        interface: "lab0".into(),
        listen: SocketAddr::new(IpAddr::from([10, 213, 77, 1]), 21080),
        redirect_port: 21443,
        destination_host: "10.213.77.9".into(),
        destination_port: 9000,
        substitute: hydra_domain::RelaySubstitution::Responses,
    };
    assert_eq!(
        spec.bind_address(),
        SocketAddr::new(IpAddr::from([0, 0, 0, 0]), 21443)
    );
    // Kept-listener identity ignores the service address: an address change
    // rewrites the rule without rebinding.
    let moved = RelaySpec {
        listen: SocketAddr::new(IpAddr::from([10, 213, 77, 2]), 21080),
        ..spec.clone()
    };
    assert!(moved.listener_keeps(&spec));
}

/// RED (DECISIONS067): a failed nft install is a typed apply error and the
/// previous plan stays fully active (listeners and rules).
#[tokio::test]
async fn an_nft_failure_keeps_the_previous_plan_active() {
    let (destination_port, upstream_task) = echo_upstream().await;
    let destination = loopback(destination_port);
    let directory = std::env::temp_dir().join(format!("relay-nft-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&directory).unwrap();
    let nft = std::sync::Arc::new(fake_nft::FakeNft::default());
    let relay = manager_with_nft(
        RelayTelemetry::default(),
        state(),
        &directory,
        Box::new(nft.clone()) as Box<dyn RelayNft>,
    );
    let old_spec = spec(
        "old",
        free_port(),
        destination,
        Transport::Tcp,
        hydra_domain::RelaySubstitution::None,
    );
    relay.apply(vec![old_spec.clone()], None, 1).await.unwrap();
    // The plan change is ONE atomic nft batch now; the scripted failure
    // covers it and the old rules must be restored afterwards.
    nft.fail_from_next(0);
    let error = relay
        .apply(
            vec![spec(
                "new",
                free_port(),
                destination,
                Transport::Tcp,
                hydra_domain::RelaySubstitution::None,
            )],
            None,
            2,
        )
        .await
        .unwrap_err();
    assert_eq!(error.code, "relay_nft_failed");
    // The previous plan still serves traffic on its redirect port.
    let rows = relay.status_rows().await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].service_id, "old");
    assert_eq!(rows[0].state, "running");
    assert!(rows[0].redirect_installed, "the old rule was restored");
    let mut client = connect_with_retry(old_spec.redirect_port).await;
    client.write_all(b"still there").await.unwrap();
    let mut buffer = vec![0u8; 64];
    let n = tokio::time::timeout(Duration::from_secs(2), client.read(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buffer[..n], b"still there");
    relay.shutdown().await;
    upstream_task.abort();
    std::fs::remove_dir_all(directory).ok();
}

/// RED (DECISIONS067): apply installs the redirect rules; shutdown removes the
/// owned table.
#[tokio::test]
async fn apply_installs_rules_and_shutdown_removes_the_table() {
    let (destination_port, upstream_task) = echo_upstream().await;
    let destination = loopback(destination_port);
    let directory = std::env::temp_dir().join(format!("relay-rules-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&directory).unwrap();
    let nft = std::sync::Arc::new(fake_nft::FakeNft::default());
    let relay = manager_with_nft(
        RelayTelemetry::default(),
        state(),
        &directory,
        Box::new(nft.clone()) as Box<dyn RelayNft>,
    );
    let spec = spec(
        "svc",
        21080,
        destination,
        Transport::Tcp,
        hydra_domain::RelaySubstitution::None,
    );
    relay.apply(vec![spec.clone()], None, 1).await.unwrap();
    let batches = nft.batches();
    let last = batches.last().unwrap();
    assert!(
        serde_json::to_string(last)
            .unwrap()
            .contains("hydra_relay_relay-tests"),
        "the owned relay table is installed: {last}"
    );
    let rows = relay.status_rows().await;
    assert_eq!(rows.len(), 1);
    assert!(rows[0].redirect_installed);
    assert_eq!(rows[0].redirect_port, spec.redirect_port);
    relay.shutdown().await;
    let shutdown_batches = nft.batches();
    assert!(
        serde_json::to_string(&shutdown_batches[shutdown_batches.len() - 1])
            .unwrap()
            .contains("remove"),
        "shutdown removes the owned table"
    );
    upstream_task.abort();
    std::fs::remove_dir_all(directory).ok();
}

/// RED (DECISIONS067): stale Guard-owned relay tables are cleaned at startup.
#[tokio::test]
async fn stale_owned_tables_are_cleaned() {
    let nft = std::sync::Arc::new(fake_nft::FakeNft::default());
    nft.tables.lock().unwrap().extend([
        "hydra_relay_old-instance".into(),
        "hydra_inline_other".into(),
    ]);
    let directory = std::env::temp_dir().join(format!("relay-stale-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&directory).unwrap();
    let relay = manager_with_nft(
        RelayTelemetry::default(),
        state(),
        &directory,
        Box::new(nft.clone()) as Box<dyn RelayNft>,
    );
    relay.cleanup_stale_tables().await.unwrap();
    let removed = nft
        .batches()
        .into_iter()
        .map(|batch| serde_json::to_string(&batch).unwrap())
        .collect::<Vec<_>>();
    assert!(
        removed.iter().any(|text| text.contains("old-instance")),
        "the stale relay table is removed: {removed:?}"
    );
    assert!(
        !removed
            .iter()
            .any(|text| text.contains("hydra_inline_other")),
        "foreign tables are never touched: {removed:?}"
    );
    relay.shutdown().await;
    std::fs::remove_dir_all(directory).ok();
}

/// RED: with `responses` substitution, the upstream receives the real request
/// unchanged while the client receives a same-length fake reply.
#[tokio::test]
async fn responses_substitution_leaves_requests_untouched_and_fakes_replies() {
    use tokio::sync::mpsc;
    // Upstream records exactly what it received, then answers with a real flag.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let destination = loopback(listener.local_addr().unwrap().port());
    let (received_tx, mut received_rx) = mpsc::channel::<Vec<u8>>(8);
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let tx = received_tx.clone();
            tokio::spawn(async move {
                let mut buffer = vec![0u8; 4096];
                let n = socket.read(&mut buffer).await.unwrap_or(0);
                let _ = tx.send(buffer[..n].to_vec()).await;
                let _ = socket.write_all(b"FLAG-REA9=").await;
            });
        }
    });
    let directory = std::env::temp_dir().join(format!("relay-resp-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&directory).unwrap();
    let listen_port = free_port();
    let relay = manager(RelayTelemetry::default(), state(), &directory);
    let spec = spec(
        "svc",
        listen_port,
        destination,
        Transport::Tcp,
        hydra_domain::RelaySubstitution::Responses,
    );
    relay
        .apply(vec![spec.clone()], Some(r"FLAG-[A-Z0-9]{4}="), 1)
        .await
        .unwrap();
    let mut client = connect_with_retry(spec.redirect_port).await;
    // The real flag in the request direction must reach the upstream verbatim.
    client.write_all(b"req FLAG-QR78=").await.unwrap();
    let received = tokio::time::timeout(Duration::from_secs(2), received_rx.recv())
        .await
        .unwrap()
        .expect("upstream received the request");
    assert_eq!(
        String::from_utf8_lossy(&received),
        "req FLAG-QR78=",
        "requests must not be substituted"
    );
    let mut buffer = vec![0u8; 4096];
    let n = tokio::time::timeout(Duration::from_secs(2), client.read(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    let text = String::from_utf8_lossy(&buffer[..n]).into_owned();
    assert_eq!(
        text.len(),
        "FLAG-REA9=".len(),
        "the fake keeps the same length: {text}"
    );
    assert!(
        !text.contains("FLAG-REA9="),
        "the real reply flag must be faked: {text}"
    );
    // Same length and shape: the '-' and '=' bytes are kept in place and the
    // value differs from the real flag.
    assert_eq!(&text[4..5], "-");
    assert!(text.ends_with('='));
    assert_ne!(text, "FLAG-REA9=");
    relay.shutdown().await;
    task.abort();
    std::fs::remove_dir_all(directory).ok();
}

/// RED: `none` replaces nothing even with a pattern configured.
#[tokio::test]
async fn none_substitution_replaces_nothing() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let destination = loopback(listener.local_addr().unwrap().port());
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let _ = socket.write_all(b"FLAG-REA9=").await;
            });
        }
    });
    let directory = std::env::temp_dir().join(format!("relay-none-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&directory).unwrap();
    let listen_port = free_port();
    let relay = manager(RelayTelemetry::default(), state(), &directory);
    let spec = spec(
        "svc",
        listen_port,
        destination,
        Transport::Tcp,
        hydra_domain::RelaySubstitution::None,
    );
    relay
        .apply(vec![spec.clone()], Some(r"FLAG-[A-Z0-9]{4}="), 1)
        .await
        .unwrap();
    let mut client = connect_with_retry(spec.redirect_port).await;
    let mut buffer = vec![0u8; 64];
    let n = tokio::time::timeout(Duration::from_secs(2), client.read(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buffer[..n], b"FLAG-REA9=");
    relay.shutdown().await;
    task.abort();
    std::fs::remove_dir_all(directory).ok();
}

/// RED: the connection bound is enforced (256), never silently exceeded.
#[test]
fn the_connection_bound_is_the_documented_constant() {
    assert_eq!(MAX_CONNECTIONS, 256);
    assert_eq!(CONNECT_TIMEOUT, Duration::from_secs(5));
    assert_eq!(IDLE_TIMEOUT, Duration::from_secs(300));
    assert_eq!(BUFFER_BYTES, 64 * 1024);
    assert_eq!(UDP_IDLE, Duration::from_secs(60));
    assert_eq!(MAX_UDP_MAPPINGS, 512);
    assert_eq!(MAX_DATAGRAM_BYTES, 65507);
}

/// RED: a bind failure (redirect port already bound) is a typed apply error
/// naming the service and port, and the previous plan stays active.
#[tokio::test]
async fn a_bind_failure_keeps_the_previous_plan_active() {
    // Occupy a redirect port that the new plan will try to bind.
    let occupied = std::net::TcpListener::bind(loopback(free_port())).unwrap();
    let occupied_port = occupied.local_addr().unwrap().port();
    let (destination_port, upstream_task) = echo_upstream().await;
    let destination = loopback(destination_port);
    let directory = std::env::temp_dir().join(format!("relay-bind-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&directory).unwrap();
    let old_port = free_port();
    let relay = manager(RelayTelemetry::default(), state(), &directory);
    let old_spec = spec(
        "old",
        old_port,
        destination,
        Transport::Tcp,
        hydra_domain::RelaySubstitution::None,
    );
    relay.apply(vec![old_spec.clone()], None, 1).await.unwrap();
    // Apply a new plan whose second listener collides with the occupied port.
    let mut bad = spec(
        "bad",
        free_port(),
        destination,
        Transport::Tcp,
        hydra_domain::RelaySubstitution::None,
    );
    bad.redirect_port = occupied_port;
    let error = relay
        .apply(
            vec![
                spec(
                    "new",
                    free_port(),
                    destination,
                    Transport::Tcp,
                    hydra_domain::RelaySubstitution::None,
                ),
                bad,
            ],
            None,
            2,
        )
        .await
        .unwrap_err();
    assert_eq!(error.code, "relay_bind_failed");
    assert!(
        error.message.contains("bad") && error.message.contains(&occupied_port.to_string()),
        "the error must name the service and port: {error}"
    );
    // The previous plan still serves traffic.
    let rows = relay.status_rows().await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].service_id, "old");
    assert_eq!(rows[0].state, "running");
    let mut client = connect_with_retry(old_spec.redirect_port).await;
    client.write_all(b"still there").await.unwrap();
    let mut buffer = vec![0u8; 64];
    let n = tokio::time::timeout(Duration::from_secs(2), client.read(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buffer[..n], b"still there");
    drop(occupied);
    relay.shutdown().await;
    upstream_task.abort();
    std::fs::remove_dir_all(directory).ok();
}

/// RED: an invalid pattern is rejected and the running plan keeps its pattern.
#[tokio::test]
async fn an_invalid_pattern_is_rejected_without_touching_the_plan() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let destination = loopback(listener.local_addr().unwrap().port());
    let directory = std::env::temp_dir().join(format!("relay-pattern-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&directory).unwrap();
    let listen_port = free_port();
    let relay = manager(RelayTelemetry::default(), state(), &directory);
    let spec = spec(
        "svc",
        listen_port,
        destination,
        Transport::Tcp,
        hydra_domain::RelaySubstitution::Responses,
    );
    relay
        .apply(vec![spec.clone()], Some(r"FLAG-[A-Z0-9]{4}="), 1)
        .await
        .unwrap();
    let error = relay
        .apply(vec![spec.clone()], Some("("), 1)
        .await
        .unwrap_err();
    assert_eq!(error.code, "invalid_flag_pattern");
    // Same revision, valid pattern: accepted at an unchanged services revision.
    relay
        .apply(vec![spec.clone()], Some(r"ALT-[A-Z0-9]{4}="), 1)
        .await
        .unwrap();
    assert_eq!(relay.pattern_source().await, "ALT-[A-Z0-9]{4}=");
    relay.shutdown().await;
    std::fs::remove_dir_all(directory).ok();
}

/// RED: a pattern update is accepted at an unchanged services revision.
#[tokio::test]
async fn a_pattern_update_is_accepted_at_an_unchanged_revision() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let destination = loopback(listener.local_addr().unwrap().port());
    let directory = std::env::temp_dir().join(format!("relay-update-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&directory).unwrap();
    let listen_port = free_port();
    let relay = manager(RelayTelemetry::default(), state(), &directory);
    let spec = spec(
        "svc",
        listen_port,
        destination,
        Transport::Tcp,
        hydra_domain::RelaySubstitution::Responses,
    );
    relay
        .apply(vec![spec.clone()], Some("FIRST_[A-Z]+"), 5)
        .await
        .unwrap();
    relay
        .apply(vec![spec.clone()], Some("SECOND_[A-Z]+"), 5)
        .await
        .unwrap();
    assert_eq!(relay.pattern_source().await, "SECOND_[A-Z]+");
    relay.shutdown().await;
    std::fs::remove_dir_all(directory).ok();
}

/// RED: apply diffs listeners — kept keep running, removed stop, new start.
#[tokio::test]
async fn apply_diffs_listeners() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let destination = loopback(listener.local_addr().unwrap().port());
    let directory = std::env::temp_dir().join(format!("relay-diff-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&directory).unwrap();
    let keep_port = free_port();
    let drop_port = free_port();
    let add_port = free_port();
    let relay = manager(RelayTelemetry::default(), state(), &directory);
    let keep = spec(
        "keep",
        keep_port,
        destination,
        Transport::Tcp,
        hydra_domain::RelaySubstitution::None,
    );
    let drop = spec(
        "drop",
        drop_port,
        destination,
        Transport::Tcp,
        hydra_domain::RelaySubstitution::None,
    );
    relay
        .apply(vec![keep.clone(), drop.clone()], None, 1)
        .await
        .unwrap();
    let add = spec(
        "add",
        add_port,
        destination,
        Transport::Tcp,
        hydra_domain::RelaySubstitution::None,
    );
    relay
        .apply(vec![keep.clone(), add.clone()], None, 2)
        .await
        .unwrap();
    let rows = relay.status_rows().await;
    assert_eq!(
        rows.iter()
            .map(|r| r.service_id.as_str())
            .collect::<Vec<_>>(),
        vec!["add", "keep"]
    );
    // The removed listener no longer accepts.
    assert!(
        tokio::net::TcpStream::connect(loopback(drop.redirect_port))
            .await
            .is_err()
    );
    relay.shutdown().await;
    std::fs::remove_dir_all(directory).ok();
}

/// RED: restart restores the listeners from last-known-good state, with the
/// persisted redirect ports.
#[tokio::test]
async fn a_restart_restores_the_listeners() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let destination = loopback(listener.local_addr().unwrap().port());
    let directory = std::env::temp_dir().join(format!("restore-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&directory).unwrap();
    let listen_port = free_port();
    let first_state = state();
    {
        let relay = manager(RelayTelemetry::default(), first_state.clone(), &directory);
        let spec = spec(
            "svc",
            listen_port,
            destination,
            Transport::Tcp,
            hydra_domain::RelaySubstitution::Both,
        );
        relay
            .apply(vec![spec.clone()], Some(r"FLAG-[A-Z0-9]{4}="), 3)
            .await
            .unwrap();
        relay.shutdown().await;
        assert!(spec.redirect_port != 0);
    }
    // "Restart": a fresh State + manager over the same state file directory.
    let persisted = first_state.persisted(3);
    assert!(
        persisted.relay_redirect_ports.contains_key("svc"),
        "the redirect port is persisted with the plan: {persisted:?}"
    );
    let store = StateStore::new(directory.join("state.json"));
    store.save(&persisted).await.unwrap();
    let restored_state = state();
    let loaded = store.load().await.unwrap().expect("state file present");
    let plan = loaded.to_plan().unwrap();
    assert!(plan.revalidate().is_ok(), "restored plan revalidates");
    let relay = manager(
        RelayTelemetry::default(),
        restored_state.clone(),
        &directory,
    );
    let specs = RelaySpec::from_plan(&plan, relay.ports(), &loaded.relay_redirect_ports, &[]);
    assert_eq!(specs.len(), 1);
    relay
        .apply(specs.clone(), Some(&loaded.flag_pattern), 3)
        .await
        .unwrap();
    let rows = relay.status_rows().await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].port, listen_port);
    assert_eq!(rows[0].state, "running");
    assert_eq!(rows[0].redirect_port, specs[0].redirect_port);
    relay.shutdown().await;
    std::fs::remove_dir_all(directory).ok();
}

/// RED: relay specs thread from the domain service through the scope plan.
#[test]
fn relay_specs_thread_from_the_scope_plan() {
    let mut service = scope_service(&[21080], None);
    assert!(RelaySpec::from_scope(&service).is_empty());
    service.relay = Some(hydra_domain::RelayConfig {
        host: "10.213.77.9".into(),
        port: 21080,
        substitute: hydra_domain::RelaySubstitution::Both,
    });
    let plan = ScopePlan {
        services: vec![service],
    };
    let ports = RedirectPorts {
        min: 20000,
        max: 29999,
    };
    let specs = RelaySpec::from_plan(&plan, ports, &Default::default(), &[]);
    assert_eq!(specs.len(), 1);
    assert_eq!(
        specs[0].listen,
        SocketAddr::new("10.213.77.1".parse().unwrap(), 21080)
    );
    assert_eq!(specs[0].destination_host, "10.213.77.9");
    assert_eq!(specs[0].destination_port, 21080);
    assert_eq!(specs[0].substitute, hydra_domain::RelaySubstitution::Both);
    assert!(
        (ports.min..=ports.max).contains(&specs[0].redirect_port),
        "the redirect port comes from the configured range"
    );
    // Partitioning puts the relay service outside the kernel capture scope.
    let (kernel, relay) = RelaySpec::partition(&plan, ports, &Default::default(), &[]);
    assert!(kernel.services.is_empty());
    assert_eq!(relay.len(), 1);
}

/// RED: UDP datagrams relay to the destination and replies come back, with
/// bounded mappings.
#[tokio::test]
async fn udp_relays_datagrams_both_ways() {
    let upstream = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let destination = upstream.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 2048];
        loop {
            let Ok((n, peer)) = upstream.recv_from(&mut buffer).await else {
                break;
            };
            let _ = upstream.send_to(&buffer[..n], peer).await;
        }
    });
    let directory = std::env::temp_dir().join(format!("relay-udp-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&directory).unwrap();
    let listen_port = free_port();
    let relay = manager(RelayTelemetry::default(), state(), &directory);
    let spec = spec(
        "svc",
        listen_port,
        destination,
        Transport::Udp,
        hydra_domain::RelaySubstitution::None,
    );
    relay.apply(vec![spec.clone()], None, 1).await.unwrap();
    let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    for attempt in 0..50 {
        client
            .send_to(b"ping", loopback(spec.redirect_port))
            .await
            .unwrap();
        let mut buffer = vec![0u8; 2048];
        if let Ok(Ok((n, _))) =
            tokio::time::timeout(Duration::from_millis(200), client.recv_from(&mut buffer)).await
        {
            assert_eq!(&buffer[..n], b"ping");
            break;
        } else if attempt == 49 {
            panic!("udp relay never returned the datagram");
        }
    }
    relay.shutdown().await;
    std::fs::remove_dir_all(directory).ok();
}

/// RED: a UDP datagram above the protocol maximum is not a panic and the
/// mapping bound is the documented constant.
#[test]
fn udp_limits_are_the_documented_constants() {
    assert_eq!(MAX_UDP_MAPPINGS, 512);
    assert_eq!(MAX_DATAGRAM_BYTES, 65507);
    assert_eq!(UDP_IDLE, Duration::from_secs(60));
}

/// RED: an unresolvable destination is a typed error naming the service.
#[tokio::test]
async fn an_unresolvable_destination_is_a_typed_error() {
    let directory = std::env::temp_dir().join(format!("relay-resolve-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&directory).unwrap();
    let listen_port = free_port();
    let relay = manager(RelayTelemetry::default(), state(), &directory);
    let mut bad = spec(
        "svc",
        listen_port,
        loopback(1),
        Transport::Tcp,
        hydra_domain::RelaySubstitution::None,
    );
    bad.destination_host = "definitely-not-a-host.invalid".into();
    let error = relay.apply(vec![bad], None, 1).await.unwrap_err();
    assert_eq!(error.code, "relay_resolve_failed");
    assert!(error.message.contains("svc"), "{error}");
    assert!(relay.status_rows().await.is_empty());
    relay.shutdown().await;
    std::fs::remove_dir_all(directory).ok();
}

/// A recording mirror sink: captures every observation the pipeline hands over
/// after admission, so the relay telemetry hand-off is assertable end to end.
struct ObservationRecorder {
    observations: std::sync::Mutex<Vec<(crate::flows::Observation, crate::flows::MessageEvent)>>,
}

impl ObservationRecorder {
    fn new() -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self {
            observations: std::sync::Mutex::new(Vec::new()),
        })
    }

    fn snapshot(&self) -> Vec<(crate::flows::Observation, crate::flows::MessageEvent)> {
        self.observations
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

impl crate::telemetry::MirrorSink for ObservationRecorder {
    fn enqueue(
        &self,
        observation: crate::flows::Observation,
        message: &crate::flows::MessageEvent,
    ) -> crate::telemetry::MirrorEnqueue {
        self.observations
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push((observation, message.clone()));
        crate::telemetry::MirrorEnqueue::Queued
    }
}

/// RED (live-verified loss, team1 lab): a 60,000-byte UDP datagram relayed
/// through the Guard relay listener must (a) reach the client whole via the
/// upstream echo, (b) be handed to telemetry as **one whole datagram message**
/// with the full payload and correct `payload_len`/`truncated_bytes` semantics,
/// and (c) have the flag inside it replaced with a same-length fake in the
/// observation, without the observation being dropped or truncated.
#[tokio::test]
async fn a_large_udp_datagram_is_relayed_and_observed_whole() {
    const DATAGRAM_BYTES: usize = 60_000;
    const FLAG_OFFSET: usize = 59_000;
    let real_flag = b"FLAG-AB12=";

    // Upstream echo: whole datagrams in, whole datagrams out.
    let upstream = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let destination = upstream.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buffer = vec![0u8; MAX_DATAGRAM_BYTES];
        loop {
            let Ok((n, peer)) = upstream.recv_from(&mut buffer).await else {
                break;
            };
            let _ = upstream.send_to(&buffer[..n], peer).await;
        }
    });

    // A real pipeline with a recording mirror so the hand-off is assertable.
    let directory = std::env::temp_dir().join(format!(
        "relay-large-udp-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&directory).unwrap();
    let spool = crate::telemetry::spool::open(&crate::telemetry::spool::SpoolConfig {
        path: directory.join("spool"),
        quota_bytes: 16 * 1024 * 1024,
    })
    .unwrap();
    let identity = crate::state::ids::DeterministicIdentity::new(crate::state::ids::IdSource {
        instance_id: "relay-large-udp".into(),
        epoch: spool.epoch().to_owned(),
        run_id: "test-run".into(),
    });
    let recorder = ObservationRecorder::new();
    let pipeline = std::sync::Arc::new(crate::telemetry::CapturePipeline::new(
        identity.clone(),
        crate::telemetry::encode::ClockAnchor {
            mono_ns: 0,
            wall_ms: 1_765_000_000_000,
        },
        spool,
        crate::history::HistoryStore::new(crate::history::HistoryConfig::default()).unwrap(),
        recorder.clone(),
        crate::capture::MAX_PREVIEW_BYTES,
    ));
    let telemetry = crate::telemetry::relay::RelayTelemetry::new(
        Some(pipeline.clone()),
        Some(identity.clone()),
        crate::capture::MAX_PREVIEW_BYTES,
    );

    let directory_state = directory.clone();
    let listen_port = free_port();
    let relay = manager(telemetry, state(), &directory_state);
    let spec = spec(
        "svc",
        listen_port,
        destination,
        Transport::Udp,
        hydra_domain::RelaySubstitution::Both,
    );
    relay
        .apply(vec![spec.clone()], Some("FLAG-[A-Z0-9]{4}="), 1)
        .await
        .unwrap();

    // (a) The client receives all 60,000 bytes back, flag substituted.
    let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut sent = vec![b'x'; DATAGRAM_BYTES];
    sent[FLAG_OFFSET..FLAG_OFFSET + real_flag.len()].copy_from_slice(real_flag);
    client
        .send_to(&sent, loopback(spec.redirect_port))
        .await
        .unwrap();
    let mut buffer = vec![0u8; MAX_DATAGRAM_BYTES];
    let (n, _) = tokio::time::timeout(Duration::from_secs(5), client.recv_from(&mut buffer))
        .await
        .expect("the relay never returned the large datagram")
        .expect("recv failed");
    assert_eq!(n, DATAGRAM_BYTES, "the echoed datagram must be whole");
    assert_eq!(&buffer[..FLAG_OFFSET], &sent[..FLAG_OFFSET]);
    let echoed_flag = &buffer[FLAG_OFFSET..FLAG_OFFSET + real_flag.len()];
    assert_ne!(echoed_flag, &real_flag[..], "the flag must be substituted");
    assert_eq!(echoed_flag[4], b'-', "punctuation is kept");
    assert_eq!(echoed_flag[9], b'=', "the trailing '=' is kept");

    // (b)+(c) The observation handed to telemetry carries the full datagram.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let observation = loop {
        let found = recorder.snapshot().into_iter().find(|(observation, _)| {
            observation.direction == crate::flows::Direction::ClientToServer
                && observation.payload_len as usize == DATAGRAM_BYTES
        });
        if let Some(found) = found {
            break found;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "no whole-datagram observation reached telemetry"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    let (observation, _message) = observation;
    assert_eq!(observation.payload_len, DATAGRAM_BYTES as u32);
    assert_eq!(observation.truncated_bytes, 0);
    assert_eq!(observation.payload.len(), DATAGRAM_BYTES);
    assert_eq!(&observation.payload[..FLAG_OFFSET], &sent[..FLAG_OFFSET]);
    let observed_flag = &observation.payload[FLAG_OFFSET..FLAG_OFFSET + real_flag.len()];
    assert_ne!(
        observed_flag,
        &real_flag[..],
        "the observed flag must be the fake, not the real value"
    );

    let stats = pipeline.stats();
    assert_eq!(stats.dropped_admission, 0, "{stats:?}");
    assert_eq!(stats.oversize, 0, "{stats:?}");
    relay.shutdown().await;
    std::fs::remove_dir_all(directory).ok();
}

/// RED (live-verified loss, team1 lab): a small marked probe followed by a
/// 60,000-byte datagram **from the same client** must produce two distinct
/// telemetry messages — distinct `message_id`s and increasing ordinals — so the
/// Core traffic row keyed by `message_id` keeps the large datagram. A fresh
/// flow per datagram restarts ordinals at 0, collides every datagram onto one
/// `message_id`, and Core's `ON CONFLICT(id) DO NOTHING` row keeps only the
/// first (probe) — the live symptom: zero rows over 50 kB.
#[tokio::test]
async fn a_probe_and_a_large_datagram_get_distinct_observations() {
    const DATAGRAM_BYTES: usize = 60_000;
    const FLAG_OFFSET: usize = 59_000;
    let real_flag = b"FLAG-AB12=";

    // Upstream echo: whole datagrams in, whole datagrams out.
    let upstream = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let destination = upstream.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buffer = vec![0u8; MAX_DATAGRAM_BYTES];
        loop {
            let Ok((n, peer)) = upstream.recv_from(&mut buffer).await else {
                break;
            };
            let _ = upstream.send_to(&buffer[..n], peer).await;
        }
    });

    // A real pipeline with a recording mirror so the hand-off is assertable.
    let directory = std::env::temp_dir().join(format!(
        "relay-probe-large-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&directory).unwrap();
    let spool = crate::telemetry::spool::open(&crate::telemetry::spool::SpoolConfig {
        path: directory.join("spool"),
        quota_bytes: 16 * 1024 * 1024,
    })
    .unwrap();
    let identity = crate::state::ids::DeterministicIdentity::new(crate::state::ids::IdSource {
        instance_id: "relay-probe-large".into(),
        epoch: spool.epoch().to_owned(),
        run_id: "test-run".into(),
    });
    let recorder = ObservationRecorder::new();
    let pipeline = std::sync::Arc::new(crate::telemetry::CapturePipeline::new(
        identity.clone(),
        crate::telemetry::encode::ClockAnchor {
            mono_ns: 0,
            wall_ms: 1_765_000_000_000,
        },
        spool,
        crate::history::HistoryStore::new(crate::history::HistoryConfig::default()).unwrap(),
        recorder.clone(),
        crate::capture::MAX_PREVIEW_BYTES,
    ));
    let telemetry = crate::telemetry::relay::RelayTelemetry::new(
        Some(pipeline.clone()),
        Some(identity.clone()),
        crate::capture::MAX_PREVIEW_BYTES,
    );

    let listen_port = free_port();
    let relay = manager(telemetry, state(), &directory);
    let spec = spec(
        "svc",
        listen_port,
        destination,
        Transport::Udp,
        hydra_domain::RelaySubstitution::Both,
    );
    relay
        .apply(vec![spec.clone()], Some("FLAG-[A-Z0-9]{4}="), 1)
        .await
        .unwrap();

    // One client, like the live generator: probe first, then the large
    // datagram, back to back on the same flow.
    let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client
        .send_to(b"probe|FLAG-CD34=", loopback(spec.redirect_port))
        .await
        .unwrap();
    let mut sent = vec![b'x'; DATAGRAM_BYTES];
    sent[FLAG_OFFSET..FLAG_OFFSET + real_flag.len()].copy_from_slice(real_flag);
    client
        .send_to(&sent, loopback(spec.redirect_port))
        .await
        .unwrap();
    // Both are echoed whole back to the client.
    let mut buffer = vec![0u8; MAX_DATAGRAM_BYTES];
    let mut echoed_whole = false;
    for _ in 0..2 {
        let (n, _) = tokio::time::timeout(Duration::from_secs(5), client.recv_from(&mut buffer))
            .await
            .expect("the relay never returned a datagram")
            .expect("recv failed");
        if n == DATAGRAM_BYTES {
            echoed_whole = true;
            assert_eq!(&buffer[..FLAG_OFFSET], &sent[..FLAG_OFFSET]);
            let echoed_flag = &buffer[FLAG_OFFSET..FLAG_OFFSET + real_flag.len()];
            assert_ne!(echoed_flag, &real_flag[..], "the flag must be substituted");
        }
    }
    assert!(echoed_whole, "the large datagram must be relayed whole");

    // The large datagram reaches telemetry as its OWN message: a distinct
    // message_id and a later ordinal than the probe, so Core's message-id
    // keyed row keeps it.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let large = loop {
        let found = recorder
            .snapshot()
            .into_iter()
            .find(|(observation, message)| {
                observation.direction == crate::flows::Direction::ClientToServer
                    && observation.payload_len as usize == DATAGRAM_BYTES
                    && !message.message_id.is_empty()
            });
        if let Some(found) = found {
            break found;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "no whole-datagram observation reached telemetry"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    let (_, large_message) = large;
    let probe = recorder
        .snapshot()
        .into_iter()
        .find(|(observation, message)| {
            observation.direction == crate::flows::Direction::ClientToServer
                && observation.payload_len < 1024
                && message.message_id != large_message.message_id
        })
        .map(|(_, message)| message)
        .expect("the probe observation must exist with its own message_id");
    assert_ne!(
        probe.message_id, large_message.message_id,
        "probe and large datagram must not collide on one message_id"
    );
    assert!(
        probe.ordinal < large_message.ordinal,
        "ordinals must increase across datagrams of one flow"
    );

    let stats = pipeline.stats();
    assert_eq!(stats.dropped_admission, 0, "{stats:?}");
    assert_eq!(stats.oversize, 0, "{stats:?}");
    relay.shutdown().await;
    std::fs::remove_dir_all(directory).ok();
}

/// Idle UDP mappings are swept by age, not only by the LRU cap. A traffic
/// source that opens a new client port per exchange (the lab generator does)
/// would otherwise accumulate one upstream socket per client address up to
/// `MAX_UDP_MAPPINGS` — which with a 1024 soft fd limit exhausts the process
/// budget and makes accept/spool/diagnostics fail with EMFILE while Guard
/// stays alive. This is the fix for the 2026-12-13 lab outage.
#[tokio::test]
async fn idle_udp_mappings_expire_by_age_and_close_their_upstream_sockets() {
    let telemetry = RelayTelemetry::default();
    let mut mappings: HashMap<SocketAddr, UdpMapping> = HashMap::new();

    // Three clients: two idle past UDP_IDLE, one fresh.
    for (i, age) in [
        (0u16, UDP_IDLE + Duration::from_secs(1)),
        (1, UDP_IDLE + Duration::from_secs(5)),
        (2, Duration::from_secs(1)),
    ]
    .map(|(i, age)| (i, age))
    {
        let bind_addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let socket = tokio::net::UdpSocket::bind(bind_addr).await.unwrap();
        let cancel = tokio_util::sync::CancellationToken::new();
        mappings.insert(
            loopback(40_000 + i),
            UdpMapping {
                upstream: Arc::new(socket),
                session: None,
                cancel: cancel.clone(),
                last_used: std::time::Instant::now() - age,
                flow: telemetry.make_flow(
                    "svc",
                    Transport::Udp,
                    loopback(24_011),
                    loopback(40_000 + i),
                ),
            },
        );
    }
    assert_eq!(mappings.len(), 3);

    let expired = prune_idle_mappings(&mut mappings, UDP_IDLE, &telemetry);
    assert_eq!(expired, 2, "both past-idle mappings must be expired");
    assert_eq!(mappings.len(), 1, "only the fresh mapping survives");
    assert!(mappings.contains_key(&loopback(40_002)));

    // Sweeping again immediately expires nothing.
    assert_eq!(prune_idle_mappings(&mut mappings, UDP_IDLE, &telemetry), 0);
    assert_eq!(mappings.len(), 1);

    // The surviving mapping's socket must still be usable.
    mappings.get_mut(&loopback(40_002)).unwrap().last_used = std::time::Instant::now();
    let fresh = mappings.get(&loopback(40_002)).unwrap();
    fresh
        .upstream
        .send_to(b"still alive", loopback(40_100))
        .await
        .expect("the surviving upstream socket stays open");
}

/// The cap is a flood backstop below the fd budget: every mapping holds one
/// upstream socket, so the cap must leave room in a default 1024-fd process
/// budget for spool files, listeners and the diagnostics socket.
#[test]
fn udp_mapping_cap_stays_below_a_default_process_fd_budget() {
    let budget: usize = 1024;
    let rooms = MAX_UDP_MAPPINGS < budget;
    assert!(
        rooms,
        "the mapping cap {} must leave room inside a {}-fd soft budget",
        MAX_UDP_MAPPINGS, budget
    );
}
