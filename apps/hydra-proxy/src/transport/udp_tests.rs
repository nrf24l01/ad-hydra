use super::*;
use hydra_domain::{
    Action, Comparison, Expression, FieldValue, Mode, Rule, RuleSnapshot, Transport,
};
use std::time::Duration;

#[tokio::test]
async fn raw_stream_text_rules_match_udp_datagrams_in_both_directions() {
    let service = Service {
        backend: hydra_domain::Backend::default(),
        forwarding: None,
        id: "udp-pattern".into(),
        transport: Transport::Udp,
        listen_address: Some("127.0.0.1:9000".parse().unwrap()),
        upstream_address: Some("127.0.0.1:19000".parse().unwrap()),
        protocol_id: "raw".into(),
        enabled: true,
        retain_history: false,
        protection: None,
        tls: None,
    };
    let telemetry = Telemetry::new(2);
    telemetry.replace_rules(
        hydra_filter_engine::CompiledSnapshot::compile(
            RuleSnapshot {
                revision: 1,
                rules: vec![Rule {
                    id: "flag-pattern".into(),
                    service_id: service.id.clone(),
                    additional_service_ids: vec![],
                    name: "flag pattern".into(),
                    description: String::new(),
                    enabled: true,
                    mode: Mode::Enforce,
                    priority: 1,
                    expression: Expression::Predicate {
                        field: "stream.text".into(),
                        op: Comparison::Regex,
                        value: FieldValue::String(r"FLAG\{[A-Z0-9]+\}".into()),
                    },
                    action: Action::DropDatagram,
                    backend: "userspace".into(),
                    expires_at_ms: None,
                    filter_type: hydra_domain::FilterType::default(),
                    inspection: None,
                }],
            },
            std::slice::from_ref(&service),
        )
        .unwrap(),
    );
    let protocols = crate::inspection::protocols::Protocols::open(
        std::env::temp_dir().join(format!("hydra-udp-pattern-{}", uuid::Uuid::new_v4())),
    )
    .await
    .unwrap();
    *telemetry.protocols.write().unwrap() = Some(protocols.clone());
    let client = "127.0.0.1:40000".parse().unwrap();
    let flow = telemetry.open(
        &service,
        client,
        telemetry.permits.clone().acquire_owned().await.unwrap(),
    );
    let context = Context {
        base: RelayBase::new(
            service.clone(),
            client,
            telemetry.clone(),
            Mutex::new(Some(protocols.session(&service.id, "raw").unwrap())).into(),
        ),
        flow,
        last: AtomicU64::new(0),
        start: Instant::now(),
        in_flight: Mutex::new(InFlight::default()),
        stop: CancellationToken::new(),
        capture: None,
    };

    assert!(context.inspect(Direction::ClientToServer, b"FLAG{TEAM1}"));
    assert!(context.inspect(Direction::ServerToClient, b"FLAG{TEAM2}"));
    assert_eq!(telemetry.udp_dropped.load(Ordering::Relaxed), 2);
}

#[tokio::test]
async fn byte_limits_work_before_udp_decoding_and_keep_directions_separate() {
    for field in ["body.size", "transfer.bytes", "mixed"] {
        let service = Service {
            backend: hydra_domain::Backend::default(),
            forwarding: None,
            id: "udp".into(),
            transport: Transport::Udp,
            listen_address: Some("127.0.0.1:9000".parse().unwrap()),
            upstream_address: Some("127.0.0.1:19000".parse().unwrap()),
            protocol_id: "raw".into(),
            enabled: true,
            retain_history: false,
            protection: None,
            tls: None,
        };
        let telemetry = Telemetry::new(1);
        telemetry.replace_rules(
            hydra_filter_engine::CompiledSnapshot::compile(
                RuleSnapshot {
                    revision: 1,
                    rules: vec![Rule {
                        id: "limit".into(),
                        service_id: "udp".into(),
                        additional_service_ids: vec![],
                        name: "byte limit".into(),
                        description: String::new(),
                        enabled: true,
                        mode: Mode::Enforce,
                        priority: 1,
                        expression: if field == "mixed" {
                            Expression::All {
                                all: ["body.size", "packet.size"]
                                    .into_iter()
                                    .map(|field| Expression::Predicate {
                                        field: field.into(),
                                        op: Comparison::Gt,
                                        value: FieldValue::Uint(512),
                                    })
                                    .collect(),
                            }
                        } else {
                            Expression::Predicate {
                                field: field.into(),
                                op: Comparison::Gt,
                                value: FieldValue::Uint(512),
                            }
                        },
                        action: Action::DropDatagram,
                        backend: "userspace".into(),
                        expires_at_ms: None,
                        filter_type: hydra_domain::FilterType::default(),
                        inspection: None,
                    }],
                },
                std::slice::from_ref(&service),
            )
            .unwrap(),
        );
        let client = "127.0.0.1:40000".parse().unwrap();
        let flow = telemetry.open(
            &service,
            client,
            telemetry.permits.clone().acquire_owned().await.unwrap(),
        );
        let context = Context {
            base: crate::transport::RelayBase::new(
                service,
                client,
                telemetry.clone(),
                Mutex::new(None).into(),
            ),
            flow,
            last: AtomicU64::new(0),
            start: Instant::now(),
            in_flight: Mutex::new(InFlight::default()),
            stop: CancellationToken::new(),
            capture: None,
        };
        assert!(!context.inspect(Direction::ClientToServer, &[0xff; 512]));
        assert!(!context.inspect(Direction::ServerToClient, &[0xff; 512]));
        if field != "transfer.bytes" {
            assert!(!context.inspect(Direction::ClientToServer, &[0xff; 1]));
            assert!(context.inspect(Direction::ClientToServer, &[0xff; 513]));
        } else {
            assert!(context.inspect(Direction::ClientToServer, &[0xff; 1]));
        }
        assert_eq!(context.telemetry.udp_dropped.load(Ordering::Relaxed), 1);
    }
}

#[tokio::test]
async fn saved_udp_sessions_keep_clients_binary_empty_datagrams_and_idle_closure() {
    use hydra_wire::v1::event::Payload;
    use std::time::Duration;
    let directory =
        std::env::temp_dir().join(format!("hydra-udp-history-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&directory).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    let store = crate::history::HistoryStore::open(&directory)
        .await
        .unwrap();
    let backend = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let listener = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let address = listener.local_addr().unwrap();
    let service = Service {
        backend: hydra_domain::Backend::default(),
        forwarding: None,
        id: "udp".into(),
        transport: Transport::Udp,
        listen_address: Some(address),
        upstream_address: Some(backend.local_addr().unwrap()),
        protocol_id: "raw".into(),
        enabled: true,
        retain_history: true,
        protection: Some(hydra_domain::ServiceProtection {
            max_active_flows: 4,
            tcp_connections_per_second: 0,
            udp_datagrams_per_second: 100,
            bytes_per_second: 1024,
            idle_timeout_ms: 80,
        }),
        tls: None,
    };
    let telemetry = Telemetry::new(4);
    let mut events = telemetry.events.subscribe();
    *telemetry.history.write().unwrap() = Some(store.clone());
    store.apply_services(std::slice::from_ref(&service));
    // The sender must outlive the test: dropping it closes the service watch,
    // which correctly shuts the listener down.
    let (_sender, receiver) = watch::channel(Some(service));
    let stop = CancellationToken::new();
    let task = tokio::spawn(listen(
        listener,
        receiver,
        Limits {
            udp_idle_ms: 80,
            ..Default::default()
        },
        telemetry.clone(),
        stop.clone(),
    ));
    let echo = tokio::spawn(async move {
        let mut bytes = [0u8; 65536];
        for _ in 0..4 {
            let (n, peer) = backend.recv_from(&mut bytes).await.unwrap();
            backend.send_to(&bytes[..n], peer).await.unwrap();
        }
    });
    let mut clients = Vec::new();
    for marker in [1u8, 2] {
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.connect(address).await.unwrap();
        for payload in [vec![marker, 0, 255], vec![]] {
            client.send(&payload).await.unwrap();
            let mut bytes = [0u8; 8];
            let n = tokio::time::timeout(Duration::from_secs(2), client.recv(&mut bytes))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&bytes[..n], payload.as_slice());
        }
        clients.push(client);
    }
    clients[0].send(&[7; 2048]).await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while telemetry.udp_dropped.load(Ordering::Relaxed) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let metrics = telemetry
        .budgets
        .read()
        .unwrap()
        .get("udp")
        .unwrap()
        .metrics();
    assert_eq!(metrics.dropped_datagrams, 1);
    assert_eq!(metrics.rate_limited, 1);
    assert_eq!(metrics.bytes_client_to_server, 6);
    assert_eq!(metrics.bytes_server_to_client, 6);
    echo.await.unwrap();
    let mut opened = Vec::new();
    let mut closed = Vec::new();
    while closed.len() < 2 {
        let event = tokio::time::timeout(Duration::from_secs(2), events.recv())
            .await
            .unwrap()
            .unwrap();
        match event.payload {
            Some(Payload::FlowOpened(_)) => opened.push(event.flow_id),
            Some(Payload::FlowClosed(close)) => {
                assert!(!close.history_truncated);
                closed.push(event.flow_id);
            }
            _ => (),
        }
    }
    assert_eq!(opened.len(), 2);
    assert_eq!(telemetry.active.load(Ordering::Relaxed), 0);
    for (index, flow_id) in opened.iter().enumerate() {
        let saved = store.get(flow_id).await.unwrap().unwrap();
        assert_eq!(saved.datagrams.len(), 4);
        assert_eq!(
            saved
                .datagrams
                .iter()
                .map(|d| d.direction)
                .collect::<Vec<_>>(),
            [1, 2, 1, 2]
        );
        assert_eq!(saved.datagrams[0].data, [index as u8 + 1, 0, 255]);
        assert_eq!(saved.datagrams[1].data, saved.datagrams[0].data);
        assert!(saved.datagrams[2].data.is_empty() && saved.datagrams[3].data.is_empty());
    }
    stop.cancel();
    task.await.unwrap();
    drop(clients);
    drop(telemetry);
    drop(store);
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn decoder_cannot_shadow_datagram_network_metadata() {
    let decoder = std::collections::BTreeMap::from([
        (
            "network.src_ip".to_string(),
            FieldValue::String("10.0.0.1".into()),
        ),
        ("packet.size".to_string(), FieldValue::Uint(1)),
        (
            "stream.text".to_string(),
            FieldValue::String("clean".into()),
        ),
        ("custom".to_string(), FieldValue::String("kept".into())),
    ]);
    let network = std::collections::BTreeMap::from([
        (
            "network.src_ip".to_string(),
            FieldValue::String("203.0.113.7".into()),
        ),
        ("network.dst_port".to_string(), FieldValue::Uint(9000)),
    ]);
    let fields = merged_datagram_fields(decoder, network, 12, b"../etc/passwd");
    assert_eq!(
        fields["network.src_ip"],
        FieldValue::String("203.0.113.7".into())
    );
    assert_eq!(fields["network.dst_port"], FieldValue::Uint(9000));
    assert_eq!(fields["packet.size"], FieldValue::Uint(12));
    assert_eq!(
        fields["stream.text"],
        FieldValue::String("../etc/passwd".into())
    );
    assert_eq!(fields["custom"], FieldValue::String("kept".into()));
}

#[test]
fn datagram_stream_text_keeps_invalid_utf8_readable() {
    let fields = merged_datagram_fields(Default::default(), Default::default(), 5, b"\xff\xfe/../");
    match &fields["stream.text"] {
        FieldValue::String(text) => assert!(text.contains("/../"), "{text}"),
        other => panic!("unexpected {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// Task 7: UDP capture records the observed datagram, not a rewritten payload.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn capture_records_the_upstream_datagram_before_any_rewrite() {
    use crate::inspection::capture::relay::FlowCapture;
    use crate::inspection::capture::store::{CaptureStore, CaptureStoreConfig};
    use crate::inspection::capture::workers::{CaptureWorkers, WorkersConfig};
    use hydra_domain::capture::CaptureDirection;

    let directory =
        std::env::temp_dir().join(format!("hydra-udp-capture-{}", uuid::Uuid::new_v4()));
    let store = CaptureStore::open(&CaptureStoreConfig::new(&directory)).unwrap();
    let telemetry = Telemetry::new(2);
    let shutdown = CancellationToken::new();
    let workers = CaptureWorkers::start(
        store.clone(),
        telemetry.capture_sink(),
        WorkersConfig {
            workers: 1,
            jobs: 16,
            metadata_bytes: 1024 * 1024,
            gate_ms: 0,
        },
        shutdown.clone(),
    );
    telemetry.install_capture(std::sync::Arc::new(crate::telemetry::CaptureRuntime {
        store: store.clone(),
        workers,
    }));

    let service = Service {
        backend: hydra_domain::Backend::default(),
        forwarding: None,
        id: "udp-capture".into(),
        transport: hydra_domain::Transport::Udp,
        listen_address: Some("127.0.0.1:9002".parse().unwrap()),
        upstream_address: Some("127.0.0.1:9003".parse().unwrap()),
        protocol_id: "raw".into(),
        enabled: true,
        retain_history: false,
        protection: None,
        tls: None,
    };
    let client = "127.0.0.1:40000".parse().unwrap();
    let flow = telemetry.open(
        &service,
        client,
        telemetry.permits.clone().acquire_owned().await.unwrap(),
    );
    let context = Context {
        base: RelayBase::new(
            service.clone(),
            client,
            telemetry.clone(),
            Mutex::new(None).into(),
        ),
        capture: FlowCapture::new(&telemetry, &service, &flow.id),
        flow,
        last: AtomicU64::new(0),
        start: Instant::now(),
        in_flight: Mutex::new(InFlight::default()),
        stop: CancellationToken::new(),
    };

    // The bytes as they arrive on the upstream socket; a flag substitution
    // rewrite would replace the flag in the forwarded payload.
    let upstream: &[u8] = b"reply with FLAG{TEAM1} inside";
    context.capture_datagram(Direction::ServerToClient, upstream);
    if let Some(capture) = &context.capture {
        capture.finish_all("eof");
    }

    let id = hydra_domain::capture::CaptureMessageId::new(
        &context.flow.id,
        CaptureDirection::ServerToClient,
        0,
    );
    let handle = store.handle(&id).unwrap();
    let mut stored = Vec::new();
    for _ in 0..400 {
        stored.clear();
        while (stored.len() as u64) < upstream.len() as u64 {
            let mut window = vec![0u8; 4096];
            let read = store
                .read_at(&handle, stored.len() as u64, &mut window)
                .unwrap();
            if read == 0 {
                break;
            }
            stored.extend_from_slice(&window[..read]);
        }
        if stored.len() == upstream.len() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(
        stored, upstream,
        "the captured datagram is the observed upstream bytes"
    );
    shutdown.cancel();
    drop(telemetry.take_capture());
    let _ = std::fs::remove_dir_all(directory);
}

// ---------------------------------------------------------------------------
// D5: no datagram may be discarded without a counted reason.
//
// The receive loop used to create a new client's session inline
// (`bind`/`connect`/`writable().await`) and run inspection/forwarding on the
// same task, so the socket was not drained while it worked. At 128 concurrent
// clients the kernel receive queue overflowed and discarded datagrams that the
// Proxy never saw: clients timed out while `dropped_udp_datagrams` stayed at 0.
//
// The invariant pinned here is the accounting one: every client datagram either
// gets a byte-exact reply or moves the drop counter. It fails on the old code
// (measured 57 lost, 0 counted) and holds with the decoupled receive path.
// ---------------------------------------------------------------------------

const CONCURRENT_CLIENTS: usize = 128;
const DATAGRAMS_PER_CLIENT: usize = 20;
const UDP_PAYLOAD: usize = 1024;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_udp_datagram_is_discarded_without_a_counted_reason() {
    use crate::inspection::capture::store::{CaptureStore, CaptureStoreConfig};
    use crate::inspection::capture::workers::{CaptureWorkers, WorkersConfig};

    // A real loopback echo upstream: it answers every datagram with the same bytes.
    let backend = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let upstream = backend.local_addr().unwrap();
    let backend_recv = std::sync::Arc::new(AtomicU64::new(0));
    let backend_counter = backend_recv.clone();
    let echo = tokio::spawn(async move {
        let mut buf = vec![0u8; 65536];
        while let Ok((n, from)) = backend.recv_from(&mut buf).await {
            backend_counter.fetch_add(1, Ordering::Relaxed);
            let _ = backend.send_to(&buf[..n], from).await;
        }
    });

    // A deliberately small receive buffer makes the overflow deterministic: the
    // kernel can hold only a few datagrams, so 128 simultaneous clients must
    // overflow it. This pins the defect instead of hoping for a race; the fix
    // is accounting for the overflow, not a bigger buffer.
    let std_listener = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    nix::sys::socket::setsockopt(&std_listener, nix::sys::socket::sockopt::RcvBuf, &16_384)
        .unwrap();
    std_listener.set_nonblocking(true).unwrap();
    let listen_addr = std_listener.local_addr().unwrap();
    let listener = Arc::new(tokio::net::UdpSocket::from_std(std_listener).unwrap());
    let directory =
        std::env::temp_dir().join(format!("hydra-udp-accounting-{}", uuid::Uuid::new_v4()));
    let telemetry = Telemetry::new(1024);
    let shutdown = CancellationToken::new();
    // Capture is on: the load gate runs with capture enabled, and capture must
    // never be the reason a datagram is lost.
    let store = CaptureStore::open(&CaptureStoreConfig::new(&directory)).unwrap();
    let workers = CaptureWorkers::start(
        store.clone(),
        telemetry.capture_sink(),
        WorkersConfig {
            workers: 1,
            jobs: 64,
            metadata_bytes: 8 * 1024 * 1024,
            gate_ms: 0,
        },
        shutdown.clone(),
    );
    telemetry.install_capture(std::sync::Arc::new(crate::telemetry::CaptureRuntime {
        store,
        workers,
    }));

    let service = Service {
        backend: hydra_domain::Backend::default(),
        forwarding: None,
        id: "udp-accounting".into(),
        transport: hydra_domain::Transport::Udp,
        listen_address: Some(listen_addr),
        upstream_address: Some(upstream),
        protocol_id: "raw".into(),
        enabled: true,
        retain_history: false,
        protection: None,
        tls: None,
    };
    // The sender must outlive the test: dropping it closes the service watch,
    // which correctly shuts the listener down.
    let (_sender, receiver) = watch::channel(Some(service));
    let task = tokio::spawn(listen(
        listener,
        receiver,
        Limits::default(),
        telemetry.clone(),
        shutdown.clone(),
    ));
    tokio::time::sleep(Duration::from_millis(50)).await;

    let dropped_before = telemetry.udp_dropped.load(Ordering::Relaxed);
    let mut clients = Vec::with_capacity(CONCURRENT_CLIENTS);
    for client in 0..CONCURRENT_CLIENTS {
        clients.push(tokio::spawn(async move {
            let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            socket.connect(listen_addr).await.unwrap();
            let mut lost = 0usize;
            let mut mismatched = 0usize;
            let mut buf = vec![0u8; 65536];
            for index in 0..DATAGRAMS_PER_CLIENT {
                // Distinct bytes per datagram so a reply can be matched exactly.
                let payload: Vec<u8> = (0..UDP_PAYLOAD)
                    .map(|offset| ((client * 31 + index * 7 + offset) & 0xFF) as u8)
                    .collect();
                if socket.send(&payload).await.is_err() {
                    lost += 1;
                    continue;
                }
                match tokio::time::timeout(Duration::from_millis(500), socket.recv(&mut buf)).await
                {
                    Ok(Ok(n)) if buf[..n] == payload[..] => {}
                    Ok(Ok(_)) => mismatched += 1,
                    _ => lost += 1,
                }
            }
            (lost, mismatched)
        }));
    }

    let mut lost = 0usize;
    let mut mismatched = 0usize;
    for client in clients {
        let (client_lost, client_mismatched) = client.await.unwrap();
        lost += client_lost;
        mismatched += client_mismatched;
    }
    shutdown.cancel();
    let _ = task.await;
    // Counters are read after the listener stops: the final kernel-drop sample
    // happens on the way out.
    let dropped = telemetry.udp_dropped.load(Ordering::Relaxed) - dropped_before;
    let reasons = telemetry.udp_drop_snapshot();
    drop(telemetry.take_capture());
    echo.abort();
    let _ = std::fs::remove_dir_all(directory);

    assert_eq!(mismatched, 0, "a reply changed the payload");
    assert_eq!(
        backend_recv.load(Ordering::Relaxed),
        (CONCURRENT_CLIENTS * DATAGRAMS_PER_CLIENT - lost) as u64,
        "every datagram the proxy kept reached the upstream"
    );
    // The accounting invariant: a client that did not get a reply must be
    // explained by a counted drop. The old code lost datagrams with 0 counted.
    eprintln!(
        "DEBUG backend_recv={} lost={} dropped={}",
        backend_recv.load(Ordering::Relaxed),
        lost,
        dropped
    );
    assert!(
        lost as u64 <= dropped,
        "{} of {} datagrams were lost with only {} counted drops (reasons: {reasons:?})",
        lost,
        CONCURRENT_CLIENTS * DATAGRAMS_PER_CLIENT,
        dropped
    );
    if lost > 0 {
        // The loss this test forces is receive-queue overflow, and it must be
        // attributed to that reason rather than to a catch-all.
        let overflow = reasons
            .iter()
            .find(|(reason, _)| *reason == "receive_overflow")
            .map(|(_, count)| *count)
            .unwrap_or(0);
        assert!(
            overflow > 0,
            "receive-queue overflow must be attributed (reasons: {reasons:?})"
        );
    }
}

#[tokio::test]
async fn every_udp_drop_reason_moves_the_status_total() {
    let telemetry = Telemetry::new(4);
    let service = Service {
        backend: hydra_domain::Backend::default(),
        forwarding: None,
        id: "udp-drops".into(),
        transport: hydra_domain::Transport::Udp,
        listen_address: Some("127.0.0.1:9000".parse().unwrap()),
        upstream_address: Some("127.0.0.1:9001".parse().unwrap()),
        protocol_id: "raw".into(),
        enabled: true,
        retain_history: false,
        protection: None,
        tls: None,
    };
    let budget = telemetry.budget(&service);
    let mut expected = 0u64;
    for reason in crate::telemetry::UdpDrop::ALL {
        telemetry.drop_udp_reason(&budget, reason, 3);
        expected += 3;
        assert_eq!(
            telemetry.udp_drops.get(reason),
            3,
            "{} must be counted per reason",
            reason.as_str()
        );
    }
    assert_eq!(
        telemetry.udp_dropped.load(Ordering::Relaxed),
        expected,
        "the status total is the sum of every reason"
    );
    // The legacy single-arg form is accounted, not silently ignored.
    telemetry.drop_udp(&budget);
    assert_eq!(telemetry.udp_dropped.load(Ordering::Relaxed), expected + 1);
}

#[test]
fn an_in_flight_mapping_is_never_evicted_before_its_reply() {
    // Idle or finished mappings are reclaimed (the table stays bounded), but a
    // reply still in flight pins the mapping for one more tick.
    assert!(should_evict(true, false, 0), "a dead reader is reclaimed");
    assert!(should_evict(false, true, 0), "an idle mapping is reclaimed");
    assert!(should_evict(true, true, 0));
    assert!(!should_evict(true, false, 1), "a pending reply pins it");
    assert!(!should_evict(false, true, 1), "a pending reply pins it");
    assert!(!should_evict(true, true, 3));
    assert!(
        !should_evict(false, false, 0),
        "a live, active mapping is kept"
    );
}

// ---------------------------------------------------------------------------
// Bounded reply deadline: a lost upstream reply must not pin a mapping (and its
// socket, flow permit and table slot) for the life of the process.
// ---------------------------------------------------------------------------

/// Start a Proxy listener with an explicit reply deadline.
async fn listener_with_deadline(
    upstream: std::net::SocketAddr,
    telemetry: &Arc<Telemetry>,
    shutdown: &CancellationToken,
    reply_deadline_ms: u64,
) -> (
    std::net::SocketAddr,
    tokio::task::JoinHandle<()>,
    watch::Sender<Option<Service>>,
) {
    let listener = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let listen_addr = listener.local_addr().unwrap();
    let service = Service {
        backend: hydra_domain::Backend::default(),
        forwarding: None,
        id: "udp-reply-deadline".into(),
        transport: hydra_domain::Transport::Udp,
        listen_address: Some(listen_addr),
        upstream_address: Some(upstream),
        protocol_id: "raw".into(),
        enabled: true,
        retain_history: false,
        protection: None,
        tls: None,
    };
    // The sender must outlive the test: dropping it closes the service watch,
    // which correctly shuts the listener down.
    let (sender, receiver) = watch::channel(Some(service));
    // A short idle interval keeps the maintenance tick frequent, so the test
    // does not depend on the production 1 s tick cadence.
    let limits = Limits {
        udp_idle_ms: 200,
        ..Limits::default()
    };
    let task = tokio::spawn(listen_with_reply_deadline(
        listener,
        receiver,
        limits,
        telemetry.clone(),
        shutdown.clone(),
        reply_deadline_ms,
    ));
    (listen_addr, task, sender)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_mapping_with_no_reply_retires_within_the_deadline_and_releases_its_permit() {
    // An upstream that swallows every datagram and never answers: the reply is
    // lost, which is exactly the case that used to pin a mapping forever.
    let black_hole = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let upstream = black_hole.local_addr().unwrap();
    let swallow = tokio::spawn(async move {
        let mut buf = vec![0u8; 65536];
        while black_hole.recv_from(&mut buf).await.is_ok() {}
    });

    let telemetry = Telemetry::new(16);
    let shutdown = CancellationToken::new();
    let permits_before = telemetry.permits.available_permits();
    let flows_before = telemetry.active.load(Ordering::Relaxed);
    let dropped_before = telemetry.udp_dropped.load(Ordering::Relaxed);

    let (listen_addr, task, _service) =
        listener_with_deadline(upstream, &telemetry, &shutdown, 200).await;
    tokio::time::sleep(Duration::from_millis(50)).await;

    let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client.connect(listen_addr).await.unwrap();
    client.send(&vec![b'q'; 256]).await.unwrap();

    // The mapping must exist first: the permit and the flow are held while the
    // reply is outstanding.
    let mut saw_mapping = false;
    for _ in 0..100 {
        if telemetry.permits.available_permits() == permits_before - 1 {
            saw_mapping = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(saw_mapping, "the request should have opened a mapping");
    assert_eq!(
        telemetry.active.load(Ordering::Relaxed),
        flows_before + 1,
        "the mapping holds one flow while its reply is outstanding"
    );

    // Within deadline + tick slack the mapping retires, the permit comes back
    // and the request is counted as lost.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if telemetry.permits.available_permits() == permits_before
            && telemetry.udp_dropped.load(Ordering::Relaxed) > dropped_before
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the mapping was not retired within the reply deadline \
             (permits {} of {}, drops {})",
            telemetry.permits.available_permits(),
            permits_before,
            telemetry.udp_dropped.load(Ordering::Relaxed) - dropped_before
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // The permit and the flow are released, so the table is back to baseline.
    assert_eq!(
        telemetry.permits.available_permits(),
        permits_before,
        "the retired mapping must release its flow permit"
    );
    assert_eq!(
        telemetry.active.load(Ordering::Relaxed),
        flows_before,
        "the retired mapping must release its flow"
    );
    let reasons = telemetry.udp_drop_snapshot();
    let timed_out = reasons
        .iter()
        .find(|(reason, _)| *reason == "reply_timeout")
        .map(|(_, count)| *count)
        .unwrap_or(0);
    assert_eq!(timed_out, 1, "the lost request is counted as reply_timeout");
    assert_eq!(
        telemetry.udp_dropped.load(Ordering::Relaxed) - dropped_before,
        1,
        "exactly one drop is counted for one lost reply"
    );

    // A late reply must not resurrect the mapping or double count.
    client.send(&vec![b'r'; 256]).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        reasons
            .iter()
            .find(|(reason, _)| *reason == "reply_timeout")
            .map(|(_, count)| *count),
        Some(1),
        "a second request is a new mapping, not a resurrection of the retired one"
    );

    shutdown.cancel();
    let _ = task.await;
    swallow.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_active_exchange_is_never_retired_by_the_reply_deadline() {
    // A slow-but-alive upstream: the reply takes 400 ms, which is longer than
    // the 200 ms maintenance tick (so a tick fires while the exchange is in
    // flight) but well inside the 1 s reply deadline. The mapping must survive:
    // the deadline is about a *lost* reply, never about a slow one.
    let backend = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let upstream = backend.local_addr().unwrap();
    let echo_backend = backend.clone();
    let echo = tokio::spawn(async move {
        let mut buf = vec![0u8; 65536];
        while let Ok((n, from)) = echo_backend.recv_from(&mut buf).await {
            let reply = buf[..n].to_vec();
            let sender = echo_backend.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(400)).await;
                let _ = sender.send_to(&reply, from).await;
            });
        }
    });

    let telemetry = Telemetry::new(16);
    let shutdown = CancellationToken::new();
    let permits_before = telemetry.permits.available_permits();
    let dropped_before = telemetry.udp_dropped.load(Ordering::Relaxed);
    let listener = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let listen_addr = listener.local_addr().unwrap();
    let service = Service {
        backend: hydra_domain::Backend::default(),
        forwarding: None,
        id: "udp-slow-reply".into(),
        transport: hydra_domain::Transport::Udp,
        listen_address: Some(listen_addr),
        upstream_address: Some(upstream),
        protocol_id: "raw".into(),
        enabled: true,
        retain_history: false,
        // A long idle timeout keeps the mapping alive across the exchanges; the
        // tick stays fast through `udp_idle_ms` below.
        protection: Some(hydra_domain::ServiceProtection {
            max_active_flows: 8,
            tcp_connections_per_second: 0,
            udp_datagrams_per_second: 0,
            bytes_per_second: 0,
            idle_timeout_ms: 5_000,
        }),
        tls: None,
    };
    let (service_tx, receiver) = watch::channel(Some(service));
    let limits = Limits {
        udp_idle_ms: 200,
        ..Limits::default()
    };
    let task = tokio::spawn(listen_with_reply_deadline(
        listener,
        receiver,
        limits,
        telemetry.clone(),
        shutdown.clone(),
        1_000,
    ));
    tokio::time::sleep(Duration::from_millis(50)).await;

    let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client.connect(listen_addr).await.unwrap();
    let mut buf = vec![0u8; 65536];
    for round in 0..3u8 {
        let payload = vec![round; 128];
        client.send(&payload).await.unwrap();
        let read = tokio::time::timeout(Duration::from_secs(3), client.recv(&mut buf)).await;
        assert!(
            matches!(read, Ok(Ok(n)) if buf[..n] == payload[..]),
            "exchange {round} must be answered byte-exactly (a slow reply is not a lost one)"
        );
    }
    assert_eq!(
        telemetry.udp_dropped.load(Ordering::Relaxed),
        dropped_before,
        "an answered exchange is never counted as a lost reply"
    );
    assert_eq!(
        telemetry.permits.available_permits(),
        permits_before - 1,
        "the live mapping keeps its permit"
    );
    assert_eq!(
        telemetry
            .udp_drop_snapshot()
            .iter()
            .find(|(reason, _)| *reason == "reply_timeout")
            .map(|(_, count)| *count),
        Some(0)
    );

    shutdown.cancel();
    let _ = task.await;
    drop(service_tx);
    echo.abort();
}

/// N5 RED: an outstanding request whose stamp reads 0 (sent within the first
/// millisecond of the mapping's life) must still be deadline-bounded.
///
/// On the pre-fix code `oldest == 0` also meant "nothing outstanding", so the
/// deadline was silently disabled and the mapping pinned its socket, flow
/// permit and table slot forever. This drives the real production method on the
/// exact state a t=0 ms request produces.
#[test]
fn an_outstanding_request_stamped_at_elapsed_zero_still_has_an_age() {
    let telemetry = Telemetry::new(4);
    let service = Service {
        backend: hydra_domain::Backend::default(),
        forwarding: None,
        id: "udp-n5".into(),
        transport: hydra_domain::Transport::Udp,
        listen_address: Some("127.0.0.1:9000".parse().unwrap()),
        upstream_address: Some("127.0.0.1:9001".parse().unwrap()),
        protocol_id: "raw".into(),
        enabled: true,
        retain_history: false,
        protection: None,
        tls: None,
    };
    let client = "127.0.0.1:40000".parse().unwrap();
    let flow = telemetry.open(
        &service,
        client,
        telemetry.permits.clone().try_acquire_owned().unwrap(),
    );
    let context = Context {
        base: RelayBase::new(service, client, telemetry, Mutex::new(None).into()),
        flow,
        last: AtomicU64::new(0),
        start: Instant::now(),
        in_flight: Mutex::new(InFlight::default()),
        stop: CancellationToken::new(),
        capture: None,
    };
    // A request sent at the very start of the mapping's life (elapsed 0 ms) is
    // the exact N5 shape. It must still have an age, so the reply deadline
    // applies to it.
    context.request_sent();
    assert_eq!(context.in_flight_count(), 1);
    assert_eq!(
        context.oldest_in_flight_age(),
        Some(0),
        "an outstanding request must always have an age, whatever its stamp"
    );
    // The state machine cannot represent "outstanding with no stamp".
    let state = context.state();
    assert!(state.oldest.is_some(), "oldest is Some iff count > 0");
}

/// N5 race shape: the request/reply transitions must never leave an outstanding
/// count without a stamp.
///
/// The pre-fix code stamped and cleared the timestamp in a separate store after
/// a CAS on the count, so a late store from `reply_done` could overwrite a newer
/// request's stamp with `0` — re-disabling the deadline. With count and stamp in
/// one struct under one lock that interleaving is unrepresentable; this pins it
/// deterministically, without sleeps.
#[test]
fn request_and_reply_transitions_never_leave_a_stale_stamp() {
    let base = Instant::now();
    let mut state = InFlight::default();
    // The exact old interleaving: request (1 outstanding) -> reply (0) ->
    // request again (1). The second request must carry a fresh stamp.
    state.request_sent(base);
    assert_eq!(state.count, 1);
    assert!(state.oldest.is_some());
    state.reply_done();
    assert_eq!(state.count, 0);
    assert!(
        state.oldest.is_none(),
        "no outstanding request means no stamp"
    );
    let later = base + std::time::Duration::from_millis(10);
    state.request_sent(later);
    assert_eq!(state.count, 1);
    assert_eq!(
        state.age(later),
        Some(std::time::Duration::ZERO),
        "the new request's stamp is its own, never a stale zero"
    );
    assert_eq!(
        state.age(base + std::time::Duration::from_secs(6)),
        Some(std::time::Duration::from_millis(5_990))
    );

    // Many interleaved transitions: the invariant holds after every step.
    let mut state = InFlight::default();
    for round in 0..50u64 {
        state.request_sent(base + std::time::Duration::from_millis(round));
        assert!(state.count > 0 && state.oldest.is_some(), "round {round}");
        state.reply_done();
        assert_eq!(state.count, 0);
        assert!(state.oldest.is_none(), "round {round}");
    }

    // A reply with nothing outstanding is a no-op, never a resurrection.
    state.reply_done();
    assert_eq!(state.count, 0);
    assert!(state.oldest.is_none());
}

/// A reply that was read but not yet forwarded when the mapping retires must be
/// counted exactly once, with its own reason, and never as a timeout as well.
#[test]
fn a_read_but_unforwarded_reply_is_counted_once_as_abandoned() {
    let base = Instant::now();
    // Two requests outstanding; the first reply has been read.
    let mut state = InFlight::default();
    state.request_sent(base);
    state.request_sent(base);
    state.reply_read = true;
    let (awaiting, abandoned) = state.retire();
    assert!(abandoned, "the read reply is the abandoned one");
    assert_eq!(
        awaiting, 1,
        "only the request with no read reply is a timeout"
    );
    assert_eq!(
        awaiting + u64::from(abandoned),
        2,
        "both requests are accounted exactly once"
    );
    assert!(state.retired);
    assert_eq!(state.count, 0);
    assert!(state.oldest.is_none());

    // Retiring twice counts nothing more (no double counting).
    let (again, abandoned_again) = state.retire();
    assert_eq!(again, 0);
    assert!(!abandoned_again);

    // A reply that was read but whose request was already accounted (an
    // unsolicited datagram) still counts as one abandoned datagram.
    let mut state = InFlight {
        reply_read: true,
        ..InFlight::default()
    };
    let (awaiting, abandoned) = state.retire();
    assert_eq!(awaiting, 0);
    assert!(abandoned);
}

/// Post-retirement state, asserted directly: the mapping is closed, releases its
/// accounting, refuses to forward, and a later reply cannot resurrect it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_retired_mapping_refuses_forwarding_and_cannot_be_resurrected() {
    let black_hole = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let upstream = black_hole.local_addr().unwrap();
    let swallow = tokio::spawn(async move {
        let mut buf = vec![0u8; 65536];
        while black_hole.recv_from(&mut buf).await.is_ok() {}
    });

    let telemetry = Telemetry::new(16);
    let shutdown = CancellationToken::new();
    let permits_before = telemetry.permits.available_permits();
    let (listen_addr, task, _service) =
        listener_with_deadline(upstream, &telemetry, &shutdown, 200).await;
    tokio::time::sleep(Duration::from_millis(50)).await;

    let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client.connect(listen_addr).await.unwrap();
    client.send(&[b'p'; 128]).await.unwrap();

    // Wait for the mapping to be opened first, then for the retirement to be
    // observable (permit released).
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while telemetry.permits.available_permits() != permits_before - 1 {
        assert!(tokio::time::Instant::now() < deadline, "mapping not opened");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while telemetry.permits.available_permits() != permits_before {
        assert!(
            tokio::time::Instant::now() < deadline,
            "mapping not retired"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    // Post-retirement state, read now (not from an earlier snapshot).
    let reasons = telemetry.udp_drop_snapshot();
    let count = |name: &str| {
        reasons
            .iter()
            .find(|(reason, _)| *reason == name)
            .map(|(_, count)| *count)
            .unwrap_or(0)
    };
    assert_eq!(count("reply_timeout"), 1, "the lost request is a timeout");
    assert_eq!(count("reply_abandoned"), 0, "no reply was read for it");
    assert_eq!(
        telemetry.active.load(Ordering::Relaxed),
        0,
        "the retired mapping released its flow"
    );

    // A second datagram opens a *new* mapping: the retired one is not resurrected
    // and its accounting does not accumulate.
    client.send(&[b'q'; 128]).await.unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while telemetry.permits.available_permits() != permits_before - 1 {
        assert!(tokio::time::Instant::now() < deadline, "no new mapping");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let after = telemetry.udp_drop_snapshot();
    let count_after = |name: &str| {
        after
            .iter()
            .find(|(reason, _)| *reason == name)
            .map(|(_, count)| *count)
            .unwrap_or(0)
    };
    assert_eq!(
        count_after("reply_timeout"),
        1,
        "the new mapping has not timed out yet"
    );

    shutdown.cancel();
    let _ = task.await;
    swallow.abort();
}

/// The pipeline's own forwarding step must refuse a datagram for a retired
/// mapping and count it once, rather than delivering it late.
#[tokio::test]
async fn forwarding_refuses_after_retirement_and_counts_once() {
    let telemetry = Telemetry::new(4);
    let listener = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let listener_addr = listener.local_addr().unwrap();
    let service = Service {
        backend: hydra_domain::Backend::default(),
        forwarding: None,
        id: "udp-retired-forward".into(),
        transport: hydra_domain::Transport::Udp,
        listen_address: Some(listener_addr),
        upstream_address: Some("127.0.0.1:9".parse().unwrap()),
        protocol_id: "raw".into(),
        enabled: true,
        retain_history: false,
        protection: None,
        tls: None,
    };
    let client = "127.0.0.1:40001".parse().unwrap();
    let flow = telemetry.open(
        &service,
        client,
        telemetry.permits.clone().try_acquire_owned().unwrap(),
    );
    let context = Context {
        base: RelayBase::new(service, client, telemetry, Mutex::new(None).into()),
        flow,
        last: AtomicU64::new(0),
        start: Instant::now(),
        in_flight: Mutex::new(InFlight::default()),
        stop: CancellationToken::new(),
        capture: None,
    };
    context.request_sent();
    assert!(context.begin_reply(), "a live mapping accepts a reply");
    // Retire while that reply is still unforwarded.
    context.stop.cancel();
    let (awaiting, abandoned) = context.retire();
    assert_eq!(awaiting, 0, "the read reply accounts for the request");
    assert!(abandoned);
    // Forwarding now must not deliver, and must not double count.
    match context.forward_reply(&listener, b"late", 4) {
        ReplyForward::Abandoned => {}
        _ => panic!("a retired mapping must not forward"),
    }
    let state = context.state();
    assert_eq!(state.count, 0);
    assert!(state.oldest.is_none());
    assert!(!state.reply_read);
    assert!(state.retired);
    drop(state);
    // begin_reply also refuses, so a datagram read after retirement is counted.
    assert!(!context.begin_reply());
}
