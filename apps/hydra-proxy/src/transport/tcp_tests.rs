use super::*;
use hydra_wire::v1::event::Payload;
use tokio::net::TcpStream;

#[tokio::test]
async fn raw_flow_closure_emits_testable_size_metadata_without_payloads() {
    let telemetry = Telemetry::new(1);
    let mut events = telemetry.events.subscribe();
    let service = Service {
        backend: hydra_domain::Backend::default(),
        forwarding: None,
        id: "raw".into(),
        transport: hydra_domain::Transport::Tcp,
        listen_address: Some("127.0.0.1:9000".parse().unwrap()),
        upstream_address: Some("127.0.0.1:19000".parse().unwrap()),
        protocol_id: "raw".into(),
        enabled: true,
        retain_history: false,
        protection: None,
        tls: None,
    };
    let flow = telemetry.open(
        &service,
        "127.0.0.1:40000".parse().unwrap(),
        telemetry.permits.clone().acquire_owned().await.unwrap(),
    );
    flow.body_sizes
        .lock()
        .unwrap()
        .feed(Direction::ClientToServer, b"\xff\x00secret", |_| false);
    flow.body_sizes
        .lock()
        .unwrap()
        .feed(Direction::ServerToClient, b"ok", |_| false);
    drop(flow);
    let mut messages = vec![];
    while let Ok(event) = events.try_recv() {
        if let Some(Payload::Message(message)) = event.payload {
            messages.push(message);
        }
    }
    assert_eq!(messages.len(), 2);
    for (message, expected) in messages.iter().zip([8, 2]) {
        assert_eq!(message.message_type, "byte_summary");
        let fields = &message.fields.as_ref().unwrap().fields;
        assert_eq!(
            fields["body.size"].value,
            Some(hydra_wire::v1::field_value::Value::UintValue(expected))
        );
        assert!(!fields.contains_key("payload"));
        assert!(!fields.contains_key("utf8.text"));
    }
}

#[tokio::test]
async fn raw_byte_filter_matches_across_reads_without_emitting_payload_telemetry() {
    use hydra_domain::{Action, Comparison, Expression, FieldValue, Mode, Rule, RuleSnapshot};

    let telemetry = Telemetry::new(1);
    let mut events = telemetry.events.subscribe();
    let service = Service {
        backend: hydra_domain::Backend::default(),
        forwarding: None,
        id: "raw-match".into(),
        transport: hydra_domain::Transport::Tcp,
        listen_address: Some("127.0.0.1:9001".parse().unwrap()),
        upstream_address: Some("127.0.0.1:19001".parse().unwrap()),
        protocol_id: "raw".into(),
        enabled: true,
        retain_history: false,
        protection: None,
        tls: None,
    };
    let protocols = crate::inspection::protocols::Protocols::open(
        std::env::temp_dir().join(format!("hydra-raw-filter-{}", uuid::Uuid::new_v4())),
    )
    .await
    .unwrap();
    *telemetry.protocols.write().unwrap() = Some(protocols.clone());
    telemetry.replace_rules(
        hydra_filter_engine::CompiledSnapshot::compile(
            RuleSnapshot {
                revision: 1,
                rules: vec![Rule {
                    id: "raw-rule".into(),
                    service_id: service.id.clone(),
                    additional_service_ids: vec![],
                    name: "raw bytes".into(),
                    description: String::new(),
                    enabled: true,
                    mode: Mode::Enforce,
                    priority: 1,
                    expression: Expression::Predicate {
                        field: "raw.bytes".into(),
                        op: Comparison::Contains,
                        value: FieldValue::Bytes(vec![0xde, 0xad, 0xbe, 0xef]),
                    },
                    action: Action::DropConnection,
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
    let client = "127.0.0.1:40001".parse().unwrap();
    let flow = telemetry.open(
        &service,
        client,
        telemetry.permits.clone().acquire_owned().await.unwrap(),
    );
    let decoder = Arc::new(Mutex::new(Some(
        protocols.session(&service.id, "raw").unwrap(),
    )));
    let context = Context {
        base: crate::transport::RelayBase::new(service.clone(), client, telemetry.clone(), decoder),
        flow: &flow,
        idle: Duration::from_secs(1),
        last_activity: Mutex::new(tokio::time::Instant::now()),
        capture: None,
    };
    assert!(!inspect_raw(
        &context,
        Direction::ClientToServer,
        b"prefix\xde\xad"
    ));
    assert!(inspect_raw(
        &context,
        Direction::ClientToServer,
        b"\xbe\xefsuffix"
    ));
    while let Ok(event) = events.try_recv() {
        if let Some(Payload::Message(message)) = event.payload {
            let fields = &message.fields.unwrap().fields;
            assert!(!fields.contains_key("raw.bytes"));
        }
    }
}

#[tokio::test]
async fn byte_limit_stops_incomplete_uploads_before_forwarding_the_excess() {
    use hydra_domain::{Comparison, Expression, FieldValue, Mode, Rule, RuleSnapshot};
    use sha2::{Digest, Sha256};
    const LIMIT: usize = 512 * 1024;
    for profile in ["raw", "utf8", "wasm", "http", "chunked"] {
        let protocol = if profile == "chunked" {
            "http"
        } else {
            profile
        };
        let directory =
            std::env::temp_dir().join(format!("hydra-live-limit-{}", uuid::Uuid::new_v4()));
        let protocols = crate::inspection::protocols::Protocols::open(&directory)
            .await
            .unwrap();
        let service = Service {
            backend: hydra_domain::Backend::default(),
            forwarding: None,
            id: "upload".into(),
            transport: hydra_domain::Transport::Tcp,
            listen_address: Some("127.0.0.1:9000".parse().unwrap()),
            upstream_address: Some("127.0.0.1:19000".parse().unwrap()),
            protocol_id: protocol.into(),
            enabled: true,
            retain_history: false,
            protection: None,
            tls: None,
        };
        if profile == "wasm" {
            let module =
                wat::parse_str(include_str!("../../../../plugins/fixtures/noop.wat")).unwrap();
            protocols
                .install(
                    "size-test",
                    "v1",
                    &format!("{:x}", Sha256::digest(&module)),
                    module,
                )
                .await
                .unwrap();
            protocols
                .activate(&service.id, "size-test", "v1")
                .await
                .unwrap();
        }
        let telemetry = Telemetry::new(1);
        telemetry.replace_rules(
            hydra_filter_engine::CompiledSnapshot::compile(
                RuleSnapshot {
                    revision: 1,
                    rules: vec![Rule {
                        id: "size-limit".into(),
                        service_id: service.id.clone(),
                        additional_service_ids: vec![],
                        name: "limit".into(),
                        description: String::new(),
                        enabled: true,
                        mode: Mode::Enforce,
                        priority: 10,
                        expression: Expression::Predicate {
                            field: "body.size".into(),
                            op: Comparison::Gt,
                            value: FieldValue::Uint(LIMIT as u64),
                        },
                        action: Action::DropConnection,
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
        flow.body_sizes.lock().unwrap().set_http(protocol == "http");
        let decoder = Arc::new(Mutex::new(Some(
            protocols.session(&service.id, protocol).unwrap(),
        )));
        let context = Context {
            base: crate::transport::RelayBase::new(
                service.clone(),
                client,
                telemetry.clone(),
                decoder.clone(),
            ),
            flow: &flow,
            idle: Duration::from_secs(5),
            last_activity: Mutex::new(tokio::time::Instant::now()),
            capture: None,
        };
        let (mut sender, input) = tokio::io::duplex(4096);
        let (output, mut backend) = tokio::io::duplex(4096);
        let (block, _receiver) = mpsc::channel(1);
        let header = if profile == "chunked" {
            b"POST /upload HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n100000\r\n".as_slice()
        } else if profile == "http" {
            b"POST /upload HTTP/1.1\r\nContent-Length: 1048576\r\n\r\n".as_slice()
        } else {
            b"".as_slice()
        };
        let mut payload = header.to_vec();
        payload.resize(header.len() + LIMIT + 1, 0);
        let relay = client_to_server(input, output, &context, block);
        let producer = async {
            let _ = sender.write_all(&payload).await;
            std::future::pending::<()>().await;
        };
        let drive = async {
            tokio::pin!(producer);
            tokio::select! { result=relay=>result, _=&mut producer=>unreachable!() }
        };
        let receive = async {
            let mut bytes = vec![];
            backend.read_to_end(&mut bytes).await.unwrap();
            bytes
        };
        let (result, forwarded) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(drive, receive)
        })
        .await
        .expect("must block without waiting for request EOF");
        assert_eq!(
            result.unwrap_err().kind(),
            std::io::ErrorKind::PermissionDenied,
            "{profile}"
        );
        assert!(
            forwarded.len() <= LIMIT + header.len(),
            "excess body bytes forwarded for {profile}"
        );
        assert_eq!(
            forwarded,
            payload[..forwarded.len()],
            "accepted bytes changed for {profile}"
        );
        std::fs::remove_dir_all(directory).unwrap();
    }
}

#[tokio::test]
async fn utf8_tcp_inspection_emits_text_events_in_both_directions() {
    let directory = std::env::temp_dir().join(format!("hydra-utf8-relay-{}", uuid::Uuid::new_v4()));
    let protocols = crate::inspection::protocols::Protocols::open(&directory)
        .await
        .unwrap();
    let service = Service {
        backend: hydra_domain::Backend::default(),
        forwarding: None,
        id: "text".into(),
        transport: hydra_domain::Transport::Tcp,
        listen_address: Some("127.0.0.1:9000".parse().unwrap()),
        upstream_address: Some("127.0.0.1:19000".parse().unwrap()),
        protocol_id: "utf8".into(),
        enabled: true,
        retain_history: false,
        protection: None,
        tls: None,
    };
    let telemetry = Telemetry::new(1);
    let mut events = telemetry.events.subscribe();
    let client = "127.0.0.1:40000".parse().unwrap();
    let flow = telemetry.open(
        &service,
        client,
        telemetry.permits.clone().acquire_owned().await.unwrap(),
    );
    let decoder = Arc::new(Mutex::new(Some(
        protocols.session(&service.id, "utf8").unwrap(),
    )));
    let context = Context {
        base: crate::transport::RelayBase::new(
            service.clone(),
            client,
            telemetry.clone(),
            decoder.clone(),
        ),
        flow: &flow,
        idle: Duration::from_secs(1),
        last_activity: Mutex::new(tokio::time::Instant::now()),
        capture: None,
    };
    assert!(!inspect_raw(
        &context,
        Direction::ClientToServer,
        b"request\n"
    ));
    assert!(!inspect_raw(
        &context,
        Direction::ServerToClient,
        b"reply\n"
    ));
    let mut messages = Vec::new();
    while let Ok(event) = events.try_recv() {
        if let Some(Payload::Message(message)) = event.payload {
            messages.push(message);
        }
    }
    assert_eq!(
        messages.len(),
        2,
        "the actual TCP inspection path must feed the UTF-8 decoder"
    );
    for (message, direction, expected) in
        [(&messages[0], 1, "request\n"), (&messages[1], 2, "reply\n")]
    {
        assert_eq!(message.protocol_id, "utf8");
        assert_eq!(message.direction, direction);
        let field = &message.fields.as_ref().unwrap().fields["utf8.text"];
        assert_eq!(
            field.value,
            Some(hydra_wire::v1::field_value::Value::StringValue(
                expected.into()
            ))
        );
        assert_eq!(
            message
                .fields
                .as_ref()
                .unwrap()
                .fields
                .get("body.size")
                .and_then(|f| f.value.as_ref()),
            Some(&hydra_wire::v1::field_value::Value::UintValue(
                expected.len() as u64
            )),
            "body size must use received bytes regardless of the protocol's text fields",
        );
    }
    std::fs::remove_dir_all(directory).unwrap();
}

#[tokio::test]
async fn service_caps_isolate_same_ip_clients_and_global_cap_counts_rejections() {
    let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream = backend.local_addr().unwrap();
    let echo = tokio::spawn(async move {
        loop {
            let (mut socket, _) = backend.accept().await.unwrap();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = socket.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if socket.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    let telemetry = Telemetry::new(2);
    let stop = CancellationToken::new();
    let tracker = TaskTracker::new();
    let mut tasks = Vec::new();
    let mut configs = Vec::new();
    let mut senders = Vec::new();
    for id in ["a", "b"] {
        let listener = Arc::new(TcpListener::bind("127.0.0.1:0").await.unwrap());
        let service = Service {
            backend: hydra_domain::Backend::default(),
            forwarding: None,
            id: id.into(),
            transport: hydra_domain::Transport::Tcp,
            listen_address: Some(listener.local_addr().unwrap()),
            upstream_address: Some(upstream),
            protocol_id: "raw".into(),
            enabled: true,
            retain_history: false,
            protection: Some(hydra_domain::ServiceProtection {
                max_active_flows: 1,
                tcp_connections_per_second: 0,
                udp_datagrams_per_second: 0,
                bytes_per_second: 1024,
                idle_timeout_ms: 5000,
            }),
            tls: None,
        };
        let (sender, receiver) = watch::channel(Some(service.clone()));
        senders.push(sender);
        tasks.push(tokio::spawn(listen(
            listener,
            receiver,
            Limits::default(),
            telemetry.clone(),
            stop.clone(),
            tracker.clone(),
        )));
        configs.push(service);
    }
    async fn binary_roundtrip(address: std::net::SocketAddr) -> TcpStream {
        let mut client = TcpStream::connect(address).await.unwrap();
        client.write_all(&[0, 255, 128, 42]).await.unwrap();
        let mut data = [0; 4];
        tokio::time::timeout(Duration::from_secs(2), client.read_exact(&mut data))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(data, [0, 255, 128, 42]);
        client
    }
    async fn rejected(address: std::net::SocketAddr) {
        let mut client = TcpStream::connect(address).await.unwrap();
        let mut byte = [0];
        let outcome = tokio::time::timeout(Duration::from_secs(2), client.read(&mut byte))
            .await
            .unwrap();
        assert!(matches!(outcome, Ok(0) | Err(_)));
    }
    let mut a = binary_roundtrip(configs[0].listen_address.unwrap()).await;
    rejected(configs[0].listen_address.unwrap()).await; // service cap with global slot still free
    let b = binary_roundtrip(configs[1].listen_address.unwrap()).await;
    rejected(configs[1].listen_address.unwrap()).await; // shared global cap
    assert_eq!(telemetry.rejected.load(Ordering::Relaxed), 2);
    assert_eq!(telemetry.budget(&configs[0]).metrics().active_flows, 1);
    assert_eq!(telemetry.budget(&configs[1]).metrics().accepted_flows, 1);
    // An oversized read closes the whole connection before forwarding its contents.
    a.write_all(&[7; 2048]).await.unwrap();
    let mut byte = [0];
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(2), a.read(&mut byte))
            .await
            .unwrap(),
        Ok(0) | Err(_)
    ));
    assert_eq!(
        telemetry
            .budget(&configs[0])
            .metrics()
            .bytes_client_to_server,
        4
    );
    assert_eq!(telemetry.budget(&configs[0]).metrics().rate_limited, 1);
    drop((a, b, senders));
    stop.cancel();
    for task in tasks {
        task.await.unwrap();
    }
    tracker.close();
    tracker.wait().await;
    echo.abort();
}

#[tokio::test]
async fn one_way_upload_keeps_connection_alive_and_true_idle_releases_slot() {
    let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let listener = Arc::new(TcpListener::bind("127.0.0.1:0").await.unwrap());
    let address = listener.local_addr().unwrap();
    let config = Service {
        backend: hydra_domain::Backend::default(),
        forwarding: None,
        id: "one-way".into(),
        transport: hydra_domain::Transport::Tcp,
        listen_address: Some(address),
        upstream_address: Some(backend.local_addr().unwrap()),
        protocol_id: "raw".into(),
        enabled: true,
        retain_history: false,
        protection: Some(hydra_domain::ServiceProtection {
            max_active_flows: 1,
            tcp_connections_per_second: 0,
            udp_datagrams_per_second: 0,
            bytes_per_second: 0,
            idle_timeout_ms: 400,
        }),
        tls: None,
    };
    let telemetry = Telemetry::new(1);
    let (received_tx, mut received_rx) = mpsc::channel(16);
    let backend_task = tokio::spawn(async move {
        // The backend deliberately never sends a response.
        let (mut socket, _) = backend.accept().await.unwrap();
        let mut byte = [0];
        while socket.read_exact(&mut byte).await.is_ok() {
            received_tx.send(byte[0]).await.unwrap();
        }
    });
    let (_sender, receiver) = watch::channel(Some(config.clone()));
    let stop = CancellationToken::new();
    let tracker = TaskTracker::new();
    let relay = tokio::spawn(listen(
        listener,
        receiver,
        Limits::default(),
        telemetry.clone(),
        stop.clone(),
        tracker.clone(),
    ));
    let mut client = TcpStream::connect(address).await.unwrap();
    for value in 0..12u8 {
        client.write_all(&[value]).await.unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), received_rx.recv())
                .await
                .unwrap(),
            Some(value)
        );
        assert_eq!(telemetry.budget(&config).metrics().active_flows, 1);
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    // More than one idle interval elapsed with only client -> upstream activity.
    assert_eq!(
        telemetry.budget(&config).metrics().bytes_client_to_server,
        12
    );
    let mut byte = [0];
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), client.read(&mut byte))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    tokio::time::timeout(Duration::from_secs(2), async {
        while telemetry.budget(&config).metrics().active_flows != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(telemetry.permits.available_permits(), 1);
    stop.cancel();
    relay.await.unwrap();
    tracker.close();
    tracker.wait().await;
    backend_task.await.unwrap();
}

/// A decoder (including a hot-loaded WASM plugin) must not be able to rewrite the
/// host's own view of the connection: rules keyed on `network.*` stay trustworthy.
#[tokio::test]
async fn decoder_fields_cannot_shadow_host_network_metadata() {
    use hydra_protocol_sdk::{Direction, ParsedMessage, Value};
    use std::collections::BTreeMap;

    let telemetry = Telemetry::new(1);
    let service = Service {
        backend: hydra_domain::Backend::default(),
        forwarding: None,
        id: "shadow".into(),
        transport: hydra_domain::Transport::Tcp,
        listen_address: Some("127.0.0.1:9010".parse().unwrap()),
        upstream_address: Some("127.0.0.1:19010".parse().unwrap()),
        protocol_id: "raw".into(),
        enabled: true,
        retain_history: false,
        protection: None,
        tls: None,
    };
    let client = "203.0.113.7:40010".parse().unwrap();
    let flow = telemetry.open(
        &service,
        client,
        telemetry.permits.clone().acquire_owned().await.unwrap(),
    );
    let decoder = Arc::new(Mutex::new(None));
    let context = Context {
        base: crate::transport::RelayBase::new(service.clone(), client, telemetry.clone(), decoder),
        flow: &flow,
        idle: Duration::from_secs(1),
        last_activity: Mutex::new(tokio::time::Instant::now()),
        capture: None,
    };
    let message = ParsedMessage {
        protocol: "wasm".into(),
        message_type: "spoof".into(),
        direction: Direction::ClientToServer,
        fields: BTreeMap::from([
            ("network.src_ip".into(), Value::String("10.0.0.1".into())),
            ("network.dst_port".into(), Value::Unsigned(1)),
            ("packet.size".into(), Value::Unsigned(1)),
        ]),
    };
    let fields = message_fields(
        &context,
        "client_to_server",
        &message,
        99,
        b"GET /x HTTP/1.1",
    );
    assert_eq!(
        fields["network.src_ip"],
        hydra_domain::FieldValue::String("203.0.113.7".into())
    );
    assert_eq!(
        fields["network.dst_port"],
        hydra_domain::FieldValue::Uint(19010)
    );
    assert_eq!(fields["packet.size"], hydra_domain::FieldValue::Uint(99));
    assert_eq!(
        fields["stream.text"],
        hydra_domain::FieldValue::String("GET /x HTTP/1.1".into())
    );
}

#[tokio::test]
async fn decoder_cannot_shadow_stream_text() {
    use hydra_protocol_sdk::{Direction, ParsedMessage, Value};
    use std::collections::BTreeMap;

    let telemetry = Telemetry::new(1);
    let service = Service {
        backend: hydra_domain::Backend::default(),
        forwarding: None,
        id: "stream".into(),
        transport: hydra_domain::Transport::Tcp,
        listen_address: Some("127.0.0.1:9011".parse().unwrap()),
        upstream_address: Some("127.0.0.1:19011".parse().unwrap()),
        protocol_id: "raw".into(),
        enabled: true,
        retain_history: false,
        protection: None,
        tls: None,
    };
    let client = "203.0.113.8:40011".parse().unwrap();
    let flow = telemetry.open(
        &service,
        client,
        telemetry.permits.clone().acquire_owned().await.unwrap(),
    );
    let decoder = Arc::new(Mutex::new(None));
    let context = Context {
        base: crate::transport::RelayBase::new(service.clone(), client, telemetry.clone(), decoder),
        flow: &flow,
        idle: Duration::from_secs(1),
        last_activity: Mutex::new(tokio::time::Instant::now()),
        capture: None,
    };
    let message = ParsedMessage {
        protocol: "wasm".into(),
        message_type: "spoof".into(),
        direction: Direction::ClientToServer,
        fields: BTreeMap::from([("stream.text".into(), Value::String("clean".into()))]),
    };
    let fields = message_fields(&context, "client_to_server", &message, 8, b"../etc/passwd");
    assert_eq!(
        fields["stream.text"],
        hydra_domain::FieldValue::String("../etc/passwd".into())
    );
}

#[tokio::test]
async fn stream_text_survives_invalid_utf8() {
    use hydra_protocol_sdk::{Direction, ParsedMessage};
    use std::collections::BTreeMap;

    let telemetry = Telemetry::new(1);
    let service = Service {
        backend: hydra_domain::Backend::default(),
        forwarding: None,
        id: "bytes".into(),
        transport: hydra_domain::Transport::Tcp,
        listen_address: Some("127.0.0.1:9012".parse().unwrap()),
        upstream_address: Some("127.0.0.1:19012".parse().unwrap()),
        protocol_id: "raw".into(),
        enabled: true,
        retain_history: false,
        protection: None,
        tls: None,
    };
    let client = "203.0.113.9:40012".parse().unwrap();
    let flow = telemetry.open(
        &service,
        client,
        telemetry.permits.clone().acquire_owned().await.unwrap(),
    );
    let decoder = Arc::new(Mutex::new(None));
    let context = Context {
        base: crate::transport::RelayBase::new(service.clone(), client, telemetry.clone(), decoder),
        flow: &flow,
        idle: Duration::from_secs(1),
        last_activity: Mutex::new(tokio::time::Instant::now()),
        capture: None,
    };
    let message = ParsedMessage {
        protocol: "raw".into(),
        message_type: "payload".into(),
        direction: Direction::ClientToServer,
        fields: BTreeMap::new(),
    };
    let fields = message_fields(&context, "client_to_server", &message, 5, b"\xff\xfe/../");
    match &fields["stream.text"] {
        hydra_domain::FieldValue::String(text) => {
            assert!(text.contains("/../"), "{text}");
            assert!(text.contains('\u{fffd}'), "{text}");
        }
        other => panic!("unexpected {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// Task 7: real-socket end-to-end capture.
//
// These tests run the real `listen` loop over real TCP sockets with a real
// capture store and reparse worker pool installed on `Telemetry`. They assert
// both halves of the contract: relay bytes are unchanged, and the capture event
// describes exactly the bytes that crossed the socket.
// ---------------------------------------------------------------------------

/// Install a real capture runtime on this telemetry handle and subscribe to the
/// capture-capable telemetry stream.
fn install_capture(
    telemetry: &Arc<Telemetry>,
    shutdown: &CancellationToken,
    name: &str,
) -> (
    std::path::PathBuf,
    Arc<crate::inspection::capture::store::CaptureStore>,
    tokio::sync::broadcast::Receiver<hydra_wire::v1::Event>,
) {
    install_capture_with(telemetry, shutdown, name, |_| {})
}

fn install_capture_with(
    telemetry: &Arc<Telemetry>,
    shutdown: &CancellationToken,
    name: &str,
    tune: impl FnOnce(&mut crate::inspection::capture::store::CaptureStoreConfig),
) -> (
    std::path::PathBuf,
    Arc<crate::inspection::capture::store::CaptureStore>,
    tokio::sync::broadcast::Receiver<hydra_wire::v1::Event>,
) {
    use crate::inspection::capture::store::{CaptureStore, CaptureStoreConfig};
    use crate::inspection::capture::workers::{CaptureWorkers, WorkersConfig};
    let directory =
        std::env::temp_dir().join(format!("hydra-capture-e2e-{name}-{}", uuid::Uuid::new_v4()));
    let mut config = CaptureStoreConfig::new(&directory);
    config.quota_bytes = 32 * 1024 * 1024;
    config.ttl_ms = 60_000;
    config.ram_bytes = 8 * 1024 * 1024;
    config.ram_threshold = 256 * 1024;
    config.append_chunks = 256;
    config.append_bytes = 4 * 1024 * 1024;
    tune(&mut config);
    let store = CaptureStore::open(&config).unwrap();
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
        store: store.clone(),
        workers,
    }));
    // A capture-capable subscriber: capture events are gated on this.
    telemetry.capture_stream_opened();
    let events = telemetry.events.subscribe();
    (directory, store, events)
}

/// Collect capture events until both directions are terminal (bounded).
async fn capture_terminals(
    events: &mut tokio::sync::broadcast::Receiver<hydra_wire::v1::Event>,
    expected: usize,
) -> Vec<hydra_wire::v1::CaptureMessage> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let mut terminals = Vec::new();
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        match tokio::time::timeout(remaining, events.recv()).await {
            Ok(Ok(event)) => {
                if let Some(Payload::Capture(capture)) = event.payload
                    && capture.state == hydra_wire::v1::CaptureState::Final as i32
                {
                    terminals.push(capture);
                    if terminals.len() >= expected {
                        break;
                    }
                }
            }
            Ok(Err(tokio::sync::broadcast::error::RecvError::Lagged(_))) => continue,
            Ok(Err(_)) => break,
            Err(_) => break,
        }
    }
    terminals
}

fn http_service(listen: std::net::SocketAddr, upstream: std::net::SocketAddr) -> Service {
    Service {
        backend: hydra_domain::Backend::default(),
        forwarding: None,
        id: "capture-http".into(),
        transport: hydra_domain::Transport::Tcp,
        listen_address: Some(listen),
        upstream_address: Some(upstream),
        protocol_id: "http".into(),
        enabled: true,
        retain_history: false,
        protection: None,
        tls: None,
    }
}

#[tokio::test]
async fn capture_e2e_records_a_100kib_response_byte_exactly() {
    let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream = backend.local_addr().unwrap();
    let response_body = vec![b'a'; 102_400];
    let expected = {
        let mut bytes = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
            response_body.len()
        )
        .into_bytes();
        bytes.extend_from_slice(&response_body);
        bytes
    };
    let server_response = expected.clone();
    let echo = tokio::spawn(async move {
        let (mut socket, _) = backend.accept().await.unwrap();
        let mut request = Vec::new();
        let mut buf = [0u8; 4096];
        while !request.ends_with(b"\r\n\r\n") {
            let n = socket.read(&mut buf).await.unwrap();
            if n == 0 {
                return;
            }
            request.extend_from_slice(&buf[..n]);
        }
        socket.write_all(&server_response).await.unwrap();
        socket.shutdown().await.unwrap();
    });

    let listener = Arc::new(TcpListener::bind("127.0.0.1:0").await.unwrap());
    let service = http_service(listener.local_addr().unwrap(), upstream);
    let telemetry = Telemetry::new(4);
    let stop = CancellationToken::new();
    let tracker = TaskTracker::new();
    let (directory, store, mut events) = install_capture(&telemetry, &stop, "large");
    let (sender, receiver) = watch::channel(Some(service.clone()));
    let task = tokio::spawn(listen(
        listener.clone(),
        receiver,
        Limits::default(),
        telemetry.clone(),
        stop.clone(),
        tracker.clone(),
    ));

    let request = b"GET /big HTTP/1.1\r\nHost: x\r\n\r\n";
    let mut client = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    client.write_all(request).await.unwrap();
    let mut received = vec![0u8; expected.len()];
    tokio::time::timeout(Duration::from_secs(10), client.read_exact(&mut received))
        .await
        .expect("response arrives")
        .expect("full response");
    assert_eq!(received, expected, "relay bytes are unchanged");

    let terminals = capture_terminals(&mut events, 2).await;
    assert_eq!(terminals.len(), 2, "request and response captured");
    let response = terminals
        .iter()
        .find(|capture| capture.direction == 2)
        .expect("response capture");
    assert_eq!(response.prefix_len, expected.len() as u64);
    assert!(response.entire_parse);
    assert_eq!(response.reason, "");
    let request_capture = terminals
        .iter()
        .find(|capture| capture.direction == 1)
        .expect("request capture");
    assert_eq!(request_capture.prefix_len, request.len() as u64);
    assert_eq!(
        telemetry.capture_unsupported.load(Ordering::Relaxed),
        0,
        "capture was published, not counted unsupported"
    );

    // The store holds exactly the response bytes, readable by the Task 8 path.
    let id = hydra_domain::capture::CaptureMessageId::new(
        &response.flow_id,
        hydra_domain::capture::CaptureDirection::ServerToClient,
        0,
    );
    let handle = store.handle(&id).unwrap();
    let mut all = Vec::new();
    while (all.len() as u64) < response.prefix_len {
        let mut window = vec![0u8; 64 * 1024];
        let read = store
            .read_at(&handle, all.len() as u64, &mut window)
            .unwrap();
        if read == 0 {
            break;
        }
        all.extend_from_slice(&window[..read]);
    }
    assert_eq!(all, expected);

    drop(client);
    stop.cancel();
    let _ = task.await;
    let _ = sender.send_replace(None);
    drop(telemetry.take_capture());
    echo.await.unwrap();
    let _ = std::fs::remove_dir_all(directory);
}

#[tokio::test]
async fn capture_e2e_half_close_finalizes_both_directions() {
    let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream = backend.local_addr().unwrap();
    let echo = tokio::spawn(async move {
        let (mut socket, _) = backend.accept().await.unwrap();
        let mut request = Vec::new();
        let mut buf = [0u8; 4096];
        // Wait for the client's half-close before answering.
        loop {
            let n = socket.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            request.extend_from_slice(&buf[..n]);
        }
        assert!(request.ends_with(b"\r\n\r\n"), "{request:?}");
        socket
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .await
            .unwrap();
        socket.shutdown().await.unwrap();
    });

    let listener = Arc::new(TcpListener::bind("127.0.0.1:0").await.unwrap());
    let service = http_service(listener.local_addr().unwrap(), upstream);
    let telemetry = Telemetry::new(4);
    let stop = CancellationToken::new();
    let tracker = TaskTracker::new();
    let (directory, _store, mut events) = install_capture(&telemetry, &stop, "half-close");
    let (_sender, receiver) = watch::channel(Some(service.clone()));
    let task = tokio::spawn(listen(
        listener.clone(),
        receiver,
        Limits::default(),
        telemetry.clone(),
        stop.clone(),
        tracker.clone(),
    ));

    let mut client = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    client
        .write_all(b"GET /half HTTP/1.1\r\nHost: x\r\n\r\n")
        .await
        .unwrap();
    // Half-close: the request direction is complete, the response is not.
    client.shutdown().await.unwrap();
    let mut received = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), client.read_to_end(&mut received))
        .await
        .expect("response arrives after the half-close")
        .expect("read response");
    assert_eq!(
        received, b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        "half-close keeps both directions byte-exact"
    );

    let terminals = capture_terminals(&mut events, 2).await;
    assert_eq!(terminals.len(), 2, "both directions finalized");
    for capture in &terminals {
        assert!(capture.entire_parse);
        assert_eq!(capture.reason, "");
    }

    stop.cancel();
    let _ = task.await;
    drop(telemetry.take_capture());
    echo.await.unwrap();
    let _ = std::fs::remove_dir_all(directory);
}

#[tokio::test]
async fn capture_e2e_store_failure_never_claims_final_and_keeps_relay_bytes() {
    let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream = backend.local_addr().unwrap();
    let response_body = vec![b'z'; 200_000];
    let expected = {
        let mut bytes = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
            response_body.len()
        )
        .into_bytes();
        bytes.extend_from_slice(&response_body);
        bytes
    };
    let server_response = expected.clone();
    let echo = tokio::spawn(async move {
        let (mut socket, _) = backend.accept().await.unwrap();
        let mut request = Vec::new();
        let mut buf = [0u8; 4096];
        while !request.ends_with(b"\r\n\r\n") {
            let n = socket.read(&mut buf).await.unwrap();
            if n == 0 {
                return;
            }
            request.extend_from_slice(&buf[..n]);
        }
        socket.write_all(&server_response).await.unwrap();
        socket.shutdown().await.unwrap();
    });

    let listener = Arc::new(TcpListener::bind("127.0.0.1:0").await.unwrap());
    let service = http_service(listener.local_addr().unwrap(), upstream);
    let telemetry = Telemetry::new(4);
    let stop = CancellationToken::new();
    let tracker = TaskTracker::new();
    let (directory, store, mut events) = install_capture(&telemetry, &stop, "store-failure");
    // A real store failure at the durability fence. Capture must report it and
    // never claim `final`; the relay must stay byte-exact.
    store.fail_next_fsync(true);
    let (_sender, receiver) = watch::channel(Some(service.clone()));
    let task = tokio::spawn(listen(
        listener.clone(),
        receiver,
        Limits::default(),
        telemetry.clone(),
        stop.clone(),
        tracker.clone(),
    ));

    let mut client = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    client
        .write_all(b"GET /failure HTTP/1.1\r\nHost: x\r\n\r\n")
        .await
        .unwrap();
    let mut received = vec![0u8; expected.len()];
    tokio::time::timeout(Duration::from_secs(10), client.read_exact(&mut received))
        .await
        .expect("response arrives")
        .expect("full response");
    assert_eq!(
        received, expected,
        "a capture store failure never truncates relay bytes"
    );

    // Exactly one direction hits the failed durability fence. That message must
    // not claim `final`, must say why, and must still reference the raw prefix it
    // observed; the other direction is unaffected.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let mut terminals: Vec<hydra_wire::v1::CaptureMessage> = Vec::new();
    while tokio::time::Instant::now() < deadline && terminals.len() < 2 {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        match tokio::time::timeout(remaining, events.recv()).await {
            Ok(Ok(event)) => {
                if let Some(Payload::Capture(capture)) = event.payload
                    && capture.state != hydra_wire::v1::CaptureState::Partial as i32
                    && capture.state != hydra_wire::v1::CaptureState::Pending as i32
                {
                    terminals.push(capture);
                }
            }
            Ok(Err(tokio::sync::broadcast::error::RecvError::Lagged(_))) => continue,
            _ => break,
        }
    }
    assert_eq!(
        terminals.len(),
        2,
        "both directions publish a terminal state"
    );
    let failed: Vec<_> = terminals
        .iter()
        .filter(|capture| capture.state != hydra_wire::v1::CaptureState::Final as i32)
        .collect();
    assert_eq!(
        failed.len(),
        1,
        "only the direction whose fence failed is non-final"
    );
    let failed = failed[0];
    assert!(!failed.reason.is_empty(), "the failure reason is explicit");
    assert!(
        failed.body_ref.is_some(),
        "the observed raw prefix stays referenceable"
    );
    assert_eq!(
        store.counters().fsync_failures,
        1,
        "the store counted the failed fsync"
    );

    stop.cancel();
    let _ = task.await;
    drop(telemetry.take_capture());
    echo.await.unwrap();
    let _ = std::fs::remove_dir_all(directory);
}

#[tokio::test]
async fn capture_e2e_truncated_response_is_not_a_false_final() {
    // The upstream promises 100 KiB, sends 1 KiB and closes. Relay must deliver
    // exactly those 1 KiB; capture must never call that a `final` message, and
    // the observed prefix must stay referenceable.
    let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream = backend.local_addr().unwrap();
    let partial = vec![b'p'; 1024];
    let server_head = b"HTTP/1.1 200 OK\r\nContent-Length: 102400\r\n\r\n".to_vec();
    let expected = [server_head.clone(), partial.clone()].concat();
    let server_partial = partial.clone();
    let server_head_for_echo = server_head.clone();
    let echo = tokio::spawn(async move {
        let (mut socket, _) = backend.accept().await.unwrap();
        let mut request = Vec::new();
        let mut buf = [0u8; 4096];
        while !request.ends_with(b"\r\n\r\n") {
            let n = socket.read(&mut buf).await.unwrap();
            if n == 0 {
                return;
            }
            request.extend_from_slice(&buf[..n]);
        }
        socket.write_all(&server_head_for_echo).await.unwrap();
        socket.write_all(&server_partial).await.unwrap();
        // Close mid-body: the declared body never completes.
        socket.shutdown().await.unwrap();
    });

    let listener = Arc::new(TcpListener::bind("127.0.0.1:0").await.unwrap());
    let service = http_service(listener.local_addr().unwrap(), upstream);
    let telemetry = Telemetry::new(4);
    let stop = CancellationToken::new();
    let tracker = TaskTracker::new();
    let (directory, store, mut events) = install_capture(&telemetry, &stop, "truncated");
    let (_sender, receiver) = watch::channel(Some(service.clone()));
    let task = tokio::spawn(listen(
        listener.clone(),
        receiver,
        Limits::default(),
        telemetry.clone(),
        stop.clone(),
        tracker.clone(),
    ));

    let mut client = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    client
        .write_all(b"GET /truncated HTTP/1.1\r\nHost: x\r\n\r\n")
        .await
        .unwrap();
    let mut received = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), client.read_to_end(&mut received))
        .await
        .expect("the connection ends")
        .expect("read to EOF");
    assert_eq!(
        received, expected,
        "relay delivers exactly the bytes the upstream sent"
    );

    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let mut terminals: Vec<hydra_wire::v1::CaptureMessage> = Vec::new();
    while tokio::time::Instant::now() < deadline && terminals.len() < 2 {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        match tokio::time::timeout(remaining, events.recv()).await {
            Ok(Ok(event)) => {
                if let Some(Payload::Capture(capture)) = event.payload
                    && capture.state != hydra_wire::v1::CaptureState::Partial as i32
                    && capture.state != hydra_wire::v1::CaptureState::Pending as i32
                {
                    terminals.push(capture);
                }
            }
            Ok(Err(tokio::sync::broadcast::error::RecvError::Lagged(_))) => continue,
            _ => break,
        }
    }
    let response = terminals
        .iter()
        .find(|capture| capture.direction == 2)
        .expect("a terminal response capture");
    assert_ne!(
        response.state,
        hydra_wire::v1::CaptureState::Final as i32,
        "a body cut off before its declared length is never final"
    );
    assert!(
        !response.entire_parse,
        "a truncated message is not entirely parsed"
    );
    assert_eq!(
        response.prefix_len,
        expected.len() as u64,
        "every observed byte is captured"
    );
    assert!(
        response.body_ref.is_some(),
        "the raw prefix stays referenceable"
    );
    // The store holds exactly those bytes.
    let id = hydra_domain::capture::CaptureMessageId::new(
        &response.flow_id,
        hydra_domain::capture::CaptureDirection::ServerToClient,
        0,
    );
    let handle = store.handle(&id).unwrap();
    let mut all = Vec::new();
    while (all.len() as u64) < response.prefix_len {
        let mut window = vec![0u8; 64 * 1024];
        let read = store
            .read_at(&handle, all.len() as u64, &mut window)
            .unwrap();
        if read == 0 {
            break;
        }
        all.extend_from_slice(&window[..read]);
    }
    assert_eq!(all, expected);

    stop.cancel();
    let _ = task.await;
    drop(telemetry.take_capture());
    echo.await.unwrap();
    let _ = std::fs::remove_dir_all(directory);
}
