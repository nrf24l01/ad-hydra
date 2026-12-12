//! Guard durable-capture wire tests (temp-dir Unix socket, real SQLite).
//!
//! These are integration-shaped: they bind a real `hydra.guard.v1` server on a
//! temporary Unix socket and drive the real `CaptureConsumer` through one session.
//! They are written and compiled here but are **runtime tests** and are not
//! executed locally under the standing local-runtime restriction; execution is
//! pending on the authorized team1 VM.
//!
//! What they pin:
//! * the Guard session opens `GuardControl/GetStatus` and
//!   `GuardTelemetry/StreamTelemetry`, never a `hydra.proxy.v1` path;
//! * one durable batch is committed with `capture_source.backend_kind = 'guard'` and the
//!   `instance_id` the Guard advertised on `GuardControl/GetStatus`;
//! * the Guard ACK is sent only after that commit, at the batch epoch.

use super::*;
use crate::infrastructure::capture_consumer::capture::{CaptureConsumer, ConsumerConfig};
use crate::infrastructure::{crypto::Crypto, db::Database};
use crate::modules::{auth::AuthState, traffic::Query};
use hydra_wire::guard::guard_control_server::{GuardControl, GuardControlServer};
use hydra_wire::guard::guard_telemetry_server::{GuardTelemetry, GuardTelemetryServer};
use hydra_wire::v1;
use std::sync::{Arc, Mutex};
use tokio_stream::wrappers::{ReceiverStream, UnixListenerStream};
use tokio_util::sync::CancellationToken;
use tonic::{Request, Response, Status};

async fn setup() -> (crate::modules::traffic::Traffic, std::path::PathBuf) {
    let path = std::env::temp_dir().join(format!("hydra-guard-capture-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&path).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
    let db = Database::open(path.join("db")).await.unwrap();
    let crypto = Crypto::load(&path.join("key")).unwrap();
    let traffic = crate::modules::traffic::Traffic::open(AuthState::new(
        db,
        crypto,
        "https://hydra.test".into(),
    ))
    .await
    .unwrap();
    (traffic, path)
}

fn event(sequence: u64, epoch: &str) -> v1::Event {
    let flow = "guard-tcp";
    v1::Event {
        event_id: format!("{epoch}-{sequence}"),
        service_id: flow.into(),
        flow_id: flow.into(),
        capture_sequence: sequence,
        spool_epoch_id: epoch.into(),
        payload: Some(v1::event::Payload::Capture(v1::CaptureMessage {
            message_id: format!("{flow}:2:1"),
            flow_id: flow.into(),
            direction: 2,
            protocol_id: "http".into(),
            message_type: "response".into(),
            state: v1::CaptureState::Final as i32,
            revision: 1,
            generation: 27,
            prefix_len: 27,
            ordinal: 1,
            entire_parse: true,
            entire_parse_supported: true,
            preview_mode: 2,
            preview: b"HTTP/1.1 200 OK\r\n".to_vec(),
            durable_prefix: Some(27),
            parsed_through: Some(27),
            ..Default::default()
        })),
        ..Default::default()
    }
}

fn batch(epoch: &str, sequence: u64) -> v1::EventBatch {
    v1::EventBatch {
        proxy_epoch_id: epoch.into(),
        first_sequence: sequence,
        events: vec![event(sequence, epoch)],
        ..Default::default()
    }
}

/// One Guard server serving both control and telemetry from the same stub.
#[derive(Clone)]
struct GuardStub {
    epoch: String,
    batch: v1::EventBatch,
    acks: Arc<Mutex<Vec<(String, u64)>>>,
    /// Every `StreamTelemetry` request the adapter actually sent.
    streams: Arc<Mutex<Vec<v1::StreamTelemetryRequest>>>,
}

#[tonic::async_trait]
impl GuardControl for GuardStub {
    async fn store_python_program(
        &self,
        _: Request<guard::StorePythonProgramRequest>,
    ) -> Result<Response<guard::PythonProgramResult>, Status> {
        Err(Status::unimplemented("programs"))
    }
    async fn remove_python_program(
        &self,
        _: Request<guard::RemovePythonProgramRequest>,
    ) -> Result<Response<guard::PythonProgramResult>, Status> {
        Err(Status::unimplemented("programs"))
    }
    async fn get_status(
        &self,
        _: Request<guard::GuardStatusRequest>,
    ) -> Result<Response<guard::GuardStatus>, Status> {
        Ok(Response::new(guard::GuardStatus {
            instance_id: "guard-wire-test".into(),
            epoch_id: self.epoch.clone(),
            capture: Some(guard::GuardCaptureStatus {
                durable: true,
                spool_epoch_id: self.epoch.clone(),
                durable_sequence: 1,
                halted: false,
                ..Default::default()
            }),
            ..Default::default()
        }))
    }

    async fn apply_service_snapshot(
        &self,
        _: Request<v1::ApplyServiceSnapshotRequest>,
    ) -> Result<Response<v1::ApplyResult>, Status> {
        Err(Status::unimplemented(
            "not used by the capture-session test",
        ))
    }

    async fn apply_rule_snapshot(
        &self,
        _: Request<v1::ApplyRuleSnapshotRequest>,
    ) -> Result<Response<v1::ApplyResult>, Status> {
        Err(Status::unimplemented(
            "not used by the capture-session test",
        ))
    }

    async fn apply_mirror_snapshot(
        &self,
        _: Request<guard::MirrorApplyRequest>,
    ) -> Result<Response<v1::ApplyResult>, Status> {
        Err(Status::unimplemented(
            "not used by the capture-session test",
        ))
    }

    async fn get_mirror_status(
        &self,
        _: Request<guard::MirrorStatusRequest>,
    ) -> Result<Response<guard::MirrorStatus>, Status> {
        Err(Status::unimplemented(
            "not used by the capture-session test",
        ))
    }

    async fn ack_capture(
        &self,
        request: Request<v1::AckCaptureRequest>,
    ) -> Result<Response<v1::AckCaptureReply>, Status> {
        let request = request.into_inner();
        self.acks
            .lock()
            .unwrap()
            .push((request.proxy_epoch_id.clone(), request.through_sequence));
        Ok(Response::new(v1::AckCaptureReply {
            acknowledged_through: request.through_sequence,
            proxy_epoch_id: request.proxy_epoch_id,
        }))
    }
}

#[tonic::async_trait]
impl GuardTelemetry for GuardStub {
    type StreamTelemetryStream = ReceiverStream<Result<v1::EventBatch, Status>>;

    async fn stream_telemetry(
        &self,
        request: Request<v1::StreamTelemetryRequest>,
    ) -> Result<Response<Self::StreamTelemetryStream>, Status> {
        self.streams.lock().unwrap().push(request.into_inner());
        let (sender, receiver) = tokio::sync::mpsc::channel(1);
        let batch = self.batch.clone();
        tokio::spawn(async move {
            let _ = sender.send(Ok(batch)).await;
        });
        Ok(Response::new(ReceiverStream::new(receiver)))
    }
}

/// Records every gRPC path the server actually receives.
#[derive(Clone)]
struct Record<S> {
    inner: S,
    paths: Arc<Mutex<Vec<String>>>,
}

impl<S, B> tower::Service<tonic::codegen::http::Request<B>> for Record<S>
where
    S: tower::Service<tonic::codegen::http::Request<B>>,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = S::Future;

    fn poll_ready(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, request: tonic::codegen::http::Request<B>) -> Self::Future {
        self.paths
            .lock()
            .unwrap()
            .push(request.uri().path().to_owned());
        self.inner.call(request)
    }
}

impl<S: tonic::server::NamedService> tonic::server::NamedService for Record<S> {
    const NAME: &'static str = S::NAME;
}

/// RED before the seam: the consumer called `hydra.proxy.v1.ProxyControl/GetStatus`
/// on this socket (UNIMPLEMENTED) and never reached a stream, so no row and no ACK
/// were ever written. GREEN: guard.v1 control + telemetry ingest one row.
#[tokio::test]
async fn guard_capture_session_ingests_guard_telemetry() {
    let (traffic, directory) = setup().await;
    let socket = directory.join("guard.sock");
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    let paths = Arc::new(Mutex::new(Vec::new()));
    let acks = Arc::new(Mutex::new(Vec::new()));
    let streams = Arc::new(Mutex::new(Vec::new()));
    let stub = GuardStub {
        epoch: "e2e".into(),
        batch: batch("e2e", 1),
        acks: acks.clone(),
        streams: streams.clone(),
    };
    let server = tokio::spawn({
        let paths = paths.clone();
        let incoming = UnixListenerStream::new(listener);
        async move {
            let _ = tonic::transport::Server::builder()
                .add_service(Record {
                    inner: GuardControlServer::new(stub.clone()),
                    paths: paths.clone(),
                })
                .add_service(Record {
                    inner: GuardTelemetryServer::new(stub),
                    paths: paths.clone(),
                })
                .serve_with_incoming(incoming)
                .await;
        }
    });

    let channel = connect(&socket).await.unwrap();
    let session = Arc::new(super::session::GuardCaptureSession::new(socket.clone()));
    let consumer = CaptureConsumer::new(
        traffic.clone(),
        session,
        Arc::new(GuardCaptureAck::new(channel)),
        CancellationToken::new(),
        ConsumerConfig::default(),
    );
    consumer.session().await.unwrap();

    assert_eq!(
        traffic.flows(Query::default()).await.unwrap().items.len(),
        1,
        "the Guard batch is committed exactly once"
    );
    let (kind, instance_id): (String, String) = traffic
        .auth
        .db
        .run(|db| {
            Ok(db.query_row(
                "SELECT backend_kind, instance_id FROM capture_source WHERE epoch='e2e'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(kind, "guard", "the committed source is the Guard");
    assert_eq!(
        instance_id, "guard-wire-test",
        "the instance the Guard advertised on GetStatus is persisted on the durable source"
    );
    assert_eq!(
        acks.lock().unwrap().clone(),
        vec![("e2e".to_string(), 1)],
        "the Guard ACK follows the commit at the batch epoch"
    );

    let paths = paths.lock().unwrap().clone();
    assert!(
        paths
            .iter()
            .any(|path| path == "/hydra.guard.v1.GuardControl/GetStatus"),
        "readiness uses the Guard status: {paths:?}"
    );
    assert!(
        paths
            .iter()
            .any(|path| path == "/hydra.guard.v1.GuardTelemetry/StreamTelemetry"),
        "the durable stream is the Guard telemetry service: {paths:?}"
    );
    assert!(
        paths
            .iter()
            .any(|path| path == "/hydra.guard.v1.GuardControl/AckCapture"),
        "the ACK is the Guard capture ACK: {paths:?}"
    );
    // The negative scan is documentation only: the tonic router rejects an unknown
    // service before the recording wrapper sees it, so it cannot fail here.
    assert!(
        paths
            .iter()
            .all(|path| !path.starts_with("/hydra.proxy.v1/")),
        "the Guard socket must never receive the Proxy contract: {paths:?}"
    );

    // I3: the request the adapter actually sent, not just the path.
    let streams = streams.lock().unwrap().clone();
    assert_eq!(streams.len(), 1, "exactly one stream open per session");
    let request = &streams[0];
    assert_eq!(
        request.capture_protocol_version, 1,
        "the Guard accepts capture protocol version 1"
    );
    assert_eq!(
        request.spool_epoch_id, "",
        "a fresh source asks the Guard for whatever epoch it is serving"
    );
    assert_eq!(request.after_sequence, 0, "a fresh source has no cursor");
    assert_eq!(
        request.max_events_per_batch, 128,
        "the consumer's batch cap is carried on the wire"
    );

    server.abort();
    drop(traffic);
    let _ = std::fs::remove_dir_all(directory);
}

/// A Guard whose capture status is absent (no spool yet) must be waited for: no
/// stream request, no row, no ACK. RED before the seam: the consumer failed at the
/// Proxy status instead of waiting on the Guard's own readiness.
#[tokio::test]
async fn guard_capture_session_waits_when_spool_unavailable() {
    let (traffic, directory) = setup().await;
    let socket = directory.join("guard.sock");
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    let paths = Arc::new(Mutex::new(Vec::new()));
    let acks = Arc::new(Mutex::new(Vec::new()));
    let streams = Arc::new(Mutex::new(Vec::new()));
    let stub = GuardStub {
        epoch: String::new(),
        batch: batch("e2e", 1),
        acks: acks.clone(),
        streams: streams.clone(),
    };
    let server = tokio::spawn({
        let paths = paths.clone();
        let incoming = UnixListenerStream::new(listener);
        async move {
            let _ = tonic::transport::Server::builder()
                .add_service(Record {
                    inner: GuardControlServer::new(stub.clone()),
                    paths: paths.clone(),
                })
                .add_service(Record {
                    inner: GuardTelemetryServer::new(stub),
                    paths: paths.clone(),
                })
                .serve_with_incoming(incoming)
                .await;
        }
    });

    let channel = connect(&socket).await.unwrap();
    let shutdown = CancellationToken::new();
    let session = Arc::new(super::session::GuardCaptureSession::new(socket.clone()));
    let consumer = Arc::new(CaptureConsumer::new(
        traffic.clone(),
        session,
        Arc::new(GuardCaptureAck::new(channel)),
        shutdown.clone(),
        ConsumerConfig::default(),
    ));
    let task = tokio::spawn({
        let consumer = consumer.clone();
        async move { consumer.session().await }
    });
    // Readiness is a real GetStatus, so wait for it, then release the 30 s wait.
    let mut observed = false;
    for _ in 0..1_000 {
        if paths
            .lock()
            .unwrap()
            .iter()
            .any(|path| path == "/hydra.guard.v1.GuardControl/GetStatus")
        {
            observed = true;
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(
        observed,
        "the session must have reached readiness (GetStatus) before it can be cancelled"
    );
    shutdown.cancel();
    task.await.unwrap().unwrap();

    let paths = paths.lock().unwrap().clone();
    assert!(
        !paths
            .iter()
            .any(|path| path == "/hydra.guard.v1.GuardTelemetry/StreamTelemetry"),
        "a Guard without a spool epoch must not be streamed: {paths:?}"
    );
    assert!(
        streams.lock().unwrap().is_empty(),
        "no StreamTelemetry request may be sent for a not-ready Guard"
    );
    assert!(acks.lock().unwrap().is_empty());
    assert_eq!(
        traffic.flows(Query::default()).await.unwrap().items.len(),
        0
    );

    server.abort();
    drop(traffic);
    let _ = std::fs::remove_dir_all(directory);
}

/// A resumed Guard source must ask for its own committed epoch and cursor, and
/// ACK the sequence it committed — the request shape a Guard-adapter regression
/// would otherwise silently change (I3).
#[tokio::test]
async fn guard_capture_session_resumes_at_the_committed_epoch_and_cursor() {
    let (traffic, directory) = setup().await;
    traffic
        .auth
        .db
        .run(|db| {
            let tx = db.transaction()?;
            tx.execute(
                "INSERT INTO capture_ack(spool_epoch_id,last_committed_sequence,updated_ms) \
                 VALUES('guard-epoch',5,2)",
                [],
            )?;
            tx.execute(
                "INSERT INTO capture_source(epoch,backend_kind,instance_id,first_seen_ms,last_seen_ms) \
                 VALUES('guard-epoch','guard','',2,2)",
                [],
            )?;
            tx.commit()?;
            Ok(())
        })
        .await
        .unwrap();

    let socket = directory.join("guard.sock");
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    let paths = Arc::new(Mutex::new(Vec::new()));
    let acks = Arc::new(Mutex::new(Vec::new()));
    let streams = Arc::new(Mutex::new(Vec::new()));
    let stub = GuardStub {
        epoch: "guard-epoch".into(),
        batch: batch("guard-epoch", 6),
        acks: acks.clone(),
        streams: streams.clone(),
    };
    let server = tokio::spawn({
        let paths = paths.clone();
        let incoming = UnixListenerStream::new(listener);
        async move {
            let _ = tonic::transport::Server::builder()
                .add_service(Record {
                    inner: GuardControlServer::new(stub.clone()),
                    paths: paths.clone(),
                })
                .add_service(Record {
                    inner: GuardTelemetryServer::new(stub),
                    paths: paths.clone(),
                })
                .serve_with_incoming(incoming)
                .await;
        }
    });

    let channel = connect(&socket).await.unwrap();
    let session = Arc::new(super::session::GuardCaptureSession::new(socket.clone()));
    let consumer = CaptureConsumer::new(
        traffic.clone(),
        session,
        Arc::new(GuardCaptureAck::new(channel)),
        CancellationToken::new(),
        ConsumerConfig::default(),
    );
    consumer.session().await.unwrap();

    let streams = streams.lock().unwrap().clone();
    assert_eq!(streams.len(), 1, "exactly one stream open per session");
    let request = &streams[0];
    assert_eq!(request.capture_protocol_version, 1);
    assert_eq!(
        request.spool_epoch_id, "guard-epoch",
        "a resumed source asks for its own committed epoch"
    );
    assert_eq!(
        request.after_sequence, 5,
        "a resumed source asks for the sequence after its committed cursor"
    );
    assert_eq!(request.max_events_per_batch, 128);
    assert_eq!(
        acks.lock().unwrap().clone(),
        vec![("guard-epoch".to_string(), 6)],
        "the ACK names the resumed epoch and the newly committed sequence"
    );
    let instance_id: String = traffic
        .auth
        .db
        .run(|db| {
            Ok(db.query_row(
                "SELECT instance_id FROM capture_source WHERE epoch='guard-epoch'",
                [],
                |row| row.get(0),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(
        instance_id, "guard-wire-test",
        "a resumed source adopts the advertised instance even when the row started empty"
    );

    server.abort();
    drop(traffic);
    let _ = std::fs::remove_dir_all(directory);
}
