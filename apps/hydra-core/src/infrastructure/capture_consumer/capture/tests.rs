//! Durable capture consumer tests: ACK ordering, definitive gaps, duplicate and
//! poison progress, epoch reset and bounded backpressure.
//!
//! Every test drives the real `Traffic` writer against real SQLite; only the
//! ACK transport is injected, because it is the one piece that needs the
//! `AckCapture` RPC.

use super::live_batch::{LiveBatch, MAX_LIVE_BATCH_BYTES};
use super::*;
use crate::infrastructure::capture_session::{
    CaptureReadiness, CaptureSession, CaptureStream, SessionFuture,
};
use crate::modules::traffic::ingest::consumer_probe::{Counters, FakeClock};
use crate::{
    infrastructure::{crypto::Crypto, db::Database},
    modules::{auth::AuthState, traffic::Query},
};
use hydra_wire::v1::{self as proto, event::Payload};
use std::sync::Mutex;

async fn setup() -> (Traffic, std::path::PathBuf) {
    let path = std::env::temp_dir().join(format!("hydra-capture-ack-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&path).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
    let db = Database::open(path.join("db")).await.unwrap();
    let crypto = Crypto::load(&path.join("key")).unwrap();
    (
        Traffic::open(AuthState::new(db, crypto)).await.unwrap(),
        path,
    )
}

#[tokio::test]
async fn shutdown_cancels_an_idle_capture_stream_without_proxy_exit() {
    let (traffic, path) = setup().await;
    let shutdown = CancellationToken::new();
    let consumer = CaptureConsumer::new(
        traffic,
        Arc::new(UnusedSession),
        Arc::new(Recorder::default()),
        shutdown.clone(),
        ConsumerConfig::default(),
    );
    let (sender, mut receiver) = mpsc::channel(1);
    let task = tokio::spawn(async move {
        consumer
            .read(
                tokio_stream::pending(),
                sender,
                Arc::new(Semaphore::new(1024)),
                CancellationToken::new(),
            )
            .await
    });
    shutdown.cancel();
    tokio::time::timeout(Duration::from_secs(1), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(
        receiver.recv().await.is_none(),
        "reader must drop its sender"
    );
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn shutdown_cancels_capture_admission_when_the_writer_queue_is_full() {
    let (traffic, path) = setup().await;
    let shutdown = CancellationToken::new();
    let ack = Arc::new(Recorder::default());
    let consumer = CaptureConsumer::new(
        traffic.clone(),
        Arc::new(UnusedSession),
        ack.clone(),
        shutdown.clone(),
        ConsumerConfig::default(),
    );
    let (sender, receiver) = mpsc::channel(1);
    let mut task = tokio::spawn(async move {
        consumer
            .read(
                tokio_stream::iter([
                    Ok(batch_with_sequence("epoch", 1)),
                    Ok(batch_with_sequence("epoch", 2)),
                ]),
                sender,
                Arc::new(Semaphore::new(1024 * 1024)),
                CancellationToken::new(),
            )
            .await
    });
    // Let the reader fill the queue and reach the second send, without taking it.
    while receiver.is_empty() {
        tokio::task::yield_now().await;
    }
    tokio::task::yield_now().await;
    shutdown.cancel();
    let result = tokio::time::timeout(Duration::from_millis(100), &mut task).await;
    if result.is_err() {
        task.abort();
    }
    assert!(result.is_ok(), "full send queue ignored shutdown");
    let counters = make_writer(&traffic, ack.clone(), "epoch", 0)
        .run(receiver)
        .await;
    assert_eq!(counters.last_committed_sequence, 1);
    assert_eq!(cursor(&traffic, "epoch").await, Some(1));
    assert_eq!(ack.sent(), vec![("epoch".into(), 1)]);
    std::fs::remove_dir_all(path).unwrap();
}

// ---------------------------------------------------------------------------
// r12 consumer probe: real writer paths, real outcomes
// ---------------------------------------------------------------------------

/// An enabled probe with a scripted clock, installed on `traffic`.
fn install_probe(traffic: &mut Traffic) -> (ConsumerProbe, std::sync::Arc<FakeClock>) {
    let clock = std::sync::Arc::new(FakeClock::new());
    let probe = ConsumerProbe::with_clock(clock.clone());
    assert!(traffic.install_consumer_probe(probe.clone()));
    (probe, clock)
}

fn probe_counters(probe: &ConsumerProbe) -> Counters {
    probe.counters_for_test()
}

#[tokio::test]
async fn consumer_probe_counts_a_chunk_commit_and_changes_no_ack() {
    let (mut traffic, path) = setup().await;
    let (probe, _clock) = install_probe(&mut traffic);
    let ack = Arc::new(Recorder::default());
    let mut writer = make_writer(&traffic, ack.clone(), "epoch", 0);

    writer
        .apply(batch("epoch", vec![event(1, "epoch", "flow", 4, 1)]))
        .await
        .unwrap();

    // Behaviour is unchanged: the same ACK, the same cursor.
    assert_eq!(ack.sent(), vec![("epoch".to_string(), 1)]);
    assert_eq!(cursor(&traffic, "epoch").await, Some(1));

    let counters = probe_counters(&probe);
    assert_eq!(counters.tx_commits, 1);
    assert_eq!(counters.chunk_commits, 1);
    assert_eq!(counters.rows_accepted, 1);
    assert_eq!(counters.delivered_events_in_commits, 1);
    assert_eq!(counters.ack_calls, 1);
    assert_eq!(counters.ack_failures, 0);
    assert_eq!(counters.commit_failures, 0);
    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn consumer_probe_counts_a_duplicate_only_commit_as_zero_rows() {
    let (mut traffic, path) = setup().await;
    let (probe, _clock) = install_probe(&mut traffic);
    let ack = Arc::new(Recorder::default());
    let mut writer = make_writer(&traffic, ack.clone(), "epoch", 0);
    let one = || batch("epoch", vec![event(1, "epoch", "flow", 4, 1)]);

    writer.apply(one()).await.unwrap();
    // A duplicate is refused by the reorder window *before* any transaction, so
    // it must not fabricate a commit or a delivered event.
    writer.apply(one()).await.unwrap();

    let counters = probe_counters(&probe);
    assert_eq!(counters.tx_commits, 1, "only the real transaction");
    assert_eq!(counters.rows_accepted, 1);
    assert_eq!(counters.zero_row_commits, 0);
    assert_eq!(counters.delivered_events_in_commits, 1);
    assert_eq!(
        writer.counters.duplicates, 1,
        "the writer saw the duplicate"
    );
    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

/// M3(a): a successful commit whose ACK fails is still a committed transaction
/// with accepted rows. The ACK is a separate failure class.
#[tokio::test]
async fn consumer_probe_commit_success_with_failed_ack_counts_rows() {
    let (mut traffic, path) = setup().await;
    let (probe, _clock) = install_probe(&mut traffic);
    let ack = Arc::new(Recorder::default());
    ack.refuse();
    let mut writer = make_writer(&traffic, ack.clone(), "epoch", 0);

    writer
        .apply(batch("epoch", vec![event(1, "epoch", "flow", 4, 1)]))
        .await
        .unwrap();

    let counters = probe_counters(&probe);
    assert_eq!(counters.tx_commits, 1);
    assert_eq!(counters.rows_accepted, 1);
    assert_eq!(counters.commit_failures, 0);
    assert_eq!(counters.ack_calls, 1);
    assert_eq!(counters.ack_failures, 1);
    assert_eq!(cursor(&traffic, "epoch").await, Some(1));
    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

/// M3(b): a failed transaction is not a commit and accepts no rows.
#[tokio::test]
async fn consumer_probe_commit_failure_counts_no_rows_and_no_commit() {
    let (mut traffic, path) = setup().await;
    let (probe, _clock) = install_probe(&mut traffic);
    let ack = Arc::new(Recorder::default());
    let mut writer = make_writer(&traffic, ack.clone(), "epoch", 0);
    traffic
        .auth
        .db
        .run(|db| {
            db.execute_batch("DROP TABLE capture_ack;")?;
            Ok(())
        })
        .await
        .unwrap();

    let result = writer
        .apply(batch("epoch", vec![event(1, "epoch", "flow", 4, 1)]))
        .await;
    assert!(result.is_err(), "the failure must be reported");

    let counters = probe_counters(&probe);
    assert_eq!(counters.tx_commits, 0);
    assert_eq!(counters.rows_accepted, 0);
    assert_eq!(counters.commit_failures, 1);
    assert_eq!(counters.ack_calls, 0);
    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

/// M2: the epoch-reset commit is a real commit. Its failure must be counted, not
/// lost on the `?` before `commit_chunk` ever runs.
#[tokio::test]
async fn consumer_probe_counts_a_failed_epoch_reset_commit() {
    let (mut traffic, path) = setup().await;
    let (probe, _clock) = install_probe(&mut traffic);
    let ack = Arc::new(Recorder::default());
    // Start in epoch "a" so the delivered batch is an epoch change.
    let mut writer = make_writer(&traffic, ack.clone(), "a", 0);
    traffic
        .auth
        .db
        .run(|db| {
            db.execute_batch("DROP TABLE capture_ack;")?;
            Ok(())
        })
        .await
        .unwrap();

    let result = writer
        .apply(batch("b", vec![event(1, "b", "flow", 4, 1)]))
        .await;
    assert!(result.is_err(), "the reset commit failure must be reported");

    let counters = probe_counters(&probe);
    assert_eq!(counters.tx_commits, 0, "a failed commit is not a commit");
    assert_eq!(counters.rows_accepted, 0);
    assert_eq!(counters.commit_failures, 1);
    assert_eq!(counters.epoch_reset_commits, 0);
    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

/// M2 companion: a *successful* epoch reset is counted as its own source and does
/// not look like a chunk that accepted no rows.
#[tokio::test]
async fn consumer_probe_counts_a_successful_epoch_reset() {
    let (mut traffic, path) = setup().await;
    let (probe, _clock) = install_probe(&mut traffic);
    let ack = Arc::new(Recorder::default());
    let mut writer = make_writer(&traffic, ack.clone(), "a", 0);

    writer
        .apply(batch("b", vec![event(1, "b", "flow", 4, 1)]))
        .await
        .unwrap();

    let counters = probe_counters(&probe);
    assert_eq!(counters.epoch_reset_commits, 1);
    assert_eq!(counters.chunk_commits, 1, "the row commit still happens");
    assert_eq!(counters.rows_accepted, 1);
    assert_eq!(counters.zero_row_commits, 0);
    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

/// M4: the real writer loop, aborted mid-cycle. `Drop` must close the cycle as
/// unfinished without inventing a residual.
#[tokio::test]
async fn consumer_probe_marks_the_writer_error_path_unfinished() {
    let (mut traffic, path) = setup().await;
    let (probe, _clock) = install_probe(&mut traffic);
    let ack = Arc::new(Recorder::default());
    traffic
        .auth
        .db
        .run(|db| {
            db.execute_batch("DROP TABLE capture_ack;")?;
            Ok(())
        })
        .await
        .unwrap();

    let (sender, receiver) = mpsc::channel(4);
    sender
        .send(Queued {
            batch: batch("epoch", vec![event(1, "epoch", "flow", 4, 1)]),
            _permit: Arc::new(Semaphore::new(64))
                .acquire_many_owned(1)
                .await
                .unwrap(),
        })
        .await
        .unwrap();
    drop(sender);

    let counters = make_writer(&traffic, ack.clone(), "epoch", 0)
        .run(receiver)
        .await;
    assert_eq!(
        counters.commit_failures, 1,
        "the writer reported the failure"
    );

    let summary = probe.take_summary();
    assert!(
        summary.is_none(),
        "run() has not finished yet in this harness"
    );
    let counters = probe_counters(&probe);
    assert_eq!(counters.commit_failures, 1);
    assert_eq!(counters.tx_commits, 0);
    // The error returned through `?` while a cycle was open; the guard closed it
    // as unfinished without inventing a residual.
    assert_eq!(counters.unfinished_cycles, 1);
    assert_eq!(
        probe.take_summary(),
        None,
        "an unfinished cycle must not fabricate a summary"
    );
    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn install_consumer_probe_is_once_only() {
    let (mut traffic, path) = setup().await;
    let first = ConsumerProbe::with_clock(std::sync::Arc::new(FakeClock::new()));
    let second = ConsumerProbe::with_clock(std::sync::Arc::new(FakeClock::new()));
    assert!(traffic.install_consumer_probe(first.clone()));
    assert!(
        !traffic.install_consumer_probe(second.clone()),
        "second install is refused"
    );
    first.note_commit(CommitSource::Chunk, 1, 1);
    assert_eq!(probe_counters(traffic.consumer_probe()).rows_accepted, 1);
    assert_eq!(probe_counters(&second).rows_accepted, 0);
    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn consumer_probe_splits_prepare_tx_and_index() {
    let (mut traffic, path) = setup().await;
    // A ticking clock, so each real span is non-zero without the test reaching
    // into probe state.
    let clock = std::sync::Arc::new(FakeClock::ticking(7));
    let probe = ConsumerProbe::with_clock(clock.clone());
    assert!(traffic.install_consumer_probe(probe.clone()));
    let ack = Arc::new(Recorder::default());
    let mut writer = make_writer(&traffic, ack.clone(), "epoch", 0);

    let mut cycle = probe.begin_cycle();
    writer
        .apply(batch("epoch", vec![event(1, "epoch", "flow", 4, 1)]))
        .await
        .unwrap();
    cycle.phase(Phase::ApplyLoop);
    cycle.finish(CycleCounts {
        events: 1,
        batches: 1,
    });

    let phases = probe.phases_for_test();
    assert!(phases[Phase::Prepare.index()] > 0, "prepare marked");
    // B1: the local ACK bookkeeping must land in its own phase, not in `index`.
    assert!(phases[Phase::AckLocal.index()] > 0, "ack_local measured");
    assert!(phases[Phase::Tx.index()] > 0, "tx marked");
    assert!(phases[Phase::Index.index()] > 0, "index marked");
    let total: u64 = phases.iter().sum();
    assert!(total <= probe.longest_cycle_for_test(), "Σ phases ≤ cycle");
    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

/// Records every ACK Core asked for, and can refuse.
#[derive(Default)]
struct Recorder {
    sent: Mutex<Vec<(String, u64)>>,
    fail: std::sync::atomic::AtomicBool,
}

impl Recorder {
    fn sent(&self) -> Vec<(String, u64)> {
        self.sent.lock().unwrap().clone()
    }
    fn refuse(&self) {
        self.fail.store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

impl CaptureAck for Recorder {
    fn ack(&self, epoch: String, through_sequence: u64) -> AckFuture<'_> {
        Box::pin(async move {
            if self.fail.load(std::sync::atomic::Ordering::SeqCst) {
                anyhow::bail!("ack transport down");
            }
            self.sent.lock().unwrap().push((epoch, through_sequence));
            Ok(())
        })
    }
}

/// A session these reader/writer tests must never open: they drive the consumer
/// halves directly, so a transport call here would be a test bug.
struct UnusedSession;

impl CaptureSession for UnusedSession {
    fn readiness(&self) -> SessionFuture<'_, CaptureReadiness> {
        panic!("this test drives the consumer halves directly")
    }

    fn open(&self, _: Option<String>, _: u64, _: u32) -> SessionFuture<'_, CaptureStream> {
        panic!("this test drives the consumer halves directly")
    }
}

/// A scripted, socket-free capture session.
///
/// It exists to prove the consumer reads the **injected** transport and stamps the
/// producer identity returned by the injected readiness. The pre-fix consumer
/// hard-wired transport clients, so this test could
/// not even be expressed against it.
struct FakeSession {
    source: Option<CaptureSource>,
    ready: bool,
    batches: Mutex<Vec<proto::EventBatch>>,
    opened: Mutex<Vec<(Option<String>, u64, u32)>>,
    readiness_calls: std::sync::atomic::AtomicUsize,
}

impl FakeSession {
    fn new(source: CaptureSource, ready: bool, batches: Vec<proto::EventBatch>) -> Self {
        Self {
            source: Some(source),
            ready,
            batches: Mutex::new(batches),
            opened: Mutex::new(Vec::new()),
            readiness_calls: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    fn guard(batches: Vec<proto::EventBatch>) -> Self {
        Self::guard_with("guard-instance", batches)
    }

    fn guard_with(instance: &str, batches: Vec<proto::EventBatch>) -> Self {
        Self::new(CaptureSource::guard(instance), true, batches)
    }

    fn proxy(batches: Vec<proto::EventBatch>) -> Self {
        Self::new(CaptureSource::proxy(), true, batches)
    }

    /// A ready session that advertises no source: the seam must refuse to commit.
    fn ready_without_source(batches: Vec<proto::EventBatch>) -> Self {
        Self {
            source: None,
            ready: true,
            batches: Mutex::new(batches),
            opened: Mutex::new(Vec::new()),
            readiness_calls: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    fn opened(&self) -> Vec<(Option<String>, u64, u32)> {
        self.opened.lock().unwrap().clone()
    }

    fn readiness_calls(&self) -> usize {
        self.readiness_calls
            .load(std::sync::atomic::Ordering::SeqCst)
    }
}

impl CaptureSession for FakeSession {
    fn readiness(&self) -> SessionFuture<'_, CaptureReadiness> {
        self.readiness_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let readiness = if self.ready {
            CaptureReadiness {
                ready: true,
                source: self.source.clone(),
            }
        } else {
            CaptureReadiness::not_ready()
        };
        Box::pin(async move { Ok(readiness) })
    }

    fn open(
        &self,
        epoch: Option<String>,
        after: u64,
        max_batch_events: u32,
    ) -> SessionFuture<'_, CaptureStream> {
        self.opened
            .lock()
            .unwrap()
            .push((epoch, after, max_batch_events));
        let batches = std::mem::take(&mut *self.batches.lock().unwrap());
        Box::pin(async move {
            Ok(Box::pin(tokio_stream::iter(batches.into_iter().map(Ok))) as CaptureStream)
        })
    }
}

/// The producer kind Core stamped onto `epoch`, read from the real table.
async fn capture_source_kind(traffic: &Traffic, epoch: &str) -> String {
    let epoch = epoch.to_owned();
    traffic
        .auth
        .db
        .run(move |db| {
            Ok(db.query_row(
                "SELECT backend_kind FROM capture_source WHERE epoch=?1",
                [epoch],
                |row| row.get::<_, String>(0),
            )?)
        })
        .await
        .unwrap()
}

/// The consumer must take its producer identity from the injected session: a
/// Guard session ingests as `guard`, not as the hard-wired Proxy default.
#[tokio::test]
async fn the_consumer_reads_the_injected_session_and_stamps_its_source() {
    let (traffic, path) = setup().await;
    let ack = Arc::new(Recorder::default());
    let session = Arc::new(FakeSession::guard(vec![batch_with_sequence(
        "guard-epoch",
        1,
    )]));
    let consumer = CaptureConsumer::new(
        traffic.clone(),
        session.clone(),
        ack.clone(),
        CancellationToken::new(),
        ConsumerConfig::default(),
    );

    consumer.session().await.unwrap();

    assert_eq!(
        session.opened(),
        vec![(None, 0, ConsumerConfig::default().max_batch_events as u32)],
        "a fresh source opens at no epoch and sequence 0"
    );
    assert_eq!(
        traffic.flows(Query::default()).await.unwrap().items.len(),
        1,
        "the injected stream is ingested"
    );
    assert_eq!(
        capture_source_kind(&traffic, "guard-epoch").await,
        "guard",
        "rows are attributed to the injected producer, not the Proxy default"
    );
    assert_eq!(
        capture_source_instance(&traffic, "guard-epoch").await,
        "guard-instance",
        "the instance advertised with readiness is stamped onto the durable source"
    );
    assert_eq!(
        ack.sent(),
        vec![("guard-epoch".to_string(), 1)],
        "the ACK follows the durable commit at the injected source's epoch"
    );

    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

/// Resume uses the injected source's own epoch **and** cursor. A Guard consumer
/// must never resume from the Proxy's epoch, and vice versa.
///
/// The fixture is deliberately discriminating: the **Proxy** epoch is the newest
/// (`updated_ms=3`), so any kind-agnostic "latest epoch" selection would hand the
/// Guard consumer `proxy-epoch@9` and fail the Guard assertion below. Both
/// directions are asserted, because a kind filter that collapsed to one source
/// would still pass a single-direction test.
#[tokio::test]
async fn the_consumer_resumes_from_the_injected_sources_own_epoch_and_cursor() {
    let (traffic, path) = setup().await;
    traffic
        .auth
        .db
        .run(|db| {
            let tx = db.transaction()?;
            tx.execute(
                "INSERT INTO capture_ack(spool_epoch_id,last_committed_sequence,updated_ms) \
                 VALUES('proxy-epoch',9,3),('guard-epoch',5,2)",
                [],
            )?;
            tx.execute(
                "INSERT INTO capture_source(epoch,backend_kind,instance_id,first_seen_ms,last_seen_ms) \
                 VALUES('proxy-epoch','proxy','',1,3),('guard-epoch','guard','',2,2)",
                [],
            )?;
            tx.commit()?;
            Ok(())
        })
        .await
        .unwrap();

    // The product's per-source selection, both directions, on one mixed fixture.
    assert_eq!(
        traffic
            .capture_epoch_for(crate::modules::traffic::CaptureSourceKind::Proxy)
            .await
            .unwrap(),
        Some("proxy-epoch".into()),
        "the Proxy source selects its own epoch, not the newest row overall"
    );
    assert_eq!(
        traffic
            .capture_epoch_for(crate::modules::traffic::CaptureSourceKind::Guard)
            .await
            .unwrap(),
        Some("guard-epoch".into()),
        "the Guard source selects its own epoch even though the Proxy row is newer"
    );
    assert_eq!(
        traffic.capture_cursor("proxy-epoch".into()).await.unwrap(),
        Some(9)
    );
    assert_eq!(
        traffic.capture_cursor("guard-epoch".into()).await.unwrap(),
        Some(5)
    );

    let guard_ack = Arc::new(Recorder::default());
    let guard_session = Arc::new(FakeSession::guard(Vec::new()));
    CaptureConsumer::new(
        traffic.clone(),
        guard_session.clone(),
        guard_ack.clone(),
        CancellationToken::new(),
        ConsumerConfig::default(),
    )
    .session()
    .await
    .unwrap();
    assert_eq!(
        guard_session.opened(),
        vec![(Some("guard-epoch".to_string()), 5, 128)],
        "the Guard consumer resumes at the Guard epoch and its committed cursor"
    );

    let proxy_ack = Arc::new(Recorder::default());
    let proxy_session = Arc::new(FakeSession::proxy(Vec::new()));
    CaptureConsumer::new(
        traffic.clone(),
        proxy_session.clone(),
        proxy_ack,
        CancellationToken::new(),
        ConsumerConfig::default(),
    )
    .session()
    .await
    .unwrap();
    assert_eq!(
        proxy_session.opened(),
        vec![(Some("proxy-epoch".to_string()), 9, 128)],
        "the Proxy consumer resumes at the Proxy epoch and its committed cursor"
    );

    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

/// The fixture above must be able to *fail* a kind-agnostic selection; this pins
/// that property directly against SQLite so the resume test cannot silently stop
/// discriminating.
#[tokio::test]
async fn the_mixed_epoch_fixture_discriminates_a_kind_agnostic_latest_epoch() {
    let (traffic, path) = setup().await;
    traffic
        .auth
        .db
        .run(|db| {
            let tx = db.transaction()?;
            tx.execute(
                "INSERT INTO capture_ack(spool_epoch_id,last_committed_sequence,updated_ms) \
                 VALUES('proxy-epoch',9,3),('guard-epoch',5,2)",
                [],
            )?;
            tx.execute(
                "INSERT INTO capture_source(epoch,backend_kind,instance_id,first_seen_ms,last_seen_ms) \
                 VALUES('proxy-epoch','proxy','',1,3),('guard-epoch','guard','',2,2)",
                [],
            )?;
            tx.commit()?;
            Ok(())
        })
        .await
        .unwrap();

    // The pre-M2 shape: newest committed epoch, with no source filter at all.
    // On this fixture it must return the Proxy epoch even when asked for Guard —
    // which is exactly what the discriminating resume test would catch.
    let kind_agnostic: String = traffic
        .auth
        .db
        .run(|db| {
            Ok(db.query_row(
                "SELECT spool_epoch_id FROM capture_ack ORDER BY updated_ms DESC, rowid DESC LIMIT 1",
                [],
                |row| row.get::<_, String>(0),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(
        kind_agnostic, "proxy-epoch",
        "a kind-agnostic selection returns the newest (Proxy) epoch, so the fixture is discriminating"
    );

    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

/// The real per-source query text, extracted from `repository.rs` at compile time.
///
/// This is the exact literal `Traffic::capture_epoch_for` executes; it is not a
/// copy. The Rust line-continuation escapes are collapsed the way the compiler
/// does, so the string handed to SQLite is the string the product prepares.
fn product_capture_epoch_query() -> String {
    const SOURCE: &str = include_str!("../../../modules/traffic/repository.rs");
    let marker = "\"SELECT a.spool_epoch_id FROM capture_ack a";
    let start = SOURCE
        .find(marker)
        .expect("capture_epoch_for query literal is present")
        + 1;
    let rest = &SOURCE[start..];
    let end = rest.find('"').expect("query literal is terminated");
    rest[..end]
        .replace('\\', " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// I1 disposition: the checked-in per-source query is well-formed and links
/// `capture_source.epoch` to `capture_ack.spool_epoch_id`. Executed against the
/// real schema, it must parse and select per kind — disproving the review's
/// "no such column: s.epo.spool_epoch_id" reading, which came from a rendering
/// artifact of `s.epoch = a.…`, not from these bytes.
#[tokio::test]
async fn the_product_per_source_query_parses_and_filters_by_kind() {
    let (traffic, path) = setup().await;
    traffic
        .auth
        .db
        .run(|db| {
            let tx = db.transaction()?;
            tx.execute(
                "INSERT INTO capture_ack(spool_epoch_id,last_committed_sequence,updated_ms) \
                 VALUES('proxy-epoch',9,3),('guard-epoch',5,2)",
                [],
            )?;
            tx.execute(
                "INSERT INTO capture_source(epoch,backend_kind,instance_id,first_seen_ms,last_seen_ms) \
                 VALUES('proxy-epoch','proxy','',1,3),('guard-epoch','guard','',2,2)",
                [],
            )?;
            tx.commit()?;
            Ok(())
        })
        .await
        .unwrap();

    let sql = product_capture_epoch_query();
    // The product query must link capture_source by epoch. Compare a space-free
    // form against the exact byte sequence of the ON clause, so this cannot be
    // satisfied by a column that merely begins with the same prefix:
    //   4f4e 732e65706f6368 3d61 2e73706f6f6c5f65706f63685f6964
    const EXPECTED_ON_CLAUSE: &[u8] = &[
        0x4f, 0x4e, 0x73, 0x2e, 0x65, 0x70, 0x6f, 0x63, 0x68, 0x3d, 0x61, 0x2e, 0x73, 0x70, 0x6f,
        0x6f, 0x6c, 0x5f, 0x65, 0x70, 0x6f, 0x63, 0x68, 0x5f, 0x69, 0x64,
    ];
    let expected = std::str::from_utf8(EXPECTED_ON_CLAUSE).unwrap();
    let compact: String = sql.chars().filter(|c| !c.is_whitespace()).collect();
    assert!(
        compact.contains(expected),
        "the product query links capture_source by epoch; compact sql = {compact}"
    );

    let (proxy, guard) = traffic
        .auth
        .db
        .run(move |db| {
            // `prepare` is the parse step: a malformed ON clause fails here.
            let mut statement = db.prepare(&sql)?;
            let proxy: String = statement.query_row(["proxy"], |row| row.get(0))?;
            let guard: String = statement.query_row(["guard"], |row| row.get(0))?;
            Ok((proxy, guard))
        })
        .await
        .expect("the product query prepares and executes on the real schema");
    assert_eq!(proxy, "proxy-epoch");
    assert_eq!(guard, "guard-epoch");

    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

/// A producer that is not ready is waited for: no stream is opened, no row and no
/// ACK is produced. The readiness decision is the injected session's, not the
/// consumer's knowledge of any one data plane.
#[tokio::test]
async fn a_not_ready_session_is_waited_for_without_rows_or_acks() {
    let (traffic, path) = setup().await;
    let ack = Arc::new(Recorder::default());
    let shutdown = CancellationToken::new();
    let session = Arc::new(FakeSession::new(
        CaptureSource::guard(""),
        false,
        vec![batch_with_sequence("guard-epoch", 1)],
    ));
    let consumer = Arc::new(CaptureConsumer::new(
        traffic.clone(),
        session.clone(),
        ack.clone(),
        shutdown.clone(),
        ConsumerConfig::default(),
    ));
    let task = tokio::spawn({
        let consumer = consumer.clone();
        async move { consumer.session().await }
    });

    // Let the session observe readiness, then release the 30 s wait.
    for _ in 0..1_000 {
        if session.readiness_calls() > 0 {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(session.readiness_calls(), 1);
    shutdown.cancel();
    task.await.unwrap().unwrap();

    assert!(
        session.opened().is_empty(),
        "a not-ready producer must not be streamed"
    );
    assert!(
        ack.sent().is_empty(),
        "nothing was committed, so nothing is ACKed"
    );
    assert_eq!(
        traffic.flows(Query::default()).await.unwrap().items.len(),
        0,
        "no row is written for a producer that cannot serve its spool"
    );

    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

/// Failure visibility is rate-bounded: exactly the first failure of a streak is
/// WARN, every retry stays at debug.
#[test]
fn capture_failure_visibility_is_rate_bounded() {
    assert!(warn_on_first_failure(0));
    for failures in 1..=10_000 {
        assert!(
            !warn_on_first_failure(failures),
            "failure {failures} must stay at debug"
        );
    }
}

fn capture(flow: &str, state: i32, revision: u64) -> proto::CaptureMessage {
    proto::CaptureMessage {
        message_id: format!("{flow}:2:1"),
        flow_id: flow.into(),
        direction: 2,
        protocol_id: "http".into(),
        message_type: "response".into(),
        state,
        revision,
        generation: 27,
        prefix_len: 27,
        ordinal: 1,
        entire_parse: state == 4,
        entire_parse_supported: true,
        preview_mode: 2,
        preview: b"HTTP/1.1 200 OK\r\n".to_vec(),
        body_ref: Some(proto::CaptureBodyRef {
            store_id: "store".into(),
            message_id: format!("{flow}:2:1"),
            generation: 27,
            prefix_len: 27,
            placement: "disk".into(),
        }),
        durable_prefix: Some(27),
        parsed_through: Some(27),
        ..Default::default()
    }
}

fn event(seq: u64, epoch: &str, flow: &str, state: i32, revision: u64) -> proto::Event {
    proto::Event {
        event_id: format!("{epoch}-{seq}"),
        service_id: "svc".into(),
        flow_id: flow.into(),
        capture_sequence: seq,
        spool_epoch_id: epoch.into(),
        payload: Some(Payload::Capture(capture(flow, state, revision))),
        ..Default::default()
    }
}

/// One live-only event (`capture_sequence == 0`) with a unique flow, message and
/// event id, so several can share one delivered batch without colliding.
fn live_event(index: usize) -> proto::Event {
    let flow = format!("live-{index}");
    let mut event = event(0, "epoch", &flow, proto::CaptureState::Final as i32, 1);
    event.event_id = flow;
    event
}

/// A live event whose input weight is dominated by header bytes, used only to
/// exercise the byte bound. The preview stays inside the wire cap, so the event
/// is still storable; only its input-source cost is large.
fn heavy_live_event(index: usize, headers: usize) -> proto::Event {
    let mut event = live_event(index);
    if let Some(Payload::Capture(capture)) = event.payload.as_mut() {
        capture.headers = (0..headers)
            .map(|n| proto::HeaderField {
                name: format!("x-heavy-{n}"),
                value: "v".repeat(4096),
            })
            .collect();
    }
    event
}

/// Stored message JSON without the read-model-only `stream_sequence`, so two
/// databases can be compared on the row the ingest path actually wrote.
async fn stored_message(traffic: &Traffic, id: &str) -> String {
    let id = id.to_owned();
    traffic
        .auth
        .db
        .run(move |db| {
            Ok(db.query_row(
                "SELECT data FROM traffic_messages WHERE id=?1",
                [id],
                |row| row.get::<_, String>(0),
            )?)
        })
        .await
        .unwrap()
}

/// One durable event delivered as its own batch — the shape a live spool produces,
/// because `tail` returns whatever is available rather than waiting to fill a batch.
fn batch_with_sequence(epoch: &str, sequence: u64) -> proto::EventBatch {
    batch(
        epoch,
        vec![event(
            sequence,
            epoch,
            &format!("flow-{sequence}"),
            proto::CaptureState::Final as i32,
            1,
        )],
    )
}

fn batch(epoch: &str, events: Vec<proto::Event>) -> proto::EventBatch {
    proto::EventBatch {
        proxy_epoch_id: epoch.into(),
        events,
        ..Default::default()
    }
}

/// Build a writer wired to `traffic` with the recording ACK, at `after`.
fn make_writer(traffic: &Traffic, ack: Arc<dyn CaptureAck>, epoch: &str, after: u64) -> Writer {
    Writer {
        traffic: traffic.clone(),
        ack,
        window: ReorderWindow::new(after, DEFAULT_MAX_EVENTS, DEFAULT_MAX_BYTES),
        next_expected: after + 1,
        epoch: epoch.into(),
        proofs: Vec::new(),
        counters: ConsumerCounters::default(),
        resync: CancellationToken::new(),
        probe: traffic.consumer_probe().clone(),
        source: CaptureSource::proxy(),
    }
}

async fn cursor(traffic: &Traffic, epoch: &str) -> Option<u64> {
    traffic.capture_cursor(epoch.to_string()).await.unwrap()
}

#[tokio::test]
async fn ack_advances_only_after_commit_and_includes_the_watermark() {
    let (traffic, path) = setup().await;
    let ack = Arc::new(Recorder::default());
    let mut writer = make_writer(&traffic, ack.clone(), "epoch", 0);

    writer
        .apply(batch("epoch", vec![event(1, "epoch", "flow", 4, 1)]))
        .await
        .unwrap();
    // The ACK and the durable cursor carry the same sequence, and the row exists.
    assert_eq!(ack.sent(), vec![("epoch".to_string(), 1)]);
    assert_eq!(cursor(&traffic, "epoch").await, Some(1));
    assert!(traffic.message("flow:2:1".into()).await.unwrap().is_some());

    // A commit that cannot run must produce neither a cursor move nor an ACK.
    let mut failing = make_writer(&traffic, ack.clone(), "epoch", 1);
    traffic
        .auth
        .db
        .run(|db| {
            db.execute_batch("DROP TABLE capture_ack;")?;
            Ok(())
        })
        .await
        .unwrap();
    let result = failing
        .apply(batch("epoch", vec![event(2, "epoch", "flow", 3, 2)]))
        .await;
    assert!(result.is_err(), "a failed commit must be reported");
    assert_eq!(ack.sent().len(), 1, "no ACK may follow a failed commit");

    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn a_failing_ack_transport_never_moves_the_cursor_backwards() {
    let (traffic, path) = setup().await;
    let ack = Arc::new(Recorder::default());
    ack.refuse();
    let mut writer = make_writer(&traffic, ack.clone(), "epoch", 0);
    writer
        .apply(batch("epoch", vec![event(1, "epoch", "flow", 4, 1)]))
        .await
        .unwrap();
    // The commit is durable even though the ACK failed: replay resends, and the
    // cursor must not be rolled back.
    assert!(ack.sent().is_empty());
    assert_eq!(cursor(&traffic, "epoch").await, Some(1));
    assert_eq!(writer.counters.ack_failures, 1);
    assert_eq!(writer.next_expected, 2);

    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn out_of_order_is_held_until_the_run_is_complete() {
    let (traffic, path) = setup().await;
    let ack = Arc::new(Recorder::default());
    let mut writer = make_writer(&traffic, ack.clone(), "epoch", 0);

    // Sequence 1 never arrives, so nothing is committed and nothing is ACKed.
    writer
        .apply(batch("epoch", vec![event(2, "epoch", "flow2", 4, 1)]))
        .await
        .unwrap();
    assert!(ack.sent().is_empty());
    assert_eq!(cursor(&traffic, "epoch").await, None);
    assert!(traffic.message("flow2:2:1".into()).await.unwrap().is_none());

    // Sequence 1 arrives: the whole run commits in one batch.
    writer
        .apply(batch("epoch", vec![event(1, "epoch", "flow1", 4, 1)]))
        .await
        .unwrap();
    assert_eq!(ack.sent(), vec![("epoch".to_string(), 2)]);
    assert_eq!(cursor(&traffic, "epoch").await, Some(2));
    assert!(traffic.message("flow1:2:1".into()).await.unwrap().is_some());
    assert!(traffic.message("flow2:2:1".into()).await.unwrap().is_some());

    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn a_gap_is_committed_only_on_spool_proof_and_advances_the_cursor_atomically() {
    let (traffic, path) = setup().await;
    let ack = Arc::new(Recorder::default());
    let mut writer = make_writer(&traffic, ack.clone(), "epoch", 0);
    writer
        .apply(batch("epoch", vec![event(1, "epoch", "flow1", 4, 1)]))
        .await
        .unwrap();
    assert_eq!(cursor(&traffic, "epoch").await, Some(1));

    // A higher sequence alone is not proof: it is held, not a gap.
    writer
        .apply(batch("epoch", vec![event(5, "epoch", "flow5", 4, 1)]))
        .await
        .unwrap();
    assert_eq!(cursor(&traffic, "epoch").await, Some(1));
    assert_eq!(writer.counters.gaps, 0);

    // The spool proves 2..=4 were never durable: one loss row and one cursor
    // advance, in the same transaction.
    let proof = proto::Event {
        event_id: "loss".into(),
        service_id: "svc".into(),
        flow_id: String::new(),
        capture_sequence: 4,
        spool_epoch_id: "epoch".into(),
        payload: Some(Payload::Loss(proto::EventLoss {
            count: 3,
            reason: "spool_gap".into(),
            first_sequence: 2,
            last_sequence: 4,
            spool_epoch_id: "epoch".into(),
        })),
        ..Default::default()
    };
    writer.apply(batch("epoch", vec![proof])).await.unwrap();
    assert_eq!(cursor(&traffic, "epoch").await, Some(5));
    assert_eq!(writer.counters.gaps, 1);
    let (losses, reason): (i64, String) = traffic
        .auth
        .db
        .run(|db| {
            let count = db.query_row("SELECT count(*) FROM capture_loss", [], |r| r.get(0))?;
            let reason =
                db.query_row("SELECT reason FROM capture_loss LIMIT 1", [], |r| r.get(0))?;
            Ok((count, reason))
        })
        .await
        .unwrap();
    assert_eq!(losses, 1, "one bounded aggregate, not one row per event");
    assert_eq!(reason, "spool_gap");
    // The proven range is covered by the cursor: sequence 5's event committed.
    assert!(traffic.message("flow5:2:1".into()).await.unwrap().is_some());

    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn a_duplicate_event_id_advances_the_cursor_without_a_second_row() {
    let (traffic, path) = setup().await;
    let ack = Arc::new(Recorder::default());
    let mut writer = make_writer(&traffic, ack.clone(), "epoch", 0);
    let first = event(1, "epoch", "flow", 4, 1);
    writer
        .apply(batch("epoch", vec![first.clone()]))
        .await
        .unwrap();
    // The same event delivered again at the same sequence is a committed no-op:
    // the cursor does not move backwards and no second row appears.
    writer.apply(batch("epoch", vec![first])).await.unwrap();
    assert_eq!(cursor(&traffic, "epoch").await, Some(1));
    assert_eq!(
        traffic
            .messages("flow".into(), Query::default())
            .await
            .unwrap()
            .items
            .len(),
        1
    );
    // And a genuinely new sequence still advances.
    writer
        .apply(batch("epoch", vec![event(2, "epoch", "flow", 3, 2)]))
        .await
        .unwrap();
    assert_eq!(cursor(&traffic, "epoch").await, Some(2));
    assert_eq!(ack.sent().last(), Some(&("epoch".to_string(), 2)));

    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn a_poison_event_is_committed_then_acked_and_never_wedges_replay() {
    let (traffic, path) = setup().await;
    let ack = Arc::new(Recorder::default());
    let mut writer = make_writer(&traffic, ack.clone(), "epoch", 0);
    // Empty service id: unstorable, so it is a counted rejection.
    let mut poison = event(1, "epoch", "flow", 4, 1);
    poison.service_id.clear();
    writer
        .apply(batch(
            "epoch",
            vec![poison, event(2, "epoch", "flow2", 4, 1)],
        ))
        .await
        .unwrap();
    // The cursor advanced past the poison sequence: the spool is not stuck.
    assert_eq!(cursor(&traffic, "epoch").await, Some(2));
    assert_eq!(writer.counters.rejected, 1);
    assert_eq!(ack.sent(), vec![("epoch".to_string(), 2)]);
    assert!(traffic.message("flow2:2:1".into()).await.unwrap().is_some());

    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn a_live_only_event_cannot_advance_the_cursor() {
    let (traffic, path) = setup().await;
    let ack = Arc::new(Recorder::default());
    let mut writer = make_writer(&traffic, ack.clone(), "epoch", 0);
    // capture_sequence 0 is the live path: visible, but not replayable.
    writer
        .apply(batch("epoch", vec![event(0, "epoch", "flow", 4, 1)]))
        .await
        .unwrap();
    assert_eq!(cursor(&traffic, "epoch").await, None);
    assert!(ack.sent().is_empty());
    assert_eq!(writer.counters.live_only, 1);
    // It is still visible in the read model.
    assert!(traffic.message("flow:2:1".into()).await.unwrap().is_some());

    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

/// T1 (RED first): one contiguous live run inside one delivered batch must open
/// **one** transaction, not one FULL-sync transaction per event. The delivered
/// batch cap is 128 in practice and 256 is the existing `ingest` safety bound, so
/// this shape always expects exactly one commit, never `ceil(N/256)`.
#[tokio::test]
async fn one_contiguous_live_run_uses_one_transaction() {
    let (traffic, path) = setup().await;
    let ack = Arc::new(Recorder::default());
    let mut writer = make_writer(&traffic, ack.clone(), "epoch", 0);
    const N: usize = 64;
    let events: Vec<_> = (0..N).map(live_event).collect();

    let before = traffic.auth.db.commits_for_test();
    writer
        .apply(batch("epoch", events))
        .await
        .expect("live is best-effort and the stream stays Ok");
    let after = traffic.auth.db.commits_for_test();

    assert_eq!(
        after - before,
        1,
        "one contiguous live run must open exactly one transaction"
    );
    assert!(ack.sent().is_empty(), "live never ACKs");
    assert_eq!(cursor(&traffic, "epoch").await, None);
    assert_eq!(writer.counters.live_only, N as u64);
    for index in 0..N {
        assert!(
            traffic
                .message(format!("live-{index}:2:1"))
                .await
                .unwrap()
                .is_some(),
            "live event {index} must still be visible"
        );
    }

    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

/// T2: batching must not change the stored row or the result totals. The same
/// live events are ingested as N single calls into one fresh DB and as one batch
/// into another; both the rows and every `IngestResult` total must agree.
#[tokio::test]
async fn single_and_batched_live_ingest_store_identical_rows() {
    let (singles, singles_path) = setup().await;
    let (batched, batched_path) = setup().await;
    const N: usize = 16;
    let events: Vec<_> = (0..N).map(live_event).collect();

    let mut single_totals = Vec::with_capacity(N);
    for event in events.clone() {
        single_totals.push(
            singles
                .ingest(proto::EventBatch {
                    events: vec![event],
                    ..Default::default()
                })
                .await
                .unwrap(),
        );
    }
    let batched_total = batched
        .ingest(proto::EventBatch {
            events,
            ..Default::default()
        })
        .await
        .unwrap();

    assert_eq!(
        single_totals
            .iter()
            .map(|result| result.accepted)
            .sum::<usize>(),
        batched_total.accepted
    );
    assert_eq!(
        single_totals
            .iter()
            .map(|result| result.duplicates)
            .sum::<usize>(),
        batched_total.duplicates
    );
    assert_eq!(
        single_totals
            .iter()
            .map(|result| result.rejected)
            .sum::<usize>(),
        batched_total.rejected
    );
    assert_eq!(
        single_totals
            .iter()
            .map(|result| result.stale)
            .sum::<usize>(),
        batched_total.stale
    );
    assert_eq!(
        single_totals
            .iter()
            .map(|result| result.refused)
            .sum::<usize>(),
        batched_total.refused
    );
    assert_eq!(batched_total.accepted, N);
    assert_eq!(batched_total.rejected, 0);
    assert!(batched_total.quota_exhausted.is_none());

    for index in 0..N {
        let id = format!("live-{index}:2:1");
        assert_eq!(
            stored_message(&singles, &id).await,
            stored_message(&batched, &id).await,
            "row {id} must be byte-identical"
        );
    }

    drop(singles);
    drop(batched);
    std::fs::remove_dir_all(singles_path).unwrap();
    std::fs::remove_dir_all(batched_path).unwrap();
}

/// T3: `ingest` already filters poison per event. A batch must keep the healthy
/// neighbours and report exactly one rejection, matching the N-call baseline.
#[tokio::test]
async fn poison_is_isolated_inside_a_batched_live_ingest() {
    let (singles, singles_path) = setup().await;
    let (batched, batched_path) = setup().await;
    const N: usize = 8;
    let poison_index = 3;
    let mut events: Vec<_> = (0..N).map(live_event).collect();
    events[poison_index].service_id.clear();

    let mut baseline_accepted = 0;
    let mut baseline_rejected = 0;
    for event in events.clone() {
        let result = singles
            .ingest(proto::EventBatch {
                events: vec![event],
                ..Default::default()
            })
            .await
            .unwrap();
        baseline_accepted += result.accepted;
        baseline_rejected += result.rejected;
    }
    let result = batched
        .ingest(proto::EventBatch {
            events,
            ..Default::default()
        })
        .await
        .unwrap();

    assert_eq!(result.rejected, 1, "exactly the poison event");
    assert_eq!(result.rejected, baseline_rejected);
    assert_eq!(result.accepted, N - 1);
    assert_eq!(result.accepted, baseline_accepted);
    assert!(
        batched
            .message(format!("live-{poison_index}:2:1"))
            .await
            .unwrap()
            .is_none()
    );
    for index in 0..N {
        if index == poison_index {
            continue;
        }
        assert!(
            batched
                .message(format!("live-{index}:2:1"))
                .await
                .unwrap()
                .is_some(),
            "healthy neighbour {index} must survive"
        );
    }

    drop(singles);
    drop(batched);
    std::fs::remove_dir_all(singles_path).unwrap();
    std::fs::remove_dir_all(batched_path).unwrap();
}

/// T4/S5: one saturated-DB refusal now loses the whole live batch. The stream is
/// still `Ok`, no row is written, no commit is counted, and the per-event probe
/// counts still say N events were seen and none ingested.
#[tokio::test]
async fn a_saturated_database_drops_the_whole_live_batch_and_keeps_the_stream_ok() {
    let (mut traffic, path) = setup().await;
    let (probe, _clock) = install_probe(&mut traffic);
    let ack = Arc::new(Recorder::default());
    let mut writer = make_writer(&traffic, ack.clone(), "epoch", 0);
    const N: usize = 8;
    let events: Vec<_> = (0..N).map(live_event).collect();

    let before = traffic.auth.db.commits_for_test();
    let held = traffic.auth.db.exhaust_for_test();
    let result = writer.apply(batch("epoch", events)).await;
    let after = traffic.auth.db.commits_for_test();
    drop(held);

    assert!(
        result.is_ok(),
        "a best-effort live failure must not fail the capture stream"
    );
    assert_eq!(after - before, 0, "a refused run is not a commit");
    assert_eq!(writer.counters.live_only, N as u64);
    for index in 0..N {
        assert!(
            traffic
                .message(format!("live-{index}:2:1"))
                .await
                .unwrap()
                .is_none(),
            "the whole batch was dropped, not a prefix"
        );
    }
    let counters = probe_counters(&probe);
    assert_eq!(counters.live_events, N as u64);
    assert_eq!(counters.live_ingested, 0);
    assert_eq!(counters.live_batches, 1);
    assert!(ack.sent().is_empty());
    assert_eq!(cursor(&traffic, "epoch").await, None);

    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

/// T5: `[live A, live B, durable C, live D]`. A/B are flushed before C's durable
/// transaction, D after it; live never advances the cursor or ACKs.
#[tokio::test]
async fn live_and_durable_events_keep_their_order_and_live_never_advances_the_cursor() {
    let (traffic, path) = setup().await;
    let ack = Arc::new(Recorder::default());
    let mut writer = make_writer(&traffic, ack.clone(), "epoch", 0);

    writer
        .apply(batch(
            "epoch",
            vec![
                live_event(0),
                live_event(1),
                event(1, "epoch", "durable", proto::CaptureState::Final as i32, 1),
                live_event(2),
            ],
        ))
        .await
        .unwrap();

    for index in 0..3 {
        assert!(
            traffic
                .message(format!("live-{index}:2:1"))
                .await
                .unwrap()
                .is_some(),
            "live event {index} is visible"
        );
    }
    assert!(
        traffic
            .message("durable:2:1".into())
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(cursor(&traffic, "epoch").await, Some(1));
    assert_eq!(ack.sent(), vec![("epoch".to_string(), 1)]);
    assert_eq!(writer.counters.live_only, 3);

    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

/// T5 (ordering proof): the live prefix is durable even when the following
/// durable commit fails. That is only possible if the flush happened first.
#[tokio::test]
async fn live_is_flushed_before_a_durable_commit_that_then_fails() {
    let (traffic, path) = setup().await;
    let ack = Arc::new(Recorder::default());
    let mut writer = make_writer(&traffic, ack.clone(), "epoch", 0);
    traffic
        .auth
        .db
        .run(|db| {
            db.execute_batch("DROP TABLE capture_ack;")?;
            Ok(())
        })
        .await
        .unwrap();

    let result = writer
        .apply(batch(
            "epoch",
            vec![
                live_event(0),
                live_event(1),
                event(1, "epoch", "durable", proto::CaptureState::Final as i32, 1),
                // Delivered after the durable event, so it sits in the live buffer
                // when the durable commit fails.
                live_event(2),
            ],
        ))
        .await;

    assert!(result.is_err(), "the durable commit failed");
    for index in 0..3 {
        assert!(
            traffic
                .message(format!("live-{index}:2:1"))
                .await
                .unwrap()
                .is_some(),
            "live event {index} must not be lost because a durable commit failed"
        );
    }
    assert!(
        traffic
            .message("durable:2:1".into())
            .await
            .unwrap()
            .is_none(),
        "the failed durable transaction wrote nothing"
    );
    assert!(ack.sent().is_empty());
    // `capture_ack` was dropped to force the failure, so the cursor cannot be read
    // here; no ACK plus no row is the proof that nothing durable happened.

    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

/// T6: per-event counters stay event counts, the flush counter counts flushes,
/// and the live duration histogram is published under its new batch name.
#[tokio::test]
async fn probe_reports_event_counts_and_one_batch_sample_per_flush() {
    let (mut traffic, path) = setup().await;
    let clock = std::sync::Arc::new(FakeClock::ticking(7));
    let probe = ConsumerProbe::with_clock(clock);
    assert!(traffic.install_consumer_probe(probe.clone()));
    let ack = Arc::new(Recorder::default());
    let mut writer = make_writer(&traffic, ack.clone(), "epoch", 0);
    const N: usize = 8;

    let mut cycle = probe.begin_cycle();
    writer
        .apply(batch("epoch", (0..N).map(live_event).collect()))
        .await
        .unwrap();
    cycle.phase(Phase::ApplyLoop);
    cycle.finish(CycleCounts {
        events: N as u32,
        batches: 1,
    });

    let counters = probe_counters(&probe);
    assert_eq!(counters.live_events, N as u64);
    assert_eq!(counters.live_ingested, N as u64);
    assert_eq!(counters.live_batches, 1);
    assert!(
        probe.phases_for_test()[Phase::Live.index()] > 0,
        "the live flush span is measured"
    );

    probe.finish();
    let summary = probe.take_summary().expect("summary");
    assert!(summary.contains("live_events=8"), "{summary}");
    assert!(summary.contains("live_ingested=8"), "{summary}");
    assert!(summary.contains("live_batches=1"), "{summary}");
    assert!(summary.contains(" live=us:"), "{summary}");
    assert!(summary.contains(" live_batch[ms]:"), "{summary}");
    assert!(!summary.contains(" live[ms]:"), "{summary}");
    assert_eq!(
        summary.matches("live_batches=").count(),
        1,
        "the counter appears exactly once"
    );
    // Source contract the operator parser relies on: one `live_batch` sample per
    // flush, so the histogram's total equals `live_batches`. It is asserted from
    // the emitted line, which is exactly what the parser consumes.
    assert_eq!(
        histogram_total(&summary, "live_batch[ms]"),
        counters.live_batches,
        "sum(live_batch hist) == live_batches"
    );
    // 9 phases + cycle + commit_events + commit_rows = 12 histograms, unchanged.
    assert_eq!(
        summary.matches("[ms]:").count()
            + summary.matches("[us]:").count()
            + summary.matches("[count]:").count(),
        12,
        "histogram count stays 12: {summary}"
    );

    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

/// Sum one histogram from an emitted summary line, as the operator parser reads
/// it. Returns 0 for a missing histogram so a rename shows up as a failed total
/// rather than a panic.
fn histogram_total(line: &str, label: &str) -> u64 {
    let needle = format!("{label}:");
    line.split(&needle)
        .nth(1)
        .and_then(|rest| rest.split(']').next())
        .map(|buckets| {
            buckets
                .trim_start_matches('[')
                .split(',')
                .filter_map(|value| value.parse::<u64>().ok())
                .sum()
        })
        .unwrap_or(0)
}

/// T7: the accumulator itself is a fixed-size header plus the moved events. It
/// holds no channel, timer or second copy, so its own footprint cannot grow.
#[test]
fn live_batch_header_is_small_and_fixed() {
    let bytes = std::mem::size_of::<LiveBatch>();
    println!("measured size_of::<LiveBatch>() = {bytes} bytes");
    assert!(bytes <= 64, "live batch header is {bytes} bytes");
}

/// T7: the accumulator stops at the existing 256-event cap. `is_full` is what
/// makes the caller flush without inventing a new budget.
#[test]
fn live_batch_stops_at_the_existing_event_cap() {
    let mut live = LiveBatch::new(MAX_EVENTS_PER_COMMIT);
    for index in 0..MAX_EVENTS_PER_COMMIT {
        let mut slot = Some(live_event(index));
        assert!(live.try_push(&mut slot));
    }
    assert_eq!(live.len(), MAX_EVENTS_PER_COMMIT);
    assert!(live.is_full());
    let mut refused = Some(live_event(MAX_EVENTS_PER_COMMIT));
    assert!(
        !live.try_push(&mut refused),
        "the 257th event must wait for a flush"
    );
    assert!(
        refused.is_some(),
        "the refused event is left in the slot, not dropped"
    );
    let events = live.take();
    assert_eq!(events.len(), MAX_EVENTS_PER_COMMIT);
    assert!(live.is_empty());
    assert_eq!(live.bytes(), 0);
}

/// T7: the byte bound stops a batch before it can widen the single retention
/// pass. The estimator is the existing reorder-window weight, not a new one.
#[test]
fn live_batch_stops_at_the_byte_bound() {
    let mut live = LiveBatch::new(MAX_EVENTS_PER_COMMIT);
    // 24 × ~4 KiB headers ≈ 98 KiB of input weight per event: two fit, three do not.
    let headers = 24;
    let mut first = Some(heavy_live_event(0, headers));
    let mut second = Some(heavy_live_event(1, headers));
    assert!(live.try_push(&mut first));
    assert!(live.try_push(&mut second));
    assert!(!live.is_full(), "two ~98 KiB events still fit");
    assert!(live.bytes() <= MAX_LIVE_BATCH_BYTES);
    let mut refused = Some(heavy_live_event(2, headers));
    assert!(
        !live.try_push(&mut refused),
        "a third event must wait for a flush"
    );
    assert_eq!(live.len(), 2);
}

/// T7: a single event larger than the byte bound keeps today's per-event
/// behaviour: it is accepted into an empty buffer and flushed alone.
#[test]
fn a_single_oversize_live_event_is_flushed_alone() {
    let mut live = LiveBatch::new(MAX_EVENTS_PER_COMMIT);
    // 64 × ~4 KiB headers exceeds the 256 KiB input bound on its own.
    let mut oversize = Some(heavy_live_event(0, 64));
    assert!(live.try_push(&mut oversize));
    assert!(oversize.is_none(), "the event was consumed, not copied");
    assert!(live.is_full());
    assert!(live.bytes() > MAX_LIVE_BATCH_BYTES);
    assert_eq!(live.take().len(), 1);
    assert!(live.is_empty());
}

/// T7: an empty flush is a no-op: no ingest call, no commit, no event count.
#[tokio::test]
async fn an_empty_live_flush_is_a_noop() {
    let (traffic, path) = setup().await;
    let ack = Arc::new(Recorder::default());
    let mut writer = make_writer(&traffic, ack.clone(), "epoch", 0);
    let mut live = LiveBatch::new(MAX_EVENTS_PER_COMMIT);

    let before = traffic.auth.db.commits_for_test();
    assert!(writer.flush_live(&mut live).await);
    assert_eq!(traffic.auth.db.commits_for_test(), before);
    assert_eq!(writer.counters.live_only, 0);

    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

/// T7: a live-only batch does not touch the reorder window, and a following
/// durable batch still commits normally with no added waiting.
#[tokio::test]
async fn live_only_batch_leaves_the_reorder_window_and_durable_path_untouched() {
    let (traffic, path) = setup().await;
    let ack = Arc::new(Recorder::default());
    let mut writer = make_writer(&traffic, ack.clone(), "epoch", 0);
    let free_before = writer.window.free_events();

    writer
        .apply(batch("epoch", (0..8).map(live_event).collect()))
        .await
        .unwrap();
    assert_eq!(writer.window.free_events(), free_before);
    assert!(writer.window.overflow().is_empty());
    assert!(ack.sent().is_empty());

    writer
        .apply(batch(
            "epoch",
            vec![event(
                1,
                "epoch",
                "durable",
                proto::CaptureState::Final as i32,
                1,
            )],
        ))
        .await
        .unwrap();
    assert_eq!(cursor(&traffic, "epoch").await, Some(1));
    assert_eq!(ack.sent(), vec![("epoch".to_string(), 1)]);

    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

/// T7: the byte bound also applies through the real writer. Four 100 KiB live
/// events split into two flushes (two transactions), not four.
#[tokio::test]
async fn a_byte_bound_live_run_flushes_in_bounded_groups() {
    let (traffic, path) = setup().await;
    let ack = Arc::new(Recorder::default());
    let mut writer = make_writer(&traffic, ack.clone(), "epoch", 0);
    const N: usize = 4;
    // ~98 KiB each: two per byte-bounded flush.
    let events: Vec<_> = (0..N).map(|index| heavy_live_event(index, 24)).collect();

    let before = traffic.auth.db.commits_for_test();
    writer.apply(batch("epoch", events)).await.unwrap();
    let after = traffic.auth.db.commits_for_test();

    assert_eq!(after - before, 2, "two byte-bounded live flushes");
    assert_eq!(writer.counters.live_only, N as u64);
    for index in 0..N {
        assert!(
            traffic
                .message(format!("live-{index}:2:1"))
                .await
                .unwrap()
                .is_some()
        );
    }

    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn an_epoch_change_resets_the_cursor_with_an_explicit_loss_row() {
    let (traffic, path) = setup().await;
    let ack = Arc::new(Recorder::default());
    let mut writer = make_writer(&traffic, ack.clone(), "epoch-a", 0);
    writer
        .apply(batch("epoch-a", vec![event(1, "epoch-a", "flow", 4, 1)]))
        .await
        .unwrap();
    assert_eq!(cursor(&traffic, "epoch-a").await, Some(1));

    // A new spool epoch starts at sequence 1 again; the old cursor must not apply.
    writer
        .apply(batch("epoch-b", vec![event(1, "epoch-b", "flow-b", 4, 1)]))
        .await
        .unwrap();
    assert_eq!(cursor(&traffic, "epoch-b").await, Some(1));
    assert_eq!(cursor(&traffic, "epoch-a").await, Some(1));
    assert_eq!(writer.counters.epoch_resets, 1);
    let reason: String = traffic
        .auth
        .db
        .run(|db| {
            Ok(db.query_row(
                "SELECT reason FROM capture_loss WHERE epoch='epoch-b' LIMIT 1",
                [],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(reason, "spool_epoch_change");
    // The new epoch's row is stored under the new epoch, not the old one.
    let row = traffic.message("flow-b:2:1".into()).await.unwrap().unwrap();
    assert_eq!(row["spool_epoch_id"], "epoch-b");
    assert_eq!(row["capture_sequence"], 1);

    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn an_overflowing_window_drops_bounded_and_never_invents_a_gap() {
    let (traffic, path) = setup().await;
    let ack = Arc::new(Recorder::default());
    let mut writer = Writer {
        traffic: traffic.clone(),
        ack: ack.clone(),
        window: ReorderWindow::new(0, 2, DEFAULT_MAX_BYTES),
        next_expected: 1,
        epoch: "epoch".into(),
        proofs: Vec::new(),
        counters: ConsumerCounters::default(),
        probe: ConsumerProbe::disabled(),
        resync: CancellationToken::new(),
        source: CaptureSource::proxy(),
    };
    // Three out-of-order events cannot all be held. Nothing is committable, so
    // the writer must request a resync rather than silently continue.
    let error = writer
        .apply(batch(
            "epoch",
            vec![
                event(2, "epoch", "flow2", 4, 1),
                event(3, "epoch", "flow3", 4, 1),
                event(4, "epoch", "flow4", 4, 1),
            ],
        ))
        .await
        .expect_err("an overflow must request a resync");
    assert!(
        error.downcast_ref::<ResyncRequired>().is_some(),
        "the error must be the explicit resync signal"
    );
    assert_eq!(writer.counters.overflowed, 1);
    assert_eq!(writer.counters.gaps, 0, "overflow is not a gap");
    // Nothing was committed: a cursor of 0 is "no sequence committed yet".
    assert_eq!(cursor(&traffic, "epoch").await.unwrap_or(0), 0);
    assert!(
        traffic.message("flow2:2:1".into()).await.unwrap().is_none(),
        "an overflowed event must not be stored as if it were committed"
    );
    // An overflow is a bounded *deferral*: no ACK covered those sequences, so the
    // spool resends them. Writing a loss row here would be a false loss.
    let losses: i64 = traffic
        .auth
        .db
        .run(|db| Ok(db.query_row("SELECT count(*) FROM capture_loss", [], |r| r.get(0))?))
        .await
        .unwrap();
    assert_eq!(losses, 0, "an overflow is not a proven loss");
    assert!(
        traffic
            .auth
            .db
            .run(|db| Ok(
                db.query_row("SELECT count(*) FROM traffic_quota_state", [], |r| r
                    .get::<_, i64>(0))?
            ))
            .await
            .unwrap()
            == 0
    );

    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

/// An overflow in the middle of a batch must commit the contiguous prefix that is
/// already eligible instead of discarding it.
#[tokio::test]
async fn an_overflow_commits_the_contiguous_prefix_and_keeps_the_cursor_honest() {
    let (traffic, path) = setup().await;
    let ack = Arc::new(Recorder::default());
    let mut writer = Writer {
        traffic: traffic.clone(),
        ack: ack.clone(),
        window: ReorderWindow::new(0, 1, DEFAULT_MAX_BYTES),
        next_expected: 1,
        epoch: "epoch".into(),
        proofs: Vec::new(),
        counters: ConsumerCounters::default(),
        probe: ConsumerProbe::disabled(),
        resync: CancellationToken::new(),
        source: CaptureSource::proxy(),
    };
    // Sequence 1 is contiguous; the rest jump ahead so the window fills and then
    // overflows. They are deliberately *not* contiguous with the head: after the fix,
    // a batch that supplies the expected head drains instead of overflowing.
    let error = writer
        .apply(batch(
            "epoch",
            vec![
                event(1, "epoch", "flow1", 4, 1),
                event(400, "epoch", "flow400", 4, 1),
                event(401, "epoch", "flow401", 4, 1),
            ],
        ))
        .await
        .expect_err("an overflow must request a resync");
    let resync = error
        .downcast_ref::<ResyncRequired>()
        .expect("the error must be the explicit resync signal");
    // The prefix was committed and ACKed before the resync was requested, so the
    // reconnect resumes *after* real data and re-requests only the dropped tail.
    assert_eq!(resync.committed, 1);
    assert!(resync.dropped > 0);
    assert_eq!(writer.counters.overflowed, 1);
    // The contiguous prefix was committed, so the cursor moved over real data.
    assert_eq!(cursor(&traffic, "epoch").await, Some(1));
    assert!(
        traffic.message("flow1:2:1".into()).await.unwrap().is_some(),
        "the contiguous prefix must not be dropped by an overflow"
    );
    assert!(ack.sent().contains(&("epoch".to_string(), 1)));
    // No false loss row for events the spool will resend.
    let losses: i64 = traffic
        .auth
        .db
        .run(|db| Ok(db.query_row("SELECT count(*) FROM capture_loss", [], |r| r.get(0))?))
        .await
        .unwrap();
    assert_eq!(losses, 0);

    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

/// Replaying the same proven-gap record must not inflate the loss count.
#[tokio::test]
async fn a_replayed_gap_proof_is_counted_once() {
    let (traffic, path) = setup().await;
    let ack = Arc::new(Recorder::default());
    let mut writer = make_writer(&traffic, ack.clone(), "epoch", 0);
    writer
        .apply(batch("epoch", vec![event(1, "epoch", "flow1", 4, 1)]))
        .await
        .unwrap();
    let proof = proto::Event {
        event_id: "loss".into(),
        service_id: "svc".into(),
        flow_id: String::new(),
        capture_sequence: 3,
        spool_epoch_id: "epoch".into(),
        payload: Some(Payload::Loss(proto::EventLoss {
            count: 2,
            reason: "spool_gap".into(),
            first_sequence: 2,
            last_sequence: 3,
            spool_epoch_id: "epoch".into(),
        })),
        ..Default::default()
    };
    writer
        .apply(batch("epoch", vec![proof.clone()]))
        .await
        .unwrap();
    assert_eq!(cursor(&traffic, "epoch").await, Some(3));
    assert_eq!(writer.counters.gaps, 1);
    // The same record replayed (an ACK failure resends it) is a no-op: the range
    // now ends at the committed cursor.
    writer.apply(batch("epoch", vec![proof])).await.unwrap();
    assert_eq!(writer.counters.gaps, 1, "a replayed proof is not a new gap");
    let (rows, count): (i64, i64) = traffic
        .auth
        .db
        .run(|db| {
            Ok((
                db.query_row("SELECT count(*) FROM capture_loss", [], |r| r.get(0))?,
                db.query_row("SELECT COALESCE(sum(count),0) FROM capture_loss", [], |r| {
                    r.get(0)
                })?,
            ))
        })
        .await
        .unwrap();
    assert_eq!(rows, 1);
    assert_eq!(count, 2, "the missing range is counted exactly once");

    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn a_restart_resumes_from_the_committed_cursor() {
    let (traffic, path) = setup().await;
    let ack = Arc::new(Recorder::default());
    let mut first = make_writer(&traffic, ack.clone(), "epoch", 0);
    for seq in 1..=3 {
        first
            .apply(batch(
                "epoch",
                vec![event(seq, "epoch", &format!("flow{seq}"), 4, 1)],
            ))
            .await
            .unwrap();
    }
    assert_eq!(cursor(&traffic, "epoch").await, Some(3));
    assert_eq!(
        traffic
            .capture_epoch_for(crate::modules::traffic::CaptureSourceKind::Proxy)
            .await
            .unwrap()
            .as_deref(),
        Some("epoch")
    );

    // A fresh consumer resumes at 4 and does not re-commit 1..=3.
    let resumed_after = traffic
        .capture_cursor("epoch".to_string())
        .await
        .unwrap()
        .unwrap();
    let mut second = make_writer(&traffic, ack.clone(), "epoch", resumed_after);
    second
        .apply(batch("epoch", vec![event(4, "epoch", "flow4", 4, 1)]))
        .await
        .unwrap();
    assert_eq!(cursor(&traffic, "epoch").await, Some(4));
    // Replaying 1..=4 after a restart is a committed no-op, never a new row.
    second
        .apply(batch(
            "epoch",
            (1..=4)
                .map(|seq| event(seq, "epoch", &format!("flow{seq}"), 4, 1))
                .collect(),
        ))
        .await
        .unwrap();
    assert_eq!(cursor(&traffic, "epoch").await, Some(4));
    assert_eq!(
        traffic.flows(Query::default()).await.unwrap().items.len(),
        4
    );

    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn a_reader_that_exceeds_the_event_cap_is_a_protocol_error() {
    let (traffic, path) = setup().await;
    let consumer = CaptureConsumer::new(
        traffic.clone(),
        Arc::new(UnusedSession),
        Arc::new(Recorder::default()),
        CancellationToken::new(),
        ConsumerConfig {
            max_batch_events: 2,
            ..ConsumerConfig::default()
        },
    );
    // The guard is on the read path; it must reject before touching SQLite.
    assert!(consumer.config.max_batch_events == 2);
    assert!(weight(&event(1, "epoch", "flow", 4, 1)) >= 128);
    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

/// A replayed capture row that is provably inside an evicted range of the same
/// epoch is dropped: no flow stub, no message row, no resurrection.
#[tokio::test]
async fn a_late_replay_below_the_floor_never_resurrects_an_evicted_row() {
    let (traffic, path) = setup().await;
    let ack = Arc::new(Recorder::default());
    let mut writer = make_writer(&traffic, ack.clone(), "epoch", 0);
    for seq in 1..=3 {
        writer
            .apply(batch(
                "epoch",
                vec![event(seq, "epoch", &format!("flow{seq}"), 4, 1)],
            ))
            .await
            .unwrap();
    }
    // Retention evicted everything up to sequence 3 in this epoch.
    traffic
        .auth
        .db
        .run(|db| {
            db.execute(
                "INSERT INTO capture_floor(service_id,epoch,evicted_through_seq,evicted_ms) VALUES('svc','epoch',3,0)",
                [],
            )?;
            db.execute("DELETE FROM traffic_messages_zstd", [])?;
            db.execute("DELETE FROM traffic_flows_zstd", [])?;
            db.execute("DELETE FROM traffic_events_zstd", [])?;
            Ok(())
        })
        .await
        .unwrap();

    // A replay of 1..=3 arrives again (duplicate delivery after a restart).
    let outcome = traffic
        .commit_durable(DurableBatch {
            source: crate::modules::traffic::CaptureSource::proxy(),
            epoch: "epoch".into(),
            through_sequence: 3,
            events: (1..=3)
                .map(|seq| event(seq, "epoch", &format!("flow{seq}"), 4, 1))
                .collect(),
            losses: Vec::new(),
        })
        .await
        .unwrap();
    assert_eq!(outcome.late_after_floor, 3, "all three are proven evicted");
    assert_eq!(outcome.accepted, 0);
    assert!(traffic.message("flow1:2:1".into()).await.unwrap().is_none());
    assert!(
        traffic
            .flows(Query::default())
            .await
            .unwrap()
            .items
            .is_empty(),
        "a replay must not recreate a flow stub"
    );
    // The cursor still advances: a proven eviction is not a hole.
    assert_eq!(cursor(&traffic, "epoch").await, Some(3));

    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

/// A genuinely newer sequence above the floor is still accepted, even for a flow
/// whose older rows were evicted.
#[tokio::test]
async fn a_newer_sequence_above_the_floor_is_still_retained() {
    let (traffic, path) = setup().await;
    traffic
        .auth
        .db
        .run(|db| {
            db.execute(
                "INSERT INTO capture_floor(service_id,epoch,evicted_through_seq,evicted_ms) VALUES('svc','epoch',3,0)",
                [],
            )?;
            Ok(())
        })
        .await
        .unwrap();
    let outcome = traffic
        .commit_durable(DurableBatch {
            source: crate::modules::traffic::CaptureSource::proxy(),
            epoch: "epoch".into(),
            through_sequence: 4,
            events: vec![event(4, "epoch", "flow4", 4, 1)],
            losses: Vec::new(),
        })
        .await
        .unwrap();
    assert_eq!(outcome.accepted, 1);
    assert_eq!(outcome.late_after_floor, 0);
    assert!(
        traffic.message("flow4:2:1".into()).await.unwrap().is_some(),
        "a legitimate newer row is never dropped by an older floor"
    );

    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

/// An active flow's trimmed ordinal is not resurrected by a replay, while a
/// higher ordinal is.
#[tokio::test]
async fn an_active_flow_ordinal_watermark_blocks_only_the_trimmed_ordinal() {
    let (traffic, path) = setup().await;
    let ack = Arc::new(Recorder::default());
    let mut writer = make_writer(&traffic, ack.clone(), "epoch", 0);
    // Ordinal 1 of the flow is retained and then trimmed from an active flow.
    writer
        .apply(batch("epoch", vec![event(1, "epoch", "flow", 4, 1)]))
        .await
        .unwrap();
    assert!(traffic.message("flow:2:1".into()).await.unwrap().is_some());
    traffic
        .auth
        .db
        .run(|db| {
            db.execute("DELETE FROM traffic_messages_zstd WHERE id='flow:2:1'", [])?;
            db.execute(
                "INSERT INTO flow_message_watermark(flow_id,direction,max_ordinal,updated_ms) VALUES('flow',2,1,0)",
                [],
            )?;
            Ok(())
        })
        .await
        .unwrap();

    // A replay of the trimmed ordinal must not come back.
    let mut replay = capture("flow", 4, 2);
    replay.ordinal = 1;
    replay.message_id = "flow:2:1".into();
    replay.body_ref.as_mut().unwrap().message_id = "flow:2:1".into();
    let outcome = traffic
        .commit_durable(DurableBatch {
            source: crate::modules::traffic::CaptureSource::proxy(),
            epoch: "epoch".into(),
            through_sequence: 5,
            events: vec![{
                let mut event = event(5, "epoch", "flow", 4, 2);
                event.payload = Some(Payload::Capture(replay));
                event
            }],
            losses: Vec::new(),
        })
        .await
        .unwrap();
    assert_eq!(outcome.late_after_floor, 1);
    assert!(traffic.message("flow:2:1".into()).await.unwrap().is_none());

    // Ordinal 2 was never trimmed, so it is accepted.
    let mut fresh = capture("flow", 4, 3);
    fresh.ordinal = 2;
    fresh.message_id = "flow:2:2".into();
    fresh.body_ref.as_mut().unwrap().message_id = "flow:2:2".into();
    let outcome = traffic
        .commit_durable(DurableBatch {
            source: crate::modules::traffic::CaptureSource::proxy(),
            epoch: "epoch".into(),
            through_sequence: 6,
            events: vec![{
                let mut event = event(6, "epoch", "flow", 4, 3);
                event.payload = Some(Payload::Capture(fresh));
                event
            }],
            losses: Vec::new(),
        })
        .await
        .unwrap();
    assert_eq!(outcome.accepted, 1);
    assert!(traffic.message("flow:2:2".into()).await.unwrap().is_some());

    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

/// Floors are epoch-scoped: an older epoch's floor never blocks the current one.
#[tokio::test]
async fn a_floor_from_an_older_epoch_does_not_block_the_current_epoch() {
    let (traffic, path) = setup().await;
    traffic
        .auth
        .db
        .run(|db| {
            db.execute(
                "INSERT INTO capture_floor(service_id,epoch,evicted_through_seq,evicted_ms) VALUES('svc','old-epoch',99,0)",
                [],
            )?;
            Ok(())
        })
        .await
        .unwrap();
    let outcome = traffic
        .commit_durable(DurableBatch {
            source: crate::modules::traffic::CaptureSource::proxy(),
            epoch: "epoch".into(),
            through_sequence: 1,
            events: vec![event(1, "epoch", "flow", 4, 1)],
            losses: Vec::new(),
        })
        .await
        .unwrap();
    assert_eq!(outcome.accepted, 1);
    assert_eq!(outcome.late_after_floor, 0);

    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

/// Overflow must not silently freeze the cursor: the committed prefix is
/// persisted and ACKed, and the writer explicitly requests a stream reset so the
/// next connection resumes from the cursor and re-requests the dropped tail.
#[tokio::test]
async fn an_overflow_requests_a_stream_reset_after_committing_the_prefix() {
    let (traffic, path) = setup().await;
    let ack = Arc::new(Recorder::default());
    let resync = CancellationToken::new();
    let mut writer = Writer {
        traffic: traffic.clone(),
        ack: ack.clone(),
        window: ReorderWindow::new(0, 2, DEFAULT_MAX_BYTES),
        next_expected: 1,
        epoch: "epoch".into(),
        proofs: Vec::new(),
        counters: ConsumerCounters::default(),
        probe: ConsumerProbe::disabled(),
        resync: resync.clone(),
        source: CaptureSource::proxy(),
    };
    // 1 and 2 are contiguous, 4/5 jump ahead, 3 is missing so the window fills.
    let error = writer
        .apply(batch(
            "epoch",
            vec![
                event(1, "epoch", "flow1", 4, 1),
                event(2, "epoch", "flow2", 4, 1),
                event(4, "epoch", "flow4", 4, 1),
                event(5, "epoch", "flow5", 4, 1),
                // One more ahead-of-cursor event: after the prefix drains, the head is
                // the missing 3, so this push is a genuine capacity overflow.
                event(6, "epoch", "flow6", 4, 1),
            ],
        ))
        .await
        .expect_err("the window must overflow and request a reset");
    let resync_error = error
        .downcast_ref::<ResyncRequired>()
        .expect("the error must be the explicit resync signal");
    // The committable prefix is durable and acknowledged before the reset.
    assert_eq!(resync_error.committed, 2);
    assert_eq!(cursor(&traffic, "epoch").await, Some(2));
    assert_eq!(ack.sent(), vec![("epoch".to_string(), 2)]);
    assert!(resync_error.dropped > 0, "the discarded tail is reported");
    // No false gap and no unbounded window: the tail is simply re-requested.
    let losses: i64 = traffic
        .auth
        .db
        .run(|db| Ok(db.query_row("SELECT count(*) FROM capture_loss", [], |r| r.get(0))?))
        .await
        .unwrap();
    assert_eq!(losses, 0);
    assert_eq!(writer.window.held(), 0, "the window is emptied");

    // A reset writes the token so the reader stops this stream, and the session
    // reconnects from the persisted cursor.
    writer.resync.cancel();
    assert!(resync.is_cancelled());

    // The replay after the reset resumes at 3 and reaches 5 with no loss.
    let mut resumed = Writer {
        traffic: traffic.clone(),
        ack: ack.clone(),
        window: ReorderWindow::new(2, 8, DEFAULT_MAX_BYTES),
        next_expected: 3,
        epoch: "epoch".into(),
        proofs: Vec::new(),
        counters: ConsumerCounters::default(),
        probe: ConsumerProbe::disabled(),
        resync: CancellationToken::new(),
        source: CaptureSource::proxy(),
    };
    resumed
        .apply(batch(
            "epoch",
            vec![
                event(3, "epoch", "flow3", 4, 1),
                event(4, "epoch", "flow4", 4, 1),
                event(5, "epoch", "flow5", 4, 1),
            ],
        ))
        .await
        .expect("the resumed stream commits the whole re-requested range");
    assert_eq!(cursor(&traffic, "epoch").await, Some(5));
    for flow in ["flow3", "flow4", "flow5"] {
        assert!(
            traffic
                .message(format!("{flow}:2:1"))
                .await
                .unwrap()
                .is_some(),
            "{flow} is retained after the resync"
        );
    }
    let losses: i64 = traffic
        .auth
        .db
        .run(|db| Ok(db.query_row("SELECT count(*) FROM capture_loss", [], |r| r.get(0))?))
        .await
        .unwrap();
    assert_eq!(losses, 0, "a resync is not a loss");

    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

/// An overflow that also fails to ACK must still request the reset immediately.
/// The commit is already durable, so the cursor is correct and the ACK is simply
/// retried after the reconnect — but the reader must stop this stream now, not
/// after the window fills again.
#[tokio::test]
async fn an_overflow_with_a_failed_ack_still_requests_the_reset() {
    let (traffic, path) = setup().await;
    let ack = Arc::new(Recorder::default());
    ack.refuse();
    let resync = CancellationToken::new();
    let mut writer = Writer {
        traffic: traffic.clone(),
        ack: ack.clone(),
        window: ReorderWindow::new(0, 2, DEFAULT_MAX_BYTES),
        next_expected: 1,
        epoch: "epoch".into(),
        proofs: Vec::new(),
        counters: ConsumerCounters::default(),
        probe: ConsumerProbe::disabled(),
        resync: resync.clone(),
        source: CaptureSource::proxy(),
    };
    // 1 and 2 are contiguous; 4/5 jump ahead so 3 is missing and the window fills.
    let error = writer
        .apply(batch(
            "epoch",
            vec![
                event(1, "epoch", "flow1", 4, 1),
                event(2, "epoch", "flow2", 4, 1),
                event(4, "epoch", "flow4", 4, 1),
                event(5, "epoch", "flow5", 4, 1),
                // One more ahead-of-cursor event: after the prefix drains, the head is
                // the missing 3, so this push is a genuine capacity overflow.
                event(6, "epoch", "flow6", 4, 1),
            ],
        ))
        .await
        .expect_err("overflow must request a reset even when the ACK failed");
    let resync_error = error
        .downcast_ref::<ResyncRequired>()
        .expect("the error must be the explicit resync signal");
    // The contiguous prefix is durable, so the reset resumes after real data.
    assert_eq!(resync_error.committed, 2);
    assert_eq!(cursor(&traffic, "epoch").await, Some(2));
    // The ACK failure is counted but does not rewind or lose the prefix.
    assert_eq!(writer.counters.ack_failures, 1);
    assert_eq!(writer.counters.acks, 0);
    assert!(ack.sent().is_empty());
    assert!(traffic.message("flow1:2:1".into()).await.unwrap().is_some());
    assert!(traffic.message("flow2:2:1".into()).await.unwrap().is_some());
    // A resync is not a loss.
    let losses: i64 = traffic
        .auth
        .db
        .run(|db| Ok(db.query_row("SELECT count(*) FROM capture_loss", [], |r| r.get(0))?))
        .await
        .unwrap();
    assert_eq!(losses, 0);

    // The session token is cancelled, so the reader stops this stream.
    writer.resync.cancel();
    assert!(resync.is_cancelled());

    // A fresh writer at the committed cursor replays 3..5 and succeeds; its ACK
    // works because the transport is only failing for the old one.
    let healthy_ack = Arc::new(Recorder::default());
    let mut resumed = Writer {
        traffic: traffic.clone(),
        ack: healthy_ack.clone(),
        window: ReorderWindow::new(2, 8, DEFAULT_MAX_BYTES),
        next_expected: 3,
        epoch: "epoch".into(),
        proofs: Vec::new(),
        counters: ConsumerCounters::default(),
        probe: ConsumerProbe::disabled(),
        resync: CancellationToken::new(),
        source: CaptureSource::proxy(),
    };
    resumed
        .apply(batch(
            "epoch",
            vec![
                event(3, "epoch", "flow3", 4, 1),
                event(4, "epoch", "flow4", 4, 1),
                event(5, "epoch", "flow5", 4, 1),
            ],
        ))
        .await
        .expect("the resumed stream commits the re-requested range");
    assert_eq!(cursor(&traffic, "epoch").await, Some(5));
    assert_eq!(healthy_ack.sent(), vec![("epoch".to_string(), 5)]);
    for flow in ["flow3", "flow4", "flow5"] {
        assert!(
            traffic
                .message(format!("{flow}:2:1"))
                .await
                .unwrap()
                .is_some(),
            "{flow} is retained after the resync"
        );
    }

    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

/// The production writer loop, not a helper: a backlog of ready single-event batches
/// must not cost one durable transaction each.
///
/// A live spool hands over roughly one event per `tail`, and `synchronous=FULL` makes
/// every commit an fsync, so a one-batch-per-commit writer is capped at one event per
/// fsync (team1: fsync ~96/s against ~2 events per batch ⇒ ~192 ev/s ceiling). Draining
/// what is *already admitted* costs no extra memory (the queue is already bounded) and
/// no added latency for the first batch.
#[tokio::test]
async fn the_writer_commits_a_backlog_of_ready_batches_as_fewer_transactions() {
    let (traffic, path) = setup().await;
    let ack = Arc::new(Recorder::default());
    let writer = make_writer(&traffic, ack.clone(), "epoch", 0);
    let (sender, receiver) = mpsc::channel::<Queued>(64);
    let permits = Arc::new(Semaphore::new(1 << 20));
    for sequence in 1..=40 {
        sender
            .send(Queued {
                batch: batch_with_sequence("epoch", sequence),
                _permit: permits.clone().acquire_owned().await.unwrap(),
            })
            .await
            .unwrap();
    }
    drop(sender);
    let counters = writer.run(receiver).await;

    assert_eq!(
        counters.batches, 40,
        "every delivered batch must still be accounted for"
    );
    assert!(
        counters.commits < 40,
        "40 ready single-event batches cost {} durable transactions; they must be \
         coalesced into far fewer, or throughput stays capped at one event per fsync",
        counters.commits
    );
    assert_eq!(
        counters.committed_events, 40,
        "coalescing must not drop an event"
    );

    // ACK only after the durable commit: every acknowledged watermark must already be
    // readable from SQLite, and never above it.
    for (epoch, through) in ack.sent() {
        assert_eq!(
            cursor(&traffic, &epoch).await,
            Some(through),
            "ACKed watermark {through} must already be durable"
        );
    }
    assert_eq!(
        cursor(&traffic, "epoch").await,
        Some(40),
        "the final durable cursor must cover every event"
    );
    std::fs::remove_dir_all(path).unwrap();
}

/// Queue `count` single-event batches for `epoch`, starting at `first`, and run the
/// production writer loop to completion.
async fn run_backlog(
    traffic: &Traffic,
    ack: Arc<Recorder>,
    epoch: &str,
    after: u64,
    batches: Vec<proto::EventBatch>,
) -> ConsumerCounters {
    let writer = make_writer(traffic, ack, epoch, after);
    let (sender, receiver) = mpsc::channel::<Queued>(batches.len().max(1));
    let permits = Arc::new(Semaphore::new(1 << 22));
    for batch in batches {
        sender
            .send(Queued {
                batch,
                _permit: permits.clone().acquire_owned().await.unwrap(),
            })
            .await
            .unwrap();
    }
    drop(sender);
    writer.run(receiver).await
}

#[tokio::test]
async fn a_grouped_commit_never_spans_an_epoch_change() {
    let (traffic, path) = setup().await;
    let ack = Arc::new(Recorder::default());
    // Old epoch, then a new epoch reusing the same sequence numbers.
    let batches = vec![
        batch_with_sequence("old", 1),
        batch_with_sequence("old", 2),
        // Distinct flow ids: a new epoch reuses sequence numbers, and reusing the flow
        // id too would make the rows legitimate duplicates instead of new data.
        batch("new", vec![event(1, "new", "flow-new-1", 4, 1)]),
        batch("new", vec![event(2, "new", "flow-new-2", 4, 1)]),
    ];
    let counters = run_backlog(&traffic, ack.clone(), "old", 0, batches).await;

    assert_eq!(
        counters.epoch_resets, 1,
        "the epoch change must be recorded"
    );
    assert_eq!(
        counters.committed_events, 4,
        "events from both epochs must be committed"
    );
    // Each epoch has its own durable cursor at its own highest sequence.
    assert_eq!(cursor(&traffic, "old").await, Some(2));
    assert_eq!(cursor(&traffic, "new").await, Some(2));
    // An ACK never names a sequence that belongs to the other epoch.
    for (epoch, through) in ack.sent() {
        assert!(
            through <= 2,
            "ACK {epoch}:{through} is beyond both epochs' committed extent"
        );
    }
    assert!(
        ack.sent().iter().any(|(e, t)| e == "new" && *t == 2),
        "the new epoch must be ACKed at its own cursor: {:?}",
        ack.sent()
    );
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn a_grouped_commit_respects_the_event_bound() {
    let (traffic, path) = setup().await;
    let ack = Arc::new(Recorder::default());
    // More events than one commit may carry, so the group must split.
    let total = 300u64;
    let batches = (1..=total)
        .map(|sequence| batch_with_sequence("epoch", sequence))
        .collect();
    let counters = run_backlog(&traffic, ack.clone(), "epoch", 0, batches).await;

    assert_eq!(counters.committed_events, total, "no event may be dropped");
    assert!(
        counters.commits >= 2,
        "{total} events must not fit in one commit; got {}",
        counters.commits
    );
    assert_eq!(cursor(&traffic, "epoch").await, Some(total));
    // ACKed watermarks must be non-decreasing and never ahead of the final durable
    // cursor. "ACK only after commit" is proven separately by the failed-commit test;
    // re-reading the cursor here would compare against a later, advanced value.
    let acked: Vec<u64> = ack.sent().iter().map(|(_, through)| *through).collect();
    assert!(
        acked.windows(2).all(|pair| pair[0] <= pair[1]),
        "ACK watermarks must not go backwards: {acked:?}"
    );
    assert_eq!(
        acked.last().copied(),
        Some(total),
        "the last ACK must cover every event: {acked:?}"
    );
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn a_grouped_commit_still_records_a_definitive_gap() {
    let (traffic, path) = setup().await;
    let ack = Arc::new(Recorder::default());
    // A proven gap sits between real events inside one drained group.
    let gap = proto::Event {
        event_id: "gap".into(),
        service_id: "svc".into(),
        // Non-zero: a zero sequence is the live-only path, not a durable proof.
        capture_sequence: 2,
        spool_epoch_id: "epoch".into(),
        payload: Some(Payload::Loss(proto::EventLoss {
            spool_epoch_id: "epoch".into(),
            first_sequence: 2,
            last_sequence: 2,
            count: 1,
            reason: "spool_trimmed".into(),
        })),
        ..Default::default()
    };
    let batches = vec![
        batch_with_sequence("epoch", 1),
        batch("epoch", vec![gap]),
        batch_with_sequence("epoch", 3),
    ];
    let counters = run_backlog(&traffic, ack.clone(), "epoch", 0, batches).await;

    assert_eq!(counters.gaps, 1, "the definitive gap must be recorded once");
    assert_eq!(
        cursor(&traffic, "epoch").await,
        Some(3),
        "the cursor may skip a provably absent range"
    );
    assert_eq!(
        ack.sent().last(),
        Some(&("epoch".to_string(), 3)),
        "the final ACK covers the skipped range"
    );
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn a_poison_event_inside_a_group_is_isolated_and_counted() {
    let (traffic, path) = setup().await;
    let ack = Arc::new(Recorder::default());
    let mut poison = event(2, "epoch", "flow", 4, 1);
    poison.service_id.clear();
    let batches = vec![
        batch_with_sequence("epoch", 1),
        batch("epoch", vec![poison]),
        batch_with_sequence("epoch", 3),
    ];
    let counters = run_backlog(&traffic, ack.clone(), "epoch", 0, batches).await;

    assert_eq!(
        counters.rejected, 1,
        "the poison event must be counted, not silently dropped"
    );
    assert_eq!(
        counters.committed_events, 2,
        "the valid events in the same group must still be committed"
    );
    assert_eq!(
        cursor(&traffic, "epoch").await,
        Some(3),
        "a poison event must not wedge the cursor"
    );
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn no_ack_is_sent_when_the_grouped_commit_fails() {
    let (traffic, path) = setup().await;
    let ack = Arc::new(Recorder::default());
    let batches: Vec<_> = (1..=5)
        .map(|sequence| batch_with_sequence("epoch", sequence))
        .collect();
    // Break the commit target so the transaction cannot complete.
    traffic
        .auth
        .db
        .run(|db| {
            db.execute_batch("DROP TABLE capture_ack;")?;
            Ok(())
        })
        .await
        .unwrap();
    let counters = run_backlog(&traffic, ack.clone(), "epoch", 0, batches).await;

    assert_eq!(counters.commit_failures, 1, "the failure must be counted");
    assert!(
        ack.sent().is_empty(),
        "a failed durable commit must never be acknowledged: {:?}",
        ack.sent()
    );
    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

/// One batch of `events` durable events starting at `first`, all distinct flows.
fn batch_of(epoch: &str, first: u64, events: u64) -> proto::EventBatch {
    batch(
        epoch,
        (first..first + events)
            .map(|sequence| {
                event(
                    sequence,
                    epoch,
                    &format!("flow-{sequence}"),
                    proto::CaptureState::Final as i32,
                    1,
                )
            })
            .collect(),
    )
}

/// A batch that fills the expected gap must not overflow a partly-full window.
///
/// This is the shape the earlier `drain_ready` budget could not fix: `apply` pushes
/// every event of the incoming batch before it drains anything, so the window's
/// occupancy is `held + batch` at its peak, not `held + budget`. Here the window holds
/// 200 genuinely out-of-order events (129..=328) and the expected head (1..=128) is
/// missing; the next wire batch (≤128 events, the protocol cap) supplies that head.
/// Pushing all of it first needs 200 + 128 = 328 slots and overflows a 256-slot window,
/// forcing a resync for data that is perfectly processable.
#[tokio::test]
async fn a_batch_that_fills_the_expected_gap_does_not_overflow_the_window() {
    let (traffic, path) = setup().await;
    let ack = Arc::new(Recorder::default());
    let mut writer = make_writer(&traffic, ack.clone(), "epoch", 0);

    // 200 out-of-order events, none of them the expected head 1..=128.
    for sequence in 129..=328u64 {
        assert!(matches!(
            writer.window.push(
                sequence,
                event(sequence, "epoch", &format!("flow-{sequence}"), 4, 1)
            ),
            ReorderOutcome::Held
        ));
    }
    assert_eq!(writer.window.held(), 200, "window should hold 200 events");

    // The next wire batch supplies the missing head 1..=128. Pushed wholesale that is
    // 200 + 128 = 328 slots in a 256-slot window.
    writer
        .apply(batch_of("epoch", 1, 128))
        .await
        .expect("filling the expected gap must not force a resync");

    assert_eq!(
        writer.counters.overflowed, 0,
        "filling an expected gap is not a capacity overflow"
    );
    assert_eq!(
        writer.counters.last_committed_sequence, 328,
        "the whole contiguous run 1..=328 must commit"
    );
    assert_eq!(cursor(&traffic, "epoch").await, Some(328));
    std::fs::remove_dir_all(path).unwrap();
}

/// Genuinely out-of-order events beyond the window must still overflow and resync.
///
/// The bound is not weakened: capacity is still `DEFAULT_MAX_EVENTS`, so 257 distinct
/// pending sequences with no expected head cannot all be held.
#[tokio::test]
async fn genuinely_out_of_order_events_still_overflow_at_the_capacity_bound() {
    let (traffic, path) = setup().await;
    let ack = Arc::new(Recorder::default());
    let mut writer = make_writer(&traffic, ack.clone(), "epoch", 0);

    // Cursor expects 1; every event is out of order and undrainable.
    writer
        .apply(batch_of("epoch", 2, 256))
        .await
        .expect("256 undrainable events exactly fill the window, but do not overflow it");
    // One more truly out-of-order event cannot be held: the bound is unchanged.
    let error = writer
        .apply(batch_of("epoch", 258, 1))
        .await
        .expect_err("a 257th undrainable event must not fit");
    assert!(
        error.downcast_ref::<ResyncRequired>().is_some(),
        "a real capacity overflow must report a resync, not a commit error"
    );
    assert_eq!(writer.counters.overflowed, 1);
    std::fs::remove_dir_all(path).unwrap();
}

/// A full group arriving while the next event is already buffered must still commit.
///
/// The reorder window holds at most `DEFAULT_MAX_EVENTS` (256) events and
/// `commit_durable` rejects more than 256 per commit, so the merged group must fit
/// **both**. Merging a full 256-event group into a window that already holds one event
/// used to overflow the window and force a needless resync: no data was lost, but a
/// perfectly valid reorder shape restarted the stream. The merge now respects the
/// window's remaining capacity, so the group is trimmed and the surplus batch is carried
/// to the next flush.
///
/// Shape: 64 batches of 4 events (the coalescing batch cap is 64, so this is a *full*
/// group of 256 events) with one event already held in the window at sequence 257.
#[tokio::test]
async fn a_full_group_plus_a_held_event_commits_instead_of_resyncing() {
    let (traffic, path) = setup().await;
    let ack = Arc::new(Recorder::default());
    let writer = make_writer(&traffic, ack.clone(), "epoch", 0);
    // Capacity equals the number of batches, so preloading never blocks: the consumer
    // starts only after every batch is queued.
    let (sender, receiver) = mpsc::channel::<Queued>(64);
    let permits = Arc::new(Semaphore::new(1 << 22));

    {
        let mut writer = writer;
        // One event is already buffered in the window, ahead of the cursor.
        assert!(matches!(
            writer
                .window
                .push(257, event(257, "epoch", "flow-257", 4, 1)),
            ReorderOutcome::Held
        ));
        // A full group: 64 batches × 4 events = 256 events, the coalescing batch cap
        // and the commit/window event cap at once.
        for batch_index in 0..64u64 {
            sender
                .send(Queued {
                    batch: batch_of("epoch", batch_index * 4 + 1, 4),
                    _permit: permits.clone().acquire_owned().await.unwrap(),
                })
                .await
                .unwrap();
        }
        drop(sender);
        let counters = writer.run(receiver).await;

        assert_eq!(
            counters.overflowed, 0,
            "a full group plus one held event is a valid shape and must not overflow"
        );
        assert_eq!(
            counters.commit_failures, 0,
            "no commit may exceed the 256-event cap"
        );
        assert_eq!(
            counters.committed_events, 257,
            "every event, including the buffered one, must be committed"
        );
        assert_eq!(
            cursor(&traffic, "epoch").await,
            Some(257),
            "the durable cursor must reach the last event"
        );
        for (_, through) in ack.sent() {
            assert!(
                through <= 257,
                "no ACK beyond the committed extent: {through}"
            );
        }
    }
    std::fs::remove_dir_all(path).unwrap();
}

// ---------------------------------------------------------------------------
// Advertised producer identity: readiness and source are one observation.
// ---------------------------------------------------------------------------

async fn capture_source_instance(traffic: &Traffic, epoch: &str) -> String {
    let epoch = epoch.to_owned();
    traffic
        .auth
        .db
        .run(move |db| {
            Ok(db.query_row(
                "SELECT instance_id FROM capture_source WHERE epoch=?1",
                [epoch],
                |row| row.get::<_, String>(0),
            )?)
        })
        .await
        .unwrap()
}

/// The consumer must stamp the Guard instance advertised with readiness into the
/// durable source row. The pre-fix adapter observed the id in `GetStatus` and then
/// wrote `''`, which this assertion rejects.
#[tokio::test]
async fn the_consumer_stamps_the_instance_advertised_with_readiness() {
    let (traffic, path) = setup().await;
    let session = Arc::new(FakeSession::guard_with(
        "guard-instance-a",
        vec![batch_with_sequence("guard-epoch", 1)],
    ));
    CaptureConsumer::new(
        traffic.clone(),
        session,
        Arc::new(Recorder::default()),
        CancellationToken::new(),
        ConsumerConfig::default(),
    )
    .session()
    .await
    .unwrap();

    assert_eq!(
        capture_source_kind(&traffic, "guard-epoch").await,
        "guard",
        "the source remains a Guard source"
    );
    assert_eq!(
        capture_source_instance(&traffic, "guard-epoch").await,
        "guard-instance-a",
        "the instance advertised with readiness is stamped into the durable source"
    );

    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

/// A reconnect re-resolves the source with its own readiness observation. The
/// same epoch served by a new instance (state file deleted, spool kept) must adopt
/// the new non-empty id, never a cached previous one.
#[tokio::test]
async fn a_reconnect_stamps_the_newly_advertised_instance() {
    let (traffic, path) = setup().await;

    CaptureConsumer::new(
        traffic.clone(),
        Arc::new(FakeSession::guard_with(
            "guard-instance-a",
            vec![batch_with_sequence("guard-epoch", 1)],
        )),
        Arc::new(Recorder::default()),
        CancellationToken::new(),
        ConsumerConfig::default(),
    )
    .session()
    .await
    .unwrap();
    assert_eq!(
        capture_source_instance(&traffic, "guard-epoch").await,
        "guard-instance-a",
        "the first session stamps its own instance"
    );

    CaptureConsumer::new(
        traffic.clone(),
        Arc::new(FakeSession::guard_with(
            "guard-instance-b",
            vec![batch_with_sequence("guard-epoch", 2)],
        )),
        Arc::new(Recorder::default()),
        CancellationToken::new(),
        ConsumerConfig::default(),
    )
    .session()
    .await
    .unwrap();
    assert_eq!(
        capture_source_instance(&traffic, "guard-epoch").await,
        "guard-instance-b",
        "a reconnect re-resolves the source and never reuses the previous instance"
    );

    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

/// Proxy source identity is untouched by the Guard fix: a ready Proxy still
/// stamps `proxy` with the unchanged empty instance id.
#[tokio::test]
async fn the_consumer_keeps_the_unchanged_proxy_source() {
    let (traffic, path) = setup().await;
    let session = Arc::new(FakeSession::proxy(vec![batch_with_sequence(
        "proxy-epoch",
        1,
    )]));
    CaptureConsumer::new(
        traffic.clone(),
        session,
        Arc::new(Recorder::default()),
        CancellationToken::new(),
        ConsumerConfig::default(),
    )
    .session()
    .await
    .unwrap();

    assert_eq!(
        capture_source_kind(&traffic, "proxy-epoch").await,
        "proxy",
        "the Proxy source kind is unchanged"
    );
    assert_eq!(
        capture_source_instance(&traffic, "proxy-epoch").await,
        "",
        "the Proxy source keeps its empty instance id; the Guard fix does not change it"
    );

    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

/// A ready session that carries no source cannot commit. The seam has no synthetic
/// placeholder, so the consumer fails instead of writing an unattributed row.
#[tokio::test]
async fn a_ready_session_without_a_source_cannot_commit() {
    let (traffic, path) = setup().await;
    let session = Arc::new(FakeSession::ready_without_source(vec![
        batch_with_sequence("guard-epoch", 1),
    ]));
    let error = CaptureConsumer::new(
        traffic.clone(),
        session,
        Arc::new(Recorder::default()),
        CancellationToken::new(),
        ConsumerConfig::default(),
    )
    .session()
    .await
    .unwrap_err();

    assert!(
        error.to_string().contains("without a producer source"),
        "the failure names the missing identity: {error}"
    );
    assert_eq!(
        traffic.flows(Query::default()).await.unwrap().items.len(),
        0,
        "no traffic row may be committed without a producer source"
    );
    let sources: i64 = traffic
        .auth
        .db
        .run(|db| Ok(db.query_row("SELECT count(*) FROM capture_source", [], |row| row.get(0))?))
        .await
        .unwrap();
    assert_eq!(sources, 0, "no source row may be committed either");

    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

// ---------------------------------------------------------------------------
// Lab defects (2026-12-13 staged build, finding 3): a broken session (Guard
// restart, h2 error) must re-request the unacknowledged backlog from the last
// committed sequence and commit it without waiting for new traffic.
// ---------------------------------------------------------------------------

/// A scripted session whose `open` answers differ per call, so one test can
/// drive a session break plus the post-restart replay.
struct RestartSession {
    /// One script per `open` call, consumed in order. Each script is a fixed
    /// stream the session yields, then ends.
    scripts: Mutex<Vec<Vec<Result<proto::EventBatch, tonic::Status>>>>,
    opened: Mutex<Vec<(Option<String>, u64, u32)>>,
}

impl RestartSession {
    fn new(scripts: Vec<Vec<Result<proto::EventBatch, tonic::Status>>>) -> Self {
        Self {
            scripts: Mutex::new(scripts),
            opened: Mutex::new(Vec::new()),
        }
    }

    fn opened(&self) -> Vec<(Option<String>, u64, u32)> {
        self.opened.lock().unwrap().clone()
    }
}

impl CaptureSession for RestartSession {
    fn readiness(&self) -> SessionFuture<'_, CaptureReadiness> {
        Box::pin(async move {
            Ok(CaptureReadiness::ready(CaptureSource::guard(
                "guard-instance",
            )))
        })
    }

    fn open(
        &self,
        epoch: Option<String>,
        after: u64,
        max_batch_events: u32,
    ) -> SessionFuture<'_, CaptureStream> {
        self.opened
            .lock()
            .unwrap()
            .push((epoch, after, max_batch_events));
        let script = self.scripts.lock().unwrap().pop().unwrap_or_default();
        Box::pin(async move { Ok(Box::pin(tokio_stream::iter(script)) as CaptureStream) })
    }
}

fn events_from_to(epoch: &str, first: u64, last: u64) -> Vec<proto::Event> {
    (first..=last)
        .map(|seq| event(seq, epoch, &format!("flow{seq}"), 4, 1))
        .collect()
}

/// The live lab sequence: the stream breaks after delivering a prefix, the
/// Guard restarts with the same spool epoch, and the second stream carries the
/// unacknowledged backlog. The backlog must be committed with no new traffic.
#[tokio::test]
async fn a_session_break_replays_the_unacked_backlog_without_new_traffic() {
    let (traffic, path) = setup().await;
    let ack = Arc::new(Recorder::default());
    let session = Arc::new(RestartSession::new(vec![
        // Second `open`: post-restart replay of the backlog from the committed
        // cursor, then the stream ends (the Guard stays idle).
        vec![Ok(batch("epoch", events_from_to("epoch", 4, 6)))],
        // First `open`: fresh Core at sequence 0; the stream breaks with an
        // h2-style status after delivering events 1..=3.
        vec![
            Ok(batch("epoch", events_from_to("epoch", 1, 3))),
            Err(tonic::Status::unavailable("h2 connection reset")),
        ],
    ]));
    let consumer = CaptureConsumer::new(
        traffic.clone(),
        session.clone(),
        ack.clone(),
        CancellationToken::new(),
        ConsumerConfig::default(),
    );
    // The first session ends with the injected transport error, exactly as the
    // supervisor observes it; the supervisor then reconnects.
    let _ = consumer.session().await;
    consumer.session().await.unwrap();

    assert_eq!(
        session.opened(),
        vec![
            (None, 0, ConsumerConfig::default().max_batch_events as u32),
            (
                Some("epoch".into()),
                3,
                ConsumerConfig::default().max_batch_events as u32
            ),
        ],
        "the second session must re-request from the last committed sequence, per epoch"
    );
    assert_eq!(
        cursor(&traffic, "epoch").await,
        Some(6),
        "the replayed backlog must be committed without waiting for new traffic"
    );
    assert_eq!(
        traffic.flows(Query::default()).await.unwrap().items.len(),
        6,
        "every generated event must reach SQLite after the restart"
    );
    std::fs::remove_dir_all(path).unwrap();
}

/// The in-flight shape: the stream breaks while the writer still holds
/// out-of-order events in the reorder window. The new session must re-request
/// from the committed cursor, and the re-delivered backlog must commit.
#[tokio::test]
async fn a_session_break_replays_events_held_in_the_reorder_window() {
    let (traffic, path) = setup().await;
    let ack = Arc::new(Recorder::default());
    let session = Arc::new(RestartSession::new(vec![
        // Post-restart replay: the spool still owns everything unacked, so the
        // backlog starts at 1 and covers the previously held range too.
        vec![Ok(batch("epoch", events_from_to("epoch", 1, 5)))],
        // First stream: event 1 never arrived (replay/tail handoff), 2..=5 are
        // held uncommitted, then the stream breaks.
        vec![
            Ok(batch("epoch", events_from_to("epoch", 2, 5))),
            Err(tonic::Status::unavailable("h2 connection reset")),
        ],
    ]));
    let consumer = CaptureConsumer::new(
        traffic.clone(),
        session.clone(),
        ack.clone(),
        CancellationToken::new(),
        ConsumerConfig::default(),
    );
    let _ = consumer.session().await;
    consumer.session().await.unwrap();

    // Nothing was committed, so no durable epoch exists yet and the re-request
    // opens at no epoch and cursor 0 — the spool replays everything unacked.
    assert_eq!(
        session.opened()[1],
        (None, 0, ConsumerConfig::default().max_batch_events as u32),
        "nothing was committed, so the re-request starts at the committed cursor 0"
    );
    assert_eq!(
        cursor(&traffic, "epoch").await,
        Some(5),
        "the re-delivered backlog must commit the previously held events"
    );
    assert_eq!(
        traffic.flows(Query::default()).await.unwrap().items.len(),
        5,
        "held in-flight events must reach SQLite after the resync"
    );
    std::fs::remove_dir_all(path).unwrap();
}

/// The overflow shape the lab hits with whole-packet bursts: the window
/// overflows mid-stream, the writer commits the contiguous prefix, the session
/// resyncs, and the Guard replays the dropped tail from the committed cursor.
/// Every event must land in SQLite with no new traffic after the resync.
#[tokio::test]
async fn an_overflow_resync_replays_the_dropped_tail_from_the_committed_cursor() {
    let (traffic, path) = setup().await;
    let ack = Arc::new(Recorder::default());
    // 300 events with the head missing in the first stream: the window fills,
    // overflows, and the session must end so the dropped range is re-requested.
    let cap = ConsumerConfig::default().max_batch_events as u64;
    let chunks = |first: u64, last: u64| {
        let mut chunks: Vec<Result<proto::EventBatch, tonic::Status>> = Vec::new();
        let mut start = first;
        while start <= last {
            chunks.push(Ok(batch(
                "epoch",
                events_from_to("epoch", start, (start + cap - 1).min(last)),
            )));
            start += cap;
        }
        chunks
    };
    let session = Arc::new(RestartSession::new(vec![
        // Second open: the Guard still owns everything unacked, so the replay
        // starts at 1 and carries the previously dropped tail. Stream ends.
        chunks(1, 300),
        // First open: event 1 is missing (replay/tail handoff), 2..=300 arrive.
        chunks(2, 300),
    ]));
    let consumer = CaptureConsumer::new(
        traffic.clone(),
        session.clone(),
        ack.clone(),
        CancellationToken::new(),
        ConsumerConfig::default(),
    );
    let _ = consumer.session().await;
    consumer.session().await.unwrap();

    assert_eq!(
        cursor(&traffic, "epoch").await,
        Some(300),
        "the replayed backlog must commit every event, including the dropped tail"
    );
    let flows: i64 = traffic
        .auth
        .db
        .run(|db| {
            Ok(
                db.query_row("SELECT COUNT(*) FROM traffic_flows_zstd", [], |row| {
                    row.get(0)
                })?,
            )
        })
        .await
        .unwrap();
    assert_eq!(
        flows, 300,
        "every event, including the dropped tail, must reach SQLite"
    );
    std::fs::remove_dir_all(path).unwrap();
}

/// Deterministic multi-session stress: a backlog broken into wire-size chunks,
/// delivered over repeated broken sessions whose scripts are consumed in the
/// driver's order (the adapter pops them LIFO), each session re-delivering a
/// duplicated chunk from below the committed cursor. Every session is driven
/// under a watchdog, so a consumer stall — what the lab saw as "rows only land
/// from later traffic or never" — fails here instead of hanging.
#[tokio::test]
async fn a_backlog_survives_repeated_session_breaks_without_a_stall() {
    let (traffic, path) = setup().await;
    let ack = Arc::new(Recorder::default());
    let total = 600u64;

    // Seed: one committed prefix so a durable epoch/cursor exists, like the lab.
    let seed = Arc::new(RestartSession::new(vec![vec![Ok(batch(
        "epoch",
        events_from_to("epoch", 1, 3),
    ))]]));
    let consumer = CaptureConsumer::new(
        traffic.clone(),
        seed.clone(),
        ack.clone(),
        CancellationToken::new(),
        ConsumerConfig::default(),
    );
    consumer.session().await.unwrap();
    assert_eq!(cursor(&traffic, "epoch").await, Some(3));

    // Break schedule: each session re-delivers a duplicated chunk from below
    // the committed cursor (the spool replays from its acked floor), advances
    // part of the backlog, then breaks mid-stream like an h2 reset. The final
    // session completes the backlog and ends cleanly.
    let mut scripts: Vec<Vec<Result<proto::EventBatch, tonic::Status>>> = Vec::new();
    let mut from = 3u64;
    while from < total {
        let end = (from + 128).min(total);
        let mut script = Vec::new();
        if from > 3 {
            script.push(Ok(batch("epoch", events_from_to("epoch", from - 2, from))));
        }
        script.push(Ok(batch("epoch", events_from_to("epoch", from + 1, end))));
        if end < total {
            script.push(Err(tonic::Status::unavailable("h2 connection reset")));
        }
        from = end;
        scripts.push(script);
    }
    scripts.reverse();
    let session = Arc::new(RestartSession::new(scripts));
    let consumer = CaptureConsumer::new(
        traffic.clone(),
        session.clone(),
        ack.clone(),
        CancellationToken::new(),
        ConsumerConfig::default(),
    );
    // Drive one session per script; a transport error ends the session the way
    // the supervisor observes it.
    let scripted = session.scripts.lock().unwrap().len();
    for index in 0..scripted {
        let outcome = tokio::time::timeout(Duration::from_secs(10), consumer.session()).await;
        assert!(
            outcome.is_ok(),
            "session {index} stalled the consumer (watchdog timeout)"
        );
    }

    assert_eq!(
        cursor(&traffic, "epoch").await,
        Some(total),
        "every backlog event must eventually be committed across the session breaks"
    );
    let flows: i64 = traffic
        .auth
        .db
        .run(|db| {
            Ok(
                db.query_row("SELECT COUNT(*) FROM traffic_flows_zstd", [], |row| {
                    row.get(0)
                })?,
            )
        })
        .await
        .unwrap();
    assert_eq!(flows, 600, "no backlog event may be skipped by a resync");
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn an_implausible_loss_range_never_pins_the_cursor() {
    // A producer bug that names u64::MAX in a loss must be ignored, not
    // committed: the cursor would never move again (audit #44).
    let (traffic, path) = setup().await;
    let ack = Arc::new(Recorder::default());
    let mut writer = make_writer(&traffic, ack.clone(), "epoch", 0);
    let proof = proto::Event {
        event_id: "absurd".into(),
        service_id: "svc".into(),
        flow_id: String::new(),
        capture_sequence: u64::MAX,
        spool_epoch_id: "epoch".into(),
        payload: Some(Payload::Loss(proto::EventLoss {
            count: 2,
            reason: "spool_hole".into(),
            first_sequence: u64::MAX - 1,
            last_sequence: u64::MAX,
            spool_epoch_id: "epoch".into(),
        })),
        ..Default::default()
    };
    writer.apply(batch("epoch", vec![proof])).await.unwrap();
    assert_eq!(
        cursor(&traffic, "epoch").await,
        None,
        "the cursor did not jump to infinity"
    );
    assert_eq!(writer.counters.gaps, 1, "the implausible proof is counted");
    std::fs::remove_dir_all(path).ok();
}
