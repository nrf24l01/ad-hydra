use super::ingest::{CommittedLiveIds, Prepared, projection::ProjectedCapture};
use crate::modules::auth::AuthState;
use hydra_wire::v1::{self as proto, event::Payload};
use regex::Regex;
use rusqlite::{OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicU64, Ordering},
    },
};
use tokio::sync::{Semaphore, broadcast};
#[derive(Clone)]
pub struct Traffic {
    pub(crate) auth: AuthState,
    pub(crate) events: broadcast::Sender<Value>,
    pub(crate) streams: Arc<Semaphore>,
    pub(crate) searches: Arc<Semaphore>,
    pub(crate) live: Arc<LiveSockets>,
    /// Guard diagnostics socket for guard-captured body reads. `None` (and an
    /// absent Guard) is an honest `unavailable`, never a proxy fallback.
    pub(crate) guard_socket: Option<PathBuf>,
    /// Farm, for the exploit generator's "Add to Farm". Set after both
    /// modules are open; `None` when Farm is not running.
    pub(crate) farm: Option<crate::modules::farm::Farm>,
    runtime: Arc<Runtime>,
    /// Bounded capture-consumer wall-clock probe. Default OFF; owned per instance
    /// (never a process-wide static) so two instances cannot share counters.
    consumer_probe: crate::modules::traffic::ingest::consumer_probe::ConsumerProbe,
}
/// Process-local, traffic-owned (never a static) socket accounting.
#[derive(Default)]
pub struct LiveSockets {
    actors: Mutex<HashMap<String, u8>>,
    open: AtomicU64,
    peak: AtomicU64,
    dropped: AtomicU64,
}
#[derive(Clone, Copy, Debug, Default)]
pub struct LiveCounters {
    pub open: u64,
    pub peak: u64,
    pub dropped: u64,
}
impl LiveSockets {
    const PER_ACTOR: u8 = 2;
    const MAX_ACTORS: usize = 128;
    /// Acquire one per-actor socket slot; the returned lease releases on drop.
    pub(crate) fn acquire(self: &Arc<Self>, actor: &str) -> Option<LiveLease> {
        if actor.is_empty() || actor.len() > 128 {
            return None;
        }
        let mut actors = self.actors.lock().ok()?;
        if !actors.contains_key(actor) && actors.len() >= Self::MAX_ACTORS {
            return None;
        }
        let slot = actors.entry(actor.to_owned()).or_insert(0);
        if *slot >= Self::PER_ACTOR {
            return None;
        }
        *slot += 1;
        let open = self.open.fetch_add(1, Ordering::Relaxed) + 1;
        self.peak.fetch_max(open, Ordering::Relaxed);
        Some(LiveLease {
            sockets: self.clone(),
            actor: actor.to_owned(),
        })
    }
    fn release(&self, actor: &str) {
        if let Ok(mut actors) = self.actors.lock()
            && let Some(slot) = actors.get_mut(actor)
        {
            *slot = slot.saturating_sub(1);
            if *slot == 0 {
                actors.remove(actor);
            }
        }
        self.open.fetch_sub(1, Ordering::Relaxed);
    }
    pub fn counters(&self) -> LiveCounters {
        LiveCounters {
            open: self.open.load(Ordering::Relaxed),
            peak: self.peak.load(Ordering::Relaxed),
            dropped: self.dropped.load(Ordering::Relaxed),
        }
    }
    pub(crate) fn record_dropped(&self) {
        self.dropped.fetch_add(1, Ordering::Relaxed);
    }
}
pub(crate) struct LiveLease {
    sockets: Arc<LiveSockets>,
    actor: String,
}
impl Drop for LiveLease {
    fn drop(&mut self) {
        self.sockets.release(&self.actor);
    }
}
#[derive(Default)]
struct Runtime {
    /// Compiled highlight regex. Refreshed by the settings save path so a
    /// runtime `flag_pattern` change applies without a Core restart.
    highlight: RwLock<Option<regex::Regex>>,
    /// Bounded FIFO of live Legacy IDs this instance already committed.
    ///
    /// A performance filter only: the DB `UNIQUE(event_id)` is still the
    /// authority. Held behind a plain `Mutex` and never across `prepare`, SQL,
    /// projection or `.await`; a poisoned lock is recovered.
    committed_live_ids: Arc<Mutex<CommittedLiveIds>>,
    /// Test-only: opens the single observed `ingest` transaction. Incremented
    /// at the `db.transaction()` site, never by `Database::run` or
    /// `commit_durable`.
    #[cfg(test)]
    tx_attempts: Arc<AtomicU64>,
    /// Test-only: one-shot barrier both concurrent copies wait on after the
    /// front filter, so the test can force the both-miss race deterministically.
    #[cfg(test)]
    ingest_barrier: Arc<Mutex<Option<Arc<tokio::sync::Barrier>>>>,
    /// Test-only: number of copies still to pass the current one-shot barrier.
    #[cfg(test)]
    barrier_waiters: Arc<AtomicU64>,
    /// Test-only: inject exactly one commit failure; `swap(false)` consumes it.
    #[cfg(test)]
    fail_next_commit: Arc<std::sync::atomic::AtomicBool>,
}
#[derive(Default, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in=Query)]
#[serde(deny_unknown_fields)]
pub struct Query {
    /// Include traffic blocked by enforced rules (default true for API compatibility).
    pub include_blocked: Option<bool>,
    pub favorite: Option<bool>,
    pub after: Option<i64>,
    pub limit: Option<usize>,
    /// Descending ingestion order with an exclusive older-than cursor; default remains oldest-first.
    pub newest_first: Option<bool>,
    pub service_id: Option<String>,
    pub client_ip: Option<String>,
    pub since_ms: Option<i64>,
    pub until_ms: Option<i64>,
    /// 1 = TCP, 2 = UDP.
    pub transport: Option<i32>,
    /// Opening flow client endpoint; independent of message direction.
    pub source_ip: Option<String>,
    /// Opening flow upstream endpoint.
    pub destination_ip: Option<String>,
    /// 1 = client to server, 2 = server to client.
    pub direction: Option<i32>,
    /// Exact parser field identifier (for example http.path).
    pub field_path: Option<String>,
    /// Exact scalar text value; requires field_path.
    pub field_value: Option<String>,
    pub matched_rule: Option<String>,
    /// Matches durable critical finding provenance without returning flag values.
    pub has_flag: Option<bool>,
    /// Inclusive per-packet original payload bounds (bytes). A flow qualifies
    /// when a single observed packet/datagram satisfies BOTH bounds; 0 is a
    /// valid size and a missing size never matches. Bound by `u32::MAX`.
    pub min_packet_bytes: Option<u64>,
    pub max_packet_bytes: Option<u64>,
}
#[derive(Serialize, utoipa::ToSchema)]
pub struct Page {
    #[schema(value_type=Vec<Object>)]
    pub items: Vec<Value>,
    pub next_cursor: Option<i64>,
}
#[derive(Default)]
pub struct IngestResult {
    pub accepted: usize,
    pub duplicates: usize,
    /// Events rejected as poison by per-event validation; never a whole batch.
    pub rejected: usize,
    /// Capture revisions older than the stored revision.
    pub stale: usize,
    /// Capture refused by the storage admission gate (the total stored size is
    /// at its limit and the remaining rows are protected). Distinct from
    /// poison: the data is valid, just refused.
    pub refused: usize,
    /// Set when the store cannot free protected rows; new capture data is
    /// refused until a later pass fits, and the durable cursor still advances.
    pub quota_exhausted: Option<String>,
}
/// Read only the first retained request candidate. Do not copy URLs into
/// long-lived flow metadata or keep displaying a request after eviction.
fn request_summary(db: &rusqlite::Connection, flow: &mut Value) -> anyhow::Result<()> {
    let Some(id) = flow["flow_id"].as_str() else {
        return Ok(());
    };
    let mut statement = db.prepare_cached(
        r#"SELECT json_extract(data,'$.fields."http.method".value','$.fields."http.path".value')
           FROM traffic_messages WHERE flow_id=?1 ORDER BY seq LIMIT 1"#,
    )?;
    let Some(raw) = statement
        .query_row([id], |r| r.get::<_, String>(0))
        .optional()?
    else {
        return Ok(());
    };
    let fields: Value = serde_json::from_str(&raw)?;
    if let (Some(method), Some(target)) = (fields[0].as_str(), fields[1].as_str())
        && method.len() <= 16
        && method.bytes().all(|b| b.is_ascii_uppercase() || b == b'-')
        && target.starts_with('/')
    {
        let path: String = target
            .chars()
            .take_while(|c| !matches!(c, '?' | '#') && !c.is_control())
            .take(128)
            .collect();
        flow["request_summary"] = format!("{method} {path}").into();
    }
    Ok(())
}

impl Traffic {
    pub async fn open(auth: AuthState) -> anyhow::Result<Self> {
        auth.db
            .migrate(
                3,
                include_str!("../../../../../migrations/0003_traffic.sql"),
            )
            .await?;
        auth.db
            .migrate(
                24,
                include_str!("../../../../../migrations/0024_traffic_favorites.sql"),
            )
            .await?;
        auth.db
            .migrate(
                25,
                include_str!("../../../../../migrations/0025_decoded_service_zstd.sql"),
            )
            .await?;
        // Durable capture spool state: ACK cursor, floors, tombstones, loss ledger.
        auth.db
            .migrate(
                28,
                include_str!("../../../../../migrations/0028_capture_spool_state.sql"),
            )
            .await?;
        // Whole-packet capture (DECISIONS066): raise the zstd-table row CHECK so
        // one row can hold a whole packet (original bytes as preview_hex plus
        // text). Data-preserving rebuild of the three tables created by 25, so
        // it is registered here, strictly after 25 — an earlier startup run
        // would see no zstd tables to rebuild.
        auth.db
            .migrate(
                38,
                include_str!("../../../../../migrations/0038_traffic_full_packets.sql"),
            )
            .await?;
        auth.db
            .migrate(
                40,
                include_str!("../../../../../migrations/0040_traffic_service_history.sql"),
            )
            .await?;
        // The eviction candidate query needs a plain indexed `closed_ms`
        // instead of decompressing every flow row (0041). Registered here with
        // the other traffic migrations, after 40.
        auth.db
            .migrate(
                41,
                include_str!("../../../../../migrations/0041_flow_closed_ms.sql"),
            )
            .await?;

        // Tombstones carry the epoch/sequence proof that replay is checked against.
        auth.db
            .migrate(
                29,
                include_str!("../../../../../migrations/0029_capture_tombstone_epoch.sql"),
            )
            .await?;
        // Source-aware capture (M2). Depends on `capture_ack` above, so it runs here beside the
        // other traffic migrations, not in the backend registry.
        auth.db
            .migrate(
                31,
                include_str!("../../../../../migrations/0031_capture_source.sql"),
            )
            .await?;
        let (events, _) = broadcast::channel(128);
        Ok(Self {
            auth,
            events,
            // 16 shared SSE+WS permits; per-actor cap is enforced by `live`.
            streams: Arc::new(Semaphore::new(16)),
            searches: Arc::new(Semaphore::new(2)),
            live: Arc::new(LiveSockets::default()),
            guard_socket: None,
            farm: None,
            runtime: Arc::new(Runtime::default()),
            consumer_probe:
                crate::modules::traffic::ingest::consumer_probe::ConsumerProbe::disabled(),
        })
    }
    /// Attach process wiring used by Streams (highlight pattern).
    pub fn with_highlight_pattern(mut self, flag_pattern: Option<String>) -> Self {
        let highlight = super::text::compile_pattern(flag_pattern.as_deref());
        // Preserve the committed-ID cache: it is per-instance performance state,
        // and `with_highlight_pattern` runs before ingest today. Resetting it here
        // would be a silent footgun if the order ever changed.
        let committed_live_ids = self.runtime.committed_live_ids.clone();
        #[cfg(test)]
        let tx_attempts = self.runtime.tx_attempts.clone();
        #[cfg(test)]
        let ingest_barrier = self.runtime.ingest_barrier.clone();
        #[cfg(test)]
        let barrier_waiters = self.runtime.barrier_waiters.clone();
        #[cfg(test)]
        let fail_next_commit = self.runtime.fail_next_commit.clone();
        self.runtime = Arc::new(Runtime {
            highlight: RwLock::new(highlight),
            committed_live_ids,
            #[cfg(test)]
            tx_attempts,
            #[cfg(test)]
            ingest_barrier,
            #[cfg(test)]
            barrier_waiters,
            #[cfg(test)]
            fail_next_commit,
        });
        self
    }
    /// The configured flag pattern as text, read from the compiled runtime
    /// regex so a settings refresh is reflected instead of a stale duplicate
    /// of the startup string. `None` means no pattern is configured.
    pub(crate) fn flag_pattern(&self) -> Option<String> {
        self.highlight().map(|pattern| pattern.as_str().to_owned())
    }
    /// Compiled configured highlight pattern; `None` means highlighting is unavailable.
    /// Cloned so callers never hold the lock across a frame.
    pub(crate) fn highlight(&self) -> Option<regex::Regex> {
        self.runtime
            .highlight
            .read()
            .ok()
            .and_then(|pattern| pattern.clone())
    }
    /// Recompile the highlight pattern after a settings save. An invalid pattern
    /// disables highlighting instead of keeping the stale one.
    pub(crate) fn refresh_flag_pattern(&self, pattern: Option<&str>) {
        let compiled = super::text::compile_pattern(pattern);
        if let Ok(mut slot) = self.runtime.highlight.write() {
            *slot = compiled;
        }
    }
    /// Guard body reads without a socket are an honest `unavailable`, never a
    /// proxy fallback.
    pub fn with_guard_socket(mut self, socket: impl Into<PathBuf>) -> Self {
        self.guard_socket = Some(socket.into());
        self
    }
    /// Attach Farm so a generated exploit can be saved as a Farm exploit.
    pub fn with_farm(mut self, farm: crate::modules::farm::Farm) -> Self {
        self.farm = Some(farm);
        self
    }
    /// Redacted metadata only; called after durable critical finding commit.
    pub fn flag_detected(&self, flow: &str, service: &str) {
        if !flow.is_empty() && flow.len() <= 128 && service.len() <= 128 {
            let _ = self.events.send(
                json!({"kind":"flag_detected","flow_id":flow,"service_id":service,"has_flag":true}),
            );
        }
    }
    pub async fn ingest(&self, batch: proto::EventBatch) -> anyhow::Result<IngestResult> {
        // The input cap is checked before any cache work: cached spam can never
        // bypass the 256-event bound.
        anyhow::ensure!(batch.events.len() <= 256, "batch exceeds 256 events");
        // D1: validate and project every capped input event first. A malformed
        // reuse of a committed ID is therefore still `rejected` and keeps the
        // existing poison warning/`indexing_dropped` signal. The cache filter runs
        // on prepared rows only, so projection is not eliminated on a hit.
        let mut prepared = Vec::with_capacity(batch.events.len());
        let mut rejected = 0usize;
        for event in batch.events {
            match super::ingest::prepare(event, None) {
                Ok(item) => prepared.push(item),
                Err(error) => {
                    rejected += 1;
                    tracing::debug!(%error, "traffic event rejected as poison");
                }
            }
        }
        if rejected > 0 {
            tracing::warn!(rejected, "traffic events rejected as poison");
        }
        // Cheap front filter on already-validated Legacy rows. The lock is held
        // only for membership lookups and is released before `db.run`.
        let mut front_duplicates = 0usize;
        {
            let cache = self
                .runtime
                .committed_live_ids
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            prepared.retain(|item| match prepared_live_id(item) {
                Some(id) if cache.contains(id) => {
                    front_duplicates += 1;
                    false
                }
                _ => true,
            });
        }
        // All-cached, empty or all-rejected: no new row is proposed, so no
        // transaction, retention or hydration runs (C6). The next non-cached
        // ingest performs maintenance.
        if prepared.is_empty() {
            return Ok(IngestResult {
                duplicates: front_duplicates,
                rejected,
                ..IngestResult::default()
            });
        }
        #[cfg(test)]
        self.wait_ingest_barrier().await;
        let committed = self.runtime.committed_live_ids.clone();
        // The configured highlight pattern drives eager flag marking (Task 14).
        let highlight = self.highlight();
        #[cfg(test)]
        let tx_attempts = self.runtime.tx_attempts.clone();
        #[cfg(test)]
        let fail_next_commit = self.runtime.fail_next_commit.clone();
        let (result, published) = self
            .auth
            .db
            .run(move |db| {
                // Authoritative re-check inside the single serialized connection
                // critical section: a concurrent copy that committed while this
                // one waited is visible here, before any SQL transaction opens.
                let mut duplicates = front_duplicates;
                {
                    let cache = committed
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    prepared.retain(|item| match prepared_live_id(item) {
                        Some(id) if cache.contains(id) => {
                            duplicates += 1;
                            false
                        }
                        _ => true,
                    });
                }
                let mut result = IngestResult {
                    rejected,
                    duplicates,
                    ..IngestResult::default()
                };
                if prepared.is_empty() {
                    return Ok((result, Vec::new()));
                }
                #[cfg(test)]
                tx_attempts.fetch_add(1, Ordering::Relaxed);
                let tx = db.transaction()?;
                let mut published = Vec::new();
                let mut persisted: Vec<String> = Vec::new();
                for item in prepared {
                    match item {
                        Prepared::Legacy(row) => {
                            // A row persists only if the event insert was accepted
                            // or reported as a duplicate; rejected, refused and the
                            // pinned path increment neither and are never cached.
                            let event_id = row.event_id.clone();
                            let before = result.accepted + result.duplicates;
                            let event =
                                ingest_legacy(&tx, row, &mut result, highlight.as_ref())?;
                            if result.accepted + result.duplicates > before {
                                persisted.push(event_id);
                            }
                            if let Some(data) = event {
                                published.push(data);
                            }
                        }
                        Prepared::Capture(capture) => {
                            // Capture/reparse events are never cached: their stable
                            // revision semantics and the durable ACK stay outside.
                            let mut live_losses = Vec::new();
                            if let Some(data) = ingest_capture(
                                &tx,
                                &capture,
                                &mut result,
                                highlight.as_ref(),
                                &mut live_losses,
                            )? {
                                published.push(data);
                            }
                        }
                    }
                }
                // Bounded maintenance, not an unbounded per-batch rotation: only a
                // store over the configured total storage limit is touched, at
                // most `VICTIMS_PER_PASS` rows per pass. A store whose remaining
                // rows are all protected is reported instead of failing the batch.
                let limit = super::retention::storage_limit_i64();
                if let super::retention::QuotaDisposition::QuotaExhausted { service_id, .. } =
                    super::retention::enforce_bounded(&tx, limit, "")?
                {
                    result.quota_exhausted = Some(service_id);
                }
                // Hydrate lifecycle notifications from committed indexes to preserve that state.
                // Keep this to lifecycle kinds only: `message` events are also the canonical SSE
                // payload and must stay byte-identical to `message()` readback. Streams derives
                // message-level visibility in its own filter/reconciliation path instead.
                for data in &mut published {
                    if matches!(data["kind"].as_str(), Some("flow_opened" | "flow_closed")) {
                        let sql = format!(
                            "SELECT {},(EXISTS(SELECT 1 FROM flag_events WHERE flow_id=?1) OR EXISTS(SELECT 1 FROM traffic_flag_marks WHERE flow_id=?1)),(SELECT seq FROM traffic_flows_zstd WHERE id=?1)",
                            super::visibility::blocked_sql("?1", None)
                        );
                        let (blocked, flagged, seq) = tx.query_row(
                            &sql,
                            [data["flow_id"].as_str().unwrap_or_default()],
                            |r| Ok((r.get::<_, bool>(0)?, r.get::<_, bool>(1)?, r.get::<_, Option<i64>>(2)?)),
                        )?;
                        data["blocked"] = blocked.into();
                        data["has_flag"] = flagged.into();
                        data["seq"] = seq.into();
                        if data["kind"] == "flow_closed" {
                            request_summary(&tx, data)?;
                        }
                    }
                }
                #[cfg(test)]
                if fail_next_commit.swap(false, Ordering::AcqRel) {
                    anyhow::bail!("injected commit failure");
                }
                tx.commit()?;
                // Publish while the connection lock is still held: a concurrent
                // copy waiting on this connection then sees the IDs in its
                // authoritative re-check and opens no second transaction. A failed
                // or rolled-back commit never reaches here.
                if !persisted.is_empty() {
                    let mut cache = committed
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    for id in &persisted {
                        cache.insert(id);
                    }
                }
                Ok((result, published))
            })
            .await?;
        for event in published {
            let _ = self.events.send(event);
        }
        Ok(result)
    }

    /// Test-only: report how many `ingest` transactions have been attempted.
    #[cfg(test)]
    pub(crate) fn tx_attempts_for_test(&self) -> u64 {
        self.runtime.tx_attempts.load(Ordering::Relaxed)
    }

    /// Test-only: replace the cache with a smaller-capacity one (before ingest).
    #[cfg(test)]
    pub(crate) fn with_live_cache_capacity(self, capacity: usize) -> Self {
        *self
            .runtime
            .committed_live_ids
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = CommittedLiveIds::new(capacity);
        self
    }

    /// Test-only: number of committed live IDs currently cached.
    #[cfg(test)]
    pub(crate) fn committed_ids_len_for_test(&self) -> usize {
        self.runtime
            .committed_live_ids
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len()
    }

    /// Test-only: membership check on the committed live-ID cache.
    #[cfg(test)]
    pub(crate) fn committed_ids_contains_for_test(&self, id: &str) -> bool {
        self.runtime
            .committed_live_ids
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .contains(id)
    }

    /// Test-only: arm a one-shot barrier that both concurrent copies wait on
    /// after the front filter. The slot clears itself once every waiter passed.
    #[cfg(test)]
    pub(crate) fn set_ingest_barrier_for_test(
        &self,
        barrier: Arc<tokio::sync::Barrier>,
        waiters: u64,
    ) {
        self.runtime
            .barrier_waiters
            .store(waiters, Ordering::Relaxed);
        *self
            .runtime
            .ingest_barrier
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(barrier);
    }

    /// Test-only: await the armed barrier exactly once per ingesting copy.
    ///
    /// The slot is cleared by the copy that observes the waiter count reaching
    /// zero, so a later ingest on the same instance never blocks.
    #[cfg(test)]
    async fn wait_ingest_barrier(&self) {
        let barrier = self
            .runtime
            .ingest_barrier
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        let Some(barrier) = barrier else {
            return;
        };
        barrier.wait().await;
        let remaining = self.runtime.barrier_waiters.fetch_sub(1, Ordering::AcqRel);
        if remaining <= 1 {
            *self
                .runtime
                .ingest_barrier
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
        }
    }

    /// Test-only: arm exactly one commit failure for the next `ingest`.
    #[cfg(test)]
    pub(crate) fn fail_next_commit_for_test(&self) {
        self.runtime.fail_next_commit.store(true, Ordering::Release);
    }
    pub async fn flows(&self, q: Query) -> anyhow::Result<Page> {
        self.list(q, None).await
    }
    pub async fn messages(&self, flow: String, q: Query) -> anyhow::Result<Page> {
        anyhow::ensure!(flow.len() <= 128, "invalid flow id");
        self.list(q, Some(flow)).await
    }
    async fn list(&self, q: Query, flow: Option<String>) -> anyhow::Result<Page> {
        validate_query(&q)?;
        let limit = q.limit.unwrap_or(50);
        // Task 14: lazily mark older traffic when its messages are displayed,
        // so existing flows get the badge and retention protection when seen.
        let lazy_pattern = if flow.is_some() {
            self.highlight()
        } else {
            None
        };
        self.auth.db.run(move |db| {
            use rusqlite::types::Value as Sql;
            let messages=flow.is_some();
            let table=if messages {"traffic_messages"} else {"traffic_flows"};
            let flow_ref=if messages {"t.flow_id"} else {"t.id"};
            let newest = q.newest_first.unwrap_or(false);
            let comparison = if newest { "<" } else { ">" };
            if let (Some(pattern), Some(flow_id)) = (lazy_pattern.as_ref(), flow.as_ref()) {
                let already_marked: bool = db.query_row(
                    "SELECT EXISTS(SELECT 1 FROM traffic_flag_marks WHERE flow_id=?1)",
                    [flow_id],
                    |row| row.get(0),
                )?;
                if !already_marked {
                    let mut scanner = db.prepare(
                        "SELECT id,flow_id,service_id,hydra_text(data) FROM traffic_messages_zstd WHERE flow_id=?1 AND seq>?2 ORDER BY seq LIMIT ?3",
                    )?;
                    let rows = scanner
                        .query_map(
                            rusqlite::params_from_iter([
                                Sql::Text(flow_id.clone()),
                                Sql::Integer(q.after.unwrap_or(if newest { i64::MAX } else { 0 })),
                                Sql::Integer((limit + 1) as i64),
                            ]),
                            |row| {
                                Ok((
                                    row.get::<_, String>(0)?,
                                    row.get::<_, String>(1)?,
                                    row.get::<_, String>(2)?,
                                    row.get::<_, String>(3)?,
                                ))
                            },
                        )?
                        .collect::<Result<Vec<_>, _>>()?;
                    for (_, message_flow, service_id, data) in rows {
                        let Ok(data) = serde_json::from_str::<Value>(&data) else {
                            continue;
                        };
                        mark_flow_if_pattern_matches(
                            db, Some(pattern), &message_flow, &service_id, &data,
                        )?;
                    }
                }
            }
            let blocked=super::visibility::blocked_sql(flow_ref, messages.then_some("t.id"));
            let favorite=format!("EXISTS(SELECT 1 FROM traffic_favorites WHERE flow_id={flow_ref})");
            let flagged=format!("(EXISTS(SELECT 1 FROM flag_events fe WHERE fe.flow_id={flow_ref}) OR EXISTS(SELECT 1 FROM traffic_favorites WHERE flow_id={flow_ref} AND has_flag=1) OR EXISTS(SELECT 1 FROM traffic_flag_marks k WHERE k.flow_id={flow_ref}))");
            let raw_history=format!("COALESCE((SELECT raw_history_state FROM traffic_favorites WHERE flow_id={flow_ref}),'not_saved')");
            let incomplete=format!("EXISTS(SELECT 1 FROM traffic_favorites WHERE flow_id={flow_ref} AND decoded_incomplete=1)");
            let incomplete=if messages {incomplete}else{format!("({incomplete} OR COALESCE(json_extract(t.data,'$.decoded_incomplete'),0)=1)")};
            let ordered=if messages {"'$.stream_sequence',t.seq,"} else {"'$.seq',t.seq,"};
            let mut sql=format!("SELECT t.seq,json_set(t.data,{ordered}'$.favorite',json(CASE WHEN {favorite} THEN 'true' ELSE 'false' END),'$.raw_history_state',{raw_history},'$.decoded_incomplete',json(CASE WHEN {incomplete} THEN 'true' ELSE 'false' END),'$.blocked',json(CASE WHEN {blocked} THEN 'true' ELSE 'false' END),'$.has_flag',json(CASE WHEN {flagged} THEN 'true' ELSE 'false' END)) FROM {table} t WHERE t.seq{comparison}?");
            let (clauses, mut values) = filter_sql(&q, messages, flow_ref);
            sql.push_str(&clauses);
            values.insert(0, Sql::Integer(q.after.unwrap_or(if newest {i64::MAX}else{0})));
            if let Some(v)=flow {sql.push_str(" AND t.flow_id=?");values.push(v.into());}
            sql.push_str(if newest {" ORDER BY t.seq DESC LIMIT ?"}else{" ORDER BY t.seq LIMIT ?"});values.push(Sql::Integer((limit+1) as i64));
            let mut stmt=db.prepare(&sql)?;
            let rows=stmt.query_map(rusqlite::params_from_iter(values),|r|Ok((r.get::<_,i64>(0)?,r.get::<_,String>(1)?)))?.collect::<Result<Vec<_>,_>>()?;
            let next_cursor=if rows.len()>limit {Some(rows[limit-1].0)}else{None};
            let mut items=rows.into_iter().take(limit).map(|(_,data)|serde_json::from_str(&data)).collect::<Result<Vec<_>,_>>()?;
            if !messages {
                for flow in &mut items { request_summary(db, flow)?; }
            }
            Ok(Page{items,next_cursor})
        }).await
    }

    /// Evaluate every non-pagination filter for one flow id. Used to reconcile
    /// unhydrated live events (favorite/blocked/advanced filters) against the
    /// committed indexes, so a filtered subscription neither drops all
    /// favorited events nor leaks out-of-scope flows.
    pub(crate) async fn flow_matches(&self, q: Query, flow_id: String) -> anyhow::Result<bool> {
        validate_query(&q)?;
        anyhow::ensure!(
            !flow_id.is_empty() && flow_id.len() <= 128,
            "invalid flow id"
        );
        self.auth
            .db
            .run(move |db| {
                use rusqlite::types::Value as Sql;
                let (clauses, mut values) = filter_sql(&q, false, "t.id");
                values.insert(0, Sql::Text(flow_id));
                let sql =
                    format!("SELECT EXISTS(SELECT 1 FROM traffic_flows t WHERE t.id=?{clauses})");
                Ok(db.query_row(&sql, rusqlite::params_from_iter(values), |r| {
                    r.get::<_, bool>(0)
                })?)
            })
            .await
    }

    pub async fn flow(&self, id: String) -> anyhow::Result<Option<Value>> {
        let Some(mut value) = self.one("traffic_flows", id.clone()).await? else {
            return Ok(None);
        };
        let (findings,has_flag,decoder_warnings)=self.auth.db.run(move |db| {
            let mut statement=db.prepare("SELECT data FROM traffic_events WHERE flow_id=?1 AND kind='rule_hit' ORDER BY seq LIMIT 101")?;
            let findings=statement.query_map([&id],|r|r.get::<_,String>(0))?.collect::<Result<Vec<_>,_>>()?;
            let has_flag:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM flag_events WHERE flow_id=?1) OR EXISTS(SELECT 1 FROM traffic_favorites WHERE flow_id=?1 AND has_flag=1) OR EXISTS(SELECT 1 FROM traffic_flag_marks WHERE flow_id=?1)",[&id],|r|r.get(0))?;
            // Expose only known decoder status codes; event_loss also carries arbitrary
            // diagnostic reasons that must not be returned from flow detail.
            let mut statement=db.prepare("SELECT DISTINCT json_extract(data,'$.reason') FROM traffic_events WHERE flow_id=?1 AND kind='event_loss' AND json_extract(data,'$.reason') IN ('http_response_decoder_disabled','http_decoder_disabled','protocol_decoder_disabled') ORDER BY 1 LIMIT 3")?;
            let warnings=statement.query_map([&id],|r|r.get::<_,String>(0))?.collect::<Result<Vec<_>,_>>()?;
            Ok((findings,has_flag,warnings))
        }).await?;
        let blocked = self
            .auth
            .db
            .run({
                let id = value["flow_id"].as_str().unwrap_or_default().to_owned();
                move |db| {
                    let sql = format!("SELECT {}", super::visibility::blocked_sql("?1", None));
                    Ok(db.query_row(&sql, [id], |r| r.get::<_, bool>(0))?)
                }
            })
            .await?;
        let favorite_id = value["flow_id"].as_str().unwrap_or_default().to_owned();
        let favorite=self.auth.db.run(move |db| { Ok(db.query_row("SELECT raw_history_state,decoded_incomplete FROM traffic_favorites WHERE flow_id=?1",[favorite_id],|r|Ok((r.get::<_,String>(0)?,r.get::<_,bool>(1)?))).optional()?) }).await?;
        value["favorite"] = favorite.is_some().into();
        value["raw_history_state"] = favorite
            .as_ref()
            .map(|v| v.0.clone())
            .unwrap_or_else(|| "not_saved".into())
            .into();
        value["decoded_incomplete"] = (value["decoded_incomplete"].as_bool().unwrap_or(false)
            || favorite.map(|v| v.1).unwrap_or(false))
        .into();
        value["blocked"] = blocked.into();
        value["decoder_warnings"] =
            Value::Array(decoder_warnings.into_iter().map(Value::String).collect());
        value["findings_truncated"] = (findings.len() > 100).into();
        value["rule_hits"] = Value::Array(
            findings
                .into_iter()
                .take(100)
                .map(|v| serde_json::from_str(&v))
                .collect::<Result<Vec<_>, _>>()?,
        );
        value["has_flag"] = has_flag.into();
        Ok(Some(value))
    }
    pub async fn message(&self, id: String) -> anyhow::Result<Option<Value>> {
        self.one("traffic_messages", id).await
    }

    /// Every message of one stream, oldest first, with whole bytes. A message
    /// too large to be stored in its row is fetched from the Guard in pages.
    ///
    /// Bounded: a stream with thousands of datagrams must not build an
    /// unbounded in-memory document (a remote OOM through one authorized
    /// request). The budget is generous for a real stream; hitting it marks
    /// the result `stream_truncated` instead of growing further.
    pub(crate) async fn stream_messages(
        &self,
        flow: String,
        actor: crate::modules::audit::Actor,
        request_id: String,
    ) -> anyhow::Result<Vec<Value>> {
        const MAX_ROWS: usize = 2000;
        const MAX_BYTES: usize = 8 * 1024 * 1024;
        let mut rows: Vec<Value> = Vec::new();
        let mut bytes: usize = 0;
        let mut truncated = false;
        let mut after: Option<i64> = None;
        loop {
            let page = self
                .messages(
                    flow.clone(),
                    Query {
                        limit: Some(100),
                        after,
                        ..Query::default()
                    },
                )
                .await?;
            let next = page.next_cursor;
            for row in page.items {
                bytes += serde_json::to_vec(&row).map_or(0, |encoded| encoded.len());
                if rows.len() >= MAX_ROWS || bytes > MAX_BYTES {
                    truncated = true;
                    break;
                }
                rows.push(row);
            }
            if truncated {
                break;
            }
            match next {
                Some(next) => after = Some(next),
                None => break,
            }
        }
        for row in &mut rows {
            if row.get("preview_hex").is_none() {
                let id = row["message_id"].as_str().unwrap_or_default().to_owned();
                let generation = row["generation"].as_u64();
                let mut bytes = Vec::new();
                let mut offset = 0;
                loop {
                    let chunk = self
                        .capture_body(
                            id.clone(),
                            generation,
                            offset,
                            65536,
                            actor.clone(),
                            request_id.clone(),
                        )
                        .await
                        .map_err(|error| {
                            anyhow::anyhow!("capture body read failed: {}", error.code())
                        })?;
                    bytes.extend_from_slice(&chunk.data);
                    if chunk.eof || chunk.data.is_empty() {
                        break;
                    }
                    offset += chunk.data.len() as u64;
                }
                row["preview_hex"] =
                    Value::String(bytes.iter().map(|byte| format!("{byte:02x}")).collect());
                row["preview_truncated"] = Value::Bool(false);
            }
        }
        if truncated {
            // The envelope says what the caller may rely on: the editor and
            // the stream view see the bound honestly instead of assuming the
            // whole stream is held.
            if let Some(last) = rows.last_mut() {
                last["stream_truncated"] = Value::Bool(true);
            }
        }
        Ok(rows)
    }
    async fn one(&self, table: &'static str, id: String) -> anyhow::Result<Option<Value>> {
        anyhow::ensure!(id.len() <= 128, "invalid id");
        self.auth
            .db
            .run(move |db| {
                let projection = if table == "traffic_messages" {
                    "json_set(data,'$.stream_sequence',seq)"
                } else {
                    "data"
                };
                let value = db
                    .query_row(
                        &format!("SELECT {projection} FROM {table} WHERE id=?1"),
                        [id],
                        |r| r.get::<_, String>(0),
                    )
                    .optional()?;
                let mut value = value.map(|s| serde_json::from_str(&s)).transpose()?;
                if table == "traffic_flows"
                    && let Some(flow) = &mut value
                {
                    request_summary(db, flow)?;
                }
                Ok(value)
            })
            .await
    }
}
/// Shared validation for the HTTP list filters and the Streams live query.
/// One implementation so a subscription cannot accept a filter the snapshot
/// query would reject (or vice versa).
pub(crate) fn validate_query(q: &Query) -> anyhow::Result<()> {
    anyhow::ensure!(
        (1..=100).contains(&q.limit.unwrap_or(50)) && q.after.unwrap_or(0) >= 0,
        "invalid pagination"
    );
    anyhow::ensure!(
        q.service_id.as_ref().is_none_or(|s| s.len() <= 128)
            && q.client_ip.as_ref().is_none_or(|s| s.len() <= 64),
        "invalid filter"
    );
    anyhow::ensure!(
        q.since_ms.zip(q.until_ms).is_none_or(|(a, b)| a <= b),
        "invalid time range"
    );
    anyhow::ensure!(
        q.transport.is_none_or(|v| (1..=2).contains(&v))
            && q.direction.is_none_or(|v| (1..=2).contains(&v)),
        "invalid transport or direction"
    );
    for value in [
        &q.source_ip,
        &q.destination_ip,
        &q.field_path,
        &q.matched_rule,
    ] {
        anyhow::ensure!(
            value
                .as_ref()
                .is_none_or(|v| !v.is_empty() && v.len() <= 128),
            "invalid filter"
        );
    }
    anyhow::ensure!(
        q.field_path
            .as_ref()
            .is_none_or(|v| v.split('.').count() <= 16)
            && q.field_value.as_ref().is_none_or(|v| v.len() <= 1024)
            && (q.field_value.is_none() || q.field_path.is_some()),
        "invalid field query"
    );
    anyhow::ensure!(
        q.client_ip
            .as_ref()
            .zip(q.source_ip.as_ref())
            .is_none_or(|(a, b)| a == b),
        "conflicting source filters"
    );
    let bound = u32::MAX as u64;
    anyhow::ensure!(
        q.min_packet_bytes.is_none_or(|v| v <= bound)
            && q.max_packet_bytes.is_none_or(|v| v <= bound),
        "invalid packet size bound"
    );
    anyhow::ensure!(
        q.min_packet_bytes
            .zip(q.max_packet_bytes)
            .is_none_or(|(a, b)| a <= b),
        "reversed packet size range"
    );
    Ok(())
}

/// SQL predicates for every non-pagination filter, shared by paging and by
/// single-flow live-event reconciliation. `messages` selects message-table
/// endpoint semantics; `flow_ref` is the column that identifies the flow.
pub(crate) fn filter_sql(
    q: &Query,
    messages: bool,
    flow_ref: &str,
) -> (String, Vec<rusqlite::types::Value>) {
    use rusqlite::types::Value as Sql;
    let blocked = super::visibility::blocked_sql(flow_ref, messages.then_some("t.id"));
    let favorite = format!("EXISTS(SELECT 1 FROM traffic_favorites WHERE flow_id={flow_ref})");
    let flagged = format!(
        "(EXISTS(SELECT 1 FROM flag_events fe WHERE fe.flow_id={flow_ref}) OR EXISTS(SELECT 1 FROM traffic_favorites WHERE flow_id={flow_ref} AND has_flag=1) OR EXISTS(SELECT 1 FROM traffic_flag_marks k WHERE k.flow_id={flow_ref}))"
    );
    let mut sql = String::new();
    let mut values = Vec::new();
    if let Some(favorite_filter) = q.favorite {
        sql.push_str(&format!(
            " AND {}({favorite})",
            if favorite_filter { "" } else { "NOT " }
        ));
    }
    if q.include_blocked == Some(false) {
        sql.push_str(&format!(" AND NOT ({blocked})"));
    }
    if let Some(v) = &q.service_id {
        sql.push_str(" AND t.service_id=?");
        values.push(Sql::Text(v.clone()));
    }
    if let Some(v) = q.since_ms {
        sql.push_str(" AND t.occurred_ms>=?");
        values.push(Sql::Integer(v));
    }
    if let Some(v) = q.until_ms {
        sql.push_str(" AND t.occurred_ms<=?");
        values.push(Sql::Integer(v));
    }
    // Endpoint predicates refer to the indexed opening flow, not a guessed message direction.
    if let Some(v) = q.client_ip.clone().or_else(|| q.source_ip.clone()) {
        sql.push_str(&if messages {
            format!(
                " AND EXISTS(SELECT 1 FROM traffic_flows f WHERE f.id={flow_ref} AND f.client_ip=?)"
            )
        } else {
            " AND t.client_ip=?".into()
        });
        values.push(Sql::Text(v));
    }
    if let Some(v) = &q.destination_ip {
        sql.push_str(&if messages {
            format!(" AND EXISTS(SELECT 1 FROM traffic_flows f WHERE f.id={flow_ref} AND json_extract(f.data,'$.upstream.ip')=?)")
        } else {
            " AND json_extract(t.data,'$.upstream.ip')=?".into()
        });
        values.push(Sql::Text(v.clone()));
    }
    if let Some(v) = q.transport {
        sql.push_str(&if messages {
            format!(" AND EXISTS(SELECT 1 FROM traffic_flows f WHERE f.id={flow_ref} AND json_extract(f.data,'$.transport')=?)")
        } else {
            " AND json_extract(t.data,'$.transport')=?".into()
        });
        values.push(Sql::Integer(v.into()));
    }
    if let Some(v) = &q.matched_rule {
        sql.push_str(&format!(
            " AND EXISTS(SELECT 1 FROM traffic_events e WHERE e.flow_id={flow_ref} AND e.kind='rule_hit' AND json_extract(e.data,'$.rule_id')=?)"
        ));
        values.push(Sql::Text(v.clone()));
    }
    if let Some(v) = q.has_flag {
        sql.push_str(&format!(" AND {}({flagged})", if v { "" } else { "NOT " }));
    }
    if q.min_packet_bytes.is_some() || q.max_packet_bytes.is_some() {
        // Per-packet semantics: one observed packet/datagram must satisfy both
        // bounds; packets on opposite sides of the range never qualify. A row
        // with an unknown size (null) never matches any range.
        //
        // A message query tests the candidate row itself — one decode per
        // returned row, not one per (flow, message) pair (audit #59: the
        // correlated EXISTS was quadratic in the flow's message count inside
        // the search query). The flow-level query keeps the EXISTS: a flow
        // qualifies when any of its packets is in range.
        if messages {
            sql.push_str(" AND json_extract(t.data,'$.packet_size') IS NOT NULL");
            if let Some(min) = q.min_packet_bytes {
                sql.push_str(" AND json_extract(t.data,'$.packet_size')>=?");
                values.push(Sql::Integer(min as i64));
            }
            if let Some(max) = q.max_packet_bytes {
                sql.push_str(" AND json_extract(t.data,'$.packet_size')<=?");
                values.push(Sql::Integer(max as i64));
            }
        } else {
            sql.push_str(&format!(
                " AND EXISTS(SELECT 1 FROM traffic_messages p WHERE p.flow_id={flow_ref} AND json_extract(p.data,'$.packet_size') IS NOT NULL"
            ));
            if let Some(min) = q.min_packet_bytes {
                sql.push_str(" AND json_extract(p.data,'$.packet_size')>=?");
                values.push(Sql::Integer(min as i64));
            }
            if let Some(max) = q.max_packet_bytes {
                sql.push_str(" AND json_extract(p.data,'$.packet_size')<=?");
                values.push(Sql::Integer(max as i64));
            }
            sql.push(')');
        }
    }
    if q.direction.is_some() || q.field_path.is_some() {
        let predicate = if messages {
            "m.id=t.id".to_owned()
        } else {
            "m.flow_id=t.id".to_owned()
        };
        sql.push_str(&format!(
            " AND EXISTS(SELECT 1 FROM traffic_messages m WHERE {predicate}"
        ));
        if let Some(v) = q.direction {
            sql.push_str(" AND json_extract(m.data,'$.direction')=?");
            values.push(Sql::Integer(v.into()));
        }
        if let Some(v) = &q.field_path {
            sql.push_str(
                " AND EXISTS(SELECT 1 FROM json_each(m.data,'$.fields') field WHERE field.key=?",
            );
            values.push(Sql::Text(v.clone()));
            if let Some(v) = &q.field_value {
                sql.push_str(" AND CAST(json_extract(field.value,'$.value') AS TEXT)=?");
                values.push(Sql::Text(v.clone()));
            }
            sql.push(')');
        }
        sql.push(')');
    }
    (sql, values)
}

pub(super) struct Row {
    event_id: String,
    flow_id: String,
    service_id: String,
    at: i64,
    kind: &'static str,
    client: String,
    message_id: String,
    data: String,
    /// Durable spool position, absent on the live path.
    sequence: Option<(u64, String)>,
}

impl Row {
    /// Stamp the durable spool position this row was committed at.
    pub(super) fn set_sequence(&mut self, sequence: Option<(u64, String)>) {
        self.sequence = sequence;
    }

    /// The complete stored JSON text, for size-bound tests.
    #[cfg(test)]
    pub(super) fn stored_text(&self) -> &str {
        &self.data
    }

    /// Durable spool position of this row, if it came from the spool.
    pub(super) fn sequence_ref(&self) -> Option<(u64, &str)> {
        self.sequence
            .as_ref()
            .map(|(sequence, epoch)| (*sequence, epoch.as_str()))
    }

    pub(super) fn flow_ref(&self) -> &str {
        &self.flow_id
    }

    pub(super) fn service_ref(&self) -> &str {
        &self.service_id
    }
}
/// The committed-ID cache key for one prepared item, if it is eligible.
///
/// Only a live (`sequence` absent) `Prepared::Legacy` row participates. Capture,
/// reparse and durable rows keep their own revision/ACK semantics and bypass the
/// cache entirely.
fn prepared_live_id(item: &Prepared) -> Option<&str> {
    match item {
        Prepared::Legacy(row) if row.sequence.is_none() => Some(&row.event_id),
        _ => None,
    }
}

pub(super) fn convert(event: proto::Event) -> anyhow::Result<Row> {
    anyhow::ensure!(
        !event.event_id.is_empty()
            && event.event_id.len() <= 128
            && event.flow_id.len() <= 128
            && event.service_id.len() <= 128,
        "invalid event metadata"
    );
    let at = event
        .occurred_at
        .map(|t| {
            t.seconds
                .saturating_mul(1000)
                .saturating_add(i64::from(t.nanos) / 1_000_000)
        })
        .unwrap_or(0);
    let mut client = String::new();
    let mut message_id = String::new();
    let (kind, payload) = match event.payload {
        Some(Payload::FlowOpened(f)) => {
            client = f.client.as_ref().map(|e| e.ip.clone()).unwrap_or_default();
            (
                "flow_opened",
                json!({"transport":f.transport,"client":f.client.map(|e|json!({"ip":e.ip,"port":e.port})),"upstream":f.upstream.map(|e|json!({"ip":e.ip,"port":e.port}))}),
            )
        }
        Some(Payload::FlowClosed(f)) => (
            "flow_closed",
            json!({"bytes_client_to_server":f.bytes_client_to_server.to_string(),"bytes_server_to_client":f.bytes_server_to_client.to_string(),"reason":f.reason,"history_truncated":f.history_truncated}),
        ),
        Some(Payload::Message(m)) => {
            anyhow::ensure!(
                !m.message_id.is_empty()
                    && m.message_id.len() <= 128
                    && m.protocol_id.len() <= 128
                    && m.message_type.len() <= 128
                    && m.sample_id.len() <= 128,
                "invalid message id"
            );
            message_id = m.message_id.clone();
            let mut budget = 0;
            let fields = m
                .fields
                .map(|f| {
                    f.fields
                        .into_iter()
                        .map(|(k, v)| {
                            budget += k.len();
                            Ok((k, field(v, 1, &mut budget)?))
                        })
                        .collect::<anyhow::Result<serde_json::Map<String, Value>>>()
                })
                .transpose()?
                .unwrap_or_default();
            (
                "message",
                // A legacy parsed message is a final, revision-1 capture row so
                // every message row carries the same producer axes.
                json!({"message_id":m.message_id,"protocol_id":m.protocol_id,"message_type":m.message_type,"direction":m.direction,"fields":fields,"sample_id":m.sample_id,"original_size":m.original_size,"truncated":m.truncated,"revision":1,"producer_revision":1,"producer_state":"final","parse_state":"final"}),
            )
        }
        Some(Payload::RuleHit(h)) => (
            "rule_hit",
            json!({"rule_id":h.rule_id,"action":h.action,"mode":h.mode,"message_id":h.message_id,"blocked":h.blocked || (h.mode == 2 && matches!(h.action, 3..=5))}),
        ),
        Some(Payload::Loss(l)) => (
            "event_loss",
            json!({"count":l.count.to_string(),"reason":l.reason}),
        ),
        _ => anyhow::bail!("unsupported traffic event"),
    };
    let mut data = payload;
    let object = data.as_object_mut().unwrap();
    object.insert("event_id".into(), event.event_id.clone().into());
    object.insert("flow_id".into(), event.flow_id.clone().into());
    object.insert("service_id".into(), event.service_id.clone().into());
    object.insert("occurred_ms".into(), at.into());
    // Include every stored metadata field *before* the size check. Adding
    // `occurred_at` afterwards would push a borderline row past the encoder cap
    // inside the transaction, where it can only fail the whole batch.
    object.insert(
        "occurred_at".into(),
        super::ingest::projection::iso8601_ms(at).into(),
    );
    object.insert("kind".into(), kind.into());
    let data = serde_json::to_string(&data)?;
    // Aligned with `hydra_zstd`'s input cap (`RECORD_MAX_BYTES`) and the
    // base-table CHECK. This is the *complete* stored text, so nothing added
    // later can grow it.
    anyhow::ensure!(
        data.len() <= super::ingest::projection::MAX_ROW_BYTES,
        "event row exceeds the row cap"
    );
    Ok(Row {
        event_id: event.event_id,
        flow_id: event.flow_id,
        service_id: event.service_id,
        at,
        kind,
        client,
        message_id,
        data,
        sequence: None,
    })
}
/// Write one validated event inside the batch transaction.
///
/// Returns the SSE payload when the event is a lifecycle notification. The
/// caller has already bounded and parsed every field, so a failure here is a
/// real storage error, not a poison event.
fn ingest_legacy(
    tx: &Transaction<'_>,
    mut row: Row,
    result: &mut IngestResult,
    pattern: Option<&Regex>,
) -> anyhow::Result<Option<Value>> {
    if let Some(state) = pinned(tx, &row.flow_id)?
        && pin_exceeded(state, row.data.len(), row.kind == "message")
    {
        let published = pinned_incomplete(tx, &row.flow_id, &row.service_id)?;
        if row.kind == "flow_closed" {
            tx.execute(
                "UPDATE traffic_flows SET data=json_set(data,'$.closed',json(?2)) WHERE id=?1",
                params![row.flow_id, row.data],
            )?;
            stamp_closed_ms(tx, &row.flow_id, row.at)?;
        }
        return Ok(published);
    }
    let mut data: Value = serde_json::from_str(&row.data)?;
    // A durable row records its spool position so floors, gap detection and
    // late-after-floor checks survive a restart. The live path records nothing.
    if let Some((sequence, epoch)) = &row.sequence {
        data["capture_sequence"] = (*sequence).into();
        data["spool_epoch_id"] = epoch.as_str().into();
    }
    row.data = serde_json::to_string(&data)?;
    // The stored text is re-measured after the only field added post-conversion.
    // A row that cannot fit is poison for *itself*: rejecting it here keeps a
    // single malformed event from failing the batch (and from reaching
    // `hydra_zstd`'s input cap, which would abort the transaction).
    if row.data.len() > super::ingest::projection::MAX_ROW_BYTES {
        result.rejected += 1;
        return Ok(None);
    }
    // Uniqueness-only conflict handling: a CHECK violation is a poison row, not
    // a duplicate event, so it must never be reported as `duplicates`.
    let inserted = match tx.execute(
        "INSERT INTO traffic_events_zstd(event_id,flow_id,kind,data,service_id) VALUES(?1,?2,?3,hydra_zstd(?4),?5) ON CONFLICT(event_id) DO NOTHING",
        params![row.event_id, row.flow_id, row.kind, row.data, row.service_id],
    ) {
        Ok(inserted) => inserted,
        // A CHECK violation is this row's own defect: poison, not duplicate.
        Err(error) if is_constraint_check(&error) => {
            result.rejected += 1;
            return Ok(None);
        }
        // The encoder refuses exactly one deterministic shape: text above its
        // 64 KiB input cap. That is also this row's own defect, so it is poison
        // rather than a batch abort. Any other error is a real storage failure
        // and must propagate: never swallow an arbitrary database error.
        Err(error) if is_encoder_oversize(&error) => {
            result.rejected += 1;
            return Ok(None);
        }
        Err(error) => return Err(error.into()),
    };
    if inserted == 0 {
        result.duplicates += 1;
        return Ok(None);
    }
    result.accepted += 1;
    match row.kind {
        "flow_opened" => {
            // A capture stub created before the real open merges instead of
            // keeping `metadata_missing` forever.
            if !merge_flow_stub(
                tx,
                &row.flow_id,
                &row.data,
                &row.service_id,
                row.at,
                &row.client,
            )? {
                tx.execute("INSERT INTO traffic_flows_zstd(id,service_id,occurred_ms,client_ip,data) VALUES(?1,?2,?3,?4,hydra_zstd(?5)) ON CONFLICT(id) DO NOTHING",params![row.flow_id,row.service_id,row.at,row.client,row.data])?;
            }
        }
        "flow_closed" => {
            tx.execute(
                "UPDATE traffic_flows SET data=json_set(data,'$.closed',json(?2)) WHERE id=?1",
                params![row.flow_id, row.data],
            )?;
            stamp_closed_ms(tx, &row.flow_id, row.at)?;
        }
        "message" => {
            let inserted = tx.execute("INSERT INTO traffic_messages_zstd(id,flow_id,service_id,occurred_ms,data) VALUES(?1,?2,?3,?4,hydra_zstd(?5)) ON CONFLICT(id) DO NOTHING",params![row.message_id,row.flow_id,row.service_id,row.at,row.data])?;
            if inserted == 0 {
                return Ok(None);
            }
            data["stream_sequence"] = tx.last_insert_rowid().into();
            // Task 14: eager flag marking for new traffic.
            mark_flow_if_pattern_matches(tx, pattern, &row.flow_id, &row.service_id, &data)?;
        }
        _ => {}
    }
    // SSE contains parsed fields, never raw sample content.
    Ok(Some(data))
}

/// Upsert one projected capture message as the latest revision of its row.
/// Refusals (quota, favourites budget, oversize) push an explicit loss row so
/// the committed cursor never silently skips spool records.
fn ingest_capture(
    tx: &Transaction<'_>,
    capture: &ProjectedCapture,
    result: &mut IngestResult,
    pattern: Option<&Regex>,
    losses: &mut Vec<LossRow>,
) -> anyhow::Result<Option<Value>> {
    let row = &capture.row;
    let flow_id = text(row, "flow_id")?;
    let service_id = text(row, "service_id")?;
    // Admission control, before anything is written. A service whose remaining
    // rows are protected cannot free bytes, so its *new* capture is refused here
    // rather than growing the ceiling by one batch per ingest forever. The event
    // is counted and the durable cursor still advances; other services and the
    // flow's protected rows are untouched.
    let size = serde_json::to_vec(row).map_or(0, |bytes| bytes.len());
    if quota_exhausted(tx, service_id)? {
        result.refused += 1;
        losses.push(LossRow {
            service_id: service_id.to_owned(),
            epoch: String::new(),
            reason: "quota_refused".into(),
            first_seq: capture.row["capture_sequence"].as_u64().unwrap_or(0),
            last_seq: capture.row["capture_sequence"].as_u64().unwrap_or(0),
            count: 1,
            bytes_rejected: size as u64,
        });
        return Ok(None);
    }
    if let Some(state) = pinned(tx, flow_id)?
        && pin_exceeded(state, size, true)
    {
        // The favourites budget protects one flow's decoded copy; capture data
        // for it is refused and reported, never silently kept.
        result.rejected += 1;
        losses.push(LossRow {
            service_id: service_id.to_owned(),
            epoch: String::new(),
            reason: "favourites_budget".into(),
            first_seq: capture.row["capture_sequence"].as_u64().unwrap_or(0),
            last_seq: capture.row["capture_sequence"].as_u64().unwrap_or(0),
            count: 1,
            bytes_rejected: size as u64,
        });
        return pinned_incomplete(tx, flow_id, service_id);
    }
    let revision = row["revision"].as_u64().unwrap_or(0);
    // `encode_capture_row` is the last measurement before SQL, so this arm is a
    // defensive net rather than the expected path: a row the encoder still
    // refuses is this row's own defect and must never fail the batch (which, on
    // the durable path, would stop the cursor and wedge replay).
    let outcome = match upsert_capture(tx, capture, revision) {
        Ok(outcome) => outcome,
        Err(error) if is_encoder_oversize_any(&error) => {
            result.rejected += 1;
            tracing::debug!(%error, "capture row refused by the encoder; counted as poison");
            losses.push(LossRow {
                service_id: service_id.to_owned(),
                epoch: String::new(),
                reason: "poison_row".into(),
                first_seq: capture.row["capture_sequence"].as_u64().unwrap_or(0),
                last_seq: capture.row["capture_sequence"].as_u64().unwrap_or(0),
                count: 1,
                bytes_rejected: size as u64,
            });
            return Ok(None);
        }
        Err(error) => return Err(error),
    };
    match outcome {
        UpsertOutcome::Inserted(_) | UpsertOutcome::Updated(_) => result.accepted += 1,
        UpsertOutcome::Duplicate => result.duplicates += 1,
        UpsertOutcome::Stale => result.stale += 1,
    }
    // Only a committed insert/update is published. A duplicate or stale revision
    // must never re-emit a frame the UI already has (or one that is older).
    if matches!(outcome, UpsertOutcome::Duplicate | UpsertOutcome::Stale) {
        return Ok(None);
    }
    // Task 14: eager flag marking for new traffic (original bytes via
    // `preview_hex`, else the stored text).
    mark_flow_if_pattern_matches(tx, pattern, flow_id, service_id, row)?;
    Ok(Some(capture_frame(row, outcome)?))
}

/// Build the live frame for one committed capture revision.
///
/// The first revision of a message and every terminal revision are published as
/// `kind: "message"` with the complete projected row (including `body_ref`), so a
/// client can create the conversation entry and show raw bytes even when the
/// parser has not finished. Only later milestones are bounded
/// `kind: "message_update"` frames carrying merge inputs (design §11.3) — never
/// raw bytes.
fn capture_frame(row: &Value, outcome: UpsertOutcome) -> anyhow::Result<Value> {
    let terminal = capture_is_terminal(row["parse_state"].as_str().unwrap_or(""));
    // The *first* revision of a message is published as a complete row, not an
    // update. A client that has never seen this `message_id` has no row to merge
    // into, so an update-only first frame would leave the message invisible until
    // a refetch. Every later milestone is a bounded update on top of it.
    let initial = matches!(outcome, UpsertOutcome::Inserted(_));
    let mut frame = serde_json::Map::new();
    if let UpsertOutcome::Inserted(seq) | UpsertOutcome::Updated(seq) = outcome {
        frame.insert("stream_sequence".into(), seq.into());
    }
    for key in [
        "event_id",
        "flow_id",
        "service_id",
        "occurred_ms",
        "occurred_at",
        "message_id",
        "direction",
        "revision",
        "producer_state",
        "producer_revision",
        "parse_state",
    ] {
        if let Some(value) = row.get(key) {
            frame.insert(key.to_owned(), value.clone());
        }
    }
    if terminal || initial {
        // The authoritative row, same shape as a decoded message row. An initial
        // non-terminal revision carries the same metadata (including `body_ref`)
        // so the raw bytes are visible while the parser is still working.
        frame.insert("kind".into(), "message".into());
        for key in [
            "protocol_id",
            "message_type",
            "fields",
            "headers",
            "trailers",
            "preview",
            "preview_mode",
            "preview_offset",
            "preview_truncated",
            "headers_truncated",
            "trailers_truncated",
            "fields_truncated",
            "generation",
            "prefix_len",
            "durable_prefix",
            "wire_bytes",
            "entity_bytes",
            "parsed_through",
            "reparse_count",
            "bytes_reparsed",
            "body_bytes_seen",
            "has_body_length",
            "body_length",
            "entire_parse",
            "entire_parse_supported",
            "content_decoded",
            "amplification",
            "retention_state",
            "capture_incomplete",
            "terminal_unknown",
            "reason",
            "opaque_offset",
            "body_ref",
            "terminal_event_id",
            "inferred_state",
            "inferred_reason",
            "inferred_at_ms",
        ] {
            if let Some(value) = row.get(key) {
                frame.insert(key.to_owned(), value.clone());
            }
        }
    } else {
        // Milestone update: exactly the additive `message_update` payload.
        frame.insert("kind".into(), "message_update".into());
        frame.insert("state".into(), row["parse_state"].clone());
        // The capture generation is the store's prefix generation, which is what
        // the body route guards on. It must travel in its own field: the WS
        // envelope's `generation` is the session/subscription counter and the two
        // are unrelated numbers.
        frame.insert("capture_generation".into(), row["generation"].clone());
        for key in [
            "prefix_len",
            "body_bytes_seen",
            "has_body_length",
            "body_length",
            "preview_mode",
            "preview",
            "preview_offset",
            "preview_truncated",
            "entire_parse",
        ] {
            if let Some(value) = row.get(key) {
                frame.insert(key.to_owned(), value.clone());
            }
        }
    }
    Ok(Value::Object(frame))
}

#[cfg(test)]
mod probe_frame_tests {
    use super::*;
    use crate::modules::traffic::ingest::probe_trace::{IngestTrace, Stage};

    #[test]
    fn actual_published_capture_frame_retains_probe_identity_and_terminal_fact() {
        let trace = IngestTrace::with_path("/p/zzprobe");
        let row = json!({
            "flow_id": "probe-flow", "message_id": "probe-flow:1:0",
            "direction": 1, "ordinal": 0, "generation": 128,
            "revision": 3, "terminal": true, "parse_state": "final",
            "fields": {"http.path": {"type": "string", "value": "/p/zzprobe123/fixed"}}
        });
        let published = capture_frame(&row, UpsertOutcome::Inserted(1)).unwrap();
        assert!(trace.mark_rows_at(&[published], Stage::CommitEnd, 1, Some(0)));
        let summary = trace.flush().unwrap();
        assert!(summary.contains("flow=probe-flow dir=1 ord=0"));
        assert!(summary.contains("gen128rev3t1"));
    }
}

/// True when a bounded maintenance pass could not free this service's budget.
///
/// The flag is cleared by the next pass that fits, so a service resumes as soon
/// as space is freed (for example a favourite being unpinned).
fn quota_exhausted(tx: &Transaction<'_>, service_id: &str) -> rusqlite::Result<bool> {
    tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM traffic_quota_state WHERE service_id=?1 AND exhausted=1)",
        [service_id],
        |row| row.get(0),
    )
}

/// Favourite pin state `(decoded bytes, message count)`, when the flow is pinned.
fn pinned(tx: &Transaction<'_>, flow: &str) -> rusqlite::Result<Option<(i64, i64)>> {
    let pinned: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM traffic_favorites WHERE flow_id=?1)",
        [flow],
        |r| r.get(0),
    )?;
    if !pinned {
        return Ok(None);
    }
    Ok(Some(tx.query_row(
        "SELECT bytes,message_count FROM traffic_favorites WHERE flow_id=?1",
        [flow],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?))
}

fn pin_exceeded((bytes, count): (i64, i64), size: usize, message: bool) -> bool {
    bytes + size as i64 * 2 > 900_000 || (message && count >= 128)
}

/// Mark a pinned flow's decoded copy incomplete and publish the change once.
fn pinned_incomplete(
    tx: &Transaction<'_>,
    flow: &str,
    service: &str,
) -> anyhow::Result<Option<Value>> {
    let changed = tx.execute(
        "UPDATE traffic_favorites SET decoded_incomplete=1 WHERE flow_id=?1 AND decoded_incomplete=0",
        [flow],
    )?;
    if changed == 0 {
        return Ok(None);
    }
    let raw: String = tx.query_row(
        "SELECT raw_history_state FROM traffic_favorites WHERE flow_id=?1",
        [flow],
        |r| r.get(0),
    )?;
    Ok(Some(json!({
        "kind": "favorite_changed",
        "flow_id": flow,
        "service_id": service,
        "favorite": true,
        "raw_history_state": raw,
        "decoded_incomplete": true,
    })))
}

/// Replace a `metadata_missing` capture stub with real flow metadata.
fn merge_flow_stub(
    tx: &Transaction<'_>,
    flow: &str,
    data: &str,
    service: &str,
    at: i64,
    client: &str,
) -> anyhow::Result<bool> {
    let existing: Option<String> = tx
        .query_row(
            "SELECT hydra_text(data) FROM traffic_flows_zstd WHERE id=?1 AND COALESCE(json_extract(hydra_text(data),'$.metadata_missing'),0)=1",
            [flow],
            |r| r.get(0),
        )
        .optional()?;
    let Some(existing) = existing else {
        return Ok(false);
    };
    let mut merged: Value = serde_json::from_str(&existing)?;
    let real: Value = serde_json::from_str(data)?;
    if let (Some(target), Some(source)) = (merged.as_object_mut(), real.as_object()) {
        for (key, value) in source {
            target.insert(key.clone(), value.clone());
        }
        target.remove("metadata_missing");
        target.remove("synthetic");
    }
    tx.execute(
        "UPDATE traffic_flows_zstd SET service_id=?2,occurred_ms=?3,client_ip=?4,data=hydra_zstd(?5) WHERE id=?1",
        params![flow, service, at, client, serde_json::to_string(&merged)?],
    )?;
    Ok(true)
}

/// `SQLITE_CONSTRAINT_CHECK`: the row itself is invalid, not a duplicate.
pub(super) const SQLITE_CONSTRAINT_CHECK: i32 = 275;

/// The scalar-function error `hydra_zstd` raises for input above its cap.
///
/// This is deterministic on the row's own bytes, so it is a per-row defect and
/// never a reason to fail a batch. Matched by message text so an unrelated user
/// function error is still propagated.
fn is_encoder_oversize(error: &rusqlite::Error) -> bool {
    match error {
        rusqlite::Error::UserFunctionError(inner) => {
            inner.to_string()
                == format!(
                    "decoded record exceeds {} bytes",
                    hydra_compression::RECORD_MAX_BYTES
                )
        }
        _ => false,
    }
}

/// True when an `anyhow` error wraps the encoder's oversize refusal.
fn is_encoder_oversize_any(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<rusqlite::Error>()
        .is_some_and(is_encoder_oversize)
}

pub(super) fn is_constraint_check(error: &rusqlite::Error) -> bool {
    matches!(
        error,
        rusqlite::Error::SqliteFailure(failure, _)
            if failure.extended_code == SQLITE_CONSTRAINT_CHECK
    )
}

fn text<'a>(row: &'a Value, key: &str) -> anyhow::Result<&'a str> {
    row.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow::anyhow!("capture row is missing {key}"))
}

/// Outcome of one latest-revision message upsert.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UpsertOutcome {
    /// First stored revision, with the sequence used for retained history.
    Inserted(i64),
    /// Replacement revision, retaining the original sequence.
    Updated(i64),
    /// An older revision arrived after a newer one; nothing was written.
    Stale,
    /// The same revision was already stored; an idempotent no-op.
    Duplicate,
}

fn capture_is_terminal(state: &str) -> bool {
    matches!(state, "final" | "aborted" | "opaque" | "incomplete")
}

/// Store one capture message as the single latest-revision row for its id.
///
/// Milestones replace the row in place, so ingest work is O(1) per message and
/// never appends one `traffic_events` row per update. Only the transition to a
/// producer terminal writes one bounded lifecycle row.
pub fn upsert_capture(
    tx: &Transaction<'_>,
    capture: &ProjectedCapture,
    revision: u64,
) -> anyhow::Result<UpsertOutcome> {
    let row = &capture.row;
    let message_id = text(row, "message_id")?;
    let flow_id = text(row, "flow_id")?;
    let service_id = text(row, "service_id")?;
    let state = text(row, "parse_state")?;
    let occurred_ms = row["occurred_ms"].as_i64().unwrap_or(0);
    anyhow::ensure!(
        row["revision"].as_u64() == Some(revision),
        "capture revision disagrees with its row"
    );
    let existing: Option<(i64, String)> = tx
        .query_row(
            "SELECT seq,hydra_text(data) FROM traffic_messages_zstd WHERE id=?1",
            [message_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let terminal = capture_is_terminal(state);
    // A terminal marker is keyed by the message, so it is written on every
    // authoritative terminal and updated in place: it always matches the row.
    let marker_id = terminal.then(|| terminal_event_id(message_id));
    let outcome = match existing {
        None => {
            let mut stored = row.clone();
            if let (Some(object), Some(marker)) = (stored.as_object_mut(), marker_id.as_ref()) {
                object.insert("terminal_event_id".into(), marker.as_str().into());
            }
            // LAST measurement before SQL: this row carries every stored field,
            // including the terminal marker id added just above.
            let stored = encode_capture_row(stored)?;
            let changed = tx.execute("INSERT INTO traffic_messages_zstd(id,flow_id,service_id,occurred_ms,data) VALUES(?1,?2,?3,?4,hydra_zstd(?5)) ON CONFLICT(id) DO NOTHING",params![message_id,flow_id,service_id,occurred_ms,stored])?;
            if changed == 0 {
                return Ok(UpsertOutcome::Duplicate);
            }
            // Read before writing the flow stub or terminal event changes last_insert_rowid.
            UpsertOutcome::Inserted(tx.last_insert_rowid())
        }
        Some((seq, data)) => {
            let previous: Value = serde_json::from_str(&data)?;
            let stored = previous["revision"].as_u64().unwrap_or(0);
            if revision < stored {
                return Ok(UpsertOutcome::Stale);
            }
            if revision == stored {
                // An authoritative terminal at the same revision must *apply* the
                // producer state, not merely clear the overlay (design §8.2). The
                // incoming terminal row wins; only the first-observation time is
                // preserved. Idempotent: an identical terminal re-delivery is a
                // no-op rather than a repeated rewrite and frame.
                let state_changed = previous["parse_state"].as_str() != Some(state)
                    || previous["reason"].as_str() != row["reason"].as_str();
                if terminal && (has_overlay(&previous) || state_changed) {
                    let mut merged = row.clone();
                    if let Some(object) = merged.as_object_mut() {
                        for key in ["occurred_ms", "occurred_at"] {
                            if let Some(value) = previous.get(key) {
                                object.insert(key.to_owned(), value.clone());
                            }
                        }
                        // A real terminal is authoritative: the overlay is gone.
                        for key in ["inferred_state", "inferred_reason", "inferred_at_ms"] {
                            object.insert(key.to_owned(), Value::Null);
                        }
                        object.insert(
                            "terminal_event_id".into(),
                            marker_id.clone().unwrap_or_default().into(),
                        );
                    }
                    let merged = encode_capture_row(merged)?;
                    tx.execute(
                        "UPDATE traffic_messages_zstd SET data=hydra_zstd(?2) WHERE id=?1",
                        params![message_id, merged],
                    )?;
                    // The marker is written from the committed row, so it records
                    // the terminal state rather than the superseded milestone.
                    let committed: String = tx.query_row(
                        "SELECT hydra_text(data) FROM traffic_messages_zstd WHERE id=?1",
                        [message_id],
                        |r| r.get(0),
                    )?;
                    let committed: Value = serde_json::from_str(&committed)?;
                    write_terminal_event(tx, &committed)?;
                    return Ok(UpsertOutcome::Updated(seq));
                }
                return Ok(UpsertOutcome::Duplicate);
            }
            let mut merged = row.clone();
            if let Some(object) = merged.as_object_mut() {
                // The first observation keeps its ingestion order and time.
                for key in ["occurred_ms", "occurred_at"] {
                    if let Some(value) = previous.get(key) {
                        object.insert(key.to_owned(), value.clone());
                    }
                }
                // A producer milestone never clears an inferred overlay; a real
                // terminal is authoritative and does (design §8.2).
                if !terminal {
                    for key in ["inferred_state", "inferred_reason", "inferred_at_ms"] {
                        if let Some(value) = previous.get(key) {
                            object.insert(key.to_owned(), value.clone());
                        }
                    }
                }
                // A stable marker id so retention and the loss ledger can name
                // the one lifecycle row for this message.
                let marker = marker_id.clone().or_else(|| {
                    previous
                        .get("terminal_event_id")
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                });
                if let Some(marker) = marker {
                    object.insert("terminal_event_id".into(), marker.into());
                }
            }
            let merged = encode_capture_row(merged)?;
            let changed = tx.execute(
                "UPDATE traffic_messages_zstd SET flow_id=?2,service_id=?3,data=hydra_zstd(?4) WHERE id=?1 AND COALESCE(json_extract(hydra_text(data),'$.revision'),0) < ?5",
                params![message_id, flow_id, service_id, merged, revision as i64],
            )?;
            if changed == 0 {
                return Ok(UpsertOutcome::Stale);
            }
            UpsertOutcome::Updated(seq)
        }
    };
    ensure_flow_stub(tx, row)?;
    if terminal {
        // Re-read the committed row so the marker describes what is stored, not
        // the incoming revision that a concurrent guard may have rejected.
        let committed: String = tx.query_row(
            "SELECT hydra_text(data) FROM traffic_messages_zstd WHERE id=?1",
            [message_id],
            |r| r.get(0),
        )?;
        let committed: Value = serde_json::from_str(&committed)?;
        write_terminal_event(tx, &committed)?;
    }
    Ok(outcome)
}

/// True when a stored row carries a non-null inferred overlay.
fn has_overlay(row: &Value) -> bool {
    ["inferred_state", "inferred_reason"]
        .iter()
        .any(|key| row.get(*key).is_some_and(|value| !value.is_null()))
}

/// The one final encode step for a stored capture row.
///
/// Every metadata field a capture row will carry (`occurred_at`, the spool
/// stamp, `terminal_event_id`, an inferred overlay, the truncated flags) must be
/// set *before* this call. It re-measures the exact text handed to `hydra_zstd`,
/// so no caller can add a field after the last fit and push the row past the
/// encoder's 65,536-byte input cap — the shape that used to fail a commit and
/// wedge replay for every service.
///
/// Overflow truncates supplemental content; only an identity-only row can still
/// be too large, and that is reported as a typed error so the caller counts a
/// per-row rejection instead of failing the batch.
fn encode_capture_row(mut row: Value) -> anyhow::Result<String> {
    let mut truncation = super::ingest::TruncationFlags {
        preview: row["preview_truncated"].as_bool().unwrap_or(false),
        trailers: row["trailers_truncated"].as_bool().unwrap_or(false),
        headers: row["headers_truncated"].as_bool().unwrap_or(false),
        fields: row["fields_truncated"].as_bool().unwrap_or(false),
        inspection: row["inspection_hits_truncated"].as_bool().unwrap_or(false),
    };
    if super::ingest::projection::refit(&mut row, &mut truncation).is_err() {
        // Unreachable for a projected row (identities are capped at 128 bytes).
        // Strip all content and try once more rather than failing a batch.
        if let Some(object) = row.as_object_mut() {
            object.insert("preview".into(), String::new().into());
            object.insert("headers".into(), Value::Array(Vec::new()));
            object.insert("trailers".into(), Value::Array(Vec::new()));
            object.insert("fields".into(), Value::Object(serde_json::Map::new()));
        }
        truncation = super::ingest::TruncationFlags {
            preview: true,
            trailers: true,
            headers: true,
            fields: true,
            inspection: true,
        };
        super::ingest::projection::refit(&mut row, &mut truncation)
            .map_err(|error| anyhow::anyhow!("capture row cannot be stored: {error}"))?;
    }
    // The stored flags must describe the stored row, including the fallback.
    if let Some(object) = row.as_object_mut() {
        object.insert("preview_truncated".into(), truncation.preview.into());
        object.insert("trailers_truncated".into(), truncation.trailers.into());
        object.insert("headers_truncated".into(), truncation.headers.into());
        object.insert("fields_truncated".into(), truncation.fields.into());
    }
    let text = serde_json::to_string(&row)?;
    anyhow::ensure!(
        text.len() <= super::ingest::projection::MAX_ROW_BYTES,
        "capture row exceeds the encoder cap after encoding"
    );
    Ok(text)
}

/// A capture message can arrive before its `flow_opened`. Create an explicit,
/// endpoint-free placeholder so the message is never invisible, and never
/// invent a client or upstream that was not observed.
fn ensure_flow_stub(tx: &Transaction<'_>, row: &Value) -> anyhow::Result<()> {
    let flow_id = text(row, "flow_id")?;
    let exists: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM traffic_flows_zstd WHERE id=?1)",
        [flow_id],
        |r| r.get(0),
    )?;
    if exists {
        return Ok(());
    }
    let data = json!({
        "flow_id": row["flow_id"],
        "service_id": row["service_id"],
        "occurred_ms": row["occurred_ms"],
        "occurred_at": row["occurred_at"],
        "synthetic": true,
        "metadata_missing": true,
        "decoded_incomplete": false,
    });
    tx.execute("INSERT INTO traffic_flows_zstd(id,service_id,occurred_ms,client_ip,data) VALUES(?1,?2,?3,'',hydra_zstd(?4)) ON CONFLICT(id) DO NOTHING",params![flow_id,text(row,"service_id")?,row["occurred_ms"].as_i64().unwrap_or(0),serde_json::to_string(&data)?])?;
    Ok(())
}

/// Stable `event_id` of the one lifecycle row for a message.
///
/// Keying the marker by the message (not by the producer event that happened to
/// be the first terminal) keeps it singular, addressable and coherent when a
/// later, higher-revision terminal supersedes it.
pub fn terminal_event_id(message_id: &str) -> String {
    format!("capture_terminal:{message_id}")
}

/// Upsert the one bounded lifecycle row for a message terminal.
///
/// The marker follows the authoritative terminal: a later revision replaces the
/// state and reason in place, guarded by the same revision predicate as the
/// message row, so it can never lag behind or be orphaned by a re-key.
fn write_terminal_event(tx: &Transaction<'_>, row: &Value) -> anyhow::Result<()> {
    let message_id = text(row, "message_id")?;
    let event_id = terminal_event_id(message_id);
    let revision = row["revision"].as_i64().unwrap_or(0);
    let data = json!({
        "event_id": event_id,
        "flow_id": row["flow_id"],
        "service_id": row["service_id"],
        "occurred_ms": row["occurred_ms"],
        "kind": "capture_terminal",
        "message_id": message_id,
        "parse_state": row["parse_state"],
        "revision": revision,
        "reason": row["reason"],
        "terminal_unknown": row["terminal_unknown"],
        "prefix_len": row["prefix_len"],
        "durable_prefix": row["durable_prefix"],
        "entire_parse": row["entire_parse"],
    });
    let text = serde_json::to_string(&data)?;
    // Insert once, then replace in place while the stored revision is older.
    let updated = tx.execute(
        "UPDATE traffic_events_zstd SET flow_id=?2,service_id=?3,data=hydra_zstd(?4) WHERE event_id=?1 AND COALESCE(json_extract(hydra_text(data),'$.revision'),0) < ?5",
        params![event_id, text_value(row, "flow_id")?, text_value(row, "service_id")?, text, revision],
    )?;
    if updated > 0 {
        return Ok(());
    }
    let present: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM traffic_events_zstd WHERE event_id=?1)",
        [&event_id],
        |r| r.get(0),
    )?;
    if present {
        // A same-or-newer marker is already authoritative; nothing to do.
        return Ok(());
    }
    match tx.execute("INSERT INTO traffic_events_zstd(event_id,flow_id,kind,service_id,data) VALUES(?1,?2,'capture_terminal',?3,hydra_zstd(?4)) ON CONFLICT(event_id) DO NOTHING",params![event_id,text_value(row,"flow_id")?,text_value(row,"service_id")?,text]) {
        Ok(_) => Ok(()),
        // A CHECK violation here is a defect in this marker, never a duplicate:
        // report it so it is counted rather than silently dropped.
        Err(error) if is_constraint_check(&error) => Err(anyhow::anyhow!(
            "capture_terminal marker for {message_id} violates a constraint"
        )),
        Err(error) => Err(error.into()),
    }
}

fn text_value(row: &Value, key: &str) -> anyhow::Result<String> {
    Ok(text(row, key)?.to_owned())
}

/// One bounded loss/gap disposition for the durable capture path.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LossRow {
    pub service_id: String,
    pub epoch: String,
    pub reason: String,
    pub first_seq: u64,
    pub last_seq: u64,
    pub count: u64,
    pub bytes_rejected: u64,
}

/// One durable spool batch: contiguous, already-ordered events plus the loss
/// dispositions the reader proved for the same range.
#[derive(Clone, Debug)]
pub struct DurableBatch {
    /// Source data plane that produced this batch. The default installation is
    /// proxy-backed; a Guard batch names `guard`. This is the *source*, kept
    /// separate from the byte stream's epoch and from any verdict.
    pub source: CaptureSource,
    /// Spool epoch these sequences belong to. Empty is rejected.
    pub epoch: String,
    /// Every sequence in `[after_sequence + 1 ..= through_sequence]` is either
    /// present in `events` or covered by a `losses` entry.
    pub through_sequence: u64,
    /// Events in ascending sequence order; each carries `capture_sequence`.
    pub events: Vec<proto::Event>,
    pub losses: Vec<LossRow>,
}

/// Stable identity of the data plane that produced a durable batch.
///
/// `instance_id` and `epoch` are the producer's own identity, so two concurrent
/// producers never cross-attribute rows or advance each other's cursor. `Proxy`
/// survives only as the historical row kind: its plane is gone, its rows are
/// inert history, and new batches are always Guard-sourced.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaptureSource {
    pub kind: CaptureSourceKind,
    /// Producer process instance id, empty if the producer does not send one.
    pub instance_id: String,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CaptureSourceKind {
    /// Historical rows from the removed proxy plane; never produced again.
    #[default]
    Proxy,
    Guard,
}

impl CaptureSourceKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Proxy => "proxy",
            Self::Guard => "guard",
        }
    }
}

impl CaptureSource {
    /// A historical proxy source. Only test fixtures and row parsing use it.
    pub fn proxy() -> Self {
        Self {
            kind: CaptureSourceKind::Proxy,
            instance_id: String::new(),
        }
    }

    pub fn guard(instance_id: impl Into<String>) -> Self {
        Self {
            kind: CaptureSourceKind::Guard,
            instance_id: instance_id.into(),
        }
    }

    pub fn as_str(&self) -> &'static str {
        self.kind.as_str()
    }
}

/// What one durable commit actually wrote.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DurableOutcome {
    pub accepted: usize,
    pub duplicates: usize,
    pub rejected: usize,
    pub stale: usize,
    pub losses: usize,
    /// Rows dropped because an eviction floor or ordinal watermark proves they
    /// were already evicted in this epoch. Never re-inserted, never a gap.
    pub late_after_floor: usize,
    /// Cursor committed in the same transaction as the rows above.
    pub committed_sequence: u64,
}

impl Traffic {
    /// The epoch Core last committed against for one source backend.
    ///
    /// Each producer keeps its own durable cursor, so resuming the Guard
    /// consumer never adopts the removed Proxy plane's epoch.
    pub async fn capture_epoch_for(
        &self,
        kind: CaptureSourceKind,
    ) -> anyhow::Result<Option<String>> {
        self.auth
            .db
            .run(move |db| {
                Ok(db
                    .query_row(
                        "SELECT a.spool_epoch_id FROM capture_ack a \
                         LEFT JOIN capture_source s ON s.epoch=a.spool_epoch_id \
                         WHERE COALESCE(s.backend_kind,'proxy')=?1 \
                         ORDER BY a.updated_ms DESC, a.rowid DESC LIMIT 1",
                        [kind.as_str()],
                        |row| row.get::<_, String>(0),
                    )
                    .optional()?)
            })
            .await
    }

    /// The durable cursor Core committed for `epoch`, if any.
    pub async fn capture_cursor(&self, epoch: String) -> anyhow::Result<Option<u64>> {
        anyhow::ensure!(!epoch.is_empty() && epoch.len() <= 128, "invalid epoch");
        self.auth
            .db
            .run(move |db| {
                Ok(db
                    .query_row(
                        "SELECT last_committed_sequence FROM capture_ack WHERE spool_epoch_id=?1",
                        [epoch],
                        |row| row.get::<_, i64>(0),
                    )
                    .optional()?
                    .map(|sequence| sequence.max(0) as u64))
            })
            .await
    }

    /// Commit one durable batch **and** its cursor in a single transaction.
    ///
    /// The caller may ACK `through_sequence` only after this returns `Ok`: the
    /// rows, the poison/gap aggregates and `capture_ack` all become durable in
    /// the same `COMMIT`, so an ACK can never outrun the data it covers.
    /// The capture-consumer probe owned by this `Traffic`.
    pub(crate) fn consumer_probe(
        &self,
    ) -> &crate::modules::traffic::ingest::consumer_probe::ConsumerProbe {
        &self.consumer_probe
    }

    /// Install the probe once. A second install is refused (returns `false`) rather
    /// than replacing a live probe or panicking: `spawn_capture_consumer` builds a
    /// fresh consumer after every session ends, and a debug assertion there would
    /// turn a normal reconnect into a crash.
    pub(crate) fn install_consumer_probe(
        &mut self,
        probe: crate::modules::traffic::ingest::consumer_probe::ConsumerProbe,
    ) -> bool {
        if self.consumer_probe.enabled() {
            return false;
        }
        self.consumer_probe = probe;
        true
    }

    pub async fn commit_durable(&self, batch: DurableBatch) -> anyhow::Result<DurableOutcome> {
        anyhow::ensure!(!batch.epoch.is_empty(), "durable batch needs an epoch");
        anyhow::ensure!(batch.epoch.len() <= 128, "invalid epoch");
        anyhow::ensure!(batch.events.len() <= 256, "batch exceeds 256 events");
        let DurableBatch {
            source,
            epoch,
            through_sequence,
            events,
            losses,
        } = batch;
        // Tracing keeps its own copy of the exact epoch: `epoch` moves into the
        // transaction closure below, and a row's group must be selected by the
        // epoch this commit actually wrote, never by a later writer state.
        let probe_epoch = epoch.clone();
        // Opt-in probe trace: a process-wide singleton, so the epoch spans the whole
        // run and nothing is constructed, read from the environment or allocated here
        // unless tracing is on. `mark_rows` selects the probe row out of the batch by
        // its request path, never "the first flow id".
        let probe = super::ingest::probe_trace::IngestTrace::global();
        let tracing = probe.enabled();
        // The receive/queue group is keyed by the spool sequence range. Capture
        // the range before `events` is consumed; the prepare-begin instant is a
        // real timestamp attached to the published row afterwards.
        let batch_first = if tracing {
            events
                .iter()
                .map(|event| event.capture_sequence)
                .filter(|sequence| *sequence > 0)
                .min()
                .unwrap_or(0)
        } else {
            0
        };
        let batch_last = if tracing {
            events
                .iter()
                .map(|event| event.capture_sequence)
                .filter(|sequence| *sequence > 0)
                .max()
                .unwrap_or(0)
        } else {
            0
        };
        if batch_first > 0
            && let Some(us) = probe.now_us()
        {
            probe.note_prepare_begin(&probe_epoch, batch_first, batch_last, us);
        }
        // r12 wall-clock accounting. Production `commit_durable` callers are only
        // the capture consumer (`capture.rs` epoch reset and chunk commit); every
        // other caller is a test, and `Traffic::ingest` uses its own transaction,
        // so these marks describe the consumer and nothing else.
        self.consumer_probe()
            .phase(crate::modules::traffic::ingest::consumer_probe::Phase::Prepare);
        // Validate and project before the transaction: one poison event is
        // counted and dropped, never a whole batch.
        let mut prepared = Vec::with_capacity(events.len());
        let mut rejected = 0usize;
        let mut highest = 0u64;
        let mut core_losses: Vec<LossRow> = Vec::new();
        for event in events {
            let sequence = event.capture_sequence;
            if sequence == 0 {
                // A live-only event carries no durable position and must never
                // advance the cursor.
                rejected += 1;
                continue;
            }
            anyhow::ensure!(sequence <= through_sequence, "sequence beyond batch");
            highest = highest.max(sequence);
            match super::ingest::prepare(event, Some((sequence, &epoch))) {
                Ok(item) => prepared.push(item),
                Err(error) => {
                    rejected += 1;
                    core_losses.push(LossRow {
                        service_id: "unknown".into(),
                        epoch: String::new(),
                        reason: "poison_row".into(),
                        first_seq: sequence,
                        last_seq: sequence,
                        count: 1,
                        bytes_rejected: 0,
                    });
                    tracing::debug!(%error, sequence, "durable event rejected as poison");
                }
            }
        }
        // Batch start, taken before the transaction. No identity is needed yet: it is a
        // real timestamp that is later attached to whichever row actually published,
        // which is what keeps Begin valid when the accepted revision differs from the
        // prepared one. Off when tracing is disabled.
        let batch_start_us = if tracing {
            probe.batch_start_us()
        } else {
            None
        };
        // The committed chunk's spool range. It can be narrower than the
        // delivered range because live-only/poison events were rejected, so use
        // the prepared sequences, not the input ones. The same range selects the
        // receive/queue/prepare group for the rows this transaction publishes.
        let prepared_range = if tracing {
            let first = prepared
                .iter()
                .map(|item| item.sequence())
                .filter(|sequence| *sequence > 0)
                .min()
                .unwrap_or(0);
            let last = prepared
                .iter()
                .map(|item| item.sequence())
                .filter(|sequence| *sequence > 0)
                .max()
                .unwrap_or(0);
            (first > 0).then_some((first, last))
        } else {
            None
        };
        // Projection finished: close the chunk group opened above.
        if tracing && let (Some(us), Some((first, last))) = (batch_start_us, prepared_range) {
            probe.note_prepare_done(&probe_epoch, first, last, us);
        }
        let mut losses_for_write = losses.clone();
        self.consumer_probe()
            .phase(crate::modules::traffic::ingest::consumer_probe::Phase::Tx);
        // The configured highlight pattern drives eager flag marking (Task 14).
        let highlight = self.highlight();
        let (outcome, published) = self
            .auth
            .db
            .run(move |db| {
                let tx = db.transaction()?;
                let mut result = IngestResult {
                    rejected,
                    ..IngestResult::default()
                };
                let mut published = Vec::new();
                let mut late_after_floor = 0usize;
                for item in prepared {
                    // A replayed row that is provably inside an evicted range of
                    // this epoch must not be written back. The check uses only the
                    // trusted sequence/ordinal, never wall-clock time.
                    if let Some(resurrection) = item.resurrects(&tx, &epoch)? {
                        late_after_floor += 1;
                        tracing::debug!(
                            sequence = item.sequence(),
                            reason = resurrection.reason(),
                            "durable capture row already evicted; not resurrected"
                        );
                        continue;
                    }
                    let event = match item {
                        Prepared::Legacy(row) => {
                            ingest_legacy(&tx, row, &mut result, highlight.as_ref())?
                        }
                        Prepared::Capture(capture) => {
                            ingest_capture(
                                &tx,
                                &capture,
                                &mut result,
                                highlight.as_ref(),
                                &mut core_losses,
                            )?
                        }
                    };
                    if let Some(data) = event {
                        published.push(data);
                    }
                }
                // Maintenance runs in the same transaction as the rows it trims,
                // so the floor and the eviction are atomic. The limit is the
                // total stored size (compressed bytes).
                let limit = super::retention::storage_limit_i64();
                if let super::retention::QuotaDisposition::QuotaExhausted { service_id, .. } =
                    super::retention::enforce_bounded(&tx, limit, &epoch)?
                {
                    result.quota_exhausted = Some(service_id);
                }
                // Core-side refusals (quota, poison, favourites) are loss rows
                // in this transaction, so the committed cursor never skips
                // spool records without a durable disposition.
                for loss in &mut core_losses {
                    loss.epoch = epoch.clone();
                }
                losses_for_write.append(&mut core_losses);
                for loss in &losses_for_write {
                    write_loss(&tx, loss)?;
                }
                // The cursor commits with the rows it describes.
                tx.execute(
                    "INSERT INTO capture_ack(spool_epoch_id,last_committed_sequence,updated_ms) VALUES(?1,?2,?3) ON CONFLICT(spool_epoch_id) DO UPDATE SET last_committed_sequence=MAX(last_committed_sequence,excluded.last_committed_sequence),updated_ms=excluded.updated_ms",
                    params![epoch, through_sequence as i64, now_ms()],
                )?;
                // Source identity commits with the same epoch/cursor, so a later
                // query can never attribute a row to a backend the commit did not
                // name. A backfilled legacy epoch stays `proxy`.
                tx.execute(
                    "INSERT INTO capture_source(epoch,backend_kind,instance_id,first_seen_ms,last_seen_ms) \
                     VALUES(?1,?2,?3,?4,?4) ON CONFLICT(epoch) DO UPDATE SET \
                       last_seen_ms=excluded.last_seen_ms, \
                       instance_id=CASE WHEN excluded.instance_id<>'' THEN excluded.instance_id ELSE capture_source.instance_id END",
                    params![epoch, source.as_str(), source.instance_id, now_ms()],
                )?;
                tx.commit()?;
                Ok((
                    DurableOutcome {
                        accepted: result.accepted,
                        duplicates: result.duplicates,
                        rejected: result.rejected,
                        stale: result.stale,
                        losses: losses_for_write.len(),
                        late_after_floor,
                        committed_sequence: through_sequence,
                    },
                    published,
                ))
            })
            .await?;
        self.consumer_probe()
            .phase(crate::modules::traffic::ingest::consumer_probe::Phase::Index);
        if tracing {
            let accepted = outcome.accepted.min(u32::MAX as usize) as u32;
            // `published` holds exactly the rows this transaction accepted, so Begin is
            // seeded for the applied row rather than a prepared candidate.
            probe.mark_rows_at_range(
                &published,
                super::ingest::probe_trace::Stage::CommitEnd,
                accepted,
                batch_start_us,
                prepared_range,
                Some(probe_epoch.as_str()),
            );
        }
        // Keep the accepted rows when tracing, so `IndexReady` is attributed to the rows
        // that were actually handed to the fan-out — never to a rejected or duplicate
        // candidate that never reached it.
        let accepted_rows: Vec<serde_json::Value> = if tracing {
            published.clone()
        } else {
            Vec::new()
        };
        for event in published {
            let _ = self.events.send(event);
        }
        if tracing {
            probe.mark_rows_at_range(
                &accepted_rows,
                super::ingest::probe_trace::Stage::IndexReady,
                outcome.accepted.min(u32::MAX as usize) as u32,
                batch_start_us,
                prepared_range,
                Some(probe_epoch.as_str()),
            );
        }
        // No per-commit log line: the single flush happens once, at shutdown.
        Ok(outcome)
    }
}

/// Write one bounded loss/gap aggregate, merging into a neighbouring row for the
/// same service, epoch and reason so a hot loop cannot grow the ledger.
/// Stamp the indexed `closed_ms` column for one flow. The eviction candidate
/// query selects whole closed flows through this plain column instead of
/// decompressing every flow's JSON (`json_type(data,'$.closed')`), which ran
/// inside ingest transactions on the single writer.
pub(super) fn stamp_closed_ms(
    tx: &Transaction<'_>,
    flow_id: &str,
    at_ms: i64,
) -> anyhow::Result<()> {
    tx.execute(
        "UPDATE traffic_flows_zstd SET closed_ms=?2 WHERE id=?1",
        params![flow_id, at_ms],
    )?;
    Ok(())
}

pub(super) fn write_loss(tx: &Transaction<'_>, loss: &LossRow) -> anyhow::Result<()> {
    anyhow::ensure!(
        !loss.service_id.is_empty()
            && !loss.epoch.is_empty()
            && !loss.reason.is_empty()
            && loss.reason.len() <= 128
            && loss.service_id.len() <= 128,
        "invalid loss disposition"
    );
    anyhow::ensure!(
        loss.last_seq >= loss.first_seq,
        "invalid loss sequence range"
    );
    // Merge into the neighbouring row with saturation in Rust: SQLite raises
    // an error on `i64` overflow, so a huge u64 disposition must be clamped
    // before it reaches an existing aggregate.
    let existing: Option<(i64, i64)> = tx
        .query_row(
            "SELECT count,bytes_rejected FROM capture_loss WHERE service_id=?1 AND epoch=?2 AND reason=?3 AND first_seq=?4",
            params![
                loss.service_id,
                loss.epoch,
                loss.reason,
                saturating_i64(loss.first_seq)
            ],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let (count, bytes_rejected) = match existing {
        Some((count, bytes)) => (
            count.saturating_add(saturating_i64(loss.count)),
            bytes.saturating_add(saturating_i64(loss.bytes_rejected)),
        ),
        None => (
            saturating_i64(loss.count),
            saturating_i64(loss.bytes_rejected),
        ),
    };
    if existing.is_some() {
        tx.execute(
            "UPDATE capture_loss SET last_seq=MAX(last_seq,?5),count=?6,bytes_rejected=?7,updated_ms=?8 WHERE service_id=?1 AND epoch=?2 AND reason=?3 AND first_seq=?4",
            params![
                loss.service_id,
                loss.epoch,
                loss.reason,
                saturating_i64(loss.first_seq),
                saturating_i64(loss.last_seq),
                count,
                bytes_rejected,
                now_ms()
            ],
        )?;
    } else {
        tx.execute(
            "INSERT INTO capture_loss(service_id,epoch,reason,first_seq,last_seq,count,bytes_rejected,updated_ms) VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
            params![
                loss.service_id,
                loss.epoch,
                loss.reason,
                saturating_i64(loss.first_seq),
                saturating_i64(loss.last_seq),
                count,
                bytes_rejected,
                now_ms()
            ],
        )?;
    }
    Ok(())
}

/// Bounded loss-ledger conversion: a `u64` disposition saturates at `i64::MAX`
/// instead of wrapping negative under an `as i64` cast.
fn saturating_i64(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

/// Wall-clock receipt time in milliseconds, for cursor/loss bookkeeping only.
pub(super) fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis().min(i64::MAX as u128) as i64)
        .unwrap_or(0)
}

/// Per-row bounded matching input for flag-pattern marking (Task 14).
const FLAG_MATCH_INPUT_CAP: usize = 64 * 1024;

/// Mark one flow when a stored message's bytes match the configured flag
/// pattern (Task 14). Display and retention only: the mark never creates a row
/// in `flags`, `flag_events` or `submissions`, and it never auto-submits. The
/// mark is persisted, so it survives a restart. Matching is bounded: at most
/// [`FLAG_MATCH_INPUT_CAP`] bytes are examined per row, and only a *positive*
/// match is acted on — a truncated or partial row is never claimed as a
/// definitive negative. Returns true when a new mark was inserted.
pub(super) fn mark_flow_if_pattern_matches(
    conn: &rusqlite::Connection,
    pattern: Option<&Regex>,
    flow_id: &str,
    service_id: &str,
    data: &Value,
) -> anyhow::Result<bool> {
    let Some(pattern) = pattern else {
        return Ok(false);
    };
    if flow_id.is_empty() || flow_id.len() > 128 || service_id.is_empty() || service_id.len() > 128
    {
        return Ok(false);
    }
    let marked: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM traffic_flag_marks WHERE flow_id=?1)",
        [flow_id],
        |row| row.get(0),
    )?;
    if marked {
        return Ok(false);
    }
    if !row_matches_flag_pattern(pattern, data) {
        return Ok(false);
    }
    conn.execute(
        "INSERT INTO traffic_flag_marks(flow_id,service_id,marked_ms) VALUES(?1,?2,?3) ON CONFLICT(flow_id) DO NOTHING",
        params![flow_id, service_id, now_ms()],
    )?;
    Ok(true)
}

/// Match one stored message row against the configured pattern: the original
/// bytes (`preview_hex`) when present, else the stored text.
fn row_matches_flag_pattern(pattern: &Regex, data: &Value) -> bool {
    let mut haystack = String::new();
    if let Some(hex) = data.get("preview_hex").and_then(Value::as_str)
        && let Some(bytes) = bounded_hex(hex)
    {
        haystack.push_str(&String::from_utf8_lossy(&bytes));
        haystack.push('\n');
    }
    haystack.push_str(&super::text::search_text("message", data));
    if let Some(preview) = data.get("preview").and_then(Value::as_str) {
        haystack.push('\n');
        haystack.push_str(preview);
    }
    if haystack.is_empty() {
        return false;
    }
    let end = if haystack.len() <= FLAG_MATCH_INPUT_CAP {
        haystack.len()
    } else {
        let mut index = FLAG_MATCH_INPUT_CAP;
        while index > 0 && !haystack.is_char_boundary(index) {
            index -= 1;
        }
        index
    };
    pattern.is_match(&haystack[..end])
}

/// Bounded strict-pair hex decode for a stored `preview_hex` field.
fn bounded_hex(hex: &str) -> Option<Vec<u8>> {
    if hex.is_empty() || !hex.len().is_multiple_of(2) || hex.len() > 2 * FLAG_MATCH_INPUT_CAP {
        return None;
    }
    let bytes = hex.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let high = (*pair.first()? as char).to_digit(16)?;
        let low = (*pair.last()? as char).to_digit(16)?;
        out.push(((high << 4) | low) as u8);
    }
    Some(out)
}

/// How long an eviction tombstone stays useful.
const TOMBSTONE_TTL_MS: i64 = 24 * 60 * 60 * 1000;
/// Hard row cap per tombstone table; overflow prunes oldest, never unbounded.
const TOMBSTONE_CAP: i64 = 100_000;
/// Hard row cap for active-flow ordinal watermarks.
const WATERMARK_CAP: i64 = 100_000;

/// Why a replayed row must not be written back.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Resurrection {
    /// `capture_sequence <= capture_floor` for this epoch: the range was evicted.
    BelowFloor,
    /// A flow tombstone says the whole flow was evicted in this epoch.
    FlowEvicted,
    /// A message ordinal `<= flow_message_watermark` was trimmed from an active
    /// flow; the row is gone on purpose.
    OrdinalTrimmed,
}

impl Resurrection {
    pub(super) fn reason(self) -> &'static str {
        match self {
            Self::BelowFloor => "late_after_floor",
            Self::FlowEvicted => "late_after_eviction",
            Self::OrdinalTrimmed => "late_after_ordinal_trim",
        }
    }
}

/// Decide whether a durable row is a replay of already-evicted data.
///
/// Only trusted identifiers are used: the spool-assigned `capture_sequence` and
/// the producer's per-direction `ordinal`. Wall-clock time is never consulted, so
/// a clock jump cannot drop a genuinely new row. A row is dropped **only** when
/// it is provably inside an evicted range in the same epoch.
pub(super) fn resurrects(
    tx: &Transaction<'_>,
    flow_id: &str,
    service_id: &str,
    sequence: u64,
    epoch: &str,
    ordinal: Option<(i64, u64)>,
) -> anyhow::Result<Option<Resurrection>> {
    if sequence == 0 || epoch.is_empty() {
        // The live path has no durable position and no floors.
        return Ok(None);
    }
    let floor: Option<i64> = tx
        .query_row(
            "SELECT evicted_through_seq FROM capture_floor WHERE service_id=?1 AND epoch=?2",
            params![service_id, epoch],
            |row| row.get(0),
        )
        .optional()?;
    if floor.is_some_and(|floor| sequence <= floor.max(0) as u64) {
        return Ok(Some(Resurrection::BelowFloor));
    }
    // A whole-flow eviction is proven by the tombstone's own (epoch, sequence):
    // the same epoch and a sequence at or below the evicted watermark. Wall-clock
    // time is never part of this decision, so a clock jump cannot drop a
    // genuinely new flow.
    let tombstone: Option<(String, i64)> = tx
        .query_row(
            "SELECT spool_epoch_id,evicted_through_seq FROM traffic_flow_tombstones WHERE flow_id=?1",
            [flow_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    if let Some((tomb_epoch, through)) = tombstone
        && tomb_epoch == epoch
        && sequence <= through.max(0) as u64
    {
        return Ok(Some(Resurrection::FlowEvicted));
    }
    // An ordinal watermark only applies when the row is actually missing, so a
    // retained message is never dropped by a stale watermark.
    if let Some((direction, ordinal)) = ordinal {
        let present: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM traffic_messages_zstd WHERE id=?1)",
            [format!("{flow_id}:{direction}:{ordinal}")],
            |row| row.get(0),
        )?;
        if !present {
            let watermark: Option<i64> = tx
                .query_row(
                    "SELECT max_ordinal FROM flow_message_watermark WHERE flow_id=?1 AND direction=?2",
                    params![flow_id, direction],
                    |row| row.get(0),
                )
                .optional()?;
            if watermark.is_some_and(|watermark| ordinal <= watermark.max(0) as u64) {
                return Ok(Some(Resurrection::OrdinalTrimmed));
            }
        }
    }
    Ok(None)
}

/// Raise the per-service eviction floor in the caller's transaction.
///
/// `sequence` is the highest trusted durable sequence of the rows just deleted,
/// taken from their stored rows. A zero/absent sequence raises nothing: an
/// unknown position must never create a floor that could drop real data.
pub(super) fn raise_floor(
    tx: &Transaction<'_>,
    service_id: &str,
    epoch: &str,
    sequence: u64,
) -> anyhow::Result<()> {
    // A row with no durable position (live-only) raises nothing. The epoch must
    // come from the evicted row, not from the caller: a live batch has no epoch.
    if service_id.is_empty() || epoch.is_empty() || sequence == 0 {
        return Ok(());
    }
    tx.execute(
        "INSERT INTO capture_floor(service_id,epoch,evicted_through_seq,evicted_ms) VALUES(?1,?2,?3,?4) ON CONFLICT(service_id) DO UPDATE SET evicted_through_seq=CASE WHEN epoch=excluded.epoch THEN MAX(evicted_through_seq,excluded.evicted_through_seq) ELSE excluded.evicted_through_seq END, epoch=excluded.epoch,evicted_ms=excluded.evicted_ms",
        params![service_id, epoch, sequence as i64, now_ms()],
    )?;
    Ok(())
}

/// Record that message ordinals up to `ordinal` were trimmed from an active flow.
pub(super) fn raise_watermark(
    tx: &Transaction<'_>,
    flow_id: &str,
    direction: i64,
    ordinal: u64,
) -> anyhow::Result<()> {
    if flow_id.is_empty() || ordinal == 0 || !(1..=2).contains(&direction) {
        return Ok(());
    }
    tx.execute(
        "INSERT INTO flow_message_watermark(flow_id,direction,max_ordinal,updated_ms) VALUES(?1,?2,?3,?4) ON CONFLICT(flow_id,direction) DO UPDATE SET max_ordinal=MAX(max_ordinal,excluded.max_ordinal),updated_ms=excluded.updated_ms",
        params![flow_id, direction, ordinal as i64, now_ms()],
    )?;
    // Hard row cap: this is metadata, and metadata may never grow without a bound.
    // Whole-flow eviction deletes its own watermarks, so overflow here only
    // prunes rows for flows that are no longer being replayed.
    let excess: i64 = tx.query_row(
        "SELECT MAX(0,count(*)-?1) FROM flow_message_watermark",
        [WATERMARK_CAP],
        |row| row.get(0),
    )?;
    if excess > 0 {
        tx.execute(
            "DELETE FROM flow_message_watermark WHERE rowid IN (SELECT rowid FROM flow_message_watermark ORDER BY updated_ms LIMIT ?1)",
            [excess],
        )?;
    }
    Ok(())
}

/// Record a flow tombstone, keeping both the TTL and the row count bounded.
pub(super) fn tombstone_flow(
    tx: &Transaction<'_>,
    flow_id: &str,
    service_id: &str,
    epoch: &str,
    sequence: u64,
    reason: &'static str,
) -> anyhow::Result<()> {
    let now = now_ms();
    tx.execute(
        "DELETE FROM traffic_flow_tombstones WHERE evicted_ms<?1",
        [now - TOMBSTONE_TTL_MS],
    )?;
    // The authoritative part of the record is (epoch, sequence): that is what a
    // replay is checked against, so a clock jump can never widen or narrow it.
    tx.execute(
        "INSERT INTO traffic_flow_tombstones(flow_id,service_id,evicted_ms,reason,spool_epoch_id,evicted_through_seq) VALUES(?1,?2,?3,?4,?5,?6) ON CONFLICT(flow_id) DO UPDATE SET evicted_ms=excluded.evicted_ms,reason=excluded.reason,spool_epoch_id=excluded.spool_epoch_id,evicted_through_seq=excluded.evicted_through_seq",
        params![flow_id, service_id, now, reason, epoch, sequence as i64],
    )?;
    // Overflow prunes the oldest rows; the table never grows without bound.
    let excess: i64 = tx.query_row(
        "SELECT MAX(0,count(*)-?1) FROM traffic_flow_tombstones",
        [TOMBSTONE_CAP],
        |row| row.get(0),
    )?;
    if excess > 0 {
        tx.execute(
            "DELETE FROM traffic_flow_tombstones WHERE flow_id IN (SELECT flow_id FROM traffic_flow_tombstones ORDER BY evicted_ms LIMIT ?1)",
            [excess],
        )?;
    }
    Ok(())
}

/// Record a per-message tombstone, bounded the same way.
pub(super) fn tombstone_message(
    tx: &Transaction<'_>,
    message_id: &str,
    flow_id: &str,
    epoch: &str,
    sequence: u64,
    reason: &'static str,
) -> anyhow::Result<()> {
    let now = now_ms();
    tx.execute(
        "DELETE FROM traffic_message_tombstones WHERE evicted_ms<?1",
        [now - TOMBSTONE_TTL_MS],
    )?;
    tx.execute(
        "INSERT INTO traffic_message_tombstones(message_id,flow_id,evicted_ms,reason,spool_epoch_id,evicted_through_seq) VALUES(?1,?2,?3,?4,?5,?6) ON CONFLICT(message_id) DO UPDATE SET evicted_ms=excluded.evicted_ms,reason=excluded.reason,spool_epoch_id=excluded.spool_epoch_id,evicted_through_seq=excluded.evicted_through_seq",
        params![message_id, flow_id, now, reason, epoch, sequence as i64],
    )?;
    let excess: i64 = tx.query_row(
        "SELECT MAX(0,count(*)-?1) FROM traffic_message_tombstones",
        [TOMBSTONE_CAP],
        |row| row.get(0),
    )?;
    if excess > 0 {
        tx.execute(
            "DELETE FROM traffic_message_tombstones WHERE message_id IN (SELECT message_id FROM traffic_message_tombstones ORDER BY evicted_ms LIMIT ?1)",
            [excess],
        )?;
    }
    Ok(())
}

/// Trusted durable extent of one flow's stored rows, read from the rows
/// themselves before they are deleted.
///
/// Returns the highest `capture_sequence` and, per direction, the highest
/// `ordinal`. Missing keys yield zeros, which raise nothing.
/// The trusted durable extent of one evicted flow, plus the spool epoch the rows
/// themselves carry.
///
/// The epoch comes from the **stored rows**, never from the caller: a live ingest
/// batch has no epoch, but it can still evict rows the durable consumer wrote, and
/// those rows' epoch is what a later replay will be checked against.
/// Highest evicted durable sequence, the epoch it belongs to, and the highest
/// ordinal per direction.
pub(super) type EvictionExtent = (u64, String, Vec<(i64, u64)>);

pub(super) fn eviction_extent(
    tx: &Transaction<'_>,
    flow_id: &str,
) -> anyhow::Result<EvictionExtent> {
    // The row with the highest sequence decides both the sequence and the epoch,
    // so the pair always describes the same durable row.
    let (sequence, epoch): (i64, String) = tx
        .query_row(
            "SELECT seq,COALESCE(epoch,'') FROM (SELECT json_extract(hydra_text(data),'$.capture_sequence') AS seq,json_extract(hydra_text(data),'$.spool_epoch_id') AS epoch FROM traffic_events_zstd WHERE flow_id=?1 UNION ALL SELECT json_extract(hydra_text(data),'$.capture_sequence'),json_extract(hydra_text(data),'$.spool_epoch_id') FROM traffic_messages_zstd WHERE flow_id=?1 UNION ALL SELECT json_extract(hydra_text(data),'$.capture_sequence'),json_extract(hydra_text(data),'$.spool_epoch_id') FROM traffic_flows_zstd WHERE id=?1) WHERE typeof(seq)='integer' AND typeof(epoch)='text' ORDER BY seq DESC LIMIT 1",
            [flow_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?
        .unwrap_or((0, String::new()));
    let ordinals = {
        let mut statement = tx.prepare(
            "SELECT json_extract(hydra_text(data),'$.direction'),COALESCE(MAX(json_extract(hydra_text(data),'$.ordinal')),0) FROM traffic_messages_zstd WHERE flow_id=?1 AND typeof(json_extract(hydra_text(data),'$.direction'))='integer' AND typeof(json_extract(hydra_text(data),'$.ordinal'))='integer' GROUP BY 1",
        )?;
        statement
            .query_map([flow_id], |row| {
                Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?))
            })?
            .collect::<Result<Vec<_>, _>>()?
    };
    Ok((
        sequence.max(0) as u64,
        epoch,
        ordinals
            .into_iter()
            .map(|(direction, ordinal)| (direction, ordinal.max(0) as u64))
            .collect(),
    ))
}

pub(super) fn field(
    value: proto::FieldValue,
    depth: usize,
    budget: &mut usize,
) -> anyhow::Result<Value> {
    anyhow::ensure!(depth <= 16 && *budget <= 49152, "field complexity exceeded");
    *budget += 1;
    use proto::field_value::Value as F;
    let (kind, value) = match value.value {
        Some(F::StringValue(s)) => {
            *budget += s.len();
            ("string", json!(s))
        }
        Some(F::IntValue(n)) => ("int", json!(n.to_string())),
        Some(F::UintValue(n)) => ("uint", json!(n.to_string())),
        Some(F::DoubleValue(n)) => {
            anyhow::ensure!(n.is_finite(), "invalid double");
            ("double", json!(n))
        }
        Some(F::BoolValue(b)) => ("bool", json!(b)),
        Some(F::BytesValue(b)) => {
            *budget += b.len();
            ("bytes", json!(b))
        }
        Some(F::ObjectValue(o)) => {
            let mut fields = serde_json::Map::new();
            for (k, v) in o.fields {
                *budget += k.len();
                fields.insert(k, field(v, depth + 1, budget)?);
            }
            ("object", Value::Object(fields))
        }
        Some(F::ListValue(l)) => (
            "list",
            Value::Array(
                l.values
                    .into_iter()
                    .map(|v| field(v, depth + 1, budget))
                    .collect::<anyhow::Result<_>>()?,
            ),
        ),
        None => anyhow::bail!("missing typed field"),
    };
    anyhow::ensure!(*budget <= 49152, "field data exceeds limit");
    Ok(json!({"type":kind,"value":value}))
}

/// Return typed fields only from a durably stored parsed message, for filter rehearsal.
pub async fn saved_fields(
    db: &crate::infrastructure::db::Database,
    id: String,
) -> anyhow::Result<std::collections::BTreeMap<String, hydra_domain::FieldValue>> {
    anyhow::ensure!(!id.is_empty() && id.len() <= 128, "invalid message id");
    db.run(move |db| {
        let text: String =
            db.query_row("SELECT data FROM traffic_messages WHERE id=?1", [id], |r| {
                r.get(0)
            })?;
        let data: Value = serde_json::from_str(&text)?;
        let fields = data["fields"]
            .as_object()
            .ok_or_else(|| anyhow::anyhow!("saved message has no fields"))?;
        fn convert(v: &Value, depth: usize) -> anyhow::Result<hydra_domain::FieldValue> {
            anyhow::ensure!(depth <= 16, "field depth");
            use hydra_domain::FieldValue as F;
            let value = &v["value"];
            Ok(match v["type"].as_str().unwrap_or_default() {
                "string" => F::String(
                    value
                        .as_str()
                        .ok_or_else(|| anyhow::anyhow!("string field"))?
                        .into(),
                ),
                "int" => F::Int(
                    value
                        .as_str()
                        .ok_or_else(|| anyhow::anyhow!("int field"))?
                        .parse()?,
                ),
                "uint" => F::Uint(
                    value
                        .as_str()
                        .ok_or_else(|| anyhow::anyhow!("uint field"))?
                        .parse()?,
                ),
                "double" => F::Double(
                    value
                        .as_f64()
                        .ok_or_else(|| anyhow::anyhow!("double field"))?,
                ),
                "bool" => F::Bool(
                    value
                        .as_bool()
                        .ok_or_else(|| anyhow::anyhow!("bool field"))?,
                ),
                "bytes" => F::Bytes(serde_json::from_value(value.clone())?),
                "object" => F::Object(
                    value
                        .as_object()
                        .ok_or_else(|| anyhow::anyhow!("object field"))?
                        .iter()
                        .map(|(k, v)| Ok((k.clone(), convert(v, depth + 1)?)))
                        .collect::<anyhow::Result<_>>()?,
                ),
                "list" => F::List(
                    value
                        .as_array()
                        .ok_or_else(|| anyhow::anyhow!("list field"))?
                        .iter()
                        .map(|v| convert(v, depth + 1))
                        .collect::<anyhow::Result<_>>()?,
                ),
                _ => anyhow::bail!("unsupported stored field"),
            })
        }
        let mut result = fields
            .iter()
            .map(|(k, v)| Ok((k.clone(), convert(v, 0)?)))
            .collect::<anyhow::Result<std::collections::BTreeMap<_, _>>>()?;
        // Older decoders did not emit the direction field; parsed message
        // metadata still supplies the side for saved-message rule tests.
        let direction = match data["direction"].as_u64() {
            Some(1) => Some("client_to_server"),
            Some(2) => Some("server_to_client"),
            _ => None,
        };
        if let Some(direction) = direction {
            result.insert(
                "direction".into(),
                hydra_domain::FieldValue::String(direction.into()),
            );
        }
        Ok(result)
    })
    .await
}

pub async fn saved_context(
    db: &crate::infrastructure::db::Database,
    id: String,
) -> anyhow::Result<(
    String,
    std::collections::BTreeMap<String, hydra_domain::FieldValue>,
)> {
    let fields = saved_fields(db, id.clone()).await?;
    let service = db
        .run(move |db| {
            Ok(db.query_row(
                "SELECT service_id FROM traffic_messages WHERE id=?1",
                [id],
                |r| r.get::<_, String>(0),
            )?)
        })
        .await?;
    Ok((service, fields))
}
