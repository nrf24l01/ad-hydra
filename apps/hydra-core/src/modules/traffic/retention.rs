use rusqlite::{OptionalExtension, Transaction, params};
use std::sync::atomic::{AtomicU64, Ordering};

/// Operator ruling (docs/OPERATOR_GOAL.md, 2026-12-13): the ONLY limit on
/// saved traffic is the size of the stored traffic, taken from configuration
/// with a default of 1 GB. Stored traffic is zstd-compressed, and the budget
/// below measures exactly the compressed bytes the database holds.
static STORAGE_LIMIT_BYTES: AtomicU64 = AtomicU64::new(
    crate::infrastructure::operations::DEFAULT_TRAFFIC_STORAGE_MIB as u64 * 1024 * 1024,
);

/// Apply the configured total storage limit (bytes of compressed stored rows).
/// Called at startup from the operations file and on every live settings save.
pub fn set_storage_limit_bytes(bytes: u64) {
    STORAGE_LIMIT_BYTES.store(bytes, Ordering::Relaxed);
}
/// The configured total storage limit in bytes.
pub fn storage_limit_bytes() -> u64 {
    STORAGE_LIMIT_BYTES.load(Ordering::Relaxed)
}
/// The same limit as the `i64` the SQL accounting uses.
pub(crate) fn storage_limit_i64() -> i64 {
    storage_limit_bytes().min(i64::MAX as u64) as i64
}
/// Victims deleted by one bounded maintenance pass.
/// The floor of victims per maintenance pass; the effective cap scales with
/// the measured overshoot so one large burst is caught up in the same
/// transaction instead of a few dozen rows per ingest batch.
pub(super) const VICTIMS_PER_PASS: usize = 64;
/// The cap scaled by the overshoot: 64 victims normally, more when the store
/// is far past its limit (each victim step checks the budget, so the scale is
/// an upper bound, never a fixed count).
fn victims_cap(tx: &Transaction<'_>, limit: i64) -> anyhow::Result<usize> {
    let over = total_stored_bytes(tx)?.saturating_sub(limit);
    // 1 GiB overshoot at the 1 GiB default → up to 1024 victims this pass.
    let scaled = (over / (16 * 1024 * 1024)).max(1) as usize * VICTIMS_PER_PASS;
    Ok(scaled.min(4096))
}
/// Task 14: a flagged flow keeps its first and last 512 KiB of retained
/// payload bytes (arrival order, both directions combined, overlap once).
pub(super) const FLAG_HEAD_TAIL_BYTES: i64 = 512 * 1024;
/// Bounded candidate window for the message step (arrival order).
/// The oldest-messages candidate window. It must cover the scaled victim cap
/// (a tiny window could sit entirely inside protected flows while evictable
/// rows queue behind them, stalling the budget).
const MESSAGE_CANDIDATE_WINDOW: usize = 4096;
/// Bounded number of flagged flows classified per pass.
const FLAG_FLOWS_PER_PASS: usize = 32;

/// What one bounded retention pass achieved.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum QuotaDisposition {
    /// Already within the limit; nothing was done.
    WithinBudget,
    /// Freed bytes; the store is back within the limit.
    Freed,
    /// The store is still over the limit and this pass could not free more:
    /// every remaining row is protected (favourites and the retained head/tail
    /// of flagged streams). New capture rows are refused for every service
    /// until a later pass fits again.
    QuotaExhausted {
        service_id: String,
        blocking_reason: &'static str,
    },
}

/// The accounting basis for the limit: `traffic_budget` holds the sum of the
/// compressed (`length(data)`) row sizes of `traffic_*_zstd`, maintained by
/// the 0025 triggers — the size the database actually stores, never an
/// estimate of raw bytes.
fn total_stored_bytes(tx: &Transaction<'_>) -> rusqlite::Result<i64> {
    tx.query_row("SELECT bytes FROM traffic_budget WHERE id=1", [], |r| {
        r.get(0)
    })
}

fn within_budget(tx: &Transaction<'_>, limit: i64) -> rusqlite::Result<bool> {
    Ok(total_stored_bytes(tx)? <= limit)
}

/// Bounded maintenance pass for the ingest hot path.
///
/// The limit is the total compressed size of stored traffic across ALL
/// services. Victims are the oldest traffic first across services (arrival
/// order: `seq` is a global autoincrement), with the safety order kept inside
/// each flow: whole closed flows before live ones, and a flagged stream's
/// first and last 512 KiB only as a last resort. At most [`VICTIMS_PER_PASS`]
/// rows are deleted (the cap scales with the overshoot) and the pass never
/// loops until the budget is met. A store
/// whose remaining rows are all protected is reported as
/// [`QuotaDisposition::QuotaExhausted`] with one loss disposition, so the
/// caller can keep the transaction, the cursor and every healthy neighbour
/// instead of rolling the whole batch back.
pub(super) fn enforce_bounded(
    tx: &Transaction<'_>,
    limit: i64,
    epoch: &str,
) -> anyhow::Result<QuotaDisposition> {
    if within_budget(tx, limit)? {
        // Cleared once the store fits the budget again, so a previously
        // exhausted service resumes as soon as space is available.
        let cleared = tx.execute("DELETE FROM traffic_quota_state", [])?;
        return Ok(if cleared > 0 {
            QuotaDisposition::Freed
        } else {
            QuotaDisposition::WithinBudget
        });
    }
    // The live path has no spool epoch; record the disposition under an explicit
    // marker rather than inventing one.
    let epoch = if epoch.is_empty() { "live" } else { epoch };
    let mut deleted = 0usize;
    // Whole closed sessions first: they free the most bytes per victim.
    // A flagged flow whose messages are still retained is excluded here
    // (Task 14): it must fall through to the message step, where its head
    // and tail are protected until nothing else is left to evict.
    let cap = victims_cap(tx, limit)?;
    let victims = {
        let mut q = tx.prepare(
            "SELECT f.id,f.service_id FROM traffic_flows f WHERE f.closed_ms IS NOT NULL AND NOT EXISTS(SELECT 1 FROM traffic_favorites p WHERE p.flow_id=f.id) AND NOT EXISTS(SELECT 1 FROM traffic_flag_marks k WHERE k.flow_id=f.id AND EXISTS(SELECT 1 FROM traffic_messages_zstd m WHERE m.flow_id=f.id)) ORDER BY f.seq LIMIT ?1",
        )?;
        q.query_map([cap as i64], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })?
        .collect::<Result<Vec<_>, _>>()?
    };
    for (id, service) in victims {
        if deleted >= cap || within_budget(tx, limit)? {
            break;
        }
        // Read the trusted durable extent *before* deleting, so the floor
        // reflects the rows that actually existed. Nothing here uses wall
        // clock time to decide what may be dropped.
        let (sequence, row_epoch, ordinals) = super::repository::eviction_extent(tx, &id)?;
        tx.execute(
            "DELETE FROM traffic_events_zstd WHERE service_id=?1 AND flow_id=?2",
            params![service, id],
        )?;
        tx.execute(
            "DELETE FROM traffic_messages_zstd WHERE service_id=?1 AND flow_id=?2",
            params![service, id],
        )?;
        tx.execute(
            "DELETE FROM traffic_flows_zstd WHERE service_id=?1 AND id=?2",
            params![service, id],
        )?;
        // Floors and the tombstone commit in this same transaction as the
        // delete, so a crash cannot evict rows and forget why. The epoch is
        // the evicted rows' own epoch, so a live ingest batch that evicts a
        // durable row still leaves a floor the durable replay will honour.
        let floor_epoch = if row_epoch.is_empty() {
            epoch.to_owned()
        } else {
            row_epoch.clone()
        };
        super::repository::raise_floor(tx, &service, &floor_epoch, sequence)?;
        for (direction, ordinal) in ordinals {
            super::repository::raise_watermark(tx, &id, direction, ordinal)?;
        }
        super::repository::tombstone_flow(tx, &id, &service, &floor_epoch, sequence, "quota")?;
        // The flow is gone, so its ordinal watermarks can never be needed
        // again: drop them instead of letting the table grow with every flow
        // that ever had a message trimmed.
        tx.execute("DELETE FROM flow_message_watermark WHERE flow_id=?1", [&id])?;
        deleted += 1;
    }
    // Then individual messages, still bounded. Inside the message step the
    // eviction order is (Task 14): middles of flagged flows, then messages
    // of unflagged flows, and only then the protected head/tail of flagged
    // flows, in arrival order, as a last resort. Candidates span all services
    // (`m.seq` is the global arrival order), so the oldest traffic goes first
    // regardless of which service stored it.
    if !within_budget(tx, limit)? && deleted < cap {
        // One bounded candidate window in arrival order (both directions
        // combined).
        let candidates = {
            let mut q = tx.prepare(
                "SELECT m.id,m.flow_id,m.service_id,m.seq,hydra_text(m.data) FROM traffic_messages_zstd m WHERE NOT EXISTS(SELECT 1 FROM traffic_favorites p WHERE p.flow_id=m.flow_id) ORDER BY m.seq LIMIT ?1",
            )?;
            q.query_map([MESSAGE_CANDIDATE_WINDOW as i64], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, String>(4)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?
        };
        // Flagged flows among the candidates, bounded per pass.
        let mut flagged_flows = Vec::new();
        for (_, flow, _, _, _) in &candidates {
            if flagged_flows.iter().any(|known: &String| known == flow) {
                continue;
            }
            let marked: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM traffic_flag_marks WHERE flow_id=?1)",
                [flow],
                |row| row.get(0),
            )?;
            if marked && flagged_flows.len() < FLAG_FLOWS_PER_PASS {
                flagged_flows.push(flow.clone());
            }
        }
        // Protected head/tail message ids per flagged flow: the first and
        // last [`FLAG_HEAD_TAIL_BYTES`] payload bytes in arrival order,
        // overlap counted once. Bounded both by the byte budget and a row
        // cap per direction scan.
        let mut protected: std::collections::HashSet<String> = std::collections::HashSet::new();
        for flow in &flagged_flows {
            for ascending in [true, false] {
                let sql = if ascending {
                    "SELECT id,COALESCE(json_extract(data,'$.original_size'),0) AS bytes FROM traffic_messages WHERE flow_id=?1 ORDER BY seq LIMIT 4096"
                } else {
                    "SELECT id,COALESCE(json_extract(data,'$.original_size'),0) AS bytes FROM traffic_messages WHERE flow_id=?1 ORDER BY seq DESC LIMIT 4096"
                };
                let mut scan = tx.prepare(sql)?;
                let mut rows = scan.query_map([flow], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
                })?;
                let mut kept = 0i64;
                while kept < FLAG_HEAD_TAIL_BYTES {
                    let Some(Ok((id, bytes))) = rows.next() else {
                        break;
                    };
                    kept += bytes.max(0);
                    protected.insert(id);
                }
            }
        }
        // Classify and order the victims. Each list preserves arrival order.
        let mut victims = Vec::with_capacity(candidates.len());
        let mut flagged_middles = Vec::new();
        let mut unflagged = Vec::new();
        let mut flagged_edges = Vec::new();
        for (id, flow, service, seq, data) in candidates {
            if flagged_flows.iter().any(|known: &String| known == &flow) {
                if protected.contains(&id) {
                    flagged_edges.push((id, flow, service, seq, data));
                } else {
                    flagged_middles.push((id, flow, service, seq, data));
                }
            } else {
                unflagged.push((id, flow, service, seq, data));
            }
        }
        victims.append(&mut flagged_middles);
        victims.append(&mut unflagged);
        victims.append(&mut flagged_edges);
        // Evicted-middle bookkeeping per flagged flow: bytes and range.
        let mut evicted_middles: Vec<(String, i64, i64, i64)> = Vec::new();
        for (id, flow, service, seq, data) in victims {
            if deleted >= cap || within_budget(tx, limit)? {
                break;
            }
            // One individual trim: its own sequence raises the floor and its
            // own ordinal raises the active-flow watermark, so a replay of
            // exactly this message cannot resurrect it.
            let stored: serde_json::Value = serde_json::from_str(&data).unwrap_or_default();
            let sequence = stored["capture_sequence"].as_u64().unwrap_or(0);
            let direction = stored["direction"].as_i64().unwrap_or(0);
            let ordinal = stored["ordinal"].as_u64().unwrap_or(0);
            // The row's own epoch, not the caller's: a live batch has none.
            let stored_epoch = stored["spool_epoch_id"].as_str().unwrap_or_default();
            let floor_epoch = if stored_epoch.is_empty() {
                epoch.to_owned()
            } else {
                stored_epoch.to_owned()
            };
            let payload_bytes = stored["original_size"].as_i64().unwrap_or(0);
            // The marker is keyed by the message, so it is deleted coherently.
            tx.execute("DELETE FROM traffic_messages_zstd WHERE id=?1", [&id])?;
            let marker = super::repository::terminal_event_id(&id);
            tx.execute(
                "DELETE FROM traffic_events_zstd WHERE event_id=?1",
                [&marker],
            )?;
            // Only the trimmed message's own marker is removed here; the
            // other messages of the flow keep theirs.
            super::repository::raise_floor(tx, &service, &floor_epoch, sequence)?;
            if (1..=2).contains(&direction) {
                super::repository::raise_watermark(tx, &flow, direction, ordinal)?;
            }
            super::repository::tombstone_message(tx, &id, &flow, &floor_epoch, sequence, "quota")?;
            mark_incomplete(tx, &flow)?;
            if flagged_flows.iter().any(|known: &String| known == &flow) {
                // Any eviction inside a flagged flow is a context gap the
                // viewer must label, whether it hit the middle or, as a
                // last resort, the protected head/tail.
                if let Some(entry) = evicted_middles
                    .iter_mut()
                    .find(|(known, _, _, _)| known == &flow)
                {
                    entry.1 += payload_bytes.max(0);
                    entry.2 = entry.2.min(seq);
                    entry.3 = entry.3.max(seq);
                } else {
                    evicted_middles.push((flow.clone(), payload_bytes.max(0), seq, seq));
                }
            }
            deleted += 1;
        }
        // A flagged flow whose middle was evicted says so explicitly, so
        // the viewer can label the gap instead of joining head and tail.
        for (flow, bytes, from, to) in evicted_middles {
            tx.execute(
                "UPDATE traffic_flows SET data=json_set(data,'$.flag_context_evicted',json('true'),'$.flag_context_evicted_bytes',COALESCE(json_extract(data,'$.flag_context_evicted_bytes'),0)+?2,'$.flag_context_evicted_from_seq',?3,'$.flag_context_evicted_to_seq',?4) WHERE id=?1",
                params![flow, bytes, from, to],
            )?;
        }
    }
    if !within_budget(tx, limit)? {
        // Cannot free more within this pass. Record the disposition and refuse
        // new capture rows for every service until a later pass fits again:
        // the store as a whole is full, so no service may keep growing it.
        let remaining = total_stored_bytes(tx)?;
        let representative: String = tx
            .query_row(
                "SELECT service_id FROM traffic_service_budget ORDER BY bytes DESC, service_id LIMIT 1",
                [],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or_default();
        super::repository::write_loss(
            tx,
            &super::repository::LossRow {
                service_id: representative.clone(),
                epoch: epoch.to_owned(),
                reason: "quota_exhausted".into(),
                first_seq: 0,
                last_seq: 0,
                count: 1,
                bytes_rejected: remaining.max(0) as u64,
            },
        )?;
        tx.execute(
            "INSERT INTO traffic_quota_state(service_id,exhausted,bytes,reason,updated_ms) SELECT service_id,1,?1,'protected_rows',?2 FROM traffic_service_budget WHERE true ON CONFLICT(service_id) DO UPDATE SET exhausted=1,bytes=excluded.bytes,reason=excluded.reason,updated_ms=excluded.updated_ms",
            params![remaining, super::repository::now_ms()],
        )?;
        Ok(QuotaDisposition::QuotaExhausted {
            service_id: representative,
            blocking_reason: "protected_rows",
        })
    } else {
        // Cleared once a pass fits the budget again.
        tx.execute("DELETE FROM traffic_quota_state", [])?;
        Ok(QuotaDisposition::Freed)
    }
}

/// Exhaustive rotation for explicit control paths and tests.
///
/// The ingest hot path uses [`enforce_bounded`]; this keeps the original
/// loop-until-under-budget semantics for callers that may block. The limit is
/// the same total stored size across all services.
#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn enforce(tx: &Transaction<'_>, limit: i64) -> anyhow::Result<()> {
    loop {
        if within_budget(tx, limit)? {
            return under_budget(tx);
        }
        let before = total_stored_bytes(tx)?;
        let mut freed = 0usize;
        let services = {
            let mut q =
                tx.prepare("SELECT service_id FROM traffic_service_budget ORDER BY service_id")?;
            let ids = q
                .query_map([], |r| r.get::<_, String>(0))?
                .collect::<Result<Vec<_>, _>>()?;
            drop(q);
            ids
        };
        for service in services {
            if within_budget(tx, limit)? {
                break;
            }
            freed += enforce_service_once(tx, &service, limit)?;
        }
        let after = total_stored_bytes(tx)?;
        anyhow::ensure!(
            after < before || freed > 0,
            "decoded service quota exhausted by protected lifecycle data"
        );
    }
}

/// Clear the exhausted flags once the store fits the budget again.
fn under_budget(tx: &Transaction<'_>) -> anyhow::Result<()> {
    tx.execute("DELETE FROM traffic_quota_state", [])?;
    Ok(())
}

/// One bounded sweep for one service: orphan events, whole closed sessions,
/// then messages, then raw rule-hit events, at most 64 victims each. Returns
/// the number of deleted rows.
fn enforce_service_once(tx: &Transaction<'_>, service: &str, limit: i64) -> anyhow::Result<usize> {
    let mut deleted = 0usize;
    let orphan: Option<String> = tx.query_row("SELECT e.flow_id FROM traffic_events_zstd e WHERE e.service_id=?1 AND NOT EXISTS(SELECT 1 FROM traffic_flows_zstd f WHERE f.id=e.flow_id) AND NOT EXISTS(SELECT 1 FROM traffic_favorites p WHERE p.flow_id=e.flow_id) ORDER BY e.seq LIMIT 1",[service],|r|r.get(0)).optional()?;
    let victims = if let Some(id) = orphan {
        vec![id]
    } else {
        let mut q=tx.prepare("SELECT f.id FROM traffic_flows f WHERE f.service_id=?1 AND f.closed_ms IS NOT NULL AND NOT EXISTS(SELECT 1 FROM traffic_favorites p WHERE p.flow_id=f.id) ORDER BY f.seq LIMIT 64")?;
        q.query_map([service], |r| r.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?
    };
    if !victims.is_empty() {
        for id in victims {
            if within_budget(tx, limit)? {
                break;
            }
            tx.execute(
                "DELETE FROM traffic_events_zstd WHERE service_id=?1 AND flow_id=?2",
                params![service, id],
            )?;
            tx.execute(
                "DELETE FROM traffic_messages_zstd WHERE service_id=?1 AND flow_id=?2",
                params![service, id],
            )?;
            tx.execute(
                "DELETE FROM traffic_flows_zstd WHERE service_id=?1 AND id=?2",
                params![service, id],
            )?;
            deleted += 1;
        }
        return Ok(deleted);
    }
    let messages = {
        let mut q=tx.prepare("SELECT m.id,m.flow_id,json_extract(hydra_text(m.data),'$.event_id') FROM traffic_messages_zstd m WHERE m.service_id=?1 AND NOT EXISTS(SELECT 1 FROM traffic_favorites p WHERE p.flow_id=m.flow_id) ORDER BY m.seq LIMIT 64")?;
        q.query_map([service], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?
    };
    if messages.is_empty() {
        // Raw/shadow rules can emit hits without any parsed messages.
        let events = {
            let mut q=tx.prepare("SELECT e.event_id,e.flow_id FROM traffic_events_zstd e WHERE e.service_id=?1 AND e.kind!='flow_opened' AND NOT EXISTS(SELECT 1 FROM traffic_favorites p WHERE p.flow_id=e.flow_id) ORDER BY e.seq LIMIT 64")?;
            q.query_map([service], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })?
            .collect::<Result<Vec<_>, _>>()?
        };
        for (event, flow) in events {
            if within_budget(tx, limit)? {
                break;
            }
            tx.execute("DELETE FROM traffic_events_zstd WHERE event_id=?1", [event])?;
            mark_incomplete(tx, &flow)?;
            deleted += 1;
        }
        return Ok(deleted);
    }
    for (id, flow, event) in messages {
        if within_budget(tx, limit)? {
            break;
        }
        tx.execute("DELETE FROM traffic_messages_zstd WHERE id=?1", [id])?;
        tx.execute("DELETE FROM traffic_events_zstd WHERE event_id=?1", [event])?;
        mark_incomplete(tx, &flow)?;
        deleted += 1;
    }
    Ok(deleted)
}

fn mark_incomplete(tx: &Transaction<'_>, flow: &str) -> rusqlite::Result<()> {
    tx.execute("UPDATE traffic_flows SET data=json_set(data,'$.decoded_incomplete',json('true')) WHERE id=?1 AND COALESCE(json_extract(data,'$.decoded_incomplete'),0)=0",[flow])?;
    Ok(())
}
