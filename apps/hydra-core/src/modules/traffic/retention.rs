use rusqlite::{OptionalExtension, Transaction, params};
pub(super) const SERVICE_BYTES: i64 = 256 * 1024 * 1024;
/// Victims deleted by one bounded maintenance pass.
pub(super) const VICTIMS_PER_PASS: usize = 64;

/// What one bounded retention pass achieved.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum QuotaDisposition {
    /// Already within the limit; nothing was done.
    WithinBudget,
    /// Freed enough bytes.
    Freed,
    /// The remaining rows are protected (favourites); the service is over its
    /// limit and cannot be trimmed further without violating the pin contract.
    /// The caller must reject only this service's incoming data and let the
    /// durable cursor advance.
    QuotaExhausted {
        service_id: String,
        blocking_reason: &'static str,
    },
}

/// Bounded maintenance pass for the ingest hot path.
///
/// Deletes at most [`VICTIMS_PER_PASS`] rows and never loops until the budget is
/// met. A service whose remaining rows are all protected is reported as
/// [`QuotaDisposition::QuotaExhausted`] with one loss disposition, so the caller
/// can keep the transaction, the cursor and every healthy neighbour instead of
/// rolling the whole batch back.
pub(super) fn enforce_bounded(
    tx: &Transaction<'_>,
    limit: i64,
    epoch: &str,
) -> anyhow::Result<QuotaDisposition> {
    let services = {
        let mut q = tx.prepare("SELECT service_id FROM traffic_service_budget WHERE bytes>?1")?;
        q.query_map([limit], |r| r.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?
    };
    if services.is_empty() {
        return Ok(QuotaDisposition::WithinBudget);
    }
    // The live path has no spool epoch; record the disposition under an explicit
    // marker rather than inventing one.
    let epoch = if epoch.is_empty() { "live" } else { epoch };
    let mut disposition = QuotaDisposition::Freed;
    for service in services {
        let used: i64 = tx.query_row(
            "SELECT bytes FROM traffic_service_budget WHERE service_id=?1",
            [&service],
            |r| r.get(0),
        )?;
        let mut deleted = 0usize;
        // Whole closed sessions first: they free the most bytes per victim.
        let victims = {
            let mut q = tx.prepare(
                "SELECT f.id FROM traffic_flows f WHERE f.service_id=?1 AND json_type(f.data,'$.closed')='object' AND NOT EXISTS(SELECT 1 FROM traffic_favorites p WHERE p.flow_id=f.id) ORDER BY f.seq LIMIT ?2",
            )?;
            q.query_map(params![service, VICTIMS_PER_PASS as i64], |r| {
                r.get::<_, String>(0)
            })?
            .collect::<Result<Vec<_>, _>>()?
        };
        for id in victims {
            if deleted >= VICTIMS_PER_PASS || within_budget(tx, &service, limit)? {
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
        // Then individual messages, still bounded.
        if !within_budget(tx, &service, limit)? && deleted < VICTIMS_PER_PASS {
            let messages = {
                let mut q = tx.prepare(
                    "SELECT m.id,m.flow_id,hydra_text(m.data) FROM traffic_messages_zstd m WHERE m.service_id=?1 AND NOT EXISTS(SELECT 1 FROM traffic_favorites p WHERE p.flow_id=m.flow_id) ORDER BY m.seq LIMIT ?2",
                )?;
                q.query_map(
                    params![service, VICTIMS_PER_PASS as i64 - deleted as i64],
                    |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, String>(2)?,
                        ))
                    },
                )?
                .collect::<Result<Vec<_>, _>>()?
            };
            for (id, flow, data) in messages {
                if deleted >= VICTIMS_PER_PASS || within_budget(tx, &service, limit)? {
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
                // The marker is keyed by the message, so it is deleted coherently.
                tx.execute("DELETE FROM traffic_messages_zstd WHERE id=?1", [&id])?;
                let marker = super::repository::terminal_event_id(&id);
                tx.execute(
                    "DELETE FROM traffic_events_zstd WHERE event_id=?1",
                    [&marker],
                )?;
                tx.execute(
                    "DELETE FROM traffic_events_zstd WHERE service_id=?1 AND flow_id=?2 AND kind='capture_terminal'",
                    params![service, flow],
                )?;
                super::repository::raise_floor(tx, &service, &floor_epoch, sequence)?;
                if (1..=2).contains(&direction) {
                    super::repository::raise_watermark(tx, &flow, direction, ordinal)?;
                }
                super::repository::tombstone_message(
                    tx,
                    &id,
                    &flow,
                    &floor_epoch,
                    sequence,
                    "quota",
                )?;
                mark_incomplete(tx, &flow)?;
                deleted += 1;
            }
        }
        if !within_budget(tx, &service, limit)? {
            // Cannot free more within this pass. Record the disposition and stop;
            // the caller decides to reject only this service's new data.
            let remaining: i64 = tx.query_row(
                "SELECT bytes FROM traffic_service_budget WHERE service_id=?1",
                [&service],
                |r| r.get(0),
            )?;
            super::repository::write_loss(
                tx,
                &super::repository::LossRow {
                    service_id: service.clone(),
                    epoch: epoch.to_owned(),
                    reason: "quota_exhausted".into(),
                    first_seq: 0,
                    last_seq: 0,
                    count: 1,
                    bytes_rejected: remaining.max(0) as u64,
                },
            )?;
            tx.execute(
                "INSERT INTO traffic_quota_state(service_id,exhausted,bytes,reason,updated_ms) VALUES(?1,1,?2,'protected_rows',?3) ON CONFLICT(service_id) DO UPDATE SET exhausted=1,bytes=excluded.bytes,reason=excluded.reason,updated_ms=excluded.updated_ms",
                params![service, remaining, used],
            )?;
            disposition = QuotaDisposition::QuotaExhausted {
                service_id: service,
                blocking_reason: "protected_rows",
            };
        } else {
            // Cleared once a pass fits the budget again.
            tx.execute(
                "DELETE FROM traffic_quota_state WHERE service_id=?1",
                [&service],
            )?;
        }
    }
    Ok(disposition)
}

/// Exhaustive rotation for explicit control paths and tests.
///
/// The ingest hot path uses [`enforce_bounded`]; this keeps the original
/// loop-until-under-budget semantics for callers that may block.
#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn enforce(tx: &Transaction<'_>, limit: i64) -> anyhow::Result<()> {
    let services = {
        let mut q = tx.prepare("SELECT service_id FROM traffic_service_budget WHERE bytes>?1")?;
        q.query_map([limit], |r| r.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?
    };
    for service in services {
        let mut previous_bytes = i64::MAX;
        while tx.query_row(
            "SELECT bytes FROM traffic_service_budget WHERE service_id=?1",
            [&service],
            |r| r.get::<_, i64>(0),
        )? > limit
        {
            let used: i64 = tx.query_row(
                "SELECT bytes FROM traffic_service_budget WHERE service_id=?1",
                [&service],
                |r| r.get(0),
            )?;
            // Each step must free compressed bytes. This bounds work by stored
            // data, without a retry deadlock from an arbitrary victim count.
            anyhow::ensure!(
                used < previous_bytes,
                "decoded service rotation made no progress"
            );
            previous_bytes = used;
            let orphan:Option<String>=tx.query_row("SELECT e.flow_id FROM traffic_events_zstd e WHERE e.service_id=?1 AND NOT EXISTS(SELECT 1 FROM traffic_flows_zstd f WHERE f.id=e.flow_id) AND NOT EXISTS(SELECT 1 FROM traffic_favorites p WHERE p.flow_id=e.flow_id) ORDER BY e.seq LIMIT 1",[&service],|r|r.get(0)).optional()?;
            let victims = if let Some(id) = orphan {
                vec![id]
            } else {
                let mut q=tx.prepare("SELECT f.id FROM traffic_flows f WHERE f.service_id=?1 AND json_type(f.data,'$.closed')='object' AND NOT EXISTS(SELECT 1 FROM traffic_favorites p WHERE p.flow_id=f.id) ORDER BY f.seq LIMIT 64")?;
                q.query_map([&service], |r| r.get::<_, String>(0))?
                    .collect::<Result<Vec<_>, _>>()?
            };
            if !victims.is_empty() {
                for id in victims {
                    if within_budget(tx, &service, limit)? {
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
                }
                continue;
            }
            let messages = {
                let mut q=tx.prepare("SELECT m.id,m.flow_id,json_extract(hydra_text(m.data),'$.event_id') FROM traffic_messages_zstd m WHERE m.service_id=?1 AND NOT EXISTS(SELECT 1 FROM traffic_favorites p WHERE p.flow_id=m.flow_id) ORDER BY m.seq LIMIT 64")?;
                q.query_map([&service], |r| {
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
                    q.query_map([&service], |r| {
                        Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
                    })?
                    .collect::<Result<Vec<_>, _>>()?
                };
                anyhow::ensure!(
                    !events.is_empty(),
                    "decoded service quota exhausted by protected lifecycle data"
                );
                for (event, flow) in events {
                    if within_budget(tx, &service, limit)? {
                        break;
                    }
                    tx.execute("DELETE FROM traffic_events_zstd WHERE event_id=?1", [event])?;
                    mark_incomplete(tx, &flow)?;
                }
                continue;
            }
            for (id, flow, event) in messages {
                if within_budget(tx, &service, limit)? {
                    break;
                }
                tx.execute("DELETE FROM traffic_messages_zstd WHERE id=?1", [id])?;
                tx.execute("DELETE FROM traffic_events_zstd WHERE event_id=?1", [event])?;
                mark_incomplete(tx, &flow)?;
            }
        }
    }
    Ok(())
}

fn mark_incomplete(tx: &Transaction<'_>, flow: &str) -> rusqlite::Result<()> {
    tx.execute("UPDATE traffic_flows SET data=json_set(data,'$.decoded_incomplete',json('true')) WHERE id=?1 AND COALESCE(json_extract(data,'$.decoded_incomplete'),0)=0",[flow])?;
    Ok(())
}

fn within_budget(tx: &Transaction<'_>, service: &str, limit: i64) -> rusqlite::Result<bool> {
    tx.query_row(
        "SELECT bytes<=?2 FROM traffic_service_budget WHERE service_id=?1",
        params![service, limit],
        |r| r.get(0),
    )
}
