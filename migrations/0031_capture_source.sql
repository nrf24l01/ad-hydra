-- Source-aware durable capture (multi-backend M2, Guard).
--
-- One row per spool epoch, naming the data plane that produced it. The default
-- installation is proxy-backed and every pre-existing epoch backfills as `proxy`;
-- a mixed installation records its Guard epochs separately. `capture_ack` stays
-- epoch-keyed, so a Guard consumer never adopts a Proxy epoch (and vice versa):
-- `Traffic::capture_epoch_for(kind)` selects through this table.
--
-- `instance_id` is the producer process instance, empty when a producer does not
-- send one. It is identity only, never a credential or a verdict.
CREATE TABLE capture_source(
  epoch TEXT PRIMARY KEY NOT NULL,
  backend_kind TEXT NOT NULL CHECK(backend_kind IN ('proxy','guard')),
  instance_id TEXT NOT NULL DEFAULT '',
  first_seen_ms INTEGER NOT NULL CHECK(first_seen_ms>=0),
  last_seen_ms INTEGER NOT NULL CHECK(last_seen_ms>=0)
);
CREATE INDEX capture_source_kind ON capture_source(backend_kind,last_seen_ms);

-- Backfill every epoch Core already committed: a pre-M2 installation is
-- proxy-only, so those rows are proxy-backed without data loss.
INSERT INTO capture_source(epoch,backend_kind,instance_id,first_seen_ms,last_seen_ms)
SELECT spool_epoch_id,'proxy','',updated_ms,updated_ms FROM capture_ack
WHERE spool_epoch_id<>'';
