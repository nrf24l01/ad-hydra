-- Eviction tombstones become an authoritative replay guard, scoped by the spool
-- epoch and the highest evicted durable sequence instead of wall-clock time.
-- evicted_ms only bounds row lifetime; it never decides whether a replay is
-- dropped, so a clock jump cannot discard a genuinely new flow.
ALTER TABLE traffic_flow_tombstones ADD COLUMN spool_epoch_id TEXT NOT NULL DEFAULT '';
ALTER TABLE traffic_flow_tombstones ADD COLUMN evicted_through_seq INTEGER NOT NULL DEFAULT 0 CHECK(evicted_through_seq>=0);
ALTER TABLE traffic_message_tombstones ADD COLUMN spool_epoch_id TEXT NOT NULL DEFAULT '';
ALTER TABLE traffic_message_tombstones ADD COLUMN evicted_through_seq INTEGER NOT NULL DEFAULT 0 CHECK(evicted_through_seq>=0);
