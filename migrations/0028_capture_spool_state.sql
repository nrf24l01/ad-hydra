-- Durable capture spool state (design §9.5, §9.6, §9.9, §10.7, §10.9).
--
-- Sequence numbers are assigned by the Proxy spool and are monotonic per epoch.
-- Core stores the contiguous committed cursor here and ACKs the Proxy only after
-- the transaction that wrote it has committed.
CREATE TABLE capture_ack(
  spool_epoch_id TEXT PRIMARY KEY NOT NULL,
  last_committed_sequence INTEGER NOT NULL CHECK(last_committed_sequence>=0),
  updated_ms INTEGER NOT NULL
);
-- Retention floors: the highest evicted sequence per service. Epoch-scoped, so a
-- floor from an older epoch never blocks a replay of the current one.
CREATE TABLE capture_floor(
  service_id TEXT PRIMARY KEY NOT NULL,
  epoch TEXT NOT NULL,
  evicted_through_seq INTEGER NOT NULL CHECK(evicted_through_seq>=0),
  evicted_ms INTEGER NOT NULL
);
-- Highest message ordinal trimmed from an *active* flow, per direction.
CREATE TABLE flow_message_watermark(
  flow_id TEXT NOT NULL,
  direction INTEGER NOT NULL CHECK(direction IN (1,2)),
  max_ordinal INTEGER NOT NULL CHECK(max_ordinal>=0),
  updated_ms INTEGER NOT NULL,
  PRIMARY KEY(flow_id,direction)
);
-- TTL-scoped answers to "was this recently evicted?", never a resurrection guard.
CREATE TABLE traffic_flow_tombstones(
  flow_id TEXT PRIMARY KEY NOT NULL,
  service_id TEXT NOT NULL,
  evicted_ms INTEGER NOT NULL,
  reason TEXT NOT NULL
);
CREATE INDEX traffic_flow_tombstone_evicted ON traffic_flow_tombstones(evicted_ms);
CREATE TABLE traffic_message_tombstones(
  message_id TEXT PRIMARY KEY NOT NULL,
  flow_id TEXT NOT NULL,
  evicted_ms INTEGER NOT NULL,
  reason TEXT NOT NULL
);
CREATE INDEX traffic_message_tombstone_evicted ON traffic_message_tombstones(evicted_ms);
CREATE INDEX traffic_message_tombstone_flow ON traffic_message_tombstones(flow_id);
-- Bounded, rate-limited loss ledger. One row per (service, epoch, reason, range)
-- aggregate; never one row per dropped event.
CREATE TABLE capture_loss(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  service_id TEXT NOT NULL,
  epoch TEXT NOT NULL,
  reason TEXT NOT NULL,
  first_seq INTEGER NOT NULL CHECK(first_seq>=0),
  last_seq INTEGER NOT NULL CHECK(last_seq>=first_seq),
  count INTEGER NOT NULL CHECK(count>=0),
  bytes_rejected INTEGER NOT NULL CHECK(bytes_rejected>=0),
  updated_ms INTEGER NOT NULL
);
CREATE INDEX capture_loss_service_time ON capture_loss(service_id,updated_ms);
CREATE INDEX capture_loss_updated ON capture_loss(updated_ms);

-- Per-service quota exhaustion. Set when a bounded maintenance pass cannot free
-- bytes because the remaining rows are protected (favourites). The service's new
-- capture is rejected explicitly while other services keep ingesting, and the
-- durable cursor still advances.
CREATE TABLE traffic_quota_state(
  service_id TEXT PRIMARY KEY NOT NULL,
  exhausted INTEGER NOT NULL CHECK(exhausted IN (0,1)),
  bytes INTEGER NOT NULL CHECK(bytes>=0),
  reason TEXT NOT NULL,
  updated_ms INTEGER NOT NULL
);
