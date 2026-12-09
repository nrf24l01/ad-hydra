-- Diagnostic mirror policy and destinations (multi-backend M2, Guard).
--
-- Core owns policy, destinations, desired/applied revisions, actor attribution
-- and audit only. It never stores packet-rate mirror bytes: the queue, workers,
-- collector connections and bounded archive belong to the active data plane
-- (Guard for guard-backed services). This schema therefore holds configuration
-- and counters only, never payload.
--
-- Mirroring is disabled by default (`enabled=0`). A policy references a
-- destination by id; an HTTP body can never declare an endpoint, path or
-- credential value, and the actor columns are written from the authenticated
-- session, never from request input.
CREATE TABLE mirror_destinations(
  id TEXT PRIMARY KEY NOT NULL,
  name TEXT NOT NULL,
  -- "managed_archive" | "approved_collector"
  kind TEXT NOT NULL CHECK(kind IN ('managed_archive','approved_collector')),
  -- Canonical UUID for a managed archive, or an approved collector id. Never a path.
  target_id TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 0 CHECK(enabled IN (0,1)),
  -- Opaque credential lookup reference (for example `env:NAME`), never key material.
  credential_ref TEXT,
  created_by TEXT NOT NULL,
  created_by_kind TEXT NOT NULL,
  updated_by TEXT NOT NULL,
  updated_by_kind TEXT NOT NULL,
  created_at_ms INTEGER NOT NULL CHECK(created_at_ms>=0),
  updated_at_ms INTEGER NOT NULL CHECK(updated_at_ms>=0),
  CHECK(updated_at_ms>=created_at_ms)
);

CREATE TABLE mirror_policies(
  id TEXT PRIMARY KEY NOT NULL,
  name TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 0 CHECK(enabled IN (0,1)),
  destination_id TEXT NOT NULL REFERENCES mirror_destinations(id),
  -- The validated MirrorPolicySpec as JSON. Bounded by the API before insert.
  spec_json TEXT NOT NULL CHECK(length(CAST(spec_json AS BLOB))<=65536),
  desired_revision INTEGER NOT NULL CHECK(desired_revision>=1),
  -- Set only from a real data-plane acknowledgement; NULL means never applied.
  applied_revision INTEGER CHECK(applied_revision IS NULL OR applied_revision>=1),
  raw_content_approved INTEGER NOT NULL DEFAULT 0 CHECK(raw_content_approved IN (0,1)),
  created_by TEXT NOT NULL,
  created_by_kind TEXT NOT NULL,
  updated_by TEXT NOT NULL,
  updated_by_kind TEXT NOT NULL,
  created_at_ms INTEGER NOT NULL CHECK(created_at_ms>=0),
  updated_at_ms INTEGER NOT NULL CHECK(updated_at_ms>=0),
  CHECK(updated_at_ms>=created_at_ms)
);
CREATE INDEX mirror_policies_destination ON mirror_policies(destination_id);

-- Bounded applied-status history, one row per observed outcome. Retention is a
-- small fixed window pruned by the API write path; there is never one row per
-- mirrored packet.
CREATE TABLE mirror_status_history(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  revision INTEGER NOT NULL CHECK(revision>=0),
  applied INTEGER NOT NULL CHECK(applied IN (0,1)),
  error_code TEXT NOT NULL DEFAULT '',
  error_message TEXT NOT NULL DEFAULT '',
  at_ms INTEGER NOT NULL CHECK(at_ms>=0)
);
CREATE INDEX mirror_status_at ON mirror_status_history(at_ms);
