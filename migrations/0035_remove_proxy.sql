-- Single-plane migration (2026-12-12 proxy removal).
--
-- The proxy data plane is removed product-wide, so `backend_instances` keeps only
-- the guard row. The proxy row asserts a live plane and is deleted, not kept as
-- history: every fact it carried (last applied revision, last error) describes a
-- plane that can never serve again. `capture_source` is untouched — its `proxy`
-- rows describe which plane *produced* historical bytes and stay as inert history.
--
-- Rebuild instead of `DELETE`: the CHECK constraint still names 'proxy', so a
-- plain delete would leave the schema advertising a plane that cannot return.
CREATE TABLE backend_instances_single(
  kind TEXT PRIMARY KEY NOT NULL CHECK(kind IN ('guard')),
  desired_revision INTEGER NOT NULL DEFAULT 0 CHECK(desired_revision>=0),
  applied_revision INTEGER NOT NULL DEFAULT 0 CHECK(applied_revision>=0),
  connected INTEGER NOT NULL DEFAULT 0 CHECK(connected IN (0,1)),
  last_error TEXT,
  updated_ms INTEGER NOT NULL DEFAULT 0,
  last_instance_id TEXT NOT NULL DEFAULT ''
);
INSERT INTO backend_instances_single(kind, desired_revision, applied_revision, connected, last_error, updated_ms, last_instance_id)
SELECT kind, desired_revision, applied_revision, connected, last_error, updated_ms, last_instance_id
FROM backend_instances WHERE kind='guard';
DROP TABLE backend_instances;
ALTER TABLE backend_instances_single RENAME TO backend_instances;
