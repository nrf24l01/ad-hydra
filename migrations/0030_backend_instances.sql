-- Per-backend desired/applied state (multi-backend M1).
--
-- Core keeps one row per data plane so an unavailable optional backend cannot mark an unrelated
-- backend failed. `proxy` exists on every installation; `guard` appears only once an operator has
-- configured or attempted a Guard-backed service, so "absent" means "not installed", never a
-- fabricated connected backend.
--
-- Backfill: a pre-M1 installation has only proxy services, so its applied revision is copied from
-- the existing control-plane state and Guard stays absent.
CREATE TABLE backend_instances (
  kind TEXT PRIMARY KEY NOT NULL CHECK(kind IN ('proxy','guard')),
  desired_revision INTEGER NOT NULL DEFAULT 0 CHECK(desired_revision>=0),
  applied_revision INTEGER NOT NULL DEFAULT 0 CHECK(applied_revision>=0),
  connected INTEGER NOT NULL DEFAULT 0 CHECK(connected IN (0,1)),
  last_error TEXT,
  updated_ms INTEGER NOT NULL DEFAULT 0
);
INSERT INTO backend_instances (kind, desired_revision, applied_revision, updated_ms)
SELECT 'proxy', services_applied_revision, services_applied_revision, 0 FROM control_state WHERE id=1;
INSERT INTO backend_instances (kind, desired_revision, applied_revision, updated_ms)
SELECT 'proxy', 0, 0, 0 WHERE NOT EXISTS (SELECT 1 FROM backend_instances WHERE kind='proxy');
