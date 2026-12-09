-- Live backend instance identity (multi-backend M2, Guard).
--
-- The backend registry kept desired/applied revisions; a status view also needs the
-- producer's own instance id so a restarted data plane is distinguishable from the
-- same one still running. Empty backfill: an existing row never gains a fabricated id.
ALTER TABLE backend_instances ADD COLUMN last_instance_id TEXT NOT NULL DEFAULT '';
