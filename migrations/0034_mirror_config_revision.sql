-- Global monotonic mirror snapshot revision (Core mirroring review C1/C2, residual I2/I3).
--
-- The snapshot revision sent to a Guard MUST be a global content version that strictly increases
-- on every snapshot-affecting mutation (policy create/edit/toggle/revoke/approve/delete, destination
-- edit/delete, the empty-config clear, and an operator allowlist change). A per-policy
-- `MAX(desired_revision)` is wrong: a mutation of a non-max policy (narrowing, deletion, raw-approval
-- revocation) would not change it, so the change would never reach the Guard, and deleting the max
-- policy would make it go backwards.
--
-- `applied_revision` is the last global revision the Guard acknowledged for the *exact* snapshot it
-- was sent; it only ever advances on a real acknowledgement and never regresses.
--
-- `allowlist_sha256` is the digest of the operator-approved collector allowlist. A changed allowlist
-- is a snapshot-affecting change: the digest is reconciled at open and bumps `revision` when it
-- differs, so a narrowed allowlist is pushed to a running Guard instead of silently lingering.
CREATE TABLE mirror_config(
  id INTEGER PRIMARY KEY CHECK(id=1),
  revision INTEGER NOT NULL CHECK(revision>=1),
  applied_revision INTEGER NOT NULL CHECK(applied_revision>=0),
  allowlist_sha256 TEXT NOT NULL DEFAULT ''
);
-- Seed from the highest revision the OLD per-policy scheme could have sent, so a running Guard that
-- already holds `applied = k` is not stuck rejecting a lower `revision = 1` (I2). An empty config
-- seeds at 1. `allowlist_sha256` is pre-set to the digest of the default empty allowlist
-- (`{"lab_mode":false,"collectors":[]}`) so a first open with the common empty allowlist is a
-- no-op; only a genuinely configured allowlist bumps the revision on open (I3).
INSERT INTO mirror_config(id,revision,applied_revision,allowlist_sha256)
SELECT 1,
       MAX(COALESCE((SELECT MAX(desired_revision) FROM mirror_policies),0),1),
       0,
       '67cc7356899d97c7338270dfe3df4623b831fda3d41218ad70d2eb06bb7c7e97'
;
