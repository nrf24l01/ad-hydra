# Core ↔ Guard mirroring — review response (C1/C2/M1 + Majors)

Response to [`docs/guard-core-mirroring-review.md`](guard-core-mirroring-review.md) (REQUEST CHANGES).
This is a **source-only** repair + focused non-network unit evidence. **NOT RUN:** any Hydra/Guard
process, socket, capture fixture, network, eBPF load/attach, VM/SSH, or the full root workspace sweep
(Integration is the sole root owner; the final sweep waits on the kernel/Guard freezes). No peer
Guard/domain/engine/frontend/kernel source was edited.

## One coherent revision/transaction bundle

The fix is not a helper patch: the mirror revision model was replaced end-to-end (migration →
repository → service → reconcile → DTO) so the two invariants the component exists for actually hold:

- **Global monotonic snapshot revision** (C1) — a one-row `mirror_config(revision, applied_revision)`
  counter in Core SQLite (migration `0034_mirror_config_revision.sql`), bumped **inside the same
  transaction** as every snapshot-affecting mutation.
- **Exact-acknowledgement applied state** (C2) — the reconcile captures the sent `(global revision,
  [policy id + desired token])` at send time; the ACK records applied only for those exact rows.
- **Transactional audit** (M6) — state change + audit row + revision bump commit together or roll back.

## Critical

| ID | Fix | Where |
|---|---|---|
| **C1** | Snapshot revision is now a persistent global counter, not `MAX(per-policy desired)`. It strictly increases on policy create/edit/toggle/approve/revoke/delete, destination create/edit/delete, and the empty-config clear. Deletion no longer goes backwards; a non-max narrowing/revoke now reaches the Guard. | `migrations/0034_*`, `repository::bump_revision`, all mutators |
| **C2** | `reconcile::apply_mirror` captures the sent membership + global revision before the RPC and passes them to `record_apply_result(global, sent, applied, ..)`. `record_applied` sets `applied_revision` **only** for `id AND desired_revision == sent token`; the global applied revision is `MAX` (never regresses). A revision-mismatched or non-applied ACK is recorded as not-applied. No recomputation of current state at ACK time. | `reconcile.rs`, `service::record_apply_result`, `repository::record_applied` |

## Major

| ID | Fix |
|---|---|
| **M1** | `upsert_policy` conflict-update now persists `applied_revision=excluded.applied_revision`, so a policy that becomes pending after being applied loses its stale applied claim (the service clears it to `None`; the SQL no longer drops it). |
| **M2** | `update_policy`/`set_enabled` pass `expected_revision` into `upsert_policy`, whose conflict-update carries `WHERE mirror_policies.desired_revision = ?expected`; `changed == 0` → `Error::Conflict`. The CAS is at the SQL write, not read-then-act. |
| **M3** | Destination `PUT` with `credential_ref` omitted keeps the stored reference (mirrors the limits pattern); an unrelated rename no longer erases it. |
| **M4** | Disabling a destination still referenced by a policy is refused with `409 mirror_destination_in_use` (symmetric with delete), so unrelated mirroring keeps applying and no policy is silently redirected/disabled. |
| **M5** | The operator allowlist is wired from Core config (`Settings.mirror_allowlist`, never HTTP) and validated at startup; `snapshot()` re-checks each emitted collector policy against the current allowlist, so a narrowed allowlist rejects instead of emitting a snapshot a Guard would refuse. Empty allowlist approves no collector; managed archives still usable. |
| **M6** | Every mirror mutation writes its audit row in the same transaction as the state change and revision bump (`repository` mutators take an `AuditRecord`); an audit failure rolls the mutation back. |

## Minor

- **m1** — the raw-approval audit metadata now includes `policy_desired_revision`, `global_revision`
  and `spec_sha256` (no payload/secret), so the approval is provable after the fact. The CAS still
  protects read→write.
- **m2** — empty-config churn fixed by the global counter: `needs_apply(guard_applied, desired)` is a
  stable equality, so no per-tick apply when unchanged.
- **m4** — `reconcile` stores a sanitized code+message in `mirror_status_history`, never raw internal
  error text.
- **m5** — `MirrorStatusView.enabled` renamed to `has_enabled_policy` with a doc note that it is not
  "applied".
- **m6** — OpenAPI status codes corrected (destination `PUT`/`DELETE` and `/raw-approval` now document
  `409`), regenerated from the real handlers.

## Residual review delta (I1–I4)

Follow-up review (`docs/guard-core-mirroring-review.md` §2–§3) raised one blocking I1 and three
Important I2–I4. All four are fixed in the same source (no API/wire/domain change; OpenAPI unchanged
this round).

| ID | Blocking/Important | Fix | Regression |
|---|---|---|---|
| **I1** | Blocking — content/revision read non-atomically; `apply_mirror` re-read the revision and stamped it on older content → old content under a newer number, never re-sent. | `repository::snapshot()` now reads policies + destinations + `mirror_config.revision` in **one** SQLite read transaction; `reconcile::apply_mirror` uses `snapshot.revision` as the sole identity for the send, `needs_apply` and the ack (the second `mirroring.revision()` read is gone). A mutation after the read bumps the counter and the next tick re-sends newer content; a mutation during the RPC yields `applied = N < desired = N+1`, which `needs_apply` handles. | `snapshot_revision_matches_its_content`, `snapshot_is_a_single_db_operation` |
| **I2** | Important — an existing install with a running Guard at a higher legacy `applied` is stuck rejecting a lower `revision=1` seed. | `0034` seeds `revision = MAX(MAX(desired_revision), 1)` from the legacy rows; `apply_mirror` treats `guard_applied > desired` as "Guard ahead" and advances Core's counter to `guard_applied + 1` once (transactional `adopt_guard_applied`), then re-reads the atomic snapshot and sends the full current config. Never adopts the remote applied as proof of current content; no arbitrary network revision authority (trusted UDS only). Idempotent / no regression. | `a_guard_ahead_of_core_is_adopted_not_rejected`, `existing_install_seeds_from_legacy_max_desired` |
| **I3** | Important — changing the operator allowlist did not advance the revision, so a narrowed allowlist was not pushed. | `mirror_config.allowlist_sha256` stores a canonical digest of the validated typed allowlist (sorted by `collector_id`, no raw credentials). `Mirroring::open` reconciles it: a changed digest bumps the global revision transactionally (with a `mirror.config.system_adjust` audit row) and stores the new one. The migration seeds the default-empty digest so a fresh install with the common empty allowlist does not bump. The allowlist stays operator-file-only (never HTTP). **The revision bump alone did not clear a de-authorized collector — that is B1 below.** | `narrowed_allowlist_clears_the_collector_policy` (B1) |
| **I4** | Important — the `INSERT … ON CONFLICT … WHERE token` CAS could re-insert a concurrently deleted policy. | `upsert_policy` now has two distinct paths: `expected == None` is a plain **INSERT** (create; a duplicate id fails loudly), `expected == Some(token)` is a plain **UPDATE … WHERE id=?1 AND desired_revision=?token** (never inserts; `changed == 0` → `Conflict`/`NotFound`). | `update_cannot_resurrect_a_deleted_policy`, `repository_update_cas_never_inserts` |

### B1 — de-authorized collector actually cleared (correction)

The I3 pass above **did not actually clear** a de-authorized collector: bumping the revision only made
`snapshot()` return `Err(collector_not_approved)`, so `apply_mirror` sent **no RPC** and the old raw
copy kept running. That claim was wrong and is corrected here (blocker B1).

**Fix — recognized suspension, not a whole-snapshot error.** `service::snapshot()` now omits an
**enabled collector policy whose collector is no longer in the operator allowlist** (the `suspended`
state), alongside the existing pending-approval omission. The resulting snapshot carries the narrowed
allowlist and the unrelated valid policies, so the Guard accepts it and applies a **clearing**
snapshot that drops the old policy. The policy is retained in the DB for operator visibility
(not deleted/approved/switched) and is reported via `suspended_policy_ids()` in a sanitized
`collector_not_approved` status row. Only that specific allowlist de-auth is a recognized suspension;
any other invalid config still fails honestly with no send.

**Reducing controls stay available.** `validate_policy` requires collector authorization only for an
**enabled** policy (a disabled one is never emitted), so `set_enabled(false)` always works to stop a
previously active copy. `set_raw_approval(false)` tolerates `CollectorNotApproved` (a revoke is never
blocked). Enabling or approving an unapproved collector remains a hard `collector_not_approved` error.

**Tests (actual clearing path, production capture/ACK):** `narrowed_allowlist_clears_the_collector_policy`
(collector A + archive B, de-auth A → `snapshot()` is `Ok`, A absent, B present, revision advanced,
`suspended_policy_ids()==[A]`; membership captured via the production `reconcile::capture_send`; an ACK
marks only B applied, A stays `None`), `revoke_and_disable_survive_a_narrowed_allowlist` (disable +
raw-revoke succeed; re-enable is refused), `enable_or_approve_unauthorized_collector_is_a_hard_error`,
and `snapshot_is_a_single_db_operation` (I1: exactly one `Database::run`, not three).

### B2/B3 — truthful suspended status (final residual)

The final review (B1 CLOSED / APPROVE_COMPONENT for the data path) left two operator-truthfulness
residuals, now fixed with no DTO/schema/HTTP change:

- **B2 (Important) — suspended policy showed "Applied".** A suspended (de-authorized collector)
  policy kept `applied_revision == desired_revision`, so the shipped `applied >= desired` badge showed
  "Applied / On" for a copy the Guard had cleared. Fix: `snapshot_with_omitted()` returns the
  **immutable omitted identities** (id + desired token) from the same atomic read; the successful
  clearing ACK clears them with `UPDATE mirror_policies SET applied_revision=NULL WHERE id=?1 AND
  desired_revision=?token` in the same transaction as the global applied update. The exact-version
  guard means a stale ACK never clears a newer version's applied state, and a concurrent edit/
  reapprove is not clobbered. `applied_revision` now reads `null` → the existing UI heuristic renders
  "Pending apply", truthfully. Tests: `suspended_policy_reports_no_applied_revision` (collector A +
  archive B, de-auth A, clearing ACK → A `None`, B applied), `stale_ack_does_not_clear_a_newer_version`.
- **B3 (Minor) — suspension row every tick.** The suspension status row was written every 2 s while
  suspended, flooding the 200-row history in ~7 min. Fix: it is now recorded only while an apply is
  **pending** (after the `needs_apply` gate, so a successful clearing is never contradicted),
  deduped by `(revision, code)` via `Repository::latest_status`, with a distinct `collector_suspended`
  code (not "failed apply"). No new unbounded in-memory state. Dedupe is keyed on `(revision, code)`: a
  repeated tick at the same revision writes nothing; any snapshot-affecting change (which bumps the
  global revision) writes a fresh row. Test: `suspension_status_is_deduped`.

Guard-unreachable still never claims cleared: `apply_mirror` returns before any status write when the
socket/status is absent, so `desired > applied` and the last error remain the honest signal.

## Wire / domain / API shape

`MirrorSnapshot.revision` stays a `u64` (now the global counter; documented). No proxy proto change.
The only API changes are the additive `has_enabled_policy` rename and the `409` status codes; the
`PolicyView.limits` additive field is unchanged. OpenAPI regenerated and `check-contracts.sh` passes.
Domain model untouched (Core delegates to the frozen validator).

## Focused regressions (RED→GREEN, pure SQLite, no Guard/network)

All in `apps/hydra-core/src/modules/mirroring/service/tests.rs` and
`infrastructure/guard_client/tests.rs`; run with `cargo test -p hydra-core --lib`.

| # | Test | Asserts |
|---|---|---|
| R1 | `every_mirror_mutation_advances_the_snapshot_revision` | every mutation (incl. non-max edit/delete) strictly increases the global revision |
| R2 | `ack_marks_only_the_acknowledged_snapshot` | a policy created after send stays `None` |
| R3 | `pending_after_apply_clears_applied_revision` | apply → edit into pending → stored `None` (M1) |
| R4 | `concurrent_updates_at_the_same_revision_conflict` | exactly one `Ok`, one `Conflict`, revision +1 (M2) |
| R5 | `destination_rename_preserves_credential` | rename keeps `credential_ref` (M3) |
| R6 | `disabling_a_referenced_destination_is_refused` | `409` in-use; unrelated policy still applies (M4) |
| R7 | `snapshot_rechecks_the_allowlist` | narrowed allowlist **suspends** the collector policy (omitted from a valid snapshot), not a whole-snapshot error (M5→B1) |
| R8 | `mirror_mutation_and_audit_commit_together` | happy-path 1 audit row; oversized audit rolls the mutation back (M6) |
| R9 | `empty_mirror_config_has_a_stable_revision_and_needs_one_apply` | stable revision, one apply then none (m2) |
| + | `existing_mirroring_install_gains_the_global_revision` | 0032→0034 on an existing DB seeds rev 1, first mutation → 2 |
| + | `revoking_active_raw_policy_clears_it_and_keeps_unrelated_policy` | revoke → new global revision → clearing snapshot drops old, keeps unrelated, ack gated |
| B1 | `narrowed_allowlist_clears_the_collector_policy` | de-auth collector A → `snapshot()` `Ok`, A absent, archive B present, revision advanced, `suspended_policy_ids()==[A]`, membership via production `capture_send`, ACK marks only B |
| B1 | `revoke_and_disable_survive_a_narrowed_allowlist` | disable + raw-revoke succeed after de-auth; re-enable refused |
| B1 | `enable_or_approve_unauthorized_collector_is_a_hard_error` | enabling an unapproved collector is a hard error |
| I1 | `snapshot_is_a_single_db_operation` | `repository::snapshot` is exactly one `Database::run`, not three |
| B2 | `suspended_policy_reports_no_applied_revision` | de-auth collector A + archive B → clearing ACK clears A's applied (None), B stays applied |
| B2 | `stale_ack_does_not_clear_a_newer_version` | an old omitted token cannot clear a newer version's applied state |
| B3 | `suspension_status_is_deduped` | repeated ticks at one revision write one history row; a new revision writes a fresh one |
| gap | `approve_on_enabled_deauthorized_collector_is_a_hard_error` | approving raw on an enabled de-authorized collector is a hard error |

## Evidence (source-only, this pass)

- `cargo check -p hydra-core --all-targets` and `-p hydra-core -p hydra-guard`: clean (real generated
  proto types).
- `cargo clippy -p hydra-core --all-targets -- -D warnings`: clean.
- `cargo test -p hydra-core --lib`: **488 passed / 1 ignored**; `mirroring` **35/35**, `guard_client` **9/9**, `api::` **14/14**,
  `modules::services` **32/32**, `modules::traffic` **209/209**.
- `cargo fmt` clean on owned files; `scripts/check-contracts.sh` exit 0 (deterministic OpenAPI).

**Not claimed:** runtime/VM proof, and the final root sweep (gated on the kernel new-object review and
the Guard freeze). Kernel object `732a71ce…` is still **NOT APPROVED** (B4 egress length fix pending a
new SHA); `ffd0ba2…`/`673fcf7…` must not load/package.

## Residual (peer, recorded, not silently dropped)

Guard APPROVE_COMPONENT with non-blocking residuals N1 (cutover timestamp after attach — honest
first-loss/rare old-service attribution), N2 (unreachable/teardown paths), N5 (engine current state),
N6 (opposing config snapshot). These remain in the release ledger; not claimed closed here.
