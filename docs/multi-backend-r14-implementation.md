# r14 — live committed-ID coalescer: implementation report

Date: 2026-12-03. **Implemented and locally verified under TDD. No release build,
no Hydra process, no capture fixture, no e2e, no network, no SSH, no commit/push.
Held for independent spec/quality review before any release build or team1 run.**

Source baseline before this change: canonical
`4700cb1a86edccfd94fe0e94827e5380b936848c8501ad9269066b35ebc219fb`, **551 inputs**
(the r13 frozen source, including the uncommitted user-authored r13 work, which is
preserved untouched). After this change: `760f02c5adbe605661fd3866cb94bb163af2d53d7faa7738636d7930c34facb0`,
**553 inputs** (the two new source files).

Design: [`multi-backend-r14-live-coalescer-design.md`](multi-backend-r14-live-coalescer-design.md)
(updated with manager rulings M1/D1/D2/C1–C8 before coding).
Independent review: [`multi-backend-r14-live-coalescer-design-review.md`](multi-backend-r14-live-coalescer-design-review.md).
Plan/ledger: `superpowers/plans/2026-12-03-r14-live-coalescer.md` (`2026-12-03-r14-live-coalescer.md`, deleted in 06ca67d).
Decision record: DECISIONS042.

**What this claims:** a *mechanism*. The second copy of a duplicate live event now
skips the second SQL transaction and retention pass. Under manager ruling **D1** it
still pays validation/projection, so this is **not** a projection-cost elimination.
It is **not** an SLO claim, **not** a Gate 3 prediction and **not** a latency number.
Gate 3 remains **FAILED at r12's 39.058 s**; r13 is **UNMEASURED**; r14 is **NOT RUN**.

## 1. Files changed

Exactly five source files (within the manager's "may be ~12; inspect and justify"
allowance — five because the change is one isolated coalescer, no catch-all module):

| File | Change |
|---|---|
| `apps/hydra-core/src/modules/traffic/ingest/committed_ids.rs` | **new**: `CommittedLiveIds` bounded FIFO (`HashSet<Arc<str>>` + `VecDeque<Arc<str>>`), capacity 32 768, one `Arc` per unique ID, defensive 1..=128-byte bound, test-only `estimated_bytes`. 8 unit tests. |
| `apps/hydra-core/src/modules/traffic/ingest/mod.rs` | `mod committed_ids;` + `pub(super) use committed_ids::CommittedLiveIds;`. |
| `apps/hydra-core/src/modules/traffic/mod.rs` | `#[cfg(test)] mod live_cache_tests;`. |
| `apps/hydra-core/src/modules/traffic/repository.rs` | `Runtime` gains `Arc<Mutex<CommittedLiveIds>>` and `#[cfg(test)]` one-shot hooks; `with_runtime` clones the cache; `ingest` gets D1 prepare-first, the prepared-Legacy front filter, M1 count propagation, the authoritative pre-transaction re-check, the transaction-attempt counter, the one-shot commit-failure hook and the post-commit cache insert; `prepared_live_id` helper. |
| `apps/hydra-core/src/modules/traffic/live_cache_tests.rs` | **new**: 23 pure SQLite/temp-dir tests. |

Docs updated: the design, the plan, `DECISIONS.md` (DECISIONS042),
`docs/multi-backend-progress.md` ledger, and this report.

No change to: any migration/schema, `contracts/`, `Cargo.toml`/`Cargo.lock`, the
Proxy, the frontend, `commit_durable`, `ingest_capture`, retention policy, the
reorder window, the 256-event cap, fsync/WAL, auth/audit, queues or workers.

## 2. Behaviour as implemented

1. `ensure!(batch.events.len() <= 256)` runs first — cached spam cannot bypass it.
2. **D1:** the existing `prepare` loop runs for **every** capped input event first.
   Malformed events stay `rejected` and keep the existing debug/warn lines and the
   `proxy_client` poison `indexing_dropped` path.
3. A short cache lock drops prepared `Prepared::Legacy` **live** rows (`sequence`
   absent) whose full `event_id` is known, counting `front_duplicates`; released
   before `db.run`. Capture/reparse/durable rows are never eligible.
4. Empty / all-cached / all-rejected return without `db.run` (C6): no transaction,
   retention or hydration, because no new row is proposed.
5. Inside the single `db.run` connection closure, before `db.transaction()`: the
   authoritative re-check drops any remaining known ID, adding to the M1-seeded
   `duplicates`. If nothing remains, return without opening a transaction.
6. Otherwise open one transaction, run the existing per-event loop and retention.
   A `Prepared::Legacy` ID is recorded as persisted only when
   `result.accepted + result.duplicates` increased (accepted or DB-duplicate); the
   pinned, rejected, refused and stale paths do not. `Prepared::Capture` is never
   cached.
7. After `tx.commit()?`, while the connection lock is still held, insert the
   persisted IDs. A rollback/error skips this block; a `database busy` refusal never
   reaches the closure.

Lock order is always connection → cache for the authoritative path; the front
filter takes only the cache and releases it before `db.run`; `prepare` runs before
the lock. No cache lock is held across `prepare`, projection, SQL or `.await`.
A poisoned cache lock is recovered with `into_inner()`; it never fails an ingest.

## 3. Manager rulings — how each is satisfied and proven

| Ruling | Implementation | Test |
|---|---|---|
| **M1** carried front count | closure seeds `IngestResult { duplicate from front_duplicates }` then adds authoritative drops | `live_cache_mixed_cached_and_new_reports_front_duplicates` |
| **D1** poison preserved | `prepare` runs before the filter; filter keys on prepared rows | `live_poison_does_not_cache_invalid_id`, `live_cache_mixed_cached_new_and_poison_counts_match` |
| **D2** bounded known-ID suppression | FIFO holds committed IDs past retention delete; no TTL/invalidation | `live_cache_hit_after_retention_flow_delete_suppresses_reinsert`, `live_cache_known_id_suppression_ends_at_fifo_eviction` |
| **C1** `with_runtime` preserves | clones the cache `Arc` into the replacement `Runtime` | `live_cache_survives_with_runtime` |
| **C2** front lock before prepare | prepare runs before the lock is ever taken | structural (code order) + all tests |
| **C3** memory accounting | includes `Arc` header + set/queue slots; 36-B and 128-B measurements | 2 memory tests (§5) |
| **C4** one-shot hooks | barrier self-clears; `fail_next_commit` is `swap(false)`; `tx_attempts` only at the `ingest` TX site | `live_concurrent_duplicate_opens_one_transaction` (post-barrier ingest does not block), `live_failed_commit_leaves_no_cache_entry` |
| **C5** counters wording | design §4 says one reclassification only, never under D1 | doc |
| **C6** empty/all-rejected skip stated | explicit in code + design | `live_cache_empty_batch_skips_db_run`, `live_cache_all_rejected_batch_skips_db_run` |
| **C7** retention-branch delete | test uses `DELETE FROM traffic_events_zstd WHERE service_id=? AND flow_id=?` | `live_cache_hit_after_retention_flow_delete_suppresses_reinsert` |
| **C8** TX-attempt not commits | concurrency asserts `tx_attempts == 1` | `live_concurrent_duplicate_opens_one_transaction` |

## 4. TDD evidence — RED then GREEN (actual code defect, not just compile)

All RED runs were produced by **temporarily neutralizing the real production check**
in `repository.rs`, running the test, and restoring the file (verified with
`sha256sum -c`). The staged copies live under `/home/Technik12345/.r14/`.

**Snapshot honesty (M1).** The saved GREEN snapshot `repository.rs.green` is
`2ffe952e…` (106 746 B); the final reviewed file is `dce382a4…` (106 720 B). The only
delta between them is a `rustfmt` line join in `fail_next_commit_for_test` — the RED
mechanism and the restored logic are identical. So "byte-identical restore" is exact
for the pre-fmt snapshot; the final file differs only by that formatting join. The
RED counts below were captured against the pre-fmt snapshot and the same logic is in
the final file (which passes the fresh I2 fmt/clippy and the full 440-test suite).

| Test | RED (observed) | GREEN |
|---|---|---|
| `live_cache_second_identical_ingest_opens_no_transaction` | `assertion left==right: left 2, right 1` — **duplicate transaction count 2** | 1 |
| `live_cache_mixed_cached_and_new_reports_front_duplicates` | `(accepted, duplicates, rejected) = (1, 0, 0)` (front count lost) | `(1, 1, 0)` |
| `live_poison_does_not_cache_invalid_id` (raw-ID prefilter would mute poison) | `(1, 0, 0)` instead of `(1, 0, 1)` — **rejected 1 → 0** | `(1, 0, 1)` |
| `live_cache_all_cached_batch_skips_db_run`, `live_cache_is_shared_by_clones`, `live_cache_survives_with_runtime`, `live_cache_hit_after_retention_flow_delete_suppresses_reinsert`, `live_concurrent_duplicate_opens_one_transaction` | FAILED with both cache checks neutralized | pass |

The RED transaction count is the **actual `db.transaction()` site** via the
`#[cfg(test)] tx_attempts` counter, not `Database::run`'s successful-call counter.

## 5. Measured cache memory (structural + payload, not allocator RSS)

`estimated_bytes` counts, per unique ID, `id.len() + 2*size_of::<usize>()` (the
`Arc<str>` header + payload), plus `set.capacity()*(size_of::<Arc<str>>()+1)`
(hashbrown slot + control byte) and `order.capacity()*size_of::<Arc<str>>()`.

| ID shape | Entries | `estimated_bytes` |
|---|---|---|
| typical 36-byte UUID-like | 32 768 | **3 203 072** (≈3.05 MiB) |
| worst-case 128-byte | 32 768 | **6 217 728** (≈5.93 MiB) |

The earlier design's "≈3–4 MiB" is **not** a guarantee and no 2 MiB promise is made.
The structural upper accounting is ~3.1 MiB typical / ~5.9 MiB worst case; actual
process RSS may be higher because the allocator rounds allocations. This is bounded
and acceptable against the 2 GiB bounded-load target. Per-batch duplicate vectors
are bounded by the 256-event input cap.

## 6. Verification (fresh, pinned cargo/rustc 1.99.0)

All commands run from the repo root with
`/home/Technik12345/.r14/tmp` as `TMPDIR` and the repo-pinned toolchain (host
1.100 was not used). Logs under `/home/Technik12345/.r14/logs/`.

| # | Command | Result |
|---|---|---|
| 1 | `cargo test -p hydra-core --lib committed_ids_` | **PASS 8**, 0 failed |
| 2 | `cargo test -p hydra-core --lib live_` | **PASS 50** (23 new live-cache + 27 pre-existing matching `live_`) |
| 3 | `cargo test -p hydra-core --lib` | **PASS 440 passed, 0 failed, 1 ignored** (r13 baseline 409 + 31 new; the 1 ignored is pre-existing) |
| 4 | `cargo fmt --all -- --check` | **clean** |
| 5 | `cargo clippy --locked --workspace --all-targets -- -D warnings` | **clean** (only the pre-existing `hydra-core` nightly `[lints]` manifest notice) |
| 6 | `cargo test --locked -p hydra-core -p hydra-proxy --no-run` | **compile OK** |
| 7 | `python3 scripts/check-architecture.py` | **OK** |
| 8 | `bash scripts/check-contracts.sh` | **OK** (exit 0; only pre-existing `missing_lints_inheritance` warnings) |

No Hydra process, local server, `--help`, capture fixture, e2e, network or SSH test
was run. `tests/e2e`, `tests/performance`, `tests/fixtures` were not touched.

## 7. Test inventory (23 new live-cache tests + 8 collection tests)

Collection: contains/insert, FIFO eviction, re-insert does not refresh, 128-byte
full ID, Unicode byte-bound (128 B accepted, 130 B rejected), empty/oversize
rejection, typical and worst-case byte estimates.

Ingest: second-identical no TX; all-cached no `db.run`; M1 mixed cached+new; shared
by clones; not global across instances; capture ignored; hit returns duplicates;
empty no `db.run`; all-rejected no `db.run` (C6); lifecycle frame order + no replay
frame; `with_runtime` preserves (C1); concurrent one transaction (C8); failed commit
no cache entry; semaphore busy no cache entry; D1 poison not cached and still
rejected on retry; mixed cached+new+poison counters; open/message/close hydration
once + replay publishes nothing; within-batch duplicate counts; eviction falls back
to DB dedup; hit publishes no SSE; D2 retention-delete suppression; D2 FIFO-eviction
re-enables the DB path; `commit_durable` never touches the cache.

**D2 test scope (M2).** `live_cache_hit_after_retention_flow_delete_suppresses_reinsert`
deletes only `traffic_events_zstd` rows for the flow
(`DELETE FROM traffic_events_zstd WHERE service_id=? AND flow_id=?`), not the full
`retention.rs:73` flow-eviction branch (which also deletes `traffic_messages_zstd` and the
`traffic_flows_zstd` row). This is deliberate and sufficient: the cache key is the
`event_id` and the suppression is independent of whether the flow row survives, so the
event-row delete proves the D2 behavior the design reasons about. It does **not** claim
to exercise the complete flow-eviction SQL branch; the design's D2 argument does not
depend on the flow row being gone.

## 8. Limitations and remaining unknowns

* **Projection is not eliminated** on a cache hit (D1). The measured benefit is one
  fewer FULL-sync transaction, one fewer retention pass and one fewer hydration pass;
  it is not a projection saving. No projection-cost number is claimed.
* **D2 is a new bounded behavior.** A known committed ID re-delivered after retention
  deleted its row is suppressed for up to the 32 768-entry FIFO window. This is
  intentional and recorded in DECISIONS042; it is *not* claimed as existing live
  semantics. First-seen events are unaffected; retention's right to delete is intact.
* **No production counter** for cache hits is added. A future direct production proof
  would need a test-free atomic in the existing `ConsumerProbe`, never a new API; this
  change deliberately does not add one.
* **No runtime evidence.** Whether removing the duplicate transaction brings the 8 s
  metadata visibility under the gate is **unknown** and unmeasured. Gate 3 is still
  r12's 39.058 s FAIL; r13 is UNMEASURED; r14 is NOT RUN.
* **Allocator RSS** is not measured; §5 is structural accounting.
* The r13 Core comment at `proxy_client/mod.rs:82-86` still claims v1 replaces the live
  broadcast "instead of" adding to it. This is the stale-doc defect flagged by the
  ownership review; it is documentation-only and was **not** edited here to keep the
  coalescer patch isolated. It is recorded as a follow-up, not silently fixed.

## 9. Frozen artifacts and evidence labels

* Pre-change source manifest: `4700cb1a…`, 551 inputs (extracted from the approved
  r13 source archive `d23ba32e…`; recomputed and verified).
* Post-change source manifest:
  `760f02c5adbe605661fd3866cb94bb163af2d53d7faa7738636d7930c34facb0`, 553 inputs.
* **r14 scope diff** (exact `4700 → 760`, 2 new + 3 modified source files only):
  `/home/Technik12345/.r14/hydra-r14-scope.diff`
  (`sha256 e046982261434b3e1d988f4883c97f103f6852ac85ca15db94841814098e2051`).
  Verified: it applies to a fresh 4700 extract and reproduces all five files byte-exactly.
* **Cumulative HEAD diff** (retained as history, **not** the r14 scope):
  `/home/Technik12345/.r14/hydra-r14-CUMULATIVE-head.diff`
  (`sha256 2459b80609a4dc9b4129ff4c1a2d7d7318b3fb9e2969f4efbb979c4f50e6e981`).
  It is against `HEAD` and re-includes pre-existing r12/r13 probe work; it must not be
  read as the r14 change.
* **DECISIONS doc diff** (separate; docs are excluded from the canonical source):
  `/home/Technik12345/.r14/hydra-r14-decisions-doc.diff` (the DECISIONS042 addition).
* Logs: `/home/Technik12345/.r14/logs/{core-lib-tests,i2,memory}.log` (and the fresh
  build logs produced by the build task).
* Working tree only. **No commit, push, release build or team1 run by the implementer.**
  The release build is a separate, manager-authorized task recorded in
  `multi-backend-r14-build.md`.
