# r14 Live Committed-ID Coalescer Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking. **Do not commit or push in this task.** Leave every change in the working tree; the parent manager owns integration.

**Goal:** Remove the redundant SQL transaction, retention pass and hydration for the second copy of the same live `event_id` delivered by Core's v0 and v1 telemetry subscribers, without changing the wire, the Proxy, `commit_durable`, ACK, auth/audit or the 8 s gate. Under manager ruling D1, per-event validation/projection still runs for every capped input event; only the second SQL transaction/retention is removed.

**Architecture:** A per-`Traffic` bounded FIFO membership cache of committed live Legacy IDs lives in `Arc<Runtime>` as `Arc<Mutex<CommittedLiveIds>>`. `Traffic::ingest` prepares every capped input event first (D1), filters prepared `Prepared::Legacy` IDs against the cache before `db.run`, and re-checks authoritatively inside the serialized `db.run` connection before `db.transaction()`. Accepted and duplicate Legacy rows are inserted after `tx.commit()` while the connection lock is still held. The DB stays the authority; a cache miss after eviction is only a performance miss. D2 is an explicit, bounded known-ID suppression window, not a claim of existing semantics.

**Tech Stack:** Rust stable, Tokio, rusqlite/SQLite WAL, existing `hydra-core` traffic module. No new crate, config, proto, API or status field.

**Spec:** `docs/multi-backend-r14-live-coalescer-design.md`
**Independent review:** `docs/multi-backend-r14-live-coalescer-design-review.md`
**Manager rulings:** M1, D1, D2, C1–C8, recorded in the design and DECISIONS042.

## Global Constraints

- Capacity is exactly `COMMITTED_LIVE_IDS_CAPACITY: usize = 32_768`; no TTL, no global clock; FIFO oldest-first eviction; full byte-string key (1..=128 bytes), no UUID parse, no truncation.
- The cache is per `Traffic` instance via `Arc<Runtime>`, never a `static` or global. Two independently opened `Traffic` instances are isolated; clones share.
- `with_runtime` preserves the existing cache by cloning its `Arc` (C1). It must not reset it.
- Only `Traffic::ingest` uses the cache. `commit_durable` is untouched; durable ACK/receipt semantics must not change.
- Cache only `Prepared::Legacy` live IDs for rows that were accepted or reported duplicate. Never cache rejected, refused, stale, pinned or uncommitted IDs. Never cache `Prepared::Capture`.
- Apply `ensure!(batch.events.len() <= 256)` before any cache work, including cached spam.
- **D1:** run the existing `prepare` loop for all capped input events before the cache filter. A malformed reuse must remain `rejected` and keep the existing poison warning/`indexing_dropped` path. No cheap incomplete validator.
- **M1:** carry the outer front-filter `duplicates` count into the actual `db.run` `IngestResult` initializer, then add authoritative drops to the same field.
- Lock order is connection → cache only for the authoritative path; the front filter takes only the cache and releases it before `db.run`; `prepare` runs before the lock. Never hold the cache across projection, SQL or `.await`.
- Test hooks are `#[cfg(test)]`-only and one-shot: the barrier is cleared after its two waiters pass; `fail_next_commit` resets on both success and failure; `tx_attempts` increments only at the `ingest` `db.transaction()` site.
- No new crate, `Cargo.toml`, proto, OpenAPI, HTTP endpoint, status field, config key, queue/worker budget or SLO change. No `commit_durable`/ACK change.
- No measured latency or gate claim. The 8 s / 15 s / 60 s / 90 s gates are unchanged. Last measured Gate 3 remains r12 39.058 s FAIL; r13 is UNMEASURED; r14 is NOT RUN.
- No commit, push, SSH, Hydra, local server, capture fixture, e2e or network. Pure SQLite/temp-dir unit tests only.

## Review Focus

1. **D1:** a malformed reuse of a committed ID is still `rejected`, not `duplicates`; no row is written and no first-seen valid event is dropped.
2. **D2:** a cached ID whose row retention deleted is suppressed until FIFO eviction; this is a bounded intentional extension, not existing semantics, and must not resurrect or corrupt rows.
3. **M1:** a mixed `[cached A, new B]` batch reports the cached hit as `duplicates`, not zero.
4. Two concurrent copies that both miss the front filter: exactly one may open a transaction; the second may still pay one `db.run` handoff. Assert `tx_attempts`, not `commits_for_test`.
5. A poison event sharing a batch with healthy events: healthy IDs are cached, the poison ID is not, and existing per-event counts are unchanged.
6. A capture/reparse event with a stable ID bypasses the cache entirely, in production and in the no-spool fallback.
7. Empty and all-rejected batches skip `db.run`/retention because no new row is proposed (C6); the next non-cached ingest runs retention.

---

### Task 1: Bounded committed-ID collection

**Files:**
- Create: `apps/hydra-core/src/modules/traffic/ingest/committed_ids.rs`
- Modify: `apps/hydra-core/src/modules/traffic/ingest/mod.rs` (add `mod committed_ids;` and `pub(super) use committed_ids::{CommittedLiveIds, COMMITTED_LIVE_IDS_CAPACITY};`)
- Test: same new file, `#[cfg(test)] mod tests`

**Interfaces:**
- Produces: `pub(crate) const COMMITTED_LIVE_IDS_CAPACITY: usize = 32_768;`
- Produces: `pub(super) struct CommittedLiveIds` with `new(capacity: usize) -> Self`, `contains(&self, id: &str) -> bool`, `insert(&mut self, id: &str) -> bool`, `len(&self) -> usize`.
- Produces: `impl Default for CommittedLiveIds` using `COMMITTED_LIVE_IDS_CAPACITY`.
- Produces test-only `capacity(&self) -> usize` and `estimated_bytes(&self) -> usize`.

- [x] **Step 1: Write the failing unit tests**

Add `#[cfg(test)] mod tests` with:
- `committed_ids_contains_inserts_and_reports_new`
- `committed_ids_evicts_oldest_at_capacity`
- `committed_ids_reinsert_preserves_fifo_order`
- `committed_ids_preserves_full_length_ids` (128 bytes)
- `committed_ids_preserves_unicode_full_bytes` (multi-byte UTF-8, byte length not character count)
- `committed_ids_rejects_empty_and_oversize_ids` (defensive bound; non-eligible falls back to DB validation, not a drop)
- `committed_ids_estimated_bytes_is_bounded` (32 768 typical 36-byte IDs; print `estimated_bytes`)
- `committed_ids_worst_case_bytes_is_bounded` (32 768 128-byte IDs; print `estimated_bytes`; assert a structural upper bound, not allocator RSS)

`estimated_bytes` must include, per unique ID, `id.len() + 2 * size_of::<usize>()` for the `Arc` allocation, plus `set.capacity() * (size_of::<Arc<str>>() + 1)` for hashbrown slots/control bytes, plus `order.capacity() * size_of::<Arc<str>>()`. Print both measured numbers. Do not promise 2 MiB; the worst case may be several MiB.

- [x] **Step 2: Run the tests to verify they fail**

Run: `cargo test -p hydra-core --lib committed_ids_`
Expected: FAIL — `CommittedLiveIds` and `COMMITTED_LIVE_IDS_CAPACITY` do not exist.

- [x] **Step 3: Implement the collection**

Use `HashSet<Arc<str>>` for membership and `VecDeque<Arc<str>>` for FIFO order; share one `Arc<str>` per unique ID. `insert` returns `false` when the ID is already present and does not move it. At capacity, `order.pop_front()` and `set.remove` the evicted ID before pushing the new one. `new` clamps capacity to at least 1. `insert` rejects empty or `> 128` byte IDs defensively (returns `false`; the ingest path never passes them because `prepare` already validated). `estimated_bytes` is test-only and approximate as specified.

- [x] **Step 4: Run the tests to verify they pass**

Run: `cargo test -p hydra-core --lib committed_ids_`
Expected: PASS (8 tests); both byte estimates are printed.

- [x] **Step 5: Do not commit**

Leave the new file and `ingest/mod.rs` change in the working tree. Update the ledger checkbox in Task 4.

---

### Task 2: Wire the cache, prepare-first front filter and M1

**Files:**
- Modify: `apps/hydra-core/src/modules/traffic/repository.rs` (`Runtime` at `:98-103`, `open` at `:161-206`, `with_runtime` at `:208-219`, `ingest` at `:255-327`)
- Test: `apps/hydra-core/src/modules/traffic/live_cache_tests.rs` (new focused test module; add `#[cfg(test)] mod live_cache_tests;` in `modules/traffic/mod.rs`)

**Interfaces:**
- Consumes: `CommittedLiveIds`, `COMMITTED_LIVE_IDS_CAPACITY` from Task 1.
- Produces: `Runtime { committed_live_ids: Arc<Mutex<CommittedLiveIds>>, ... }`; `with_runtime` clones this `Arc` into the replacement `Runtime` (C1).
- Produces private helper `fn prepared_live_id(item: &Prepared) -> Option<&str>` in `repository.rs`: only `Prepared::Legacy(row)` with `row.sequence_ref().is_none()`; returns `Some(&row.event_id)`.
- Produces test-only `Traffic::with_live_cache_capacity(self, capacity: usize) -> Self`, `Traffic::committed_ids_len_for_test(&self) -> usize`, `Traffic::committed_ids_contains_for_test(&self, id: &str) -> bool`, and `Traffic::tx_attempts_for_test(&self) -> u64`.
- Produces test-only `#[cfg(test)] tx_attempts: Arc<AtomicU64>` in `Runtime`, incremented at the `db.transaction()` site in Task 2; Task 3 consumes it.

- [x] **Step 1: Write the failing tests**

Add to `modules/traffic/live_cache_tests.rs` (use `setup()` from `tests.rs` or a local equivalent; all temp-dir SQLite, no network):
- `live_cache_second_identical_ingest_opens_no_transaction` — first accepted; second duplicates; `tx_attempts` unchanged; one flow row.
- `live_cache_all_cached_batch_skips_db_run` — ingest same batch twice; `commits_for_test` unchanged on second.
- `live_cache_mixed_cached_and_new_reports_front_duplicates` (**M1**) — ingest A; ingest `[A, B]`; first result `duplicates == 1`, `accepted == 1`; second `[A, B]` result `duplicates == 2`, `accepted == 0`.
- `live_cache_is_shared_by_clones` — clone shares; second clone hit has no TX.
- `live_cache_is_not_global_across_instances` — two `setup()` instances; same ID accepted twice.
- `live_cache_ignores_capture_events` — a `CaptureMessage` event ID never appears in the cache.
- `live_cache_hit_returns_duplicate_count` — second result `duplicates == batch len`, `accepted == 0`.
- `live_cache_empty_batch_skips_db_run` — empty batch: no row, no transaction, no retention; `commits_for_test` unchanged.
- `live_cache_all_rejected_batch_skips_db_run` (**C6**) — one poison event only: `rejected == 1`, `commits_for_test` unchanged.
- `live_cache_preserves_lifecycle_frame_order` — batch `[FlowOpened A, FlowOpened B]`; SSE order A then B; repeat A -> no frame.
- `live_cache_survives_with_runtime` (**C1**) — ingest A, call `with_runtime`, then A is still cached and a second ingest has no TX.

Use `FlowOpened` events with unique `event_id`s, unique `flow_id`, `service_id: "svc"`, `transport: 1`. Snapshot `t.auth.db.commits_for_test()` and `t.tx_attempts_for_test()` around the second call. Assert one `traffic_flows` row with the client endpoint. For capture, use `crate::modules::traffic::ingest::tests::capture_message`/`capture_event`.

- [x] **Step 2: Run the tests to verify they fail**

Run: `cargo test -p hydra-core --lib live_cache_`
Expected: FAIL — the cache field, accessors, prepare-first filter and M1 seeding do not exist.

- [x] **Step 3: Implement the wiring**

- Add `committed_live_ids: Arc<Mutex<CommittedLiveIds>>` to `Runtime`; update `Runtime::default`/`open` and `with_runtime` (clone the `Arc`, never reset).
- Add the test-only `tx_attempts` field and accessor; increment it immediately before `db.transaction()` so tests distinguish "no SQL" from "extra `db.run`".
- In `ingest`, keep the 256 cap first. Run the existing `prepare` loop for **all** input events first (D1), counting `rejected` and emitting the existing warnings. Then lock the cache and partition prepared rows: drop `prepared_live_id` hits, count `duplicates`; release the lock before `db.run`.
- If `prepared` is empty, return `IngestResult { duplicates, rejected, ..Default::default() }` without `db.run` (covers empty/all-cached/all-rejected; C6).
- Carry `front_duplicates` into the `db.run` closure and seed `IngestResult { rejected, duplicates: front_duplicates, ..Default::default() }` (M1). Task 3 adds the authoritative re-check.
- After `tx.commit()?`, insert persisted Legacy IDs into the cache while the connection lock is held. Detect persisted per event by `let before = result.accepted + result.duplicates;` before `ingest_legacy`, then compare after; clone `row.event_id` before moving `row`. Do not cache `Prepared::Capture`; do not cache the pinned path (no `accepted`/`duplicates` increment).

- [x] **Step 4: Run the tests to verify they pass**

Run: `cargo test -p hydra-core --lib live_cache_`
Expected: PASS (11 tests).

- [x] **Step 5: Do not commit**

Leave changes in the working tree.

---

### Task 3: Authoritative re-check, failure semantics, D1/D2 and concurrency

**Files:**
- Modify: `apps/hydra-core/src/modules/traffic/repository.rs` (`ingest` closure)
- Test: `apps/hydra-core/src/modules/traffic/live_cache_tests.rs`

**Interfaces:**
- Consumes: `CommittedLiveIds`, `tx_attempts`, `with_live_cache_capacity`.
- Produces: test-only `Traffic::set_ingest_barrier_for_test(&self, barrier: Arc<tokio::sync::Barrier>)` and `#[cfg(test)] ingest_barrier: Arc<Mutex<Option<Arc<tokio::sync::Barrier>>>>` plus `#[cfg(test)] barrier_waiters: Arc<AtomicUsize>` in `Runtime`.
- Produces: test-only `#[cfg(test)] fail_next_commit: Arc<AtomicBool>` in `Runtime`, checked with `swap(false)` immediately before `tx.commit()`; on true, return an injected error and leave the cache empty.
- Produces: one-shot barrier helper: clone the barrier under the lock, wait, and after the second waiter passes clear the slot and reset the waiter count. Later ingests must not block.

- [x] **Step 1: Write the failing tests**

Add:
- `live_concurrent_duplicate_opens_one_transaction` — `Barrier::new(2)`, `tokio::join!`; `tx_attempts == 1`; multiset `{accepted, duplicates} == {1, 1}`; do not assert which wins; document `commits_for_test` may be 1 or 2.
- `live_failed_commit_leaves_no_cache_entry` — `fail_next_commit`; first ingest `Err`; ID not cached; flag reset; retry accepted.
- `live_semaphore_busy_leaves_no_cache_entry` — `exhaust_for_test`; ingest `Err("database busy")`; ID not cached; release; retry accepted.
- `live_poison_does_not_cache_invalid_id` (**D1**) — mixed valid + valid-ID/malformed-payload batch; `rejected == 1`, `accepted == 1`, `duplicates == 0`; valid cached, poison ID not; re-ingest poison still rejected and no row.
- `live_within_batch_duplicate_counts_match_existing` — same `event_id` twice in one batch; `accepted == 1`, `duplicates == 1`, one row.
- `live_cache_eviction_falls_back_to_db_dedup` — capacity 2; ingest a,b,c; a again -> `duplicates == 1`, row count 1, `tx_attempts` increments.
- `live_cache_hit_does_not_publish_sse` — subscribe `t.events`; first ingest one frame; second no frame.
- `live_cache_hit_after_retention_flow_delete_suppresses_reinsert` (**D2/C7**) — ingest A; delete the event row with the retention flow-eviction SQL `DELETE FROM traffic_events_zstd WHERE service_id=? AND flow_id=?`; re-ingest A -> cache hit `duplicates == 1`, row count 0; document the bounded known-ID suppression window.
- `live_cache_known_id_suppression_ends_at_fifo_eviction` (**D2**) — capacity 2; ingest A; delete A's row; ingest B,C to evict A; re-ingest A -> cache miss and DB re-inserts (existing behavior after the bounded window), proving the window is bounded and retention's delete is not permanent corruption.
- `commit_durable_never_consults_the_live_cache` — use the `DurableBatch` pattern at `retention_tests.rs:475`; after `commit_durable`, cache len is 0 and ACK/cursor advances; the live cache is untouched.

- [x] **Step 2: Run the tests to verify they fail**

Run: `cargo test -p hydra-core --lib live_`
Expected: FAIL — the barrier, failure hook, re-check and TX counter are missing.

- [x] **Step 3: Implement the authoritative path**

- After the prepare-first front filter and all-cached return, `#[cfg(test)]` await the one-shot barrier if set.
- Inside `db.run`, before `db.transaction()`: lock the cache, drop every remaining `Prepared::Legacy` live row whose `row.event_id` is present, adding to `duplicates` (starting from `front_duplicates`); release the lock. If nothing remains, return `Ok((IngestResult { duplicates, rejected, ..Default::default() }, Vec::new()))` without a transaction.
- Increment `#[cfg(test)] tx_attempts` immediately before `db.transaction()`.
- Add the `#[cfg(test)] fail_next_commit.swap(false)` check immediately before `tx.commit()?`; on true, return an injected error so the transaction rolls back and the cache insert is skipped.
- Keep the post-commit cache insert inside the same connection closure.
- Keep `ingest_capture` and `commit_durable` untouched.

- [x] **Step 4: Run the tests to verify they pass**

Run: `cargo test -p hydra-core --lib live_`
Expected: PASS (all Task 2 + Task 3 tests).

- [x] **Step 5: Do not commit**

Leave changes in the working tree.

---

### Task 4: Full verification, source manifest and measured report

**Files:**
- No product files beyond Tasks 1–3.
- Create/Update: `docs/multi-backend-r14-implementation.md` with exact files, RED/GREEN commands, counts, both memory measurements, D1/D2 semantics, limitations and remaining unknowns.
- Update: `DECISIONS.md` (DECISIONS042, the next free number after 041), `docs/multi-backend-progress.md` ledger and this plan's checkboxes.

- [x] **Step 1: Run the focused suites**

Run: `TMPDIR=/home/Technik12345/.r14/tmp cargo test -p hydra-core --lib committed_ids_`
Expected: PASS (8 tests).

Run: `TMPDIR=/home/Technik12345/.r14/tmp cargo test -p hydra-core --lib live_`
Expected: PASS (all new tests).

- [x] **Step 2: Run the full Core library suite**

Run: `TMPDIR=/home/Technik12345/.r14/tmp cargo test -p hydra-core --lib`
Expected: PASS or report the exact pre-existing failures. Baseline is 409 passed, 0 failed, 1 ignored (r13). Do not claim green if unrelated failures remain.

- [x] **Step 3: Run format and lint**

Run: `cargo fmt --all -- --check`
Expected: no diff.

Run: `cargo clippy --locked --workspace --all-targets -- -D warnings`
Expected: no new warnings; report pre-existing ones separately.

Run: `cargo test -p hydra-core -p hydra-proxy --no-run`
Expected: compile success.

Run: `python3 scripts/check-architecture.py` and `bash scripts/check-contracts.sh` (pure static; no Hydra/network).
Expected: exit 0.

- [x] **Step 4: Record the measured cache estimate**

Run the two `committed_ids_*bytes*` tests with `--nocapture` and copy both printed `estimated_bytes` values into the implementation report. State that these are structural+payload accounting, not allocator RSS, and that the 128-byte worst case may be several MiB.

- [x] **Step 5: Freeze the source manifest and report**

Run `python3 scripts/source-manifest.py` before and after the change; record both hashes and file counts. Baseline is `4700cb1a86edccfd94fe0e94827e5380b936848c8501ad9269066b35ebc219fb`, 551 inputs. Produce a diff package of changed/untracked source under `/home/Technik12345/.r14/` (not `/tmp`), including untracked source. Do not add a catch-all `utils.rs`. Update the ledger checkbox and DECISIONS042.

- [x] **Step 6: Do not commit**

Leave every change in the working tree. The parent manager owns integration, release build and team1 runtime.

---

## Self-Review Notes

- Spec coverage: design §4 maps to Tasks 2–3; §5 D1/D2 semantics map to Task 3 tests; §3 cache shape maps to Task 1; §7 instrumentation maps to the `#[cfg(test)]` TX counter and Task 4.
- Type consistency: `CommittedLiveIds::new/contains/insert/len` are used identically in every task; `tx_attempts_for_test`, `committed_ids_len_for_test`, `committed_ids_contains_for_test`, `with_live_cache_capacity` and `set_ingest_barrier_for_test` are defined once and not renamed.
- No new public API, proto, config, queue or worker budget. `commit_durable`, `ingest_capture`, the Proxy and the 8 s gate are explicitly out of scope.
- No commit/push/SSH/subagent/runtime in this plan.


---

## Ledger — execution record (2026-12-03)

- [x] Task 1: 8/8 collection tests. RED was the missing type; GREEN measured
      typical 3 203 072 B / worst-case 6 217 728 B.
- [x] Task 2 + Task 3: 23 live-cache tests pass. Structural RED proven against the
      real `ingest` code (duplicate TX 2, M1 `(1,0,0)`, D1 poison muted), then
      restored byte-identically and GREEN.
- [x] Task 4: Core lib 440 passed / 0 failed / 1 ignored; fmt, clippy `-D warnings`,
      core+proxy `--no-run`, architecture and contracts clean. Source frozen at
      `760f02c5adbe605661fd3866cb94bb163af2d53d7faa7738636d7930c34facb0` (553 inputs).
- [x] No commit, push, SSH, Hydra, fixture, e2e or network. Held for independent
      spec/quality review before any release build or team1 run.

### Release build, packaging and preflight (2026-12-03, after APPROVE BUILD)

- [x] I1: exact `4700→760` scope diff (`e0469822…`, 2 new + 3 modified) generated from
      the extracted r13 archive and verified to apply to a fresh 4700 extract and
      reproduce all five files byte-exactly; cumulative HEAD diff retained separately.
- [x] I2: fresh `cargo fmt --all -- --check` and
      `cargo clippy --locked --workspace --all-targets -- -D warnings` on the final
      760 tree, pinned 1.99.0, both exit 0; source unchanged.
- [x] One fresh release build (exit 0, 4m06s, canonical stable, kache zero activity):
      Core `57fe3ef2…` (22,364,624 B), Proxy `a0879cb3…` (12,900,064 B).
- [x] Packaged `/home/Technik12345/.r14/hydra-m1-artifacts-r14/`: PAX archive 554+127,
      stamp, provenance `bff26322…`, manifest `74f9de66…` (51), scope package.
- [x] Operator bundle `7060109b…` / manifest `7dad0c32…`; handoff `321abace…` (r14).
- [x] Whole-chain preflight PASS (stage STAGED r14 → verify PASS 8 objects → distinct
      roots → verify_staged_objects ok → run_gate.main exit 0, 6 boundaries mocked);
      parameterised suite 12/12 incl. TOCTOU negatives.
- [x] Static audit PASS_WITH_CAVEATS: default 30/0/3, trusted 31/0/2.
- [x] No commit/push/SSH/subagent/Hydra/fixture/e2e/network. Held for independent
      artifact review before any team1 run.
