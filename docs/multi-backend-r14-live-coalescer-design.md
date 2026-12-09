# r14 live committed-ID coalescer — design

Date: 2026-12-03. Design only. No product code, build, Cargo, Hydra, fixture,
network, SSH, cgroup write, subagent, commit or push. Source state: `HEAD
ff6a2ae` plus the uncommitted r13 capture changes. Positions were re-read from
the working tree; `4700cb1a` is not a commit object in this checkout.

**Decision.** Add a per-`Traffic` bounded FIFO membership cache of `event_id`s
for **live Legacy events** that were actually committed by `Traffic::ingest`.
Validation/projection runs first for every capped input event (D1); only then
are **prepared** `Prepared::Legacy` rows filtered against the cache before
`db.run`. An authoritative re-check runs inside the existing serialized
`db.run` connection critical section before `db.transaction()` begins. A
successful commit publishes the IDs while that connection serialization is
still held. No TTL, no new config, no proto/API/status change, no lane disable,
no metadata-ownership handoff. `commit_durable` is untouched, so durable capture
ACK/receipt idempotency is unaffected.

**Manager rulings (authoritative, 2026-12-03).** This design incorporates
M1 and D1/D2 plus review corrections C1–C8:

* **M1.** The outer front-filter `duplicates` count is carried into the actual
  `db.run` `IngestResult` initializer, not only the all-cached return. A mixed
  `[cached A, new B]` batch must report the cached hit.
* **D1 (poison preserved).** Prepare/validate **all** capped input events first,
  exactly as today. The cache filter runs on prepared rows, never on raw events
  before projection. Therefore a malformed reuse of a committed ID is still
  `rejected`, still drives the existing poison warning and
  `indexing_dropped`, and is never silently reclassified as a duplicate. The
  price is that projection is **not** eliminated on cache hits; only the second
  SQL transaction, retention pass and hydration are removed. No cheap
  incomplete validator is introduced. A second authoritative prepared-ID check
  inside the connection mutex, before the transaction, still guarantees that a
  concurrent copy opens no second transaction.
* **D2 (explicit bounded semantic extension).** A committed ID remains in the
  cache until FIFO eviction even if retention later deletes its row. A re-delivery
  of that known ID is therefore suppressed for at most the 32 768-entry window;
  it cannot resurrect a pruned row during that window. This is an intentional
  bounded ID-idempotency extension of the performance cache, **not** a claim
  that current live semantics already had this behavior (today a live re-delivery
  after retention deletion can re-insert). New unique IDs are never suppressed.
  The trade-off and its bounded cost are recorded in DECISIONS042. There is no
  user-facing config/API or durable storage feature; retention's right to delete
  remains intact.
* **C1–C8.** `with_runtime` preserves the cache; the front lock is released
  before `db.run` (prepare runs before the lock, so C2 is satisfied by
  construction); the memory estimate includes `Arc` headers and collection
  slots and measures both 36-byte and 128-byte IDs; test hooks are one-shot and
  `#[cfg(test)]`; §4 wording matches the D1 counter outcome; the empty/
  all-rejected retention skip is explicit; the row-delete test uses the
  retention flow-eviction SQL branch; concurrency asserts the transaction-attempt
  counter, not `commits_for_test`.

**Manager performance ruling.** This remains a *mechanism hypothesis* for
removing the redundant transaction/retention. It is **not** a projection-cost
elimination claim, not an SLO promise and not a Gate 3 prediction. The 8 s / 15 s
/ 60 s / 90 s gates, queues, workers, fsync and retention budgets are unchanged.

## 1. Problem statement (source-proven, causal share unknown)

Core opens two telemetry subscribers on the same Proxy `broadcast(1024)`:
v0 reconcile (`app.rs:246` → `proxy_client/mod.rs:81-94`, protocol 0) and v1
capture (`app.rs:258` → `proxy_client/capture.rs:230-236`, protocol 1). The
Proxy's v1 `live_lane` forwards the same non-capture event with the same
`event_id` (`grpc/telemetry.rs:427-431`, `:602`; `live_only` at `:196-200` only
zeros the sequence/epoch). Both reach `Traffic::ingest`
(`proxy_client/mod.rs:273`, `capture.rs:766`), so the second copy runs
`prepare` + one `db.run` transaction + one retention pass, then returns
`duplicates=1` at `repository.rs:805,824-826`.

Removing that redundant transaction is a **hypothesis** for reducing the
writer's `Phase::Live` and mutex contention. Under D1 the projection still runs
for a cached hit; only the second SQL transaction, retention pass and hydration
are removed. The runtime causal share of the 8 s pinned-row delay is
**unknown**; this design makes no SLO or gate promise. The 8 s gate and every
queue/worker budget stay unchanged.

## 2. Owners and exact call sites

`Traffic` is `Clone` over `Arc<Runtime>` (`repository.rs:17-28,95-103`). The
single instance created at `app.rs:200` is cloned to the v0 reconcile task,
the v1 capture consumer, and the critical path. All three reach the same
`Traffic::ingest`:

| Caller | Position | Kind |
|---|---|---|
| v0 normal telemetry | `proxy_client/mod.rs:270-291` | Legacy live batch |
| v1 live flush | `proxy_client/capture.rs:766-786` → `ingest` | Legacy live batch |
| critical loss markers | `proxy_client/critical.rs:60-80` | Legacy `Loss` batch |
| durable capture | `capture.rs:571,804` → `commit_durable` | **not** `ingest` |

`commit_durable` (`repository.rs:1604`) has its own transaction, its own
event-id conflict handling and the ACK cursor. The cache is not consulted or
populated there. A live and a durable event can share an ID only if capture
events fell back to the broadcast (no spool); the cache is scoped to
`Prepared::Legacy`, so that fallback is not cached either.

## 3. Cache shape

New focused module `apps/hydra-core/src/modules/traffic/ingest/committed_ids.rs`:

```rust
pub(crate) const COMMITTED_LIVE_IDS_CAPACITY: usize = 32_768;

pub(super) struct CommittedLiveIds {
    set: HashSet<Arc<str>>,          // O(1) membership
    order: VecDeque<Arc<str>>,       // deterministic FIFO eviction order
    capacity: usize,
}

impl CommittedLiveIds {
    pub(super) fn new(capacity: usize) -> Self;
    pub(super) fn contains(&self, id: &str) -> bool;   // full string, no parse
    pub(super) fn insert(&mut self, id: &str) -> bool; // false if already present
    pub(super) fn len(&self) -> usize;
    #[cfg(test)] pub(super) fn capacity(&self) -> usize;
    #[cfg(test)] pub(super) fn estimated_bytes(&self) -> usize;
}
```

* **Key:** the full wire `event_id` string, 1..=128 **bytes** (not characters;
  a multi-byte UTF-8 ID is bounded by its byte length). It is **not** parsed as
  a UUID: legacy and critical IDs are arbitrary strings (for example
  `critical:{epoch}:{seq}`, `critical.rs:65-73`). No truncation, no panic.
  `convert` already enforces `!event_id.is_empty() && len <= 128`
  (`repository.rs:663-670`); `project_capture` does the same via `identity`
  (`projection.rs:85, ID_MAX=128`). The cache re-checks the bound defensively;
  an empty/oversize ID is not cache-eligible and falls back to the existing DB
  validation, never to a drop. The ingest path receives
  `hydra_wire::v1::EventBatch`; `Event.event_id` is the wire `String`, not a
  domain UUID type, and is never parsed as one.
* **Storage:** `Arc<str>` shared between the set and the queue, so each unique
  ID has one string allocation and two fat pointers. No payload is retained.
  The cache is `Arc<Mutex<CommittedLiveIds>>` inside `Runtime`, so the
  `with_runtime` rebuild can clone the same cache instead of silently resetting
  it (C1).
* **Eviction:** capacity-only FIFO, no TTL, no global clock. Re-inserting an
  existing ID does not move it in the queue. At capacity, pop the oldest from
  `order`, remove it from `set`, then push the new ID. A duplicate arriving
  after eviction is a cache miss and falls back to the persistent
  `ON CONFLICT(event_id)` dedup.
* **Memory:** the exact number is measured, not promised. `estimated_bytes`
  includes, per unique ID, the `Arc` allocation header
  (`2 * size_of::<usize>()`) plus the byte payload, and includes both the set
  slot (`size_of::<Arc<str>>()` plus one hashbrown control byte) and the queue
  slot (`size_of::<Arc<str>>()`). It is a structural+payload upper accounting,
  **not** allocator RSS. Tests measure both 36-byte typical IDs and 128-byte
  worst-case IDs at 32 768 entries and print the results. The measured worst
  case can be several MiB; no 2 MiB promise is made. If the measured cost is
  unacceptable, reduce the constant; the only consequence is more DB dedup
  work.
* **Placement:** `Runtime` (`repository.rs:98-103`) gains
  `committed_live_ids: Arc<Mutex<CommittedLiveIds>>`. `Runtime` is inside
  `Arc<Traffic>`, so clones share it and two independently opened `Traffic`
  instances do not. No `static`, no process-wide singleton. `with_runtime`
  clones this `Arc` into the replacement `Runtime`; it never resets the cache.
* **Lock:** `std::sync::Mutex`, short non-await reads/inserts only. A poisoned
  lock is recovered with `unwrap_or_else(|e| e.into_inner())`; the cache is a
  performance filter and must never fail an ingest. No cache lock is held
  across `prepare`, SQL, projection or `.await`.

## 4. Ingest flow (D1 prepare-first)

`Traffic::ingest` (`repository.rs:255-327`) changes in these places. Existing
bounds, poison isolation, retention and result fields are otherwise unchanged.

1. **Input cap first.** Keep `ensure!(batch.events.len() <= 256)` at the top
   (`:256`). A cache hit can never bypass the 256-event cap, even for a batch of
   cached IDs.
2. **Prepare every capped input event first (D1).** Run the existing
   `super::ingest::prepare(event, None)` loop exactly as today. Malformed events
   increment `rejected`, emit the existing debug/warn lines, and never reach the
   cache. Healthy neighbours remain prepared. This deliberately keeps the
   poison path identical and does **not** introduce a cheap incomplete
   validator or a raw-ID fast path before projection.
3. **Front filter on prepared Legacy rows.** Lock the cache, and for each
   `Prepared::Legacy` live row (sequence absent; capture/reparse rows are never
   eligible) whose full `event_id` is present, increment `duplicates` and drop
   it. Release the lock before `db.run`. `prepare` has already run, so the lock
   is never held across projection. This removes the redundant SQL work, not
   the projection cost; no projection-elimination claim is made.
4. **All-cached / empty / all-rejected fast path.** If the front filter leaves
   nothing prepared, return
   `IngestResult { duplicates, rejected, ..Default::default() }` without calling
   `db.run`, opening a transaction, running retention or hydrating. This covers
   an empty batch and a batch whose events all failed `prepare`. **C6:** those
   cases no longer run retention because no new row is proposed; the next
   non-cached ingest runs it. This is stated explicitly, not implied.
5. **Authoritative re-check inside `db.run`, before `db.transaction()`.** Carry
   the outer `front_duplicates` into the closure (M1). The closure locks the
   cache and drops every remaining prepared `Legacy` row whose ID is present,
   adding to `duplicates`. If nothing remains, return
   `Ok((IngestResult { duplicates, rejected, ..Default::default() }, Vec::new()))`
   **without** `db.transaction()`: no SQL, no retention. This is the guarantee
   that the concurrent second copy cannot open a second transaction. The cache
   lock is released before `db.transaction()`; the only order is connection →
   cache, never cache → connection.
6. **Process and commit.** Open `db.transaction()`, run the existing per-event
   loop. For each `Legacy` event, record whether it persisted by the delta
   `(result.accepted + result.duplicates)` across the call: accepted and
   duplicate both mean the event row exists; rejected, refused, stale and the
   pinned path do not increment either, so they are not cached. `Capture`
   events are never cached. Run the existing retention/hydration code, then
   `tx.commit()?`.
7. **Publish after commit, still under the connection lock.** For every
   persisted Legacy ID, insert into the cache. If `tx.commit()` returned an
   error, the `?` has already skipped this block. Semaphore-busy failures never
   reach the closure. Release the connection lock only after the cache insert,
   so a concurrent second ingest that is waiting on the connection sees the ID
   in its authoritative re-check.

**Counters (C5).** Counter classes are unchanged; a cache hit is reclassified as
`duplicates`, exactly like the persistent `ON CONFLICT(event_id)` early return.
Under D1 the only possible reclassification is a valid prepared ID that is
already cached; a malformed reuse is still `rejected` because `prepare` runs
first. `accepted`, `rejected`, `stale`, `refused`, `quota_exhausted` keep their
meanings. `IngestResult` is unchanged. The cache adds no counter class.

## 5. Semantic resolutions

| Case | Resolution | Source |
|---|---|---|
| Cache hit for a valid reused ID | Same as the DB duplicate early return: `duplicates`, no row, no SSE | `repository.rs:805,824-826` |
| Malicious reuse with malformed payload | **D1:** `prepare` runs first for every capped input event, so a malformed reuse is still `rejected`, still drives the existing poison warning and `indexing_dropped`, and never becomes `duplicates`. It writes no row and drops no valid event. Healthy neighbours are preserved. No cheap incomplete validator is introduced. | `repository.rs:663-670`, `projection.rs:85`; `proxy_client/mod.rs:274-278` |
| Failed / rolled-back transaction | Cache insert is after `tx.commit()?`; nothing is cached. The test hook is one-shot and reset before the injected error. | `repository.rs:321` |
| Semaphore busy (`db.run` refuses) | Closure never runs; nothing is cached; the existing error propagates | `db/mod.rs:95-100` |
| Rejected poison | `prepare` fails before the cache filter, or `ingest_legacy` returns without `accepted`/`duplicates`; its ID is not cached. Healthy neighbours in the same batch are cached independently. | `repository.rs:824-860` |
| Retention deletes an event row | **D2:** the ID may remain cached until FIFO eviction. A re-delivery of that **known committed** ID is then suppressed instead of re-inserting, so it cannot resurrect a pruned row within the 32 768-entry window. This is an intentional bounded ID-idempotency extension of the performance cache, **not** a restatement of existing live semantics (today a live re-delivery after retention deletion can re-insert). It never suppresses a first-seen ID, retention's right to delete is unchanged, and no invalidation hook is added (it would need extra retention queries). After FIFO eviction the existing DB uniqueness/dedup behavior applies. | `retention.rs:73,251,293,303`; `resurrects` returns `None` for live at `repository.rs:1919-1922`; DECISIONS042 |
| Service deletion | Deleting a service edits `control_state`/attribution only; traffic rows are untouched | `services/repository.rs:420-480` |
| Core restart / new Proxy epoch | The cache is in memory and empty after restart; the DB still dedups. Normal live IDs are per-emit UUIDs, and critical loss IDs embed the epoch/sequence, so a new epoch does not reuse them. | `Traffic::open` `repository.rs:161-206` |
| Tombstones | Live events have `sequence=0`/empty epoch, so `resurrects` returns `None`; the cache is independent | `repository.rs:1911-1971` |
| Reparse / capture revisions | Reparse publishes `CaptureMessage`; in production it goes to the durable spool and `commit_durable`. The cache is `Legacy`-only, so reparse and revisions are untouched even in the no-spool fallback. | `workers/mod.rs:1567-1624`; `telemetry/mod.rs:451-490`; `capture.rs:571,804` |
| Critical loss markers | Synthetic `critical:{epoch}:{seq}` IDs are Legacy `Loss`, so they are cached; a replay is a duplicate. The critical ACK is based on the batch, not the cache. | `critical.rs:60-80` |
| Favorites / UI state | Favorites update `traffic_favorites`, not event IDs; no invalidation | `favorites.rs` |

**SSE / index timing.** The durable index is the SQL transaction: the API
reads `traffic_flows_zstd`/`traffic_messages_zstd`/`traffic_events_zstd`
through the triggers/views (`migrations/0006`, `0024`, `0025`; `Traffic::list`).
`published` is an in-memory `broadcast::Sender<Value>` sent **after** `db.run`
with `let _ =` (`repository.rs:325-327`) and is best-effort. The existing
duplicate path already returns `None` and never publishes. A cache hit is
therefore identical to a DB duplicate for SSE. If the first caller is
cancelled after commit but before the SSE send, the frame is lost today too
(the duplicate copy also would not publish); the row is committed and the API
can read it. No new recovery system is introduced.

**ACK.** `commit_durable` is not touched. Durable ACK remains "after the
transaction that covers the sequence committed" (`repository.rs:1577-1581`,
`capture.rs:838-841`). The live cache never advances or inspects the cursor.

## 6. Concurrency proof

The connection mutex in `Database::run` (`db/mod.rs:103-118`) serializes every
Core write. The sequence for two copies of the same ID is:

1. Both run `prepare` (D1) and both front-filter miss (cache empty).
2. Both call `db.run`; only one enters the connection closure at a time.
3. First closure: re-check misses, opens transaction, commits, inserts the ID
   into the cache **while still holding the connection mutex**, returns.
4. Second closure: re-check hits, drops the event, returns **without
   `db.transaction()`**. It may still have paid one `db.run` permit and
   `spawn_blocking` handoff; that is the documented "extra `db.run`, no extra
   SQL TX" case. `commits_for_test` may therefore be 2; the new
   transaction-attempt counter is 1 (C8).

Lock order is always connection → cache for the authoritative path; the front
filter takes only the cache, releases it before `db.run`, and `prepare` ran
before the lock was taken (C2). No path takes the cache then the connection, so
no deadlock. There are no in-flight waiters, reservations or new queues: the
second ingest simply re-checks after the first finishes. Concurrent copies may
both project (the front filter cannot see an uncommitted ID); only the SQL
transaction is guaranteed unique. The test barrier is `#[cfg(test)]`, one-shot
and per-instance, and is cleared after the two waiters pass (C4).

## 7. Instrumentation

No new status/API/config. The existing per-instance `ConsumerProbe`
(`ingest/consumer_probe.rs`, env `HYDRA_CONSUMER_PROBE`, default off) already
reports `Phase::Live`; cache hits make that phase fast and should show the
redundant transaction disappearing. The r13 `live_events`/`live_batches`/rows
counters keep their event/row meanings. A `#[cfg(test)]` transaction-attempt
counter is added at the `ingest` `db.transaction()` site (not the global
`db.run` counter, not `commit_durable`) so tests can distinguish "no SQL" from
"extra `db.run`". The `fail_next_commit` and barrier hooks are
`#[cfg(test)]`-only, one-shot and reset on both success and failure paths (C4).
A production `cache_hits` counter is **not** part of this change; if a later run
needs a direct production proof, it can be one atomic in the existing probe,
never a new API.

## 8. Non-goals

No Proxy `live_lane` disabling, no v1 contract change, no new proto field, no
silent metadata-ownership handoff, no `commit_durable` change, no SQL statement
cache, no row-projection optimization (D1 explicitly keeps projection on hits),
no retention rewrite, no mpsc split, no TTL, no new config/endpoint/status
field, no queue/worker/SLO change, no measured latency claim.

## 9. Key resolutions

1. **Where the authoritative check lives:** inside `db.run` before
   `db.transaction()`, and the cache insert after `tx.commit()` in the same
   closure. This is the only way to guarantee the second copy cannot open a
   transaction without in-flight state.
2. **Cache scope:** Legacy live events only. Capture/reparse/durable revisions
   bypass it, preserving stable-ID update semantics and ACK.
3. **Validation order (D1):** `prepare` runs first for all capped input events;
   the cache filters prepared `Legacy` rows. Malformed reuse stays `rejected` and
   keeps the poison warning/`indexing_dropped` signal.
4. **Cache population:** accepted **and** duplicate persisted event rows only;
   never rejected, refused, stale, pinned or uncommitted.
5. **Eviction:** capacity-only FIFO, 32 768 default, no TTL. A post-eviction
   duplicate is a performance miss, not a correctness loss.
6. **Retention row deletion (D2):** accepted as an intentional bounded
   anti-resurrection / known-ID suppression window of up to 32 768 entries; not
   claimed as existing live semantics. No invalidation hook in this minimal
   change; DECISIONS042 records the trade-off.
7. **SSE/index:** the SQL commit is the durable index; the cache may publish
   after it. The post-commit SSE is best-effort and already absent on
   duplicates. No second notification is invented; if source ever contradicts
   this, flag it rather than adding recovery.
8. **Malicious reused IDs:** ID-keyed like the DB PK; under D1 a malformed reuse
   is still `rejected` by `prepare` and never writes a row or drops a valid
   event.
9. **Instrumentation:** existing probe only; `#[cfg(test)]` one-shot hooks and
   TX-attempt counter; no new API.
