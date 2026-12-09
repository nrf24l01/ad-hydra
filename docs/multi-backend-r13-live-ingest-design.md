# r13 live-ingest batching — design (source-targeted, falsifiable, bounded)

**Status: DESIGN ONLY.** No code change, build, runtime, SSH or remote attempt was made. This is for
independent design review; implementation needs explicit authorisation.

**Gate 3: FAILED at r12's 39.058 s median** (60 s ceiling passed, `integrity_verified=1`, 7 848
requests, 0 errors). r11's 36.488 s is **historical** and must not be quoted as the latest result.
Artifact `d6b67242…` and source `4328b715…` are immutable.

Inputs: `docs/multi-backend-r12-phase-review.md` (independent phase review, 139 lines),
`/tmp/opencode/r12-a4-phase-repro.json`, `docs/multi-backend-team1-r12-trace.md` §Attempt 4, and the
actual sources: `capture.rs`, `capture/tests.rs`, `repository.rs`, `ingest/mod.rs`,
`ingest/consumer_probe.rs`, `db/mod.rs`.

## 1. What is actually established

Accounting closes exactly: nine exclusive phases = **123 222 722 µs**, `residual_us=0`,
`accounting_violations=0`. Counts: `events_delivered` 30 337 = `live_events` 15 148 +
`delivered_events_in_commits` 15 189; `rows_accepted` 15 189; `tx_commits` 129 = `chunk_commits`;
`ack_calls` 129 with 0 failures.

Means: live **5.470 ms/live event**, tx **202.5 ms/commit**, **117.7 rows/commit**, 1.720 ms/row.

**Three claims from the operator report are withdrawn** (review C1–C5):

| Withdrawn | Correct statement |
|---|---|
| "load = 75.0 % live, drain = 58.7 % tx" | The first 61 intervals are **not** the load: they span ~12 s warm-up, the 60.4 s load and ~29 s after. By wall time: load 11–71 s → live **87.9 %**; post-load 71–98 s → live 76.3 %; mixed 98–113 s → live 51.0 %; pure drain 113–121 s → live **0 %**, tx **92.6 %** |
| "two independent limiters (H-B)" | **Withdrawn.** One cost model plus a changing work mix explains every share: live events stop when the load stops, so tx takes over. The limiter was not shown to change |
| "1.72 ms/row predicts a 256-row commit" | 1.72 ms/row is a **mean**, mixing fixed per-commit cost with per-row work. It cannot predict a larger commit, and no per-row distribution exists |

Also: the tx and `commit_events` histograms are **marginal** counts and **cannot be joined** (C4) — we
cannot say which commits carried how many events. And 123.223 s is **writer-loop busy time**, not the
gate's 39.058 s (C5): "67.2 % of the 39 s is live" is a category error. Only *shares of writer time*
are measured.

## 2. The decisive source fact

`capture.rs:605-621` — the live lane calls `ingest` **once per event**:

```rust
if sequence == 0 {
    self.counters.live_only += 1;
    self.traffic.consumer_probe().phase(Phase::Live);
    let ingested = self.traffic
        .ingest(v1::EventBatch { events: vec![event], ..Default::default() })
        .await.is_ok();
    ...
```

`repository.rs:255-322` — each `ingest` call does: per-event projection, then **one** `db.run`, which
is `try_acquire_owned` on a **32-slot non-blocking** semaphore (`db/mod.rs:84`, returns
`database busy` rather than waiting), then `spawn_blocking` (`:87`), then **the single connection
mutex** (`:89-91`), then its **own** SQLite transaction with `synchronous=FULL` (`db/mod.rs:31-36`)
and one `tx.commit()` (`repository.rs:321`).

So **one live span = one FULL-sync transaction**, by construction. There is **no channel await** in
that span.

**Correction to the review's C3 wording:** `sync_data` and `save_state` do **not** exist in Core. They
are Proxy spool operations (`apps/hydra-proxy/src/telemetry/capture_spool/*`). Core's per-event cost
is exactly: projection + non-blocking semaphore + `spawn_blocking` + connection mutex + one SQLite
FULL transaction. `tx` brackets the capture `db.run` and therefore includes the **same mutex**, which
is why the two phases are **coupled** and their shares are not independent costs.

**New finding worth stating (review §3):** two cycles of **6.143 s and 7.078 s** were **100 % live,
0 % tx**, and the live histogram has **no** span ≥ 256 ms. So each long cycle is the sum of many
sub-256 ms live spans, not one blocking call — consistent with many serial per-event transactions
inside one coalesced cycle. The exact events-per-cycle cannot be derived from marginal histograms, so
**no per-event figure is quoted for those cycles.**

## 3. The falsifiable hypothesis

Batching ready live events into one `ingest` call removes, per event after the first: one
`db.run` (semaphore acquire + `spawn_blocking` handoff + mutex acquisition) and one FULL-sync
transaction. It does **not** reduce projection work, and it does **not** touch capture commits.

Whether that is enough to move 39.058 s toward 15 s depends on the projection-vs-transaction split,
**which has not been measured**. This design therefore claims a **mechanism**, not an SLO pass:
transaction count falls by construction; the measured outcome decides whether more is needed.

Per manager decision, there is **no extra measurement-only release** to split that cost first: one
transaction per live event is already proven by source construction, and pure DB tests can prove the
count and the semantic equivalence locally.

## 4. The change

Accumulate consecutive `sequence == 0` events inside **one delivered batch** and `ingest` them
together. Flush points, in order:

1. **before any durable event** (`sequence != 0`) — so a live event delivered before a durable event
   is still ingested before that durable work, exactly as today;
2. **when the buffer reaches `MAX_EVENTS_PER_COMMIT` (256)** — the existing cap that `ingest` already
   enforces (`repository.rs:256`), so no new bound is invented;
3. **at the end of the delivered batch**, including the early `break` on reorder-window overflow.

**No timer, no waiting, no cross-batch accumulation, no new channel.** A live event is flushed within
the delivered batch that carried it, so added latency is zero — only the grouping changes.

**Yield on the first Capture event** (manager's constraint): a live flush never delays a capture
event's own path, and the batch size never exceeds the existing `MAX_EVENTS_PER_COMMIT`. We do not
introduce a larger budget that could extend a long capture's starvation.

`ConsumerConfig::max_batch_events` is 128 (`capture.rs:95`), so a flush in practice carries at most
one delivered batch; 256 is a safety bound, not a target.

**Placement.** A focused module
`apps/hydra-core/src/infrastructure/proxy_client/capture/live_batch.rs` (~60 lines) owns the
accumulator; `capture.rs` keeps its loop and gains push / flush-before-durable / flush-at-end. This
follows the existing `capture/` sub-module layout instead of growing the 865-line `capture.rs`.

## 5. Semantics, stated exactly

**Which events batch.** Only `capture_sequence == 0`, only within one delivered batch. `ingest`'s
`prepare` dispatches **per event** (`ingest/mod.rs:86-108`: `Payload::Capture` → `Prepared::Capture`,
everything else → `Prepared::Legacy`), so **mixed live kinds batch safely**. Durable events keep
their reorder window, chunking, commit and ACK path untouched.

**Poison.** `ingest` pre-filters poison per event and returns `Ok` with `rejected = n`; good events
commit, the bad one is counted. The live lane keeps `note_live` per event. **If a future change ever
made poison require whole-batch rollback, the lane must fall back to per-event calls** so drop
visibility is preserved — that is a hard constraint in the plan, not an option.

**Rollback.** One transaction per `ingest`; on error the `Transaction` drops and SQLite rolls back, so
a failed batch writes **nothing**. No partial-batch write is possible and no new rollback path is
added.

**Errors stay swallowed.** The live lane is best-effort today (`is_ok()`); it must remain so. A failed
live batch never fails the capture stream, never touches the durable cursor, never ACKs.

**Ordering.** Within a flush, `ingest` preserves input order and publishes after commit in that
order; index notifications stay **once per committed event**. Across lanes, flush-before-durable
preserves "live before the durable event that followed it". Two live flushes in one batch keep
arrival order.

**Quota.** `IngestResult::quota_exhausted` is informational and per batch; batching may report a
saturated service **once** instead of N times. Nothing durable depends on it (live never ACKs and
never advances the cursor). Documented and accepted.

**Fairness.** Delivered-batch count (`MAX_COALESCE_BATCHES`), durable chunk size and commit timing are
unchanged. Batching **reduces** live transactions, so the single writer holds the mutex less often and
durable commits contend *less*. A live flush is bounded by 256 events — already a supported `ingest`
bound — so it cannot hold the lock longer than an existing normal-telemetry batch.

**Memory.** The buffer consumes `batch.events` (`for event in batch.events`), so no clone and no new
channel; receive-queue byte permits are released exactly as today.

## 6. Probe and counter semantics — pinned before code

The r12 probe stays ON, the r11 tracer stays OFF, so r13 is comparable.

**`Phase::Live` will wrap the whole flush.** That makes the `live` histogram a **batch** duration, not
a per-event duration. Comparing it silently to r12's per-event histogram would be a false
improvement, so the metric must be renamed explicitly:

| Metric | r12 | r13 | Rule |
|---|---|---|---|
| `live` total | per-event sum | per-flush sum | total live *time* stays comparable |
| `live[ms]` histogram | per-event span | **`live_batch[ms]`**, batch span | **renamed**, never compared across versions |
| `live_events` | 1 per event | 1 per event | unchanged, still a true event count |
| `live_batches` | — | **new**, additive | counts flushes only |

`note_live(ingested)` keeps firing **once per event**, so `live_events`/`live_ingested` remain event
counts and `live total ÷ live_events` stays a truthful per-event mean. The nine exclusive phases and
the `residual_us`/`accounting_violations` invariants are unchanged. Any per-batch duration is
published under a **new name** with its own denominator, never folded into an existing one.

## 7. Deterministic tests (no timing thresholds)

Pure DB/unit tests; no network, Hydra, fixture or clock assertions.

**T1 — transaction count (RED first).** A `#[cfg(test)]` commit counter on `Database`, incremented in
`run()` (which `ingest` calls exactly once per transaction), with `commits_for_test()`, following the
`exhaust_for_test()` precedent (`db/mod.rs:100`). Snapshot immediately before and after one
`writer.apply()` of a delivered batch with N live events; the test is single-threaded and the live
lane's only `db.run` is `ingest`, so attribution is exact. **RED today: delta == N. GREEN after:
delta == ceil(N / flush cap).**

**T2 — persistence equivalence.** Ingest the same N live events into two fresh DBs, once as N
single-event calls (today's shape) and once as one batched call. Assert identical stored rows
(per-flow ordinals, message identity, byte counts) and identical `IngestResult` totals.

**T3 — poison isolation unchanged.** One unstorable live event (empty `service_id`) among N: assert
`rejected == 1`, the other N-1 rows present, and the result matches the N-call baseline.

**T4 — failure writes nothing, stream still Ok.** Force `db.run` failure (`exhaust_for_test`),
`apply()` N live events, assert **zero** rows, `live_events += N`, `live_ingested` unchanged, stream
returns `Ok`.

**T5 — ordering across lanes.** Batch `[live A, live B, durable C, live D]`: two live commits around
the durable chunk, A/B visible before C commits, D after, cursor/ACK unchanged at C's sequence.

**T6 — probe truthfulness.** After N live events: `live_events == live_ingested == N`; one `live`
span per flush; `live_batches == flushes`. Guards against inflating rows or losing per-event
accounting.

**T7 — fairness.** A live-only batch leaves `window.free_events()` unchanged and `window.overflow()`
empty; a following durable batch commits normally.

## 8. Explicitly not changed

No change to `synchronous=FULL`/WAL, fsync settings, durable commit-then-ACK ordering, ACK semantics,
retry/idempotency, `capture_ack`, epoch handling, public API, protobuf contracts, queue/worker counts,
retention policy or SLO fixtures. No Rust, harness, source-archive, Core/Proxy binary or artifact
change. The `tx` lane is **not** touched: it is a separate change, and only if the next measurement
shows it dominant.

**Other `ingest` callers need no change:** normal telemetry already passes a whole batch
(`proxy_client/mod.rs:273`), the critical lane passes a batch (`critical.rs:80`), and the durable
capture lane batches in `commit_chunk`. **`capture.rs:613` is the only per-event caller**, which is
why this is a one-lane change.

## 9. Plan (test-first, one reviewable change)

### Scoped files — exactly four

| File | Change |
|---|---|
| `apps/hydra-core/src/infrastructure/proxy_client/capture/live_batch.rs` | **new**, ~60 lines: bounded accumulator + flush |
| `apps/hydra-core/src/infrastructure/proxy_client/capture.rs` | `mod live_batch;` + three call sites in `:605-621` |
| `apps/hydra-core/src/infrastructure/db/mod.rs` | `#[cfg(test)]` commit counter + `commits_for_test()` |
| `apps/hydra-core/src/infrastructure/proxy_client/capture/tests.rs` | T1–T7 |

### Interfaces

```rust
// capture/live_batch.rs — private to the consumer
pub(super) struct LiveBatch { events: Vec<v1::Event>, cap: usize }
impl LiveBatch {
    pub(super) fn new(cap: usize) -> Self;      // cap = MAX_EVENTS_PER_COMMIT
    pub(super) fn is_empty(&self) -> bool;
    pub(super) fn is_full(&self) -> bool;
    pub(super) fn push(&mut self, event: v1::Event) -> bool;  // false => flush first
    pub(super) fn take(&mut self) -> Vec<v1::Event>;          // std::mem::take; no capacity retained, one Vec alloc per flush
}
```

```rust
// capture.rs — one private helper on Writer
async fn flush_live(&mut self, live: &mut LiveBatch) -> bool
//   no-op on empty; phase(Live) -> ingest(one batch) -> note_live per event
//   -> phase(ApplyLoop); returns ingest success, never propagates (best-effort kept)
```

```rust
// db/mod.rs — test instrument only
#[cfg(test)] pub(crate) fn commits_for_test(&self) -> u64
```

### Ordered steps

1. **RED:** add the `#[cfg(test)]` counter plus T1/T6/T7. T1 fails (`delta == N`), T6/T7 guard
   behaviour.
2. Add `live_batch.rs` and wire the three call sites; T1/T2/T3/T5/T6 go GREEN.
3. Add T4 and confirm zero writes + `Ok` stream.
4. Full `hydra-core --lib` non-network suite; `cargo clippy -- -D warnings`; `cargo fmt --check`.
5. Rename the live histogram per §6 and update the probe docs **in the same change**, so no
   per-batch number is ever compared to a per-event one.
6. Update `docs/multi-backend-progress.md`; no runtime claim.

### Acceptance (local, deterministic)

- T1 commit delta == `ceil(N / cap)` (RED today: `N`).
- T2 byte-identical rows and identical `IngestResult` totals.
- T3 `rejected == 1`, other rows present, result matches baseline.
- T4 zero rows, `live_events += N`, `live_ingested` unchanged, stream `Ok`.
- T5 two live flushes ordered around the durable chunk; cursor/ACK unchanged.
- T6 `live_events == live_ingested == N`; one live span per flush.
- T7 `window.free_events()` unchanged.
- No test asserts wall-clock time; no SLO fixture touched.

### Then, and only then

One r13 measurement under the unchanged recipe and gates, with the same probe. It answers whether the
transaction count or projection dominates. No speedup is claimed before it.

### Rollback

The change is additive and local: reverting the four files restores exact r12 behaviour, and the
renamed live metric keeps both versions readable.

## 10. Limitations

- 2 GiB lab cgroup on a ~4 GiB host is a lab bound, not a whole-machine proof.
- Batch size is bounded by the delivered batch (≤128 in practice); a producer delivering small batches
  gets less benefit. That is a property of the existing pipeline, not something this change may "fix"
  by waiting.
- Live data stays best-effort: batching changes grouping, never durability, and never makes live
  events replayable or ACK-able.
- One unfinished cycle at shutdown remains normal and unrelated.
