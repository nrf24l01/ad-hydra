# r13 — live-ingest batching: implementation report

Date: 2026-12-03. **Implemented, locally verified, code-review approved, release
built, packaged and statically audited.** No team1 runtime, no capture fixture, no
network, no SSH, no commit or push. Gate 3 remains **FAILED at r12's 39.058 s**;
r11's 36.488 s is historical and is not quoted as current.

Build, packaging and static artifact audit are in
[`multi-backend-r13-build.md`](multi-backend-r13-build.md): binaries
`0b3859fb…` (Core) and `a0879cb3…` (Proxy), canonical still `4700cb1a…`, audit
`PASS_WITH_CAVEATS` (31 PASS / 0 FAIL / 2 NOT_CHECKED trusted).

Design: [`multi-backend-r13-live-ingest-design.md`](multi-backend-r13-live-ingest-design.md).
Design review: [`multi-backend-r13-live-ingest-design-review.md`](multi-backend-r13-live-ingest-design-review.md)
(APPROVE with required S1–S5, all folded in below).
Frozen code review: [`multi-backend-r13-code-review.md`](multi-backend-r13-code-review.md)
(**APPROVE BUILD** at `4700cb1a…`, 551 inputs; no source fixes required).
Plan/ledger: `superpowers/plans/2026-12-03-r13-live-ingest.md` (`2026-12-03-r13-live-ingest.md`, deleted in 06ca67d).

**What this change claims:** a *mechanism*. One contiguous live run inside one
delivered batch now opens **one** SQLite FULL-sync transaction instead of one per
event. It does **not** claim 39 s → 15 s, does not touch capture commits, and does
not predict the next measurement's outcome.

## 1. What was built

| File | Change |
|---|---|
| `apps/hydra-core/src/infrastructure/proxy_client/capture/live_batch.rs` | **new** (104 lines): bounded, non-cloning live accumulator + the 256 KiB input-weight bound |
| `apps/hydra-core/src/infrastructure/proxy_client/capture.rs` | `mod live_batch;`, `Writer::flush_live`, three flush points in `apply` |
| `apps/hydra-core/src/infrastructure/proxy_client/capture/tests.rs` | T1–T7 + direct accumulator tests + summary-contract test |
| `apps/hydra-core/src/infrastructure/db/mod.rs` | `#[cfg(test)]` per-instance successful-`run` counter (`commits_for_test`) |
| `apps/hydra-core/src/modules/traffic/ingest/consumer_probe.rs` | `Phase::hist_name`, `Counters::live_batches`, `note_live_batch` |

No change to `repository.rs`, `Traffic::ingest`, the reorder window, the durable
chunk/commit/ACK path, `synchronous`/WAL, retention policy, contracts, schema,
migrations, Proxy, frontend, harness or SLO fixtures.

### Behaviour

A live-only event (`capture_sequence == 0`) is pushed into `LiveBatch` instead of
being ingested immediately. The buffer is flushed:

1. **before any durable event** (`sequence != 0`, including loss-proof events), so
   a live event delivered ahead of a durable event is still ingested first;
2. **when the buffer is full** — 256 events (the existing `MAX_EVENTS_PER_COMMIT`
   that `ingest` already enforces) or 256 KiB of input weight;
3. **at the delivered-batch boundary**, including before the resync return and on
   a durable-commit error path (so a failed durable commit does not additionally
   lose live events that were already delivered).

`flush_live` is a no-op on an empty buffer, wraps the whole flush in `Phase::Live`,
calls the unchanged `Traffic::ingest` once, calls `note_live` once per event and
`note_live_batch` once per flush, and never propagates an error. Live still never
ACKs, never advances the cursor and never publishes before commit.

The buffer moves `v1::Event` values out of `batch.events`; `take()` is exactly
`std::mem::take(&mut self.events)`, so **no clone** and **no capacity retention**:
the moved `Vec` is handed to `ingest` and the next push allocates one fresh `Vec`
per flush. There is no channel, no timer and no waiting. `try_push` leaves the
event in its slot when a flush is needed, so a refused push can never drop an
event.

### Semantics preserved (and one deliberate difference)

| Concern | Behaviour |
|---|---|
| Poison | `ingest` still filters per event and returns `Ok` with `rejected = n`; healthy neighbours commit. **No per-event fallback was added**, because the existing path already isolates poison. |
| Rollback | One `db.run` = one `Transaction`; an error drops it and nothing is written. No new rollback path. |
| Ordering | Flush-before-durable keeps "live before the durable event that followed it"; two flushes keep arrival order; index notifications stay once per committed event, after commit. |
| Cursor / ACK | Live is prepared with `None`, never advances `next_expected`, never ACKs. Unchanged. |
| Errors | Live stays best-effort (`is_ok()`); a failed live batch never fails the stream and never touches the durable cursor. |
| Saturation (**S5**) | **One** `database busy` refusal now loses the **whole** live batch instead of one event. Accepted because live is best-effort and never ACKed; asserted by T4. |
| Retention (**S3**) | One `ingest` call = **one** `enforce_bounded` pass, not N. Accepted equivalence with the already-production ≤256-event durable path. |
| Quota | `quota_exhausted` is informational and per batch; a saturated service may now be reported once per flush instead of N times. Nothing durable depends on it. |

## 2. Bounds and memory

* **Events:** ≤ 256 per flush — the existing `MAX_EVENTS_PER_COMMIT`, not a new
  budget.
* **Bytes:** ≤ 256 KiB of *input-source weight* per flush
  (`MAX_LIVE_BATCH_BYTES`), using the existing `capture::weight` estimator that the
  reorder window already uses. This mirrors the repository's `MAX_BATCH_BYTES`
  slack so the single retention pass is not widened without a bound.
* **Oversize single event:** an event whose own weight exceeds the bound is still
  accepted into an empty buffer and flushed alone. That preserves today's
  per-event behaviour; it is never dropped.
* **Measured:** `size_of::<LiveBatch>() = 48 bytes` (Vec + 3 `usize`), printed by
  `live_batch_header_is_small_and_fixed`. The probe `State` gains one `u64`; its
  existing bounded-size test still passes (≤ 4096 B).
* **Retention/overshoot, stated exactly:** the byte bound bounds *input* cost, not
  stored bytes. A row is independently capped at 65 536 B, so a flush's stored
  footprint is bounded by 256 events × the row cap in the worst theoretical case —
  the same worst case the existing durable `commit_durable` path already accepts
  with one retention pass. This change introduces **no new** worst case, but it is
  **not** identical per-event retention and is not claimed to be.
* **Fairness:** delivered-batch count, durable chunk size and commit timing are
  unchanged; the live flush is bounded by an already-supported `ingest` bound and
  runs before durable work, so it cannot extend capture starvation beyond an
  existing normal-telemetry batch.

## 3. Probe semantics — the exact contract for the operator parser

The r12 probe stays ON and the r11 tracer stays OFF, so r13 is comparable.

| Metric | r12 | r13 |
|---|---|---|
| phase total `live=us:` | per-event sum | per-flush sum (**same name, same unit**) |
| histogram `live[ms]` | per-event span | **replaced** by `live_batch[ms]` (batch span) |
| `live_events` | 1 per event | 1 per event (**unchanged**) |
| `live_ingested` | 1 per ingested event | 1 per event in a flush whose `ingest` returned `Ok` |
| `live_batches` | — | **new**, +1 per non-empty flush |

* Histogram count stays **12** (9 phases + `cycle` + `commit_events` +
  `commit_rows`). The live histogram is **renamed, not added**.
* `Phase::Live.as_str()` is still `"live"`; only `Phase::hist_name()` returns
  `"live_batch"`. The phase total and the histogram can no longer be confused.
* In production (always inside a writer cycle): `sum(live_batch hist) ==
  live_batches`, because each flush opens and closes exactly one `Live` span. The
  emitted line is asserted to satisfy this in
  `probe_reports_event_counts_and_one_batch_sample_per_flush`.
* Exact divergence cases, documented rather than forced: an **empty** flush adds
  neither a span nor a count; a flush interrupted before its closing mark (panic or
  abort between `phase(Live)` and `phase(ApplyLoop)`) adds neither; a cycle
  abandoned **after** a completed flush keeps both (the histogram is global, the
  span was already closed). A test harness that calls `Writer::apply` without
  `begin_cycle` gets counts but no histogram samples, because `phase()` is a no-op
  with no open cycle — production never does this.
* `live_ingested` is **not** "rows written": it counts events in a successfully
  ingested batch, including events `ingest` internally rejected as poison (the same
  meaning as r12's `is_ok()`). A failed flush moves N events to
  `live_events - live_ingested`, not 1.
* Live rows were never part of `rows_accepted`/`tx_commits` (those are durable
  chunk commits) and still are not.

### Exact emitted example (real line, from the writer test)

```text
probe="core_consumer" enabled=true epoch="epoch" run_id=1 buckets="approx_log2" snapshots=0 truncated=false max_snapshot_gap_us=0 longest_cycle_us=28 open_phase="none" epoch_changed=false accounting_violations=0 recv_wait=us:7 merge=us:0 apply_loop=us:14 live=us:7 prepare=us:0 tx=us:0 index=us:0 ack_rpc=us:0 ack_local=us:0 residual_us=0 events_delivered=8 batches_delivered=1 tx_commits=0 chunk_commits=0 epoch_reset_commits=0 zero_row_commits=0 commit_failures=0 rows_accepted=0 delivered_events_in_commits=0 live_events=8 live_ingested=8 live_batches=1 ack_calls=0 ack_failures=0 uncommitted_cycles=1 unfinished_cycles=0 histograms  recv_wait[ms]:[1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0] merge[us]:[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0] apply_loop[us]:[0,0,2,0,0,0,0,0,0,0,0,0,0,0,0,0] live_batch[ms]:[1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0] prepare[us]:[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0] tx[ms]:[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0] index[us]:[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0] ack_rpc[ms]:[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0] ack_local[us]:[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0] cycle[ms]:[1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0] commit_events[count]:[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0] commit_rows[count]:[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0]
```

Field order is unchanged; `live_batches=` sits between `live_ingested=` and
`ack_calls=`. `run_id`, `epoch`, snapshot and span values vary per run.

### Parser cross-check (offline, read-only)

The frozen operator parser (`parse_consumer_probe.py`, SHA256
`312ebce71aa765d214019e9cda4533bf5bdf8fd6e7a73a4972318749971df143`) was run over a
two-line sample built from the real emitted strings above
(`/home/Technik12345/.r13/r13-emission-sample.log`). Result:

```text
schema_status = READY_DECLARED   status = PARSED
mode = r13   histogram = live_batch   denominator = live_batches
denominator_check = OK   unknown_fields = []   verdict = PARSED
```

So the emission is read as r13 (batched, per-flush) with no unknown fields and the
histogram/denominator contract satisfied. The sample is a captured string, not a
runtime run; the r13 fixture remains **PENDING** until this source is frozen and the
operator runs it.

## 4. Tests and verification (actually run)

RED first, then GREEN:

| Step | Command | Result |
|---|---|---|
| RED | `cargo test -p hydra-core --lib one_contiguous_live_run_uses_one_transaction` | **FAILED** — `left: 64, right: 1` (64 live events → 64 transactions) |
| GREEN | same test after wiring | **ok**, delta **1** |
| Core lib (full, authoritative) | `cargo test -p hydra-core --lib` at 18:46:34, **after** the last source edit (`capture.rs` 18:45:28) | **409 passed, 0 failed, 1 ignored** (r12: 393 + 1 ignored) |
| Capture suite | contained in the 409 run above: **53 capture tests, all `ok`** (this is the final 53, not the earlier pre-edit 52 log) |
| Probe suite | contained in the 409 run above: **25 probe tests, all `ok`** |
| Format | `cargo fmt --all -- --check` — re-run fresh after freeze with the exit code captured (the earlier log file is legitimately 0 bytes, so it alone did not prove the exit) | exit **0**, empty output |
| Lint | `cargo clippy --locked --workspace --all-targets -- -D warnings` | exit 0 |
| Compile | `cargo test --locked -p hydra-core -p hydra-proxy --no-run` | exit 0 |
| Architecture | `python3 scripts/check-architecture.py` | `Workspace dependency boundaries and canonical protobuf: OK` |
| Contracts | `sh scripts/check-contracts.sh` | exit 0 (protoc descriptor, generated-OpenAPI diff, architecture) |

Toolchain: repo-pinned **cargo/rustc 1.99.0** for every run above (the host
`/usr/bin/cargo` is 1.100.0 and was not used for the recorded results).

New tests (all deterministic; no wall-clock assertion, no listener, no network):

| ID | Test |
|---|---|
| T1 | `one_contiguous_live_run_uses_one_transaction` — N=64 → **1** transaction; no ACK; cursor unchanged; all rows visible |
| T2 | `single_and_batched_live_ingest_store_identical_rows` — N single calls vs one batch: identical stored rows and every `IngestResult` total |
| T3 | `poison_is_isolated_inside_a_batched_live_ingest` — `rejected == 1`, N−1 rows, matches the N-call baseline |
| T4 | `a_saturated_database_drops_the_whole_live_batch_and_keeps_the_stream_ok` — zero rows, delta 0, `live_events += N`, `live_ingested == 0`, stream `Ok` |
| T5 | `live_and_durable_events_keep_their_order_and_live_never_advances_the_cursor`; `live_is_flushed_before_a_durable_commit_that_then_fails` |
| T6 | `probe_reports_event_counts_and_one_batch_sample_per_flush` — event counts, one flush, `sum(hist) == live_batches`, 12 histograms, `live=us:` present, `live[ms]:` absent |
| T7 | `live_batch_stops_at_the_existing_event_cap`, `live_batch_stops_at_the_byte_bound`, `a_single_oversize_live_event_is_flushed_alone`, `an_empty_live_flush_is_a_noop`, `a_byte_bound_live_run_flushes_in_bounded_groups`, `live_only_batch_leaves_the_reorder_window_and_durable_path_untouched`, `live_batch_header_is_small_and_fixed` |
| S1 | `live_batch_histogram_is_renamed_while_the_total_keeps_live`, `note_live_batch_counts_flushes_not_events` |

## 5. Identity, evidence, and what was not run

* Pre-edit R12 canonical verified before any edit:
  `4328b715e13fe6d9ff3724fd2d49c45f4fcf60f4b6f5e0d60c257e359c69b37a`, **550 inputs**
  (`python3 scripts/source-manifest.py --check …` → `OK`).
* **New canonical: `4700cb1a86edccfd94fe0e94827e5380b936848c8501ad9269066b35ebc219fb`,
  551 inputs**, derived by `scripts/source-manifest.py` (never hardcoded).
* Manifest-level change set vs R12: **added** `capture/live_batch.rs`; **changed**
  `capture.rs`, `capture/tests.rs`, `db/mod.rs`, `ingest/consumer_probe.rs`;
  **removed** none. Exactly the five scoped files; no other source input moved.
* Diff against the **pre-edit copies** (not `HEAD`): `/home/Technik12345/.r13/hydra-r13-source.diff`
  (1106 lines, 5 files, SHA256 `8d775849f643af4027169d9f9b8e8e21d6504f970efffdd4ba6449eddc2dfbe5`).
  Pre-edit copies and the pre-edit manifest/status are preserved under
  `/tmp/opencode/hydra-r13-pre/`, `/tmp/opencode/hydra-r13-pre-manifest.json`,
  `/tmp/opencode/hydra-r13-pre-git-status.txt`.
* **Deviation (environment, not design):** `/tmp` hit its user quota during the
  task (`EDQUOT`; a 1-byte write produces a 0-byte file), so the requested
  `/tmp/opencode/hydra-r13-*` logs/manifest could not be created. Evidence lives in
  `/home/Technik12345/.r13/` (`logs/`, `hydra-r13-source.diff`) instead. The RED log
  captured before the quota was reached is `/tmp/opencode/hydra-r13-t1-red-1.99.log`.
* All existing user work is preserved: the tracked/untracked change set differs from
  the pre-edit `git status` only by this change (plus the parent's parallel
  `docs/multi-backend-r13-operator-readiness.md`).
* **One transient failure, recorded not hidden:** the first full parallel lib run
  failed once in
  `modules::farm::tests::schedules_keep_user_attribution_and_restart_does_not_replay_running`
  with a lock/`database busy` error. It passes alone (×3), as the whole farm group
  (×3), and in every later full run. It is a pre-existing parallel-load flake in a
  feature this change does not touch.
* **Not run:** no Hydra process, no server, no capture fixture, no e2e, no network,
  no SSH, no team1. (The release build and packaging were completed **after** this
  source report and are documented in
  [`multi-backend-r13-build.md`](multi-backend-r13-build.md).) `check-contracts.sh`
  runs the `hydra-core openapi` one-shot CLI to diff the generated OpenAPI document
  and exits; it starts no listener.
* **Not claimed:** no Gate 3 pass, no throughput/latency/SLO number, no 39 s → 15 s
  promise, no capture-transaction fix, no claim that the next measurement will
  improve. The next step is the manager's artifact review, then one unchanged-recipe r13
  team1 w1 under the operator.

## 6. Rollback

Delete `capture/live_batch.rs` and restore the four pre-edit copies. Exact R12
behaviour returns. No schema, migration, contract or durable-state change exists,
so no data migration is needed. The renamed live histogram keeps r12 and r13 series
separately readable.
