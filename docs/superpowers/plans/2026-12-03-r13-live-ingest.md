# r13 live-ingest batching — implementation plan and ledger

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans.
> Track every step with `- [ ]` / `- [x]`. One coherent working-tree patch; no
> commit, reset, rebase, worktree swap, SSH, release build or runtime.

**Goal:** Route the durable capture consumer's **live-only** lane (`capture_sequence == 0`)
through the **existing** production `Traffic::ingest(Vec<Event>)` batch primitive,
bounded by the existing 256-event `MAX_EVENTS_PER_COMMIT` cap and an explicit
256 KiB input-cost bound, so one contiguous live run inside a delivered batch opens
**one** FULL-sync transaction instead of N. This is a Core-only performance
hypothesis. It makes **no** 39 s → 15 s promise and does not change capture commits.

**Spec:** [`docs/multi-backend-r13-live-ingest-design.md`](../../multi-backend-r13-live-ingest-design.md).
**Review:** [`docs/multi-backend-r13-live-ingest-design-review.md`](../../multi-backend-r13-live-ingest-design-review.md)
(APPROVE with required S1–S5). Product truth remains `SPEC.md`; delivery order
`IMPLEMENTATION_PLAN.md`; structure `REPOSITORY_STRUCTURE.md`; rules `AGENTS.md`.

## Baseline and identity

- R12 frozen canonical source: `4328b715e13fe6d9ff3724fd2d49c45f4fcf60f4b6f5e0d60c257e359c69b37a`,
  **550 inputs**, verified with `python3 scripts/source-manifest.py --check …`.
  This hash is a source-manifest identity, not a git object; the working tree is
  dirty and **all** unrelated user work is preserved.
- Pre-edit evidence: `/tmp/opencode/hydra-r13-pre-manifest.json`,
  `/tmp/opencode/hydra-r13-pre-git-status.txt`, and verbatim pre-edit copies of the
  five scoped files under `/tmp/opencode/hydra-r13-pre/`.
- Final diff is produced against those pre-edit copies (the R12 canonical state),
  **not** against `HEAD`, whose historical diff is large and unrelated.
- Latest actual team1 w1 is R12 **FAIL 39.058 s**; live is 87.9 % of consumer wall
  time during the actual 60 s load, with two 100 %-live cycles of 6.143 s / 7.078 s.
  R11's 36.488 s is historical and is not quoted as current.

## Global constraints

- Exactly five Rust files:
  1. **new** `apps/hydra-core/src/infrastructure/proxy_client/capture/live_batch.rs`
  2. `apps/hydra-core/src/infrastructure/proxy_client/capture.rs`
  3. `apps/hydra-core/src/infrastructure/proxy_client/capture/tests.rs`
  4. `apps/hydra-core/src/infrastructure/db/mod.rs` — `#[cfg(test)]` counter only
  5. `apps/hydra-core/src/modules/traffic/ingest/consumer_probe.rs`
- Reuse `Traffic::ingest` unchanged. No `repository.rs`, crate, contract, schema,
  migration, Proxy, frontend, harness, SLO fixture or parser change in this task.
- No new queue, timer, sleep, worker, budget, channel, fsync/WAL/`synchronous`
  change, ACK change, retry change, or capture-commit change.
- `unsafe_code = "forbid"` and every existing bound stays. The buffer consumes
  `batch.events` by value; no unbounded clone.
- Live remains best-effort and never ACKs or advances the cursor. A saturated DB
  now drops the **whole** live batch rather than one event; documented and tested.
- Counter is **test-only**, per-`Database` instance, incremented **after** the
  operation returns `Ok`, never on entry and never for a refused/rolled-back `run`.
- Tests are pure DB/unit tests. No listener, Hydra process, fixture, network,
  SSH, e2e or wall-clock assertion. No runtime evidence is produced here.

## Rulings folded in before code (S1–S5)

- **S1 (probe scope).** `consumer_probe.rs` is in scope. Keep the phase total
  `live=us:` unchanged; add `Phase::hist_name()` so only the histogram is
  `live_batch[ms]`; add `Counters::live_batches` and `note_live_batch()`.
  `note_live()` still fires once per event. The operator parser update is a
  disjoint parent assignment; names are reported in the final handoff.
- **S2 (commit counter).** Increment inside `spawn_blocking` only when
  `operation(&mut guard)` returns `Ok`. A `database busy` refusal or a rolled-back
  transaction is never counted. The counter counts successful `Database::run`
  calls, not proven SQLite `COMMIT`s; in the T1 window the only successful `run`
  calls are `ingest` transactions.
- **S3 (retention).** One `ingest` call = one `enforce_bounded` pass, not N. This
  is an accepted equivalence with the already-production ≤256-event durable path.
  Bound the live batch by bytes as well as events so the single-pass maintenance
  assumption is not widened without a bound. Do not claim identical per-event
  retention; record the cost/limit in the implementation report.
- **S4 (T1 expectation).** One commit per contiguous live run in a delivered batch
  (plus one per durable chunk), not `ceil(N/256)` as a general ceiling. A delivered
  batch is ≤128 events in practice and 256 is a safety bound. T1 asserts the exact
  shape: RED `N`, GREEN `1` for one contiguous run.
- **S5 (saturation).** One `database busy` refusal loses the whole live batch.
  T4 asserts zero rows, `live_events += N`, `live_ingested` unchanged, stream `Ok`,
  commit delta `0`.

## Design of the bounded accumulator

`capture/live_batch.rs` (private to `capture`):

```rust
pub(super) const MAX_LIVE_BATCH_BYTES: usize = 256 * 1024; // mirrors repository::MAX_BATCH_BYTES
pub(super) struct LiveBatch { events: Vec<v1::Event>, bytes: usize, cap: usize, max_bytes: usize }
impl LiveBatch {
    pub(super) fn new(cap: usize) -> Self;                 // cap = MAX_EVENTS_PER_COMMIT
    pub(super) fn is_empty(&self) -> bool;
    pub(super) fn is_full(&self) -> bool;                  // events >= cap || bytes >= max
    pub(super) fn try_push(&mut self, event: v1::Event) -> Result<(), v1::Event>;
    pub(super) fn take(&mut self) -> Vec<v1::Event>;        // moves the Vec, no clone
    #[cfg(test)] pub(super) fn len(&self) -> usize;
    #[cfg(test)] pub(super) fn bytes(&self) -> usize;
}
```

- Cost estimator: the existing `capture::weight(event)` (conservative input-source
  weight already used by the reorder window). No new estimator and no projection
  clone. A single event whose own weight exceeds the byte bound is still accepted
  into an empty buffer and flushed immediately, preserving today's one-event
  behaviour instead of dropping it.
- `try_push` returns the event back when it does not fit; the caller flushes and
  retries. No event is dropped by a failed push and no unbounded clone occurs.

`capture.rs`:

- `mod live_batch;`
- `Writer::flush_live(&mut self, live: &mut LiveBatch) -> bool`: no-op on empty;
  `Phase::Live` wraps the whole flush; one `traffic.ingest(EventBatch { events })`;
  `note_live(ingested)` once per event; `note_live_batch()` once per flush;
  `Phase::ApplyLoop` afterwards; never propagates an error.
- In `apply`, accumulate `sequence == 0` events; flush **before** the first durable
  event, when the buffer is full (event or byte bound), and at the delivered-batch
  boundary (including the overflow `break` and before the resync return).
- Durable path, reorder window, chunking, cursor, ACK, notifications and error
  handling stay unchanged. `self.counters.live_only` still increments per event.

`db/mod.rs`: `#[cfg(test)] commits: Arc<AtomicU64>` and
`#[cfg(test)] commits_for_test(&self) -> u64`; increment only after `Ok`.

`consumer_probe.rs`: `live_batches` counter, `note_live_batch()`, `hist_name()`;
`Phase::Live` doc becomes "one live flush"; no phase-count change.

## Ordered tasks

### Task 0 — identity and plan
- [x] Verify R12 canonical `4328b715…`, 550 inputs.
- [x] Capture pre-edit manifest, git status and the five source files.
- [x] Write this plan/ledger with S1–S5 and the exact scope.

### Task 1 — RED: prove N live transactions
- [x] Add the test-only `Database` commit counter (increment on `Ok` only).
- [x] Add T1 to `capture/tests.rs`: one `writer.apply()` of a delivered batch with
      N=64 contiguous live events; snapshot `commits_for_test()` around it.
- [x] Run only T1; **RED recorded: `left: 64, right: 1`** (one FULL transaction per
      event).
- [x] Do not add production batching yet.

### Task 2 — minimal bounded batch (GREEN)
- [x] Add `live_batch.rs` and wire `flush_live` into `apply`.
- [x] Re-run T1; **GREEN: delta == 1** for the contiguous run.
- [x] Add T2–T7 and the probe/histogram semantics; run them.
- [x] Add direct `LiveBatch` tests: event cap, byte bound, oversize single-event
      policy, empty flush no-op, fixed 48-byte header.

### Task 3 — probe and test-only semantics
- [x] Add `live_batches`, `note_live_batch`, `hist_name`; update probe unit tests.
- [x] Assert `live_batch[ms]` is the histogram name, `live=us:` the total,
      `live_events == live_ingested == N`, `live_batches == flushes`, and
      `sum(live_batch hist) == live_batches` from the emitted line.
- [x] Add the disabled-path no-op assertion for `note_live_batch` (the existing
      disabled test asserts zero clock reads).
- [x] Keep the nine exclusive phases, residual and accounting invariants unchanged.

### Task 4 — verification
- [x] `cargo fmt --all -- --check` — exit 0
- [x] `cargo test -p hydra-core --lib` — **409 passed, 0 failed, 1 ignored**
- [x] `cargo clippy --locked --workspace --all-targets -- -D warnings` — exit 0
- [x] `cargo test --locked -p hydra-core -p hydra-proxy --no-run` — exit 0
- [x] `python3 scripts/check-architecture.py` — OK; `scripts/check-contracts.sh` —
      exit 0 (protoc descriptor, generated-OpenAPI diff, architecture)
- [x] Record every command, exit code, count and anything not run (report §4).

### Task 5 — freeze and handoff
- [x] Refresh the source manifest; hash and count derived by the tool.
- [x] Produce the diff against the pre-edit copies (path recorded in the report;
      `/tmp/opencode` was at quota, see report §5).
- [x] Update `docs/multi-backend-r13-implementation.md`.
- [x] Freeze for independent code review **before** any build or team1 run.
- [x] Report the exact new counter/histogram names for the disjoint operator-parser
      update (report §3).

## Execution record (filled in during implementation)

- RED log: `hydra-r13-t1-red-1.99.log` (`left: 64, right: 1`).
- GREEN: T1 delta 1; capture suite 53 tests; probe suite 25 tests; Core lib 409.
- One transient, unrelated failure was observed once in the full parallel lib run
  (`modules::farm::tests::schedules_keep_user_attribution_and_restart_does_not_replay_running`,
  `database busy`/lock); it passes alone (×3), as the whole farm group (×3) and in
  the final full runs. Recorded, not hidden; it is a pre-existing parallel-load
  flake in a feature this change does not touch.
- `/tmp` hit its user quota mid-run (`EDQUOT` on every write), so evidence lives in
  `/home/Technik12345/.r13/` instead of `/tmp/opencode/hydra-r13-*`.

## Required tests (deterministic, no wall clock)

- **T1 — transactions per contiguous live run.** `N` live events in one delivered
  batch. RED: commit delta `N`. GREEN: `1`. Always assert exactly `1` for this
  shape; do not encode `ceil(N/256)`.
- **T2 — single-vs-batch equivalence.** Same N live events into two fresh DBs:
  N single `ingest` calls vs one batched call. Identical stored message rows and
  identical `IngestResult` totals (accepted/duplicates/rejected/stale/refused).
- **T3 — poison neighbours survive.** One unstorable live event among N:
  `rejected == 1`, the other N−1 rows present, result matches the N-call baseline.
  No per-event fallback is added because `ingest` already isolates poison.
- **T4 — saturation writes nothing.** Hold all `Database` permits
  (`exhaust_for_test`), apply N live events: zero rows, `live_events += N`,
  `live_ingested` unchanged, stream `Ok`, commit delta `0`. Whole-batch drop is the
  documented policy.
- **T5 — mixed order and cursor safety.** `[live A, live B, durable C, live D]`:
  A/B/D rows exist, C commits, cursor/ACK only at C's sequence, `live_only == 3`.
  A second scenario drops `capture_ack` so C's durable commit fails **after** the
  A/B live flush: A/B exist, C absent, no ACK — proving flush-before-durable.
- **T6 — truthful probe.** N live events: `live_events == live_ingested == N`,
  `live_batches == 1`, one `live` phase span and one `live_batch[ms]` sample;
  summary contains `live=us:` and `live_batches=1` and not `live[ms]:`.
- **T7 — bounds and fairness.** Direct `LiveBatch` tests: 256-event cap, 256 KiB
  byte bound, a single oversize event is accepted and flushed alone, empty flush
  is a no-op. Writer test: a live-only batch leaves `window.free_events()`
  unchanged and `window.overflow()` empty; a following durable batch commits
  normally with no added waiting.

## Acceptance

- T1 RED `N`, GREEN `1`; all T2–T7 green; existing Core lib suite unchanged except
  the new tests.
- `fmt`, `clippy -D warnings`, Core+Proxy `--no-run`, and pure static
  architecture/contract checks pass.
- No runtime, Hydra, fixture, listener, network, SSH, commit, push or release build.
- New canonical source hash and file count derived from
  `scripts/source-manifest.py` after the edit; no hardcoded count.
- Independent code review is the next gate; no performance or Gate 3 claim.

## Rollback

Revert the five files (delete `live_batch.rs`, restore the four pre-edit copies).
Exact R12 behaviour returns; the renamed live histogram keeps both versions
readable and no durable state or schema changes exist.
