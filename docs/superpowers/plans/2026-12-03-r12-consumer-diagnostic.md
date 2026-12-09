# r12 Core Consumer Wall-Clock Diagnostic — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add a bounded, default-OFF, per-instance wall-clock accounting probe to Core's durable capture consumer so one team1 run shows how a writer cycle splits into receive/idle, live ingest, prepare, transaction, index, ACK RPC and local ACK bookkeeping.

**Architecture:** A new `ConsumerProbe` in `modules/traffic/ingest/consumer_probe.rs` holds 15 counters, 2 × 9 phase arrays (cycle-local + cumulative) and 12 fixed 16-bucket histograms behind one `Mutex`, plus a clock seam. `Traffic` owns one instance (default disabled) and installs it once from `app.rs` before the consumer is spawned. The writer holds a RAII `CycleGuard`; `commit_chunk` reports the real commit outcome; `commit_durable` marks prepare/tx/index at seams it already traces. `app.rs` emits one final flush after all joins. Nothing is measured when disabled.

**Tech Stack:** Rust 1.99, Tokio, `std::sync::{Arc, Mutex}`, `std::time::Instant`, `tracing`, `tracing-subscriber` (already a dependency), `cargo test`/`clippy`.

**Spec:** `docs/multi-backend-r12-consumer-diagnostic-design.md` (rev 3). Review: `docs/multi-backend-r12-diagnostic-design-review.md` (B1/B2 + C1–C6, all resolved below).

## Global Constraints

- Enable with **`HYDRA_CONSUMER_PROBE=1`** only — a separate variable from r11's `HYDRA_CAPTURE_PROBE_PATH`. Read once at install. r12 runs with `HYDRA_CAPTURE_PROBE_PATH` unset, so `IngestTrace` stays off; the run is explicitly **not** like-for-like with the r11 trace and proves no performance fix.
- **Every** diagnostic event uses `target: "hydra_core::app"` so the run's `RUST_LOG='hydra_core::app=info,…'` captures it. No event may rely on its module path target.
- Disabled path: one `Option` branch per seam, **no `Instant::now()`**, no lock, no allocation.
- No behaviour change: no queue, worker, priority, encoder, fsync, ACK-order, select-bias, sleep or scheduling change. No snapshot or log while the probe mutex is held; no I/O or DB call from the probe.
- Do not touch `apps/hydra-proxy/**`, `contracts/**`, `migrations/**`, `frontend/**`, harness gates (8/15/60/90 s) or the r11 trace types/labels.
- Counts are real rows/events/batches, never spool sequences and never ACK increments.
- Histogram percentiles are reported as **bucket bounds** and labelled approximate.
- Accounting is exclusive per cycle. Cumulative totals may exceed any snapshot interval; they are never compared to elapsed wall time.
- Memory is fixed arrays; the report carries the `size_of` measured by a test, not an estimate.
- Tests are pure Rust (fake clock; the temp-dir SQLite harness the capture tests already use). No Hydra process, no network, no fixtures, no process-env mutation.
- **Commit steps are conditional.** While the operator's no-commit restriction is in force, replace each `git commit` with "report the changed file list and stop".

## Review Focus

1. **Unfinished spans** — `return`, `?`, abort and unwind must all close the cycle exactly once, never fabricate a residual, and never double-count.
2. **Disabled mode** — no clock read and no lock, proven by an injected clock that counts reads.
3. **Emission reachability** — the probe event must pass the runbook `EnvFilter`; asserted without mutating process env.
4. **Commit accounting** — `rows_accepted` must come from `outcome.accepted`; a duplicate-only or loss-only transaction is a commit with zero rows.
5. **One installation, many sessions** — a second install is rejected without panicking, and a reconnect must not lose the summary.

---

### Task 1: `ConsumerProbe`, `CycleGuard`, buckets, snapshot and finish

**Files:**
- Create: `apps/hydra-core/src/modules/traffic/ingest/consumer_probe.rs`
- Modify: `apps/hydra-core/src/modules/traffic/ingest/mod.rs` (add `pub(crate) mod consumer_probe;` beside `pub(crate) mod probe_trace;`)

**Interfaces:**
- Consumes: nothing.
- Produces:
  - `pub(crate) const ENV: &str = "HYDRA_CONSUMER_PROBE";`
  - `pub(crate) const TARGET: &str = "hydra_core::app";`
  - `pub(crate) const MAX_SNAPSHOTS: u32 = 256;`, `pub(crate) const SNAPSHOT_INTERVAL_US: u64 = 1_000_000;`, `pub(crate) const BUCKETS: usize = 16;`
  - `pub(crate) enum Phase { RecvWait, Merge, ApplyLoop, Live, Prepare, Tx, Index, AckRpc, AckLocal }` with `const COUNT: usize = 9`, `fn index(self) -> usize`, `fn as_str(self) -> &'static str` (`"recv_wait"`, `"merge"`, `"apply_loop"`, `"live"`, `"prepare"`, `"tx"`, `"index"`, `"ack_rpc"`, `"ack_local"`), `fn unit(self) -> Unit`.
  - `pub(crate) enum Unit { Micros, Millis }` with `fn divisor(self) -> u64` (1 or 1_000).
  - `pub(crate) enum CommitSource { Chunk, EpochReset }`
  - `#[derive(Clone, Copy, Debug, Default)] pub(crate) struct CycleCounts { pub events: u32, pub batches: u32 }`
  - `pub(crate) struct ConsumerProbe(Option<std::sync::Arc<Shared>>);` (Clone)
  - `pub(crate) struct CycleGuard<'a>` with `pub(crate) fn phase(&mut self, next: Phase)` and `pub(crate) fn finish(self, counts: CycleCounts)`; `impl Drop`.
  - `ConsumerProbe::from_env() -> Self`, `disabled() -> Self`, `enabled(&self) -> bool`, `begin_cycle(&self) -> CycleGuard<'_>`, `phase(&self, next: Phase)`, `note_commit(&self, source: CommitSource, events: u32, rows: u32)`, `note_commit_failure(&self)`, `note_ack(&self, ok: bool)`, `note_live(&self, ingested: bool)`, `set_epoch(&self, epoch: &str)`, `maybe_snapshot(&self) -> Option<String>`, `finish(&self)`, `take_summary(&self) -> Option<String>`.
  - `#[cfg(test)] pub(crate) fn with_clock(clock: std::sync::Arc<FakeClock>) -> Self`; `#[cfg(test)] pub(crate) struct FakeClock` with `new() -> Self`, `advance(&self, micros: u64)`, `reads(&self) -> u64`.

**Exact semantics:**
- `Shared { clock: Clock, state: Mutex<State>, finished: AtomicBool, summary: Mutex<Option<String>> }`; `enum Clock { Real(Instant), #[cfg(test)] Fake(Arc<FakeClock>) }`. `ConsumerProbe(None)` constructs no `Instant`.
- `State` holds: `cycle_phases: [u64; 9]`, `total_phases: [u64; 9]`, `open: Option<Phase>`, `last_us: u64`, `cycle_start_us: u64`, `cycle_active: bool`, `cycle_committed: bool`, `cycle_committed_source: Option<CommitSource>`, `hist: [[u64; BUCKETS]; 12]` with `HIST_CYCLE = 9`, `HIST_COMMIT_EVENTS = 10`, `HIST_COMMIT_ROWS = 11` (phases use `0..9`); the 15 counters are `events_delivered`, `batches_delivered`, `tx_commits`, `chunk_commits`, `epoch_reset_commits`, `zero_row_commits`, `commit_failures`, `rows_accepted`, `committed_events`, `live_events`, `live_ingested`, `ack_calls`, `ack_failures`, `uncommitted_cycles`, `unfinished_cycles`, the 13 counters, `epoch: String`, `run_id: u64`, `snapshots: u32`, `truncated: bool`, `last_snapshot_us: u64`, `max_snapshot_gap_us: u64`, `longest_cycle_us: u64`, `open_phase_at_snapshot: &'static str`, `residual_us: u64`, `unfinished_cycles: u64`, `uncommitted_cycles: u64`, `epoch_changed: bool`, `accounting_violations: u64`.
- `begin_cycle` (enabled): debug-close any still-open cycle as unfinished, then `cycle_phases = [0; 9]`, `open = Some(RecvWait)`, `last_us = now`, `cycle_start_us = now`, `cycle_active = true`, `cycle_committed = false`.
- `ConsumerProbe::phase(next)`: if `!cycle_active` return; close the open span (`elapsed = now - last_us`) into `cycle_phases[open]` and `hist[open]`, then `open = Some(next)`, `last_us = now`.
- `CycleGuard::phase(next)` is a thin wrapper over `ConsumerProbe::phase`, so call sites in `apply`/`commit_chunk` (which do not hold the guard) and in `run` (which does) share one implementation.
- `CycleGuard::finish(counts)`: close the open span, `total = now - cycle_start_us`, `spent = Σ cycle_phases`, `residual = total.saturating_sub(spent)`, `accounting_violations += (spent > total) as u64`, `total_phases += cycle_phases`, `residual_us += residual`, `longest_cycle_us = max(.., total)`, `hist[HIST_CYCLE] += total`; `events_delivered += counts.events`, `batches_delivered += counts.batches`, `if !cycle_committed { uncommitted_cycles += 1 }`, `cycle_active = false`.
- `Drop for CycleGuard`: if `cycle_active`, close the open span into `cycle_phases` and `total_phases`, `unfinished_cycles += 1`, `cycle_active = false`; **no residual**, no `longest_cycle_us` update. Never awaits.
- `note_commit(source, events, rows)`: `tx_commits += 1`; per `source` `chunk_commits`/`epoch_reset_commits` `+= 1`; `committed_events += events`; `rows_accepted += rows`; `if rows == 0 { zero_row_commits += 1 }`; `hist[HIST_COMMIT_EVENTS] += events`, `hist[HIST_COMMIT_ROWS] += rows`; `cycle_committed = true`.
- `note_ack(ok)`: `ack_calls += 1`; `if !ok { ack_failures += 1 }`.
- `note_live(ingested)`: `live_events += 1`; `if ingested { live_ingested += 1 }`.
- `set_epoch(epoch)`: on a non-empty change from a non-empty previous value set `epoch_changed = true`; always store.
- `maybe_snapshot`: if `!enabled` or `truncated` return `None`; lock; if `snapshots >= MAX_SNAPSHOTS` set `truncated` and return `None`; if `now - last_snapshot_us < SNAPSHOT_INTERVAL_US` return `None`; else update `snapshots`, `last_snapshot_us`, `max_snapshot_gap_us = max(prev_gap, now - previous_last_snapshot)`, `open_phase_at_snapshot = open.map(Phase::as_str).unwrap_or("none")`, copy the numbers out, **drop the lock**, format one line. The caller logs it.
- `finish`: once (`finished` compare-exchange); format the final line and store it in `summary`.
- Both lines start `probe="core_consumer" enabled=true epoch=… run_id=… buckets="approx_log2"`; the final line adds every counter, the 9 phase totals in µs, `residual_us`, `max_snapshot_gap_us`, `longest_cycle_us`, `snapshots`, `truncated`, `unfinished_cycles`, `uncommitted_cycles`, `epoch_changed`, `accounting_violations`, and each histogram as `name:[v0,…,v15]` with its unit.
- `bucket(value, unit_divisor) -> usize`: `d = value / divisor`; `0` if `d == 0`, else `min(15, 63 - d.leading_zeros())`.

- [ ] **Step 1: Write the failing tests** (inline `#[cfg(test)] mod tests` in `consumer_probe.rs`)

```rust
#[test] fn disabled_probe_takes_no_clock_read() { /* begin/phase/finish/note_*; clock.reads() == 0; take_summary() is None */ }
#[test] fn begin_cycle_zeroes_the_cycle_local_phases() { /* two cycles: second cycle's residual ignores the first */ }
#[test] fn phases_close_into_the_cycle_and_residual_is_exact() { /* 10/20/30 µs, total 60, residual 0 */ }
#[test] fn synthetic_overrun_increments_accounting_violations() { /* forced spent > total */ }
#[test] fn drop_closes_an_unfinished_cycle_without_a_residual() { /* unfinished_cycles == 1, residual_us == 0, no longest update */ }
#[test] fn millis_and_micros_buckets_keep_the_under_one_ms_bucket() { /* 500µs→ms bucket 0; 1500µs→ms bucket 0; 2500µs→ms bucket 1 */ }
#[test] fn bucket_overflow_is_the_top_bucket() { /* 32768→15, u64::MAX→15, 1→0, 2→1, 3→1 */ }
#[test] fn snapshots_are_capped_and_rate_limited() { /* <1s None; =1s Some; 256 then None + truncated */ }
#[test] fn snapshot_records_the_open_phase_and_max_gap() { /* open_phase_at_snapshot == "recv_wait"; gap grows */ }
#[test] fn finish_and_take_summary_are_one_shot() { /* second finish no-op; second take_summary None */ }
#[test] fn epoch_change_sets_the_flag() { /* set_epoch("a") then ("b") → epoch_changed */ }
#[test] fn two_probes_do_not_share_state() { /* independent counters */ }
#[test] fn probe_state_size_is_bounded() { /* assert size_of::<State>() <= 4096; println! the value */ }
#[test] fn probe_events_pass_the_runbook_filter() {
    // let f = tracing_subscriber::EnvFilter::new("hydra_core::app=info");
    // assert!(f.enabled(&metadata_with_target("hydra_core::app", Level::INFO)));
    // assert!(!f.enabled(&metadata_with_target("hydra_core::modules::traffic::ingest", Level::INFO)));
    // no process-env mutation
}
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `cargo test -p hydra-core --lib consumer_probe -v`
Expected: FAIL — `cannot find type ConsumerProbe`.

- [ ] **Step 3: Implement the module** per the semantics above. Formatting helpers are private `fn format_snapshot(&State) -> String` / `fn format_final(&State) -> String`, called with the lock already released.

- [ ] **Step 4: Run the tests to verify they pass**

Run: `cargo test -p hydra-core --lib consumer_probe -v`
Expected: PASS, 18 tests (the 14 above plus the M1/M5/M6 must-haves).

- [ ] **Step 5: Lint and format**

Run: `cargo fmt --all -- --check` and `cargo clippy --locked -p hydra-core --all-targets -- -D warnings`
Expected: both exit 0.

- [ ] **Step 6: Commit**

```bash
git add apps/hydra-core/src/modules/traffic/ingest/consumer_probe.rs apps/hydra-core/src/modules/traffic/ingest/mod.rs
git commit -m "feat(core): add default-off consumer wall-clock probe"
```

---

### Task 2: `Traffic` ownership, one install, writer guard, commit counts, final flush

**Files:**
- Modify: `apps/hydra-core/src/modules/traffic/repository.rs:17-24` (field), `:189-198` (`open` default), new `impl Traffic` block
- Modify: `apps/hydra-core/src/infrastructure/proxy_client/capture.rs:152-167` (`new`), `:224-240` (writer spawn), `:244-256` (drop the per-session summary), `:375-408` (`run`), `:515-529` (epoch-reset commit), `:544-554` (live), `:675-710` (`commit_chunk`)
- Modify: `apps/hydra-core/src/app.rs:200-202` (`let mut traffic` + install), `:325-352` (final flush)

**Interfaces:**
- Consumes: everything from Task 1.
- Produces: `Traffic::consumer_probe(&self) -> &ConsumerProbe`; `Traffic::install_consumer_probe(&mut self, probe: ConsumerProbe) -> bool` (true = installed, false = already installed, probe unchanged, **never panics**).

- [ ] **Step 1: Write the failing tests** in `capture/tests.rs`

```rust
#[tokio::test] async fn consumer_probe_counts_a_chunk_commit_and_changes_no_ack() {
    // enabled probe; one apply(batch of 1) → ack == [("epoch",1)], cursor == Some(1)
    // counters: tx_commits 1, chunk_commits 1, rows_accepted 1, committed_events 1
    // accounting_violations 0; residual_us >= 0
}
#[tokio::test] async fn consumer_probe_counts_a_duplicate_only_commit_as_zero_rows() {
    // apply the same batch twice → tx_commits 2, rows_accepted still 1, zero_row_commits 1
}
#[tokio::test] async fn consumer_probe_survives_a_session_reconnect_with_one_summary() {
    // drive Writer::run twice on one probe, then probe.finish()
    // take_summary() is Some and mentions both cycles; a second take_summary() is None
}
#[tokio::test] async fn install_consumer_probe_is_once_only() {
    // t.install(p1) == true; t.install(p2) == false; t.consumer_probe() is still p1
}
```

- [ ] **Step 2: Run to verify failure**

Run: `cargo test -p hydra-core --lib consumer_probe_counts_a_chunk_commit -v`
Expected: FAIL — no `install_consumer_probe`.

- [ ] **Step 3: Add ownership and the once-guard** to `repository.rs`: field `consumer_probe: ConsumerProbe`, `ConsumerProbe::disabled()` in `open`, and

```rust
impl Traffic {
    pub(crate) fn consumer_probe(&self) -> &ConsumerProbe { &self.consumer_probe }
    pub(crate) fn install_consumer_probe(&mut self, probe: ConsumerProbe) -> bool {
        if self.consumer_probe.enabled() { return false; }
        self.consumer_probe = probe;
        true
    }
}
```
Rationale to record in a doc comment: a `debug_assert!` would panic in the very test that proves reject-safety and in any debug reconnect, so the guard is a `bool` return instead.

- [ ] **Step 4: Wire `app.rs`** — `let mut traffic = …with_runtime(…);` then

```rust
let _ = traffic.install_consumer_probe(crate::modules::traffic::ingest::consumer_probe::ConsumerProbe::from_env());
if traffic.consumer_probe().enabled() {
    tracing::info!(target: "hydra_core::app", probe = "core_consumer", "core consumer probe enabled");
}
```
and after `let farm_result = farm_task.await;`, before the r11 flush:

```rust
if let Some(summary) = traffic.consumer_probe().take_summary() {
    tracing::info!(target: "hydra_core::app", %summary, shutdown_joins_complete = true, "core consumer probe summary");
}
```

- [ ] **Step 5: Wire the writer** in `capture.rs`:
  - `new`: keep the signature; add the field `probe: ConsumerProbe`, set to `traffic.consumer_probe().clone()` **before** `Self { traffic, .. }` moves it. No env read here — install already happened.
  - `run(self)`: split the existing body into `async fn run_inner(&self)` and

```rust
pub async fn run(self) {
    self.run_inner().await;
    self.probe.finish();   // exactly once, after every session ended
}
```
    This is a mechanical split: `run_inner` keeps the existing `loop`, its early `return`s and the retry sleep unchanged. `finish()` after the loop is what makes the summary survive a reconnect.
  - `Writer::run`: **clone** the probe once (`let probe = self.traffic.consumer_probe().clone();`) — a `&` borrow of `self.traffic` would conflict with `self.apply(&mut self)`. A disabled probe clone is a `None` copy. Then per iteration:

```rust
let mut cycle = probe.begin_cycle();
if let Some(line) = probe.maybe_snapshot() {
    tracing::info!(target: "hydra_core::app", %line, "core consumer probe snapshot");
}
// ... recv ...
cycle.phase(Phase::Merge);
let (batch, batches) = self.drain_ready(first, &mut receiver, &mut pending);
let events = batch.events.len().min(u32::MAX as usize) as u32;
cycle.phase(Phase::ApplyLoop);
// ... apply ...
cycle.finish(CycleCounts { events, batches: batches.min(u32::MAX as u64) as u32 });
```
  The snapshot attempt sits **after** `begin_cycle` so `open_phase_at_snapshot` is `"recv_wait"` as designed. Drop handles every early `return`; no manual cancel call exists.
  - `apply`: `phase(Phase::Live)` immediately before each live-only `ingest(..).await`, `note_live(result.is_ok())`, then `phase(Phase::ApplyLoop)`; on the epoch-reset commit add `note_commit(CommitSource::EpochReset, 0, 0)` after it returns `Ok`.
  - `commit_chunk`: take `let run_len = run.len().min(u32::MAX as usize) as u32;` at the top (before `run` moves into `DurableBatch`), then after `commit_durable` returns `Ok`, call `self.traffic.consumer_probe().note_commit(CommitSource::Chunk, run_len, outcome.accepted.min(u32::MAX as usize) as u32)`; on the error path call `note_commit_failure()`. Then `phase(Phase::AckLocal)`, `phase(Phase::AckRpc)` before `ack.ack(..).await`, `note_ack(result.is_ok())`, `phase(Phase::ApplyLoop)` after.
  - **Phase marks in `apply`/`commit_chunk` go through `ConsumerProbe::phase`** (the guard lives in `run`), so `apply`'s signature and its ~20 test call sites are unchanged; `CycleGuard::phase` delegates to the same function.
  - `session`: delete any per-session summary emission; only `CaptureConsumer::run` finishes the probe, so a reconnect never consumes the summary.

- [ ] **Step 6: Run the tests**

Run: `cargo test -p hydra-core --lib proxy_client::capture -v`
Expected: PASS — the new tests plus every existing capture test (39 total).

**As implemented (27 tests, not 19).** The review's M1–M6 added: histogram write
path in ms (M1), failed epoch-reset commit counted (M2), durable-outcome pair
(M3), real writer error path (M4), epoch reset excluded from `zero_row_commits`
(M5), and `committed_events` renamed `delivered_events_in_commits` (M6). One real
bug was found by M4: `cycle.finish` must not run when `apply` fails. If the borrow checker rejects the probe clone, the field is `ConsumerProbe` (an `Option<Arc<_>>`), so `clone()` must not be replaced by a reference.

- [ ] **Step 7: Commit**

```bash
git add apps/hydra-core/src/modules/traffic/repository.rs apps/hydra-core/src/infrastructure/proxy_client/capture.rs apps/hydra-core/src/infrastructure/proxy_client/capture/tests.rs apps/hydra-core/src/app.rs
git commit -m "feat(core): own the consumer probe on Traffic and flush it once from app"
```

---

### Task 3: Mark prepare, transaction and index in `commit_durable`

**Files:**
- Modify: `apps/hydra-core/src/modules/traffic/repository.rs:1577-1800`

**Interfaces:**
- Consumes: `Traffic::consumer_probe()` (Task 2), `Phase::{Prepare,Tx,Index}`.
- Produces: nothing new.

**Provenance note to keep in the code comment:** production `commit_durable` call sites are exactly `capture.rs:515` (epoch reset, inside `apply`) and `:683` (`commit_chunk`); every other hit is a test. `Traffic::ingest` uses its own inline transaction and never marks these phases, so the three marks fire only for the consumer. `tx`/`index` include SQLite mutex wait contended by those concurrent ingests — label, not pure SQL.

- [ ] **Step 1: Write the failing test** in `capture/tests.rs`

```rust
#[tokio::test] async fn consumer_probe_splits_prepare_tx_and_index() {
    // enabled probe; one apply(); assert total_phases[Prepare] > 0, [Tx] > 0, [Index] > 0
    // and Σ phases <= the completed cycle total
}
```

- [ ] **Step 2: Run to verify failure**

Run: `cargo test -p hydra-core --lib consumer_probe_splits_prepare_tx_and_index -v`
Expected: FAIL — those phases stay 0.

- [ ] **Step 3: Add three marks** in `commit_durable`, each immediately after the existing tracing point:
  - `Phase::Prepare` next to the `note_prepare_begin` block (`:1620-1624`).
  - `Phase::Tx` immediately before `self.auth.db.run(...)` (`:1683`).
  - `Phase::Index` immediately after `db.run` returns, before `mark_rows_at_range(CommitEnd)` (`:1748-1760`).
  Use `self.consumer_probe().phase(..)`; it is a no-op when disabled.

- [ ] **Step 4: Run the tests**

Run: `cargo test -p hydra-core --lib proxy_client::capture -v` and `cargo test -p hydra-core --lib traffic::repository -v`
Expected: PASS; existing repository/retention tests unchanged.

- [ ] **Step 5: Commit**

```bash
git add apps/hydra-core/src/modules/traffic/repository.rs apps/hydra-core/src/infrastructure/proxy_client/capture/tests.rs
git commit -m "feat(core): mark prepare, transaction and index phases in commit_durable"
```

---

### Task 4: Verify and record provenance

**Files:**
- Modify: `docs/multi-backend-r12-consumer-diagnostic-design.md` (append an "as implemented" note)

- [ ] **Step 1: Full strict checks**

```bash
cargo fmt --all -- --check
cargo clippy --locked -p hydra-core --all-targets -- -D warnings
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test -p hydra-core --lib consumer_probe -v
cargo test -p hydra-core --lib proxy_client::capture -v
cargo test -p hydra-core --lib traffic::repository -v
cargo test -p hydra-core -p hydra-proxy --tests --no-run
```
Expected: all exit 0, no new warnings. Report actual counts.

- [ ] **Step 2: Record the measured memory**

Copy the value printed by `probe_state_size_is_bounded` into the design doc. Do not restate the earlier estimate.

- [ ] **Step 3: Freeze and record provenance**

```bash
python3 scripts/source-manifest.py            # new canonical hash + file count
python3 scripts/source-manifest.py --check <new hash>
```
Record the **new** r12 hash (it must include every untracked r12 source file), note that `5bb4428b…` is retained only as the older baseline, and state explicitly that the r11 test log does **not** prove the new r12 code passes.

- [ ] **Step 4: Commit**

```bash
git add docs/multi-backend-r12-consumer-diagnostic-design.md
git commit -m "docs: record r12 probe implementation, measured size and new source hash"
```

---

## Execution Handoff

Do not build, run Hydra, or touch team1 until the delta review of design rev 3 returns and the manager authorises implementation. Task 4 ends at local static/pure checks; the single team1 run is a separate authorization.

**Recommended execution method:** native (in-session), because Tasks 2–3 share one struct's field list and the same phase marks in two files; a fresh context per task would re-derive them. A whole-branch review after Task 4 is still required.
