# r12 — Core consumer wall-clock diagnostic: design (DESIGN ONLY, rev 3)

Date: 2026-12-03. **Design only.** No product code, build, test run, SSH, runtime or
commit. Source frozen at `5bb4428b…` (549 inputs; docs are excluded). Gate 3 remains
**NOT PASSED** (36.488 s vs 15 s); M2–M7 blocked. No queue/worker/priority/encoder/
fsync/ACK-order/scheduling/durability change.

Evidence: [`r11-source-analysis`](multi-backend-r11-source-analysis.md),
[`consumer-review`](multi-backend-r11-consumer-review.md) + addendum,
[`live-lane-counts`](multi-backend-r11-live-lane-counts.md), review
[`r12-diagnostic-design-review`](multi-backend-r12-diagnostic-design-review.md).

**Manager calls:** option **b**, Core only; ≤1 Hz / 256-cap snapshots + startup
marker + shutdown flush; one `ack_local` bucket; existing `tracing` channel; no
Proxy probe until Core shows a material residual or `recv_wait` dominates.

## 1. The question

M1 proved H-B **volume** (21 116 live rows vs 15 223 capture, 1.39 : 1, one
transaction per live ingest) but no timing. The 1 Hz sampler cannot resolve commit
size, frame size, queue depth or per-cycle cost, and its ACK floor lags. Question:
**inside one writer cycle, how much wall time goes to live ingest, prepare,
transaction, index, ACK RPC, local ACK bookkeeping and receive/idle?**

## 2. Options

| | Approach | Cost | Decides |
|---|---|---|---|
| a | more read-only row counts | zero | nothing new |
| **b** | **bounded default-OFF Core wall-clock counters (chosen)** | one change + one run | the per-cycle split |
| c | symbolised `perf` | `STRIP=none` build | samples, no phase labels |

(c) only if (b) leaves a material residual.

## 3. Accounting (exclusive; closes per cycle)

```
cycle = recv_wait + merge + apply_loop + live + prepare + tx + index + ack_rpc + ack_local + residual
```

| Phase | Seam (`5bb4428b`) | Unit |
|---|---|---|
| `recv_wait` | `capture.rs:382` | ms |
| `merge` | `capture.rs:387` | µs |
| `apply_loop` | `capture.rs:490-668` minus `live` | µs |
| `live` | `capture.rs:544-554` | ms |
| `prepare` | `repository.rs:1595-1681` | µs |
| `tx` | `repository.rs:1683-1752` | ms |
| `index` | `repository.rs:1753-1800` | µs |
| `ack_rpc` | `capture.rs:700` | ms |
| `ack_local` | `capture.rs:690-699`, `702-708` | µs |
Residual is `cycle − Σ`, saturating, in µs. `begin_cycle` **zeroes a cycle-local**
`[u64; 9]`; `finish` folds it into the cumulative `[u64; 9]`. Residual comes from the
cycle-local array only, so a long probe can never saturate it to zero; `Σ ≤ cycle`
by construction and `accounting_violations` counts only the impossible case.

**`CycleGuard`** is RAII: `begin_cycle() -> CycleGuard<'_>`, `guard.phase(next)`,
`guard.finish(counts)`. `Drop` closes any open span, folds the real elapsed phase
time, sets `open_cycle_unfinished`, and does **not** fabricate a residual — covering
`return`, `?`, abort and unwind with no second manual call, never awaiting. A mark
with no active cycle is a no-op.

**Counts are not durations and not spool/ACK numbers (15):** `events_delivered`,
`batches_delivered`, `tx_commits`, `chunk_commits`, `epoch_reset_commits`,
`zero_row_commits`, `commit_failures`, `rows_accepted`, `committed_events`,
`live_events`, `live_ingested`, `ack_calls`, `ack_failures`, `uncommitted_cycles`,
`unfinished_cycles`. `note_commit(CommitSource, events, rows)` runs in
`commit_chunk` with `outcome.accepted`, so a duplicate-only or
loss-only transaction is a commit with **zero** rows, never rows. `tx`/`index`
include SQLite mutex wait contended by live ingests — the H-B signal, not pure SQL.

**Histograms** are log2 over each phase's unit: bucket `k` = `[2^k, 2^(k+1))`,
bucket 15 = overflow (≥32 768 units). ms buckets: bucket 0 = "<1 ms", bucket 15 =
"≥32.768 s"; µs buckets: bucket 15 = "≥32.768 ms". Percentiles are **bucket
bounds**, labelled approximate, never exact p50/p95.

## 4. Enabling, emission, bounds

* **`HYDRA_CONSUMER_PROBE=1`**, separate from r11's switch, read **once** at install.
  r12 runs with `HYDRA_CAPTURE_PROBE_PATH` **unset**, so `IngestTrace` is off and its
  mutex/per-row scan are not inside `prepare`/`index`. **Apples to oranges** with the
  r11 trace: r11's overhead is absent, so no r12 number is a performance fix or a
  like-for-like latency. Row identity still works — the harness finds the probe by
  path through the API, not the tracer.
* **Every diagnostic line carries `target: "hydra_core::app"`** so the run's
  `RUST_LOG='hydra_core::app=info,…'` captures it; a test asserts that filter
  enables the event while the module path alone does not (no env mutation).
* **Disabled path**: one `Option` branch per seam, **no `Instant`**, no lock.
* **Fixed memory**: 15 counters + 2 × 9 phase arrays + 12 histograms × 16 `u64`
  buckets (9 phases + cycle + commit events + commit rows), one `Mutex`. The real
  `size_of` is asserted and printed by a test.
* **Emission**: startup marker at install, ≤1 Hz snapshots (cap 256 → `truncated`),
  one final flush from `app.rs` **after all joins**; `session()` never consumes it, so
  a reconnect cannot drop the summary. Ordering proof: the guard drops when the writer
  task ends, before `capture_task.await` returns, so at flush time every cycle is
  finished or counted unfinished.
* **1 Hz is a maximum, not a cadence**: snapshots are attempted only at the loop
  top, so none exists while a phase is open. The probe records
  `max_snapshot_gap_us`, `longest_cycle_us` and `open_phase_at_snapshot` (always
  `recv_wait` at that placement, which is why the field is stated rather than
  interpreted); the split comes from cumulative deltas plus the final flush. **No claim that diagnostics appear during a blocked wait.**
  Snapshots carry epoch + monotonic run id; an epoch change sets `epoch_changed`.
* **Privacy**: no payloads, flow ids, auth material or paths.

## 5. Files (expected scope)

* **new** `apps/hydra-core/src/modules/traffic/ingest/consumer_probe.rs` — types,
  guard, buckets, accounting, snapshot/flush, clock seam (declared in `ingest/mod.rs`).
* `…/modules/traffic/repository.rs` — `Traffic` field, `install_consumer_probe`
  (once-guard returning `bool`), 3 marks.
* `…/infrastructure/proxy_client/capture.rs` — guard, phase marks, `note_commit`.
* `apps/hydra-core/src/app.rs` — install before spawn, one flush after joins.
* **no changes**: `apps/hydra-proxy/**`, `contracts/**`, `migrations/**`,
  `frontend/**`, harness gates (8/15/60/90 s), r11 trace types/labels.

## 6. Tests (pure; no Hydra, no network)

Disabled inert (no `Instant`; injected clock counts reads); runbook-filter capture;
`begin_cycle` zeroes the cycle array; cancellation/`?`/unwind closes via `Drop`
with `open_cycle_unfinished` and no fabricated residual; bucket bounds + overflow +
<1 ms bucket; snapshot cap/`truncated`/`max_snapshot_gap_us`; epoch change; two
sessions across a reconnect keep one summary; one installation per `Traffic`;
duplicate-only commit = commit with zero rows.

## 7. Provenance, review, single run

Freeze → strict local checks (`clippy -D warnings`, `fmt`, §6) → review → **one**
build → **one** team1 run (`--no-concurrency-sweep --concurrency 1 --duration 60`,
`HYDRA_CONSUMER_PROBE=1`, `HYDRA_CAPTURE_PROBE_PATH` unset, same 8/15/60/90 s gates),
fixture DB/store retained `0700`. No local Hydra.

## 8. Review resolution

B1 `HYDRA_CONSUMER_PROBE` (§4) · B2 `target:"hydra_core::app"` + filter test (§4,
§6) · C1 `note_commit(CommitSource, events, rows)` from `commit_chunk` (§3) ·
C2 cycle-local array zeroed in `begin_cycle` (§3) · C3 `CycleGuard`/`Drop` (§3) ·
C4 maximum-not-cadence + gap/longest-cycle fields (§4) · C5 per-phase ms/µs units,
bucket 0 = "<1 ms", overflow = 15 (§3) · C6 one flush from `app.rs` after joins
(§4, §5). Kept from the review: only `capture.rs:515`/`:683` reach `commit_durable`
in production; `tx`/`index` include SQLite mutex wait (§3). **Deviation:** the
once-guard returns `bool` rather than `debug_assert!`, because an assert would
panic in the test proving reject-safety and on any debug reconnect.

## 9. As implemented (2026-12-03)

Implemented per this design; see
[`multi-backend-r12-implementation.md`](multi-backend-r12-implementation.md) for
the report. 27 tests (18 unit + 9 integration), `size_of::<State>() = 1928` bytes
measured, `clippy -D warnings` clean for `hydra-core` and the workspace. **Frozen
canonical source: `4328b715…`, 550 inputs** after the review fix (superseding
`18b38ece…`); `5bb4428b…` is the immutable r11 baseline and no longer matches. No
build or runtime yet.

## 10. Checklist — plan: `superpowers/plans/2026-12-03-r12-consumer-diagnostic.md`

- [ ] Delta review returns; manager authorises implementation
- [ ] Freeze + strict lint/fmt/pure tests green
- [ ] One build, one team1 run: snapshot series + final flush captured
- [ ] Report per-cycle split, commit sizes, residual; decide a fix only from data
