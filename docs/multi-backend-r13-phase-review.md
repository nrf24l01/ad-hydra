# r13 team1 w1 — independent phase review (batch metrics and the remaining live time)

Date: 2026-12-03. **Read-only analysis of one executed r13 w1.** No source change, no
refactor, no rebuild, no Hydra/fixture/network/SSH/Cargo, no subagents, no commit.

Evidence: `/home/Technik12345/.r13/team1-r13-w1-evidence.tar`, SHA-256
**`2e35dfea90dde2aa95583ccc7bf61f56023659dbcd8185a3dc51c05953373552`**, 604 160 B,
**17 files**, every file re-verified against its `SHA256SUMS` before use.
Baseline for comparison: the r12 attempt-4 raw probe
(`/tmp/opencode/r12a4-ev/consumer-probe-raw.txt`).
Machine dataset: `/home/Technik12345/.r13/phase-review/phase-review.json`
(schema `hydra.r13.phase-review/v1`).

## 0. Measurement status — unchanged

| | |
|---|---|
| r13 pipeline (stage → verify → gate → six boundaries) | **PASS** |
| r13 consumer-probe contract (`sum(live_batch) == live_batches`, 12 histograms) | **PASS** |
| r13 Gate 3 latency | **NOT MEASURED** — probe flow selection lost to `store_evicted` |
| Gate 3 | **NOT PASSED** |
| Last measured latency | **r12 FAIL 39.058 s** |
| r13 latency | **UNMEASURED** |

The probe-failure causality (56 evicted of 80 in the segment; 89 of 120 at run level)
belongs to the reviewer who owns that question. This document does not re-derive it.

## 1. What the counters actually prove

### 1.1 `414` is a flush count, not a production transaction counter

`live_batches` **414** is the number of **non-empty flushes**. Source: `flush_live`
(`capture.rs:766-788`) returns early on an empty buffer, and otherwise calls
`Traffic::ingest` **once**. `ingest` (`repository.rs:255-329`) performs exactly **one**
`db.run` (`:275`) containing exactly **one** `tx.commit()` (`:321`).

`live_ingested == live_events == 18 630` proves **no flush returned `Err`** (a failure
calls `note_live(false)` for every event in that flush). Therefore all 414 calls
reached `db.run` and all 414 succeeded.

So "414 transactions" is a **sound source-derived inference**, not a measured DB count:
the `commits_for_test()` counter is `#[cfg(test)]` only and does not exist in the
release binary. The claim must be written as *414 non-empty flushes, each one
`ingest`/one transaction, all `Ok`*.

The counterfactual "instead of 18 630" is the **same-workload shape** under r12's
per-event lane, not a comparison with r12's actual run: r12 executed **15 148**
per-event transactions for its own 15 148 live events.

### 1.2 `live_ingested == live_events` does not mean every live event was stored

`ingest` validates and projects each event **before** the transaction
(`repository.rs:259-269`); a poison event increments `rejected` and is dropped, and the
call still returns `Ok`. An all-poison flush still commits an (empty) transaction.

The live lane has **no poison or refusal counter**. So this run cannot say how many of
the 18 630 live events were actually stored. Poison is *possible and unmeasured*; the
only live-lane failure mode that is excluded is a whole-flush `Err`.

### 1.3 The 256-event cap binds; 45 is a mean, not a typical size

Per-snapshot intervals whose flushes averaged ≥200 events:

| interval end (probe s) | Δlive | Δflushes | events/flush |
|---|---:|---:|---:|
| 48.98 | 450 | 2 | 225 |
| 52.81 | 256 | 1 | **256** |
| 56.48 | 256 | 1 | **256** |
| 66.26 | 512 | 2 | **256** |

A single flush of exactly **256** events proves the existing `MAX_EVENTS_PER_COMMIT`
cap binds — and, because it was not split, that its accumulated input weight stayed
under the 256 KiB `MAX_LIVE_BATCH_BYTES` bound (mean ≤ 1 KiB/event for those events).
So the byte bound is a real ceiling but was not the binding constraint there.

Across intervals, events/flush ranges **1 → 256** with mean 73.5; the run-wide mean is
18 630 / 414 = **45.0**. Flushes at durable-event boundaries are small; cap-bound
flushes are 256. "45 per flush" is an average of a wide mix and must not be read as a
typical batch size.

## 2. Comparable-denominator table

Both runs: one worker, `--concurrency 1`, `--duration 60`, same 15-cell size matrix,
same 120-message mixed sample.

| Metric (same definition both runs) | r12 attempt 4 | r13 w1 | Comparable? |
|---|---:|---:|---|
| probe span (first→last snapshot) | 121.447 s | 91.906 s | **No** — r13 aborted the latency path |
| writer busy = Σ nine phases | 123.223 s | 95.033 s | **No** — different spans |
| `residual_us` / `accounting_violations` | 0 / 0 | 0 / 0 | Yes |
| completed cycles (cycle hist n) | 235 | 281 | Shape only |
| uncommitted (live-only) cycles | 106 (45 %) | 87 (31 %) | Shape only |
| committed cycles | 129 | 194 | Shape only |
| `tx_commits` = `chunk_commits` | 129 | 194 | Shape only |
| `events_delivered` | 30 337 | 31 986 | Different loads |
| `batches_delivered` | 3 936 | 7 088 | Different loads |
| `live_events` | 15 148 | 18 630 | Different loads |
| live transactions | 15 148 (1/event) | **414 flushes** (inferred) | **Different unit** |
| `rows_accepted` = durable events | 15 189 | 13 356 | Different loads |
| live phase total | 82.857 s | 40.981 s | **No** — different spans |
| live µs/event (cumulative ratio) | 5 469.81 | **2 199.73** | Ratio, caveated |
| tx phase total | 26.124 s | 34.089 s | **No** |
| tx ms/commit | 202.5 | **175.7** | Ratio, caveated |
| rows/commit | 117.7 | **68.8** | Ratio, caveated |
| writer busy per delivered event | 4.062 ms | **2.971 ms** | Ratio, caveated |
| completed cycles per s of writer busy | 1.907 | **2.957** | Ratio, caveated |
| **longest writer cycle** | **7.078 s** | **1.309 s** | **Yes** |
| **cycles ≥ 2 s** | **5** | **0** | **Yes** |
| mixed-segment requests in 60 s | 7 848 (129.83/s) | 6 660 (110.06/s) | **No — 15 % lower in r13** |
| mixed-segment bytes | 392 940 192 | 333 596 736 | **No — 15 % lower** |

The **15 % lower request rate in r13's mixed segment over the same 60.5 s** is a load
difference that is not explained here. It is not evidence of a slowdown (client pacing
and chunk mix are not instrumented), but it removes any like-for-like rate comparison
and is one reason no speed-up is claimed.

## 3. Phase clock closure — exact

`Σ nine phases = 95 032 862 µs = 95.033 s`, `residual_us = 0`,
`accounting_violations = 0`. The final summary is emitted at 95.07 s after the first
snapshot, so the writer's accounted time is the whole observed window: **no unexplained
gap, and no idle time outside `recv_wait`**.

| phase | µs | s | share |
|---|---:|---:|---:|
| live | 40 980 954 | 40.981 | 43.1 % |
| tx | 34 089 148 | 34.089 | 35.9 % |
| recv_wait | 14 848 072 | 14.848 | 15.6 % |
| prepare | 3 021 957 | 3.022 | 3.2 % |
| ack_rpc | 1 206 060 | 1.206 | 1.3 % |
| index | 466 495 | 0.466 | 0.5 % |
| apply_loop | 297 281 | 0.297 | 0.3 % |
| merge | 122 708 | 0.123 | 0.1 % |
| ack_local | 187 | 0.0002 | 0.0 % |
| **Σ** | **95 032 862** | **95.033** | |

Counter closure, all exact:

* `events_delivered` 31 986 = `live_events` 18 630 + `delivered_events_in_commits` 13 356;
* `rows_accepted` 13 356 = `delivered_events_in_commits` 13 356;
* `tx_commits` 194 = `chunk_commits` 194 = `ack_calls` 194, `ack_failures` 0;
* completed cycles 281 − `uncommitted_cycles` 87 = **194** = `tx_commits`
  → **exactly one durable commit per committed cycle**;
* `sum(live_batch histogram) = 414 = live_batches`; `sum(tx histogram) = 194 = tx_commits`.

## 4. Where the 40.981 s goes

`Phase::Live` wraps the **whole** `ingest` call (`capture.rs:773-786`), so it contains
the per-event JSON projection, the 32-slot `try_acquire_owned`, the `spawn_blocking`
handoff, the **single connection mutex**, the row upserts, the retention pass and the
`FULL`-sync commit. `Phase::Tx` contains **durable commits only** — `ingest` marks no
phase at all (`grep phase( repository.rs` in the ingest body: none), while
`commit_durable` marks Prepare/Tx/Index (`repository.rs:1657,1717,1782`).

Consequence that constrains every reading below: **live and tx are not separable.**
`live` includes waiting on the same mutex that `tx` holds, and vice versa.

Distribution (log2 buckets, bounds not percentiles), n = 414:

| quantile | bound |
|---|---|
| p10 | [4, 8) ms |
| p25 | [16, 32) ms |
| **p50** | **[32, 64) ms** |
| p75 | [64, 128) ms |
| p90 | [128, 256) ms |
| p99 | [512, 1024) ms |
| mean | 98.99 ms |

* **34 % of flushes (141) are under 32 ms and account for at most 2.61 s (≤ 6.4 %)** of
  live time.
* **39 flushes (9.4 %) are ≥ 256 ms and account for between 13.31 s and 26.62 s
  (32.5 %–65.0 %)** of live time.

So the 40.981 s is **not one pathological call and not a uniform per-event cost**: it is
a long tail of medium-to-long flushes on top of a large population of cheap ones. The
bucket-level bound is wide (the probe stores counts, not values), and it is the single
most important unknown for any next step.

The per-interval correlation between live and tx deltas is **−0.24**. That is *not*
evidence about mutex contention: inside one cycle the two phases compete for the same
serial time, so a negative correlation is what time-sharing alone produces. The data
cannot separate contention from sharing.

## 5. The remaining long live cycles

| cycle histogram | r12 (n=235) | r13 (n=281) |
|---|---:|---:|
| [128, 256) ms | 16 | 47 |
| [256, 512) ms | 62 | 97 |
| [512, 1024) ms | 83 | 51 |
| [1024, 2048) ms | 10 | 8 |
| [2048, 4096) ms | 3 | **0** |
| [4096, 8192) ms | 2 | **0** |
| longest cycle | **7.078 s** | **1.309 s** |

The multi-second writer cycles that r12 showed are **gone**: 5 cycles ≥ 2 s before, 0
now, and the maximum fell from 7.078 s to 1.309 s. This is the expected consequence of
removing serial per-event transactions from inside a cycle — r12's 6–7 s cycles had no
single live span ≥ 256 ms, so they were many small serial transactions, and batching
removes exactly that.

It is **consistent with**, not proof of, the mechanism: the two runs carry different
loads and r13's probe window is shorter. No latency claim follows, because the gate's
arrival-latency path never completed.

## 6. Durable commits 194 vs 129 — arithmetic, not a verdict

`tx` rose 26.124 s → 34.089 s while rows fell 15 189 → 13 356. The arithmetic is exact:
194 × 175.7 ms = 34.09 s versus 129 × 202.5 ms = 26.12 s. Per commit the cost *fell*
(202.5 → 175.7 ms) because each commit carried fewer rows (117.7 → 68.8).

What the data supports about *why* there are more commits:

* completed cycles 235 → 281 and cycles per second of writer busy 1.91 → 2.96;
* events per cycle 129.1 → 113.8 (cycles got **smaller**);
* live-only cycle fraction 45 % → 31 % (more cycles contain durable work);
* exactly one commit per committed cycle in both runs.

A consistent explanation is that a cheaper live lane returns the writer to `recv()`
sooner, `drain_ready` coalesces fewer already-queued batches, and each cycle therefore
carries fewer events — which puts more cycles (and so more commits) across the same
durable work. **The queue depth is not instrumented, so this stays a hypothesis.** What
must *not* be claimed: that the Core TX path regressed, or that its fixed per-commit
cost changed.

## 7. Window alignment — what is exact and what is assumed

* Exact: the harness status window is **80.201 s = 60.515 s load + 19.686 s probe wait**
  (`capture_status_window`, `window_basis = status_reads`). Gate step 101.286 s,
  `summary.seconds` 95.804 s.
* The probe series is wall-clock; the status window is monotonic. **There is no shared
  clock**, so any mapping is an assumption. The operator used a proportional 75.45 %
  mapping.
* A **data-driven** split on live-arrival rate (no cross-clock assumption) gives:
  warm-up **14.4 s** (87.5 % `recv_wait`), traffic period **71.3 s** (live **55.5 %**,
  tx **38.9 %**), drain **6.2 s** (tx **84.3 %**). That traffic period agrees with the
  report's own 15 matrix cells (~12.8 s) + `load_seconds` 60.515 s ≈ 73.3 s within
  sampling.
* Therefore: **the cumulative totals are authoritative; the per-window shares are
  indicative.** The operator's "warm-up + load" bucket mixes 14 s of idle warm-up into
  the traffic window, which dilutes both shares.

## 8. Source facts that constrain interpretation

* `Traffic::ingest` caps a batch at 256 events (`repository.rs:256`) and performs one
  `db.run` / one transaction per call (`:275`, `:321`).
* `Database::run` = non-blocking 32-slot permit → `spawn_blocking` → **one** connection
  mutex → operation (`db/mod.rs:90-118`; permit `:98`, `spawn_blocking` `:103`,
  `lock()` `:106`). All Core writes share that single connection.
* `synchronous=FULL` is set and read back at open (`db/mod.rs:39`), so every commit is
  an fsync.
* **Core has no `sync_data` or `save_state`.** Those are Proxy capture-spool operations
  (`apps/hydra-proxy/src/telemetry/capture_spool/*`, `forwarding/store.rs`). Core's
  per-transaction cost is: projection + permit + `spawn_blocking` + mutex + SQLite
  transaction + `FULL` commit.
* The live lane never ACKs and never advances the cursor, so none of the above is on the
  durable correctness path.

## 9. Boundary confidence

| Class | Items |
|---|---|
| **Exact** | nine phase totals, `residual_us`, `accounting_violations`; cycle/uncommitted/committed counts; `tx_commits`, `rows_accepted`, `delivered_events_in_commits`; `live_events`, `live_ingested`, `live_batches`; both histogram/denominator equalities; `longest_cycle_us`; `events_delivered` decomposition |
| **Inferred from source** | 414 flushes ⇒ 414 transactions (all `Ok`, one `run` per `ingest`); the 18 630 counterfactual; `Phase::Live` ⊇ live SQL + projection + mutex wait, `Phase::Tx` = durable only |
| **Indicative only** | per-window shares (cross-clock); bucket-bound quantiles; the 32.5–65.0 % tail range; all cross-run ratios |
| **Unavailable** | r13 latency verdict; live poison/refusal counts; events per individual flush; any tx↔commit_rows join |

## 10. Corrections to the operator report (for the manager; that file is not mine)

1. **"414 transactions instead of 18 630"** → *414 non-empty flushes, each one
   `ingest`/one transaction, all `Ok` (inferred, not a production DB counter)*; and the
   18 630 is a same-workload counterfactual, while r12 actually ran 15 148 per-event
   transactions.
2. **Coverage numbers** — 80/24/56 with 40 flows is the **mixed segment**; the run-level
   **aggregate** is 120/31/89 with 60 flows (all `store_evicted`). Both correct for
   their scope; the segment figures understate the aggregate.
3. **The proportional 75.45 % window mapping** is an assumption with no shared clock; a
   data-driven split exists and is preferable, with the cumulative totals authoritative.
4. **"tx rose because commits were smaller and more numerous"** — arithmetic right,
   cause open. Exactly one commit per committed cycle; cycle sizes fell and the
   live-only fraction fell; queue depth is not instrumented.
5. **2 199.73 µs/event** — a cumulative ratio across two non-identical runs (different
   spans, different live counts, 15 % fewer requests in r13's mixed segment); not a
   speed-up.

## 11. One possible source-rooted next step — after the probe issue is closed

The blocker for every latency question is that the probe could not select a flow. Once
that is resolved, the single most useful source-rooted step is **not** a TX change:

> **Sweep the live flush event cap** (256 → 128 → 64) under the otherwise unchanged
> 60 s recipe, using the existing probe.

Why this discriminates rather than guesses: `Phase::Live` wraps the entire `ingest`
call, so today we cannot tell whether a ~99 ms mean flush is fixed per-flush cost
(permit + mutex + transaction + fsync) or per-row cost (JSON projection, zstd encode,
upsert). If mean flush duration stays roughly flat while events/flush falls 4×, the
residual is **fixed per flush** and batching is the lever. If duration falls
proportionally, **per-row work dominates** and the next target is inside `ingest`'s row
path.

It needs no new counter, no parser revision, no schema change and no durable-path
change — it reuses `live_batches`, `live_events` and the `live_batch` histogram. It is a
measurement, not an optimisation, and it should not start until the probe can actually
measure latency.

## 12. Not claimed

* No r13 latency number, no SLO pass, no throughput conclusion, no performance ceiling.
* No claim that r13 caused or did not cause the capture-store eviction.
* No claim that the 194-commit shift is a regression or a fix.
* No claim that 2.20 ms/event is a speed-up.
* No claim that the vanishing of multi-second cycles proves end-to-end latency improved.
* No re-run of the 409-test suite, no Cargo, no runtime, no rebuild in this review.
