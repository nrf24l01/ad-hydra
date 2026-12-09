# r12 attempt-4 measurement — independent phase review

Date: 2026-12-03. Evidence only: the attempt-4 export
`hydra-team1-r12-attempt4-evidence.tar` (SHA-256
`652f457764c9f6ebee7e5f3a27afdf32dc01f63f0937396f92fc03e6d645eceb`, 604 160 B,
9 files, all `SHA256SUMS` verified). No Hydra, fixture, SSH, network, cgroup
write, Cargo or build. Reproducible numbers: `/tmp/opencode/r12-a4-phase-repro.json`
(per-interval deltas + window aggregates, derived only from `consumer-probe-raw.txt`).

Gate 3 remains **FAILED**: median capture-publish **39.058 s** vs 15 s (60 s
ceiling passed, `integrity_verified=1`, 7 848 requests, 0 errors).

## 1. Arithmetic that reproduces exactly

Sum of the nine exclusive phases = **123 222 722 µs**, `residual_us=0`,
`accounting_violations=0` — the accounting closes with no unexplained time.
`events_delivered` 30 337 = `live_events` 15 148 + `delivered_events_in_commits`
15 189. `rows_accepted` 15 189 = `delivered_events_in_commits`. `tx_commits` 129 =
`chunk_commits`, `epoch_reset_commits` 0, `zero_row_commits` 0, `ack_calls` 129,
`ack_failures` 0, `unfinished_cycles` 1, `uncommitted_cycles` 106.

Histograms sum to their denominators: live 15 148, tx 129, `commit_events` 129,
`cycle` 235 (= completed cycles). All twelve histograms carry a declared unit, so
`READY_DECLARED` is correct.

Means: live 82.857 s / 15 148 = **5.470 ms/event**; tx 26.124 s / 129 =
**202.5 ms/commit**; 15 189/129 = **117.7 rows/commit**; 26.124/15 189 =
**1.720 ms/row**. `durable_delta` 15 158 is the sampler's window delta and is not
comparable with `rows_accepted` 15 189 (the last 31 landed after the final status
read).

## 2. Corrections the operator should append

**C1 — the "load" window is not the load.** The table labels *61 intervals,
100.05 s* as load, but those are simply the **first 61 intervals** (I reproduce
100.06 s), spanning ~12 s of pre-load warm-up, the 60.4 s load, **and ~29 s after
the load ended**. Likewise "drain (18 intervals, 21.39 s)" is the **last** 21 s.
Recomputed by wall time from the snapshots:

| window | wall | live | tx | recv_wait |
|---|---:|---:|---:|---:|
| warm-up 0–11 s | 12.43 s | 13.6 % | 1.5 % | **83.8 %** |
| load 11–71 s | 63.61 s | **87.9 %** | 10.6 % | 0.0 % |
| post-load 71–98 s | 22.74 s | 76.3 % | 21.2 % | 0.0 % |
| mixed 98–113 s | 15.46 s | 51.0 % | 45.1 % | 0.0 % |
| pure drain 113–121 s | 7.20 s | **0.0 %** | **92.6 %** | 0.0 % |

The direction survives — live dominates while the load runs, tx dominates once it
stops — but the published 75.0 % / 36.4 % / 58.7 % figures are window artefacts and
should not be quoted as load-phase and drain-phase shares.

**C2 — "a single per-event cost cannot produce both shapes" is unsupported.**
With one cost model (live ≈ 5.47 ms/event, commit ≈ 202 ms) the observed shares
follow from the **arrival mix**, not from two limiters: during load both live
events (~150/s) and capture events arrive, so live takes ~88 %; after the load
stops there are **no live events at all** (live = 0.0 % for the last 8 intervals)
and only the capture backlog remains, so tx takes 92.6 %. The same per-event cost
produces both. Correct statement: *the work mix changes; the limiter was not shown
to change.* Withdraw the H-B "two limiters" inference.

**C3 — 1.72 ms/row is a mean, not a marginal cost.** It is total tx time divided
by total rows and mixes the fixed per-commit cost (BEGIN/COMMIT, `sync_data`,
`save_state`, connection mutex) with per-row work. It cannot predict a 256-row
commit, and no per-row distribution or per-service split was measured.

**C4 — the two histograms cannot be joined.** "92 of 129 commits are 128–512 ms"
(tx: 50 in [128,256) + 42 in [256,512)) and "commits carry 128–512 events"
(`commit_events`: 51 + 29) are **marginal** counts. Nothing measured which commits
were both. 24 commits carried 0–1 events; they may well be the fast ones. Report
them as separate distributions, never as a correlation.

**C5 — the 123.223 s base is writer-loop busy time, not the gate's 39.058 s.**
The probe measures the writer loop only. It excludes the reader task, gRPC
transfer, channel queue wait, and the harness's 51.163 s probe wait. It is also
cumulative over the whole run while 39.058 s is a per-request median. "67.2 % of
the 39 s is live" is a category error; only *shares of writer time* are measured.

## 3. New finding — single cycles of 6–7 s, entirely inside `live`

`longest_cycle_us` 7 077 523 and `max_snapshot_gap_us` 7 077 570 are the same
event. Per-interval deltas isolate **two** cycles: 6.143 s at t≈69.9 s and 7.078 s
at t≈76.0 s, each **100 % live, 0 % tx** — during them no capture commit ran at
all, and the cycle histogram agrees (2 cycles in [4,8) s).

The `live` histogram has **no** span ≥ 256 ms (every bucket from [256,512) up is
zero), so each long cycle is the **sum of many sub-256 ms live spans**, not one
blocking call. That is consistent with `drain_ready` coalescing up to 64 delivered
batches (≤256 events) into a cycle while each live-only event opens its own
FULL-sync transaction — but the exact events-per-cycle **cannot** be derived from
marginal histograms, so a per-cycle event count is needed to size the win. Do not
quote a per-event figure for these two cycles from this data.

## 4. What `live` actually contains (source, `5bb4428b`/`4328d…` capture path)

`capture.rs` `apply()` live-only branch marks `Phase::Live`, then
`traffic.ingest(EventBatch{events: vec![event]})`. That path
(`repository.rs:250-330`) does: per-event projection, `db.run(..)` →
`try_acquire_owned` on the 32-slot semaphore (**non-blocking**, returns
"database busy" rather than waiting) → `spawn_blocking` → **the single connection
mutex** → its **own** SQLite transaction with `synchronous=FULL` → commit.

So one `live` span = one FULL-sync transaction, including mutex wait contended by
the capture commit, and thread-pool queueing. It does **not** await a channel and
does not include the reader. `tx` brackets `db.run(..)` for the capture commit and
therefore includes the **same** mutex — the two phases are coupled, which is why
their shares cannot be read as independent costs.

## 5. Before batching live events: what still needs measuring

The owner's direction (one bounded transaction for a ready batch of live events)
is consistent with §3, but three things are not yet known and a batching change
would otherwise be unverifiable:

1. **Where the 5.47 ms goes.** If it is dominated by `sync_data` + `save_state`,
   batching wins almost the whole 82.9 s. If projection dominates, batching wins
   little. Measure a split of the live span: projection, mutex wait, SQL, fsync.
2. **Transaction count per live event** — currently exactly one by construction;
   record it so the after-run can prove the reduction rather than infer it.
3. **Semantics the batch must preserve:** per-flow/per-ordinal ordering of live
   rows, the "live-only never advances the ACK cursor" rule, and rollback on a
   poison event (one bad event must not discard its neighbours). A batch must also
   not delay capture commits: bound it by the same `MAX_EVENTS_PER_COMMIT` and a
   time budget, and keep it strictly inside the writer cycle.

Recommended minimal measurement (no product change): extend the existing probe
with a bounded `live_tx` counter and a `live` sub-histogram for the fsync share,
then re-run one w1. That converts the batching hypothesis into a number before any
budget, worker, fsync, ACK or SLO change is considered.

## 6. Confirmed correct in the operator report

Median 39.058 s and the 15 s verdict; 7 848 requests / 0 errors / integrity 1;
`rate_unknown_reason` null and `window_basis=status_reads`; 80 snapshots,
`truncated=false`, `max_snapshot_gap_us` 7 077 570; 12/12 declared units, no
unknown fields; `residual_us=0` and `accounting_violations=0`; counts kept
separate from durations (no ACK delta used as a size proxy); `unfinished_cycles=1`
reported as data; production before/after identical; fixture retained 0700.

No claim is made here about a fix, a throughput ceiling, or Gate 3.
