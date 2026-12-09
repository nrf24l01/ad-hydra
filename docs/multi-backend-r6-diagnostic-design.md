# Next diagnostic design (r6) — prepared, not executed

**Status:** design and script prepared only. **Nothing was executed** for this document:
no runtime, no benchmark, no SSH command that starts a process. r6 has not been handed off.

**Why this exists:** the r4 and r5 shape benches both measured the probe at an **empty
queue** and both capped the producer with an in-loop status call, so neither can prove a
rate gain or a rate loss. This document specifies the corrected measurement.

---

## 1. Corrections carried over from the r4/r5 confounds

| Confound | Where it bit | Fix |
|---|---|---|
| `spool()` called between requests in the build loop | r4: producer 73 req/s; r5: 94 req/s, both far below the ~276 ev/s the deficit is measured at | Producer is fixed-N, fixed-concurrency, fixed-payload with **no API call inside the loop**; it consults the background sampler's last snapshot instead |
| Probe fired after the backlog drained | r5: `metadata 0.0 s`, `capture_row 0.54 s` at backlog 0 | Probe fires only while the sampler reports `backlog > 0`, with a recorded `probe_fired_with_live_backlog` flag |
| Phases called "matched" without checking | r5 quiet ended 977, polled ended 0 | Comparability **computed** (backlog within 5 %, store_messages/store_bytes within 10 %) and reported as a verdict with reasons |
| Incomplete drain reported as a rate | r5 quiet 166.7 ev/s implied a completion | Incomplete drains are flagged `censored: true`; rates are in-window observations and are never extrapolated |
| 1000-row pagination every poll | r3 20 s polls pulled up to 1000 rows | One bounded newest page, `limit=20`, every 2 s — the gate's own query shape |
| 30 s window too short to drain | r5 quiet ran out at 977 remaining | Short window, then one bounded extension to **120 s**, then an explicit timeout |

---

## 2. Primary path: the real gate at one level (preferred)

The existing harness already supports selecting a single concurrency level **without
changing any assertion or budget**:

```bash
python3 tests/e2e/visible_traffic.py \
  --no-concurrency-sweep --concurrency 1 \
  --duration 60 \
  --output "$RUN/artifacts/gate3-w1.json"
```

Verified in the staged source: `--no-concurrency-sweep` sets `concurrency_sweep = False`
(`visible_traffic.py:1392`), which selects `levels = [args.concurrency]`. The integrity
probe's own budgets are untouched by this flag — `Fixture.flow(timeout=8)`,
`PROBE_WAIT_BUDGET_SECONDS`, `PROBE_LATENCY_CEILING_SECONDS` and the
`integrity_verified > 0` gate condition all keep their values. Matrix cells still run at
their normal size unless `--quick` is passed.

**Why this is preferred over a new harness:** it is the real Gate 3 code path on the real
fixtures, so the result is gate evidence rather than an orthogonal measurement.

**Explicitly not allowed**, and not done: raising the 8 s probe budget, the 2 s coverage
wait, the 90 s publish budget, the unavailability-reason set, the latency ceiling, the RSS
bound, or the integrity assertion.

---

## 3. Secondary path: live-backlog attribution

`tests/diagnostics/live_backlog_probe.py` (sha256 `87bfb432…f1a9`, compiles, **not
executed**). Used only if the real gate at workers=1 still misses the 8 s budget, to
attribute *why*.

It implements §1 and additionally:

- **Sampler is the baseline observer** in *both* phases — a 1 Hz thread reading
  `/system/proxy` in its own thread, so neither phase is penalised by the producer.
- **Polled phase adds only the query load** the gate's observer applies: one bounded
  newest page every 2 s. That is the single difference between the two phases.
- **Separate counting**: requests, bytes and errors are client-side; the sampler records
  `durable`, `floor`, `backlog`, `worker_queue_depth`, `store_messages`, `store_bytes`,
  `store_evicted`.
- **Stub detection**: if the probe's flow is found, `synthetic` and `client` are recorded,
  so a capture-created stub is never mistaken for a properly indexed flow.
- **Honest comparability verdict** in `comparison.matched` /
  `not_matched_reasons` / `observer_ratio_valid`. A ratio is only claimed when both phases
  completed *and* the conditions match.

Payload is 32 KiB with concurrency 8 and a 2 400-request burst by default — deliberately
below the 8 MiB message cap and the 64 KiB/direction history cap, so nothing is sized to
provoke admission refusal.

---

## 4. Reporting rules for the r6 run

1. Report the **probe result against the unmodified budgets**, including when it fails.
2. If a drain does not reach zero, report **censored** plus the in-window observation —
   never an extrapolated completion time or rate.
3. If the two phases differ in initial backlog or store size, say **not matched** and give
   the numbers; do not present an observer-cost ratio.
4. Separate, as always:
   - `telemetry_dropped` = best-effort broadcast loss only; capture is excluded from that
     stream;
   - `capture_dropped` / spool halt counters = the durable capture channel;
   - `reparse_lag` = **cumulative refused non-final reparse jobs**, not a lag or a depth;
   - `worker_queue_depth` = the only true queue gauge (`0..=64`);
   - `events_received` = Core-side, live batches, per Core process — never ratio it against
     a per-Proxy-epoch counter across a restart.
5. **Gate 3 PASS still requires the actual assertions to pass.** Closing the deficit is
   preliminary evidence, not acceptance.

---

## 5. r5 hazard mechanism — corrected

An earlier note described the r5 hazard as a **commit-time** failure at the 256 cap. The
correct mechanism is an **overflow on the window push, before any commit is attempted**:

> The merged group (≤256 events) plus the held contiguous-reorder set (≤256) can reach
> **257–512 events**, so the *window* overflows when the held set is pushed. The failure
> therefore occurs before `commit_durable` is reached — not as a cap rejection at commit
> time.

This is recorded additively; the r5 raw data and the earlier text are retained rather than
rewritten, so the correction stays auditable.

---

## 6. Not done / not claimed

- No runtime was executed for this design document.
- No fault injection for the reorder hazard: the owner's TDD regression covers it, and
  injecting reorder faults on r5 was explicitly not approved.
- No source, product, Cargo, build, commit or push change.
- Gate 3 remains **NOT PASSED**; r6 has not been handed off.
