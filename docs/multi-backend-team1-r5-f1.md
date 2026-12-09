# r5 team1 — F1 candidate, startup + one shape case (NOT gate acceptance)

**Status:** r5 startup/bootstrap **PASS**; one matched-backlog shape case **executed and
recorded**; **no full gates run**, because r5 carries a **known unfixed reorder hazard**.
r5 is a **candidate**, not release acceptance. Gate 3 remains **NOT PASSED**.

**Date:** 2026-12-01 · **Host:** team1 `team-1`, 2 vCPU, kernel `6.8.0-149-generic`
**Run dir:** `/root/hydra-mb-run-r5-20261201T2231Z` (0700, evidence retained)

---

## 0. Transport incident — what actually happened

The previous session ended with a harness error ("Timed out waiting for response
headers"). **That was a notification-transport error, not a test verdict.**

Recovery evidence, gathered before any further action:

| Check | Finding |
|---|---|
| Did the bench execute? | **Yes** — `logs/r5-shape-bench.json`, 18 929 B, mtime **19:42:11Z**, error log **0 bytes** |
| Exit code reported at the time | `shape exit=0` |
| Bridge state | closed cleanly — `bridge: closing (idle 902s)`, no crash |
| Orphaned lab processes | **none** |
| Lingering lab cgroup scopes | **none** (only unrelated docker netns mounts) |
| Leftover fixture workdir | one, mtime 19:42:11Z — clearly this run's |

**No benchmark was relaunched, nothing was retransferred, nothing was rerun.** The result
was simply read back from disk.

---

## 1. Artifact verification (full hashes, read from the bundle)

| Item | Value | Verified |
|---|---|---|
| `hydra-core` | `08fd079b618b445993ce31cdb32b92e4d50e55333488da2d5a4387d41ee7d1b0` (22 254 576 B) | match |
| `hydra-proxy` | `55923725e6a708cfd5edd64b7ce4694d65618fd38b7d56fa1fb2ee82595f8368` (12 839 616 B) | **unchanged from r4** |
| source | `0a25394dfeeeca0a54b11a27d8364aeda050f93daea1d6f160ab234b5721f948`, 277 files | reproduced == stamp |
| product diff | `504bee2dde9f17122f2a6316a004b2fc9db91d6e71b0e419bc8faa64f8a84116` (r4: `a7ae3683…`) | recorded |
| stamp | `519d9cbbdc458c9a1c16aadc80e24cc5bbf646893b88d35c610dc370627e4361` | match |
| gate3 archive | `7c017262679cd7dffca79041d17cd2a1622db9109a9669b4215e050c3ddeb1cb` | match |
| stage bundle | `256b2586455f1586ee7129af8ee612ea9175b87ae35327718c27fcd453be9a2a` | match |
| Archive safety | 359 entries, **0** escapes, **0** non-regular, **no binaries** | confirmed pre-extraction |
| ELF | both `e_type=3` DYN, no `PT_INTERP` | confirmed on host |
| Harness closure | 12 files | present |

**F1 is Core-only** (44 064 B larger core, proxy byte-identical to r4) — consistent with the
claim that group commit changed only the Core capture consumer.

---

## 2. Startup and bootstrap — PASS

```
hydra-core   --help    exit=0      hydra-core   --version exit=0
hydra-proxy  --help    exit=0      hydra-proxy  --version exit=0
```

All four under `MemoryMax=2G CPUQuota=200% MemorySwapMax=0`.
CLI bootstrap: `create user` exit 0, UUID `5e1df526-93b3-46a2-9c9f-b4c8b0530240`, probe
dir removed.

---

## 3. One shape case — executed, recorded, but NOT gate evidence and NOT "matched"

`tests/diagnostics/shape_bench.py`, same case as r4: target backlog 6 000, 30 s drain,
1 s sampling, no perf/strace.

**Artifact:** `logs/r5-shape-bench.json`, sha256
`5556ccba531721e445b9ee5b1d971cfa483e78be984e561db618f120f6f850e`.

| Phase | start backlog | end backlog | drained | measured rate |
|---|---|---|---|---|
| quiet | 6 005 | **977 — did NOT reach zero** | 5 089 | 166.7 ev/s (censored) |
| polled (API 1 s) | 6 078 | **0 — completed** | 6 080 | 199.7 ev/s |

**These two phases are NOT a matched pair and must not be labelled as one.** The quiet run
started from a comparable backlog (6 005 vs 6 078, ~1.2 % apart) but **ended at 977 while
the polled run reached 0**. A completed drain and an incomplete one are not the same
measurement: the quiet figure is **censored** — it is the rate observed over its 30 s
window with 977 events still queued, and it must not be extrapolated to a completion time,
nor divided against the polled completion rate as if both had finished.

CPU during quiet: utime 1 257, stime 804 ticks. Polled: utime 822, stime 496.

Final state: `durable 20 950 = floor 20 950`, backlog 0, `store_evicted 0`,
`store_messages 8 330`, `telemetry_dropped 15 887`, `events_received 38 622`.

### 3.1 Three reasons this is NOT gate evidence

1. **The probe was measured at an empty queue.** `metadata 0.0 s`, `capture_row 0.54 s` were
   taken *after* the polled phase had drained to backlog 0. The Gate 3 condition is a probe
   under a **live backlog**. That live-backlog probe is **NOT RUN** on r5.
   (Note: `fits_harness_budget` is absent from this script's output — its absence is not a
   failure; only `probe_under_backlog.py` emits that key.)
2. **The producer rate was capped by the harness.** The backlog-build loop calls `spool()`
   between requests, so build ran at 93.7 req/s (r4: 73.3) — far below the 276 ev/s the
   deficit is measured against. This is the same confound the r4 report flagged.
3. **r5 has a known unfixed reorder hazard** (below), so its numbers cannot be accepted as
   release performance regardless.

### 3.2 Compare with r4 (same script, same case)

| | r4 | r5 |
|---|---|---|
| quiet start→end | 6 008 → **0** (completed) | 6 005 → **977** (censored) |
| quiet rate | 201.5 ev/s | 166.7 ev/s (censored) |
| polled rate | 204.2 ev/s | 199.7 ev/s |

Only the **polled** phases are comparable (both completed: 204.2 vs 199.7 ev/s, ~2 % apart).
The quiet phases are **not comparable** — r4 completed and r5 did not, so the 201.5 vs 166.7
difference is an artefact of one run finishing and the other being cut off, not a measured
change in throughput. No conclusion is drawn from it.

---

## 4. Known unfixed hazard in r5 (why no gates)

Reviewer finding, recorded but **not injected or tested here** (the owner's TDD regression
covers it; injecting reorder faults on r5 was explicitly not approved).

**Mechanism (corrected): the overflow happens on the window push, before the commit cap is
reached.** The merged group (≤256 events) plus the held contiguous-reorder set (≤256) can
reach **257–512 events**, so the *window itself* overflows when the held set is pushed —
the failure occurs **before** `commit_durable` is ever asked to commit, not as a
commit-time cap rejection. An earlier revision of this section described it as a
"commit failure at the 256 cap". That ordering was wrong: the push overflows first.

Consequences for this pass:

- **No Gate 1, Gate 2 or Gate 3 run on r5.** r6 is expected with chunk bounds / new safety
  fix, and any gate result would have to be re-run against r6 anyway.
- r5 is labelled **candidate with known unfixed reorder hazard**, never release acceptance.
- Nothing was "fixed" by raising the commit limit or relaxing a harness assertion.

---

## 5. Counter semantics used in this report

Per [`multi-backend-telemetry-counter-review.md`](multi-backend-telemetry-counter-review.md),
verified against source earlier:

| Counter | Meaning |
|---|---|
| `telemetry_dropped` | Proxy-side **best-effort broadcast** loss only; capture is explicitly excluded from that stream |
| `capture_dropped` / spool halt | **separate** durable-capture channel; partly unexposed (observability gap) |
| `reparse_lag` | **cumulative count of refused non-final reparse jobs** — not a lag, not a depth |
| `worker_queue_depth` | the only true queue gauge (`0..=64`) |
| `events_received` | Core-side, live batches only, per **Core process** |
| `telemetry_dropped` scope | per **Proxy epoch** — never ratio it against `events_received` across a restart |

The 15 887 `telemetry_dropped` in this run is therefore **normal-telemetry ring loss**, and
says nothing about durable capture delivery. `reparse_lag 624` is a refusal count, not a
backlog. Capture admission is not implicated: `store_evicted 0`, backlog reached 0.

---

## 6. Resources

| Metric | Value |
|---|---|
| Bound | `MemoryMax=2G CPUQuota=200% MemorySwapMax=0` — the **lab** scope, not the ~4 GiB VM |
| Host memory | 1 134 MiB before → 1 158 MiB after |
| Disk | 12 G free (61 %) → 11 G (62 %) → **12 G (61 %) after cleanup** |
| Fixture workdir (252 MB) | removed after recording; metrics already in JSON |
| Run lab | 50 MB retained |

---

## 7. Production untouched (read-only verify, before and after)

| Check | Before | After |
|---|---|---|
| `hydra-core` | `fdbbad92…` | `fdbbad92…` |
| `hydra-proxy` | `0c82f9d1…` | `0c82f9d1…` |
| units | active, `NRestarts=0` | active, `NRestarts=0` |
| listeners | `c8efcd64…` / 31 | `c8efcd64…` / 31 |
| NAT | `50dd8c4d…` / **0** hydra rules | `50dd8c4d…` / **0** |

Interception remains inactive as found. r3 and r4 labs retained unmodified.

**Cleanup:** r5 stage dir removed after the binaries were copied into the run lab; the owned
fixture workdir removed; 0 orphans; 0 stray processes. Bridge closed.

---

## 8. Not claimed

- **Gate 3 is NOT PASSED.** No gate was run on r5 by design.
- The live-backlog probe on r5 is **NOT RUN**, so nothing is known about whether F1 closes
  the 8 s metadata budget.
- No throughput improvement or regression is claimed from the r4/r5 shape comparison (§3.2).
- r5 is **not** release acceptance; it carries the reorder hazard of §4.
- No source, product, build, commit or push was performed.
