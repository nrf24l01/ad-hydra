# r14 team1 — one w1: pipeline PASS, latency NOT MEASURED (same probe class as r13)

Date: 2026-12-03. **EXECUTED on team1.** One authorized r14 w1. No rebuild, no smoke
repeat, no parser/test rerun, no source change.

**Result: the r14 pipeline and pipeline identity all passed. The latency verdict was
NOT obtained** — the probe's flow listing again returned **0 rows** on every complete
poll. That is the same *measurement-selection* class as r13, **not** a latency FAIL and
**not** a pass.

Gate 3 remains **NOT PASSED**. r14 latency is **UNMEASURED**. The last **measured**
latency is still **r12 FAIL 39.058 s**.

## 1. Frozen identity verified on arrival

| Item | SHA-256 |
|---|---|
| artifact `provenance.json` | `bff263228f4bf4f3995ec89284340bf0a120f4b1480b1f72150c7101d5ed98f5` |
| artifact manifest (51 entries) | `74f9de66054de4861391ba414599b3f90126c0435c9e58cb08d6ea6e7b456627` |
| `bin/hydra-core` | `57fe3ef2cbee9df27a921815de2a0ddb317ef1b4ca350d3d0b79afe83db1d22e` (22 364 624 B) |
| `bin/hydra-proxy` | `a0879cb35d5ab9c3f323f76ace6b35b5014e7c86f009dd6f5cc529a2c58ed849` (12 900 064 B) |
| source archive | `becda811a699d35cf9b16f5b3e7a996ad076c37f11222a2e960b34d5dd84def1` (554 regular / 127 dir) |
| build stamp | `376189329f5737117b75b149e46dd905d911150722c3b0864e8fcb4a9379f327` |
| canonical source (553) | `760f02c5adbe605661fd3866cb94bb163af2d53d7faa7738636d7930c34facb0` |
| legacy source (283) | `5233c5056daa646c7436cfa236e98a3e349969d837e7f198d6380987ae80abc9` |
| handoff r14 | `321abace1576ca45519708464d7d8c745fec138642d6c655e626f0b27c230843` |
| operator bundle / manifest | `7060109b…` / `b1f63b0b…` |
| `run_gate.py` / `verify.py` / `lib_common.py` | `5cf4cca9…` / `a72f7fdd…` / `6ce8a0f3…` |
| wrapper `cgroup_exec.py` | `67a9f3064d2181dbd2218ad84f68f5ee7a296891747af675810ff655b249b47f` |
| `parse_consumer_probe.py` / `stage.py` | `312ebce7…` / `19f3c950…` |
| launcher `lab_launch.py` / manifest | `2100ae2c…` / `eff378bc…` |

Root `/root/hydra-mb-run-r14-20261203-2300`, three distinct directories: `artifact/`,
`src/`, `operator/`. The stage/gate machinery is byte-identical to r13 except the
operator `RUNBOOK.md`, which carries r14 labels.

**Historical truth about the source:** the artifact was built from canonical R14 source
`760f02c5…` (553 inputs) at repository HEAD `ff6a2ae`. A later HEAD advance by a
separate reviewed-commit task does **not** change that: the artifact's source identity
and provenance are historical facts, and nothing here restamps them.

## 2. Stage and verify — both PASS on the real r14 chain

```
stage.py --dry-run -> DRY_RUN_OK, revision_target r14, no writes
stage.py           -> STAGED, revision_target r14, 681 members extracted
verify.py          -> exit 0, verdict PASS, 8 absolute-path objects
```

The receipt declared **distinct absolute roots** (`artifact_root` / `source_root`) and
carried 8 absolute-path objects: artifact manifest, archive, stamp, both artifact
binaries, both staged binaries and the staged stamp. All eight checks `PASS`:
`artifact.anchor`, `source.canonical`, `source.legacy`, `stamp.present`,
`stamp.created_after_build`, `binary.hydra-core`, `binary.hydra-proxy`,
`source.freshness`. **No `NOT_CHECKED`.**

`stage.py` accepted r14 through the generic non-empty-revision rule — **no version
literal**, confirming the r13 staging bug did not recur. The source staged at the
original build mtimes with nanoseconds intact (`hydra-core`
`19:38:00.847094222` → `1796326680847094222`, `hydra-proxy`
`19:37:20.880742869`, stamp `19:43:38.918733032`): no manual restamp, freshness true.
`src/` was source-only (`run_gate.py` absent, `Cargo.toml` present).

## 3. The run

One transient unit `hydra-mb-r12-w1-1e44ace7f02916df.service` under `hydra-lab.slice`
with `Delegate=yes`, `DelegateSubgroup=supervisor`, 2 GiB / 0 swap / 200 % CPU. The
launcher discovered the service cgroup itself and built the gate argv from discovered
paths — **no cgroup path typed**. Budget applied exactly to the `supervisor` and
`workload` siblings.

| Stage | Exit | Notes |
|---|---|---|
| 4 × `--help` / `--version` | 0 | real binaries, wrapper `PINNED` `67a9f306…` |
| preflight | 0 | 1.270 s |
| gate3-w1-attempt1 | **1** | 99.799 s — see §4 |
| unit total | exit-code 1 | 1 min 41.9 s |

Environment: `HYDRA_CONSUMER_PROBE=1`, `RUST_LOG=hydra_core::app=info`,
`HYDRA_CAPTURE_PROBE_PATH` unset. Unchanged recipe: one worker, `--concurrency 1`,
`--duration 60`, 8 s metadata / 15 s median / 60 s ceiling / 90 s publication wait.

## 4. Why there is no latency number

```
median_arrival_seconds : null      median_ok : 0
probe_arrival_seconds  : null      integrity_verified : 0
probe_attempts         : 2
```

| | attempt 1 | attempt 2 |
|---|---|---|
| client port | 45 129 | 47 735 |
| connection window | 1796328124318→…330 (**12 ms**) | 1796328132837→…849 (**12 ms**) |
| metadata budget | 8 s | 8 s |
| elapsed | 8.005 s | 8.024 s |
| pages | 36 | 37 |
| **`last_query_complete`** | **True** | **True** |
| rejections | `no_match` 36 | `no_match` 37 |
| selected flow id | **null** | **null** |

**Every listing completed and returned zero rows** (`no_match` only — no
`query_error`, no `open_time_bounds`, no `ambiguous`). The probe never reached a message
body.

**Cause attribution: NOT assigned here.** For r13 the same symptom was investigated on
the retained DB and the two flow rows **did exist with `occurred_ms` inside the exact
windows**, with `client.port`, `client_ip`, `transport` and `upstream.ip` all matching
every predicate — i.e. **delayed visibility**, and filter exclusion was eliminated.
This r14 export does **not** contain a DB query, so the same conclusion is **not
re-derived** for r14.

Explicitly **not** claimed: that the capture store evicted the probe's flows. The
`store_evicted` counts in this report are the **coverage sample** (84 of 120 messages
aggregate; 57 of 80 in the mixed segment), which is a Proxy body-store accounting
figure from an existing operation — it is **not** the probe's flow listing and does not
explain a `no_match` listing miss. No identity/body-call proof exists here, so no such
attribution is made.

The 8 s metadata budget and the 8/15/60/90 gates are **unchanged**; no workaround label
was applied.

## 5. The r14 consumer probe — valid and on-contract

The latency path failed, but the ConsumerProbe ran for the full observed window and its
data is complete. Parsed with the frozen operator parser `312ebce7…`:

```
verdict PARSED | status PARSED | schema READY_DECLARED
histogram live_batch[ms] | denominator live_batches
histogram_count 410 == denominator_value 410 -> check OK
12/12 histograms declared | unknown_fields NONE
```

The parser reports `mode: r13` because the **metric shape** (`live_batch[ms]` +
`live_batches`) is identical in r14 by design — that is a shape label, **not** a
revision claim. The handoff is `revision_target: r14`.

### Nine exclusive phases (cumulative, authoritative)

| Phase | µs | seconds | share |
|---|---:|---:|---:|
| **live** | 42 786 219 | **42.786** | **45.7 %** |
| **tx** | 32 686 324 | **32.686** | **34.9 %** |
| recv_wait | 12 652 210 | 12.652 | 13.5 % |
| prepare | 3 342 297 | 3.342 | 3.6 % |
| ack_rpc | 1 336 294 | 1.336 | 1.4 % |
| index | 427 707 | 0.428 | 0.5 % |
| apply_loop | 264 626 | 0.265 | 0.3 % |
| merge | 124 169 | 0.124 | 0.1 % |
| ack_local | 177 | 0.000 | 0.0 % |
| **total** | **93 620 023** | **93.620** | |

`residual_us` **0**, `accounting_violations` **0**. 246 completed cycles, 1 unfinished
(normal channel close), 83 uncommitted live-only cycles. 73 snapshots,
`truncated=false`, max gap 1.997 s, `longest_cycle_us` **1.211 s**.

### Counts, kept in separate domains

`rows_accepted` **10 884** == `delivered_events_in_commits` **10 884**;
`tx_commits` **163** == `chunk_commits` **163** == `ack_calls` **163**,
`ack_failures` **0**; `live_events` **16 334** == `live_ingested` **16 334**;
`live_batches` **410**.

`live_ingested == live_events` means no live flush returned `Err`. It does **not** prove
every live event was stored: `ingest` drops poison per event and still returns `Ok`, and
the live lane has **no poison counter**, so poison is possible and **unmeasured**. Live
rows were never part of `rows_accepted` and are not here.

## 6. What can and cannot be said about the coalescer

R14 changed **product SQL only**: 32 KiB committed-cache of known LIVE IDs (max 128
bytes), shared v0/v1 copy-on-coalesce, first-prepare poison preserved, D2 known IDs
after retention in a bounded window.

- **No new production counter exists** for cache hits, coalesced events or duplicate
  suppression. Therefore **no count of eliminated transactions is invented**, and no
  claim is made that TX work fell *because of* the coalescer.
- `Phase::Live` may include a fast cache path, so a lower live elapsed is *consistent*
  with the change — but the v0 copy is **unmeasured**, so the split is unknown.
- **No projection-removal claim.**
- `live` = **42.786 s** here vs r13 **40.981 s** and r12 **82.857 s**, but the offered
  loads differ materially (r14 **5 424** requests / 271 633 088 B vs r13 6 660 / r14 is
  the lowest of the three; r12 7 848). These are **not comparable** and no
  controlled ratio exists.
- Average live **2 619.46 µs/event** (16 334 events / 410 flushes = 39.84 per flush) is
  a cumulative ratio on a different load — **not a speed-up**.
- Longest cycle **1.211 s** vs r13 1.309 s vs r12 7.078 s. Multi-second cycles remain
  absent, which is **consistent with** the r13 batching result, not new causal proof.

## 7. Counts and coverage

| | value |
|---|---|
| mixed requests / errors / bytes | **5 424 / 0** / 271 633 088 |
| matrix cells / failures | 15 / **0** |
| `release_evidence` | true |
| `source_changed_mid_run` | **false** |
| mixed coverage | 36 captured / 120 messages, 60 flows, **0** flows without rows |
| unavailable reasons | `store_evicted` 84 (aggregate) — **coverage sample only** |
| unknown reasons / silently empty / list failures | none / 0 / 0 |
| retention | durable delta 10 852, 134.24 msg/s, 25.454 s of load covered |
| status window | 80.838 s (load 60.566 s, probe wait 20.272 s), epoch compatible |
| error attribution | "the fixture backend is clean at every level…" |

## 8. Resources — actual, scoped

| | value |
|---|---|
| Core RSS peak | 47 398 912 B (45.2 MiB), CPU 73.29 % of one core |
| Proxy RSS peak | 49 659 904 B (47.4 MiB), CPU 37.62 % of one core |
| combined RSS peak | 93 556 736 B (89.2 MiB) |
| cgroup budget | `memory.max` 2 147 483 648, `memory.swap.max` 0, `cpu.max` `200000 100000` |

A lab bound on a ~4 GiB host — **not** a whole-machine 2 GiB proof.

## 9. Shutdown and cleanup

`shutdown.json`: Core PID 847 489 returncode **0**, Proxy PID 847 488 returncode **0**,
`forced_kill` **false** for both. Unit `--collect`ed; workload cgroup gone; empty
`hydra-lab.slice` stopped and removed. Startup/preflight/gate exit codes recorded above.

## 10. Production untouched

Counter-free before/after — **IDENTICAL** on every field: binaries
`fdbbad92…` / `0c82f9d1…`, PIDs **684 / 683**, `NRestarts=0`, 31 listeners, NAT
rule-text `156e8422…`, **0** Hydra rules.

## 11. Retention

Fixture `/tmp/opencode/hydra-visible-traffic-dbepxu6t` retained **0700**, 197 MiB
(inside the 2 GiB guard), `core.db` and `jwt.pem` `0600`. Both r13 and r14 run roots
retained; nothing deleted.

## 12. Evidence

`/home/Technik12345/.r14/team1-r14-w1-evidence.tar` — SHA-256
**`aafed1fd08a81f663adfd62b381f3cc9b1e7d0a92ef547ac1fd2c946cfe7aae6`**, 593 920 B,
15 files, all re-verified against `SHA256SUMS`. Contains the gate and preflight reports,
outcome records, the parsed probe, the raw probe lines (75), the probe lookup
diagnostics (ports, windows, rejections, budget, completion), the verify receipt,
production before/after, shutdown, cgroup records and the arrival pins. **No DB, JWT,
key, auth or payload bytes** (scan clean).

## 13. What this run established, and what it did not

**Established**

- The **r14 chain works end to end**: stage `STAGED` 681 (`revision_target r14`) →
  verify `PASS` with 8 absolute-path objects and distinct roots → gate through all six
  boundaries, zero guard failures.
- The **generic staging rule held**: r14 was accepted with no version literal.
- The **r14 probe contract holds on real data**: `live_batch[ms]` per flush,
  `sum == live_batches == 410`, 12 histograms, `live` total unchanged in name and unit.
- Source identity and provenance are intact for canonical `760f02c5…` (553) at
  historical HEAD `ff6a2ae`.
- Production untouched; clean shutdown; fixture retained.

**Not established**

- **No r14 latency number.** The probe's flow listing returned 0 rows on both complete
  attempts. Gate 3 remains **NOT PASSED**; the last measured latency is **r12 39.058 s**.
- No claim that the coalescer improved latency, throughput or SLO outcome.
- No attribution of this run's probe miss to store eviction — the coverage figure is a
  different sample and no identity/body-call proof exists here.
- The M1 remainder is unchanged: 5 compatibility, 6 regression, the full 128-flow
  Gate 3, release22. M2–M7 blocked until every baseline gate passes.
