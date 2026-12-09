# r13 team1 — one w1 diagnostic: pipeline PASS, latency NOT MEASURED

Date: 2026-12-03. **EXECUTED on team1.** One authorized r13 w1. No rebuild, no smoke
repeat, no source change.

**Result: the r13 pipeline and the r13 consumer probe both work. The latency verdict
was NOT obtained** — the probe could not select a qualifying flow because the capture
store had evicted the messages it needed. That is a measurement-selection failure, not
a latency FAIL and not a pass.

Gate 3 therefore remains **NOT PASSED**. The r12 baseline of **39.058 s** (r11 36.488 s
is historical) is unchanged as the last *measured* latency.

## 1. Frozen identity verified on arrival

| Item | SHA-256 |
|---|---|
| artifact `provenance.json` | `eb0f7530f01610c679c10201042d745d99224c4a6fad5879d5786b9e66b05439` |
| artifact manifest | `aa26bf9b4759c1955dfd333980aa94d79c0386c4dcf3c94bc4cbbf0a6131a759` |
| `bin/hydra-core` | `0b3859fbbec44b141e41955c289eeb848d3a94dc73462a29e2e4490077107d23` |
| `bin/hydra-proxy` | `a0879cb35d5ab9c3f323f76ace6b35b5014e7c86f009dd6f5cc529a2c58ed849` |
| source archive (552 regular, 551+stamp) | `d23ba32e2349b091d00058c68fbefa42bb4cc196f76f3ec65ce9f3c3b2f47c2a` |
| build stamp | `92f5f900295bf0a10913a98a566fd35841f33fc7db7209d99e4dc143c7437648` |
| canonical source (551) | `4700cb1a86edccfd94fe0e94827e5380b936848c8501ad9269066b35ebc219fb` |
| handoff r2 | `f842a9f9c9ee535d6d8ecdac76a53e1d4122973a9e65c3a0f57b0979292a1773` |
| operator bundle / manifest | `4c1dca91…` / `86d0879d…` |
| `run_gate.py` / `verify.py` / `lib_common.py` | `5cf4cca9…` / `a72f7fdd…` / `6ce8a0f3…` |
| wrapper `cgroup_exec.py` | `67a9f3064d2181dbd2218ad84f68f5ee7a296891747af675810ff655b249b47f` |
| `parse_consumer_probe.py` | `312ebce71aa765d214019e9cda4533bf5bdf8fd6e7a73a4972318749971df143` |
| `stage.py` / `RUNBOOK.md` | `19f3c950…` / `fa1efd47…` |
| launcher `lab_launch.py` / manifest | `2100ae2c…` / `eff378bc…` |

Root `/root/hydra-mb-run-r13-20261203-2030`, three distinct directories: `artifact/`,
`src/`, `operator/`.

## 2. Stage and verify — both PASS on the real r13 chain

```
stage.py --dry-run   -> DRY_RUN_OK, revision_target r13, no writes
stage.py             -> STAGED, revision_target r13, 679 members extracted
verify.py            -> exit 0, verdict PASS, 8 absolute-path objects
```

Receipt `src/verify.json` declared **distinct absolute roots**
(`artifact_root` / `source_root`) and carried 8 absolute-path objects covering the
artifact manifest, archive, stamp, both artifact binaries, both staged binaries and the
staged stamp. All eight checks `PASS`: `artifact.anchor`, `source.canonical`,
`source.legacy`, `stamp.present`, `stamp.created_after_build`, `binary.hydra-core`,
`binary.hydra-proxy`, `source.freshness`. No `NOT_CHECKED`.

Source staged at the **original build mtimes with nanoseconds intact**:
`hydra-core` `16:26:23.323903905`, `hydra-proxy` `16:25:45.026564427`, stamp
`16:28:49.164043066`. `src/` was source-only (`run_gate.py` absent, `Cargo.toml`
present) — no operator/source overlap.

## 3. The run

One transient unit `hydra-mb-r12-w1-9c1d7fa084defbaf.service` under
`hydra-lab.slice`, `Delegate=yes`, `DelegateSubgroup=supervisor`, 2 GiB / 0 swap /
200 % CPU. The launcher discovered the service cgroup from `/proc/self/cgroup` and
built the gate argv itself; **no cgroup path was typed**. It validated the host,
delegation and budget *before* any write, then applied the exact budget to the
`supervisor` and `workload` siblings.

| Stage | Exit | Notes |
|---|---|---|
| 4 × `--help` / `--version` | 0 | real binaries, wrapper `PINNED` `67a9f306…` |
| preflight | 0 | 1.222 s |
| gate3-w1-attempt1 | **1** | 101.286 s — see §4 |
| unit total | exit-code 1 | 1 min 43.377 s, CPU 1 min 38.675 s |

Environment: `HYDRA_CONSUMER_PROBE=1`, `RUST_LOG=hydra_core::app=info`,
`HYDRA_CAPTURE_PROBE_PATH` unset. Unchanged recipe: one worker, `--concurrency 1`,
`--duration 60`, 8 s metadata / 15 s median / 60 s ceiling / 90 s publication wait.

## 4. Why there is no latency number  **[cause WITHDRAWN — see CORRECTION]**

```
median_arrival_seconds : null      median_ok : 0
probe_arrival_seconds  : null      integrity_verified : 0
probe_attempts         : 2
probe_error: "no fresh message was fully captured after the mixed segment in 2
  attempts: bounded flow listing did not yield one qualifying visible-http
  connection for client port 33317"
probe_errors: [ ... client port 40657 ..., ... client port 33317 ... ]
```

**What the report recorded (the sample, not the probe):**

```
capture_coverage (mixed segment):
  messages 80 | captured 24 | empty 56
  explicitly_unavailable 56   unavailable_reasons {"store_evicted": 56}
  unknown_reasons [] | silently_empty 0 | list_failures 0
  flows_inspected 40 | flows_without_rows 0
```

> **WITHDRAWN (independent review + retained-DB query, 2026-12-03).** The paragraph that
> stood here claimed the capture store had evicted the messages the probe needed, that
> the two client ports "had already been evicted", and that this was a
> "measurement-selection failure" with a *named* cause. **All three are withdrawn.** See
> the CORRECTION section at the end of this attempt.

The segment sample is real data, but it is the **wrong sample** for this question and
it does not explain a flow-listing miss. What the probe actually did is in §4 above:
`returned_rows: 0` on every complete listing, `selected_flow_id: null`.

## 5. The r13 consumer probe — valid, complete, and on-contract

The gate's latency verdict failed, but the ConsumerProbe ran for the full observed
window and its data is complete. Parsed with the frozen operator parser
`312ebce7…`:

```
verdict PARSED | status PARSED | schema READY_DECLARED | parser_revision r13-operator
mode r13 | histogram live_batch[ms] | denominator live_batches
histogram_count 414 == denominator_value 414 -> check OK
12/12 histograms declared | unknown_fields NONE
```

**The r13 contract holds on real emitted data:** `sum(live_batch[ms]) == live_batches`
exactly, `live` keeps its name and microsecond unit as a cumulative total, and
`live_events` / `live_ingested` stay per-event. The parser needed **no change** — the
revision it was frozen at reads the actual formatter.

### Nine exclusive phases (cumulative, authoritative)

| Phase | µs | seconds | share |
|---|---:|---:|---:|
| **live** | 40 980 954 | **40.981** | **43.1 %** |
| **tx** | 34 089 148 | **34.089** | **35.9 %** |
| recv_wait | 14 848 072 | 14.848 | 15.6 % |
| prepare | 3 021 957 | 3.022 | 3.2 % |
| ack_rpc | 1 206 060 | 1.206 | 1.3 % |
| index | 466 495 | 0.466 | 0.5 % |
| apply_loop | 297 281 | 0.297 | 0.3 % |
| merge | 122 708 | 0.123 | 0.1 % |
| ack_local | 187 | 0.000 | 0.0 % |
| **total** | **95 032 862** | **95.033** | |

`residual_us` **0**, `accounting_violations` **0**. 281 completed cycles, 1 unfinished
(`ONE_OBSERVED_NORMAL_POSSIBLE`, the writer leaving `recv()` at channel close), 87
uncommitted live-only cycles. Findings `UNFINISHED_CYCLES_OBSERVED`, `SNAPSHOT_GAP`
(73 snapshots, `truncated=false`, max gap 2.183 s).

### The mechanism, stated precisely

| | r12 attempt 4 | **r13** |
|---|---:|---:|
| live phase total | 82 856 659 µs | **40 980 954 µs** |
| live_events | 15 148 | **18 630** |
| live transactions | 15 148 (measured, 1/event) | **414 flushes** (inferred) |
| events per flush | 1 | **45.0 mean, range 1–256** |
| live µs per event (cumulative ratio) | 5 469.81 | **2 199.73** |
| tx commits | 129 | 194 |
| rows accepted | 15 189 | 13 356 |

**`414` is a measured *flush* count, not a production DB transaction counter.**
`live_batches` counts non-empty flushes: `flush_live` returns early on an empty buffer
and otherwise calls `Traffic::ingest` **once**, and `ingest` performs exactly one
`db.run` / one `tx.commit()`. `live_ingested == live_events == 18 630` proves no flush
returned `Err`, so all 414 reached `db.run` and all succeeded. The `commits_for_test()`
counter is `#[cfg(test)]` and does not exist in the release binary — so **414
transactions is a sound source-derived inference, not a measured DB count**.

**"instead of 18 630" is a same-workload counterfactual**, not a comparison with r12's
run: r12 actually executed **15 148** per-event transactions for its own 15 148 live
events. Keep the two counts separate.

**45 events/flush is a mean over a range of 1–256, not a typical size.** A flush of
exactly **256** appears in the series, which proves the existing `MAX_EVENTS_PER_COMMIT`
cap binds (and that its input weight stayed under the 256 KiB bound).

**`live_ingested == live_events` does not mean every live event was stored.** `ingest`
projects each event before the transaction, drops poison with `rejected += 1` and still
returns `Ok`. The live lane has **no poison counter**, so how many of the 18 630 were
actually stored is **unmeasured**. Only a whole-flush `Err` is excluded.

**The 2 199.73 vs 5 469.81 ratio is not a controlled speed-up.** The runs differ: r13's
mixed segment offered **6 660 requests vs r12's 7 848 (15 % lower)** over the same
60.515 s, spans differ (91.906 s vs 121.447 s), and the r13 latency path never
completed. It is a cumulative ratio across two non-identical runs.

### Observation, cause open

`tx` rose 26.124 s → 34.089 s while rows *fell* 15 189 → 13 356. The arithmetic is
exact: 194 × 175.7 ms vs 129 × 202.5 ms. Per commit the cost fell because each commit
carried fewer rows (117.7 → 68.8).

A *consistent* explanation is that a cheaper live lane returns the writer to `recv()`
sooner, `drain_ready` coalesces fewer queued batches, and each cycle carries fewer
events — so more cycles and more commits across the same durable work. **Queue depth is
not instrumented, so this stays a hypothesis.** Not claimed: a Core TX regression, or a
change in fixed per-commit cost.

### Window split — indicative only

There is **no shared clock** between the wall-clock probe series and the monotonic status
window, so any split is an assumption. The earlier proportional 75.45 % mapping is
withdrawn as an assumption. A **data-driven** split on live-arrival rate (no cross-clock
assumption) gives: warm-up **14.4 s** (87.5 % `recv_wait`), traffic period **71.3 s**
(live **55.5 %**, tx **38.9 %**), drain **6.2 s** (tx **84.3 %**).

**The cumulative totals above are authoritative; per-window shares are indicative.**

## 6. Counts kept in separate domains

`rows_accepted` **13 356** == `delivered_events_in_commits` **13 356**;
`tx_commits` **194** == `chunk_commits` **194**; `ack_calls` **194**, `ack_failures`
**0**; `epoch_reset_commits` 0, `zero_row_commits` 0, `commit_failures` 0;
`events_delivered` 31 986 = `live_events` 18 630 + `delivered_events_in_commits`
13 356. `live_ingested` 18 630 == `live_events` (no live batch failed in this run).
Live rows were never part of `rows_accepted` and are not here.

## 7. Resources — actual, scoped

| | value |
|---|---|
| Core RSS peak | 45 862 912 B (43.7 MiB) |
| Proxy RSS peak | 56 299 520 B (53.7 MiB) |
| combined RSS peak | 98 254 848 B (93.7 MiB) |
| Core CPU peak | 80.44 % of one core |
| Proxy CPU peak | 56.72 % of one core |
| cgroup budget | `memory.max` 2 147 483 648, `memory.swap.max` 0, `cpu.max` `200000 100000` |
| host | 2 vCPU, 4 106 072 064 B RAM |

The cgroup budget is a **lab bound on a ~4 GiB host**, not a whole-machine 2 GiB proof.

## 8. Shutdown and cleanup

`shutdown.json`: Core PID 783 385 returncode **0**, Proxy PID 783 384 returncode **0**,
`forced_kill` **false** for both. Unit `--collect`ed; workload cgroup gone; empty
`hydra-lab.slice` stopped and removed.

## 9. Production untouched

Counter-free before/after — **IDENTICAL** on every field: binaries
`fdbbad92…` / `0c82f9d1…`, PIDs **684 / 683**, `NRestarts=0`, 31 listeners, NAT
rule-text `156e8422…`, **0** Hydra rules.

## 10. Retention

Fixture `/tmp/opencode/hydra-visible-traffic-r9dhojpb` retained **0700**, 215 MiB
(inside the 2 GiB guard), `core.db` and `jwt.pem` `0600`. The run root and every prior
r3–r12 root are retained. Nothing deleted.

## 11. Evidence

`/home/Technik12345/.r13/team1-r13-w1-evidence.tar` — SHA-256
**`2e35dfea90dde2aa95583ccc7bf61f56023659dbcd8185a3dc51c05953373552`**, 604 160 B,
17 files, all re-verified against `SHA256SUMS`. Contains the gate and preflight reports,
the parsed probe, the phase windows, the verify receipt, production before/after,
shutdown, cgroup records, the probe log lines and the arrival pins. **No DB, JWT, key,
auth or payload bytes** (scan clean); synthetic trace and metadata only.

## 12. What this run established, and what it did not

**Established**

- The **r13 chain works end to end**: stage → verify → gate → six boundaries, with the
  corrected receipt path, distinct roots and the new `stage.py` that no longer refuses
  r13.
- The **r13 probe contract holds on real data**: `live_batch[ms]` per flush,
  `sum == live_batches`, 12 histograms, `live` total unchanged in name and unit,
  `live_events` per event.
- The **batching mechanism is real**: 18 630 live events → **414 non-empty flushes**,
  each one `ingest`/one transaction, all `Ok` (inferred from source; not a production DB
  counter). Mean 45 events/flush over a 1–256 range.
- Production untouched; clean shutdown; fixture retained.

**Not established**

- **No r13 latency number.** The probe's flow listing returned **0 rows** on every
  complete poll (`selected_flow_id: null`). Gate 3 remains **NOT PASSED**; the last
  measured latency is r12's **39.058 s**. The cause is addressed in the CORRECTION
  below: the rows **do exist** in the retained DB with in-window `occurred_ms`, and no
  eviction floor was ever set.
- No SLO/throughput conclusion, no claim that r13 improves end-to-end latency, and no
  claim about whether the `tx` shift is caused by the change.
- The M1 remainder is unchanged: 5 compatibility, 6 regression, the full 128-flow
  Gate 3, release22. M2–M7 stay blocked until every baseline gate passes.

---

## CORRECTION — probe-failure cause (independent review + retained-DB query)

Two independent inputs supersede the cause claimed in §4 above:

1. `docs/multi-backend-r13-probe-failure-review.md` — the per-attempt record.
2. A **read-only query of the retained r13 fixture DB** run for this correction
   (`/tmp/opencode/hydra-visible-traffic-r9dhojpb/core.db`, `mode=ro`,
   `PRAGMA query_only=1`, plain columns only, 20 s budget, ≤256 rows per window).

### Withdrawn claims

| Withdrawn | Why |
|---|---|
| "the capture store had evicted the messages the probe needed" | `store_evicted` comes from the **mixed-segment** coverage sample, not the probe. The probe failed at flow listing with `returned_rows: 0` **before** any message read. |
| "the two client ports had already been evicted" | Neither port ever produced a *listing* row. And `capture_floor` is **empty** — no eviction floor was ever set in this DB. |
| "measurement-selection failure with a *named* cause" | The class is right (selection returned nothing); the cause was **not** named by `store_evicted`. |
| proportional **75.45 %** load-boundary mapping | An assumption with no shared clock. See the data-driven split in §5. |

### What the retained DB actually shows

Schema is plain-column sparse: `traffic_flows_zstd(seq, id, service_id, occurred_ms,
client_ip, data)`. **There is no plaintext client-port column** — the port lives only
inside the `data` BLOB, which was **not decoded**.

| attempt | port | window (ms) | rows in exact window | candidate |
|---:|---:|---|---:|---|
| 1 | 40 657 | 1796318913877–1796318913906 (29 ms) | **1** | `5b865520…`, `visible-http`, `127.0.0.1`, `occurred_ms` **lo+2 ms** |
| 2 | 33 317 | 1796318922511–1796318922520 (9 ms) | **1** | `4cdcc64d…`, `visible-http`, `127.0.0.1`, `occurred_ms` **lo+1 ms** |

Both candidates are **complete, non-stub rows**: `data` 343 / 342 bytes, `client_ip`
length 9, and each has a full indexed lifecycle in `traffic_events_zstd` —
`flow_opened` 1, `message` 2, `flow_closed` 1, `capture_terminal` 2.

**So two explanations are eliminated outright:**

- **not** "the row never reached the DB" — both rows exist;
- **not** "`occurred_ms` outside the window" — both are 1–2 ms *inside* it.

`capture_floor` has **0 rows**, so nothing was ever evicted. `capture_ack` holds
`last_committed_sequence` **13 356** = `rows_accepted`, i.e. the backlog is fully
drained now.

### What remains, and the confidence

At probe time the review records **durable − acked lag of 6 408** (attempt 1) and
**4 445** (attempt 2) with the store at **49.89 %** and `spool_degraded: false`. Flow
creation density around attempt 1 was 527 flows in the 5 s *before* the window and only
**1 flow during the following 8 s** (the candidate itself) — the probe fired at the end
of the load, at peak backlog.

- **High confidence:** the flow rows exist, are in-window, match `service_id` and
  `client_ip`, and were **not** evicted. The `store_evicted` attribution is wrong.
- **Medium-high confidence:** the rows were **not yet visible** when the probe polled —
  delayed visibility behind the durable-capture commit backlog. Supported by the lag,
  by zero eviction, by the row being present only in the final state, and by the same
  code path succeeding in r12 attempt 4.
- **Not excluded:** the listing's transport/destination expression filters (which read
  the `data` BLOB) could have excluded the row. Ruling that out needs a BLOB decode,
  which was **not authorised** here. This is the one missing discriminant.
- **Cannot be dated:** the final DB state cannot say *when* a row became visible. Row
  presence after shutdown does **not** prove a backlog, and does not timestamp arrival.

**Identity caveat (SUPERSEDED by CORRECTION 2 below):** at the time of this first
correction there was no plaintext port column, so the match rested on a unique candidate
in a 9–29 ms window plus `service_id` + `client_ip` + full lifecycle — a strong match,
**not** a port- or UUID-pinned identity. The authorised metadata decode in CORRECTION 2
resolves this: `client.port` equals the probe port exactly in both attempts.

### Read-only safety

`core.db` SHA-256 **`ef900c362c2af4f4fd153679d943fa40bfb1ae8ccc8295007cdbae9d642d2497`**
and mtime **unchanged** before and after every query. Row counts unchanged
(`traffic_flows_zstd` 6 678, `traffic_events_zstd` 31 986, `traffic_messages_zstd`
21 793). The `mode=ro` open **created an empty `core.db-wal` (0 B) and `core.db-shm`
(32 768 B)** — recorded honestly; the main DB bytes were not touched. No
VACUUM/checkpoint/migration/index write/prune/delete. `core.db` and `jwt.pem` remain
`0600`, the directory `0700`. No BLOB, no `hydra_text`, no zstd, no payload or auth
material was read or exported.

### Narrow next action

**One read-only statement, not a timeout change and not a re-run:** decode `data` for
the two candidate IDs only (`json_extract` on `data` for `client.port` and the
transport/destination fields the listing filters on), on the same retained DB, same
`mode=ro`. That single statement decides between *delayed visibility* and
*filter exclusion* and closes the question.

The 8 s metadata budget and the 8/15/60/90 gates stay **unchanged**. No harness change,
no cap sweep (256→128→64), no new load, no product change is authorised or needed to
learn the cause.

---

## CORRECTION 2 — flow-metadata decode: identity PINNED, filter exclusion ELIMINATED

The manager authorised a narrow decode of the **two** known candidate records only
(superseding the earlier blanket NO_BLOB for these two metadata rows; request/response
bodies, event payloads, auth, JWT, keys and DB export remain excluded).

Method: `SELECT id, service_id, occurred_ms, client_ip, data` for exactly the two IDs,
`mode=ro` + `query_only=1`, `data` decoded with a ctypes/`libzstd.so.1` decoder that
mirrors `hydra_compression::decode` (zstd magic `28 b5 2f fd`, `windowLogMax` 23, caps
65 792 B compressed / 65 536 B decoded, `ZSTD_getFrameContentSize` checked **before**
allocation). The decoded JSON was parsed **in memory**; only whitelisted leaves were
kept and the full document was never printed or stored.

| | attempt 1 | attempt 2 |
|---|---|---|
| id | `5b865520-6e61-4724-80eb-2c8594449004` | `4cdcc64d-f57a-4920-9702-90d81f07a3c0` |
| blob | 343 B, zstd `28b52ffd` | 342 B, zstd `28b52ffd` |
| decoded | 649 B | 649 B |
| `occurred_ms` | 1796318913879 (**+2 ms** in window) | 1796318922512 (**+1 ms** in window) |
| **`client.port`** | **40 657** | **33 317** |
| `client.ip` | `127.0.0.1` | `127.0.0.1` |
| `transport` | **1** (tcp) | **1** (tcp) |
| `upstream` | `127.0.0.1:39207` | `127.0.0.1:39207` |
| `synthetic` / `metadata_missing` | absent (falsy) | absent (falsy) |

**`client.port` equals the probe's client port exactly in both attempts.** The identity
is therefore **UUID-pinned**, not a candidate match.

Every listing predicate passes:

| predicate | source | result |
|---|---|---|
| `t.service_id = 'visible-http'` | `repository.rs` | MATCH |
| `t.occurred_ms BETWEEN since AND until` | `repository.rs` | MATCH (+1/+2 ms inside) |
| `t.client_ip = '127.0.0.1'` | `repository.rs` | MATCH |
| `json_extract(t.data,'$.upstream.ip') = ip` | `repository.rs` | MATCH |
| `json_extract(t.data,'$.transport') = 1` | `repository.rs` | MATCH |
| harness `client.port`, `client.ip`, `transport`, `service_id` | harness `flow()` | MATCH |
| harness `synthetic` / `metadata_missing` falsy | harness `flow()` | PASS |

### What this settles

- **Filter exclusion is ELIMINATED.** The rows fully qualify every server- and
  client-side predicate. Nothing about the query or its filters excluded them.
- **Delayed visibility is logically inferred:** all complete polls returned 0 rows
  before the 8 s metadata budget expired, and the qualifying row exists afterwards.
- **The persist time cannot be dated more precisely** than "after the last successful
  poll and before shutdown" — the DB stores no row-creation timestamp.
- **No durable-backlog magnitude is asserted.** The earlier idea that the backlog
  explains a ~45 s delay is **not** claimed as a measured delay.

### Mechanism note (source-verified, not asserted as this run's cause)

`merge_flow_stub` (`repository.rs:1108-1141`) can replace a `metadata_missing` capture
stub with real metadata via `UPDATE ... SET service_id, occurred_ms, client_ip, data`.
Such a stub would have failed the filters (empty `client_ip` and/or
`metadata_missing = 1`) and later started qualifying. Both *"not yet inserted"* and
*"stub awaiting hydration"* are delayed visibility; this export cannot separate them and
neither is claimed as proven.

### Qualifying the earlier wording

The first correction said *"two explanations are eliminated outright"* (never reached
the DB; `occurred_ms` outside the window). That was correct but rested on **plaintext
columns only**. With this decode the elimination is now backed by the **metadata
itself**, and a third explanation — **filter exclusion** — is added to the eliminated
set. The remaining explanation is delayed visibility of the qualifying row.

### Explicit scope guard — `capture_floor` is not the Proxy store

`capture_floor` being empty is a **Core**-side fact. It says **nothing** about the Proxy
capture-store body budget. The **56 `store_evicted`** entries in the coverage sample are
a **separate** Proxy-side message-body eviction count from an existing operation. They
neither explain nor are explained by this flow-row finding, and this document does not
merge the two.

### Read-only safety

`core.db` SHA-256 **`ef900c362c2af4f4fd153679d943fa40bfb1ae8ccc8295007cdbae9d642d2497`**
and mtime **`2026-12-03 17:28:55.229812154 +0000`** unchanged before and after. Row
counts unchanged (6 678 / 31 986 / 21 793; `capture_floor` 0, `capture_ack` 1). The
`mode=ro` open created the same empty `core.db-wal` (0 B) and `core.db-shm` (32 768 B)
as the previous pass; main DB bytes untouched. No VACUUM/checkpoint/migration/index
write/prune/delete. No SQLite extension, no untrusted `.so`, no Core, no network, no
package install. `core.db` and `jwt.pem` remain `0600`, directory `0700`.

### Evidence

`/home/Technik12345/.r13/team1-r13-flowmetadata-evidence.tar` — SHA-256
**`3fc95ebc656368c53d0ecf6e1fb3c6376970dd145472229f5350baf98ac9cd80`**, 51 200 B,
7 files (whitelisted decode JSON, decoder, runner, 12 pure unit tests normal and `-O`,
codec source excerpt, README), all re-verified against `SHA256SUMS`.

### Status

Gate 3 remains **NOT PASSED**. r13 latency remains **UNMEASURED**
(`median_arrival_seconds: null`). The last **measured** latency is r12 **39.058 s FAIL**.
The r13 run exited **1**. No gate, timeout, cap or SLO setting was changed.
