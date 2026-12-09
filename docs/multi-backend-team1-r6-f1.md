# r6 team1 — one-level Gate 3 result: FAILED on capture-publish latency

**Status:** **Gate 3 at workers=1 FAILED**, on exactly one assertion: capture-publish
latency **52.971 s** against the **15 s** bound. Everything else passed — matrix 15/15,
integrity verified byte-exact, **0 client errors**, **0 flows without rows**, **0 evictions**.
**Gate 3 is NOT PASSED.** No all-levels run was made (per instruction to stop on a one-level
failure). Reviewer verdict on the reorder boundary had not arrived, so no final gate claim.

**Date:** 2026-12-01 · **Host:** team1 `team-1`, 2 vCPU, kernel `6.8.0-149-generic`
**Run dir:** `/root/hydra-mb-run-r6-20261202T0032Z` (0700, evidence retained)

---

## 1. Artifact verification (full hashes)

| Item | Value | Verified |
|---|---|---|
| `hydra-core` | `792cdb64c354cab77004671d2f044e270308e091cbad3cd6deba31cabece49c2` (22 254 576 B) | match |
| `hydra-proxy` | `55923725e6a708cfd5edd64b7ce4694d65618fd38b7d56fa1fb2ee82595f8368` (12 839 616 B) | **unchanged from r4/r5** |
| source | `3e504e364e3e2e229c9b3dbb59841860fcca5f931c8b5c930e79087b41753633`, 277 files | reproduced == stamp |
| product diff | `908c64e06767d874cedd86fdc48700bc0bd01df2ad1896a563c507e49ce74777` (r5: `504bee2d…`) | recorded |
| stamp | `3e188a2e50fe09397825324b742b3cdd9dba1dd09dbd9408f6041f8c124f72aa` | match |
| gate3 archive | `13a788a9b7fa0debb087ed36b86453d6a1dfab7dd40020919dcd48ab5ac2370a` | match |
| stage bundle | `23dee90d462110f933c583deeb17e4420663bd4ac66083f6fd89fb640a8e97a7` | match |
| Archive safety | 359 entries, **0** escapes, **0** non-regular, **no binaries** | pre-extraction |
| ELF | both `e_type=3` DYN, no `PT_INTERP` | on host |
| Harness closure | 12 files | present |

r6 fix confirmed present in the staged source: `MAX_COALESCE_BATCHES = 64`,
`MAX_EVENTS_PER_COMMIT = 256`, non-blocking `try_recv`, chunked commits
(`infrastructure/proxy_client/capture.rs:61-64, 373-374, 516`).

---

## 2. Startup and bootstrap — PASS

```
hydra-core   --help exit=0   --version exit=0
hydra-proxy  --help exit=0   --version exit=0
```

All under `MemoryMax=2G CPUQuota=200% MemorySwapMax=0`. Bootstrap `create user` exit 0
(UUID `c233c379-cc90-448c-a351-f13d75b5a84c`).

---

## 3. PRIMARY — the real gate at one level (unmodified assertions)

```bash
python3 tests/e2e/visible_traffic.py \
  --no-concurrency-sweep --concurrency 1 --duration 60
```

`--no-concurrency-sweep` only selects `levels = [args.concurrency]`; **no budget or
assertion was changed.** Exit **1**, 146 s.

### 3.1 Result

| Assertion | Outcome |
|---|---|
| Matrix | **15/15 cells, 0 failures** |
| Mixed errors | **0** of 9 976 requests |
| Integrity verified | **1** — probe row byte-exact |
| Flows without rows | **0** of 60 inspected |
| Store evictions | **0** |
| `indexing_dropped` / `rejected_flows` / dropped UDP | 0 / 0 / 0 |
| RSS peak | 106 893 312 B ≈ 102 MiB (bound 2 GiB) |
| **Capture-publish latency** | **52.971 s vs 15.0 s bound → FAIL** |

The single failing line, verbatim from the report:

```
"error": "median capture publish latency 52.971s exceeds the 15.0s bound across 1 levels"
```

### 3.2 The two latency constants are different, and only one failed

| Constant | Value | Role | Outcome |
|---|---|---|---|
| `PROBE_LATENCY_CEILING_SECONDS` | 60.0 | accepts the integrity sample | 52.971 ≤ 60 → **passed** |
| `PROBE_LATENCY_LIMIT_SECONDS` | 15.0 | the aggregate latency bound | 52.971 > 15 → **failed** |
| `PROBE_WAIT_BUDGET_SECONDS` | 90.0 | how long to wait for a row | not reached |

So the probe **did complete and was byte-exact**; it simply took 53 s. The 8 s metadata
lookup was **marginal**: `probe_attempts: 2`, with attempt 1 recording
`"Core did not index the visible-http flow for client port 34434"` before attempt 2
succeeded.

### 3.3 Counters (kept separate, per the counter review)

| Counter | Value | Meaning |
|---|---|---|
| `telemetry_dropped` | 43 738 | **best-effort broadcast** loss; capture excluded from that stream |
| `capture_reparse_lag` | 811 | **cumulative refused non-final reparse jobs** — not a lag or depth |
| `capture_worker_queue_depth` | 0 | the only true queue gauge |
| `capture_store_evicted` | 0 | durable store did not evict |
| `capture_store_messages` | 4 299 (142.8 MB, 53.21 % of quota) | retained capture |
| `capture_spool_durable_sequence` | 19 988 | durable events admitted |
| `capture_spool_acked_floor` | 19 529 | durable events ACKed |

Capture admission is **not** implicated: nothing evicted, nothing degraded, and
`flows_without_rows` was 0.

---

## 4. Attribution — corrected live-backlog probe

`tests/diagnostics/live_backlog_probe.py`, run bounded under the same cgroup.

**Orchestration fix (recorded):** the first run crashed in my own script —
`self._stop` shadowed `Thread._stop()` (`TypeError: 'Event' object is not callable`).
Renamed to `_stop_event`; script hash changed
**`87bfb432…f1a9` → `979650bd84dbe14928fdee9aafb4336f0b59ae22f8f090ec12679648b7f1e9e0`**.
That is a diagnostic-script change only; no product source was touched.

| | quiet | polled |
|---|---|---|
| Producer (8 threads, 32 KiB, 2 400 req, **no API call in loop**) | **397.2 req/s** | **364.8 req/s** |
| Producer errors | 0 | 0 |
| Backlog at burst end | **1 109** | **4 264** |
| Drain completed | yes, 17.51 s | yes, 18.50 s |
| Observed drain rate | 57.5 ev/s | 236.2 ev/s |

**Producer rate is now correctly measured** — the earlier scripts were capped at 73–94
req/s by an in-loop `spool()` call; that confound is gone.

**The two phases are NOT comparable** and the script says so itself:
`matched: false`, reasons `initial backlog differs beyond 5%: 1109 vs 4264`,
`store_messages differs beyond 10%`, `store_bytes differs beyond 10%`,
`observer_ratio_valid: false`. **No observer-cost ratio is claimed.**

Observation, not a claim: drain rate rose with backlog depth (57.5 ev/s at 943 queued vs
236.2 ev/s at 4 371). That is consistent with batching amortising better on a deeper queue,
but this run does not prove it.

**Probe in this script:** `metadata=None`, `row=None` in both phases — because the script
deliberately stops waiting for metadata at the 8 s budget and records
`metadata_overran_budget`. Read it as "metadata did not appear within 8 s", matching the
gate's failed attempt 1, **not** as "never arrived".

---

## 5. Events-per-commit is NOT confirmable from logs

The instruction allowed a bounded tracing check to confirm actual events per commit.
**No such log line exists in r6.** Searching the ingest and commit paths:

- `modules/traffic/ingest/*` contains **no** `tracing` calls at all;
- `modules/traffic/repository.rs` logs only **poison** events at `debug`
  (`:1584`, `:1606`), never a commit/batch completion line;
- there is no `events_per_commit`, `commits` or `batch_size` counter exposed.

So events-per-commit cannot be confirmed from logging without a source change, which is not
permitted. The 256-event cap *is* enforced in code
(`repository.rs:1558` `anyhow::ensure!(batch.events.len() <= 256)`), but the **actual**
batch sizes taken at runtime remain unmeasured.

---

## 6. What this means

**The r6 reorder-safety and group-commit work improved the right things:**

| Metric | r3 (failing) | r6 |
|---|---|---|
| Flows without rows | 35/40 | **0/60** |
| Integrity verified | 0 (probe never resolved) | **1 (byte-exact)** |
| Client errors | 0 | **0** |
| Evictions | 0 | **0** |

**But the latency problem persists:** 52.971 s to publish a capture row under a 60 s
mixed-load segment, against a 15 s bound. The data is correct and the queue is clean, yet
the consumer still cannot keep up in time at workers=1.

---

## 7. Resources

| Metric | Value |
|---|---|
| Bound | `MemoryMax=2G CPUQuota=200% MemorySwapMax=0` (lab scope, **not** the ~4 GiB VM) |
| cgroup readback | `memory.max 2147483648`, `cpu.max 200000 100000`, cpus 0-1 |
| Combined RSS peak | 102 MiB |
| Host memory | 1 153 MiB before → unchanged after |
| Disk | 12 G (61 %) → 11 G (63 %, workdirs) → **12 G (61 %) after cleanup** |
| Run lab | 51 MB retained |

---

## 8. Production untouched (before/after identical)

| Check | Before | After |
|---|---|---|
| `hydra-core` | `fdbbad92…` | `fdbbad92…` |
| `hydra-proxy` | `0c82f9d1…` | `0c82f9d1…` |
| units | active, `NRestarts=0` | active, `NRestarts=0` |
| listeners | `c8efcd64…` / 31 | `c8efcd64…` / 31 |
| NAT | `50dd8c4d…` / **0** hydra rules | `50dd8c4d…` / **0** |

r3, r4 and r5 labs retained unmodified.

**Cleanup:** three owned fixture workdirs removed (45 + 254 + 74 MB) after recording;
r6 stage dir removed; 0 strays; bridge closed.

---

## 9. First-attempt failures preserved

| Artifact | What it is |
|---|---|
| `artifacts/gate3-w1-attempt1.json` | the failed one-level gate report (copied before any further work) |
| `logs/r6-live-backlog.json` / `.err` | the crashed attribution attempt (my `_stop` bug), retained |
| `logs/r6-live-backlog2.json` / `.err` | the successful attribution run |

---

## 10. Not claimed

- **Gate 3 is NOT PASSED.** One level failed; the all-levels matrix, 128-flow mixed sweep
  and release gate were **not run**.
- No observer-cost ratio: the attribution phases were not matched and the script said so.
- No events-per-commit figure: no such log exists (§5).
- No performance improvement is claimed from cross-run comparisons; only the within-run
  facts above.
- No source, product, Cargo, build, commit or push change. The only script edit was the
  diagnostic's own thread-attribute bug.

---

## 11. Review conclusion recorded (additive)

The reviewer's r6 conclusion, recorded here rather than rewriting §1–§10:

| Item | Reviewer conclusion |
|---|---|
| Partial-chunk failure ACK of the durable prefix | **CORRECT** — no data loss, no ACK bug |
| Held-200 + wire-128 and full-group regressions | **fixed** in r6 |
| Full-held-256 late-head-missing and byte-full cases | remain **explicit capacity Overflow/resync**, replay from the committed prefix |
| Manager position | bounded conservative resync is an **accepted documented contract**, not a requirement to accept all 257+ events |
| Source hash | **unchanged** (`3e504e36…`, 277 files) — confirmed on the host after this note |
| Overbroad source comment | tracked for the next code build; **not** an ordered-gate blocker |

**Consequence for this run:** the authorisation was "if the one-level real gate PASSES,
proceed to Gates 1–5, Gate 2 six suites, full 128 and release 22". **It failed**, so per the
same instruction I stopped and diagnosed the actual bottleneck instead of running further
gates. Nothing universal about out-of-order acceptance is claimed, and no resync fault test
was run (the ordered bench never reached that path).

---

## 12. Bottleneck diagnosis — corrected scope

> **Correction (this section supersedes the first version).** The earlier text said the
> commit path was "ruled out by measurement" and that commit throughput "keeps up at
> 97.6 %". Both overstated what a global average can show. The accurate statements are:
> **the global average rate and the 459-event end backlog do not explain a 52 s wait**, and
> **commit throughput kept up at 97.6 % as a segment average only**. The probe-specific
> stage breakdown is **unmeasured**.

Computed from the gate report's own before/after counters (`status_before`/`status_after`
inside the mixed segment), not from a new run.

Segment: **60.331 s**, **9 976 requests** = 165.4 req/s.

| Counter | before | after | delta |
|---|---|---|---|
| `spool_durable_sequence` | 32 | 19 988 | **+19 956 → 331 ev/s admitted** |
| `spool_acked_floor` | 32 | 19 529 | **+19 497 → 323 ev/s ACKed** |
| `store_messages` | 32 | 4 299 | +4 267 |
| `store_bytes` | 53.7 MB | 142.8 MB | +89.1 MB |
| `reparse_lag` | 0 | **811** | +811 refused non-final reparse jobs |
| `worker_queue_depth` | 0 | 0 | 0 at both ends |
| `events_received` | 64 | 23 886 | +23 822 |
| `telemetry_dropped` | 0 | 43 738 | +43 738 (best-effort only) |

Capture events per request: **exactly 2.00**.

### 12.1 What the segment average shows, and what it does not

**Shown:** over the whole 60 s segment, ACKed events tracked admitted events to within
**2.4 %** (323 vs 331 ev/s), and the spool backlog grew by only **459 events** in total.

**Not shown:** that the probe's own publish path was fast. A 459-event *end* backlog at
323 ev/s is ~1.4 s of work, but that is an average over the segment. It says nothing about
the instantaneous queue depth, or about how long *this probe's* final job waited behind
others at the moment it was submitted. **Probe-specific queue wait, parse time, fence time,
commit time and index time are all unmeasured.**

So the correct conclusion is narrower than "the spool is ruled out": **the segment average
and the aggregate backlog do not explain 52 s, and the probe-specific stage that does is not
yet identified.**

### 12.2 Two distinct stages are implicated, and one of them is measured

From the raw report, the probe ran **twice** (`probe_attempts: 2`):

| Attempt | Outcome | What it bounds |
|---|---|---|
| 1 | `"Core did not index the visible-http flow for client port 34434"` | **flow indexing took > 8 s** (the lookup timeout) |
| 2 | flow found, then publish completed | **publish latency = 52.971 s, measured** |

The 52.971 s clock starts *after* the flow is indexed — the harness comments this
explicitly: "The clock starts once the flow is indexed, so this measures capture *publish*
latency only and not Core's flow-indexing latency, which is a different metric"
(`visible_traffic.py:587-589`).

So **both** stages are slow, and they are separate findings:

- **flow indexing > 8 s** (attempt 1 could not find the flow at all);
- **publish 52.971 s** (attempt 2 found the flow, then waited 52.971 s for the terminal row).

The 52.971 s is therefore a genuine **per-probe** measurement of the publish stage — not a
global average. What remains unmeasured is its **internal breakdown** and attempt 2's
indexing time.

### 12.3 What is not available in the existing data

The report carries **no** per-probe `cursor`, `next_cursor`, `spool_sequence`, `parse_state`
or `producer_state` (all zero occurrences), and no per-poll timeline. `message_id`,
`ordinal` and `prefix_len` appear only inside the **15 matrix cells**, never for the probe.
The attribution run stored only a sample *count* (33), not the series.

Attempt 2's client port and `flow_id` were not recorded either. So the probe's exact
message sequence, revision, terminal state and spool sequence **cannot be recovered from
existing artifacts** — they require the instrumentation the owner is now building.

The derived stage extract, with every known ID and time and an explicit
`not_available` list, is at `<run>/artifacts/probe-extract/`
(`probe-stage-extract.json` `44392af4…f57cd`, `README.txt` `5545cce8…1ed223`,
`SHA256SUMS`), produced **without new runtime** from the existing report. The source
reports were not modified (`gate3-w1-attempt1.json` still `782f48a8…e996283`).

### 12.4 What this implies for the next step

The segment-average commit rate is not the constraint. The remaining levers are the
**flow-indexing path** (attempt 1 could not find the flow within 8 s) and the **publish
path's internal stages** (reparse queue → parse → store fence → commit → index → body),
where `reparse_lag 811` shows the reparse queue refused 811 non-final jobs.

That is a product-owner decision informed by instrumentation; no source was changed here.
