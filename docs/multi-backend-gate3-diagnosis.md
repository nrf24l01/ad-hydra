# Gate 3 probe failure — targeted diagnosis (remote, r3 freeze preserved)

**Question:** why does `visible_traffic.py` report `Core did not index the visible-http flow
for client port <N>` at all four concurrency levels?

**Answer: it is indexing latency, not a lookup bug, not a stub row, and not eviction.**
Core's durable-spool consumer drains ~77–101 events/s against ~275 events/s produced
(≈3.6× deficit), so a fresh flow's metadata lands at **~30 s** and its first capture row at
**~50–64 s**, while the harness budget is **8 s × 2 attempts**.

**Date:** 2026-12-01 · **Host:** team1 `team-1`, 2 vCPU, kernel `6.8.0-149-generic`
**Binaries:** r3 `1d87d339…` / `5d28f68e…` (unchanged)
**Scope:** synthetic loopback lab only. No product edit, no build, no full rerun.

---

## 1. Corrections to the first report

| Claim in the Gate 3 report | Correction |
|---|---|
| Probe allows "20 s, twice" | **8 s** (`visible_traffic.py:581`, `timeout=8`), 2 attempts |
| Staged harness might differ | No: staged sha256 `b7ee9e6e…4860d` == `provenance.json` |
| "Likely Core indexing lag or a too-narrow lookup" | Narrowed to indexing lag; the lookup is correct |

The 8 s value was verified on the staged copy, not assumed from the repo.

---

## 2. Hypotheses tested and their verdict

| # | Hypothesis | Verdict | Evidence |
|---|---|---|---|
| H1 | Pagination / finite-window query bug | **Rejected** | SQL is cursor-based and unbounded: `WHERE t.seq < ?` + filters, `ORDER BY t.seq DESC LIMIT ?`, `next_cursor` (`traffic/repository.rs:332-368`). Diagnostic walked all pages to 5000 with no cap hit. |
| H2 | Stub row with `client: null` (`ensure_flow_stub`) | **Rejected for the probe flow** | At first appearance the probe flow was `client: {ip: 127.0.0.1, port: 49722}`, `synthetic: null`, `metadata_missing: null`. Complete, not a stub. |
| H3 | Retention / eviction hiding the row | **Rejected** | `store_evicted: 0`, store 4 749 messages / ~12 MB of a 256 MB quota (~5 %). Not near the limit. |
| H4 | The 8 s budget is simply too short | **Confirmed as the proximate cause**, with a measured underlying reason | Metadata at **31.04 s** and **30.60 s** in two independent runs; capture row at **50.69 s** / **63.95 s**. |
| H5 | Why is it 30 s? (underlying) | **Confirmed: consumer/producer deficit** | Spool ACK floor drains 562 → 5617 over ~64 s ≈ **77 ev/s**; production 5 507 durable events in a 20 s workload ≈ **275 ev/s** → **3.6× deficit**. |

---

## 3. Measured timeline (v4, worker-equivalent load)

```
t=0.0   flow_known=False  drop=34163  received=2316   lag=217  spool=562/5507
t=8.1   flow_known=False  drop=36347  received=3749   lag=217  spool=822/5617
t=20.1  flow_known=False  drop=36347  received=~5300  lag=217  spool=822/5617
t=30.6  flow_known=TRUE   <- metadata, COMPLETE client {127.0.0.1:49722}
t=63.95 capture_row=TRUE  spool=5617/5617 (fully drained)
```

Two independent runs:

| Run | metadata | capture row | backlog | drain rate |
|---|---|---|---|---|
| v3 | 31.04 s | 50.69 s | 6 066 | ~101 ev/s |
| v4 | 30.60 s | 63.95 s | 4 945 | ~77 ev/s |

Harness allows 8 s × 2 attempts = 16 s total, against a measured 30–31 s metadata latency.

> **Footnote on `reparse_lag` (added after the counter review).** The `lag=` values echoed in
> the timelines above are `capture_reparse_lag`, which is **not** a lag or a depth: it is
> `counters.dropped_non_final` (`grpc/control.rs:599-601`), a **cumulative count of non-final
> reparse jobs refused** because the 64-job queue was full. Read it as a refusal counter.
> The only true queue gauge is `worker_queue_depth` (`0..=64`). See
> [`multi-backend-telemetry-counter-review.md`](multi-backend-telemetry-counter-review.md).

---

## 4. Why the coverage counts differ (35/40 vs 5/40)

The coverage sampler (`visible_traffic.py:912-915`) takes `api.flows(...)[:40]` — the newest
40 http flows **of the shared fixture**, which already contains the matrix's flows — and
then waits only **2 s** per flow for a capture row.

In the diagnostic (lighter workload, 3 265 requests) only **1 of 40** flows lacked a row,
and that one classified as **`present_complete`** — the row existed with a real
`client: {ip: 127.0.0.1, port: 58418}`, it simply had not appeared within the 2 s wait.

So `flows_without_rows` is dominated by the same backlog, scaled by how much traffic the
level just produced. **The 1-vs-128 split itself is not reproduced here** — that specific
asymmetry still needs the same measurement run at those two levels, and this diagnostic does
not claim to explain it.

---

## 5. The two confirmed secondary defects stand

**5a. No inline-eviction counter on the wire.** Confirmed live: the `capture` block exposes
`protocol_version, reparse_lag, spool_acked_floor, spool_degraded, spool_degraded_events,
spool_durable_sequence, spool_halt_rejections, spool_halted, spool_halted_ms, spool_path_hash,
spool_resumes, store_bytes, store_evicted, store_messages, worker_queue_depth` — and
`wire_has_inline_evicted: false`. So `store_evicted: 0` cannot prove "no inline eviction".
In this run it did not matter (store was ~5 % of quota), but the gap is real.

**5b. A stub flow is unfindable by `client.port`.** Not the cause here, but the code path
exists (`ensure_flow_stub` → `synthetic: true`, `metadata_missing: true`, no `client`) and
`flow()` matches `client.port` only. Any workload where a capture message precedes its
`flow_opened` will report "Core did not index the … flow" for a row that is present.

**Bonus (diagnostic tooling):** `traffic_flows` is a **view** over `traffic_flows_zstd`
whose `data` column is `hydra_text(data)`, a zstd decompressor registered only by the Rust
binary. Read-only diagnostics must query the `_zstd` base table (or shell out to `zstd -d`);
a plain `SELECT ... FROM traffic_flows` fails with `no such function: hydra_text`.

---

## 6. Root cause statement

> **Harness-side (proximate):** `visible_traffic.py:581` gives the probe flow lookup 8 s
> while the same fixture's matrix path allows 20 s and the release gate's probe allows 30 s.
> The measured flow-indexing latency under this synthetic load is 30–31 s, so the probe
> cannot succeed.
>
> **Product-side (underlying, and the actual D5/D7 signal):** Core's durable capture
> consumer sustains ~77–101 events/s against ~275 events/s produced, a ~3.6× deficit. The
> resulting backlog delays flow indexing to ~30 s and capture rows to ~50–64 s, and drives
> `telemetry_dropped` to 34 163–36 347 against `events_received` 2 314–9 822.

---

## 7. Fix recommendation (not applied — r3 frozen)

1. **Do not simply raise the 8 s timeout.** It would make the gate green while the 3.6×
   throughput deficit remains, and the four budgets (2 s coverage, 8 s probe, 20 s matrix,
   30 s release, 90 s publish wait) would still be mutually inconsistent.
2. **Product owner:** investigate Core capture-consumer throughput as the real D5/D7
   finding. The measurement is reproducible in ~90 s with
   `tests/diagnostics/probe_shape.py`.
3. **Harness:** once the consumer keeps up, align the budgets to one documented latency
   budget rather than five different constants, and assert on the measured latency rather
   than a boolean "found".
4. **Wire:** expose `inline_evicted` so `store_evicted: 0` can actually mean "no eviction".
5. **`flow()` matching:** accept a known `flow_id`, or match on the `synthetic` marker, so a
   stub row is never misreported as missing.

---

## 8. Diagnostic scripts (kept, secret-free)

`tests/diagnostics/probe_lookup.py` (`7f8165e1…`), `probe_ingest_vs_query.py`
(`390808d2…`), `coverage_classify.py` (`97fbb5fc…`), `probe_shape.py` (`9aef3c9e…`).
All were copied to the lab and hash-verified before running; they start the fixture from the
staged binaries, bind loopback only, and read SQLite read-only.

Raw outputs on the host: `<run>/logs/diag-*.json`.

---

## 9. Not claimed

- Gate 3 is still **NOT PASSED**.
- The 1-vs-128 coverage asymmetry is **not explained** by this diagnostic.
- No throughput or latency SLA is claimed; 77–101 ev/s is a measurement under this
  synthetic workload, not a product capacity statement.
- No product, build, commit or push was made; r3 binaries are unchanged.
