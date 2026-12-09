# r9 existing evidence — identity predicate versus metadata visibility

2026-12-02. **Read-only analysis; no new workload, server, API restart or benchmark.**
Inputs: `multi-backend-team1-r9-trace.md`, verified local report/raw log/shutdown/selected
DB metadata under `/tmp/opencode/hydra-team1-r9-evidence/`, frozen r9 harness and source
archive, plus narrowly scoped read-only queries of the existing synthetic fixture DB
and its `snapshot.json` on team1. Product source/build untouched.

## Conclusion

**No persisted-row identity mismatch was found.** Both real probe rows pass the actual
r9 `Fixture.flow` predicate when supplied to it in an offline single-row replay.
The helper compares the stored server endpoint with the configured **upstream
46077**, not the Proxy listener **45103**. Service, transport, client, integer epoch-ms
and all connection bounds pass.

**A proven listing blind spot remains:** `Core.flows` fetches newest-first pages of 100
but stops after 1000 items *before* `Fixture.flow` applies its predicate. The real probe
flows rank **1998/1997** in the final retained DB, on **page 20**, outside that window.
Both are therefore invisible to an otherwise correct post-stop helper lookup. Of the
newer-sequence rows, **1996 have event timestamps older than either probe**: this is
out-of-event-time index ordering/backfill, not evidence of 1996 genuinely later requests.

**The original 8-second failure's exact cause is still unproven.** No per-poll page
contents, cursors, rejection counts or database insert/visibility timestamps were saved.
We cannot distinguish “already indexed but beyond the 1000-row window” from “real
metadata not yet visible,” transient stub/ambiguity, or slow paginated queries during
those two waits. The final ranks prove the helper's blind spot, not its historical
rank at every poll. The old error wording “Core did not index” is stronger than its
actual evidence: “bounded listing did not yield one qualifying row.”

## Per-attempt identity and time table

All endpoints are IPv4 loopback; configured service `visible-http`, TCP (`transport=1`).
Snapshot: listener `127.0.0.1:45103`, upstream `127.0.0.1:46077`.

| Fact | Attempt 1 | Attempt 2 |
|---|---|---|
| Actual flow UUID | `18058f29-3376-466d-9b61-0fe3bea5ad40` | `1364b22d-f708-4cbe-8ceb-8d61b3946eb3` |
| Client endpoint | `127.0.0.1:44981` | `127.0.0.1:55997` |
| Probe tag | `zzprobe4c3e0dcbd3bbcd10` | `zzprobec05097cb9cb7a7f1` |
| Reserved epoch ms | 1796191362795 | 1796191371431 |
| Connect-start lower bound epoch ms | 1796191362796 | 1796191371432 |
| Response-receipt upper bound epoch ms | 1796191362807 | 1796191371439 |
| Persisted FlowOpened epoch ms | **1796191362797** | **1796191371433** |
| FlowOpened UTC | `06:02:42.797Z` | `06:02:51.433Z` |
| Persisted service/transport/client/upstream | **PASS** | **PASS** |
| Open strictly after reservation and within start/receipt | **PASS** (+1 ms from connect start) | **PASS** (+1 ms from connect start) |
| Listener precheck | **PASS** | **PASS** |
| Synthetic / metadata_missing after stop | absent / absent | absent / absent |
| Actual r9 predicate offline, row supplied | **PASS** | **PASS** |
| Flow table sequence / final newest-first rank | 4122 / **1998** | 4123 / **1997** |
| Newer-sequence rows: total / older event time | 1997 / **1996** | 1996 / **1996** |
| Original lookup-selected UUID | null | null |
| Original metadata-found / time-to-row | **unknown; timeout, no row selected** | **unknown; timeout, no row selected** |
| Harness monotonic send seconds | 505828.485380 | 505837.121324 |

Final service flow count **5303**. Rank/count queries are post-stop, not API snapshots.
Flow rows contain real `kind=flow_opened`, endpoints and timestamps, not persistent
endpoint-free stubs. This does **not** exclude a transient stub or delayed normal
FlowOpened at lookup time. Flow-row `source_epoch`, `source_epoch_id`, `spool_epoch_id`
and `capture_sequence` are **absent**; do not invent source-epoch metadata.

Exact typed request paths are `/p/<respective-tag>/fixed?n=32768&fill=77&w=16384`,
stored on each canonical `UUID:1:0` row. These match the UUIDs in Proxy FINAL traces
and Core accepted-frame traces. Tag-independent response bytes are **not used as
identity evidence**.

## Full message keys and Core stage times

All times below are **microseconds since Core tracer initialization**, not epoch time,
not Python monotonic timestamps and not process-birth timestamps.

| MessageKey | Generation / revision / terminal | CommitBegin | CommitEnd | IndexReady |
|---|---|---:|---:|---:|
| `18058f29-3376-466d-9b61-0fe3bea5ad40:1:0` | 128 / 1 / true | 123441148 | 123536334 | 123540035 |
| `18058f29-3376-466d-9b61-0fe3bea5ad40:2:0` | 32768 / 1 / true | 123441148 | 123536334 | 123540035 |
| `1364b22d-f708-4cbe-8ceb-8d61b3946eb3:1:0` | 128 / 1 / true | 123441148 | 123536334 | 123540035 |
| `1364b22d-f708-4cbe-8ceb-8d61b3946eb3:2:0` | 32768 / 1 / true | 123441148 | 123536334 | 123540035 |

Same accepted batch, auxiliary `n74`. Begin→End **95186 µs**;
End→IndexReady **3701 µs**. Begin is seeded before the DB operation; IndexReady marks
post-commit event fan-out, **not a trace of when the flow-list HTTP query first saw
FlowOpened**. Request and response keys are separate, not stitched.

Core summary: nonempty, `overflowed=0 pinned=2 messages=4 rows_seen=26490`.
`rows_seen` is the tracer's counter across marking calls, not a unique-flow count.
There is **no unmatched/rejected-candidate counter in this summary**: unknown, not zero.
Proxy summary: `overflowed=0`; two FINAL responses match the UUIDs above.
Proxy final response enqueue→admission **25021/29623 µs**, publish offsets
**74406223/83043423 µs** on the **Proxy's separate tracer epoch**.
Incomplete milestone entries are not used.

### Wall-clock persistence evidence and mapping limits

Post-stop durable cursor: spool epoch `b3ce812f-66c5-465e-8892-3d3d87122a24`,
sequence **13245**, `updated_ms=1796191411980` = **06:03:31.980Z**.
Response capture sequences **13243/13245**; requests **13242/13244**.
Frozen `repository.rs:1670–1674` samples that epoch-ms cursor time inside the transaction
before its commit. Its difference from the two FlowOpened event times is
**49183/40547 ms**. This is evidence of a late final capture durable-prefix update,
**not** a measurement of FlowOpened insertion or HTTP visibility. No wall-clock-jump
monitor was recorded.

The original report's approximately 49/40 s arithmetic between different tracer offsets
is conditional on epoch alignment and must not be promoted to an exact latency.
Each Rust epoch starts at its own `Instant::now()` initialization; no exact wall/Instant
origin pair is retained. Python `t_sent` uses `time.monotonic()` seconds, while connection
bounds use `time.time_ns() // 1_000_000`. Source comments loosely calling the former
“wall-clock” do not change its actual units.

## What the saved polling evidence can and cannot say

- `Fixture.flow(... timeout=8)` invokes `_wait_for(... interval=0.1)`.
- Each poll calls `Core.flows`, which materializes up to **10 pages / 1000 rows**;
  predicate evaluation happens only afterward. SQL orders by **sequence**, not event time.
- `_wait_for` checks its deadline outside the predicate. Page requests can overrun that
  deadline; “8 s timeout” is the requested budget, not a recorded exact poll duration.
- Actual poll count, page count, cursor values, page row counts, query durations,
  exceptions/re-auth attempts, matching multiplicity and rejection reasons:
  **NOT RECORDED**. Do not infer 80 polls or 1000 rows returned on every poll.
- Send-to-send separation is **8.635944 s**, including exchange, failed first lookup,
  the 0.5 s retry sleep and scheduling; it is not an exact isolated lookup duration.
- Final rows have no ingestion timestamp. Their `occurred_ms` is the producer event
  time, never an index-arrival clock.

Core-first shutdown was clean: Core exit 0/no forced kill, 33.576 ms wait; Proxy
exit 0/no forced kill, 31.683 ms wait; all Core join outcome flags true.
Neither trace is missing/empty. No shutdown-loss explanation is needed for this run.

## One proposed bounded diagnostic — NOT EXECUTED

If existing evidence cannot resolve the remaining gap, authorize **one targeted
instrumented metadata diagnostic**, not a full matrix/gate rerun: one bounded synthetic
backlog interval and one uniquely tagged reserved-endpoint probe, unchanged lab cgroup,
worker/queue budgets and **8 s metadata decision**. Keep the fixture alive afterward
for at most 60 s solely for observation; do not turn a later observation into a PASS.

Record each page's monotonic start/end, cursor, returned count and qualifying-row
rejection reasons during the original window. Alongside it, read only the identified
flow's synthetic DB metadata at 100 ms intervals (read-only connection, promptly closed)
to timestamp first real FlowOpened visibility, stub replacement and sequence/rank.
Get the actual UUID from the probe's tagged backend/trace association; do not match
body bytes. At timeout preserve the fail decision, then perform one bounded paginated
inspection beyond row 1000 (up to 6000 rows), selecting only the two endpoints/time
bounds/UUID/tag labels in exported evidence. Compare:

1. DB real row before 8 s, but helper window excludes it → listing-window cause.
2. Row supplied during 8 s but predicate rejects it → exact failed field/ambiguity.
3. DB real row first appears after 8 s → actual metadata visibility delay.

Retain per-query timings, row observations and shutdown records. Stop after the
observation deadline even if unclassified. No production service/API restoration.

## Safety and artifacts

Pure offline replay used frozen r9 `Fixture.flow` with a fake in-memory API and a
single-call wait replacement: **2/2 PASS**, no sockets/processes started.
Saved output: `/tmp/opencode/hydra-team1-r9-evidence/predicate-replay.json`.
SSH pin revalidated; read-only team1 access closed, owned bridge PID/port absent.
Existing r9/r3–r8 evidence unchanged. No production checks were rerun here: previous
binary/unit/listener evidence remains valid for its recorded comparison, and the NAT
counter-inclusive before/after hash limitation remains **unresolved**, not “unchanged.”
