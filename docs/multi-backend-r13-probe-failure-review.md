# r13 w1 probe failure — independent evidence review

Date: 2026-12-03. Evidence-only: the 17-file export
`/home/Technik12345/.r13/team1-r13-w1-evidence.tar`
(`2e35dfea90dde2aa95583ccc7bf61f56023659dbcd8185a3dc51c05953373552`, 604 160 B, all
`SHA256SUMS` verified), read in memory / private HOME copies. No Hydra, fixture,
network, SSH, Cargo, build or cgroup write. Extracted facts:
`/home/Technik12345/.r13/review-r13-probes/r13-probe-facts.json`,
per-attempt record `…/attempts.json`.

**Verdict: the operator's stated root cause is withdrawn. The probe never reached
message bodies at all; it failed at flow selection with `returned_rows: 0`. The
`store_evicted` reason belongs to a different sample and cannot explain a
flow-listing miss.** The supported mechanism is a **measurement-selection race**
between the probe's 8 s metadata budget and the measured ingest backlog. No
product defect and no r13 regression is established. Gate 3 has **no new latency
verdict**: `median_arrival_seconds: null`, `median_ok: 0`, `integrity_verified: 0`;
the last measured result remains r12 **39.058 s FAIL**.

## 1. What the run actually recorded

`status: failed`, `elapsed_seconds 101.028`, `seconds 95.804`, mixed requests
**6 660**, mixed errors **0**, `source_changed_mid_run: false`, workdir
`/tmp/opencode/hydra-visible-traffic-r9dhojpb`.

The consumer probe itself is intact and on-contract (`PARSED` /
`READY_DECLARED`, 12/12 units): `live` 40.98 s, `tx` 34.09 s, `recv_wait` 14.85 s,
`live_events` 18 630 with **414** `live_batches` (≈45 events/flush — the r13
mechanism is working), `rows_accepted` 13 356 over 194 commits (68.8 rows/commit),
`ack_failures` 0. So the batching change did what it claims; nothing here says it
slowed anything.

## 2. Per-attempt facts — mapped, not inferred

| | attempt 1 | attempt 2 |
|---|---|---|
| tag | `zzprobe8cb226077a1b05ab` | `zzprobe83d327605e4ee40b` |
| client port | 40 657 | 33 317 |
| connection window (`started_ms`→`ended_ms`) | 1796318913877→1796318913906 (**29 ms**) | 1796318922511→1796318922520 (**9 ms**) |
| metadata budget | 8 s | 8 s |
| elapsed | 8.101 s | 8.107 s |
| polls / pages | 47 / 47 | 27 / 27 |
| **rows returned by the listing** | **0** | **0** |
| rejections | `no_match` 46, `query_error` 1 | `no_match` 26, `query_error` 1 |
| final stop reason | `query_error` | `query_error` |
| last page sample | clean, `returned: 0`, `next_cursor: null` | `"error": "TimeoutError"` |
| selected flow id | **null** | **null** |

Both attempts used distinct tags, ports and windows — no port reuse, no stale
identity. `no_match` with `returned_rows: 0` means every **complete** listing
returned an empty page: not "row present but filtered out" (that would be
`open_time_bounds`), and not "ambiguous" (that would be `ambiguous`).

## 3. Why `store_evicted` cannot be the cause

The trace quotes `messages 80 | captured 24 | empty 56 | store_evicted 56 |
flows_inspected 40`. That is the **segment** sample
(`mixed.segments[0].capture_coverage`), not the probe:

* the aggregate is different — `mixed.capture_coverage` is **120 messages / 60
  flows, 31 captured, 89 evicted**, and includes matrix cells;
* the probe obtained **no** `flow_id`, so its two connections are not among the
  40 inspected flows;
* `store_evicted` is emitted when a **message** handle is gone from the store
  (`store/mod.rs:1163-1170`, `publish.rs:233`). It removes message bodies, not the
  flow row. The probe failed **before** any message read — `selected_flow_id:
  null` — so message eviction cannot explain it.

So "the two client ports had already been evicted" is not supported: those ports
never had a listed flow to evict.

## 4. What the numbers do support

At the moment of each probe send I read the nearest status sample:

| | durable | acked | **lag** | store bytes | degraded |
|---|---|---|---|---|---|
| attempt 1 (t≈633379.6) | 13 320 | 6 912 | **6 408** | 133.6 MB (49.8 %) | false |
| attempt 2 (t≈633388.0) | 13 354 | 8 909 | **4 445** | 133.9 MB | false |

Store at **49.89 %** of the 256 MiB quota, `spool_degraded: false` — there is **no
eviction or quota pressure** at probe time, which independently rules out the
operator's mechanism.

The probe is sent at the end of the load (`t_sent` +60.5 s after the status window
starts, load 60.5 s), i.e. at **peak backlog**. With 194 commits / 13 356 rows over
~94 s of writer time (≈142 rows/s, ≈176 ms per commit), draining 6 408 queued
events needs **≈45 s**; the queue at that instant holds ≈50 delivered batches.
A live `flow_opened` delivered then sits behind that queue, while the harness asks
for the flow row with an **8 s** budget. 8 s < 45 s: the listing is legitimately
empty every time.

That is consistent with r12 attempt 4 succeeding at a different moment: the same
code path, a different backlog/drain phase. It is a **race**, which is exactly why
it fails intermittently (r10 attempt 1, r11 attempt 1, now r13).

## 5. What cannot be proven from this export

The listing applies `t.occurred_ms BETWEEN since_ms AND until_ms`
(`repository.rs:550-557`) plus service/ip/transport/destination. `occurred_ms` is
the **event's own** `occurred_at` (`projection.rs:251-259`), and `live_only`
preserves it (`telemetry.rs:196-200`) — so batching cannot push a row outside the
window. Two explanations remain, and this export cannot separate them:

1. the row was **not yet ingested** (writer backlog, §4) — the leading hypothesis;
2. the row exists but with `occurred_ms` outside a 9–29 ms window.

The final poll of each attempt also raised a `TimeoutError` on the listing query,
so a slow/saturated read path is a contributing factor, not a proven cause.

## 6. The one read-only query that settles it

On team1, against the **retained** fixture DB (read-only, plain columns, no BLOB,
no auth material):

```sql
SELECT f.id, f.service_id, f.occurred_ms, f.client_ip,
       json_extract(hydra_text(f.data), '$.client.port') AS client_port
FROM traffic_flows_zstd f
WHERE f.occurred_ms BETWEEN 1796318913000 AND 1796318923000
ORDER BY f.occurred_ms;
```

If ports 40 657 / 33 317 appear with `occurred_ms` inside the windows, the failure
was **visibility timing**, not eviction, and the harness's 8 s budget is the
defect. If they are absent entirely, the row never reached the DB and the backlog
story is confirmed. If they appear **outside** the windows, the window filter is
the defect. Run it `?mode=ro&immutable=1` on a copy; do not export rows.

## 7. Narrow next action

1. **Run the query above first.** It costs one read-only statement and decides
   between the three causes; no new run is needed to learn the cause.
2. If (as predicted) the row is late/absent: the harness fix is **not** a gate
   change. `flow(..., timeout=8)` is an internal metadata budget, not one of the
   8/15/60/90 gates. Minimal, identity-correct fix: size that budget from the
   *observed* backlog (`(durable − acked) / rows_per_second` at send time, floored
   at 8 s), keep the exact `since_ms/until_ms/ip/transport/destination` identity
   filters, and report `status: NOT_MEASURED_METADATA_BUDGET` with the lag it saw —
   never `store_evicted`. Test-first: a unit test with a fake API that returns an
   empty listing while lag > budget asserts the new status and that the identity
   filters are unchanged.
3. Do **not** touch the store budget, the 8/15/60/90 gates or any product code.
   Nothing in this evidence implicates them.

## 8. Claims to withdraw in the operator report

* "the capture store had evicted the messages the probe needed" — **withdrawn**;
  the probe failed at flow selection with 0 rows, and the store was at 49.9 %.
* "the two client ports … had already been evicted" — **withdrawn**; neither port
  ever produced a flow row in the listing.
* "This is the same class of outcome as r10 attempt 1 … here the cause is named"
  — the class is right (selection returned nothing) but the cause is **not**
  named by `store_evicted`; it remains a timing/visibility race pending §6.
* Keep: no latency number, `integrity_verified 0`, no r13 performance claim, and
  the segment-vs-aggregate coverage distinction.

## 9. Non-claims

No r13 regression, no store-budget change, no Gate 3 verdict, no product defect.
The r13 batching mechanism measured cleanly (§1). The failure is in measurement
selection, and the fix belongs in the harness's metadata budget and its status
label.
