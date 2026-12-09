# r11 first probe — why attempt 1 returned 0 rows in 8.101 s

Date: 2026-12-03. **Analysis only, local and read-only.** No Hydra process, no fixture, no
load, no build, no source or harness edit. Inputs: the retained
`/tmp/opencode/hydra-team1-r11-evidence.tar` (report + raw traces), the 14-file harness
closure, the frozen r11 source artifact, and one bounded read-only query against the
retained gate DB (see §10). Machine-readable:
`/tmp/opencode/hydra-r11-firstprobe-analysis.json` (SHA-256 `6960aab6…b180`).

> **Resolved — §10 is the answer.** Attempt 1's flow row **exists and is hydrated**
> (`client_ip='127.0.0.1'`), `flow_opened` count is **1**, and `occurred_ms` sits exactly on
> the window's inclusive lower bound. The row was correct and **would have matched**; it
> simply became queryable **0–4.35 s after** the 8 s budget expired. Sections §6 and the
> last paragraph of §5 are kept as the hypotheses that were tested and **superseded** for
> this probe.

Gate 3 remains **NOT PASSED (36.488 s)**; M2–M7 blocked. This examines only the *metadata
lookup* of attempt 1, not the 8 s / 15 s / 60 s / 90 s gates.

## 1. What attempt 1 actually recorded

| Field | Value |
|---|---|
| `client_port` | 55669 |
| `t_sent` | 599689.848049 |
| `elapsed_seconds` | 8.101128 (budget 8) |
| `poll_count` / `page_count` | 54 / 54 |
| `returned_rows` | **0** |
| `rejections` | `no_match` 53, `query_error` 1 |
| `stop_reason` / `last_query_complete` | `query_error` / **false** |
| `scope` | `since_ms` 1796285224159, `until_ms` 1796285224172 (13 ms) |
| connection | reserved 1796285224158, started …159, ended …172, listener 41791 |

Attempt 2 (control): 25 polls, 1 row at poll 25, `metadata_seconds` 3.73, 3 ms window,
`identity_verified` true, flow `a6556613…`.

## 2. `query_error` is a one-off transport/validation exception, not the cause

`flows()` raises on `(OSError, http.client.HTTPException, CaptureMismatch)` and records
`stop_reason='query_error'` (harness `1208`/`1211`); `_wait_for` catches the same tuple and
**retries** (`1280-1283`). So the exception did not end the probe — the run consumed its
full 8.101 s and made 54 polls. The distinct `'deadline'` string (set only when
`remaining <= 0`, `1189`/`1192`) is **not** what was recorded, so this is not a
"deadline after budget" label.

It was the **final** call: `last_query_complete` is set false on entry and true only when a
page returns with `next_cursor=None` (`1183`, `1227-1229`); the report ends `false`, so the
last call never completed. A *successful* complete call also sets `stop_reason='end'`
(`1230`) — attempt 2 records exactly `'end'`, while attempt 1 records `'query_error'`.
Exactly one of 54 calls failed; a Core 5xx would raise `CaptureMismatch` from `good()` and
would repeat, not occur once.

**Limit:** the exception *class* is not recoverable — it is recorded only as
`sample["error"]` on that poll's page sample, and only 32 of 54 pages were sampled
(polls 1–32, `page_samples_dropped` 22), so the failing sample was dropped. The last call
began with ~0.01–0.11 s of budget left and `http.client` was handed `timeout=remaining`
(`1189`/`1200`), so a socket timeout is the most economical reading — an inference, not a
recorded fact. Either way it is incidental: the other 53 polls completed and each returned
zero rows.

## 3. `no_match` means "nothing visible", not "rejected"

`returned_rows` is the sum of `len(page)` over all pages and it is **0**. So on all 54
polls the API returned an empty `items` list. No candidate row was ever fetched and then
rejected: `open_time_bounds`, `client_port`, `upstream`, `service_id`, `transport`,
`metadata_stub` and `ambiguous` rejections are all **0**. The flow row was not visible to
the SQL predicate at all.

This matters because it removes the whole class of "the row came back but a client-side
check threw it away" explanations.

## 4. Filter-path audit: no defect, but one real hazard

Traced end to end against the frozen source:

- View: `traffic_flows AS SELECT seq,id,service_id,occurred_ms,client_ip,hydra_text(data)`
  (`migrations/0025:28`) — no rename, no filter.
- Params: `Query` has `deny_unknown_fields` (`repository.rs:101-131`) and the harness sends
  exactly `service_id,newest_first,limit,since_ms,until_ms,source_ip,transport,destination_ip,after`
  — all real fields, so no silent 400.
- Mapping: `source_ip→t.client_ip` (`:554-563`), `destination_ip→json_extract(t.data,'$.upstream.ip')`
  (`:564-571`), `transport→json_extract(t.data,'$.transport')` (`:572-579`),
  `since/until→t.occurred_ms` (`:545-552`).
- Paging: ordered by `t.seq` (`:341/349/354`), cursor exclusive, `after` defaults to
  `i64::MAX` (`:352/357`); a 0-row page ends the loop (`1227-1229`), so this cannot be a
  cursor artefact.
- `blocked` is only ANDed when `include_blocked==Some(false)` (`:538`); the harness omits it.

So **a real `flow_opened` row cannot be hidden by this predicate chain**, and attempt 2
matched through the identical path. But there is a genuine hazard that is *not* a bug: the
predicate requires `t.client_ip='127.0.0.1'`, and a **stub** flow row carries `client_ip=''`
(`ensure_flow_stub`, `repository.rs:1403-1426`). A flow whose `flow_opened` never arrived is
therefore **permanently unfindable**, however long it polls. (Attempt 1 is **not** such a
flow — §10.)

## 5. Can backlog explain 0 rows? Yes — and it does

Timing: attempt 1's deadline is `599697.848…599697.868`; attempt 2's flow became visible at
`599702.193`. The live lane drains **one FIFO** broadcast in order, so attempt 1's
`flow_opened` (produced 8.615 s earlier) must be dequeued **before** attempt 2's. Its
dequeue therefore lies in `(599697.868, 599702.193]`. §10 confirms it did fall in that
interval, so the backlog alone explains the zero rows: a queue draining from a saturated
buffer gives the older event a *longer* wait than attempt 2's measured 3.73 s.

The phase context is sharp: attempt 1 was sent **9 ms after the 60 s load phase ended**
(`t_before + 60.416 = 599689.839` vs `t_sent 599689.848`) — the exact load→drain
transition, with the capture backlog at its peak (12 299). Attempt 2 went out 8.62 s into
the drain.

## 6. The competing explanation: flows without an ingested `flow_opened`

**Superseded for this probe by §10 — kept as the hypothesis that was tested.**

The retained DB separates the two ingestion paths cleanly. A `traffic_flows_zstd` row is
created **only** by a `flow_opened` event (`repository.rs:836`) or as a capture stub
(`:1425`). M1 counted:

| | count |
|---|---:|
| `traffic_flows_zstd` rows | 7 610 |
| `flow_opened` event rows | 5 447 |
| flows with no ingested `flow_opened` | **2 163 (28.4 %)** |

`telemetry_dropped` is **30 752** against a **1024**-event broadcast. At the time this
looked like a live candidate for attempt 1.

**It is not.** §10 shows `bef9de34` has `flow_opened = 1` and a hydrated row, so this probe
is provably **not** in that set. The 2 163 figure measures "flows with no ingested
`flow_opened`"; it does **not** by itself prove broadcast drops, and per-flow drop
attribution remains unproven and is not needed here. No base-rate probability is used.

## 7. Which flow is attempt 1's

The Core trace pins exactly two probe flows: `bef9de34-3483-459b-8e5b-6167221b87e2` and
`a6556613-4ca1-474d-9fcf-7e6584402341`. The latter is attempt 2's selected flow, so the
former is attempt 1's; proxy ordering agrees (request enqueue `72 867 362 µs` vs
`81 479 633 µs` = 8.612 s, against an 8.615 s send gap). Both flows' **capture** messages
committed in the same Core batch `n13` with one shared `index_ready`, so the capture path
does not distinguish them — only the live (flow-row) path does.

## 8. The decision table — registered before the query was run

```sql
SELECT id, service_id, occurred_ms, client_ip
FROM traffic_flows_zstd WHERE id='bef9de34-3483-459b-8e5b-6167221b87e2';
```

Three plain columns; no blob decode, no auth table, no export.

| Result | Pre-registered meaning |
|---|---|
| `client_ip = ''` | stub ⇒ `flow_opened` never landed; no budget would ever pass |
| `client_ip = '127.0.0.1'` | real row ⇒ it was **delayed**; the 8 s budget was the issue |
| `occurred_ms` in `[1796285224159, 1796285224172]` | the row was correct and merely late |
| `occurred_ms` outside it | the window would have excluded a visible row |
| no row | a third defect: the capture message is missing too |

An `occurred_ms` mismatch was already unlikely: attempt 2 matched inside a **3 ms** window,
which calibrates the proxy's flow-open timestamp to within a few ms of the client's
post-connect `started_ms`, and attempt 1's window is **13 ms** wide.

## 9. Scope of the claims

Established by §10: attempt 1's row exists, is hydrated with a real client IP, its
`flow_opened` was ingested exactly once, and its `occurred_ms` satisfies the window — so
the row was correct and late, not dropped and not filtered out.

Not established: the exact instant the row became queryable (bounded to a 4.35 s interval),
the exact `query_error` exception class, and what the 2 163 flows without an ingested
`flow_opened` represent. No cause is claimed for the 36.488 s publish latency. No
8 s/15 s/60 s/90 s gate is relaxed.

## 10. Final evidence — the query result

Run read-only against the retained gate DB
(`/tmp/opencode/hydra-visible-traffic-t22d9nzp/core.db`), URI `mode=ro` +
`PRAGMA query_only=1`, **`immutable=1` deliberately not used**, every statement bounded by
a 20 s progress handler. Actual schema verified first — `traffic_flows_zstd(seq, id,
service_id, occurred_ms, client_ip, data)` — and the four requested columns exist under
those exact names.

| UUID | `service_id` | `occurred_ms` | `client_ip` | `flow_opened` events |
|---|---|---|---:|---:|
| `bef9de34…` (attempt 1) | `visible-http` | **1796285224159** | **`127.0.0.1`** | **1** |
| `a6556613…` (attempt 2, control) | `visible-http` | 1796285232774 | `127.0.0.1` | 1 |

Both rows are **hydrated real rows**, not stubs. Attempt 1's `occurred_ms` **equals**
`started_ms` (`1796285224159`), so it satisfies the inclusive lower bound, the upper bound
`1796285224172`, and the client-side `> reserved_ms` (`1796285224158`) check. **The
predicate passes.**

Event kinds for attempt 1 (base table, covering index, no blob): `capture_terminal` 2,
`message` 2, `flow_closed` 1, `flow_opened` 1. Query plan:
`SEARCH traffic_events_zstd USING COVERING INDEX traffic_rule_lookup (flow_id=?)`.

### Why a hydrated row is evidence the event was ingested

Audited every write that can touch `client_ip`:

- `repository.rs:836` real `flow_opened` INSERT — `ON CONFLICT(id) DO NOTHING`, cannot overwrite.
- `repository.rs:1425` `ensure_flow_stub` INSERT with `client_ip=''` — also
  `ON CONFLICT(id) DO NOTHING`, **cannot replace an existing row**.
- `repository.rs:1133` `merge_flow_stub` UPDATE — only reached from the `flow_opened`
  branch and only when the existing row has `metadata_missing=1`, i.e. it hydrates a stub
  to a real row and never the reverse.
- `migrations/0025:31` `traffic_flows_update` INSTEAD OF UPDATE sets
  `client_ip=NEW.client_ip`, where `NEW.client_ip` is the view's own column value — so the
  `flow_closed` UPDATE (`repository.rs:841`) **preserves** `client_ip`.
- No statement anywhere writes `''` over an existing `client_ip`.

So `client_ip='127.0.0.1'` on this row can only have come from an ingested `flow_opened`
carrying that client address — which the count confirms is exactly 1. Deletion is excluded
too: `capture_floor` and `capture_loss` are empty, `store_evicted 0`, retention is gated on
a per-service budget this run never exceeded, and the row is still present.

### When did it become visible?

One broadcast receiver, one in-order `live_lane` task: attempt 1's `flow_opened` (produced
8.615 s earlier) must be ingested **before** attempt 2's. Attempt 2's was ingested and
visible at `599702.193`, so attempt 1's was ingested **no later than** that instant. Attempt
1's last successful poll ended at `599697.84`. The row therefore became queryable in
`(599697.84, 599702.193]` — it **missed the 8 s budget by 0 to 4.35 s**.

This bounds *when it became queryable*, not the event's own timestamp; hydration happened
somewhere before shutdown (`599739.6`) and FIFO plus attempt 2 tightens it to the interval
above.

### Corrections to the earlier sections

- **Withdrawn:** the §6 "2 163 stubs / 28.4 %" framing as an explanation for this probe —
  `bef9de34` is provably not in that set — and any "72 % late / 28 % dropped" base-rate
  attribution. It is not used and not needed.
- **Confirmed:** §5's conditional is satisfied. Backlog *does* explain the zero rows.
- **Still open:** what the 2 163 flows without an ingested `flow_opened` represent; the
  exact `query_error` class.

### Integrity of the read

`core.db` SHA-256 **identical before and after** (`487dbae3…`), mtime unchanged
(`2026-12-03T08:07:53`, the original shutdown instant), size 63 324 160 B. **WAL caveat:**
a 0-byte `core.db-wal` and a 32 KiB `core.db-shm` already existed from the earlier
read-only open (no `-wal`/`-shm` existed at shutdown, because Core exited 0 and
checkpointed). They were left exactly as found — nothing was checkpointed, vacuumed,
migrated, pruned or deleted, and the fixture directory stays `0700`.

Source files used, hashes unchanged and matching the frozen r11 artifact
(`hydra-m1-gate3-source-r11.tar` still `42497f66…1184`):

| File | SHA-256 |
|---|---|
| `apps/hydra-core/src/modules/traffic/repository.rs` | `d8604de3…4445` |
| `migrations/0025_decoded_service_zstd.sql` | `8624c655…d19c` |
| `harness/tests/fixtures/visible_traffic_harness.py` | `60135c7d…e907` |
| `harness/tests/performance/visible_traffic.py` | `579da985…1596` |
