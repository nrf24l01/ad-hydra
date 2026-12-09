# Gate 3 probe failure — independent static review

**Scope:** source-only reading of `tests/performance/visible_traffic.py`,
`tests/fixtures/visible_traffic_harness.py`, `apps/hydra-core/src/modules/traffic/repository.rs`,
`migrations/0025_decoded_service_zstd.sql`, `contracts/hydra/proxy/v1/proxy.proto`. No Hydra, Cargo,
network, SSH or edits; the remote agent owns the live diagnostic.

**Headline:** the strongest static candidate is a **harness timeout deficit** — 8 s at the failing probe
versus the 20 s default that passed 15/15 matrix cells in the same run, through the same lookup.

## Evidence 1 — same run, same lookup, 20 s passes and 8 s fails

`Fixture.flow()` is one function; default timeout **20 s** (`harness:1525`).

| Caller | Timeout | Attempts | Result in this run |
|---|---|---|---|
| `verify_exchange` → `flow()` (matrix) | **20 s** default, no override (`:1809`) | 15 cells | **15/15 pass**, `relay_bytes_exact` true |
| `visible_traffic_release.py` probe | **30 s** explicit (`:1159`) | 5, fresh flow each | **pass** |
| `visible_traffic.py` probe | **8 s** (`:581`) | **2** (`range(1,3)`) | **0/8 fail**, all four levels |

The matrix used the identical lookup at the 20 s default and passed every cell, including 8 MiB and
cap+1 at three chunk sizes; only the probe's 8 s cap differs. `verify_exchange`'s own `timeout=30.0`
(`:1801`) governs `wait_message`, not `flow()`.

**The report's "20 s, twice" does not match the source**: it is `timeout=8`, twice, plus a 0.5 s sleep
— ≈16.5 s total, less wall time per attempt than the matrix path that passed.

## Evidence 2 — each poll re-paginates the whole window, so 8 s buys few polls
`_wait_for(..., interval=0.1)` calls `find()` → `api.flows()` (`:1101-1115`), which walks **all pages up to
1000 rows** (100/page) on **every** poll. Each page runs `SELECT t.seq, json_set(t.data, …) FROM
traffic_flows t WHERE t.seq<? AND t.service_id=? ORDER BY t.seq DESC LIMIT 101`
(`repository.rs:349-354`) — `json_set` over every row, up to 10 round-trips per poll. With the store at
80.7 % (8923 messages) and `reparse_lag 480`, one `find()` can exceed a second, so 8 s yields only a few
effective polls; the polling competes with the indexing it waits for.

## Evidence 3 — the lookup is port-only, so a client-less row is permanently invisible

`find()` matches **only** `row["client"]["port"]` (`harness:1527-1531`). Two legitimate shapes lack
`client`:

- `FlowOpened` with `client: None` → `json!({… "client": null …})` (`repository.rs:681`).
- A capture **message arriving before its open** creates a stub via `ensure_flow_stub`
  (`repository.rs:1385-1407`) with `synthetic: true, metadata_missing: true` and **no `client` key**.
  `merge_flow_stub` (`:1083-1113`) repairs it only if the real `flow_opened` later arrives; if that event
  was lost the row stays client-less forever.

Such a row **exists and is listed**, yet the harness reports "Core did not index the … flow" — a
misleading diagnostic, and a plausible contributor at workers=1.

## What is NOT established

- **The report's two candidates stay open.** Nothing proves Core indexes slower than 20 s, nor that the
  probe flow is missing rather than unlabelled; only the live re-query separates them.
- **`flows_without_rows 35/40` at workers=1** (captured 0) is unexplained: that path is port-independent
  (`api.flows()` + `capture_rows(flow_id, wait=2.0)`, `:911-922`). Possibly a sampling artifact (it lists
  the newest flows across the whole matrix, not the ones just created), possibly a genuine
  low-concurrency capture gap. **Unproven either way; do not dismiss it.**
- `reparse_lag 480`, `evicted 0`, `indexing_dropped 0` fit backlog, not loss.

## Candidate minimal test (remote agent, no product change)
1. Against the retained store: one fresh loopback request, then poll
   `GET /api/v1/traffic/flows?service_id=visible-http&newest_first=true&limit=20` every 2 s for 120 s,
   recording per poll whether the probe port appears and the wall time to first appearance.
2. Query the probe flow by **flow id** via `/traffic/flows/{id}` (no port match). A row with
   `synthetic: true` or `client: null` confirms Evidence 3 and makes the 8 s timeout irrelevant there.
3. Record `capture.reparse_lag` when the row appears.
One probe distinguishes "slow" from "unlabelled" from "never stored".

## Candidate minimal fix (only after step 2 identifies the cause)

- If **unlabelled**: accept a row whose id is already known and treat
  `synthetic`/`metadata_missing`/`client: null` as a distinct explicit outcome, not "not indexed".
- If **slow**: use the 20 s default the matrix already passes at, and poll a *single* newest page
  (`limit=20`) instead of re-walking 1000 rows every 100 ms. Both are harness parameters — **no product
  change, no blind timeout inflation**; 20 s is empirically sufficient in this run.

## Status

Gate 3 stays **open**: the failure is real, the cause is unproven, and the release gate's green result
does not override it. M2 remains held.
