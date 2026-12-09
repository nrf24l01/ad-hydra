# Gate 3 coverage: static root-cause analysis (`flows_without_rows` 35/40 vs 5/40)

**Scope:** source-only; no Hydra/Cargo/SSH/edits, r3 freeze preserved. **Question:** why 35/40 flows
without capture rows at workers=1 vs 5/40 at workers=128 (`evicted 0`, `indexing_dropped 0`,
`reparse_lag 480`, store 80.7 %)? **Verdict: no single proven mechanism** — two real defects are
proven; the asymmetry is **unexplained** and needs §5.

## 1. What is actually sampled (proven)

`capture_coverage` (`visible_traffic.py:892`) takes `api.flows(http_service)[:sample]` — the **newest
40** http flows of the fixture (`harness:1101-1115`). Called per level at `sample=40` (`:665`) and
once at the end at `sample=60` (`:1045`). `run_matrix`/`run_mixed` **share one fixture** (`:1296`,
`:1304`), so the window is "40 most recent http flows now", not "the flows just created". Each then
gets `capture_rows(wait=2.0)` (`:915`).

## 2. Four unrelated wait budgets against one latency (proven)
| Caller | Budget | Source |
| --- | --- | --- |
| `flow()` used by the matrix | 20 s default | `harness:1525` |
| probe flow lookup | **8 s**, 2 attempts | `:581` |
| probe publish wait | 90 s | `:109` |
| coverage row wait | **2 s** | `:915` |

Matrix passes at 20 s, release probe at 30 s, probe fails at 8 s, coverage samples at 2 s: at most one
is calibrated, so `flows_without_rows` is not a product signal on its own.

## 3. Two real defects on the Core/Proxy path (proven)

**3a. `inline_evicted` never reaches the harness — "no evictions" is not evidence.** Counted at
`store/mod.rs:299` / `append.rs:1199`, but **absent from `proxy.proto`**, so it never reaches
`ProxyStatus` → `/system/proxy` → `CAPTURE_NESTED_FIELDS` (`:723-733`); the harness reads only
`store_evicted` (`workers/publish.rs:233`). At 80.7 % of quota admission must reclaim inline, so
`evicted 0` cannot rule out admission refusal/eviction.

**3b. A client-less flow is invisible to `flow()`.** `ensure_flow_stub` (`repository.rs:1383-1407`)
writes `synthetic: true`, `metadata_missing: true`, **no `client`**, when a capture message precedes
its `flow_opened`; `merge_flow_stub` (`:1083-1113`) repairs it only if that event later arrives.
`flow()` matches `client.port` alone (`harness:1523-1531`), so the row exists and is listed yet is
reported as "Core did not index the … flow" (reviewer Evidence 3, confirmed).

**Ruled out (proven):** replay suppression — `resurrects()` (`:1748-1805`) drops only below a
`capture_floor`, tombstone or ordinal watermark, all epoch-scoped and absent when nothing was evicted.
`retention_state` cannot hide a row: ingest always writes `"retained"` (`ingest/projection.rs:191`) and
no reader filters on it. Capture is a **global** Proxy setting (`harness:1284`), not per-service.

## 4. Why the 1-vs-128 asymmetry is unexplained

1. **Window contamination** — level 1 makes ~1/16 the flows, so newest-40 spans more time and those
   flows should be *more* published: predicts the opposite, probably **not** it.
2. **Admission refusal under a full retained index** (8 192) after the matrix's 8 MiB bodies — would
   show as `index_full`, invisible today because of §3a.
3. **2 s wait vs ~5 s median publish latency** (5.15 s / 28.19 s p100 at lag ~1400). Explains a high
   count at *every* level, not the split.

(3) explains the magnitude; none explains the split. Do not pick one without §5.

## 5. Decisive measurement (remote agent, no product change)

At the level reporting 35/40, against the retained r3 store: (1) record `system_proxy` before/after
(`store_evicted`, `store_messages`, `worker_queue_depth`, `reparse_lag`); (2) take 10 reported-missing
flow ids and `GET /traffic/flows/{id}` + `/messages?limit=5`, classifying **absent** /
**synthetic-client-null** / **present-but-unmatched**; (3) re-poll every 2 s for 120 s, recording
time-to-first-row.

Mapping: all absent → admission/eviction (3a, candidate 2). Any synthetic/client-null → 3b. All
present-but-unmatched → harness matching. Late appearance → candidate 3.

## 6. Minimal failing test, only if a bug is confirmed

- **3b:** ingest a capture message for an unseen flow; assert it is discoverable by an explicit
  `synthetic`/`metadata_missing` marker (not `client.port`) and that a later `flow_opened` repairs it
  exactly once.
- **3a:** assert `ProxyStatus` carries `capture_inline_evicted` after a forced inline reclaim.
- **Candidate 3 only:** no product change — align the coverage wait with documented latency and poll
  one newest page, not 1000 rows.

## 7. Status

Gate 3 stays **open**, M2 held. `flows_without_rows` is not a trustworthy signal in either direction
yet, and §3a/§3b are confirmed defects regardless of how the asymmetry resolves.
