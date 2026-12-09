# r13 metadata visibility — source architecture analysis

Date: 2026-12-03. Source-only at frozen `4700cb1a…` plus the pinned evidence
(`team1-r13-w1-evidence.tar` `2e35dfea…`, `team1-r13-flowmetadata-evidence.tar`
`3fc95ebc…`). No code, build, Hydra, fixture, network, SSH or cgroup write.

**Verdict: the failure is DELAYED VISIBILITY of the flow row, and the source shows
two bounded queues and one unbounded wait on that path — plus a duplicate live
ingestion that doubles the work.** Filter exclusion and store eviction are
eliminated by the pinned decode. No capacity conclusion is drawn: `telemetry_dropped`
is a measured drop count, not a proof that a queue was "full" at the probe instant.

## 1. The metadata path, end to end (exact positions)

| # | Stage | Where | Bound / behaviour |
|---|---|---|---|
| 1 | Proxy emits `FlowOpened` on flow creation | `telemetry/mod.rs:745-757` → `emit` `:672-697` | `events.send()` on a **broadcast(1024)** (`:204`); a send with **no receivers** increments `dropped` |
| 2 | Subscriber A: Core reconcile stream | Proxy `live_lane` `grpc/telemetry.rs:386-500`; Core `proxy_client/mod.rs:81-94` (v0) | batches ≤64, one awaited recv per batch; `RecvError::Lagged(n)` → `dropped += n` (`:417-419`) |
| 3 | Subscriber B: Core capture stream | same `live_lane`, spawned **alongside** `durable_lane` for v1 (`:589-610`) | shares one **mpsc(16)** (`:538`) with durable frames |
| 4 | Core ingest A (reconcile) | `proxy_client/mod.rs:247-291`, `traffic.ingest(batch)` at `:273` | inline in the `select!` loop, **awaited** |
| 5 | Core ingest B (capture writer) | `capture.rs:614-621` → `flush_live` `:766-786` | ≤256 events / 256 KiB per flush; interleaved with durable batches in the same stream |
| 6 | SQL | `db/mod.rs:90-118` | 32-slot semaphore **non-blocking** (`:98`), `spawn_blocking` (`:103`), then **`connection.lock()` — unbounded wait** (`:106`) |
| 7 | Row write | `repository.rs:830-842` (`flow_opened` insert), `:1110-1142` (`merge_flow_stub`) | one transaction per ingest call |
| 8 | Read | `repository.rs:550-565` (occurred_ms window, client_ip) | indexed filters |

`traffic_flows_zstd` is written **only** by these two ingest paths; nothing else
creates a flow row.

## 2. Why the row is invisible until it is hydrated

`ensure_flow_stub` (`repository.rs:1411-1432`) inserts a capture-first stub with
`client_ip=''` and `metadata_missing:true`. The harness filter requires
`client_ip = 127.0.0.1` (`repository.rs:559-565`) and rejects `metadata_missing`
client-side, so a stub **cannot** satisfy the probe. It becomes visible only when
`merge_flow_stub` (`:1110-1142`) runs — which requires a **live `flow_opened`** for
that flow. So the probe's 8 s window is a race against the live lane, exactly as
the corrected trace says.

## 3. Measured counters (this run)

| Counter | Value | Meaning |
|---|---|---|
| `telemetry_dropped` | **26 359** | live-lane **broadcast lag** drops, Proxy-side (stage 2/3) |
| `indexing_dropped` | **0** | Core never refused or failed an ingest |
| `capture_store_evicted` | **0** | no store eviction during the run |
| `rejected_flows` | 0 | no flow refused |
| `live_events` / `live_batches` (capture writer) | 18 630 / 414 | ≈45 events/flush — batching works |

`indexing_dropped: 0` is decisive for scope: **the loss is upstream of Core's
ingest**, in the Proxy broadcast, not in Core rejecting rows. And 26 359 drops over
≈95 s ≈ 277/s is a measured *rate of loss*, not a queue-depth measurement.

## 4. The duplicate ingestion (new, source-grounded)

Both Core streams subscribe to the **same** broadcast, so every live event is
delivered twice and ingested twice:

* v0 reconcile stream → `mod.rs:273` → `traffic.ingest`;
* v1 capture stream → `live_lane` → `flush_live` → `traffic.ingest`.

Dedup is by `event_id` (`traffic_events_zstd` `ON CONFLICT DO NOTHING`) and by
`flow_id` (`traffic_flows_zstd` `ON CONFLICT DO NOTHING`), so duplicates are
correct but **not free**: the capture writer alone spent **41.0 s** of the run's
95.8 s inside `Phase::Live` doing this second copy, all of it contending for the
same connection mutex that the capture commits hold. The reconcile copy is not
instrumented, so its cost is unknown — but it is the same work again.

This is the single largest *removable* cost on the metadata path that the source
supports without touching gates, store budgets or the wire format.

## 5. Candidate (c) is impossible without new wire fields

`CaptureMessage` (`proxy.proto:527-566`) carries message-level data only: no
`client`, no `upstream`, no `transport`. Those three exist **only** in
`FlowOpened` (`:431-435`). So "hydrate the flow stub from the capture envelope" is
not a one-file patch — it needs additive protobuf fields plus a Proxy that fills
them, i.e. a protocol change. **Rejected as a shortcut**, per the standing rule.

## 6. Ranked minimal candidates

| Rank | Candidate | Bound / risk | Verdict |
|---|---|---|---|
| **1** | **Stop delivering live events to the capture-capable subscriber** (spawn `live_lane` only for v0), so live metadata has one path | one place (`grpc/telemetry.rs:589-610`); removes ~41 s of duplicate `live` work and the interleaving with durable frames. **Cost:** the capture writer's `live_only` branch and the probe's `live_events`/`live_batch` become zero — the r13 live metric loses its subject | **recommended**, with the metric consequence stated |
| 2 | Split the shared **mpsc(16)** into separate live and durable channels so a `flow_opened` never queues behind up to 16 durable frames (≈2 048 events) | one function; preserves both paths and all metrics; ordering per flow is already by `flow_id`, and cross-lane order is not a contract | viable fallback if #1's metric loss is unacceptable |
| 3 | Raise the broadcast capacity or coalesce live events at the source | touches a Proxy bound; only widens the buffer, does not reduce work | not preferred |
| 4 | SQL hot-path cost (statement reuse) | subject of the other worker's pure benchmark | **do not duplicate** |
| 5 | `ensure_flow_stub` per-flow caching inside a TX | saves an indexed PK probe per row; micro, no visibility effect | not a visibility fix |

None of these is an 8 s timeout change, a store-budget increase, a queue/worker
count change or a permanent process.

## 7. One next narrow action, with explicit unknowns

**Action:** implement candidate **1** — do not spawn `live_lane` for a
capture-capable (v1) subscriber — behind a test-first change, then use the *already
required* r13 re-measurement as the validation run. No new instrumentation release.

**Validation before any release (pure unit, no Hydra):**

1. a v1 `stream_telemetry` request yields **only** durable frames (no live
   `flow_opened`), asserted on the Proxy side with a fake spool;
2. a v0 request still receives `flow_opened`, and Core's reconcile loop still
   inserts the flow row with `client_ip`/`upstream`/`transport`;
3. the capture writer's `live_only` branch is unreachable for v1 (or removed with
   its tests), and `live_events`/`live_batches` are documented as v1-zero;
4. the harness filter tests still pass unchanged (no gate edit).

**Trade-off the manager must weigh:** after candidate 1 the r13 batching change
would have **no subject on the capture stream** — its live work moves to the
reconcile path, which already batches through `live_lane` (≤64 events). That is
the point (one copy instead of two), but it means the r13 `live_batch` metric goes
to zero and cannot itself be "improved" by further batching work.

**Explicit unknowns:** whether the single remaining path brings metadata under 8 s
(only a measured run says); whether the reconcile loop's ingest is also saturated
(unmeasured); and how many of the 26 359 drops were `flow_opened` versus other
live kinds. None needs new instrumentation to decide the next step.

## 8. Not claimed

No capacity/queue-full proof, no store-eviction cause, no Gate 3 verdict, no
throughput number. r13 remains unmeasured; the last measured result is r12
**39.058 s FAIL**. The 8 s / 15 s / 60 s / 90 s gates stay unchanged, and no
harness budget or status-label workaround is proposed.
