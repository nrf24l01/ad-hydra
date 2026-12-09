# Telemetry counters — exact semantics (source-only)

Static reading of `apps/hydra-proxy/src/telemetry/{mod,capture_spool}`, `grpc/{telemetry,control}.rs`,
`inspection/capture/workers/mod.rs`, `apps/hydra-core/src/{api/mod.rs,infrastructure/proxy_client/mod.rs}`,
`modules/traffic/repository.rs`. No build/runtime/SSH/edits.

## The claim to correct

> "most events never reach Core's spool"

**Wrong on two counts.** (1) Core has no spool — it has SQLite; the *Proxy* owns the durable capture
spool. (2) Normal telemetry and durable capture are **two separate channels**, and the reported counter
belongs to the best-effort one only:

| Channel | Carries | Transport | Loss counter |
|---|---|---|---|
| live broadcast (`broadcast::channel(1024)`, `telemetry/mod.rs:204`) | `flow_opened`, `flow_closed`, `message`, `rule_hit`, `flag`→critical | best effort, lag drops | `dropped` → `telemetry_dropped` |
| durable capture spool (`Payload::Capture`) | capture message records | sequenced, ACKed, durable | `capture_dropped`, spool `halt_rejections` etc. |

Capture events are explicitly **excluded** from the live stream (`grpc/telemetry.rs:426`,
`if matches!(first.payload, Some(Payload::Capture(_))) { continue; }`) because the spool is the single
delivery channel (`telemetry/mod.rs:463-480`). So `telemetry_dropped = 35751` says **nothing** about
capture delivery.

## Exact counter semantics

**`events_received`** (`api/mod.rs:103,148`; `proxy_client/mod.rs:272`)
Core-side, in-memory `ProxyView`. `+= batch.events.len()` per **live** batch (capture excluded). Preserved
across the 1 s status refresh (`:261-262`). Cumulative **since the Core process started**; not reset on a
Proxy restart or epoch change. It is *received live events*, not requests.

**`telemetry_dropped`** = `ProxyStatus.dropped_telemetry_events` ← `Telemetry.dropped` (`control.rs:47`).
Incremented **only** on broadcast lag/close at the live receiver (`grpc/telemetry.rs:418-419, 458-460,
641-642, 674-676`) and on `events.send()` failure (`telemetry/mod.rs:694`). `RecvError::Lagged(n)` reports
the *number of skipped events*, so the value is an event count, not an episode count. Cumulative **per
Proxy epoch** — a new `Telemetry` starts the atomic at 0 (`mod.rs:228`).

**`indexing_dropped`** (`api/mod.rs:104,149`; `proxy_client/mod.rs:277,282`) — Core-side, cumulative since
Core start, from two sources: per-event poison (`result.rejected`) and a whole-batch ingest error
(`batch.events.len()`). Also preserved across status refresh.

**`reparse_lag`** (`control.rs:601,608-609`) — **misleading name, must-fix documentation.** It is
`counters.dropped_non_final` = *cumulative count of non-final reparse jobs refused* because the 64-job queue
(`workers/mod.rs:87-99`) or the per-service share was full. It is not a lag, not a depth, not a duration.

**`worker_queue_depth`** (`workers/mod.rs:657`) — live queue length, `0..=64`. The only true depth gauge.

**Capture-side:** `capture_store_evicted`/`_bytes`/`_messages`, and spool `degraded`, `halted`,
`halt_rejections`, `resumes`, `degraded_events`, `halted_ms` are exposed (`control.rs:606-625`). Spool
refusals are typed `AdmissionOutcome{Oversize, QueueFull, QuotaFull}` (`capture_spool/mod.rs:111-122`).

**Gap (observability bug, not loss):** `Telemetry.capture_dropped` and `capture_unsupported`
(`mod.rs:180-182`) are incremented (`:453,478`) but **never appear in `ProxyStatus`, the proto, or the
API** — grep finds no field. Capture refusals are therefore partly invisible, alongside the known
`inline_evicted` gap.

## Answers to the specific questions

**Does normal telemetry loss lose flow metadata and make the probe unfindable while durable capture is
healthy? — YES, and this is the concrete mechanism.**
`FlowOpened` is emitted only through the best-effort broadcast (`telemetry/mod.rs:672-694`); it is **not**
on the durable spool (only `Payload::Flag` diverts to `critical`, `:681-692`). A lagged `flow_opened` means
Core never inserts the `traffic_flows` row carrying `client.port`. The capture path then calls
`ensure_flow_stub` on every capture upsert (`repository.rs:1307`, stub built `:1384-1407`) and creates a
`synthetic: true, metadata_missing: true` row **with no `client` key**. `/traffic/flows` lists that flow, but
a client-port lookup can never match it — so the probe reports "Core did not index the … flow" while raw
bytes were captured correctly. This is exactly the r4 observation (3742 received vs 35751 dropped) and the
same shape I flagged earlier as "present but unlabelled".

**Is a full worker queue only parser admission, with raw capture still visible? — YES.**
`submit_shared` (`workers/mod.rs:693-728`) refuses *reparse jobs*; it never blocks the relay and the raw
bytes are already in the capture store. Visibility degrades to explicit opaque/incomplete reasons, not lost
bytes. `stale` is deliberate coalescing and is **not** loss (`:390-392`).

## Must-fix report corrections

1. Delete "most events never reach Core's spool". Say: *≈90 % of **live lifecycle** events were dropped by
   the best-effort broadcast (3742 received, 35751 skipped on a 1024-slot ring); the durable capture path
   is a separate channel and is not implicated.*
2. Never present `telemetry_dropped` as capture loss, and never add it to `capture_dropped`.
3. Rename or footnote `reparse_lag` — it is a cumulative reparse-refusal count.
4. State the reset mismatch: `telemetry_dropped` is per Proxy epoch, `events_received`/`indexing_dropped`
   are per Core process. Do not ratio them across a Proxy restart.
5. Note the `capture_dropped`/`capture_unsupported` exposure gap.

## Scope note

Group-commit review is deferred until the owner freezes it; this document covers counters only.
