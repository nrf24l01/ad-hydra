# Telemetry and capture counters — operator reference

What each Hydra counter actually measures, so a dashboard reading is not misread as loss of
packets or of captured bodies. Source of truth: the code paths named below (static reading,
2026-12-01). Related: [`traffic-view.md`](traffic-view.md), [`CRITICAL_SPOOL.md`](CRITICAL_SPOOL.md),
[`traffic-protection.md`](traffic-protection.md).

## Two separate channels — do not mix their counters

| Channel | Carries | Delivery | Loss counter |
|---|---|---|---|
| Live broadcast ring (`broadcast::channel(1024)`, `apps/hydra-proxy/src/telemetry/mod.rs`) | `flow_opened`, `flow_closed`, `message`, `rule_hit`; flags divert to the critical lane | **best effort** — a slow receiver loses entries by lag | `telemetry_dropped` |
| Durable capture spool (`Payload::Capture`) | capture message records | sequenced, ACKed after Core's SQLite commit | `capture_dropped`, spool halt/admission counters |

Capture events are deliberately **excluded** from the live stream, so the durable spool is their only
delivery path. A large `telemetry_dropped` therefore says **nothing** about captured bytes.

## Per-counter meanings

**`telemetry_dropped`** — a **Proxy** counter, exposed as `ProxyStatus.dropped_telemetry_events` and
shown by Core. It increments only on `RecvError::Lagged(n)` / `TryRecvError::Lagged(n)` at the live
receiver (`grpc/telemetry.rs`) and on a failed `events.send()`. `n` is a count of **skipped events**,
not of episodes. It is **best-effort normal-channel telemetry loss** — lifecycle and parsed-message
metadata. It is **not** capture admission, **not** the reparse queue, and **not** packet loss.

**`events_received`** — a **Core** counter incremented per live batch (`+= batch.events.len()` in
`infrastructure/proxy_client`), so it counts live events only: the critical lane and capture replay
are separate consumers and are not included. It is cumulative **since the Core process started** and
is preserved across the periodic status refresh. It is received events, not requests.

**`indexing_dropped`** — **Core**-side, cumulative since Core start, from per-event poison
(`result.rejected`) and whole-batch ingest errors. Preserved across status refresh.

**`reparse_lag`** — **misleading name, kept for wire compatibility.** It is
`counters.dropped_non_final`: the **cumulative count of non-final reparse jobs that were refused**
because the 64-job queue or a per-service share was full (`inspection/capture/workers`). It is not a
lag, not a depth and not a duration. Read `worker_queue_depth` for depth.

**`worker_queue_depth`** — the only true depth gauge: current reparse queue length, `0..=64`.

**Capture store / spool:** `capture_store_bytes`, `capture_store_messages`,
`capture_store_evicted`, `capture_spool_degraded`, `capture_spool_halted`,
`capture_halt_rejections`, `capture_spool_resumes`, `capture_degraded_events`,
`capture_halted_ms`, plus durable `floor` and `backlog = durable − floor`. Spool refusals are typed
(`Oversize`, `QueueFull`, `QuotaFull`).

## Reset scopes — never ratio across a restart

| Counter | Reset boundary |
|---|---|
| `telemetry_dropped` | **per Proxy epoch** — a new Proxy process starts it at 0 |
| `events_received`, `indexing_dropped` | **per Core process** |

A Proxy restart resets the drop counter while Core's received counter keeps its total, so a ratio of
the two across a restart is meaningless.

## Known exposure gaps (observability, not loss)

These are incremented in the Proxy but **not present in `ProxyStatus`, the protobuf or the Core API**,
so they cannot be read from the console today:

- `inline_evicted`
- `capture_dropped`
- `capture_unsupported`

Capture refusals are therefore only partly visible. This is an observability gap, not evidence that
data is being lost silently.

## Reading a busy run correctly

- A rising `telemetry_dropped` with a healthy durable spool means **lifecycle metadata** is being
  skipped, not that raw bodies are missing. In one measured burst, the capture spool admitted
  +5 517 records while `telemetry_dropped` rose +5 283 and `events_received` only +2 006 — admission
  was not collapsing to the drop rate.
- A full reparse queue refuses **reparse jobs** only; the relay is never blocked and the raw bytes are
  already stored. Visibility degrades to explicit `opaque`/`incomplete` reasons.
- Losing a `flow_opened` event can leave a capture row **present but unlabelled** (a synthetic row
  with no `client` key). A client-port lookup then cannot find it, which looks like "not indexed"
  even though bytes were captured. Distinguish "slow", "unlabelled" and "never stored" before
  concluding anything about capture.
- The **per-class composition** of a telemetry drop count is not measured. Do not claim which event
  kinds were lost.

Never add `telemetry_dropped` into a capture-loss figure, and never present it as packet loss.
