# r8 runtime attribution — independent source review

Date: 2026-12-02. Scope: verify probe identity and shutdown hypotheses, not performance acceptance.
Verdict: **REQUEST CHANGES** before the next diagnostic run; Gate 3 remains NOT PASSED.
Read-only source investigation; only this report added. Builds/tests/runtime/SSH **NOT RUN**.
Existing dirty/untracked work preserved. Runtime numbers below are the remote owner's report,
not independently reproduced evidence (`docs/multi-backend-team1-r8-trace.md`).

## 1. Major: metadata lookup can latch onto a stale connection

- `tests/fixtures/visible_traffic_harness.py:942–979` returns only response bytes and local port.
  Its docstring incorrectly calls that sufficient to locate the exact flow.
- `Fixture.flow`, same file `:1525–1538`, returns the first matching client **port**.
  The API request is already service-filtered (`:1101–1115`), but the predicate does not
  independently check service, client IP, transport, upstream or connection-open time.
  Newest-first ordering cannot help when the correct new row has not arrived yet.
- `tests/performance/visible_traffic.py:582–622` calls this lookup with the unchanged 8 s
  timeout; recording a tag and flow ID does not make the selection identity-safe.
- Remote evidence reports exactly this failure: attempt 2 selected old `11f614cb…`,
  while actual probe `b50a52c0…` had a final response with retained body. The old row's
  410 is not evidence that the actual probe's body was evicted.

### Existing metadata is sufficient for a narrow harness correction

- FlowOpened has transport/client/upstream (`apps/hydra-proxy/src/telemetry/mod.rs:748–758`).
  It does **not** contain the listener endpoint, a generation, or an `opened_at_ms` field.
- Core maps the event's `occurred_at` into **`occurred_ms`** and `occurred_at`, alongside
  `service_id`, `flow_id`, numeric transport and endpoint objects
  (`apps/hydra-core/src/modules/traffic/repository.rs:666–682,729–740`).
  These are real event/open timestamps, not index-arrival time.
- Endpoint-free `synthetic`/`metadata_missing` stubs must not qualify (`:1381–1404`);
  the later real open replaces their timestamp/endpoints (`:1082–1114`).
- Recommend an optional exchange identity record: exact local endpoint, intended service,
  numeric TCP transport, configured upstream, and same-host wall-clock connection-open
  bounds sampled around connect. Match all those fields before returning metadata.
  Keep the existing monotonic clocks for durations; do not compare monotonic time to epoch ms.
  Record/pin the resulting UUID. Do not invent a generation field in the flow-list API.
- Account explicitly for millisecond precision/clock changes: reject unresolved multiple
  candidates or uncertain boundary matches, rather than choosing latest/first. A controlled
  socket reservation/time boundary can exclude earlier reuse; a pre-exchange ID snapshot
  alone cannot exclude an old flow whose metadata arrives late.
- Unique request URI/tag is a useful **subsequent** association check. Do not wait for full
  parsed capture before declaring metadata found: that moves publication time outside its SLO.
  If metadata cannot uniquely identify the exchange, fail the metadata gate explicitly.
- Preserve 8 s metadata, 15 s median, 60 s ceiling and 90 s publication wait; no queue/worker
  tuning or budget relaxation is justified by this finding.

## 2. Major: byte integrity does not prove probe identity

`visible_traffic.py:579` always requests `n=32768&fill=77`. Backend fixed replies depend on
size/fill, **not tag** (`visible_traffic_harness.py:103–139,803–809`).
Thus two attempts/runs can have identical responses. r6's `integrity_verified=1` proves a
matching raw response prefix, not uniquely the intended connection. Do not assert r6 selected
the right UUID solely from integrity, and do not blanket discard its timings either:
retain them as historical measurements with identity attribution unproven.

## 3. Shutdown hypothesis: idle capture stream is NOT a proven hang

- Stop order is confirmed: Proxy spawned before Core (`visible_traffic_harness.py:1382–1383`);
  `stop()` reverses children and kills after 10 s (`:1458–1469`).
- Core joins reconciliation **before** capture, then submitter/farm, and only then flushes
  (`apps/hydra-core/src/app.rs:320–332`). Any join error or server error also skips flush.
- Contrary to the remote hypothesis, capture's idle `stream.message()` already selects
  cancellation (`infrastructure/proxy_client/capture.rs:263–272`). Reader return drops its
  sender; session awaits the writer's queue drain (`:237–242,313–345`).
- Reconciliation also selects cancellation while idle (`proxy_client/mod.rs:247–270`).
  However selected branches await DB/RPC work internally; cancellation does not interrupt
  those branch bodies. Capture queue `send().await` is likewise not cancellation-selected
  (`capture.rs:284–289`); session setup awaits RPCs outside the cancellation select.
- FULL commit precedes cursor advance/ACK (`capture.rs:581–619`); ACK RPC has a 3 s request
  timeout (`proxy_client/mod.rs:32–35,112–122`). A bounded queue does not guarantee its
  complete sequential drain fits the harness's 10 s kill window.
- **Missing log does not prove flush was never reached:** `IngestTrace::flush()` returns
  None for an empty trace (`modules/traffic/ingest/probe_trace.rs:381–418`).
  Need exit status/SIGKILL evidence and bounded join/flush-state markers to distinguish
  delayed shutdown, earlier error, and no pinned rows. Seconds-scale root cause remains open.

## 4. Required narrow regressions / next evidence

Pure tests: stale same-port row before new indexing; full-tuple/service/transport mismatch;
late old metadata; ambiguous same-ms candidates; stub rejection; no parsed rows required for
metadata; tag-independent identical responses; unchanged deadlines. Mock pending stream:
cancel idle reader; cancel with full send queue; writer drains admitted work; failed commit
never ACKs; ACK stays at durable prefix. Do not abort an in-flight FULL transaction.
Stopping Proxy first may recover diagnostics, but does not fix Core's independent shutdown.
Prefer cancellation-aware admission/setup and explicitly bounded RPC/drain policy, preserving
uncommitted spool replay; no broad rewrite. Remote owner must verify Core-first stop with idle
live Proxy, capture backlog, join/exit outcomes and Core summary before any new acceptance claim.
Positive: bounded capture queue, idle cancellation and commit-before-ACK are already present.
