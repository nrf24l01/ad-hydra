# r9 lookup failure — independent source/evidence review

2026-12-02. **Gate 3 NOT PASSED. Hold r9 frozen pending a narrow harness correction.**
Source and retained synthetic evidence read only; only this report added.
No product edits, Cargo/build/tests/runtime/SSH/subagents/commits/push.

## 1. Confirmed defect: capped ingestion-order listing precedes identity selection

- `CoreApi.flows` requests `service_id`, `newest_first=true`, `limit=100`, follows
  `after`, but **returns once items >= 1000**, even with another cursor
  (`tests/fixtures/visible_traffic_harness.py:1166–1180`).
- `Fixture.flow` only receives that materialized prefix; its correct exact-identity
  predicate cannot select a row never returned (`:1606–1651`). It repeats the same
  bounded-prefix search on each poll. This is not an unlimited SQL cursor scan.
- API default is oldest-first, but **the helper explicitly overrides it**. Core honors
  that request using `t.seq DESC` and exclusive `< after` pagination, **not event-time
  descending** (`apps/hydra-core/src/modules/traffic/repository.rs:101–115,332–359`).
  “Newest” means ingestion/table sequence; delayed old-event indexing/backfill can
  bury a genuinely recent connection under higher-sequence, older-event-time rows.
- Existing remote analysis reports final ranks **1998/1997**, page 20, among 5303
  service flows; 1996 higher-sequence rows have older event times. Those probes are
  provably outside the helper's final 1000-row window. My earlier source approval did
  not catch this helper/API interaction; “pagination ruled out” is not supportable.
- These are **post-stop ranks**, not original poll snapshots. They establish a real
  lookup blind spot, not whether exclusion caused both original 8 s failures.
  The exception “Core did not index” overstates evidence: the listing did not yield
  one qualifying row. Original DB visibility/poll duration remain unmeasured.

## 2. No persisted-row endpoint/time predicate defect found

- Read actual `probe-db-metadata.json`, report attempt bounds and `predicate-replay.json`
  under `/tmp/opencode/hydra-team1-r9-evidence/`; owner offline replay reports **2/2 PASS**.
  No reviewer test rerun. Both rows are `visible-http`, TCP numeric 1, client loopback,
  exact reserved client ports and **upstream 46077**, not listener 45103.
- Open times **1796191362797 / 1796191371433 ms** are within respective start/receipt
  bounds and strictly after reservation. FlowOpened timestamp conversion is UTC epoch
  milliseconds (`repository.rs:666–682`); connection bounds use `time.time_ns()`, while
  latency uses Python monotonic seconds. No unit substitution is needed.
- `exchange` reserves before connect, carries its ClientPort through response receipt
  and direct probe lookup; no cast to a plain port, protocol switch or UDP registry
  is on this TCP path (`visible_traffic_harness.py:979–1045`; performance `:585–619`).
- Matrix exchanges also retain ClientPort but generally use the default 20 s lookup;
  performance probe explicitly uses **8 s**. Matrix success does not prove metadata
  lookup under the post-load indexing order or meet the probe deadline.
- Plain-int/manual-socket fallback remains weaker; do not extend it to the real probe.
  URI verification happens after metadata lookup, never as its prerequisite.

## 3. Other source-confirmed boundaries, not measured timeout causes

- Each poll completes up to 10 page requests **before** checking any candidate.
  `_wait_for` checks time only outside that call; HTTP calls default to 15 s and may
  reauthenticate/retry (`visible_traffic_harness.py:1104–1152,1217–1229`).
  Thus an 8 s requested budget is not an exact bounded request/poll duration.
- Listing uses `Database::run` and its **same connection mutex** as ingest, not the
  available read pool (`repository.rs:335`; infrastructure/db/mod.rs:76–94).
  Traffic views decode stored rows via `hydra_text`; each call constructs a bounded
  decoder (`migrations/0025_decoded_service_zstd.sql:25–28`;
  infrastructure/db/compression.rs:34–43; hydra-compression/src/lib.rs:152–156).
  Listing can do repeated decode work and contend with commits. Actual SQL plan,
  rows decoded, wait time and causal cost were **not recorded**; do not claim a
  measured DStream bottleneck or optimize compression/queues on this reading alone.
- FlowOpened currently follows normal broadcast (`hydra-proxy/.../telemetry/mod.rs:
  672–696,748–758`), not the capture publish path; only flags use its critical branch.
  Core normal reconciliation ingests it separately (`proxy_client/mod.rs:270–285`).
  Durable message capture may create an endpoint-free stub, later merged by real
  FlowOpened (`traffic/repository.rs:1082–1114,1406–1429`). Capture-spool priority
  support for FlowOpened does not prove current `emit` sends lifecycle there.
- Core trace's **IndexReady is accepted MESSAGE fan-out**, not the HTTP FlowOpened
  metadata visibility clock (`repository.rs:1689–1717`). All four probe message keys
  share the recorded 95.186 ms commit / 3.701 ms fan-out batch. Proxy final work is
  25.021/29.623 ms. Cross-process Instant epochs do not give exact hop latency.
- Clean Core/Proxy exit 0 and nonempty trace are observed; no shutdown-loss explanation
  applies to r9. Late final capture cursor is real evidence, not proof of late FlowOpened.

## 4. Narrow next change / evidence

Use **existing API service + since_ms/until_ms filters** from the reserved connection
window to restrict rows before pagination, retain newest-first ordering and exact
local tuple/transport/ambiguity checks (`repository.rs:541–551`). Existing source-IP/
transport filters may further narrow it; no parsed URI dependency or new public API.
Do not replace 1000 with an unlimited all-DB crawl or silently accept incomplete scans.
Keep generic coverage semantics unchanged: `capture_coverage(... sample=40)` currently
means the newest 40 **ingestion-sequence** service rows (`visible_traffic.py:732,983`);
do not apply one probe's time window globally or silently redefine this sample.

Required pure tests must exercise **real CoreApi.flows + Fixture.flow**, not merely
inject final rows into a fake `flows`: 2000+ indexed rows with target at rank ~1998;
old events arriving at higher seq; target absent then indexed; ambiguous full matches;
server-filter URL/cursor propagation; no parse calls; explicit incomplete/deadline result;
unchanged generic newest-40 coverage. Pass remaining deadline through requests/paging,
without resetting it for retries. Preserve **8 s / 15 s / 60 s / 90 s**, identity,
byte-integrity, RSS, reason, queue and worker assertions.
For any authorized diagnostic, save bounded page timings/counts/cursors/reject reasons
and first real-row/stub visibility separately; later observations cannot turn timeout
into PASS. No further workload is requested or executed by this review.
