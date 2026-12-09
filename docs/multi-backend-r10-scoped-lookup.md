# r10 source freeze — bounded connection-scoped metadata lookup

Date: 2026-12-02. **Ready for independent review; release build NOT RUN.**
No local Hydra/server/capture/e2e/network fixture, remote task, commit or push.
Gate 3 remains **NOT PASSED**. No product performance change or latency improvement is claimed.

## Frozen source

Canonical manifest: **`d24dbbd38210cdae48958c3b48bcacbf67f888e13a959ee1effecf8fb2ebdfd1`**,
**548 inputs**. Verify:

```text
python3 scripts/source-manifest.py --check d24dbbd38210cdae48958c3b48bcacbf67f888e13a959ee1effecf8fb2ebdfd1
```

Manifest and verification logs: `/tmp/opencode/hydra-r10-local-checks/`.
Comparison against r9's canonical manifest identifies **exactly three changed inputs**:

- `tests/fixtures/visible_traffic_harness.py`
- `tests/performance/visible_traffic.py`
- `tests/compatibility/visible_traffic_identity.py`

No Rust, generated contract, frontend, migration, worker/queue setting or product source changed.
This note is excluded from canonical source hashing. The r9 artifacts remain untouched;
their binary hashes were reverified. A new build is held for manager/reviewer approval.
The legacy Rust/SQL fingerprint does not cover this Python change; do not use it as
evidence that the r10 harness is identical to r9.

## Confirmed structural blind spot, not reconstructed historical visibility

Read `multi-backend-r9-existing-evidence-analysis.md` completely. Its actual persisted
probe rows pass the r9 identity predicate. It does **not** establish when FlowOpened
metadata became HTTP-visible inside either original 8-second window.

Source verification corrects an important ordering detail:

- Core `Query.newest_first` defaults to **oldest-first** if omitted
  (`repository.rs:104–115,340–358`).
- The existing harness `CoreApi.flows` **already requested `newest_first=true`**.
  Its actual defect was newest-**insertion-sequence** order plus a **1000-row cap**,
  before `Fixture.flow` applied its connection predicate. It was not an oldest-first
  helper and was not an unbounded cursor search.
- Late indexing/backfill of older-event-time rows can bury a real probe beyond that cap.
  The remote post-stop ranks 1998/1997 prove this structural blind spot, not the exact
  historical rank or visibility at every poll.

No Core throughput/SQLite/worker fix is inferred from this finding.

## Minimal query correction

`CoreApi.flows` gains optional lookup-only arguments. `Fixture.flow` supplies the known
reserved connection's bounds and existing service metadata. The real REST query uses:

```text
/traffic/flows?service_id=...&newest_first=true&limit=100
  &since_ms=<connect-start epoch ms>&until_ms=<response-receipt epoch ms>
  &source_ip=<client IP>&transport=1&destination_ip=<configured upstream IP>
```

All parameters already exist. Core applies them **before sequence pagination/LIMIT**:
`filter_sql`, `repository.rs:541–578`, uses `t.occurred_ms >=/<=` and opening-flow
endpoint/transport predicates. There is no new endpoint, API shape or parsed-content filter.
Port, full upstream endpoint, reservation boundary, non-stub metadata and unique UUID
selection remain checked by the existing local identity predicate.

Lookup retains a maximum **10 pages × 100 rows per poll**. It does not remove a cap or
collect the whole DB. If the **scoped** set still exceeds that bound, the lookup refuses
to accept a visible match because an unseen row might make it ambiguous. Repeated/invalid
pagination also cannot establish a complete scoped result.

The **8-second metadata budget** is unchanged. Before each page request, its timeout is
capped by the remaining budget; a row returned after the decision deadline cannot pass.
The old blocking HTTP/reauth implementation can still overrun a wall-time wait, so this is
not a hard real-time cancellation claim. Such late work is measured and rejected, not a
quiet extension of the PASS window. The existing 15 s median / 60 s ceiling / 90 s
publication wait and integrity/reason/RSS assertions are unchanged.

Metadata never waits for a parsed request, body or URI. The unique URI association check
remains subsequent and unchanged.

## Aggregate/coverage behavior is intentionally unchanged

Default `api.flows(service, token)` still returns at most the newest 1000 **insertion**
rows. `capture_coverage(..., sample=40)` still takes the first 40 from that same default
listing; it does not inherit connection-time filters. A regression checks its exact
40-row slice. This is not a claim that the sample contains the 40 newest **event-time**
connections; that separate interpretation is not silently changed here.

## Bounded failure evidence

Each performance `probe_attempts_detail` now includes `metadata_lookup` on success
**and failure**:

- requested budget/query time scope, poll count, page count, cumulative returned rows;
- cumulative HTTP query seconds and total elapsed seconds;
- up to **32 page samples**: poll number, request/next cursor, count, duration and error
  **type only**; an explicit dropped-sample counter after the bound;
- fixed first-failed-predicate counters: service, transport, client port, upstream,
  stub, client IP, open-time bounds; also query error/incomplete listing/deadline/
  ambiguity/no-match counters;
- selected UUID only when the complete scoped lookup passed; final status/stop reason.

Counts are evaluation/HTTP-call counts, **not unique flows, SQL-only timings, loss or
pre-filtered population statistics**. No raw flow rows, payloads, URI, auth token or
exception content is copied to these diagnostics. The error now says a bounded listing
did not yield one qualifying connection, not the unsupported “Core did not index” claim.

## Actual RED → GREEN and verification

Logs are retained under `/tmp/opencode/hydra-r10-local-checks/`:

1. **RED:** a pure paged dataset with **2500 rows**, including two probe opens followed
   by >1000 higher-sequence old-event-time rows. Both probe lookups failed through the
   real old `CoreApi.flows` + `Fixture.flow` (two failing subtests). The default-listing
   regression already passed. See `red-paging.log`.
2. **GREEN:** the same real helpers find both probes with one time-scoped HTTP page each.
   The test's HTTP boundary is an in-memory page server; it implements the existing
   sequence cursor and server-side filters. No socket/server/subprocess is started.
3. Separate REDs verified missing exact rejection categories and query-error stop reason;
   those now pass (`red-reject-reasons.log`, `red-query-error.log`).
4. **`python3 tests/compatibility/visible_traffic_identity.py`: 20 passed.**
   Includes old-port reuse, late old metadata, stub/time boundary, tuple/URI/reference
   association, >2000-row blind spot, multipage scoped lookup, scoped cap/ambiguity,
   32-sample retention across 400 pages, late-response rejection and secret-free errors.
5. **`cargo test --locked -p hydra-core --lib modules::traffic::tests::`: 13 passed.**
   Includes the real SQLite endpoint/time-filter pagination and newest-cursor tests.
   Existing SDK/runtime Cargo manifest lint-inheritance warnings remain.
6. `cargo fmt --all -- --check`: exit **0**.
7. `python3 scripts/check-architecture.py`: exit **0**.
8. AST parse of all three changed Python inputs and scoped `git diff --check`: pass.

These are **20 Python + 13 Rust tests for this pass**, not a fresh 124/941 selection.
Full workspace/runtime, release build, team1 rerun and performance measurement are **NOT RUN**.
Manager: request independent review against the frozen hash before authorizing r10 packaging/build.
