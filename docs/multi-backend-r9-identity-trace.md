# r9 candidate — identity and trace-coverage fixes, awaiting review

Date: 2026-12-02. HEAD: `ff6a2aeadea747b3d0e141eedb7eabe2fad5242e`, existing dirty tree preserved.
**No release build, local Hydra runtime, remote task, commit or push performed.**
Gate 3 remains **NOT PASSED**; M2–M7 are not implemented by this change.

## Frozen source for independent review

`python3 scripts/source-manifest.py`:

- Canonical bytes manifest: **`2c268918e9b297ed63971d9b15163ad66b004ee61ab04789920e7cf107531e2e`**.
- **548 inputs**, including the new pure Python test and the previously untracked tracer.
- Full manifest: `/tmp/opencode/hydra-r9-local-checks/source-manifest.txt`.
- Verify with `python3 scripts/source-manifest.py --check <hash>`.
- This is a bytes-only source identity, **not** the legacy mtime fingerprint or a binary reproducibility claim.

**Manager: request independent source review before authorizing any r9 release build.**
All r3–r8 artifacts remain untouched. After approval, use the existing plain musl recipe with
fresh target/output directories and build flags/wrapper/linker/CC overrides unset. Do not add `-static`.

## 1. Confirmed identity defect and narrow fix

The independent runtime review, `multi-backend-r8-runtime-review.md`, is incorporated:
port-only lookup was wrong, and identical fixed reply bytes cannot prove the connection UUID.
Do not retroactively label r6's UUID correct solely because its integrity check passed.
Retain its raw measurements with identity attribution unproven, not blanket invalidated.

`tests/fixtures/visible_traffic_harness.py` now returns an int-compatible `ClientPort` from
`exchange`/`expect_continue`, carrying connection bounds. Verification exchanges:

1. Bind/reserve the exact local endpoint **before** sampling the lower wall-clock bound.
2. Cross one epoch-millisecond boundary **before connect**, avoiding an unresolved earlier
   same-ms FlowOpened. The 1 ms pre-connect sleep is not in the load generator; its socket
   path, workload, queues and workers are unchanged.
3. Keep the reservation/open lower bounds and an upper bound after receiving the response.
   The latter includes Proxy accept/upstream setup, which can finish after client connect returns.
4. Reject a nonadvancing/backwards clock interval.

`Fixture.flow` requires exact service, transport, client endpoint, configured upstream and
FlowOpened `occurred_ms` inside those bounds. Synthetic/metadata-missing stubs cannot qualify.
It waits past an old row even when the new row is not yet indexed, never selects latest/first
among ambiguous candidates, and returns/pins the actual UUID without reading parsed rows.
The listener is checked against the requested service locally; no listener field or flow
generation is invented in the API.

Legacy plain-int callers remain supported with tuple/service/transport validation and unique
candidate selection, but **do not acquire a connection-time proof**. Callers must retain the
`ClientPort`, not cast it to int before lookup, to obtain the stronger identity check.
Manual socket callers that never used `exchange` remain in this legacy category.
The fixture remains IPv4 loopback-only; this is not a new general networking API.

The performance probe retains its **8 s metadata timeout**, **15 s median**, **60 s ceiling**,
and **90 s publication wait**. Metadata lookup does not wait for HTTP parsing. Afterwards,
both performance and release probes require the unique request URI on the pinned UUID plus
the response's full message key, positive revision, generation/prefix and body-reference
agreement before accepting publication/body evidence. Failure is explicit, never substituted
with matching tag-independent reply bytes.

Timing remains separate:

- `metadata_seconds`: original send clock to metadata found.
- Aggregate `arrival_seconds`: first terminal response row minus metadata-found clock,
  unchanged publication gate.
- Per-attempt `publish_seconds`: legacy send→row diagnostic, emitted only after identity
  verification; the raw pre-verification number is explicitly `unverified_send_to_row_seconds`.
- Failed association clears aggregate arrival evidence instead of reporting a stale row's latency.

## 2. Concrete Core tracer defect (not an inferred shutdown hang)

`commit_durable()` passes **accepted `capture_frame()` fan-out frames**, not projected DB rows,
to `mark_rows_at()`. The real builder omits `ordinal` and `terminal`. r8's `row_facts()` required
`ordinal`, so every actual capture frame failed message-key extraction. A URI could pin a
flow but no timeline was retained; `flush()` then silently suppressed the empty result.
This is a demonstrated source defect and can explain a missing summary without a kill.
It is **not** a new measured attribution of the team1 shutdown.

Tracer-only correction (no wire/frame change):

- Derive the missing ordinal from the exact `message_id = flow:direction:ordinal`, checking
  its full flow/direction prefix; retain explicit ordinal on projected test inputs.
- Derive terminal from `parse_state` where frames omit the flag.
- Read `capture_generation` on noninitial milestone update frames.
- Emit an enabled empty summary once, with bounded `pinned`, `messages`, `rows_seen` and
  `overflowed` counters. No URI, body or arbitrary field is logged. `rows_seen` counts each
  stage invocation, not unique rows. Default-OFF returns before the row scan/allocation.
- New regression exercises the **actual production `capture_frame()` builder**.

`app.rs` retains join outcomes until the trace flush, rather than allowing an earlier `?`
to skip it. The enabled diagnostic has one shutdown-start marker and one final summary with
join/server outcome flags. `shutdown_joins_complete` means the joins returned, not that every
spooled event was delivered or every task succeeded.

## 3. Cancellation: measured pure-unit defect only

The idle pending-stream test **passed before** the admission change: an idle live Proxy is
not proven to hang Core. The full writer-queue test **failed before** the change: the reader
was stuck in `sender.send().await` despite cancellation.

The narrow correction selects shutdown/resync while waiting for queue admission (and resync
while acquiring byte permits). Reader return drops the sender; already-admitted work drains
through the unchanged bounded writer, FULL commits and then ACK. An unadmitted batch has no
ACK and is replayable. No in-flight transaction is aborted, no ACK ordering changed, and
there is no new performance knob or broad shutdown rewrite. A private generic stream seam
allows pending/queued stream tests without a server or socket.

The full-queue unit test now runs the **real SQLite writer** after cancellation and asserts
committed cursor/recorded ACK stop at admitted sequence 1, never the unadmitted sequence 2.
Existing grouped commit-failure/no-ACK and durable-prefix tests also pass.

**Remaining limit:** a bounded queue does not guarantee its whole SQL/ACK drain fits the
harness's 10 s wait. No wall-time shutdown guarantee or r8 hang resolution is claimed.
Core-first fixture stop order is intentionally unchanged. `Fixture.stop()` writes bounded
`shutdown.json` evidence for each child: start/end monotonic timestamps, forced-kill timestamp
if needed, return code and identity. The remote owner must retain this file alongside the
process log **before fixture cleanup**. Distinguish no pin/empty summary, task/server error,
graceful exit and SIGKILL using those facts.

## 4. Actual RED → GREEN evidence

RED was observed in the tool transcript before each fix:

- `python3 tests/compatibility/visible_traffic_identity.py`: original lookup produced
  **3 behavioral failures** (selected old row, accepted wrong tuple, accepted ambiguity).
- `cargo test --locked -p hydra-core --lib probe_frame_tests -- --nocapture`:
  actual published frame failed `trace.mark_rows_at(...)` (**1 failed**).
- Core tracer filter: new empty-summary and real-shaped update tests failed (**2 failed**;
  17 existing tests passed).
- `cargo test --locked -p hydra-core --lib shutdown_cancels_ -- --nocapture`:
  idle cancellation passed; full send queue failed (**1 passed / 1 failed**).

Final logs are under `/tmp/opencode/hydra-r9-local-checks/`:

| Executed command/filter | Result |
|---|---|
| `python3 tests/compatibility/visible_traffic_identity.py` | **12 passed**, no sockets/processes started |
| `cargo test --locked -p hydra-core --lib infrastructure::proxy_client::capture::tests` | **30 passed** |
| same command, filter `modules::traffic::ingest::` | **55 passed** (includes 19 tracer tests) |
| filter `modules::traffic::repository::probe_frame_tests` | **1 passed** |
| filter `modules::traffic::tests::` | **13 passed** |
| filter `modules::traffic::retention_tests::` | **12 passed** |
| filter `modules::traffic::search_tests::` | **13 passed** |
| `cargo fmt --all -- --check` | exit **0** |
| `cargo clippy --locked --workspace --all-targets -- -D warnings` | exit **0** |
| `bash scripts/check-contracts.sh` | exit **0**, includes architecture/OpenAPI/protobuf check |
| `python3 scripts/check-architecture.py` | exit **0** |
| `python3 scripts/generate-frontend.py --check` | exit **0** |
| AST parse of four touched Python files | syntax OK |

This pass executed **124 distinct safe Rust tests + 12 Python tests**, not the previous
941-test selection. No historical count is promoted to current evidence. Cargo still emits
the pre-existing SDK/runtime manifest lint-inheritance warnings (and SDK unused serde_json
warning during Clippy); they are not new compiler errors or silently fixed here.
Scoped `git diff --check` passes for this pass's tracked files. Whole-tree `git diff --check`
reports an existing extra EOF blank line in `docs/CTF_SANDBOX_WORKLOG.md:383`, which this pass
did not edit and has left untouched.

`cargo test --workspace`, local Hydra/capture/e2e/network/browser/load runs, remote tests,
release/musl builds and RAM/CPU measurement are **NOT RUN** in this pass.
The operator restriction prevents local runtime suites. Review and team1 evidence are still required.

## 5. Files owned by this change

- `apps/hydra-core/src/app.rs`
- `apps/hydra-core/src/infrastructure/proxy_client/capture.rs`
- `apps/hydra-core/src/infrastructure/proxy_client/capture/tests.rs`
- `apps/hydra-core/src/modules/traffic/ingest/probe_trace.rs` (already-untracked r8 file)
- `apps/hydra-core/src/modules/traffic/repository.rs` (new frame-boundary test only)
- `tests/fixtures/visible_traffic_harness.py`
- `tests/performance/visible_traffic.py`
- `tests/e2e/visible_traffic_release.py`
- `tests/compatibility/visible_traffic_identity.py` (new)
- This note.

No Proxy source, generated code, contracts, auth, sandbox, Streams UI, worker/queue budgets,
or existing user work was edited by this pass.
