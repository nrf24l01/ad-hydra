# r12 — Core consumer wall-clock diagnostic: implementation report

Date: 2026-12-03 (rev 2, after the frozen-code review). **Implemented, locally
verified, re-frozen.** No release build, no team1 runtime, no packaging, no commit
or push. Gate 3 remains **FAIL** (r11: 36.488 s vs the 15 s median bound); M2–M7
stay blocked.

The review's two blockers (B1 `ack_local` span, B2 app-level flush) and its four
minors are resolved; see
[`multi-backend-r12-review-response.md`](multi-backend-r12-review-response.md).
Delta against the reviewed baseline:
`/tmp/opencode/hydra-r12-review-fix.diff`
(`929965e9…3041`, 147 added / 10 removed, instrument only).

Build plan: `/tmp/opencode/hydra-r12-build-plan.json`. **Build, packaging and
static audit are complete** — see
[`multi-backend-r12-build.md`](multi-backend-r12-build.md); handoff
`/tmp/opencode/hydra-r12-handoff.json` (`d6b67242…a236b`). Execution remains
SAFETY-BLOCKED pending the operator's review.

Design: [`multi-backend-r12-consumer-diagnostic-design.md`](multi-backend-r12-consumer-diagnostic-design.md)
(rev 3). Plan: [`superpowers/plans/2026-12-03-r12-consumer-diagnostic.md`](../superpowers/plans/2026-12-03-r12-consumer-diagnostic.md).
Reviews: [`r12-diagnostic-design-review.md`](multi-backend-r12-diagnostic-design-review.md),
[`r12-review-matrix.md`](multi-backend-r12-review-matrix.md) (M1–M6).

Evidence log: `/tmp/opencode/hydra-r12-implementation-2026-12-03T111456Z.log`
(RED logs: `/tmp/opencode/r12/task1-red.log` and the inline runs quoted in §3).

## 1. What was built

A bounded, default-OFF, **per-instance** wall-clock probe for Core's durable
capture consumer. It answers one question the r11 1 Hz sampler could not: inside
a single writer cycle, how much wall time goes to receive/idle, live ingest,
prepare, transaction, index, the ACK RPC and local ACK bookkeeping?

| File | Change |
|---|---|
| `apps/hydra-core/src/modules/traffic/ingest/consumer_probe.rs` | **new** — types, cycle guard, buckets, accounting, snapshot/flush, clock seam, 18 unit tests |
| `apps/hydra-core/src/modules/traffic/ingest/mod.rs` | module declaration |
| `apps/hydra-core/src/modules/traffic/repository.rs` | `Traffic.consumer_probe` field, `consumer_probe()`, `install_consumer_probe()` (once-guard), 3 phase marks in `commit_durable` |
| `apps/hydra-core/src/infrastructure/proxy_client/capture.rs` | probe field, `run`/`run_inner` split with one `finish()`, cycle guard, phase marks, `note_commit`/`note_ack`/`note_live`, epoch-reset accounting |
| `apps/hydra-core/src/infrastructure/proxy_client/capture/tests.rs` | 9 integration tests |
| `apps/hydra-core/src/app.rs` | install before spawn, startup marker, one final flush after joins |

Interfaces:

```rust
// ingest/consumer_probe.rs
pub(crate) const ENV: &str = "HYDRA_CONSUMER_PROBE";
pub(crate) const TARGET: &str = "hydra_core::app";
pub(crate) fn from_env() -> ConsumerProbe;   // read once, per instance
pub(crate) fn enabled(&self) -> bool;
pub(crate) fn begin_cycle(&self) -> CycleGuard<'_>;
pub(crate) fn phase(&self, next: Phase);
pub(crate) fn note_commit(&self, source: CommitSource, events: u32, rows: u32);
pub(crate) fn note_commit_failure(&self); pub(crate) fn note_ack(&self, ok: bool);
pub(crate) fn note_live(&self, ingested: bool); pub(crate) fn set_epoch(&self, &str);
pub(crate) fn maybe_snapshot(&self) -> Option<String>;
pub(crate) fn finish(&self); pub(crate) fn take_summary(&self) -> Option<String>;

// repository.rs
pub(crate) fn consumer_probe(&self) -> &ConsumerProbe;
pub(crate) fn install_consumer_probe(&mut self, probe: ConsumerProbe) -> bool; // false = refused
```

`cycle = recv_wait + merge + apply_loop + live + prepare + tx + index + ack_rpc + ack_local + residual`,
exclusive, with a **cycle-local** array zeroed by `begin_cycle` so a residual is
never computed against folded totals.

## 2. Review must-haves, all implemented

| # | Requirement | Where | Test |
|---|---|---|---|
| M1 | histogram **write path** uses the declared unit | `close_span` divides by `open.unit().divisor()` | `histogram_write_path_applies_the_declared_unit` — 22 030 µs lands in the ms bucket `[16,32)`, not the "≥16 s" bucket |
| M2 | epoch-reset commit failure is counted | `apply`: `match reset { Err => note_commit_failure(); return Err }` | `consumer_probe_counts_a_failed_epoch_reset_commit`, `…_successful_epoch_reset` |
| M3 | durable-outcome pair | `commit_chunk`: failure → `note_commit_failure`, success → `note_commit(Chunk, delivered, accepted)` | `…_commit_success_with_failed_ack_counts_rows`, `…_commit_failure_counts_no_rows_and_no_commit` |
| M4 | real writer error path | `run` drops the guard on error instead of finishing it | `consumer_probe_marks_the_writer_error_path_unfinished` |
| M5 | epoch reset ≠ zero-row commit | `note_commit` counts `zero_row_commits` for `Chunk` only | `epoch_reset_commit_does_not_inflate_zero_row_commits` |
| M6 | honest counter name | `committed_events` → `delivered_events_in_commits` | `flush_labels_delivered_events_in_commits_not_accepted_rows` |

**A real bug was found by M4.** The first wiring called `cycle.finish(..)`
unconditionally after `apply`, so a failed transaction looked like a completed
cycle. It now finishes only on `Ok`; error paths drop the guard, which records
`unfinished_cycles` and invents no residual.

**A real behaviour correction came from the duplicate test.** A duplicate is
refused by the reorder window *before* any transaction, so there is no
"duplicate-only commit" to observe on that path. The integration test now asserts
the truth (`tx_commits == 1`, `writer.counters.duplicates == 1`), and the
zero-row counting contract is covered by the unit test and by a genuine
zero-accept transaction (a stale revision) is exercised by `note_commit`'s unit
contract.

## 3. RED → GREEN evidence

Every test was written first and watched fail for the expected reason.

| Stage | RED | GREEN |
|---|---|---|
| Task 1 unit | 52 compile errors, all missing types (`ConsumerProbe`, `Phase`, `CommitSource`, `bucket`, …) | 15 → then 18 after M1/M5/M6 |
| M1/M5/M6 | 3 failed: `prepare is µs`, zero-row inflation, missing `delivered_events_in_commits` | 18/18 |
| Task 2/3 integration | missing `ConsumerProbe`/`FakeClock`/`Phase`/`CycleCounts` in `capture/tests.rs` | 9/9 |
| M4 | `unfinished_cycles` was 0 — the error path finished the cycle | 9/9 after the wiring fix |

Two of my own test defects were fixed rather than papered over: a self-deadlock
(holding the state lock, then calling `maybe_snapshot` again) and a clock-ordering
error in the M1 test (advancing before entering the phase). Both were test bugs;
the probe code was not changed to satisfy them.

## 4. Verification actually run

Log: `/tmp/opencode/hydra-r12-reviewfix-2026-12-03T112940Z.log` (supersedes
`/tmp/opencode/hydra-r12-implementation-2026-12-03T111456Z.log`, kept as history).

| Command | Result |
|---|---|
| `cargo test -p hydra-core --lib consumer_probe` | **32 passed**, 0 failed (23 unit + 9 integration) |
| `cargo test -p hydra-core --lib proxy_client::capture` | **39 passed**, 0 failed |
| `cargo test -p hydra-core --lib traffic::repository` | **1 passed** |
| `cargo test -p hydra-core --lib traffic` | **176 passed** |
| `cargo test -p hydra-core --lib` (full) | **393 passed, 0 failed, 1 ignored** |
| `cargo fmt --all -- --check` | exit 0 |
| `cargo clippy --locked -p hydra-core --all-targets -- -D warnings` | **exit 0** |
| `cargo clippy --locked --workspace --all-targets -- -D warnings` | **exit 0** (only the pre-existing cargo manifest warnings) |
| `cargo test -p hydra-core -p hydra-proxy --tests --no-run` | all test targets compile |
| `python3 scripts/check-architecture.py` | `OK` |
| `bash scripts/check-contracts.sh` | exit 0 |

**Measured memory:** `size_of::<State>() = 1928 bytes`, asserted `≤ 4096` by
`probe_state_size_is_bounded`. The earlier "≈1.1 KiB" estimate is superseded by
this measurement.

## 5. Frozen source

* **New canonical hash: `4328b715e13fe6d9ff3724fd2d49c45f4fcf60f4b6f5e0d60c257e359c69b37a`, 550 inputs** (r11's 549 + `consumer_probe.rs`).
* Legacy compiler inputs: **280**, `e25d4c1b821c47bbf33a41349376631dfbcb63d9adf1e459483ea2e481604363`.
* Reproduce: `python3 scripts/source-manifest.py --check 4328b715e13fe6d9ff3724fd2d49c45f4fcf60f4b6f5e0d60c257e359c69b37a`.
* `18b38ece…` is **superseded/historical** after the review fix and must not be
  cited as approved or current.
* **`5bb4428b…` is no longer the current source** and its `--check` now fails
  (exit 1) by design. It remains the immutable r11 artifact baseline; nothing
  under `/tmp/opencode/hydra-m1-artifacts-r11/` was touched.
* The r11 test log does **not** prove this code passes; only the commands in §4
  do.

## 6. Rulings and deviations

1. **Probe location** is `modules/traffic/ingest/`, not `infrastructure/proxy_client/`: `Traffic` owns the instance so `commit_durable` can mark phases without changing its public signature, and a feature module must not depend on the infrastructure adapter. Cost if wrong: a slightly unusual module boundary, no behavioural risk.
2. **`install_consumer_probe` returns `bool`, no `debug_assert!`.** An assert would panic in the test that proves reject-safety and on any debug reconnect. Cost if wrong: a second install is silently ignored instead of loudly failing.
3. **Epoch reset is counted as `tx_commits` + `epoch_reset_commits`, never `zero_row_commits`** (M5). Cost if wrong: a reader could under-count "commits that accepted nothing", which is visible in `rows_accepted` anyway.
4. **`delivered_events_in_commits`** replaces `committed_events` (M6). Cost if wrong: none, it is a label change.
5. **Snapshots are attempted after `begin_cycle`**, so `open_phase` is always `recv_wait` at the loop top. Cost if wrong: a long `tx` is visible only through its cumulative total and the final flush, never as an in-flight snapshot — which is exactly what C4 requires us not to claim.
6. **`Traffic::ingest` does not mark phases** (it opens its own transaction); only `commit_durable` marks prepare/tx/index, and only the two capture callers reach it in production. Cost if wrong: live-ingest cost appears as `live`, not inside `tx`.

## 7. Remaining limitations

* **No runtime.** Nothing here measures the real consumer; the single team1 run is a separate authorisation after the frozen-code review.
* **1 Hz is a maximum, not a cadence.** The snapshot is attempted at the loop top
  *before* `begin_cycle`, so no cycle is open: `open_phase` is honestly `none` and
  an in-flight phase is visible only through cumulative totals and the final
  flush. `max_snapshot_gap_us` and `longest_cycle_us` record the gap.
* **`unfinished_cycles = 1` is normal on a clean shutdown**, not an error: the
  writer returns from `recv()` with the guard alive and `Drop` records it.
* **`ack_local` covers the pre-await local block** (commits, window floor, cursor,
  duplicate/stale counters). The post-ACK counter updates in the `match acked` arm
  are attributed to `apply_loop`.
* **`tx` and `index` include SQLite mutex wait** contended by concurrent live ingests. That is the H-B signal, not pure SQL cost.
* **Histogram percentiles are bucket bounds** (log2, top bucket = overflow), labelled approximate; they are not exact p50/p95.
* **r12 is not comparable to the r11 trace.** It runs with `HYDRA_CAPTURE_PROBE_PATH` unset, so `IngestTrace`'s mutex and per-row scan are absent. No r12 number is a performance fix or a like-for-like latency.
* **Attempt 1 of the r11 run is resolved, not unexplained.** The operator's
  first-probe analysis
  ([`multi-backend-r11-firstprobe-analysis.md`](multi-backend-r11-firstprobe-analysis.md))
  shows flow `bef9de34-3483-459b-8e5b-6167221b87e2` had a real, hydrated
  `flow_opened` (`client_ip='127.0.0.1'`, count 1) whose `occurred_ms` sits on
  the window's inclusive lower bound. It was **not** dropped and **not** filtered:
  it simply became queryable **0–4.35 s after** the 8 s metadata budget expired,
  because the live lane drains one FIFO and attempt 1 was sent 9 ms after the
  60 s load phase ended, at the backlog's peak. Only the exact transport error
  class of the single `query_error` poll remains unknown (the failing page sample
  was outside the 32 retained samples); that is incidental to the zero rows.
* **No commit/push.** The working tree carries the change; the freeze is the manifest hash, not a git ref.

## 8. Build plan for later packaging (prepared, not executed)

`/tmp/opencode/hydra-r12-build-plan.json` (SHA256 `99fbf728…3637d`) records the
fresh-build recipe and provenance checklist derived from the artifact-audit
handoff plus the known r11 plain-musl recipe. It is **preparation only**: no
build, artifact or release is authorised until the frozen-code review and
manager approval.

Headlines:

* **Repo-pinned cargo/rustc 1.99.0**, never the host `/usr/bin/cargo` 1.100.0
  (that toolchain has no musl target and fails before compiling).
* Plain `cargo build --locked --release --target x86_64-unknown-linux-musl
  --manifest-path Cargo.toml -p hydra-core -p hydra-proxy` in a **fresh
  `CARGO_TARGET_DIR`**, with `RUSTFLAGS`, `CARGO_BUILD_RUSTFLAGS`,
  `RUSTC_WRAPPER`, `CC`/`CXX`/`LD`/`AR`/`RANLIB`, `CFLAGS`/`LDFLAGS` and the
  musl linker/flag overrides **unset**. No `-static`, no linker override, no
  musl-CC override — that shape previously produced an r2 CRT-null segfault.
* **One build of both binaries from the approved `4328b715…` canonical.**
  Reusing the r11 Proxy binary is rejected: it was compiled from `5bb4428b`, so
  bundling it under an r12 stamp would assert a compiled source identity that is
  false for that file. One source, one toolchain, one stamp, one truth.
* Expected archive: 550 canonical inputs + the stamp = **551 regular files**
  (r11's 550/127/677 counts do not carry over and must not be hardcoded).
* Audit with `audit_artifact.py`; `--trusted-source-execution` only on our own
  frozen artifact, and `NOT_CHECKED` is never a pass.

## 9. Handoff pointer for later packaging (not authorised now)

A parallel worker produced `/tmp/opencode/hydra-artifact-audit/r12-builder-handoff.json`
with `audit_artifact.py` (+25 pure tests passing on r11). A future r12 packaging
step should use that schema and auditor instead of recreating verification. Note
its semantics: file-only checks by default (manifest/archive/legacy stamp/ELF);
the canonical hash is **not** checked unless `--trusted-source-execution` is
passed on a trusted frozen artifact, and path-safety extraction is not a sandbox.
Latest baseline is **r11 FAIL 36.488 s**, not the historical r10 35.19 s. The
r11 bundle has 550 regular files + 127 dirs (677 total) — counts that are not
r12's.

No release build, team1 run or packaging was performed here.
