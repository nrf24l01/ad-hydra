# r12 consumer diagnostic — frozen-code review

Date: 2026-12-03. Read-only: source, tests, the completed verification log, pure
manifest IO. No build, Cargo, tests, Hydra, runtime, SSH, subagents, commits or
push. Gate 3 remains **FAIL** (r11 36.488 s vs 15 s); no performance fix claimed.

Inputs: [`r12-implementation`](multi-backend-r12-implementation.md),
[`r12 design`](multi-backend-r12-consumer-diagnostic-design.md),
[`plan`](../superpowers/plans/2026-12-03-r12-consumer-diagnostic.md),
[`design review`](multi-backend-r12-diagnostic-design-review.md),
[`review matrix`](multi-backend-r12-review-matrix.md).

**Verdict: BLOCKED — 2 must-fix.** Both are small, mechanical, and in the
instrument only; no product behaviour, queue, select, ACK, fsync or durability
change is involved. Everything else in the change is approved as written.

## 1. Scope and evidence (verified)

`--check 18b38ece…` → **OK, 550 inputs**. Diff against the immutable r11 manifest
(`/tmp/opencode/hydra-m1-artifacts-r11/source-manifest/manifest.json`, 549) is
exactly **1 added + 5 changed**, all expected: `consumer_probe.rs` (new),
`ingest/mod.rs`, `repository.rs`, `capture.rs`, `capture/tests.rs`, `app.rs`.
No removals, no other file touched.

Log `hydra-r12-implementation-2026-12-03T111456Z.log` re-read: 27 probe (18 unit
+ 9 integration), 39 capture, 1 repository, 171 traffic, 388 full lib / 1 ignored,
fmt 0, clippy core 0, clippy workspace 0 (only the pre-existing `serde_json`
manifest notice), `--tests --no-run` 0, architecture OK, contracts 0, size
1928 B. No test was re-executed here.

Diff of `capture.rs`/`repository.rs`/`app.rs` against the r11 baseline shows
**instrumentation only**: the epoch-reset `.await?` became `match … { Ok => count,
Err => count failure and return the same error }`, the duplicate/ACK/fsync order
is byte-for-byte unchanged, and `run`/`run_inner` is a pure split.

## 2. Must-fix B1 — `ack_local` measures nothing; its block is charged to `index`

`apps/hydra-core/src/infrastructure/proxy_client/capture.rs:778-780`:

```rust
let probe = self.traffic.consumer_probe();
probe.phase(Phase::AckLocal);
probe.phase(Phase::AckRpc);
```

The two marks are adjacent, so `ack_local` is the gap between two statements
(two mutex acquisitions, ~1 µs) and will sit in histogram bucket 0 for every
commit of the run. The work the design assigns to it —
`ack_local` = r11 `capture.rs:690-699` (`self.counters.commits`, `drain_contiguous`,
cursor, duplicate/stale counters) and `702-708` (design §3) — now runs at
`capture.rs:768-776`, while `Index` is still open from `repository.rs:1781`, so
that time is silently reported as `index`.

Effect: one of nine phases is structurally meaningless and `index` is inflated
by the local bookkeeping, so the one-shot run cannot answer "how much is local
ACK bookkeeping" and mislabels the fan-out bucket. Totals and residual still
close, so this is a measurement-contract defect, not a crash.

**Minimal fix** (3 lines, no behaviour change): move the first mark to just after
`commit_durable` returns, before the counter block, and keep the second before
the await:

```rust
self.traffic.consumer_probe().note_commit(..);
let probe = self.traffic.consumer_probe();
probe.phase(Phase::AckLocal);        // covers 768-776
self.counters.commits += 1;          // … drain_contiguous, cursor …
probe.phase(Phase::AckRpc);          // then the await
let acked = self.ack.ack(..).await;
```

**Regression test:** in `consumer_probe_splits_prepare_tx_and_index`
(`capture/tests.rs:372`) with the ticking clock, add
`assert!(phases[Phase::AckLocal.index()] > 0, "ack_local measured")` and
`assert!(phases[Phase::Index.index()] >= phases[Phase::AckLocal.index()])` is
not needed — the single non-zero assertion fails on today's code and passes
after the move.

## 3. Must-fix B2 — the final flush is lost if the capture task dies

The summary is formatted by `CaptureConsumer::run` (`capture.rs:183-186`) and
merely printed by `app.rs:353-358`. `run` returns only when `run_inner` returns,
so a panic or abort inside the capture task (unwind through `session`/`Writer`)
leaves `take_summary()` → `None` and the run ends with **no** final line —
contrary to "startup/final incl fail/abort" and to design §4 ("one final flush
from `app.rs` after all joins"). The normal shutdown and writer-error paths do
flush, so this is the only gap.

**Minimal fix** (1 line, idempotent): in `app.rs`, immediately before
`take_summary()`, call `consumer_probe.finish();`. `finish` is a
`compare_exchange` latch, so the task's own call still wins when it ran; this
only covers the path where it did not.

## 4. Minor (not blocking, cheap while fixing B1/B2)

* **M-1 `open_phase` is always `"none"` in production.** `maybe_snapshot()` runs
  before `begin_cycle()` (`capture.rs:403-409`); after `complete_cycle` the open
  phase is `None`, so the field never reports `recv_wait`, contradicting the
  comment at `:401-402`, the implementation report §6.5 and design §4. The unit
  test `snapshot_records_the_open_phase_and_max_gap` passes only because it calls
  `begin_cycle` first — a test that does not mirror production. Fix: move the
  snapshot attempt after `begin_cycle`, or correct the comment/report.
* **M-2 histogram units are not labelled in the output.** `View::histograms()`
  prints `tx:[…]` with no unit while the totals print `=us:`. Design §3/§4 say
  "each histogram … with its unit". Add a `unit=` marker per histogram (or a
  header legend); the ms/µs split is the whole reason C5 exists.
* **M-3 `unfinished_cycles ≥ 1` is normal.** A clean shutdown returns from
  `receiver.recv()` with the guard alive (`capture.rs:409-416`), so `Drop`
  records one unfinished cycle. Say so in the runbook/report, or the operator
  will read it as an error.
* **M-4 stale doc sentence.** `r12-implementation` §7 says "Attempt 1 remains
  unexplained"; the operator closed it in
  [`r11-firstprobe-analysis`](multi-backend-r11-firstprobe-analysis.md) §10
  (delayed visibility / FIFO drain). Doc correction only.

## 5. Verified sound

* **Cancellation / RAII.** `CycleGuard::finish` clears `active` before its own
  `Drop`; `Drop` → `abandon_cycle` folds the real elapsed span, increments
  `unfinished_cycles`, never writes a residual or a `longest_cycle`. `run`'s
  three `return`s, `apply`'s `?` and the explicit `drop(cycle)` all close
  exactly once. No `await` inside `Drop`.
* **Accounting.** Cycle-local array zeroed in `begin_cycle`; `residual =
  total − spent` saturating with `accounting_violations` on the impossible case;
  `fold` never compares cumulative totals with wall time; `close_span` uses
  saturating subtraction so a non-monotonic test clock cannot go negative.
* **M1–M6.** Histogram write path divides by `open.unit().divisor()` (22 030 µs →
  ms bucket 4, asserted); epoch-reset failure is counted (`match reset`);
  commit-success/failed-ACK and commit-failure are separate tests; the writer
  error path is unfinished; resets never inflate `zero_row_commits`;
  `delivered_events_in_commits` is labelled and asserted.
* **Counts vs durations.** `rows_accepted` from `outcome.accepted`;
  `delivered_events_in_commits` from `run.len()`; nothing reads spool sequences
  or ACK increments. The duplicate case is honestly re-stated (window refuses
  before any transaction).
* **Isolation.** Probe is per-`Traffic`, shared through `Arc` clones; a second
  install is refused and the first preserved; `run` finishes once after all
  sessions; the writer clones the probe so `apply(&mut self)` borrows nothing.
* **Disabled path.** `Self(None)`: no `Instant` (only `new_enabled` constructs
  one), no lock, no allocation; `set_epoch`/`phase`/`note_*`/`maybe_snapshot`/
  `begin_cycle` are one `Option` branch. Proven by `clock.reads() == 0`.
* **No phase contamination.** Production `commit_durable` callers remain exactly
  `capture.rs:515` (reset) and `:683` (chunk); `Traffic::ingest` marks nothing
  and uses its own transaction, so the three repository marks fire only for the
  consumer. `tx`/`index` include SQLite mutex wait, documented as the H-B signal.
* **Emission.** Explicit `target: "hydra_core::app"`, proven by a scoped
  subscriber test that mutates no process env; `env-filter` is already a
  dependency. Startup + ≤256 snapshots + 1 flush; formatting happens after the
  state lock is released.
* **No new latency.** Snapshot is attempted once per writer cycle (≤1 Hz), never
  inside a phase, never under the probe lock while `tracing` runs. No queue,
  select, priority, encoder, fsync or ACK-order change in the diff.
* **r12 vs r11 not comparable.** The run sets `HYDRA_CONSUMER_PROBE=1` with
  `HYDRA_CAPTURE_PROBE_PATH` unset, so `IngestTrace`'s mutex and per-row scan are
  absent — stated in the doc, not a like-for-like latency and not a fix.
* **Production vs test lines.** `consumer_probe.rs` is 1200 lines: 860
  production (types, guard, accounting, snapshot/flush, clock seam) and 340
  tests. Reasonable for a state machine with this many invariants; no rewrite
  demanded.

## 6. Decision

Fix **B1** and **B2** (4 lines total), add the one assertion, re-freeze, and
re-run the same strict non-network checks. Then this bundle is approvable for a
release build at the new hash. M-1/M-2 are worth taking in the same edit; M-3/M-4
are text. No further design cycle is needed.

Gate 3 stays **FAIL**; M2–M7 stay blocked; no runtime claim exists.

## Delta result — review fixes (2026-12-03)

**APPROVE BUILD at `4328b715e13fe6d9ff3724fd2d49c45f4fcf60f4b6f5e0d60c257e359c69b37a` (550 inputs).**
`--check` OK. Delta `/tmp/opencode/hydra-r12-review-fix.diff` SHA-256 `929965e9…`
regenerates byte-for-byte from the tree (only header timestamps differ): 4 files,
+147/−10, no other file changed, `repository.rs`/`ingest/mod.rs` still at the
approved revision. r11→r12 set remains exactly 1 added + 5 changed inputs.

* **B1 fixed.** `capture.rs:775-776` marks `AckLocal` after `note_commit`
  (`:766-770`) and before `counters.commits`/`drain_contiguous`/cursor
  (`:777-785`); `AckRpc` still opens immediately before the await (`:787-788`),
  so the round trip is bracketed unchanged. `Index` still closes inside
  `commit_durable`. No statement moved; no order change.
* **B2 fixed.** `flush() = finish() then take_summary()` with the existing
  compare-exchange latch (`consumer_probe.rs:691-694`); `app.rs:355` uses it after
  all joins, so a panicked/aborted capture task still yields exactly one line.
  The consumer's own `finish()` (`capture.rs:185`) still wins when it ran.
* **M-1/M-2/M-3 fixed**, M-4 doc-only. Histograms now print `tx[ms]`,
  `prepare[us]`, `cycle[ms]`, `commit_events[count]`; the loop-top comment states
  `open_phase="none"` honestly; `unfinished_cycles=1` on clean shutdown documented.

Evidence re-read, not re-run: 32 probe (23 unit + 9 integration), 39 capture, 176
traffic, 393 lib / 1 ignored, size 1928 B, fmt/clippy core+workspace/
`--tests --no-run`/architecture/contracts all exit 0; the stale `18b38ece` check
exits 1 as expected. No new env var, dependency, `unsafe` or env mutation.

**Non-blocking residual:** the new B1 unit test drives its own marks, and the
integration `ack_local > 0` assertion is satisfied by any fake-clock tick, so no
test fails if the production mark regresses to the adjacent placement — the fix
rests on inspection. Acceptable: no behaviour changed; record it in the run
notes.

Code approval does not authorise the operator run: the artifact audit is still
BLOCKED, and team1 remains gated. Gate 3 FAIL (36.488 s); M2–M7 blocked.
