# r13 live-ingest batching — frozen code review

Date: 2026-12-03. Read-only: source at the frozen hash, the diff package, the
completed local logs. No Rust/Cargo/build/SSH/Hydra/fixture/runtime/network/
subagent/commit. Gate 3 remains **FAILED at r12's 39.058 s**; r13 is **NOT RUN**.

Inputs: [`r13 design`](multi-backend-r13-live-ingest-design.md),
[`my design review`](multi-backend-r13-live-ingest-design-review.md) (S1–S5),
[`r13 implementation`](multi-backend-r13-implementation.md),
[`plan`](../superpowers/plans/2026-12-03-r13-live-ingest.md).

**Verdict: APPROVE BUILD at `4700cb1a86edccfd94fe0e94827e5380b936848c8501ad9269066b35ebc219fb` (551 inputs).**
No Important blocker. Three non-blocking evidence/documentation notes and one
packaging requirement (§7) that must be handled before the r13 measurement is
readable.

## 1. Diff package and source identity — verified exactly

`--check 4700cb1a…` → **OK, 551 inputs** (r12 baseline: 550). Against the
immutable r12 manifest: **1 added, 0 removed, 4 changed** — exactly the claimed
five files, nothing else.

I did not take the package on trust. For each changed file I extracted the r12
baseline from the packaged source tar and applied the diff's hunks in memory: the
patched text is **byte-identical** to the current worktree for all four, and the
new `live_batch.rs` (104 lines) matches its all-`+` section. So
`hydra-r13-source.diff` (SHA-256 `8d775849…2dfbe5`, 1 106 lines) is exactly
`4328b715… → 4700cb1a…`, with no untracked extra.

## 2. S1–S5 compliance

| # | Requirement | Where | Verdict |
|---|---|---|---|
| S1 | histogram renamed, total kept, new flush counter | `consumer_probe.rs:157-167` (`hist_name`), `:214-217` (`live_batches`), `:332-350` (line), `:374` (`hist_name()` in `histograms`), `:609-618` (`note_live_batch`) | **met** — `Live → "live_batch"`, `as_str()` still `"live"`, every other phase unchanged; `HIST_COUNT` still 12, so no new histogram slot and no memory growth |
| S2 | count only after a successful `run` | `db/mod.rs:101-116` | **met** — incremented inside the closure only when `result.is_ok()`; a `try_acquire_owned` refusal never enters it, a rollback returns `Err`; per-instance `Arc`, `#[cfg(test)]` field + method only |
| S3 | retention once per flush, byte-bound stated honestly | `repository.rs` untouched; `implementation §2` | **met, with the caveat in §5** |
| S4 | T1 expectation restated | `tests.rs:790-825` | **met** — asserts `after - before == 1` for one contiguous run of 64, plus cursor/ACK/visibility |
| S5 | saturated DB drops the batch, documented | `tests.rs:260-300`; `implementation §1` | **met** — `live_ingested == 0`, `live_batches == 1`, stream `Ok`, zero rows |

## 3. Call-site semantics — traced, not assumed

`flush_live` (`capture.rs:760-785`) is a no-op on an empty buffer, takes the
`Vec` by move, wraps `Phase::Live` around the single `Traffic::ingest`, fires
`note_live` once per event and `note_live_batch` once, then returns to
`Phase::ApplyLoop` — so the nine-phase exclusivity and `residual_us` invariants
hold, and the flush never nests inside another phase.

Flush points, all three verified in the current source:

1. **before every durable event** (`:627-629`), which also covers loss-proof
   events — a live event delivered ahead of a durable one is still ingested first;
2. **on fullness** (`:617-621`), bounded by `MAX_EVENTS_PER_COMMIT` (256) and
   256 KiB of input weight; the `while !try_push` loop cannot spin because an
   empty buffer always accepts;
3. **at the batch boundary** (`:739-742`), placed **before** the `resync` return,
   and **on the durable-commit error path** (`:721-736`) so a failed durable chunk
   does not additionally drop live events already delivered.

`apply` has **no unhandled `?`** between the loop and the boundary flush (I
grepped the function body: the only `?` is in a comment), so no path can skip it.

Preserved: `capture_sequence == 0` never enters the reorder window, never sets
`next_expected`, never ACKs (asserted in T1/T5/T7); the epoch-reset commit is
untouched; `commit_chunk`, ACK ordering, `synchronous`/WAL and `Traffic::ingest`
itself are unchanged.

**Accepted behaviour change, correctly documented and tested:** for
`[durable C, live D]` r12 ingested D *before* C's commit; r13 commits C, then
ingests D. T5 asserts exactly this shape (A/B before C, D after) and the
implementation report states it. No cursor, ACK or ordering invariant depends on
it.

## 4. Tests — the right kind, and RED is real

RED evidence is genuine, not a helper-only proof: `hydra-r13-t1-red-1.99.log`
shows `assertion left == right failed: one contiguous live run must open exactly
one transaction / left: 64 / right: 1` — the pre-fix per-event count. GREEN is
`after - before == 1`.

Coverage matches the plan and then some: T1 (one transaction, cursor/ACK/rows),
T2 (single-call vs batched rows byte-identical), T3 (poison isolated, totals equal
to baseline), T4 (saturated → zero rows, stream `Ok`, `live_batches == 1`),
T5 (order + cursor), T6 (probe event counts + one batch sample), T7 (reorder
window untouched), plus empty-flush no-op, byte-bound grouping, oversize
single-event accepted alone, `size_of::<LiveBatch>() == 48`, and the
summary-contract test pinning `live_batch[ms]` and `live_batches`.

Logs (reused, not re-run): core lib **410 tests, 409 passed, 1 ignored** at
18:46:34 — after the last source edit (18:45:28); clippy workspace all-targets
`-D warnings` clean; `--no-run` clean; architecture `OK`; contracts exit 0.

## 5. Bounds and the S3 caveat, stated precisely

The 256 KiB bound is on **input-source weight** via the existing `capture::weight`
estimator, not on stored bytes. That estimator has arms for `Capture` and
`Message` payloads and a `_ => {}` catch-all (`capture.rs:895-917`), so lifecycle
payloads (`FlowOpened`/`FlowClosed`/`RuleHit` — all small in the proto) are
weighted by their identity fields only. The bound is therefore approximate for
those variants.

The implementation report states this honestly: stored footprint is bounded by
256 events × the 65 536 B row cap, "the same worst case the existing durable
`commit_durable` path already accepts with one retention pass… **not** identical
per-event retention and is not claimed to be." That is the correct statement, so
S3 is satisfied — but a reader must not paraphrase it as "256 KiB of stored data".

## 6. Non-blocking notes

1. **Stale filtered count.** `capture-tests-3.log` (18:33) reports **52 passed**,
   while the frozen `capture/tests.rs` (18:42) contains **53** test attributes and
   the report claims 53. The 53 are covered by the 18:46 full-lib run
   (409 = 393 + 13 capture + 2 probe + 1 other), so nothing is unverified — but
   the report should cite the full-lib run, or a fresh capture-filtered run,
   rather than a pre-edit log. Same class: `fmt-final4.log` is 0 bytes, which is
   normal for a clean `fmt --check` but carries no exit code of its own.
2. **`take()` does not keep capacity.** The design's interface comment says
   "drains, keeps capacity"; the implementation uses `std::mem::take`, so each
   flush allocates one new `Vec` (~one per writer cycle, ~235 per run). The code
   comment documents the actual behaviour; correct the design line.
3. **`live_ingested` means "the ingest call returned `Ok`".** A poison event is
   rejected but the call still returns `Ok`, so it counts as ingested. That is
   **unchanged r12 semantics** (old code did `is_ok()` per event), not a
   regression — but the name reads like "stored", so the probe doc should say
   "attempted and not refused" once.

## 7. Packaging requirement before the r13 run (not a code blocker)

The frozen r12 operator parser `parse_consumer_probe.py` (`6b4fdcc6…`) has
`HIST_NAMES = PHASES + (…)` with `live` and no `live_batches`, so an r13 emission
would parse as `SCHEMA_PENDING` — fatal — not as data. The updated parser exists
and works: `/tmp/opencode/hydra-r13-operator-prep/parse_consumer_probe.py`
(`312ebce7…`) parsed the real sample as `PARSED / READY_DECLARED`, 12/12 units,
`unknown_fields = []`, denominator `live_batches`. The r13 closure must ship that
parser and be re-pinned (data-only, no rebuild).

## 8. Decision

**APPROVE BUILD** at `4700cb1a86edccfd94fe0e94827e5380b936848c8501ad9269066b35ebc219fb`
(551 inputs, diff `8d775849…`). Mechanism, bounds, call sites, error/resync paths,
probe contract and test evidence all match the approved design plus S1–S5. Fix the
three notes while packaging, and ship the r13 parser.

No throughput, SLO or Gate 3 claim: r13's hypothesis is falsifiable and only the
next measurement decides it. r12 artifact `d6b67242…` and the r12 source baseline
`4328b715…` remain immutable; r3–r12 artifacts and the retained team1 fixture
(225 MiB, `0700`) are untouched.
