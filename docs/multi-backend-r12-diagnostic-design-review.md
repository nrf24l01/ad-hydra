# r12 Core consumer diagnostic — independent design review (rev 2)

Date: 2026-12-03. Reviews the updated design (120 lines) and
`superpowers/plans/2026-12-03-r12-consumer-diagnostic.md` (296) against frozen
`5bb4428b…` seams. Read-only. Gate 3 remains **NOT PASSED** (36.488 s).

**Verdict: BLOCKED — 2 blockers, 6 corrections.** Shape is right: probe in
`modules/traffic/ingest/consumer_probe.rs`, owned per `Traffic`, infra→feature
import matching `probe_trace`, exclusive phases, fixed memory, default OFF, no
select/queue/durability/fsync change. No redesign. Two things still make the
single run unusable as specified.

## Blockers

**B1. Reusing `HYDRA_CAPTURE_PROBE_PATH` makes r12 measure the r11 tracer.**
That switch also enables `IngestTrace`: `commit_durable` then runs
`note_prepare_*` inside `Prepare` and `mark_rows_at_range`
(`repository.rs:1757-1775`) inside `Index` — a mutex plus a per-row path scan.
Those are the spans the run must attribute. Fix: separate variable (e.g.
`HYDRA_CORE_CONSUMER_PROBE`), or run r12 with the tracer off — the harness
finds the probe row by path through the API, not the tracer.

**B2. Probe lines are filtered out of the only run.** `main.rs:6-7` uses
`EnvFilter::try_from_default_env()` and the RUNBOOK sets
`RUST_LOG='hydra_core::app=info,hydra_proxy::…=info'` (`RUNBOOK.md:132`). An
`info!` from `modules::traffic::ingest` or `infrastructure::proxy_client` has a
different target and is dropped, so the series and flush never reach the log.
Emit with `target: "hydra_core::app"` (r11 precedent, `app.rs:338-349`).

## Corrections

**C1. `rows_accepted`/`commits` cannot be filled where the plan puts them.**
`end_cycle(counts: CycleCounts)` runs in `run`, but `outcome.accepted` and the
commit count live in `commit_chunk` (`capture.rs:675-710`), which `run` never
sees. Add `note_commit(events, rows)` from `commit_chunk`, or they stay zero.

**C2. Per-cycle phase array.** "Σ phases of this cycle" only works if the phase
array is reset in `begin_cycle`. If `phases[]` is cumulative, `residual` is
`total − cumulative` and saturates to 0 forever. State that `begin_cycle` zeroes
a cycle-local array and `end_cycle` folds it into totals.

**C3. Unfinished spans on abort.** `run` has three `return self.counters`
(`capture.rs:384,398,405`) and `apply`/`commit_chunk` propagate `?`
(`:529,651,688`). "end_cycle_cancelled on the two exits" does not cover the error
paths or a cancelled writer future; a method that exists is not coverage. Use a
`Drop` guard that closes the open cycle and have `finish` report
`open_cycle_unfinished=true`; never fabricate a residual.

**C4. Snapshot cadence claim is false.** `maybe_snapshot` runs only at the loop
top, so no snapshot exists while a phase is open — including the ~26 s
`recv_wait` and a long `tx`. Drop "attribution exists during the run"; state
1 Hz is a **maximum**, record `max_snapshot_gap_us`/`open_phase`, and rely on
cumulative deltas plus the flush. That suffices; no independent task.

**C5. One histogram base cannot cover the range.** `bucket()` is log2 µs with 16
buckets, top `≥32 768 µs`. `cycle_us` (~1 s) and `recv_wait_us` (26 s) always
land in bucket 15, and `commit_us` saturates at 32.8 ms — r11's 13-row commit was
already 22 ms. Use ms buckets for cycle/recv_wait/ack_rpc/commit and µs for
merge/prepare/index; keep the "bucket bound" label.

**C6. Summary emission across reconnects.** `session()` loops and the probe
persists, while `take_summary` is one-shot, so a mid-run reconnect silently drops
every later summary. Emit once from `app.rs` after the joins, or tag `session`
and say totals are cumulative per probe.

## Confirmed

Production `commit_durable` call sites are exactly `capture.rs:515` (epoch
reset, inside `apply`) and `:683` (`commit_chunk`); every other grep hit is a
test. The three repository marks therefore fire only for the consumer:
`Traffic::ingest` from `proxy_client/mod.rs:273` and `critical.rs:80` uses its
own inline transaction (`repository.rs:270-330`) and never touches phase state.
Phase state is per-`Traffic` and shared by clones, so "exactly one capture
consumer" needs a `debug_assert`/once-guard in `install_consumer_probe`. `Tx`/
`Index` include the SQLite mutex contended by those concurrent ingests — the
H-B signal, but label it so it is not read as pure SQL. `db.run(..).await`
timed outside `spawn_blocking`, `Σ ≤ cycle`, counts-vs-durations separation and
the no-`Instant` disabled path are correct.

No redesign, no Proxy probe, no new architecture.

## Delta result — rev 3 + plan (2026-12-03)

**APPROVE implementation.** B1 (`HYDRA_CONSUMER_PROBE=1`, read once at install),
B2 (`target: "hydra_core::app"` plus a filter test that mutates no env), C1
(`note_commit(CommitSource, events, rows)` from real `outcome.accepted`), C2
(cycle-local array zeroed), C3 (`CycleGuard`/`Drop`, no fabricated residual), C4
(1 Hz is a maximum; gap/longest/open-phase fields), C5 (per-phase ms/µs with
declared overflow), C6 (one flush from `app.rs` after joins) are all resolved.
`env-filter` is already a dependency (`Cargo.toml:37`), so the filter test builds.

Sound: guard drop on `return`/`?`/abort; `finish(self)` clears `cycle_active`, so
its own `Drop` is a no-op; `app.rs:329` awaits `capture_task` before the flush and
`run` finishes only after all sessions, so no summary is taken while the writer
owns state; the writer clones the probe (no borrow conflict); a second consumer
keeps the first probe via the `bool` guard (no reset, no epoch loss); production
`commit_durable` remains exactly `capture.rs:515`/`:683`.

**Required before the frozen review** (three tests missing from the 19): histogram
**write** path in declared units; `commit_failures` on the epoch-reset commit; the
durable-outcome pair (ACK fails after commit vs commit fails). Assertions in
[`r12-review-matrix`](multi-backend-r12-review-matrix.md) §3, with M4–M6. Next:
implement, run 19+3 tests and strict non-network checks, then hold for the frozen
code review before any build or team1 run. The tree is already past `5bb4428b…`,
so that hash no longer matches; this is a design review, not the code review.

## Frozen-code review pointer (2026-12-03)

The implemented, frozen source (`18b38ece…`, 550 inputs) was reviewed in
[`r12-code-review`](multi-backend-r12-code-review.md). Scope and evidence match
exactly (1 added + 5 changed inputs; log counts reproduced). **Verdict: BLOCKED
on two small instrument fixes** — `ack_local` marks are adjacent
(`capture.rs:778-780`), so that phase is structurally empty and its documented
block is charged to `index`; and the final summary is formatted only inside
`CaptureConsumer::run`, so a panicking/aborted capture task loses the flush.
Both are mechanical (4 lines + one assertion) and change no product behaviour.
All design-review conditions (B1, B2, C1–C6, M1–M6) are otherwise met.
