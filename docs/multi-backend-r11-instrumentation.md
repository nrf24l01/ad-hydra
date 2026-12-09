# r11 measurement-only instrumentation (source and pure-test evidence)

Status: **source implemented. The first independent review returned MUST FIX
(B1/B2); both were fixed. The second review returned MUST FIX on a pre-send
`Admitted` false success and stale evidence; both were fixed (`AdmitAttempt` at
entry, `Admitted` only after a successful `try_send`, no adapter retraction; new
timestamped log and re-frozen manifest). The third independent review
**APPROVED BUILD** the functional r11 source at `cf80ba00…`. A post-approval
strict-lint cleanup then removed the three reported rustc warnings (plus one
new test-only `type_complexity`) with no behavior change; the strict
`-D warnings` check now exits `0` at manifest `5bb4428b…`. The manager
authorized that exact hash, and the **release build and artifact packaging are
complete** (§7a): fresh static-musl binaries, a post-build helper stamp, and a
PAX source archive that round-trips both source identities. **No Hydra process
was started by the packaging owner; the runtime diagnostic is team1-only and
still PENDING.**
Gate 3 remains **NOT PASSED**, M2–M7 remain blocked, and no performance fix,
queue/worker/priority/encoder/durability/fsync/reparse change, SLO relaxation or
root-cause claim is made.

This document is the source-plan review input for r11. It records exactly which
stages are measured, where, what is deliberately **not** measured, and the
commands/results that were actually run.

## 1. Why r11 exists

r10 established two facts:

* the one-worker attempt 2 probe was identity-correct and published at
  **37.294 s** (median **35.19 s**, unchanged 15 s bound);
* the **~35.7–37.2 s** gap is entirely between Proxy `checkpoint_end`
  (26.692 ms) and the Core batch start (`CommitBegin` 95.466 ms,
  `IndexReady` +2.679 ms). The remaining hop was **not instrumented**.

r10 also exposed a report bug: the before/after status reads straddle the probe
wait, but the retained-traffic rate divided the durable delta by the load-only
duration (**60.37 s**), reporting **258.79/s** instead of **~145–147/s** over the
real **~106–107 s** status window. "Core keeps up 97.6 %" is **withdrawn** until
a correct window is reported.

r11 therefore adds observation only.

## 2. Scope discipline

* **Default OFF.** Nothing is composed, allocated or clocked unless the existing
  probe-path environment variable is set. The environment is still read once
  (`OnceLock`); the hot path remains one cached branch.
* **Proxy spool stays tracer-free.** `telemetry/capture_spool` defines an
  observer trait with primitive arguments and does not import
  `inspection`/`crate::`. The adapter that knows about `ProbeTrace` is composed
  in `apps/hydra-proxy/src/app.rs` and only when tracing is enabled.
* **Bounds.** Proxy: 8 pinned flows x 4 messages, no eviction; new stages reuse
  those slots. Core: 8 flows x 4 messages, a **64-group** derived table and a
  **256-delivery** observed-constituent table. Both tables count eviction
  (`groups_evicted`, `observations_evicted`), and an evicted constituent makes
  the affected bound **unknown**, never a partial range presented as exact.
  The 256 bound is sized for the default `queue_batches=64`:
  `64` queued + `64` coalesced + one in the reader's hand + one pending + one
  being committed = **131** live deliveries, retained with margin. A larger
  configured queue can exceed it; eviction is then reported and the bound is
  cleared.
* **No raw payloads, no new API endpoint, no per-event logging.** The single
  bounded flush line remains the only output.
* **No wire/storage schema change.** No field was added to
  `DurableBatch`, `CaptureMessage` or the published frame. The spool observer
  reads the existing `CaptureMessage.revision`.

## 3. Stages actually covered

### Proxy (durable path)

| Stage | Instant | Notes |
|---|---|---|
| `enqueue_attempt`, `enqueued`, `dequeue_start`, `seal_begin`, `seal_end`, `checkpoint_begin`, `checkpoint_end`, `parse_end` | existing | unchanged |
| `publish` | publication **entry** | **not** admission; unchanged |
| `spool_admit_attempt` | `try_admit` entry, after the observer `wants` filter and identity extraction, **before** the encoded-size/poison/halt/quota/channel checks | an attempt, not a success; a refusal follows with only `spool_admit_drop` |
| `spool_admit_ok` | **after** the channel `try_send` returned `Ok` | admission into the bounded queue; never emitted for a refused send. The writer can race ahead and emit `spool_assigned` before this post-send callback, so queue wait is bracketed by `spool_admit_attempt..spool_admit_ok`, never `assigned - admitted` |
| `spool_admit_drop` | on every refusal return (oversize, busy, queue full, budget, full, halted, poisoned) | no sequence is consumed; the timeline is `attempt` then `drop`, never `admit_ok` |
| `spool_assigned` | the writer assigned `next_seq`, before encode/write | can be rolled back with a failed batch; no `Durable` follows |
| `spool_durable` | **after** `sync_data()` on the segment **and** `save_state()` succeeded | only after FULL fsync; the durable watermark has advanced |

The observer's `wants(flow_id)` pre-filter runs before any identity is cloned, so
an unpinned flow costs one predicate and is never labelled. The spool stages
carry the producer `(generation, revision)` stamp from `CaptureMessage`; a newer
revision of the same message and pass clears the previous spool stages instead
of stitching them, and a delayed older stamp is ignored. On the Proxy path
ordinals, generations and sequences stay `u64` end to end (no `u32` narrowing);
Core keeps its existing row schema widths.

### Core (ingest path)

| Stage | Instant | Notes |
|---|---|---|
| `batch_recv` | the gRPC stream yielded a batch, before any queue wait | a whole delivery shares one instant; merged bounds are a range |
| `channel_admit` | the reader completed byte accounting and is handing the batch to the bounded writer channel | an mpsc capacity wait lands in `admit..dequeue`, still counted as queue time |
| `channel_dequeue` | the writer took the coalesced batch off the channel | one instant for the merged batch |
| `prepare_begin` | `commit_durable` entry, before projection | |
| `prepare_done` | projection finished, before the SQLite transaction | prepared range (poison events excluded) |
| `commit_begin`, `commit_end`, `index_ready` | existing | unchanged clock/order; attributed to rows that actually published |

**Attribution to the published row.** Published frames do not carry
`capture_sequence` (and adding it would change the wire frame). Instead
`commit_durable` passes the **committed chunk range** and the **exact source
epoch** to `mark_rows_at_range`, which selects the receive/queue/prepare group
and attaches it only to rows in the transaction's `published` list. End and
Index keep their existing full-key/generation/revision/terminal selection; only
the pre-commit hops are added.

**Range semantics, no false exactness.** Every delivered batch is recorded in an
epoch-scoped **observed-constituent** table with its exact `first..last` range.
A merged writer batch is reported only when a sorted, bounded interval union of
those deliveries **tiles** `first..last` with no gap. If any constituent is
missing or was evicted, the affected bound is **cleared** and rendered as
absent, never as a per-event instant or as zero. Min/max is taken over the whole
tiled set, not over the first present constituent. The newest chunk group copies
the merged bounds so a chunk split does not invent a new receive time.

**Epoch isolation.** Groups and observations are keyed by the exact source
epoch (`event.spool_epoch_id`, else `batch.proxy_epoch_id`), matching the
consumer's epoch validation. A resync restarts sequences at 1; the same range in
a new epoch can never select an old group. An absent epoch on both sides is
**unknown** and attaches nothing; it is never treated as a shared empty key.
The reader may record epoch B before a pending epoch A batch is merged; the key
keeps them apart.

### Review fixes (B1, B2 and non-blocking)

* **B1 — no partial range presented as exact.** The derived-group table is no
  longer the ground truth. Each delivered batch is recorded in an epoch-scoped
  `observed` table with its exact range. `merge_group` proves a sorted, bounded
  interval union tiles the target range before emitting any min/max; a gap or an
  evicted constituent clears the affected bound. The table holds 256 deliveries
  (default bound 131), reports `observations_evicted`, and a deliberately larger
  queue is documented as able to make the bound unknown.
* **B2 — epoch isolation.** `Observed` and `Group` carry the exact source epoch.
  `note_recv`, `note_admit`, `merge_group`, `note_dequeue`, `note_prepare_begin`,
  `note_prepare_done`, `group_for` and `mark_rows_at_range` all take it. The
  fallback is the same as consumer validation (`event.spool_epoch_id`, else
  `batch.proxy_epoch_id`). A missing epoch is unknown and never matches another
  missing epoch; a new epoch cannot select an old group even when it restarts at
  sequence 1. ACK, cursor and resync behaviour are unchanged.
* **Non-blocking.** Proxy full-width `u64` ordinal/generation/sequence (no `u32`
  narrowing); `CaptureMessage.revision` in the spool identity/observation and a
  `(generation, revision)`-scoped spool slot that rejects a delayed older stamp;
  `wants()` pre-filter before any identity clone; a dedicated
  `spool_admit_attempt` before the checks with `spool_admit_ok` emitted only
  after a successful `try_send` (a refused send yields `attempt,drop` and never
  a false admission, so no adapter retraction exists); a test proving
  `save_state` failure emits no `Durable`; a bounded sampler join with an
  explicit `incomplete` flag; `missing_epoch` distinguished from `epoch_changed`;
  and the corrected test timestamp.

### Harness counters and series

* Before/after status reads are timestamped separately
  (`t_before`, `t_before_done`, `t_after`, `t_after_done`).
* The rate window is **midpoint to midpoint** of the two reads. Load duration is
  reported separately and is never used as the rate denominator.
* A missing delta, a missing epoch, an epoch change, or a non-positive window
  yields an explicit `rate_unknown_reason`; no guessed rate. A missing epoch is
  labelled **unavailable**, distinct from a resync (`epoch_missing` vs
  `epoch_changed`).
* `CaptureStatusSampler` is a bounded **<=1 Hz** daemon thread (256 samples /
  64 KiB). It records only head, ACK floor, store gauges, source epoch and a
  monotonic timestamp. It is not driven by the request producer; drops,
  truncation and errors are explicit.
* `stop()` joins for the fixture's status timeout plus one second, so a single
  in-flight status read cannot orphan the thread. If the join still expires, the
  summary records `incomplete=true` instead of pretending it finished.

## 4. What is still not measured

* The gRPC transport internals between Proxy `spool_durable` and Core
  `batch_recv` (tonic send/serialize/delivery and ACK send). The two markers
  bound that hop but do not divide it.
* Kernel/network time, which is out of scope for these process clocks.
* Exact per-event receive time when several deliveries merge. The report shows
  the group range; this is deliberate, not a missing field.
* `channel_admit` is recorded immediately before `send` (after byte accounting),
  so a capacity wait is attributed to `admit..dequeue` rather than to
  `recv..admit`.
* `spool_assigned` is an assignment, not durability: a failed batch rolls back
  with the sequence and emits no `spool_durable`. The two must be read together.
* `spool_admit_attempt` is recorded at `try_admit` entry and is **not** a
  success. `spool_admit_ok` is recorded only after the channel `try_send`
  returned `Ok`; a refused send (including a post-reservation `Full`) yields
  `spool_admit_attempt` then `spool_admit_drop`, never `spool_admit_ok`. Because
  the writer races the relay thread, `spool_assigned` may precede the post-send
  `spool_admit_ok`; queue wait is the `attempt..ok` bracket, and
  `assigned - admitted` is never used as a duration.
* The observed-constituent table is sized for the default queue bound (131 live
  deliveries). A deliberately larger queue can evict a constituent; the bound is
  then absent and `observations_evicted` says why.
* No claim is made that tracing is free. It is opt-in, bounded and only used to
  locate the missing stage.

## 5. Files

Product source:

* `apps/hydra-proxy/src/telemetry/capture_spool/mod.rs` — observer trait
  (`wants` pre-filter), observation types including `revision`,
  `open_with_observer`, `spool_admit_attempt` at entry and `spool_admit_ok`
  only after a successful `try_send`; `spool_admit_drop` on refusal.
* `apps/hydra-proxy/src/telemetry/capture_spool/writer.rs` — assigned/durable
  hooks and observer plumbing through `run`/`commit`; `Durable` only after both
  the fsync and `save_state` succeed.
* `apps/hydra-proxy/src/inspection/capture/probe_trace.rs` — five new stages,
  full-width `u64` generation/aux/ordinal, revision-scoped spool slots.
* `apps/hydra-proxy/src/app.rs` — the only adapter that maps spool observations
  to `ProbeTrace`; it has no retraction because a refused send never emits
  `Admitted`.
* `apps/hydra-core/src/modules/traffic/ingest/probe_trace.rs` — five new Core
  stages, epoch-scoped observed-constituent and derived-group tables, interval
  coverage proof, range merging/clearing, committed-range selection.
* `apps/hydra-core/src/infrastructure/proxy_client/capture.rs` — receive,
  admission, dequeue and merge hooks; consistent epoch fallback.
* `apps/hydra-core/src/modules/traffic/repository.rs` — prepare begin/done and
  committed-range/epoch attribution.

Harness and tests:

* `tests/performance/visible_traffic.py` — status-window correction and
  `CaptureStatusSampler`.
* `tests/compatibility/visible_traffic_measurement.py` — pure rate-window and
  sampler tests.

## 6. Actual test results (2026-12-03T06:49:43Z)

Full log: `/tmp/opencode/hydra-r11-strict-2026-12-03T064943Z.log`. All commands
were pure Python or Rust unit/integration tests and builds; no Hydra process,
capture fixture, e2e harness, network listener or SSH was started. Every step
exited `0`; `FINAL_EXIT=0`.

The earlier `/tmp/opencode/hydra-r11-targeted-tests-2026-12-03T062417Z.log`
(functional run) and the pre-fix
`/tmp/opencode/hydra-r11-targeted-tests.pre-fix-2026-12-02.log`
(9/20/28/37/1/12/74/74) are retained as history.

**Historical correction.** The `062417Z` log's clippy step was
`cargo clippy -p hydra-core -p hydra-proxy --lib` without `-D warnings`; it
exited `0` but actually printed three rustc warnings: `mark_rows_at`
`dead_code`, `covers_interval` `ptr_arg`, and `merged_bounds`
`type_complexity`. The earlier statement "no unused/clippy warning" was wrong.
They are fixed with no behavior change (§6a); the strict check below is the
current evidence.

| Command | Result |
|---|---|
| `python3 tests/compatibility/visible_traffic_measurement.py -v` | **12 passed** (rate window, epoch change/missing, missing delta/window, quota, sampler bounds/errors/byte cap, bounded stop) |
| `python3 tests/compatibility/visible_traffic_identity.py -q` | **20 passed** (harness import/identity regression) |
| `cargo test -p hydra-core --lib probe_trace` | **35 passed** (epoch-keyed groups, tiling proof, eviction clears bounds, min/max over the full set, default-off, bounds, existing identity tests) |
| `cargo test -p hydra-core --lib proxy_client` | **37 passed** |
| `cargo test -p hydra-core --lib traffic::repository` | **1 passed** |
| `cargo test -p hydra-proxy --lib probe_trace` | **14 passed** (pin selection, five spool stages, revision reset/stale rejection, distinct stage table, full-width integers, existing bounds) |
| `cargo test -p hydra-proxy --lib capture_spool` | **76 passed** (including default-off, attempt→admit→assigned→durable order, oversize attempt→drop, post-reservation send failure attempt→drop with no admission, state-failure emits no durable) |
| `cargo test -p hydra-proxy --test capture_spool` | **76 passed** |
| `cargo test -p hydra-core -p hydra-proxy --tests --no-run` | all unit/integration test targets **compile** |
| `cargo fmt --all -- --check` | **clean** |
| `cargo clippy --locked -p hydra-core -p hydra-proxy --all-targets -- -D warnings` | **exit 0; no rustc/clippy warning** |

Pre-existing Cargo manifest warnings (`missing [lints]` in
`hydra-protocol-sdk`/`hydra-protocol-runtime`, and `unused dependency
serde_json` in a workspace-wide run) are recorded in the log but are
Cargo-level, not rustc, and do not fail the strict `-D warnings` step. They are
unchanged by r11 and no blanket allow was added. Supplementary CI-shape check:
`cargo clippy --locked --workspace --all-targets -- -D warnings` also exits `0`
(log `/tmp/opencode/hydra-r11-strict-clippy-workspace.log`).

## 6a. Strict-lint cleanup (no behavior change)

* `mark_rows_at` is a test-only helper (production uses `mark_rows_at_range`);
  it now carries `#[cfg(test)]` instead of producing `dead_code`.
* `covers_interval` takes `&mut [(u64, u64)]`; the caller's `Vec` coerces and
  `sort_unstable` behavior is unchanged.
* `merged_bounds` returns the descriptive `MergedBounds` type alias; no struct
  rewrite.
* The test `Recorder` tuple gained a single-clock `Instant` for the
  `AdmitAttempt..Admitted` bounds; it is named `RecordedObservation` to satisfy
  `type_complexity`.

The key new assertions:

* `a_delivered_batch_reaches_the_row_that_published` — all five Core hops plus
  the existing commit marker appear on one published row.
* `a_merged_batch_reports_min_max_receive_and_admit_bounds` — `@100..140`,
  `@110..160`, i.e. a range, not a fabricated single instant.
* `a_complete_ordered_set_reports_the_actual_min_and_max` — min/max over the
  whole tiled set, not the first present constituent.
* `a_merge_clears_only_the_bound_that_is_incomplete` and
  `a_merge_clears_the_receive_bound_too_when_a_member_lacks_it` — a partial
  bound is absent.
* `an_evicted_constituent_clears_the_merged_bounds` and
  `a_derived_group_cannot_substitute_for_an_evicted_observation` — an evicted
  delivery clears the bound; an old derived group cannot fake it back.
* `the_default_backlog_retains_every_constituent` — 130 live deliveries (the
  default bound) are all retained.
* `same_sequence_ranges_in_different_epochs_never_cross`,
  `a_new_epoch_recorded_before_the_pending_merge_never_crosses` and
  `an_unknown_epoch_never_attaches_a_group` — epoch isolation, including a new
  epoch observed before the pending merge, and an absent epoch attaching
  nothing.
* `dequeue_keeps_the_receive_bounds_of_the_merged_group` — dequeue does not drop
  the earlier bounds.
* `groups_are_bounded_and_report_eviction` — 64-group cap reports 3 evictions.
* `an_observer_sees_attempt_then_admission_then_assignment_then_durability` —
  `AdmitAttempt` is first, `Admitted`/`Assigned`/`Durable` each appear once,
  `Assigned` precedes `Durable`, identity fields match, and on one monotonic
  clock `AdmitAttempt <= Admitted`, `AdmitAttempt <= Assigned`,
  `Assigned <= Durable`.
* `a_post_reservation_send_failure_is_attempt_then_drop_never_admitted` — with a
  parked writer and a one-slot channel, the second admitted reservation fails
  `try_send(Full)`; the observer sees `Attempt, Admitted` for the first event and
  `Attempt, Dropped` for the second, exactly one `Admitted`, and after release
  exactly one `Assigned`/`Durable`. A failed send is never reported admitted.
* `an_oversized_event_is_attempted_then_dropped_without_a_sequence` — the
  refusal timeline is `Attempt, Dropped` with no `Admitted` and sequence `0`.
* `a_state_write_failure_emits_assigned_but_never_durable` — the observer sees
  `Assigned` and **no** `Durable` for a failed `save_state`.
* `a_new_revision_clears_the_previous_spool_timeline` — revision 2's durable path
  is not stitched onto revision 1's assignment.
* `a_late_older_revision_is_ignored_instead_of_erasing_the_newer_one` — a
  delayed older generation/revision cannot erase a newer durable timeline.
* `a_default_spool_installs_no_observer` — default path has no observer.
* `test_rate_divides_by_the_observed_status_window_not_the_load_window` — delta
  107 over a 107 s window is **1.0/s**, never 107/60.
* `test_missing_epochs_are_unavailable_not_a_change` — an absent epoch is
  labelled unavailable, not a resync.
* `test_stop_is_bounded_and_flags_an_unfinished_read` — the sampler join is
  bounded and records `incomplete`.

## 7. Frozen source manifest

Recipe: `python3 scripts/source-manifest.py` (canonical JSON over the sorted
source-input set; docs and scratch are excluded by the recipe).

* canonical hash: `5bb4428bcb70b9c6dceecd678f8311bb07fb3c15be1a7fbf7245987cf95cc68b`
* file count: **549** (r10: 548; the extra input is the new pure Python test)
* manifest copy for this review: `/tmp/opencode/hydra-r11-manifest.json`
* reproduce: `python3 scripts/source-manifest.py --check 5bb4428bcb70b9c6dceecd678f8311bb07fb3c15be1a7fbf7245987cf95cc68b`

No release build or package exists for this manifest. Any further source edit
invalidates the hash and requires a new review pass.

## 7a. Authorized build and artifact packaging (2026-12-03)

The manager authorized the frozen `5bb4428b…` hash. One release build was run
and packaged; no source edit followed it and the canonical hash was identical
before and after.

* Toolchain: repo-pinned cargo/rustc **1.99.0** (the host 1.100.0 lacks the musl
  target; its pre-compile failure is retained as
  `logs/build-attempt1-system-cargo-1.100.0.log`).
* Command (plain static musl; `RUSTFLAGS`, `CARGO_BUILD_RUSTFLAGS`,
  `RUSTC_WRAPPER`, `CC`/`CXX`/`LD`/`AR` and the musl linker/flag overrides
  unset, no `-static`):
  `cargo build --locked --release --target x86_64-unknown-linux-musl --manifest-path Cargo.toml -p hydra-core -p hydra-proxy`
  in a fresh isolated `CARGO_TARGET_DIR`. Build window
  `07:09:21Z → 07:11:53Z`, exit `0`.
* `hydra-core` 22,307,184 B `15f3f77fb617d787f58a25a5201c1579cbc517ac1922bb3114c49b7078914e75`;
  `hydra-proxy` 12,891,872 B `a42da889ce51c6829db6fcb3e60fed213617f6234581f8182286cc91ccc62945`.
  Both are x86-64 ELF `DYN` with `PT_DYNAMIC`/`.rela.dyn`, no `PT_INTERP`, no
  `DT_NEEDED`.
* Legacy compiler-input fingerprint of the built tree: **279 files**
  `502676b064ac8010c8e31cebebb362d79b051408eed321bceca1e6599cdff7c0`, head
  `ff6a2ae…`, dirty 144. The stamp (`53bc8086…`) was created **after** the build
  by the real helper and matches those binaries; its `created_at` is stamp time
  and its command is the helper template, with the authoritative command in
  `provenance.json`.
* Source archive `42497f66…`: PAX with nanosecond mtimes, 550 members (549
  canonical inputs + `target/release/.hydra-build-stamp.json`), no binaries; the
  round trip reproduces both the canonical `5bb4428b…` and the legacy
  `502676b0…` identities and passes the helper's freshness guard.
* Bundle `/tmp/opencode/hydra-m1-artifacts-r11/`, handoff
  `/tmp/opencode/hydra-r11-handoff.json`, `RUNBOOK.md` with the exact operator
  command. **No Hydra process, capture fixture, e2e harness, network listener or
  SSH was started here**; the one-level diagnostic remains team1-only.

## 8. Review questions for the independent pass

1. Does `merge_group` ever present a range that is not fully tiled by retained
   observed deliveries, including after eviction? Does an evicted constituent
   clear the bound rather than letting the survivors look exact?
2. Can a group or observation from one epoch be selected for a row in another
   epoch, including a same-range resync that restarts at 1, a new epoch observed
   before a pending merge, and an absent epoch on both sides?
3. Is `spool_durable` emitted only after both the segment `sync_data` and
   `save_state` succeeded, and never on the rollback path? Is that asserted by a
   test with an observer installed?
4. Does a refused admission ever emit `spool_admit_ok`? Is `spool_admit_ok`
   emitted only after `try_send` returns `Ok`, with a forced post-reservation
   `Full` test proving `attempt,drop` and no `Admitted`? Is queue wait taken from
   `attempt..admit_ok` rather than `assigned - admitted`? Does the `wants`
   pre-filter keep the enabled-but-unrelated path free of an id clone?
5. Are all new stages bounded and default-off with no per-event allocation on
   the disabled path? Are ordinals/generations/sequences kept at full width?
6. Does the report use the status-read window for the rate and distinguish a
   missing epoch from an epoch change? Is the sampler stop bounded with an
   explicit incomplete flag?
7. Do the new tests actually fail on the old behaviour (partial merge, epoch
   cross, post-send admission, missing-epoch label), rather than only exercising
   the new code?

## 9. Next

Second independent review of this source and these results. The first review's
B1/B2 and non-blocking findings are answered in
[`multi-backend-r11-review-response.md`](multi-backend-r11-review-response.md).
Only after that review may an r11 package/build be authorised and the bounded
single-worker measurement be run with the private failing DB/store retained
until manager release. Gate 3 is still not passed; no SLO, gate, queue, worker
or durability setting is changed by r11.
