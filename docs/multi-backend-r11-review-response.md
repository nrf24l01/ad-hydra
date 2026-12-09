# r11 review response — fixes for B1/B2, the non-blocking findings, the second-review MUST FIX, and the strict-lint cleanup

Date: 2026-12-03. Scope: source changes and targeted pure/static checks only. No
build, Cargo release profile, Hydra process, capture fixture, e2e fixture, SSH,
runtime, commit or push. Gate 3 remains **NOT PASSED**; M2–M7 remain blocked; no
performance, SLO or root-cause claim is made.

Input reviewed: [`multi-backend-r11-review.md`](multi-backend-r11-review.md)
(functional verdict **APPROVE BUILD** at `cf80ba00…`, with a pre-build request
for strict-lint cleanup).

Frozen input for the short delta review:
`python3 scripts/source-manifest.py --check 5bb4428bcb70b9c6dceecd678f8311bb07fb3c15be1a7fbf7245987cf95cc68b`
→ **OK**, **549** source inputs. Documentation edits do not change this hash
(docs are excluded by the recipe).

## B1 — partial constituent set presented as an exact range

**Fix.** The derived-group table is no longer the ground truth for coverage.
Every delivered batch is recorded in an epoch-scoped `Observed` table with its
exact `first..last` range
(`apps/hydra-core/src/modules/traffic/ingest/probe_trace.rs`). `merge_group`
calls `merged_bounds`, which:

1. selects only observations in the same epoch that overlap the target range;
2. proves the target range is **tiled** by a sorted, bounded interval union
   (`covers_interval`), rejecting any gap, empty set or partial overlap;
3. requires every overlapping observation to carry the bound;
4. clears receive/admission independently when either proof fails.

An evicted or missing constituent therefore makes the affected bound **absent**,
never a survivor min/max. The table is `MAX_OBSERVED = 256`, sized for the
default `queue_batches = 64` (`64` queued + `64` coalesced + reader + pending +
committing = **131** live deliveries, with margin). Eviction increments
`observations_evicted` and is printed in the flush line. A deliberately larger
queue can exceed the bound; the affected bound is then unknown and the eviction
counter says why. `covers_interval` uses `saturating_add` so a diagnostic path
cannot panic on an extreme sequence.

**Tests.**

* `a_merged_batch_reports_min_max_receive_and_admit_bounds` — contiguous tiling
  produces `@100..140` / `@110..160`, not one constituent's instant.
* `a_complete_ordered_set_reports_the_actual_min_and_max` — min/max over the
  whole tiled set.
* `a_merge_clears_only_the_bound_that_is_incomplete` and
  `a_merge_clears_the_receive_bound_too_when_a_member_lacks_it` — a partial
  bound is absent.
* `an_evicted_constituent_clears_the_merged_bounds` — forced eviction clears the
  bound and reports `observations_evicted=1`.
* `a_derived_group_cannot_substitute_for_an_evicted_observation` — an old derived
  group cannot fake the missing delivery back.
* `the_default_backlog_retains_every_constituent` — 130 live deliveries are all
  retained.
* `groups_are_bounded_and_report_eviction` — the 64-group derived cap still
  reports eviction.

## B2 — groups were not epoch-scoped

**Fix.** `Observed` and `Group` both carry the exact source epoch. Every
recv/admit/merge/dequeue/prepare/select hook takes it:
`note_recv`, `note_admit`, `merge_group`, `note_dequeue`, `note_prepare_begin`,
`note_prepare_done`, `group_for`, `mark_rows_at_range`. Call sites in
`apps/hydra-core/src/infrastructure/proxy_client/capture.rs` and
`apps/hydra-core/src/modules/traffic/repository.rs` derive it with the **same
fallback as consumer validation**: `event.spool_epoch_id`, else
`batch.proxy_epoch_id` (`batch_epoch_id`). `commit_durable` keeps its own clone of
the epoch the transaction actually wrote.

An absent epoch on both sides is **unknown**: no observation or group is
attached. It is never treated as a shared empty key. A new epoch that restarts
at sequence 1 cannot select an old group. A new epoch recorded by the reader
before a pending old batch is merged remains separate. ACK, cursor and resync
behaviour are unchanged.

**Tests.**

* `same_sequence_ranges_in_different_epochs_never_cross` — identical ranges in
  two epochs stay separate.
* `a_new_epoch_recorded_before_the_pending_merge_never_crosses` — epoch B
  recorded before epoch A's pending merge keeps both timelines correct.
* `an_unknown_epoch_never_attaches_a_group` — absent epoch attaches nothing.
* `a_later_terminal_revision_does_not_stitch_the_milestone` — revision identity
  is still respected.

## Non-blocking findings

1. **Proxy revision, per-event clone and `u32` narrowing.** `revision` is now in
   `SpoolTraceIdentity`/`SpoolObservation`, read from the existing
   `CaptureMessage.revision`. `SpoolObserver::wants(flow_id)` is a cheap
   pre-filter: the spool clones no id and takes no tracer lock for an unpinned
   flow. On the Proxy path ordinal/generation/sequence stay `u64`; the `u32`
   narrowing in `app.rs` and the worker key was removed. Core keeps its existing
   row-schema widths. The Proxy tracer keys spool stages by
   `(generation, revision)`; a newer stamp clears the previous spool stages, and
   a delayed older stamp is rejected rather than erasing a newer timeline.
   Publish milestones are not cleared by a revision change.
   Tests: `a_new_revision_clears_the_previous_spool_timeline`,
   `a_late_older_revision_is_ignored_instead_of_erasing_the_newer_one`,
   `spool_stages_are_selected_by_the_pin_and_carry_the_durable_sequence`.
2. **Observer assertion on commit failure.** New
   `a_state_write_failure_emits_assigned_but_never_durable` installs the
   `Recorder` observer, forces `save_state` to fail after the segment append,
   asserts `Assigned(2)` was seen, and asserts the only `Durable` sequence is
   the earlier successful `1`. No `Durable` is emitted on the rollback path.
3. **Sampler bounded stop.** `CaptureStatusSampler.stop()` joins
   `status_timeout + 1.0`; if the join still expires it records
   `incomplete=true` instead of leaving an unaccounted daemon thread.
   Test: `test_stop_is_bounded_and_flags_an_unfinished_read`.
4. **Epoch-unavailable label.** `retention_depth` reports `missing_epoch` when
   both reads lack an epoch, distinct from `epoch_changed`. Test:
   `test_missing_epochs_are_unavailable_not_a_change`.
5. **Timestamp.** The instrumentation doc now cites the corrected run's
   `2026-12-03T06:24:17Z` and preserves the old pre-fix log only as history.

## Second-review MUST FIX — admission success must follow the send

The second review correctly rejected the pre-send `Admitted`: a generic observer
could see `Admitted` for an event whose post-reservation `try_send` failed. The
adapter retraction was the wrong fix because it only patched the one observer
that knew to retract.

**Fix.** `SpoolStage::AdmitAttempt` is now emitted at `try_admit` entry, after the
observer `wants` filter and identity extraction, before the encoded-size,
poison/halt, quota/account and channel checks. `SpoolStage::Admitted` is emitted
**only** when `try_send` returns `Ok`. A refused send (including `Full` after the
account reservation, and `Disconnected`) emits only `AdmitAttempt` then
`Dropped`. The tracer's obsolete `clear`/retraction path and the adapter's
retraction call were removed; there is no adapter-local undo.

**Queue wait.** Because the writer can assign a sequence immediately after
`try_send` succeeds, `Assigned` may be observed before the post-send `Admitted`
callback. Queue wait is therefore bracketed by `AdmitAttempt..Admitted` on the
tracer's single monotonic clock. `Assigned - Admitted` is never used as a
duration and may be negative.

**Tests.**

* `a_post_reservation_send_failure_is_attempt_then_drop_never_admitted` — a
  parked writer plus a one-slot channel lets the account admit, then forces a
  real `try_send(Full)`. Observed stages are exactly
  `Attempt, Admitted, Attempt, Dropped`; exactly one `Admitted`; after release
  exactly one `Assigned`/`Durable`. This is a production `Recorder` test on the
  actual `try_admit` path, not an adapter unit.
* `an_observer_sees_attempt_then_admission_then_assignment_then_durability` —
  `AdmitAttempt` first; each of `Admitted`/`Assigned`/`Durable` once; timestamps
  on one clock satisfy `Attempt <= Admitted`, `Attempt <= Assigned`,
  `Assigned <= Durable`; identity fields match.
* `an_oversized_event_is_attempted_then_dropped_without_a_sequence` — refusal
  timeline is `Attempt, Dropped`, no `Admitted`, sequence `0`.
* `a_state_write_failure_emits_assigned_but_never_durable` — unchanged: a failed
  `save_state` still emits no `Durable`.

## Second-review MUST FIX — stale evidence

The old `/tmp/opencode/hydra-r11-targeted-tests.log` was the pre-fix
9/20/28/37/1/12/74/74 run. It was preserved unchanged as
`/tmp/opencode/hydra-r11-targeted-tests.pre-fix-2026-12-02.log` with an explicit
note, not overwritten as if current. The corrected source was rerun into
`/tmp/opencode/hydra-r11-targeted-tests-2026-12-03T062417Z.log`; every step exited
`0` and the manifest check printed `OK`. The stale `da356eb3…` manifest copy was
likewise retained as `hydra-r11-manifest.pre-fix-da356.json` and
`/tmp/opencode/hydra-r11-manifest.json` was regenerated from the corrected tree.

## Post-approval strict-lint cleanup (no behavior change)

The functional review approved build at `cf80ba00…` but required CI-clean strict
lints. The earlier clippy step ran without `-D warnings` and exited `0` while
printing three rustc warnings; the doc claim "no unused/clippy warning" was
wrong and is corrected here. The strict run also exposed one new test-only
`type_complexity` from the `Instant` added to `Recorder`.

Fixes:

* `mark_rows_at` — test-only (production uses `mark_rows_at_range`); now
  `#[cfg(test)]`.
* `covers_interval` — `&mut Vec<(u64, u64)>` → `&mut [(u64, u64)]`; the
  caller's `Vec` coerces and `sort_unstable` behavior is unchanged.
* `merged_bounds` — returns the `MergedBounds` type alias.
* `Recorder` — `RecordedObservation` alias for the seven-field tuple.

Strict result: `cargo clippy --locked -p hydra-core -p hydra-proxy
--all-targets -- -D warnings` → **exit 0, no rustc/clippy warning**. New log
`/tmp/opencode/hydra-r11-strict-2026-12-03T064943Z.log`, `FINAL_EXIT=0`.
Pre-existing Cargo manifest warnings (`missing [lints]`, and the workspace-only
`unused dependency serde_json`) are recorded but are Cargo-level, do not fail
the strict step, and are unchanged; no blanket allow was added.

## Verification actually run

| Command | Result |
|---|---|
| `python3 tests/compatibility/visible_traffic_measurement.py -q` | **12 passed** |
| `python3 tests/compatibility/visible_traffic_identity.py -q` | **20 passed** |
| `cargo test -p hydra-core --lib probe_trace` | **35 passed** |
| `cargo test -p hydra-core --lib proxy_client` | **37 passed** |
| `cargo test -p hydra-core --lib traffic::repository` | **1 passed** |
| `cargo test -p hydra-proxy --lib probe_trace` | **14 passed** |
| `cargo test -p hydra-proxy --lib capture_spool` | **76 passed** |
| `cargo test -p hydra-proxy --test capture_spool` | **76 passed** |
| `cargo test -p hydra-core -p hydra-proxy --tests --no-run` | all unit/integration targets **compile** |
| `cargo fmt --all -- --check` | **clean** |
| `cargo clippy --locked -p hydra-core -p hydra-proxy --all-targets -- -D warnings` | **exit 0; no rustc/clippy warning** |
| `python3 scripts/source-manifest.py --check 5bb4428b…` | **OK, 549 inputs** |

Current log: `/tmp/opencode/hydra-r11-strict-2026-12-03T064943Z.log`
(`FINAL_EXIT=0`); the functional log
`/tmp/opencode/hydra-r11-targeted-tests-2026-12-03T062417Z.log` is retained as
history. These are pure/static checks. They do **not** prove the missing stage,
do not measure latency, and do not change Gate 3.

## Residual limits (explicit)

* Coverage retention is `MAX_OBSERVED = 256`, proven for the default
  `queue_batches = 64`. A larger queue can evict; the bound is then cleared and
  `observations_evicted` reports it. This is a documented bound, not a silent
  approximation.
* The tracer is opt-in and bounded; it is not claimed free. Only the pinned probe
  flow is labelled.
* No wire or storage schema changed. The observer reads the existing
  `CaptureMessage.revision`; no field was added to `DurableBatch`,
  `CaptureMessage` or the published frame.
* No r11 build, package or runtime exists. Gate 3 is still not passed.

## Requested short delta review (post-approval CI cleanup)

Functional review of `cf80ba00…` already returned **APPROVE BUILD**. The only
change since then is the strict-lint cleanup above. Review the frozen
`5bb4428b…` source for:

1. `mark_rows_at` is test-only and `#[cfg(test)]`; production still calls
   `mark_rows_at_range`.
2. `covers_interval(&mut [..])` and the `MergedBounds` alias preserve the exact
   tiling/merge behavior and all 35 Core trace tests.
3. `RecordedObservation` is only a test alias; the `AdmitAttempt..Admitted`
   bounds/ordering assertions are unchanged and 76+76 spool tests pass.
4. Strict `cargo clippy --locked -p hydra-core -p hydra-proxy --all-targets --
   -D warnings` exits `0`; no blanket allow/suppression was added.

Only after this short delta review may the manager authorize a build for the
exact updated hash. No performance fix, queue/worker/gate change or SLO
relaxation is part of r11.
