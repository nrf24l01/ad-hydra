# r12 diagnostic — review matrix (design rev 3 / plan 325 lines)

Date: 2026-12-03. Read-only static review against the frozen design source
`5bb4428b…` (549) plus **in-progress** implementation reads (labelled; not the
final review). The working tree has moved past the freeze while the owner
implements, so line numbers below are from the design/plan, not from the
in-progress file. Companion to
[`multi-backend-r12-diagnostic-design-review.md`](multi-backend-r12-diagnostic-design-review.md).
No build, Cargo, tests, Hydra, runtime, SSH or product edits. Gate 3 **FAIL**
(36.488 s). Not a performance-fix claim.

## 1. Verdict

**Design APPROVED for implementation.** All eight earlier findings (B1, B2,
C1–C6) are resolved in rev 3 with the right seams. Three **must-have tests** are
missing from the 19 and must be added before the frozen-code review; none of
them requires a design change. Two plan-text ambiguities are listed in §4.

## 2. Branch → test map (19 proposed)

| # | Branch / seam (source) | Test | Sufficient? |
|---|---|---|---|
| 1 | `ConsumerProbe(None)`, every seam (`capture.rs` disabled) | `disabled_probe_takes_no_clock_read` | yes (unit) |
| 2 | `begin_cycle` zeroing (C2) | `begin_cycle_zeroes_the_cycle_local_phases` | yes |
| 3 | `phase()` close + `finish` residual | `phases_close_into_the_cycle_and_residual_is_exact` | yes |
| 4 | `spent > total` | `synthetic_overrun_increments_accounting_violations` | yes |
| 5 | `Drop` unfinished (C3) | `drop_closes_an_unfinished_cycle_without_a_residual` | mechanism only, see M4 |
| 6 | `bucket()` ms vs µs (C5) | `millis_and_micros_buckets_keep_the_under_one_ms_bucket` | **no** — see M1 |
| 7 | `bucket()` overflow | `bucket_overflow_is_the_top_bucket` | yes |
| 8 | 1 Hz cap/`truncated` (C4) | `snapshots_are_capped_and_rate_limited` | yes |
| 9 | snapshot fields | `snapshot_records_the_open_phase_and_max_gap` | yes |
| 10 | `finish`/`take_summary` one-shot (C6) | `finish_and_take_summary_are_one_shot` | yes |
| 11 | `set_epoch` | `epoch_change_sets_the_flag` | yes |
| 12 | per-instance state | `two_probes_do_not_share_state` | yes |
| 13 | fixed memory | `probe_state_size_is_bounded` | yes |
| 14 | `target:"hydra_core::app"` (B2) | `probe_events_pass_the_runbook_filter` | yes (`env-filter` is on, `Cargo.toml:37`) |
| 15 | chunk commit + ACK unchanged | `consumer_probe_counts_a_chunk_commit_and_changes_no_ack` | happy path only, see M3 |
| 16 | duplicate-only commit | `consumer_probe_counts_a_duplicate_only_commit_as_zero_rows` | yes for rows; see M6 |
| 17 | reconnect keeps one summary | `consumer_probe_survives_a_session_reconnect_with_one_summary` | yes |
| 18 | install once, no panic | `install_consumer_probe_is_once_only` | yes |
| 19 | prepare/tx/index marks (C1) | `consumer_probe_splits_prepare_tx_and_index` | yes |

## 3. Missing must-have tests

**M1 — histogram write path uses the declared unit.** Design §3 declares ms for
`recv_wait`/`live`/`tx`/`ack_rpc`/cycle and µs for the rest; a write site that
stored raw µs would put `tx` at 22 030 µs in bucket 14 ("≥16 s") instead of ms
bucket 4. The in-progress code already divides (`bump(..., open.unit().divisor())`,
`Unit::Millis.divisor()` for cycle), but test 6 only exercises `bucket()`, so a
later edit could drop the divisor unnoticed. Add: advance 22 030 µs in `Tx`,
assert the **Tx histogram** bucket is the 22 ms ms-bucket while the `prepare`
histogram records the same value in µs.

**M2 — `commit_failures` on the epoch-reset commit.** `apply` calls
`commit_durable(..).await?` at `capture.rs:514-529`; a failure returns before
`commit_chunk`, so `note_commit_failure()` (plan: only in `commit_chunk`) never
runs and the counter silently misses a real failure class. Add: fail the reset
commit, assert `commit_failures == 1`, `tx_commits == 0`, `rows_accepted == 0`.**M3 — durable-outcome distinction (the case the manager named).** Add one test
with two arms: (a) commit succeeds, ACK fails (`capture.rs:700-707` logs and
returns `Ok`) → `tx_commits == 1`, `rows_accepted == 1`, `ack_failures == 1`,
cycle counted committed; (b) commit fails → `tx_commits == 0`,
`rows_accepted == 0`, `commit_failures == 1`, no rows. Without it a future edit
could count a rolled-back transaction as a commit and no test would notice.

**M4 (recommended) — error path through the real writer.** Test 5 covers `Drop`
directly. Add: drive `Writer::run` so `apply` returns `Err` after an open phase,
assert `unfinished_cycles == 1`, `residual_us == 0`, `longest_cycle_us` unchanged.

**M5 (recommended) — epoch reset is its own source.** Assert
`epoch_reset_commits == 1` and that it does **not** also inflate
`zero_row_commits` (plan's `note_commit(EpochReset, 0, 0)` currently increments
both). Either exclude resets from `zero_row_commits` or document the conflation
in the emitted label.

**M6 (recommended) — `committed_events` name.** For a duplicate-only chunk
`committed_events += events` counts delivered events, not accepted rows. Keep
the counter but label it `delivered_events_in_commits` in the flush line so it is
not read as rows.

## 4. Plan-text ambiguities to settle before coding

1. `note_commit` signature: design §3 line reads `note_commit(events, rows)`,
   review resolution and plan say `note_commit(CommitSource, events, rows)`.
   Implement the plan form; fix the design line at the frozen-review update.
2. `max_snapshot_gap_us` first sample: `last_snapshot_us` starts at 0, so the
   first gap is "now since construction". Initialise `last_snapshot_us` in
   `begin`/`from_env` or ignore the first gap.

## 5. Semantic risks checked and found sound

* **Cancellation / joins.** `CycleGuard` is a local in `Writer::run`; abort,
  `?` and unwind all run its `Drop`, which folds real elapsed time and sets
  `unfinished_cycles` without a residual. `finish(self)` sets `cycle_active =
  false`, so the `Drop` that runs after it is a no-op — no double count.
* **No detached task.** Snapshots run inline at the loop top; there is no
  background task to outlive the writer, and no task holds probe state.
* **Shutdown ordering.** `app.rs:329` awaits `capture_task` before the flush, and
  `CaptureConsumer::run` calls `finish()` only after `run_inner` (all sessions)
  returns, so the summary cannot be taken while the writer still owns the state.
  `spawn_capture_consumer` (`proxy_client/mod.rs:177-201`) constructs a second
  consumer only after `run` returns, and `install_consumer_probe` returning
  `false` keeps the first probe — no reset, no epoch loss.
* **One probe, many clones.** `ConsumerProbe` is `Option<Arc<Shared>>`; the
  writer clones it (a `None` copy when disabled) so `self.apply(&mut self)`
  borrows nothing from the probe. `Traffic::consumer_probe()` and the guard share
  one `Mutex<State>`; a `phase()` with no active cycle is a no-op.
* **All production `commit_durable` call sites** remain exactly
  `capture.rs:515` (epoch reset) and `:683` (chunk); every other hit is a test.
  `Traffic::ingest` (`repository.rs:270-330`) never marks phases.
* **Env read once.** `from_env()` is called only from `app.rs` install; tests use
  `disabled()`/`with_clock()`, so no test mutates process env.
* **Disabled cost.** One `Option` branch per seam, no `Instant` in the disabled
  constructor (`Clock::Real` is built only when enabled), no lock, no allocation.
* **r11 tracer off.** r12 runs with `HYDRA_CAPTURE_PROBE_PATH` unset, so
  `IngestTrace` is inactive and its mutex/per-row scan are not inside
  `prepare`/`index`. This is a **different measurement**, not a like-for-like
  latency and not a performance fix; the flush line says so.
* **Privacy.** Counters, bucket arrays and an epoch string only; no payloads,
  flow ids, paths or auth material.

## 6. Not claimed

No implementation exists yet; this matrix is a test-coverage plan, not evidence.
Gate 3 remains FAIL; M2–M7 remain blocked. r11 artifacts and the 549-input freeze
are untouched.
