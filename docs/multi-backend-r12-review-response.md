# r12 — response to the frozen-code review (B1, B2, M-1…M-4)

Date: 2026-12-03. Scope: instrument only. No product behaviour, queue, select,
ACK order, fsync, durability or scheduling change. No build, runtime, SSH,
subagent, commit or push. Gate 3 remains **FAIL** (r11 36.488 s vs 15 s); M2–M7
blocked; no performance fix claimed.

Input: [`multi-backend-r12-code-review.md`](multi-backend-r12-code-review.md)
(verdict **BLOCKED — 2 must-fix**, plus 4 minor).

## Verification before changes

Each finding was checked against the actual source before any edit:

| Finding | Verified how | Result |
|---|---|---|
| **B1** `ack_local` measures nothing | read `capture.rs:779-780` | **Confirmed.** `phase(AckLocal)` and `phase(AckRpc)` were adjacent, and the block `counters.commits += 1 … last_committed_sequence` at `:768-776` ran while `Index` (opened in `repository.rs`) was still open. |
| **B2** flush lost if the task dies | read `capture.rs:183-186` + `app.rs:353` | **Confirmed.** `finish()` lived only in `CaptureConsumer::run`; `app.rs` only called `take_summary()`, which returns `None` when the task unwound first. |
| **M-1** `open_phase` always `none` | read `capture.rs:401-409` | **Confirmed.** `maybe_snapshot()` precedes `begin_cycle()`, and `complete_cycle`/`abandon_cycle` both clear `open`, so the field could never be `recv_wait` in production. The comment claiming otherwise was wrong. |
| **M-2** histogram units unlabelled | read `View::histograms()` | **Confirmed.** `tx:[…]` carried no unit while totals printed `=us:`. |
| **M-3** `unfinished_cycles ≥ 1` is normal | read `run`'s `receiver.recv() == None` arm | **Confirmed.** The guard is alive at that `return`, so a clean shutdown records one unfinished cycle. |
| **M-4** stale "Attempt 1 unexplained" | read the report | **Already fixed** in the previous turn; not reverted. |

## B1 — `ack_local` now owns the local bookkeeping

`capture.rs`: the mark moved to immediately after `note_commit` and **before**
`self.counters.commits += 1`, so the whole local block (commits, `drain_contiguous`,
`committed_events`, duplicates/rejected/stale, `next_expected`, cursor) is inside
`ack_local` instead of inflating `index`. `ack_rpc` still opens immediately before
the await, so it brackets only the round trip. No statement moved, no order
changed.

Boundary stated rather than hidden: the post-ACK counter updates in the
`match acked` arm run after `ack_rpc` closes and are therefore attributed to
`apply_loop`. That is the reviewer's stated contract (the pre-await block); the
alternative would add a second mark for a few counter increments.

## B2 — the app flush survives a dead capture task

* `ConsumerProbe::flush()` = `finish()` then `take_summary()`, where `finish` is
  the existing compare-exchange latch.
* `app.rs` now calls `consumer_probe.flush()` instead of `take_summary()`, so a
  panic or abort before the consumer's own `finish()` still emits exactly one
  line; when the consumer did finish, its call wins and `flush` only takes it.

Ordering is unchanged: `flush()` runs after `capture_task.await` and after the
other consumer writers have stopped, so nothing can still be accumulating.

## M-1 / M-2 / M-3

* **M-1** — the comment now states the truth: the snapshot is attempted at the
  loop top *before* `begin_cycle`, so `open_phase` honestly reports `none`, and an
  in-flight phase is visible only through cumulative totals and the final flush.
  Placement unchanged (no scheduler or fast-path change). A new test pins the
  production placement.
* **M-2** — every histogram prints its unit: `tx[ms]:…`, `prepare[us]:…`,
  `cycle[ms]:…`, `commit_events[count]:…`, `commit_rows[count]:…`.
* **M-3** — documented on the counter itself: a clean shutdown legitimately
  records `unfinished_cycles=1`, and it is evidence, not an error.

## Tests added (32 probe tests, up from 27)

| Test | Guards |
|---|---|
| `ack_local_span_is_non_zero_and_distinct_from_index` | `ack_local` owns its span; `index` ends at its own mark |
| `snapshot_before_begin_cycle_reports_no_open_phase` | the real production placement reports `none` (M-1) |
| `histogram_output_labels_each_unit` | ms/µs/count labels (M-2) |
| `finish_after_an_abandoned_cycle_yields_one_summary` | `flush()` produces one line after an abort, exactly once (B2) |
| `take_summary_alone_loses_the_flush_after_an_abort` | pins the defect B2 fixed, so a revert fails |
| `consumer_probe_splits_prepare_tx_and_index` (+1 assert) | `ack_local > 0` in the real writer path (B1) |

**Honest limit on the B1 regression.** The mark *order* is identical before and
after the fix — only the statements inside the span moved — so no black-box test
can distinguish the two versions with a fake clock. The defect was established by
reading the source, and the new assertions guard against the phase becoming dead
code again (`> 0` fails if the mark is removed or the span collapses) and against
a mislabelled `index` boundary. Claiming a red→green behavioural discriminator
here would be false.

## Verification actually run

Log: `/tmp/opencode/hydra-r12-reviewfix-2026-12-03T112940Z.log`.

| Command | Result |
|---|---|
| `cargo test -p hydra-core --lib consumer_probe` | **32 passed**, 0 failed |
| `cargo test -p hydra-core --lib proxy_client::capture` | **39 passed** |
| `cargo test -p hydra-core --lib traffic::repository` | **1 passed** |
| `cargo test -p hydra-core --lib traffic` | **176 passed** |
| `cargo test -p hydra-core --lib` (full) | **393 passed, 0 failed, 1 ignored** |
| `cargo fmt --all -- --check` | exit 0 |
| `cargo clippy --locked -p hydra-core --all-targets -- -D warnings` | **exit 0** |
| `cargo clippy --locked --workspace --all-targets -- -D warnings` | **exit 0** |
| `cargo test -p hydra-core -p hydra-proxy --tests --no-run` | compile |
| `python3 scripts/check-architecture.py` | `OK` |
| `bash scripts/check-contracts.sh` | exit 0 |

**Measured memory unchanged:** `size_of::<State>() = 1928 bytes`.

## Re-freeze

* **New canonical: `4328b715e13fe6d9ff3724fd2d49c45f4fcf60f4b6f5e0d60c257e359c69b37a`, 550 inputs.**
* Legacy compiler inputs: **280**, `e25d4c1b821c47bbf33a41349376631dfbcb63d9adf1e459483ea2e481604363` (no new source file; hash moves with content).
* `18b38ece…` is **superseded/historical** — never claim it is approved or current. Its `--check` now fails, which is correct.
* Exact delta: `/tmp/opencode/hydra-r12-review-fix.diff`, SHA256
  `929965e930965afcfc0d4f59d36f5472f1710db109d72535f60834c093e83041`,
  captured against the `18b38ece` baseline **before** the edits were made
  (baseline copies kept at `/tmp/opencode/r12-baseline-18b38ece/`).
  **147 added, 10 removed**, 4 files, no behaviour line removed.

## Emitted line format (for the parser worker)

Both the snapshot and the final flush are **one line**, emitted with
`target: "hydra_core::app"`, level `INFO`, message `core consumer probe snapshot`
or `core consumer probe summary`. The flush carries the same prefix plus
`histograms …`. Field order is fixed; every value is a bare decimal or a quoted
string; there is exactly one space between fields.

```
probe="core_consumer" enabled=true epoch="<epoch|empty>" run_id=<u64>
buckets="approx_log2" snapshots=<u32> truncated=<bool>
max_snapshot_gap_us=<u64> longest_cycle_us=<u64> open_phase="<phase|none>"
epoch_changed=<bool> accounting_violations=<u64>
 recv_wait=us:<u64> merge=us:<u64> apply_loop=us:<u64> live=us:<u64>
 prepare=us:<u64> tx=us:<u64> index=us:<u64> ack_rpc=us:<u64> ack_local=us:<u64>
 residual_us=<u64>
 events_delivered=<u64> batches_delivered=<u64> tx_commits=<u64>
 chunk_commits=<u64> epoch_reset_commits=<u64> zero_row_commits=<u64>
 commit_failures=<u64> rows_accepted=<u64> delivered_events_in_commits=<u64>
 live_events=<u64> live_ingested=<u64> ack_calls=<u64> ack_failures=<u64>
 uncommitted_cycles=<u64> unfinished_cycles=<u64>
histograms recv_wait[ms]:[16] merge[us]:[16] apply_loop[us]:[16] live[ms]:[16]
 prepare[us]:[16] tx[ms]:[16] index[us]:[16] ack_rpc[ms]:[16] ack_local[us]:[16]
 cycle[ms]:[16] commit_events[count]:[16] commit_rows[count]:[16]
```

(line breaks above are illustrative; the real output is a single line, and the
`<bool>` values are Rust's `true`/`false`.)

Two traps a parser must not fall into:

1. **Phase totals are always microseconds** (`name=us:<u64>`) regardless of the
   phase's histogram unit. `residual_us` is microseconds too.
2. **Histogram units are per phase** (`name[ms]` or `name[us]`), plus
   `[count]` for the two commit-size histograms. Bucket `k` covers
   `[2^k, 2^(k+1))` in that unit and bucket 15 is overflow — so a percentile
   derived from them is a **bucket bound**, not an exact value.

`open_phase` is `none` in production because the snapshot is attempted before
`begin_cycle`; that is by design, not a parse failure.

## Not claimed

No release build, no artifact, no runtime, no team1 evidence. Gate 3 is still
FAIL. The r11 test log does not prove this code passes; only the commands above
do. Holding for the short delta review.
