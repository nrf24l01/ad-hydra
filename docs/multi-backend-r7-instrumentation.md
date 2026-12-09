# r7 — capture-publish latency instrumentation (measurement only)

**Date:** 2026-12-02 · **Status:** instrumentation for the Gate 3 latency investigation.
**No performance fix is included.** Gate 3 remains **NOT PASSED**.

> **Revision 2 — the first design could not target a probe.** An independent review
> (`multi-backend-r7-review.md`) found three blockers, all confirmed in source:
>
> 1. `message_id` is `flow_id:direction:ordinal` and `flow_id` is a random `Uuid::new_v4()`,
>    so an operator prefix matched nothing — the harness tag lives in the URL path and the
>    flow id is only learned *after* the 8 s metadata lookup.
> 2. A 128-entry global ring is ~14 messages across nine stages, and `Entry` carried no
>    identity, so a probe's stages were evicted by unrelated finals and could not be
>    attributed.
> 3. Core constructed the tracer **inside `commit_durable`**, resetting the clock per batch,
>    logging once per commit, and allocating a `String` per commit even when disabled; it
>    also traced "the first non-empty flow id", not the probe.
>
> **Revision 3 — the r8 source review found three further defects** in revision 2
> (`multi-backend-r8-review.md`), all confirmed in source and all fixed here:
>
> 1. **`/p/` was too broad.** The matrix and load generators use `/p/` as well, so a `/p/`
>    prefix pinned unrelated flows, and the 8-slot round-robin then *stole* a probe's slot.
>    Now the harness generates a probe-only tag (`zzprobe` + hex) at the single probe site,
>    and `token()` is hex-only, so `/p/zzprobe` cannot match a matrix or load path. The
>    backend route `/p/<tag>/<action>` still matches — verified.
> 2. **Message identity was dropped.** Stages were keyed by `flow_id` alone, so a request's
>    `enqueue_attempt` and a response's `seal_end` shared one slot and a later generation
>    overwrote an earlier one. The key is now the full
>    **`MessageKey { flow_id, direction, ordinal }` plus pass kind** (milestone vs final),
>    so a terminal pass can never stitch a non-final pass.
> 3. **Core re-matched the request path on every commit**, but a *response* row has no
>    `http.path` at all (`full.rs:751` is `ClientToServer`-only), so responses were never
>    traced. Core now **persists the request→flow pin** and traces every later commit for
>    that flow. A response committed *before* its request is unidentifiable and is
>    explicitly **not claimed** as captured.
>
> **Revision 6 — the review approved the build but caught that the "per-key" reduction was
> not per-key.** The code reduced across **all** keys and then marked **one** entry, so a
> single highest-revision row could suppress every other measured message. That matters at
> the gate: two probe attempts can coalesce into one Core batch, a request and its response
> are both terminal rows, and their revisions differ. The loop is now **grouped per
> `MessageKey`**, each group reduced to its own highest `(revision, terminal)`, and **every**
> retained pinned key marked with the same accepted-row Begin/End/Index facts. Bounds are
> unchanged: the group set is at most `MAX_FLOWS × MAX_MESSAGES`, the batch is already capped
> at 256 events, tracing still returns before allocating when disabled, overflow is counted
> and never evicts, and no callback runs under the lock.
>
> **Revision 5 — the final review found two Core defects and one reporting defect.**
>
> 1. **`.find` traced the wrong row.** `mark_rows` took the *first* matching row, so in a
>    merged batch (`request`, non-final response at rev 1, unrelated, terminal response at
>    rev 2) it recorded rev 1 and then rejected the terminal call as superseded. It is now
>    a **reduce per full `MessageKey`, keeping the highest `(revision, terminal)`**.
> 2. **Begin came from prepared rows, End/Index from accepted rows.** A revision reset
>    could therefore discard the Begin timestamp entirely. The batch start is now captured
>    **before the transaction** (no identity needed), and Begin/End/Index are attached
>    **post-hoc to the rows that actually published** — a real timestamp associated with
>    the applied row, not a clock invented at the end. `IndexReady` is recorded only for
>    rows that reached the fan-out, never for a rejected or duplicate candidate.
> 3. **The "combined" hash was unreproducible.** Replaced with
>    `scripts/source-manifest.py`, an explicit and checkable recipe.
>
> **r8 was not built.** Source is frozen for review of revision 5.
>
> **Revision 4 — the r8 review left one must-fix in Core** (`multi-backend-r8-review.md`),
> confirmed in source and fixed: Core's `Slot`/`Entry` still carried **flow identity only**
> (`Entry { stage, offset_us, events }`), so a response overwrote a request in the same slot,
> and nothing distinguished a 32 KiB non-final milestone from the terminal commit of the same
> message. Core is now keyed by `(flow_id, direction, ordinal)` with `MAX_FLOWS = 8`,
> `MAX_MESSAGES = 4`, and every entry carries `generation`, `revision` and `terminal`.
> **r8 was not built.** Source is frozen for review of revision 4.

This artifact exists because the r6 run could not say *where* 52.971 s went, and the
global counters could not answer it:

- `capture_worker_queue_depth` read **0** at end of run, which does not prove there was no
  queue pressure *during* the probe;
- `capture_reparse_lag` is a **cumulative count of refused non-final jobs**, not a depth or
  a wait time;
- `telemetry_dropped` is best-effort **broadcast** loss; capture is excluded from that stream;
- no stage timings existed at all, and the probe record kept only a client port for the
  failed attempt.

## 1. What the r6 extract did establish (kept as fact)

| Fact | Value |
|---|---|
| Attempt 1 | metadata flow lookup timed out at the 8 s budget, client port 34434 |
| Attempt 2 | flow indexed, then publish took **52.971 s** (clock starts at `visible_traffic.py:587-589`) |
| Identifiers retained | **none** — no flow id, message id, revision or sequence for attempt 2 |
| Counters | only end-of-run samples, not a series |

So both the metadata lookup **and** the terminal publication need to be measured; neither
can be reconstructed after the fact. That is what r7 adds.

## 2. Identity: the probe is pinned before it can complete

The tracer no longer filters on an id that does not exist yet. The HTTP framer already hands
the parsed start line to `BoundarySink::message_started` at **request header completion** —
before the message completes, and long before the final job is enqueued. The relay matches
the request path there and **pins** that `flow_id` to a slot:

```rust
// relay.rs, message_started
ProbeTrace::global().pin(&self.flow_id, start.target.as_deref());
```

So the exact flow is known *before* `enqueue_attempt`, which is what makes the enqueue stage
capturable at all. Every later stage is recorded against that pinned flow.

Core selects the probe row out of a batch by the same signal — the projected row's
`fields["http.path"]["value"]` — and takes **that row's** `flow_id`. It never falls back to
"the first non-empty flow id", so a probe sharing a batch with other flows is still traced.

## 3. Proxy-side stages (`inspection/capture/probe_trace.rs`)

Off unless `HYDRA_CAPTURE_PROBE_PATH` is set (read once via `OnceLock`; the hot path is one
atomic load and a branch).

| Bound | Value |
| --- | --- |
| Pinned flows | `MAX_FLOWS = 8` |
| Messages per flow | `MAX_MESSAGES = 4` (request + response + two spare ordinals) |
| Passes per message | 2 (milestone, final) |

Exhausting either bound increments `overflowed` and **never evicts a probe already being
traced** — the flush line reports the count. Each `(flow, direction, ordinal, pass)` has one
entry per stage, so a probe's nine stages survive any volume of unrelated traffic. An entry
is a stage tag plus integers; the identity lives in the slot table, never in the record.

| Stage | Point |
|---|---|
| `enqueue_attempt` | relay submits the final job |
| `enqueued` | queue accepted it, with **finals still queued** at that instant |
| `dequeue_start` | a worker took it, with **finals still queued** and the worker ordinal |
| `seal_begin` / `seal_end` | `seal_durable` fence round-trip |
| `checkpoint_begin` / `checkpoint_end` | `record_final_checkpoint` round-trip |
| `parse_end` | full-prefix parse finished |
| `publish` | event handed to the publisher |

`queue.queued_finals()` was added so terminal pressure is measured directly. The end-of-run
total depth was the wrong gauge for this question.

Timeline is emitted once at shutdown as one `tracing::info!` line, only if something
matching the prefix was recorded. Nothing per packet, no endpoint.

## 4. Core-side stages (`modules/traffic/ingest/probe_trace.rs`)

A process-wide `OnceLock` singleton: **one clock epoch for the whole run**, one flush at
shutdown (`app.rs`, after the serve loop), and a cached `enabled` flag so nothing is
constructed, read from the environment or allocated per commit when tracing is off.

**Pin persistence.** A request row carries `http.path` and pins its `flow_id`. Response rows
carry no path, so they are traced only because the pin is remembered across commits. Two
cases are stated rather than papered over:

- a response committed **before** its request is projected cannot be identified at all, so
  it is not traced and not claimed;
- if every pin slot is taken, the commit is counted in `unmatched` rather than evicting a
  probe already being traced.

| Stage | Point |
|---|---|
| `core_commit_begin` | durable batch about to commit |
| `core_commit_end` | SQLite transaction returned (rows durable, before ACK) |
| `core_index_ready` | projected row handed to the live fan-out |

**Selecting the row.** The tracer groups candidates **per `MessageKey`**, reduces each group
to its own highest `(revision, terminal)`, and marks **every** retained pinned key — not one
row for the whole batch. Both failure modes are proven by tests:

| RED without the fix | Test |
| --- | --- |
| `mark_rows(&[request, response rev1 nonfinal, unrelated, response rev2 terminal])` rejects the terminal call | `a_merged_batch_traces_the_highest_revision_row_per_message` |
| a global reduce drops the second pinned flow entirely | `two_pinned_flows_in_one_batch_both_keep_full_timelines` |
| a global reduce drops the request when the response ranks higher | `a_request_and_its_response_are_both_retained_in_one_batch` |

**Begin/End/Index attribution.** The batch start is captured before the transaction and,
after the commit, `Begin`/`End`/`IndexReady` are written against the **accepted rows** with
that start. So a Begin survives a revision reset, and it belongs to the row that published.
`IndexReady` is only ever called with accepted rows.

Core keys a slot by the **full message** `(flow_id, direction, ordinal)` — the projected row
already carries `direction`, `ordinal`, `revision`, `generation`, `terminal` and
`parse_state` (`projection.rs:137-148`). Every entry prints
`stage@offset+genG revR tT [nN]`, so a harness `row_revision` can be matched to the exact
commit.

**A later revision of the same message is a new observation.** The same 32 KiB prefix can be
committed as a non-final milestone at `revision 1` and then terminally at `revision 2`; when
the revision changes, the previous stages for that message are cleared. A milestone's
`core_commit_end` is therefore never presented as the terminal row's commit — verified by a
test that fails if the guard is removed:

```
first unguarded run: flow=flow-1 dir=1 ord=1: core_commit_begin@…gen1024rev1t0,
                     core_commit_end@…gen32768rev1t0, core_index_ready@…gen32768rev2t1
```

That line is exactly the false stitch the review warned about; with the guard, the terminal
timeline starts at its own revision.

**What this does not claim.** A first 32 KiB non-final commit is *not* evidence that the
terminal row is available. The trace labels each commit; the harness decides which revision
it needs.

`core_index_ready` is the fan-out send, not an HTTP-visibility claim; Core does not measure
the HTTP GET, which stays in the harness.

## 5. Missing stage — stated, not glossed

The Proxy timeline stops at `publish` = **spool admission**. The spool writer's durable
sequence assignment and its fsync are **not** traced, and neither is the spool→Core hop. A
report must keep that limitation explicit and must not claim end-to-end publish coverage.

## 4. Harness changes (`tests/performance/visible_traffic.py`)

The probe now records, per attempt, a stable record rather than a bare port:

`attempt`, `tag`, `client_port`, `t_sent`, `flow_id`, `t_flow_found`, `metadata_seconds`,
`t_row_found`, `row_message_id`, `row_revision`, `row_generation`,
`row_capture_sequence`, `publish_seconds`, `error`

`t_sent` is taken immediately before the exchange; every later stamp is `time.monotonic()`
in the same process, so `metadata_seconds` and `publish_seconds` are comparable within the
run. The full list is exported as `probe_attempts_detail`.

No assertion, budget or gate value was changed. `PROBE_LATENCY_LIMIT_SECONDS` stays 15 s,
`PROBE_LATENCY_CEILING_SECONDS` stays 60 s, `PROBE_WAIT_BUDGET_SECONDS` stays 90 s.

## 6. Clock mapping — stated, not assumed

`Instant` is `CLOCK_MONOTONIC`, which is system-wide on Linux, so Proxy and Core on the
same VM share a time base. What `std` does not expose is the boot-relative value, so each
process records offsets **from its own start**. Correlating Proxy and Core therefore
depends on the wall clock not stepping during the run.

The dominant signal — the per-process decomposition, e.g. `dequeue_start − enqueued` — needs
no cross-process mapping at all. Treat cross-process absolute alignment as approximate.

## 7. What this revision does NOT do

- **No fix.** No worker count, queue size, `gate_ms` or budget change. No fence
  prioritisation, no seal/checkpoint folding. Those are candidates in
  `multi-backend-publication-review.md`, to be chosen only after this trace names the stage.
- **No parse or durability change.** Full byte-0 prefix, mandatory EOF, the `<3n` reparse
  budget, per-message durability fences and byte integrity are all untouched. The trace
  only observes.
- **Does not claim the reviewer's H1.** "Probe created after burst queues behind ~4 000
  finals; 25 ms × 4 000 ≈ 52 s" is arithmetic consistent with the observation, **not** a
  measured cause. `queued_finals` at enqueue/dequeue is what will confirm or refute it.

## 8. Verification

`cargo fmt --check`, `cargo check --workspace --all-targets`, `cargo clippy
--workspace --all-targets -- -D warnings`, `scripts/check-contracts.sh`, architecture check
and frontend generation: all clean. `tests/performance/visible_traffic.py` compiles.

Rust tests: **941** = 939 + 2. Core gained two tests this round:
`two_pinned_flows_in_one_batch_both_keep_full_timelines` and
`a_request_and_its_response_are_both_retained_in_one_batch`. Proxy is unchanged at 10 tracer
tests, Core at 17. The identity regressions required
by the r8 review:

| Test | Asserts |
| --- | --- |
| `a_matrix_path_is_not_the_probe_path` | `/p/zzprobe` does not pin a matrix path |
| `request_and_response_keep_separate_timelines` | dir 1 / dir 2 never share a line |
| `a_final_pass_never_stitches_a_milestone_pass` | milestone and final stay separate |
| `two_ordinals_on_one_flow_are_distinct` | ord 1 and ord 2 are distinct |
| `a_probe_keeps_every_stage_under_four_thousand_unrelated_finals` | no eviction |
| `slot_exhaustion_is_counted_and_never_evicts_a_pinned_probe` | overflow counter, survivor kept |
| `message_exhaustion_is_bounded_without_losing_the_first_messages` | bounded, first kept |
| `a_response_committed_in_a_later_batch_is_traced_via_the_persisted_pin` | Core pin persists |
| `a_response_committed_before_its_request_is_not_claimed_as_captured` | honest non-capture |
| `an_unrelated_response_is_never_traced` | no cross-attribution |
| `a_probe_that_is_not_the_first_flow_in_a_batch_is_still_traced` | batch search, not front |
| `one_clock_spans_two_commits` / `the_offset_epoch_is_not_reset_between_batches` | one epoch |
| `request_and_response_have_separate_core_timelines` | Core dir 1 / dir 2 never share a line |
| `two_ordinals_are_distinct_in_core` | Core ord 1 and ord 2 are distinct |
| `a_later_terminal_revision_does_not_stitch_the_milestone` | term commit not stitched to milestone |
| `the_generation_and_revision_are_printed_for_harness_matching` | `gen`/`rev`/`t`/`n` printed |
| `slots_are_bounded_and_never_steal_a_traced_probe` | Core overflow counter, survivor kept |
| `messages_per_flow_are_bounded` | Core message bound |
| `flush_is_idempotent` / `entries_stay_fixed_size_and_own_nothing` | bounded, no ownership |

## 9. How to use it on the next run

```bash
export HYDRA_CAPTURE_PROBE_PATH=/p/zzprobe   # probe-only; printed as probe_path_prefix
# same one-level gate, unchanged assertions
python3 tests/e2e/visible_traffic.py --no-concurrency-sweep --concurrency 1 --duration 60
```

Then read: the harness `probe_attempts_detail` for lookup vs publish split, and the two
`capture probe trace` / `core ingest probe trace` lines for the stage timeline. A large
`dequeue_start − enqueued` confirms queue position (H1); a large `seal_end − seal_begin` or
`checkpoint_end − checkpoint_begin` points at fence IO instead.

## 10. Review request — source frozen, NOT built

The revision-2 source is frozen for review. **No r8 artifact was built**, per instruction to
verify the identity/lifetime design before paying for a build.

| Item | Value |
| --- | --- |
| **Canonical source manifest** | `6d1d5c7f730b7cc5db587c597916fa7f4403f10cdc3e353e72786e5ae9b2a49d` (547 source inputs) |

> **The earlier "combined" hash was not reproducible and is withdrawn.** It hashed a
> tracked diff plus a status-derived untracked list, which depends on ordering and on
> whether files were tracked — the reviewer could not reproduce it. It is replaced by an
> explicit recipe:
>
> **`python3 scripts/source-manifest.py`** — and `python3 scripts/source-manifest.py --check <hash>`
> to verify. Determinism is defined in that file: paths POSIX-relative to the repo root and
> sorted by byte order; `sha256` over raw bytes; the hash covers
> `json.dumps({"schema":1,"files":[...]}, sort_keys=True, separators=(",",":"))` in UTF-8 —
> no timestamps, host paths or environment. It excludes `docs/`, `scratch/`,
> `.VSCodeCounter/`, `ad-test/`, `target/` and plugin build output, and it **does** cover
> both new `probe_trace.rs` files (verified by name in the manifest).
| Product diff (revision 2) | `e6b27121d8e88d93d0d43ecb8891ab19587faeea1549b6a7d4f9b53137601977` |
| r7 product diff | `b81a16b415e09ce4194c454a307b22fb55cf0f8784f60f138bce839f95d97f59` |
| New files | `inspection/capture/probe_trace.rs` (rewritten), `modules/traffic/ingest/probe_trace.rs` (rewritten) |
| Touched | `relay.rs` (pin), `workers/mod.rs` (mark/flush), `ingest/mod.rs` (`probe_row`), `repository.rs` (singleton + row select), `app.rs` (shutdown flush) |

### Blocker-by-blocker resolution (r8 review)

| Review blocker | Resolution |
| --- | --- |
| r8-B1 `/p/` too broad, round-robin steals a slot | Probe-only tag `zzprobe`+hex generated at `visible_traffic.py:573`; `/p/zzprobe` cannot match hex-only matrix tags. Overflow is counted, never evicts. |
| r8-B2 message identity dropped | Key is `MessageKey{flow,direction,ordinal}` × pass kind; request and response, ord 1 and ord 2, milestone and final are all separate timelines. |
| r8-B3 Core re-matched request path only | Request pins the flow; the pin persists so response commits are traced. Response-before-request is explicitly not claimed. |
| r8-B4 Core identity still flow-only | Keyed by `(flow, direction, ordinal)` × revision; entry prints gen/rev/terminal; a new revision clears the previous stages so a milestone cannot be stitched to the terminal commit. |

### Regression tests added (6)

1. `a_tag_alone_does_not_pin_anything` — the old prefix-on-id behaviour records nothing.
2. `a_probe_that_is_not_the_first_flow_in_a_batch_is_still_traced` — shared-batch selection.
3. `a_pinned_probe_retains_every_stage_under_four_thousand_unrelated_finals` (Proxy).
4. `a_probe_retains_its_stages_across_many_unrelated_batches` (Core).
5. `one_clock_spans_two_commits` + `the_offset_epoch_is_not_reset_between_batches`.
6. `flush_is_idempotent_for_a_repeated_shutdown_path`, plus `the_slot_table_is_bounded`.

### Disabled-path cost

Core: `OnceLock` load + `is_some` + `Vec::new()` (no allocation). Proxy: one cached-flag
branch per mark; `queued_finals()` is computed **only** when tracing, so the disabled submit
path does no queue scan.

### Still open

- Proxy timeline ends at spool **admission**; writer seq/fsync and the spool→Core hop are
  untraced (§5).
- `flush` runs on graceful shutdown; **SIGKILL loses it**, documented not worked around.
