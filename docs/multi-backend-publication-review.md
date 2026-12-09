# Capture-publish latency 52.971 s — static source review

**Facts (from `docs/multi-backend-team1-r6-f1.md`, workers=1):** only `median capture publish latency
52.971s > 15.0s`. Integrity byte-exact, matrix 15/15, 0 client errors, 0 flows without rows, 0 evictions,
RSS 102 MiB. Burst: 331 ev/s durable, 323 ev/s ACK, end backlog 459 (~1.4 s).
**The spool→Core leg is healthy. The delay is upstream of spool admission.**

Source only; no build/runtime/SSH/edits.

**Snapshot note.** The capture tree is being edited while this pass ran (`workers/mod.rs`,
`append.rs`, `store/mod.rs`, `queue.rs` are modified, and a new untracked
`inspection/capture/probe_trace.rs` exists). Line numbers below are from this snapshot —
`workers/mod.rs 5035b9e3`, `append.rs 92406a83`, `store/mod.rs 3fc66687`, `queue.rs bff9284c`.
`probe_trace.rs` is **not** reviewed here: it is in-progress owner work.

## Proven source facts

1. **One store IO thread.** `append::spawn` is called once (`store/mod.rs:738`) and runs every
   `Chunk/Spill/Seal/SealDurable/Checkpoint/Meta/Cleanup` in one FIFO loop (`append.rs:439-470`).
2. **Two reparse workers** (`config.workers = 2`, `config/mod.rs:82`; clamp 1..4
   `workers/mod.rs:438`).
3. **A terminal publish blocks a reparse worker twice, on that single thread.**
   - `process_final` → `store.seal_durable` (`workers/mod.rs:1139`) → `enqueue(Job::SealDurable)` then
     `waiter.wait()` (`store/mod.rs:1322-1327`).
   - `publish_event` → `store.record_final_checkpoint` (`workers/mod.rs:1526`) → `enqueue(Job::Checkpoint)`
     then `waiter.wait()` (`store/mod.rs:1427-1434`).
   - `SealWaiter::wait` is a `Condvar` park (`append.rs:364-372`) — a **blocking** wait, not async.
4. **Those waits carry multiple fsyncs each:** spill (`append.rs:788,811`), seal (`:656-657,712`),
   checkpoint `persist_meta` (rename + `fsync_dir`). Chunks only fsync every 4 MiB
   (`SYNC_INTERVAL_BYTES`, `store/mod.rs:57`), so data is cheap and finals are expensive.
5. **Seal/Checkpoint share the data queue, not a priority lane.** Only `Job::Cleanup` gets the control
   lane (`append.rs:210-218`); everything else, including both fence jobs, queues per-flow with the chunks
   and is served round-robin (`append.rs:264-300`).
6. **Finals are prioritised over milestones but strictly FIFO among themselves**
   (`queue.rs:238-244`: `position(|job| job.is_final())`).

## Ranked hypotheses

**H1 (primary, fence-bound worker pool → FIFO backlog).** Terminal throughput ≈ `2 / (T_seal + T_ckpt)`.
4 299 messages were finalised in the 60 s burst ⇒ ~72 terminals/s needed. At ~25 ms of combined fence
round-trip that ceiling is ~80/s — saturation with no drain headroom. Because finals are FIFO, the probe's
final (created *after* the burst) queues behind the whole remaining backlog.
**Arithmetic check:** backlog drain 52.971 s × ~80/s ≈ 4 200 ≈ the observed 4 299 messages. The measured
latency is therefore **queue-drain position, not the probe's own cost.**

**H2 (contributing, HOL inside the flow queue).** A message's seal sits behind its *own* pending chunks
(round-robin is per flow). Cheap for a 32 KiB probe, material for large messages — it inflates `T_seal`
for the messages ahead of the probe, amplifying H1.

**H3 (measurement, not the cause).** The clock starts after flow indexing and stops before `read_body`
(`visible_traffic.py:588-613`), so body fetch and metadata lookup are excluded. Polling granularity is
50 ms — irrelevant at 53 s. The value is a real end-to-end wait.

**H4 (correctness risk, not the latency).** The terminal latch is one-shot: `reserve` returns `Stale` for
`terminal && entry.terminal && checkpoint_revision.is_none()` (`workers/mod.rs:1828-1830`). Under fence
error pressure a premature `Incomplete`/`store_tail_lost` publish (`workers/mod.rs:1118,1123-1133`)
permanently blocks the true `Final`. Worth asserting separately; it did **not** cause this failure.

**Not supported:** queue-full admission (`worker_queue_depth 0`, 0 flows without rows, 0 evictions);
Core-side or HTTP-lookup delay (spool backlog 459 ≈ 1.4 s); `reparse_lag 811` (cumulative *non-final*
refusals — a pressure indicator, **not** proof of terminal starvation).

## Required measurement (bounded, opt-in, per terminal message)

One instrumented run, monotonic timestamps, counters only (no payloads):

| Stamp | Point |
|---|---|
| `T_done` | relay observes completion (`observe_final` entry) |
| `T_enq` | final job accepted by `submit_shared` (record `SubmitOutcome`) |
| `T_pop` | `pop_eligible` returns it (also record queue depth + **finals ahead**) |
| `T_seal_a/b` | `seal_durable` enqueue → waiter returns |
| `T_ckpt_a/b` | `record_final_checkpoint` enqueue → waiter returns |
| `T_pub` | `publish_event` → spool `try_admit` + `AdmissionOutcome` |
| `T_seq` | spool writer assigns the durable sequence |
| `T_commit` | Core `commit_durable` returns |
| `T_http` | first HTTP GET returning the terminal row |

`T_http − T_done` decomposes the 52.971 s into handoff / worker-availability / fence-IO / publish /
spool→Core / visibility. H1 predicts `T_pop − T_enq` dominates and `finals ahead ≈ 4 000`.

## Bounded fixes (if H1 is confirmed) — no durability weakening

- **Fold the checkpoint into the seal** so a terminal costs **one** blocking round-trip, not two
  (`workers/mod.rs:1139` + `:1526`).
- **Give `SealDurable`/`Checkpoint` a priority lane** like `Cleanup` (`append.rs:210`), so fences are not
  queued behind data chunks.
- **Stop parking parse workers on fences**: hand the terminal publish to a small dedicated fence task, so
  worker concurrency tracks parsing, not fsync latency.

**Do not** raise `workers`, `jobs`, `gate_ms` or the 15 s budget as the first move: workers would only
multiply parked threads, `jobs` changes admission, and the budget hides the number. Preserve the full
byte-0 prefix, the `<3n` reparse budget, native SDK semantics, mandatory EOF, and raw capture as the
primary observational record.

## Status

Gate 3 remains **NOT PASSED**. r6 claims stay closed (artifact/behaviour verified previously). This
document adds no code change: the next step is the instrumented run above, then the owner's fix.
