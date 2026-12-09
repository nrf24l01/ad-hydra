# r10 publication-trace review — where the 35 s is, and is not

Date: 2026-12-02. Source + retained private evidence only. No Hydra run, build, test,
Cargo, SSH, product edit or new instrumentation. Gate 3 remains **NOT PASSED**.

Evidence: `docs/multi-backend-team1-r10-trace.md`, `/tmp/opencode/hydra-team1-r10-evidence`
(`evidence.tar` 99e986b8…, 30 files), raw `process.log` 01835983…, report 26cca760….

## 1. Corrected stage placements (source-verified)

| Stage | Site | Truth |
|---|---|---|
| `Stage::Publish` | `workers/mod.rs:1304–1312` | **entry** marker, before `publish()` at `:1313` |
| serial lock / index reserve | `:1502–1525` | after the marker |
| `CheckpointBegin` | `:1593` | after reserve; before the blocking store call |
| `record_final_checkpoint` | `:1601–1606` → `store/mod.rs:1403–1435` | enqueues store job and **waits**; failure → `Incomplete`, still publishes |
| `CheckpointEnd` | `:1607–1614` | after the wait returns |
| `publisher.publish` | `:1645` | after checkpoint; `catch_unwind` |
| `Telemetry::capture` → `spool.try_admit` | `telemetry/mod.rs:451–497` | non-blocking; admission is untraced |

The r8/r9 label “reached spool admission ~25 ms” is **withdrawn**: the marker is
publish-*entry*. `checkpoint_*` exists only in the `checkpoint == None && terminal &&
Final` branch; `Some(checkpoint)` skips it without a store write, so absence is not
zero I/O. In r10 all four final passes carried both markers and `overflowed=0`.

## 2. Raw r10 facts (attempt 2 response, gen 32768, rev 1)

Offsets from its own `enqueue_attempt`: dequeue 967 µs, seal_end 22 984 µs, parse_end
23 155 µs, publish-entry 23 156 µs, checkpoint_begin 23 171 µs, checkpoint_end
26 692 µs. Serial/index 15 µs; blocking checkpoint 3 521 µs; admission is after.

Using the verified Proxy-Instant→Python-monotonic offset `540 734.057392 s`:

| Event | After send |
|---|---:|
| send (`t_sent`) | 0 |
| publish-entry | +25.9 ms |
| checkpoint_end | +29.4 ms |
| flow-listing found | +2.104 s |
| terminal row found | +37.294 s |

Core batch `n74`: Begin→End 95.466 ms, End→IndexReady 2.679 ms. `CommitBegin` is seeded
from `batch_start_us`, taken **after** the `prepare()` loop (`repository.rs:1600–1625`);
`prepare()` runs `projection::project_capture` + `refit` (`ingest/mod.rs:86–105`).
`IndexReady` is the fan-out enqueue (`:1709`), not the SQLite commit; durable visibility
is `CommitEnd` (`tx.commit`, `:1674`). Core's trace origin bounds `CommitBegin` to
`15:46:28.5–30.0Z`, so **checkpoint_end → CommitBegin ≈ 35.7–37.2 s**. `n74` proves Core
can coalesce 74 events; 95.466 ms is 1.29 ms/event in SQL, so SQL-per-event is not the
default suspect until `prepare`/queue is measured.

## 3. Harness accounting defect (confirmed; raw counters preserved)

Order in `run_mixed`: `before = fixture.status()` (`:1093`) → `mixed_segment(...)`
(`:1104`) → `fixture.sample("mixed:after")` / `status()` (`:1117–1118`) → coverage
(`:1119`). But `mixed_segment` runs the probe **after** the load threads stop
(`:524–529`, then probe at `:571+`), and the probe includes the 8 s attempt-1 timeout,
2.104 s attempt-2 metadata and 35.19 s row wait. So `status_after` is sampled after the
drain, not at load end.

`retention_depth` (`:1072–1077`) computes `rate = durable_delta / seconds`, where
`seconds` is only the 60.37 s load window; `drops` deltas use the same before/after pair.
Reported `messages_per_second = 258.79` is exactly `(15655 − 32) / 60.37`.

The real status window is ≈ **106.4–107.4 s** (load start to ≤0.99 s after `t_row_found`;
status calls are not timestamped). Over that window the durable rate is ≈ **145.5–146.8
events/s**, and `5851` retained messages cover ≈ **39.9 s**, not 22.609 s. The reported
258.79 is total durable delta over the 60.37 s load window, not commit throughput over the
actual interval; with no capture-drop counter it cannot be read as a sustained rate.
Consequently any earlier “Core keeps up 97.6 %” or “1.4 s backlog” inference built on this
ratio is **withdrawn**; the raw deltas (15623 durable, 25212 `events_received`, 5851
retained, seq 15655) and the 35.19 s failure stand. Informational report bug only; no
assertion or budget changes.

## 4. Untraced hops between checkpoint_end and CommitBegin

In order: `publisher.publish`/`try_admit` → spool admission queue → writer dequeue,
sequence assignment, `sync_data`, `save_state` (`capture_spool/writer.rs:214–330`,
`~988–1007`) → gRPC `stream_telemetry`/`tail` delivery (`grpc/telemetry.rs:240–320`) →
Core reader queue (`proxy_client/capture.rs:262–310`) → `drain_ready`/`apply` → `prepare`
before `batch_start_us` → traced commit. Only the last two are bracketed today.
`reparse_lag=443` is refused non-final jobs, `telemetry_dropped=38052` is the live
broadcast, and `worker_queue_depth=0` is an end gauge; none measures this backlog.

## 5. Smallest measurement that separates the remaining hops

Reuse the existing opt-in ProbeTrace (no behaviour change):
1. Proxy `AdmitOk/AdmitDrop` immediately after `publisher.publish` returns in
   `publish_event` (`workers/mod.rs:1645`).
2. Proxy `SpoolAssigned` at the `seq = self.next_seq` assignment and `SpoolDurable`
   after `sync_data`/state persist in `capture_spool/writer.rs`, matched to the pinned
   flow; this splits queue wait from fsync.
3. Core `BatchRecv` at `commit_durable` entry (before the `prepare` loop) and
   `PrepareDone` at `batch_start_us` (`repository.rs:1600–1625`); `CommitBegin` then
   means prepare-done, not receive.

Harness: record monotonic `t_before_status`/`t_after_status` and compute retention over
that interval (or sample `spool_durable_sequence` at load end). Two fields, no feature.

No performance knob, fence, priority or queue change is justified until those five
markers locate the hop. Gate 3 has no new passing claim; M2–M7 stay blocked.
