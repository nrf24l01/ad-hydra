# r11 consumer-path review (source-only)

Date: 2026-12-03. Read-only: approved source `5bb4428b…` (`--check` OK, 549),
team1 evidence tar metadata (34 files: 20 JSON, 11 logs, 2 text, no DB/private
keys; no JWT found), pure file IO. No build, tests, Hydra, runtime or SSH. No
fix or throughput claim.

## Facts from the actual r11 evidence

* Gate: median arrival **36.488 s** vs 15 s; **1** integrity verification across
  **15** matrix cells, **0** matrix failures, **0** client errors, 7 594 requests.
* Proxy: publish entry → durable **0.127 s**; admit→assigned **0.104 s**.
  Durable → Core `core_batch_recv` is **25.99–26.14 s**, an unsubdivided hop
  (gRPC transfer vs Core reader blocked on byte permits cannot be separated).
* Selected Core batch is **n=13**, not the r10 prior of 74: recv 107.424519,
  admit 107.424532 (13 µs), dequeue 121.347804, prepare 1.848 ms, commit
  22.030 ms, index 0.497 ms. recv→index **13.948 s**, of which admit→dequeue
  is **13.923 s**. For this sample the queue wait is proven; commit is not.
* At send: durable head 15221, acked floor 3434, **11 787 durable-unacked**.
  `rows_seen=30446`; the 13-row commit is a small sample and must not be
  extrapolated to the 128-event batches the producer usually delivers.
* Sampler: 104 samples at 1 Hz, same epoch, 0 dropped, 0 errors, `incomplete`
  false, status window **109.563 s**. Ack floor advances in 128·k chunks during
  the drain and 1–384 during load; there are 28 zero-ACK samples in 16 runs
  (longest flat period **6.17 s**) and catch-up bursts up to 957/s. The 347/s
  figure is not reproducible from the series (see addendum).

## Where source says the time can hide (untraced)

1. **Per-event/per-byte commit work.** `commit_durable` runs `resurrects`
   (2–3 SELECTs/event, `repository.rs:1698,1888,1902`), `upsert_capture`
   (reads and JSON-parses the existing full row, `:1214-1221`), and
   `hydra_zstd` per stored row (`:1235,1273,1320`) inside one transaction.
   The trace brackets `CommitBegin..CommitEnd` but has no sub-spans for these
   costs, so a 13-row sample cannot size a 128-row/byte-heavy batch.
2. **ACK after commit.** `commit_chunk` awaits `ack.ack(...)` after every
   commit (`capture.rs:700`); there is no ACK marker. The proxy handler can
   wait 5 s (`grpc/control.rs:570-580`); spool `ack` runs `save_state`
   (temp write + fsync + rename + dir fsync) and `trim_acked` on the writer
   thread (`capture_spool/writer.rs:776,806`). This couples Core cadence to
   proxy disk state and is outside every current span.
3. **One proxy writer thread.** `Control::Replay` (tail), `Control::Ack` and
   `disk.commit` are all handled on the same loop (`writer.rs:980-1039`);
   control is drained before admission, so ACK/Replay can preempt new capture
   commits. Each tail decodes records one by one (`:608-635`,
   `read_record:706-735`); per-event spool capture-tail decoding therefore
   competes with commits and ACKs. The gRPC lane also backpressures on
   `send_frame` (`grpc/telemetry.rs:277,353`), so a slow Core reader stalls
   tail delivery, not the spool writer.
4. **Byte-permit wait before `recv`.** `note_recv` is recorded before
   `bytes.acquire_many_owned`; `note_admit` is after it (`capture.rs:305-321`).
   The probe's own recv→admit is 13 µs, so its permit wait is not the 13.9 s
   queue delay; the 26 s durable→recv may be the reader blocked on permits for
   *earlier* batches, or transport. `drain_ready` drops each `Queued` permit
   when it takes the batch, before `apply` (`:437-440`). Queue is 64 batches /
   8 MiB, max batch 128 (`:90-94`), so ~8192 events can wait; memory stays
   queue + one merged commit. No policy change is implied.
5. **Disk/CPU coupling.** Core uses WAL with `synchronous=FULL`, one writer
   mutex and `wal_autocheckpoint=1000` (`infrastructure/db/mod.rs:31,39`).
   Proxy `commit` also does `sync_data` + `save_state` (`writer.rs:325-340`).
   A FULL fsync/checkpoint stall inside `CommitEnd` is not separated from SQL
   and compression in the 22 ms figure.

Ruled down here: retention `enforce_bounded` early-returns under
`SERVICE_BYTES + MAX_BATCH_BYTES` (`retention.rs:30-42`); store is 138 MB /
51.65% of quota, so no eviction pass is proven. Tombstones are pruned on
insert, not per commit (`repository.rs:1992-2051`); ACK cursor is one upsert
(`:1728`); `state.json` has no per-record refs (`format.rs:424-452`). These are
not O(backlog) per batch. `commit_durable` is already `spawn_blocking` behind
one SQLite mutex (`db/mod.rs:76-95`), so a Tokio-runtime stall is not needed to
explain serialization.

## Required minimal profile (manager chooses one)

* **Next instrumentation (preferred):** add spans only for Core
  `commit_durable` (events, bytes; projection, `resurrects`, upsert/compress,
  `tx.commit`, checkpoint/fsync), ACK RPC send/handler/spool ack, proxy writer
  Replay/Ack/commit with counts/bytes and replay decode, and Core reader
  permit-acquire wait vs `stream.next()` return. Run one 60 s level.
* **Or unstripped Map/perf** on team1 for the same window, if a code change is
  not wanted before the next run.
* Report p50/p95/max commit ms per batch, ms/event and ms/MB, queue depth,
  permit wait, ACK RTT and tail decode. Do **not** increase queues/workers,
  change priority or relax the 15 s SLO to make the number pass.

Gate 3 remains failed; M2–M7 remain blocked. A fix requires the profile above,
not arithmetic from the 13-row sample. Any next run remains team1-only.

## Addendum — reconciliation with the owner's phase table (2026-12-03)

Re-derived from the 104 samples. The owner's table reproduces **exactly** under
its stated rule (both endpoints before `load_end`): load 57/59.807 s, ACK 2 890
(48.3/s), durable 15 019 (251.1/s); wait 45/48.45 s, ACK 11 264 (232.5/s);
after 1/1.217 s. Totals reconcile: 2 890+11 264+512 = 14 666 = 14 698−32;
15 019+172 = 15 191 = 15 223−32; 15 191−14 666 = 525 = final backlog;
whole-run ACK 134.0/s. Labels to correct (arithmetic is sound):

* **per commit → per second.** A 1 Hz delta is all commits in that second, not
  a commit size. Load deltas 1–384 (arbitrary); drain deltas 128·k (128–1 280).
  "9–64 vs 128–1 280 events per commit" is unsupported.
* **ACK floor ≠ committed cursor.** The row was visible at seq 15 223 while the
  sampled ACK floor was ≤14 698 (≥525 behind); ACK deltas are a lagged proxy.
* **Longest ACK gap 6.17 s, not 1.14 s.** 28 zero samples form 16 runs; longest
  flat 599698.451→599704.625 (6.174 s, at probe send); load also has 5.044 s.
  1.1379 s is the max spacing *within* a zero interval; max spacing is 1.403 s.
* **347/s not reproducible.** Whole-run 134.0/s; send→row 10 752/40.23 = 267/s;
  wait average 232.5/s; wait active-second 342.9/s; load active 62.1/s.
* **"232.5 < 251 ⇒ 15 s unreachable" is not a bound.** 251/s is offered
  (7 594 req/60.416 s × 2 ≈ 251); the 11 787 backlog is produced by the
  load-phase 48/s. At 232/s the load-end backlog would be ≈1 140 and the probe
  would pass. 232/s is a lagged average with 14 s of stalls; active seconds
  reach 343/s > 251/s, so no ceiling is shown.
* **"64 × ~50 events" is circular.** 13.923 s × 232.5/s ≈ 3 237 events ≈ 25
  frames of 128 (or ~64 of 50). Frame size and count-vs-byte binding are
  unmeasured; at 128/frame the channel was ~25/64 full, so the wait is drain
  rate, not a full queue. The 26 s durable→recv is not this batch's permit wait
  (recv precedes the permit; its own recv→admit was 13 µs).
* **H-B "≥512 live/s" is ~2×.** `telemetry_dropped` 30 752 is live-lane
  broadcast lag over the ~122 s fixture lifetime (≈252/s), counting drops, not
  Core's accepted live ingests.

Confidence: high on totals/endpoints, zero-run statistics and `rows_seen`
30 446 = 2×15 223 (CommitEnd and IndexReady mark the same rows), proving every
durable record produced one accepted row (no gap-skip or duplicate-only
commit). Medium on the phase split (±1 interval: 47.5–48.3 / 232.5–242/s).
Low on depth, frame size, "unreachable", "two limiters". No new diagnostic
proposal; M1 queries stay with the operator. Gate 3 still failed.
