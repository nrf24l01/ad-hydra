# r11 follow-up — Core consumer throughput: corrected evidence, hypotheses, measurement plan

Date: 2026-12-03 (second pass). **Analysis only.** No product edit, no build, no
Cargo change, no Hydra process, no fixture, no SSH, no commit. Source frozen at
`5bb4428bcb70b9c6dceecd678f8311bb07fb3c15be1a7fbf7245987cf95cc68b` (549 inputs;
`--check` OK); this doc is excluded from that manifest (docs are not build
inputs).

Inputs: [`multi-backend-team1-r11-trace.md`](multi-backend-team1-r11-trace.md)
(operator run), [`multi-backend-r11-consumer-review.md`](multi-backend-r11-consumer-review.md)
(source review **+ addendum**), [`multi-backend-r11-live-lane-counts.md`](multi-backend-r11-live-lane-counts.md)
(M1 read-only counts).

Gate 3 remains **NOT PASSED**; M2–M7 remain blocked. No fix, no SLO change, no
root-cause claim.

## 0. Corrections to the first pass of this document (explicit retractions)

The arithmetic in §2 was sound; several **labels and inferences were not**. They
are retired here and not silently edited away, so a reader of the earlier version
can see what changed.

| Retired claim | Why it was wrong | Correct statement |
|---|---|---|
| "~347 seq/s drain" | burst-window aggregate | whole run **134.0 ACK/s**, **138.8 durable/s**, final backlog **525** |
| "9–64 vs 128–1280 events **per commit**" | a 1 Hz delta is all commits in that second, not one commit | per-second ACK increments only; commit size **unmeasured** |
| "the 15 s bound is unreachable at 232/s" | 251/s offered, 48/s load-phase ⇒ backlog ≈1 140 at load end, which passes; active drain 340/s > 251/s | **no capacity ceiling established** |
| "channel count-full: 64 × ~50 events" | circular — 13.923 s × 232.5/s assumes what it concludes | frame size and count-vs-byte binding **unmeasured**; at 128/frame the channel was ~25/64 |
| "maximum ACK gap 1.14 s ⇒ no freeze" | 1.1379 s is the max **sample spacing inside** a flat run | 16 flat runs, longest **6.174 s** (at probe send), load has **5.044 s** |
| "H-B ≥512 live events/s" | `telemetry_dropped` 30 752 counts **dropped** broadcast events over the ~122 s fixture life | ≈**252/s drops**, not accepted volume |
| "two different limiters (two commit shapes)" | derived from the per-commit mislabel | withdrawn |

Unchanged and still valid: the phase table, the totals, the row-visibility
observation, and M1's volume finding.

## 1. Facts (corrected)

| Item | Value |
|---|---|
| Selected Core batch | **13 rows** (not 74) |
| recv → index | 13.948 s (admit→dequeue 13.923 s; prepare 1.848 ms; commit 22.030 ms; index 0.497 ms) |
| durable → recv | 25.99–26.14 s, unsubdivided |
| Backlog at probe send | 11 787 (durable 15 221, ACK floor 3 434) |
| Sampler | 104 × 1 Hz, `t` 599629.423074 → 599738.895744 = **109.4727 s**, one epoch, 0 dropped, 0 errors |
| Whole run | ACK **32 → 14 698** (Δ 14 666 = **134.0/s**); durable **32 → 15 223** (Δ 15 191 = **138.8/s**); final backlog **525** |
| ACK floor is **lagged** | the row at seq **15 223** was visible while the sampled ACK floor was **≤ 14 698** |
| `rows_seen` 30 446 | **= 2 × 15 223** — CommitEnd and IndexReady mark the same rows, so each durable record produced exactly one accepted row: no gap-skip, no duplicate-only commit |
| M1 live volume | 21 116 live landed vs 15 223 capture = **1.39 : 1** (dec02-b 1.46 : 1); `flow_opened` 5 447, `flow_closed` 5 405, `message` 10 264, `rule_hit` 0 |

## 2. What the 1 Hz series can and cannot say

Phase boundaries from the report's own fields (`t_before` + 60.416 s; row found):

| Phase | secs | durable/s | ACK/s (lagged floor) | active-second ACK/s | flat runs |
|---|---:|---:|---:|---:|---:|
| load | 59.8 | **251.1** | **48.3** | 62.1 | longest **5.044 s** |
| wait (probe in flight) | 48.4 | 3.6 | **232.5** | **340.0** | longest **6.174 s** (at send) |
| after row | 1.2 | 0 | 420.9 | — | — |

Backlog 12 299 → 11 787 → 525. Reproduction:
`/tmp/opencode/hydra-r11-series-phases.json` (archive `779aeceb…6eefd`).

**Can say:**

1. The consumer is **not wedged**: the ACK floor advanced in every phase, and the
   run ends with only 525 uncommitted.
2. The deficit is **accumulated during load**: 48.3/s against 251.1/s durable
   produced the 11.8 k backlog.
3. There are **16 flat ACK runs** totalling 45.3 s, longest 6.174 s (coinciding
   with probe send) and 5.044 s during load. A flat run is consistent with a
   stall **anywhere** in `commit → ACK → sampler`, so it does not localise the
   delay.

**Cannot say:**

* **Commit size, frame size, or queue depth.** A 1 Hz delta aggregates every
  commit in that second; the 9–64/128–1280 split in the first pass was an
  artefact of that aggregation.
* **That the queue was count-full.** 13.923 s of `admit→dequeue` at ~232/s
  implies ~3 200 queued events, but the frame size that turns events into
  batches is unmeasured; at 128/frame that is ~25 of 64 batches.
* **A capacity ceiling.** Active wait-phase seconds reach **340/s > 251/s**
  offered, so nothing here shows the consumer cannot outpace the producer.
* **Where the flat runs sit.** The ACK floor lags the committed cursor by ≥525 at
  row visibility, so ACK-derived timing is a **lower bound on progress**, not a
  measure of commit latency.

## 3. Hypotheses (source, ranked; each with a falsifiable signature)

### H-B — live-lane events are ingested one SQLite transaction each in the durable writer loop

`live_lane` forwards everything except `Payload::Capture`
(`grpc/telemetry.rs:386-470`, filter `:404-407`). Core ingests each event with
its own `traffic.ingest()` (`capture.rs:544-554`), which opens **one transaction
per call** (`repository.rs:250-296`) on the single `synchronous=FULL` connection
(`db/mod.rs:13-20`, `:39`), with per-row `resurrects`, JSON parse and
`hydra_zstd`.

**Volume is now proven**: 21 116 live rows landed against 15 223 capture rows
(1.39 : 1), so the loop performed ≥21 116 extra transactions. **Timing is not
proven.** Signature: `live_events`/`live_us` per cycle, load-phase only.

### H-A — spool delivery serialised behind append commit and ACK on one thread

`Control::Replay` (used by `tail`), `Control::Ack` and `disk.commit` are served
by one loop, control first (`capture_spool/writer.rs:980-1039`); each `tail`
decodes record-by-record (`:608-635`); each 100 ms window ends in `sync_data()`
+ `save_state()` (file + dir fsync, `format.rs:424-452`).

Signature: during load, `tail` round-trip ≫ frame production and Core idles in
`recv`. Note the 26 s hop is **not** this batch's permit wait — `note_recv`
precedes the permit and the probe's own recv→admit was 13 µs.

### H-C — per-row commit work bounds the drain rate

Per event: `resurrects` 2–3 SELECTs (`repository.rs:1698`, `:1888`, `:1902`),
`upsert_capture` reads and JSON-parses the existing row (`:1214-1221`),
`hydra_zstd` (`:1235`, `:1273`). 13 rows = 22.03 ms ≈ 1.7 ms/row, but one sample
cannot size 128-row or byte-heavy commits. Signature: `commit_us` scaling with
rows/bytes, measured per batch.

### H-D — ACK round trip awaited inline after every commit

`commit_chunk` awaits `ack.ack(...)` before the next `recv` (`capture.rs:700`);
handler ≤5 s (`grpc/control.rs:570-580`); spool ACK does `save_state` + trim on
the writer thread (`writer.rs:776`, `:806`). Signature: `ack_us` present in both
phases; caps the cycle but does not explain the load/wait difference.

### H-E — 2 vCPU saturation

Core 111 % of one core, Proxy 58.8 %, generator and relay on the same 2 vCPU; r3
already saw `futex_wait_queue` at every sample
([`multi-backend-core-hotpath-profile.md`](multi-backend-core-hotpath-profile.md)).
Signature: cost spread across all spans, tracking total CPU demand.

## 4. Already ruled out (do not spend a run)

No rate limiter/throttle in the ingest path; no ACK-side GC in Core (one
`INSERT … ON CONFLICT`, `repository.rs:1728`); retention early-returns
(138.6 MB of 256 MiB, `retention.rs:30-42`); no per-record refs in `state.json`;
the hop is a Unix domain socket (`proxy_client/mod.rs:21-31`); `drain_ready`
releases permits before `apply` (`capture.rs:437-440`).

## 5. Minimal discrimination

* **M0 (done, free)** — §2. Ends "347/s steady" and "one long stall"; does not
  split delivery from commit.
* **M1 (done, read-only)** — [`live-lane-counts`](multi-backend-r11-live-lane-counts.md).
  Confirms H-B **volume** only.
* **M2 (design only, manager-selected)** — bounded, default-OFF Core consumer
  wall-clock accounting: see
  [`multi-backend-r12-consumer-diagnostic-design.md`](multi-backend-r12-consumer-diagnostic-design.md).
* **M3 (later, only if a residual gap remains)** — 20–30 s symbolised `perf` from
  a separate `STRIP=none` build of the same frozen source, verified against the
  r11 `.text` and sampled addresses.

## 6. Fix shapes, mapped to evidence (not authorised)

H-B → coalesce live events into the capture commit or move them to their own
bounded task. H-A → give replay/tail its own read path. H-C → batch the
`resurrects` lookups, avoid the read-and-parse in `upsert_capture`. H-D →
bounded in-flight ACK of the highest committed chunk. H-E → lab bound, not a
product defect.

None may change the 8/15/60/90 s thresholds, the durability order (`Durable`
only after `sync_data` + `save_state`), or the ACK rule.

## 7. Not claimed

No cause. H-A…H-E are ranked candidates with source and volume evidence.
Gate 3 remains failed (36.488 s vs 15 s); M2–M7 blocked. The retained fixture
DB/store/keys stay remote, private (`0700`), unmodified and undeleted.
