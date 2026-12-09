# M1 artifacts r5 — independent review (F1 group commit)

**Verdict: F1 is genuinely in the tree and the production path is real. One must-fix latent hazard
(commit-size headroom), no gate blocker for the ordered shape bench.** Nothing here is runtime proof.

Static only: `git diff`, `readelf`, `sha256sum`, source reading. No Hydra/Cargo/build/SSH/edits.

## Provenance — all four claims reproduced

| Item | Value |
|---|---|
| `hydra-core` | `08fd079b…d1b0`, 22 254 576 B — matches manifest (r4 was `fca29552…`) |
| `hydra-proxy` | `55923725…8368` — **unchanged from r4**, as claimed |
| Source | `0a25394d…f948`, **277 files — reproduced from the working tree and from the tar** |
| Product diff | `504bee2d…4116` — reproduced (r4 was `a7ae3683…`) |
| ELF (both) | `DYN`, `PT_DYNAMIC` 1, `.rela.dyn` 1, `PT_INTERP` 0, `DT_NEEDED` 0 → coherent static-PIE |
| Gate-3 tar | `7c017262…`; re-extracts to the **same** `0a25394d…`; 280 files + 79 dirs, 0 escapes |
| Stamp | `519d9cbb…`; binary mtime 19:19:42Z > newest source 19:13:17Z (`capture.rs`) → guard passes |

**F1 is not the backup.** `capture.rs` is `M` vs HEAD with the coalescing code, and its mtime (19:13:17Z)
is inside the r5 window; the binary was built 6 min later. `repository.rs` is **byte-identical to HEAD**,
confirming "no new TX API".

## Implementation — production path is genuine

`Writer::run` now returns `ConsumerCounters` and calls `drain_ready` before `apply`; `CaptureConsumer::run`
awaits the writer and logs the counters. `drain_ready` uses `try_recv` (never waits), bounded by
`MAX_COALESCE_BATCHES = 64` and `MAX_EVENTS_PER_COMMIT = 256`, and holds back a non-mergeable batch in
`pending` so order is preserved. `self.counters.commits += 1` sits **after** `commit_durable` succeeds, so
failures are not counted as commits. `synchronous=FULL` untouched (`db/mod.rs:31-36`).

**Metadata the manager asked about is safe.** `EventBatch.first_sequence` and `critical` are **never read**
by this consumer (`grep`: only `proxy_epoch_id` and per-event fields appear). Eligibility derives solely
from per-event `capture_sequence`, `spool_epoch_id` and payload — so concatenating `events` cannot corrupt
an eligibility field. `batch_epoch` picks the **earliest** non-empty event epoch, and live-only events
carry an empty epoch, so a merged group always takes the earliest durable epoch: an empty first-batch
epoch cannot smuggle two epochs into one transaction — the epoch reset fires inside `apply` as before.

**Verified correct:** ACK only after the commit (`:552`), none on failure; one ACK at the highest
contiguous `through`; permits released as each batch is taken; pending batch re-processed before the next
`recv`; gap proofs applied after the contiguous drain; poison isolated per event.

## MUST-FIX (latent) — commit-size headroom is now zero

`MAX_EVENTS_PER_COMMIT = 256` equals `commit_durable`'s own cap
(`repository.rs:1558` `ensure!(batch.events.len() <= 256)`), but the vector handed to it is **not** the
merged batch alone:

```
run  = merged group events (≤256) + every contiguous event drained from ReorderWindow (held ≤ 256)
```

(`capture.rs:488` drains `window.take(through+1)` into `run`; `run` is passed whole at `:535-540`,
with no split). `ReorderWindow` holds up to `DEFAULT_MAX_EVENTS = 256` (`reorder.rs:14`).

So `run` can reach **512** and the `ensure!` fails → `apply` errors → `commit_failures += 1` →
`resync.cancel()` → stream restart. Before F1 a delivered batch was ≤128 (`max_batch_events`), so the
headroom was 128; F1 consumes all of it — **a fully packed 256-event group plus a single held event now
fails.**

Not gate-blocking: held events only appear on genuine out-of-order arrival, and the spool delivers ordered
(real loss arrives as explicit `Loss` events, which never enter `run`), so the ordered shape bench will not
hit it. It is still a real regression in margin that would present as a capture stall. **Fix: split/flush
`run` at commit time into chunks of ≤256 events** — see the bound correction below. Lowering the group
alone is *not* a general fix.

### CORRECTION (2026-12-01) — "lower the group to 192" was wrong

An earlier revision of this section recommended `MAX_EVENTS_PER_COMMIT = 192`. **That is not a general
solution and must not be implemented.** With `H` = the window's held bound, the final run is

```
|run| ≤ G + H        G = MAX_EVENTS_PER_COMMIT, H = DEFAULT_MAX_EVENTS = 256 (reorder.rs:14)
```

so requiring `G + H ≤ 256` forces `G ≤ 0` — **no positive static group size works** while the source bound
on `H` is 256. 192 + 256 = 448 still exceeds the cap. A group-only bound is therefore only sound if some
*proven* `H ≤ 64` exists; `ReorderWindow` gives 256 (`reorder.rs:14`), and I cited that same 256 above, so
the premise fails.

The finding itself is unchanged and exact: **a full 256-event group plus a single held event is already
sufficient to exceed the cap** — one held event is enough, it need not be a full window. Only two sound
remedies exist: (a) **flush/split the final `run`** into ≤256-event commits (general; independent of `G`
and `H`), or (b) cap the group against a *proven* held bound, which the source does not provide. The owner
is implementing (a) with TDD on the final-run chunks; that is the correct direction, and I will evaluate the
actual flush/split semantics — ACK after the last chunk, contiguous cursor, no cross-chunk reordering —
when r6 lands. No limit raise in any case.

## Minor

- **`pending` retains a batch after its permit is released.** `Ok(queued) => queued.batch` drops `Queued`,
  freeing `_permit`, while the batch stays in `pending`. Bounded to one batch, but the comment "the receive
  queue stays bounded exactly as before" is slightly overstated for byte accounting.
- **`counters.batches` undercounts on an error exit** — a batch held in `pending` when `run` returns is
  never counted. Counter accuracy only; `committed_events`/`commits` stay truthful.

## Six tests — real, and they cover the claims

`capture/tests.rs` 19 → **25** (+6), all through `writer.run`/`run_backlog` (production loop, not a
helper): `the_writer_commits_a_backlog_of_ready_batches_as_fewer_transactions` (40 batches → fewer
commits, every ACK ≤ durable cursor, no event dropped), `a_grouped_commit_never_spans_an_epoch_change`
(pending path exercised; 1 reset; per-epoch cursors; no cross-epoch ACK),
`a_grouped_commit_respects_the_event_bound` (300 events → ≥2 commits, non-decreasing ACKs),
`a_grouped_commit_still_records_a_definitive_gap`, `a_poison_event_inside_a_group_is_isolated_and_counted`
(1 rejected, 2 committed, cursor 3), `no_ack_is_sent_when_the_grouped_commit_fails` (`DROP TABLE
capture_ack` → 1 failure, **zero** ACKs).

**Arithmetic is right:** 122+131+230+15+333+9+71 = **911** = r4 905 + 6; the +6 shows up as
`core_lib_subset` 224→230 and `capture/tests.rs` 19→25. No F2 tests were removed.

**Coverage gap:** no test combines a full 256-event group **with** a held event, so the must-fix above is
untested — which is why it survived.

## Not claimed

Gate 3 remains **NOT PASSED**. `remote_help_smoke` and `remote_shape_bench` are **NOT RUN**; the 911-test
and clippy/contracts results are the owner's, unverified here (no logs bundled).

**Scope of the r5 run (manager decision).** The ordered shape bench on r5 is authorised for **performance
measurement only** — it is not final acceptance. The commit-size hazard above is a known, accepted latent
defect that **blocks final acceptance**, not this measurement, because an ordered spool cannot produce the
held-event state it needs. Final acceptance requires r6 with the flush/split fix and its tests.
