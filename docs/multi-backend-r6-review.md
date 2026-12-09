# M1 artifacts r6 — independent review (reorder/commit-boundary fix)

**Verdict: artifact and fix are real; claims blocker CLOSED; r6 approved as an ordered-gate / runtime
candidate.** No functional blocker, no data loss. r6 does not handle a *full* window plus a late expected
head; that residual is now correctly documented as capacity resync, and the overbroad in-code comment is
tracked for the next code change rather than edited into frozen r6.

Static only: `git diff`, `readelf`, `sha256sum`, source. No Cargo/runtime/SSH/edits.

**Scope per manager decision (2026-12-01).** This review does **not** demand arbitrary late-head capacity
bypass, a larger window, or further patches for out-of-order input beyond capacity. Explicit full-event and
byte-full capacity resync is accepted as safe and bounded, not data loss. The claims blocker closes when the
**outside-code** narrative (PERFORMANCE-FIX / provenance) is accurate and the remaining in-code comment
limitation is recorded; the comment itself is tracked for the next real code build rather than edited into
frozen r6 during a runtime run.

## Provenance — all claims reproduced

| Item | Value |
|---|---|
| `hydra-core` | `792cdb64…49c2`, 22 254 576 B — matches manifest (r5 `08fd079b…`) |
| `hydra-proxy` | `55923725…8368` — **unchanged**, as claimed |
| Source | `3e504e36…3633`, **277 files — reproduced from tree and from tar** |
| Product diff | `908c64e0…4777` — reproduced (r5 `504bee2d…`) |
| ELF (both) | `DYN`, DYNAMIC 1, INTERP 0, RELA 1, NEEDED 0 → coherent static-PIE |
| Gate-3 tar | re-extracts to the same `3e504e36…`; 0 escapes; stamp `dirty 102` |
| Preserved | r3 `1d87d339…`, r4 `fca29552…`, r5 `08fd079b…` all intact |

**914 arithmetic correct:** 122+131+**233**+15+333+9+71 = 914 = r5 911 + 3; the +3 is `core_lib_subset`
230→233 and `capture/tests.rs` 25→**28**. No existing test removed.

## What r6 actually changed (verified)

- `release_contiguous` (`capture.rs:404-412`) caps a drain at `MAX_EVENTS_PER_COMMIT` and stops at the
  cursor, so `run` never exceeds 256.
- Pre-push drain (`:475-484`): when `window.free_events() == 0`, release the contiguous head **before**
  inserting.
- Chunked commit loop (`:518-560`): `commit_chunk` per bounded `run`, each with its own `through`.
- `commit_chunk` (`:584-616`): `commits += 1` **after** a successful `commit_durable`; ACK only then;
  `drain_contiguous` and `next_expected` advance only after the commit returns.

**Partial-chunk failure is correct.** Chunk 1 (256 events) commits and ACKs; chunk 2 fails → `?`
propagates → `run()` counts `commit_failures`, `resync.cancel()`, returns. `next_expected` and the durable
cursor stay at chunk 1's `through`; no floor advances over uncommitted data; replay resumes there and
duplicate sequences are rejected. Poison/gap/epoch invariants are unchanged and still per-chunk.

## CLAIMS-ACCURACY ITEM — full window + late expected head resyncs (behaviour accepted)

The manager's boundary is real. Trace `apply(batch_of("epoch", 1, 1))` with `held = {2..=257}`
(`held.len() == 256`), `floor = 1`, `next_expected = 1`, `through = 0`:

1. `free_events() == 0` → `release_contiguous(run, through=0)` → `window.take(1)` → **None** (1 is not in
   the window) → loop breaks immediately, `run` stays empty. **Nothing is released.**
2. `window.push(1, …)` → `held.len() = 256 >= max_events = 256` (`reorder.rs:69`) → **Overflow** →
   `capture.rs:488` (Overflow branch) → resync.

So the ready head is **not** handled once the window is exactly full: `free_events() == 0` is a
*precondition* that cannot be satisfied by the very event that would relieve it. The comment at
`capture.rs:475-481` — *"A batch that supplies the expected head is processable and **must not overflow**"*
— is **false for this shape** and must be corrected.

**Why it is safe, not a data-loss bug:** the working set is genuinely 257 events in a 256-event window, so
this is documented capacity resync (`reorder.rs` "bounded memory wins over completeness"). The overflow
branch commits the contiguous prefix first, then drops only uncommitted window contents; the spool resends
from the committed cursor. Nothing durable is lost and no floor moves past uncommitted data.

**Not covered by tests:** `genuinely_out_of_order_events_still_overflow_at_the_capacity_bound`
(`tests.rs:1394`) fills to exactly 256 then pushes **258** — not the head — so the head-after-full case is
untested, which is why the inaccurate comment survived.

**Required action: (a) only** — correct the in-code comment and record the residual as capacity resync.
A transient +1 slot (option (b)) is **not** requested: capacity bypass is out of scope by manager decision,
and the bounded-loss/resync contract already covers this shape. The comment fix is deferred to the next
real code build; it must not be edited into frozen r6 while the runtime gate is running.

## Second item (same class, untested) — byte-full window ignores the pre-drain

The pre-drain gate is `free_events() == 0` only (`capture.rs:482`). `push` also enforces
`bytes + weight > max_bytes` (`reorder.rs:69`), and `free_events()` counts events only. With
`DEFAULT_MAX_BYTES = 512 KiB` (`reorder.rs:15`) and 16 KiB-preview events (~16.5 KB weight each), the
window becomes **byte-full at ~31 held events while `free_events()` is still ~225**, so the pre-drain never
fires and a ready head still overflows on the byte check.

Same accepted verdict (resync, no loss, no floor advance), but it means "ready head never overflows" is
false for large-preview shapes too. **Recorded as a documented limitation**, not a change request: the
narrative must state that the pre-drain is event-count-gated and that a byte-full window still resyncs.

## No bound weakening

The three reshaped overflow tests keep their assertions and now use genuinely non-contiguous sequences
(`400/401`, `6` after the head `3`) so they overflow *after* the prefix drains rather than trivially. The
capacity bound is still `DEFAULT_MAX_EVENTS = 256`; no test widens it and no assertion was relaxed.

## Minor (unchanged from r5)

`pending` retains a batch after its permit is released (bounded to one batch); `counters.batches`
undercounts a batch left in `pending` on an error exit. Both are accounting-only.

## Scope and status

Gate 3 remains **NOT PASSED**. The team1 ordered one-level run is authorised for **performance evidence
only**; the two capacity-resync paths do not block it (an ordered spool does not build a full out-of-order
window).

**No policy/ACK data loss found — no escalation.** The overflow path commits the contiguous prefix through
`commit_chunk` (ACK per chunk, after the FULL commit) and only then returns `ResyncRequired { committed:
next_expected - 1 }`, i.e. exactly the last durable `through`. No ACK precedes a commit, no floor advances
over uncommitted data, and `window.overflow()` drops only un-ACKed rows that the spool resends.

**Missing boundary tests — recommended, not implemented.** No test covers a full 256-event window plus the
late expected head, nor a byte-full window plus a ready head; recommended alongside the deferred comment fix,
not a gate condition.

**Owner correction status — VERIFIED, claims blocker CLOSED** (one pass, no polling):

- `f1_group_commit.r6_fix` — "releases an **already-held** contiguous prefix before inserting when the
  window event **COUNT** is at capacity … It does not accept unbounded out-of-order data."
- `f1_group_commit.r6_scope_limitations` — three entries, matching this review exactly: (1) the full-window
  late-head case still resyncs because `release_contiguous` finds nothing to take; (2) predrain is
  count-gated so a byte-full window still resyncs; (3) both are explicit reported capacity resyncs, no data
  lost, spool resends, and widening/bypass is not a requirement.
- `f1_group_commit.code_comment_inaccuracy_tracked` — the overbroad "must not overflow" comment is
  "scheduled for correction in the NEXT real code change … r6 source is frozen, so it is NOT edited now and
  r6 is NOT claimed as clean source."
- `PERFORMANCE-FIX.md` §"fix removes a needless resync **only when** the window already holds a drainable
  contiguous prefix", with a table row stating the late-head case still overflows, and the future boundary
  assertions labelled "recommended … they do not exist today and must not be counted as present."

**Unchanged, as required:** `hydra-core 792cdb64…`, `hydra-proxy 55923725…`, source `3e504e36…` (277
files, recomputed from the tree), product diff `908c64e0…`, gate-3 tar and stamp all identical. Only the two
narrative files changed.

**Verdict: claims-only blocker closed. r6 is approved as an ordered-gate / runtime candidate.** Future
boundary tests remain recommendations, not implemented and not required. No executed-runtime verdict is
given here — that is the remote team1 run's to make. Gate 3 stays NOT PASSED until it reports.
