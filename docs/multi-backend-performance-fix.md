# Core capture throughput — root cause and fix (r4)

**Status:** root cause identified from the team1 profile. **r5 contains F2 and F1.** F1 is now
genuinely implemented with tests written first (§5). Gate 3 remains **NOT PASSED**; throughput and the
128-flow shape must be re-measured on team1 with r5 before any performance claim.

> **Withdrawn claim (2026-12-01, after independent review).** An earlier revision of this document
> stated that F1 (group commit) was "already implemented, tested" and that "40 single-event batches
> now cost 1 commit, 1 ACK". **That was false for r4**, which is F2-only: the F1 code was overwritten
> during symbolization work and never restored (§7). That claim stays withdrawn. F1 was then
> re-implemented from scratch in **r5** with tests written first (§5), so r5 is the first artifact that
> actually contains it.

## 1. What the profile actually showed

`perf` on r3 Core (933 samples, 0 lost, Core PID only): the hottest user-space address was
`0x1007df8`, proven to be musl's `memset` (`rep stos`) via `PERF_RECORD_MMAP2` mapping arithmetic and
a byte-identical build-id. Its callers in the profile were `do_user_addr_fault` (6.86 %),
`clear_page_orig` (3.64 %), `get_mem_cgroup_from_mm` (2.25 %) and `munmap` release (1.18 %).

That signature — `memset` writing into **freshly mapped anonymous pages**, each first touch faulting
while the kernel zeroes and memcg-charges it — is repeated large-allocation churn: allocate, fault
every page, free, return to the kernel, repeat.

**Corrections to earlier notes in this repository:** the `77 ev/s ⇒ 13 ms/fsync` arithmetic was a
hypothesis, and the "8 MiB zstd window" theory was **disproven by measurement** (§2). The GOT story in
`multi-backend-team1-m1-attempt1.md` was already retracted in the linker review.

## 2. Disproving the window theory

`hydra_zstd` runs `zstd` per stored row. Its frame declares an 8 MiB window (`window_descriptor 0x68`),
so the obvious suspect was "8 MiB allocated per record". Measured with a counting allocator over a
64 KiB record:

| window_log | allocated per encode | declared window |
| --- | --- | --- |
| 23 (8 MiB) | 32 791 B | 8 MiB |
| 21 / 18 / 17 / 16 | 32 791 B (identical) | shrinks |

zstd adapts the effective window to the data, so `window_log` is **not** the allocation driver. The
window theory is dead; shrinking it would have changed frame parameters for no gain.

## 3. What actually allocates

Same measurement, varying only content:

| Input (64 KiB) | allocations | total | largest single |
| --- | --- | --- | --- |
| highly compressible | 3 | 32 807 B | 32 768 B |
| realistic JSON record | — | 42 726 B | — |
| **incompressible** | **4** | **262 176 B** | **131 072 B** |

The largest allocation is 131 072 B — exactly twice musl's 128 KiB `mmap` threshold — and the total is
262 144 B per record. Over 200 incompressible records: **800 allocations, 52 428 800 B**.

That is the profile's churn: every such record `mmap`s, faults ~64 fresh pages (kernel zeroes each,
memcg charges each) and `munmap`s on drop.

## 4. Fix delivered in r4 — F2, reusable per-connection record encoder

`hydra_compression::RecordEncoder` holds one low-level zstd context plus a reused output buffer, and
`infrastructure/db/compression.rs` holds one per SQLite connection (interior `Mutex`, poisoned locks
recovered, `reinit` after every call so a failed record cannot leave the context mid-frame).

Measured over 200 incompressible records: **0 allocations, 0 B** (versus 800 / 52 428 800 B), with
**byte-identical output** at 100 B, 4 KiB, 32 KiB and 64 KiB — so stored data, the decoder, the
checksum and the existing "compressed at level 3" test contract are all unchanged.

Scope guard respected: `encode_at_level` (generic history, farm logs, checker history, the 8 MiB
window) is untouched. Only the 64 KiB-capped record path reuses a context, and the context is
per-connection, never a global pool.

Tests: `crates/hydra-compression/tests/record_encoder.rs` — **6 tests**: round-trips through the
existing bounded `decode()`, keeps the integrity checksum, declares a window within the documented
bound, decodes legacy per-call frames, refuses >64 KiB without wedging the context, and rejects a
corrupted frame.

An allocation-count regression test was written and **removed**: a counting global allocator needs
`unsafe`, which the workspace forbids, and a page-fault proxy does not discriminate (malloc reuses the
freed block in a tight loop). The allocation numbers above are recorded measurements, not assertions.

## 5. F1 — bounded group commit (implemented in r5)

The r3/r4 consumer committed **one transaction per delivered batch** (`Writer::run` → `apply` →
`commit_durable`), and a live spool hands over roughly one event per `tail` call. With
`synchronous=FULL` every commit is an fsync, so that writer is capped at one event per fsync.

`Writer::drain_ready` merges the batches that are **already admitted** into the first one before
`apply` runs, so `apply`'s tested semantics (epoch reset, reorder window, gap proofs, overflow/resync,
poison rejection) are unchanged.

Bounds and preserved guarantees:

| Property | Value |
| --- | --- |
| Batches per commit | ≤ 64 (`MAX_COALESCE_BATCHES`) |
| Events per commit | ≤ 256 (`MAX_EVENTS_PER_COMMIT`, matching `commit_durable`'s own cap) |
| Added latency | none — `try_recv` never waits; the first batch commits immediately |
| Queue bound | unchanged (`ConsumerConfig::queue_batches` / `queue_bytes`); a drained batch releases its byte permit exactly as before |
| Epoch changes | never coalesced — the reset keeps its own durable statement |
| ACK | one, after the single durable commit, at the last contiguous persisted sequence |
| Failed commit | no ACK, no cursor move |

Tests (written first; RED was 40 batches → 40 commits, re-verified by setting the batch bound to 1):

1. `the_writer_commits_a_backlog_of_ready_batches_as_fewer_transactions` — 40 ready single-event
   batches through the **production** `run()` loop must cost < 40 commits and commit all 40 events.
2. `a_grouped_commit_never_spans_an_epoch_change` — RED when the epoch guard is removed.
3. `a_grouped_commit_respects_the_event_bound` — 300 events split across commits, none dropped.
4. `a_grouped_commit_still_records_a_definitive_gap` — a proven gap inside a group is recorded once.
5. `a_poison_event_inside_a_group_is_isolated_and_counted` — one bad event does not lose the group.
6. `no_ack_is_sent_when_the_grouped_commit_fails` — broken commit target ⇒ zero ACKs.

To make coalescing observable at all, `ConsumerCounters` gained a `commits` field and `run()` now
returns its counters; both were previously incremented and discarded.

## 6. Verification (exact, re-measured on this tree)

| Command | Result |
| --- | --- |
| `cargo fmt --all -- --check` | clean |
| `cargo clippy --locked --workspace --all-targets -- -D warnings` | clean |
| `./scripts/check-contracts.sh` | exit 0 |
| `python3 scripts/check-architecture.py` | OK |
| `python3 scripts/generate-frontend.py --check` | OK |

Test counts (r5 tree, F2 + F1):

| Group | Passed |
| --- | --- |
| lib crates (`domain` 33, `filter-engine` 40, `rewrite` 5, `compression` 14, `wire` 30, `protocol-sdk` 0) | 122 |
| `hydra-protocol-runtime` | 131 |
| `hydra-core --lib` subset (18 filters) | 230 |
| `hydra-core --test identity` | 15 |
| `hydra-proxy --lib` subset (15 filters) | 333 |
| `hydra-proxy --test critical_spool` | 9 |
| `hydra-proxy --test capture_spool` | 71 |
| **Total** | **911** |

911 = r4's 905 + the 6 new F1 tests; 905 = r3's 899 + the 6 F2 tests. The capture module alone went
19 → 25 tests. One WebSocket test (`ws_tests::pause_stops_...`) failed once under the full parallel
traffic suite and passes 13/13 in isolation; it is timing-sensitive under load and untouched here.

## 7. Audit trail for the withdrawn claim

The F1 code did exist in this session and was overwritten; it was never in a delivered artifact.

| Time (local) | Event |
| --- | --- |
| ~17:0x | F1 (group commit) written in `capture.rs` + `capture/tests.rs`; 21 capture tests passed |
| 17:48:42.067 | `capture.rs` backed up to `/tmp/opencode/capture.rs.mine` |
| 17:48:42.068 | `capture/tests.rs` backed up to `/tmp/opencode/capture_tests.rs.mine` |
| **17:48:42.072** | both files **overwritten with the r3 versions** (to build a byte-identical unstripped binary for symbolizing `0x1007df8`), 4 ms after the backup, same command batch |
| — | **never restored**; the report then described F1 as delivered |
| 18:38:12 | r4 built — therefore F2 only |

Filesystem proof of absence in the delivered tree:

```
grep -rn "single_event_batches_are_committed_as_one_transaction" . --include=*.rs   -> no match
grep -rn "apply_group|MAX_COALESCE_BATCHES|counters.commits" apps crates            -> no match
sha256(capture.rs)        = de879a3c…  ==  git show HEAD:capture.rs        (byte-identical)
sha256(capture/tests.rs)  = 0b3c0315…  ==  git show HEAD:capture/tests.rs  (byte-identical)
```

The overwritten versions survive only as `/tmp/opencode/capture.rs.mine` (27 257 B, contains
`apply_group` ×3 and `MAX_COALESCE_BATCHES` ×2) and `/tmp/opencode/capture_tests.rs.mine` (39 426 B,
contains the test ×1). They are retained as evidence and are **not** part of r4.

Consequence: **r4's binaries are consistent with its source** (F2 only), so the source fingerprint
`7e352141…` and both binary hashes remain truthful. Only the narrative was wrong.

## 8. Artifacts (r5, F2 + F1)

| Item | Value |
| --- | --- |
| Root | `/tmp/opencode/hydra-m1-artifacts-r5` |
| `hydra-core` | `08fd079b618b445993ce31cdb32b92e4d50e55333488da2d5a4387d41ee7d1b0` (22 254 576 B) |
| `hydra-proxy` | `55923725e6a708cfd5edd64b7ce4694d65618fd38b7d56fa1fb2ee82595f8368` (12 839 616 B — unchanged from r4, since F1 is Core-only) |
| Source hash | `0a25394dfeeeca0a54b11a27d8364aeda050f93daea1d6f160ab234b5721f948`, 277 files |
| Product diff | `504bee2d…` (r4 was `a7ae3683…`, r3 `f9913f0b…`) |
| ELF | both `DYN`, `PT_DYNAMIC`, `.rela.dyn`, **no** `PT_INTERP`; coherence checker OK |
| Gate 3 bundle | `gate3-source/hydra-m1-gate3-source-r5.tar` + `hydra-build-stamp-r5.json`, round-trip verified, `preflight_would_block: false` |

r3 and r4 are retained unmodified.

## 9. Not claimed

- Gate 3 is **NOT PASSED**. No throughput, latency or ev/s number is claimed for r4.
- The profile's caller chain for `memset` was not recovered (stripped binary, no `perf` locally);
  F2 is justified by measured allocation consistent with the profile's signature, not by a proven
  call graph.
- F1 is present in r5 (§5), but its effect on team1 throughput is **unmeasured**.
- `inline_evicted` is still not exposed in `ProxyStatus`; that observability gap is a separate change.

## 10. Next (remote)

1. `--help` smoke on r5 (both binaries exit 0).
2. Shape bench: quiet drain vs API-polled at **matched backlog**, recording ev/s, fsync/s, commits,
   batches, `reparse_lag`, `store_evicted`, page faults and CPU split. The `commits` counter now makes
   the coalescing factor directly observable.
3. Re-run Gate 1–2, then Gate 3.

Counter-trace note carried into r5: `telemetry_dropped` is best-effort broadcast only (capture is
excluded from that path); `reparse_lag` is a cumulative refused-job count, not depth. Group commit
therefore does not eliminate allowed best-effort loss and does not address worker queue depth. A lost
live `FlowOpened` still leaves a client-less stub, which needs a source-aware capture metadata
strategy in M2.

## 11. Standing process constraint (added after the F1 incident)

**Never overwrite active working-tree product files to build an older or symbol binary — including my
own changes.** The F1 loss (§7) came from exactly that: two files were reverted to the r3 content so a
byte-identical unstripped binary could be built, and the revert was never undone.

Rules from here on:

1. **Old-revision and symbolization builds use an immutable copy**, never the active tree: an isolated
   `git worktree`, an extracted source archive, or a read-only copy, each with its **own**
   `CARGO_TARGET_DIR`. The generated-protobuf module lives at `<checkout>/target/generated/hydra-wire`,
   which is shared per checkout — so a separate copy/worktree also isolates that module, which is why a
   copy is required rather than just a different target directory.
2. **Before any artifact build**, review the exact source-fingerprint diff and assert that no
   backup-only change is required to produce it — i.e. the tree that is about to be built is the tree
   that is intended, not a reconstruction.
3. **Manifest notes are derived from the actual tree and actual test names**, never from memory of what
   was written earlier in a session. If a claim cannot be re-verified by a command against the current
   tree, it does not go in the manifest.
4. **Evidence is kept, not repaired in place.** The overwritten F1 copies stay at
   `/tmp/opencode/capture.rs.mine` and `/tmp/opencode/capture_tests.rs.mine` as the record of what was
   lost. They are deliberately **not** restored into r4.

r4 remains frozen as an F2-only candidate pending the remote shape bench.

## 12. r6 — reorder-window safety fix (must-fix from review)

**Defect (verified in source, not inferred).** `apply` pushed the *whole* incoming batch into the
reorder window and drained only afterwards, so occupancy peaked at `held + batch`. With 200 events
already held and a first wire batch of 128 filling the expected head, 328 slots were needed in a
256-slot window ⇒ `ReorderOutcome::Overflow` ⇒ an unnecessary resync, even though nothing was lost.
The earlier `drain_ready` budget only bounded the *merge loop*, not this peak, so it was not a fix.

**Proof it was real (RED).** `a_batch_that_fills_the_expected_gap_does_not_overflow_the_window`
fails on the old push path:

```
filling the expected gap must not force a resync:
capture reorder window overflowed; resyncing from committed sequence 56 (dropped 201)
```

and passes after the fix. Verified by re-disabling the pre-push drain.

**Fix (minimal, bounded, no cap changes).**

1. `apply` releases the **already-held contiguous prefix** *before* inserting when the window's
   event count is at capacity (`if self.window.free_events() == 0 { self.release_contiguous(..) }`).
2. A commit is capped at `MAX_EVENTS_PER_COMMIT` (256 — the existing `commit_durable` bound), so a
   long contiguous run commits as **multiple chunks**, each committed and then ACKed at its own
   cursor. A later failure can never ACK beyond the last durable chunk; replay resumes there and
   duplicates are rejected by sequence.
3. `ReorderWindow::free_events()` added so the merge budget respects the window's own capacity.

Unchanged: `DEFAULT_MAX_EVENTS` (256), the window byte budget, the 256-event commit cap, the queue
bounds, epoch/gap/poison semantics. Nothing was widened to make tests pass.

### 12.1 Exact scope of the fix (what it does *not* cover)

The fix removes a needless resync **only when the window already holds a drainable contiguous
prefix**. Two cases are deliberately still bounded resyncs, and they are correct behaviour, not
defects:

| Case | What happens | Why |
| --- | --- | --- |
| Window full with the expected head **missing** (e.g. 256 held `2..=257`, then late head `1` arrives) | `free_events() == 0` ⇒ predrain runs, but `release_contiguous` finds nothing to take (the head is not held), so the `push` still hits the count bound ⇒ `Overflow` ⇒ resync | Releasing requires an *already-held* contiguous prefix. A head that only exists in the incoming event cannot be released before it is inserted. |
| Window **byte**-full with count room (e.g. ~31 large-preview events) | Predrain is gated on the event **count** only, so it does not fire; `push` rejects on `max_bytes` ⇒ `Overflow` ⇒ resync | The byte bound is a separate budget and is not covered by the count-based predrain. |

Both are **explicit, reported capacity resyncs** — bounded memory wins, nothing is lost, and the
spool resends. Accepting unbounded out-of-order data is not a product requirement, so no attempt is
made to widen the window or bypass the caps.

**Code comment inaccuracy (tracked, not silently edited).** The comment above the predrain says a
batch that supplies the expected head "is processable and must not overflow", which is broader than
the behaviour above. It is scheduled to be corrected in the **next** real code change (M2 or a later
performance fix), not by editing frozen r6 source — editing it now would change the source hash under
a running artifact.

**Tests (9 F1/reorder tests; 3 new in r6):**

| Test | Asserts |
| --- | --- |
| `a_batch_that_fills_the_expected_gap_does_not_overflow_the_window` | 200 held out-of-order + a 128-event head fill: the already-held prefix releases, 328 events commit in chunks, 0 overflow |
| `genuinely_out_of_order_events_still_overflow_at_the_capacity_bound` | 257 undrainable events still overflow ⇒ count bound preserved |
| `a_full_group_plus_a_held_event_commits_instead_of_resyncing` | 64×4-event group + 1 held contiguous event ⇒ no overflow, cursor reaches 257 |

None of these covers the two residual cases in §12.1 (missing head at full count, byte-full), and no
test claims to.

**Recommended future regression (NOT implemented, no count claimed).** If a later change touches this
path, add coverage for: (a) late head arriving at full *event* capacity, (b) byte-capacity fill from
large-preview events with a late head, and (c) that in both cases the cursor/ACK stops at the last
durable prefix and the resync carries no false loss row. These are recommended assertions for that
change; they do not exist today and must not be counted as present.

**Test-trigger note (honest).** Three pre-existing overflow tests changed their *event shape* — not
their assertions — because a batch that fills the expected head from an **already-held contiguous
prefix** no longer overflows: `an_overflow_commits_...` now uses events `1,400,401`, and the two
stream-reset tests add event `6` after `1,2,4,5`. Every assertion in them is unchanged, and overflow
is still proven with genuinely out-of-order events.

**A test-harness mistake, recorded.** An earlier version of the full-group test used an `mpsc`
channel of capacity 8 and awaited 256 sends before starting the consumer — a deterministic deadlock
that produced a hang, not a RED. It was not a product result and is not counted as one. The shape was
also wrong: 256 single-event batches hit the 64-batch merge cap, so they never formed a 256-event
group. The current test uses 64 batches × 4 events with capacity equal to the batch count.

## 13. Verification (r6)

| Command | Result |
| --- | --- |
| `cargo fmt --all -- --check` | clean |
| `cargo clippy --locked --workspace --all-targets -- -D warnings` | clean |
| `./scripts/check-contracts.sh` | exit 0 |
| `python3 scripts/check-architecture.py` / `scripts/generate-frontend.py --check` | OK |

| Group | Passed |
| --- | --- |
| lib crates | 122 |
| protocol-runtime | 131 |
| core --lib subset | 233 |
| core identity | 15 |
| proxy --lib subset | 333 |
| critical_spool / capture_spool | 9 / 71 |
| **Total** | **914** |

914 = r5's 911 + 3 reorder-safety tests.

## 14. Artifacts (r6)

| Item | Value |
| --- | --- |
| Root | `/tmp/opencode/hydra-m1-artifacts-r6` |
| `hydra-core` | `792cdb64c354cab77004671d2f044e270308e091cbad3cd6deba31cabece49c2` (22 254 576 B) |
| `hydra-proxy` | `55923725e6a708cfd5edd64b7ce4694d65618fd38b7d56fa1fb2ee82595f8368` (unchanged — Core-only fix) |
| Source hash | `3e504e36…`, 277 files |
| Product diff | `908c64e0…` (r5 `504bee2d…`) |
| ELF | both `DYN` / `PT_DYNAMIC` / `.rela.dyn` / no `PT_INTERP`; coherence checker OK |
| Gate 3 bundle | `gate3-source/hydra-m1-gate3-source-r6.tar` + stamp, round-trip verified |

r3, r4 and r5 are retained unmodified.

**Still NOT claimed:** Gate 3 (NOT PASSED); no throughput number. r5's ordered shape run was
confounded (producer throttled by its own spool call; probe ran on an empty backlog) and is
inconclusive — it is not evidence of improvement or regression.
