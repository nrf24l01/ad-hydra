# Core capture ingest — source review (amended after team1 profile)

**Correction notice.** The first version of this file called `synchronous=FULL` fsync "the primary cause,
proven by arithmetic" (77 ev/s ⇒ ~13 ms/commit). **That was unproven inference and the profile contradicts
it.** Measured on team1 r3: fsync **19.4/s** while drain ran **204.8/s** quiet, pwrite **5491/s**. Fsync is
not the throughput limiter, and the strace ACK stall means the failing-run rates were not steady state.
F1 is demoted to a real-but-secondary serialization factor below. No durability change is proposed.

## Proven — the hot address is musl `memset`, not app logic

`0x1007df8` is inside `.text` (segment `0xa4000–0x100f02b`), 97.5 % through the section. `objdump`:

```
1007d51:  movzbq %sil,%rax
1007d55:  movabs $0x0101010101010101,%r8
1007d5f:  imul   %r8,%rax              <- byte broadcast
1007d63:  cmp    $0x7e,%rdx ...        <- size-class ladder 0x2/0x6/0xe/0x1e/0x3e/0x7e
1007df4:  shr    $0x3,%rcx
1007df8:  rep stos %rax,(%rdi)         <- HOT ADDRESS: aligned bulk fill
```

Function entry `0x1007d51`; 280 direct `call` sites target it. This is musl's `memset`. The profile
therefore shows **repeated large zeroing**, and the accompanying `pagefault/memcg/clear_page/munmap` says
those buffers are **freshly mapped and torn down each time** — i.e. a large zero-initialised allocation per
unit of work, double-zeroed by kernel `clear_page` and then userspace `rep stos`.

## AMENDED (r4 measurement): the window is NOT the driver — context creation is

The section below originally argued that `WINDOW_LOG = 23` (8 MiB) was the allocation driver. **That is
disproven by the owner's r4 measurement**: encoding a 64 KiB record allocates **32 791 B at window_log 23,
21, 18, 17 and 16 alike**, while the declared window shrinks. zstd adapts the effective window to the
data, so shrinking `window_log` would change frame parameters for zero gain.

What actually allocates is **constructing the context per call**: for incompressible 64 KiB content a
fresh encoder allocates **4 blocks, 262 176 B total, largest 131 072 B** — exactly twice musl's 128 KiB
`mmap` threshold, so each record pays `mmap` + first-touch faults + `munmap`. Over 200 records: 800
allocations, 52 428 800 B. Reusing one context measured **0 allocations, 0 B**. So the correct fix is
**context reuse**, not a smaller window — and `RECORD_WINDOW_LOG` is deliberately kept at `WINDOW_LOG` to
preserve byte-identical frames.

## Source: a fresh zstd context per row (cause: creation churn)

`infrastructure/db/compression.rs` registers `hydra_zstd`/`hydra_text` as **SQLite scalar functions**, so
they run **once per row**:

- `hydra_zstd` → `hydra_compression::encode_at_level(.., 3)` → `zstd::stream::write::Encoder::new(Vec::new(), level)`
  — a **new streaming CCtx per row**, then dropped.
- `hydra_text` → `hydra_compression::decode(..)` → `zstd::stream::read::Decoder` — a **new DStream per row**.

Both declare `WINDOW_LOG: u32 = 23` (`crates/hydra-compression/src/lib.rs:15,44,56`) while records are
bounded to **64 KiB**. As the amendment above records, that declared window is **not** the allocation
driver — only the per-call context construction is.

A streaming context's workspace is allocated and zeroed at init: `ZSTD_cwksp_reserve_internal` does
`ZSTD_memset(ptr, 0, …)` for the initOnce region (`zstd_cwksp.h:420`) and `ZSTD_cwksp_clean_tables`
memsets table spans (`:591`); `ZSTD_cwksp_create` memsets the workspace header (`:705`). With windowLog 23
that workspace is ~8 MiB per context. Per capture event the code creates **two** such contexts (encode the
new revision, decode the previous one inside `upsert_capture`), so the zeroing volume is on the order of
**tens of MiB per event**.

This is the allocation pattern that matches the profile: large, fresh, short-lived, zeroed.

## Not proven — that this accounts for the 28 %

The caller of `0x1007df8` is **not recoverable from the stripped r3 binary**; 280 call sites exist and the
sampled frame carries no return address. Confirming which allocation is hot needs one of:

1. a **symbol-bearing build from the same tree** (owner-built, separate from r3 so the evidence binaries
   stay byte-identical), then `perf report` on the existing profile; or
2. `perf record --call-graph fp` on the symbol build.

Until then the zstd-context candidate is **strongly consistent**, not proven.

## Ranked candidates (all with bounded allocation, none requires queue/pool/durability changes)

1. **Fresh zstd context per row** — fixed in r4 for the encode path by `RecordEncoder`
   (`docs/multi-backend-r4-review.md`). The **decode** path (`hydra_text`) still builds a fresh `DStream`
   per row and is the next candidate; reuse one `DCtx` per connection there too.
2. **`json_set`/`json_extract` over decompressed rows** (`repository.rs:347,349`) — SQLite builds a JSONB
   copy per row per call (`jsonBlobExpand` doubles from 100 B, `sqlite3.c:211214-211232`). Bounded fix:
   stop re-serialising the row in SQL; return the stored columns and decorate in Rust, or filter in SQL
   and hydrate only the page.
3. **F1 (demoted) one commit per batch, no group commit** — `capture.rs:292-296` has no `try_recv` drain,
   so N queued batches cost N transactions (`repository.rs:1637`). Real, but the profile shows fsync at
   19.4/s, so this is not the limiter; group-committing would still help and keeps ACK-after-commit.
4. **F2/F3 (unchanged, real defects)** — `ReadPool` is dead code (`read_pool.rs` used only by its own
   tests); every list read shares the writer's `Arc<Mutex<Connection>>`, and `db/mod.rs:81-85`
   `try_acquire_owned` turns that contention into an immediate `"database busy"` → `resync.cancel()`
   (`capture.rs:298-306`). This can *amplify* whatever the real cost is, and it explains reader-side
   latency, not the memset.

Ruled out: retention (bounded, one query per batch when within budget, `retention.rs:36-42`) and budget
accounting (trigger-maintained O(1), `0025:61-77`). The missing inline-eviction counter stays an
observability bug, not a measured cause.

## Minimal tests (source-level)

1. **Context reuse**: encode 1 000 rows; assert CCtx creations == 1 (counter), not 1 000.
2. **Window bound**: assert encoded frames declare a window ≤ 128 KiB for a 64 KiB record (parse the frame
   header), so a future `WINDOW_LOG` bump fails loudly.
3. **Allocation bound**: assert peak allocation per capture row is O(record), not O(8 MiB).
4. **Group commit**: enqueue 8 contiguous batches while the writer is blocked; assert commits < batches and
   that `capture_ack` advances only to the committed sequence (durability unchanged).
5. **Read isolation**: hold a slow listing open; assert an ingest commit still completes (fails today).

## Status

Gate 3 open. The hot path is memory zeroing; the proven driver is **per-call zstd context construction**
(262 176 B for incompressible 64 KiB), fixed for encoding in r4. The decode path and the dead `ReadPool`
remain. No M2 expansion.
