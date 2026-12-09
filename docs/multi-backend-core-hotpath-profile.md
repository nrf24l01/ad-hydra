# Core hot-path profile — capture backlog drain (r3, team1)

**Purpose:** identify where Core spends time while draining a capture backlog, for the
product owner fixing the hot path. **This is not a Gate 3 rerun and changes no gate
status.** The Gate 3 failure evidence is unchanged in
[`multi-backend-team1-gate3.md`](multi-backend-team1-gate3.md) and
[`multi-backend-gate3-diagnosis.md`](multi-backend-gate3-diagnosis.md).

**Date:** 2026-12-01 · **Host:** team1 `team-1`, 2 vCPU, kernel `6.8.0-149-generic`
**Binaries:** r3 `1d87d339…` / `5d28f68e…` (verified unchanged before and after)
**Scope:** one synthetic loopback fixture; `perf` attached to the fixture's own Core PID only.

---

## 1. Headline

> **The single hottest user-space address is `memset`, not application code.**
> `0x1007df8` is `rep stos %rax,(%rdi)` — musl's vectorised `memset`. Roughly **28 %** of
> Core samples sit in the anonymous-page fault → zero → memcg-charge → LRU → `munmap` path,
> and every one of those branches funnels through that same `memset` address.
> `fsync` runs at **19/s** against **5 491 `pwrite64`/s**, and kernel time is **1.54×** user
> time. Which caller performs the `memset` is **not** established here.

### 1.1 Hotspot addressing (settled)

`0x1007df8` is a **DSO-relative file virtual address inside `.text`**, not an absolute ASLR
address. Proven from the `PERF_RECORD_MMAP2` records inside `perf.data`:

```
executable mapping : 0x7476f1aa4000  size 0xf6c000  file_off 0xa4000  r-xp  .../hydra-core
hotspot absolute   : 0x7476f2a07df8
minus mapping base : 0xf63df8
plus file offset   : 0xa4000 + 0xf63df8 = 0x1007df8   == perf report value
```

`.text` spans `0xa4080 … 0x100f028`, so `0x1007df8` is inside it. Build-id
`e3ee50ccae13434f0297c5133b82e8273a781b46` matches the binary and is recorded in
`perf.data`. The original `/proc/<pid>/maps` was **not** captured and the fixture is closed,
so it is not reconstructed; the `MMAP2` records are the authoritative substitute.

---

## 2. Method (bounded, read-only where possible)

| Item | Value |
|---|---|
| Tool availability (read-only check) | `perf` 6.8.12, `strace`, `bpftrace`, `pidstat`, `iostat`, `vmstat` present; `gdb`/`py-spy`/`ltrace`/`valgrind` **missing** |
| `perf_event_paranoid` | **4** (beyond the documented 0–3 range), but root sampling works — verified with a throwaway target before touching the lab |
| perf scope | `perf record -p <core-pid> -F 49 -g dwarf`, **25 s**, 933 samples, 0 lost |
| strace scope | `strace -c -p <core-pid>` on fsync/fdatasync/write/pwrite64/futex/recvfrom/sendto/read, **10 s** |
| /proc scope | Core PID only: `stat`, `schedstat`, `io`, `status`, `wchan`. No `environ`, no fd walk, no memory contents, no auth keys, no sessions |
| Workload | the fixture's own sequential request loop (~275 ev/s class), 20 s burst |
| Cgroup | `MemoryMax=2G CPUQuota=200% MemorySwapMax=0` |
| Production | never contacted; game ports untouched |

No package install, no sysctl change, no global configuration.

---

## 3. perf hotspots (Core PID, 25 s, 933 samples)

| Overhead | Where | Path |
|---|---|---|
| 6.86 % | `hydra-core` `0x1007df8` (self) | **`rep stos %rax,(%rdi)` = `memset`** |
| **6.86 %** | `[k] do_user_addr_fault` | page fault, 5.25 % of it from `0x1007df8` |
| **3.64 %** | `[k] clear_page_orig` | `do_anonymous_page` → page zeroing, 3.00 % from `0x1007df8` |
| 2.25 % | `[k] get_mem_cgroup_from_mm` | memcg charge on anon page, 1.71 % from `0x1007df8` |
| 2.04 % | `[k] mas_walk` | VMA lookup in fault path, 1.61 % from `0x1007df8` |
| 1.82 % | `[k] __handle_mm_fault` | 1.71 % from `0x1007df8` |
| 1.82 % | `[k] mem_cgroup_commit_charge` | anon page charge |
| 1.82 % | `[k] finish_task_switch` | 0.86 % via `futex_wait_queue` |
| 1.61 % | `[k] blk_cgroup_congested` | block-layer congestion check |
| 1.29 % | `[k] folio_batch_move_lru` | 1.07 % `folio_add_lru` on anon page |
| 1.18 % | `[k] release_pages` | **`munmap` path** (`__vm_munmap` → `unmap_region` → `tlb_finish_mmu`) |
| 1.18 % | `[k] get_page_from_freelist` | anon page alloc |

**Reading:** roughly **28 %** of samples are the anonymous-alloc lifecycle
(fault → zero → charge → LRU → munmap/free), and the call graphs attribute nearly all of it
to a single code location. `release_pages` via `munmap` is the mirror image: memory is being
mapped and unmapped, not reused.

**Binary is stripped**, so `0x1007df8` has no symbol. Resolving it needs a build with debug
info or `nm` on an unstripped artefact; that is a build-owner action, not something this
profile can do without a rebuild.

---

## 4. Syscall mix (`strace -c`, Core PID, 10 s)

```
% time    seconds  usecs/call     calls    errors syscall
 98.14  20.755584        4495      4617       330 futex
  1.56   0.330698           6     54908           pwrite64
  0.27   0.056321         290       194           fsync
  0.02   0.005145          18       271           write
```

| Observation | Value |
|---|---|
| `pwrite64` | **5 491/s** — high write volume |
| `fsync` | **19.4/s** — low; **not** the bottleneck |
| `futex` | 4 617 calls, 98 % of *traced* time — waiting, not CPU |

### 4.1 Instrumentation overhead is severe — read the strace numbers with care

The ACK floor did **not advance at all** during the 10 s strace window
(1 896 → 1 896), while `events_received` still grew 6 145 → 8 210. In the following quiet
window the same Core drained **4 096 events in 20 s (204/s)**.

So `strace -c` on Core **stalls spool-ACK advancement almost completely**. Its table is a
valid syscall *mix* under instrumentation, **not** a production rate. This is recorded
rather than glossed over.

---

## 5. CPU and memory during quiet drain (18 s window, no API polling)

| Metric | Value |
|---|---|
| `utime` | 591 ticks |
| `stime` | 908 ticks |
| **stime / utime** | **1.54** — kernel-dominated |
| CPU | **0.833 cores** |
| `io_write_bytes` | **225 MB** (≈12.5 MB/s) |
| `io_read_bytes` | 0 |
| RSS pages | 9 639 → 7 286 (**decreasing** — churn, not a leak) |
| WAL | 4.46 MB → 6.12 MB |
| `core.db` | 3.6 MB → 37.9 MB |

`wchan` was `futex_wait_queue` at every sample, with only 54 voluntary / 49 involuntary
context switches across the window — the process is not thrashing between threads; it is
blocking on a lock/pool handoff while doing heavy write work.

---

## 6. Observer cost — measured, but confounded

| Phase | Backlog at start | Drained in 20 s | Rate |
|---|---|---|---|
| Quiet (no API polling) | 5 826 | 4 096 | **204.8 ev/s** |
| Polled (API every 2 s) | 11 088 | 827 | **41.4 ev/s** |

That is a **79.8 %** reduction — but **this number is not a clean observer-cost figure**.
The two phases started from different backlog depths (5 826 vs 11 088) and different total
durable volumes (7 722 vs 19 241 events), and the polled phase ran against a much larger
store. The polled phase was *not* starved (10 352 events still queued at the end), so the
gap is real, but the two conditions are not equal.

**A clean observer-cost measurement needs matched backlog depth and matched store size.**
This single bounded run did not achieve that, and no further run was made. Treat 204.8 vs
41.4 ev/s as two raw observations under different conditions, not as a 5× factor.

---

## 7. What this does and does not rule out

| Candidate | Status from this profile |
|---|---|
| fsync / durability IO as the main **CPU** cost | **Supported** — 19 fsync/s, 0.27 % of traced time. But `perf task-clock` samples on-CPU time only; it does **not** measure off-CPU fsync latency. fsync *latency* is **not** excluded. |
| SQLite in-RAM lock/mutex contention | **UNRESOLVED** — `io_read_bytes = 0` only means SQLite worked from the page cache. It says nothing about lock waits inside the process. `wchan = futex_wait_queue` at every sample is consistent with lock/pool handoff. |
| SQL / JSON / zstd user-space work | **UNRESOLVED** — `stime > utime` does **not** exclude it. Those are user-space computations that allocate and fault pages; the resulting fault handling and zeroing lands in `stime`. The profile cannot separate "SQL/JSON/zstd work" from "the page churn that work causes". |
| Retention / eviction | **Not supported as the cause here** — `store_evicted 0`, store ~5 % of quota in the earlier runs. Note the wire has no inline-eviction counter (§5a of the diagnosis), so this is weaker than it looks. |
| Thread thrash | **Not supported** — 103 context switches across 18 s, 8 threads, stable. |

## 8. What this points to

1. **`memset` on freshly allocated memory** is the single hottest user-space address
   (`0x1007df8` = `rep stos`), and the fault/zero/charge/LRU path it triggers is ~28 % of
   samples. The mirror image (`release_pages` via `munmap`) says memory is being mapped and
   unmapped rather than reused.
2. **High small-write volume** (5 491 `pwrite64`/s at 19 fsync/s) is consistent with many
   small WAL appends; batching would cut syscalls and page churn together.
3. `blk_cgroup_congested` at 1.61 % suggests the write path also meets block-layer
   backpressure under the cgroup.

**Not established:** *which caller* performs the `memset`, and whether it is an allocator,
a buffer reset, a serialization scratch buffer, or zstd's workspace. Do not attribute it to
`calloc`/the allocator before the callers are mapped. The binary is stripped; that mapping
needs a debug build.

---

## 9. Export for the code owner

Full sanitized profile data was downloaded through the pinned bridge to
**`/tmp/opencode/hydra-core-profile-r3/`**:

| File | Size | sha256 |
|---|---|---|
| `core-profile.perf.data` | 18 MB | `4f8d9ad9091b28251d7a96e2e9d9cd9f6aab7d60a178230c10611b50adf879c0` |
| `core-profile-report.txt` | 13 KB | `4b82f68cc286a0eaae55f311ee63c1ef54480f4487e84a94ba25c6d187b389e9` |
| `diag-core-hotpath.json` | 26 KB | `608efba500da65eb80a0897429e4c2a118b7d6053043336139a1e19af56d1bc6` |
| `SYMBOLIZATION.md` | 7.2 KB | `4f310636d00407ffb8685c29b97cefad71bd356cdeb56683e06bf390e48959ba` |

`core-profile.perf.data` hash was re-verified after download and matches the host value.
`SYMBOLIZATION.md` carries the full mapping arithmetic, the `.text` range, the build-id,
the disassembly of `0x1007df8`, and the sanitization evidence.

**Sanitization:** the raw file was scanned on the host before export — 497 unique printable
strings (kernel modules and DSO paths only), 0 sensitive-pattern hits, 0 high-entropy
windows, no fixture password/username, no `Bearer`/`Authorization`, no PEM or SSH key
markers. `perf record -g dwarf` does copy **stack bytes** (2.08 MB non-printable), which is
recorded as a residual risk rather than declared clean; `core-profile-report.txt` carries the
same hotspots with no stack bytes if a zero-stack artifact is preferred.

Reproduce: `DIAG_PERF_SECONDS=25 python3 tests/diagnostics/core_hotpath_profile.py` (≈2 min).

---

## 10. Limitations

- The binary is stripped: `0x1007df8` cannot be named without a debug build.
- One run, one workload shape; not a capacity statement.
- The observer-cost comparison is confounded (§6) and is not claimed as a clean factor.
- `strace` stalls ACK advancement (§4.1); its rates are not production rates.
- `perf_event_paranoid=4` is outside the documented range; sampling worked as root here but
  should not be assumed portable to other hosts.
- Gate 3 remains **NOT PASSED**. No product, build, commit or push was made.
