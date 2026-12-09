# r4 team1 runtime — F2-only candidate, measured result

**Status:** r4 **F2-only** (reusable per-connection record encoder) was measured on team1.
The allocation hotspot is **gone**, throughput roughly **doubled**, but the capture
**deficit persists** at r3-class producer rates. **Gate 3 is NOT PASSED. Gates 1–2 were not
run** (instruction: no full gate until the cause is understood).

**Date:** 2026-12-01 · **Host:** team1 `team-1`, 2 vCPU, kernel `6.8.0-149-generic`
**Run dir:** `/root/hydra-mb-run-r4-20261201T2138Z` (0700, evidence retained)
**r3 evidence untouched:** `/root/hydra-mb-run-r3-20261201T1527Z` binaries unchanged.

---

## 1. Correction: r4 is F2-only, not F1+F2

The bundle's own `PERFORMANCE-FIX.md` §4.1 describes a group-commit fix ("40 single-event
batches now cost 1 commit, 1 ACK"). **That fix is not in this build.**

Verified on the host against the extracted r4 source:

- `single_event_batches_are_committed_as_one_transaction` — **not found** anywhere in the
  extracted tree
- `apps/hydra-core/src/modules/traffic/ingest/` carries no group-commit loop

An additive note recording this was written to the run dir as
`artifacts/R4-METADATA-NOTE.txt`. **No captured log or JSON was modified.**

So every number below is attributable to **F2 alone**. Nothing here supports a group-commit
or production-batching claim.

---

## 2. Artifact verification (all hashes read in full, not abbreviated)

| Item | Value | Verified |
|---|---|---|
| `hydra-core` | `fca29552b23ea401ab0bc70ddba7667de497d9d457df2565aaf5aaeb2a640b36` | match |
| `hydra-proxy` | `55923725e6a708cfd5edd64b7ce4694d65618fd38b7d56fa1fb2ee82595f8368` | match |
| source | `7e352141a30d70a17d9aa86da87bcf79e43731d75e026759de71606a55106867`, 277 files | reproduced |
| stamp | `de0792ad6151319c1cf39c80735561f820dc2147ef1c2a04b242cc6f9c1983bc` | match |
| gate3 archive | `0b7300c3433ba38423e0787149616b37675a4d12fb33a3faec87ca230adb1167` | match |
| stage bundle | `b2754cd27bf637c76703b57da5ebe3b94c57c3bf22e332ad6a36f357928f9ec0` | match |
| ELF shape | both `e_type=3` DYN | confirmed on host |
| Archive safety | 359 entries, 0 escapes, 0 non-regular, no binaries | confirmed pre-extraction |
| `provenance` helper | hash == stamp source hash | **true** |

Startup: `--help` and `--version` exit **0** for both binaries under the cgroup.
CLI bootstrap: `create user` exit 0, DB 290 816 B.

---

## 3. Matched-backlog shape bench (confound removed)

Both phases started from the same target backlog (~6 000), same duration, same sampling,
**no perf/strace** during timing.

| Phase | start backlog | end backlog | drained | rate |
|---|---|---|---|---|
| quiet | 6 008 | **0** | 6 052 | **201.5 ev/s** |
| polled (API 1 s) | 6 253 | **0** | 6 257 | **204.2 ev/s** |

Both drained fully to zero. The r3 confound (5 826 vs 11 088) is gone, and the earlier
"79.8 % observer cost" is **not reproduced** — with matched backlog the poller costs ~1 %.

Caveat: the build loop here called `spool()` between requests, capping the producer at
~73 req/s. That is why a second, pure-burst test was needed (§4).

---

## 4. Pure-burst producer test — the decisive measurement

No API call inside the burst loop.

| Metric | Value |
|---|---|
| Burst | 2 824 requests in 20.0 s = **141 req/s** |
| Admitted | 5 517 durable in 20 s ≈ **276 ev/s** |
| ACKed during burst | **507** |
| Backlog after burst | **5 010** |
| Drain after burst | 5 068 in 29.85 s = **169.8 ev/s** |
| Drained to zero | **yes**, in 29.85 s |

**Consumer 169.8 ev/s vs producer 276 ev/s admitted → deficit persists (≈1.6×).**

---

## 5. Probe under live backlog — the actual Gate 3 condition

The shape bench measured the probe with backlog at **0** (0.0 s), which is *not* the gate
condition. This run probes immediately after a burst, with backlog live.

| Metric | r4 | r3 | Harness budget |
|---|---|---|---|
| Burst | 5 841 req / 20 s = 292 req/s | 346 req/s | — |
| Backlog at probe | **5 330** | 5 826 | — |
| **Metadata arrival** | **15.55 s** | 30.6 / 31.0 s | **8 s** |
| **Capture row arrival** | **34.96 s** | 50.7 / 64.0 s | 90 s publish |
| Fits 8 s budget | **NO** | NO | — |

Checkpoints: at 2 s and 8 s → no metadata; at 20 s and 30 s → metadata present, no capture
row. `reparse_lag` 251 throughout (see §8.1 — this is a cumulative count of refused
non-final reparse jobs, **not** a backlog or depth gauge), `store_evicted 0`.

**So F2 roughly halved the latency but the probe still misses the 8 s budget.** Gate 3 would
fail at the same assertion for the same reason.

---

## 6. r4 profile: the F2 hotspot is gone

`perf` on the fixture's own Core PID, 49 Hz, 25 s, 770 samples, 0 lost.

| Symbol | r4 | r3 |
|---|---|---|
| `hydra-core 0x1007df8` (**`memset`**) | **absent from top** | 6.86 % |
| `[k] do_user_addr_fault` | **2.34 %** | 6.86 % |
| `[k] clear_page_orig` | **0.78 %** | 3.64 % |
| `[k] get_mem_cgroup_from_mm` | 0.78 % | 2.25 % |
| `[k] _raw_spin_unlock_irqrestore` | 2.60 % | — |
| `[k] finish_task_switch` | 2.34 % | 1.82 % |
| `[k] do_syscall_64` | 1.82 % | — |
| `[k] flush_tlb_mm_range` | 1.17 % | — |

The profile is now **flat** — no single dominant hotspot. The anonymous-page churn signature
(`memset` + fault + zero + charge) that motivated F2 is measurably gone.

**Syscall mix (Core PID, 10 s, instrumented):**

| | r4 | r3 |
|---|---|---|
| `pwrite64` | **21 498 (2 150/s)** | 54 908 (5 491/s) |
| `fsync` | **960 (96/s)** | 194 (19/s) |
| `futex` | 6 699 | 4 617 |

Writes fell 2.5× while fsyncs rose 5×. At ~96 commits/s with ~2 events per commit that is a
~192 ev/s ceiling — **consistent with**, but not proof of, the measured 169–204 ev/s.

---

## 7. What changed and what did not

| Metric | r3 | r4 (F2-only) | Change |
|---|---|---|---|
| Drain rate (post-burst) | 77–101 ev/s | 169.8–204 ev/s | **~2×** |
| Probe metadata under backlog | 30.6–31.0 s | 15.55 s | **~2×** |
| Capture row under backlog | 50.7–64.0 s | 34.96 s | ~1.6× |
| Allocation hotspot | 6.86 % `memset` | gone | **fixed** |
| Deficit vs producer | 3.6× | **1.6×** | halved, **not closed** |
| Fits 8 s probe budget | no | **no** | unchanged |

F2 did what it claimed: the encoder allocation churn is gone and throughput roughly doubled.
It is **not sufficient** to pass Gate 3.

---

## 8. Observations for the next owner step

### 8.1 Correction — the telemetry_dropped claim

An earlier revision of this section said "most events never reach Core's spool". **That is
wrong and is withdrawn.** Verified against the r4 source on the host, and independently
confirmed by [`multi-backend-telemetry-counter-review.md`](multi-backend-telemetry-counter-review.md).

**Correct statement:** ≈90 % of **live lifecycle** events were dropped by the best-effort
broadcast (3 742 received, 35 751 skipped on a 1 024-slot ring). The **durable capture path
is a separate channel and is not implicated.**

| Channel | Carries | Transport | Loss counter |
|---|---|---|---|
| live broadcast (`broadcast::channel(1024)`, `telemetry/mod.rs:204`) | `flow_opened`, `flow_closed`, `message`, `rule_hit`; `flag` diverts to critical | best effort, lag drops | `dropped` → `telemetry_dropped` |
| durable capture spool (`Payload::Capture`) | capture message records | sequenced, ACKed, durable | `capture_dropped`, spool `halt_rejections` etc. |

Capture events are **explicitly excluded** from the live stream
(`grpc/telemetry.rs:425-427`: `if matches!(first.payload, Some(Payload::Capture(_))) { continue; }`)
because the spool is their single delivery channel. So `telemetry_dropped = 35 751` says
**nothing** about capture delivery.

**Counter semantics, verified in source:**

- **`telemetry_dropped`** — Proxy-side, exposed at `grpc/control.rs:47`. Incremented on
  broadcast lag (`grpc/telemetry.rs:418-419, 458-460, 641-642, 674-676`) **and** on
  `events.send()` failure (`telemetry/mod.rs:694`). `RecvError::Lagged(n)` reports *skipped
  events*, so it is an event count, not an episode count. **Cumulative per Proxy epoch** —
  a new `Telemetry` starts the atomic at 0 (`mod.rs:228`).
- **`events_received`** — **Core-side**, in-memory `ProxyView`, `+= batch.events.len()` per
  live batch (`proxy_client/mod.rs:272`), preserved across the 1 s status refresh
  (`:261-262`). Cumulative **since the Core process started**; not reset on a Proxy restart.
- **`indexing_dropped`** — Core-side, from per-event poison and whole-batch ingest errors.
  Also per Core process.
- **`reparse_lag`** — **misleading name.** It is `counters.dropped_non_final`
  (`grpc/control.rs:599-601`): a **cumulative count of non-final reparse jobs refused**
  because the 64-job queue or per-service share was full. It is **not** a lag, not a depth,
  not a duration. My r4 reports quoted it as if it were a backlog gauge — that reading was
  wrong.
- **`worker_queue_depth`** — the only true depth gauge, live `0..=64`
  (`workers/mod.rs:87`, `jobs: 64`).

**Reset mismatch — do not ratio across restarts.** `telemetry_dropped` is per **Proxy
epoch**; `events_received` and `indexing_dropped` are per **Core process**. A 35 751/3 742
ratio spans two different scopes and must not be presented as a single drop fraction across
a Proxy restart.

**Event-class label:** the 35 751 / 25 615 / 5 283 figures are best-effort telemetry drop
counts whose **per-class composition is UNRESOLVED**. Treat them as "live lifecycle events
skipped by ring lag", never as a per-class breakdown.

**Do not conflate** lost best-effort telemetry with lost packets or lost raw capture bodies.
In `r4-burst-rate.json` the capture durable spool **admitted +5 517** while
`telemetry_dropped` rose **+5 283**. Capture admission was not collapsing to the drop rate.

**Observability gap (not loss):** `Telemetry.capture_dropped` and `capture_unsupported`
(`telemetry/mod.rs:181-182`) are incremented (`:453, :478`) but **never appear in
`ProxyStatus`, the proto, or the API** — confirmed: no reference in `grpc/control.rs`, none
in `contracts/`. Capture refusals are therefore partly invisible, alongside the known
`inline_evicted` gap.

**Captured state keys** (what a reviewer can rely on): `durable`, `floor`,
`backlog = durable − floor`, `reparse_lag` (as defined above), `store_messages`,
`store_evicted`, `worker_queue_depth`, `telemetry_dropped`, `events_received`. All
Proxy-sourced except `events_received` and `indexing_dropped` (Core).

**Epoch gap:** `proxy_epoch_id` was **not** captured in the r4 logs, so epoch-scoping
cannot be independently proven from the saved evidence.

### 8.1a The FlowOpened-loss → stub → unfindable mechanism

The reviewer's mechanism is real and worth recording, but it is **not** what happened to my
probe:

- `FlowOpened` travels only through `emit()` → `self.events` (best-effort broadcast); only
  `Payload::Flag` diverts to the critical spool (`telemetry/mod.rs:681-694`).
- If that event lags out, Core never inserts the `traffic_flows` row carrying `client.port`.
- The capture path then calls `ensure_flow_stub` (`repository.rs:1307`), which inserts
  `synthetic: true, metadata_missing: true` and **no `client` key** (`:1394-1401`).
- Such a flow is listed but can never match a `client.port` lookup — so it is unfindable
  **even though its raw bytes were captured correctly**.

This explains coverage-flow misses elsewhere. **It is not the cause of the r4 probe
failure**: my probe's flow appeared with a **complete** `client: {ip, port}` at 15.55 s, so
it was a genuine indexing-latency miss against the 8 s budget, not a stub.

The additive note recording this is at `<run>/artifacts/R4-INTERPRETATION-CORRECTION.txt`;
captured logs were not modified.

### 8.2 Still-open observations

1. The limiter has moved off the CPU/`memset` path (§6) and onto the commit/telemetry path.
   `fsync` rose 5× (19/s → 96/s) with F1 absent. A group-commit change is a plausible next
   step, but it is a **hypothesis** and nothing here demonstrates it.
2. The matched-backlog result (§3) shows the observer cost is ~1 % in this case, so the
   earlier "79.8 % observer cost" is **disproved for this workload**. It does **not** prove
   that SQL/lock contention is impossible in general — only that a 1 s API poll is not the
   dominant cost here.

**No code was written, patched, or rebuilt by this pass.**

### 8.3 r4 profile export for the owner

The r4 hot-path profile was exported read-only (no new profiling):

`/tmp/opencode/hydra-core-profile-r4/`

| File | sha256 |
|---|---|
| `r4-core-profile.perf.data` (21 MB) | `086b6015ecedd6e7aa6c910dd7a4cdfe52e035698b87a58c77d0f4ee01dbba76` |
| `r4-core-profile-report.txt` | `4bdfb24dbe55110273fa17c777efa26cb623f3ec7fa77e18108d7a9693e5dcf9` |
| `R4-INTERPRETATION-CORRECTION.txt` | (the §8.1 note) |

Sanitized before export: 0 sensitive-pattern hits, 0 high-entropy windows, fixture
password/username absent. `perf record -g dwarf` copies stack bytes (as with r3); the text
report carries the same hotspots with none.

r4 build-id `98bda493cfcfd77f9585a3e164de058241a2a631`, `.text` = `0xa4080 + 0xf6b968`.
Top user-space addresses in r4: `0x10086de` is `rep movsq` (**memcpy**, 0.65 %), and the
r3 `memset` address `0x1007df8` now maps to unrelated code — the layout changed, so r3
offsets must not be reused against r4.

---

## 9. Resources

| Metric | Value |
|---|---|
| Bound | `MemoryMax=2G CPUQuota=200% MemorySwapMax=0` (lab scope, not the 4 GiB VM) |
| Host memory | 1 138 MiB before → 1 123 MiB after |
| Disk | 12 G free, 61 % both before and after |
| Strays | 0 |

---

## 10. Production untouched (before/after identical)

| Check | Before | After |
|---|---|---|
| `hydra-core` | `fdbbad92…` | `fdbbad92…` |
| `hydra-proxy` | `0c82f9d1…` | `0c82f9d1…` |
| units | active, `NRestarts=0` | active, `NRestarts=0` |
| listeners | `c8efcd64…` / 31 | `c8efcd64…` / 31 |
| NAT | `50dd8c4d…` / **0** | `50dd8c4d…` / **0** |

Interception remains inactive as found. r3 lab binaries unchanged
(`1d87d339…`), so the r3 failure evidence stays reproducible.

**Cleanup:** r4 staging dir removed after copy; run dir kept (21 MB) with the metadata note,
perf data, report and all bench JSON; diagnostic fixture workdirs removed; bridge stopped,
port file removed, no strays.

---

## 11. Not claimed

- **Gate 3 is NOT PASSED.** The 128-flow / D5-D7 question remains open.
- **Gates 1–2 were not run** — per instruction, no full gate until the cause is understood.
- No group-commit or production-batching behaviour exists in r4; nothing here supports it.
- The 192 ev/s commit-rate ceiling is a consistency argument, not a proven cause.
- No product, build, commit or push was made.
