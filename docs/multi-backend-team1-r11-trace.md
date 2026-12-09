# r11 team1 — one-worker measurement with capture-stage tracing

Date: 2026-12-03. **EXECUTED, FAILED (exit 1). Gate 3 NOT PASSED.**
The r11 tracing **attributed the 36 s**: it is **Core capture ingest backlog**, not Proxy
publish processing and not the rule/farm path. Median capture-publish was **36.488 s**
against the unchanged 15 s bound (60 s ceiling passed, `integrity_verified=1`). No full
128-flow sweep, no release gate. M2–M7 remain blocked.

This run is **measurement only**. No queue, worker, priority, encoder, durability, fsync,
reparse, budget or assertion was changed, and no fix is claimed.

## Provenance (recovered build, not rebuilt)

The r11 build predates the provider interruption and was recovered frozen; nothing was
rebuilt and no completed check was repeated.

| Item | Value |
|---|---|
| Core binary | `15f3f77fb617d787f58a25a5201c1579cbc517ac1922bb3114c49b7078914e75`, 22 307 184 B |
| Proxy binary | `a42da889ce51c6829db6fcb3e60fed213617f6234581f8182286cc91ccc62945`, 12 891 872 B |
| Artifact manifest, 40 files | `2ce72f4507f7cf15360cb3f43dad003f97791ade6d2ab627abc35423c4082d74` |
| Source PAX, 550 files | `42497f661ba3fefce06949baa9f864388beb344d6421f6d75d41807733d41184`, 7 106 560 B |
| Build stamp | `53bc808678c73ce319d9b6cf3ff22fb52445d66431fe4dd6db78ed3881e62051` |
| Canonical source, 549 inputs | `5bb4428bcb70b9c6dceecd678f8311bb07fb3c15be1a7fbf7245987cf95cc68b` |
| Legacy compiler inputs, 279 | `502676b064ac8010c8e31cebebb362d79b051408eed321bceca1e6599cdff7c0` |

On team1: **40/40** manifest entries re-hashed after SFTP (0 mismatches), archive
entry-validated (no absolute paths, `..`, links, devices, keys, DB or `.env`; **0 ELF** in
the archive; only `target/release/.hydra-build-stamp.json` under `target/`), 550 source
files extracted with **PAX nanosecond mtimes restored**, binaries placed with `cp`-equivalent
`-p`. The staged tree re-derived canonical `5bb4428b…` (549) and legacy `502676b0…` (279);
stamp source hash matches; `freshness=true`, `stale_vs_source=false`; binary mtimes equal to
the stamp to the nanosecond.

Binary transport note: the first bundle tar was non-PAX and truncated the two binaries'
mtimes to whole seconds, so the mtime assertion failed **before any Hydra process started**.
The binaries were re-sent in a PAX archive; hashes were never altered, only the sub-second
timestamp was restored by re-transport. No timestamp was edited by hand.

Startup `--help`/`--version` **0/0/0/0**; private CLI bootstrap **0**; `--preflight-only`
**0**.

## Lab bounds

Transient unit `hydra-mb-r11-w1-01.service` on `~3.9 GiB` **team-1**, 2 vCPU:
`memory.max=2147483648`, `memory.swap.max=0`, `cpu.max=200000 100000`, cpuset `0-1`.
Peak scope memory **519 200 768 B (~495 MiB)**; `memory.events max 0 / oom 0 / oom_kill 0`.
That is a lab-cgroup bound, **not** a whole-machine 2 GiB proof. Combined process RSS peak
**109 940 736 B (~105 MiB)**; Core CPU peak 111 % of one core, Proxy 58.8 %.

## Result

| Check | Result |
|---|---|
| Matrix | **15/15**, 0 failures (single level; **not** the 128 sweep) |
| Mixed load | **7 594 requests**, **0 client errors**, 380 327 520 B |
| Probe identity | attempt 2 **verified**; attempt 1 not found in budget |
| `integrity_verified` | **1** (exact raw prefix, verified flow) |
| Capture-publish latency | **36.488 s vs 15 s median → FAIL** (60 s ceiling passed) |
| Coverage | 60 flows / 120 messages: 23 captured, 97 explicitly unavailable, **0** without rows, **0** silently empty |

Counters: `telemetry_dropped 30 752` (best-effort broadcast only), `capture_reparse_lag 633`
(cumulative refused non-final jobs, not seconds), `store_evicted 0`, `indexing_dropped 0`,
`rejected_flows 0`, `dropped_udp_datagrams 0`, `spool_degraded false`, `spool_halted false`,
`critical_dropped 0`, end `worker_queue_depth 0` (end gauge, not a high-water mark).
Final spool durable sequence and ACK floor both **15 223**; store 3 822 messages /
138 637 916 B (51.65 % of quota).

## Attempt 2 — exact case identity

`a6556613-4ca1-474d-9fcf-7e6584402341`, client port 56359, tag `zzprobe69e96d3fac93436e`,
scope window 3 ms (`1796285232774`–`1796285232777`), 25 polls, 1 row at poll 25,
`identity_verified=true`. Terminal row `a6556613…:2:0`, generation **32768**, revision **1**,
capture sequence **15223**. Metadata **3.730 s**, send→row **40.218 s**, gate arrival
**36.488 s** (= 40.218 − 3.730).

## Where the 36 s goes

All numbers below are from the retained raw flush lines, not from averages.

### Proxy, response message (gen 32768, writer sequence 15223)

µs from that entry's own `enqueue_attempt`:

| Stage | offset |
|---|---:|
| enqueue_attempt | 0 |
| enqueued | 3 |
| dequeue_start | 571 |
| seal_begin | 578 |
| seal_end | 14 429 |
| parse_end | 14 485 |
| **publish (entry)** | **14 486** |
| checkpoint_begin | 14 494 |
| checkpoint_end | 18 823 |
| spool_admit_attempt | 18 848 |
| **spool_admit_ok** | **18 851** |
| spool_assigned | 122 945 |
| **spool_durable** | **125 771** |

`Stage::Publish` is again publication **entry**, not admission: admission is
`spool.try_admit` returning `Ok` at **18 851 µs**, i.e. 28 µs after `checkpoint_end`.
`admit_ok → assigned` (**104 094 µs**) is writer queue wait; `assigned → durable`
(**2 826 µs**) is segment `sync_data()` + `save_state()`. Publish-entry→durable is
**111 285 µs**. The Proxy contributes **0.127 s** of the 40.2 s — it is not the bottleneck.

### Core, batch `n13` (four keys, identical bounds)

| Stage | offset (µs, Core `Instant`) |
|---|---:|
| core_batch_recv | 107 424 519 |
| core_channel_admit | 107 424 532 |
| core_channel_dequeue | 121 347 804 |
| core_prepare_begin | 121 347 893 |
| core_prepare_done | 121 349 741 |
| core_commit_begin | 121 349 741 |
| core_commit_end | 121 371 771 |
| core_index_ready | 121 372 268 |

Deltas: recv→admit **13 µs**; **admit→dequeue 13 923 272 µs (13.923 s)**; dequeue→prepare
**89 µs**; prepare **1 848 µs**; commit **22 030 µs**; commit_end→index **497 µs**;
recv→index total **13.948 s**.

Semantics verified in source: `note_recv` is stamped when the stream yielded the batch
"before any queue wait" (`core/admission` before permits), `note_admit` is stamped
immediately before `sender.send`, and `note_dequeue` when the ingest writer takes the merged
batch off the channel. So **admit→dequeue is time the batch sat in Core's byte-bounded
ingest channel**, i.e. queue depth — not a mutex, not commit work.

### The accounting closes

| Span | Seconds |
|---|---:|
| probe send → Proxy `spool_durable` | **0.127** |
| `spool_durable` → `core_batch_recv` | **≈25.2–26.1** (bounded, unsubdivided) |
| `core_batch_recv` → `core_index_ready` | **13.948** |
| `core_index_ready` → harness row found | **≤0.15** |
| **sum** | **40.218** |

Clock anchors: Proxy `Instant`→Python monotonic offset `599 616.983534 s` (from attempt 2's
request enqueue vs `t_sent`; it reproduces attempt 1's send to **2.85 ms**, which is the
expected accept/parse delay). Python→wall from Core's own `shutdown started` line
(`599 739.612989892` ↔ `08:07:53.925088Z`). The durable→recv hop is bounded two independent
ways that agree: from the row bound (25.993–26.143 s) and from Core's management-ready wall
clock (25.192–25.992 s).

The hop cannot be subdivided: gRPC transfer time versus the Core reader being blocked on
channel byte permits are not separable by these markers. What the markers do establish is
that **the Proxy had the message durable 0.127 s after send, and Core did not even stamp
`batch_recv` for it until ~26 s later.**

### Direct backlog measurement (the sampler, not an inference)

`CaptureStatusSampler`: 104 samples at 1 Hz, single epoch
`2fb6a767-6146-410b-ba0d-39ec7cc39a87`, `epoch_compatible=true`, 0 dropped, 0 errors,
23 063 B of 65 536, `incomplete=false`.

At probe send (`599698.463`): durable head **15 221**, ACK floor **3 434** →
**11 787 sequences durably spooled but not yet committed by Core**. The probe's own response
is sequence **15 223**, i.e. it joined the tail of that backlog. Core then drained
**9 728 sequences in 28.0 s (~347 seq/s)** while the row became visible. 11 787 / 347 ≈
34 s, which matches the measured 36.5 s gate figure.

Rate window is the status-read window (`t_before` 599 629.423 → `t_after_done` 599 738.990,
**109.563 s**), not the 60 s load: `messages_per_second 138.65`, `durable_delta 15 191`,
`rate_unknown_reason null`, `store_percent_of_quota 51.65`.

## Attempt 1 — still unknown

`55669`, 54 polls, **0 rows**, 8.101 s, stop `query_error` (one query error plus 53
`no_match`), `identity_verified=false`, and no row was ever selected. It is the flow-listing
query, a different visibility plane from the terminal batch index, so `n13` does not explain
it. The fixture **DB is retained this time**, so this is now a *retained but unqueried* case
rather than an unrecoverable one; no cause is claimed.

## Shutdown

`shutdown.json`: Core PID 560 440 exit **0**, `forced_kill=false`, 16.06 ms; Proxy PID
560 439 exit **0**, `forced_kill=false`, 31.55 ms. Core logged shutdown start
`08:07:53.925088Z`, a **non-empty** ingest trace at `.925675Z` with
`shutdown_joins_complete=true` and all five join flags true; Proxy trace at `.940711Z`.
No SIGKILL influenced the result.

## Production untouched

Counter-free before/after (`iptables -t nat -S`, no counters):

- Core `fdbbad92…1639`, Proxy `0c82f9d1…64c5` — **identical**.
- Units active, `NRestarts=0`, PIDs **684 / 683** — identical.
- 31 listeners, hash `635753c0…b9b0` — identical.
- NAT rule text `156e8422…f47f`, **0** Hydra rules — identical.

No package install, service/user change, listener, routing, firewall or qdisc change. No
game-service port was touched and no local Hydra process ran on the workstation.

## Retention (manager requirement)

The failing fixture `/tmp/opencode/hydra-visible-traffic-t22d9nzp` is **retained remote,
mode 0700, 229 MiB** (well inside the ~2 GiB per-fixture guard) together with its store and
private keys. It was **not deleted and not exported**. No JWT, session, key or payload left
the host; the export contains only synthetic trace/metadata.

## Evidence

Remote `<run>/r11-evidence.tar`, local `/tmp/opencode/hydra-team1-r11-evidence.tar`,
SHA-256 **`779aecebecd0b58987295baa6809f5d682bf88e578ae948ba107f6ce9656eefd`**, 34 files,
all re-verified against the in-archive `SHA256SUMS` after extraction. Key members:
`artifacts/r11-analysis.json` `b9b804e8…c429`, `artifacts/raw-process.log`
`ed2f9b74…7adc`, gate report `59d90e51…7cb2`, production before/after, cgroup readback,
startup outcomes, `shutdown-gate3-w1.json`. Contains **0** `.pem`/`.key`/`.db`/`.sqlite3`.

## What r11 established

Established: a **measurement-only** trace that closes the 36 s accounting exactly, and
localizes it to **Core ingest backlog** — 11 787 uncommitted sequences at the probe's arrival,
~347 seq/s drain, 13.9 s in the ingest channel and ~26 s before `batch_recv`. Proxy publish,
prepare, commit and index are all milliseconds.

Not established: any fix, any throughput conclusion, any claim that these markers separate
gRPC transport from reader-side permit blocking inside the 26 s hop, and attempt 1's cause.
Gate 3 remains **NOT PASSED**. A measured stage is not a repaired stage.

Gate 3 is **NOT PASSED**; M2–M7 stay blocked. No product edit, Cargo/build, commit, push or
subagent was used.
