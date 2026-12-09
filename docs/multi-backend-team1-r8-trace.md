# r8 team1 — one-level gate with probe trace: attribution result

**Status:** gate **FAILED** (exit 1) on capture-publish latency **17.915 s vs 15 s**, but the
trace shows that number is **not** the probe's publish path. The Proxy published the probe's
response in **27.9 ms**, and the harness's own flow lookup **matched the wrong flow** (client
port reuse). **Gate 3 is NOT PASSED.** No full 128 run. **Not a latency fix** — r8 is
measurement only.

**Date:** 2026-12-02 · **Host:** team1 `team-1`, 2 vCPU, kernel `6.8.0-149-generic`
**Run dir:** `/root/hydra-mb-run-r8-20261202T0732Z` (0700, evidence retained)

---

## 1. Artifact verification

| Item | Value | Verified |
|---|---|---|
| `hydra-core` | `182a010367c9b3a208e675e883ee946fdfc961454be189ee6c6ac75833f52ec1` (22 279 440 B) | match |
| `hydra-proxy` | `df29c7f171ef5b7dd11d119eb51c53842ab5fa0fe9f4108ae209825d28424857` (12 875 232 B) | match |
| source (harness fingerprint) | `7a5ebeefa011d0ef3d5974a6b8f918f1f5ba57d4acaee5805aca777dd80a4dea`, **279 files** | reproduced == stamp |
| source (canonical manifest) | `6d1d5c7f730b7cc5db587c597916fa7f4403f10cdc3e353e72786e5ae9b2a49d`, 547 files | from bundle provenance |
| stamp | `23e4d82bef4402cef36c69cb474ea8c915aac6f11d2a9e1eee7c895ec43e2833` | match |
| gate3 tar | `028ea09bcb8c92c212a9ce22806a0516fffd723ccaf49f73c53f1bf07238135f` | match |
| stage bundle | `51afc588141d446922d3d7d03b8cb4aa982360e4045c344838c09a400896dac5` | match |
| Tar safety | 361 entries, **0** escapes, **0** non-regular, **no binaries** | pre-extraction |
| ELF | both `e_type=3` DYN | on host |
| Startup | `--help`/`--version` **0/0/0/0** | under cgroup |
| Bootstrap | `create user` exit 0 | — |

Layout followed the changed bundle convention: binaries staged under `bin/`, then copied to
`target/release/` for the harness.

---

## 2. Trace enablement — verified before the run, not assumed

| Check | Result |
|---|---|
| Harness probe path | `tag = "zzprobe" + token()` → `/p/zzprobe<hex>/fixed` (`visible_traffic.py:578`) |
| `probe_path_prefix` in report | `/p/zzprobe` — the exact value exported |
| Proxy matching | `starts_with(&prefix)` on the request path (`probe_trace.rs:238`) |
| Env read once | `OnceLock` on both sides (Proxy `:179`, Core `:126`) |
| RUST_LOG targets | `hydra_proxy::inspection::capture::workers` and `hydra_core::app` — both **embedded in the binaries** and confirmed logging live |
| Env reaches children | harness `_spawn` has **no `env=`**; wrapper uses `os.execv` → inherits |
| Flush on graceful stop | Proxy `Drop`; Core after serve loop; harness SIGTERM + 10 s wait |

Ran with **scoped targets only** (no global `info`), so no broad auth logging:
`RUST_LOG='hydra_proxy::inspection::capture::workers=info,hydra_core::app=info'`.

---

## 3. Result

| Assertion | Outcome |
|---|---|
| Matrix | **15/15, 0 failures** |
| Mixed errors | **0** of 6 626 requests |
| **Integrity verified** | **0** — see §5 |
| Capture-publish latency | **17.915 s vs 15 s → FAIL** |
| RSS | within bound |

The only failing line:

```
"median capture publish latency 17.915s exceeds the 15.0s bound across 1 levels"
```

---

## 4. Proxy trace — USABLE, `overflowed=0`

Six stage timelines (2 probe flows × dir=1 final, dir=2 milestone, dir=2 final).
Raw line preserved at `artifacts/probe-attribution/process.log.raw`
(`ee185163…df988`).

**Attempt 2 response — the row the probe waits for** (`b50a52c0…` dir=2 ord=0 pass=final):

| Stage | Δ from enqueue | Δ from previous |
|---|---|---|
| enqueue_attempt | 0 µs | — |
| enqueued | 3 µs | +3 µs |
| dequeue_start | 302 µs | +299 µs (finals ahead `[0]`) |
| seal_begin | 307 µs | +5 µs |
| **seal_end** | **27 790 µs** | **+27 483 µs** |
| parse_end | 27 921 µs | +131 µs |
| publish | 27 922 µs | +1 µs |
| checkpoint_begin→end | 35 928 µs | +7 995 µs (after publish, does not delay it) |

**Dominant Proxy component: the store durability fence (`seal_begin`→`seal_end`),
27.5 ms of the 27.9 ms total.** Queue wait was 0.3 ms; parse 0.13 ms; publish 1 µs.

The same shape holds for all six timelines (seal 13.6–27.5 ms dominates each).

**This is three orders of magnitude below the 17.9 s the harness reported.**

---

## 5. The harness matched the wrong flow (port reuse)

The report's attempt detail:

| Attempt | port | flow_id | metadata | publish | row generation |
|---|---|---|---|---|---|
| 1 | 33238 | **null** | **null** (8 s timeout) | — | — |
| 2 | 33252 | `11f614cb-…` | 2.648 s | 20.563 s | **0** |

Read-only DB resolution (`traffic_flows_zstd` + `zstd -d`):

| Flow | client port | probe path? |
|---|---|---|
| `b4e94183-…` | **33238** | yes — attempt 1's real flow |
| `b50a52c0-…` | **33252** | yes — attempt 2's real flow |
| `11f614cb-…` | **33252** | **no — a different, older flow with the same port** |

Row states for dir=2 ord=0:

| Row | generation | state | body |
|---|---|---|---|
| probe's real `b50a52c0:2:0` | **32768** | **final** | **present** (`body_ref`, placement disk) |
| harness-matched `11f614cb:2:0` | **0** | **incomplete** | **absent** |

So:

- `target.flow()` matches on **`client.port` only**, and port 33252 was reused. The harness
  latched onto the older flow, whose row is an incomplete `generation 0` with no body.
- Its body fetch returned **410 evicted** → `integrity_verified = 0`.
- The harness's `publish_seconds 20.563` is the time spent chasing **that** row, not the
  probe's.
- The probe's own row was `final`, generation 32768, **body present** — it would have
  verified.

Attempt 1's 8 s metadata timeout means the probe flow was not indexed within 8 s; attempt 2
found *a* flow at 2.648 s, but the probe's own flow was still not indexed then (it sorted
newer than the stale one). **Probe-flow indexing latency is therefore > 2.648 s with no
measured upper bound** — the harness stopped looking after latching onto the stale flow.

---

## 6. Core trace — LOST, and why

**No `core ingest probe trace` line in the log.** `hydra_core::app` did log once
("core management API ready"), so the target and RUST_LOG are correct — the flush itself did
not run.

**Probable cause (inference, not proven):** the harness spawns `[proxy, core]` and
`stop()` iterates `reversed(processes)` → **Core is SIGTERMed first**, waits up to 10 s,
then Proxy. Core's shutdown sequence is
`shutdown.cancel(); task.await?; capture_task.await?; …` and `capture_task` is the capture
consumer bound to the **Proxy's** stream — which is still alive at that point. Core plausibly
blocks past the 10 s wait, gets killed, and never reaches its flush. Proxy, stopped second,
flushes fine.

Consequence: **the spool→Core hop and Core commit/index timing are unmeasured**, exactly the
documented gap. The seconds-scale component is therefore **not identified**.

---

## 7. What is and is not attributable

| Component | Status |
|---|---|
| Proxy queue wait | **measured**: 0.3 ms |
| Proxy durability fence (seal) | **measured**: 27.5 ms — dominant *within Proxy* |
| Proxy parse / publish | **measured**: 0.13 ms / 1 µs |
| Proxy total enqueue→publish | **measured**: 27.9 ms |
| Spool writer seq/fsync | **untraced** (documented gap) |
| Spool→Core hop, Core commit, Core index | **unmeasured** (Core flush lost) |
| Harness flow lookup | **measured**: matched a stale same-port flow; probe flow not indexed at 2.648 s |
| HTTP visibility of the row | **unmeasured** |

**The 17.915 s is not explained by any traced Proxy stage.** The Proxy side is ~640× too
small. The remaining seconds sit in the untraced hop or in the harness's own lookup/polling,
and this run cannot separate them.

Cross-run note (labelled, not a proof): r6 reported 52.971 s with `integrity_verified = 1`,
so r6 matched the *right* row. r8's Proxy stage is 27.9 ms under a comparable build, which is
consistent with the Proxy publish stage not being the seconds-scale bottleneck in either run
— but r6's own stage data does not exist, so this is an inference.

---

## 8. Two defects to fix before the next run

1. **Harness probe lookup is not flow-identity safe.** `target.flow(service, client_port)`
   matches by port only; ports are reused. It must pin the probe flow by the probe path/tag
   (or by the flow id the Proxy trace reports), otherwise a same-port flow corrupts both
   `publish_seconds` and integrity.
2. **Core flush is lost with the current stop order.** Either stop Proxy first, or make
   Core's flush not depend on the capture consumer. Until then the Core trace is
   systematically unavailable.

Neither is a product performance change, and neither was patched here.

---

## 9. Resources

| Metric | Value |
|---|---|
| Bound | `MemoryMax=2G CPUQuota=200% MemorySwapMax=0` (lab scope, not the 4 GiB VM) |
| Host memory | 1 165 MiB before → unchanged |
| Disk | 12 G free (62 %) → 12 G (62 %) after cleanup |
| Fixture workdir | 188 MB, removed after the raw log was preserved |

---

## 10. Production untouched (before/after identical)

| Check | Before | After |
|---|---|---|
| `hydra-core` | `fdbbad92…` | `fdbbad92…` |
| `hydra-proxy` | `0c82f9d1…` | `0c82f9d1…` |
| units | active, `NRestarts=0` | active, `NRestarts=0` |
| listeners | `c8efcd64…` / 31 | `c8efcd64…` / 31 |
| NAT | `50dd8c4d…` / **0** hydra rules | `50dd8c4d…` / **0** |

Interception remains inactive as found. r3–r6 labs retained.

**Cleanup:** fixture workdir removed after the raw log was copied out; r8 stage dir removed;
0 strays; bridge closed.

---

## 11. Evidence

| Path | sha256 |
|---|---|
| `<run>/artifacts/probe-attribution/process.log.raw` | `ee1851632a7ef61cd85cdda5d72fecc3fae302a387098aeb36c7b71f97bdf988` |
| `<run>/artifacts/probe-attribution/attribution.json` | `658f240382288a996db4ffbf0af0774c370e15d2295d6f947d17af8840d69a36` |
| `<run>/artifacts/gate3-w1-trace-attempt1.json` | `c35f694bbd7969261824ab0b4dba5f74593aae3ab9c1e3d27105b0addb9410dd` |

Raw log is secret-free apart from one static CLI warning string
("password argv can be exposed…"), which is not a credential.

---

## 12. Not claimed

- **Gate 3 is NOT PASSED.** No full 128 run; no release claim; no M2.
- **No latency improvement** — r8 is measurement only, and the traced Proxy stage is 27.9 ms.
- The 17.915 s is **not** attributed: the Core-side hop is untraced and the harness lookup
  was corrupted by port reuse.
- No counter average is used as proof of a queue cause.
