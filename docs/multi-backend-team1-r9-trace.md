# r9 team1 — first identity-safe one-worker diagnostic

Date: 2026-12-02. **EXECUTED, FAILED (exit 1). Gate 3 NOT PASSED.**
Both probe attempts exhausted the unchanged **8 s metadata lookup**. Neither selected a
stale flow. Publication latency and probe body integrity were **not reached**, not zero.
No retry, full sweep, release gate, or r9 Gates 1–2 followed this failure.
M2–M7 remain unstarted/blocked.

## Run and provenance

- Team1 `10.58.57.1`, `team-1`, 2 vCPU / 3915 MiB RAM, kernel 6.8.0-149.
- Private run: `/root/hydra-mb-run-r9-20261202-resume1`.
- Measured report start `2026-12-02T06:01:27Z`; elapsed **129.849 s**.
- Unit `hydra-mb-r9-w1-resume1`: exited 1, empty ControlGroup, no live r9 binaries.
- Lab cgroup readback: `memory.max=2147483648`, `memory.swap.max=0`,
  `cpu.max=200000 100000`, effective CPUs `0-1`.
  This bounds the lab on a **~4 GiB VM**, not the whole machine to 2 GiB.

| Item | Verified SHA-256 |
|---|---|
| Core, 22,283,568 bytes | `8750afed9c7c0962c65fe7510b08279eb4b240617494ca8061daa4a4524219f1` |
| Proxy, 12,875,232 bytes | `df29c7f171ef5b7dd11d119eb51c53842ab5fa0fe9f4108ae209825d28424857` |
| Transfer bundle | `e38f5110983848b0209e116434fc79200431c5c84483d2fd6833d2b72da6c7cd` |
| Source PAX archive | `2b070ff4a5c6b393a8ec55d9b368f86f69e48252766f5ff0f9606c7cd98708d9` |
| Build stamp | `5748da9d4d2d5f840983c5bab7492f090a85fd81a854db2cb68c0fb5dc1b9cae` |
| Canonical source, 548 inputs | `2c268918e9b297ed63971d9b15163ad66b004ee61ab04789920e7cf107531e2e` |
| Legacy source, 279 inputs | `6bcc3c35d8559194f8ef4367baefc7baea2444908b1ac4f413084e60676f0cd3` |

Bundle inventory (63 files) verified against its manifest. Tar entries validated before
extraction: no absolute/parent escapes, links/devices, excluded user paths or secret-file
extensions; source entries contained no ELF. PAX nanosecond mtimes restored exactly from
archive headers. Canonical check exited 0; performance report reproduced the legacy
fingerprint at both ends, binary hashes matched the stamp, source unchanged.
Gitless `dirty=0`/empty HEAD are unavailable metadata, not clean-checkout evidence.
An initial relative-path manifest invocation returned 2 with no output through the SSH
tool's cwd handling; the subsequent **absolute-path** invocation returned 0. No source
was changed to fix this operator invocation.

Both binaries' `--help` and `--version`: **0/0/0/0**. Private CLI user bootstrap:
**0**. `visible_traffic.py --preflight-only`: **0**. All ran inside the bounded unit.
The installed pre-M1 Proxy was copied read-only into the private run, but its compatibility
test was **NOT RUN** because the one-worker failure stopped further gates.

Actual diagnostic command, in the staged source root:

```sh
HYDRA_CAPTURE_PROBE_PATH=/p/zzprobe \
RUST_LOG='hydra_proxy::inspection::capture::workers=info,hydra_core::app=info' \
python3 tests/performance/visible_traffic.py \
  --no-concurrency-sweep --concurrency 1 --duration 60 \
  --output /root/hydra-mb-run-r9-20261202-resume1/artifacts/gate3-w1-attempt1
```

Default direct baseline retained. No budget/assertion/queue/worker change.

## Actual result

| Check | Result |
|---|---|
| Matrix | **15/15**, zero matrix failures |
| Mixed | **6605 requests**, **0 client errors**, 109.13 requests/s |
| Direct control errors | **0** |
| Probe metadata | **both attempts timed out at the 8 s lookup** |
| Probe publication/integrity | **NOT REACHED**, `integrity_verified=0`, arrival null |
| Coverage sample | 60 flows, 120 rows; 0 flows without rows, 0 silently empty |
| Sample unavailable reasons | 95 `store_evicted`, 25 captured; no unknown reasons |
| Store eviction counter | **0** — separate from the sampled unavailable reasons |
| Combined RSS peak | **102,375,424 bytes (~97.6 MiB)** |
| Per-process CPU peak | Core 75%, Proxy 60.88%, each relative to one core |

Report counters at end: durable sequence **13245**, ACK floor **11123**,
`spool_degraded=false`; indexing dropped/rejected flows/dropped UDP **0**;
`telemetry_dropped=24550` is best-effort telemetry loss, not raw capture loss.
`reparse_lag=703` is cumulative refused non-final jobs, not seconds of lag.
`worker_queue_depth=0` is an end gauge, not a queue high-water mark.
Post-stop SQLite durable ACK reached **13245**.

## Identity resolved from retained synthetic DB, not inferred from response bytes

The fixture remains at `/tmp/opencode/hydra-visible-traffic-abrco13a` (0700).
Only selected synthetic traffic rows were read using SQLite read-only mode.

| Attempt | Client port | Reserved / started / receipt epoch ms | Actual flow UUID |
|---|---|---|---|
| 1 | 44981 | 1796191362795 / 1796191362796 / 1796191362807 | `18058f29-3376-466d-9b61-0fe3bea5ad40` |
| 2 | 55997 | 1796191371431 / 1796191371432 / 1796191371439 | `1364b22d-f708-4cbe-8ceb-8d61b3946eb3` |

Both are `visible-http`, TCP numeric transport 1, client `127.0.0.1`, upstream
`127.0.0.1:46077`, configured listener port 45103. FlowOpened occurred_ms:
**1796191362797** and **1796191371433**, within the corresponding connection bounds.
Canonical request rows have the exact typed `http.path` values:

- `/p/zzprobe4c3e0dcbd3bbcd10/fixed?n=32768&fill=77&w=16384`
- `/p/zzprobec05097cb9cb7a7f1/fixed?n=32768&fill=77&w=16384`

Both match their respective Proxy/Core trace UUIDs. Response keys are **each UUID`:2:0`**,
generation **32768**, revision **1**, final/terminal, retained disk body references with
matching message IDs/generation/prefix. Response capture sequences **13243** and **13245**;
request sequences **13242** and **13244**. This verifies post-stop association, **not**
API visibility within the deadline or a live body byte comparison.

## Stage evidence — separate clocks and explicit limitations

Both trace summaries have **overflowed=0**. Core retained **2 flows / 4 messages**,
`rows_seen=26490`. Compare final responses only; milestone entries are incomplete and
must not be stitched into a final timeline.

| Proxy final response stage (µs from enqueue attempt) | Attempt 1 | Attempt 2 |
|---|---:|---:|
| Enqueued | 3 | 3 |
| Dequeue start | 12 | 1401 |
| Seal begin | 16 | 1406 |
| Seal end | 24878 | 29460 |
| Parse end | 25020 | 29622 |
| Publish / spool admission | **25021** | **29623** |

Seal duration: **24.862 / 28.054 ms**. Proxy final response work is tens of milliseconds,
not the multi-second metadata timeout.

For **all four accepted canonical message keys**, Core reports the same batch:
`core_commit_begin@123441148`, `core_commit_end@123536334`,
`core_index_ready@123540035` µs, revision 1 / terminal true; request gen128,
response gen32768. Measured Begin→End **95.186 ms**, End→IndexReady **3.701 ms**.
Begin is seeded from the batch timestamp, not per-row arrival.

The Proxy response publish offsets are **74406223 / 83043423 µs**, versus the Core
batch begin offset **123441148 µs** on its own epoch. Those offsets suggest an
approximately **49 / 40 s** earlier untraced interval if epochs are approximately aligned;
**they are not an exact cross-process latency measurement**. Proxy tracing ends at spool
admission; spool writer sequence/fsync, delivery/queueing before the Core batch and flow
metadata indexing are not separately traced. Thus the seconds-scale path is **not
fully localized**. Do not assign the whole gap to SQLite, a worker queue, or a specific RPC.

## Shutdown: now observed, not hypothesized

Core-first stop retained. `shutdown.json` records:

- Core PID 4163812: exit **0**, forced kill **false**, stop wait **33.576 ms**.
- Proxy PID 4163811: exit **0**, forced kill **false**, stop wait **31.683 ms**.
- Core shutdown-start log: `06:03:32.320539Z`; nonempty trace:
  `06:03:32.322241Z`; joins complete and reconcile/capture/submitter/farm/server
  outcome flags all **true**.
- Proxy trace: `06:03:32.353028Z`.

No shutdown hang occurred in this run. This does not independently reproduce every
idle-stream/full-backlog shutdown scenario or establish a universal 10 s drain guarantee.

## Production and cleanup

No deployed binary, unit, listener configuration, routing/firewall/qdisc or interception
was changed. Production DB/config/auth material was not read.

- Core before/after: `fdbbad92b257e64f8bfd01c7af09f552d48eca0840a589ca49778693c2491639`.
- Proxy before/after: `0c82f9d1f0df797d832c1a219d0586a36e4ce6a56f3f47684d4d1eac383364c5`.
- Both units active, `NRestarts=0`, PIDs unchanged (684/683).
- Sorted `ss -H -lntu` before/after: **31** rows,
  `635753c037bf906e88ecdffca624f39a714a23910eacc9c7a3e399a54622b9b0`.
- Hydra NAT rules **0 before and after**. **Verification caveat:** the recorded NAT
  hashes included changing chain counters, so they differ. No counter-free before
  snapshot was retained; byte-identical rule equality is therefore **not proven** by
  this pass. Counter-normalized after hash:
  `8b6adcda8a8fa055b4fcfc442042b0a84b756c0c916bcb199a488f8edfc16152`.

After an intervening provider-limit interruption, recovery inspected the finalized unit
and logs before doing anything else: no duplicate workload or transfer. The old bridge
had already expired; fresh pinned read-only access recovered evidence. No live r9 binary
remained. Only the owned transfer stage was removed; run/source/logs and synthetic fixture
remain for investigation. r3–r8 artifacts preserved. SSH disconnected and owned replacement
bridge terminated; PID and port-file absence checked.

## Retained evidence

Remote `<run>/r9-evidence.tar`, local
`/tmp/opencode/hydra-team1-r9-evidence/evidence.tar`:
**`2ccc05f08f392c0fa701961de27d11d87e705f739e3487eef0545976d44f31b8`**.
Local extraction validated and every file checked against `evidence-sha256.json`.
Includes reports, raw synthetic process logs, shutdown records, cgroup/startup/outcome
records, selected DB metadata and production check caveat. No DB, private keys or
credentials exported.

**Next:** owner diagnosis of the metadata/pre-batch delay, then a reviewed handoff.
Full Gates 1–3/release and M2 are not authorized by this failed measurement. No product
edits, Cargo/build, local Hydra runtime, commits, pushes or subagents in this pass.

### Existing-evidence follow-up (no workload)

[`multi-backend-r9-existing-evidence-analysis.md`](multi-backend-r9-existing-evidence-analysis.md)
records **2/2 offline predicate passes** for the actual persisted probe rows, with exact
configured upstream and connection bounds. It also finds the helper's **1000-row
listing cap** versus final probe ranks **1998/1997**. Original poll snapshots/timings
were not saved, so actual metadata indexing after 8 s is **not proven** merely by the
lookup error; exclusion from the bounded listing remains a distinct explanation.
