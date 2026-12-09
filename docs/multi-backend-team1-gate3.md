# M1 team1 Gate 3 — 128-flow performance gate result

**Status:** **FAILED** on the performance harness (`visible_traffic.py`); the separate
functional release gate (`visible_traffic_release.py`) **PASSED 22/22**. No client-visible
error occurred. Gate 3 is **not** claimed as passed.

**Date:** 2026-12-01 · **Host:** team1 `team-1`, kernel `6.8.0-149-generic`, 2 vCPU
**Run dir:** `/root/hydra-mb-run-r3-20261201T1527Z` (0700, evidence retained)
**Binaries:** r3 `1d87d339…` / `5d28f68e…` (unchanged before and after)

---

## 1. Provenance unblock (executed)

| Step | Result |
|---|---|
| Archive sha256 | `2a030865…c195` — matched |
| Stamp sha256 | `6bf5fabd…8235` — matched |
| Entry safety (pre-extraction) | 357 entries, **0** absolute/parent escapes, **0** symlink/device entries, no binaries |
| Extraction | GNU tar 1.35 (pax), into the existing r3 run root |
| Stamp in place | `target/release/.hydra-build-stamp.json` `6bf5fabd…` |
| r3 binaries after extract | `1d87d339…` / `5d28f68e…` — unchanged |
| **`provenance` helper** | `source.hash = 53983ad27756f2b34bbe13de296dae677061af950d2ccad4fb9ede0abfe02ac0`, `files = 276` — **exact match** |
| `--preflight-only` | **exit 0**, `status: pass` (previously `no_build_stamp`) |

Nanosecond mtimes survived extraction, so the fingerprint reproduced exactly.

**Git caveat, as documented:** the staged subset has no `.git`, so the helper reports
`head: ""` and `dirty: 0`. Those mean *no git metadata in this subset*, **not** a clean
checkout. The authoritative facts are the stamp (`head ff6a2ae`, `dirty 79`) and
`provenance.json`. No header, stamp or mtime was altered after verification.

`provenance_after.release_evidence: true`, `source_changed_mid_run: false`,
`source_moved_since_build: false`, `binaries_match_stamp: true`.

---

## 2. `visible_traffic.py` — FAILED (exit 1, 459 s)

Command:

```bash
systemd-run --scope -p MemoryMax=2G -p CPUQuota=200% -p MemorySwapMax=0 \
  python3 tests/e2e/visible_traffic.py --duration 120 --output <run>/artifacts/gate3-report.json
```

### What passed

- **Matrix: 15/15 cells**, every one `relay_bytes_exact: true`, including
  8 MiB and cap+1 at all three chunk sizes.
- **Forwarding: 22 406 requests, 0 errors**, 1.12 GB, 9.0 MB/s, 180 req/s.
- **Direct-vs-proxied control: 0 errors on both paths** at every level.
  (Direct 521 req/s vs proxied 135 req/s at 1 worker — expected proxy overhead, not error.)
- Provenance unchanged across the run.

### What failed

`mixed.integrity_verified == 0` at **all four** concurrency levels, so `mixed.ok` is false
and the top-level gate fails. The probe error is identical everywhere:

| Workers | probe attempts | probe error |
|---|---|---|
| 1 | 2 | `Core did not index the visible-http flow for client port 39210` |
| 16 | 2 | `… for client port 58380` |
| 64 | 2 | `… for client port 55086` |
| 128 | 2 | `… for client port 50528` |

Mechanism: `Fixture.flow()` polls `/api/v1/traffic/flows?service_id=visible-http` (newest
first, up to 1000 rows) for a row whose `client.port` matches, for **8 s** (`:581`,
`timeout=8`), twice — **not** the 20 s default used by the matrix, which passes all 15
cells. Verified against the staged copy, sha256 `b7ee9e6e…4860d`, which matches
`provenance.json` exactly (no staged diff). The release gate's own probe uses 30 s and
passes. So three different budgets guard one latency, and only the matrix's 20 s and the
release probe's 30 s clear it.

*(Correction: an earlier revision of this document said the probe allowed "20 s, twice".
That was wrong — the value is 8 s. The measured root cause is in
[`multi-backend-gate3-diagnosis.md`](multi-backend-gate3-diagnosis.md).)*

Capture coverage from the same run:

| Workers | flows inspected | without rows | messages | captured |
|---|---|---|---|---|
| 1 | 40 | 35 | 9 | 0 |
| 16 | 40 | 13 | 41 | 6 |
| 64 | 40 | 30 | 19 | 3 |
| 128 | 40 | 5 | 70 | 9 |

Proxy counters after the run: `reparse_lag 480`, `capture_store_messages 8923`,
`capture_store_bytes 216 641 527` (80.7 % of the 256 MiB quota),
`capture_store_evicted 0`, `capture_spool_degraded false`,
`indexing_dropped 0`, `rejected_flows 0`, `dropped_udp_datagrams 0`.

### Why this is reported, not explained away

The failure occurs at **workers = 1** as well as at 128, so it is not simply
load-induced indexing lag. Two candidate causes remain and neither is proven here:

1. Core's flow index genuinely lags > 20 s behind a freshly opened probe flow under this
   workload, or
2. the probe's own flow lookup is too narrow (service + client-port match over a
   paginated window) once the store holds thousands of messages.

Distinguishing them needs a targeted probe that keeps the fixture alive and re-queries
after the failure — not a rerun of the whole gate. No rerun was attempted.

---

## 3. `visible_traffic_release.py` — PASSED (exit 0, 153 s)

```bash
python3 tests/e2e/visible_traffic_release.py --output <run>/artifacts/gate3-release-report.json
```

**22/22 cases, 0 not-ok**, `status: pass`, `release_evidence: true`:

`response_128kib_final_and_exact`, `binary_1mib_final_and_exact`, `giant_8mib_exact_final`,
`giant_over_cap_incomplete`, `chunked_upload_raw_framing_exact`, `upload_2mib_capture_exact`,
`chunked_response_exact`, `expect_100_continue_exact`, `half_close_per_direction_exact`,
`malformed_body_opaque_raw_visible`, `smuggling_opaque_raw_visible`,
`opaque_response_raw_visible`, `websocket_upgrade_passthrough`, `h2_preface_raw_exact`,
`raw_protocol_opaque_visible`, `utf8_protocol_opaque_visible`, `udp_datagram_visible_exact`,
`body_route_bounds_and_errors`, `capture_status_dto_contract`,
`latest_revision_no_duplicates`, `sustained_capture_600_messages`,
**`mixed_concurrency_integrity`**.

The two harnesses disagree: the functional release gate's own mixed-concurrency integrity
case passes while the performance harness's probe cannot find its flow. That disagreement
is the headline finding, not a reason to prefer the green result.

---

## 4. Resources (measured, not assumed)

cgroup enforced, read back from `/sys/fs/cgroup`:

```
memory.max = 2147483648   (2 GiB)
cpu.max    = 200000 100000 (200%)
cpus_allowed = 0-1
```

| Metric | Value |
|---|---|
| Combined RSS peak | **128 933 888 B ≈ 123 MiB** |
| Core RSS peak | 44.7 MiB (first 18.1 → last 44.7) |
| Proxy RSS peak | 85.8 MiB (first 12.6 → last 67.7) |
| Core CPU peak | 90.5 % of one core |
| Proxy CPU peak | 72.2 % of one core |
| Core IO write | 4.55 GB |
| Proxy IO write | 363 MB |
| Host memory | 1 146 MiB used before → 1 114 MiB after |
| Host disk | 12 G free (61 %) → 11 G free (62 %) |

The scope bounds the **lab**, not the ~4 GiB VM. No memory or disk pressure was observed
and no unrelated service was affected.

---

## 5. Production untouched (before/after identical)

| Check | Before | After |
|---|---|---|
| `hydra-core` sha256 | `fdbbad92…` | `fdbbad92…` |
| `hydra-proxy` sha256 | `0c82f9d1…` | `0c82f9d1…` |
| units | active, `NRestarts=0` | active, `NRestarts=0` |
| listeners | `c8efcd64…` / 31 | `c8efcd64…` / 31 |
| NAT | `50dd8c4d…` / **0** hydra rules | `50dd8c4d…` / **0** |

Interception remains inactive as found — recorded, not repaired.

**Cleanup:** g3 staging dir removed after extraction; run dir kept (51 MiB) with attempt-1
report, release report, provenance and startup evidence; no stray processes; bridge
stopped, listener closed, port file removed.

---

## 6. Evidence on the host

```
<run>/artifacts/gate3-report-attempt1.json   first-failure report (preserved)
<run>/artifacts/gate3-report.json/report.json
<run>/artifacts/gate3-release-report.json/report.json
<run>/artifacts/gate3-provenance.json
<run>/logs/gate3-run.log, gate3-release.log, gate3-preflight2.log
```

---

## 7. Not claimed

- **Gate 3 is NOT PASSED.** The 128-flow / D5-D7 question stays open.
- No throughput or latency SLA is claimed; the latency levels recorded `null` because the
  probe never reached a terminal row.
- The 5 % capture-only goal is not restated as met.
- M2 is not started.
- No commit, push, subagent, deployment or package install.
