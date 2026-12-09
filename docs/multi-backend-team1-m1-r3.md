# M1 team1 runtime gate — r3 result

**Status:** Gate 1 **PASSED**, Gate 2 **PASSED**, Gate 3 **BLOCKED** by the harness's own
build-stamp rule. M1 runtime acceptance for Gates 1–2 is **PASSED**; the 128-flow gate is
still open and is not claimed.

**Date:** 2026-12-01 · **Host:** team1 `team-1`, kernel `6.8.0-149-generic`, 2 vCPU
**Artifacts:** `/tmp/opencode/hydra-m1-artifacts-r3` (r3)
**Run dir on host:** `/root/hydra-mb-run-r3-20261201T1527Z` (0700, evidence retained)

---

## 1. Result

| Gate | Result | Detail |
|---|---|---|
| Startup probe | **PASS** | both binaries `--help` and `--version` exit 0 under cgroup |
| CLI bootstrap | **PASS** | `create user` exit 0, DB + key created |
| Gate 1a `m1_mixed` | **PASS** | 3/3 cases, exit 0 |
| Gate 1b `m1_backend_registry` | **PASS** | 2/2 cases, exit 0 |
| Gate 2 (six suites) | **PASS** | 6/6 exit 0, no skips |
| Gate 3 (128-flow) | **BLOCKED** | `no_build_stamp` (exit 2) — see §6 |

---

## 2. Artifact identity

| Binary | sha256 | bytes | ELF |
|---|---|---|---|
| `hydra-core` | `1d87d339…a44dc6b` | 22 246 352 | `e_type=3` DYN, static-PIE |
| `hydra-proxy` | `5d28f68e…6076ea9` | 12 839 616 | `e_type=3` DYN, static-PIE |

Combined 35 085 968 B. Both `static-pie linked`, `PT_DYNAMIC` present, stripped, with
BuildIDs recorded in `startup-*.txt`. Transfer bundle `ed06d3e4…` verified on host before
extraction; per-file hashes re-verified after.

`hydra-proxy-pre-m1` was copied read-only from `/usr/local/bin/hydra-proxy`
(`0c82f9d1…`) — the deployed binary, never stopped or replaced.

---

## 3. Startup probe (executed before any gate)

```
hydra-core   --help    -> exit 0
hydra-core   --version -> exit 0
hydra-proxy  --help    -> exit 0
hydra-proxy  --version -> exit 0
```

All four under `MemoryMax=2G CPUQuota=200% MemorySwapMax=0`.

`--version` **is** supported: both binaries declare `#[command(version, …)]`
(`apps/hydra-core/src/app.rs:12`, `apps/hydra-proxy/src/main.rs:4`), clap 4 with `derive`.

CLI bootstrap: `hydra-core create user probe-cli …` → exit 0, printed a user UUID, created a
290 816 B database and the key file. Probe directory removed immediately.

---

## 4. Gate 1 — M1 acceptance (PASSED)

`m1_mixed.py`: **3 tests, OK**
- a: proxy-only snapshot applies — `apply_status == "applied"`
- b: mixed snapshot — proxy subset applied at the new revision, Guard service
  `applied_enabled == null`, `applied_revision == 0`, persisted last-good has no `"guard"`
- c: pre-M1 Proxy accepts Core's scoped request

`m1_backend_registry.py`: **2 tests, OK**
- d: backfill/idempotence — `backend_instances after fresh apply = [('proxy', 1, 1)]`,
  after backfill `[('proxy', 1, 1)]`; no Guard row invented, restart idempotent
- e: cross-backend filter → **400**, body:
  `"filter … spans services of two backends (proxy and guard); one filter can only be
  applied by one data plane"` — nothing stored

---

## 5. Gate 2 — regression suites (PASSED)

| Suite | Exit | Time | Result |
|---|---|---|---|
| `relay` | 0 | 11 s | OK |
| `proxy_runtime` | 0 | 9 s | 8192 verified exchanges @ 128 sessions, 1 and 2 workers |
| `udp_history` | 0 | 6 s | OK |
| `udp_accounting` | 0 | 10 s | OK |
| `capture_relay` | 0 | 2 s | OK |
| `utf8_dense_telemetry` | 0 | 17 s | OK |

Zero skip mentions across all six logs. `proxy_runtime` is a metrics harness, not
unittest: exit 0 with 8192/8192 verified exchanges on both affinity configurations.

---

## 6. Gate 3 — 128-flow gate (BLOCKED, not run)

`visible_traffic.py --preflight-only` exits **2** with:

```json
{"status": "blocked", "blocked": {"code": "no_build_stamp",
 "detail": "no build stamp for release; build the binaries and record their provenance
            with `python3 tests/fixtures/visible_traffic_harness.py stamp release`"}}
```

The harness refuses to run without `.hydra-build-stamp.json` next to the binaries, and
`write_build_stamp()` computes `source_fingerprint()` from `apps/hydra-core`,
`apps/hydra-proxy` and `crates` — i.e. it needs the source tree, which was deliberately
not copied to the host. The harness calls a guessed stamp a false claim, so none was
fabricated.

**Unblock options for the build owner:** ship the stamp alongside the binaries, run the
128-flow gate on the build host, or authorise staging the source tree for this purpose.

This is a designed refusal (exit 2 = blocked), not a pass and not a skip.

---

## 7. Resources

| Metric | Value |
|---|---|
| Bound | `MemoryMax=2G CPUQuota=200% MemorySwapMax=0` per scope (lab, not the ~4 GiB VM) |
| Host memory | 1 121 MiB used before → 1 128 MiB after |
| Disk | 12 G free, 60 % → 61 % used |
| Run dir | 46 MiB (logs + artifacts + staged copies) |
| Strays | none |

No memory or disk pressure observed; no unrelated service affected.

---

## 8. Production untouched (before/after identical)

| Check | Before | After |
|---|---|---|
| `hydra-core` sha256 | `fdbbad92…` | `fdbbad92…` |
| `hydra-proxy` sha256 | `0c82f9d1…` | `0c82f9d1…` |
| units | active, `NRestarts=0` | active, `NRestarts=0` |
| listeners | `c8efcd64…` / 31 | `c8efcd64…` / 31 |
| NAT | `50dd8c4d…` / **0** hydra rules | `50dd8c4d…` / **0** |

Interception remains inactive as found — recorded, not repaired.

**Cleanup:** r3 stage dir removed after the binaries were copied into the run lab; run lab
kept as evidence; no stray processes; bridge stopped, listener closed, port file removed;
local staging deleted.

---

## 9. Not claimed

- Gate 3 is **NOT RUN** and the 128-flow / D5-D7 finding stays open.
- No throughput, latency or performance number is claimed.
- M2 is not started.
- No commit, push, subagent, deployment or package install.