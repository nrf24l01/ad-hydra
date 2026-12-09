# Team2 TB-05 distinct-UID run 9 — preflight 16/16; Guard attaches with CAP_PERFMON and capture is durable; TCP blocked by zero projected traffic rows

**Date:** 2026-12-09 (executed 2026-12-08 ~20:56–21:05 UTC)
**Status:** **BLOCKED at `distinct-uid --transport tcp`.** The DECISIONS 047 capability change
**works**: preflight is **16/16** (rc 0), `exec_stage_permitted` and `uid_guard_caps_exact` PASS,
the Guard attaches the TCX program and capture becomes **durable** (`durable_sequence` 20→40,
`acked_floor` 40). The TCP case then failed **rc 1** with **49 PASS / 4 FAIL / 0 required NOT RUN /
9 diagnostics NOT RUN**, because Core projects **zero traffic rows** despite ACKing 40 capture
records, and the capture reports `degraded: true` with `kernel_unsupported_shape` losses. UDP,
postflight and a both-transport acceptance were **NOT RUN** (stop on first FAIL); acceptance exit
code **1**. Nothing is claimed as accepted; production release remains blocked.

**Authorization:** explicit user direction (Team2 exclusive; Team1 untouched).
**Evidence:** `/tmp/opencode/team2-identity-run9-20261208-qkye4glt/`.

## 1. Counts

| Phase | Result | Rows |
|---|---|---|
| stage (regenerated from round-11 harness) + transfer | **OK** | `source-26` 26/26 (`acdb7010…`), `stage-all` 33/33 (`9a31d315…`), 5 pins exact |
| `preflight` | **PASS rc 0** | **16/16** |
| `distinct-uid --transport tcp` | **FAIL rc 1** | 49 PASS / 4 FAIL / 0 required NOT RUN / 9 diagnostics NOT RUN |
| `distinct-uid --transport udp` | **NOT RUN** | 0 |
| `postflight` | **NOT RUN** | 0 |
| acceptance `--require-both --require-bindings` | **NOT RUN / FAIL on the only report** | **exit 1** |

Static suites: `test_uid.py` 477/0, `test_shell.sh` all passed. Local pinned store
`/var/tmp/hydra-pinned-20261208` untouched (tarball still `ffa0a957…`).

## 2. Preflight — 16/16 PASS

All rows PASS; `exec_stage_permitted` PASS (uid-0 row declares `--allow-uid-zero`, non-root rows
capless at execve, 61003 denied on main / allowed on client, stages removed);
`guard_embeds_object` PASS (`013e95e4…`). `/opt` residue after preflight: none.

## 3. Capture attached and became durable — DECISIONS 047 confirmed

Guard live capability vectors (`artifacts/proc/guard-status.txt`), all five identical:

```
CapInh/CapPrm/CapEff/CapBnd/CapAmb = 000000c000001000   (CAP_BPF 39 + CAP_NET_ADMIN 12 + CAP_PERFMON 38)
NoNewPrivs: 1 ; Uid 61001 ; Gid 61000
```

`uid_guard_caps_exact` **PASS** (exact match, not subset), `uid_guard_caps_least` **PASS**,
`uid_guard_identity` **PASS** (pinned bytes from `/opt/hydra-guard-uid-bin-73a916a9/hydra-guard`).

Guard capture status (`positive-continues`): `attachments` ingress+egress **attached** on
`vhid73a916a9s`, `tcx_probe: ok`, `durable: true`, `durable_sequence: 40`, `acked_floor: 40`,
but **`degraded: true`** with `loss = kernel_preview_truncated 12, kernel_scope_miss 2,
kernel_unsupported_shape 24`. Guard log: `INFO guard capture started from startup snapshot
revision=1 started=true`. Core: `connected=true`, `applied_revision=1`, `capture_source` row
present, `capture_ack.last_committed_sequence=40`. The fixture in-scope round trip succeeded.

`uid_production_unchanged` now **PASS** (round-11 fix confirmed; host compare all-`true`).

## 4. The 4 FAILs

| Gate | Measured |
|---|---|
| `uid_capture_works` | `Core traffic rows are empty: {}` |
| `uid_traffic_rows_scoped` | `traffic service ids [] != ['guard-tcp']` |
| `uid_positive_continues_after_negative` | `post-negative traffic rows are empty: {}` |
| `uid_negative_no_telemetry` | `negative-61004: loss counters changed` |

Core DB snapshot (`artifacts/db/positive.json`): `capture_ack[0].last_committed_sequence=40`,
`capture_source` row present, `guard_source_rows=1`, but **`traffic_rows=0`,
`traffic_counts={}`, `traffic_services=[]`**. Core consumed and ACKed 40 capture records yet its
own `traffic_flows`/`traffic_messages` tables (queried directly by the harness) are empty — a
product-side capture→ingest→projection outcome, not a harness measurement error.

`uid_negative_no_telemetry` failed because `kernel_unsupported_shape` moved `18 → 19` across the
61004 probe; that counter is **non-monotonic across snapshots** (`20 → 18 → 18 → 19`), so it is
not a stable per-instance total.

## 5. Assessment

- **Primary (product):** persistent `degraded: true` with `kernel_unsupported_shape` (18–24) and
  `kernel_preview_truncated` (6–12) losses, and **zero projected traffic rows despite 40 ACKed
  records**. Fails the capture/ACK gate set.
- **Attribution limit (stated):** `apps/hydra-guard/src/capture/mod.rs::normalize` collapses both
  "kernel marked `UnsupportedShape`" and "scope `match_packet` returned `None`" into
  `unsupported_shape`, and `preview_bytes=128` truncates the 129–200-byte fixture payloads. The
  harness deletes the lab/DB and the stop rule forbids re-running, so the split between
  "classification discarded the fixture packets" and "projection dropped in-scope records" is
  **not** attributed further. Recommended (non-workaround) harness improvement: retain a bounded
  spool sample + Core `traffic_*` counts on failure.
- **Secondary (harness measurement):** `uid_negative_no_telemetry` compares volatile,
  non-monotonic kernel loss counters and can FAIL on movement unrelated to the probe. Worth making
  counter-stable in a later round; it is not the blocker.

## 6. Host integrity and secrets

Host compare `before → after`: **all `true`** (including `nft` and `production_pids`).
After cleanup: 0 `/run` lab, 0 `/opt` stage, 0 `hydra-*` processes, 0 netns, 0 `vhid*` veth;
`passwd`/`group` unchanged; ids 61000–61006 never owned; no remount/bind/setcap.
Secrets: **219 files, 0 hits**; `uid_jwt_not_in_logs` and `uid_password_not_in_argv_env_logs` PASS.

## 7. Not claimed / NOT RUN

UDP, postflight and both-transport acceptance never ran. All nine diagnostics remain NOT RUN
(`uid_kernel_capability_probe`, worker/collector isolation, systemd, TLS, DB WAL/SHM, journald,
git provenance, account provisioning). Prior history (runs 1–8, M1 run 3, Team1 lifecycle,
collector run 3) unchanged.

## 8. Next exact step (not done here)

Investigate the product capture→projection path with retained spool + Core counts, discriminating
classification-loss vs projection-drop; then re-run preflight → tcp → udp (fresh token) →
acceptance. Separately, make `uid_negative_no_telemetry` counter-stable. No inline fix, no
workaround, no permission widening.