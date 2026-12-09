# Team2 TB-05 distinct-UID run 13 — both transports PASS (53/53 each), postflight 7/7 both, acceptance PASS (rc 0)

**Date:** 2026-12-09 (executed 2026-12-08 ~22:17–22:23 UTC)
**Status:** **DONE — the bounded distinct-UID runtime gate passed end to end.** Preflight **16/16
PASS**; **TCP 53 PASS / 0 FAIL (rc 0)**; **UDP 53 PASS / 0 FAIL (rc 0)**; postflight **7/7 PASS on
both**; acceptance `--require-both --require-bindings` **PASS, exit 0**. This is the first run to
complete both transports and the acceptance step. The nine diagnostics remain **NOT RUN** and are
not claimed. This is **not** a whole-product or release approval; no self-approval.

**Authority:** `.review-20261208/uid-round15/review.md` — APPROVE_FOR_BOUNDED_TEAM2_UID_RUN.
**Authorization:** explicit user direction (Team2 exclusive; Team1 untouched).
**Evidence:** `/tmp/opencode/team2-identity-run13-20261209-476ncnou/`.

## 1. Counts

| Phase | Result | Rows |
|---|---|---|
| stage (regenerated from round-15 harness) + transfer | **OK** | `source-26` 26/26 (`a2918264…`), `stage-all` 33/33 (`2a920e57…`), 5 pins exact |
| `preflight` | **PASS rc 0** | **16/16** |
| `distinct-uid --transport tcp` | **PASS rc 0** | **53 PASS / 0 FAIL** / 9 diagnostics NOT RUN |
| `distinct-uid --transport udp` | **PASS rc 0** | **53 PASS / 0 FAIL** / 9 diagnostics NOT RUN |
| postflight rows | **PASS** | **7/7 on both transports** |
| acceptance `--require-both --require-bindings` | **PASS** | **exit 0** |

Static suites `test_uid.py` 592/0, `test_shell.sh` all passed. Contracts unchanged (16 preflight
rows, `GUARD_CAP_MASK` `0xc000001000`, gates 46/7/26).

**Postflight note.** A standalone `--phase postflight` refuses a pre-existing evidence root by
design (rc 2, stale-reuse guard); the seven postflight gates are written by the case phase into the
bound `status.tsv` — **7/7 PASS** on both transports.

## 2. Root-peer classification

`uid_root_not_authorized` **PASS on both** transports via the **status-failure** shape:
*"negative-0: OS connect succeeded + Guard status failure (drop)"*. Measured: OS connect
`connected_then_eof`, `bytes_sent=0`, identity uid 0/gid 0/groups [61000]; Core `last_error` =
`guard status failed: … "transport error"`; `guard_source_rows=0`; `traffic_rows=0`. The round-15
**bare-string acceptance path was not exercised** this run (both transports produced the status
shape); its unconditional FAIL conditions did not fire.

## 3. Transients recorded

- **TCP:** durable `seq=20 ack=20` after **1324 ms** (first sample durable=False seq=0); rows 5/10.
- **UDP:** durable `seq=14` after **1293 ms**, then **advanced to `seq=16` at 12118 ms**, ACK
  compared against the latest value; rows 2/12.

## 4. traffic_storage and counts

| Item | TCP | UDP |
|---|---|---|
| `traffic_storage` | **zstd** | **zstd** |
| Positive flows / messages / rows | 5 / 10 / 5 | 2 / 12 / 2 |
| After negatives flows / messages | 10 / 20 | 4 / 24 |
| Core `capture_ack` positive → after | 20 → 40 | 16 → 30 |
| Negative peers rows | 0 / 0 / 0 | 0 / 0 / 0 |
| `durable_sequence` (max) / `acked_floor` | 20 / 20 | 16 / 16 |
| Guard caps (all five) / `NoNewPrivs` | `000000c000001000` / 1 | `000000c000001000` / 1 |

## 5. Acceptance

```
$ python3 verify_uid.py acceptance --require-both --require-bindings \
    --bindings <tcp>/artifacts/run-bindings.json --bindings <udp>/artifacts/run-bindings.json \
    <tcp>/status.tsv <udp>/status.tsv
PASS distinct-uid acceptance
ACCEPTANCE_RC=0
```

Both status files are 53 PASS / 0 FAIL; both bindings re-hashed cleanly.

## 6. Host integrity and secrets

Host compare before→after **all `true`**. After cleanup: 0 `/run` lab, 0 `/opt` stage, 0 `hydra-*`
processes, 0 netns, 0 `vhid*` veth; `passwd`/`group` unchanged; ids 61000–61006 never owned; no
remount/bind/setcap; local pinned store untouched. Secrets: **101 files, 0 hits**; both secret gates
PASS on both transports.

## 7. Not claimed / NOT RUN

The nine diagnostics remain **NOT RUN** on both transports and are **not** claimed:
`uid_kernel_capability_probe`, `uid_worker_isolation`, `uid_collector_isolation`,
`uid_systemd_unit_behavior`, `uid_tls`, `uid_db_wal_shm_mode`, `uid_journald_secret_scan`,
`uid_git_provenance`, `uid_production_account_provisioning`. No whole-product or release claim —
this is the bounded TB-05 distinct-UID runtime gate only. Prior history (runs 1–12, M1 run 3,
Team1 lifecycle, collector run 3) unchanged.

## 8. Defects

**None observed in this run.** Round 15's `_negative_refusal` behaved correctly (unconditional
FAILs evaluated before the shape decision and not fired; root PASSed on the status shape). No
harness bypass, no retry-until-pass, no inline edit.