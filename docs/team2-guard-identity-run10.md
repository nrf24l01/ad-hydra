# Team2 TB-05 distinct-UID run 10 — preflight 16/16; zstd traffic rows genuinely projected; one transient Guard-status read fails `uid_capture_works`

**Date:** 2026-12-09 (executed 2026-12-08 ~21:19–21:21 UTC)
**Status:** **BLOCKED at `distinct-uid --transport tcp` — 52 PASS / 1 FAIL.** Round 12's storage
fix is **confirmed working**: the probe reads the **zstd** layout and Core genuinely projects
traffic rows (`flows=5`, `messages=10`, `traffic_rows=5`, services `["guard-tcp"]`; `10/20` after
the negative phase). Capture is attached and durable (Core `capture_ack` 20 → 40, `capture_source`
row, `wait_for_capture` succeeded). The single FAIL, `uid_capture_works`, comes from **one Guard
`/status` read** that transiently returned `durable=false / durable_sequence=0 / spool_bytes=0`
for an instance/epoch/spool that reported `durable=true / sequence=20` **2 seconds later**. UDP,
postflight and both-transport acceptance were **NOT RUN** (stop on first FAIL); acceptance exit
code **1**. Nothing is claimed as accepted; production release remains blocked.

**Authorization:** explicit user direction (Team2 exclusive; Team1 untouched).
**Evidence:** `/tmp/opencode/team2-identity-run10-20261209-v9nahg6x/`.

## 1. Counts

| Phase | Result | Rows |
|---|---|---|
| stage (regenerated from round-12 harness) + transfer | **OK** | `source-26` 26/26 (`d537ac9f…`), `stage-all` 33/33 (`085f19da…`), 5 pins exact |
| `preflight` | **PASS rc 0** | **16/16** |
| `distinct-uid --transport tcp` | **FAIL rc 1** | 52 PASS / 1 FAIL / 0 required NOT RUN / 9 diagnostics NOT RUN |
| `distinct-uid --transport udp` | **NOT RUN** | 0 |
| `postflight` | **NOT RUN** | 0 |
| acceptance `--require-both --require-bindings` | **NOT RUN / FAIL on the only report** | **exit 1** |

Static suites: `test_uid.py` 533/0, `test_shell.sh` all passed. Preflight contract 16 rows,
`GUARD_CAP_MASK` `0xc000001000`, gates 46/7/26.

## 2. The measurement this run existed for

| Item | Measured |
|---|---|
| **`traffic_storage`** | **`"zstd"`** (`traffic_flows_zstd`/`traffic_messages_zstd`, one layout, never summed) |
| Positive | `rows=5`, `{"flows":5,"messages":10}`, services `["guard-tcp"]`, ack 20 |
| After negatives | `rows=10`, `{"flows":10,"messages":20}`, ack 40 |
| Negative peers (61003/61004/root) | `rows=0`, `{flows:0,messages:0}`, services `[]` |

So run 9's "zero rows" was a **probe layout bug, now fixed**: Core does project the in-scope
fixture traffic. The `preview_bytes=128` / classification hypotheses are **not** the failure mode.
`uid_traffic_rows_scoped` PASS.

## 3. Capture durability evidence

`attachments` ingress+egress attached on `vhid108dd004s`; `tcx_probe: ok`; instance `b0f94be1-…`,
epoch `51b43114-…`, spool hash `85f010ab…` **identical in all 8 snapshots**; Core `capture_ack`
20 → 40; `capture_source` present (`guard`, `guard_source_rows=1`); `backend_guard.connected=true`,
`applied_revision=1`; `wait_for_capture` (Core DB poll) succeeded. Guard caps
`CapInh/Prm/Eff/Bnd/Amb = 000000c000001000` (CAP_BPF+CAP_NET_ADMIN+CAP_PERFMON), `NoNewPrivs=1`.

## 4. The single FAIL — transient product `/status`, single-sample gate

`uid_capture_works` reads the `positive-after` snapshot:

```json
{"durable": false, "durable_sequence": 0, "acked_floor": 0, "spool_bytes": 0,
 "spool_epoch_id": "51b43114-…", "spool_path_hash": "85f010ab…",
 "degraded": true, "loss": [{"count": 7, "reason": "kernel_unsupported_shape"}]}
```

Timeline (same process `pid 2369157`, same instance/epoch/spool):

| time | snapshot | durable | seq | ack |
|---|---|---|---|---|
| **21:19:51** | **positive-after** | **false** | **0** | **0** |
| 21:19:53 | negative-61003-before | true | 20 | 20 |
| 21:20:24 | positive-continues | true | 20 | 20 |

The Core DB already held `flows=5, messages=10, ack=20` at the failing read (the snapshot is taken
*after* `wait_for_capture` succeeded). Mechanism from `apps/hydra-guard/src/grpc/control.rs:57-70`:
`durable` = `spool.status().durable_seq > 0` and `spool_bytes` = in-memory `status().bytes`, while
`epoch_id` comes from the persisted spool epoch — so a capture restart/cutover (Core applies
revision 1 right after connect) can momentarily serve a valid epoch with zeroed in-memory
counters, self-healing in ~2 s.

**Assessment:** not a capture failure and not the round-12 measurement error — a genuine
**product `/status` transient** combined with a **single-sample harness gate** (no confirmation
read). Reported, not worked around: no re-run, no retry-until-pass, no harness edit.

## 5. Negative telemetry (as specified)

`uid_negative_no_telemetry` **PASS**: no projected row for any negative peer (`rows=0`,
`{flows:0,messages:0}`, `services []`), no `rejected_flows`/`dropped_telemetry_events` increase,
`durable_sequence` unchanged 20 → 20. Kernel-side loss counters **recorded, not judged**
(non-monotonic): `negative-61003:kernel_unsupported_shape 9->15`, `negative-0: 15->17`.

## 6. Host integrity and secrets

Host compare before→after **all `true`** (incl. `nft`, `production_pids`). After cleanup: 0 `/run`
lab, 0 `/opt` stage, 0 `hydra-*` processes, 0 netns, 0 `vhid*` veth; `passwd`/`group` unchanged;
ids 61000–61006 never owned; no remount/bind/setcap; local pinned store untouched.
Secrets: **221 files, 0 hits**; both secret gates PASS.

## 7. Not claimed / NOT RUN

UDP, postflight and both-transport acceptance never ran. All nine diagnostics remain NOT RUN.
Prior history (runs 1–9, M1 run 3, Team1 lifecycle, collector run 3) unchanged.

## 8. Next exact step (not done here)

Pick **one** reviewed fix, do not blend:

1. **Harness:** give `uid_capture_works` a bounded confirmation read (or accept durability from
   the `wait_for_capture` success path), so a transient cutover window cannot fail a run whose
   Core DB already proves durable capture. Still fails if `durable` never becomes true.
2. **Product:** do not publish zeroed in-memory spool counters under a valid persisted epoch
   during a capture restart.

Then re-run preflight → tcp → udp (fresh token) → acceptance. No inline fix, no workaround, no
permission widening.