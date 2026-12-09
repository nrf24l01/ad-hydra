# Team1 Guard lifecycle run 2 — cases 1–3 accepted, case 4 blocked by a harness spool-reader defect

**Date:** 2026-12-05
**Status:** **BLOCKED at case 4**, with **cases 1–3 accepted**. Each of cases 1–3
reached machine acceptance `ok:true` with a post-run host attestation. Case 4
(`core_restart`) hit a **real gate FAIL** that is a **harness defect, not a product
defect**: a shell helper reads `durable_seq` from the wrong level of the spool JSON,
so its wait can never succeed. Stopped at that failure; no attestation fabricated,
no harness edit, no retry.
**Authorization:** standing explicit user authorization for Team1 (`10.58.57.1`);
Guard/eBPF only, no Proxy. No other host; nothing local. Credentials are not
recorded in this file or any artifact.
**Inputs:** `/tmp/opencode/guard-lifecycle-review-20261205/scoped-rereview-round3.md`
(**APPROVE** the bounded cases 1–4; F1/F2 verified fixed; runtime NOT RUN) and the
round-3 fix package. Prior run 1 is not reinterpreted or reused.

## 1. Staged identity — all hashes match the accepted round-3 manifest

| File | SHA-256 |
|---|---|
| `driver.sh` | `7551e1a2b5f9ae1fe80a4aed8aa1dd1159534955e0ef32211c25232b07fee52a` |
| `lifecycle_lib.sh` | `1c32925080d548dc52327da3ce1cb90b6f1f0592f7cfcaa26a7abe411d98d760` |
| `lifecycle.py` | `9896fb557b6f3949679587bc13b94916b18877bf5198b6cfce683276a2de2ee6` |
| `test_lifecycle.py` | `b30d17c3ff5731b7850ab515d9773f25229eec97983c8cdc9350d46a0ed5f5d4` |
| `test_shell.sh` | `b9700dbe5e935f66fb9e3e365e88928bbec5378083cadf8c6f0dd84322a2abf4` |
| `README.md` | `da6923e4effbb0885b030ab29ed3fd1da3c50f0fcecac94f4070cf4dea0b8fd4` |
| `cases.sh` | `b8deaf80c66937c98318cb1577157cf093158d946f765d4cd78c1c828439bf16` (unchanged) |

Artifacts unchanged and re-hashed both ends: Guard `6f835ffa…` (6 075 760,
GLIBC 2.34), Core `89f41a8c…` (23 741 976, 2.39), kernel object `013e95e4…`
(182 368, embedded at offset 495 225), probe v4 `6c1d94da…` (967 560, 2.34),
config `705c8eda…` (4 498), manifest `34e1d019…`. Local suites reproduced
**124 shell checks / 0 failed** and **96 Python tests OK**. On the VM the old
`--host-*-digest` flags are correctly refused (`rc=2`), `host_hygiene_operator`
is in the lifecycle phase as pending, and `no_unowned_lab_process` is postflight
only — F1/F2 confirmed live.

## 2. Results

| # | Case | Driver | Raw gates | Finalize | Acceptance |
|---|---|---|---|---|---|
| 1 | `guard_restart_same_epoch` | exit 3 | 65 rows: 64 PASS / 0 FAIL / 1 NOT RUN (host pending), no dup | PASS | **`ok:true`** |
| 2 | `guard_restart_new_epoch` | exit 3 | 67 rows: 66 PASS / 0 FAIL / 1 NOT RUN, no dup | PASS | **`ok:true`** |
| 3 | `guard_restart_new_epoch_empty_spool` | exit 3 | 66 rows: 65 PASS / 0 FAIL / 1 NOT RUN, no dup | PASS | **`ok:true`** |
| 4 | `core_restart` | **exit 1** | 63 rows: 46 PASS / **1 FAIL** / 16 NOT RUN | not run | not accepted |
| 5 | `upgrade_in_place` | — | **NOT RUN** — no distinct approved old/new pair | — | excluded |

Driver exit 3 in cases 1–3 is the documented pending host attestation, not a
failure; the two-phase `finalize` + `acceptance --attestation` then produced
`ok:true`.

**Case 1 (same epoch):** epoch `8e3e7ad4…` preserved (api = latest_source),
instance `guard-team1-db55365b` preserved, durable 0→40, ACK 20→40, applied
revision 1/1, resume from committed cursor with 0 duplicate rows, no epoch-change
loss, one `capture_source` row.

**Case 2 (new epoch):** E1 `bd1f3555…` → E2 `fc325a48…`, 10 events / 10 messages,
**first new-epoch sequence = 1**, **exactly one `spool_epoch_change` marker**
(range 1..1; presence/range asserted only, never a lost-packet count), **old epoch
not ACKed** (20→20), one source row per epoch, no silent merge, stream not refused.

**Case 3 (empty new spool):** E1 `6bb165d8…` → E2 `89cec2ac…`; bounded 10 s /
21-sample idle window with **no error, no premature ACK, no reset row**; then
**first batch seq 1** and the **reset row present with the first batch**; old epoch
not ACKed.

**Case 4 (Core restart): FAIL — harness defect.** `core_stopped_clean` PASS, then
`core_restarted` FAIL "Guard durable_sequence did not advance while Core was down",
and 15 case-specific gates NOT RUN. The product behaved correctly:
`spool/state.json` showed `durable_seq 40 / acked_floor 20 / holes_complete`, the
during-Core-down client echoed 5/5 exchanges exactly, and ACK correctly stayed at
20. Root cause: `lifecycle_lib.sh:813-823` `lifecycle_spool_durable` reads
`data.get("durable_seq")` at the **top level**, but the real file nests it under
`state` (`lifecycle.py:2089` reads it correctly). A read-only replay returns **0**
instead of **40**, so `lifecycle_wait_spool_durable` (requires `> 0`) always times
out at 60 s. The helper is used **only** by `case_core_restart`
(`cases.sh:424,432`), which is why cases 1–3 were unaffected. Not fixed here.

## 3. Host evidence and cleanup

Raw host snapshots were taken **outside** the lab namespace before and after each
case with a deterministic counter-normalised script (mounts, netns, BPF
programs/maps/links/pins, qdisc, routes, addresses, production PID identities,
listeners, iptables/nft normalised, Docker), plus paired raw audit files.

| Measurement | Before | After all cases |
|---|---|---|
| normalised host digest | `63b1f9c1261d7f45…` | `63b1f9c1261d7f45…` (identical every case) |
| mount digest | `8e303ff6…c685c` | `8e303ff6…c685c` |
| `/run/netns` | absent | absent (empty dir removed after each case) |
| `ip netns list` | 0 | 0 |
| BPF progs/maps/links/guard/pins | 28/1/1/0/0 | same |
| qdisc | `9473a0ac…` | same |
| production PIDs / listeners | core 684, proxy 683, 31 | same, no `hydra-guard` |
| iptables / nft | `dc7db177…` / `843395f2…` | identical |
| Docker | 8 | 8 |

The empty `/run/netns` directory the driver leaves is recorded per stage in
`case<N>/netns-dir-state.txt` (before / post-driver / after-owned-cleanup) and was
removed only because it was empty and the baseline had none. Every driver case
reported `owned_resources_released`, `netns_dir_cleanup`, `no_unowned_lab_process`,
`no_stale_lab_mount` and all nine `production_*_unchanged` PASS. Production
Core/Proxy were never signalled. Run-1 and all prior run-4…run-8 labs are untouched.

## 4. Matrix

`matrix` over the four supported cases returns **`ok:false`**: three green
(`guard_restart_same_epoch`, `guard_restart_new_epoch`,
`guard_restart_new_epoch_empty_spool`), `core_restart` not green (real FAIL plus
missing attestation), `upgrade_in_place` `covered:false` (NOT RUN — the historical
`4438e6f0…` is not automatically an approved upgrade pair).

## 5. Not run / not claimed

No restart-recovery, upgrade, mirroring, saturation/loss, distinct-UID,
resource/soak, mixed Core+Proxy or production-readiness claim. Case 5 remains
**NOT RUN**. This is a bounded lifecycle slice — **not** whole-product completion
and **not** a release approval.

## 6. Next exact task

Harness owner fixes `lifecycle_spool_durable` to read `state.durable_seq` (matching
`lifecycle.py:2089`) and adds a shell regression test on the real nested schema;
scoped re-review; then a fresh `core_restart` run with its own attestation and a
complete four-case matrix. No product, kernel, pin or artifact change is implied.

Evidence: `/tmp/opencode/team1-lifecycle-run2-20261205-5654a2b3/report.md`.