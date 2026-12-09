# Team1 Guard lifecycle run 5 — case 5 `upgrade_in_place` ACCEPTED after the round-6 watermark fix

**Date:** 2026-12-05
**Status:** **DONE.** Bounded TCP same-epoch `upgrade_in_place` (case 5) produced the expected
shape — **68 rows / 67 PASS / 0 FAIL / 1 pending NOT RUN** (`host_hygiene_operator`), driver
exit **3**. The fixed gate `upgrade_ack_advances_within_durable` now compares **Core DB
`capture_ack`** with the **same-epoch spool `state.durable_seq`** (`db_ack_before=20
db_ack_after=40 spool_durable=40`, epoch `d5576fa2…`) → **PASS**, with the cached REST pair as a
diagnostic only. `finalize` PASS, `acceptance ok:true`, five-case matrix **`ok:true`**, all five
green.
**Authorization:** standing explicit user authorization for Team1 (`10.58.57.1`); Guard/eBPF
only, no Proxy. No other host; nothing local. Credentials are not recorded.
**Inputs:** `scoped-rereview-round6.md` (**APPROVE** a fresh bounded case 5),
`fix-round6` (same-source ACK/durable fix) and the pair review
(`APPROVE_PAIR_FOR_BOUNDED_UPGRADE_TEST`, manifest `3e1a6c0f…`).

## 1. Staged identity — round-6 post-state

`driver.sh 6ee091b0…`, `lifecycle_lib.sh 7dd94353…`, `cases.sh ae16b5ce…` (unchanged),
`lifecycle.py 99a50d84…`, `test_lifecycle.py a8aeba5c…`, `README.md 58fd971c…` (round-6 post),
`test_shell.sh d20a807d…` (unchanged), helper `6c1d94da…`. Local suites reproduced **148 shell
checks / 0 failed** and **136 Python tests OK**; VM `bash -n`/`py_compile` clean.

**Exact pair (actual):**

| Side | SHA-256 | Size | BuildID |
|---|---|---|---|
| OLD `4438e6f0…` | `4438e6f0e9835f8c61fe57c8a070b0b0e6bb81f1c0c22451d76512e9664e556f` | 6 075 872 | `262ea302d22ba44834fa4a3db67e66949eefe210` |
| NEW `6f835ffa…` | `6f835ffa65c1eafaceb5d00140fa3e812cf85bfb0691e7162307a2e6a81203dd` | 6 075 760 | `e729f84eb2fe866388e8f2155ad81eaffc204ef2` |

Both GLIBC 2.34, both embedding `013e95e4…` (182 368). Core `89f41a8c…`, kernel object, probe,
config `705c8eda…`, pair manifest `3e1a6c0f…` (`0444` copy) and general artifact manifest
`34e1d019…` unchanged. The **historical `0444` artifact was never chmod'd** — an owned `0755`
copy was staged beside `artifact/config/` so the driver's
`$(dirname old)/../config/guard.example.toml` resolves (`guard_example_config` PASS).

## 2. Case 5 result — 68 rows: 67 PASS / 0 FAIL / 1 pending NOT RUN

Lab `/root/hydra-guard-lifecycle-20261205T163413Z-c5`, driver exit **3**, elapsed 9 s, raw status
SHA-256 `788d450f…` (14 preflight / 41 lifecycle / 13 postflight, no duplicates, no stray gates).

```
upgrade_ack_advances_within_durable  PASS
  DB ack advanced and stays within the spool durable watermark
  (db_ack_before=20 db_ack_after=40 spool_durable=40 epoch d5576fa2…;
   diagnostic api_ack=40 api_durable=40 is a cached reconcile view and is not the invariant source)
host_hygiene_operator                NOT RUN  pending external operator attestation
```

Upgrade semantics all PASS: new binary `6f835ffa…` verified; old Guard stopped cleanly
(pid 1874311); new Guard on a fresh owned pid 1874600; **preserved epoch `d5576fa2…` and
instance `guard-team1-daa238bb`**; applied 1→1; Core survived (pid 1874349); exact fixture round
trip; staged identity unchanged; `upgrade_capture_works` (events 10→20); no `spool_epoch_change`;
`upgrade_no_duplicate_rows` (events 20/20, messages 20/20, dups 0, spans 1..40 / 2..39);
`upgrade_no_extra_loss` (0 loss rows); `bad_config_refused` (`check_rc=1 run_rc=1`, socket
preserved, live Guard alive); `bad_config_rollback_state_preserved`. DB after-snapshot: single
epoch, `capture_loss: []`, `events 20 / flows 10 / messages 20`; live spool `durable_seq 40 /
resolved_through 40 / next_seq 41 / acked_floor 40 / holes_complete true`.

## 3. Finalize, acceptance and five-case matrix

`finalize` bound the immutable raw status (`788d450f…`), both host digests (`63b1f9c1…`) and
**12 source-identity files** (7 harness files + `guard-load-only` + approved pair manifest
`3e1a6c0f…` + artifact manifest `34e1d019…` + `host-snapshot.sh` + `netns-dir-state.sh`) →
`result PASS`. `acceptance --case upgrade_in_place` → **`ok:true`, `problems: []`**.

| Case | Original status path | Own attestation | green |
|---|---|---|---|
| `guard_restart_same_epoch` | `…T150401Z-c1` | run-2 case1 | **true** |
| `guard_restart_new_epoch` | `…T150600Z-c2` | run-2 case2 | **true** |
| `guard_restart_new_epoch_empty_spool` | `…T150700Z-c3` | run-2 case3 | **true** |
| `core_restart` | `…T153330Z-c4` | run-3 case4 | **true** |
| `upgrade_in_place` | `…T163413Z-c5` | run-5 case5 | **true** |

**`matrix.ok = true`**, all `problems: []`. Run-4's failing status (`07a81522…`) was not used,
not edited and not reinterpreted.

## 4. Host evidence and cleanup

Host normalised digest `63b1f9c1261d7f45…` identical before, post-driver and after (`diff`
empty); mount digest `8e303ff6…` unchanged; `/run/netns` absent → empty dir (0 entries) →
removed → absent, all stages recorded; netns 0; BPF 28/1/1/0; qdisc `9473a0ac…` unchanged;
production `hydra-core` 684 / `hydra-proxy` 683 (fresh read) untouched, no `hydra-guard`;
iptables/nft identical; Docker 8; 0 lab processes. Host-after evidence (16:34:36) postdates the
raw status (16:34:22). No production binary or unit upgraded (lab-side copies only).

## 5. Limits / not claimed

Bounded **TCP same-epoch** upgrade only; no UDP or stale-epoch-mismatch claim (cases 2/3 cover
epoch behaviour). `mtime` is a sanity bound; `holes_complete` is copied not type-validated and
CRC32C is not recomputed. No production upgrade, restart-recovery, release or whole-product
claim. Mirroring (blocked on auth), collector, saturation/loss, distinct-UID, resources/soak,
bundle and production readiness remain **NOT RUN**.

Evidence: `/tmp/opencode/team1-lifecycle-run5-20261205-906d5717/report.md`.
