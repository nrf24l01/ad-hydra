# Team1 Guard lifecycle run 3 — fresh `core_restart` accepted; four supported cases green

**Date:** 2026-12-05
**Status:** **DONE_WITH_CONCERNS.** The fresh `core_restart` (case 4) ran clean and is
**accepted (`ok:true`)**, closing the run-2 blocker. All **four supported cases are
green** with `problems: []` under the round-4 evaluator. The harness's *aggregate*
`matrix.ok` is `false` **solely** because `upgrade_in_place` (case 5) has no status
file — NOT RUN by design and required to stay so by this task. No case-4 or
case-1/2/3 defect, no matrix relaxation, no harness edit.
**Authorization:** standing explicit user authorization for Team1 (`10.58.57.1`);
Guard/eBPF only, no Proxy. No other host; nothing local. Credentials are not
recorded in this file or any artifact.
**Inputs:** `/tmp/opencode/guard-lifecycle-review-20261205/scoped-rereview-round4.md`
(**APPROVE** a fresh `core_restart` + reuse of the accepted run-2 cases 1–3) and the
round-4 fix package. Run-2 remains the historical record of the case-4 failure and is
not rewritten.

## 1. Staged identity — matches the accepted round-4 post-state

| File | SHA-256 |
|---|---|
| `driver.sh` | `7551e1a2b5f9ae1fe80a4aed8aa1dd1159534955e0ef32211c25232b07fee52a` (unchanged) |
| `lifecycle_lib.sh` | `7dd943537e19f9a6016884deb19888beae32078f47fb078c95d5da37bac81f92` |
| `cases.sh` | `d01bae77b9795960c769575a4aa3ca4d889f7b9a30d67518b6d63c89988a90b7` |
| `lifecycle.py` | `14eb132cf3737e7b23de01eb66d5dd55f671ce005469d4f899423b2655aac391` |
| `test_lifecycle.py` | `d06cb3792c0e800abca48fd5fe12690bce1a32ba48414622320ebcd657a51133` |
| `test_shell.sh` | `d20a807d07475e5263f54b376a9d745ccd2f8dc413bf4faf4029814da623b45b` |
| `README.md` | `924b5a60dfe96dc73712c46964ec2ab354a3356a6e73bba49f8315f60b9e1b76` |

Artifacts unchanged and re-hashed both ends: Guard `6f835ffa…` (6 075 760, GLIBC 2.34),
Core `89f41a8c…` (23 741 976, 2.39), kernel object `013e95e4…` (182 368, embedded at
offset 495 225), probe v4 `6c1d94da…` (967 560, 2.34), config `705c8eda…` (4 498),
manifest `34e1d019…`. Local suites reproduced **148 shell checks / 0 failed** and
**107 Python tests OK**. Replaying the round-4 readers on the preserved run-2 case-4
spool file returns the real nested values (envelope v2, `durable_seq 40`,
`acked_floor 20`); the removed `--host-*-digest` flags are still refused (`rc=2`).

## 2. Fresh `core_restart` (case 4): PASS

Lab `/root/hydra-guard-lifecycle-20261205T153330Z-c4`, fresh, serial, in the 2 GiB /
200 % scope with the `scope=guard-lifecycle` attestation. Driver exit **3** (pending
host attestation only). Raw status **63 rows: 62 PASS / 0 FAIL / 1 NOT RUN**, no
duplicate gates, only `preflight`/`lifecycle`/`postflight`.

Key gates: `core_stopped_clean` PASS; `core_pid_replaced_owned` PASS (1847803 →
1848210, both tracked); `core_restarted` PASS (API ready, Guard reattached, epoch
`6583849f…`); `guard_survives_core_restart` PASS; `fixture_round_trip_after_core_restart`
PASS; `core_restart_persisted_epoch` PASS; `core_restart_resume_from_committed_cursor`
PASS (ack_floor 20, max 20→60, rows ≤ ack 10→10); `core_restart_no_duplicate_rows`
PASS (0/0); `core_restart_ack_advances` PASS (20→60); `core_restart_no_epoch_change`
PASS (0 reset rows); **`capture_continued_while_core_down` PASS (spool durable 20→40)**
— the exact run-2 blocker; `core_restart_no_loss` PASS (0 rows);
`core_restart_identity_matches` PASS.

Data: during-Core-down client 5/5 exact exchanges; spool ended nested `durable_seq 60 /
acked_floor 60 / holes_complete true`; API before `durable 0 / acked 0`, after
`durable 40 / acked 20`, **same epoch** (no reset).

**Finalize** with the full round-4 source identity (`driver.sh`, `lifecycle.py`,
`lifecycle_lib.sh`, `cases.sh`, `README.md`, `test_lifecycle.py`, `test_shell.sh`,
`artifact-manifest.json`, `host-snapshot.sh`) → **PASS**, exit 0, raw status sha256
`ebb2c559…` bound. **Acceptance `ok:true`, exit 0, `problems: []`.**

## 3. Host evidence and cleanup

Raw host snapshots outside the lab namespace before and after the case (deterministic
counter-normalised evidence plus paired raw audit files):

| Measurement | Value |
|---|---|
| host-before / host-after normalised sha256 | `63b1f9c1261d7f45a176fca8835352cdeacaf9a3f76ccfdb0cd7617585c575ae` (both) |
| `diff` | empty (byte-identical) |
| mount digest | `8e303ff6…c685c` unchanged |
| `/run/netns` | absent → empty dir after driver → removed → absent |
| netns list | 0 |
| BPF progs/maps/links/guard/pins | 28/1/1/0/0 |
| qdisc | `9473a0ac…` unchanged |
| production PIDs / listeners | core 684, proxy 683, 31, no `hydra-guard` |
| iptables / nft (normalised) | `dc7db177…` / `843395f2…` identical |
| Docker | 8 |

The `/run/netns` directory lifecycle is recorded per stage (`absent` → `present
entries=0 mount=0` → `absent`), so the transient empty directory is not hidden. The
driver reported `owned_resources_released`, `netns_dir_cleanup`,
`no_unowned_lab_process`, `no_stale_lab_mount` and all nine `production_*_unchanged`
PASS. Production Core/Proxy were never signalled.

## 4. Four-case matrix

| Case | covered | green | not_run | problems |
|---|---|---|---|---|
| `core_restart` (fresh) | true | **true** | false | `[]` |
| `guard_restart_new_epoch` (run-2 original) | true | **true** | false | `[]` |
| `guard_restart_new_epoch_empty_spool` (run-2 original) | true | **true** | false | `[]` |
| `guard_restart_same_epoch` (run-2 original) | true | **true** | false | `[]` |
| `upgrade_in_place` | **false** | false | **true** | `no status file supplied` |

Per-case acceptance under the round-4 evaluator: all four `ok:true` with `problems: []`
(65 / 67 / 66 / 63 rows). Run-2 cases 1–3 were **not re-run** and their original raw
statuses and attestations were **not modified** (status sha256 `dc3d01dc…`,
`555cb615…`, `4d26d67f…`; attestations `316da4b4…`, `9a934035…`, `40f5037f…`).

`upgrade_in_place` is NOT RUN by design: `plan` returns `supported=false`, "no distinct
approved old/new Guard pair supplied; a same-artifact restart is not an upgrade".

**Why the aggregate `matrix.ok` is `false`:** `matrix()` computes
`ok = all(green)` over **all five** cases, so an uncovered case 5 forces `false`. The
harness's own tests assert this (`test_matrix_never_assumes_a_missing_case` expects
`ok == False` with a case missing; `test_matrix_is_green_only_when_all_five_cases_are_green`
shows `ok == True` only with five), and the README says a missing case is NOT RUN. A
literal `matrix.ok:true` is therefore unattainable while case 5 stays NOT RUN; nothing
was edited to force it.

## 5. Evidence limits

1. Aggregate `matrix.ok` is all-five-green by design; the four-case result is reported
   per case.
2. `finalize` does not itself require the other internal gates (round-3 minor 1); not an
   issue here (0 FAIL, exactly one NOT RUN) and acceptance checks each gate independently.
3. `mtime` is a sanity bound, not anti-adversarial. The matrix initially rejected the
   run-2 cases when pointed at later-mtime *copies*; the original lab status files (same
   sha256, original mtime) are the correct binding the attestations were built on.
4. `holes_complete` is copied, not type-validated, and CRC32C is not recomputed
   (round-4 minors 2–3); the reader is read-only diagnostic and Core remains the authority.
5. Kernel counters were not sampled; not part of the lifecycle contract.

## 6. Not run / not claimed

Mirroring, saturation/loss, distinct-UID, resource/soak, release bundle, actual upgrade
and production readiness remain **NOT RUN**. Bounded lifecycle slice only — **not**
whole-product completion and **not** a release approval.

## 7. Next exact task

`upgrade_in_place` needs a **distinct approved old→new Guard pair with an approved
manifest** (the historical `4438e6f0…` is not automatically such a pair) plus its own
review; only then can the five-case matrix reach `ok:true`.

Evidence: `/tmp/opencode/team1-lifecycle-run3-20261205-4e0b5291/report.md`.