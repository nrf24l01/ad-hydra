# Team1 Guard lifecycle run 4 — case 5 `upgrade_in_place`: BLOCKED by a harness cross-source gate defect

**Date:** 2026-12-05
**Status:** **BLOCKED.** The bounded `upgrade_in_place` (case 5) executed safely and the
**upgrade itself behaved correctly on every substantive check**, but one gate failed:
`upgrade_ack_advances_within_durable` reported `ack_after=40 > durable_after=20`. Root
cause is a **harness cross-source comparison** — it compares the **Core DB ACK (40)**
against the **Guard REST API's cached `durable_sequence` (20)**, which lags a reconcile
tick, instead of against the spool's `durable_seq` (40, present in the same snapshot).
Stopped at this first real failure: no retry, no harness edit, no gate/status edit, no
fabricated attestation.
**Authorization:** standing explicit user authorization for Team1 (`10.58.57.1`);
Guard/eBPF only, no Proxy. No other host; nothing local. Credentials are not recorded.
**Inputs:** `scoped-rereview-round5.md` (**APPROVE** bounded case 5),
`guard-upgrade-compatibility-review-20261205` (`APPROVE_PAIR_FOR_BOUNDED_UPGRADE_TEST`,
pair manifest `3e1a6c0f…`) and the round-5 fix package.

## 1. Staged identity — matches the accepted round-5 post-state

`driver.sh 6ee091b0…`, `cases.sh ae16b5ce…`, `lifecycle.py 9f8b1469…`,
`test_lifecycle.py 184381c5…`, `README.md 5ca64436…`, `lifecycle_lib.sh 7dd94353…`
(unchanged), `test_shell.sh d20a807d…` (unchanged), helper `6c1d94da…`. Local suites
reproduced **148 shell checks / 0 failed** and **127 Python tests OK**.

**Exact upgrade pair (actual):**

| Side | SHA-256 | Size | BuildID |
|---|---|---|---|
| OLD `4438e6f0…` | `4438e6f0e9835f8c61fe57c8a070b0b0e6bb81f1c0c22451d76512e9664e556f` | 6 075 872 | `262ea302d22ba44834fa4a3db67e66949eefe210` |
| NEW `6f835ffa…` | `6f835ffa65c1eafaceb5d00140fa3e812cf85bfb0691e7162307a2e6a81203dd` | 6 075 760 | `e729f84eb2fe866388e8f2155ad81eaffc204ef2` |

Both GLIBC 2.34, both embedding `013e95e4…` (182 368). Core `89f41a8c…`, kernel object
`013e95e4…`, probe `6c1d94da…`, config `705c8eda…` unchanged; pair manifest `3e1a6c0f…`
staged `0444` read-only. The **historical `0444` artifact was never chmod'd** — an owned
`0755` copy was staged beside `artifact/config/` so the driver's
`$(dirname old)/../config/guard.example.toml` resolves to the approved config
(`guard_example_config` PASS, not NOT RUN).

## 2. Case 5 result — 68 rows: 66 PASS / **1 FAIL** / 1 NOT RUN

Lab `/root/hydra-guard-lifecycle-20261205T161158Z-c5`, driver exit **1**.

```
upgrade_ack_advances_within_durable  FAIL  ack_before=20 ack_after=40 durable_after=20
                                           (ack exceeds the durable watermark)
host_hygiene_operator                NOT RUN  pending external operator attestation
```

The upgrade semantics all PASS: new binary verified `6f835ffa…`; old Guard stopped
cleanly (pid 1864114); new Guard started on a fresh owned pid 1864407; **preserved epoch
`659724ae…` and instance `guard-team1-271a3f23`**; applied revision 1→1; Core survived;
fixture round trip exact; `upgrade_binary_hash_changed`; staged identity unchanged;
`upgrade_capture_works` (events 10→20); `upgrade_epoch_contract_explicit` (no
`spool_epoch_change`); `upgrade_no_duplicate_rows` (events 20/20, messages 20/20, dups 0);
`upgrade_no_extra_loss` (0 loss rows); `bad_config_refused` (`check_rc=1 run_rc=1`, socket
preserved, live Guard alive); `bad_config_rollback_state_preserved` (state preserved).
DB after-snapshot: single epoch key, `capture_loss: []`, totals `events 20 / flows 10 /
messages 20`; live spool `durable_seq 40 / resolved_through 40 / acked_floor 40 /
holes_complete true`.

## 3. Root cause — the gate mixes two producers

`lifecycle.py::_case_upgrade` computes:

- `ack_value = _ack(after_db, e2)` → **Core SQLite** `capture_ack` = **40**
- `d_after = _capture(after_api).get("durable_sequence")` → **Guard REST cached view** = **20**

Same after-snapshot, three sources:

| Source | ack | durable |
|---|---|---|
| Core DB `capture_ack` | **40** | — |
| DB snapshot `spool.state` | acked_floor 40 | **40** |
| Guard REST `/api/v1/system/guard` | 20 | **20** |

`40 > 20` fired the failure, but the truthful invariant holds on both like-for-like pairs
(DB 40 ≤ 40; API 20 ≤ 20). `wait-upgrade.json` shows the API only ever reaching
`durable_sequence=20 / acked_floor=20` while the DB had committed ack 40 and the spool was
at 40 — Core serves that view from a ≈2 s reconcile cache, and the bounded
`lifecycle_wait_ack` waits on the **DB** ACK, not the API cache.

This is the round-5 minor-5 area, with the concrete manifestation being source mixing
rather than only a wait race. **Not fixed here** (harness change out of scope for a runtime
task; no gate weakening applied).

## 4. Host evidence and cleanup

| Measurement | Value |
|---|---|
| host-before / after-postdriver / after normalised sha256 | `63b1f9c1261d7f45a176fca8835352cdeacaf9a3f76ccfdb0cd7617585c575ae` (all three) |
| `diff` before/after | empty |
| mount digest | `8e303ff6…c685c` unchanged |
| `/run/netns` | absent → empty dir → removed (`rmdir`) → absent (recorded per stage) |
| netns list | 0 |
| BPF progs/maps/links/guard/pins | 28/1/1/0/0 |
| qdisc | `9473a0ac…` unchanged |
| production PIDs / listeners | `hydra-core` 684, `hydra-proxy` 683 (read fresh), 31, no `hydra-guard` |
| iptables / nft (normalised) | `dc7db177…` / `843395f2…` identical |
| Docker | 8 |

Production Core/Proxy were never signalled; no production binary or unit was upgraded
(lab-side copies only). Host-after evidence postdates the raw status. The failure lab and
the **raw `status.tsv` are preserved unmodified** (sha256 `07a81522…`).

## 5. No attestation fabricated; matrix not relaxed

Because the case has a real FAIL, `finalize` was **not** run (a host attestation would
misrepresent a failing status). Read-only verdicts only:

- `acceptance` (no attestation) → `ok:false`, problems `["gate upgrade_ack_advances_within_durable is FAIL", "external host attestation missing …"]`.
- Five-case matrix (run-2 cases 1–3 originals + run-3 case 4 original + this case 5, each
  with its original absolute paths/mtimes): the four earlier cases are **green** with
  `problems: []`; `upgrade_in_place` is `green:false` with the gate FAIL; `matrix.ok:false`.

No old status or attestation was copied, edited or recomputed.

## 6. Not run / not claimed

No actual-upgrade PASS, restart-recovery, full-release or whole-product approval.
Mirroring (blocked on auth), collector, saturation/loss, distinct-UID, resources/soak,
bundle and production readiness remain **NOT RUN**.

## 7. Next exact task

Harness owner fixes `upgrade_ack_advances_within_durable` to compare like-for-like sources
(DB `capture_ack` vs the **spool/DB** `durable_seq` already in `after_db`, or both from one
source), with a regression test reproducing this exact `ack=40 / api-durable=20 /
spool-durable=40` shape — PASS on the spool pair, still FAIL on a genuine `ack > durable`.
Then scoped re-review and a fresh case-5 run with its own attestation and the five-case
matrix.

Evidence: `/tmp/opencode/team1-lifecycle-run4-20261205-e02c0eba/report.md`.