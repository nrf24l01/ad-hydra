# Team1 Guard lifecycle run 1 — BLOCKED at case 1 by a harness gate-duplication defect

**Date:** 2026-12-05
**Status:** **BLOCKED.** The approved harness runs and case 1 executed safely, but
machine acceptance **cannot return `ok:true` for any case**: the required lifecycle
gate `no_unowned_lab_process` is recorded **twice** (once `NOT RUN` by the
missing-gate filler, once `PASS` by its producer). Case 1's **65/65 required gates
are all PASS**; acceptance still rejects it for the duplicate row. Stopped after
case 1 per the stop rule — no harness edit, no status-file edit, no retry.
**Authorization:** standing explicit user authorization for Team1 (`10.58.57.1`),
Guard/eBPF only, no Proxy. No other host; nothing local. Credentials are not
recorded in this file or any artifact.
**Inputs:** `/tmp/opencode/guard-lifecycle-review-20261205/scoped-rereview-round2.md`
(**APPROVE** the bounded 4 cases, runtime NOT RUN),
`/tmp/opencode/guard-lifecycle-harness-20261205/fix-round2/{fix-report,fix-review-package}.md`,
and the actual harness in `tests/operator/guard-lifecycle/`.
**Prerequisite met:** run-8 TCP and UDP each **62/62 PASS**.

## 1. Staged identity (re-hashed locally and on the VM)

Layout must be sibling to `guard-team1` (`driver.sh:44` resolves
`TEAM1_DIR="$SCRIPT_DIR/../guard-team1"`):

```
<stage>/guard-lifecycle/   driver.sh lifecycle_lib.sh cases.sh lifecycle.py
                           test_lifecycle.py README.md test_shell.sh guard-load-only
<stage>/guard-team1/       lib.sh load_report.py embed_object.py fixture.py
                           bootstrap_user.py verify.py case_config.py
<stage>/artifact/bin/      hydra-core hydra-guard
<stage>/artifact/config/   guard.example.toml
<stage>/artifact-manifest.json
```

| Item | SHA-256 | Approved |
|---|---|---|
| `driver.sh` | `0c0037d0c518ed01a8c449c612c7a2bf5889136528db12015f1b3ace63c3e1b1` | yes |
| `lifecycle_lib.sh` | `92de82485ca2e1c9c1e0eb95ad9562c82b49da8734a7e6ade4c283e3d68e4558` | yes (round-2 fix) |
| `cases.sh` | `b8deaf80c66937c98318cb1577157cf093158d946f765d4cd78c1c828439bf16` | yes |
| `lifecycle.py` | `1e39a4e51f62ebadaf448bcd832d8ed742e5acfc827ea6a8ce7ba4abfabb9f42` | yes |
| `test_lifecycle.py` | `f28e52b5a12f4570b219b295e869f9591680396d16048296916784110aad71f9` | yes |
| `README.md` | `fc387eb59278b1057f33ff7d7bbae3db71489489f0fb46ca56b1a003a385f3d3` | yes (round-2 fix) |
| `test_shell.sh` | `9c34b25cc04f9354ebfe81fdf9eddbe0ebb969002f3072eb6c98db026682b37d` | yes (round-2 fix) |
| helper `guard-load-only` | `6c1d94da3b3063c3920d4726717e1944877d29f2b3c1612e3bda86e934eee1e2` | yes (probe v4) |
| Guard | `6f835ffa65c1eafaceb5d00140fa3e812cf85bfb0691e7162307a2e6a81203dd` (6 075 760) | yes |
| Core | `89f41a8c996d45a282c3cda2414f89b7e33ad03f99c9a02877247f9eb52ae6bd` (23 741 976) | yes |
| config | `705c8eda7a4b55cd936cf4292d0cbef5671d3eda45b993954bf45d6f47476e33` (4 498) | yes |
| manifest | `34e1d01962895f036df155729af95ed54e13229bc4712e778f057621442e89bd` | yes |

Local static suites reproduced the reviewed counts exactly: **114 shell checks / 0
failed**, **81 Python tests OK**. Team1 preflight: `team-1`, uid 0,
`10.58.57.1/31`, kernel `6.8.0-149-generic`, **GLIBC 2.39**, `zstd` present,
~2.8 GB RAM and 7.8 GB free. A separate `scope=guard-lifecycle` attestation was
created at `/root/guard-lifecycle-scope.txt` (`0600 root:root`, 113 B) and accepted
by the driver.

## 2. Case 1 `guard_restart_same_epoch` — substantively green

Lab `/root/hydra-guard-lifecycle-20261205T143919Z-c1`, exit **3**,
`PASS=65 FAIL=0 NOT_RUN=1`, 66 rows, **65 distinct required gates all PASS**.

| Gate | Result |
|---|---|
| `same_epoch_preserved` | PASS — E1 = api = latest_source = `b7c39ca9-efc8-46bb-af34-b3a404ffc153` |
| `instance_id_preserved` | PASS — `guard-team1-08c7e81c` |
| `durable_sequence_preserved` | PASS — 0 → 40 |
| `ack_floor_preserved` | PASS — 20 → 40, durable_after 40 |
| `applied_revision_preserved` | PASS — applied 1 / desired 1 |
| `resume_from_committed_cursor` | PASS — ack_floor 20, rows 10 → 10, duplicate_rows 0 |
| `no_duplicate_rows` | PASS — event_dups 0, message_dups 0, idle window satisfied |
| `no_epoch_change_loss` | PASS — 0 `spool_epoch_change` rows |
| `capture_source_single_row` | PASS — 1 |
| `identity_matches_after_restart` | PASS |
| `guard_object_sha_matches` | PASS — `013e95e4…` |
| `guard_inspection_modes_observe_only` | PASS — `['observe']` |
| shell restart gates | `guard_stopped_clean`, `new_guard_pid_owned` (pid 1817813), `guard_restarted`, `core_survives_guard_restart`, `fixture_round_trip_after_restart` all PASS |

API before: `durable 0 / acked 0 / degraded false`. API after: `durable 40 /
acked 40 / degraded true` with `loss = kernel_preview_truncated 6,
kernel_unsupported_shape 3` (expected TCP preview truncation and non-IP frames —
all gates passed). `tcx_probe: ok`, ingress+egress attached, `pinned: false`.

## 3. The blocker — duplicate required gate

```
python3 lifecycle.py acceptance --case guard_restart_same_epoch --status <lab>/status.tsv
{"case":"guard_restart_same_epoch","ok":false,
 "problems":["gate no_unowned_lab_process recorded 2 times (expected exactly once)"],
 "reports":[{"rows":66,"problems":["gate no_unowned_lab_process recorded 2 times (expected exactly once)"]}]}
RC=1
```

Rows:

```
line 54  lifecycle   no_unowned_lab_process   NOT RUN   case did not reach this gate
line 57  lifecycle   no_unowned_lab_process   PASS      no process still references <lab>/
```

**Root cause (deterministic):**

1. `lifecycle.py` places `no_unowned_lab_process` in `COMMON_SHELL_CONTRACT`, so
   `required_contract()` maps it to the **lifecycle** phase.
2. `driver.sh:417` runs `lifecycle_fill_missing_not_run "lifecycle"` **before** the producer.
3. The only producer, `lifecycle_no_unowned_lab_process()`, hard-codes
   `record lifecycle "no_unowned_lab_process" …` and is called at `driver.sh:421`, **after** the fill.
4. The fill therefore writes `NOT RUN`, then the producer writes `PASS` — two rows
   for one required gate in one phase.

`POSTFLIGHT_GATES` does not contain the gate, so there is no alternative phase that
absorbs it. The ordering is unconditional, so **all five cases** are affected and
none can reach `ok:true`.

**Not worked around:** editing `status.tsv`, reordering the harness or dropping the
gate would each manufacture an acceptance the reviewed code does not produce and is
outside this task's mandate.

**Suggested owner fix (not applied):** call `lifecycle_no_unowned_lab_process`
before `lifecycle_fill_missing_not_run "lifecycle"`, or record it under `postflight`
and add it to `POSTFLIGHT_GATES` — a one-line change plus a pure-test update, needing
its own review.

## 4. Secondary finding — `host_hygiene_operator` digest ordering

The gate compares the two digests **at driver start** (`lifecycle_lib.sh:1024-1035`,
called at `driver.sh:402`), but the README asks for a measurement "immediately before
and after the case". A truthful *after* value cannot exist at argv time in one pass.

Handled without fabrication: measured the digest before the case, supplied it for
both flags, then measured again afterwards and **verified equality**:

| Measurement | Value |
|---|---|
| raw before (`host-raw-before-case1.txt`, 185 lines) | `54d1b6dfadb54de96b286b3a29359ec4d9cba540f5220de260c8d4f069fb192e` |
| raw after (`host-raw-after-case1.txt`, 185 lines) | `54d1b6dfadb54de96b286b3a29359ec4d9cba540f5220de260c8d4f069fb192e` |
| `diff` of the two raw files | empty (byte-identical) |

So the recorded `host_hygiene_operator PASS` is **verified true**, and raw outputs
(not a summary) are preserved. The ordering limitation itself should be fixed by
accepting the after-digest post-run.

## 5. Host state and cleanup

| Measurement | Before | After | Final |
|---|---|---|---|
| host digest (README shape) | `54d1b6df…` | `54d1b6df…` | — |
| host mount digest | `8e303ff6…c685c` | `8e303ff6…c685c` | `8e303ff6…c685c` |
| `/run/netns` | absent | empty dir | removed (`rmdir` rc 0) → absent |
| `ip netns list` | 0 | 0 | 0 |
| BPF progs/maps/links/guard/pins | 28/1/1/0/0 | 28/1/1/0/0 | same |
| qdisc digest | `9473a0ac…` | `9473a0ac…` | same |
| production PIDs / listeners | core 684, proxy 683, 31 | same | same, no `hydra-guard` |
| iptables / nft (normalised) | `dc7db177…` / `843395f2…` | same | identical |
| lab processes | 0 | 0 | 0 |

The driver reported `owned_resources_released`, `netns_dir_cleanup`,
`no_stale_lab_mount` and all nine `production_*_unchanged` PASS. Production
`hydra-core` 684 and `hydra-proxy` 683 were never signalled. Preserved as evidence:
`/root/team1-lifecycle-run1-20261205-0b2d0077`,
`/root/hydra-guard-lifecycle-20261205T143919Z-c1`, `/root/guard-lifecycle-scope.txt`.
Prior run-4…run-8 labs untouched.

## 6. Case matrix

| Case | Status |
|---|---|
| 1 `guard_restart_same_epoch` | **EXECUTED — 65/65 required gates PASS; acceptance `ok:false` on the duplicate-row defect** |
| 2 `guard_restart_new_epoch` | **NOT RUN** — stopped after the case-1 harness defect |
| 3 `guard_restart_new_epoch_empty_spool` | **NOT RUN** — same |
| 4 `core_restart` | **NOT RUN** — same |
| 5 `upgrade_in_place` | **NOT RUN** — no distinct approved old/new pair |

## 7. Not run / not claimed

No restart-recovery, upgrade, mirroring, saturation/loss, distinct-UID, mixed
Core+Proxy or production-readiness claim; no release claim. One substantively green
same-epoch case plus a hard harness blocker — **not** whole-product completion.

## 8. Next exact task

Harness owner fixes the `no_unowned_lab_process` double-record (and the
`host_hygiene` after-digest ordering), a scoped re-review follows, then a fresh
serial run of cases 1–4. No product, kernel, pin or artifact change is implied.

Evidence: `/tmp/opencode/team1-lifecycle-run1-20261205-0b2d0077/report.md`.