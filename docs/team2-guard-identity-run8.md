# Team2 TB-05 distinct-UID run 8 — preflight 16/16 PASS; `distinct-uid --transport tcp` BLOCKED by a Guard eBPF verifier rejection

**Date:** 2026-12-08
**Status:** **BLOCKED at the TCP case by a real product defect.** Preflight passed **16/16**
(rc 0) — round 10's `--allow-uid-zero` fixes work on the real host, and `exec_stage_permitted`
PASSes. The TCP case then failed **rc 1** with 45 required gates PASS, **6 FAIL**, 2 required
gates NOT RUN and 9 diagnostics NOT RUN. The cause is measured and is **not** a harness or
environment error: the Guard's embedded eBPF program is **rejected by the kernel verifier**
(`BPF_PROG_LOAD` → `EACCES`; `pointer arithmetic with it prohibited for !root`), so Guard runs
*control only* and capture never attaches. UDP, postflight and a both-transport acceptance were
**NOT RUN** (stop on first FAIL); acceptance exit code **3 (NOT RUN)**. Nothing is claimed as
accepted; production release remains blocked.

**Authorization:** explicit user direction (Team2 exclusive). Team1 untouched (SAT-1 running).
**Evidence:** `/tmp/opencode/team2-identity-run8-20261208-lep32ocn/`.

## 1. Counts

| Phase | Result | Rows |
|---|---|---|
| stage (regenerated from round-10 harness) + transfer | **OK** | `source-26` 26/26, `stage-all` 33/33, 5 pins exact |
| `preflight` | **PASS rc 0** | **16/16** |
| `distinct-uid --transport tcp` | **FAIL rc 1** | 45 PASS / 6 FAIL / 2 required NOT RUN / 9 diagnostics NOT RUN |
| `distinct-uid --transport udp` | **NOT RUN** | 0 |
| `postflight` | **NOT RUN** | 0 |
| acceptance `--require-both --require-bindings` | **NOT RUN** | **exit 3** |

Inputs: manifests `1be18a95…` (26) and `f378c9d3…` (33) verified locally and on host; pins
Guard `6f835ffa…` (6 075 760), Core `89f41a8c…` (23 741 976), config `705c8eda…` (4 498), probe
`6c1d94da…` (967 560), object `013e95e4…` (182 368, `guard_embeds_object` PASS). Identity-pair
`3e1a6c0f…` MISSING and optional — not reconstructed. Static suites: `test_uid.py` 439/0,
`test_shell.sh` all passed.

## 2. Preflight — 16/16 PASS

All sixteen rows PASS. `exec_stage_permitted` reports: */opt exec mount; root/61001/61002 execute
the trusted helper; 61003 denied on main (EACCES), allowed on its own client stage; every role's
pre-exec record is verified with empty CapBnd+CapAmb, and every non-root role additionally has
empty CapInh/CapPrm/CapEff at the execve (uid 0 is recorded, not stripped); both stages removed*.
**Round-10 fix confirmed**: the uid-0 root row now carries `--allow-uid-zero` and verifies (run 7
failed rc=125 here).

## 3. TCP case — the blocker

**45 PASS** cover identity, capability and boundary gates, including `uid_guard_caps_exact`
(Inh/Prm/Eff/Amb/Bnd exactly CAP_BPF+CAP_NET_ADMIN), `uid_guard_caps_least`, `uid_core_caps_exact_zero`,
`uid_artifact_pins`, socket `0660`/owner/group, `uid_wrong_uid_refused` (61003 eacces),
`uid_wrong_group_uid_refused` (61004 accept-then-drop), **`uid_root_not_authorized` (uid 0
accept-then-drop — round 10's connect-probe fix)**, all three `uid_negative_no_*` gates, both
secret gates, and every cleanup gate.

**6 FAIL, all downstream of one cause:**

| Gate | Measured |
|---|---|
| `uid_capture_source_identity` | expected exactly one guard capture_source row, **got 0** |
| `uid_capture_works` | Guard capture is not durable |
| `uid_core_connect_allowed` | `applied_revision=0` |
| `uid_positive_continues_after_negative` | durable sequence not positive after the negatives |
| `uid_traffic_rows_scoped` | traffic service ids `[]` != `['guard-tcp']` |
| `uid_production_unchanged` | **measurement noise** (see §5) |

**2 required gates NOT RUN**: `uid_child_cannot_read_guard_state`, `uid_core_cannot_read_guard_state`
(`guard/last-good.json` missing). **9 diagnostics NOT RUN** (never PASS).

## 4. Root cause — Guard eBPF verifier rejection (real product defect)

Guard's own log:

```
WARN startup capture did not attach; Guard serves control only
     code="kernel_program_load"
     detail=the BPF_PROG_LOAD syscall returned Permission denied (os error 13).
            Verifier output: … R5 tried to add from different maps, paths or scalars,
            pointer arithmetic with it prohibited for !root
```

| Fact | Value |
|---|---|
| Guard identity | uid 61001, gid 61000, pinned `6f835ffa…` from the reviewed `/opt` stage |
| Guard capabilities | `0x0000008000001000` = **CAP_BPF (39) + CAP_NET_ADMIN (12) only** |
| CAP_PERFMON (38) / CAP_SYS_ADMIN (21) | **absent** |
| `kernel.unprivileged_bpf_disabled` | `2` |

The verifier allows pointer arithmetic on map/stack pointers only when `allow_ptr_leaks` is true,
which requires `CAP_PERFMON` (or root). The reviewed object indexes a slice over a map value
(`TcReader`, the `SCOPES`/`COUNTERS` paths in the dump), so with exactly `CAP_BPF`+`CAP_NET_ADMIN`
the load is refused. The binding contract grants exactly that pair and forbids `setcap`/widening,
so this **cannot** be worked around inside the run — which is the harness's documented stop
condition ("if Guard cannot run non-root with exactly CAP_BPF + CAP_NET_ADMIN … stop and report the
deployment blocker"). Deterministic under the reviewed capability set; this is the first run to
reach the case phase with a passing preflight, so it is the first observation.

## 5. `uid_production_unchanged` is a false FAIL from measurement noise

Compare map says `nft: false`, `production_pids: false`. Investigated: nft rules are **byte-identical
ignoring live packet/byte counters** (empty diff after stripping `counter packets`; only counter
values on pre-existing Docker bridge rules moved), and `production-pids` differs **only by my own
snapshot script process**. **No host mutation occurred.** This is a harness measurement defect (it
compares volatile counters and transient pids) worth fixing, but it is not the blocker and did not
drive the stop decision.

## 6. Host integrity and secrets

- Zero residue after cleanup: 0 `/run/hydra-guard-uid-*`, 0 `/opt/hydra-guard-uid-*`, 0
  `hydra-*` processes, 0 netns, 0 `vhid*` veth; `passwd`/`group` unchanged
  (`uid_global_accounts_unchanged` PASS); ids 61000–61006 never owned; no remount/bind/setcap;
  `/var/tmp/hydra-pinned-20261208` untouched.
- `uid_host_unchanged`, `uid_cleanup`, `uid_no_stale_lab_mount` PASS.
- Secrets: **219 files, 0 hits**; `uid_jwt_not_in_logs` and `uid_password_not_in_argv_env_logs`
  both PASS. Credential only via a transient `0600` `sshpass -f` file, deleted.

## 7. Not claimed / NOT RUN

UDP, postflight and both-transport acceptance never ran. Because capture never attached, no
capture/ACK durability, traffic-row, applied-revision or post-negative-continuation fact is
claimed. All nine diagnostics remain NOT RUN, including `uid_kernel_capability_probe`. Prior
history (runs 1–7, M1 run 3, Team1 lifecycle, collector run 3) unchanged.

## 8. Next exact step (not done here)

1. **Product (blocking):** make the Guard kernel object verifier-clean without pointer arithmetic
   that requires `CAP_PERFMON`, **or** formally re-decide the capability contract (the binding rule
   currently forbids widening). No harness change can fix this; the harness must keep Guard at
   exactly `CAP_BPF`+`CAP_NET_ADMIN` and keep failing closed.
2. **Harness (non-blocking):** make `uid_production_unchanged` counter/pid-insensitive so it stops
   producing false FAILs.

Then re-run: preflight (expect 16/16) → `distinct-uid --transport tcp` → `--transport udp` (fresh
token) → `verify_uid.py acceptance --require-both --require-bindings`. No inline fix, no
mount/config/status workaround, no permission weakening.
