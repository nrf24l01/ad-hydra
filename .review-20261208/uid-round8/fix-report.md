# fix-round8 — report

**Task:** fix the genuine `exec_stage_permitted` runtime defect that blocked
Team2 distinct-UID run 6 (`wrong-uid/main was expected to be denied but rc=0`).
**Date:** 2026-12-08
**Status:** **DONE** (implementation + local proof complete). **Not self-approved.**
Runtime re-execution of the Team2 frozen flow is the parent's next step.
**Baseline:** round-7 package `fix-round7/post/` (preserved, unmodified).
**Workspace:** `/home/Technik12345/vscodeprojects/ad-hydra`,
`tests/operator/guard-identity/` (untracked in git — no git write made).
`git HEAD` = `11cb3d64fa8eade6c948bd65c7c8fa823bee491a` (context only; the harness
bytes are bound by content hashes, not by the commit).
**Out of scope and untouched:** product/Core/Guard/kernel/config/probe/contracts,
other harnesses, shared docs, `/var/tmp/hydra-pinned-20261208`.

---

## 1. Root cause (measured on Team2, reproduced as a model)

Team2 run-6 measured uid **61003** executing a `0750 root:61000` stage
(`rc=0`) with the reviewed argv

```
setpriv --reuid 61003 --regid 61003 --clear-groups \
  --bounding-set=-all --inh-caps=-all --ambient-caps=-all --nnp -- <probe>
```

and measured the same argv executing a `0700 root:root` copy of `/usr/bin/true`,
while a Python `setgroups/setresgid/setresuid/execv` was denied `EACCES` and the
child's own `/proc/self/status` still showed `CapEff=0`.

**Why:** `setpriv` must keep the *permitted* set alive across the uid change
(`PR_SET_KEEPCAPS` / `SECBIT_KEEP_CAPS`) to rewrite the bounding/inheritable/
ambient sets as the root it no longer is, and it then re-applies the *effective*
set it captured while root (`capng_apply(CAPNG_SELECT_BOTH)`). The kernel's
exec permission check (`inode_permission` → `MAY_EXEC` →
`capable(CAP_DAC_OVERRIDE)`) therefore runs with a live `CAP_DAC_OVERRIDE`.
Dropping bounding/inheritable/ambient cannot help: **none of those three is what
the check consults.** The fix must zero the *effective and permitted* sets
before `execve`.

Executable proof of the leak against the round-7 sources:
`red/red_old_argv_leak.py` → `logs/red-old-argv-leak.log`, 9 RED assertions,
including "61003 EXECUTES the 0700 root:root helper (rc=0)" with
`Eff=0x1ffffffffff`, and "the round-7 verdict accepts rows with NO capability
measurement at all".

---

## 2. The fix

### 2.1 New component: `uid_exec.py` (verified privilege-drop exec shim)

`drop-exec` (starts as root, used by **every** dropped role except Guard):

1. `prctl(PR_SET_NO_NEW_PRIVS, 1)`.
2. `prctl(PR_CAPBSET_DROP, i)` for `i in 0..cap_last_cap` — empties the bounding
   set. Must happen **now**, because it needs `CAP_SETPCAP` *effective*.
3. `prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL)` — clears the ambient set.
4. `setgroups` → `setresgid` → `setresuid`. **This is the mechanism:** the uid
   transition away from 0 makes the kernel clear `cap_permitted` and
   `cap_effective` (`capabilities(7)`, "Effect of user ID changes on
   capabilities" / `cap_emulate_setxuid()`), because the shim never sets
   `SECBIT_KEEP_CAPS`.
5. Re-read its **own** `/proc/self/status`; require, for non-root targets, exact
   zeros in `CapInh/CapPrm/CapEff/CapBnd/CapAmb` and the exact requested
   uid/gid/groups. Write that measurement (plus the eventual `exec_errno`) to
   the pre-exec record.
6. Only then `execvp`.

Exit contract: **125** = mechanism could not be verified, **126** = exec refused
(`EACCES`/`EPERM`/…), **127** = target missing. A verification failure never
runs the target, and never becomes a "denial".

`verify-exec` (starts already-dropped, used only by Guard, whose ambient pair can
only be raised by `setpriv` before the uid change): reads its own
`/proc/self/status`, requires all five vectors to be exactly
`CAP_BPF|CAP_NET_ADMIN`, then `PR_SET_NO_NEW_PRIVS` and `execvp`. A `zero` or
`guard` expectation is a parameter; `zero` additionally rejects any
permitted/effective capability.

### 2.2 Old vs new argv, per role

| Role | UID:GID (:groups) | OLD (round 7) | NEW (round 8) |
|---|---|---|---|
| Guard | 61001:61000, none | `setpriv --reuid 61001 --regid 61000 --clear-groups --bounding-set=-all,+bpf,+net_admin --inh-caps=+bpf,+net_admin --ambient-caps=+bpf,+net_admin --nnp -- hydra-guard --config …` | same `setpriv` prefix, then `-- python3 <lab>/tools/uid_exec.py verify-exec --expect guard -- <stage>/hydra-guard --config …` |
| Core | 61002:61002, +61000 | `setpriv --reuid 61002 --regid 61002 --groups 61000 --bounding-set=-all --inh-caps=-all --ambient-caps=-all --nnp -- hydra-core …` | `python3 <lab>/tools/uid_exec.py drop-exec --uid 61002 --gid 61002 --groups 61000 -- <stage>/hydra-core …` |
| client / wrong-uid peer | 61003:61003, none | `setpriv --reuid 61003 --regid 61003 --clear-groups --bounding-set=-all --inh-caps=-all --ambient-caps=-all --nnp -- hydra-core …` | `python3 <lab>/tools/uid_exec.py drop-exec --uid 61003 --gid 61003 --groups  -- <client stage>/hydra-core …` |
| wrong-group peer | 61004:61004, +61000 | `setpriv --reuid 61004 … --groups 61000 …` | `python3 <lab>/tools/uid_exec.py drop-exec --uid 61004 --gid 61004 --groups 61000 -- hydra-core …` |
| root peer | 0:0, +61000 | `setpriv --reuid 0 … --groups 61000 …` | `python3 <lab>/tools/uid_exec.py drop-exec --uid 0 --gid 0 --groups 61000 -- hydra-core …` (records, does not require zeros — see §2.4) |
| fixture | 61006:61006, +61000 | `setpriv --reuid 61006 … --groups 61000 …` | `python3 <lab>/tools/uid_exec.py drop-exec --uid 61006 --gid 61006 --groups 61000 -- python3 fixture.py server …` |
| untrusted child | 61005:61005, none | `setpriv --reuid 61005 … --clear-groups … -- sleep 5` | `python3 <lab>/tools/uid_exec.py drop-exec --uid 61005 --gid 61005 --groups  -- sleep 5` |
| preflight numeric launch (6 roles) | as their role | `setpriv --reuid … --regid … (--groups/--clear-groups) --bounding-set=-all --inh-caps=-all --ambient-caps=-all --nnp -- python3 uid_probe.py self-identity` | `python3 <probe dir>/uid_exec.py drop-exec --uid … --gid … --groups … -- python3 <probe dir>/uid_probe.py self-identity` |
| preflight exec stage (5 rows) | root/61001/61002/61003 | `setpriv … --bounding-set=-all --inh-caps=-all --ambient-caps=-all --nnp -- <stage>/exec-probe` | `python3 <probe dir>/uid_exec.py drop-exec --uid … --gid … --groups … --record <role>.exec.json -- <stage>/exec-probe` |
| connect probes | 61003/61004/0 | `setpriv …` (61003 launched as root then in-process drop) | `python3 <lab>/tools/uid_exec.py drop-exec --uid … --gid … --groups … -- python3 uid_connect.py …` |

`--groups ""` (an empty list) replaces `--clear-groups`; `uid_exec` calls
`setgroups([])`. Nothing else about the role ids, groups or the staged paths
changed.

### 2.3 Why this mechanism is correct, and why it is the narrowest one

- `capabilities(7)`: `P'(permitted) = (P(inheritable) & F(inheritable)) |
  (F(permitted) & cap_bset) | P'(ambient)` and `P'(effective) = F(effective) ?
  P'(permitted) : P'(ambient)`. The staged helper has **no** file capabilities
  and no setuid/setgid bit, so `F(*)` is empty. With inheritable and ambient
  emptied before the transition, both new sets are empty by construction.
- `cap_emulate_setxuid()`: a transition away from 0 clears `cap_permitted` and
  `cap_effective` unless `SECBIT_KEEP_CAPS` is set. The shim never sets it, and
  `PR_SET_NO_NEW_PRIVS` prevents the exec itself from granting anything.
- The shim **measures** the result from its own `/proc/self/status` and aborts
  if the measurement is not what the mechanism promises. A different kernel,
  LSM, or security-module behaviour therefore surfaces as a FAIL (125), never as
  a false permission.
- Rejected alternatives, and why: `setpriv` capability options alone (the run-6
  defect), `capsh --drop`/`--caps` (same `capng` re-apply problem, extra
  dependency), bind-mount/remount/`ld-linux`/`setcap`/`chmod` widening (all
  forbidden by the task and by `AGENTS.md`), an NSS account (forbidden), and a
  `sudo`/`su`/`setuid` helper (new permanent privilege). The shim adds **no**
  persistent privilege: it is a 0640 root:61000 file, executed by root, that
  only ever removes privilege and refuses to exec if it cannot prove it did.

### 2.4 The one role that cannot be zeroed: uid 0

The kernel cannot strip root, so `drop-exec --uid 0` records its measured
vectors and the verdict only requires `CapBnd`/`CapAmb` to be empty (which the
shim always empties). This is not a weakening: the `root` role's only claim is
"root may execute the main stage", and the row still FAILs if the bounding-set
mechanism did not run. The `guard`/`core`/`wrong-uid` roles keep the strict
all-five-vectors-zero requirement.

### 2.5 Guard keeps `CAP_BPF+CAP_NET_ADMIN` exactly

Raising ambient capabilities requires `CAP_SETPCAP`, so it cannot be done after
the drop. Guard therefore keeps the reviewed `setpriv` ambient argv, and the
*exec of `hydra-guard` itself* is moved behind `verify-exec`, which refuses
unless all five vectors are exactly `CAP_BPF|CAP_NET_ADMIN` (and rejects
`CAP_SYS_ADMIN`, `CAP_SYS_PTRACE`, `CAP_DAC_READ_SEARCH`). The runtime gate
(`uid_guard_caps_exact`) still re-reads the live `/proc/<pid>/status`.

---

## 3. Per-role expected outcomes (unchanged contract)

| # | Role | Stage | Mode | Expected |
|---|---|---|---|---|
| 1 | root | main (`0750 root:61000`) | drop-exec, recorded | **allowed** (rc 0) |
| 2 | guard 61001:61000 | main | drop-exec | **allowed** (rc 0) |
| 3 | core 61002:61002+61000 | main | drop-exec | **allowed** (rc 0) |
| 4 | wrong-uid 61003:61003 | main | drop-exec | **denied**, rc 126 **and** `exec_errno ∈ {EACCES, EPERM}` |
| 5 | wrong-uid 61003:61003 | client (`0750 root:61003`) | drop-exec | **allowed** (rc 0) |

Every row additionally requires the shim's pre-exec record: `mode=drop-exec`,
`ok/verified=true`, `CapBnd=CapAmb=0`, the exact role uid/gid in all four slots,
and (rows 2–5) `CapInh=CapPrm=CapEff=0`. A missing record, rc 124/125/127, or a
denial whose errno is not a permission error is a **FAIL**.

Case-role capability requirements (unchanged): Guard exactly
`CAP_BPF+CAP_NET_ADMIN`; Core / fixture / untrusted child all-zero.

---

## 4. 16-row preflight contract

**Unchanged — still exactly 16 rows, same names, same order:**
`required_tools, capsh_available, bpftool_inventory, kernel_tcx, glibc_core,
cgroup_swap_bound, cgroup_memory_bound, cgroup_cpu_bound, host_is_team2,
host_not_team1, lab_ids_available, numeric_uid_launch, run_traversable,
approved_scope, exec_stage_permitted, guard_embeds_object`.
No gate was removed, lowered, or converted from denial to permission. The
source-manifest file list grew from 25 to **26** entries (`uid_exec.py` added);
`source-25`/`stage-all` frozen manifests must be re-frozen by the parent before
the Team2 re-run (see **remaining risks**).

---

## 5. Tests: interface vs behaviour

`python3 tests/operator/guard-identity/test_uid.py` → **382 checks, 0 failed**
`bash   tests/operator/guard-identity/test_shell.sh` → **348 ok, all passed**

New in round 8 (all counts are in the two totals above):

| Test | Class | What it proves |
|---|---|---|
| `test_launch_argv_capability_verified` | **interface** | every shipped role argv carries the shim; the exact round-7 argv is *refused* by `uid_config.launcher_problems`; `verify-exec` needs the `setpriv` prefix |
| `test_exec_shim_capability_semantics` | **behaviour** | `KernelModel` reproduces the run-6 leak for the round-7 shape (`rc=0` on `0700 root:root` as 61003, live `Eff`) and returns `EACCES` for the shim; ordering (`PR_CAPBSET_DROP` × 41 before `setresuid`; `setresgid` before `setresuid`; `execvp` last); all positive roles still exec |
| `test_exec_shim_refuses_unverified_state` | **behaviour** | kept capabilities / refused bounding drop / non-root / non-lab ids / unopenable record all abort with 125 and never exec; `verify-exec` rejects a wrong/extra capability |
| `test_exec_shim_cli_and_real_fail_closed` | **behaviour, real binary** | the shipped CLI rejects a missing `--`, mode, ids; the **real** `uid_exec.py` as a non-root user returns 125 and does **not** exec the target |
| `test_exec_shim_real_proc_parsing` | **behaviour, real /proc** | parses this process's real `/proc/self/status`; the shim's zero expectation refuses a real process with a non-empty bounding set |
| `test_in_process_drop_verification` | **interface + behaviour** | `uid_probe.drop_cap_problems` / `uid_connect._drop_cap_problems` refuse surviving `CAP_DAC_OVERRIDE`/`CAP_SETPCAP`/`CAP_SYS_ADMIN` and unreported vectors |
| `test_exec_stage_decisions` (extended) | **behaviour (verdict)** | unverified / missing / non-zero-at-exec / wrong-uid records fail closed; `ENOENT`, rc 124/125/127 are not denials; `EPERM` is |
| shell: exec argv / numeric / Core / Guard / fixture / connect / bootstrap | **interface** | the real builders emit the new shape; the bootstrap prefix is the verified shim |
| shell: `wait_for_exec_shim_done` | **behaviour, real process** | returns for an exec'd process, does not block a non-shim cmdline, refuses an empty pid, times out on a pid that never ran the shim |
| shell: pre-exec record | **behaviour (verdict)** | a runner that omits the record fails the gate |

RED evidence (round-7 sources, final test tree) — `logs/red-exec-tests-vs-old.log`:
**5 of 5** exec-stage test functions fail; `logs/red-old-argv-leak.log`: **9**
defect assertions. Full pre-existing suite against round-7: also RED (contract
absent).

---

## 6. Fail-closed behaviour preserved

- `exec_stage_preflight_check` now also FAILs if the staged shim is missing,
  a symlink, or differs from the reviewed source bytes.
- The in-process drops used by 61003/61005 (`uid_connect`, `uid_probe access`)
  now verify `CapPrm/CapEff == 0` and abort instead of reporting a filesystem
  denial measured with live capabilities.
- `wait_for_exec_shim_done` prevents measuring the root shim as if it were the
  dropped role (bounded; timeout is a failure).
- Nothing turns a denial into a permission; no gate was weakened.

---

## 7. Files

New: `tests/operator/guard-identity/uid_exec.py`.
Modified: `README.md`, `driver.sh`, `uid_lib.sh`, `uid_config.py`, `uid_probe.py`,
`uid_connect.py`, `verify_uid.py`, `test_uid.py`, `test_shell.sh`.
Unchanged: `uid_api.py`, `evidence/host-snapshot.sh`.
Package: `pre/`, `post/`, `diffs/`, `red/`, `logs/`, manifests, report, review
package.

---

## 8. Remaining risks

1. **Kernel-version sensitivity.** The zeroing depends on `cap_emulate_setxuid`
   (all supported kernels) and `PR_CAP_AMBIENT` (Linux ≥ 4.3). Team2 is 6.8. If
   a kernel or LSM behaved differently, the shim's own measurement fails closed
   (125) rather than passing — but that would BLOCK the run, so it must be
   re-measured on Team2.
2. **`/proc/sys/kernel/cap_last_cap`.** The shim drops `cap_last_cap + 1` bits
   and treats `EINVAL` as "past the end". A kernel that refuses a real index with
   `EINVAL` would leave that bit set, which the shim's verification then catches
   (125), not silently passes.
3. **Extra process hop.** Each dropped role now has one extra `python3` exec
   before the target. `wait_for_exec_shim_done` closes the resulting
   identity-measurement window; any *other* consumer that samples `/proc` without
   that wait would see the shim.
4. **Source manifests.** Adding `uid_exec.py` makes the source set 26 files;
   the frozen `source-25`/`stage-all` manifests must be regenerated before the
   Team2 run. This is a packaging step, not a code change.
5. **Root role is recorded, not judged.** By necessity (§2.4). Its row still
   fails if the bounding/ambient mechanism did not run.
6. **Runtime unproven here.** No VM/SSH/network/socket/BPF/Hydra/mount/namespace
   operation was performed. Every runtime claim stays **NOT RUN** until the
   parent re-runs Team2. Local proof is model + real-`/proc` + real fail-closed
   CLI only.

---

## 9. Reproduce

```bash
# RED (round-7 sources, round-8 tests)
cd fix-round8/red/newtests-vs-old && python3 ../red_exec_tests.py . .   # 5/5 RED
                                       python3 ../red_old_argv_leak.py . # 9 defects

# GREEN (round-8 sources, in the repository so ../../migrations resolves)
cd /home/Technik12345/vscodeprojects/ad-hydra
python3 tests/operator/guard-identity/test_uid.py   # 382 checks, 0 failed
bash   tests/operator/guard-identity/test_shell.sh  # all shell checks passed (348 ok)
```
