# Team2 TB-05 distinct-UID run 6 — BLOCKED at preflight by `exec_stage_permitted` (61003 exec denial defeated by retained `CAP_DAC_OVERRIDE`)

**Date:** 2026-12-08
**Status:** **BLOCKED at preflight — 1 genuine FAIL, 0 case phases, 0 case rows.** Team2
`10.58.57.3` (vmid 722) was reachable and the approved round-7 harness ran correctly, but
preflight's `exec_stage_permitted` row FAILed on the real host: uid `61003` **executed** the
`0750 root:61000` main stage (`rc=0`) although it must be denied. The driver refuses the
distinct-uid case on a non-`ok` verdict, so the run stopped at preflight. Nothing is claimed
as accepted; production release remains blocked.

**Authorization:** explicit user direction (Team2 exclusive, Guard-only).
**Input:** `scoped-rereview-round7.md` — **APPROVE** for a fresh-stage bounded UID TCP/UDP run.
**Report / evidence:** `/tmp/opencode/team2-identity-run6-20261208-w66ibh6u/`
(report, gate table, raw logs, host before/after, acceptance output, secrets scan).

## 1. Counts

| Phase | Result | Rows |
|---|---|---|
| transfer + pins | **OK** — stage tar `ffa0a957…` verified on host; 25/25 + 32/32 manifests; 5 pins | — |
| `preflight` attempt 1 (plain SSH session scope) | **FAIL** — my environment error (no cgroup bounds) | 12/16 |
| `preflight` attempt 2 (documented bounded scope) | **FAIL** — genuine blocker | **15/16** |
| `distinct-uid --transport tcp` | **NOT RUN** (driver refused) | 0 (expected 46 + 7) |
| `distinct-uid --transport udp` | **NOT RUN** | 0 |
| `postflight` | **NOT RUN** | 0 (expected 7) |
| acceptance `--require-both --require-bindings` | **NOT RUN / impossible** | rc 2 (no status.tsv) |

Attempt 2 used `systemd-run --scope -p MemoryMax=2G -p MemorySwapMax=0 -p CPUQuota=200%`
(the README prerequisite). Its only FAIL is `exec_stage_permitted`, so the blocker is not
conflated with the attempt-1 scope error.

## 2. The blocker (measured)

`exec_stage_permitted` creates `/opt/hydra-guard-uid-bin-<token>` `0750 root:61000` and
`/opt/hydra-guard-uid-client-61003-<token>` `0750 root:61003`, re-reads the metadata
(**passed**: `0:61000 750` / `0:61003 750`), then runs the five-role matrix through the
reviewed `exec_stage_argv`:

```
setpriv --reuid <uid> --regid <gid> (--groups 61000|--clear-groups) \
        --bounding-set=-all --inh-caps=-all --ambient-caps=-all --nnp -- <staged copy>
```

Measured (`artifacts/identity/exec-stage.json`): root/main 0, guard/main 0, core/main 0,
**wrong-uid(61003)/main 0 (expected denied)** , wrong-uid/client 0.

**Cause.** The reviewed argv drops the bounding, inheritable and ambient sets but leaves the
**permitted/effective** set (including `CAP_DAC_OVERRIDE`) live on the `setpriv` process at
`execve`; the kernel's execute check therefore passes for 61003, and only the *new image*
starts with `CapEff=0`. Post-exec `CapEff=0` is why `numeric_uid_launch` (which measures the
child's own `/proc/self/status`) passes while the exec-denial gate fails.

**Discriminating measurement** on a `0700 root:root` copy of `/usr/bin/true`:

| invocation as 61003:61003 | result |
|---|---|
| reviewed `setpriv` argv (`--bounding-set=-all --inh-caps=-all --ambient-caps=-all --nnp`) | **rc 0 — executed** (child later reports `CapEff=0`) |
| Python `setgroups([]); setgid; setuid; execv` (kernel clears caps on uid change) | **denied, EACCES** |
| control 61002:61002 `--groups 61000` (intended allow) | rc 0 |

Read/write DAC is normal on this host (`/etc/shadow`, `/root` writes denied as 61003), so
this is specific to the exec path taken by `setpriv`, not a broken-DAC host. The case-phase
launchers (`uid_config.py`) use the same `-all` capability shape for non-Guard roles, so the
defect is not isolated to preflight. This is the round-7 **Important** watch item
(`exec_stage_preflight_check`/`stage_exec_stage` stubbed in unit tests) failing on its first
real-host execution. It is fail-closed (a FAIL row, not a false PASS) and blocks the run.

## 3. Host integrity and secrets

- Before/after raw snapshots captured with the reviewed `host-snapshot.sh`; `nft` rules are
  **byte-identical ignoring live packet/byte counters** (only counter deltas on pre-existing
  Docker bridge rules); `production-pids` differs only by the snapshot's own processes;
  **0** `hydra-*` processes.
- After the run: **0** `/run/hydra-guard-uid-*`, **0** `/opt/hydra-guard-uid-*`, **0**
  netns, **0** `vhid*` veth; `/etc/passwd` and `/etc/group` byte-identical; ids 61000–61006
  never owned; no mount/remount/bind; no global state change.
- Count-only secret scan over the evidence package: **109 files, 0 hits** (root password,
  `checker_secret`, JWT-shaped, PEM). The SSH credential was read by `sshpass -f` from a
  transient `0600` file — never argv, never exported, never logged — and deleted after the run.

## 4. Not claimed / NOT RUN

No case gate ran: Guard exact `CAP_BPF`+`CAP_NET_ADMIN`, Core all-zero case caps, socket
`0660`/owner, authorized connect, capture source/ACK, audit actor, permission boundaries,
the three negative peers, secrets-in-logs, and all postflight/host gates. Diagnostics
(`uid_worker_isolation`, `uid_collector_isolation`, `uid_systemd_unit_behavior`,
`uid_kernel_capability_probe`, `uid_tls`, `uid_production_account_provisioning`,
`uid_git_provenance`, `uid_db_wal_shm_mode`, `uid_journald_secret_scan`) remain NOT RUN.
`approved-pair-manifest.json` (`3e1a6c0f…`) is absent and **optional** (omitted, not forged).
Prior history unchanged: M1 run 3 green, Team1 lifecycle five-case green, collector run 3
green (140/140), UID runs 1–5 BLOCKED with their own recorded causes.

## 5. Next exact step (not done here)

Reviewed harness change (round 8): force the effective/permitted capability set to zero
**before** `execve` for the negative exec probe (a caps-clearing `setuid` exec path, or an
argv/securebits combination proven to drop `CAP_DAC_OVERRIDE` in the exec-check creds), add a
unit test that drives `exec_stage_preflight_check` end-to-end (marker, owner-audit order,
per-role rc), then re-run this exact flow on Team2: preflight (expect 16/16 with
`exec_stage_permitted` PASS) → `distinct-uid --transport tcp` → `--transport udp` (fresh
token) → `verify_uid.py acceptance --require-both --require-bindings`; confirm `/opt` holds no
`hydra-guard-uid-*` afterwards. No inline fix, no mount/config/status workaround, no
permission weakening.
