# Team2 TB-05 distinct-UID run 6 — BLOCKED at preflight: `exec_stage_permitted` (61003 exec denial defeated by retained `CAP_DAC_OVERRIDE`)

**Date:** 2026-12-08
**Host:** Team2 `10.58.57.3` (vmid 722), kernel `6.8.0-149-generic`, glibc 2.39.
**Token:** `w66ibh6u` (8 chars; veth `vhid<token>s` = 14 ≤ 15). Host had **zero residue**
before the run, so a fresh token was used (not `u5k7m2xq`).
**Authorization:** explicit user direction (Team2 exclusive, Guard-only).
**Input:** `scoped-rereview-round7.md` — **APPROVE** for a fresh-stage bounded UID TCP/UDP run.
**Stage:** frozen `stage.tar` SHA-256
`ffa0a95748d09c3ee670caff4eb940ee0484559154d5524395c7d5063e5efbfa`
**verified on the host before extraction**; `source-25-FROZEN.sha256` **25/25**,
`stage-all-FROZEN.sha256` **32/32**, all pins matched. `approved-pair-manifest.json`
(`3e1a6c0f…`) is absent; the harness treats it as **optional** (README §7 / review §8.2), so it
was **omitted, not forged** — not a blocker.

**Status: BLOCKED at preflight — 1 genuine FAIL, 0 case phases, 0 case rows.**
The driver refuses to start the distinct-uid case on a non-`ok` `exec_stage_permitted`
verdict. Per the stop rule (no retry-until-pass, no inline harness fix), the run stopped at
preflight. **No product, harness, pin or config was changed.** Nothing is claimed as
accepted; production release remains blocked.

---

## 1. Counts

| Phase | Result | Rows |
|---|---|---|
| transfer + pin verify | **OK** | stage tar hash, 25/25 + 32/32 manifests, 5 pins |
| `preflight` (attempt 1, plain SSH session scope) | **FAIL** | 12/16 |
| `preflight` (attempt 2, documented bounded scope) | **FAIL** | **15/16** |
| `distinct-uid --transport tcp` | **NOT RUN** (driver refused) | 0 (expected 46 + 7) |
| `distinct-uid --transport udp` | **NOT RUN** | 0 |
| `postflight` | **NOT RUN** | 0 (expected 7) |
| acceptance `--require-both --require-bindings` | **NOT RUN / impossible** | rc 2 (no status.tsv) |

Raw = effective. Attempt 1's three cgroup FAILs were **my environment error** (plain session
scope); attempt 2 fixed only the scope and the sole remaining FAIL is the genuine blocker.

## 2. Preflight gate table (attempt 2 — bounded scope, the valid measurement)

`systemd-run --scope -p MemoryMax=2G -p MemorySwapMax=0 -p CPUQuota=200%`.

| # | Row | Result | Evidence |
|---|---|---|---|
| 1 | `required_tools` | PASS | ip ss python3 setpriv getconf sha256sum timeout realpath unshare |
| 2 | `capsh_available` | PASS | capsh present (manual cross-check only) |
| 3 | `bpftool_inventory` | PASS | bpftool present (inventory only) |
| 4 | `kernel_tcx` | PASS | 6.8.0-149-generic ≥ 6.6 |
| 5 | `glibc_core` | PASS | glibc 2.39 ≥ 2.39 |
| 6 | `cgroup_swap_bound` | PASS | MemorySwapMax=0 |
| 7 | `cgroup_memory_bound` | PASS | MemoryMax=2147483648 |
| 8 | `cgroup_cpu_bound` | PASS | cpu.max=200000 100000 |
| 9 | `host_is_team2` | PASS | 10.58.57.3 present |
| 10 | `host_not_team1` | PASS | Team1 address absent |
| 11 | `lab_ids_available` | PASS | 61001..61006 / 61000..61006 unowned (accounts, groups, live procs) |
| 12 | `numeric_uid_launch` | PASS | measured `/proc/self/status`: guard 61001:61000, core 61002:61002+61000, wrong-uid 61003:61003, wrong-group 61004:61004+61000, untrusted 61005:61005, fixture 61006:61006+61000 |
| 13 | `run_traversable` | PASS | `/run` mode 755 has other-execute bit |
| 14 | `approved_scope` | PASS | private root-owned 0400 guard-identity attestation |
| 15 | **`exec_stage_permitted`** | **FAIL** | **`wrong-uid/main was expected to be denied but rc=0`** |
| 16 | `guard_embeds_object` | PASS | object `013e95e4…` |

Attempt 1 (plain session scope) differed only in rows 6–8 (cgroup `FAIL`, because the SSH
session scope has no `MemoryMax`/`CPUQuota` and `memory.swap.max=max`) and the same row 15
`FAIL`. See `logs/preflight-attempt1-session-scope.log`.

## 3. Root cause of the blocker (measured, not inferred)

`exec_stage_permitted` creates `/opt/hydra-guard-uid-bin-<token>` `0750 root:61000` and
`/opt/hydra-guard-uid-client-61003-<token>` `0750 root:61003`, re-reads the metadata
(**passed**: `0:61000 750` / `0:61003 750`), and runs the five-role matrix through the
reviewed `exec_stage_argv`:

```
setpriv --reuid <uid> --regid <gid> (--groups 61000|--clear-groups) \
        --bounding-set=-all --inh-caps=-all --ambient-caps=-all --nnp -- <staged copy>
```

Measured matrix (`evidence/preflight-bounded-scope-identity/exec-stage.json`):

| role | stage | expected | measured rc |
|---|---|---|---|
| root | main | allowed | 0 |
| guard (61001) | main | allowed | 0 |
| core (61002) | main | allowed | 0 |
| **wrong-uid (61003)** | **main** | **denied** | **0** ← defect |
| wrong-uid (61003) | client | allowed | 0 |

**Why 61003 executes the `0750 root:61000` stage despite having no `61000` membership and
empty `Groups:`:** the reviewed `setpriv` argv removes the *bounding*, *inheritable* and
*ambient* sets but leaves the **permitted/effective** set (notably `CAP_DAC_OVERRIDE`) live on
the `setpriv` process at the moment of `execve`. The kernel's execute-permission check runs
with those creds, so it succeeds; the new image then has `CapEff=0`. Post-exec `CapEff=0` is
therefore **not** proof that the exec check used zero caps — which is exactly why
`numeric_uid_launch` (post-exec measurement) passes while `exec_stage_permitted` fails.

Discriminating measurement (`logs/discriminator-setpriv-vs-setuid.log`), on a `0700 root:root`
copy of `/usr/bin/true`:

- reviewed `setpriv` argv as `61003:61003 --clear-groups` → **rc 0** (executed); the child's
  own `/proc/self/status` shows `CapEff=0`, `NoNewPrivs=1`.
- Python `os.setgroups([]); os.setgid(61003); os.setuid(61003); os.execv(...)` (kernel clears
  caps across the uid change) → **denied**, `errno` EACCES (`B_child_exit=7`).
- control `61002:61002 --groups 61000` on the same file → rc 0 (allowed, as intended).

Read/write DAC is enforced normally on this host (`/etc/shadow` and `/root` writes are
denied as 61003), so this is **not** a broken-DAC host; it is specific to the exec path taken
by `setpriv`. The case-phase launchers (`uid_config.py`) use the **same**
`--bounding-set=-all --inh-caps=-all --ambient-caps=-all --nnp` shape for the non-Guard
roles, so the defect is not isolated to preflight.

This is the **watch item** the round-7 review flagged as never exercised on a real host
(Important, §5: `exec_stage_preflight_check`/`stage_exec_stage` stubbed in unit tests). It is
fail-closed (a FAIL row, not a false PASS) and it blocks the run.

**Not a harness-inline-fix candidate for this task.** The correct remedy is a reviewed
harness change that forces the effective capability set to zero *before* `execve` (e.g. a
caps-clearing `setuid` exec path, or an argv/securebits combination proven to drop
`CAP_DAC_OVERRIDE` in the exec-check creds), plus a unit test that drives
`exec_stage_preflight_check` end-to-end. That is out of scope here and was not attempted.

## 4. What was NOT run

Every case gate: Guard exactly `CAP_BPF`+`CAP_NET_ADMIN`, Core all-zero case caps, socket
`0660`/owner, authorized connect, capture source/ACK, audit actor, permission boundaries,
the three negative peers (`61003` eacces, `61004` accept-then-drop, root accept-then-drop),
secrets-in-logs, and all postflight/host gates. Diagnostics (`uid_worker_isolation`,
`uid_collector_isolation`, `uid_systemd_unit_behavior`, `uid_kernel_capability_probe`,
`uid_tls`, `uid_production_account_provisioning`, `uid_git_provenance`, `uid_db_wal_shm_mode`,
`uid_journald_secret_scan`) remain **NOT RUN**. No acceptance, no peer-credential, no
capability and no capture/ACK fact was observed, so none is claimed.

## 5. Host integrity

- Before/after raw snapshots captured with the reviewed `evidence/host-snapshot.sh`
  (`host/before`, `host/after`).
- `nft` rules are **byte-identical ignoring live packet/byte counters**
  (`grep -v 'counter packets'` diff empty); the only deltas are counter values on the host's
  pre-existing Docker bridge rules.
- `production-pids.txt` differs only by the snapshot's **own** bash/python processes; **0**
  `hydra-guard`/`hydra-core` processes.
- After the run: **0** `/run/hydra-guard-uid-*`, **0** `/opt/hydra-guard-uid-*`, **0**
  `hydra-*` processes, **0** netns, **0** `vhid*` veth.
- `/etc/passwd` and `/etc/group` unchanged (byte-identical hashes); ids 61000–61006 never
  owned. No account/group created. No mount/remount/bind. No global state change.

## 6. Secrets

Count-only scan over the evidence package: **109 files, 0 hits** for the Team2 root password,
the infrastructure `checker_secret`, JWT-shaped strings, and PEM private-key markers
(`secrets-scan.txt`). The password was supplied to SSH only via a transient `0600` file read
by `sshpass -f` (never argv, never exported, never logged, deleted after the run).

## 7. Evidence index

```
report.md                     this file
sanitized-commands.md         commands run (secrets removed)
gate-table.tsv                16-row preflight table (attempt 2) + attempt 1 note
manifest.json                 per-file SHA-256 of this package
secrets-scan.txt              count-only secret scan result
logs/preflight-attempt1-session-scope.log
logs/preflight-attempt2-bounded-scope.log
logs/discriminator-setpriv-vs-setuid.log
acceptance/acceptance-notrun.log
evidence/preflight-bounded-scope-identity/   full 16-row artifacts + exec-stage.json
evidence/preflight-scope-error/identity/     attempt-1 artifacts (same exec FAIL)
host/before/, host/after/, host/host-compare.json
```

## 8. Next exact step (not done here)

Reviewed harness fix (round 8): make the 61003 negative exec denial real by clearing the
effective/permitted capability set before `execve`, add a unit test that drives
`exec_stage_preflight_check` (marker, owner-audit order, per-role rc) so the `/opt` sequence
is not stubbed, then re-run this frozen flow on Team2: preflight (expect 16/16 with
`exec_stage_permitted` PASS) → `distinct-uid --transport tcp` → `--transport udp` (fresh
token) → `verify_uid.py acceptance --require-both --require-bindings`. No inline fix, no
mount/config/status workaround, no permission weakening.
