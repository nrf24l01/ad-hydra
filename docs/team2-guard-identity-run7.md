# Team2 TB-05 distinct-UID run 7 — BLOCKED at preflight: the uid-0 root row launches the exec shim without `--allow-uid-zero`

**Date:** 2026-12-08
**Status:** **BLOCKED at preflight — 15/16, 0 case phases, 0 case rows, acceptance impossible
(exit 2).** Team2 `10.58.57.3` (vmid 722) was reachable, the round-9 harness verified byte-for-byte
against its frozen manifests, and preflight ran to completion. The single FAIL is
`exec_stage_permitted`, caused by a **harness defect**: the preflight exec-stage probe builds
`uid_exec.py drop-exec --uid 0 …` **without** `--allow-uid-zero`, so the shim refuses by design
(`rc=125`, no record) and the root row can never be verified on any host. The driver refuses
the distinct-uid case on a non-`ok` verdict, so the run stopped at preflight. Nothing is claimed
as accepted; production release remains blocked.

**Authorization:** explicit user direction (Team2 exclusive, Guard-only). Inputs: round-9
harness (13-file claim → 12 harness files verified), round-8 security review, round-9
fix-review package.
**Evidence:** `/tmp/opencode/team2-identity-run7-20261208-olvb6h9x/`.

## 1. Counts

| Phase | Result | Rows |
|---|---|---|
| stage build (regenerated from current harness) + transfer | **OK** | `source-26` **26/26**, `stage-all` **33/33**, 4 artifact pins exact |
| `preflight` | **FAIL** | **15/16** |
| `distinct-uid --transport tcp` | **NOT RUN** (driver refused) | 0 (expected 46 + 7) |
| `distinct-uid --transport udp` | **NOT RUN** | 0 |
| `postflight` | **NOT RUN** (no lab created) | 0 (expected 7) |
| acceptance `--require-both --require-bindings` | **NOT RUN / impossible** | **exit 2** |

## 2. Preflight (16-row contract, bounded scope)

15 PASS. The only FAIL:

```
FAIL  exec_stage_permitted
      (root/main has no verified pre-exec capability record;
       root/main was expected to execute but rc=125)
```

Per-role exec matrix (`artifacts/identity/exec-stage.json`):

| role | stage | uid | expected | rc | pre-exec record |
|---|---|---|---|---|---|
| **root** | main | 0 | allowed | **125** | **null** ← defect |
| guard | main | 61001 | allowed | 0 | verified |
| core | main | 61002 | allowed | 0 | verified |
| wrong-uid | main | 61003 | denied | **126** | verified |
| wrong-uid | client | 61003 | allowed | 0 | verified |

`/opt` mount decision: `ok` (`/` ext4 `rw,relatime`). Both probe roots were removed
(`ls /opt/hydra-guard-uid-*` → none). **Round-9's own fixes are confirmed working:** the
`61003/main` row now returns **rc=126 (denied)** where run 6 measured rc=0, and the uid-0
judgement follows the reviewed rule (`CapBnd == CapAmb == 0`, `verified`, uid/gid 0;
`CapInh/CapPrm/CapEff` recorded only — measured `CapPrm=CapEff=0x1ffffffffff` in the
discriminator and correctly *not* judged). No deviation from that rule was observed.

## 3. Root cause (measured, discriminating)

`uid_lib.exec_stage_argv` builds the probe as
`python3 <lab>/tools/uid_exec.py drop-exec --uid <uid> --gid <gid> --groups <g> [--record <f>] -- <bin>`
and never appends `--allow-uid-zero`. `uid_exec.py` refuses `--uid 0` without it
("the reviewed root-peer call only"). Measured on Team2:

| invocation | result |
|---|---|
| exactly as the harness ran (no opt-in) | **rc 125**, `uid_exec: --uid 0 requires --allow-uid-zero`, no record |
| same + `--allow-uid-zero` | **rc 0**, `verified: true`, `CapBnd=CapAmb=0`, `CapPrm=CapEff=0x1ffffffffff` (recorded, not judged) |
| control non-root `61003` | rc 0, verified, all five vectors zero |

The case-phase root peer uses a **different** builder (`uid_config.probe_launch_argv`) that
*does* append the flag (`uid_config.py:370`), and that is what `test_uid.py:1427` asserts.
`uid_lib.exec_stage_argv` is covered by `test_shell.sh` only for uids 61001/61002 (`:1527`,
`:1543`) — never uid 0, so the gap is untested. Round 9's C1 fix relaxed the *verdict* for the
root row and thereby exposed this second, previously masked root-row defect. No operator-side
opt-in exists (`driver.sh` has no such flag or env hook), so this is deterministic on any host.
Fail-closed: a FAIL row and a refused case, never a false PASS.

## 4. Host integrity and secrets

- Before/after snapshots with the reviewed `host-snapshot.sh`: `nft` byte-identical ignoring
  live packet/byte counters (only counter values on pre-existing Docker bridge rules); every
  other observation `true`.
- After: **0** `/run/hydra-guard-uid-*`, **0** `/opt/hydra-guard-uid-*`, **0** `hydra-*`
  processes, **0** netns, **0** `vhid*` veth; `/etc/passwd`+`/etc/group` unchanged; ids
  61000–61006 never owned; no remount/bind/setcap/chmod widening; no global state change.
- Secrets: **81 files, 0 hits** (root password, `checker_secret`, JWT, PEM). Credential only
  via a transient `0600` `sshpass -f` file, deleted.

## 5. Not claimed / NOT RUN

No case gate ran: Guard exact `CAP_BPF`+`CAP_NET_ADMIN`, Core all-zero case caps, socket
`0660`/owner, authorized connect, capture source/ACK, audit actor, permission boundaries, the
three negative peers, secrets-in-logs, postflight/host gates. `uid_kernel_capability_probe`
was never reached, so no Guard/Core capability fact is claimed. All nine diagnostics remain
NOT RUN. `approved-pair-manifest.json` (`3e1a6c0f…`) stays MISSING and optional — not
reconstructed. Prior history (runs 1–6, M1 run 3, Team1 lifecycle, collector run 3) unchanged.

## 6. Next exact step (not done here)

Reviewed round-10 harness fix: `uid_lib.exec_stage_argv` must append `--allow-uid-zero` **iff
the reviewed role is the uid-0 root peer** (mirroring `uid_config.probe_launch_argv`), plus a
`test_shell.sh` assertion on the root `exec_stage_argv` and a negative assertion that no
non-root row receives it. Then re-run on Team2: preflight (expect 16/16) → `distinct-uid
--transport tcp` → `--transport udp` (fresh token) → `verify_uid.py acceptance
--require-both --require-bindings`. No inline fix, no mount/config/status workaround, no
permission weakening.
