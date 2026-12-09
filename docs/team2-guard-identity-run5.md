# Team2 TB-05 distinct-UID run 5 — BLOCKED before preflight: Team2 `10.58.57.3` unreachable

**Date:** 2026-12-06
**Status:** **BLOCKED at connectivity — 0 phases, 0 rows.** The round-7 harness is approved
and verified, and a fresh run-5 stage is built, frozen and static-checked, but **Team2 never
answered**. `10.58.57.3` (vmid 722) is unreachable from the operator workstation: 100 %
ICMP loss, TCP/22 handshake timeout, four SSH-MCP connect attempts all timed out, and the
route to `10.58.57.0/24` now leaves via the **public** default gateway (dying at the ISP)
with **no** route in any table and **no** Tailscale subnet router advertising the prefix.
My own LAN gateway answers at 0 % loss, so this is not a local network fault.

Because the host was never reached, **no preflight row, no case gate, no acceptance and no
host mutation** occurred — this task changed nothing on Team2. Connectivity was **not**
repaired from here: adding routes, changing VPN/Tailscale state or touching the hypervisor
is a **global state change**, which the binding ruling forbids.

**Authorization:** explicit user direction (Team2 exclusive, Guard-only).
**Input:** `scoped-rereview-round7.md` — **APPROVE** for a fresh-stage run.
**Report / evidence:** `/tmp/opencode/team2-identity-run5-20261206-0851-u5k7m2xq/`
(connectivity evidence in `logs/connectivity-evidence.txt`).

## 1. Counts

| Phase | Result | Rows |
|---|---|---|
| reachability / transfer | **BLOCKED** — host unreachable | — |
| `preflight` | **NOT RUN** | 0 (expected 16) |
| `distinct-uid --transport tcp` | **NOT RUN** | 0 (expected 46 + 7) |
| `distinct-uid --transport udp` | **NOT RUN** | 0 |
| acceptance `--require-both --require-bindings` | **NOT RUN / impossible** | — |

Raw = effective: **0 rows**.

## 2. Connectivity evidence

| Check | Result |
|---|---|
| ICMP `10.58.57.3` | **100 % loss** (3/3, 5/5, and 3×1 retries over ~40 s) |
| TCP/22 | **timeout** (no banner) |
| SSH-MCP connect | **4 attempts** (`u5`, `u5b`, `u5c` @120 s, `u5d` @45 s) — all handshake timeouts |
| Local route | `via 192.168.10.1` → the **public** default gateway |
| traceroute | reaches `192.168.100.1`, `212.188.6.45` (ISP), then all `*` |
| Neighbours `.1/.2/.4` | **all DOWN** → whole prefix, not just `.3` |
| `ip route … \| grep 10.58.57` | **NONE** |
| Tailscale | up (25 peers), **0** advertising `10.58.x` |
| **Control:** gateway `192.168.10.1` | **0 % loss, 0.31 ms** → workstation healthy |

The path to the lab prefix is gone (subnet route absent / VM or host down). Last good
contact was run 4 at 2026-12-05 ≈21:05Z; the round-7 package appeared 08:36Z and this run
started 08:51Z — the host went away in between.

## 3. Round-7 harness — approved and verified (static only)

- 11 harness files vs `fix-round7/newfile-manifest.txt` → **11/11**; `post/` == current tree.
- `test_uid.py` **258 checks / 0 failed**; `test_shell.sh` **342 ok** (the review's exact
  counts); `bash -n` + `py_compile` clean; staged modules import from cwd `/` with
  `PYTHONPATH` unset (5/5).
- Contract sizes (imported `verify_uid`): distinct-uid **46**, postflight **7**, diagnostics
  **9**, `EXPECTED_SOURCE_FILES` **25**.
- **m1 confirmed as a prose-only defect:** `PREFLIGHT_GATES` and `run_preflight` both place
  `exec_stage_permitted` **after `approved_scope`** (`… run_traversable, approved_scope,
  exec_stage_permitted, guard_embeds_object`). The fix-report/package prose saying "before
  `approved_scope`" is wrong; the code and the 16-row contract are correct.
- Binding ruling read back from source: `/opt/hydra-guard-uid-bin-<token>` `root:61000 0750`
  (guard+core) and `/opt/hydra-guard-uid-client-61003-<token>` `root:61003 0750` (61003
  core); `/run` holds data/socket/evidence/read-only `.py` only; `61003` never joins
  `61000`; `--exec-root` is not a flag; no remount/bind/`ld-linux`/`setcap`/`chmod 777`.
- `pre/` round-6 baseline **UNAVAILABLE** — accepted, **no invented forward diff**.

## 4. Stage prepared and frozen (ready for the host's return)

Fresh tree (never the run-4 stage): **11 round-7 harness + 3 `guard-team1` helpers + 14
product files** at repo-relative paths, plus copy-only artifacts.

| Item | Value |
|---|---|
| 11 harness vs round-7 manifest | **11/11** |
| Guard / Core | `6f835ffa…` (6 075 760 B) / `89f41a8c…` (23 741 976 B) |
| probe v4 / config / object | `6c1d94da…` / `705c8eda…` / `013e95e4…` |
| Frozen 25-file source manifest | **25/25**, `86fd24f32bb8d5933278a5e2c0fc9b852e88da9e4cd80369d00555af5b581042` |
| Full stage manifest | **32 files**, `26131d7ec23cf01ef8a2b04bb242b8245454f5ef363955be3bb6be2b009ac0ae` |
| Stage tar | `ffa0a95748d09c3ee670caff4eb940ee0484559154d5524395c7d5063e5efbfa` (31 610 880 B) |
| Token | `u5k7m2xq` — **8 chars** (`vhid<token>s` = 13 ≤ 15; the run-4 over-length mistake avoided) |
| `approved-pair-manifest.json` | **absent** (`/tmp` cleanup) → **omitted, not forged**; `3e1a6c0f…` constant unchanged |
| VM toolchain | none (copy-only) |

## 5. Touched / not touched

- **Team2: nothing.** The host was never reached — no `/opt` stage, `/run` lab, account,
  mount, process or file was created, changed or removed.
- **No global state change attempted:** no route add, no Tailscale/VPN change, no hypervisor
  access, no remount (forbidden, and not a lab operation).
- **Repo:** read-only; only this doc + journal/progress appends; `tests/operator/` untouched.
- Preserved: M1 run 3 green, Team1 lifecycle five-case green, collector run 3 all-five green
  (140/140), UID runs 1–4 BLOCKED with their recorded causes.

## 6. Not claimed

All round-7 NOT RUN items remain NOT RUN: `exec_stage_permitted` on the real host, the `/opt`
mount/parent facts, the executed-identity audit, the negative-peer audit, runtime bindings,
every capability/connect/capture/ACK/audit/boundary gate, all postflight gates, plus
`uid_git_provenance`, systemd, worker/collector isolation, TLS, DB WAL/SHM, journald. No
release, production or least-privilege approval. The round-7 **Important** stands
unexercised (the `/opt` install→marker→audit→probe→cleanup sequence has still never run on a
real host, and the m3 unchecked marker write is the first thing to watch).

## 7. Next exact step

Restore the `10.58.57.0/24` path to vmid 722 (host-side/operator; outside this task's
authorised scope), then re-run this exact frozen stage: preflight (expect **16/16**, with
`exec_stage_permitted` PASS naming the `/opt` mount and both stages), then
`distinct-uid --transport tcp`, then `--transport udp` with a fresh token, then
`verify_uid.py acceptance --require-both --require-bindings`. Confirm `/opt` holds no
`hydra-guard-uid-*` entry afterwards. No inline fix, no mount/config/status workaround.
