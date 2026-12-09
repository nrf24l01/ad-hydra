# Team2 TB-05 distinct-UID run 4 — preflight PASS 15/15, round-6 host-capture fix verified; BLOCKED at case TCP by `/run` being `noexec`

**Date:** 2026-12-05/06
**Status:** **BLOCKED.** Two round-6 gains are **proven on the real host**, and a **new,
previously-unreached environment blocker** stops the case phase before any case gate.

1. **Round-6 host-capture fix VERIFIED on Team2.** With a valid token the case-phase host
   baseline was accepted by the shipped verifier: `before.capture.json` = `ok: True`,
   `manifest_entries: 14`, `empty_files: ['bpf-pins.txt']`, `content_files_verified: 13`,
   `producer_order_matched: True`, `problems: []`, and the on-disk `digests.txt` is in the
   producer's order with `facts.txt` **last**. The round-5 Critical (invented manifest order)
   and Important (untruthful empty classification) are closed **at runtime**.
2. **Preflight PASS 15/15** including `numeric_uid_launch`, which now shows the Defect-A
   correction `fixture=61006:61006+61000` — measured from each child's own
   `/proc/self/status`, all five capability vectors zero.
3. **Blocker (environment, not harness logic): Team2's `/run` is mounted `noexec`.** The
   harness hard-codes the lab root to `/run/hydra-guard-uid-<token>` and stages
   byte-identical copies of `hydra-guard`/`hydra-core` into `$LAB_ROOT/bin/`, then executes
   them. Under a `noexec` `/run` that `exec` is denied **even for root**, so `setpriv` fails
   and the case dies at Guard start:
   `setpriv: failed to execute /run/hydra-guard-uid-u4t9k2mq/bin/hydra-guard: Permission denied`.
   Preflight passed only because its `setpriv` target is **`python3`** (in `/usr/bin`), which
   merely *reads* the `uid_probe.py` helper — no exec under `/run` occurs in preflight.

The run reached **0 case gates**. UDP was not invoked (same lab layout, same staged
binaries). Per the stop rule (no retries beyond a corrected argument, no inline fix, no
bindir/mount workaround, no config weakening, no status edit) it stopped here.
**Authorization:** explicit user direction (Team2 exclusive, Guard-only).
**Input:** `scoped-rereview-round6.md` — **APPROVE** for a fresh-stage run.
**Report / evidence:** `/tmp/opencode/team2-identity-run4-20261206-0015-a1b2c3/`
(stage `/root/team2-identity-stage-20261206-run4-a1b2c3/`).

## 1. Counts

| Phase | Result | Rows |
|---|---|---|
| `preflight` | **PASS**, rc 0 | **15/15** (exact contract, one row each, no header) |
| `distinct-uid --transport tcp` (attempt 1) | **REFUSED**, rc 2 | **0** (my token too long → veth > 15) |
| `distinct-uid --transport tcp` (attempt 2) | **REFUSED**, rc 2 | **0** (`/run` `noexec` → Guard exec denied) |
| `distinct-uid --transport udp` | **NOT RUN** | 0 |
| acceptance `--require-both --require-bindings` | **NOT RUN / impossible** | — |

Raw = effective: 15 PASS preflight rows, 0 case rows.

**Attempt 1 was my argument error, not a harness defect:** token `run4tcpa1b2c` is 12 chars,
so `vhid<token>s` = 17 > 15 and `uid_config._validate_veth` correctly refused at config
render. Nothing was created. Rerun **once** with an 8-char token `u4t9k2mq` (a corrected
argument, no code/config change).

## 2. Preflight 15/15 — Defect-A correction measured

```
required_tools, capsh_available, bpftool_inventory, kernel_tcx, glibc_core,
cgroup_swap_bound, cgroup_memory_bound, cgroup_cpu_bound, host_is_team2,
host_not_team1, lab_ids_available, numeric_uid_launch, run_traversable,
approved_scope, guard_embeds_object
```

```
PASS  numeric_uid_launch (measured from /proc/self/status after setpriv exec:
      guard=61001:61000+none core=61002:61002+61000 wrong-uid=61003:61003+none
      wrong-group=61004:61004+61000 untrusted=61005:61005+none
      fixture=61006:61006+61000)
```

The **fixture row now carries `+61000`** — the round-4 Defect-A fix (fixture `61006:61006`
**with supplementary group 61000**) is present and measured, via the single XOR builder.
`lab_ids_available` PASS: 61000–61006 unowned by accounts, groups and live processes;
`/etc/passwd` and `/etc/group` have zero lines in that range and are byte-identical to
baseline at the end.

## 3. Round-6 host-capture fix — verified on the real host

| Field | Value |
|---|---|
| `ok` | **true** |
| `manifest_entries` | **14** |
| `empty_files` | `['bpf-pins.txt']` (legitimate: empty bpffs on a clean Team2) |
| `content_files_verified` | **13** |
| `producer_order_matched` | **true** (informational only) |
| `problems` | **[]** |

`digests.txt` order is the producer's (`listeners … group.sha256, facts.txt` last). The
round-5 Critical is fixed at runtime. Startup attestation: `phase: startup`,
`host_before_capture_complete: true`, `host_before_manifest_entries: 14`,
`build_performed: false`.

## 4. The blocking condition — `/run` is `noexec`

```
$ findmnt -no TARGET,FSTYPE,OPTIONS /run
/run   tmpfs  rw,nosuid,nodev,noexec,relatime,size=400984k,mode=755,inode64
$ install -m 0755 /bin/true /run/rprobe-$$ && /run/rprobe-$$
bash: /run/rprobe-…: Permission denied        (rc 126, even for root)
```

- `uid_lib.sh:16` `IDENTITY_LAB_PREFIX="/run/hydra-guard-uid-"`, `:21`
  `IDENTITY_LAB_PATTERN='^/run/hydra-guard-uid-[a-z0-9]{8,32}$'` — the lab root is
  **hard-coded under `/run`** (deliberate: `0700 /root` would block the non-root services —
  README §3).
- `driver.sh:851-857` `stage_runtime_tools` installs `hydra-guard`/`hydra-core` into
  `$LAB_ROOT/bin/` (`0750` root:61000) for the non-root services to exec.
- Guard starts as uid 61001 via `setpriv … -- /run/hydra-guard-uid-<token>/bin/hydra-guard`;
  the kernel refuses (verbatim in `logs/guard.log`).
- **Preflight cannot catch it:** its only `setpriv` exec is `python3 "$helper" self-identity`
  (`driver.sh:460`) — `python3` is in `/usr/bin`, and the helper `.py` under `/run` is only
  **read**, never `exec`'d.
- **No remount/`mount -o exec`/bind-mount escape exists** in `driver.sh` or `uid_lib.sh`
  (grep-confirmed). The README's only `/run` precondition is *traversable*, not exec. So the
  harness has an **unhandled hard dependency on exec-under-`/run`** that Team2 does not meet.

## 5. Integrity, host, secrets

- 11/11 harness vs `fix-round6/newfile-manifest.txt` (local + host); frozen **25-file**
  source manifest `49ba78ac…` **25/25** on host; full **33-file** stage manifest `18af3ea8…`
  **33/33** before and after; stage tar `fab32cd7…` identical both ends; Guard `6f835ffa…`
  (6 075 760 B), Core `89f41a8c…` (23 741 976 B), object `013e95e4…`, config `705c8eda…`,
  probe `6c1d94da…`, pair `3e1a6c0f…`; no VM toolchain. Fresh stage (11 latest harness + 3
  Team1 + 14 product), **not** the run-3 stage. Pure suites 212/0 and 254 ok.
- Independent RAW host snapshots (host init mount ns, `self_ns == pid1_ns`): **16 groups**,
  15 **SAME**; the single DIFF is `production-pids`, entirely benign — kernel worker
  threads recycled names, my own operator `sleep`/`bash`/`ps`, one transient CTF-container
  `php`; **0** hydra/fixture/collector rows on either side; 8 containers / 20 listeners.
- Zero owned live state: 0 uid labs, 0 probe dirs, 0 `p61003`, 0 netns, 0 BPF pins, 0
  processes. No account/group created (`passwd`/`group` byte-identical); ids 61000–61006
  verified unowned before any chown/setpriv. `PYTHONDONTWRITEBYTECODE=1` → **0**
  `__pycache__`; 25/25 + 33/33 re-verified after the run.
- Count-only secret scan over stage + three evidence roots + hoststate: **214 files, 6 hit
  files** — all six stage **source/binary** (password-comparison code and the `hydra-core`
  binary); **0 hits in any evidence root or host snapshot**. No `token*` file; the JWT never
  materialised (case died before login).

## 6. Not claimed

No UID gate ran: Guard exact `CAP_BPF`+`CAP_NET_ADMIN`, Core all-zero case caps, socket
`0660`/owner, authorized connect, capture source/ACK, audit actor, permission boundaries,
the three negative peers, secrets-in-logs, and all postflight host gates are **NOT RUN**.
`uid_git_provenance`, worker/collector isolation, systemd, TLS, DB WAL/SHM and journald
remain NOT RUN diagnostics. The probe child's zero caps are a launch-scope property, not a
Guard/Core case claim. Prior history unchanged: M1 run 3 green, Team1 lifecycle five-case
green, collector run 3 all-five green (140/140), UID runs 1–3 BLOCKED.

## 7. Next exact step (not done here)

An environment/harness-contract decision for a reviewed round 7: (1) review whether `/run`
may be `exec` on the lab host, or (2) reviewed harness change to execute from an
`exec`-capable path (e.g. stage the binaries under `/root/hydra-guard-uid-bin-<token>/`
reached via the shared group, or bind-mount an `exec` region into the driver's private mount
namespace) while keeping the 0750 lab root, the `61003` denial and every privacy invariant,
and (3) add a preflight gate `run_exec_permitted` that execs a tiny helper under the lab
prefix as root and as 61001:61000 so this fails before a case, not mid-case. Until then
every UID case aborts at Guard start on this host; UDP needs the same fix.
