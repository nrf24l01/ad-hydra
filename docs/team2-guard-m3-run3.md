# Team2 M3 Guard mirror saturation run 3 — BLOCKED: the production entrypoint cannot start its first case

**Date:** 2026-12-09 (host UTC 2026-12-08 23:33–23:37)
**Host:** Team2 `10.58.57.3` (hostname `team-2`), root, kernel `6.8.0-149-generic`, glibc `2.39`,
systemd `255 (255.4-1ubuntu8.18)`, Python `3.12.3`.
**Harness:** `tests/operator/guard-mirror-saturation/` — round-7 `APPROVE_FOR_BOUNDED_TEAM2_M3_RUN`
(`.review-20261208/m3-round7/review.md`) plus the reviewed round-8/9/10 deltas
(`.review-20261208/m3-round10/review.md`, `APPROVE_WITH_NOTES`). No harness file was edited.
**Authority for the host bracket:** DECISIONS 048 (Team2 CTF quiesce/restore for M3 windows).
**Evidence:** `/tmp/opencode/team2-m3-run3-20261209-m3r3k2p9/` (660 K, secrets scan CLEAN).
**Result:** **BLOCKED. 0 of 4 cases measured, 0 probe samples, 0 mirror counters.** No PASS and no
INCONCLUSIVE: case 1 aborts 10.43 s after `prepare_lab`, before Guard or Core starts.

## 1. What stopped it (measured, not inferred)

* **D1 (decisive) — the fixture children are `python -m` invocations with no CWD/PYTHONPATH, so the
  documented launch cannot import them.** `m3_traffic.py:100,120` and `m3_runtime.py:177` spawn
  `python3 -m m3_traffic` / `-m m3_collector`; `SubprocessRunner.spawn` passes `env=None, cwd=None`
  (`m3_process.py:104-109`), so the child inherits the harness CWD. `LAUNCH_COMMAND_TEMPLATE`
  (`m3_contract.py:400-406`) runs the repo-root-relative
  `python3 tests/operator/guard-mirror-saturation/m3_main.py` and names no working directory.
  Measured: `python3 -m m3_traffic serve --help` → `rc=1 No module named m3_traffic` from the stage
  root (the repo-root analogue) and from `/root`; `rc=0` only from the harness directory. The echo
  server therefore dies at import, `collector/echo-ready` is never written, and
  `_start_echo_server` raises after its 10.0 s deadline (`m3_runtime.py:801-820`). Timing matches:
  `lab-marker` 23:33:44.547 → `run.json` 23:33:54.975 = **10.43 s**. `run_baseline` starts the echo
  server first (`m3_runtime.py:891`), so Guard/Core/collector never started — the preserved lab has
  no `run/guard.sock`, an empty `collector/`, an empty `guard/spool` and only the two rendered Core
  JSON files. Cases 1–3 all start a fixture child, so all three are affected.
* **D2 (decisive and independent) — owned-child identity is captured before `ip netns exec` performs
  setns/exec.** `ProcessManager.start` records `pid_identity` immediately after spawn
  (`m3_process.py:140-150`); `ip netns exec` then `setns()`+`execvp()` in the same pid, changing both
  `exe` and `netns_inode`, which `same_process` compares (`m3_evidence.py:299-327`). Measured:
  cleanup `{"ok": false, "reason": "identity_changed", "pid": 2439865}` with recorded
  `{"exe": "/usr/bin/ip", "netns_inode": 4026531840}` — and `4026531840` **is** the initial netns
  (`readlink /proc/self/ns/net → net:[4026531840]`). Consequence: `cleanup()` refuses
  `_remove_owned_state` ("owned PIDs still alive; state preserved"), `cleanup_verified` is FAIL, and
  `alive()` is also false for a live echo server/client, which would break case 2's `in_flight`
  proof. This would still fail after a D1 fix, for every case that spawns the echo server or the
  continuous client.
* **D3 (minor) — an empty `tmpfs` mount is left at `/run/netns`** by `ip netns add` (teardown deletes
  the namespaces, not the mount). Observed in the host snapshot; removed by the operator
  (`umount /run/netns && rmdir /run/netns`, rc 0). No namespace remained.

Per the run contract the run stopped at the first defect instead of working around it; the failed
attempt is preserved unmodified.

## 2. Per-case result

| # | Case | Status | queue at bound | drop delta | last_error | emitted |
|---|---|---|---|---|---|---|
| 1 | `saturation-baseline` | **FAIL** (exit 1), aborted at the echo-server start | not measured | not measured | not measured | not measured |
| 2 | `saturation-queue-full` | **NOT ATTEMPTED** (`run_all` stops at the first non-PASS) | not measured | not measured | not measured | not measured |
| 3 | `saturation-collector-unavailable` | **NOT ATTEMPTED** | not measured | not measured | not measured | not measured |
| 4 | `saturation-limits-and-rejection` | **NOT ATTEMPTED**; the reviewed NOT-RUN expectation (probe's exact policy-set pin after phase-1 quiescence) was **not exercised** | not measured | not measured | not measured | not measured |

No case is PASS and no case is a measurement-derived INCONCLUSIVE/NOT RUN.

## 3. What did work (and is now proven on a real host)

* **Bounded delegated scope:** `host_preflight` recorded `own_cgroup`,
  `/sys/fs/cgroup/system.slice/hydra-m3-m3r3k2p9.scope`, `memory.max=2147483648`,
  `memory.swap.max=0`, `cpu.max=200000 100000`, controllers `cpuset cpu io memory hugetlb pids rdma
  misc`, `reason: ok` → `host_cgroup_delegated` PASS. The round-9 own-cgroup and delegated-scope
  creation work is real.
* **Clean-host gate:** `host_no_docker_conflict` PASS with `observed_count: 0`,
  `hydra_containers: []`, `operator_declared_window_safe: false` — the quiesced host, not an
  asserted one. `--docker-window-safe` was deliberately not used.
* **Host facts:** uid 0, cgroup v2, 18 234 507 264 B free, `frozen_pins_ok: true`, probe pin
  `b70905c3…71ef51`.
* **Pins and staging:** probe/Guard/Core/object/config exact locally and on Team2; 112/112 staged
  files identical (`39067625…41b1a7`); `verify_production_inputs()` → `PRODUCTION_INPUTS_OK`;
  `--dry-run` rc 0; `run.json` **is** written (round-10 B1 works) and carries the full
  `host_preflight` record.
* **Static:** harness suite `Ran 354 tests … OK`; reuse closure `ok: true` (only the declared-volatile
  `uid_probe.py` drift); executed-helper pins `ok: true` (`host-snapshot.sh a41300aa…7ea8`).
* **`--accept`** → `FAIL (exit 1)` with `production_marker/production_root/token` PASS and
  `case_count` FAIL (1 case in `run.json`, freeze pins 4).

## 4. Host bracket and attestation

* **CTF quiesce/restore (DECISIONS 048):** standing list recorded **before** stopping (8 containers,
  `Up 4 days`, six compose projects under `/srv/ctf-services/*`); `docker stop $(docker ps -q)` →
  0 running, daemon active; after teardown `systemctl restart ctf-services.service` → **8/8 running
  with the same IDs and names** (`e37a10b4dbc8`, `4efcd117000a`, `e337d4f2b2d1`, `139ae511970a`,
  `7453432bc2f0`, `52dfeeda62a8`, `687849888bf8`, `97b86254a762`); service `active`.
* **Real raw host before/after outside any namespace** with the pinned producer: outer
  `before → after2` compare has six `false` items, all attributable to the authorized restart and
  proven by normalising only the restart-dependent token — `containers` differ only in the rebuilt
  image-ID column (IDs/names identical), `routes`/`qdisc` only in `veth*` names and their `fe80::`
  routes, `listeners` only in `docker-proxy` PIDs and `systemd` fd numbers (ports identical),
  `bpf_progs` only in systemd/docker `sd_devices`/`sd_fw_*` ids/tags/`loaded_at` (no Hydra object),
  `mounts` only in `/run/docker/netns/*` names. `production_pids`, `passwd`, `group`, `iptables`,
  `nft`, `bpf_links`, `bpf_pins` are `true`.
* **Harness-internal pair** (both captured inside the quiesce window) compares `true` on 12 of 13
  items; the only difference is the removal of the two owned
  `/run/netns/hydra-m3-m3r3k2p9-{s,c}` nsfs mounts — i.e. the lab teardown working, with no lab
  listener, route, qdisc, BPF object, container or production pid left behind.

## 5. Host left clean

Team2: no `/root/m3r3-*`, no `/root/hydra-mirror-saturation*`, no `/var/tmp/hydra-pinned-20261208`,
`ip netns list` empty, `/run/netns` absent, no `hydra-m3-*` cgroup, no Hydra/probe/fixture process,
8 CTF containers running, `ctf-services` active. Removed ≈101 MB (stage 34 M, tar 34 M, snapshots
280 K, preserved lab 31 M, evidence 180 K, pinned store 1.8 M). Local: package 660 K kept, stage
tree+tar 68 M removed. Credential used only as `sshpass -f`, never printed/copied; package scan
0 hits; `/var/tmp/.lab-cred-t2` left in place (parent-owned) and the build-host
`/var/tmp/hydra-pinned-20261208` untouched.

## 6. Decision needed (parent)

The reviewed harness cannot run its production path as documented. Two blocking defects, both
deterministic, need a reviewed harness change (no inline edit was made, no cap or flag changed):

1. **D1** — give the fixture children a working directory / `PYTHONPATH` (or pin the working
   directory in `LAUNCH_COMMAND_TEMPLATE`).
2. **D2** — record the owned-child identity **after** `ip netns exec` has exec'd (or compare
   `starttime` only for netns-spawned children), so `stop()`/`alive()` recognise the lab process.

D2 must be fixed with D1: a CWD-only relaunch would still fail `cleanup_verified` and leave owned
lab state. Case 4's reviewed NOT-RUN expectation remains unexercised and unconfirmed.

## 7. Non-claims

No counter, queue-bound, drop-delta, saturation, mirroring, capability, least-privilege, runtime or
release claim. No case is PASS or INCONCLUSIVE. The probe's component approval is unchanged and
unexercised. No Proxy involvement. `docs/DELIVERY_STATUS.md` untouched. No self-approval.
