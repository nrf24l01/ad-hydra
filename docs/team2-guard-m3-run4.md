# Team2 M3 Guard mirror saturation run 4 — BLOCKED: the harness renders a Guard config the pinned binary refuses

**Date:** 2026-12-09 (Team2 host clock `2026-12-09T08:10:11Z`–`08:13:09Z`)
**Host:** Team2 `10.58.57.3` (hostname `team-2`), root, kernel `6.8.0-149-generic`, glibc `2.39`,
systemd `255 (255.4-1ubuntu8.18)`, Python `3.12.3`.
**Harness:** `tests/operator/guard-mirror-saturation/` at HEAD `11cb3d6` — round-7
`APPROVE_FOR_BOUNDED_TEAM2_M3_RUN` (`.review-20261208/m3-round7/review.md`) plus reviewed rounds 8–13
(`.review-20261208/m3-round13/review.md`, `APPROVE_WITH_NOTES`, parent addendum "APPROVED for the
bounded Team2 run 4"). **No harness file was edited; no flag, cap or pin was changed.**
**Authority for the host bracket:** DECISIONS 048 (Team2 CTF quiesce/restore for M3 windows).
**Evidence:** `/tmp/opencode/team2-m3-run4-20261209-m3r4d9k2/` (secrets scan **0 hits / 71 files**).
**Result:** **BLOCKED. 0 of 4 cases measured, 0 probe samples, 0 mirror counters.** Case 1
`saturation-baseline` is a measured **FAIL** (exit 1) at the Guard config check ~1 s after
`prepare_lab`; cases 2–4 were not started. No PASS and no INCONCLUSIVE.

## 1. What stopped it (measured)

**D1 — `prepare_lab` puts a filesystem *path* into `[kernel].expected_object_sha256`; the pinned
Guard requires the object's SHA-256 (64 hex chars) and refuses the config, so case 1 fails before
the Guard ever starts.**

| Item | Value |
| --- | --- |
| Defect site | `m3_runtime.py:420` (`self._kernel_object = frozen["paths"]["kernel_object"]` — a path) → `m3_runtime.py:478` (`object_sha=self._kernel_object`) → `m3_config.py:123` (`expected_object_sha256 = "{object_sha}"`) |
| Product contract | `apps/hydra-guard/src/config/mod.rs:158-162` — `expected_object_sha256` must be `len == 64` and all ASCII hex, else `"expected_object_sha256 must be 64 hex characters"` |
| Failure site | `m3_runtime.py:636-639` — `hydra-guard --config <toml> --check` exits 1 → `RuntimeContractError("guard --check refused the config")` → `case_exception` FAIL (`lab_started` was true) |
| Observed (exact rendered bytes, exact argv) | `hydra-guard --config <rendered>.toml --check` → `ERROR hydra-guard stopped error=expected_object_sha256 must be 64 hex characters`, **rc=1** |
| Contrast (same bytes, only that field replaced with `013e95e4…b410`) | `guard config is valid`, **rc=0** |

The rendered TOML line is
`expected_object_sha256 = "/root/m3r4-stage-m3r4d9k2/artifact/guard-ebpf.o"` (a path, not a digest).
This is a **new harness defect**, not seen in rounds 9–13: those rounds asserted argv/config *text*
with pure tests; nothing validated the rendered config against the pinned product binary. The
minimal fix shape is `object_sha=contract.sha256_file(self._kernel_object)`, but it was **not
applied** and no workaround was attempted.

Corroboration from the persisted run record (not assumed):

* `prepare_lab` returned (`lab_started: true`; the FAIL branch requires it) and its files were
  created then removed by cleanup (`core/{core.sqlite3,jwt.pem,snapshot.json,operations.json}`,
  `guard/{guard.toml,last-good.json}`, `lab-marker`, `frozen/*`).
* Exactly **one** owned child existed at cleanup: pid `2636169`, post-exec
  `exe=/usr/bin/python3.12`, `netns_inode=4026532285` (lab netns) — the **echo server**, which
  `run_baseline` starts first. No Guard/Core child was ever registered, so the failure is at the
  first Guard step, `_start_guard`'s `--check`, which spawns nothing.
* Total wall time `08:10:49Z` → `08:10:50Z`: consistent with a config refusal, inconsistent with any
  readiness wait.

## 2. Per-case result

| # | Case | Status | queue at bound | drop delta | last_error | emitted | samples |
|---|---|---|---|---|---|---|---|
| 1 | `saturation-baseline` | **FAIL** (exit 1) — Guard `--check` refused the rendered config | not measured | not measured | not measured | not measured | 0 |
| 2 | `saturation-queue-full` | **NOT ATTEMPTED** (`run_all` hard-stops at the first non-PASS) | not measured | not measured | not measured | not measured | 0 |
| 3 | `saturation-collector-unavailable` | **NOT ATTEMPTED** | not measured | not measured | not measured | not measured | 0 |
| 4 | `saturation-limits-and-rejection` | **NOT ATTEMPTED**; the reviewed NOT-RUN expectation (probe's exact policy-set pin after phase-1 quiescence) was **not exercised**, so it is neither confirmed nor refuted | not measured | not measured | not measured | not measured | 0 |

No case is PASS; no case is a measurement-derived INCONCLUSIVE/NOT RUN.

## 3. What worked (first real-host proof of the round-11/12/13 fixes)

* **Bounded delegated scope (real):** `cgroup_dir=/sys/fs/cgroup/system.slice/hydra-m3-m3r4d9k2.scope`,
  `cgroup_dir_source: own_cgroup`, `cgroup_delegated: true`, `reason: ok`,
  `memory.max=2147483648`, `memory.swap.max=0`, `cpu.max=200000 100000`; headroom 17 742 389 248 B.
* **Clean-host gate on a genuinely quiesced host:** `host_no_docker_conflict` **PASS**,
  `observed_count: 0`, `hydra_containers: []`, `operator_declared_window_safe: false`.
  `--docker-window-safe` was **not** used.
* **Pins/staging:** probe `b70905c3…71ef51` (1 851 600 B, 0755), Guard `6f835ffa…03dd` (6 075 760),
  Core `89f41a8c…e6bd` (23 741 976), object `013e95e4…b410` (182 368), config `705c8eda…6e33`
  (4 498) verified before copy; stage tar `061fa7b0…7042`, **133/133 files identical**; `frozen_pins_ok: true`.
* **Reuse closure** `ok: true` (hard helpers + executed helpers); only the declared-volatile
  `guard-identity/uid_probe.py` drift (`7ccae39b…` → `117d4d4f…`) is reported, advisory as designed.
* **Harness suite 403 tests OK on Team2** and on the build host.
* **Round-11 D1 (CWD/PYTHONPATH) works:** the echo fixture child started from the stage root and
  reached `exe=/usr/bin/python3.12` inside the lab netns — exactly where run 3 died.
* **Round-11/12/13 identity + netns proof works:** `owned_pids_spawn_identity` shows the trampoline
  (`exe=/usr/bin/ip`, `netns_inode=4026531840` = host netns), `owned_pids_before` shows the accepted
  post-exec identity (`exe=/usr/bin/python3.12`, `netns_inode=4026532285` ≠ host), and `stop()`
  returned `{"ok": true, "reason": "terminated"}` — the D2 fix holds against a live `ip netns exec` child.
* **Round-11 D3 (`/run/netns`) works:** `run_netns {preexisting: false, present: true,
  unmounted: true, removed: true, umount_rc: 0}`.
* **Owned teardown clean:** lab scope removed, both netns deleted (rc 0), all markers/files removed,
  `evidence_preserved: true`, cleanup `ok: true`, `not_run: false`, independent verification present;
  the harness-internal host compare (both captures inside the quiesce window) is **12/13 `true`** —
  the only difference is `mounts`, i.e. the `/run/netns` tmpfs the harness created and removed.

## 4. Host bracket and attestation

* **Standing list recorded BEFORE stopping:** 8 containers, `Up 9 hours`, six compose projects under
  `/srv/ctf-services/*` (`ctf-auto`, `ctf-bazaar`, `ctf-invoice`, `ctf-vault`, `ctf-wow`,
  `ctf-minerfarm`), `ctf-services.service` `active/exited`.
* **Quiesce:** `docker stop $(docker ps -q)` → 8 stopped, **0 running**, daemon `active`; no
  container failed to stop.
* **Restore:** `systemctl restart ctf-services.service` (rc 0) → unit `active`, **8/8 running with the
  same IDs and names** (`139ae511970a`, `4efcd117000a`, `52dfeeda62a8`, `687849888bf8`,
  `7453432bc2f0`, `97b86254a762`, `e337d4f2b2d1`, `e37a10b4dbc8`).
* **Real raw host before/after outside any namespace** (pinned producer `a41300aa…7ea8`, 14 entries,
  11 content files verified per side, `production-pids.txt` empty on both sides — valid-empty, not
  unavailable). Outer compare `before → after`: **9 `true`, 5 `false`**, every false item attributable
  to the authorized CTF restart: `listeners` (numeric-only: docker-proxy PIDs/fds, identical ports),
  `routes`/`qdisc` (only `veth*` names and their `fe80::` routes), `mounts` (only
  `/run/docker/netns/*` names), `bpf_progs` (only systemd/docker `sd_devices`/`sd_fw_*`; **no Hydra
  object**). `containers`, `production_pids`, `passwd`, `group`, `iptables`, `nft`, `bpf_links`,
  `bpf_pins` are `true`.
* A grep of the whole post-run snapshot for `hydra-mirror|hydra-m3|/run/netns|guard-mirror-status-probe|m3r4d9k2`
  returns **no residue**.

## 5. Acceptance

```text
acceptance: FAIL (exit 1)
  production_marker: PASS
  production_root: PASS
  token: PASS
  case_count: FAIL      # 1 case in run.json vs the 4-case freeze
```

`--accept` exit code **1** — the honest consequence of a case-1 FAIL with no samples, not a product verdict.

## 6. Notes for the parent (non-blocking)

* **A. Stage manifest for a host run.** The pure suite needs two host-side preconditions absent from
  the run-3 recipe: (i) `tests/operator/guard-mirror-status-probe/` (its `examples/synthetic-*.json`
  are read by `test_m3_acceptance`/`test_m3_contract`), and (ii) the contract's fixed
  `PROBE_SOURCE_PATH` `/var/tmp/hydra-pinned-20261208/bin/guard-mirror-status-probe`. Without them the
  suite is 44 F + 92 E on Team2 (all probe-example / probe-binary assertions); with both staged it is
  **403 OK**. No harness file was changed — the directory was added to the stage set and the probe
  installed at the contract path, then removed at cleanup.
* **B. No gate persistence.** `run.json` stores no per-case gate rows
  (`m3_runtime.finalize_run:1665-1703` keeps `host_preflight`, `binding`, `sample_paths`, `cleanup`,
  `attestation` only), so the `case_exception` reason cannot be read from the evidence after the
  process exits; this run's cause had to be re-derived with a bounded read-only `--check`. Persisting
  `result["gates"]` would make future failures self-describing.
* **C. Case 4 expectation untested.** Because case 1 FAILs, the reviewed "case 4 is NOT RUN on the
  probe's exact policy-set pin" expectation remains **unexercised** in run 4.

## 7. Host left clean

Team2: no `/root/m3r4-*`, no `/root/hydra-mirror-saturation*`, no `/var/tmp/hydra-pinned-20261208`,
`ip netns list` empty, `/run/netns` absent, no `hydra-m3-*` cgroup, no `hydra-m3-*` systemd unit, no
Hydra/probe/fixture process, **8 CTF containers running**, `ctf-services` active. Pre-existing
`/root/hydra-mirror-*` and `/root/hydra-*-uid-*` directories from earlier (Dec 5) M1/M2/UID
workstreams were left untouched — they are not this run's scratch. Removed on Team2 ≈ 103 MB (stage
tree 35 M, stage tar 35 M, evidence tar 16 K, evidence root 192 K, host snapshots 280 K, pinned probe
store 1.8 M, suite log). Local scratch (stage tree + tar, helper scripts) removed; the accepted
package and the pinned inputs kept.

Credential used only as `sshpass -f <parent-created 0600 file>`; never printed, never in
argv/env/logs or evidence, never copied to the host. `/var/tmp/.lab-cred-t2` left in place
(parent-owned); the build host's `/var/tmp/hydra-pinned-20261208` untouched.

## 8. Non-claims

No counter, queue-bound, drop-delta, saturation, mirroring, throughput, capability, least-privilege,
runtime or release claim. No case is PASS or INCONCLUSIVE. The probe's component approval is unchanged
and unexercised. No Proxy involvement. `docs/DELIVERY_STATUS.md` untouched. No harness file edited, no
cap or flag changed, no retry to obtain a different outcome, no self-approval.
