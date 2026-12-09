# fix-round8 — review package

For the independent reviewer assigned by the parent. **Not self-approved.**
Read `fix-report.md` first; this file is the review checklist and the exact
commands, with the evidence each one produces.

**Package root:** `/tmp/opencode/guard-identity-harness-20261205/fix-round8/`
**Workspace:** `/home/Technik12345/vscodeprojects/ad-hydra/tests/operator/guard-identity/`
(untracked in git — the round-8 change made **no** git write)
**Base revision:** `git HEAD 11cb3d64fa8eade6c948bd65c7c8fa823bee491a`
**Baseline reviewed bytes:** `fix-round7/post/` (preserved verbatim as `pre/`)

---

## 1. What to review, in order

1. **The mechanism.** `post/uid_exec.py` §"Kernel semantics". Confirm the claim:
   emptying bounding + ambient and *not* setting `SECBIT_KEEP_CAPS`, then a uid
   transition away from 0, leaves `cap_permitted`/`cap_effective` empty, so the
   `execve` `MAY_EXEC` check cannot use `CAP_DAC_OVERRIDE`. Compare with
   `man 7 capabilities` ("Effect of user ID changes on capabilities",
   "SECBIT_KEEP_CAPS"). The shim does not rely on this being true — it measures
   it and aborts (125) otherwise.
2. **The argv change.** `post/uid_config.py` `drop_exec_argv`,
   `verify_exec_argv`, `guard_launch_argv`, `core_launch_argv`,
   `no_cap_launch_argv`, `fixture_launch_argv`, `connect_probe_argv`, and the
   `launcher_problems` invariant. Diff against `diffs/uid_config.py.diff`.
3. **The verdict.** `post/uid_probe.py` `pre_exec_problems` +
   `exec_stage_verdict`. Check that a denial now requires rc **126** *and* a
   permission errno, that rc 124/125/127 fail, and that a missing/unverified
   pre-exec record fails.
4. **The preflight wiring.** `post/driver.sh` `exec_stage_preflight_check`
   (shim staged/pinned; PASS text), `stage_preflight_probe_helper`,
   `numeric_launch_argv`, `stage_runtime_tools`, `bootstrap_admin`,
   `run_fixture_client`, `run_connect_probe`, the untrusted child.
5. **The measurement window.** `post/uid_lib.sh` `wait_for_exec_shim_done` and
   its callers. Confirm a shim-window `/proc` read is impossible.
6. **The in-process drops.** `post/uid_probe.py` (`access --drop-*`) and
   `post/uid_connect.py` (`drop_privileges`) now verify `CapPrm/CapEff`.
7. **Tests.** `diffs/test_uid.py.diff`, `diffs/test_shell.sh.diff`.

## 2. Specific things to be skeptical about

- **Is `--groups ""` a real "no supplementary group"?** `uid_exec.setgroups(())`
  calls `os.setgroups([])`; the shim then verifies `Groups:` in
  `/proc/self/status` equals the request. Check the tests assert the empty field
  and the verified record.
- **Guard still uses `setpriv`.** That is deliberate: raising ambient
  capabilities needs `CAP_SETPCAP`, so it must happen before the uid change.
  Confirm that the *Guard exec* is now behind `verify-exec` and that the case
  gate still reads the live vectors.
- **Root is recorded, not judged.** Confirm this is the only relaxation, that it
  is justified by the kernel (root cannot be stripped), and that the bounding /
  ambient checks still apply to it.
- **No gate was lowered.** Compare `PREFLIGHT_GATES` (still 16, same order) and
  the per-role expectation table (unchanged).
- **No new permanent privilege.** The shim is `0640 root:61000` under the lab
  root (or `0600 root:root` in the preflight staging dir); it is *executed by
  root* and only ever removes privilege.
- **Fail-closed on an unverifiable host.** `LeakyModel`, `RefusingModel`,
  `NonRoot`, `NoRecord`, and the real non-root CLI test all assert 125 and no
  exec.

## 3. Commands (run in the repository; they need `tests/../../migrations`)

```bash
cd /home/Technik12345/vscodeprojects/ad-hydra
python3 tests/operator/guard-identity/test_uid.py      # expect: 382 checks, 0 failed
bash   tests/operator/guard-identity/test_shell.sh     # expect: all shell checks passed (348 ok)
bash -n tests/operator/guard-identity/*.sh
python3 -m py_compile tests/operator/guard-identity/*.py
```

Expected outputs are preserved in `logs/post-test-uid.log`,
`logs/post-test-shell.log`. RED evidence (round-7 implementation, final tests):

```bash
cd /tmp/opencode/guard-identity-harness-20261205/fix-round8/red/newtests-vs-old
python3 ../red_exec_tests.py . .   # 5 of 5 exec tests RED
python3 ../red_old_argv_leak.py .  # 9 defect assertions, incl. the 0700 exec as 61003
```

## 4. Package layout

```
fix-report.md            implementation report + per-role table + risks
fix-review-package.md    this file
ledger-row.tsv           the round-8 row for the parent's ledger (parent owns the ledger)
prepost.diff             single unified pre→post diff (all files, incl. add-only uid_exec.py)
pre/                     round-7 reviewed bytes (the baseline; == fix-round7/post)
post/                    round-8 bytes (README, driver, lib, config, probe, connect,
                         exec, api, verify, tests, evidence/)
diffs/*.diff             per-file unified diffs pre→post (uid_exec.py.diff is add-only)
red/                     red_exec_tests.py, red_old_argv_leak.py,
                         newtests-vs-old/ (round-7 impl + round-8 tests)
logs/                    red-*.log, post-test-*.log, post-header.txt, post-syntax.log,
                         commands.md, cleanup-report.txt
manifest.json            sha256 of every file in this package
newfile-manifest.txt     sha256 of the 12 round-8 files (incl. evidence/host-snapshot.sh)
prefile-manifest.txt     sha256 of the 11 round-7 files
```

## 5. What is NOT claimed

- No runtime/VM/network/BPF/Hydra/mount/namespace evidence. Everything runtime is
  **NOT RUN**.
- No Team2 acceptance. The parent re-runs the frozen flow:
  preflight (expect 16/16 with `exec_stage_permitted` PASS) → `distinct-uid
  --transport tcp` → `--transport udp` (fresh token) → `verify_uid.py acceptance
  --require-both --require-bindings`.
- The frozen `source-25`/`stage-all` manifests must be regenerated for the
  26-file source set before that run.
