# Independent review — SAT-1 harness fix round 9 (D1–D4)

Persisted by the parent architect on 2026-12-08 from the reviewer's returned content (session had no
write tool and denied shell). Content verbatim.

**Task:** SAT-1 harness fix round 9 (run-1 blocker fixes), Team1 SAT-1 `spool_cap` rerun readiness.
**Reviewed revision:** working tree `tests/operator/guard-resilience/` at claimed HEAD
`11cb3d64fa8eade6c948bd65c7c8fa823bee491a` (untracked-by-design harness dir), post state as present
in the repo.
**Verdict: APPROVE_FOR_TEAM1_SAT1_RERUN.** No blocking finding. Two delivered-test defects and three
claim/evidence inaccuracies are listed as must-correct (none affect harness behaviour).

Harness approval only. This is **not** runtime, saturation, loss, monotonicity or release approval.

## 1. Basis of review

Read: run-1 `report.md`, `gate-table.tsv`, `status.tsv`, `acceptance.out`; round-9 `fix-report.md`,
`fix-review-package.md`, `prepost.diff`, `diffs/*`, `logs/*`, `package-sha256.txt`; current harness
(`saturation_lib.sh`, `driver.sh`, `verify_saturation.py`, `test_shell.sh`,
`test_producer_integration.sh`, `README.md`); `tests/operator/guard-team1/lib.sh`; product truth
`apps/hydra-core/src/infrastructure/db/mod.rs` (`protect_storage`), `infrastructure/crypto/mod.rs`,
`modules/farm/service.rs`, `modules/protocols/service.rs`, `tests/identity.rs`.

## 2. Per-defect verification

### D1 — Core DB parent 0700 — FIXED, correct, not a workaround

- `saturation_lib.sh:624-635` `sat_apply_lab_layout` creates the lab, then `chmod 0700` on
  root/`run`/`guard`/`core`/`artifacts`, then asserts `stat -c '%u' == id -u` and `stat -c '%a' ==
  "700"`. The explicit `chmod` makes the mode umask-independent (a too-permissive umask cannot leave
  0755).
- `saturation_lib.sh:607-608`: `sat_prepare_lab_root` calls it and `die`s on failure (`die` → `exit
  2`, `guard-team1/lib.sh:53`). The failure path dies; it cannot continue into Core.
- No runtime chmod of `core/` exists anywhere (`grep chmod` in the harness: buffer dir, lab layout,
  probe layout, staged copy, host-snapshot output only). There is no chmod-before-Core workaround.
- Core is unchanged: `db/mod.rs:205-209` still requires `uid == euid && mode & 0o077 == 0`. The diff
  touches only harness files, so the requirement was not relaxed.
- Layout matches Core's actual consumers: `lifecycle_lib.sh:687-691` puts the DB at
  `$LAB_ROOT/core/core.sqlite3` and the key at `core/jwt.pem`; `db/mod.rs:226-233` creates the DB
  `0600`; `crypto/mod.rs:21-41` creates `jwt.pem` `0600`; `farm/service.rs:134-144` and
  `protocols/service.rs:67-74` create `core/exploits` and `core/protocols` themselves with
  `DirBuilder::mode(0o700)` and validate `mode & 0o077 == 0`. All pass under the new layout.

### D2 — `/run/netns` ownership recorded at creation — FIXED, fail-closed

- `saturation_lib.sh:644-652`: `record_netns_ownership` is now called immediately after the first
  successful `ip netns add`, before the client netns. On the run-1 host (`/run/netns` absent,
  `NETNS_BASELINE_PRESENT=0`) it reads the created tmpfs id/fstype and classifies `owned`, setting
  `NETNS_CREATED_MOUNT_ID` (`guard-team1/lib.sh:790-819`).
- Cleanup (`guard-team1/lib.sh:864-952`): a pre-existing mount takes the early `baseline_present=1`
  branch — verify id+fstype intact, record PASS, **return before any `umount`**. The only `unmount`
  action requires `baseline_present=0`, `mount_id == NETNS_CREATED_MOUNT_ID`, `fstype == tmpfs`, no
  tracked netns remaining, and an empty directory (`netns_mount_action`, `lib.sh:659-676`). `rmdir`
  happens only via `netns_rmdir_action(baseline_dir_present=0, mount_removed=1, dir_empty=1)`
  (`lib.sh:680-687,936-944`), i.e. only when the directory did not exist at baseline.
- Classifier audit for the two failure modes asked about:
  - **Foreign mount removed:** only reachable if `capture_netns_baseline` fails to see an existing
    mount while `record_netns_ownership` later can (i.e. a transient `/proc/self/mountinfo` read
    failure — `netns_mount_present` returns "absent" on awk error, and `capture_netns_baseline` has
    no `-r` guard, unlike `cleanup_netns_mount`). Even then the unmount occurs only inside the
    private mount namespace (`sat_ensure_private_mount_namespace`), so the host mount is unaffected;
    the impact is a false "owned" PASS, not host damage. Not introduced by this round; pre-existing
    primitive weakness.
  - **Owned mount left behind:** only in explicitly fail-closed states (id mismatch, non-empty dir,
    tracked netns still listed, unreadable listing) which record `netns_dir_cleanup` FAIL and never
    unmount. Correct.

### D3 — executable staged probe + honest exec status — FIXED

- `saturation_lib.sh:188-202`: `sat_staged_file_decision` gains `not-executable` (`mode & 0111 == 0`)
  and a `require_exec` argument (default 1). `0400` staged → `not-executable`; `0700` → `ok`; source
  check passes `require_exec=0` (`:854`), executed copy passes `1` (`:944`).
- Staging: `sat_stage_probe` (`:905-913`) `cp -f` then `chmod 0700` then asserts `%a == 700`;
  `sat_probe_stage_tool` (`:918-929`) stages into `$SAT_LAB_ROOT/run/guard-status-probe`, immediately
  re-verifies the copy (sha+size+exec+owner+mode) and only then switches `PROBE_TOOL` to the copy.
- Rehash before **each** execution: `sat_probe_call` (`:974-979`) calls `sat_probe_tool_reverify`
  (sha256 + size + `require_exec=1`) before every `timeout ... "$PROBE_TOOL"`. The single execution
  site is `:994`.
- Approval gating precedes staging: `SAT_PROBE_TOOL_OK` is set only by `sat_probe_tool_check` inside
  `sat_preflight_readonly` (`:448-455`), which runs before lab creation (`driver.sh:639`), while
  staging runs later via `sat_probe_prepare_layout` (`:892-900`, called from `:1017`/`:1045`) and is
  a no-op unless `SAT_PROBE_TOOL_OK=1` (`:919`). An unapproved probe is neither staged nor executed.
- Real exit status: `:993-999` captures `probe_rc` via `cmd || probe_rc=$?` before any negation; a
  failed exec is reported `exit N` (126/124/…) instead of `exit 0`. The RED log confirms the old
  masking (`SAW_EXIT0`), the GREEN log confirms `exit 7` surfacing.
- No identity weakening: the executed bytes are still the pinned `9178105a`/1,767,072
  (`verify_saturation.py:847-848`), and the probe's self-reported `probe_binary_sha256` must equal it
  (`:1094-1107`); no path binding exists, so executing a byte-identical lab copy does not change the
  identity contract.

### D4 — missing executed-identity named — FIXED

- `saturation_lib.sh:208-218` `sat_artifacts_verdict`: changed → `FAIL an artifact changed`; absent →
  `FAIL executed identity artifact is missing: <path>`; present-but-mismatched → `FAIL executed
  identity does not match the executed binary`; matching → the same PASS text as before.
  `driver.sh:549-567` wires it, with `identity_present`/`identity_ok` computed as before. Missing ≠
  changed ≠ mismatch; PASS semantics unchanged (still `FAIL`, never a silent pass, when Core never
  started).

## 3. Specific questions

**Is a full gate run now achievable?** Yes, subject to runtime. No remaining deterministic harness
blocker before the saturation gates. The only hard early-return gates in `sat_run_spool_cap` are
netns creation (D2-fixed), config/snapshot render, Guard start, T0 spool read, Core start (D1-fixed)
and the T1 epoch read; run 1 passed all but Core start. Core has no other startup precondition the
layout violates (no Proxy-socket dependency at start — `seed_snapshot` is DB-only; `farm`/`protocols`
dirs are created 0700 by Core; the second Core invocation by `sat_bootstrap_user` re-runs
`protect_storage` over `-wal`/`-shm`, which SQLite creates with the DB file's `0600` — asserted by
the product test `tests/identity.rs:434-447`). A rerun should evaluate **5 preflight + 21 saturation
+ 5 postflight**; `host_attestation_operator` remains NOT RUN, so the driver still exits **3**, not
0, unless the external operator attestation is produced. The report's claim is sound but should be
read as "30 evaluable gates + 1 external NOT RUN", not "exit 0".

**Was the threshold or sampler window moved for the 143-byte overshoot?** No.
- `verify_saturation.py` is not in the diff and its pre/post hash is identical in the package
  (`6093ebba…`); `sat_spool_bytes_bounded` still requires `coverage == complete_window`
  (`verify_saturation.py:2050-2066`) and compares against `SAT_SPOOL_BOUND = 8,388,608 + 8,388,608 +
  1 MiB = 17,825,792` (`:56`), not against the 8,388,608 quota.
- `sat_spool_peak_sampler` and its call (`driver.sh:288`, 65 s / 0.25 s window) are untouched;
  `SAT_QUOTA_BYTES`, `SAT_SPOOL_BOUND` (`saturation_lib.sh:50-53`) and `sat_spool_pressure` (90 % of
  quota) are untouched.
- Therefore 8,388,751 B is 143 B over the *configured quota* but ~9.4 MiB under the gate bound; it
  could never have required a threshold move. The fix-report's prose ("within the peak-sampler
  window") slightly conflates quota with gate bound; harmless, but imprecise.

## 4. No regression to approved behaviours

Verified unchanged / intact: `complete_window`-only bound gate and the whole `verify_saturation.py`;
strict `http://127.0.0.1:<port>` base with `/api/v1/` paths (`verify_saturation.py:3021-3071`,
`saturation_lib.sh:1095-1108`); staged-probe rehash before each execution (now on the 0700 copy);
preflight buffering until lab creation (`:375-502`, `driver.sh:639-648`); probe gating on approval;
ps-failure vs valid-empty host facts (`evidence/host-snapshot.sh` hash identical pre/post); durable
pins `9178105a`/1767072, `fd217881`/4226, `e73ff881`/15725, `1142a1f4`, `813db99a`, `c23a72a2` and
the `f8169a`/`ed9a` superseded refusals (all in the untouched `verify_saturation.py` /
`saturation_lib.sh` constants). The pre-existing `sat_staged_file_decision 1 0 0 0755 0 = ok`
assertion still holds, so no existing test was weakened. The `bad-mode` check moving ahead of the
root-only branch only tightens the non-root case (harness always runs as root).

## 5. Findings

**Blocking: none.**

**Must correct before the round is archived (not rerun-blocking):**

1. **Dead D2 assertions — `tests/operator/guard-resilience/test_producer_integration.sh:515,517`.**
   `expect_eq` is not defined in this file (it exists only in the five `test_shell.sh` files), so both
   "both states via the pure classifier" assertions are never executed. Scenario: the suite prints
   `expect_eq: command not found` (`logs/green-test_producer_integration.log:76-77`) and still
   reports "all producer-integration tests passed" / `EXIT=0` because `FAILS` is not incremented.
   Impact: the fix-report §3 and review-package D2 row cite classifier evidence that does not exist
   in this suite, and any future undefined helper here will silently pass. Minimal fix: define
   `expect_eq()` in this file (copy from `test_shell.sh:19`) or use the local `ok`/`bad` pattern. The
   D2 verdict was not based on these assertions: `netns_ownership_outcome` is correct by inspection
   and is covered by `guard-team1/test_shell.sh:827-835` (unchanged).
2. **Umask claim has no test — `fix-report.md:69` and `fix-review-package.md:36`.** The claim
   "verified the mode is umask-independent (`umask 000` still yields `700`)" is not backed by any
   test in the tree or in the GREEN logs (`grep umask` finds only comments and `host-snapshot.sh`).
   The property is nonetheless true by explicit `chmod`. Minimal fix: add the `umask 000` case to the
   D1 test, or drop the claim.
3. **D1 test does not assert Core's actual predicate — `test_producer_integration.sh:467`.** `[
   "$owner" = "$uid" ] && [ $(( 0$mode & 077 )) -eq 0 ]` is a hand-copied predicate, not Core's code.
   The operative guarantee is `sat_apply_lab_layout`'s own `%a == "700"` assertion, which is
   *stricter* than Core's `mode & 0o077 == 0`, so there is no drift risk today; the claim as written
   is simply not met. Minimal fix: either state it as "a copy of the predicate plus an exact-0700
   assertion", or add a Core-side unit test reference.

**Non-blocking observations:** the D2 absent-baseline test mocks `capture_netns_baseline` entirely
(the real baseline reader is not exercised with an absent `/run/netns`); re-sourcing
`saturation_lib.sh` at `test_producer_integration.sh:514` produces a wall of `readonly variable`
errors (harmless, but noisy and it re-initialises `OWNED_*`/`NETNS_*` globals in the test process).

## 6. What the reviewer could not verify

- **No shell:** could not recompute SHA-256s, run any suite, or run `git status/diff`. So the claims
  "HEAD unchanged", "0 tracked modifications attributable to this task", and "625 green" are
  supported only by the provided logs (`logs/final-green-summary.log: "625 expected; total=625
  failed=0"`) and by source inspection, not independently reproduced. The RED logs are internally
  consistent (7 + 8 failures, real `command not found` for the new helpers).
- **Package completeness:** `package-sha256.txt` lists `./pre/`, `./post/`, `./full-source/` (19
  entries), which are **absent** from the delivered package. Therefore `fix-round8/post ==
  fix-round9/pre`, the post manifest, and "no unlisted file changed" could not be independently
  confirmed. The "verify_saturation.py untouched" conclusion rests on the absence of any hunk in
  `prepost.diff` plus the equal pre/post hashes in that manifest.
- **No runtime/network:** cannot verify Core actually starts on Team1, that `/root` is a real
  non-symlink dir with the expected modes, that `/run/netns` is absent at baseline there, or that the
  probe tolerates an extra file (`run/guard-status-probe`) in the socket parent. The probe binary is
  not in the repo, so its exact preconditions are unverified beyond the documented contract.
- No saturation, loss, monotonicity, recovery, resource or release claim is made or implied.
