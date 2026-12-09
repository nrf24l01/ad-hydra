# Round-8 independent security review — distinct-UID harness

Persisted by the parent architect on 2026-12-08 from the reviewer's returned content (reviewer
sandbox has no write tool and read-only shell). Content verbatim.

**Reviewed revision:** workspace `tests/operator/guard-identity/` (untracked harness), git HEAD
`11cb3d64fa8eade6c948bd65c7c8fa823bee491a`. The `diffs/*.diff` "post" hunks match the current repo
files at every point checked (`driver.sh`, `uid_lib.sh`, `uid_config.py`, `uid_probe.py`,
`uid_connect.py`, `verify_uid.py`, `README.md`, `test_uid.py`, `test_shell.sh`, `uid_exec.py`). The
package's `pre/`/`post/` trees are not in the repo (only `/tmp/opencode`, unreachable); review used
repo files plus diffs and `manifest.json`.

**Verdict: REQUEST_CHANGES (CHANGES_REQUIRED).** The mechanism is sound and fail-closed, but the fix
does not deliver the preflight it targets: `exec_stage_permitted` will still FAIL, now
deterministically on `root/main`.

---

## Critical findings

### C1 — The verdict requires all five capability vectors zero for the **uid-0 root row**, whose shim record is necessarily non-zero. Preflight will still fail.

- `tests/operator/guard-identity/uid_probe.py:1084-1092` — `pre_exec_problems` loops over all `CAP_KEYS` and requires each to equal `EXEC_STAGE_CAP_MASK` (`0`, defined at `:988`) for **every** row. It is applied unconditionally at `:1167`, including the `("root","main","allowed")` row from `EXEC_STAGE_ROLES` (`:976-982`).
- `tests/operator/guard-identity/uid_exec.py:105-116` — `EXPECTATIONS["root"] = None`; `caps_problems(..., None)` (`:167-204`) checks only `CapBnd`/`CapAmb` for uid 0, and `run_drop_exec` writes `verified=true` (`:415-419`) with the measured `caps_int` copied verbatim (`_fill_measured`, `:299-304`). For uid 0 the uid transition is a no-op (`setresuid(0)`), so `CapPrm`/`CapEff` remain the root set (e.g. `0x1ffffffffff`).
- Trigger: `exec_stage_preflight_check` (`driver.sh:853`) runs the 5-row matrix; the root row's record contains non-zero `CapPrm`/`CapEff`; `exec-stage-verdict` (`driver.sh:894`) returns non-zero with `root/main pre-exec CapPrm=… is not empty`; row 15 FAILs and the driver refuses the case (`driver.sh:896-913`). This is deterministic on any host where root has capabilities (i.e. Team2 under the documented `systemd-run --scope`).
- This directly contradicts the stated contract in `README.md:178-183` ("for the non-root roles all five vectors must be exactly zero"), `fix-report.md` §3 ("(rows 2–5) CapInh=CapPrm=CapEff=0") and `uid_exec.py:111-115`. The code and its own documentation disagree.
- The unit/shell tests cannot catch it because the stubs fabricate a **zero** record for root: `test_uid.py:2478-2488` (`expect: "zero"`, all-zero `caps_int`) and `test_shell.sh:1493-1497`. The `KernelModel` itself comments that root "keeps the caps it already had" (`test_uid.py:202-209`), so the model knows — but that record is never fed to `exec_stage_verdict`.
- Minimal fix: in `pre_exec_problems`, special-case `row["role"] == "root"` (mirroring `uid_exec.caps_problems(..., None)`) to require only `CapBnd == CapAmb == 0` plus `ok/verified` and the four uid/gid slots; keep all-five-zero for every non-root row. Update the PASS text (`driver.sh:897-898`) and add a verdict test whose root record carries non-zero `CapPrm/CapEff` and must still pass, plus a non-zero `CapBnd` that must fail. Do not derive the expectation from the record's own `expect` field — derive it from the reviewed role.

### C2 — The **fixture client** runs as 61006 with no supplementary group and cannot traverse the `0750 root:61000` lab root, so the positive round trip cannot start. (Pre-existing, but the round-8 README now documents the opposite.)

- `driver.sh:1436-1447` launches `python3 <lab>/tools/uid_exec.py drop-exec --uid 61006 --gid 61006 --groups "" -- timeout 60s python3 "$FIXTURE_TOOL" client …`.
- `FIXTURE_TOOL="$LAB_ROOT/fixture/fixture.py"` (`driver.sh:1300`); `$LAB_ROOT` is `.:0:61000:0750` (`uid_lib.sh:742-754`) and the fixture dir is `0700 61006:61006`. With empty supplementary groups, 61006 is neither owner nor group 61000 of `$LAB_ROOT`, so opening the script (and reaching `fixture/`) is denied.
- The harness's own shell test asserts exactly this rule: `test_shell.sh:1223` — `fixture_without_group_denied_root`. The server launch is correct (`fixture_launch_argv` defaults `supplementary=(SHARED_GID,)`), and `README.md:191-200` states the fixture runs `drop-exec --uid 61006 --gid 61006 --groups 61000`. The client is the outlier.
- Trigger: first `run_fixture_client in-scope` (`driver.sh:1732`) exits non-zero; no scoped traffic/ACK; `wait_for_capture` and the positive/capture gates fail. This is deterministic.
- Pre-existing (round 7 used `--clear-groups` in the same function), so not a round-8 regression — but it blocks the rerun, and round 8's README change asserts a contract the client does not meet. Minimal fix: `--groups "$SHARED_GID"` for the client, and add a shell test for `run_fixture_client`'s argv (the existing `fixture-argv` test only covers the server builder).

## Important findings

### I1 — The untrusted child's `/proc` sample has no `wait_for_exec_shim_done`, so it can read the **root** shim.

`driver.sh:1759-1773`: after `wait_for_file child.pid` it calls `capture_proc_status "untrusted" "$child_pid"` with no shim wait, unlike every other start path. The chain is `sh → python3 uid_exec.py drop-exec … → sleep 5`; Python startup plus the drop can exceed the 0.1 s poll interval on a loaded VM, so the sample can be the root shim, making `gate_child_caps` (`verify_uid.py:920-927`, registered `:1479`, required case gate `:1526`) FAIL. Fail-closed (never a false PASS), but a real flake that can fail the run. Minimal fix: add the same wait (better, the marker-based wait in I2).

### I2 — `wait_for_exec_shim_done` treats "cmdline has no `uid_exec.py`" as "shim done", which is also true *before* the shim starts; and it does not check the process start time.

`uid_lib.sh:936-954`. The launcher shell writes the pidfile *before* `exec`, so during the pre-shim window the cmdline is `sh -c 'echo $$ > …'` (no `uid_exec.py`) and the function returns 0 immediately; the caller then measures the root shell. The 0.1 s first poll makes this unlikely, but it is untested (`test_shell.sh:1330-1356` only covers already-exec'd / dead / empty pid) and the direction is fail-closed. Separately, `[ -d /proc/$pid ]` without a start-time check admits a PID-reuse race (the harness already has `identity_proc_starttime`/`identity_pid_alive`). Minimal fix: have the shim write a post-verification marker (after the drop, before `exec`) and wait for it, or wait until `/proc/<pid>/status` shows the expected uid; pass and verify the start time in the loop.

### I3 — The exact `/opt` sequence that produced run 6 is still stub-only.

`test_shell.sh:1083-1085` replaces `stage_preflight_probe_helper` and `exec_stage_preflight_check` with stubs; round 8 added `exec_stage_run_probe` tests with fabricated records, not an end-to-end drive of `exec_stage_preflight_check` (the run-6 §8 request). That is precisely why C1 escaped: the real shim was exercised for uid 0 (`test_uid.py:990-999`) but its record was never judged. Minimal fix: at minimum, a root-record verdict test (C1); ideally an opt-in root-only test that drives `exec_stage_preflight_check` with the real shim on `/opt`.

## Observations (non-blocking)

- **Mechanism documentation overstates a single cause.** `uid_exec.py:23-41`, `README.md` §4a, `uid_probe.py:234-242` attribute the zeroing to the uid transition alone. The code also empties the bounding set first, which is the safe arrangement under any kernel formulation (direct clear, or `cap_permitted ∩ cap_bset`). If a future maintainer removes the bounding drop as "redundant", the shim would fail closed at 125 (not silently leak) because it verifies `CapBnd == 0` — but the doc should name the bounding-set drop as load-bearing. The 6.8 implementation could not be verified from this repo (no kernel source, no execution).
- **Self-verification strength.** The record's `ok/verified` is self-reported, but the caller independently re-derives from the raw measured `uid/gid/caps_int` fields — better than trusting the flags. For the *allowed* rows the record is the only evidence caps were zero at exec; the independent behavioural proof is the 61003/main denial (rc 0 ⇒ FAIL). Acceptable under the pinned-harness trust model; worth stating in the review record.
- **Record fields not cross-checked:** `target`, `expect`, `expect_mask`, `requested_*` are written but not validated against the row. Harmless here (per-row record file is removed before each run, rc is measured separately), but the role→mask derivation should not trust the record.
- **`drop-exec --uid 0` is a general "exec as root with empty bset/ambient" primitive.** Only euid 0 can invoke it, so no escalation, but consider refusing `--uid 0` outside the reviewed root-peer call or validating the target against the reviewed stage.
- **In-process drops** (`uid_connect.drop_privileges`, `uid_probe access --drop-*`) verify only `CapPrm/CapEff` and do not set NNP or empty the bounding set. Correct for their non-exec use; document that they are not exec gates.
- **Exit-code contract:** a `ValueError` (non-numeric `--groups`) or `UnicodeDecodeError` from `read_status` escapes as rc 1, not 125. Fail-closed, but off-contract; catch and map to 125.
- **Staged-shim pin:** `driver.sh:799` compares the staged shim to the working-tree `$SCRIPT_DIR/uid_exec.py`, not to a frozen constant. The external anchor is the frozen source manifest, which still has 25 entries.

**Operational prerequisite for the rerun:** regenerate `source-25-FROZEN.sha256` (→ 26 entries) and
`stage-all-FROZEN.sha256` so the new `uid_exec.py` is pinned before use. Inside the harness it is
already bound (`driver.sh:1828`, `capture_runtime_bindings` `:1196`, `verify_uid.EXPECTED_SOURCE_FILES`
`:75`), but the external frozen anchor does not yet cover it.

## Direct answers to the seven questions

1. **Mechanism correctness.** The claim is consistent with `capabilities(7)`/`PR_SET_KEEPCAPS`: a full transition away from 0 with `SECBIT_KEEP_CAPS` unset clears permitted/effective. The code does **not** set KEEP_CAPS (no `PR_SET_KEEPCAPS`, no `SECBIT_KEEP_CAPS`), does set `PR_SET_NO_NEW_PRIVS` (`uid_exec.py:357`), empties the whole bounding set before the uid change (`:369-379`, needs `CAP_SETPCAP` effective — correct ordering), clears ambient (`:382`), and only then `setgroups → setresgid → setresuid` (`:396-404`). No ordering or error path lets a capability survive into `execve`: every failure returns 125/126/127 before `_exec`, and `_exec` is last. Note the bounding drop is load-bearing under the `∩ cap_bset` formulation; the shim's ordering makes it safe either way.
2. **Failure modes.** `PR_CAPBSET_DROP` EINVAL is treated as "past the end"; a real index left set ⇒ `CapBnd ≠ 0` ⇒ 125. `setgroups`/`setresgid`/`setresuid` failure ⇒ 125, no exec. Interruption between steps leaves no exec (exec is last). Unreadable `/proc/self/status` ⇒ 125. Unopenable/unwritable record ⇒ 125 / missing record ⇒ verdict FAIL. No exception path falls through to exec; the only gap is rc 1 vs 125 for unhandled `ValueError` (fail-closed).
3. **Verification strength.** The record is written before `execve` from the same thread that execs (no TOCTOU; single-threaded), and the caller independently re-checks the raw measured fields; a missing record fails closed (`uid_probe.py:1072-1074`). A *buggy* shim could report success falsely, but the 61003/main denial is an independent behavioural check — and it is exactly what C1 breaks by over-constraining the root row.
4. **Per-role contract.** Guard: `verify-exec --expect guard` requires all five vectors exactly `CAP_BPF|CAP_NET_ADMIN` and rejects extra/forbidden caps (`uid_exec.py:167-204`, `:430-457`); the case gate re-reads live `/proc` (`verify_uid.py:674-681`). Core 61002 zero, fixture 61006 zero, 61003 denied on main (rc 126 + EACCES/EPERM) and allowed only on its client stage, 61004/root allowed via group 61000 — all preserved. No negative expectation was converted to an allowance. But the root row's record check (C1) is over-strict, not under-strict; and the fixture client (C2) loses a permission it needs for the documented contract.
5. **New python3 hop / PID reuse.** The pid is stable across `sh → shim → target` (exec chain), so PID reuse is not the primary risk; the risk is the pre-shim window (I2) and the missing start-time check. `wait_for_exec_shim_done` is not applied to the untrusted child at all (I1).
6. **Existing gates.** 16-row preflight contract unchanged (`driver.sh:304-321`); exec-stage owner/mode checks unchanged (`:833-848`, `:1163-1174`); executed-file re-hash unchanged (`:850-851`, `:1176-1183`); `/opt` permissions unchanged; the source manifest grew to 26 and includes `uid_exec.py` (`:1828`, `verify_uid.py:75`) — but the external frozen manifest must be regenerated.
7. **Escalation via the shim.** `drop-exec` requires euid 0 (`uid_exec.py:325`) and restricts uid/gid/groups to `LAB_IDS` (`:329-343`); argv is built by root from reviewed constants; the target is exec'd as the *dropped* uid (not root) except the reviewed uid-0 peer; the shim file is `0640 root:61000` (case) / `0600 root:root` (preflight) under root-owned non-group-writable dirs, and the group can only read it (a 61000 member invoking it gets 125). No escalation path found. Residual hardening noted above.

## Residual privilege at `execve`: impossible by construction or merely unlikely?

For every **non-root** role: **prevented by construction**, not merely unlikely — empty bounding set,
a uid transition away from 0 with no `KEEP_CAPS`, cleared ambient, `NO_NEW_PRIVS`, and a same-thread
`/proc/self/status` assertion of all five vectors immediately before `execve`. Any deviation from the
assumed kernel/LSM behaviour produces 125 and no exec, never a privileged exec. The only trust
assumption is that the pinned shim is the reviewed bytes (bound by the source manifest and
`capture_runtime_bindings`) and that `/proc/self/status` reports the calling thread's creds (it does).

The **uid-0 root role is inherently privileged** and is recorded, not stripped — by design, not a
residual leak.

The practical remaining risks are *availability/fail-closed* risks, not privilege: C1 (deterministic
preflight FAIL), C2 (deterministic case FAIL), I1/I2 (flaky fail-closed `/proc` sampling), plus
kernel/LSM and `cap_last_cap` sensitivity, which are handled by the shim's measurement (fail closed,
never a false PASS). Runtime is **entirely NOT RUN** — nothing was executed on a real host this round.

## What the reviewer could not verify

- No execution at all: no shell/root, no Team2, no shim run, no test run, no driver run. All runtime claims remain **NOT RUN**.
- The 6.8 kernel's exact `cap_emulate_setxuid` implementation (no kernel source in the repo; cannot execute). The code is safe under either formulation because it empties the bounding set first and measures.
- Team2 host specifics: `setpriv` version/behaviour, `/opt` exec mount, the real 61003 denial, and the real root capability set. **NOT RUN.**
- Could not compute SHA-256 to confirm the repo bytes equal `manifest.json`'s `post/` hashes (no shell); diffs match the current files by reading.
- The external frozen-manifest regeneration (outside the repo).
