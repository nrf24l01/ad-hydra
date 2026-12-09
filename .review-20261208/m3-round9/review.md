# Review — M3 harness fix-round9 (persisted verbatim by parent; reviewer sandbox cannot write)

Reviewer session: ses_da81378a3ffeux3q772Nz5iptc (wf-reviewer). Parent verified B1 independently
in source before dispatching the fix round: operator_assertion exists only at m3_runner.py:138,161;
finalize_run (m3_runtime.py:1615-1629) writes only {schema, runtime, run_id, token, freeze, cases,
no_self_pass}; README.md:375-379 claims execute-gates.json/run.json recording that no code produces.

---

## Review — M3 harness fix-round9

**Revision reviewed:** on-disk tree `tests/operator/guard-mirror-saturation/` at HEAD `11cb3d6` (harness untracked, so no `git diff`; I reviewed the tree contents directly).
**Evidence I could not open:** `/tmp/opencode/guard-mirror-saturation-harness-20261206/fix-round9/` (`prepost.diff`, `fix-report.md`, `logs/`), `/tmp/opencode/team2-m3-run2-…/report.md` and `.review-20261208/` are outside my read permission (`external_directory` denied), and I have no shell. So the RED logs, the 333-test result and the prior round-7/8 approvals are **not independently verified by me**; see "Missing evidence" at the end. All statements below are from reading the code and its tests, plus clean LSP diagnostics on `m3_host.py`, `m3_process.py`, `m3_labnet.py`, `test_round9_production.py`.

---

# Verdict: REJECT (CHANGES_REQUIRED) — one blocking finding

The three run-2 blockers are genuinely fixed and the cgroup/Docker *semantics* are correct. One acceptance criterion is not met: the `--docker-window-safe` operator assertion is never written to any evidence artifact, while the README and the flag help text state that it is.

---

## BLOCKING

### B1. The `--docker-window-safe` assertion is not recorded in run evidence (README claim is false)

- **Where the only carrier is:** `m3_runner.py:129-169` builds `detail["operator_declared_window_safe"]` / `detail["operator_assertion"]` / `detail["observed_containers"]` in memory.
- **Where it is dropped:** `m3_runtime.py:1615-1629` — `finalize_run` writes `run.json` with `{schema, runtime, run_id, token, freeze, cases[{case, binding, sample_paths, cleanup, attestation}], no_self_pass}`. No gates, no host preflight, no Docker observation. `m3_main.py:189-193` (`_result_text`) prints only `verdict`/`exit`/per-case verdict. `grep -r execute-gates` matches **only** `README.md:378`; no such file is produced anywhere. `m3_acceptance.evaluate` recomputes its own gates from `run.json` and can never see the assertion.
- **What is claimed:** `README.md:375-379` — "The observed containers (id/name/image/compose project, bounded and truncated) are written into `execute-gates.json`/`run.json` with `operator_declared_window_safe`"; `m3_main.py:60-61` help text — "recorded in the evidence"; `m3_main.py:119-121` dry-run text — "declared safe by the operator (recorded)" even when nothing runs.
- **Trigger:** operator runs `--execute --docker-window-safe` on a host with a standing unrelated lab. The gate returns `PASS` (`m3_runner.py:160-164`) and the run's acceptance then rests on a human assertion that leaves **no trace on disk**.
- **Impact:** the evidence root cannot show that the window was declared safe, by whom, or which containers were standing. The pre-run container list survives only indirectly in the raw `before` host capture (`m3_runtime.py:478` → `containers.txt`), and that file carries no assertion. For a harness whose stated discipline is "record, never assume", an unrecorded override that can convert NOT RUN → PASS is a data-integrity gap, and the documentation asserts the opposite of the behaviour.
- **Required correction:** persist the host preflight (or at minimum `host_no_docker_conflict.detail` plus `docker_opt_in`) into `run.json` or a dedicated evidence file in the evidence root, and have `--accept` surface it; **or** delete the `execute-gates.json`/`run.json` claim and re-scope the criterion. Given the acceptance criterion as stated ("operator assertion recorded in evidence"), persistence is the correct fix.

---

## Answers to the acceptance questions (verified)

### 1. Fail-closed integrity — PASS (no invented limits found)
- `resolve_cgroup_dir` (`m3_host.py:78-88`) derives the directory from `/proc/self/cgroup` `0::` only (`m3_host.py:40-63`); no fallback to the root.
- `_delegation` (`m3_host.py:214-232`) rejects, in order: no cgroup v2 (`no_cgroup_v2`), `hierarchy_root` (checked **before** the limit checks, so the reported reason is honest), missing limit files (`limits_unavailable`), missing `memory`/`cpu` in the own `cgroup.controllers` (`controllers_not_delegated`), `max`/`max`/`max` limits (`memory_not_bounded`, `swap_not_zero`, `cpu_not_bounded`). `max` is mapped to `2**63`/`0` (`m3_host.py:133-156`) precisely so it *fails* the bound comparison.
- Non-PASS → `NOT RUN` with reason, observed values and `cgroup_required_launch_command` (`m3_runner.py:91-112`, `202-213`); `run_case` stops before any lab work (`m3_runner.py:790-795`).
- No silent fallback that yields PASS: `statvfs` failure → `free_bytes = 0` (fails headroom), glibc parse failure → `(0,0)` (fails), pin read failure → `problems` (fails). The one "unobserved → PASS" fallback is in the Docker gate, not the cgroup gate (note N1).

### 2. Docker gate semantics — four outcomes correct; evidence recording fails (B1)
Verified in `m3_runner.py:115-169` + `m3_host.py:239-258`:
absent (`rc 127`) → PASS; `docker ps` failure (`unavailable`) → NOT RUN (`:149-155`); clean → PASS (`:156-158`); standing unrelated → NOT RUN naming `--docker-window-safe` (`:159-169`); unrelated + opt-in → PASS **with the measured list retained and `operator_assertion` added** (`:160-164`); **Hydra container → FAIL, checked before the opt-in branch** (`:140-145`), so the flag cannot cover it. The flag cannot disable observation: `_observe_docker` is called unconditionally in `preflight` (`m3_host.py:281`) and the opt-in is only a boolean read at gate time (`m3_runner.py:129`). Flag plumbing to the factory is asserted (`test_round9_production.py:239-258`). Residual matching risks are notes N2–N4.

### 3. D1 regression risk — PASS
- Only call sites of `production_deps`: `test_round3_production.py:593` (injects `runner` **and** `spawn`, plus every other seam) and `test_round9_production.py:165/200/235` (construct only, execute nothing). No existing test can now accidentally reach a real subprocess.
- Tests proving the defaults: `test_production_deps_constructs_without_any_seams` (`:164-170`), `test_the_command_layer_defaults_to_the_real_subprocess_runner` (`:172-216`, patches `subprocess.run`/`Popen` and asserts the real `SubprocessRunner` path is used, `timeout` forwarded, pid returned), `test_an_absent_executable_is_a_typed_127` (`:218-232`, drives the real `run()` through `FileNotFoundError` → `rc 127`, `timed_out False`). The default wiring is `m3_runtime.py:1824-1826`; `SubprocessRunner.run` has no shell, explicit timeout, and the typed 127 (`m3_process.py:76-97`).

### 4. Budget/pin invariance — unchanged
`PROBE_SHA256 = b70905c3…71ef51` (`m3_contract.py:28`); `kernel_object 013e95e4…d410` (`:68`); `host-snapshot.sh a41300aa…7ea8` with the round-8 re-pin note untouched (`:173-196`); `BURST_MAX_BYTES 12 MiB` / `9000` / `25.0` / `RECOVERY_MAX_SECONDS 45.0` / `TINY_QUEUE 65536 B / 16 records` / `OVERFLOW_WINDOW_SAMPLES 3` / `OVERFLOW_EMITTED_FLAT_TOLERANCE 0` (`:343-377`); overflow conjunction and no-overflow → `inconclusive` (`m3_samples.py:751-800`); `0700` + `O_EXCL 0600` evidence writes (`m3_runtime.py:95-131`); sanitise-before-export fail-closed (`m3_runner.py:931-975`); `run.json` ↔ `--accept` pairing intact; no `--sha`/`--probe-path`/`--bind`/`--connect` override and `_deps_factory` refused in non-debug builds (`m3_main.py:163-164`).

### 5. Defect-3 correctness (init-cgroup dance) — correct, with one narrow honesty gap
- The dance is right: move the harness into `<parent>/hydra-m3-<token>-init` (`m3_labnet.py:215-219`), *then* `+memory +cpu` on the parent's `subtree_control` (`:219`) — which is exactly what the kernel's no-internal-process rule requires; the ancestor `memory.max` still bounds the harness hierarchically; then the real scope with `memory.max`/`memory.swap.max`/`cpu.max` (`:242-247`). Early return when already delegated (`:210-214`) avoids a second move. `owned_init_parent` (`m3_host.py:66-75`) is a strict anchored pattern, so a re-run (or cases 2–4) resolves the parent scope correctly instead of reading the init child.
- `destroy` is honest on the success path: `init_cgroup {removed: False, reason: in_use_by_harness_process, released_by: operator_scope_teardown}` (`m3_labnet.py:288-298`), and it does not claim to remove it. The lab scope itself is removed, with the token re-derivation fallback (`:271-284`). Gaps: N5 (failure path), N6, N7.

### 6. Test quality — good; count/RED unverified
The 26 round-9 tests drive the real `production_deps`, `HostFacts.preflight`, `_preflight_gates`, `LabNet.create/destroy` with only lowest-level effects faked (fs reader/writer, `makedirs`, subprocess, `stat`) — no reimplementation of the logic under test. Counted: 26 test functions in `test_round9_production.py` and 7 in `test_m3_host.CgroupBounds`, matching the README arithmetic 300 + 7 + 26 = 333. LSP diagnostics on the changed modules are clean. The exact pre-fix RED (`KeyError('runner')`) is **not** verifiable from my side (logs are unreadable to me); the claim is consistent with the code shape (`seams.get(...)` with defaults now) and with the test docstring at `test_round9_production.py:173`, but I did not see the log.

---

## Non-blocking notes

- **N1 `m3_runner.py:146` / `m3_host.py:243-244`** — `status == "no_runner"` (a `HostFacts` built without a runner, i.e. the observation never happened) is mapped to **PASS** `docker_not_present`. Unreachable in production (`production_deps` always supplies a runner, `m3_runtime.py:1836-1845`), but it is an "unobserved → PASS" fallback of exactly the kind the gate is meant to prevent. Consider NOT RUN.
- **N2 `m3_host.py:246-250`** — any `rc 127` becomes `"absent"` → PASS, including a docker CLI that exists but exits 127 or whose shebang interpreter is missing (`FileNotFoundError`). The inference "the CLI is absent, so no container can be running" is only sound for a genuine missing executable. Low risk, cheap to tighten if `CommandResult` carried the distinction.
- **N3 `m3_host.py:29,117-123`** — Hydra detection is a case-insensitive substring over `name`, `image`, `project`. A Hydra container retagged/renamed with no `hydra` in any of those three fields is classified "unrelated" and, **with** the opt-in, becomes PASS. Typical deployments (`hydra-core-1`, `hydra-core:dev`, compose project `hydra`/`ad-hydra`) are caught; the residual risk is exactly why the observed list must be in the evidence (B1).
- **N4 `m3_host.py:27,112-113`** — the list is silently truncated at `DOCKER_MAX_CONTAINERS = 64` with no `truncated` marker in the gate detail; a Hydra container beyond the cap would be invisible. Low risk; a marker would make the truncation auditable.
- **N5 `m3_labnet.py:215-224`** — if the `cgroup.subtree_control` write fails *after* the harness has been moved into `<parent>/hydra-m3-<token>-init`, `self._init_path` is never set, so `destroy()` (`:275-298`) neither reports nor attempts that owned cgroup, and its parent re-derivation from `/proc/self/cgroup` now yields the init child — producing `scope_path = .../hydra-m3-<tok>-init/hydra-m3-<tok>`, whose `FileNotFoundError` is counted as `removed_scope = True`. Net effect: `cleanup_verified` can be PASS while an owned init cgroup exists, and the evidence under-reports it. Reachable only on a run that is already NOT RUN (controllers could not be enabled). Suggested fix: set `self._init_path` before the write and derive the parent from `self._scope_parent` rather than re-reading `/proc`.
- **N6 `m3_labnet.py:248-249`** — the limit-write failure branch omits `required_launch_command`, while every other failure branch includes it, so the one message for a cgroup write failure lacks the documented launch recipe.
- **N7 `m3_labnet.py:210-214,252`** — when controllers are already enabled, `init` is `self._init_path`, which is `None` on a fresh `LabNet`, so a re-run inside a pre-existing owned init cgroup reports `init_cgroup: null`. Reporting only.
- **N8 `test_round9_production.py:348-358`** — the end-to-end preflight test uses `test_round3_production.World.reader`, which answers by path *suffix*, so it cannot detect a wrong-directory read; the exact-path guarantees rest on the dedicated `test_m3_host`/`test_round9` unit cases. Worth knowing when reading the green suite.
- **N9 `m3_runtime.py:1825-1826`** — `runner` and `spawn` default independently; a future test injecting only `runner` would silently spawn real processes via the real `Popen`. Current call sites inject both.

## Missing evidence (would change nothing I found, but is unverified)
1. `fix-round9/logs/` RED output showing the exact pre-fix failures (`KeyError: 'runner'`; root-cgroup limits; scope-creation refusal) — I cannot read `/tmp/opencode`.
2. The "333 tests OK" result — I cannot execute the suite; I verified only static cleanliness and the test count arithmetic.
3. `prepost.diff` — I reviewed the resulting tree, not the delta; if round 9 touched anything outside `m3_host.py`, `m3_process.py`, `m3_labnet.py`, `m3_runtime.production_deps`, `m3_main.py`, `m3_runner._docker_gate` and their tests, I would not have noticed by diff.
4. The prior round-7/8 approvals in `.review-20261208/` (not readable to me); I treated the round-8 pin/ budget baseline as given and confirmed the current constants.

Task ID: `m3 harness fix-round9`; reviewed revision: on-disk tree at HEAD `11cb3d6` (harness untracked). Verdict: **CHANGES_REQUIRED** (blocking: B1; non-blocking: N1–N9).

---

## Parent addendum (2026-12-09): reviewer "Missing evidence" items 1–2 closed

The reviewer could not read /tmp/opencode. The parent verified its items 1 and 2
against fix-round9/logs/ directly:

1. **RED output confirmed.** `logs/red-round9-suite.log` contains the exact
   pre-fix `KeyError: 'runner'` failure. `logs/red-d2-root-cgroup.log` shows the
   pre-fix root-cgroup reads returning `memory_max_bytes: None`,
   `swap_max_bytes: None`, `cpu_max_quota_micros: None` (the three NOT RUN gates
   of run 2). `logs/red-d3-lab-scope.log` is the pre-fix local demonstration of
   scope creation working only from the hierarchy root (`create ok: True` with
   `subtree_control writes: []`, exit 1 marker for the mismatch case).
2. **333-test result confirmed.** `logs/green-suite.log` tail: `Ran 333 tests in
   1.909s — OK`. `logs/green-e2e-preflight.log` shows the no-seams production
   preflight reaching `host_no_docker_conflict: PASS` with `non-PASS gates: []`.

Items 3–4 (prepost.diff coverage, prior-round approvals) remain as stated: the
parent owns the diff-vs-tree correspondence check and the prior approvals are
persisted in .review-20261208/ (m3-round7 APPROVE_FOR_BOUNDED_TEAM2_M3_RUN,
m3-round8 re-pin). Fix round 10 (B1 + N1/N4/N5/N6/N2-if-cheap) was dispatched to
the round-9 implementer session after the parent independently verified B1 in
source (operator_assertion only at m3_runner.py:138,161; finalize_run writes
seven keys; README.md:375-379 claims an artifact no code produces).
