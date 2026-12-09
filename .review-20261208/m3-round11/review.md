# Review — M3 harness fix-round11 (persisted verbatim by parent; reviewer sandbox cannot write)

Reviewer session: ses_da654489dffe4wAtG669Q7Z7Z2 (wf-reviewer). Verdict CHANGES_REQUIRED
(B1, B2, B3 blocking; notes 1-8 non-blocking). Parent disposition: findings verified against
the round-11 source (B1's cap path at m3_process.py:225-229 returns `previous` — deliberate,
asserted by test_round11_production.py:348-364). Fix round 12 dispatched with the reviewer's
required corrections as the spec.

---

## Independent review — M3 harness fix-round11

**Task:** M3 harness fix-round11 (run-3 blockers D1/D2/D3)
**Reviewed revision:** HEAD `11cb3d6`, harness untracked on disk; I read the five claimed files as they exist on disk (`m3_process.py`, `m3_runtime.py`, `m3_labnet.py`, `README.md`, `test_round11_production.py`) plus the consumers that decide verdicts (`m3_runner.py`, `m3_acceptance.py`, `m3_evidence.py`, `test_round3_production.py`).

### Verdict: **CHANGES_REQUIRED**

D1 is sound. D3 is sound for the supported sequential case. D2 is *improved* but its central claim is not what the code does, and its residual failure mode still converts a harness defect into a product FAIL.

---

## Blocking findings

### B1. The cap/timeout path is **not** fail-closed — it records the last-seen identity (contradicts round-11 claim 2)

`m3_process.py:225-229`:
```python
if remaining <= 0 or reads >= max_reads:
    return {"identity": previous, "spawn_identity": first, "stabilized": False, ...}
```
`previous` is whatever the last read returned. The only `identity=None` return is the *separate* branch at `m3_process.py:234-239` (`current is None and previous is None`). So "cap reached ⇒ `identity=None`/`identity_lost=True`" is false: on timeout the record carries a *plausible-looking* identity with `identity_stabilized=False`. The behaviour is deliberate, not a slip — `test_round11_production.py:348-364` asserts exactly it (`self.assertIsNotNone(started["identity"])` on the timeout path).

Impact: when the trampoline is what was last seen, `alive()` (`m3_process.py:264-266`) is False for a live child and `stop()` reports `identity_changed` (`m3_process.py:277-283`) — which reads in the evidence as "the process changed", i.e. a genuine-change finding, rather than "the harness never knew the identity". Required correction: on cap, return `identity=None, stabilized=False` (keep `spawn_identity` for provenance), and change the round-11 test to assert that.

### B2. The stabilization loop is not anchored to the spawned process — D2 can recur, and a reused pid can be accepted

`m3_process.py:240-241` accepts on `current == previous and current is not None and settle >= 0.1`. There is **no** comparison against `first`'s `(pid, starttime)`, and no requirement that an exec actually happened.

- **Trampoline accepted as stable.** The floor only protects up to ~100 ms of exec latency. Reads land at t≈0.05 and 0.10; if `ip netns exec` has not execvp'd by t=0.10, both reads are the `ip` identity and are accepted as "stable" (`settle = 0.10 >= 0.1`). The comment at `m3_process.py:38-40` — "a slow host **cannot** make two consecutive reads agree on the pre-exec `ip` process" — is false as written; it is a 10× heuristic, not a structural guarantee. The run-3 measurement was on a loaded VM where the whole scope is `cpu.max`-capped, so >100 ms exec latency is a supported risk, not a theoretical one.
- **Pid reuse accepted.** If the child dies (the run-3 D1 symptom: dies at import) and the pid is reused before two consecutive `None` reads (~0.1 s), the loop sees `PRE → None → other → other`, satisfies `current == previous`, and records the **foreign** process as stable with `starttime` from the new process. `alive()` is then True and `stop()` reaches `handle.terminate()` → `os.kill(pid)` on a process we do not own. Low probability on Linux (pid_max wraparound), but the anchor is free.

Required correction (one change closes both): accept only when `current["pid"] == first["pid"] and current["starttime"] == first["starttime"]` (same kernel process, `exe`/`netns_inode` may legitimately change on exec), *plus* the existing consecutive-equality and settle floor; and for a `["ip","netns","exec",…]` argv additionally require the accepted identity to differ from `first` in `exe`/`netns_inode`, else fail closed. `same_process` itself stays untouched (`m3_evidence.py:321-327` — confirmed unchanged and still strict; `test_the_comparison_semantics_are_not_widened` is the genuine RED-passer).

### B3. A harness identity failure is reported as a product FAIL; `identity_stabilized`/`identity_lost` are inert

Nothing outside `m3_process.py` and `test_round11_production.py` reads `identity_stabilized` or `identity_lost` (grep: 0 consumers in `m3_runtime.py`, `m3_runner.py`, `m3_acceptance.py`). Consequences:

- **Case 2 in-flight gate:** `m3_runtime.py:946-950, 968-970` compute `alive_at_stop` / `client_alive_after_stop` / `dead_now` from `alive()`. An unstabilized record makes `alive()` False for a live child ⇒ `in_flight` False ⇒ `m3_runner.py:577-586` emits `core_stopped_during_traffic` = **FAIL**. (It cannot produce a false PASS — `stop.get("ok") is True` gates it — but the false-FAIL direction is real.)
- **Cleanup:** `stop()` returns `ok False` for `identity_unavailable` / `identity_changed` ⇒ `m3_runtime.py:1408-1417` preserves state, `cleaned=False` ⇒ `m3_runner.py:973-982` emits `cleanup_verified` = **FAIL** (not NOT RUN) ⇒ `verdict_for` = FAIL/exit 1 ⇒ `m3_acceptance.py:171-173, 201` = acceptance **FAIL**.

That is exactly the outcome the round-11 requirement forbids ("must fail the CASE as harness-inconclusive, not blame Guard"). Required correction: classify a stop/cleanup failure whose record has `identity_stabilized is False` or `identity_lost is True` as NOT RUN with a typed reason (e.g. `identity_not_stabilized`), and keep FAIL for a true `identity_changed` on a stabilized record. Secondary, same family: `m3_runtime.py:1238-1243` restarts Core after `stop(self._core_process)` without checking `p1_stop["ok"]`, so an unstabilized Core record leaves the old Core alive and starts a second one on the same DB/socket.

---

## Non-blocking notes

1. **D1 is complete.** Single OS choke point confirmed (`Popen` exists only in `m3_process.SubprocessRunner`); `production_deps._Runner` (`m3_runtime.py:1851-1863`) rewrites `env` for both `run` and `spawn`, and every fixture child flows through it: echo server and continuous client via `_start`/`ProcessManager.start`, client burst via `deps.runner.run`, collectors via `_CollectorLauncher.start → ProcessManager.start`. Non-fixture commands keep `env=None` (`child_env_for` returns the passed value). The `harness_dir` seam is unreachable from the production CLI (`m3_main.py:173-174` passes only token/probe_tool/docker_opt_in; `seams` defaults to `{}`), which is at least as strong as the `__debug__` guard on `_deps_factory` (`m3_main.py:166-167`) — though `production_deps(seams=…)` itself remains unguarded for any importer, same as pre-existing seams. The `PYTHONPATH`-over-`cwd` choice is justified: every fixture-child file path is absolute (`m3_runtime.py:177-180, 802, 935-936`).
2. **Merged `PYTHONPATH` edge cases.** Prepend order is correct (harness dir first) and an empty inherited value yields no trailing separator (`m3_process.py:75-77`, covered at `test_round11_production.py:87-88`). Two residual edges: an inherited value that already contains the harness dir produces `<dir>:<dir>` (the parent's green-proof oddity — harmless for resolution), and an inherited value with a **trailing** separator is preserved, which appends an empty `sys.path` entry (i.e. CWD) for the child. Not a regression (that was the inherited behaviour), but it partially re-admits CWD for such operators. The no-trailing-separator test only covers the `""` case.
3. **D3 ownership is mount-level, not token-level.** `create()` snapshots existence before the first `ip netns add` (`m3_labnet.py:157`), and teardown leaves preexisting/foreign/unknown mounts alone with a reason (`m3_labnet.py:194-216`) — matching the stated contract, and the empty-tmpfs case is handled correctly. Remaining gaps: (a) if the host always has `/run/netns` (or run-3's residue is still there), this run will never remove it and will report `preexisting_mount_left_alone` on every future run — the operator needs a one-time manual cleanup; (b) a concurrent harness with a *different* token can be broken by this run's `umount` in the narrow window between the `listdir` empty check and the unmount (its `ip netns add` lands in the mount being removed). Out of the supported single-token/serialized envelope; a `flock` on a `/run/netns`-adjacent lock file would close it if concurrency is ever allowed.
4. **Cgroup-join delay.** `ProcessManager.start` now blocks up to 2 s inside `_start`, and `_join_scope` runs only after it returns (`m3_runtime.py:589-593`). Echo server / collector / Guard / Core therefore run up to 2 s under the operator's scope limits instead of the lab's tighter `memory.max`/`cpu.max`. No gate is weakened (lab limits are asserted from config, not measured), but it is a real narrowing of the "bounded child" guarantee; joining before stabilization would avoid it.
5. **Cleanup wording.** `m3_runtime.py:1414-1415` reports `"owned PIDs still alive; state preserved"` on the `identity_unavailable` path, where liveness was never observed. Consider a neutral message for that case.
6. **`verify_cleanup` blind spot.** `m3_evidence.py:354-357` only flags a still-alive child when the *recorded* identity matches the live process; with a trampoline/last-seen record the leak is invisible to independent verification (the run still fails via `rm_result`, so this is a diagnostic gap, not a false clean).
7. **Invariance:** pins/budgets/launch template/`host_preflight` are untouched in content; the round-11 edits are additive (`verify.owned_pids_spawn_identity`, `run_netns` report, `run_netns_preexisting`) and strengthen rather than relax (`destroy` now fails on a failed umount). `O_EXCL`/`0600` writes and the `0700` directory checks are intact (`m3_runtime.py:93-131, 531-537`; `m3_evidence.py:378`).
8. **Test quality:** the 21 tests are genuine — `RealRuntimeChildren` drives the real `production_deps` wrapper with `world.run`/`world.spawn` as the innermost seam (no reimplementation), and the D3 tests fake only `exists`/`listdir`/`umount`. The single RED-passer is `test_the_comparison_semantics_are_not_widened`, which is a legitimate unchanged-invariant guard. The gap is coverage of B1/B2: no test feeds a late exec (>100 ms) or a death-then-reuse sequence, and the bounded-wait test asserts the non-fail-closed behaviour.

---

## Evidence limits

I had no shell or `/tmp` access (`permission.rejected: shell`, `external_directory`), so I could not: independently verify the RED/GREEN logs, the 5-file change set, or that the harness is otherwise byte-identical to round 10. I reviewed the on-disk round-11 files and their consumers; the parent's log evidence (21 tests, 20 RED, 375 green) is taken as given.
