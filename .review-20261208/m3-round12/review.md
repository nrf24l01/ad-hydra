# Review — M3 harness fix-round12 (persisted verbatim by parent; reviewer sandbox cannot write)

Reviewer session: ses_da640fe48ffeETNVmY3xbftJpx (wf-reviewer). Verdict CHANGES_REQUIRED
(R1 blocking; N1-N6 notes). Parent disposition: R1 accepted as blocking (6-line guard at the
case-2 restart site; the DB is the evidence store and this is the exact path round 12 exists to
make safe). N1 + N2 also dispatched (same function family, cheap, close real misattribution /
false-negative races). N3 cheap fail-closed variant only; N4/N5 recorded (N4 pre-existing,
fail-closed direction preserved); N6 doc nit included.

---

## Independent review — M3 harness fix-round12 (B1/B2/B3)

**Task:** M3 harness fix-round12 · **Reviewed revision:** HEAD `11cb3d6`, on-disk harness `/home/Technik12345/vscodeprojects/ad-hydra/tests/operator/guard-mirror-saturation/` (untracked). Read-only; I read the five claimed source files plus every verdict-deciding consumer (`m3_runner.py`, `m3_acceptance.py`, `m3_evidence.py`, `m3_contract.py`, `m3_labnet.py`, `test_round3_production.py`, `test_round11_production.py`, `test_m3_process.py`). I did **not** re-derive round-11's established facts and took the parent's spot-check (cap path, dead branch, acceptance predicate, `stop()` no-signal, 1270-1271 abort, cleanup 1452-1456, RED 11/13, GREEN 388) as given.

## Verdict: **CHANGES_REQUIRED** (1 blocking, 5 notes)

B1 is implemented exactly as specified. B2's anchor is sound and its `require_exec` proof is correct for the only argv constructor in the tree. B3 is implemented for case 4 and for every *classification* consumer — but **the "never start a second Core on the same DB/socket" invariant is enforced at only one of the two restart sites**; case 2 still restarts Core without checking the stop result, even though it computes the identity problem from that same record one line earlier.

---

## Blocking

### R1. Case 2 restarts Core after an unproven stop — the B3 secondary invariant is only half-implemented

`m3_runtime.py:966` `stop = self._deps.process.stop(core)` → `m3_runtime.py:973-974` `identity_problem = _identity_problem(client) or _identity_problem(core)` → `m3_runtime.py:988` `recovery = self._poll_recovery(...)` → **`m3_runtime.py:989` `restart_core = self._start_core()`** (unconditional), → `m3_runtime.py:990` `self._wait_applied(...)`.

Trigger: the owned Core's record carries `identity_stabilized is not True` / `identity_lost is True` (i.e. the start-time stabilization at `m3_process.py:231-280` returned `identity: null`, `identity_settle_timeout`/`identity_gone`). Then `ProcessManager.stop` takes the `m3_process.py:316-327` branch: `{"ok": False, "reason": "identity_not_stabilized"}` and **nothing is signalled**, so the old Core may still be alive and owning `--database`, `--socket` and `--listen` (`m3_runtime.py:617-627`).

Reasoned failure, two directions:
1. Old Core alive → the second `_start_core()` spawns a second process on the same SQLite DB/socket; either the bind/`api.login` in `_bootstrap_and_login` (`m3_runtime.py:662-672`) fails → `RuntimeContractError` → `m3_runner.py:916-918` classifies `case_exception` as **FAIL** (`lab_started` is True) — i.e. an unproven harness identity becomes a product FAIL again, the exact B3 outcome; or the second Core binds and two writers share one DB — the data-integrity case the harness's own comment forbids.
2. Old Core dead → second start succeeds and the case ends NOT RUN, but the "restart" evidence (`restart.acked`, `restart_pid`) is recorded over a fabricated lifecycle and `_capture_source_evidence` reads the new Core's status.

Why this is in scope: `m3_runtime.py:1266-1273` states the invariant explicitly ("Never start a second Core on the same DB/socket while the first may still be alive") and raises `HarnessInconclusive` — but only on the case-4 path. `identity_problem` is computed from the same Core record 15 lines before the unguarded restart, so the information is already in hand. `README.md:693-695` also claims only case 4, so the code matches its own docs — the *invariant* is what is unmet.

Required correction (6 lines, at `m3_runtime.py:974`, before `_window_samples`, mirroring 1266-1273):
```python
if stop.get("ok") is not True:
    if stop.get("reason") == "identity_not_stabilized":
        raise HarnessInconclusive("identity_not_stabilized")
    raise RuntimeContractError(f"queue-full core stop failed: {stop.get('reason')}")
```
Gate on the **core** stop result, not on `identity_problem` (which may be set by the client only, where the restart is legitimate). Add a test mirroring `test_round12_production.py:296-322` for `saturation-queue-full` asserting exactly one Core spawn and `case_exception` NOT RUN — `InFlightClassification` (`:272-293`) does exercise this code path but never asserts the Core spawn count, so it passes with R1 present.

Reachability is low (the Core is a plain child whose two-read/0.1 s acceptance normally succeeds; an unstabilized Core at `:966` requires 2 s of unstable `/proc` reads with the Core healthy), so the parent may judge this acceptable for the bounded run and downgrade it — but it is a real control-flow hole in the exact failure path this round exists to make safe, and the DB is the evidence store.

---

## Answers to the priority questions

**Q1 — anchor soundness: same source, same format, no poisoning for a live child.** Both `first` and every later read come from one function, `evidence.pid_identity` (`m3_evidence.py:299-318`): `starttime = fields[19]` after `rfind(")")` — that is `/proc/pid/stat` field 22, always a **string**, every call. `_same_kernel_process` (`m3_process.py:282-290`) compares `current[pid] == first[pid]` and the same string form of `starttime`, so there is no int/str mismatch and no second source to disagree. Poisoning requires `first` to be `None` (process already gone — then the child is dead and fail-closed is right) or `starttime` to be `None` (truncated stat, not observed for a live task); neither can happen for a live child. **But** the anchor is not the only gate: for a netns argv the *exec proof* compares against the same racy `first` read (see N1), which is the only way a healthy child can be permanently rejected.

**Q2 — `_exec_observed` / `is_netns_exec_argv` shape.** Today the check is sound: `m3_process.netns_argv` (`:176-182`) is the only constructor (`m3_runtime.py:640, 828, 850, 1058`); `m3_labnet` builds only `ip netns add/del/list` and passes them to `runner.run`, never `spawn`, so no spawn argv can miss the prefix. Residual fail-open: `is_netns_exec_argv` requires the literal 3-word prefix, so a future `/usr/sbin/ip netns exec` (absolute path) or `ip -n <ns> exec` argv silently disables `require_exec` and reopens the trampoline window; `test_round12_production.py:187-188` **pins** the absolute-path rejection as intended, so the fail-open is now asserted rather than accidental. Prefer carrying the fact from the constructor (`start(argv, netns=True)`) instead of re-parsing a string.

**Q3 — NOT RUN propagation (grep-exhaustive over stop consumers).** Consumers of `stop()`/`stop_all`: `m3_runtime.py:839` (`_stop_echo_server` — **dead code**, never called; the echo server is only stopped in cleanup), `:966` (case 2 Core → `identity_problem` → `m3_runner.py:570-580` NOT RUN ✓), `:1080` (client in `_await_traffic_result`, result discarded, record stays in `_processes` → caught again by cleanup ✓), `:1265` (case 4 phase 1 → `:1266-1273` ✓), `:1422/1427` (cleanup `stop_all` + collectors → `:1449-1457` `not_run_reason` → `m3_runner.py:992-1001` cleanup NOT RUN ✓). `alive()` consumers are `:965/967/969` (all behind `identity_problem`) and `:1274` (only reached when `p1_stop.ok is True`). **No path emits PASS from an unstabilized record** (an unstabilized record leaves `cleanup["ok"]=False` and `rm_result.ok=False`, so `verify_cleanup` also reports "rm failed" — PASS is unreachable). **One path still emits FAIL: R1.** Guard/collector/echo stops have no mid-case consumer, so nothing else can leak. The acceptance loader does **not** read `harness_inconclusive` at all: `m3_acceptance.py:171-173` requires `cleanup.ok is True` per case and `:93-97` requires exactly 4 cases, so an inconclusive run yields `acceptance: FAIL (exit 1)`, not `NOT RUN (exit 3)` — fail-closed (no false PASS), but a mislabel of an inconclusive run; pre-existing and unchanged (see N4).

**Q4 — `HarnessInconclusive` scope.** New class at `m3_runtime.py:64-69` (`RuntimeContractError` subclass, carries `.reason`), raised once, at `:1271`. No targeted handler exists anywhere (`grep 'except .*RuntimeContractError|HarnessInconclusive'` → 0 matches), so it can only fall into `run_case`'s final handler (`m3_runner.py:898-927`), which classifies it as `NOT RUN` with `harness_inconclusive: True` and `reason_code`. It cannot be swallowed by an earlier FAIL-classifying handler. `finally:` still runs `_finalize` (`:928-929`), so cleanup **is** attempted: `stop_all` returns `identity_not_stabilized` with no signal, `children_ok` False ⇒ owned state is **preserved, not torn down** (`m3_runtime.py:1458-1467`), `not_run_reason` set ⇒ `cleanup_verified` NOT RUN. Honest, but note the abandoned Core survives the harness (spawned with `start_new_session=True`, `m3_process.py:171`) and is only reported by pid inside `children_stopped` — the operator must reap it manually.

**Q5 — Invariance.** I cannot byte-diff (no shell). Evidence that they are unchanged: the round-11 review's cited locations still land exactly — `m3_evidence.py:321-327` `same_process` (strict, all four fields), `m3_acceptance.py:171-173, 201`, `m3_labnet.py:157, 194-216` (preexisting-mount snapshot + `preexisting_mount_left_alone`/`not_empty_foreign_namespaces`), `m3_contract.py` pins intact (`PROBE_SHA256` :28, `GUARD_ALLOWLIST_REJECT_CODE` :493, `RECOVERY_MAX_SECONDS` :366, `OVERFLOW_WINDOW_SAMPLES` :375, `TINY_QUEUE` :343, `HOST_PREFLIGHT_SCHEMA` :416). D1 wrappers untouched (`m3_process.py:58-86`, `m3_runtime.py:1903-1909`); `O_EXCL`/`0600` (`:114-119`, `:127`) and `_private_dir` 0700 (`:101-111`) intact. No round-10 note (1-7) is regressed by this delta (it touches only stop classification, which none of them depends on).

**Q6 — Test quality.** 13 tests in `test_round12_production.py`, matching the count; they drive the real `ProcessManager.start/stop`, real `run_case`/`_finalize`/cleanup classification, and only script identity/clock/sleep or patch `deps.process.stop_all`/`alive`/`stop` — no reimplementation. The two round-11-byte passers are genuine FAIL-direction guards, not accidents: `test_a_true_change_on_a_stabilized_record_still_fails` (`:219-228`) reproduces round-11's `identity_changed` branch (`m3_process.py` round 11 had no early return), and `test_a_true_identity_change_is_still_cleanup_fail` (`:260-269`) passes on round 11 because `cleanup` FAILed on `children_ok=False` with no `not_run_reason`. `test_the_netns_shape_is_detected_exactly` must be RED on round-11 bytes (`is_netns_exec_argv` is new), consistent with 11/13. The round-3 fixture change (`test_round3_production.py:203-214`) models a first read of `{exe: "ip", netns_inode: 0}` **for every child** and the target identity afterwards, so **all** netns children trivially satisfy `_exec_observed`; it cannot reproduce a rejection, but it does not mask a regression: the round-11 late-exec test (`test_round11_production.py:295-306`) and `test_round12:143-158` go RED if the `require_exec` condition is dropped (round 11 would accept the `ip` identity at settle 0.1). The one gap: there is **no** direct "netns argv + identity never changes → timeout" case, and none for "first read is already post-exec" (N1).

---

## Non-blocking notes

**N1. The exec proof's baseline is racy (false-NOT-RUN direction).** `_exec_observed` (`m3_process.py:201-211`) requires the accepted identity to *differ from the first read* in `exe` or `netns_inode`. Nothing guarantees the first read is pre-exec: `Popen` returns at fork, and the harness's first `pid_identity` runs a few tens of µs later, while `ip` needs ~1-10 ms to reach `setns+execvp`. If the parent thread is descheduled past that (a `cpu.max`-capped scope is exactly the environment where a full 100 ms CFS period can be lost), `first` is already the post-exec identity; for a netns child whose interpreter path is the same as the harness's (the common case — `python3 -m m3_traffic`), `exe` is equal and `netns_inode` is equal, so `require_exec` can never be satisfied → 2 s timeout → **every netns child NOT RUNs**. Round 11 accepted such a child (after the 0.1 s floor), so this is a new, fail-closed false negative. Likelihood on Team2: low (the measured run-3 evidence shows the child being *delayed*, not the parent), impact: a lost run, visible with `identity_settle_timeout` + `settle_seconds`. Cheap hardening that removes the race entirely: prove the exec positively — accepted `netns_inode` differs from the harness's own `/proc/self/ns/net` inode (for an `ip netns exec` child) — instead of comparing to a sampled baseline.

**N2. A fast-dying netns child is accepted as stabilized with `exe=None` (pre-existing, misattribution residual).** A zombie keeps `/proc/<pid>/stat` (same `starttime`) but `readlink exe` and `ns/net` fail, so two consecutive reads give `{exe: None, netns_inode: None}`; the anchor passes, and `_exec_observed(first={exe:"ip",…}, current={exe:None,…})` returns **True** because `exe` "changed". The record is `stabilized: True`, `alive()` True, and `stop()` "terminates" the zombie (SIGTERM discarded, `wait()` reaps) with `ok: True`. Net effect: a child that died within ~50 ms (broken `PYTHONPATH`, netns failure) is later reported as a product FAIL ("echo server did not become ready") rather than NOT RUN. Not a round-12 regression and never a false PASS, but it is the same misattribution class; requiring `current.get("exe") is not None` (or a non-None inode) in `_exec_observed` would close it.

**N3. `is_netns_exec_argv` is a fail-open string test (see Q2).** Recommend provenance (a flag from `netns_argv`) over re-parsing; if the string test stays, fail closed when `argv[0]` basenames to `ip` so a future absolute path cannot silently drop `require_exec`.

**N4. `--accept` mislabels a harness-inconclusive run as FAIL.** `m3_acceptance.py` never reads `case_exception`/`harness_inconclusive`; a NOT RUN case (1-case `run.json` because `run_all` breaks at `m3_runner.py:1084-1086`) trips `case_count: FAIL` (`:93-97`) and `cleanup: FAIL` (`:171-173`) → exit 1 instead of 3. Fail-closed, no false PASS, unchanged by this round; worth one gate so an inconclusive run reads as inconclusive.

**N5. `_identity_problem` treats any non-dict as unproven, and `alive()` is False for every unstabilized record** (`m3_process.py:311-313`). That is what makes the NOT RUN classification safe, but it also means `dead_now`/`alive_at_stop` silently read "False" for a live child; they are only ever consumed behind `identity_problem`/`p1_stop.ok`, so no false PASS — keep it that way if the gates are ever refactored.

**N6. Doc nit.** `README.md:684-690` says the first read is the pre-exec trampoline; in reality it may be the harness interpreter image (exec race, N1). "The first observed identity" would be accurate.

---

## Evidence limits

No shell (`permission.rejected: shell`) and `/tmp/opencode/...` is `external_directory`-denied, so I could not: run the 388-test suite or the 11-RED proof, byte-diff the four invariance files against round 11, or inspect `fix-round12/` (I reviewed the resulting on-disk tree). Missing evidence that would change nothing above: the RED/GREEN logs and `prepost.diff`. Missing evidence that *would* matter: confirmation that `m3_labnet.py`, `m3_evidence.py`, `m3_acceptance.py`, `m3_contract.py` are byte-identical to round 11 (my invariance check is structural, not a hash).


---

## Parent addendum (2026-12-09): reviewer's "missing evidence that would matter" closed

Byte-comparison against fix-round11/source/ (parent shell access):
m3_labnet.py, m3_evidence.py, m3_acceptance.py, m3_contract.py are all
BYTE-IDENTICAL from round 11 to round 12. The reviewer's structural invariance
check is now hash-confirmed. RED/GREEN logs were already parent-verified
pre-dispatch (red-round12-suite.log: failures=7, errors=4; green-suite.log:
Ran 388 tests OK). Round 13 (R1 + N1 + N2 + N3-cheap + N6) dispatched to the
round-12 implementer session.
