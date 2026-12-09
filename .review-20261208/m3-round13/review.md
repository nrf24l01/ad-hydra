# Review — M3 harness fix-round13 (persisted verbatim by parent; reviewer sandbox cannot write)

Reviewer session: ses_da6361470ffeucXD4hEl7r8RzH (wf-reviewer). Verdict APPROVE_WITH_NOTES
(no blocking defect). Parent disposition: APPROVED for the bounded Team2 run. The reviewer's
one remaining evidence gap (byte-identity of the six untouched files vs round 12) was closed
parent-side immediately after receipt (see addendum). Notes 1-3 recorded, non-blocking.

---

## Independent review — M3 harness fix-round13 (R1/N1/N2/N3/N6)

**Task:** M3 harness fix-round13 · **Reviewed revision:** HEAD `11cb3d6`, on-disk harness `/home/Technik12345/vscodeprojects/ad-hydra/tests/operator/guard-mirror-saturation/` (untracked). Read-only; no shell, no `/tmp` (`external_directory` denied), so I reviewed the resulting on-disk tree, not `fix-round13/`. Read: `m3_runtime.py`, `m3_process.py`, `m3_evidence.py`, `m3_runner.py`, `m3_acceptance.py`, `m3_contract.py`, `m3_labnet.py`, `m3_main.py`, `m3_host.py`, `test_round11/12/13_production.py`, `test_round3_production.py`, `test_m3_process.py`, README §9/§9a, plus the round-12 review (`.review-20261208/m3-round12/review.md`) in full. I did not re-derive round-11's established facts and took the parent's proof-log spot-check (R1 NOT RUN/FAIL split, `core_spawns=1` both ways, RED 10/15 = 8F+2E, GREEN 403) as given.

## Verdict: **APPROVE_WITH_NOTES** (parent gate: **APPROVED**)

All six dispatched items (R1 blocking, N1, N2, N3-cheap, N6) are implemented at the correct site, in the correct direction, with tests that are discriminating. I found **no blocking defect**.

---

## Answers to the priority questions

**Q1 — R1 placement: correct.** `stop` (:966) → `dead_now` (:967) → `identity_problem` (:973-974) → **guard (:975-983)** → `_window_samples` (:988-990) → `_await_traffic_result` (:991) → … → `_start_core()` (:998). The guard is *after* `identity_problem` (so the client-only case is not conflated) and *before* the overflow window is sampled with a possibly-alive old Core — exactly the requested insertion point. Gate is on the **Core** `stop` result only (`identity_not_stabilized → HarnessInconclusive`, anything else → `RuntimeContractError`), mirroring the case-4 site (:1274-1282) line for line, including the same-invariant comment (:976-979). A client-only unproven identity still flows through `identity_problem` (:973) → `core.identity_problem` (:1028) → `m3_runner._case_queue_full` (:570-580) `core_stopped_during_traffic = NOT_RUN`; round-12's `InFlightClassification` (:277-298) covers that and is unmodified.

`_start_core()` is grep-exhaustive at 6 sites: :912, :947, :1153, :1228 are *first* starts for their case (previous case's children are stopped in `cleanup`, and `run_all` breaks on non-PASS at :1084-1086, so a stale un-reaped Core can never be followed by the next case); :998 and :1287 are the only restarts and both are now behind an `ok`-gated stop (:975-983, :1274-1282). `_start` (:608-612) itself spawns only the caller's argv. **No unguarded second-Core site remains.**

One residual worth knowing (not a finding): the abort path leaves an unproven Core alive (never signalled by design) and `_finalize` still runs; `export_evidence` raises but is caught (`m3_runner.py:1039-1055`), `binding_eligible` defaults False (:843), so the case ends NOT RUN, never FAIL. Confirmed against the R1 test's asserted gates.

**Q2 — N1 soundness.**
(a) *No wrong-process risk.* The harness is single-threaded (`grep '^import threading|concurrent.futures|multiprocessing'` → 0), `ProcessManager` is used serially from one thread, and `os.getpid()` returns the TGID whose netns is shared by all threads anyway. The harness never `setns`es itself (`m3_labnet.py` only runs `ip netns add/del/link` via `runner.run`), so its own `/proc/self/ns/net` is a stable baseline.
(b) *Seam unreachable from production.* `production_deps` (:1889-1968) constructs `ProcessManager` with only `identity/signal_fn/clock/sleep` (:1937-1942) and does **not** forward a `harness_netns_inode` seam at all; `m3_main.main` calls the factory with `token/probe_tool/docker_opt_in` only (:173-174) and has no flag for it, plus `_deps_factory` is refused in non-`__debug__` builds (:166-167). Only direct test construction reaches it. *Unreadable own-inode fails closed immediately*: `_netns_entered` returns False on `None` (:232-235) and `_stabilized_identity` returns the B1 shape **before any sleep** — `identity: None, stabilized: False, reason: identity_settle_timeout, settle_seconds: 0.0` (:282-288), pinned by test :173-182. It also cannot stall the window: no loop entry.
(c) *Child in the harness's own netns is rejected by code, not just by the log*: acceptance requires `_netns_entered(current, harness_netns)` (:316-317) → `inode != harness_inode` (:235), so an equal inode never satisfies the conjunction and the path terminates at the 2 s cap (:295-301); test :164-171. This is also coherent with the harness-wide invariant: `m3_labnet.create` already fails `prepare_lab` unless `lab_inode != host_inode` (m3_labnet.py:173-175, m3_runtime.py:457-460), and `host_netns_inode_readable` is a **preflight gate** (`m3_runner.py:246`, `m3_contract.py:500`), so a passing run's baseline is provably readable — the N1 fail-closed branch is belt-and-braces, not a spurious-NOT-RUN source.

**Q3 — N2 breadth: no sticky-None; a healthy child is not at risk.** The hypothesised poisoning cannot occur: `previous = current` is executed **unconditionally** at the end of every iteration (:322), so a transient `exe: None` read poisons nothing — it costs one 50 ms poll, then the next differing read resets `previous`, and acceptance needs two further equal reads. A *sustained* `None` to the deadline is required to reject. For a live, same-uid, non-privilege-dropping child (`hydra-guard`/`hydra-core` do not fork, `setsid`, `prctl`, or change uid — grep over `apps/hydra-guard`/repo for `daemon|fork(|prctl|setuid|setgid|dumpable` → only core's *sandbox test strings*), `/proc/pid/exe` is readable; the only transient windows are the single `execvp` of `ip netns exec` (microseconds, ~40 polls available) and the fork→exec gap (exe = harness image, readable). A zombie yields `exe: None` **and** an unchanged `(pid, starttime)`, so it now times out instead of being "stabilized" — that is the intended zombie semantics, cost 2 s only on the failure path, and it cannot hit a healthy child. Round-12's stop/`alive()` path already compared `exe` (`m3_evidence.same_process:321-327`), so N2 adds no new sensitivity there.

**Q4 — N3 inversion: RED-first and no orphaned dependency on the old pin.** Old semantics were only pinned in one place, `test_round12_production.py` `test_the_netns_shape_is_detected_exactly`, which is now inverted **with an inline reason** (:186-193: comment + `assertTrue(["/usr/bin/ip","netns","exec","ns","true"])`). `grep 'usr/sbin/ip|absolute|basename'` and `grep is_netns_exec_argv` show no other consumer (`test_m3_process`, `test_round11`, `test_round3` never call it); `_exec_observed` is gone with no stale references. New coverage: :225-230 (absolute paths), :232-238 (`ip -n …`, `ip netns list`, `ip netns`), :240-244 (non-ip / empty), :246-254 (absolute `ip` child gets the proof and is rejected while in the harness netns). Production false positives are impossible: the only `_start` argvs are 3× `ip netns exec`, `hydra-core` and `python3 -m m3_collector` (m3_runtime.py:640, 828, 1067, 649, m3_collector launcher), and a false positive only fails closed anyway.

**Q5 — Invariance: strong structural confirmation, no byte proof (see Evidence limits).** Round-12's own cited line anchors still land **exactly** in every claimed-untouched file, which rules out insertions/deletions anywhere above the highest anchor: `m3_evidence.py` `pid_identity` :299-318 and `same_process` :321-327; `m3_acceptance.py` :171-173, :201; `m3_contract.py` `PROBE_SHA256` :28, `TINY_QUEUE` :343, `RECOVERY_MAX_SECONDS` :366, `OVERFLOW_WINDOW_SAMPLES` :375, `HOST_PREFLIGHT_SCHEMA` :416, `GUARD_ALLOWLIST_REJECT_CODE` :493 (budgets 12 MiB/9000/25.0/45.0 at :363-366 unchanged); `m3_labnet.py` :157 and :194-216 (`preexisting_mount_left_alone`/`not_empty_foreign_namespaces`); `m3_main.py` :166-167/:174. In the two changed modules the delta is bounded precisely: `m3_runtime.py` is **exactly +9 lines at :975** (every round-12 anchor below it — :1422/1427→:1431/:1433, :1449-1457→:1458-1466, :1266-1273→:1275-1282, :1271→:1280 — shifts by exactly +9, and `_core_argv` :617-627 is unmoved); `m3_process.py` is **+42 lines confined to the 200-332 region** (D1 `child_env`/`child_env_for` :58-86 unmoved, `netns_argv` :176-182 unmoved, `_same_kernel_process` 282→324, `stop` 316-327→357-369, `alive` 311-313→353-355). B1 shapes (`ok`/`identity_settle_timeout`/`identity_gone`, `settle_seconds` rounding/`min(...,2.0)`) are intact (:293-322, :346-350); `_same_kernel_process` predicate unchanged (:324-332); `O_EXCL`/0600 writes and 0700 dir checks unmoved (:101-139); no new caller override — `_frozen_pins` remains the only test-only override and the seam is not wired to `production_deps`.

**Q6 — Test quality.** 15 new functions (verified by count), 388+15=403 consistent with README:636-638. My independent RED reconstruction from the round-12 bytes lands on **exactly the claimed 10**: R1×2 (no guard → `case_exception` absent → `gate_of` raises → the 2 errors, plausible), N1×3 (already-post-exec, child-in-harness-netns, unreadable baseline), N2×2 (zombie, plain-exe-None), N3×3 (absolute-path pin, `-n`/`list`/`netns` shapes, absolute-`ip` child proof); the remaining 5 are the regression guards and they are **meaningful, not decorative** — `test_a_late_exec_still_stabilizes` (:158-162), `test_a_plain_child_needs_no_netns_proof` (:184-188), `test_a_healthy_plain_child_still_stabilizes` (:212-216) all go RED if the new conditions are over-tightened (proof applied to plain children, or the `exe` clause misapplied); `test_non_ip_argvs_do_not_require_the_proof` and `test_the_documented_shape_is_detected` guard the N3 over-reach. Both R1 tests **do** close the round-12 gap by asserting the Core spawn count (:131, :139), driving the real `run_case`/`_finalize`/cleanup with only `deps.process.stop` scripted — and `test_another_core_stop_failure_stays_a_fail` pins the FAIL-vs-NOT-RUN split, which is the half an over-broad "always NOT RUN" fix would break.

---

## Non-blocking notes (optional)

1. **Test-fidelity seam mismatch (no production effect).** `ProcessManager` reads the baseline through `default_harness_netns_inode` → global `evidence.pid_identity(os.getpid())` (`m3_process.py:218`), *not* through the injected `identity` seam (:250). Any fake-`identity` test therefore couples to the host's real `/proc/self` inode (today harmless: the round-3 fake models child inodes 0/7, m3_runtime/round-11/12/13 pass a fixed lambda). Passing the seam through (`identity(pid=self)`) or documenting "inject `harness_netns_inode` too" would remove the coupling.
2. **`identity_settle_timeout` conflates two conditions.** "No positive baseline" and "never settled" share the reason string (`m3_process.py:285-288` vs :297-301); they are distinguishable only via `settle_seconds == 0.0`, which the test pins (:182). Matches the B1 shape as specified, so this is a naming/diagnostic nit only.
3. **`test_round12_production.py` is no longer runnable against round-12 bytes.** Its `manager()` now passes the round-13-only kwarg with no `TypeError` fallback (:100-105), unlike round 13's helper (:88-96). Harmless for the on-disk tree; just means round-12 bytes can't be re-used as a RED baseline for that file.

---

## Evidence limits (explicit)

- **Not run:** the suite, the 10-RED proof, or any `run_tests.sh` — shell is permission-denied in this session. Parent's RED/GREEN figures are taken as given; my RED reconstruction is analytical and matched their shape exactly.
- **Not byte-diffed:** `/tmp/opencode/…/fix-round13/` is `external_directory`-denied, so I could not hash `m3_contract.py`, `m3_evidence.py`, `m3_acceptance.py`, `m3_host.py`, `m3_main.py`, `m3_labnet.py` against round 12. Line-anchor invariance is exact for five of the six (m3_host.py has no round-12 anchor; its round-6 anchor is expected to have moved in rounds 7/9/10 and is **unverified**). Parent-side hash confirmation for these six files is the only remaining evidence gap and would change nothing in this verdict.

---

## Parent addendum (2026-12-09): reviewer's remaining evidence gap closed

Byte-comparison against fix-round12/source/ (parent shell access): m3_contract.py,
m3_evidence.py, m3_acceptance.py, m3_host.py, m3_main.py, m3_labnet.py are ALL
BYTE-IDENTICAL from round 12 to round 13 — the round-13 delta is exactly the
claimed 6 files, and m3_host.py (the reviewer's one unverified file) is confirmed
untouched. RED/GREEN logs were parent-verified pre-dispatch (red-round13-suite
10-of-15; green-suite 403 OK). The harness tree at HEAD 11cb3d6 is therefore the
round-7 approved harness + reviewed rounds 8-13, and is APPROVED for the bounded
Team2 run 4. Run-4 instruction: DECISIONS 048 quiesce bracket, pre-created
evidence root (README §7 step 6), no --docker-window-safe, fixed caps, case 4
reviewed-NOT-RUN expectation, credential parent-held.
