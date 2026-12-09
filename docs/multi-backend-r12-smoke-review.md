# r12 cgroup cleanup smoke — independent static review

Date: 2026-12-03. Read-only: source, tests, README, evidence; ran only the
bundle's own pure suite (51, normal) and the non-`--execute` CLI paths. No Hydra,
no fixture, no network, no SSH, no root, no cgroup write, no `systemd-run`.

**Verdict: APPROVE CONDITIONAL — TEAM1 smoke only, after four fixes in this
script.** The design is right and the safety envelope is right; as written the
smoke cannot reach `COMPLETE` (so it would burn the team1 window), and its
README claims a SIGTERM guarantee the code does not implement.

## Pins (exact, verified on disk)

| File | Bytes | SHA-256 |
|---|---:|---|
| `smoke_cgroup_cleanup.py` | 23 178 | `66e0667fc727c1ec056af81abffd91b35c074a9d5b267372f26a8237efa24863` |
| `tests/test_smoke_pure.py` | 19 339 | `3bb74fbb0b6acc6127b8ae6c678efaae59cbfbf0ff7e079405df69d9fdd90d80` |
| `README.md` | 6 463 | `6a0208f50fc3b86d748c5d53e685b9c37406a2db8bf04639b50dc7fefb5c6dea` |

`evidence/smoke-sha256.json` matches all three; `evidence/dry-run.json` and
`evidence/local-refusal.json` reproduce byte-for-byte from the CLI. 51 tests
pass (I ran them once, normal mode; I did not re-run `-O`).

## Must fix before team1 (all inside this script)

**S1 — the direct child is never reaped, so `COMPLETE` is unreachable.**
`run_smoke` spawns the child with `subprocess.Popen` (line ~390) and never calls
`child.wait()`/`poll()`/`os.waitpid` (grep: none). `cgroup.kill` SIGKILLs it, but
a direct child of this driver stays `Z` until the parent reaps it, so
`classify_process` reports `ZOMBIE` for the full 5 s grace and
`child_reaped_after_kill.observed` is `False`. `aggregate_assertions` then
returns `False`, `status` stays `INCOMPLETE`, `ready_for_gate_permit` stays
`false` — **every** team1 run, even on a perfectly working kernel. The escaped
grandchild is reparented to init and does get reaped, which is exactly why the
asymmetry is easy to miss.
*Fix:* reap inside the wait loop (`child.poll()` each iteration, and
`child.wait()` before classifying), or classify `ZOMBIE` as "killed but not yet
reaped" only after an explicit `waitpid`. *Regression:* a fake `Popen` whose
`poll()` transitions `None → -9`, asserting the child ends `REAPED`.

**S2 — the SIGTERM guarantee is claimed but not implemented.** The module
docstring (line 7) and README §1 say the smoke proves "the driver turns SIGTERM
into a truthful, atomically written outcome". `signal` is imported but
`signal.signal` is never called (grep: none). Default SIGTERM kills the process
without running the `finally`, so no outcome is written. The test named
`SigtermOutcome` does not test this script: it spawns an inline snippet that
installs its own handler (tests, lines 403-425), proving `atomic_write_json` and
a handler pattern, not the smoke.
*Fix:* install the same TERM/INT handler `run_gate` uses (record the signal,
reap the group, raise), so the `finally` writes the outcome; or delete the claim
from the docstring and README. Either way the test must exercise
`smoke_cgroup_cleanup.py` itself, not a snippet.

**S3 — `timeout` is accepted and never used.** `run_smoke(..., timeout=60.0)`
(line 357) never references the parameter; the handshake does two blocking
`fh.readline()` calls and `os.read(allow_fd, 1)` is unbounded. A child that
never writes (or a kernel that never delivers) hangs the driver with no outcome
until an external SIGKILL — the one case where the "truthful outcome" promise
matters most.
*Fix:* bound the handshake (`select`/`signal.alarm`/`os.set_blocking` + deadline
poll), fail with `FAILED`/`FATAL_NOT_RUN` and write the outcome; also bound the
whole `run_smoke` with the deadline that the parameter already promises.

**S4 — the CPU assertion accepts a 10× quota.** `cpu_max_enforced` uses
`match: "prefix"` against `"200000"`, so `cpu.max = "2000000 100000"` (2000 %,
20 cores) and `"200000 50000"` (400 %) both pass; verified in pure Python. The
smoke exists to certify the lab limits, so a prefix check defeats its own
assertion.
*Fix:* parse `quota period` and compare numerically
(`quota == 200000 and period == 100000`, i.e. exactly 200 %), keeping the
message informative on mismatch. (The same prefix weakness in
`run_gate.check_cgroup` is already reported to the owner; this is the smoke's
own copy and must not inherit it.)

## Minor

* `del first` (line ~412) discards the child's self-reported PID from the
  handshake instead of asserting it equals `child.pid`. Cheap integrity check
  that would catch a pipe mix-up.
* The dependency guard pins **names**, not hashes: a renamed helper is caught, a
  silently re-semantic'd one is not. Acceptable while the main bundle moves, but
  the freeze must re-check the exact pins (see conditions).
* The workload child cgroup is created under the unit cgroup that also contains
  the driver. If systemd has controllers in `subtree_control` there, the kernel's
  no-internal-process rule can make `mkdir` + `memory.max` fail with `EBUSY`.
  That is fail-closed (`FAILED`, no permit), and the README already says
  delegation problems mean `FATAL_NOT_RUN` — but the expected message should say
  `EBUSY`/no-internal-process, not only "Delegate=yes missing", so the team1
  operator does not chase the wrong cause.
* `workload.rmdir()` in `finally` runs only when empty; after a kill the cgroup
  can still hold dying members, so `cleanup` may report the error on a run that
  otherwise passed. Harmless, but state it in the outcome notes.

## Confirmed sound — keep

* **Harmless workload.** A `python3` sleeper that `setsid()`s and forks one
  sleeper; nothing touches `hydra-core`/`hydra-proxy`, any service, any system or
  user slice.
* **Scope.** Target is `hydra-lab.slice/.../hydra-mb-r12-smoke-<token>`; the
  token is `secrets.token_hex(8)`; `plan_cgroup_kill` still enforces "not system/
  user slice, not init.scope, not a production unit, not root, marker present,
  controller a strict ancestor" — the smoke adds no weaker second opinion.
* **Ownership.** `owner.json` records path, inode, token, creation time and
  driver PID+starttime; `validate_owner_marker` re-checks path **and** inode, so
  a recycled path is refused.
* **Membership before escape.** The child is placed in `cgroup.procs` and its
  membership verified *before* the allow byte is written, so the grandchild can
  only be born inside the owned cgroup — the handshake is the right ordering.
* **Escaped-PGID proof.** `os.getpgid(grandchild) != os.getpgid(child)` is
  measured before the kill, so the test really demonstrates the `setsid` case
  that `killpg` cannot reach.
* **No false permit.** Every assertion carries `observed`, compared against
  `expected`; a planned-but-unobserved fact yields `false`; `status` is
  `COMPLETE` only when all ten match, and `ready_for_gate_permit` additionally
  requires `COMPLETE`.
* **Refusal paths.** Dry run prints a plan and starts nothing (verified);
  `--execute` on this workstation refuses at the host check (verified, evidence
  matches); missing args refuse; delegation missing → `FATAL_NOT_RUN`, never a
  `killpg`-only fallback.
* **Retention.** The outcome is written atomically twice (before and after the
  cleanup step); logs and outcome are kept; only the owned empty cgroup is
  removed.
* **Claims.** "PREPARED, NOT RUN", no Hydra, no Gate 3 change, 36.488 s FAIL
  restated, no latency claim.

## Conditions of approval

1. Fix **S1–S4**; keep S1/S2 regressions testing *this* script.
2. Re-freeze and give me the new SHA-256 of `smoke_cgroup_cleanup.py` (and
   `tests/`) — the pins above are for the reviewed bytes only.
3. Re-verify the **dependency surface** at freeze: the script imports
   `plan_cgroup_kill`, `kill_cgroup_workload`, `check_host`, `check_cgroup`,
   `read_cgroup`, `current_cgroup_dir`, `atomic_write_json` from the main
   bundle. F2's wiring may change `kill_cgroup_workload`'s signature; if it does,
   the smoke must be updated and re-reviewed as a delta, not silently adapted.
4. Team1 only, under the pinned `systemd-run` recipe (`hydra-lab.slice`,
   `MemoryMax=2G`, `MemorySwapMax=0`, `CPUQuota=200%`, `Delegate=yes`), with the
   outcome file retained. No Hydra, no fixture, no network.

## Scope

Approving this smoke authorises a **cleanup-mechanism proof** on team1 only. It
does not authorise `run_gate.py --execute`, does not unblock Gate 3 (r11 FAIL
36.488 s), and does not touch the main bundle's F1–F4.

## Delta — repaired smoke (2026-12-03)

**APPROVE SMOKE CODE** at `smoke_cgroup_cleanup.py`
`59a601c459032579514fd00acc0ecdbded7543d267a1bcbdce0166f3f35477b9` (36 890 B,
873 lines), tests `3bb74fbb…` (unchanged) + `cb7c6e88…` (new, 28 tests). S1–S4
are fixed in the real code paths, not in copies.

* **S1** `await_reaped(…, child=…)` polls/reaps the direct child under a
  monotonic deadline (`:256-280`); the escaped grandchild is still /proc-polled.
* **S2** `DriverInterrupted(BaseException)` + `install_signal_handlers` /
  `restore_signal_handlers` (`:156-195`); the `finally` writes
  `status=TERMINATED`, `requested_signal`, `child_stopped`, and the permit is
  forced false when a signal was requested (`:682-733`).
* **S3** `bounded_readline` via `select` on one deadline (`:282-303`); the whole
  run is bounded by `--timeout`; a silent child ends `FAILED` with an outcome,
  and the `finally` terminates→kills→waits the child, so no orphan survives.
* **S4** `cpu_max_assertion` uses the shared `G.parse_cpu_max`, rejects
  ratio > `MAX_CPU_RATIO`, and labels exact `200000 100000` as *exact* while an
  equivalent ratio is only a *bound* (`:352-376`).

I ran only the 28 new tests (`OK`, 1.1 s) plus one concrete check of
`--selftest-signal`: it printed `SELFTEST_READY`, took SIGTERM, exited 0, and
wrote `status=TERMINATED`, `requested_signal=SIGTERM`,
`ready_for_cgroup_permit=false`, `child_reaped=true`, child gone from /proc.

Safety re-checked: `--selftest-signal` is reachable before the host gate but
touches **no** cgroup, host, or product path — it spawns one `time.sleep(300)`
child and can never set a permit. No path kills by bare PID; the `finally` acts
only on the `Popen` handle it created plus `backend.remove_if_empty(workload)`
on the owned path. `run_smoke` is backend-injectable, so the tests exercise the
same create/add/member/kill/remove code that team1 will run.

**Conditions:** (1) the team1 command must pass
`--expect-main-run-gate-sha256 <final run_gate.py sha>` once the main bundle
freezes — it is opt-in now, so a stale main bundle would otherwise go
unnoticed; (2) re-verify the dependency surface at that freeze (a changed
`kill_cgroup_workload` signature is a delta review); (3) team1 only, pinned
recipe, outcome retained. Gate 3 remains r11 **FAIL 36.488 s**; no performance
claim; r12 source `4328b715…` and artifact handoff `d6b67242…` unchanged.

## Delta 2 — combined with frozen main bundle (2026-12-03)

Smoke code stays **APPROVED** at `59a601c459032579514fd00acc0ecdbded7543d267a1bcbdce0166f3f35477b9`;
S1–S4 conclusions stand. Two updates from the main bundle's freeze
(`run_gate.py` `95bb13f962299f0e…`, bundle `2f0706c10b3b264c…`, transfer closure
`c0efee890d2990b7…`, 15 files):

1. `parse_cpu_max`, `MAX_CPU_RATIO`, `MAX_MEMORY_BYTES` now exist in `run_gate.py`
   (`:62-63,148`), so the smoke's dependency guard (`REQUIRED_GATE_API`, `:83`) is
   satisfiable and the numeric CPU check is genuine.
2. The smoke's `--expect-main-run-gate-sha256` pin must be the **final**
   `run_gate.py` hash in the team1 command. It cannot be frozen now: F2's spawn
   race (`run_gate.py:624-631`, plain `Popen` then `move_pid`) is an open
   must-fix, and its repair will change that hash.

So: smoke code approved; its team1 authorisation stays conditional on (a) the
main bundle's race fix, (b) that final hash pin, (c) team1-only pinned recipe.
The smoke's own spawn is safe — it adds the child PID to the owned cgroup and
waits for a handshake before allowing `setsid`, so nothing is forked pre-join.

## Delta 3 — final smoke, production wrapper interface (2026-12-03)

**APPROVE SMOKE CODE** `5dcddf35ebff8a005a1b21a33495635efec7f1fd656b6150138e3ea7ded94d05`
(41 913 B, 972 lines) and **MAIN DEPS** `run_gate.py`
`c1e6bc47de9804398f26405106b9e634c4ecaf7280bbf0c78e33ac90f4347e7f` +
`cgroup_exec.py` `67a9f3064d2181dbd2218ad84f68f5ee7a296891747af675810ff655b249b47f`,
unchanged from bundle `41685564860b00cd…`. Smoke closure
`5bd776f6223cac42774471d71013aaf8d1cb11bc6c9b0820d42f7944aedbaffe` — 19 files
(17 main + README + smoke), every entry re-hashed by me, 0 mismatches;
`main_manifest_sha256` equals the main 17-file manifest `baff1293…`.

**Production path, not a copy.** `smoke:681-688` calls
`run_gate.CgroupOps().open_dirfd`, `cgroup_relative_path`,
`build_workload_argv` and `Popen(..., pass_fds=(dirfd,), start_new_session=True)`
— the same wrapper launch the driver uses. The dependency guard (`:92-95`) pins
those names plus the WRAPPER constants, so a rename fails loudly.

**Reachable success, correct identification.** The wrapper execs in place, so
`proc.pid` is the target; `await_members(cgroup.procs, 2)` learns the grandchild
from the kernel, never from ordering. `TARGET_SOURCE` forks **first**, then
`setsid`s, with no startup delay, so membership is inherited rather than written
per-PID. Escape is `read_session_id` (stat field 6) differing; both memberships
come from `/proc/<pid>/cgroup`. 12 observed assertions; the permit requires
`COMPLETE` and no requested signal.

**Pins mandatory; name ambiguity safe.** `--expect-main-run-gate-sha256` hashes
`MAIN_BUNDLE/run_gate.py`; `--expect-transfer-manifest-sha256` hashes
`MAIN_BUNDLE/logs/transfer-manifest.json` (17-file, `:125-133`), not the 19-file
smoke closure — a wrong value yields `FATAL` 3, never a silent pass. Missing
either → `REFUSED` 2.

**Checks run (no privileged action):** 43-test repairs suite `OK`; `--execute`
with the real pins and a wrong host → `REFUSED` at the host gate, **no outcome
dir created** — pins checked before anything privileged. Logs: 99 tests normal
and `-O` `OK`; dry run 0; bad pin `FATAL` 3; selftest 0.

**Conditions:** team1 only, pinned recipe; the run_gate pin must be updated if
that file changes; measurement only after the operator verifies a real
`ready_for_cgroup_permit=true`. Gate 3 remains r11 **FAIL 36.488 s**; handoff
`d6b67242…` unchanged.

## Delta 4 — dependency pin update after the team1 setup fix (2026-12-03)

Main bundle moved: `run_gate.py` `c1e6bc47…` → **`71419c472379f990efbc79e1dbf67a313f8d61e17a33780d4a205bdbfccba9c4`**
(sibling-aware `plan_cgroup_kill`), main transfer `baff1293…` →
**`3ea83ce01999e21d1e84c0a135d8f5e823a13025f492c744866fefd14fef06df`**
(bundle `c9fc7e134e7b8429e10e…`, 26 entries). New companion
`lab_launch.py` `40fb9de8876f7c9fc492…` with manifest `61482747…`. The smoke
script itself is unchanged (`5dcddf35…`) and still passes 99 tests against the
new main, so S1–S4 and the Delta-3 approval stand.

**Declared stale — regenerate before the team1 attempt.** The smoke closure
(`transfer-manifest.json` `5bd776f6…`, 19 entries) and its README still pin the
old `c1e6bc47…` / `baff1293…`. Shipping it would make the transfer unverifiable
and the closure inconsistent with the runtime pin. Regenerate as 20 entries
(17 main + smoke script + smoke README + `lab_launch.py`) with the new digests,
and update the README's two pin lines. Data/doc only — no rebuild.

**Team1 pins for the smoke command:** `--expect-main-run-gate-sha256
71419c47…a9c4`, `--expect-transfer-manifest-sha256 3ea83ce0…06df`. Do not pass
the old values; they now FATAL by design.

**Also blocking (see [`r12-lab-launch-review`](multi-backend-r12-lab-launch-review.md) M1–M3):**
the RUNBOOK's hardcoded `SVC=/sys/cgroup/hydra.slice/hydra-lab.slice/$UNIT.service`
guess, and the dead `build_target_argv` that forces the operator to type the
cgroup paths. Wire it so the launcher supplies `--parent-cgroup` from
`/proc/self/cgroup`.

Gate 3 remains r11 **FAIL 36.488 s**; handoff `d6b67242…` unchanged.

## Delta 5 — launcher + closure refresh (2026-12-03)

Smoke script unchanged (`5dcddf35…`); Delta-3 approval stands. Dependency chain
refreshed and verified byte-for-byte on disk: main `run_gate.py` `71419c47…a9c4`
(unchanged, approved predicate), main bundle `08dad451…046b`, main transfer
`e04e43ba…7aaf`, smoke closure `f8369fc0…c4d2` (20 entries; pins main
`e04e43ba…` and companion `lab_launch.py fa692747…`), launcher manifest
`4ae9e98f…0a8b`. All entries hash-match; no stale `c1e6bc47…`/`baff1293…` left.

Remaining condition before the smoke: the launcher's smoke mode must require the
two pins *before* `prepare()` writes (see
[`r12-lab-launch-review`](multi-backend-r12-lab-launch-review.md), Delta). Then
team1 uses `lab_launch.py --mode smoke` with
`--expect-main-run-gate-sha256 71419c47…a9c4` and
`--expect-transfer-manifest-sha256 e04e43ba…7aaf`, no typed cgroup path.
Gate 3 r11 **FAIL 36.488 s**; handoff `d6b67242…` unchanged.

## Delta 6 — final closure, data only (2026-12-03)

**APPROVE closure** `f4c6a8ad406e29cbcfc566901fd308f9aff67cc965ea8ba577b98c9fd5f8f2e7`
(4 067 B; 20 = 17 main + 1 companion + 2 smoke) **with main transfer**
`3ef6724ca8671fd92d3a3151fc5002133feae094aed3ef06ce825c8b87f8be11`, at the approved
code pins: `run_gate.py` `71419c47…a9c4`, launcher `2100ae2c…b117` (manifest
`eff378bc4…e395`), smoke `5dcddf35…4d05`, `RUNBOOK.md` `1ed559d3…f127`, handoff
`d6b67242…36b`. Delta vs reviewed `24a355d9…` is **README only** (`3fc2544c…`,
10 506 B): main pin corrected to `3ef6724c…`; the self-referential closure literal now
points to `evidence/closure-sha256.txt` (outside the closure, not circular). All 20
entries hash-match; `--check` up to date, `--status` FROZEN; 107 tests `OK` normal/`-O`.

**Conditions:** `--mode smoke` via the launcher (DelegateSubgroup=supervisor, discovered
paths, no typed cgroup path) with those pins; measurement only after a real
`ready_for_cgroup_permit: true`. Gate 3 r11 **FAIL 36.488 s**.
