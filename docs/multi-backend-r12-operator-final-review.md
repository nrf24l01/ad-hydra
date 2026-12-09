# r12 operator bundle — final independent safety review

Date: 2026-12-03. Static review + pure local execution only (the bundle's own
Python suite, `optimized_gates`, and `stage.py`/`verify.py` against the approved
artifact). No Hydra, no SSH, no network, no Cargo, no build, no product or
script edits, no commits.

**Verdict: CONDITIONAL APPROVAL — preflight only.**
Authorised now: `stage.py` + `verify.py` against the approved artifact, plus the
read-only startup steps. **`run_gate.py --execute` is NOT authorised** until
**F1, F2, F3** are fixed and the guarded team1 smoke passes (F2-S). F4 is a doc
correction that must land with them.

## Pins (exact)

| Object | SHA-256 |
|---|---|
| Operator bundle (`logs/bundle-sha256.json`, 23 files, all verified on disk) | `f5287854ff31d04a6dbee45041ea1a06a1d0cb55aa…` → `f5287854ff31d04a6dbee45041ea1a06a1d0cb55a0289b7f21a13a6eaf04f0fc` |
| `run_gate.py` | `e97e1e847d40f907b0673c29…` |
| `verify.py` | `7613e37d200d0e7b2572e6ff…` |
| `stage.py` | `7feb27c2420c8ff623bacbc6…` |
| `lib_common.py` | `b48c1f749301abfa0445ad70…` |
| `evidence.py` / `prodcheck.py` | `7616d76c…` / `7ab37c7c…` (unchanged since pass 1) |
| `RUNBOOK.md` | `cccc18ba…` (**stale — see F4**) |
| `parse_consumer_probe.py` | `6b4fdcc6…` (parser worker's; contract spot-checked) |
| Approved artifact handoff | `d6b672429bf1f28b9f204679527c28128987007387d29cf6f6781d0fac6a236b` |
| Approved artifact `provenance.json` | `1605dee51d6ae3be0454619ebf3a361a4f50edde61ca14380ba4f1a7e2e9db8b` |

Handoff pin verified by hashing the file, not by trusting the doc. The
identity correction is right: `f6087074…` is a different file
(`r12-builder-handoff.json`) and nothing here depends on it.

## What I reproduced myself

```
python3    -m unittest discover -s tests -> Ran 194 tests ... OK
python3 -O -m unittest discover -s tests -> Ran 194 tests ... OK
python3    tests/optimized_gates.py      -> "optimized": false, "all_held": true (23 gates)
python3 -O tests/optimized_gates.py      -> "optimized": true,  "all_held": true (23 gates)
grep -c "assert " run_gate.py verify.py stage.py lib_common.py -> 0
```

`stage.py --dry-run` against the real artifact with both external pins:
`DRY_RUN_OK`, exit 0, **no directory created**; manifest 36/36, archive
551 files, both binaries `DYN`/no `PT_INTERP`/`DT_NEEDED 0`/RELA present, and
the packaged handoff's `revision` field accepted. `stage.py` for real into a
scratch run dir: `STAGED`, exit 0. `verify.py --trusted-source-execution`:
verdict **PASS**, exit 0, canonical + legacy + stamp + both binaries + freshness
all PASS. (I removed my scratch staging tree afterwards; it was mine, not a
fixture.)

That is the whole preflight chain proven end-to-end on this workstation, except
the gate.

## F1 — the verify → gate receipt contract is broken (must fix)

`verify.py` writes a PASS report with **no `generated_at`**, and
`run_gate.read_verify_receipt` refuses any receipt without it. Reproduced with
the real receipt I had just produced:

```
REFUSED: receipt has no generated_at; freshness is unprovable
```

So the documented pipeline (§3c → §5c) can never reach `--execute`. It fails
closed (safe), but the approved run is impossible, and the 194 tests never catch
it because they build synthetic receipts instead of consuming `verify.py`'s
output. The freshness requirement itself is right; the producer is missing the
field.

**Minimal fix:** `report["generated_at"] = C.utc_now_iso()` in `verify.py`
(the helper already exists), plus one integration test that pipes a real
`verify.py` report into `read_verify_receipt`.

## F2 — the `setsid` escape mitigation is dead code (must fix before the gate)

`plan_cgroup_kill` / `kill_cgroup_workload` are correct and unit-tested, but
`main()` never calls them (`call sites: 0`; `kill_cgroup_workload in main:
False`). No workload child cgroup is created, named or accepted as an argument,
and the RUNBOOK never creates one. The driver's own cgroup is used for the
limit check, and `plan_cgroup_kill` would refuse `target == controller` — so
even a manual call has nothing valid to target.

Consequence: a descendant that calls `setsid()` survives the timeout path, and
`RUNBOOK.md` §5 overclaims "**no harness grandchild survives**". The operator
can still reap it with `systemctl stop` on the `hydra-mb-r12*` unit, but that is
not what the code or the doc promises.

**Minimal fix:** create/accept a `--workload-cgroup <abs path>` (validated by
`plan_cgroup_kill` against the driver's cgroup), put the harness in it, and call
`kill_cgroup_workload` on timeout, cancellation and after the last step; record
`{"status": "UNAVAILABLE"}` honestly when unprivileged. Or delete the claim and
state "unit-scoped kill via `systemctl stop`" as the actual mitigation.

**F2-S — guarded team1 smoke (authorised, before any workload):** in the lab
unit, create a child cgroup, run `sleep 300` with `setsid` inside it, call the
**wired** kill, and assert the PID is gone while the driver and the unit
survive. I did not and will not write any cgroup locally.

## F3 — fixture attribution and evidence are inert (must fix)

The frozen harness hardcodes `tempfile.mkdtemp(..., dir="/tmp/opencode")`
(`tests/fixtures/visible_traffic_harness.py:1311`), but `run_gate` globs
`ROOT/fixtures`. So `created` is always empty: `fixture_dirs: []`, no
`artifacts/<step>-fixture/` evidence copy, and the retained fixture lives in
`/tmp/opencode` (on team1 possibly tmpfs) instead of the run dir. Retention
itself is safe (nothing deletes it), but the M7 "run-scoped fixture" repair only
changed the glob, not where the fixture is written, and no test covers the
attribution.

**Minimal fix (no harness change):** glob the harness's actual parent, record it
as `fixture_parent_actual`, and copy evidence from there; or pass a workdir
explicitly if the harness supports one. Add a test with a synthetic fixture dir.

## F4 — RUNBOOK is stale and contradicts the code (must fix, doc only)

`RUNBOOK.md` (`cccc18ba…`, unchanged since pass 2) still says §5a **"BLOCKED —
bootstrap has no secure credential path"**, tells the operator `--execute`
"stops with `status: REFUSED` naming the blocker", lists a **refusal gate #6
bootstrap**, and says validation mode prints "the bootstrap blocker". The code
has no bootstrap step at all (D9 removed it) and prints `credential:
FIXTURE_CREDENTIAL` instead. It also omits the receipt freshness/root binding,
the TOCTOU re-hash, the optional `--handoff` re-check, and the `cgroup.kill`
behaviour, and it overclaims the grandchild guarantee (F2).

**Minimal fix:** rewrite §5a/§5b/§5c and the refusal table to match the code
(gates: arguments → root → host → cgroup → receipt → objects → handoff → env),
and drop "no harness grandchild survives" until F2 is wired.

## Confirmed good — keep

* **Guards.** No `assert` anywhere; `--execute` opt-in; `--root` required, never
  `"."`; validation mode starts nothing and creates nothing (verified: no dir).
* **Order.** Host (`/etc/hostname` + `hydra-mb-r12*` cgroup) → cgroup limits
  (`memory.max=2147483648`, `memory.swap.max=0`, `cpu.max` prefix `200000`) →
  receipt → object re-hash → handoff re-hash → env, all **before** the first app
  subprocess, and before `chdir`/`mkdir`.
* **Anchors.** `require_sha256` on both anchors; receipt bound to `--root`
  (absolute, non-symlink, resolved-equal); `generated_at` age ≤ 24 h and future
  skew ≤ 300 s; `verify_staged_objects` re-hashes manifest/binaries/archive
  before launch. `--expected-artifact-sha256` is explicitly the digest of
  `provenance.json`, distinct from the manifest and from the handoff pin.
* **Verify exit codes.** 0 only for PASS; `NOT_CHECKED` → 3; canonical check
  gated on `--trusted-source-execution`; legacy fingerprint pure.
* **ELF proof.** `elf_static_pie` now counts real `DT_NEEDED`, requires a
  `PT_DYNAMIC` with `DT_NULL` and a non-empty RELA, bounds-checks every read, and
  rejects rather than passes an uncorroborated shape.
* **Manifest.** Exact inventory both ways; the self-exemption is the root file
  only (D10).
* **Secrets.** `reject_secret_argv` refuses both spellings before any child is
  built; `redact_argv` strips values in outcomes; no secret in the bundle
  (scanned: no keys, JWTs, or real passwords; only the public fixture literal,
  which the pinned harness `60135c7d…` really does create itself).
* **Signals.** Group `killpg`, TERM→grace→KILL, atomic outcome in `finally`,
  signal recorded; `SIGKILL` of the driver cannot write — an inherent limit, not
  a defect, but it should be stated.
* **Parser.** Units validated against `Phase::unit` with contradiction
  detection, multiple `unfinished_cycles` → cause `UNKNOWN`, no PASS verdict,
  `READY_DECLARED` vs `READY_INFERRED`. No readiness claim before artifact proof.
* **Production safety.** `prodcheck.py` is counter-free and read-only; no
  `rmtree`/`os.remove` anywhere; retention unconditional.
* **Gate status.** r11 **FAIL 36.488 s**; r12 is a diagnostic, no performance
  fix; 2 GiB is a lab bound.

## Transfer note

The bundle is 23 files including `bootstrap_research/` (36 K, not needed on
team1) and 22 `__pycache__/*.pyc` (656 K). No secrets found in either. Transfer
closure for team1 should be: the six scripts + `RUNBOOK.md` + `tests/` — and
**exclude** `bootstrap_research/` and `__pycache__/`. If a subset is sent, the
23-file `bundle-sha256.json` will not match the transferred tree; regenerate it
or record the subset. The r12 artifact bundle travels separately.

## Decision

* **Authorised now:** transfer (subset above) + `stage.py` dry-run and real
  staging + `verify.py` (with `--trusted-source-execution`) + read-only startup
  steps, all at the pins above.
* **Not authorised:** `run_gate.py --execute`, i.e. any Hydra start, until F1,
  F2, F3 and F4 are fixed and F2-S passes on team1.
* After that, one measurement run under separate authorisation; r12 remains a
  diagnostic, Gate 3 stays **FAIL** at 36.488 s, M2–M7 blocked.

## Delta — F1–F4 repair, frozen (2026-12-03)

Bundle `logs/bundle-sha256.json` `2f0706c10b3b264c53f3669fab2470ee115b81b953ea7c18c2e2d0da6ffc154f`
(24 entries, every file re-hashed by me: 0 mismatches). Pins: `run_gate.py`
`95bb13f962299f0e…`, `verify.py` `8a9ade5c57159e70…`, `stage.py`
`7feb27c2420c8ff623bacbc6…`, `lib_common.py` `b48c1f749301abfa…`, `RUNBOOK.md`
`cd8600d4c788705c…`, `evidence.py`/`prodcheck.py`/`parse_consumer_probe.py`
unchanged. Transfer closure `c0efee890d2990b7…`: **15 files**, `bootstrap_research/`,
`__pycache__/`, `logs/` excluded — matches the claim.

**Verdict: F1, F3, F4 CLOSED; F2 PARTIAL — one critical spawn race. NOT approved
for `--execute`.**

**F1 closed.** Real chain reproduced: `stage.py` → `STAGED`; `verify.py
--trusted-source-execution` → `PASS`, `generated_at=2026-12-03T12:24:05Z`;
`read_verify_receipt` **accepts** it (`CONSUMER ACCEPTED: PASS`), and a foreign
`--root` is refused. Producer and consumer now agree; the earlier
`no generated_at` refusal is gone.

**F3 closed.** `attribute_fixture` reads `<report_dir>/report.json` →
`workdir` (`run_gate.py:517-545`), requires absolute + `hydra-visible-traffic-`
prefix + containment in `/tmp/opencode` (`:559-570`). A run that dies before
writing `report.json` yields `{"source": "none", "note": …}` and keeps the
fixture — honest unknown, no completion claim; RUNBOOK §"Fixture attribution"
says the same.

**F4 closed.** RUNBOOK now documents `--workload-cgroup`, the delegated
`hydra-lab.slice` unit, `Delegate=yes` + subtree controllers, the 8-gate refusal
order, and "no local Hydra" — it matches the CLI.

**F2 partial — the kill is wired, the join is racy.** `run_gate.py:624-631`
launches with a **plain** `Popen(..., start_new_session=True)` and only then
`ops.move_pid(workload_cgroup, proc.pid)`. There is **no** `preexec_fn`,
SIGSTOP handshake, child self-join or exec wrapper (grep: none). `Popen`
returns after `exec`, so the harness is already running and can fork
`hydra-core`/`hydra-proxy` before the parent's `cgroup.procs` write; moving the
parent does **not** move an already-forked descendant. Such a descendant stays
in the driver's own (unit) cgroup, which `plan_cgroup_kill` correctly refuses to
kill — so it would outlive the run. The comments at `:627-629`, the docstring at
`:581-584` ("before any grandchild can exist") and RUNBOOK `:188-190` ("moved …
immediately after spawn, so a descendant that calls `setsid()` still belongs to
it") all overclaim. `tests/test_integration.py:145-215` only proves move+kill
are called (the moved-helper test), and `tests/test_safety.py:434-448` proves
`killpg` without a workload cgroup — neither covers the race.

*Minimal fix:* fork/exec so the **child** writes its own PID to
`cgroup.procs` before `execv`, or a supervised wrapper (`join → exec`), then a
regression whose child forks immediately with no startup delay and asserts the
grandchild is a member and reaped. Everything else in F2 is correct: reap on
timeout (`:646-647`), cancellation (`:661-662`), after the last step
(`:891-894`) and on startup failure via `_fail` (`:901-906`), with
`remaining_pids`/`empty` checked; no bare-PID kill anywhere; writes stay under
`ROOT`.

Evidence re-read, not re-run: 210 tests normal and `-O`, 23 optimized gates
`all_held` in both modes, fmt/clippy/architecture/contracts per the bundle logs.
Historical note: the owner's first 79-test smoke failure was attributed to a
`.pyc` without proof — record it as unexplained, not as a cause; the later
79-test pass is factual. r12 canonical `4328b715…`, artifact handoff
`d6b67242…`, provenance `1605dee5…` unchanged. Gate 3 remains r11 **FAIL
36.488 s**.

## Delta — F2 spawn race fixed, frozen (2026-12-03)

**APPROVE MAIN BUNDLE** at `logs/bundle-sha256.json`
`41685564860b00cd5b1e…` — full file hash recomputed, **26 entries, 0
mismatches**. `run_gate.py` `c1e6bc47de980439…`, new `cgroup_exec.py`
`67a9f3064d2181db…`, `RUNBOOK.md` `f229207067b64fef…`; `stage.py`/
`lib_common.py`/`verify.py` unchanged (F1 chain preserved). Transfer
`baff129340b405db…`: **17 files**, research/pycache/logs excluded.

**Race closed in the wired path.** `run_gate.py:673-712` never launches the
target bare: it opens the validated cgroup as an `O_DIRECTORY|O_NOFOLLOW` dirfd
(inode+device recorded), passes it with `pass_fds`, and launches
`cgroup_exec.py --dirfd N --expected PATH -- TARGET`. The child does
`write cgroup.procs(self) → read /proc/self/cgroup → execv`, so membership
exists **before** exec and every later fork inherits it — the property the old
plain `Popen`+`move_pid` could not give. `WRAPPER_SHA256` (`:66`) equals the
shipped bytes and is checked in `main()` (`:941`) and `run_managed` (`:686`)
before any launch. No `preexec_fn`, no parent-side PID move, no sleep
(`test_spawn_race.py:153-162` asserts the absence); `:67-96` pins
join→verify→exec order and that `/a/workload2` never satisfies `/a/workload`;
`:165-197` drives the **real** `run_managed` through the **real** wrapper and
proves `target_executed:false`, exit 87, cleanup still reaps.

FD/path agreement is anchored by the membership check: a swapped dirfd or a
bind-mounted path makes `/proc/self/cgroup` disagree with `--expected`, so the
wrapper refuses rather than joining the wrong cgroup. Cleanup unchanged:
timeout, cancel, JOIN_FAILED, `_fail` and the final step all reap with
`remaining_pids`/`empty`; no bare-PID kill.

**Accepted:** a legit target exiting 87 would be labelled `target_executed:false`;
still fail-closed (non-zero → step fails), so no false success.

Evidence re-read: 224 tests normal and `-O`, 26 optimized refusals `all_held`
both modes; new suite `test_spawn_race.py` (14). r12 source `4328b715…`, handoff
`d6b67242…` unchanged; Gate 3 remains r11 **FAIL 36.488 s**.

**Authorises** TEAM1 preflight + the harmless cgroup smoke only. The measurement
run still needs a real smoke pass, and the smoke's
`--expect-main-run-gate-sha256` must be pinned to `c1e6bc47…` (or the final hash
after the other worker's wrapper-interface update).
