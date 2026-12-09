# r12 lab-launch setup + sibling predicate — independent delta review

Date: 2026-12-03. Read-only: source, tests, logs, the 8-file team1 evidence tar
(`1f8f4fd3e9cbd5a892b20a3f18009e2e57b1bf9e69e01b084e31c9cd70206aa5`, all
`SHA256SUMS` verified), pure tests only. No Hydra, cgroup write, SSH, Cargo,
build, commit or push.

**Verdict: APPROVE the setup and the sibling predicate at the pins below, but
BLOCKED for the remote attempt on two mechanical defects that would repeat the
team1 failure, plus one code fix that removes the last path guess.**

## Pins (recomputed here, not taken from prose)

| Object | SHA-256 |
|---|---|
| Main bundle `logs/bundle-sha256.json` (26 entries, 0 mismatches) | `c9fc7e134e7b8429e10e9b569af2547c68471497149079dfceeb606fc39557ad` |
| `run_gate.py` | `71419c472379f990efbc79e1dbf67a313f8d61e17a33780d4a205bdbfccba9c4` |
| `RUNBOOK.md` | `7ac2b93eb930e7f379412863a920c9188d13f62f4baa910fd12ef885bd3feb0e` |
| Main transfer `logs/transfer-manifest.json` (17 files) | `3ea83ce01999e21d1e84c0a135d8f5e823a13025f492c744866fefd14fef06df` |
| Companion `lab_launch.py` | `40fb9de8876f7c9fc4927f87a8b424691df04cee54c8b9264d3e21683df5b5d6` |
| Companion `lab-launch-manifest.json` | `6148274750775da1bf8e83f9b0570998f3a578b9692db759f59b8f7a2464a9ca` |
| Companion `tests/test_lab_launch.py` | `935f6e2da5419de14b0ee1d1bd082b7cfe7391791af59c50bbd1ea70bf3eb686` |
| `cgroup_exec.py` (unchanged) | `67a9f3064d2181dbd2218ad84f68f5ee7a296891747af675810ff655b249b47f` |
| `stage.py` / `lib_common.py` / `verify.py` (unchanged) | `7feb27c2…` / `b48c1f74…` / `8a9ade5c…` |

`bundle-sha256.json` cross-checks: 26 entries all match on disk. Main transfer's
`companion` block correctly names the launcher and its manifest digests.

## What the team1 evidence establishes (and what it does not)

Reproduced from the tar, not from the narrative: the smoke refusal is verbatim
`FATAL_NOT_RUN` with `parent cgroup does not exist:
/sys/fs/cgroup/hydra-lab.slice/hydra-mb-r12-smoke-ff43f5e95973a514.service`, exit 3;
the diagnosis records `hydra-lab.slice → /sys/fs/cgroup/hydra.slice/hydra-lab.slice`,
`Delegate=yes` with 4 pids in the service giving `write=FAIL` and empty child limits,
and `DelegateSubgroup=supervisor` giving an empty service, `write=OK`,
`subtree_after=[cpu memory]`, child `memory.max=max`. Production before/after are
byte-identical. So the failure was **setup**, not a guard weakness, and the two
corrections (nested path, pre-enabled controllers) are the right ones.

Not established, and not claimed here: no privileged `cgroup.kill`, no F2
join-before-exec pass, no r12 measurement.

## The predicate — reviewed against the actual code

`plan_cgroup_kill` (`run_gate.py:201-265`) now accepts a controller that is a strict
ancestor **or** a sibling of the target. I drove it with adversarial inputs:

| Case | Result |
|---|---|
| owned sibling `<svc>/workload` vs `<svc>/supervisor` | **accepted** (intended) |
| two different `hydra-mb-r12-*` services, controller in another service | **refused** (`neither an ancestor nor a sibling`) |
| sibling whose parent lacks the marker | **refused** (both target and controller checked) |
| marker only in the child name | **refused** |
| target named `…/hydra-proxy` | **refused** (production unit) |
| `system.slice` sibling | **refused** |
| ancestor controller | **accepted** (unchanged) |
| controller inside the target | **refused** |

So it is **not** "any two arbitrary groups": a sibling must share the *same parent*,
and that parent must carry the lab marker, and the target must be a lab child that is
not a system/user slice and not a production unit. Because the sibling rule requires
`cp.parent == tp.parent`, the target is necessarily inside the driver's own transient
service cgroup. That is the owned unit, so the relaxation is narrow and correct.
Residual (accepted): the check is name-based rather than inode/ownership-verified in
the predicate itself; ownership is enforced by the launcher (prefix, `.service`,
`hydra-lab.slice`, empty service). Two independent name checks on the same parent is
adequate for a transient unit the operator just created.

`CgroupOps.open_dirfd` + `cgroup_exec.py` are unchanged (`67a9f306…`), so the
join-before-exec guarantee approved earlier still holds; only the *shape* of the
controller path changed.

## The launcher — correct where it matters

* **Discovery, not guessing.** `parse_self_cgroup` + `discover` require the driver to
  be exactly `<service>/supervisor` and take the service as its parent — no unit-string
  arithmetic. `test_service_is_exact_parent_of_supervisor` and both slice layouts
  (nested and flat) are covered; I ran the 18 tests: `OK`.
* **Fail-closed ordering.** Ownership (prefix `.service`, `hydra-lab.slice`), service
  **empty**, and `cgroup.controllers` offering `cpu`+`memory` are all checked *before*
  the first write; every failure returns exit 3 with `target_executed:false` and no
  `execv`. My local `--plan` refused on this workstation at the supervisor check with
  nothing written.
* **Offered vs enabled.** It distinguishes `cgroup.controllers` (offered) from
  `cgroup.subtree_control` (enabled), writes `+cpu +memory`, and re-reads to confirm —
  which is exactly the precondition the frozen smoke needed and could not get from
  `systemd-run`.
* **Budget semantics are honest.** Limits are written to `supervisor` **and**
  `workload`, and the docstring states the ancestor service cap keeps the total
  cumulative (2 GiB), rather than claiming two independent 2 GiB budgets. No permanent
  limit, sysctl, qdisc or firewall change; everything dies with `--collect`.
* **No secret, no arbitrary exec surface.** The target is whatever follows `--`; the
  cgroup root and `/proc/self/cgroup` are not overridable by flag or env; `--plan`
  writes nothing.

## Must fix before the remote attempt

**M1 — the smoke's pins and closure are stale (would fail again by design).**
`hydra-r12-operator-smoke/transfer-manifest.json` still records
`main:run_gate.py = c1e6bc47…` and `main_manifest_sha256 = baff1293…`, and its README
prints the same. The main bundle is now `71419c47…` / `3ea83ce0…`, so a team1 smoke
run with the correct new pins passes the runtime check while the *closure* it was
shipped with is inconsistent — and shipping the old closure makes the transfer
unverifiable. Regenerate the closure (17 main + smoke script + smoke README + the
companion launcher, i.e. 20 entries, plus the launcher manifest if you pin it) and
update the README's two pin lines. No Rust build; this is data/doc only.

**M2 — `RUNBOOK.md` still guesses the service path.**
`SVC=/sys/fs/cgroup/hydra.slice/hydra-lab.slice/$UNIT.service` reintroduces exactly the
flat-vs-nested assumption that caused this failure, and the launcher already proves
both layouts are supported. Derive it (`systemctl show -p ControlGroup --value
"$UNIT.service"` after start, or have the launcher print it) instead of templating.
While there: the paragraph beginning "`--workload-cgroup` is validated by
`plan_cgroup_kill` **before** anything runs" appears **twice** (once before the
`cgroup_exec.py` paragraph and once after) — delete the duplicate.

**M3 — wire `build_target_argv`, so the operator never types a cgroup path.**
`build_target_argv` (`lab_launch.py:218-235`) is **dead**: `main()` execs the raw argv
after `--` and never calls it. That is why the RUNBOOK must hardcode `--parent-cgroup`
and `--workload-cgroup`. Wiring it (smoke mode passes the discovered service; gate mode
passes `<service>/workload`) removes M2's root cause, makes the pins explicit flags
rather than `ART_SHA`/`HANDOFF_SHA` environment reads, and makes the reviewed launcher
the single place that knows the layout. Add one test that the built smoke argv contains
the discovered `--parent-cgroup` and no hardcoded path.

## Should fix (not blocking)

* **S1 — the launcher writes cgroups before any hostname check.** There is no
  `--expect-host` in `lab_launch.py`; the hostname guard lives in the target and
  therefore runs *after* `subtree_control` and the limit writes.
  `test_wrong_host_is_refused` actually tests a `system.slice` path, not a hostname, so
  the README overclaims. Risk is bounded — reaching the launcher means already being
  inside a `hydra-mb-r12-*.service` under `hydra-lab.slice`, and the writes stay inside
  that transient unit — but the stated invariant ("host check before any cgroup write")
  is not implemented. Either add the three-line check before the first write and rename
  the test, or record an explicit waiver.
* **S2 — smoke mode leaves an empty `workload` cgroup** under the service (the launcher
  creates it for the gate). It is removed when the `--collect` unit stops, so this is
  cosmetic; note it in the outcome.
* **S3 — `build_target_argv` reads pins from `ART_SHA`/`HANDOFF_SHA`/`HANDOFF`.** If it
  is wired (M3), prefer explicit flags so a stale environment cannot silently supply a
  wrong pin.

## Exact future TEAM1 smoke command (after M1–M3)

```bash
TOKEN=$(python3 -c 'import secrets;print(secrets.token_hex(8))')
UNIT=hydra-mb-r12-smoke-$TOKEN
R12_RUN=/root/hydra-mb-run-r12-<stamp>

systemd-run --unit="$UNIT" --collect --wait --pipe \
  --slice=hydra-lab.slice --property=Delegate=yes \
  --property=DelegateSubgroup=supervisor \
  --property=MemoryMax=2G --property=MemorySwapMax=0 --property=CPUQuota=200% \
  --property=WorkingDirectory="$R12_RUN" \
  /usr/bin/python3 /tmp/opencode/hydra-r12-lab-launch/lab_launch.py \
    --mode smoke --expect-host team-1 \
    --outcome-dir "$R12_RUN/artifacts/smoke-$TOKEN" --token "$TOKEN" \
    --expect-main-run-gate-sha256 71419c472379f990efbc79e1dbf67a313f8d61e17a33780d4a205bdbfccba9c4 \
    --expect-transfer-manifest-sha256 3ea83ce01999e21d1e84c0a135d8f5e823a13025f492c744866fefd14fef06df
```

No `--parent-cgroup` is typed: the launcher supplies the discovered service path
(M3). Accept only `ready_for_cgroup_permit: true` with all twelve assertions observed.

## Confirmed sound, no change needed

Artifact handoff `d6b672429bf1f28b9f204679527c28128987007387d29cf6f6781d0fac6a236b`
and source `4328b715…` are untouched; `verify.py`/`stage.py`/`lib_common.py` and
`cgroup_exec.py` are byte-identical to the approved versions, so the F1 chain and the
F2 join-before-exec guarantee carry over unchanged. I re-ran the pure suites:
main 224 `OK`, optimized gates `all_held` in normal mode, launcher 18 `OK`, smoke 99
`OK` against the new `run_gate.py`. Transient-unit token prefix, `--collect`, and
owned-group-only cleanup keep production protected.

Gate 3 remains r11 **FAIL 36.488 s**. No performance claim, no runtime evidence, and
nothing here authorises the measurement run before a real smoke pass.

## Delta — M2/M3/host fixed (2026-12-03)

**APPROVE launcher + main.** `lab_launch.py`
`fa692747013d6874bd100cdfa635a03ed3b51baa36ec2b6247f89f69c774890a`; manifest
`4ae9e98f64472412dc70d6ce1fde2fd99718d4e7309adbdbf600aaf3854a0a8b`; tests
`c78731f0d4c64f603270b479f54e9debb56debe9d996c06f9b5a12020251132d`; `run_gate.py`
`71419c472379f990efbc79e1dbf67a313f8d61e17a33780d4a205bdbfccba9c4`; `RUNBOOK.md`
`1ed559d325a47abfe2c0dab3ae1e33c96f27b2485c1addf8ecac0fe8044bf127`; main bundle
`08dad4511a6603e7c8b373c27c0935c1e5c43bd365cbfbf910c5ba542685046b` (26, 0 bad);
main transfer `e04e43baac4ad7a2170438e622e71c0be57b48abcf575267cbebf1051dc57aaf`;
smoke closure `f8369fc0bf0263d2f0bf3a31294bb8e07bf51df012271cca4af50bd43f29c4d2`
(20); smoke `5dcddf35…4d05` unchanged.

**Closed.** `check_host` (`:288-303`) reads the real `/etc/hostname` before
`prepare()` (`:359-362`): a wrong host writes and execs nothing. `build_target_argv`
is live and injects the discovered `--parent-cgroup` (smoke) / `--workload-cgroup`
(gate); no path is typed. `validate_target` (`:224-243`) allows only the frozen smoke
or `<bundle>/run_gate.py`, so `--` cannot smuggle a command, even under `--plan`. No
`os.environ` authority. RUNBOOK has both `--mode` recipes, no `SVC=` guess, no
duplicate paragraph. Smoke manifest pins main `e04e43ba…` and launcher `fa692747…`;
all 20 entries match on disk.

**One blocking mismatch (≈3 lines).** Smoke mode appends the pins only
`if pins.get(...)` (`:262-272`) while the smoke requires both and exits 2, and
`main()` orders `check_host → prepare(apply=True) → build_target_argv`, so omitting
them writes the cgroup tree before the target refuses. Require both for
`mode == "smoke"` and build+validate argv before `prepare()`; test refusal with no
write.
```bash
systemd-run --unit="$UNIT" --collect --wait --pipe --slice=hydra-lab.slice \
  --property=Delegate=yes --property=DelegateSubgroup=supervisor --property=MemoryMax=2G \
  --property=MemorySwapMax=0 --property=CPUQuota=200% --property=WorkingDirectory="$R12_RUN" \
  /usr/bin/python3 /tmp/opencode/hydra-r12-lab-launch/lab_launch.py \
    --mode smoke --expect-host team-1 --outcome-dir "$R12_RUN/artifacts/smoke-$TOKEN" \
    --token "$TOKEN" --expect-main-run-gate-sha256 71419c47…a9c4 \
    --expect-transfer-manifest-sha256 e04e43ba…7aaf
# gate after a true permit: --mode gate --root "$R12_RUN" --bundle "$R12_RUN" \
#   --expected-artifact-sha256 1605dee5…d8b --expected-handoff-sha256 d6b67242…36b --handoff "$HANDOFF"
```
Artifact `d6b67242…` / source `4328b715…` immutable; Gate 3 r11 **FAIL 36.488 s**.

## Delta — last blocker fixed (2026-12-03)

**APPROVE launcher** `2100ae2c3b477aaa81481e889f085441a9730453bf03df2258a531753699b117`
(17 292 B; manifest `eff378bc4fb0addd304101bc44ae86dcf56e3f7733038f9980ab6995bce4e395`,
5 entries self-consistent; tests `590f314c…4261`, 38 `OK` normal and `-O`) **with main
dep** `run_gate.py` `71419c472379f990…a9c4` (bundle `08dad451…046b`, 26 entries, 0 bad;
main transfer `3ef6724c…8be1`, companion → `2100ae2c…`).

Delta against baseline `fa692747…` is exactly 28+/17−: `_require_sha256`
(`:246-252`) and the smoke branch (`:268-282`) now require both pins in 64-hex form;
`main()` reordered to `check_host → prepare(apply=False) → build_target_argv +
validate_target → prepare(apply=True)` (`:368-388`). Gate branch, CLI flags and
target allowlist untouched. New tests prove missing and malformed pins return 3 with
**no** `subtree_control` write, no `workload` cgroup and no exec.

No blocking issue remains. Two conditions, both data-only: (1) pin the final 20-file
smoke closure hash in the team1 command — current bytes are already consistent
(`24a355d9…6f3e`, `main_manifest 3ef6724c…`, launcher `2100ae2c…`, all 20 match), so
this is a freeze-and-copy step; (2) measurement only after the smoke's
`ready_for_cgroup_permit: true`. Gate 3 r11 **FAIL 36.488 s**; artifact `d6b67242…`
and source `4328b715…` unchanged.
