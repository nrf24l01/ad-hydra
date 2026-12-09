# r12 delegated lab launch — setup correction (team1-measured)

**Status: setup prepared, NOT RUN.** No Hydra, SSH, network, cgroup write or Cargo
produced this document. It corrects the lab *setup* that returned
`FATAL_NOT_RUN` on team1. It changes no reviewed guard, no product/Rust file, no
harness and no artifact.

Owner of this document: the operator-bundle owner. The launcher lives outside the
product tree at `/tmp/opencode/hydra-r12-lab-launch/`.

## 1. What actually happened on team1

`docs/multi-backend-team1-r12-trace.md` §4 and
`hydra-team1-r12-smoke-evidence.tar` (SHA-256 `1f8f4fd3…06aa5`, 8 files) record the
real run. Preflight **PASSED** (`stage.py` → `STAGED`; `verify.py
--trusted-source-execution` → verdict `PASS`, canonical `4328b715…`, legacy 280
files `e25d4c1b…`, both binaries and the build window correct). The privileged
smoke then refused:

```
status: FATAL_NOT_RUN
reason: cgroup delegation unavailable; refusing to fall back to killpg
problems: ["parent cgroup does not exist:
            /sys/fs/cgroup/hydra-lab.slice/hydra-mb-r12-smoke-…service"]
SMOKE_EXIT=3
```

Two independent setup defects, both measured:

| # | Defect | Evidence |
|---|---|---|
| 1 | `hydra-lab.slice` is really `hydra.slice/hydra-lab.slice` (systemd nests dash-separated slices), so the passed `--parent-cgroup` did not exist | diagnosis §"slice nesting" |
| 2 | `Delegate=yes` puts the driver in the service cgroup, so the no-internal-process rule makes `cgroup.subtree_control` unwritable and a child never gets `memory.max`/`cpu.max` | diagnosis §A: `service_procs=[4 pids]`, `write=FAIL`, child limits empty |

`DelegateSubgroup=supervisor` fixes #2's mechanics (`service_procs=[]`,
`write=OK → [cpu memory]`) but leaves `cgroup.subtree_control` **empty**, and the
frozen smoke requires the parent to *already* delegate `memory`+`cpu`. `systemd-run`
grants permission; it never pre-enables controllers.

## 2. Why the driver ends up a sibling, not an ancestor

A cgroup that distributes `cpu`/`memory` to children must hold **no processes**
(no-internal-process rule). Therefore the workload's parent must be empty, so the
driver cannot be that parent — it lives in `<service>/supervisor`, a **sibling** of
`<service>/workload`.

`plan_cgroup_kill` previously required a *strict ancestor* controller, which this
layout can never satisfy. The predicate is now **outside the target**:

| Controller relative to target | Before | Now | Why |
|---|---|---|---|
| strict ancestor | allow | allow | kill cannot reach it |
| sibling under the same owned lab parent | **refuse** | **allow** | kill cannot reach it |
| inside the target | refuse | refuse | kill would kill the writer |
| equal to the target | refuse | refuse | same |
| unrelated (different parent) | refuse | refuse | not the same lab tree |

This admits only the layout the kernel forces; it does not admit any unsafe one.
The production-unit, system-slice, root and lab-marker checks are unchanged.

## 3. The launcher

`/tmp/opencode/hydra-r12-lab-launch/lab_launch.py` (stdlib only):

1. reads `/proc/self/cgroup`; requires the path to end in `/supervisor`; the
   **service is its exact parent** — no unit-string or dash guess;
2. requires the service to be `hydra-mb-r12-*.service` under `hydra-lab.slice`
   (works for both the nested and a flat slice layout);
3. requires the service cgroup to be **empty**;
4. requires `cgroup.controllers` to offer `cpu` and `memory`;
5. writes `+cpu +memory` to the owned service `cgroup.subtree_control`, then
   verifies the read-back;
6. writes the same bounded budget into the owned `supervisor` and `workload`
   children (`memory.max=2147483648`, `memory.swap.max=0`,
   `cpu.max=200000 100000`) and verifies the reads the guards will make;
7. `execv`s the frozen smoke or the frozen gate.

The budget is written into `supervisor` because both the smoke and the gate read
`memory.max`/`cpu.max` from **their own** cgroup. With `DelegateSubgroup` that file
is `max` (the ancestor cap enforces the real bound, but the value is not
inherited). Writing the same bounded values into the owned child makes the
existing check valid **directly**, rather than teaching guards to walk ancestors.
The kernel ancestor cap keeps the total cumulative, so the duplicate write does
not double the budget.

No environment variable or CLI flag can redirect the cgroup root; tests call
`prepare()` in-process against a temporary tree.

## 3a0. Final mechanical correction (smoke pins + ordering)

Two defects remained after the M3 wiring:

1. **Smoke pins were optional.** `build_target_argv` appended them only
   `if pins.get(...)`, while the frozen smoke *requires* both and exits 2. So a
   missing pin wrote the cgroup tree first and let the target refuse afterwards.
   Both pins are now **mandatory and validated as 64-hex** before anything is
   built; a missing or malformed pin is `REFUSED` with zero cgroup writes and
   zero exec.
2. **Ordering.** `main()` ran `check_host → prepare(apply=True) → build_target_argv`,
   so the tree was written before the argv was even validated. It now runs
   `check_host → prepare(apply=False)` (pure discovery) `→ build_target_argv →
   validate_target → prepare(apply=True) → execv`. The host read still precedes
   every write.

Gate-mode pin requirements are unchanged.

## 3a. The launcher builds the child command (M3)

`build_target_argv` was previously dead code: `main()` exec'd the raw argv after
`--`, so the operator had to type `--parent-cgroup`/`--workload-cgroup` by hand —
which is exactly how the flat-vs-nested path got guessed wrong on team1.

It is now wired. `main()` takes `--mode smoke|gate`, and the child argv is built
from the paths `prepare()` **discovered**:

| Mode | Path passed | Flag |
|---|---|---|
| `smoke` | the discovered **service** cgroup | `--parent-cgroup` |
| `gate` | the discovered **workload** sibling | `--workload-cgroup` |

No operator types a cgroup path. Pins are **explicit flags**
(`--expect-main-run-gate-sha256`, `--expect-transfer-manifest-sha256`,
`--expected-artifact-sha256`, `--expected-handoff-sha256`, `--handoff`); the
launcher reads no pin from the environment, so a stale `ART_SHA` cannot silently
supply a wrong identity. Arguments after `--` are appended unchanged.

Only two scripts may be executed — the frozen smoke and the frozen
`run_gate.py` — so this stays a lab setup tool, not a host-execution API.

## 3b. Host identity before any cgroup write (S1)

`check_host` reads the machine's real `/etc/hostname` and runs **before**
`prepare()`, so a wrong host cannot reach `subtree_control` or any limit write.
The production path has no injection seam; only the tests pass a fake hostname
file.

## 4. Exact recipe

```bash
UNIT=hydra-mb-r12-w1-$(date -u +%H%M%S)

systemd-run --unit="$UNIT" --collect --wait --pipe \
  --slice=hydra-lab.slice --property=Delegate=yes \
  --property=DelegateSubgroup=supervisor \
  --property=MemoryMax=2G --property=MemorySwapMax=0 --property=CPUQuota=200% \
  --property=WorkingDirectory="$R12_RUN" \
  /usr/bin/python3 /tmp/opencode/hydra-r12-lab-launch/lab_launch.py \
    --mode gate --expect-host team-1 --root "$R12_RUN" --bundle "$R12_RUN" \
    --expected-artifact-sha256 "$ART_SHA" \
    --expected-handoff-sha256 "$HANDOFF_SHA" --handoff "$HANDOFF"
```

The smoke uses the **same** launcher with `--mode smoke` (no cgroup path typed):

```bash
TOKEN=$(python3 -c 'import secrets;print(secrets.token_hex(8))')
systemd-run --unit=hydra-mb-r12-smoke-$TOKEN --collect --wait --pipe \
  --slice=hydra-lab.slice --property=Delegate=yes \
  --property=DelegateSubgroup=supervisor \
  --property=MemoryMax=2G --property=MemorySwapMax=0 --property=CPUQuota=200% \
  --property=WorkingDirectory="$R12_RUN" \
  /usr/bin/python3 /tmp/opencode/hydra-r12-lab-launch/lab_launch.py \
    --mode smoke --expect-host team-1 \
    --outcome-dir "$R12_RUN/artifacts/smoke-$TOKEN" --token "$TOKEN" \
    --expect-main-run-gate-sha256 "$RUN_GATE_SHA" \
    --expect-transfer-manifest-sha256 "$TRANSFER_SHA"
```

`--plan` validates the tree, writes nothing and starts nothing.

## 5. Offline proof

`/tmp/opencode/hydra-r12-lab-launch/tests/test_lab_launch.py`, 38 tests, fake
cgroup tree only:

| Case | Expectation |
|---|---|
| nested `hydra.slice/hydra-lab.slice/<unit>.service/supervisor` | discovered exactly |
| flat `hydra-lab.slice/<unit>.service/supervisor` | discovered exactly |
| literal nested path arithmetic | service = parent, supervisor = service/supervisor |
| wrong host (`system.slice/sshd.service`) | refused |
| driver outside `supervisor` | refused |
| wrong unit prefix / non-`.service` unit | refused |
| non-empty service cgroup | refused |
| `memory` controller absent | refused |
| unwritable `subtree_control` | refused |
| `--plan` | writes nothing, creates nothing |
| apply | `+cpu +memory` lands; supervisor and workload carry the budget |
| supervisor budget vs `run_gate.check_cgroup` | **PASS** |
| kill scope: sibling / ancestor / inside-target / unrelated | allow / allow / refuse / refuse |
| **hostname** mismatch / missing `--expect-host` | refused; **no cgroup created at all** |
| production `check_host` reads the real `/etc/hostname` | matches |
| wired `main` smoke argv | `--parent-cgroup` = **discovered** service, once |
| wired `main` gate argv | `--workload-cgroup` = **discovered** workload, once |
| gate pins from environment only | **refused** (explicit flags required) |
| passthrough after `--` | preserved |
| target not a reviewed bundle script | refused |
| `--plan` through wired `main` | writes nothing, execs nothing |
| smoke with a missing pin (top-level `main`) | `REFUSED`, **zero cgroup writes, zero exec** |
| smoke with a bad-shape pin (top-level `main`) | `REFUSED`, **zero cgroup writes, zero exec** |
| fully specified smoke | forwards **both** pins after the dynamic path is supplied |

Also green: operator bundle 224 tests normal and `-O`, 26 optimized refusals
`all_held`, smoke 99 tests.

## 6. What is NOT proven

Kernel membership, a real `cgroup.kill`, the F2-S smoke and any r12 measurement
are **NOT RUN**. The 38 launcher tests use a fake filesystem; they prove the
command sequence, the argv the wired `main()` actually builds, and the decision
logic — not kernel behaviour. A privileged run needs an independent review first.

## 6b. Receipt contract repair (attempt 3)

Attempt 3 reached `run_gate.py` and refused in 155 ms:
`receipt carries no object digests; cannot re-verify (TOCTOU)`. Three defects, all
in the producer→consumer contract, none in the invocation:

| # | Defect | Where |
|---|---|---|
| 1 | `read_verify_receipt` returned a **flat** dict; `verify_staged_objects` read `receipt["checks"]["objects"]` | `run_gate.py:478-483` vs `:494` |
| 2 | Objects were resolved under `--root` (the **source** tree), but the artifact lives in `$RUN/artifact` | `run_gate.py:500-528` |
| 3 | **No carrier for the artifact root at all** — argparse had no `--artifact-root`, and `object_digests` recorded logical keys with **no paths** | `run_gate.py:830-850`, `lib_common.py:311` |

Fixing 1 and 2 alone would still fail on 3, which is why the repair is one change.

**The chosen shape (path carrier, no new CLI).** `verify.py` records the absolute
path *and* digest of every expected object, plus the two roots it already knows:

```jsonc
"checks": {
  "artifact.anchor": {"provenance_json_sha256": "<pin>", "handoff_sha256": "<pin>"},
  "artifact.paths":  {"artifact_root": "/run/artifact", "source_root": "/run/src"},
  "objects": {
    "artifact.manifest": {"path": "...", "sha256": "..."},
    "artifact.binary.hydra-core":  {...}, "artifact.binary.hydra-proxy": {...},
    "artifact.archive": {...}, "artifact.stamp": {...},
    "staged.binary.hydra-core": {...}, "staged.binary.hydra-proxy": {...},
    "staged.stamp": {...}
  }
}
```

The consumer (`run_gate`) then, **before any app subprocess**:

1. refuses a receipt without `checks.objects` or `checks.artifact.paths` — no root
   is ever inferred;
2. requires both roots absolute, symlink-free, real directories, and different;
3. binds `artifact_root` to the external pin by hashing the `provenance.json`
   inside it, so a path that is not the approved artifact is refused;
4. requires every object path absolute, free of `..`, not a symlink, and contained
   in one of the two declared roots;
5. re-hashes every object, **including the staged binaries in
   `src/target/release` that the harness actually executes**.

Only the finite expected set is recorded; no arbitrary file is hashed. Launcher
`2100ae2c…` and its manifest `eff378bc…` are **unchanged** (no new CLI), and
`cgroup_exec.py` `67a9f306…` is unchanged, so attempt 2's kernel proof still stands.

Also fixed (audit minor 1): the harness is spawned with `sys.executable` rather than
a literal `python3`, which would fail under a minimal unit `PATH`.

## 6a. Pins after the M3 wiring

| Object | SHA-256 |
|---|---|
| `run_gate.py` | `5cf4cca9e00fc122…` (was `71419c47…`) |
| `verify.py` | `a72f7fdd5a0121ec…` (was `8a9ade5c…`) |
| `lib_common.py` | `6ce8a0f300e73028…` (was `b48c1f74…`) |
| `RUNBOOK.md` | `687906bd174f6cd6…` (adds §3d receipt contract) |
| Main `logs/bundle-sha256.json` (28) | `3d07065f61a5bd55…` |
| Main `logs/transfer-manifest.json` (19) | `1fb6887c41d27043…` |
| `lab_launch.py` | `2100ae2c3b477aaa…` (**unchanged**) |
| `lab-launch-manifest.json` | `eff378bc4fb0addd…` (**unchanged**) |
| `cgroup_exec.py` | `67a9f3064d2181db…` (**unchanged**) |

`cgroup_exec.py` `67a9f306…`, `stage.py` `7feb27c2…`, `verify.py` `8a9ade5c…`,
`lib_common.py` `b48c1f74…` and the smoke `5dcddf35…` are unchanged. The smoke's
own closure now pins `main_manifest_sha256 = e04e43ba…`, matching this pass; the
artifact handoff `d6b67242…` and source `4328b715…` are immutable.

## 7. Gate status

Distinguish two facts that are easy to conflate:

* **r12 preflight: PASS** — transfer integrity, `stage.py`, `verify.py` with
  trusted execution, canonical `4328b715…`, legacy 280 files, both binaries and
  the build window.
* **r12 privileged smoke: NOT RUN / FATAL_NOT_RUN** — no `cgroup.kill` proof, no
  F2 join-before-exec proof, no measurement.
* **Gate 3: still FAILED** at r11's 36.488 s. r12 is a diagnostic, not a fix.
