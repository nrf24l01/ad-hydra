# r12 team1 — transfer, preflight and privileged smoke: BLOCKED at the smoke

Date: 2026-12-03. **EXECUTED on team1. Stopped at the real smoke. Gate NOT RUN.**
Gate 3 remains **NOT PASSED**. The latest measurement is **r12 attempt 4: 39.058 s** vs
the 15 s median (FAIL); r11's 36.488 s is **historical**. M2–M7 remain blocked.

The authorized sequence was: recover → transfer → preflight → **real privileged smoke** →
conditional one w1 diagnostic. Every stage up to and including the smoke's guards ran.
The smoke returned **`FATAL_NOT_RUN` (exit 3)** because the approved `systemd-run`
recipe cannot satisfy the frozen smoke's delegation precondition. Per instruction that
is a **STOP**, not a bypass: the w1 diagnostic was **not** started, and no guard,
capability or recipe was weakened.

## 1. Recovery (no duplicates)

No prior r12 run directory, no `hydra-mb-r12*` unit, no stale smoke cgroup, no owned
bridge process or port file. `hydra-lab.slice` was defined but inactive (its cgroup did
not exist). Production was the r11 baseline: PIDs **684 / 683**, `NRestarts=0`, 31
listeners. Nothing was duplicated.

## 2. Transfer — all arrival hashes match the pins

Fresh private `0700` run root `/root/hydra-mb-run-r12-20261203-1609`; r3–r11 fixtures
untouched. Three PAX archives were built locally and verified byte-identical on arrival:

| Archive | SHA-256 |
|---|---|
| `artifact.tar` (36 manifest files + manifest) | `3327acaed2703dcc76126fa4ee42b058688c53cae7e19843315d731244dafaac` |
| `operator.tar` (17-file main closure) | `d72b3a814b4d62ce700c98b18d4852f12ec5dd26f57c83695dbe8e7542b493c3` |
| `smoke.tar` (smoke script + README) | `4bc6ed3f0d7d0720cabdccb2775b0acc649ed7da3843883f0225fc9603bd6255` |

Arrival identity, re-hashed on team1:

| Item | SHA-256 |
|---|---|
| handoff | `d6b672429bf1f28b9f204679527c28128987007387d29cf6f6781d0fac6a236b` |
| `provenance.json` | `1605dee51d6ae3be0454619ebf3a361a4f50edde61ca14380ba4f1a7e2e9db8b` |
| `artifact-manifest.json` | `08b68cfb2b4dba7be879b5bcd4cf76850a3cea79ed65aa13cc18b1469743b56b` |
| `hydra-core` | `8ad3b2f7943a4b345af5a0919c5f3ce8bea1ffd830e6948534e533a811429cd7`, 22 340 048 B |
| `hydra-proxy` | `a42da889ce51c6829db6fcb3e60fed213617f6234581f8182286cc91ccc62945`, 12 891 872 B |
| source archive | `2de6e68bd3d7e3b07edf31397de3fad2e5334c2a045f7da67ff4c13d93780bce` |
| build stamp | `21fd6d216ecc71bc835d284efc7a5613c0a7a4fcab29d2a57900415e3e3ae760` |
| `run_gate.py` | `c1e6bc47de9804398f26405106b9e634c4ecaf7280bbf0c78e33ac90f4347e7f` |
| `cgroup_exec.py` | `67a9f3064d2181dbd2218ad84f68f5ee7a296891747af675810ff655b249b47f` |
| `transfer-manifest.json` (17) | `baff129340b405db6fd3555498e127f8786cd8309b1e18705436b8e68de5423b` |
| `smoke_cgroup_cleanup.py` | `5dcddf35ebff8a005a1b21a33495635efec7f1fd656b6150138e3ea7ded94d05` |

All 36 manifest entries re-verified; all 17 operator files matched their pinned digests.
**PAX nanosecond mtimes survived transfer**: `hydra-core` `11:40:09.580113771`,
`hydra-proxy` `11:38:05.754450080` — the real build window, not transfer time.

One staging note: the frozen smoke hardcodes `MAIN_BUNDLE =
/tmp/opencode/hydra-r12-operator-prep`, so the verified 17-file closure was also placed
at that exact path (18 files incl. `logs/transfer-manifest.json`). That is staging at the
path the artifact expects, **not** a script edit — all pins re-verified there.

## 3. Preflight — PASS

`stage.py --dry-run` then real staging: `status: STAGED`, 678 members extracted, both
binaries at their exact build mtimes. `verify.py --trusted-source-execution` with both
external pins wrote a receipt with **`verdict: PASS`, exit 0**:

| Check | Result |
|---|---|
| `artifact.anchor` | PASS |
| `source.canonical` | **PASS** — recomputed `4328b715…` |
| `source.legacy` | **PASS** — 280 files, `e25d4c1b…` |
| `stamp.present` / `stamp.created_after_build` | PASS |
| `binary.hydra-core` / `binary.hydra-proxy` | PASS |
| `source.freshness` | PASS |

No `NOT_CHECKED` remained, so the receipt was usable by the gate.

## 4. Real privileged smoke — FATAL_NOT_RUN (exit 3)

Run exactly per the approved recipe under
`systemd-run --slice=hydra-lab.slice --property=MemoryMax=2G --property=MemorySwapMax=0
--property=CPUQuota=200% --property=Delegate=yes`, with both mandatory pins
(`--expect-main-run-gate-sha256 c1e6bc47…`, `--expect-transfer-manifest-sha256
baff1293…`). The smoke refused **before** creating any cgroup:

```
status: FATAL_NOT_RUN
reason: cgroup delegation unavailable; refusing to fall back to killpg
problems: ["parent cgroup does not exist:
            /sys/fs/cgroup/hydra-lab.slice/hydra-mb-r12-smoke-ff43f5e95973a514.service"]
SMOKE_EXIT=3
```

The guard did exactly what it was built to do — refuse rather than fall back to a
`killpg`-only cleanup that would prove nothing.

### Root cause (two independent facts, measured)

**a. Slice nesting.** systemd nests dash-separated slices, so `hydra-lab.slice` is really
`/sys/fs/cgroup/hydra.slice/hydra-lab.slice`. The approved `--parent-cgroup` path omitted
the `hydra.slice/` parent, so the path did not exist. That alone is a recipe path error.

**b. The precondition is unsatisfiable either way.** Correcting the path does not help:

| Layout | `service_procs` | `subtree_before` | enable `+memory +cpu` | child `memory.max` |
|---|---|---|---|---|
| `Delegate=yes` (approved) | `[679626 679636 679637 679641]` | `[]` | **`write=FAIL`** | empty |
| `Delegate=yes` + `DelegateSubgroup=supervisor` | `[]` | `[]` | `write=OK` → `[cpu memory]` | `max` |

- With the driver inside the service cgroup, the **no-internal-process rule** forbids
  enabling controllers for children → the child cgroup has no `memory.max`.
- With `DelegateSubgroup=supervisor` the driver moves to `<service>/supervisor`, the
  service cgroup is empty, and controllers **can** be enabled — but
  `cgroup.subtree_control` starts **empty**, and the frozen guard requires the parent to
  already delegate `memory`+`cpu`.

So the frozen guard's precondition (`parent must already list +memory +cpu`) cannot be
met by any `systemd-run --property=Delegate=yes` layout: systemd delegates *permission*,
never pre-enables the controllers.

### Remedy (needs a reviewer/manager decision; **NOT applied**)

Both parts are setup, not guard-weakening:

1. add `--property=DelegateSubgroup=supervisor`, and
2. enable the controllers before the smoke's precondition runs, e.g.
   `/bin/sh -c 'echo +memory +cpu > <service>/cgroup.subtree_control; exec python3
   smoke_cgroup_cleanup.py …'`, with `--parent-cgroup <service cgroup>` (no
   `hydra.slice/` omission).

That changes the approved recipe, so it is out of scope for this run. No script, guard
or product file was modified.

### SIGTERM self-test status — NOT exercised

The smoke's driver-SIGTERM path (`--selftest-signal`) was **not** run on team1 in this
pass, because it would have been a separate invocation after a guard refusal. Locally it
is covered by the pure suite only (plain `python3` process, no cgroup). **No physical
SIGTERM-on-team1 evidence is claimed.**

## 5. Gate NOT RUN

The conditional one-worker r12 diagnostic was **not** started: its precondition
(`ready_for_cgroup_permit == true`) was never met. No `hydra-core`/`hydra-proxy` process
was launched, no fixture ran, no capture occurred. `HYDRA_CONSUMER_PROBE` was never set
and no measurement exists.

## 6. Production untouched

Counter-free before/after (`iptables -t nat -S`, no counters) — **every field identical**:

- Core `fdbbad92b257e64f8bfd01c7af09f552d48eca0840a589ca49778693c2491639`,
  Proxy `0c82f9d1f0df797d832c1a219d0586a36e4ce6a56f3f47684d4d1eac383364c5` — identical.
- Units active, `NRestarts=0`, PIDs **684 / 683** — identical.
- 31 listeners, hash `635753c037bf906e88ecdffca624f39a714a23910eacc9c7a3e399a54622b9b0`.
- NAT rule text `156e842232f9e3e012be972d082f5a05b872b9281390abcb069a18d651e9f47f`,
  **0** Hydra rules.

No package install, sysctl, routing, firewall, qdisc or game-service port change. No
restore-interception unit was installed.

## 7. Cleanup

Every `systemd-run` unit used `--collect`, so none remain. No `hydra-mb-r12*` unit or
cgroup is left. The empty `hydra-lab.slice` created by the probes was stopped and its
cgroup removed; systemd's own `hydra.slice` parent remains. Owned bridge disconnected and
closed, port file removed. Run root and all logs/artifacts retained.

## 8. Evidence

`/tmp/opencode/hydra-team1-r12-smoke-evidence.tar` — SHA-256
**`1f8f4fd3e9cbd5a892b20a3f18009e2e57b1bf9e69e01b084e31c9cd70206aa5`**, 40 960 B,
8 files, all re-verified against its `SHA256SUMS`. Contains production before/after, the
verify receipt, the delegation diagnosis, the verbatim smoke refusal, the arrival hashes
and the approved handoff. **No DB, JWT, key or payload bytes** (grepped clean).

## 9. What is established and what is not

Established: transfer integrity and PAX mtime preservation; the artifact's source,
stamp and binary identity reproduce under trusted execution; the production plane is
untouched; the smoke's guards refuse rather than degrade.

Not established: **no privileged cleanup proof** (`cgroup.kill` on a `setsid`-escaped
grandchild), **no F2 join-before-exec pass**, and **no r12 measurement**. Gate 3 stays
FAILED at 36.488 s. A blocked smoke is not a pass, and this report claims none.

---

# ATTEMPT 2 — 2026-12-03 (privileged smoke PASSED; gate blocked at operator setup)

Attempt 1 above is preserved unchanged. Attempt 2 used the **final frozen** sources and
achieved the first real privileged cleanup proof. It then stopped at an operator
staging error before any Hydra process ran.

## Frozen pins verified on arrival

| Item | SHA-256 |
|---|---|
| smoke closure (20) | `f4c6a8ad406e29cbcfc566901fd308f9aff67cc965ea8ba577b98c9fd5f8f2e7` |
| main 17 transfer-manifest | `3ef6724ca8671fd92d3a3151fc5002133feae094aed3ef06ce825c8b87f8be11` |
| `run_gate.py` | `71419c472379f990efbc79e1dbf67a313f8d61e17a33780d4a205bdbfccba9c4` |
| `smoke_cgroup_cleanup.py` | `5dcddf35ebff8a005a1b21a33495635efec7f1fd656b6150138e3ea7ded94d05` |
| `lab_launch.py` | `2100ae2c3b477aaa81481e889f085441a9730453bf03df2258a531753699b117` |
| `lab-launch-manifest.json` | `eff378bc4fb0addd304101bc44ae86dcf56e3f7733038f9980ab6995bce4e395` |
| artifact `provenance.json` | `1605dee51d6ae3be0454619ebf3a361a4f50edde61ca14380ba4f1a7e2e9db8b` |
| builder handoff | `d6b672429bf1f28b9f204679527c28128987007387d29cf6f6781d0fac6a236b` |

Fresh root `/root/hydra-mb-run-r12-20261203-1725`. The prior attempt's artifact bytes
were **reused after re-verification** (36/36 manifest entries, `provenance.json`
`1605dee5…`, Core `8ad3b2f7…`, Proxy `a42da889…`, archive `2de6e68b…`, original build
mtimes `11:40:09.580` / `11:38:05.754`) — no rebuild, no re-stage of the artifact.

`stage.py` → `STAGED` (678 members). `verify.py --trusted-source-execution` on the
**new root** → **verdict PASS, exit 0** (canonical `4328b715…`, legacy 280 files,
stamp, both binaries, freshness; no `NOT_CHECKED`).

## REAL privileged smoke — PASSED

Run through the frozen launcher exactly as the README specifies: transient
`hydra-mb-r12-smoke-409bc056b46296df` under `--slice=hydra-lab.slice` with
`Delegate=yes`, `DelegateSubgroup=supervisor`, 2 GiB / 0 swap / 200 % CPU. The launcher
discovered the service cgroup from `/proc/self/cgroup`; **no cgroup path was passed by
the operator**.

```
status                 : COMPLETE
ready_for_gate_permit  : TRUE
kill                   : KILLED
target pid / starttime : 704786 / 62231843
grandchild pid/start   : 704787 / 62231851
after.members          : []
controller alive       : true
cpu_max                : 200000 100000, label "exact", ratio 2.0
memory.max / swap.max  : 2147483648 / 0
SMOKE_EXIT             : 0
```

All **12** assertions were *observed* true, including `wrapper_join_before_exec`,
`grandchild_in_same_owned_cgroup`, `grandchild_escaped_session`,
`child_reaped_after_kill`, `all_members_gone_after_kill` and
`controller_alive_after_kill`. The production JOIN-before-EXEC wrapper was pinned
(`67a9f306…`). This is the **F2 spawn-race fix proven on a real kernel**, and the first
`cgroup.kill` proof on a `setsid`-escaped grandchild.

## Gate stage — BLOCKED at operator setup (no Hydra started)

The conditional one-worker gate never reached Hydra:

```
unit hydra-mb-r12-w1-964035246092c950.service
result: exit-code, code=exited/status=2, runtime 94 ms
/usr/bin/python3: can't open file
  '/root/hydra-mb-run-r12-20261203-1725/operator/run_gate.py':
  [Errno 2] No such file or directory
```

**Root cause — my staging error, not a guard defect.** I invoked
`stage.py --run-dir "$RUN/operator"`, which extracts the *source* archive
(`apps/`, `crates/`, `Cargo.toml`, `target/`) into that directory. So
`$RUN/operator` held the source tree and the 17-file operator closure was never placed
there, leaving `run_gate.py` absent at exec time.

The guards behaved correctly: the launcher validated host, delegation, cgroup budget
and both pins **before any write**, then the unit failed to exec and exited 2 in 94 ms.

**Zero load:** no `hydra-core`/`hydra-proxy` process, no harness run, no preflight, no
gate artifact, no fixture created. The four `hydra-visible-traffic-*` directories are
all pre-existing (Oct/Dec 2–3, before this run).

Per the standing rule — any setup failure means STOP, no retry, no bypass, no flag
change — I did not re-run. The corrected staging for a future attempt needs two
distinct directories: a source root for `stage.py --run-dir` and a separate operator
directory for `--bundle`, with the receipt at `<root>/verify.json` and `--root`
pointing at the source root.

## Production untouched

Counter-free before/after — **every field identical**: binaries
`fdbbad92…` / `0c82f9d1…`, PIDs **684 / 683**, `NRestarts=0`, 31 listeners, NAT
rule-text `156e8422…`, **0** Hydra rules.

## Cleanup

Both units used `--collect`; no `hydra-mb-r12*` unit or cgroup remains. The empty
`hydra-lab.slice` was stopped and its cgroup removed. Bridge disconnected and closed.

## Evidence

`/tmp/opencode/hydra-team1-r12-attempt2-evidence.tar` — SHA-256
**`4b1c7965ca3d3e3e39838c552f25387e78a9a0915300cbbc39b35ca16b6db7ae`**, 40 960 B,
9 files, re-verified against `SHA256SUMS`. Contains the smoke outcome, owner record,
verify receipt, production before/after, the gate failure record and the arrival pins.
No DB, JWT, key or payload bytes (grepped clean).

## What attempt 2 established

Established: **the privileged cleanup mechanism works on a real kernel** — `cgroup.kill`
reaped a `setsid`-escaped grandchild, the wrapper joined before exec, both PIDs were
members of the owned cgroup, the controller survived, and the budget was exact. F2 is
proven.

Not established: **no r12 measurement** — the gate never ran, so there is no
`ConsumerProbe` data and no w1 latency. Gate 3 remains **FAILED at 36.488 s**.

---

# ATTEMPT 3 — 2026-12-03 (corrected staging; gate blocked by a frozen guard defect)

Attempts 1 and 2 above are preserved unchanged. Attempt 3 fixed the staging error and
got the gate all the way to `run_gate.py`, which then refused because of a **defect in
the frozen guard**, not because of the invocation.

## Staging — correct this time

Fresh root `/root/hydra-mb-run-r12-ATTEMPT3-20261203-1745` with **distinct** directories:

| Directory | Contents | Verified |
|---|---|---|
| `artifact/` | artifact input | 36 manifest entries, `provenance.json` `1605dee5…`, build mtimes `11:40:09.580` / `11:38:05.754` |
| `src/` | source tree from `stage.py --run-dir` | 678 members; `run_gate.py` **absent** (source-only) |
| `operator/` | 17-file runtime closure | 17/17 digests match `3ef6724c…`; `run_gate.py` present |
| `src/verify.json` | trusted receipt | verdict `PASS`, `run_dir == $RUN/src`, exit 0 |

Static preconditions passed (`STATIC_FAIL=0`): every expected file present, six exact
pins verified (`run_gate.py` `71419c47…`, `cgroup_exec.py` `67a9f306…`,
`transfer-manifest.json` `3ef6724c…`, `lab_launch.py` `2100ae2c…`, Core `8ad3b2f7…`,
Proxy `a42da889…`), receipt `PASS` bound to `src`, and no operator/source overlap.

The launcher then built the **correct** target argv — `--root $RUN/src`,
`--bundle $RUN/operator`, `--verify-report $RUN/src/verify.json`, both external pins,
and a discovered `--workload-cgroup` — and `run_gate.py` executed.

## The refusal

```
{"status": "REFUSED",
 "reason": "staged objects changed since verification",
 "problems": ["receipt carries no object digests; cannot re-verify (TOCTOU)"]}
```

Unit `hydra-mb-r12-w1-bda0f6c5a3751319.service`, `code=exited/status=2`, runtime
**155 ms**, peak 1.3 MB — refused **before** any app subprocess.

## Root cause — two defects in `run_gate.py` `71419c47…`

**Defect 1 — dict-shape mismatch (fatal, proven).**
`read_verify_receipt` (lines 478-483) returns a **flat** dict
(`path`, `verdict`, `provenance_json_sha256`, `handoff_sha256`, `generated_at`,
`run_dir`, `objects`) — no `checks` key. But `verify_staged_objects` (line 494) reads
`(receipt.get("checks") or {}).get("objects")`, which is always `{}`, so lines 495-496
always refuse. Demonstrated read-only on team1 with the real receipt:

```
receipt FILE checks.objects keys -> manifest.sha256, binaries.hydra-core.sha256,
                                    binaries.hydra-proxy.sha256, archive.sha256
read_verify_receipt returns flat dict; 'checks' present -> False
verify_staged_objects(flat dict) -> False ['receipt carries no object digests…']
```

**No receipt produced by the frozen `verify.py` can satisfy both functions.**

**Defect 2 — object root mismatch (also fatal).** `verify_staged_objects(root, …)` is
called with `root` = the `--root` value (`$RUN/src`), but resolves
`artifact-manifest.json` and `bin/<name>` relative to that root. The artifact lives at
`$RUN/artifact`. Demonstrated by supplying the objects nested correctly — it still
fails:

```
archive.sha256: cannot locate the archive
binaries.hydra-core.sha256: file missing (…/src/artifact/bin/hydra-core)
```

So the gate is doubly unreachable with this source. Whether the intended layout is
"artifact files copied inside the source root" is **not documented** in the frozen
files; I did not guess.

## Action taken

**STOP.** No retry, no alternate flags, no receipt reshaping, no patch to
`run_gate.py`, `verify.py`, the launcher or the smoke. Per the standing rule, a guard
implementation issue is reported, never repaired while executing.

## Zero load

No `hydra-core`/`hydra-proxy` process, no harness run, no preflight, no gate artifact,
no fixture. The four `hydra-visible-traffic-*` directories all predate this run
(Dec 2–3 10:13–10:19Z) and were untouched.

## Production untouched

Counter-free before/after **identical** on every field: binaries
`fdbbad92…` / `0c82f9d1…`, PIDs **684 / 683**, `NRestarts=0`, 31 listeners, NAT
rule-text `156e8422…`, **0** Hydra rules.

## Cleanup and retention

All units used `--collect`; no `hydra-mb-r12*` unit or cgroup remains. The empty
`hydra-lab.slice` was stopped and removed. Bridge disconnected and closed. All three
r12 run roots and the four fixtures are retained.

## Evidence

`/tmp/opencode/hydra-team1-r12-attempt3-evidence.tar` — SHA-256
**`a208f67c0f1c51cf1f3756b775ae300ee70bd2f553879ec3ef11c5365067dc11`**, 51 200 B,
8 files, re-verified. Includes the defect report, receipt, pins, production
before/after, the handoff, and attempt 2's smoke outcome. No DB/JWT/key/payload bytes.

## What attempt 3 established

Established: the staging correction is right — the launcher and `run_gate.py` now
receive exactly the intended argv, and every precondition up to the guard passes.

Not established: **no r12 measurement.** The gate is unreachable until the two
`run_gate.py` defects are fixed by the owning worker. Gate 3 remains **FAILED at
36.488 s**; M2–M7 blocked.

---

# ATTEMPT 4 — 2026-12-03 (first REAL r12 measurement: gate FAILED at 39.058 s)

Attempts 1–3 above are preserved unchanged. Attempt 4 ran the corrected receipt chain
and produced the **first actual ConsumerProbe measurement**. Gate 3 is still **NOT
PASSED**, but the cause is now measured rather than inferred.

## Staging and preconditions — all passed

Fresh root `/root/hydra-mb-run-r12-ATTEMPT4-20261203-1815`, distinct directories:
`artifact/` (reused attempt-3 bytes, rehashed), `src/` (source tree from `stage.py
--run-dir`, source-only), `operator/` (19 runtime files, 19/19 digests exact).
Frozen hardcoded paths updated to the new closure: `run_gate.py` `5cf4cca9…`,
`verify.py` `a72f7fdd…`, `lib_common.py` `6ce8a0f3…`, main 19-manifest `1fb6887c…`.

`verify.py` produced a receipt with **8 absolute-path objects** and declared roots.
Static precheck through the real consumer chain (no Hydra) — the exact code path that
blocked attempt 3 — **PASSED**:

```
read_verify_receipt   : OK  verdict=PASS
run_dir bound         : …/ATTEMPT4-…/src
objects carried       : 8
verify_staged_objects : PASS
```

Explicit re-hash: artifact Core/Proxy and staged Core/Proxy all matched the external
handoff. Static file preconditions `PIN_FAIL=0`.

## The measurement

```
unit hydra-mb-r12-w1-ec49d4ecfa48d68c.service
startup --help/--version  0 / 0 / 0 / 0
preflight                 0
gate3-w1-attempt1         1 (FAILED)  129.305 s
```

| Check | Result |
|---|---|
| Median capture-publish | **39.058 s vs 15 s → FAIL** (60 s ceiling passed) |
| `integrity_verified` | **1** |
| Load | 7 848 requests, **0 errors**, 392 940 192 B |
| Coverage | 60 flows / 120 messages, 29 captured, **0** flows without rows |
| Retention | durable delta 15 158, **135.81 msg/s**, 32.649 s of load covered, `rate_unknown_reason` null |
| Status window | **111.612 s** (status-read midpoints), probe wait 51.163 s, epoch `9d342068…` compatible |
| RSS peak | Core **44.7 MiB**, Proxy **54.4 MiB** (lab cgroup 2 GiB, host ~4 GiB) |
| CPU peak | Core 68.8 %, Proxy 57.9 % of one core |

Probe: **1 startup, 80 snapshots** (1 Hz, `truncated=false`, max gap 7.078 s), 1 final
summary. Parser verdict **PARSED / READY_DECLARED**, unit coverage **12/12 declared**,
no unknown fields. Findings: `UNFINISHED_CYCLES_OBSERVED`, `SNAPSHOT_GAP` — both
reported as data, neither a failure.

## Time accounting — H-B confirmed **[WITHDRAWN — see CORRECTION below]**

> **WITHDRAWN (independent review, 2026-12-03).** The numbers in this section are real
> and are preserved. The **labels and the "two limiters" inference** below are
> superseded — see the CORRECTION section at the end of ATTEMPT 4.

Exclusive cumulative phases, full run (**123.223 s** accounted, residual **0**,
`accounting_violations` **0**):

| Phase | µs | seconds | share |
|---|---:|---:|---:|
| **live (ingest)** | 82 856 659 | **82.857** | **67.2 %** |
| **tx (SQLite commit)** | 26 123 805 | **26.124** | **21.2 %** |
| recv_wait (idle) | 11 421 606 | 11.422 | 9.3 % |
| prepare | 1 700 427 | 1.700 | 1.4 % |
| ack_rpc | 597 407 | 0.597 | 0.5 % |
| index | 334 233 | 0.334 | 0.3 % |
| apply_loop | 119 288 | 0.119 | 0.1 % |
| merge | 69 201 | 0.069 | 0.1 % |
| ack_local | 96 | 0.000 | 0.0 % |

**The two phases have different limiters, and the split is phase-dependent:**
**[WITHDRAWN — window artefacts; see CORRECTION C1/C2]**

| Phase | live | tx | recv_wait |
|---|---:|---:|---:|
| **load** (61 intervals, 100.05 s) | **75.0 %** | 12.8 % | 10.4 % |
| **drain** (18 intervals, 21.39 s) | 36.4 % | **58.7 %** | 0.0 % |

During load the consumer is dominated by **live-lane ingest**; once load stops it
becomes **commit-bound**. A single per-event cost cannot produce both — exactly the
signature H-B predicted. **[WITHDRAWN — one cost model reproduces both shares from the
arrival mix; the limiter was not shown to change.]**

Derived unit costs (from measured totals, not ACK deltas):

- live: **15 148 events → 5.470 ms/live event**
- tx: **129 commits → 202.5 ms/commit**, 117.74 rows/commit, **1.72 ms/row**
- completed cycles 235, uncommitted 106 (live-only cycles that never commit),
  unfinished **1** (`ONE_OBSERVED_NORMAL_POSSIBLE` — the writer returning out of
  `recv()` at channel close; not an error)

Histogram bounds (approx log2, all units declared):

- `live[ms]`: 4 501 in [1,2), 4 594 in [2,4), 3 426 in [4,8), 2 030 in [8,16), tail to
  [128,256) — median 2–4 ms, mean pulled up by a small tail
- `tx[ms]`: **50 in [128,256), 42 in [256,512)** — 92 of 129 commits are 128–512 ms
- `commit_events[count]`: 51 in [128,256), 29 in [256,512) — commits carry 128–512 events
- `cycle[ms]`: 62 in [256,512), 83 in [512,1024)

Counts kept separate: `rows_accepted` **15 189** == `delivered_events_in_commits`
**15 189** (every delivered event became a row; no duplicates or losses),
`ack_calls` 129 with **0** failures. No ACK delta was used as a size proxy.

## Shutdown and cleanup

`shutdown.json`: Core PID 720 794 exit **0**, no forced kill, 15.5 ms; Proxy PID 720 793
exit **0**, no forced kill, 64.0 ms. Unit `--collect`ed; workload cgroup gone; empty
`hydra-lab.slice` stopped and removed.

## Production untouched

Counter-free before/after — **IDENTICAL** on every field: binaries `fdbbad92…` /
`0c82f9d1…`, PIDs **684 / 683**, `NRestarts=0`, 31 listeners, NAT rule-text
`156e8422…`, **0** Hydra rules.

## Retention

Fixture `/tmp/opencode/hydra-visible-traffic-em6g0cgw` retained **0700**, **225 MiB**
(well inside the 2 GiB guard), `core.db` and `jwt.pem` `0600`. All four r12 run roots
retained. Nothing deleted.

## Evidence

`/tmp/opencode/hydra-team1-r12-attempt4-evidence.tar` — SHA-256
**`652f457764c9f6ebee7e5f3a27afdf32dc01f63f0937396f92fc03e6d645eceb`**, 604 160 B,
9 files (all re-verified): gate report, parsed probe JSON, raw probe lines, phase
analysis, verify receipt, production before/after, shutdown, pins. No real credentials
(scan clean); synthetic trace and metadata only.

## What attempt 4 established

Established: **the receipt-chain fix works end to end** on a real kernel, and the r12
probe measured the writer-loop phase split: live ingest is **67.2 %** of writer busy
time overall. **[WITHDRAWN: "75.0 % during load / 58.7 % during drain" and "H-B
confirmed with actual data" — those windows and the two-limiter inference are
superseded; see the CORRECTION below.]**

Not established: any fix. Gate 3 remains **FAILED** at **39.058 s** vs the 15 s median.
M2–M7 stay blocked. The M1 remainder is unchanged: 5 compatibility, 6 regression, the
full 128-flow Gate 3 and release22 all still outstanding.

---

## CORRECTION — ATTEMPT 4 phase interpretation (independent review, 2026-12-03)

The measured numbers above are real and preserved. Several **interpretations** published
in the ATTEMPT 4 section are **WITHDRAWN** after the independent phase review
([r12 phase review](multi-backend-r12-phase-review.md)) recomputed the same raw probe
data (`/tmp/opencode/r12-a4-phase-repro.json`, derived only from `consumer-probe-raw.txt`).
The gate verdict is unchanged.

### Withdrawn vs corrected

| Published in ATTEMPT 4 (WITHDRAWN) | Corrected |
|---|---|
| "load (61 intervals, 100.05 s)" | The **first 61 intervals** (~100.06 s) span ~12 s warm-up + the 60.4 s load + ~29 s **after** the load. Not the load window. |
| "drain (18 intervals, 21.39 s)" | The **last** 21 s, not a clean drain window. |
| load live **75.0 %** / drain tx **58.7 %** | **Window artefacts — do not quote.** Recomputed by wall time below. |
| "a single per-event cost cannot produce both shapes" / two independent limiters | **Withdrawn.** One cost model reproduces both shares from the **arrival mix**; the limiter was not shown to change. |
| "92 of 129 commits are 128–512 ms and carry 128–512 events" | Two **marginal** histograms, never joined. Nothing measured which commits were both. |
| "1.72 ms/row" as a cost | A **mean** (total tx ÷ total rows), mixing fixed per-commit cost with per-row work. It cannot predict a 256-row commit. |
| "67.2 % of the 39 s is live" | Category error. **123.223 s is writer-loop busy time** (cumulative); **39.058 s is a per-request median**. Only *shares of writer time* are measured. |

### C1 — correct windows (wall-time recomputation)

The 123.223 s base and its shares are unchanged; only the **window labels** were wrong.

| window | wall | live | tx | recv_wait |
|---|---:|---:|---:|---:|
| warm-up 0–11 s | 12.43 s | 13.6 % | 1.5 % | **83.8 %** |
| load 11–71 s | 63.61 s | **87.9 %** | 10.6 % | 0.0 % |
| post-load 71–98 s | 22.74 s | 76.3 % | 21.2 % | 0.0 % |
| mixed 98–113 s | 15.46 s | 51.0 % | 45.1 % | 0.0 % |
| pure drain 113–121 s | 7.20 s | **0.0 %** | **92.6 %** | 0.0 % |

Direction survives — live dominates while the load runs, tx dominates once it stops — but
the 75.0 % / 36.4 % / 58.7 % figures must **not** be quoted as load-phase and drain-phase
shares.

### C2 — the limiter did not change (withdraw the H-B "two limiters" inference)

With live ≈ 5.47 ms/event and commit ≈ 202 ms, the observed shares follow the **work
mix**: during load both live and capture events arrive, so live takes the larger share;
after the load stops there are **no live events** in the pure-drain window (live 0.0 %)
and only the capture backlog remains, so tx takes 92.6 %. The same per-event cost
produces both. Correct statement: **the work mix changes; the limiter was not shown to
change.** The phases are also coupled by the **same single SQLite connection mutex**
(`db/mod.rs` one `Arc<Mutex<Connection>>`; both `live` and `tx` bracket `db.run`), so
their shares are not independent costs.

### C3 — 1.72 ms/row is a mean; TX is Core-side

1.72 ms/row = total tx time ÷ total rows. It mixes the fixed per-commit cost with
per-row work and **cannot** predict a 256-row commit; no per-row distribution or
per-service split was measured.

Source of the phases (verified against the archived source; no claim beyond it):

- `tx` brackets the **Core SQLite transaction plus the single connection mutex**:
  `repository.rs:1717` marks `Phase::Tx` immediately before `db.run`, and `db/mod.rs`
  holds one `Arc<Mutex<Connection>>` (`:14`), a 32-slot non-blocking semaphore (`:73`,
  `:84`) and `spawn_blocking` (`:87`).
- The **Proxy ACK** — which may itself write — sits inside the **ACK RPC** phase
  (`capture.rs:787` marks `Phase::AckRpc` before `ack.ack(..)`), **not** inside `tx`.
  Do not attribute Proxy ACK work to the Core TX phase.

### C4 — the two histograms are marginal and cannot be joined

`tx[ms]` has 50 in [128,256) + 42 in [256,512) = 92 of 129 commits. `commit_events` has
51 in [128,256) + 29 in [256,512). These are **separate marginals**; nothing measured
which commits were both. **24 commits carried 0–1 events** (lowest `commit_events`
bucket) and may be the fast ones. Report them as two distributions, never as a
correlation.

### New finding (stands) — two whole-live cycles of 6–7 s

Per-interval deltas isolate **two** cycles, each **100 % live, 0 % tx, 0 capture
commits**:

| cycle | t≈ | duration | live | tx |
|---|---:|---:|---:|---:|
| 1 | 69.9 s | **6.143 s** | 100 % | 0 |
| 2 | 76.0 s | **7.078 s** | 100 % | 0 |

`longest_cycle_us` 7 077 523 and `max_snapshot_gap_us` 7 077 570 are the same event. The
`live` histogram has **no** span ≥ 256 ms (every bucket from [256,512) up is zero), so
each long cycle is the **sum of many sub-256 ms live spans**, not one blocking call; the
cycle histogram agrees (2 cycles in [4,8) s). **There is no exact live-events-per-cycle
counter**, so no per-event figure is quoted for these cycles — sizing the win needs a
per-cycle event count.

### Counts — confirmed unchanged

`events_delivered` 30 337 = `live_events` 15 148 + `delivered_events_in_commits` 15 189;
`rows_accepted` 15 189 = `delivered_events_in_commits`; `tx_commits` 129 =
`chunk_commits`; `ack_calls` 129, `ack_failures` 0, `unfinished_cycles` 1,
`uncommitted_cycles` 106. `durable_delta` 15 158 is a sampler window delta, not
comparable with `rows_accepted`.

### Preserved (not withdrawn)

Gate 3 **FAILED**: median capture-publish **39.058 s** vs the 15 s bound (60 s ceiling
passed); `integrity_verified=1`; 7 848 requests, **0 errors**; 392 940 192 B. Production
counter-free before/after identical; source/artifact pins and the retained fixture
(0700, 225 MiB) unchanged. `residual_us=0`, `accounting_violations=0`, 80 snapshots,
`truncated=false`, 12/12 declared units.

### Next step (manager-selected)

A **bounded live SQL-batch hypothesis test**, not another measurement-only
instrumentation run. No Core TX per-row work is changed until the next data.
