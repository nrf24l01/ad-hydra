# Fix round 11 — review package (run-2 blocker D5)

Reviewer index for `fix-report.md`. **READY FOR INDEPENDENT REVIEW, not accepted.
No self-approval. SAT-1 runtime NOT approved / NOT run.**

## Base / workspace

- Repository: `/home/Technik12345/vscodeprojects/ad-hydra`
- HEAD: `11cb3d64fa8eade6c948bd65c7c8fa823bee491a` (unchanged)
- Input evidence: `/tmp/opencode/team1-sat1-run2-20261208-b2d6dedc/`
- Scope: `tests/operator/guard-resilience/` + this package. 0 tracked
  modifications attributable to this task. No build/Git write/VM/SSH/network/
  socket/BPF/Hydra/capture/netns/cgroup/mount, no connectivity check.
- Changed: `saturation_lib.sh`, `driver.sh`, `test_shell.sh`,
  `test_producer_integration.sh`, `README.md`.
- Unchanged (byte-identical): `verify_saturation.py`, `saturate.py`,
  `kernel_counters.py`, `guard_pair.py`, `resource_lib.sh`,
  `evidence/host-snapshot.sh`, `test_saturation.py`, `test_guard_pair.py`,
  `test_selftest.py`, `selftest/run_selftest.py`, `test_host_snapshot.sh`.

## The three parts + postflight

| Part | Change | Evidence |
|---|---|---|
| **1 Readiness** | `sat_start_core` also waits (bounded 20 s) for the source-verified `core management API ready` marker (`app.rs:304`), which is emitted *after* the port binds (`:247`), migrations, module opens, `seed_snapshot` and task spawns. No unauthenticated endpoint exists (`/api/v1/system/proxy`, `/api/v1/system/guard` both require Bearer). DB-lock quiescence is deliberately not the gate (post-`:304` the capture consumer and `resume_favorites` write); it is the bootstrap's retry condition instead. Child-identity + uid checks kept. | `app.rs` line table in `fix-report.md` §2; tests for marker/completeness/bounded wait |
| **2 Bounded retry** | 5 attempts, backoff 1/2/4/8/16 s (≤31 s), retry only on `busy`, fail closed with the real error line. Core busy_timeout/WAL/create-user path untouched; no direct SQL; no pre-created user. | retry-then-succeed (3 attempts), permanently-busy (exactly 5), non-busy (1), password cleared |
| **3 Attribution** | `core_start` and `bootstrap_user` are separate diagnostics; `core_start` reason distinguishes "process did not start" from "running but never startup-complete"; `SAT_ABORT_STAGE` names the stage in the `status.tsv` NOT RUN reason. | attribution tests; two-stage reason separation |
| **4 Postflight** | `artifacts_unchanged_after` = **NOT RUN** when aborted before finalize (stage named), **FAIL** when a completed run lost its identity. | `SAT_CASE_REACHED_FINALIZE` only set at case end |

## Readiness signal — one-line answer

**The `core management API ready` log line (`app.rs:304`), polled with a bounded
20 s wait.** Not port-listening (too early, `:247`); not an endpoint (all
require a Bearer token that cannot exist before bootstrap); not DB-lock
quiescence (not stable after `:304` — it is instead the bootstrap retry
condition).

## Retry bounds

`attempts = 5`, `backoff = 1, 2, 4, 8, 16 s` (total ≤ 31 s), retry **only** on
`database is locked` / `database table is locked` / `SQLITE_BUSY` / `Error code 5`.

## Counts

| Suite | Round 10 | Round 11 |
|---|---|---|
| `test_saturation.py` | 359 | 359 |
| `test_guard_pair.py` | 49 | 49 |
| `test_selftest.py` | 20 | 20 |
| `selftest/run_selftest.py` | 8 | 8 |
| `test_shell.sh` | 126 | **153** |
| `test_host_snapshot.sh` | 30 | 30 |
| `test_producer_integration.sh` | 43 | **50** |
| **TOTAL** | **635** | **669** |

RED before GREEN: `test_shell.sh` 13 FAIL, `test_producer_integration.sh` 6 FAIL.

## Mutation evidence — `logs/mutation-evidence.log` (10/10)

```
M1  readiness rejects a pre-ready core.log (port-listening alone is insufficient)
M2  an unbounded readiness wait is caught
M3  busy classification is real (a non-busy error is not retried)
M4  an unbounded bootstrap retry is caught
M5  a transient busy bootstrap really is retried
M6  a bootstrap failure is never attributed to core_start
M7  an aborted-before-finalize case is NOT RUN, not FAIL
M8  a completed run missing its identity is still a FAIL
M9  the two abort stages are separable in the status.tsv reason
M10 the real readiness wait really observes the startup-complete line
```

Reproduce from the repo root:
`bash mutation/run-mutations.sh tests/operator/guard-resilience "$PWD"`.

## Reviewer checklist

1. Confirm HEAD unchanged and 0 tracked modifications attributable.
2. Confirm `verify_saturation.py` is byte-identical (gate contract untouched).
3. Confirm the readiness marker and its `app.rs` ordering claim.
4. Confirm the retry is bounded, busy-only, and fail-closed with the real text.
5. Confirm `core_start` and `bootstrap_user` are separable in both diagnostics
   and `status.tsv`.
6. Confirm NOT RUN only for aborted-before-finalize and FAIL for completed runs.
7. Re-run the mutation script: expect 10/10.
8. Note `host_attestation_operator` stays NOT RUN → driver exits 3, not 0.

## Package contents

```
fix-report.md  fix-review-package.md  prepost.diff
diffs/  pre/  post/  full-source/  logs/  mutation/run-mutations.sh
```
