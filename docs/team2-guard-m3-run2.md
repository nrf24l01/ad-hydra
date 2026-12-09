# Team2 M3 Guard mirror saturation run 2 — BLOCKED: the production entrypoint cannot start a case

**Date:** 2026-12-09
**Host:** Team2 `10.58.57.3` (team-2), root, kernel `6.8.0-149-generic`, glibc `2.39`.
**Harness:** `tests/operator/guard-mirror-saturation/` (round-7 reviewed revision).
**Authority:** `.review-20261208/m3-round7/review.md` — `APPROVE_FOR_BOUNDED_TEAM2_M3_RUN`.
**Evidence:** `/tmp/opencode/team2-m3-run2-20261209-m3r2k9x/` (372 K, 64 files, secrets scan CLEAN).
**Result:** **BLOCKED. 0 of 4 cases measured, 0 probe samples, 0 mirror counters.** No PASS and no
product failure: the run aborts at the first host fact, before any `host_*` gate row exists.

## 1. What stopped it (measured, not inferred)

* **D1 (decisive) — `production_deps` has no production `runner`/`spawn`.**
  `m3_runtime.py:1812-1819` uses `seams["runner"]`/`seams["spawn"]` with no fallback while every
  other seam has a real default; `m3_main.py:156-158` builds the production deps without seams.
  `--execute` therefore raises `KeyError: 'runner'` on the first `docker ps -q`:
  `case_exception` NOT RUN, `lab_started:false`, no `run.json` (`evidence_root_missing`). The top
  verdict `FAIL` is the sanitize-of-a-missing-evidence-root cascade, not a mirror result.
* **D2 — preflight reads `/sys/fs/cgroup/{memory,swap,cpu}.max` at the hierarchy root**, where
  cgroup v2 exposes no limit files (`m3_host.py:18,120-122`). Measured: `null`/`null`/`null` at the
  root → three NOT RUN gates. In a bounded cgroup namespace the same reads return
  `2147483648`/`0`/`200000 100000` → PASS.
* **D3 — `m3_labnet._create_scope` creates the lab cgroup under the harness's own cgroup**
  (`m3_labnet.py:90-100,165-179`). That parent holds the process, so the kernel no-internal-process
  rule forbids enabling controllers and the child has no `memory.max`; the write fails
  (`PermissionError`) from the SSH session scope, from a delegated `systemd-run --scope`, and from a
  bounded cgroup namespace. It succeeds only when the process is moved to the hierarchy root — the
  one context where **D2** cannot pass. **D2 and D3 are mutually incompatible as written.**
* **D4 — host precondition `host_no_docker_conflict`.** Team2 runs a standing CTF lab (8 containers,
  up 4 days, `/srv/ctf-services/*`); `docker ps -q` is non-empty → NOT RUN. Not stopped: it is
  another standing lab and `containers.txt` is part of the host attestation.

Decision needed (parent): fix D1 and re-design D2/D3 together (preflight must read the scope the run
is actually bounded by, and the lab scope must be created under a controller-enabled parent), and
settle D4 (authorise quiescing the CTF lab for the window, or amend the reviewed gate to test an
actual conflict). No harness file, pin or flag was changed here.

## 2. Per-case result

| # | Case | Status | Counters |
|---|---|---|---|
| 1 | `saturation-baseline` | NOT MEASURED (`case_exception` KeyError `runner`) | none |
| 2 | `saturation-queue-full` | NOT ATTEMPTED | none |
| 3 | `saturation-collector-unavailable` | NOT ATTEMPTED | none |
| 4 | `saturation-limits-and-rejection` | NOT ATTEMPTED; the reviewed NOT-RUN expectation (exact policy-set pin after phase-1 quiescence) was **not exercised** | none |

## 3. Verified ready

Probe `b70905c3…` (1 851 600 B, 0755), Guard `6f835ffa…` (6 075 760), Core `89f41a8c…`
(23 741 976), object `013e95e4…` (182 368), config `705c8eda…` (4 498) all exact locally and on
Team2; reuse closure `ok:True` (volatile `uid_probe.py` drift advisory); `host-snapshot.sh`
`a41300aa…` matches the 2026-12-09 re-pin; `verify_production_inputs()` clean; stage 56/56 identical
(tar `3c75ef4c…`); harness suite **300 tests OK**.

## 4. Host, acceptance, cleanup

* Real raw host before/after with the pinned producer: 14 entries, 12 content files verified, compare
  **all true** (rc 0) — the host is unchanged; no lab was created.
* `--accept` on the absent evidence root: `NOT RUN (exit 3)`, `run_record: NOT RUN`.
* Team2 left clean: no `/root/m3r2-*`, no lab/evidence root, no netns, no `hydra-m3-*` cgroup, no
  Hydra/probe process, docker still 8 containers, routes unchanged. `/var/tmp/hydra-pinned-20261208`
  copy removed. Credential deleted and confirmed. Local scratch 63 M removed; package 372 K kept;
  local pinned store 36 M untouched.

## 5. Non-claims

No counter, queue-bound, drop, saturation, mirroring, capability or release claim. No case is PASS.
`docs/DELIVERY_STATUS.md` untouched.
