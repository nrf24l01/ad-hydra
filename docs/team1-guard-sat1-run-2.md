# Team1 Guard SAT-1 run 2 — BLOCKED at admin-user bootstrap (2026-12-08)

**Status:** **EXECUTED, BLOCKED, INCONCLUSIVE.** Round-9's four fixes all worked
as reviewed, and the approved status probe produced SAT-1's **first real T0 and
T1 measurements**. The run then failed at a **new** blocker: the admin-user
bootstrap collides with the live Core's startup write and returns
`database is locked`. No saturation gate was evaluated; acceptance is `ok:false`,
`inconclusive:true`, exit **1**. Not a PASS, not a release approval.

- **Authority:** `.review-20261208/sat1-round9/review.md`
  `APPROVE_FOR_TEAM1_SAT1_RERUN` (harness only). Round 10 changed only
  `test_producer_integration.sh`; every harness behaviour file was re-verified
  byte-identical to the reviewed round-9 state before staging.
- **Harness:** `driver.sh` `5582f42d…`, `saturation_lib.sh` `7a52196e…`,
  `verify_saturation.py` `6093ebba…`, `test_shell.sh` `0a635cbd…`,
  `test_host_snapshot.sh` `e4deaed3…`, `README.md` `57e7dea1…` (= round-9
  full-source); `test_producer_integration.sh` `720ca19f…` (round 10, 43 checks).
- **Repo HEAD:** `11cb3d64fa8eade6c948bd65c7c8fa823bee491a`.
- **Token:** `b2d6dedc`; lab `hydra-guard-resilience-20261208T210000Z-b2d6dedc`.
- **Evidence:** `/tmp/opencode/team1-sat1-run2-20261208-b2d6dedc/`.

## 1. Inputs verified

Six pinned inputs and all five product artifacts matched on the build host and
again on the staged Team1 bytes (Guard `6f835ffa…`, Core `89f41a8c…`, object
`013e95e4…` = embedded object, load-only probe v4 `6c1d94da…`, config
`705c8eda…`; probe `9178105a…`, handoff `fd217881…`, identity record
`e73ff881…`, reviews `1142a1f4…`/`813db99a…`/`c23a72a2…`). No substitution; the
probe was staged **0700** (run 1's 0400 staging error corrected).

## 2. Round-9 fixes confirmed working

- **D1:** lab layout is exact 0700 — `core/`, `run/`, `guard/`, `artifacts/` all
  `700 root:root`. Core no longer rejects the DB parent.
- **D2:** `netns_dir_cleanup` **PASS** ("owned /run/netns mount removed;
  directory leave") and `owned_resources_released` **PASS** on the same
  absent-baseline host that failed in run 1.
- **D3:** the staged probe was executable and **both probe points ran**; no
  misleading `exit 0`.
- **D4:** `artifacts_unchanged_after` FAILs with the honest reason
  "executed identity artifact is missing: <path>".

## 3. What was measured

Preflight **5/5 PASS** under `MemoryMax=2G / MemorySwapMax=0 / CPUQuota=200%`;
Guard `guard_ingress`+`guard_egress` attached (pid 3530706); pre-burst fixture
`ok:true` (six gates); peak sampler started **before** the burst
(`started_at=1796762787.9324`, `burst_start=1796762787.9835`, 1 pre-burst sample,
260 post-burst, max gap 0.251 s, ended after burst end); burst 30,000 UDP × 512 B
= 15,360,000 B at 750 pps for 40.0 s with **identical** sender/sink digests
(`0454243a…`); spool baseline 6,366 B → peak **8,388,766 B** over the 8,388,608 B
quota; T1 spool `durable_seq=15446`, `acked_floor=0`, holes complete.

**Probe measurements (real):** T0 `durable_seq 0`, `dropped_events 0`,
`loss {kernel_unsupported_shape: 2}`; T1 `durable_seq 15446`, `acked_floor 0`,
`spool_bytes 8,388,387`, `dropped_events 14,572`,
`loss {admission_quota_full: 14572, kernel_preview_truncated: 30004,
kernel_scope_miss: 53, kernel_unsupported_shape: 20}`, `loss_truncated false`,
`loss_omitted_count 0`, `instance_match`/`epoch_match` true. The loss map is
complete; every code is preserved with its count and **none is zeroed**.

## 4. Failure and gate results

Core **did** start (`core management API ready` on 127.0.0.1:31029; DB 7,286,784 B,
WAL, migrations 34). `bootstrap-user.log` then reports **`Error code 5: database
is locked`**, and the lab DB has `users = 0`. The CLI `create user` re-opens the
DB and runs migrations in a write transaction while live Core is seeding startup
state; `busy_timeout` 3 s expires. The harness then records the misleading
`core_start FAIL (Core did not start)` and returns before any saturation gate.

`status.tsv`: **9 PASS / 1 FAIL / 22 NOT RUN**.

- PASS: 5 preflight + `no_bpf_pin_created` + `no_stale_lab_mount` +
  `netns_dir_cleanup` + `owned_resources_released`.
- FAIL: `artifacts_unchanged_after` (missing executed identity).
- NOT RUN: all 21 saturation gates and `host_attestation_operator`.
  `sat_spool_bytes_bounded` NOT RUN (no complete-window gate evaluation);
  `sat_loss_counters_monotonic` NOT RUN (T0+T1 measured, T2 absent);
  `sat_loss_reported` NOT RUN (needs the T2 probe).

`finalize` exit **2**; `acceptance` exit **1** (`ok:false`, `inconclusive:true`).
The failed report is preserved as produced.

## 5. Real harness defect (report, not fixed inline)

**D5 — blocking.** `sat_bootstrap_user` runs the `create user` CLI immediately
after Core API-ready with **no wait for Core's startup writes to settle and no
bounded retry on `SQLITE_BUSY`**. The CLI re-opens the DB and runs migrations in a
write transaction, colliding with live Core's startup snapshot write
(`app.rs:96-104`, `db/mod.rs:28-60`). The failure is mislabelled
`core_start FAIL (Core did not start)` although Core started and served its API.
Newly exposed by the D1 fix (run 1 never reached this path).

Non-blocking observation: T1 reports `degraded: true` with
`kernel_preview_truncated` 30,004 and `kernel_scope_miss` 53. `_guard_ready` only
inspects attachment evidence, so they do not block that gate, but they are real
measured facts and must not be silently dropped later.

## 6. Host hygiene

Before/after host snapshots are identical (`state_sha256=c7c5decc…9fd9`,
`state_complete=1`, no unavailable items), taken outside the lab after owned
teardown. After teardown: no Guard/fixture/probe processes, no netns, `/run/netns`
absent, 0 BPF pins, no resilience cgroup, lab/stage/driver/scope removed.
Production `hydra-core` pid 684 untouched; prior historical labs untouched.
Secrets scan: 72 files, **0 hits**.

## 7. Saturation verdict

**INCONCLUSIVE / NOT RUN.** Pressure was physically observed and the probe
measured real counters, but no mandatory saturation gate was evaluated. No load
increase, no threshold movement, no retry.

## 8. Next exact action

Reviewed harness fix for D5: wait for Core DB readiness (bounded) and retry the
bootstrap on `SQLITE_BUSY` within a fixed budget, or bootstrap against a
quiescent DB before Core's serving loop writes — plus a unit/shell test for the
busy path and an honest diagnostic distinct from "Core did not start". Then
re-run **preflight → sampler-before-burst burst → T0/T1/T2 probe → pressure →
recovery → postflight → acceptance** on Team1. `host_attestation_operator` stays
NOT RUN, so the driver will exit 3 on an otherwise green run.