# Fix round 11 — Team1 SAT-1 run-2 blocker D5

**Status: D5 fixed in all three parts plus the aborted-postflight semantics.
SAT-1 runtime is NOT approved and was NOT run by this round.** No saturation,
loss, monotonicity or resource PASS is claimed. Run 2's `9 PASS / 1 FAIL /
22 NOT RUN` is preserved as produced; the 143-byte-style overshoot observation
(here +158 B: 8,388,766 vs 8,388,608) is recorded, not "fixed", and no threshold
moved.

- **Repository:** `/home/Technik12345/vscodeprojects/ad-hydra`
- **HEAD:** `11cb3d64fa8eade6c948bd65c7c8fa823bee491a` (unchanged)
- **Input evidence:** `/tmp/opencode/team1-sat1-run2-20261208-b2d6dedc/`
- **Scope:** only `tests/operator/guard-resilience/` + this package. **0 tracked
  modifications** attributable to this task. No build, Git write, VM/SSH/network/
  socket/BPF/Hydra/capture/netns/cgroup/mount operation, no connectivity check.
  Pure offline tests with mocked effects.
- **Changed:** `saturation_lib.sh`, `driver.sh`, `test_shell.sh`,
  `test_producer_integration.sh`, `README.md`.
- **Unchanged (byte-identical):** `verify_saturation.py`, `saturate.py`,
  `kernel_counters.py`, `guard_pair.py`, `resource_lib.sh`,
  `evidence/host-snapshot.sh`, `test_saturation.py`, `test_guard_pair.py`,
  `test_selftest.py`, `selftest/run_selftest.py`, `test_host_snapshot.sh`.
  So the `complete_window`-only spool bound gate, the strict
  `http://127.0.0.1:<owned port>` + `/api/v1/` base, the durable pins
  (`9178105a`/1767072, `fd217881`/4226, `e73ff881`/15725, `1142a1f4`, `813db99a`,
  `c23a72a2`) and the `f8169a`/`ed9a` superseded refusals are untouched.

---

## 1. Run 2's good results (confirmed, not changed)

Preflight 5/5; `netns_dir_cleanup` and `owned_resources_released` now PASS (the
round-9 D2 fix proven on the host that failed run 1); probe staged 0700 with an
honest exit status; sampler started before the burst with a complete window
(51 ms lead, 1 pre-burst sample, ended after burst end); spool 6,366 B →
8,388,766 B; T0 and T1 probe JSON with complete, untruncated loss maps
(`admission_quota_full` 14572, `kernel_preview_truncated` 30004,
`kernel_scope_miss` 53, `kernel_unsupported_shape` 20; `loss_truncated` false;
`loss_omitted_count` 0). **None of this was touched.**

## 2. D5.1 — the readiness signal, and its source evidence

`lifecycle_start_core` → `lifecycle_wait_api_ready` waits only for the API port
to listen (`ss -H -ltn`). Reading `apps/hydra-core/src/app.rs` in order:

| Line | What happens |
|---|---|
| `:235` | `control.seed_snapshot(snapshot)` — startup seeding |
| `:247` | `tokio::net::TcpListener::bind(listen)` — **the port `ss` sees** |
| `:268` | `proxy::spawn_capture_consumer` — background writer starts |
| `:285` | `guard_client::spawn_capture_consumer` |
| **`:304`** | **`tracing::info!(%listen, "core management API ready")`** |
| `:317` | `diagnostics.resume_favorites` — periodic writer starts |
| `:353` | `axum_server::from_tcp(listener)` — server actually serves |

The port is bound at `:247`, i.e. **before** the `:304` startup-complete log, so
port-listening alone can return while Core has not finished starting. The `:304`
line is emitted after `Database::open` (all migrations), every module open,
`seed_snapshot` and the background-task spawns, so it is the genuine
"Core finished starting" signal.

**Chosen signal:** the `core management API ready` log line
(`SAT_CORE_READY_MARKER`), waited for with a bounded 20 s poll
(`sat_wait_core_startup_complete`), which also fails fast if the Core process
exits.

**Why not an endpoint:** there is no unauthenticated readiness endpoint.
`/api/v1/system/proxy` (`api/mod.rs:187`) and `/api/v1/system/guard` (`:258`)
both require `Authorization: Bearer`, and no user exists before this bootstrap,
so no endpoint can be the pre-bootstrap signal.

**Why not "acquire the DB write lock":** the only true quiescence check is
acquiring the SQLite write lock, but after `:304` the capture consumer is draining
the spool and `resume_favorites` writes every 2 s, so quiescence is not a stable
state. Rather than invent a quiescence gate, quiescence is demanded exactly where
it is needed — by the bounded write-lock retry in D5.2. Stated plainly: the
readiness signal is the startup-complete log, and lock acquisition is the
bootstrap's own bounded retry condition.

The existing child-identity (`lifecycle_wait_own_child`) and lab-uid
(`/proc/<pid>/status` Uid) checks are kept unchanged.

## 3. D5.2 — bounded bootstrap retry

`saturation_lib.sh`:

- `sat_bootstrap_attempts` → **5**
- `sat_bootstrap_backoff_seconds` → **1, 2, 4, 8, 16 s** (bounded total ≤ 31 s)
- `sat_is_busy_error` → `busy` only for `database is locked`,
  `database table is locked`, `SQLITE_BUSY`, `Error code 5`
- `sat_bootstrap_user` retries **only** on `busy`, up to the bound, then fails
  closed with `BOOTSTRAP_ERROR` = the real last log line
  (e.g. `Error code 5: database is locked`)

No unbounded retry. A non-busy error is never retried (proved by mutation M3 and
by the `ATTEMPTS=1` test). Core's `busy_timeout(3 s)`, WAL mode and the
`create user` path are untouched — **no** direct SQL, **no** pre-created user.
The first attempt keeps the established `logs/bootstrap-user.log` path; retries
write `logs/bootstrap-user-attempt-N.log`, so the real error for every attempt is
preserved as evidence. The lab password is cleared on failure (tested).

## 4. D5.3 — correct attribution

Core start and user bootstrap are now separate:

- `core_start` — `sat_start_core` (identity + uid + startup-complete). Its FAIL
  reason is precise: `Core process did not start` when no process exists, or
  `Core process is running (pid N) but never logged startup-complete on the lab
  port` when the process is up but not ready. It never claims "did not start"
  when Core is running.
- `bootstrap_user` — `sat_bootstrap_lab_user` records
  `lab admin user was not created: <real error> (Core is running)` under the
  `bootstrap_user` diagnostic.

`SAT_ABORT_STAGE` records which stage aborted, and the saturation NOT RUN reason
in `status.tsv` names it:

```
case aborted before finalize (stage: bootstrap_user); the producer recorded no result for this gate
```

so a Core-start failure and a bootstrap failure are separable in `status.tsv`
(tested: the two stages produce different reasons) as well as in the report.

## 5. D5.4 — aborted-before-finalize postflight semantics

**Decision: NOT RUN, not FAIL, when the case aborted before finalize; still FAIL
when a completed run has no identity.**

`executed-identity.json` is only written after Core is up and the admin user
exists. A case that aborts earlier never wrote it, so `FAIL` would be a false
claim about the run's artifacts. The verdict helper now takes
`reached_finalize` and `abort_stage`:

```
NOT RUN case aborted before finalize (stage: bootstrap_user); executed identity was never written
FAIL    executed identity artifact is missing: <path>          # completed run
```

`SAT_CASE_REACHED_FINALIZE` is set to 1 only after the whole case body completes,
so the strict behaviour is kept for every completed run. The helper's default
(`reached_finalize=1`) keeps all other callers strict.

## 6. RED-before-GREEN (actual)

Run against the round-10 tree. Classified:

| Area | RED evidence | Class |
|---|---|---|
| readiness marker/completeness/wait | 4 FAIL (`sat_core_startup_marker`/`_complete`/`_wait_...` absent) | interface-missing |
| busy classification | 5 FAIL (`sat_is_busy_error` absent) | interface-missing |
| retry bound | 1 FAIL (`sat_bootstrap_attempts` absent) | interface-missing |
| error line | 1 FAIL (`sat_bootstrap_error_line` absent) | interface-missing |
| attribution | 2 FAIL (`sat_start_attribution` absent) | interface-missing |
| postflight NOT RUN | 1 FAIL (verdict still returns FAIL) | behavioural |
| live readiness wait | 1 FAIL (READY_FAIL) | interface-missing |
| retry-then-succeed / bounded / not-retried / password | 4 FAIL | interface-missing |
| abort→NOT RUN, completed→FAIL | 2 FAIL | behavioural |

RED totals: `test_shell.sh` **13 FAIL**, `test_producer_integration.sh` **6 FAIL**.
Logs: `logs/red-*.log`.

## 7. GREEN (actual)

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

All `EXIT=0`; `test_shell.sh` and `test_producer_integration.sh` stderr 0 bytes.
`py_compile` and `bash -n` clean. `--dry-run` rc 0; `kernel_ring`/`resource` rc 3;
no-confirm rc 2. `MIN_CHECKS` raised 43 → 50 so a skipped block still fails.

## 8. Mutation evidence (`logs/mutation-evidence.log`) — 10/10

Each mutation runs on a private `/tmp` copy, never the working tree.

```
MUTATION-PASS  M1 readiness rejects a pre-ready core.log (port-listening alone is insufficient)
MUTATION-PASS  M2 an unbounded readiness wait is caught (no unbounded wait ships)
MUTATION-PASS  M3 busy classification is real (a non-busy error is not retried)
MUTATION-PASS  M4 an unbounded bootstrap retry is caught
MUTATION-PASS  M5 a transient busy bootstrap really is retried
MUTATION-PASS  M6 a bootstrap failure is never attributed to core_start
MUTATION-PASS  M7 an aborted-before-finalize case is NOT RUN, not FAIL
MUTATION-PASS  M8 a completed run missing its identity is still a FAIL
MUTATION-PASS  M9 the two abort stages are separable in the status.tsv reason
MUTATION-PASS  M10 the real readiness wait really observes the startup-complete line
```

## 9. What run 3 would evaluate (not pre-claimed)

Run 2 aborted at `bootstrap_user`, so the 21 saturation gates were NOT RUN. With
D5 fixed the case proceeds past bootstrap, writes `executed-identity.json`, and
records:

- **5 preflight** — re-evaluated.
- **21 saturation gates**, incl. `sat_spool_bytes_bounded` (still requires
  `complete_window`), `sat_loss_counters_monotonic` (now with T2 available),
  `sat_loss_reported`, `sat_recovery_capture`, `sat_out_of_scope_untouched`,
  `sat_no_forward_loss_in_observe`.
- **5 postflight**, incl. `artifacts_unchanged_after` (now accurate for both
  aborted and completed runs).
- `host_attestation_operator` remains **NOT RUN** until an independent external
  operator attestation exists, so the driver still exits **3**, not 0, unless
  that attestation is produced.

**No gate is pre-declared PASS.** The spool-peak observation (+158 B over the
configured quota) must be recorded exactly as measured; the quota threshold was
not moved.

## 10. Remaining limitations

- SAT-1 runtime still needs an independent review of this round and an authorized
  Team1 route, then a rerun. Not this task.
- The readiness marker is a log string; if Core's message ever changes, the wait
  fails closed (a rerun would report `core_start` FAIL with the precise reason),
  never silently proceeds.
- The retry bound (5 attempts / ≤31 s) is a harness bound, not a Core change; a
  pathological lock hold longer than that still fails closed with the real error.
- No self-approval: **READY FOR INDEPENDENT REVIEW**, not accepted.
