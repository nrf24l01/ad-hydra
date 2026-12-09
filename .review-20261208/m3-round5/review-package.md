# Review package — M3 harness fix round 5

**Candidate:** `tests/operator/guard-mirror-saturation/` (40 files, 249 pure tests)
**State:** production paths implemented; pure-tested only; **NOT RUN**; new
unreviewed candidate; no self-approval.
**Responds to:** `.review-20261208/m3-round4/review.md` (`REQUEST_CHANGES`, 2
Critical + 5 Important, all four cases "no").

## 1. Reproduce

```sh
cd tests/operator/guard-mirror-saturation
./run_tests.sh            # Ran 249 tests ... OK
```

RED evidence:
* `fix-round5/logs/red-prefix-round5.log` — 9 interface errors + 11 behavioural
  failures (round-5 tests against the round-4 tree).
* `fix-round5/logs/red-mutation.log` — 10 failures + 6 errors (C-1/I-9/I-6/
  residual-pin/root-separator reverted).

## 2. Per-finding closure

| Finding | Closure |
| --- | --- |
| C-1 Core allowlist unset | `render_core_operations` + `--operations` in `_core_argv`; test asserts argv + the fake Core (parsing the real allowlist) refuses unlisted B with 400 `collector_not_approved` |
| C-2 snapshot-wide rejection | honest two-phase; phase 1 Core rejects B; phase 2 Core accepts B, Guard rejects snapshot wholesale, `a_applied_after_rejection: false`; gate renamed; `guard_rejects_b_only` removed |
| I-9 burst | `burst.seconds` = client outcome; `post_stop_seconds` separate; lower bounds on messages/bytes/seconds; client finishes before graceful stop |
| residual pin | `_active_policy_id` → None; overflow/collector gates NOT RUN on no pin |
| `_wait_applied` | requires `applied is True` + non-empty pin set, else `WaitNotApplied` (NOT RUN) |
| probe-refusal map | category-based; only measurement-ineligibility → NOT RUN, harness/probe-contract → FAIL |
| I-6 residue | literal/vacuous conjuncts removed; `_toggle_status` records real status |
| non-blocking | netns naming, route compare via 14-item snapshot, fixtures `self_reported`, acceptance root separator, re-pin delta |
| case-2 in-flight | overlap = alive at stop AND progress after stop; else FAIL/NOT RUN (no silent pass) |

## 3. Per-case completability on a real Team2 host

| Case | Completable today? | Remaining deterministic blocker |
| --- | --- | --- |
| saturation-baseline | **Likely**, given deployment prereqs | none in code; requires the frozen Guard/Core/probe-store absolute paths to exist on Team2 (else `host_frozen_pins` NOT RUN) |
| saturation-queue-full | **Likely**, pending a real run | in-flight overlap must be measured; on a very fast veth the client plan is bounded and pacing is required to keep it in flight — a no-overlap run is a hard stop, not a pass; needs real timing confirmation |
| saturation-collector-unavailable | **Likely** | none in code; depends on the Core treating a missing collector as a sink error (real behaviour, not yet observed) |
| saturation-limits-and-rejection | **Likely** | phase 2 depends on the running Core exposing the Guard rejection in `/mirroring/history`; if absent, phase 2 is NOT RUN (never a false pass) |

All four still require: the operator's restored route/host-exclusive UID, the
durable pinned probe store, and the frozen artifacts present on Team2.

## 4. Gate → producer → file → validator (all four cases)

| Case | Gate | Producer | File | Validator |
| --- | --- | --- | --- | --- |
| all | `*_preflight` | HostFacts | — | runner `_preflight_gates` |
| all | Core allowlist actual | `render_core_operations` | `core/operations.json` | Core rule (test fake parses it) |
| 1 baseline | probe_provenance / baseline_* | staged probe | `sample-*.json` | `approved_sample`/`baseline_eligibility` |
| 1 baseline | collector_handshake_metadata_only | collector stats | `collector/stats.json` | summary check |
| 2 queue-full | queue_at_record_bound etc. | window before release | `sample-*.json` | `overflow_proof` |
| 2 queue-full | core_stopped_during_traffic | client timeline | runtime timeline | overlap (alive+progress after stop) |
| 2 queue-full | burst_plan_fixed_before_test | client outcome | — | 25 s + nonzero volume |
| 3 collector-unavailable | collector_unavailable_observed | lstat + dir | — | derived booleans |
| 3 collector-unavailable | last_error/drop | probe samples | `sample-*.json` | `collector_error_evidence` |
| 4 limits | phase1_core_rejects_b | Core toggle | raw/source-evidence | 400 + real code |
| 4 limits | b_collector_never_applied_or_contacted | Core accept + Guard history | raw/source-evidence | desired>applied, snapshot-wide reject |
| all | cleanup_verified | stop/remove | cleanup record | `verify_cleanup` |
| all | host_attested_after_cleanup | 14-item snapshot | `raw/host-*` | `host_capture_gate` |
| all | evidence_export_private_metadata_only | captured audit raw | `artifacts/export-*.json` | `export_readonly_rows` |
| all | run_record_written | `finalize_run` | `run.json` 0600 | `m3_acceptance.evaluate` |

## 5. Honest limits

* Not executed on a real system; route down; no connectivity check.
* `guard_connections_to_b` unobservable (`None`).
* Phase-2 Guard rejection depends on the Core recording it in history; if not
  observable, that phase is NOT RUN.
* `uid_probe.py` is under concurrent external edit; the pin was taken on stable
  bytes with the delta documented, but it can drift again after delivery.

## 6. Disposition

Independent parent re-review of this exact candidate. No runtime/saturation/
full-mirror/release PASS is claimed.