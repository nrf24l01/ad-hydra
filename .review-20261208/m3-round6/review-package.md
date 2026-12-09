# Review package — M3 harness fix round 6

**Candidate:** `tests/operator/guard-mirror-saturation/` (41 files, 263 pure tests)
**State:** revision semantics aligned to the proven M1 harness; pure-tested only;
**NOT RUN**; new unreviewed candidate; no self-approval.
**Responds to:** `.review-20261208/m3-round5/review.md` (`REQUEST_CHANGES`, 3
Critical + 5 Important, all four cases "no").

## 1. Reproduce

```sh
cd tests/operator/guard-mirror-saturation
./run_tests.sh            # Ran 263 tests ... OK
```

RED evidence:
* `fix-round6/logs/red-prefix-round6.log` — 2 interface errors + 10 behavioural
  failures (round-6 tests against the round-5 tree).
* `fix-round6/logs/red-mutation.log` — each fix reverted independently:
  C-A 7 fail, C-B 7 fail, C-C 1 fail, I-A 1 fail, I-F 1 fail.

## 2. Per-finding closure (with the M1 code mirrored)

| Finding | Closure | M1 reference |
| --- | --- | --- |
| C-A per-policy toggle token | `_policy_desired_revision` reads the policy row; fake Core enforces CAS (409) | `driver.sh:656-666` |
| C-B per-policy applied pins | `_refresh_pins` selects `applied == desired` per policy; global applied kept for `--expect-applied-revision`; fake exposes per-policy ≠ global | `verify_mirror.py:499-527` |
| C-C phase-1 before/after toggle | snapshot before the B toggle; `desired/applied_unchanged_by_toggle`; no global desired==applied | M1 global/policy separation |
| I-A real in-flight overlap | client `--interval-ms` pacing (20 ms); overlap = alive at stop AND progress after stop; dead scope clause removed | — |
| I-B no vacuous counters | nested phase-1 self-comparison removed | — |
| I-C applied wording | note says "did not advance", not "A unapplied" | — |
| I-D path bounds | `validate_derived_path_lengths` (100 / 108 bytes) at `prepare_lab` | `mirroring.rs:75` |
| I-E evidence honesty | §7 of the fix-report + manifest `evidence_presence` | — |
| I-F stale names / literal | gate names match `m3_host`; `"collector-A"` fallback removed | — |

## 3. The new fakes model the real product rules

The earlier fakes returned 200 for any toggle and made per-policy applied equal
the global applied — which hid C-A and C-B across four rounds. The fake Core now:

* enforces the toggle CAS against the **per-policy** `desired_revision` (409);
* exposes per-policy `applied_revision` distinct from the global applied;
* bumps global desired on destination/policy creates (reconcile lag);
* enforces the operator allowlist (400 `collector_not_approved`).

These classes of bug cannot hide behind a permissive fake again.

## 4. Gate → producer → file → validator (all four cases)

| Case | Gate | Producer | File | Validator |
| --- | --- | --- | --- | --- |
| all | `*_preflight` | HostFacts | — | `_preflight_gates` |
| all | toggle token = per-policy desired | `/mirroring/status` policy row | — | fake CAS + real Core CAS |
| all | pins from per-policy applied | `/mirroring/status` | — | `_refresh_pins` / `_wait_applied` |
| 1 baseline | probe_provenance / baseline_* | staged probe | `sample-*.json` | `approved_sample`/`baseline_eligibility` |
| 2 queue-full | queue_at_record_bound etc. | window before release | `sample-*.json` | `overflow_proof` |
| 2 queue-full | core_stopped_during_traffic | paced client timeline | runtime timeline | overlap (alive+progress) |
| 2 queue-full | burst_plan_fixed_before_test | client outcome | — | 25 s + nonzero volume |
| 3 collector-unavailable | collector_unavailable_observed | lstat + dir | — | derived booleans |
| 4 limits | phase1_core_rejects_b | before/after toggle | raw/source-evidence | 400 + real code + no revision advance |
| 4 limits | b_collector_never_applied_or_contacted | Core accept + Guard history | raw/source-evidence | desired>applied, snapshot-wide reject |
| all | cleanup_verified | stop/remove | cleanup record | `verify_cleanup` |
| all | host_attested_after_cleanup | 14-item snapshot | `raw/host-*` | `host_capture_gate` |
| all | evidence_export_private_metadata_only | captured audit raw | `artifacts/export-*.json` | `export_readonly_rows` |
| all | run_record_written | `finalize_run` | `run.json` 0600 | `m3_acceptance.evaluate` |

## 5. Honest limits

* Not executed on a real system; route down; no connectivity check.
* `uid_probe.py` is being edited by another workstream (UID round 8); the pin was
  **not** re-pinned and is a genuine portability defect the parent must settle.
* Phase-2 Guard rejection depends on the 2 s reconcile landing in history; if not
  observable that phase is NOT RUN.
* The frozen Core's exact `/mirroring/status` shape must be settled by a real run;
  the harness is aligned to the reviewed source contract either way.

## 6. Disposition

Independent parent re-review of this exact candidate. No runtime/saturation/
full-mirror/release PASS is claimed.