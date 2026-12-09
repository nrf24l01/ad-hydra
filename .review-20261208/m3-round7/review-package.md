# Review package — M3 harness fix round 7

**Candidate:** `tests/operator/guard-mirror-saturation/` (42 files, 280 pure
tests). **State:** round-6 findings closed in code + tests; pure-tested only;
**NOT RUN on any real host**; new unreviewed candidate; **no self-approval**.
**Responds to:** `.review-20261208/m3-round6/review.md` (`REQUEST_CHANGES`;
C-1, C-2 critical; I-1…I-6 important; deployment blocker; fake-fidelity
follow-ups).

## 1. Reproduce

```sh
cd tests/operator/guard-mirror-saturation
./run_tests.sh            # Ran 280 tests ... OK
```

RED evidence (external to the repo, under
`/tmp/opencode/guard-mirror-saturation-harness-20261206/fix-round7/logs/`):

| Log | What it shows |
| --- | --- |
| `round7-green-final.log` | 280 tests, OK |
| `red-prefix-round7.log` | 17 round-7 tests against the **round-6 production modules**: 5 interface-missing (KeyError/AttributeError on `relname`/`artifact_pins`/`applied_reference`) + 7 behavioural + 5 pass (fake-fidelity + the 53-char guard) |
| `mutation-round7.log` | 12 independent reversions, **all killed**: 2, 3, 2, 1, 1, 1, 1, 1, 3, 1, 8, 1 |

Replay recipe for the RED prefix is in `fix-report.md` §7 (the replay tree is
regenerable scratch and is not kept).

## 2. Per-finding closure

| # | Closure | Test that proves it |
| --- | --- | --- |
| C-1 | Case 2 uses a **slow-reader** collector (`--read-delay-ms 200`) so the sink keeps succeeding (`last_error` stays absent) while the 16-record queue overflows; the window is sampled **while the paced client is in flight** | `C1QueueFullOverflow.{test_case2_proves_the_record_bound_overflow, test_case2_uses_the_slow_reader_profile_not_no_read, test_the_window_is_sampled_while_the_client_is_in_flight}` |
| C-2 | Case 3 drives a continuous client and samples **during** the burst, so the sink-error drop burst is inside the window | `C2CollectorUnavailable.{test_case3_observes_the_sink_drop_burst_while_traffic_runs, test_case3_cause_is_distinct_from_queue_admission}` |
| I-1 | Phase 2's applied reference is its **own post-quiesce before-toggle applied**, not the phase-1 ACK | `I1Phase2AppliedReference.test_phase2_compares_to_the_phase2_baseline` |
| I-2 | `_quiesce()` (`applied == desired`, bounded) precedes the phase-1 before-toggle snapshot | `I2Phase1Quiescence.test_phase1_quiesces_before_the_before_toggle_snapshot` |
| I-3 | Vacuous `between_bounded_segments` clause removed; README says **NOT RUN** when overlap is unprovable | full suite + `grep` clean |
| I-4 | Evidence-presence claim qualified by location + external directory + per-round content | `fix-report.md` §6 |
| I-5 | `sun_path` refused at **>= 108** (path ≤ 107, NUL included); `--token` documented as ≤ 53 chars | `I5PathBounds.{test_guard_sun_path_refuses_108_bytes_including_nul, test_token_53_is_the_largest_accepted}` |
| I-6 | Stale `pretended_core_http_400` README row replaced with the real `run_limits` output; 2 s reconcile cited as `apps/hydra-core/src/infrastructure/guard_client/reconcile.rs` | `grep` + source comments |
| Deployment blocker | Frozen artifacts are **staged from `HYDRA_M3_ARTIFACT_SOURCE/<relname>`** (or the documented default), SHA-verified before **and** after copying, executed only from `<lab>/frozen/`, fail-closed on miss/drift | `Portability.*` (4 tests) |
| Fake fidelity | Fake models mirror counters/drops, a `last_error` that never clears, a bounded reconcile tick, `validate_limits`, and a status that lists **all** policies incl. disabled | `C1QueueFullOverflow.test_last_error_never_clears`, `FakeFidelity.*` (3 tests) |

## 3. Review focus

1. **`_stage_frozen_artifacts()` fail-closed path** (`m3_runtime.py`): read →
   `sha256_hex` vs pin → `_write_reset_bytes` (O_EXCL, 0600) → chmod → re-verify
   `sha256_file`. Confirm there is no path where a drifted/absent artifact is
   used or silently replaced. `_frozen_pins` is a **test-only** override; the
   production entrypoint never sets it.
2. **Case-2 timing model** (`m3_runtime.run_queue_full`): window sampled before
   `_await_traffic_result`, collector profile `slow_reader`. Confirm the
   conjunction is read from in-flight samples and that release/recovery still
   happens after.
3. **`collector_bounded_profile`** replaces `collector_no_read_attached`: the
   gate now means "bounded profile (slow-reader **or** no-read) and no product
   response", not "no-read only". Case 1 still uses metadata-only.
4. **Volatile helper policy** (`m3_contract.VOLATILE_REUSE`): `uid_probe.py`'s
   drift is advisory (`host_reuse_closure`), the hard five stay enforced. This is
   a **portability defect to settle**, not a re-pin; the parent owns that call.
5. **`_quiesce()`** is bounded (15 s) and returns the last status even on timeout
   — confirm a timeout surfaces as a gate failure rather than a silent pass.

## 4. Per-case evidence obtainability (no PASS claimed)

| Case | Round-6 | Round-7 design assessment | Residual risk |
| --- | --- | --- | --- |
| baseline | probably | should be obtainable | none new |
| queue-full | NO | should be obtainable (slow-reader + in-flight window) | real drop accumulation within the window is **unproven** |
| collector-unavailable | probably not | should be obtainable (samples during the burst) | burst must span ≥3 sampling intervals; **unproven** |
| limits | probably | should be obtainable (quiesced snapshots, phase-2 reference) | Core-accept + Guard snapshot rejection **unproven** |

## 5. Operator prerequisites

Place the four pinned artifacts on Team2 and point
`HYDRA_M3_ARTIFACT_SOURCE` at their directory (`hydra-guard`,
`hydra-core`, `guard-ebpf.o`, `guard.example.toml`). Pins:
guard `6f835ffa…`, core `89f41a8c…`, kernel object `013e95e4…`, config
`705c8eda…`. Root, glibc ≥ 2.39, cgroup v2 (2 GiB / swap 0 / 200% CPU), ≥1 GiB
free, no Docker conflict, unchanged route table, fresh netns, approved probe
`b70905c3…`, `bootstrap_user.py` `6c7ef600…d3ff2`, token ≤ 53 chars.

## 6. Not claimed

* No case PASS. No real-host run. No privileged/network/BPF/netns execution.
* No product/Core/Guard/kernel/config/probe-source/contract/M1/M2/UID/shared-doc
  change; no build; no git write.
* `uid_probe.py` pin **unchanged**; drift recorded as a portability defect.
