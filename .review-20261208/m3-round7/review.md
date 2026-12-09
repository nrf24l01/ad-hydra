# Final blocking-only review — M3 Guard mirror saturation harness, round 7

Persisted by the parent architect on 2026-12-08 from the reviewer's returned content (sandbox has no
write tool). Content verbatim.

**APPROVE_FOR_BOUNDED_TEAM2_M3_RUN** — approved: this harness revision (on-disk
`tests/operator/guard-mirror-saturation/`, 280 pure tests per the delivered log, reviewed
hunk-by-hunk against `prepost.diff`) for the bounded Team2 M3 run, harness/static only, with case 4
expected to report NOT RUN on the probe's exact policy-set pin; **not approved**: any runtime
execution, counter, saturation, full-mirror or release claim.

All static; nothing executed, no VM/socket/BPF/netns action.

## Verified

- **C-1**: `m3_runtime.run_queue_full` now samples the window *before* `_await_traffic_result`, after a progress barrier, with the `slow_reader` collector (`m3_runtime.py:916-952`, `m3_collector.py:272-277,476-477`). `overflow_proof` (`m3_samples.py:751-811`) still requires all three samples at `queue_records == 16`, a positive global drop delta, `last_error_present` false in every sample, and flat per-policy `emitted_records`; an unmet part is INCONCLUSIVE. No post/zero-traffic window can satisfy it (no new observations => no admission drops; a clearing apply would change `applied_revision` and trip the single-revision check).
- **C-2**: `run_collector_unavailable` drives the continuous client and takes its 3 samples while it runs (`m3_runtime.py:1117-1131`); `collector_error_evidence` keeps the cause distinct (queue never at the bound, at least one sample <= 2).
- **Portability**: `FROZEN_ARTIFACTS` carries `relname`/`default_source`; `resolve_artifact_source`/`artifact_pins` honour `HYDRA_M3_ARTIFACT_SOURCE`; `_stage_frozen_artifacts` SHA-verifies source bytes, writes O_EXCL 0600, re-hashes the staged file, and fails closed with a reason; `prepare_lab` executes only the staged paths (`m3_runtime.py:395-401,543-579`). A wrong/stale binary cannot be used because the pin is checked on the bytes, not the path.
- **Standing invariants**: approved probe pin and per-sample re-hash (`m3_probe.py:156-190`), same-token roots, 0700/O_EXCL, per-sample health/eligibility/`!no_engine`/epoch/object/revision/policy, heap-vs-wire units, 12 MiB/9000/25 s/45 s, owned allowlist, offline export after cleanup with fail-closed sanitisation, `run.json` matching `m3_acceptance`, no caller SHA/path/probe override, `-O` refuses injection, no route/qdisc/firewall mutation — all intact.
- **False-PASS audit**: no gate in any of the four cases can pass on constants, self-reported booleans or empty/absent data; empty samples and mismatches route to NOT RUN, and each substantive gate is bound to real probe/Core/Guard output.

## Recorded for accuracy (not a blocker, not a false PASS, not an unsafe path)

The new phase-1 `_quiesce()` deterministically applies the B-create snapshot, so the Guard reports
`{A, B(disabled)}` while `_refresh_pins` pins only enabled policies (`{A}`); the phase-2 window
sample is therefore refused by the approved probe's exact policy-set check and case 4 resolves to
NOT RUN (and `_counters_unchanged` would additionally see the applied revision advance across the
quiesce). That is a NOT RUN, not a false PASS.
