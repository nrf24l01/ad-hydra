# M3 Guard mirror-saturation harness — fix round 7

Responds to `.review-20261208/m3-round6/review.md` (REQUEST_CHANGES).
Scope: `tests/operator/guard-mirror-saturation/` only. No product, Core, Guard,
kernel, config, probe-source, contract, M1/M2, UID or shared-doc change. No
build, no git write, no VM/SSH/network/socket/listener/BPF/netns/cgroup/mount/
UID operation. The production network path is implemented but **not executed**.

Result: **all nine round-6 findings closed in code + tests**; 280 tests green;
17 new round-7 tests; 12 mutations all killed. Team2 runtime remains **NOT RUN**
(operator prerequisite, §5).

---

## 1. Per-finding closure

| # | Round-6 finding | Verified against real source | Change | Proof |
| --- | --- | --- | --- | --- |
| **C-1** | Case 2 could not produce the overflow conjunction: the window was sampled *after* the client finished, and the `--no-read` collector forces a permanent sink error, so `last_error_absent` is unprovable. | `m3_runtime.run_queue_full` sampled the window after `_await_traffic_result`; `m3_collector` had only `--metadata-only`/`--no-read`; `stats.rs:147` `record_error` never clears `last_error`; `sink/collector.rs:455-495` write timeout ⇒ permanent error under no-read. | New **slow-reader** collector profile (`--slow-reader --read-delay-ms 200`, `SLOW_READER_DELAY_MS=200`), case 2 uses it; the window is sampled **while the paced client is in flight** (before the result file). | `test_case2_proves_the_record_bound_overflow`, `test_case2_uses_the_slow_reader_profile_not_no_read`, `test_the_window_is_sampled_while_the_client_is_in_flight`; mutations "window after result" (2 kills) and "case 2 uses no-read" (3 kills). |
| **C-2** | Case 3 sampled after the burst, so the sink-error drop burst was missed. | `m3_runtime.run_collector_unavailable` started the burst then sampled 3× afterwards. | The burst is driven by a continuous client and the 3 samples are taken **while it runs** (progress barrier first, result awaited after). | `test_case3_observes_the_sink_drop_burst_while_traffic_runs`, `test_case3_cause_is_distinct_from_queue_admission`; mutation "samples after the burst" (2 kills). |
| **I-1** | Phase 2 compared the applied revision to the **phase-1 ACK** instead of the phase-2 baseline. | `m3_runtime._case_limits` used `ack["applied_revision"]` as the reference for `a_applied_after_rejection`. | Reference is now the **phase-2 before-toggle applied** (`p2_before_toggle`), captured after a quiesce; `applied_reference`/`before_toggle_applied` are emitted. | `test_phase2_compares_to_the_phase2_baseline` (also asserts the gate PASSes and that the reference differs from the phase-1 ACK); mutation "reference is the phase-1 ACK" (1 kill). |
| **I-2** | The phase-1 before-toggle snapshot could straddle a benign 2 s reconcile tick (`apps/hydra-core/src/infrastructure/guard_client/reconcile.rs`), failing the gate for the wrong reason. | `m3_runtime._case_limits` took `p1_before_toggle` immediately after the B creates, with global desired ahead of applied. | New `_quiesce()` waits for `applied == desired` (bounded 15 s) before the before-toggle snapshot; the same quiesce precedes the phase-2 snapshot. | `test_phase1_quiesces_before_the_before_toggle_snapshot`; mutation "no quiesce" (1 kill). |
| **I-3** | A vacuous test clause accepted `scope == "between_bounded_segments"`, and a README sentence still described that weaker scope. | `test_round3_production.py` had the `or detail.get("scope") == "between_bounded_segments"` alternative; README §9a said "otherwise the weaker …". | Clause removed; the sentence now states the case is **NOT RUN** when overlap cannot be proven. | Full suite green; `grep between_bounded_segments` clean. |
| **I-4** | The evidence-presence claim was unqualified (no location, no external caveat). | — (report claim) | Qualified in §6 below: the directory is **external to the repo**, and each entry states exactly what is present. | §6. |
| **I-5** | `sun_path` was refused only above 108 bytes; 108 itself (which includes the NUL) was accepted. The ≤53-char token bound was undocumented. | `m3_contract.validate_derived_path_lengths` used `>` against `MAX_SOCKET_PATH_BYTES=108`. | Refusal is now `>= 108` (path must be ≤ 107 bytes), error text explains the NUL; `--token` is documented as `[A-Za-z0-9._-]{1,53}` (53 → 100-byte collector path = the product limit, 54 → 101 refused). | `test_guard_sun_path_refuses_108_bytes_including_nul` (107 pass / 108 refuse), `test_token_53_is_the_largest_accepted`; mutation "> instead of >=" (1 kill). |
| **I-6** | Stale `pretended_core_http_400` row in the README contract table; `reconcile.rs:52` cited without its real path. | Round-6 `fix-report.md:29` wrote `reconcile.rs:52`; README row 6 listed `pretended_core_http_400`. | README row 6 rewritten to the real `run_limits` output (phase1/phase2/samples, no `pretended_*`); the 2 s reconcile is now cited as `apps/hydra-core/src/infrastructure/guard_client/reconcile.rs` in `m3_runner.py` and `m3_runtime.py` comments and in this package. | `grep pretended_core_http_400 README.md` clean; citation present in source. |
| **Deployment blocker** | `FROZEN_ARTIFACTS` hard-coded build-host absolute paths that do not exist on Team2 ⇒ `host_frozen_pins` NOT RUN ⇒ every case `case_not_started`. | `m3_contract.FROZEN_ARTIFACTS[*]["path"]` were absolute build-host paths; `m3_runtime.prepare_lab` used them directly. | `FROZEN_ARTIFACTS` now carries `relname`/`mode`/`default_source`; `artifact_pins()` + `resolve_artifact_source()` honour `HYDRA_M3_ARTIFACT_SOURCE/<relname>`; `_stage_frozen_artifacts()` verifies SHA-256 **before** and **after** copying into `<lab>/frozen/` and fails closed on a miss/drift; the runtime executes the staged copies only; staged files are cleaned up. | `test_frozen_artifacts_resolve_from_the_source_dir`, `test_staging_verifies_and_copies_the_pinned_bytes`, `test_a_wrong_hash_fails_closed`, `test_a_missing_artifact_fails_closed_with_a_reason`; mutation "no staged artifacts" (1 kill). |
| **Fake fidelity** (review follow-ups) | The fake was unfaithful: no mirror counters/drops, `last_error` could clear, no reconcile tick, only `queue_records==15` rejected, disabled policies not modelled. | `test_round3_production.py` fake World/transport; `stats.rs` (never clears), `reconcile.rs:52` (2 s tick), `mirror_config.validate_limits`. | Fake now models: a per-profile mirror engine (queue/drops/emitted), `last_error` that **never clears**, a bounded reconcile tick (applied advances by one per status read), `validate_limits` rejection, and a status listing **all** policies including disabled ones (exact set). | `test_last_error_never_clears`, `test_a_pending_desired_becomes_applied_after_a_tick`, `test_create_rejects_more_than_queue_records_15`, `test_status_lists_disabled_policies_as_the_exact_set`; fidelity mutations kill 1/3/1/8 tests. |

### Also closed (not in the round-6 list, found while verifying)

* **Reused-helper import crash.** `m3_frozen.ensure_reuse_paths()` raised at import
  time when `uid_probe.py` drifted, so the whole suite could not even import.
  Drift is now **recorded** (`closure_problems` / `closure_volatile_problems`);
  production entry (`m3_main.verify_production_inputs`) still refuses on a
  hard-pin drift. `uid_probe.py` is declared **volatile**
  (`contract.VOLATILE_REUSE`) because the UID round-8 workstream is editing it:
  its pin is **not** changed, its drift surfaces as the advisory
  `host_reuse_closure` gate, and the parent settles it. This is a *portability
  defect report*, not a re-pin.
* `m3_host` default pins now come from `artifact_pins()` (resolved paths), so the
  preflight hashes the same files staging will copy.

---

## 2. What changed (files)

`prepost.diff` (vs `fix-round6/source`) touches 14 files: `m3_collector.py`,
`m3_contract.py`, `m3_frozen.py`, `m3_host.py`, `m3_main.py`, `m3_runner.py`,
`m3_runtime.py`, `README.md`, `test_frozen_closure.py`, `test_m3_runner.py`,
`test_m3_runtime.py`, `test_prodpath_round1.py`, `test_round3_production.py`,
and the new `test_round7_production.py`. Net +733/−103 diff lines.

New contract surface:
* `FROZEN_ARTIFACTS[name] = {relname, mode, default_source, sha256}`;
  `ARTIFACT_SOURCE_ENV = "HYDRA_M3_ARTIFACT_SOURCE"`;
  `artifact_source_dir()`, `resolve_artifact_source()`, `artifact_pins()`,
  `sha256_hex()`, `sha256_file()`; `SLOW_READER_DELAY_MS = 200`;
  `VOLATILE_REUSE`; `collector_bounded_profile` replaces
  `collector_no_read_attached` in `COMMON_GATES`-adjacent gate names.
* Runtime: `_stage_frozen_artifacts()`, `_artifact_source_dir`, `_frozen_pins`
  (test-only override), `_quiesce()`, `_paced_read()`; `_collector_summary`
  now emits `bounded_profile`/`profile`.
* Runner: `collector_bounded_profile` gate (bounded profile, not "no-read
  only"), `_reuse_closure_gate()` (`host_reuse_closure`, advisory).

---

## 3. Gate → producer → file → validator

| Gate | Producer | File | Validator / test |
| --- | --- | --- | --- |
| `host_frozen_pins` | `m3_host.frozen_pin_report()` over `artifact_pins()` | `m3_host.py`, `m3_contract.py` | `test_m3_host`, `test_round7_production.Portability.test_frozen_artifacts_resolve_from_the_source_dir` |
| `host_reuse_closure` | `m3_runner._reuse_closure_gate()` ← `m3_frozen.closure_volatile_problems()` | `m3_runner.py`, `m3_frozen.py` | `test_frozen_closure`, advisory detail only |
| `collector_bounded_profile` (case 2) | `m3_runtime._collector_summary()` → `m3_runner._case_queue_full` | `m3_runtime.py`, `m3_runner.py` | `test_m3_runner`, `test_prodpath_round1` fixtures |
| `queue_at_record_bound`, `drop_delta_positive`, `last_error_absent`, `emitted_flat_in_window` | `m3_runner._case_queue_full` from the in-flight window | `m3_runner.py` | `test_round7_production.C1QueueFullOverflow.*` |
| `collector_unavailable_observed`, `last_error_present`, `sink_drop_delta_positive`, `queue_bounded_not_overflow` | `m3_runner._case_collector_unavailable` from samples taken during the burst | `m3_runner.py` | `test_round7_production.C2CollectorUnavailable.*` |
| `phase1_core_rejects_b`, `b_collector_never_applied_or_contacted`, `desired_not_applied_recorded` | `m3_runner._case_limits` ← `m3_runtime.run_limits` (phase1/phase2 with `applied_reference`) | `m3_runner.py`, `m3_runtime.py` | `test_round7_production.I1*`, `I2*`, `test_round5_production.C2TwoPhase`, `test_round6_production.CC*` |
| `cleanup_verified`, `host_attestation`, `export_evidence` | unchanged | `m3_runtime.py`, `m3_acceptance.py` | unchanged |

---

## 4. Per-case evidence obtainability (honest, unproven)

| Case | Round-6 review | Round 7 assessment | Residual risk |
| --- | --- | --- | --- |
| 1 `saturation-baseline` | probably | **should be obtainable** (unchanged mechanics) | none new |
| 2 `saturation-queue-full` | **NO** | **should be obtainable**: slow-reader collector keeps the sink succeeding while the 16-record queue overflows under a 20 ms arrival cadence (≈100 records/s vs one drain batch / 200 ms), window sampled in flight | whether the real Guard fills 16 records and accumulates admission drops fast enough within the bounded window is a **runtime fact, not proven** here |
| 3 `saturation-collector-unavailable` | probably not | **should be obtainable**: samples taken while the continuous client runs, so the worker's sink-error drop burst is inside the window | the burst must span ≥3 sampling intervals (0.3–0.75 s); **unproven** |
| 4 `saturation-limits-and-rejection` | probably | **should be obtainable**: phase 1 quiesces before its snapshot; phase 2's reference is its own post-quiesce before-toggle applied, not the phase-1 ACK | depends on Core accepting the phase-2 B create and the Guard rejecting the snapshot-wide allowlist — **unproven** |

No case is claimed PASS. Everything above is a static/design assessment.

---

## 5. Operator prerequisites (Team2)

Frozen artifacts, staged by `_stage_frozen_artifacts()` from
`HYDRA_M3_ARTIFACT_SOURCE/<relname>` (or the documented default source):

| relname | SHA-256 | mode |
| --- | --- | --- |
| `hydra-guard` | `6f835ffa65c1eafaceb5d00140fa3e812cf85bfb0691e7162307a2e6a81203dd` | 0755 |
| `hydra-core` | `89f41a8c996d45a282c3cda2414f89b7e33ad03f99c9a02877247f9eb52ae6bd` | 0755 |
| `guard-ebpf.o` | `013e95e4b61d0f7d8c5cdee698c56b7b9c28767a08e0d8fac2af096b36dab410` | 0644 |
| `guard.example.toml` | `705c8eda7a4b55cd936cf4292d0cbef5671d3eda45b993954bf45d6f47476e33` | 0644 |

Plus: root, glibc ≥ 2.39, cgroup v2 (2 GiB / swap 0 / 200% CPU), ≥1 GiB free,
no Docker conflict, unchanged route table, fresh netns, the approved probe
(`b70905c3…`) and the pinned `bootstrap_user.py` (`6c7ef600…d3ff2`). Token
≤ 53 chars. The four artifacts must be placed on the VM by the operator; the
harness never downloads or rebuilds them.

---

## 6. Evidence presence (qualified — I-4)

All paths are **external to the repository**:
`/tmp/opencode/guard-mirror-saturation-harness-20261206/`. Verified by listing
that directory at the time of writing.

| Round | Presence | What is actually there |
| --- | --- | --- |
| fix-round1 | **LOST** | reports/patch/manifests/snapshots are gone; only raw logs survive, re-homed under `fix-round3/logs/round2-*.log` |
| fix-round2 | **LOST** | same |
| fix-round3 | present | source + logs + snapshots |
| fix-round4 | present | source + logs + snapshots |
| fix-round5 | present | source + logs + snapshots + patch + manifests, plus `round4-baseline/` (39 files) |
| fix-round6 | present | source + logs + snapshots + patch + manifests + reports |
| fix-round7 (this) | present | `source/`, `prepost.diff`, `new-filemanifest.json`, `source-reference-hashes.txt`, `logs/`, `snapshots/`, this report, `review-package.md` |

---

## 7. Checks run (all local, pure)

| Check | Command | Result |
| --- | --- | --- |
| Full suite | `cd tests/operator/guard-mirror-saturation && ./run_tests.sh` | **280 tests, OK** (exit 0) — `logs/round7-green-final.log` |
| Round-7 RED prefix (round-6 production modules + round-7 tests) | replay recipe below | **17 tests: 5 interface-missing (KeyError/AttributeError on the new contract surface) + 7 behavioural + 5 pass** — `logs/red-prefix-round7.log` |
| Mutation RED (12 independent reversions) | scripted in `logs/mutation-round7.log` | **all 12 killed** (2/3/2/1/1/1/1/1/3/1/8/1 tests) — `logs/mutation-round7.log` |
| Static parse | `python3 -c "ast.parse(...)"` on every edited module | OK |

RED classification is honest: the 5 `KeyError`/`AttributeError` failures are
**missing interface** (the round-6 contract has no `relname`, `artifact_pins`,
`applied_reference`); the 7 `AssertionError` failures are **behavioural**. The 5
tests that pass pre-fix are the fake-fidelity four plus the 53-char token guard —
they target the test double / an already-correct bound and are proven
discriminating by the fidelity mutations, not by the prefix.

Replay recipe (reproducible, not kept to save space):

```sh
cp -a fix-round6/source r7-prefix-replay
cp tests/operator/guard-mirror-saturation/{test_round3_production,test_round7_production}.py r7-prefix-replay/
# r7-prefix-replay/m3_frozen.py: drop the uid-drift raise (replay only)
cd r7-prefix-replay && HYDRA_REPO_ROOT=<repo> PYTHONPATH=. python3 -m unittest test_round7_production -v
```

---

## 8. Outstanding limitations

* Nothing was executed on a real host. All four cases are **NOT RUN**; no PASS is
  claimed. Privileged network tests are a separate job.
* `uid_probe.py` drifts (`7ccae39b…` pin, currently `2c03f024…`). Deliberately
  **not** re-pinned; declared volatile; the parent must settle it (its interface
  is unchanged, so `host_capture_report` still runs).
* The `sun_path >= 108` guard is defensive: the 100-byte collector bound binds
  first for any valid token, so the guard branch is only reachable when the
  collector limit is raised (tested that way).
* The round-6 report's `reconcile.rs:52` citation is corrected here and in the
  source comments; the round-6 document itself is preserved unchanged as the
  reviewed artifact.
