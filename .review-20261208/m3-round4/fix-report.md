# Fix report — M3 Guard mirror saturation harness, round 4

**Date:** 2026-12-08
**Responds to:** `/tmp/opencode/guard-mirror-saturation-review-20261206/scoped-rereview-round3.md`
(decision **REQUEST_CHANGES**, 2 Critical + 8 Important, all four cases "no").
**Status:** PRODUCTION PATHS IMPLEMENTED, PURE-TESTED ONLY, **NOT RUN**.

**Review-scope limitation (recorded):** the reviewer read the repository tree at
HEAD `11cb3d64` and could not run the suite. Every cited finding was re-verified
against the current source before editing; all ten were present.

No Hydra Core/Guard process, socket, listener, capture fixture, traffic burst,
netns, veth, cgroup, mount, BPF, container, SSH, VM, route, VPN or Tailscale
command was used. The adapter was not executed on a real system.

## 1. Verification before edit

| Finding | Verified at | Result |
| --- | --- | --- |
| C1 fabricated pins | `m3_runtime.py:375-378`, `service.rs:260`, `repository.rs:615,675` | `policy-A`/revision 1 pre-created; Core gives UUID and revision >=2 |
| C2 per-case acceptance sequence | `m3_acceptance.py:120-124`, `m3_runtime.py:1193-1199` | one base seq for every path |
| I-3 compare argv order | `m3_runtime.py:1053-1057`, `host-snapshot.sh:206-213` | `--lab-root` after positionals is ignored |
| I-4 partial cgroup leak | `m3_labnet.py:141-155,172-183`, `m3_runtime.py:328-333` | scope discarded; `destroy(token, None)` skips rmdir |
| I-5 removal while PIDs alive | `m3_runtime.py:992-1013` | unconditional `_remove_owned_state` |
| I-6 literal evidence fields | `m3_runtime.py:857,925,981,987` | applied/silent/pretended/readonly hardcoded |
| I-7 reconnect_bounded duplicate | `m3_runtime.py:861` | derived from collector-error evidence |
| I-8 vacuous netns/object/epoch | `m3_host.py:156`, `m3_samples.py:496-537` | self-vs-self; no object/epoch pin |
| I-9 burst seconds | `m3_runtime.py:702,718` | post-stop interval, not client runtime |
| I-10 vacuous regressions | `test_round3_production.py:440-482` | existence-only assertions |

## 2. Critical fixes

* **C1 real ACK pins.** `prepare_lab` no longer fabricates pins. `_wait_applied`
  refreshes `_active_pins` from the real `/mirroring/status` (applied revision +
  enabled policy ids at that revision); `_sample` uses them for `--expect-*`; the
  coordinator resolves the same pins for `approved_sample`. Test
  `C1RealAckPins.test_baseline_uses_the_real_ack_id_and_revision` proves the probe
  argv carries the UUID id and revision `2`, and no `policy-A` leaks; a mismatched
  sample is refused. Fail-closed preserved (no wildcard/skip/override).
* **C2 per-path sequence in acceptance.** The expected sequence is derived from
  the filename and checked against the binding's `sample_sequences`;
  `make_binding` now records `sample_digests` for every sample path. Test
  `C2PerPathSequence` accepts a 4-sample baseline and refuses a wrong-sequence
  file.

## 3. Important fixes

* **I-3** compare argv is `<script> compare --lab-root <lab> <before> <after>
  <out>`; test asserts the exact order.
* **I-4** the partial scope is persisted (`_partial_scope`); `LabNet.destroy`
  re-derives the scope from the token when absent and removes the dir; test drives
  a real `makedirs` + failing `memory.max` write and asserts the dir is gone.
* **I-5** `_remove_owned_state` runs only when every owned child stopped; a live
  PID preserves the staged probe and fails the gate.
* **I-6** `applied` and `silent_downgrade` derive from the history entry and
  `desired!=applied`; `pretended_core_http_400` from the actual toggle status;
  `readonly_observation` from the owned 0700 collector dir observation.
* **I-7** renamed `reconnect_bounded` → `sink_error_observed`; the gate no longer
  double-counts it (uses the collector-error evidence separately).
* **I-8** `LabNet.create` records host vs lab netns inodes and `netns_fresh`;
  `prepare_lab` hard-stops when not fresh; `approved_sample`/`baseline_eligibility`
  require `kernel_object_sha256 == 013e95e4…` and `epoch_present`/`epoch_id`.
* **I-9** `burst.seconds` is now the client's own `outcome["seconds"]`; the
  post-stop interval is separate; the gate measures the real 25 s budget.
* **I-10** real ordering (window sampled before `collector.release`, via a traced
  release) and a real 14-entry capture verified by `host_capture_report`.

## 4. Non-blocking items

* `m3_labnet.py` docstring `.9` fixed.
* typed probe refusals (`ProbeRefusal`) and sequence exhaustion map to **NOT RUN**.
* unused `_deps.traffic`/`_deps.export` removed.
* `run_limits` samples are schema-validated (`samples` list + `_shape_gate`).
* durable probe source bound (see §6).

## 5. Tests and RED classification

| Run | Result |
| --- | --- |
| GREEN (current) | **233 passed, 0 failed** (`logs/green-final.log`) |
| Round-4 pre-fix RED (round-4 tests vs round-3 code) | **8 interface errors + 8 behavioural failures** (`logs/red-prefix-round4.log`) |
| Round-4 mutation RED (C1/C2/I-3/I-5/I-7/I-8 reverted) | **6 behavioural failures** (`logs/red-mutation.log`) |
| Round-1/2/3 raw logs | preserved under `fix-round3/logs/` and earlier |

Earlier REDs are classified honestly: round-1 = 13 interface + 1 behavioural;
round-2 mutation = 3 behavioural + 1 error; round-3 pre-fix = 16 interface + 3
behavioural; round-3 mutation = 12 failures + 2 errors.

## 6. Pinned probe (durable store)

Staging source is now `/var/tmp/hydra-pinned-20261208/bin/guard-mirror-status-probe`
(`b70905c3…71ef51`, 1,851,600 B, 0755). No `/tmp` review path is used for execution
or staging; the only `/tmp` mention is the audit-trail provenance note. The
staged-copy-then-execute behaviour and the same-token evidence roots are unchanged.

## 7. Readiness

**`EXECUTABLE_RUNTIME_HARNESS_READY: partial`** — all four cases' concrete paths
exist and are tested offline through the real `run_case → ProductionRuntime →
production_deps` chain, but are **not executed** on a real system. Remaining
unproven paths: live Guard/Core/collector execution, live recovery/restart,
privileged network/BPF, Team2. No runtime/saturation/full-mirror/release PASS;
independent review is the gate.
## 8. Cleanup

Removed only my own regenerable scratch inside
`/tmp/opencode/guard-mirror-saturation-harness-20261206` (round-0
`naive-copy`/`patchcheck`/`patchverify`/`pcheck`, and per-round `diffwork`,
`patchbase`, `patchverify`, `patchwork`, `round0-replay`, `r*-mutation-copy`,
`r*-prefix-replay`). Kept `fix-round1..4` (reports, patches, manifests, logs,
snapshots), the top-level round-0 delivery files, `logs/` and `snapshots/`.

* `du -sh` before: **18M**; after: **3M**; freed: **15M**.
* The durable `/var/tmp/hydra-pinned-20261208/` store was not touched
  (probe `b70905c3…71ef51`, identity list `e73ff881…2f4903` re-verified).
* Patch round-trip was verified byte-identical before the scratch cleanup.

## 9. Remaining unimplemented / unproven paths

* Live Guard/Core/collector/echo execution, `--check`, bootstrap/login.
* Live recovery/restart and the live overflow window.
* Privileged network/BPF and the Team2 VM run.
* `guard_connections_to_b` remains unobservable (`None`).
* UID-specific `verify_uid` gates not run; M3-scoped host gate used.

`EXECUTABLE_RUNTIME_HARNESS_READY` per case: baseline **partial**, queue-full
**partial**, collector-unavailable **partial**, limits/rejection **partial** — all
paths exist and are offline-tested, none executed. No runtime/counter/saturation/
release PASS; independent review is the gate.
