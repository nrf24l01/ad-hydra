# Fix report — M3 Guard mirror saturation harness, round 6

**Date:** 2026-12-08
**Responds to:** `.review-20261208/m3-round5/review.md`
(decision **REQUEST_CHANGES**, 3 Critical + 5 Important, all four cases "no").
**Status:** PRODUCTION PATHS IMPLEMENTED, PURE-TESTED ONLY, **NOT RUN**.

No Hydra Core/Guard process, socket, listener, capture fixture, traffic burst,
netns, veth, cgroup, mount, BPF, container, SSH, VM, route, VPN or Tailscale
command was used. The adapter was not executed on a real system.

## Root rule applied

Every finding this round was a **revision-semantics** mistake the proven M1 harness
already gets right. I read M1's actual code and copied its behaviour rather than
re-deriving:

* **Toggle token** — `tests/operator/guard-mirror/driver.sh:656-666`: *"The
  toggle's expected_revision is the PER-POLICY desired revision (the
  optimistic-concurrency token), not the global snapshot revision"*; M1 reads it
  from the create response.
* **Per-policy vs global applied** — `tests/operator/guard-mirror/verify_mirror.py:499-527`:
  per-policy `applied == desired`; global `applied == desired`; `global_desired >=
  policy_desired`. Per-policy applied is **never** compared to global applied.

Product truth re-verified: `service.rs:341-345` (toggle CAS on per-policy
desired), `http.rs:295` (passes body token through), `repository.rs:447,615`
(creates bump global), `repository.rs:700-714` (per-policy applied = policy token),
`reconcile.rs:52` (2 s tick), `mirroring.rs:75,910` (`MAX_COLLECTOR_PATH_BYTES=100`).

## Critical fixes

### C-A — toggle sends the per-policy desired revision
`_policy_desired_revision()` reads the target policy's own `desired_revision` from
`/mirroring/status`; `_toggle_status` sends that (was: global). The fake Core now
**enforces the CAS** (409 when `expected_revision != policy.desired_revision`),
so a global token is rejected — the regression that four rounds missed.
Test: `CA_TogglePerPolicyRevision` (asserts the sent token equals the policy
token and differs from global; and that sending the global yields 409).

### C-B — pins use per-policy applied, compared per-policy
`_refresh_pins` selects `enabled and applied_revision == desired_revision` (both
per-policy), and keeps `expect_applied_revision` = the **global** applied (the
Guard's snapshot-level value). The fake now exposes per-policy applied ≠ global
applied. Test: `CB_PerPolicyApplied` (pin set non-empty; global applied ≠
per-policy applied; empty set ⇒ `WaitNotApplied`).

### C-C — phase 1 does not require global desired == applied
`run_limits` snapshots status immediately **before** the B toggle and records
`desired_unchanged_by_toggle` / `applied_unchanged_by_toggle`; the gate uses those
plus the real 400 `collector_not_approved`, not `desired == applied`. The fake now
bumps global desired on destination/policy creates (the real behaviour).
Tests: `CC_Phase1DoesNotRequireGlobalEquality` (phase 1 passes with global
desired > applied; unrelated creates do not fail the gate).

## Important fixes

* **I-A** the UDP echo client now sleeps a bounded `--interval-ms` between
  requests (default 20 ms; 200 requests ≈ 4 s inside the 25 s budget), so it is
  provably in flight when Core stops. The gate requires measured overlap (alive at
  stop AND progress after stop) and the dead `between_bounded_segments` clause is
  removed. Test asserts the argv carries a **positive** interval and that a
  no-overlap run is not PASS.
* **I-B** removed the vacuous nested `phase1.runtime_counters_unchanged`
  (self-comparison); the gated top-level pre/post comparison stays.
* **I-C** the `b_collector_never_applied_or_contacted` note now says the applied
  revision **did not advance**; A remains applied at the previous accepted
  revision and is not applied at the new desired revision (no false claim).
* **I-D** `m3_contract.validate_derived_path_lengths` refuses a token whose
  derived collector path exceeds 100 bytes (`MAX_COLLECTOR_PATH_BYTES`) or guard
  socket exceeds 108 bytes (`sun_path`), called at the top of `prepare_lab`; no
  silent truncation.
* **I-E** evidence presence stated honestly in §7 and the manifest (no claim of
  preservation that is not in the tree).
* **I-F** `COMMON_GATES`/README use the emitted `host_netns_inode_readable`
  (dropped stale `host_route_table_unchanged`/`host_netns_fresh`); the
  unreachable `"collector-A"` literal fallback is removed.

## uid_probe.py

**Not re-pinned this round.** The current pin is `7ccae39b…`. Another workstream
(UID round 8) is actively editing `tests/operator/guard-identity/uid_probe.py`;
re-pinning would chase a moving target. This is a genuine **portability defect**
the parent must settle once that workstream lands: until then `host_frozen_pins`
can go NOT RUN if the file drifts.

## Tests and RED classification

| Run | Result |
| --- | --- |
| GREEN (current) | **263 passed, 0 failed** (`logs/green-final.log`) |
| Round-6 pre-fix RED (round-6 tests vs round-5 tree) | **2 interface errors + 10 behavioural failures** (`logs/red-prefix-round6.log`) |
| Round-6 mutation RED (each fix reverted independently) | C-A 7 fail, C-B 7 fail, C-C 1 fail, I-A 1 fail, I-F 1 fail (`logs/red-mutation.log`) |

The 2 interface errors are the new `validate_derived_path_lengths` (AttributeError).
The 10 behavioural failures/errors are the real defects: C-A toggle rejected,
C-B `WaitNotApplied` cascading to missing gates, C-C missing before/after fields,
I-A no overlap, I-F stale names / literal.

## Evidence presence (honest, I-E)

Present under `/tmp/opencode/guard-mirror-saturation-harness-20261206/`:
`fix-round3/`, `fix-round4/`, `fix-round5/` (incl. `source/` and
`round4-baseline/` with 39 files reconstructing the round-4 tree), `fix-round6/`,
plus the top-level round-0 delivery files, `logs/`, `snapshots/`.

**Lost:** `fix-round1/` and `fix-round2/` reports/patches/manifests/snapshots
(removed in round 5). Their **raw green/RED logs survive** as
`fix-round3/logs/round2-{green-final,red-mutation}.log` and
`round2-round1-{green,red}-preserved.log`. No claim is made that the lost
artifacts are present.

## Per-case completability on a real Team2 host

| Case | Completable today? | Most likely remaining failure |
| --- | --- | --- |
| saturation-baseline | **Closer; not proven** | Collector handshake/zero-queue not observed in the sampled window; frozen artifact / probe-store absolute paths missing on Team2 ⇒ `host_frozen_pins` NOT RUN. |
| saturation-queue-full | **Closer; not proven** | Pacing is now real (20 ms), but a real veth may still need tuning; if overlap is not measured the case is NOT RUN. Also the client must finish within the 10 s result wait. |
| saturation-collector-unavailable | **Closer; not proven** | The lazy `CollectorSink` connect surfaces the error only on the first frame; 3 bounded samples may not capture `last_error_present` ⇒ NOT RUN. |
| saturation-limits-and-rejection | **Closer; not proven** | Phase 2 depends on the 2 s reconcile landing the Guard rejection in history before the 1 s read; otherwise phase 2 is NOT RUN (never a false pass). |

All four still need: restored route / host-exclusive UID, the durable pinned probe
store and frozen artifacts on Team2, and a real run to settle the frozen Core's
actual `/mirroring/status` shape (the review's own caveat). **No case is claimed
executable today.**

## Readiness

`EXECUTABLE_RUNTIME_HARNESS_READY: partial` for all four — the revision semantics
now mirror the proven M1 harness, but nothing was executed. No runtime/counter/
saturation/release PASS; independent review is the gate.