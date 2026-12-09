# r11 measurement-only instrumentation — third independent source review

Date: 2026-12-03. Read-only: source + existing logs + pure manifest IO. No
build, Cargo, tests, Hydra runtime, SSH, subagents, commits or push.

**Verdict: APPROVE BUILD.** Both second-review blockers are fixed in the frozen
source. No code must-fix remains. One documentation cell overstates the clippy
result and should be corrected, but it is not a build blocker.

Canonical input `cf80ba008417a92c136a3b1085effd76a720be292d2ea5d078768a738ebdce3e`
verified: `python3 scripts/source-manifest.py --check …` -> **OK, 549 inputs**.
`/tmp/opencode/hydra-r11-manifest.json` now names `cf80ba00…`; the old
`da356eb3…` copy is retained only as `…pre-fix-da356.json`.

## Blocker 1 — admission success after the send: fixed

`apps/hydra-proxy/src/telemetry/capture_spool/mod.rs`:

* `SpoolStage::AdmitAttempt` is the non-terminal entry stage (`:128-143`); it
  is emitted at `:455`, after `wants`/identity extraction (`:444-452`) and
  before the encoded-size, poison/halt, quota/account and channel checks.
* `Admitted` is emitted only at `:546`, in the `try_send(admission) -> Ok`
  arm (`:533-545`). Every refusal emits only `Dropped`: oversize `:460`,
  poison `:467`, halted `:493`, account `:509`, post-reservation send failure
  `:562`, and the later verdict paths `:577,:586,:593`.
* The adapter retraction is gone. `apps/hydra-proxy/src/app.rs:213-268` maps
  stages one way; there is no `clear` in the tracer or adapter (only the
  unrelated `event.spool_epoch_id.clear()` at `mod.rs:440`).
* `apps/hydra-proxy/src/telemetry/capture_spool/tests.rs:370-444` parks the
  writer and uses a real one-slot channel: the account admits, `try_send`
  returns `Full`, and the generic `Recorder` sees exactly
  `Attempt, Admitted, Attempt, Dropped` (`:396-413`), with one `Admitted`
  (`:407-413`). After release exactly one `Assigned` and one `Durable`
  (`:425-443`). This exercises the production path, not an adapter unit.
* Timestamps: `tests.rs:254-340` asserts `Attempt <= Admitted`,
  `Attempt <= Assigned`, `Assigned <= Durable`, and deliberately does not
  enforce `Admitted <= Assigned`; the post-send race and the
  `AdmitAttempt..Admitted` queue bracket are documented (`:313-326`,
  `mod.rs:526-532`). No negative queue wait is derived from
  `Assigned - Admitted`.
* `a_state_write_failure_emits_assigned_but_never_durable` still installs the
  observer, asserts `Assigned(2)` was seen and only `Durable(1)` was emitted
  (`tests.rs:979-1025`).

## Blocker 2 — refreshed evidence: fixed

`/tmp/opencode/hydra-r11-targeted-tests-2026-12-03T062417Z.log` is the actual
run: `2026-12-03T06:24:17Z`, 11 steps, `FINAL_EXIT=0`. Observed counts are
Python 12 + 20; Core 35 + 37 + 1; Proxy trace 14; spool 76 lib + 76
integration; `--tests --no-run` exit 0; fmt exit 0; clippy exit 0. The counts
and timestamp in `docs/multi-backend-r11-instrumentation.md:208-245` match the
log. The old pre-fix log is preserved and labelled, not cited as current.

**Non-blocking documentation correction.** `instrumentation.md:245` and
`docs/multi-backend-r11-review-response.md:179` say clippy is “no error; no
unused/clippy warning”. The log's clippy block reports three `hydra-core`
warnings with exit 0: `mark_rows_at` dead_code (log `:631`), `covers_interval`
`ptr_arg` (`:642-649`), and `merged_bounds` `type_complexity` (`:656-663`).
Change those cells to “exit 0; three hydra-core warnings
(dead_code/ptr_arg/type_complexity); no errors” before citing the doc as
evidence. This does not affect the build or either fix.

## B1/B2 and surrounding guarantees — re-verified, no drift

* **B1.** Epoch-scoped `Observed` ground truth, sorted interval-union coverage,
  gap/missing/eviction clearing the bound; `MAX_OBSERVED=256`, eviction and
  derived-group tests remain (`apps/hydra-core/src/modules/traffic/ingest/probe_trace.rs:201,304-460,1463-1511,1630-1654`).
* **B2.** Every `note_recv`/`note_admit`/`merge_group`/`group_for` uses the
  exact epoch: first non-empty `event.spool_epoch_id`, else
  `batch.proxy_epoch_id`; both absent means unknown/skip, never a shared empty
  key (`apps/hydra-core/src/infrastructure/proxy_client/capture.rs:713-729`;
  `probe_trace.rs:467-471,539-543`).
* **Proxy stage table.** `COUNT=14`; `index`/`as_str`/`ALL` include the attempt
  at 9/10/11 (`apps/hydra-proxy/src/inspection/capture/probe_trace.rs:86-129`).
  Generation/ordinal/revision remain `u64`; a newer `(generation, revision)`
  clears only spool stages, and a late older stamp is rejected (`:356-376`).
* **Default-OFF scope.** The observer is installed only when the tracer is
  enabled (`app.rs:295-307`); the pure spool module has no `inspection`/crate
  dependency. FULL sync/ACK, cursor/resync, data queues, workers and SLOs are
  untouched by this change.
* Gate 3 remains **NOT PASSED**; M2–M7 remain blocked; no build/package,
  runtime or performance claim is made here.

## Next

Proceed to the r11 measurement-only build/package under the separate
build/runtime authorization. Correct the clippy cells above before citing the
doc, and do not treat this source approval as a Gate 3 or performance PASS.

## Post-restart strict-lint delta (2026-12-03T06:49:43Z)

Approval above is preserved; this verifies only the delta, not a new
functional review. Read-only delta/current-hash/log inspection.

Current input `5bb4428b…` -> `--check` **OK, 549 inputs**; the refreshed
manifest names it. The delta touches exactly two files, mechanically:
Core `probe_trace.rs` adds the `MergedBounds` alias, changes
`covers_interval` to `&mut [(u64,u64)]` (slice `sort_unstable`/`iter`, same
body, `&mut Vec` call still coerces), and marks `mark_rows_at` `#[cfg(test)]`
(only test wrappers call it; production uses `mark_rows_at_range` at
`repository.rs:1750,1771`); proxy `tests.rs` aliases the unchanged
seven-field `Recorder` tuple as `RecordedObservation`. No `allow`/`deny`,
perf knob, observer contract, queue or data-path change.

`/tmp/opencode/hydra-r11-strict-2026-12-03T064943Z.log`: 11 steps,
`FINAL_EXIT=0`; strict clippy `--locked -p hydra-core -p hydra-proxy
--all-targets -- -D warnings` exit 0, fmt exit 0; counts 12/20/35/37/1/14/76/76
unchanged, and the three prior rustc findings are gone. Remaining warning
lines are pre-existing Cargo manifest notices (SDK/runtime `[lints]`,
workspace `serde_json`), not rustc/clippy failures; no new scope.

**Approve build hash `5bb4428b…`.** Gate 3 remains r10 FAIL (35.19 s);
M2–M7 blocked; runtime only on team1. No source edits/build/tests/runtime.

## r11 artifact audit (static, 2026-12-03)

Handoff `/tmp/opencode/hydra-r11-handoff.json` SHA-256 `617e264e…21ef` matches.
Root `/tmp/opencode/hydra-m1-artifacts-r11/`.

**Artifact candidate: APPROVE.** No critical mismatch; no new runtime claim.

* **Binaries.** Core `15f3f77f…` 22 307 184 B; Proxy `a42da889…` 12 891 872 B
  — both match the handoff and the embedded stamp. ELF `DYN` static-pie,
  stripped, **no `INTERP`**, **0 `NEEDED`**, `.rela.dyn`/`.dynamic` present;
  `strings` finds 14 Proxy + 8 Core stage labels.
* **Source freeze.** `--check 5bb4428b…` -> **OK, 549**. Recomputing the
  canonical JSON from `source-manifest/manifest.json` gives the same hash;
  the 550-file PAX tar round-trips to **549 + stamp**, and `--check` inside the
  extracted tree also returns `5bb4428b…`. Legacy 279 / `502676b0…`; delta
  vs r10 is 1 added + 10 changed, all r11 instrumentation files, hashes equal
  to the manifest (no unstated update).
* **Stamp/provenance.** Stamp `53bc8086…`, created 07:38:38Z after the
  07:09:21–07:11:53Z 1.99.0 musl build; canonical before/after both
  `5bb4428b…`. Attempt-1 (system 1.100.0, missing musl target) is preserved
  as a pre-compile toolchain failure, not a product failure; both `#[allow]`
  sites (`capture_spool/mod.rs:40`, `writer.rs:957`) pre-exist in r10.
* **Safety.** No absolute/`..`/symlink/device members; no keys, `.env`,
  secrets, binaries or user files in the 549 canonical inputs (tracked
  plugins ×2 and frontend source are expected). 40-file inventory is exact,
  self-excluding only `artifact-manifest.json`; r3–r10 dirs untouched, r10
  inventory `61375a3c…` intact.
* **Harness.** 14-file closure hashes equal both the live repo and the staged
  copies, including the new `visible_traffic_measurement.py` with status-window
  math and sampler/pure tests — fresh, not the stale rate path.
* **Logs.** Staged strict and targeted logs are byte-identical to the
  originals; 11 steps, `FINAL_EXIT=0`, 12/20/35/37/1/14/76/76; no new 941 run.
* **RUNBOOK.** Exact `HYDRA_BUILD_PROFILE=release`,
  `HYDRA_CAPTURE_PROBE_PATH=/p/zzprobe`, scoped
  `RUST_LOG='hydra_core::app=info,hydra_proxy::inspection::capture::workers=info'`,
  metadata-only observer instruction, clear attempt/admit bracket and
  assigned-race wording, range/epoch-unknown semantics, private `0700`
  retention until manager release.

Gate 3 remains r10 FAIL (35.19 s); M2–M7 blocked; no r11 runtime/SLO claim until team1.
