# r12 launch/verify/gate — end-to-end contract audit (attempt 3 aftermath)

Date: 2026-12-03. **Read-only.** Static source + pure file IO + the attempt-3
evidence tar (`a208f67c0f1c51cf1f3756b775ae300ee70bd2f553879ec3ef11c5365067dc11`,
all `SHA256SUMS` verified). No Hydra, harness, fixture, network, SSH, cgroup write,
Cargo or build. Owner is repairing `run_gate.py`/`verify.py` concurrently, so this
is a **contract audit of in-progress sources**, not a final approval.

Sources read at these versions: `run_gate.py` `71419c47…a9c4`, `verify.py`
`8a9ade5c…c9c`, `stage.py` `7feb27c2…b017`, `lib_common.py` `b48c1f74…02f7`,
`lab_launch.py` `2100ae2c…b117`, harness `visible_traffic_harness.py`
`60135c7d…`, `visible_traffic.py` `579da985…`.

## Verdict

The attempt-3 diagnosis is correct and complete for what it saw. But fixing the
two reported defects is **not sufficient**: `run_gate` has no way to learn the
artifact root at all, so a shape-only fix still refuses. That is the contract
hole that would cause a fourth failure. One further gap (executed-binary TOCTOU)
is *indirectly* covered by the harness and should be stated, not assumed.

**Critical, must be closed together (or the next attempt fails again):**

1. `read_verify_receipt` returns a flat dict, `verify_staged_objects` reads
   `receipt["checks"]["objects"]` — confirmed at `run_gate.py:478-483` vs `:494`.
2. `verify_staged_objects(root=--root=src)` resolves `artifact-manifest.json`,
   `bin/<name>`, `provenance.json` under the **source** root; the artifact is at
   `$RUN/artifact` — confirmed at `:500-528` and the call site `:925`.
3. **No carrier for the artifact root.** `run_gate`'s argparse (`:830-850`) has
   `--root`, `--verify-report`, pins, `--handoff`, `--workload-cgroup` — and no
   `--artifact-root`. `object_digests` (`lib_common.py:311-335`) records **logical
   keys + digests only, no paths**, so the consumer cannot resolve them without a
   new input. Any fix that does not add either a flag or absolute paths leaves
   defect 2 live.

## Producer → consumer contract table

| # | Producer (emits) | Consumer (reads) | Actual shape | Expected | Failure mode | Minimal test |
|---|---|---|---|---|---|---|
| 1 | `verify.py:149,157` receipt | `run_gate.py:478-483` `read_verify_receipt` | nested `checks.artifact.anchor{…}`, `checks.objects{…}` | same | — (this half works) | golden receipt from real `verify.py` parsed by both functions |
| 2 | `read_verify_receipt` return | `verify_staged_objects:494` | flat `{…, "objects":{…}}` | `{"checks":{"objects":{…}}}` | **always refuses** (`no object digests`) | pipe the real return value into the real function |
| 3 | `verify_staged_objects:500-528` | filesystem | resolves under `--root` | artifact root | `file missing (…/src/artifact/bin/…)` | run with `--root=src` + real artifact dir |
| 4 | `lib_common.object_digests` | `run_gate` | digests only, no paths | path+digest | cannot locate | assert each object key maps to an absolute, existing path |
| 5 | `lab_launch.build_target_argv` gate (`:268-283`) | `run_gate` argparse | `--root --verify-report --expect-host --expected-artifact-sha256 --expected-handoff-sha256 --handoff --workload-cgroup` | all accepted | n/a today | argv parse round-trip against `run_gate.main` |
| 6 | `stage.py:213-220` | harness `binary_path` | `<run>/target/release/<name>` | `ROOT/target/release/<name>` where `ROOT=parents[2]` | none | assert `stage.run_dir/target/release` == harness `ROOT/target/release` |
| 7 | archive member `./target/release/.hydra-build-stamp.json` | harness `load_build_stamp` | present in staged tree | same | `no_build_stamp` | assert stamp exists after staging and matches receipt |
| 8 | `run_gate.configure_env:544` | `visible_traffic` → `Fixture._spawn:1355` | `env=env` on the harness, children inherit (`Popen` without `env=`) | `HYDRA_CONSUMER_PROBE=1`, tracer unset | probe silently off | assert child environ carries both |
| 9 | `run_gate:994-1006` step argv | `visible_traffic:1645-1677` argparse | `--preflight-only/--no-concurrency-sweep/--concurrency/--duration/--output` | all exist | argparse exit 2 | parse the exact argv with the harness parser |
| 10 | `visible_traffic:1758` `report.json` | `run_gate.attribute_fixture:582` | gate: has `workdir`; **preflight: no `workdir`** | `workdir` under `/tmp/opencode` | preflight attribution `none` (honest) | assert gate report has `workdir`, preflight reported as unknown |

## Detail on the three that matter

**Artifact-root carrier (critical).** Two acceptable shapes, very different blast
radius:

* *Preferred, 2 files.* `verify.py` records the **absolute** object paths it
  already knows (`--artifact-root`, `--run-dir`), e.g.
  `checks.objects = {"manifest": {"path": "...", "sha256": ...}, ...}`, and also
  records the **staged** binary paths. `run_gate` re-hashes those absolute paths
  after validating each is inside the declared artifact root or the run root.
  Launcher and smoke stay byte-identical, so `2100ae2c…` / `eff378bc4…` / the
  smoke closure are untouched; only the main 17-file closure changes.
* *Costlier.* Add `--artifact-root` to `run_gate`; then
  `lab_launch.build_target_argv` must pass it, which changes the launcher hash,
  its manifest, and the smoke closure — a much wider re-pin for the same result.

Either way the consumer must **containment-check** the path rather than trust it:
`resolve()` must stay under the artifact root or run root, no symlink, no `..`.
That is the "no guessing" rule the attempt-3 report asked for.

**Executed-binary TOCTOU (covered, but not by the gate).** `verify.py` hashes the
**staged** copy (`run/target/release/<name>`); the receipt's `objects` only carry
the **artifact** copy (`bin/<name>`); `run_gate` launches `ROOT/target/release/<name>`
(`:985-990`). So a swap of the executed file after verify is *not* caught by the
gate's re-hash. It **is** caught by the harness: `Fixture.start()`
(`visible_traffic_harness.py:1381-1400`) recomputes `binary_hashes` and raises
`binary_stamp_mismatch` when they differ from the stamp, and the stamp digest is
verified by `verify.py` (`stamp.present`). Since preflight runs before the gate
step and a non-zero step aborts (`:996-1000`), the chain holds — but it is worth
recording the staged digests in the receipt so the gate can refuse *before*
`--help` rather than relying on the harness. Not a blocker; make it explicit.

**Preflight fixture attribution.** `--preflight-only` builds its report without
`workdir` (`visible_traffic.py:1724-1740`), so `attribute_fixture` returns
`{"source": "none"}` for that step. Retention still applies (the fixture is
created and never deleted), so no evidence is lost — but the RUNBOOK's claim that
evidence is copied from `report.json` holds only for the gate step. State it.

## Verified sound (no change needed)

* **Staging placement.** `stage.py:216-220` copies to `<run>/target/release/`;
  the harness derives `ROOT = parents[2]` (`visible_traffic.py:55`) so
  `binary_path = ROOT/target/release` (`harness:321-322`) is the same directory.
* **Stamp.** The archive ships `./target/release/.hydra-build-stamp.json`; it
  lands beside the copied binaries, and `verify.py` checks its digest against
  provenance. The harness's stamp comparison is what makes the executed bytes
  trustworthy.
* **Env propagation.** `run_gate` builds one env (`configure_env:544`) and passes
  it to every `run_managed` (`:725`); the harness spawns Core and Proxy without
  `env=` (`harness:1355-1362`), so both inherit `HYDRA_CONSUMER_PROBE=1`,
  `RUST_LOG=…hydra_core::app=info`, and the tracer var removed.
* **Harness CLI.** Every flag `run_gate` passes exists in
  `visible_traffic:1645-1677`; `--profile` defaults from `HYDRA_BUILD_PROFILE`,
  which `run_gate` sets to `release`.
* **Report path.** `--output` is honoured and `write_report` creates parents
  (`harness:2311`), so `artifacts/preflight` and `artifacts/gate3-w1-attempt1`
  are created; the gate report carries `workdir` (`visible_traffic:1546`).
* **Fixture path validation.** `validate_fixture_path` (`:624`) requires an
  absolute path under `/tmp/opencode` with the `hydra-visible-traffic-` prefix —
  which is exactly what the harness creates (`harness:1311`).
* **Credential route.** `Fixture.start()` creates its user from the frozen public
  literal (`harness:1500`); r11 ran this successfully. Not reopened.
* **Kill scope.** `--workload-cgroup` is a sibling of the driver's `supervisor`
  group, accepted by the approved predicate; `cgroup_exec.py` `67a9f306…`
  unchanged, so attempt 2's kernel proof still stands.

## Minor

1. `run_gate` spawns the harness as literal `"python3"` (`:995`, `:1003`), not
   `sys.executable`. Under a minimal unit `PATH` this is an avoidable failure
   mode; the launcher already uses `/usr/bin/python3`.
2. `_plan()` (`:869-880`) shows `python3` too, but it is validation-only output.
3. The launcher passes `--handoff $RUN/stage/handoff.json`; the run must keep that
   file after staging, or `run_gate`'s handoff re-hash refuses. It did in attempt 3.

## Recommendation

Close 1+2+3 as one change with the receipt carrying **absolute, containment-checked
paths** (preferred shape), then run the owner's authorized local end-to-end
`stage → verify → run_gate` with a **mock first app launch**, asserting the gate
reaches the launch boundary and that the object re-hash reads the *executed*
`target/release` bytes. Add the three minimal tests in rows 2, 3 and 4. Do not
re-verify the kernel wrapper/kill (attempt 2 holds) and do not re-open credentials.

Gate 3 remains r11 **FAIL 36.488 s**; artifact handoff `d6b67242…` and source
`4328b715…` unchanged.

## Follow-up — receipt chain fixed (2026-12-03)

All three defects from this audit are closed, and the fix uses the recommended
shape: the receipt now carries **absolute paths** per object plus both declared
roots, so no consumer flag was needed and the launcher/smoke stay byte-identical.
`lib_common.object_digests` emits eight keys (`artifact.manifest`,
`artifact.binary.*`, `artifact.archive`, `artifact.stamp`, `staged.binary.*`,
`staged.stamp`); `read_verify_receipt` returns them top-level with
`artifact_root`/`source_root`; `verify_staged_objects(receipt)` takes no root.

Also closed: the executed-binary TOCTOU I flagged as "covered only by the
harness" is now caught by the gate itself — `staged.binary.hydra-core` lives in
`<src>/target/release` and a mutation there is refused before `--help`.
`artifact_root` is bound to the external pin by hashing its `provenance.json`,
containment is checked on `resolve()`, and the roots must differ.

I ran the 10-test real chain independently: OK, reaching `startup-hydra-core`,
with both mutation negatives refusing before the boundary. Full detail in
[`r12-receipt-contract-review`](multi-backend-r12-receipt-contract-review.md).
The remaining non-blocking item is that the consumer does not assert the exact
eight-key set (forged-subset hardening only).
