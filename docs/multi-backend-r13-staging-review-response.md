# r13 staging blocker — fix and re-freeze (response to the artifact review)

Date: 2026-12-03. **Operator-only fix.** No artifact change, no rebuild, no repackage,
no re-pin of the 43-file artifact, no Hydra/fixture/network/SSH/Cargo. Gate 3 remains
**FAILED at r12's 39.058 s**; r13 is **NOT RUN**.

Input: [`multi-backend-r13-artifact-review.md`](multi-backend-r13-artifact-review.md)
— verdict **BLOCKED** on one concrete mismatch, artifact/bins/source **approved**.

## 1. The blocker

`stage.py` carried a leftover revision literal:

```python
revision = handoff.get("revision_target") or handoff.get("revision")
if revision != "r12":
    raise C.PrepError(f"handoff revision is not r12: {revision!r}")
```

Against the genuine r13 handoff it refused before doing anything:

```json
{"schema": "hydra.r12.stage/v1", "status": "REFUSED",
 "reason": "handoff revision is not r12: 'r13'"}
```

## 2. The fix (one file, no API change)

`stage.py` now delegates revision identity to the check `lib_common` already owns:

```python
C.require_handoff_schema(handoff)   # known schema + non-empty revision_target/revision
```

- **No revision literal** remains, and no allow-list of revisions is introduced.
- The trusted revision is whatever handoff the manager **pinned by SHA-256**
  (`--expected-handoff-sha256`), which is verified before anything else — so this is
  staging trust, not a new arbitrary-input API.
- Every absolute-path/SHA pin, archive-safety check, manifest check, ELF check and
  out-of-band anchor is unchanged.
- The emitted report keeps the frozen consumer schema string
  **`hydra.r12.stage/v1`** and reports the staged revision in `revision_target`
  (historical compatibility, not a protocol feature).

`require_handoff_schema` still refuses an unknown schema and a handoff with no
revision, so delegation did not weaken the requirement.

## 3. TDD — actual RED, then actual GREEN

**RED** (real `stage.py` with the literal restored in a scratch copy, real r13 artifact
and real r13 handoff):

```text
{"schema": "hydra.r12.stage/v1", "status": "REFUSED",
 "reason": "handoff revision is not r12: 'r13'"}          exit 2
```

The new regression cases failed 12/16 against that copy, each with that message.

**GREEN** (real, unmodified pipeline, distinct roots `artifact/`, `src/`, `operator/`):

| Step | Result |
|---|---|
| `stage.py --dry-run` | `DRY_RUN_OK`, `revision_target: r13`, 43 manifest entries, 552-file archive |
| `stage.py` (real) | **`STAGED`**, `revision_target: r13`, **679 members** extracted, both binaries staged with matching SHA + mtime |
| `verify.py --trusted-source-execution` | exit 0, **verdict PASS**, 8 absolute-path objects, canonical `4700cb1a…` PASS, legacy PASS, stamp PASS, binaries PASS, freshness PASS |
| `read_verify_receipt` | accepted, both roots absolute and **distinct** |
| `verify_staged_objects` | `ok=true`, `problems=[]` (executed-binary TOCTOU re-hash) |
| `run_gate.main()` to the app boundary | exit 0, **6 calls** — `startup-hydra-core--help`, `…--version`, `startup-hydra-proxy--help`, `…--version`, `preflight`, `gate3-w1-attempt1` |

The app boundary is the same recorder used by the unit tests: hostname, cgroup files and
`run_managed` are mocked; **no Hydra process, fixture or cgroup write happened**.

## 4. Tests — the real gap the review identified

`tests/test_receipt_chain.py` is now **parameterised over externally pinned fixtures**
instead of hardcoding r12:

| Fixture | Artifact | Provenance pin | Handoff pin | Revision | Entries |
|---|---|---|---|---|---|
| `r12` (regression) | `/tmp/opencode/hydra-m1-artifacts-r12` | `1605dee5…` | `d6b67242…` | r12 | 36 |
| `r13` (actual) | `/home/Technik12345/.r13/hydra-m1-artifacts-r13` | `eb0f7530…` | `d0ec9c89…` | r13 | 43 |

Each fixture's expected metadata comes from the **external pin table**, never from the
handoff it describes, so a self-consistent but wrong artifact cannot vouch for itself.
Each class runs the **real** `stage.py` subprocess into its own `src/`, then the real
`verify.py`, then `read_verify_receipt` → `verify_staged_objects` → real
`run_gate.main()` to the mocked app boundary.

Cases per fixture: pinned revision/manifest/canonical in the stage report, positive chain
to the app boundary, 8-object receipt with absolute paths, distinct roots, TOCTOU re-hash
OK, tampered artifact binary, tampered executed binary, wrong external provenance pin,
missing `objects`, missing `artifact_root`, artifact_root == source_root, and
artifact_root without matching provenance.

Additional class `StageRevisionGate`: `stage.py` contains no revision literal and does
delegate; a handoff **without** a revision is still refused; an unknown schema is still
refused; both known schemas accept any non-empty revision.

Module loading is hardened: `lib_common`/`run_gate`/`stage`/`verify` are evicted from
`sys.modules` if a cached entry points at a different directory, and the test asserts it
imported **this** closure's files — a stale r12 module can no longer satisfy the tests.

Results (this closure, actual run):

| Suite | Normal | `-O` |
|---|---|---|
| `test_receipt_chain` | **29 tests OK** (0 skipped — both fixtures present) | **29 OK** |
| `test_prep` | **43 OK** | **43 OK** |
| `test_integration` | 14 OK | — |
| `test_safety` | 44 OK | — |
| `test_safety_delta` | 42 OK | — |
| `test_spawn_race` | 14 OK | — |
| `tests/optimized_gates.py` | exit 0, 26 refusals held | exit 0, 26 held, `all_held: true` |

`test_prep.py`'s old `test_wrong_revision_refused` asserted the literal that was the
defect. It is replaced by `test_revision_identity_is_delegated_to_the_pinned_handoff`
and `test_missing_revision_refused`, so the contract is pinned in both directions.

The parser's 86 unit tests were **not** re-run (parser unchanged, SHA `312ebce7…`), and
no Cargo/Rust/build test was repeated.

## 5. RUNBOOK correction (same bundle)

The r13 RUNBOOK paired `stage.py --run-dir "$R13_RUN"` with the launcher's
`--root "$R13_RUN/src"`, but `stage.py` extracts **into** its `--run-dir`. Corrected to
one consistent layout:

```bash
export R13_RUN=/root/hydra-mb-run-r13-<STAMP>
export R13_SRC="$R13_RUN/src"                     # staged source tree (stage output)
stage.py  --run-dir "$R13_SRC" ...
verify.py --run-dir "$R13_SRC" --json-out "$R13_SRC/verify.json" ...
run_gate.py --root "$R13_SRC"
lab_launch.py --root "$R13_SRC" --bundle "$R13_RUN/operator"
```

`artifact/`, `src/` and `operator/` remain **distinct** trees, and the RUNBOOK now shows
how to populate `artifact/` and `operator/` before the gate. No cgroup path or hash is
guessed; pins stay explicit flags.

## 6. Identity after the fix

| Object | Value |
|---|---|
| Artifact `provenance.json` | `eb0f7530f01610c679c10201042d745d99224c4a6fad5879d5786b9e66b05439` (**unchanged**) |
| Artifact `artifact-manifest.json` | `aa26bf9b4759c1955dfd333980aa94d79c0386c4dcf3c94bc4cbbf0a6131a759` (**unchanged, 43 entries**) |
| Source archive | `d23ba32e2349b091d00058c68fbefa42bb4cc196f76f3ec65ce9f3c3b2f47c2a` (**unchanged**) |
| Binaries | `0b3859fb…` / `a0879cb3…` (**unchanged**) |
| Canonical source | `4700cb1a86edccfd94fe0e94827e5380b936848c8501ad9269066b35ebc219fb`, 551 inputs |
| **Operator bundle (new)** | **`4c1dca91d711d0c4a37b3a02e3c71741af97d099e4396bf0deb522c3a2f73dba`** |
| Operator `manifest.json` | `86d0879d8cf1376b39e0160d0c8ace0170ee856f21e0aed99e28144100b0c86d` |
| `stage.py` | `19f3c9500ca5b5825384283f6c8f2437be3af3cff0cb200acc1cdfb92079fddc` |
| `tests/test_receipt_chain.py` | `53ea85978a13d7b8c35636d52a0a31f84a45772f7d34c9f754dcde095cfc0b0b` |
| `tests/test_prep.py` | `7d987ce9ffef6549ba48292e148241fefe9a96ba171885bb23de74b92b84ebac` |
| `RUNBOOK.md` | `fa1efd47415f6c0a7f4084b20e7198f8b1002e3863a5fdaef43a0da82d853270` |
| Original handoff | `d0ec9c893e2c443a5cc21bf60242efc4be1851ae3738af44e57c56b2b62f1e9d` (**preserved**) |
| **New handoff `-r2`** | **`f842a9f9c9ee535d6d8ecdac76a53e1d4122973a9e65c3a0f57b0979292a1773`** |

Four operator files changed: `stage.py`, `tests/test_prep.py`,
`tests/test_receipt_chain.py`, `RUNBOOK.md`. The other 15 are byte-identical to the
reviewed closure; `run_gate.py`, `verify.py`, `lib_common.py`, `cgroup_exec.py` and the
parser keep their approved hashes.

### Manifest self-reference, stated formally

`manifest.json` is the authoritative identity: `bundle_sha256` is a recipe digest over
the **19 runtime files only**, so it does not depend on the manifest itself, on `logs/`
or on any evidence copy. The manifest therefore declares
`self_excluded: ["manifest.json", "logs/"]` and `self_verifying: false`.
`logs/bundle-sha256.json` is a convenience inventory that also excludes itself and says
so; **it never claims to verify its own digest**.

## 7. Artifact untouched

The 43-file artifact root is byte-identical to what was reviewed and approved: the
provenance, manifest, archive, stamp and both binaries all hash-match, and the inventory
equals the on-disk tree exactly. No rebuild, no repackage. The packaged copy of the build
report inside the artifact is **historical**; the corrected wording (the +8 192 B is in
`.rodata`, `.text` size unchanged, cause not asserted) lives in
[`multi-backend-r13-build.md`](multi-backend-r13-build.md) and in the r2 RUNBOOK, which
carries an explicit note pointing at this document.

## 8. Decision

Ready for a **short focused review** of the staging/test/handoff delta. After that, one
r13 w1 attempt under the unchanged recipe is the next authorised step. No throughput or
SLO claim is made here, and r13 remains **NOT RUN**.