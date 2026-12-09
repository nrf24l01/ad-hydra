# r14 operator readiness — frozen baseline, build input, pending anchors

Date: 2026-12-03. **PREPARED, NOT RUN.** No Rust change, no Cargo, no build, no Hydra,
no fixture, no SSH, no network, no cgroup write. The R14 Rust implementation is under
review and **no R14 artifact, provenance, handoff or binaries exist yet**.

Gate 3 remains **NOT PASSED**. The latest runtime is r13 attempt 1 with latency
**UNMEASURED** (probe flow listing returned 0 rows; cause = **delayed visibility** of
the qualifying row, identity UUID-pinned and filter exclusion eliminated). The last
**measured** latency is **r12 FAIL 39.058 s**. **R14: NOT RUN.**

## 1. What this prep delivers

| Artefact | Path |
|---|---|
| Version-tagged baseline copy of the approved operator | `/home/Technik12345/.r14/operator-prep-baseline/` |
| Build input mapping (this prep's contract for the build task) | `/home/Technik12345/.r14/r14-operator-build-input.json` |
| Baseline validator (51 checks, all PASS) | `/home/Technik12345/.r14/validate_r14_baseline.py` |
| Validator output | `/home/Technik12345/.r14/validate-output.txt` (`53e5192c…d16b`) |

Build input mapping SHA-256:
**`02e461c2a3c9bccfc608f59d66408b294107f7704144731a352936295d60bf78`** (10 171 B).

Nothing here is a release. The copy is a **template** tagged as such; it is not a
runtime, it is not rebuilt, and it is not relabelled as an R14 artifact.

## 2. The operator closure is unchanged from r13 — and that is correct

R14 changes **product SQL only** (committed LIVE-ID coalescing / duplicate handling).
It does **not** touch the probe grammar, the gates or the wrapper. So the operator
closure is the same 19 files, byte-identical:

| Item | Value |
|---|---|
| top-level runtime files | **19** |
| bundle `sha256` | `4c1dca91d711d0c4a37b3a02e3c71741af97d099e4396bf0deb522c3a2f73dba` |
| manifest `sha256` | `86d0879d8cf1376b39e0160d0c8ace0170ee856f21e0aed99e28144100b0c86d` |
| recipe | sha256 over sorted `<relpath>\0<sha256>\n` of the 19 entries |
| self-excludes | `manifest.json`, `logs/` |

The recipe is **independent of `manifest.json` itself and of `logs/`**, so the manifest
can carry its own identity without a circular digest.

**Exactly 19 top-level runtime files**, excluding `manifest.json` and `logs/`. Ten of
those are `tests/…` members. That is deliberate and safe: `tests/test_receipt_chain.py`
is a **gate precondition** (the real receipt chain), not a product import. This prep
does not filter them out, because removing them would change a reviewed closure.

| Frozen component | SHA-256 |
|---|---|
| `run_gate.py` | `5cf4cca9e00fc12255c550f6b595dad651e3fef42dab70535eed485ba16d523f` |
| `verify.py` | `a72f7fdd5a0121ec9ea8e4dd677f3f6d32c3851a28e896aaeb40b485e4f2198c` |
| `lib_common.py` | `6ce8a0f300e7302861ba8baacb2646b17b5efa6eb273878d30310d02a88a2a6e` |
| `cgroup_exec.py` (wrapper) | `67a9f3064d2181dbd2218ad84f68f5ee7a296891747af675810ff655b249b47f` |
| `parse_consumer_probe.py` | `312ebce71aa765d214019e9cda4533bf5bdf8fd6e7a73a4972318749971df143` |
| `stage.py` | `19f3c9500ca5b5825384283f6c8f2437be3af3cff0cb200acc1cdfb92079fddc` |
| launcher `lab_launch.py` | `2100ae2c3b477aaa81481e889f085441a9730453bf03df2258a531753699b117` |
| launcher manifest | `eff378bc4fb0addd304101bc44ae86dcf56e3f7733038f9980ab6995bce4e395` |

Baseline copy verified **byte-identical to its immutable r13 origin** (20/20 files,
mtimes preserved). The r13 operator directory is untouched.

## 3. The r13 staging bug cannot recur

The r13 blocker was a literal revision check in `stage.py` that refused a genuine r13
handoff. That is fixed **generically**, and this prep re-verifies it:

- `stage.py` contains **no revision-literal gate** — revision identity is delegated to
  `lib_common.require_handoff_schema`, which requires a **non-empty**
  `revision_target`/`revision` and a recognised handoff schema
  (`hydra.artifact.builder-handoff/v1`, `hydra.r12.handoff/v1`).
- The trusted revision is established by the **externally supplied**
  `--expected-handoff-sha256`, not by the payload's self-description.
- **R14 needs no staging-code edit.** It is accepted by the same non-empty rule. Any
  genuinely new schema string would need only an allowlist entry.

The receipt-chain fixture loader is **parameterised**: `tests/test_receipt_chain.py`
holds a `FIXTURES` table where each entry carries its **externally pinned**
provenance/handoff SHA, revision, manifest entry count and canonical hash, documented as
"NOT read from the handoff it describes". It already runs both `r12` and `r13`.

**No `r14` fixture case is added here.** A case without a real artifact would be a fake
pass. R14 is added by **supplying its pins** to that same loader once the build exists —
no production code change.

## 4. Metrics grammar: unchanged, so no parser revision

`consumer_probe.rs` is **not in the R14 diff**, so the emission grammar is byte-identical
to r13 and parser `312ebce7…` reads R14 as-is:

- 12 histograms per revision; `live` is replaced by **`live_batch[ms]`** (per flush)
- denominator **`live_batches`**; `live_events` / `live_ingested` stay per-event
- nine exclusive phase totals and `residual_us` unchanged
- `live` keeps its name and microsecond unit as a cumulative total

Re-verified against the frozen r13 sample: `PARSED` / `READY_DECLARED`, `live_batch[ms]`,
denominator `OK`, 12 histograms. **No 86-test rerun is needed** — the source is unchanged
and this is a static note, not a new claim.

## 5. R14 source facts (recorded, not built)

| Item | Value |
|---|---|
| canonical source | `760f02c5adbe605661fd3866cb94bb163af2d53d7faa7738636d7930c34facb0` |
| inputs | **553** |
| diff scope | committed LIVE-ID coalescing / duplicate SQL (product only) |
| Core lib | **440 passed**, strict 0 |
| build authorisation | **NOT granted** |

## 6. External anchors are PENDING — do not borrow r13's

Exactly two external anchors exist, both **out of band**, both **PENDING the build**:

| Anchor | Value |
|---|---|
| artifact `provenance.json` sha | `PENDING_R14_BUILD` |
| builder handoff sha | `PENDING_R14_BUILD` |

**r13's `eb0f7530…` (provenance) and `f842a9f9…` (handoff) must NOT be reused.** They
pin r13 and would silently mis-verify an r14 artifact. They appear in the mapping only
under `previous_revision_anchors_for_contrast_only` with `do_not_use_for_r14: true`.

Three separate identities, never conflated:

| Role | What it is |
|---|---|
| source identity | R14 canonical `760f02c5…` (553 inputs), recomputed by `verify.py` |
| artifact identity | R14 `provenance.json` sha (external, PENDING) |
| handoff identity | R14 builder-handoff sha (external, PENDING) |
| operator identity | bundle `4c1dca91…` / manifest `86d0879d…` (unchanged) |

## 7. Runtime flags — exact, unchanged

| Flag | Value |
|---|---|
| metadata budget | **8 s** — **not extended** |
| median bound | **15 s** |
| ceiling | **60 s** |
| publication wait | **90 s** |
| `HYDRA_CONSUMER_PROBE` | `1` |
| `HYDRA_CAPTURE_PROBE_PATH` | **unset** |
| `RUST_LOG` scope | `hydra_core::app=info` |
| capture tracer | **OFF** (r11 tracer off; r14 comparable to r12/r13) |

After the r13 probe exposed delayed visibility, the 8 s metadata API budget is
deliberately **not** extended and no threshold changes. That is a manager decision on
the measurement path, not something this prep may alter.

## 8. Proposed build/preflight template — **PENDING fields are not executable**

> Every `PENDING_*` below must come from the real R14 build. Nothing here was executed.

```bash
RUN=/root/hydra-mb-run-r14-<UTCSTAMP>
ART="$RUN/artifact"; SRC="$RUN/src"; OPS="$RUN/operator"
HANDOFF="$RUN/handoff-r14/hydra-r14-handoff.json"

ART_SHA=PENDING_R14_PROVENANCE_SHA      # manager-approved, NOT eb0f7530 (that is r13)
HANDOFF_SHA=PENDING_R14_HANDOFF_SHA     # manager-approved, NOT f842a9f9 (that is r13)

# 1) stage: --run-dir IS the source root (stage.py extracts INTO it)
python3 stage.py --artifact-root "$ART" --run-dir "$SRC" --handoff "$HANDOFF" --dry-run \
    --expected-artifact-sha256 "$ART_SHA" --expected-handoff-sha256 "$HANDOFF_SHA"
python3 stage.py --artifact-root "$ART" --run-dir "$SRC" --handoff "$HANDOFF" \
    --expected-artifact-sha256 "$ART_SHA" --expected-handoff-sha256 "$HANDOFF_SHA"

# 2) receipt (the only shape run_gate accepts)
python3 verify.py --run-dir "$SRC" --artifact-root "$ART" --handoff "$HANDOFF" \
    --trusted-source-execution \
    --expected-artifact-sha256 "$ART_SHA" --expected-handoff-sha256 "$HANDOFF_SHA" \
    --json-out "$SRC/verify.json"
echo "verify exit=$?"      # 0 PASS, 1 FAIL, 3 NOT_CHECKED, 2 REFUSED

# 3) one w1 gate — unchanged launcher, discovered cgroup, no typed path
systemd-run --unit="hydra-mb-r12-w1-$TOKEN" --collect --wait --pipe \
  --slice=hydra-lab.slice --property=Delegate=yes \
  --property=DelegateSubgroup=supervisor \
  --property=MemoryMax=2G --property=MemorySwapMax=0 --property=CPUQuota=200% \
  --property=WorkingDirectory="$SRC" \
  --setenv=HYDRA_CONSUMER_PROBE=1 --setenv=RUST_LOG=hydra_core::app=info \
  /usr/bin/python3 /tmp/opencode/hydra-r12-lab-launch/lab_launch.py \
    --mode gate --expect-host team-1 \
    --root "$SRC" --bundle "$OPS" \
    --expected-artifact-sha256 "$ART_SHA" \
    --expected-handoff-sha256 "$HANDOFF_SHA" \
    --handoff "$HANDOFF"
```

Layout is identical to the proven r13 run: `artifact/`, `src/`, `operator/` are **three
distinct paths**, the receipt lands at `$SRC/verify.json`, and `--run-dir` is `$SRC`
(**not** `$RUN` — stage.py extracts *into* `--run-dir`).

The unit prefix `hydra-mb-r12-w1-` is the **frozen `LAB_CGROUP_MARKER`** in the unchanged
launcher/gate: a safety marker for "owned lab child", **not** a revision label.

## 9. What the build task still owes (after review)

All five are now **done** (the R14 artifact, operator and handoff were built and frozen
by their owners):

1. **R14 artifact** produced: 51 manifest entries, provenance `bff26322…`, Core
   `57fe3ef2…` (22 364 624 B), Proxy `a0879cb3…` (12 900 064 B).
2. **External anchors frozen**: provenance `bff26322…`, handoff `321abace…` — both
   verified on disk before use, never borrowed from r13.
3. **R14 operator manifest** `b1f63b0b…` / bundle `7060109b…` and the **R14 handoff**
   generated by the owner. (The bundle moved from r13's `4c1dca91…` because the closure's
   `RUNBOOK.md` gained r14 revision labels and the manifest carries `revision: r14`; the
   guards themselves are byte-identical.)
4. **Transport archives built** — see §11.
5. One team1 w1 remains **unauthorised** pending review approval.

## 10. Safety and non-claims

- **No** product/Rust/operator/launcher/harness/protocol change. The baseline copy is a
  byte-identical snapshot of an approved closure.
- **No** Cargo, build, tests, Hydra, fixture, SSH, runtime, network or cgroup write.
- Old r13 operator/artifacts preserved immutable; retained fixture
  `/tmp/opencode/hydra-visible-traffic-r9dhojpb` (0700, 225 MiB) untouched.
- The real kernel proof from **r12 attempt 2** (12/12 assertions, `cgroup.kill` on a
  `setsid`-escaped grandchild) still stands: the wrapper `67a9f306…` and the scheduler
  are unchanged, so **no team1 cleanup smoke is repeated**.
- No release permission is claimed. **R14 is NOT RUN**; Gate 3 remains **NOT PASSED**.

## 11. Transport — built and verified (PREPARED, NOT RUN)

Location `/home/Technik12345/.r14/transport/`.

| Archive | SHA-256 | bytes | files |
|---|---|---:|---:|
| `hydra-r14-artifact-transport.tar` | `d7f897bd1f70ca6fb8087af57702ea093d6422f3ac08d316d43a61058025113b` | 43 878 400 | 52 |
| `hydra-r14-operator-transport.tar` | `79285c2ec10b80adc76c4d27a214881864d8f00f8dfb7bb5deff44d06d065ddc` | 389 120 | 20 |
| `hydra-r14-launcher-transport.tar` | `21e44d728465e670898c2e948e9939f1fbf0246e00c230be5d1ccfd73cc73a5b` | 30 720 | 2 |
| `hydra-r14-handoff-transport.tar` | `c7e6ad507a38e6847a5ad209dc40c545e28d41111dfb583427db6606d398da74` | 10 240 | 1 |
| `hydra-r14-transport-manifest.json` | `466d5806ef7bd1e16e86ed31d5cdd504b9e1a264a2c2ac8cecc4af0e5be210fe` | — | — |

Counts: artifact **52** = 51 manifest entries + `artifact-manifest.json`; operator
**20** = 19 closure files + `manifest.json`; launcher **2**; handoff **1**.

The outer manifest lives **outside** every archive, so it pins their digests with no
circular dependency. The handoff is a separate archive so a future handoff revision can
replace it without moving the artifact archive hash.

### Verification (68 checks, all PASS)

`verify_transport_r14.py` re-derives everything from the archives rather than trusting
the builder: digests, entry counts, safe names (no absolute, no `..`, no
`__pycache__`/`.pyc`), **byte equality and nanosecond mtimes** on extract, the operator
bundle recipe, the 51-entry artifact manifest, and that the inner PAX source archive was
carried **unaltered** (`becda811…`, 554 regular files + 127 directories, stamp
`37618932…`). The artifact archive rebuild is **deterministic** (identical sha256).

### Future command — no pending pins

`hydra-r14-future-operator-command.sh` passes `sh -n` **and** `bash -n`; all 49 flag
checks against the actual `stage.py`/`verify.py`/`lab_launch.py` pass. The only variables
are the fresh run root and the unit token:

```bash
ART_SHA=bff263228f4bf4f3995ec89284340bf0a120f4b1480b1f72150c7101d5ed98f5
HANDOFF_SHA=321abace1576ca45519708464d7d8c745fec138642d6c655e626f0b27c230843
RUN=/root/hydra-mb-run-r14-<UTCSTAMP>
# stage: --run-dir IS the source root
python3 stage.py --artifact-root "$RUN/artifact" --run-dir "$RUN/src" \
                 --handoff "$RUN/handoff-r14/hydra-r14-handoff.json" \
                 --expected-artifact-sha256 "$ART_SHA" \
                 --expected-handoff-sha256 "$HANDOFF_SHA"
python3 verify.py --run-dir "$RUN/src" --artifact-root "$RUN/artifact" \
                  --handoff "$RUN/handoff-r14/hydra-r14-handoff.json" \
                  --trusted-source-execution \
                  --expected-artifact-sha256 "$ART_SHA" \
                  --expected-handoff-sha256 "$HANDOFF_SHA" \
                  --json-out "$RUN/src/verify.json"
# one w1, launcher discovers the cgroup, no path typed
systemd-run --unit="hydra-mb-r12-w1-$TOKEN" --collect --wait --pipe \
  --slice=hydra-lab.slice --property=Delegate=yes \
  --property=DelegateSubgroup=supervisor \
  --property=MemoryMax=2G --property=MemorySwapMax=0 --property=CPUQuota=200% \
  --property=WorkingDirectory="$RUN/src" \
  --setenv=HYDRA_CONSUMER_PROBE=1 --setenv=RUST_LOG=hydra_core::app=info \
  /usr/bin/python3 /tmp/opencode/hydra-r12-lab-launch/lab_launch.py \
    --mode gate --expect-host team-1 \
    --root "$RUN/src" --bundle "$RUN/operator" \
    --expected-artifact-sha256 "$ART_SHA" \
    --expected-handoff-sha256 "$HANDOFF_SHA" \
    --handoff "$RUN/handoff-r14/hydra-r14-handoff.json"
```

The unit prefix `hydra-mb-r12-w1-` is the **frozen `LAB_CGROUP_MARKER`**: an ownership
marker for an owned lab child, **not** a revision label. `stage.py` accepts r14 through
the generic non-empty-revision rule — **no version literal anywhere**.

### Transport safety

Read-only against every input; only files under `.r14/transport/` were written. `/tmp`
was not used for artifacts (HOME is disk-backed); disk space and a bounded write were
probed before building. All r3–r13 history and the retained fixtures are untouched.
