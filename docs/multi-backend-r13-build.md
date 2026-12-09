# r13 — release build, packaging and static artifact audit

Date: 2026-12-03. **Built, packaged, statically audited. NOT authorised for
execution.** No Hydra process, fixture, e2e, network, SSH, commit or push was run
by the build owner. Gate 3 remains **FAILED at r12's 39.058 s**; **r13 is NOT RUN**.

Source: frozen canonical
`4700cb1a86edccfd94fe0e94827e5380b936848c8501ad9269066b35ebc219fb`, **551 inputs**
(r12 baseline `4328b715…`, 550). Independent code review:
[`multi-backend-r13-code-review.md`](multi-backend-r13-code-review.md) — **APPROVE
BUILD**, no source fixes required.

Artifact root (on `/home`, because `/tmp` is at the user's tmpfs quota and returns
`EDQUOT` on every write): **`/home/Technik12345/.r13/hydra-m1-artifacts-r13/`**.

## 1. Build

One authoritative fresh build of **both** binaries, plain repo-pinned toolchain:

```
cargo build --locked --release --target x86_64-unknown-linux-musl \
    --manifest-path Cargo.toml -p hydra-core -p hydra-proxy
```

* Toolchain: repo-pinned **cargo 1.99.0 (5f94df478)** / **rustc 1.99.0 (b940084d7)**
  from `~/.rustup/toolchains/1.99.0-x86_64-unknown-linux-gnu/bin`. The host
  `/usr/bin/cargo` 1.100.0 was **not** used.
* Fresh `CARGO_TARGET_DIR=/home/Technik12345/.r13/hydra-r13-target-1.99`, on `/home`
  (≈1.0 TB free), **not** the 16 G `/tmp` tmpfs.
* 15 variables unset (`RUSTFLAGS`, `CARGO_BUILD_RUSTFLAGS`, `RUSTC_WRAPPER`,
  `RUSTC_WORKSPACE_WRAPPER`, `CC`/`CXX`/`LD`/`AR`/`RANLIB`, `CFLAGS`/`LDFLAGS`,
  the target-specific variants, and both musl linker/rustflags overrides).
* **No** `-static`, **no** linker override, **no** musl-CC override. The toolchain's
  own musl spec links statically.
* `TMPDIR=/home/Technik12345/.r13/tmp` (see attempt 1).
* The user-level `~/.cargo/config.toml` (present since 2026-09-11) sets
  `rustc-wrapper = "kache"` and `HOST_CC = "kache cc"`. For r13 it is **explicitly
  bypassed** via cargo `--config` (`build.rustc-wrapper=""`, `env.HOST_CC="cc"`,
  `env.HOST_CXX="c++"`, `env.CC_KNOWN_WRAPPER_CUSTOM=""`) so the documented intent
  (`RUSTC_WRAPPER` unset) holds and **no object is a cache hit**. `kache stats` are
  byte-identical before and after the build (`local 1004 / miss 944 / dup 37`), i.e.
  **zero cache activity** across all four attempts and the authoritative run.

### Attempt history (recorded, not hidden)

| # | Outcome | Cause |
|---|---|---|
| 1 | FAILED | cc-rs wrote C temp files to `/tmp` → `Disk quota exceeded`. No source or Cargo flag changed in response. Raw log not retained. |
| 2 | SUCCESS, log lost | Same fixed recipe. An erroneous artifact-root cleanup deleted this attempt's log before archiving; **not used as evidence**. |
| 3 | FAILED (no compile) | Launched from the wrong cwd → `manifest path Cargo.toml does not exist`. `build.sh` now `cd`s to the repository root. Log kept as `logs/build-attempt3-cwd-error.log`. |
| 4 | **SUCCESS (authoritative)** | Full 297-line log at `logs/build.log`; `Finished \`release\` profile` present; exit 0. |

Attempts 2 and 4 produced **identical binary hashes**, which is a deterministic
rebuild and confirms the recipe is stable.

### Binaries

| | bytes | SHA-256 |
|---|---|---|
| `hydra-core` | 22,348,240 | `0b3859fbbec44b141e41955c289eeb848d3a94dc73462a29e2e4490077107d23` |
| `hydra-proxy` | 12,900,064 | `a0879cb35d5ab9c3f323f76ace6b35b5014e7c86f009dd6f5cc529a2c58ed849` |

Both are x86-64 ELF `DYN` with `PT_DYNAMIC` and `.rela.dyn`, **no** `PT_INTERP`,
**no** `DT_NEEDED`. Build window `16:22:17Z → 16:26:23Z`, **exit 0**, canonical hash
identical before and after.

### Proxy identity is **not** reproduced from r12 — stated exactly

r12's Proxy was `a42da889…` (12,891,872 B). This fresh build is `a0879cb3…`
(12,900,064 B). The source delta between the two canonicals is **Core-only** (one
added `live_batch.rs`, four Core files changed; the Proxy tree is byte-identical in
the manifest diff).

**Correction (independent artifact review, measured section sizes).** The earlier
wording here said the delta was "+8 192 bytes of `.text`". That was wrong. The
review measured the r13 Proxy as **+8 192 B entirely in `.rodata`**
(r12 1 030 540 → r13 1 038 732), with `.data`, `.data.rel.ro` and `.comment`
byte-identical in size and **`.text` the same size** (9 604 264) but different bytes —
the pattern a section-layout shift produces, since moved rodata addresses change
PC-relative displacements without changing code length. Core `.text` grew by 2 432 B,
consistent with the approved Core source delta.

What is proven:

* it is **not a copy** — new inode, new mtime, different bytes, fresh target dir,
  and `kache stats` show zero local hits during the build;
* the r13 build is **deterministic** — two independent fresh builds (attempts 2 and 4)
  produced the same hashes;
* canonical identity is `4700cb1a…` before and after, and the archive round trip
  reproduces it.

The **cause of the r12/r13 byte difference is not asserted.** The `kache` bypass and
the `TMPDIR` move are environment facts of this build, not a demonstrated cause, and
an identical r12 Proxy is not a requirement. r13 makes no reproducibility claim
against r12 and no claim that the Proxy was or was not altered. No behavioural claim
is drawn from the byte delta.

## 2. Packaging — `/home/Technik12345/.r13/hydra-m1-artifacts-r13/`

| Item | Value |
|---|---|
| `provenance.json` | `eb0f7530f01610c679c10201042d745d99224c4a6fad5879d5786b9e66b05439` |
| `hydra-core` | `0b3859fb…` — 22,348,240 B |
| `hydra-proxy` | `a0879cb3…` — 12,900,064 B |
| Source archive (PAX ns) | `d23ba32e2349b091d00058c68fbefa42bb4cc196f76f3ec65ce9f3c3b2f47c2a` |
| Archive members | **552 regular files** (551 canonical inputs + stamp) + directory members counted separately |
| Build stamp (post-build) | `92f5f900295bf0a10913a98a566fd35841f33fc7db7209d99e4dc143c7437648`, `created_at` **after** `finished_at` |
| Canonical manifest copy | `source-manifest/manifest.json` (551 entries) |
| Handoff | `/home/Technik12345/.r13/hydra-r13-handoff.json` |

* The stamp was produced by the **real helper**
  (`tests/fixtures/visible_traffic_harness.py::write_build_stamp('release')`) after
  the build, with its binary path redirected to the isolated target; `created_at` is
  **stamp time**, not build time, and `provenance.build.started_at/finished_at` are
  authoritative.
* Legacy compiler-input fingerprint: **281** inputs (r12: 280), derived by the actual
  helper; the extracted round trip reproduces it exactly.
* Archive round trip reproduces canonical `4700cb1a…` **and** the legacy fingerprint,
  and the helper's freshness guard is true. No binaries, symlinks, hardlinks,
  devices, keys, `.env`, databases or user scratch in the archive.
* Harness closure: **14 files** (`logs/static-import-closure.json`).
* Logs are copied from the completed local runs, never re-run: Core lib **409 passed
  / 1 ignored**, capture 53, probe 25, fmt, clippy, no-run compile, architecture and
  contracts — all exit 0. The transient parallel `farm` DB-busy flake is recorded
  (`implementation §5`) and is not erased.
* Artifact-manifest: 43 entries, **self-excluded only** for itself; inventory equals
  on-disk files exactly.

## 3. Static artifact audit

Same tool, `/tmp/opencode/hydra-artifact-audit/audit_artifact.py`
(`cee034eb…`, 25 tests already completed and not rerun), run twice against the r13
root (`--temp-root` on `/home` because `/tmp` is at quota):

| Posture | Verdict | PASS | FAIL | NOT_CHECKED |
|---|---|---:|---:|---:|
| default (no execution) | **PASS_WITH_CAVEATS** | 30 | **0** | 3 |
| `--trusted-source-execution` | **PASS_WITH_CAVEATS** | 31 | **0** | 2 |

The trusted flag was used **only** because this is our own reviewed frozen snapshot:
the archive ships `scripts/source-manifest.py`, and verifying the canonical identity
means executing archived Python. It must never be used on a third-party bundle.

The `NOT_CHECKED` items are honest, not passes:

* `binary.labels_not_runtime` — embedded stage labels are compilation evidence, not
  runtime proof.
* `trust.self_signed` — hashes are internally consistent, not a cryptographic trust
  anchor; the tool cannot prove authorship.
* default posture only: `source.canonical` → `NOT_CHECKED`, because it declines to
  execute the archived recipe.

Reports: `/home/Technik12345/.r13/audit-r13/report-{default,trusted}.json`.

## 4. Operator bundle — `/home/Technik12345/.r13/hydra-r13-operator/`

The approved r12 operator guards were copied **unchanged**; only the parser, its two
validated unit files and the RUNBOOK carry r13 data (the r12 files were not edited).

| File | SHA-256 |
|---|---|
| `run_gate.py` | `5cf4cca9e00fc12255c550f6b595dad651e3fef42dab70535eed485ba16d523f` (unchanged) |
| `verify.py` | `a72f7fdd5a0121ec9ea8e4dd677f3f6d32c3851a28e896aaeb40b485e4f2198c` (unchanged) |
| `lib_common.py` | `6ce8a0f300e7302861ba8baacb2646b17b5efa6eb273878d30310d02a88a2a6e` (unchanged) |
| `cgroup_exec.py` | `67a9f3064d2181dbd2218ad84f68f5ee7a296891747af675810ff655b249b47f` (unchanged) |
| `parse_consumer_probe.py` | `312ebce71aa765d214019e9cda4533bf5bdf8fd6e7a73a4972318749971df143` (r13) |
| RUNBOOK | `7890414bceae30b0d4f9c49695f7aab367a096d31f0a03c26ac6b1522c54dec3` |

* Runtime closure: **19 files**; full pins in `manifest.json`
  (`0cda8b7562b6e45e0aff893d2f3bfe258f2e81db565c185d30286e97238da2c3`) and
  `logs/transfer-manifest.json`.
* External bundle identity:
  **`58a601207e0db89c344b38141b830e2dc2f1a705a095f6d5e1e416353229f705`**
  (sha256 over sorted `<relpath>\0<sha256>\n` lines of the 19 runtime files).
* Launcher and its manifest are the **unchanged** r12 pair
  (`2100ae2c…` / `eff378bc…`); `--bundle` is used as given — no revision whitelist.
* Parser contract validated by the parallel parser worker: **86 pure tests** in normal
  and `-O`, verdict **PASS**, real r13 emission `PARSED / READY_DECLARED`, 12
  histograms, `live_batch[ms]` + `live_batches`, r12 raw regression. Evidence copied
  into `logs/parser-validation.json` + `logs/parser-validation-SHA256SUMS`.
  This owner did **not** re-run those 86 tests.
* Non-parser operator modules re-run here against the r13 parser: `test_prep` 42,
  `test_integration` 14, `test_safety` 44, `test_safety_delta` 42,
  `test_receipt_chain` 10, `test_spawn_race` 14 — **all OK**; `optimized_gates.py`
  exits 0 both normally and under `-O` (`all_held: true`).
* The handoff uses the accepted `hydra.artifact.builder-handoff/v1` schema with
  `revision_target: r13`, because the unchanged `lib_common.py` accepts only that or
  `hydra.r12.handoff/v1`. Receipt schema `hydra.r12.verify/v1` and lab marker
  `hydra-mb-r12` are frozen guard identifiers, not revision claims.

## 5. Handoff

Two handoff files exist, both `hydra.artifact.builder-handoff/v1`,
`revision_target: r13`:

| File | Purpose |
|---|---|
| `/home/Technik12345/.r13/hydra-r13-handoff.json` | original (SHA `d0ec9c89…`), **preserved byte-for-byte** as the artifact-review record |
| `/home/Technik12345/.r13/hydra-r13-handoff-r2.json` | current (SHA `f842a9f9…`): same artifact pins, new operator identity after the staging revision fix |

The r2 handoff supersedes the original only in the **operator identity and the
`stage_fix` evidence block**; every artifact field (canonical/legacy source, binaries,
archive, stamp, provenance and manifest pins, audit) is copied from the approved
original and re-verified against the bytes on disk. See
[`multi-backend-r13-staging-review-response.md`](multi-backend-r13-staging-review-response.md).

Both carry canonical + legacy source, build window/toolchain/attempts, both binaries,
ELF facts, archive, stamp, provenance/manifest pins, operator closure + bundle pin,
launcher pin, audit summaries and paths, Gate 3 status and limits. Their SHA-256 values
are pinned **out of band** by the manager; embedding a handoff's own hash inside it
would be circular, and the artifact cannot vouch for itself.

## 6. Not claimed

* Not ready for team1 execution: the artifact is approved, but the staging/test delta
  awaits the short focused review
  ([`multi-backend-r13-staging-review-response.md`](multi-backend-r13-staging-review-response.md)).
* No runtime, no capture, no e2e, no network, no SSH, no commit or push.
* No Gate 3 pass, throughput, latency or SLO claim; **r13 is NOT RUN**.
* The r13 test log does not prove the team1 gate passes.
* No claim that the Proxy reproduces r12's bytes; the difference is documented and its
  cause is not asserted.