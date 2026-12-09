# Multi-backend artifact verification (static, r12-ready)

Status: **tooling + r11 fixture verified (static only); no product code, build, SSH or runtime touched.** This document
describes a reusable static verifier for packaged Hydra artifacts, records its result against the existing r11 artifact
(read-only), and defines the input contract r12 must satisfy. Owner of this document: artifact-verification task. Do not
fold these findings into the design, plan or progress ledgers, which other workers own.

## 0. Gate status correction (important)

| Run | Gate 3 result | Note |
|---|---|---|
| r10 | **FAIL, 35.19 s** vs 15 s median | historical |
| **r11 (latest)** | **FAIL, 36.488 s** vs 15 s median | 60 s ceiling passed, `integrity_verified=1`, 7 594 requests, 0 client errors |

r11 runtime **did run** on team1. Earlier wording in this document that cited r10's 35.19 s as the latest result was
wrong and is corrected here. The r11 trace attributes the latency to Core ingest backlog; no fix is authorised.

**This tool ran no runtime check at all.** Every r11 result below is static file analysis. `binary.labels_not_runtime`
and `trust.self_signed` are `NOT_CHECKED` by design, and `source.canonical` is `NOT_CHECKED` unless archived code
execution is explicitly authorised (§2).

## 1. Why this exists

The r11 handoff asserts facts a reviewer must be able to re-derive without trusting prose:

1. the 40-file inventory is complete and self-excluding;
2. the source archive is safe to unpack and preserves nanosecond mtimes;
3. the **canonical** (549, untracked-inclusive) and **legacy** (279, stamp) source identities reproduce;
4. the binaries are the expected static-PIE shape and match their digests.

Re-deriving those by hand fails silently in two ways, both hit during preparation:

- Python's float-based `tarfile.extractall` loses the low nanoseconds of a PAX `mtime`. A default extraction of the
  r11 archive produced 279 files but the **wrong** digest; extracting with explicit `os.utime(ns=...)` from the PAX
  string reproduced `502676b0…` exactly.
- `name.lstrip('./')` strips a character *set*, so `.cargo/config.toml` becomes `cargo/config.toml` — one of the 549
  inputs silently disappears.

The verifier parses PAX mtimes as strings, restores integer nanoseconds, strips exactly one `./`, and has regression
tests for both.

## 2. Safety boundary (corrected — this is the important part)

The archive ships `scripts/source-manifest.py`. Recomputing the canonical digest by running it means **executing Python
that came from the artifact**. Extraction guards — path traversal, symlink, device, duplicate, size and expansion caps
— protect the filesystem. They do **not** sandbox a Python interpreter.

Therefore:

- **Default: archived code is never executed.** `source.canonical` reports `NOT_CHECKED` with the reason "declined:
  executing archived Python requires --trusted-source-execution", and a dedicated `safety.archived_code_execution`
  check records the posture.
- **Opt-in: `--trusted-source-execution`.** Only valid for a trusted repository artifact your team built. Even then the
  script must be a regular file resolving inside the extract root; a symlinked or escaping `source-manifest.py` is
  refused.
- **Unaffected by the flag** (pure file IO, no execution): manifest verification, archive structure/safety/caps, the
  **legacy** fingerprint (a documented mirror of the real helper — `hashlib` + `stat` over extracted bytes, never
  executed), `readelf` ELF parsing (a read-only parser, not archive code), and stamp/build/mtime semantics.

An earlier version of this tool ran the archived script unconditionally and described extraction as if it made that
safe. That was wrong: safe extraction does not imply safe execution. The flag and the default decline fix it.

## 3. Deliverables

| Path | Purpose |
|---|---|
| `/tmp/opencode/hydra-artifact-audit/audit_artifact.py` | The auditor. Python 3.10+, stdlib only, file IO plus read-only `readelf`. |
| `/tmp/opencode/hydra-artifact-audit/test_audit_artifact.py` | 25 tests: pure helpers, synthetic positives, negative fixtures, real-r11 fixture. |
| `/tmp/opencode/hydra-artifact-audit/README.md` | Usage, safety model, stated limits. |
| `/tmp/opencode/hydra-artifact-audit/r11-report.json` | Report, default posture (no archived code executed). |
| `/tmp/opencode/hydra-artifact-audit/r11-report-trusted.json` | Report, `--trusted-source-execution`. |
| `/tmp/opencode/hydra-artifact-audit/test-log.txt` | Actual `-v` test output. |
| `/tmp/opencode/hydra-artifact-audit/r12-builder-handoff.json` | Machine handoff for the r12 builder. |

The tool reuses the existing recipes: the canonical identity is recomputed by the artifact's **own**
`scripts/source-manifest.py --check` (opt-in), and the legacy identity by a documented mirror of
`tests/fixtures/visible_traffic_harness.py::source_fingerprint`, with a test asserting mirror and real helper agree on a
controlled tree. No competing hash was introduced and no algorithm was rewritten.

## 4. Exact commands

```bash
cd /tmp/opencode/hydra-artifact-audit

# default (safe): archived Python is NOT executed
python3 audit_artifact.py /tmp/opencode/hydra-m1-artifacts-r11 --json-out r11-report.json

# trusted repository artifact only: recompute the canonical digest
python3 audit_artifact.py /tmp/opencode/hydra-m1-artifacts-r11 --trusted-source-execution \
    --json-out r11-report-trusted.json

# manifest + archive + binaries only
python3 audit_artifact.py /tmp/opencode/hydra-m1-artifacts-r11 --no-extract

# r12 input contract
python3 audit_artifact.py --schema

# tests
python3 test_audit_artifact.py -v
```

Exit codes: `0` no FAIL, `1` at least one FAIL, `2` usage/tool error.

## 5. r11 verification result (actual runs, static only)

Default posture:

```
PASS_WITH_CAVEATS: 30 pass, 0 fail, 3 not-checked, 33 checks   (exit 0)
```

Trusted posture:

```
PASS_WITH_CAVEATS: 31 pass, 0 fail, 2 not-checked, 33 checks   (exit 0)
```

Reproduced from the archive alone, with no live checkout:

| Fact | Reproduced value |
|---|---|
| Canonical source identity | `5bb4428bcb70b9c6dceecd678f8311bb07fb3c15be1a7fbf7245987cf95cc68b`, 549 inputs (**opt-in**) |
| Legacy (stamp) identity | `502676b064ac8010c8e31cebebb362d79b051408eed321bceca1e6599cdff7c0`, 279 files, dirty 144 (always) |
| Source archive | `42497f661ba3fefce06949baa9f864388beb344d6421f6d75d41807733d41184`, 7 106 560 B |
| Archive counts | **550 regular files + 127 directories = 677 members**, 5 928 075 B expanded, 0.83× |
| PAX mtimes | 550/550 regular file members carry a PAX mtime |
| Archive safety | no symlink, hardlink, device or fifo; no absolute or `..` member |
| Inventory | 41 files on disk = 40 declared + `artifact-manifest.json` (exact self-exclusion) |
| `hydra-core` | `15f3f77f…`, 22 307 184 B, ELF64 `DYN`, no `INTERP`, 0 `NEEDED`, `RELA` present |
| `hydra-proxy` | `a42da889…`, 12 891 872 B, ELF64 `DYN`, no `INTERP`, 0 `NEEDED`, `RELA` present |
| Build window | exit 0, `07:09:21Z → 07:11:53Z`; binary mtimes inside the window |
| Stamp | `53bc8086…`, created `07:38:38Z` (after the build), byte-identical inside and outside the archive |
| Harness closure | 14 files resolve to declared entries with matching digests |

The `NOT_CHECKED` entries are deliberate: `binary.labels_not_runtime` (labels prove compilation only),
`trust.self_signed` (self-signed manifest, no authorship claim), and — in the default run —
`source.canonical` (archived Python not executed).

This run **confirms the existing r11 packaging statically**. It does not re-open r11 acceptance: Gate 3 is `NOT PASSED`
at 36.488 s, and this tool performed no runtime check.

## 6. Counts are unambiguous

| Count | r11 value | Meaning |
|---|---|---|
| regular file members | **550** | compared with `provenance.archive.files` |
| directory members | **127** | layout only, not content |
| total tar members | **677** | files + directories |

Nothing is hard-coded; r12 may ship 41 files or 600.

## 7. Negative fixtures (all built and removed under `/tmp/opencode`)

| Fixture | Expected |
|---|---|
| Bad archive sha256 | `archive.sha256` FAIL |
| Missing declared entry | `manifest.sizes_and_sha256` + `manifest.self_exclude` FAIL |
| `../escape.txt` member | `archive.members_safe` FAIL, extraction refused |
| Symlink member → `/etc/passwd` | `archive.members_safe` FAIL |
| Duplicate member path | `archive.duplicate_paths` FAIL |
| mtimes truncated to whole seconds | `source.legacy` FAIL, `source.canonical` still PASS |
| Tampered legacy digest | `source.legacy` FAIL |
| Tampered canonical digest | `source.canonical` FAIL (trusted mode) |
| Undeclared extra file | `manifest.self_exclude` FAIL |
| Stamp dated before the build | `build.stamp_created_after_build` FAIL |
| Binary digest mismatch | `binary.<name>` FAIL |
| Archive member count vs provenance | `archive.entry_count` FAIL |
| Symlinked `source-manifest.py` | refused even with the trusted flag |

The mtime fixture proves the verifier distinguishes "content matches but timestamps were lost" from "artifact is fine".

## 8. Limits and non-claims

- Static file analysis only. No Hydra process, network, SSH, capture, e2e fixture or rebuild.
- Hashes prove **internal consistency**, not authorship. The manifest is self-signed.
- Extraction guards do **not** sandbox arbitrary Python; that is why archived code is opt-in.
- Embedded strings/labels are compilation evidence, never runtime proof.
- The legacy fingerprint cannot be recomputed from a live checkout after source drift; the archive is the reference.
- **No runtime check exists in this tool.** Gate 3 status (r11 FAIL at 36.488 s) comes from team1, not from here.

## 9. r12 handoff input schema

`python3 audit_artifact.py --schema` prints the contract; `r12-builder-handoff.json` carries it in machine form. In short,
r12 must provide `provenance.json` with `archive{path,sha256,bytes,files,format}`, `binaries{name{sha256,bytes,mtime}}`,
`binary_build_provenance{build{started_at,finished_at,exit_code,canonical_before,canonical_after,canonical_unchanged},
canonical_source,legacy_source,stamp}`, `elf{name{type,PT_INTERP,DT_NEEDED}}`, `runtime_harness_provenance.closure`,
`dirty_entries`, `source_dirty`, `source_head`, `revision`; plus a self-excluded `artifact-manifest.json`, a PAX archive
with nanosecond mtimes, and a stamp with `created_at`.

The r12 builder owns the new canonical identity. This tool does **not** require r12 to reproduce `5bb4428b…` and does
not recompute a changing tree or re-freeze the old source.

## 10. What cannot be verified until an r12 artifact exists

- r12 canonical and legacy digests (they do not exist yet).
- r12 binary digests, ELF shape and build window.
- Whether r12 keeps the same self-exclusion and closure layout.
- Whether r12's stamp is created after its build.

These are absent-today, not failures. Once r12 is packaged, the same command with the new root produces the report.
