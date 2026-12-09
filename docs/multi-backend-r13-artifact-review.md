# r13 artifact + operator preflight — independent review

Date: 2026-12-03. Read-only file IO against our own archives, plus one real
stage→verify→receipt→rehash→gate-boundary preflight. No Hydra, no fixture, no
network, no SSH, no cgroup write, no Cargo, no build. Gate 3 remains **FAILED at
r12's 39.058 s**; r13 is **NOT RUN**.

**Verdict: BLOCKED — one concrete blocking mismatch, everything else approved.**
`stage.py` hardcodes `r12` and refuses the genuine r13 handoff, so the r13
pipeline cannot stage. Downstream of that single gate the whole chain is proven
sound on the real r13 artifact (§5).

## 1. Handoff pin — checked first, before trusting anything

`/home/Technik12345/.r13/hydra-r13-handoff.json` → **`d0ec9c893e2c443a5cc21bf60242efc4be1851ae3738af44e57c56b2b62f1e9d`**,
matching the external pin. Schema `hydra.artifact.builder-handoff/v1`,
`revision_target: r13`. That is a schema `lib_common.KNOWN_HANDOFF_SCHEMAS`
already allows, so the schema is **not** the problem — the revision check is.

## 2. Artifact identity — all pins match

| Object | SHA-256 | Verified |
|---|---|---|
| `provenance.json` | `eb0f7530…5439` | matches |
| `artifact-manifest.json` (43 entries) | `aa26bf9b…a759` | **43/43 hash+size match, 0 unlisted, self-excluded only** |
| `bin/hydra-core` | `0b3859fb…7d23` (22 348 240 B) | matches |
| `bin/hydra-proxy` | `a0879cb3…d849` (12 900 064 B) | matches |
| source archive | `d23ba32e…7c2a` (7 208 960 B) | **552 regular + 127 dirs, PAX ns, no unsafe members** |
| build stamp | `92f5f900…7648` | matches, and byte-identical inside the tar |
| canonical source | `4700cb1a…19fb`, **551 inputs** | matches my approved source |
| legacy source | `f7fea32d…db42`, 281 files, dirty 178 | matches the claim |

Stamp `created_at 16:28:49Z` is **after** the build window (`16:22:17→16:26:23Z`)
and after both binary mtimes (`1796315183` / `1796315145`) — correct ordering.
Archive extraction reproduces the canonical identity (§5), so the tree in the tar
is the frozen source, not a copy of convenience.

ELF, both binaries: `DYN` static PIE, x86-64, **0 `DT_NEEDED`**, **0 `PT_INTERP`**,
`.rela.dyn` present. No binaries/keys/db/private files in the archive.

## 3. Proxy ≠ r12 proxy — measured, cause not asserted

The r13 Proxy differs from r12's `a42da889…`: **+8192 B, entirely in `.rodata`**
(r12 1 030 540 → r13 1 038 732). `.data`, `.data.rel.ro` and `.comment` are
byte-identical in size, and `.text` has the **same size** (9 604 264) but different
bytes — exactly the pattern a section-layout shift produces (rodata addresses move,
so PC-relative displacements change while code length does not). Core `.text` grew
by 2 432 B, consistent with the approved Core source delta.

This is **not** evidence of source drift: canonical before/after is `4700cb1a…`,
the archive roundtrip reproduces both identities, and attempts 2 and 4 produced
identical binary hashes (reproducible within r13). The likely driver is the build
environment (kache bypass via `--config build.rustc-wrapper=""`, `TMPDIR` moved to
`/home` after the attempt-1 `/tmp` EDQUOT), but I do not assert a cause, and an
identical r12 Proxy is **not** a requirement — a reproduced, internally coherent
r13 binary is what matters. No behavioural claim is made from the byte delta.

## 4. BLOCKER — `stage.py` hardcodes the revision

`/home/Technik12345/.r13/hydra-r13-operator/stage.py:32-36`:

```python
# ... both must name r12.
revision = handoff.get("revision_target") or handoff.get("revision")
if revision != "r12":
    raise C.PrepError(f"handoff revision is not r12: {revision!r}")
```

Run against the real r13 handoff and the real artifact:

```
{"schema": "hydra.r12.stage/v1", "status": "REFUSED",
 "reason": "handoff revision is not r12: 'r13'"}
```

So the documented first step of the r13 recipe cannot succeed, and no r13
measurement is possible with this closure. This is the same class of defect as the
attempt-1/3 failures: a revision/contract literal left over from the previous
round.

**Why it escaped:** the r13 operator's own `tests/test_receipt_chain.py` still
hardcodes the **r12** artifact, handoff and pins (`ART = …hydra-m1-artifacts-r12`,
`PROV_SHA = 1605dee5…`), so its 10 tests still pass on r12 and never exercise the
r13 inputs. The r13 dual-mode parser was validated; the staging revision gate was
not.

**Minimal fix (one place, no API change):** drop the literal and delegate to the
check `lib_common` already performs (`require_handoff_schema` refuses a handoff
with no revision, which is the real requirement), i.e.

```python
revision = handoff.get("revision_target") or handoff.get("revision")
if revision not in ("r12", "r13"):
    raise C.PrepError(f"unsupported handoff revision: {revision!r}")
```

or simply remove the second check and keep `require_handoff_schema`. Update the
comment at `:33`, which still says "both must name r12".

**Regression test (this is the real gap):** parameterise
`test_receipt_chain.py` on `(artifact_root, handoff, prov_sha, handoff_sha)` and
add an r13 case pointing at `hydra-m1-artifacts-r13` / `d0ec9c89…`, asserting
`stage → verify → read_verify_receipt → verify_staged_objects → main` reaches the
boundary. Without that, the next revision repeats this failure.

## 5. Everything downstream is proven on the real r13 inputs

Because only the revision gate blocked staging, I reproduced `stage.py`'s
documented output with `lib_common`'s own `validate_archive` +
`extract_preserving_ns` + `copy2` into a private run root, then ran the real
consumers unmodified:

```
archive validate      : 552 files / 127 dirs / 679 members, sha d23ba32e…  OK
verify.py             : rc 0, verdict PASS (canonical 4700 PASS, legacy PASS,
                        stamp PASS, both binaries PASS, freshness PASS)
receipt               : 8 absolute-path objects, artifact_root != source_root
verify_staged_objects : ok=true, problems=[]
main() to boundary    : rc 0, 6 calls —
                        startup-hydra-core--help (real binary),
                        startup-hydra-core--version,
                        startup-hydra-proxy--help, startup-hydra-proxy--version,
                        preflight, gate3-w1-attempt1
```

Report: `/home/Technik12345/.r13/temp-root/review-preflight/r13-preflight-report.json`
(driver `drive.py`/`drive2.py` alongside; only hostname, cgroup files and
`run_managed` are mocked, exactly as the unit test does — no Hydra is started).

So the receipt chain, the eight absolute objects, the re-hash, the guard order and
the app-boundary launch all work for r13. The blocker is isolated to one literal.

## 6. Operator closure — approved as data

`manifest.json` `0cda8b75…` declares `bundle_sha256`
`58a601207e0db89c344b38141b830e2dc2f1a705a095f6d5e1e416353229f705`; I recomputed
it from the recipe (sorted `<relpath>\0<sha256>\n`) and it matches exactly. All
19 files hash-match. Guards unchanged from the approved set: `run_gate.py`
`5cf4cca9…`, `verify.py` `a72f7fdd…`, `lib_common.py` `6ce8a0f3…`,
`cgroup_exec.py` `67a9f306…`, launcher `2100ae2c…` + manifest `eff378bc4…`.
New parser `312ebce71a…` is present and **no** copy of the r12 parser
`6b4fdcc6…` ships (checked by hashing every `.py`).

Parser on the real r13 emission: **`PARSED` / `READY_DECLARED`, 12/12 units,
`unknown_fields=[]`**. Launcher gate argv parses against `run_gate`'s flags with
**no unknown flags**.

Note: `logs/bundle-sha256.json` (50 entries) lists itself, so it can never match
its own digest — that is expected for a self-referential file; the authoritative
identity is `manifest.json`'s recipe digest above, which I verified independently.

Audit: default **30 PASS / 0 FAIL / 3 NOT_CHECKED**, trusted **31 / 0 / 2**
(`PASS_WITH_CAVEATS`), tool `cee034eb…`. The two honest caveats remain
`binary.labels_not_runtime` and `trust.self_signed`; the trusted run executes only
our own archived `source-manifest.py`. No untrusted archived code executed.

Harness closure: 14 files, `canonical_source` `4700cb1a…` 551 — build-source and
runtime-operator identities are separate and explicit, as claimed.

## 7. Decision

**APPROVE the artifact** at handoff `d0ec9c89…` (provenance `eb0f7530…`, manifest
`aa26bf9b…`, binaries `0b3859fb…`/`a0879cb3…`, archive `d23ba32e…`) **and the
operator closure** at `58a60120…` (`manifest.json` `0cda8b75…`), **conditional on
the one-line `stage.py` revision fix plus its r13 regression test**. Nothing else
needs to change: no rebuild, no repackage, no re-pin of the artifact.

After that fix and a re-freeze of the 19-file closure, one r13 w1 attempt under the
unchanged recipe is authorised — the kernel/wrapper proof from attempt 2 is reused,
no smoke repeat is needed. Until then the r13 recipe fails at step 3a with the
message above, so do not spend a team1 attempt on it.

Retained: my preflight run roots (124 MB) under
`/home/Technik12345/.r13/temp-root/`, kept for inspection, excluded from evidence
and containing no keys. `/tmp` was not used (EDQUOT), nothing of another worker's
was touched, and r3–r12 artifacts plus the retained team1 fixture are untouched.

## Delta — staging fix + R2 handoff (2026-12-03)

**APPROVE for one TEAM1 w1.** Pins, all hashed here: `stage.py`
`19f3c9500ca5b5825384283f6c8f2437be3af3cff0cb200acc1cdfb92079fddc`;
`tests/test_receipt_chain.py` `53ea85978a13d7b8c35636d52a0a31f84a45772f7d34c9f754dcde095cfc0b0b`;
`RUNBOOK.md` `fa1efd47415f6c0a7f4084b20e7198f8b1002e3863a5fdaef43a0da82d853270`;
`manifest.json` `86d0879d8cf1376b39e0160d0c8ace0170ee856f21e0aed99e28144100b0c86d`,
declaring bundle `4c1dca91d711d0c4a37b3a02e3c71741af97d099e4396bf0deb522c3a2f73dba`
— **recomputed from the recipe, matches**, 19/19 files hash-clean, manifest and
`logs/` correctly outside it. Handoff R2 `f842a9f9c9ee535d6d8ecdac76a53e1d4122973a9e65c3a0f57b0979292a1773`,
hashed before trust; `revision_target: r13`, artifact pins unchanged.

**Blocker closed.** `stage.py:31-37` no longer carries the literal: it calls
`C.require_handoff_schema`, which still refuses an unknown schema and an empty
revision, and the trusted revision now comes from the external handoff pin. No API
change, `hydra.r12.stage/v1` kept as a frozen interface string.

**I re-ran the whole chain myself on the R2 handoff** (real `stage.py` subprocess,
not a bypass): stage **STAGED** (679 members), `verify.py` **rc 0 / PASS**,
receipt with 8 absolute objects and distinct roots, `verify_staged_objects`
**ok, no problems**, `main()` **rc 0, 6 calls** — `startup-hydra-core--help`
first, then the other three startup probes, `preflight`, `gate3-w1-attempt1`.
Report: `.r13/temp-root/review-preflight/r2-preflight-report.json`. Only host,
cgroup files and `run_managed` mocked.

**Evidence re-read:** RED `red-stage-r13.log` = real `REFUSED … 'r13'`, and a
source-scan test that fails while the literal is present; GREEN 29 tests `OK`
normal and `-O`, 0 skipped, covering both the r12 and r13 pinned cases.
`RUNBOOK.md` now uses `R13_SRC` for every `--run-dir`/`--root` with
artifact/operator/source kept distinct — matching the layout I proved. Guards
unchanged (`5cf4cca9…`, `a72f7fdd…`, `6ce8a0f3…`, `67a9f306…`, parser
`312ebce7…`, launcher `2100ae2c…`).

Artifact untouched: provenance `eb0f7530…`, manifest `aa26bf9b…` 43/43, binaries
`0b3859fb…`/`a0879cb3…`, archive `d23ba32e…`, stamp `92f5f900…`, canonical
`4700cb1a…` 551. The old `d0ec9c89…` handoff is preserved as history only.

One r13 w1 is authorised under the unchanged recipe, reusing attempt 2's
kernel/wrapper proof — no smoke repeat. Gate 3 remains **FAILED at r12's
39.058 s**; r13 NOT RUN.
