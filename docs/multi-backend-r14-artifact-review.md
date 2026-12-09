# r14 artifact + operator preflight — independent review

Date: 2026-12-03. Read-only verification of the r14 build artifact, scope package, operator
bundle and the full stage→verify→gate chain, driven here against the externally pinned
handoff. No product/source/script/packaging edit, rebuild, SSH, Hydra, `--help`, fixture,
network, runtime or cgroup write. This document and `~/.r14/review-preflight/` are the only
writes.

**Verdict: APPROVE the artifact and operator at handoff
`321abace1576ca45519708464d7d8c745fec138642d6c655e626f0b27c230843` for the one
team1 `w1` run.** Every identity, the archive, the source scope, the build stamp, the
operator closure and the whole guard chain reproduce here independently, and every negative
case refuses before an app boundary. One Important evidence caveat (I2 clippy did not
actually execute, §6) is **not** a runtime, binary or source blocker.

## 1. External pins checked before anything else

| Object | Expected | Actual |
|---|---|---|
| `hydra-r14-handoff.json` | `321abace…` | **match** |
| `provenance.json` | `bff26322…` | **match** |
| `artifact-manifest.json` | `74f9de66…` | **match** |
| operator bundle (19 files) | `7060109b…` | **recomputed match** |
| operator `manifest.json` | `b1f63b0b…` | **match** |
| `parse_consumer_probe.py` | `312ebce7…` | **match** |
| `stage.py` | `19f3c950…` | **match** |
| wrapper `cgroup_exec.py` | `67a9f306…` | **match** |
| launcher | `2100ae2c…` | **match** |

## 2. Artifact identity

* Binaries: `hydra-core` `57fe3ef2…` 22 364 624 B, `hydra-proxy` `a0879cb3…` 12 900 064 B —
  exactly the handoff values. Both ELF64 LE `DYN`, no `PT_INTERP`, `DT_NEEDED == 0`
  (operator parser and an independent read agree). The Proxy digest equals r13's, which is
  the documented Core-only-delta consequence of a fresh build, not a copy.
* Archive `becda811…` 7 260 160 B: **554 regular + 127 directories = 681 members**, PAX
  nanosecond mtimes on every regular file, no symlinks/hardlinks/devices, no `..`/absolute
  names, no ELF or nested archive inside. The 554 regular files are exactly the **553
  canonical inputs + `target/release/.hydra-build-stamp.json`** — nothing unlisted.
* Canonical source recomputed from the extraction with the archive's own recipe:
  **`760f02c5…` OK**. Legacy compiler-input fingerprint recomputed purely:
  **283 / `5233c505…`**, matching provenance.
* Stamp `37618932…`: `created_at` 19:43:38Z is after `finished_at` 19:38:00Z; the five r14
  source files carry mtimes 18:54–19:06Z, i.e. **before** build start 19:33:54Z, so the
  build used the final source. Freshness check passes with PAX nanoseconds, not float
  seconds.
* Manifest: **51 entries**, exact inventory (no undeclared file, none missing), excludes
  itself, and lists `provenance.json` while nothing lists the manifest's own digest — no
  circular hash. `logs/` is outside the operator bundle's hashed scope by declaration.

## 3. Source scope — I1 closed, verified independently

I applied `hydra-r14-scope.diff` (`e0469822…`) to a **fresh r13 extract** (r13 archive
`d23ba32e…`, 679 members, canonical `4700cb1a…` OK): patch exit 0, all **five** files
byte-identical to `scope/current-760`, and the patched tree hashes to **`760f02c5…`**.
`scope/baseline-4700` and `scope/current-760` also match the extracted 4700/760 trees byte
for byte. The cumulative `HEAD` diff is retained as history under an explicit name. The
r14 delta remains Core-only, five files, no contract/Proxy/harness change.

## 4. Operator bundle

19 hashed entries = 8 Python modules + `RUNBOOK.md` + 10 test files; `manifest.json` and
`logs/` are self-excluded. All eight modules and all ten test files are **byte-identical to
the approved r13 closure**; only `RUNBOOK.md` differs (r14 labels/pins). `stage.py` has no
revision literal — revision identity comes from the pinned handoff and the frozen
`hydra.r12.*` schema strings are documented as interfaces, not revision claims. No
hard-coded revision, count or hash appears in staging. Test files carry only synthetic
loopback literals and host paths that skip when absent; no user secret.

## 5. The chain, driven here (real subprocesses, file IO only)

| Step | Result |
|---|---|
| `stage.py --dry-run` | `DRY_RUN_OK`, nothing created, 51 manifest entries, 554/127/681 |
| `stage.py` (real) | `STAGED`, `revision_target r14`, 681 extracted members |
| `verify.py --trusted-source-execution --json-out` | exit 0, **verdict PASS** |
| — canonical / legacy | PASS `760f02c5…` / PASS 283 `5233c505…` |
| — stamp present + after build + freshness | PASS / PASS / PASS |
| — both binaries hash+mtime in build window | PASS / PASS |
| `read_verify_receipt` | PASS, **8 absolute objects**, both roots declared and distinct |
| `verify_staged_objects` | `ok: true`, no problems (artifact **and** staged binaries) |
| wrapper pin | `PINNED` `67a9f306…` |
| `run_gate.main()` `--execute` | **exit 0**, all six boundaries recorded |
| boundaries | core/proxy `--help`/`--version`, `preflight`, `gate3-w1-attempt1` |

Only `check_host`, `current_cgroup_dir`, `read_cgroup`/`check_cgroup` and `run_managed`
were substituted; receipt parsing, object re-hashing, TOCTOU checks and the guard order are
the real code. Nothing was launched: the recorder wrote each outcome and returned 0.

Negatives, all on a **copy** of the artifact (real artifact bytes unchanged before/after):

| Case | Result |
|---|---|
| artifact `bin/hydra-core` mutated after receipt | REFUSED exit 2, **0 boundaries**, rehash names it |
| staged `target/release/hydra-core` mutated | REFUSED exit 2, **0 boundaries**, rehash names it |
| wrong provenance pin | REFUSED, run dir never created |
| wrong handoff pin | REFUSED at verify |
| undeclared extra artifact file | REFUSED by manifest exactness (`logs/smuggled.txt`) |
| receipt with a wrong anchor / no `objects` | REFUSED by the consumer |

## 6. Findings

**I2-clippy (Important, evidence only).** `logs/i2-fmt-clippy.log` records `FMT_EXIT=0`
(genuine) and `CLIPPY_EXIT=0`, but the clippy line is
`Finished dev profile … in 0.10s` and **no file under `target/debug` is newer than the run**
(no fingerprint after 22:20; newest build 22:07–22:08). Cargo therefore had nothing to do:
clippy produced **no lint analysis of the final 23-test `live_cache_tests.rs`**. The
production files (`repository.rs`, `committed_ids.rs`, `ingest/mod.rs`, `traffic/mod.rs`)
*were* clippy-checked at 22:02, so the gap is test-code only. Minimal closure, no source
change: force a rebuild (`CARGO_TARGET_DIR=$(mktemp -d) cargo clippy --locked --workspace
--all-targets -- -D warnings`, or `touch` the crate) and save the full log. This does not
affect the binaries, the manifest or the run; it only means "I2 fully closed" is not yet
evidenced.

Minor, non-blocking:

* `tests/test_receipt_chain.py` pins only r12/r13; the r14 case was generated outside the
  bundle. I re-drove the r14 chain myself, so coverage exists, but the bundle alone cannot
  regenerate it — add an r14 fixture entry (external pins) if the suite is to be re-run on
  team1.
* Two retained test files carry `/home/Technik12345/...` paths; they skip when absent.
* The audit reports are honest: 30/0/3 default and 31/0/2 trusted, `PASS_WITH_CAVEATS`,
  with `binary.labels_not_runtime` and `trust.self_signed` left `NOT_CHECKED` — labels are
  compilation evidence, hashes are self-consistency, not authorship.

## 7. Not claimed

No runtime was executed here or by the owner. Gate 3 remains **FAILED at r12's 39.058 s**;
r13 **UNMEASURED**; **r14 NOT RUN**; 8/15/60/90 s unchanged; M2–M7 blocked. The artifact
proves identity and preconditions, not latency.

## 8. Recommendation

**APPROVE for one team1 `w1` run at handoff `321abace…`.** Close the I2-clippy evidence
gap before the bundle is archived as fully verified; it needs no rebuild of the artifact and
no operator change.
