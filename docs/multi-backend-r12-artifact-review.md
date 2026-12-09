# r12 artifact review (independent, static)

Date: 2026-12-03. Read-only: files, hashes, ELF headers, tar members, the
completed build/strict logs, one pure auditor run (default posture, no archived
code executed). No build, repackaging, Hydra, runtime, SSH, subagents, commit or
push.

**Verdict: APPROVE artifact candidate** at handoff
`d6b672429bf1f28b9f204679527c28128987007387d29cf6f6781d0fac6a236b`
(`/tmp/opencode/hydra-r12-handoff.json`, verified first, as required).
No mismatch found. Artifact approval does **not** authorise execution: the
operator safety review still gates team1.

## Anchor and scope

| Item | Verified |
|---|---|
| Handoff pin | `d6b67242…a236b` — recomputed, matches the external pin |
| Source | `--check 4328b715…` → **OK, 550**; also OK from the **extracted archive** |
| r11→r12 inputs | 1 added (`consumer_probe.rs`) + 5 changed, 0 removed — matches the approved review-fix set |
| Superseded | `5bb4428b…`/`18b38ece…` correctly named historical, not current |
| r3–r11 roots | untouched: r3 `8c006576`, r4 `a46acd05`, r5 `df0df7ae`, r6 `1ed65b70`, r7 `069491c5`, r8 `a62e32e5`, r9 `19a2c9ce`, r10 `61375a3c`, r11 `2ce72f45`; r11 core still `15f3f77f…`, r10/r11 manifest mtimes unchanged |

## Binaries

* Core `8ad3b2f7943a4b345af5a0919c5f3ce8bea1ffd830e6948534e533a811429cd7`,
  22 340 048 B. Proxy `a42da889ce51c6829db6fcb3e60fed213617f6234581f8182286cc91ccc62945`,
  12 891 872 B. Both match handoff, stamp and `artifact-manifest.json`.
* ELF: `DYN` static-pie, x86-64, stripped, **0 `PT_INTERP`**, **0 `DT_NEEDED`**,
  `.rela.dyn` + `.dynamic` present — for both.
* Proxy hash equals r11's because r12 changes no Proxy input; the mtimes
  (11:38:05 / 11:40:09) sit inside this build window and the BuildID is the r11
  one, consistent with a genuine byte-reproducible rebuild rather than a copy.
  Core BuildID `5e67777c…` is new.
* `strings` on Core: `core_consumer` ×2, `HYDRA_CONSUMER_PROBE` ×1; **0** in the
  r11 Core. Proxy: `spool_admit_attempt` present, `core_consumer` absent — the
  probe is compiled into the Core binary and not into Proxy (label evidence only,
  not runtime proof).

## Archive and stamp

* `hydra-m1-gate3-source-r12.tar` `2de6e68b…0bce`, 7 178 240 B; **551 regular +
  127 dirs**, PAX with **551/551 fractional (nanosecond) mtimes**, no absolute or
  `..` members, no binaries/keys/db, stamp member
  `./target/release/.hydra-build-stamp.json` byte-identical to the staged stamp
  (`21fd6d21…e760`).
* Extraction yields 551 files; `--check` inside it returns `4328b715…`; legacy
  identity `280 / e25d4c1b…` recomputed by the auditor from the extracted tree.
* Stamp created `11:40:53Z`, i.e. **after** the `11:37:53→11:40:09Z` build, and
  the binaries' mtime is earlier than the stamp — the ordering the freshness
  guard needs. Helper freshness guard: `stale_vs_source=false` for both.

## Inventory, harness, logs

* `artifact-manifest.json` lists **36** entries, all hashes and sizes match,
  self-excludes only itself; no staged file is unlisted. RUNBOOK is present
  (the earlier inventory failure is fixed).
* Harness closure: 14 files, hashes equal to both the live repo and the staged
  copies (including `visible_traffic_measurement.py`).
* Staged strict log and `review-fix.diff` are byte-identical to the originals
  (`f829e2bf…`, `929965e9…`); 11 steps exit 0, 32 probe / 39 capture / 1
  repository / 176 traffic / 393 Core lib (1 ignored), size 1928. Copied, not
  re-run here; the r11 log proves nothing about this code and is not cited.

## Independent auditor run

`audit_artifact.py` (`cee034eb…`) in **default** posture on the r12 root:
**30 PASS, 0 FAIL, 3 NOT_CHECKED** (`source.canonical` — needs trusted
execution; `binary.labels_not_runtime`; `trust.self_signed`) — identical to the
handoff's default row. I did not use `--trusted-source-execution`; the canonical
identity was instead verified with the repository's own script and from the
extracted tree.

## RUNBOOK / measurement contract

`HYDRA_CONSUMER_PROBE=1`, `HYDRA_CAPTURE_PROBE_PATH` **must be unset** (r11
tracer would sit inside `prepare`/`index`), `target: "hydra_core::app"` at INFO,
≤1 Hz with a 256-snapshot cap, `open_phase` honestly `"none"`, per-phase
`[ms]`/`[us]`/`[count]` with bucket-15 overflow and percentiles as bounds,
`unfinished_cycles=1` normal, `size_of::<State>() = 1928`, and an explicit "not
comparable to the r11 trace, no performance fix" statement. Gate 3 is stated as
r11 **FAIL 36.488 s**, not the historical 35.19 s.

## Minor, non-blocking

1. `logs/build.log` carries no command line or toolchain banner, so "same
   recipe, no flags" rests on `build-provenance.txt` + `file-provenance-preflight`
   rather than a raw invocation record. The env-unset list and the musl/static
   ELF are consistent with the claim.
2. The failed attempt-1 (tmpfs `ld` SIGBUS) is described but its raw log is not
   staged; it produced no artifact, so nothing is unverified.
3. `dirty_entries` is 160 in provenance vs 159 at plan time — the plan is
   labelled "at plan time", so this is consistent, not drift.

None of these affects the identity of the binaries or the source freeze.

## Not claimed

No runtime, throughput, Gate 3 pass or performance fix. M2–M7 remain blocked;
team1 execution remains gated by the operator's own safety review.
