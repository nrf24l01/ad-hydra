# Guard Aya load-only probe + driver delta — independent review

**Date:** 2026-12-04
**Reviewer:** independent subagent (static source/ELF/pure-test only)
**Scope:** `tests/operator/guard-load-only/**`, `docs/guard-aya-load-probe.md`, and
the load-only delta in `tests/operator/guard-team1/**`.
**Nothing executed:** no helper, driver, fixture server, network, BPF syscall,
SSH, root Cargo build or codegen. No source, object or binary was edited.

## Verdict

**APPROVE_PROBE_AND_DRIVER_FOR_TEAM1.** The probe is the real Aya 0.16
production load path, is bounded and pinned before any syscall, drops every
handle, and cannot attach, pin or mutate networking. The driver integration is
correctly gated and cannot fake a verifier PASS. Six non-blocking notes follow;
none blocks the run.

**Runtime is still NOT RUN.** No verifier verdict exists until the operator
executes the probe on team1.

## Verified artifact

| Item | Expected | Observed |
|---|---|---|
| `guard-load-only` sha256 | `a611d897fd223d22dc773e225cb690a43c7428e71c4228e231af606c261ff2a2` | **match** |
| size | 966784 B | **match** |
| format | ELF64 LSB PIE, x86-64, stripped | **match** |
| NEEDED | libc, libgcc_s only, no libbpf | **match** (no `libbpf` in `DT_NEEDED`) |
| max GLIBC | 2.34 | **match** (host 2.39 satisfies it) |

Source manifest in the artifact directory matches all six repo files
byte-for-byte (`Cargo.toml`, `Cargo.lock`, `lib.rs`, `backend.rs`, `main.rs`,
`tests.rs`), so the binary is traceable to the reviewed source.

Reviewed source hashes:

| File | sha256 |
|---|---|
| `tests/operator/guard-load-only/Cargo.toml` | `992c77b1ac1f6d8a16634a11980d915fe7147b48b304fb47931555c981af7273` |
| `tests/operator/guard-load-only/Cargo.lock` | `a0c35ba3d572af4b44eb1253ac392b43dadbac476832d076dbd61198c46f9711` |
| `tests/operator/guard-load-only/src/lib.rs` | `3cb2ec116e0743b51c2ae540539003da7ea1b59b67268be42e6253dd51ea4c76` |
| `tests/operator/guard-load-only/src/backend.rs` | `cbf3966f01e27d90b93d4624578577c192fe96f29b8ca5d4729e78b888bd22fc` |
| `tests/operator/guard-load-only/src/main.rs` | `a7f9e5b8bd33dad7ce6d0d632862d9cb95746537a5d96275bf3b7dc0f2223f0b` |
| `tests/operator/guard-load-only/src/tests.rs` | `f9f499f3b22c59815467ebdc285da8cbbe7600db89cfb06f03030714359680ed` |
| `docs/guard-aya-load-probe.md` | `49c03da6b4d9c25ee5d1012a5d46ef927a40e678eb41e42feb9654858b8654dc` |

## Production-path parity

- `Cargo.toml` declares `aya = "0.16"`; `Cargo.lock` pins `aya 0.16.0`, the same
  version the product declares (`apps/hydra-guard/Cargo.toml`, feature `kernel`).
- `backend.rs:40-45` uses `EbpfLoader::load`, which parses the object **and
  creates the maps** — the legacy `maps` section that libbpf refuses is handled,
  which is exactly the run-1 failure being retested.
- `backend.rs:47-61` calls `SchedClassifier::load()` for both programs, i.e.
  `BPF_PROG_LOAD` and therefore the real kernel verifier.
- No `attach`, `pin`, `qdisc`, netlink or `Command::new` anywhere in the crate
  (grep-verified). `#![forbid(unsafe_code)]` in `lib.rs`; no `unsafe` token in
  any source file.
- Standalone `[workspace]`; the root `Cargo.toml` lists 12 members and excludes
  only `ebpf/hydra-ebpf` — `guard-load-only` is not a member, so `aya` never
  becomes a Core/Proxy dependency and `cargo build --workspace` never pulls a
  loader.

## Ordering and bounds (no syscall before identity)

`lib.rs:144-214` evaluates in this exact order, and every step returns a typed
report rather than panicking:

1. expected pin must equal `APPROVED_OBJECT_SHA256` → else `internal`;
2. `bytes.len() > MAX_OBJECT_BYTES` (1 MiB) → `internal`;
3. SHA-256 of the bytes must equal the expected pin → else `sha_mismatch`;
4. pure `aya_obj::Object::parse` → else `object_load`;
5. both `guard_ingress`/`guard_egress` must be present → else `program_missing`;
6. **first BPF syscall**: `EbpfLoader::load` → else `map_create`;
7. `BPF_PROG_LOAD` per program → `program_load` / `program_type`.

`main.rs:63-67` reads at most `max + 1` bytes, so an oversized object is detected
without slurping it. Steps 1–3 are pure computation on a bounded buffer, so the
SHA/pin/size gate genuinely precedes every BPF call.

## Handle lifetime

`AyaBackend` owns `Option<Ebpf>`; `load_only` constructs it as a temporary
argument, so it drops when `evaluate` returns on **every** path (success, typed
failure, early return). Dropping `Ebpf` closes the map and program fds; the tool
never pins, so nothing survives the process. `tests.rs` asserts the backend is
dropped (`object_backend_is_dropped_after_evaluate`), and the driver independently
counts host BPF programs and maps before/after.

## Report contract and failure classification

`main.rs` writes exactly one JSON object to stdout (diagnostics to stderr) and
returns `0` iff `success()` — `stage == "ok"` **and** exactly two programs, both
loaded. `lib.rs:59-74` fixes the key set.

`load_report.py` treats the report as untrusted and enforces:

- `protocol == "guard-load-only/1"`, `expected_sha256` equals the pin the driver
  passed, `object_sha256` equals the object it extracted (except on an explicit
  `sha_mismatch`), `stage` in the known set, and a non-zero helper exit may not
  accompany `stage == "ok"` (`evaluate:188-206`);
- `attached is False and pinned is False`, else `load_only_contract FAIL`
  (`:209-218`);
- `sha_mismatch | object_load | map_create` → `loader_opens_both_programs FAIL`
  and `verifier_accepts_both_programs NOT RUN` (`:222-225`) — a userspace/object
  failure is never reported as a verifier verdict;
- `ok | program_load | program_missing | program_type` → loader PASS only with
  `maps_created >= 1` (`:226-231`);
- verifier PASS only for `stage == "ok"` **and** `helper_rc == 0` **and** both
  exact program names `loaded is True` (`:234-236`); `program_load` → FAIL; any
  other stage → NOT RUN (`:237-240`).

I re-ran the actual parser against the six artifact fixtures; every result
matched the documented intent:

| fixture | loader gate | verifier gate |
|---|---|---|
| `report-ok` | PASS (maps 4) | **PASS** (2/2) |
| `report-program-load` | PASS (maps 4) | **FAIL** (1/2) |
| `report-object-load` | FAIL | NOT RUN |
| `report-map-create` | FAIL | NOT RUN |
| `report-program-missing` | FAIL (maps 0) | NOT RUN |
| `report-sha-mismatch` | NOT RUN | NOT RUN (protocol FAIL) |

`program_missing` reports zero maps because presence is checked before
`load_object`, which is truthful — the object was never loaded.

## Driver integration (delta)

Driver hash moved from the previously approved
`eb863fef0928cd3e1c56cd70ba0c77f5d8cd9d01d09784065542d8e85c0a4bc0` to
`70b73c21fffbafc4a0b5a39b68e59e12ebc447df9a2b0b820c218b5bc1aaded1`;
`lib.sh` `72660a93…` → `a7faefc5897570323875893c1700a9014eeb93317574ada770ef0456a9695c76`;
`load_only_inner.sh` `88eb8f6e…` → `b9c66a4c6f411bfe112775c7d9aabfd7fd141d08e4177130c9083b389c7c2e82`.
New: `load_report.py` `5c55779ae603ff1a55393262cfc68c090a8e24f4892ce59cbdd31d0cc322172b`,
`test_load_report.py` `4131f558d9e3d2b2465845f522e87c2a032e7074de02d727f8ea7d5d37c48eea`,
`test_shell.sh` `605d13f8c8601f3d5ee4bb6fd9d8ae5deda965fadd0cd5caa898f9d33881f772`,
`README.md` `5cd1d3de10a8e2a71cc54105ee40d4b73261f2792e98dfede7b1f81e1a164043`.
PID identity, scope-file, cleanup, baseline and capture-chain logic are unchanged.

- **Helper pinned before execute.** `verify_load_helper` runs inside
  `preflight_checks` (`driver.sh:333`) and records `load_helper_present`,
  `load_helper_binary`, `load_helper_arch`, `load_helper_glibc`. An unpinned hash
  yields `NOT RUN` → preflight verdict `incomplete` → **every** phase blocked
  (`driver.sh:1083` states this in the plan). A symlink or non-executable is a
  hard FAIL.
- **No bpffs, no mount, no legacy loader.** `load_only_inner.sh` runs the helper
  under `unshare -n` (network-namespace containment only) and contains no
  `mount`/`umount`; the driver contains no `bpftool prog loadall` and no
  `mount -t bpf`. `test_shell.sh:280-320` asserts all of this statically.
- **Exit/report consistency.** `load_only_inner.sh` captures the helper's own rc
  to `load-helper.rc` and exits `0` only when a non-empty report exists
  (`31` missing helper, `32` bad args, `33` no report). The driver maps `33` to
  `loader_opens_both_programs FAIL` with a log-only classification and
  `verifier_accepts_both_programs NOT RUN` — a log never yields a verifier claim.
- **Residual check.** Program and map counts are taken before/after and gated, so
  a leaked fd/pin cannot pass silently. `LOAD_ONLY_OK` requires zero FAIL **and**
  zero NOT RUN in the load-only phase, and the capture chain refuses without it.
- **iptables normalisation.** `normalize_iptables` (`lib.sh:213-220`) drops only
  `#` comment lines and the `[pkt:byte]` token on `:` chain declarations; rule
  lines are printed verbatim, so a bracketed payload such as
  `--comment "keep [5:6]"` still contributes to the digest. The raw
  `iptables-save` text is kept beside the normalised copy, and only the
  normalised digest is compared (`lib.sh:399-417`), with an explicit reason
  string so a PASS is not mistaken for a raw match.

## Tests reproduced (pure, no BPF/network)

- `test_shell.sh` — all pass, including the nine new loader assertions.
- `test_load_report.py` — 14 pass (non-vacuity, rc/report contradiction, pin
  mismatch, zero maps, exact names, arch, glibc).
- `test_verify.py` 11, `test_secret.py` 2, `selftest.py` 4 — unchanged, pass.
- `bash -n` on all four scripts and `compile()` on all Python files — clean.
- Fixtures regenerable from source (`emit_protocol_fixtures`, gated on
  `GUARD_LOAD_ONLY_FIXTURES`), so the six JSON files are reproducible, not magic.

## Non-blocking notes

1. **Stale handoff wording.** `README.md:109-112` still says the helper hash is
   pending handoff and the run block shows `--load-helper-sha256 <approved helper
   sha256>`. The helper now exists: pass
   `--load-helper "$HOME/.guard-build/artifact/guard-load-only/guard-load-only"`
   `--load-helper-sha256 a611d897fd223d22dc773e225cb690a43c7428e71c4228e231af606c261ff2a2`.
   Not a safety gap (the driver refuses without the pin), but the operator should
   not have to derive it.
2. **Residual program gate is stricter than a leak check.**
   `driver.sh:571` requires `progs_after -eq 0`; if any `guard_ingress`/
   `guard_egress` program already exists (a production Guard running on the VM),
   the gate FAILs although nothing leaked. `progs_after <= progs_before` is the
   leak condition. Fail-closed, so harmless for a clean test VM.
3. **`bpf_map_count` counts every host map**, so unrelated map creation by
   another process between the two snapshots would FAIL the residual gate.
   Fail-closed; worth a note in the runbook.
4. **`maps_created` is the parsed map-name count**, not a live map enumeration.
   It is only reported after `EbpfLoader::load` succeeds, so it is truthful, but
   the field name slightly overstates what is measured.
5. **`load_report.py:33-37` still says the key names are "pending confirmation
   against the helper's source when it lands."** The helper has landed and the
   key sets match exactly (verified above); the note should be retired.
6. **Fixtures live only in the artifact directory**, not in the repo tree. They
   are regenerable from `tests.rs`, so this is a packaging choice, not drift.

## Conditions

The approved product artifacts are unchanged (`9127b193…` archive, Core
`db59dfc9…`, Guard `16ca775f…`, object `56585906…`). Approval here covers the
probe source/artifact and the driver integration only. The operator must supply
the helper path and pin, run `--phase crash` first, and treat the mirror stage as
`NOT RUN`. Verifier acceptance, TCX attach, capture, byte integrity, saturation
and `SIGKILL` detach remain **NOT RUN** until the probe actually executes on
team1; this document is not a runtime PASS and does not itself authorize a run.

## Post-approval harness delta (load_report.py render) — 2026-12-04

**Delta APPROVED.** `load_report.py` `30267c2e0f1fb9070a85edbcae93a9dd97ba986fba3c959df254b7cc35da730b`
(was `5c55779a…`): only `_evaluate_command` now uses `detail.get(...)` with defaults
(`maps_created` 0, `programs_loaded` 0, `stage` unparseable, `helper_rc` -1); `evaluate()`,
subcommands and `arch`/`glibc` paths are behaviourally unchanged. Verified: missing and empty
reports emit four `NOT RUN` rows (previously `KeyError` → **zero** rows, a fail-open), so no
report reads as PASS; TSV stays 4 columns. `test_load_report.py` `61e7fb9e…` 16 pass incl.
`program_missing maps_created=0 → loader FAIL`; `driver.sh` `70b73c21…`, `lib.sh` `a7faefc5…`,
`load_only_inner.sh` `b9c66a4c…`, helper `a611d897…` unchanged; other suites green.

**Blocker (pre-existing, not this delta), next boundary only:** `driver.sh:592-593` tests
`$2=="load-only"` but `record()` writes phase in column 1, so both counts are 0 and
`LOAD_ONLY_OK=1` unconditionally — a FAILed load still starts the capture chain. Fix
`$1=="load-only"`. Run still exits non-zero with FAIL recorded (sequencing fail-open, not a
false overall PASS). **No mid-run file change**; route this hash + fix at the next safe boundary.

## Sequencing-delta review — load-only gate (2026-12-04)

**APPROVE_CORRECTED_DRIVER_FOR_TEAM1.** `driver.sh`
`25aac76d1fee645f1141deeee80571c46b1522850274beb00a69a8d7dc49f801`, `lib.sh`
`425f5cb28865f045180791dafd535d01b5d181be34a8cef70c85739d0479bb74`; `load_report.py`
`30267c2e…` and helper `a611d897…` unchanged; product `9127b193…`/`db59dfc9…`/`16ca775f…`/
`56585906…` unchanged. `LOAD_ONLY_OK` is gone everywhere.

Production wiring, verified by running the real `record()` + real `load_phase_verdict`:
`phase_verdict` reads col1 phase / col2 gate / col3 result over the 7
`LOAD_ONLY_REQUIRED_GATES`, precedence fail > missing > notrun > pass;
`phase_may_run_after_load` accepts only `pass`; `dispatch_phase` gates `capture-chain` and
records `load_only_prerequisite`, and `run_capture_chain` keeps a non-recording defensive
recheck. `record_load_report_gates` (lib.sh) is the single parser loop, called by
`run_load_only`. End-to-end through the real `load_report.py` + fixtures: ok→pass/YES,
program_load→fail/NO, program_missing→fail/NO, map_create→fail/NO, absent report→notrun/NO;
zero rows and unrelated-phase-only→missing/NO; a later PASS cannot override a recorded FAIL.
`missing` is recorded as `FAIL`, so it also fails the run exit code. Tests: shell 78 ok
(19 new), load_report 16, verify 11/26, secret 2/6, selftest 4; `bash -n` clean.

Non-blocking: a result value outside {PASS,FAIL,NOT RUN,SKIP} would read as `pass`
(`*FAIL*` glob and `-x` match both miss it). Unreachable from current producers (`record`
literals and `load_report.py` emit only those four), so latent only; treating any
unrecognised value as `fail` would close it if the status file ever gains another writer.

Operator note: no mid-run file change. Route these two hashes as a new reviewed copy at the
next safe VM boundary; a run already on the frozen copy stands on its own result.

## nft-normalisation delta review (2026-12-04)

**APPROVE — narrow hash confirmed.** `lib.sh`
`6c0bbbeaf08be7c68a41c412e574ba7fc8f54f2469bee5040fe30247d6d91497`; `driver.sh`
`25aac76d…` and `load_report.py` `30267c2e…` unchanged, as are helper `a611d897…`,
object `56585906…`, Core `db59dfc9…`, Guard `16ca775f…`.

`normalize_nft` is a lexical, quote-aware scan: only unquoted
`counter packets N bytes M` → `counter packets 0 bytes 0`; `"` state with `\\`
escapes suppresses replacement inside strings. Wired before hashing on **both**
snapshots (`capture_snapshot` writes `nft.normalized.txt`, raw `nft.txt` kept;
`compare_baseline` hashes the normalised file with an explicit reason).

Verified by running the real function: counter-only change equal; quoted comment
`"counter packets 1 bytes 2"` and `"say \"counter packets 1 bytes 2\""` preserved
verbatim while the adjacent real counter normalises; port, `iifname`, dnat target,
`policy accept→drop`, `masquerade→redirect` and rule order all DIFFER; 10-line
Docker-shaped ruleset stays 10 lines with table declaration, `dnat to`, `iifname`
and `masquerade` intact (no vacuous empty-output pass); `nft unavailable` survives
and still routes to `NOT RUN`. `iptables` normalisation and the phase-col1 /
7-required-gate sequencing are untouched. Tests: shell 94 ok (16 nft checks incl.
escaped-quote and non-vacuity), load_report 16, verify 11, secret 2, selftest 4.

**Run-2 status is correctly FAIL, not NOT RUN.** Replayed the run-2 shape
(`maps_created=4`, both programs verifier-rejected) through the real parser and
gate: `loader_opens_both_programs PASS`, `verifier_accepts_both_programs FAIL`,
`load_phase_verdict=fail`, capture blocked, phase row recorded `FAIL`. No
reclassification is warranted; the harness wording does not turn it into NOT RUN.

Non-blocking: (1) named counter *objects* (`counter c1 { packets N bytes M }`)
are not normalised, so a counter-only change there would still FAIL postflight —
fail-closed, and outside the observed anonymous-counter artefact; (2) the match
has no trailing token boundary (`bytes 2abc` → `0abc`), unreachable from real
`nft list ruleset` output where `bytes` is an integer followed by whitespace.

## Diagnostic probe v2 (bounded verifier log) — 2026-12-04

**APPROVE_V2_FOR_TEAM1_DIAGNOSTIC.** Artifact
`guard-load-only-v2-b4e56d970339` = `b4e56d9703395a796062921eddcde8daeb97759c4f26808b81c53b5809222911`,
967 064 B, ELF64 PIE x86-64 stripped, NEEDED libc/libgcc_s only (no libbpf), max
GLIBC **2.34**. `source-manifest-v2-b4e56d970339.txt` matches all six current
source files byte-for-byte. v1 `a611d897…` retained as historical, unchanged.

Delta is exactly the log level and the bound, as claimed: `backend.rs` sets
`VerifierLogLevel::DEBUG` (bit 1) instead of `VERBOSE|STATS` (7); `lib.rs` `bound`
now keeps the **tail** with a `[truncated <total> bytes; showing tail, limit <max>]`
marker via `tail_on_boundary`; `main.rs`, `Cargo.toml`/`lock`, the report structs,
`PROTOCOL`, `stage_from_programs`, the CLI and the `load_program`/Drop paths are
unchanged (hashes `a7f9e5b8…`/`992c77b1…`/`a0c35ba3…`).

Diagnosis confirmed against Aya 0.16 source: `VerifierLogLevel` is
`DEBUG=1, VERBOSE=2|DEBUG=3, STATS=4`, and the log-buffer retry grows to
`MIN_LOG_BUF_SIZE` (10 KiB) on the first call then **only on `ENOSPC`**
(`sys/bpf.rs:1635-1648`). A level-7 state dump fills that buffer before the fatal
line and the rejection returns `EACCES`, which never grows the buffer — the run-2
`0/2` with a lost reason.

Bound properties verified by reading the code and the three new tests
(`long_verifier_error_keeps_the_fatal_tail_and_total_size`,
`truncation_respects_utf8_char_boundaries_and_stays_bounded`,
`short_error_is_unmodified`): whole result `<= max` (marker + `max-marker` tail),
`marker.len() >= max` falls back to a plain bounded tail, `max == 0` returns empty,
the cut advances to a char boundary so no codepoint splits and no slice panics, and
a short string is returned verbatim. The marker carries only a byte count, no
content, so nothing secret is added; the captured text is kernel verifier output
bounded to 8 KiB as before.

Report semantics preserved: `ProgramFailure::Load(reason)` still flows through
`bound(...)` into `programs[i].error`, `stage_from_programs` still yields
`program_load`, and a `BPF_PROG_LOAD` rejection is reported, never swallowed.
Replayed the regenerated fixtures through the real `load_report.py`:
`program_load` → protocol PASS / loader PASS(maps 4) / verifier **FAIL** (1/2) with
`error: "verifier: R1 invalid"`; `program_missing` → loader FAIL / verifier NOT RUN.
Tests: 17 mock tests (14 + 3), 6 fixtures, load_report 16, shell 94, verify 11,
secret 2, selftest 4.

Unchanged and re-verified: `driver.sh` `25aac76d…`, `lib.sh` `6c0bbbea…` (nft
approval), `load_report.py` `30267c2e…`, object `56585906…`, Core `db59dfc9…`,
Guard `16ca775f…`, FINAL archive `9127b193…`.

Runtime remains **NOT RUN** by this review; the next team1 action is a
verifier-only rerun with v2 to capture the fatal reason. No speculative object
change is warranted until that reason exists.
