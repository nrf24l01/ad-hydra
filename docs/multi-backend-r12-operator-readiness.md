# r12 operator readiness — prepared bundle, NOT RUN

Date: 2026-12-03. **Preparation only.** No Hydra, fixture, load, SSH, build, Cargo,
commit or team1 command produced this document. The r12 artifact does not exist yet;
the Rust owner is still implementing. Gate 3 remains **NOT PASSED** (r11: 36.488 s vs
the 15 s median); M2–M7 blocked.

Bundle: `/tmp/opencode/hydra-r12-operator-prep/`
Design input: [`multi-backend-r12-consumer-diagnostic-design.md`](multi-backend-r12-consumer-diagnostic-design.md)
(rev 3) and plan `docs/superpowers/plans/2026-12-03-r12-consumer-diagnostic.md`.

## 1. Status

| Item | State |
|---|---|
| Stage / verify / gate / evidence / prod scripts | **PREPARED + safety-hardened** |
| Pure test suite | **224 tests, all passing** (§3) |
| `-O` gate proof | **all 26 gates hold with assertions stripped** (§3a) |
| Probe-output parser | **SCHEMA READY**, artifact hash **PENDING** (§1a) |
| Bootstrap credential path | **TTY/PTY route proven**; operator helper pending (§1b) |
| r12 artifact digests | **DO NOT EXIST YET** — read from `provenance.json` + handoff |
| Team1 run | **NOT AUTHORISED, NOT RUN**; `--execute` refuses until the §1b helper lands |

### 1a. Parser schema status

Grammar read from the frozen Rust (`consumer_probe.rs`
`View::header`/`phases`/`counters`/`histograms`, `maybe_snapshot`, `finish`, plus the
emission sites in `app.rs` and `infrastructure/proxy_client/capture.rs`). Nothing was
guessed.

**Histogram form (source-verified, now explicit):**

```
 recv_wait[ms]:[0,0,…]  live[ms]:[…]  tx[ms]:[…]  ack_rpc[ms]:[…]  cycle[ms]:[…]
 merge[us]:[…]  apply_loop[us]:[…]  prepare[us]:[…]  index[us]:[…]  ack_local[us]:[…]
 commit_events[count]:[…]  commit_rows[count]:[…]
```

Unit labels come from `unit_label(Unit)` (`Micros → "us"`, `Millis → "ms"`) and the
literal `count` for the two commit-size histograms. The parser also accepts the
label-free and colon spellings so a formatter tweak cannot silently drop the unit.

**Schema: READY. Hash: PENDING.** Two mechanical review blockers (B1 `AckLocal` mark
order, B2 `app.rs` finish-before-`take_summary`) and the unit-label change are landing
now, so the released canonical hash will differ. The grammar survives that delta by
design: unit labels are optional and, when present, validated. `--expect-hash` asserts
the released identity; the parser reports `hash_status: PENDING` until supplied.

Hash observed while the owner works: `18b38ece…` (parser baseline) → `56235faf…` →
`fc9fd834…`. **These are mid-edit states, not release identities**, recorded only so
none is mistaken for one. Only the packaged artifact's `provenance.json` can supply the
authoritative value.

### 1b. Bootstrap credential — TTY route EXISTS (earlier claim corrected)

**Correction.** An earlier version of this document said there was "no secure
non-argv path". That was too broad. The accurate statement is: there is no *stdin*
path — but the **TTY prompt is a genuine non-argv path**, and it is reachable with
the Python standard library alone. No product change is required.

#### Exact CLI surface (`app.rs:93-99`)

```rust
let id = if let Some(password) = password {          // --password <value>  -> argv
    eprintln!("Warning: password argv can be exposed ...");
    users::create(&db, &crypto, username, password).await?
} else {                                              // omitted -> TTY prompt
    users::create_prompt(&db, &crypto, username).await?
};
```

`create_prompt` (`modules/users/creation.rs:120-127`) calls
`rpassword::prompt_password("Password: ")`. In rpassword **7.5.4**
(`Cargo.lock`), `unix.rs:11-12` defaults input *and* output to **`/dev/tty`**, and
`unix.rs:133/143` clears `ECHO | ICANON | ECHONL | ISIG` before reading. So the
secret is read from the terminal with echo disabled and never touches argv.

#### Full call graph of the r12 gate

```
visible_traffic.py:1539  Fixture(profile, cpus, rss_bytes, capture=True, verbose)
        (no username/password -> harness defaults)
   └─ visible_traffic.py:1549  fixture.start()
        └─ visible_traffic_harness.py:1363  start()
             └─ :1500  subprocess.run([core, ..., "create","user",
                                       self.username, self.password])   <-- argv
        └─ :1523  CoreApi(..., {"username":..., "password":...})        memory only
        └─ :1526  api.login(...)  -> POST /auth/login (loopback HTTP)   memory only
```

`--preflight-only` takes the same path (`visible_traffic.py:1725-1733`).

#### The decisive fact: the fixture credential is a **published constant**

`visible_traffic_harness.py:1304-1305`:

```python
username: str = "release-gate",
password: str = "loopback-only-release-password",
```

Both are literals in the frozen 550-input source, and the gate never overrides them.
**There is no secret in the harness path to protect.** The e2e closure files use the
same pattern with other published constants (`test-password-1234`,
`test-password-12345`).

This inverts the problem: the harness argv call leaks a *non-secret*. Passing a
generated secret into `Fixture(password=...)` would **create** a real argv leak that
does not exist today, so that must not be done.

#### PTY feasibility — proven, stdlib only

`pty.fork()` / `openpty()` + `setsid` + `TIOCSCTTY` are stdlib. Spike
`/tmp/opencode/pty_spike.py` (harmless Python mimic of rpassword, no Hydra):

| Case | Result |
|---|---|
| child reaches `/dev/tty`, authenticates | **12/12** |
| `Popen(stdin=slave)` **without** a controlling terminal | **fails `ENXIO`** — `/dev/tty` needs a ctty |
| write secret before child's termios | **leaks 6/6** (deterministic) |
| clear `ECHO` on the slave **before** exec | **leaks 0/12**, authenticates 12/12 |

So the transport works, and there is one hazard to handle: rpassword writes the
prompt *before* clearing ECHO, so the caller must clear ECHO on the PTY slave itself
before the child starts. `pty.fork()` alone is not enough; the ECHO pre-clear is what
makes it deterministic.

In-repo precedent exists — `tests/compatibility/installer.py:154,247` uses
`pty.openpty()` and asserts the secret is absent from the transcript — but that
pattern feeds **stdin**, which is insufficient here (case 2 above).

#### What this means for the bundle

| Question | Answer |
|---|---|
| Is there a supported non-argv route? | **Yes** — TTY prompt via PTY, stdlib only |
| Does the operator's own bootstrap need a product change? | **No** |
| Does the r12 gate carry a real secret? | **No** — published fixture constant |
| Is the harness argv call still a finding? | Yes, but it leaks a non-secret |
| Does this bundle need a credential at all? | **No** — the separate bootstrap step was phantom and is removed |

**Bundle decision (2026-12-03).** The operator's own bootstrap step had no
execution and no consumer: every actual path (`--preflight-only` and the gate) goes
through `fixture.start()`, which creates its user from the published literal above.
The step was therefore **removed** rather than given a PTY adapter, and the false
`bootstrap_supported()` gate was deleted rather than flipped. `run_gate.py` now
documents `FIXTURE_CREDENTIAL` and refuses any secret-bearing operator flag form.
The PTY route below remains valid **research for a future secret-bearing CLI**, and
no adapter is implemented now (YAGNI).

#### Still open (manager decision, not an operator fix)

`tests/fixtures/visible_traffic_harness.py:1500` is **unconditional** — `start()` has
no reuse/skip branch, and the file is **inside the 549-input canonical manifest**
(verified). Removing that argv call would change the artifact identity, so it is a
**harness revision + new build**, not something this bundle may do.

Two options, both manager-gated:

- **A — no artifact change (recommended).** Secure only the *operator's* bootstrap via
  PTY; leave the fixture's published constant alone. Nothing secret is exposed, and
  the 550 inputs stay frozen. Requires a small `run_gate.py` PTY helper.
- **B — harness revision.** Add a pre-created-user / PTY branch to
  `Fixture.start()`. Cleaner in principle, but changes the canonical hash and needs a
  new artifact plus review.

Neither option is needed for this bundle: the phantom step is gone and the
operator supplies no credential. `run_gate.py --execute` refuses only on the real
guards (host, cgroup, receipt anchors, object re-hash) and on nothing else. Option A
or B would matter only if a future path introduced an actual operator secret.

## 2. What the bundle contains

| File | Role |
|---|---|
| `lib_common.py` | pure helpers: hashing, PAX validation, manifest check, legacy fingerprint, ELF parse |
| `stage.py` | validate artifact → extract with ns mtimes → place binaries → `STAGED` |
| `verify.py` | pure preconditions: canonical (gated), legacy, stamp, binary hash/mtime, freshness |
| `run_gate.py` | the one gate run under the lab cgroup; asserts the env contract |
| `evidence.py` | traces, sampler windows, `shutdown.json`, report fields |
| `prodcheck.py` | counter-free production before/after snapshot |
| `parse_consumer_probe.py` | parser for the ACTUAL frozen emission, unit-validating |
| `RUNBOOK.md` | exact future commands |
| `tests/test_prep.py` | 44 standalone pure tests (archive/manifest/env) |
| `tests/test_parser_actual.py` | 50 tests against the actual emission format |
| `tests/test_safety.py` | 42 negative tests for review findings B1–B6, M1–M8 |
| `tests/test_safety_delta.py` | 42 RED→GREEN tests for the D1–D10 repair + 7 real-artifact read-only checks |
| `tests/optimized_gates.py` | re-runs every gate under `python -O` |
| `tests/fixtures_actual.py` | fixtures built from the Rust format strings |
| `logs/` | captured test output + `bundle-sha256.json` (per-file sha256/bytes) |

Reuse: `stage.py`, `verify.py`, `evidence.py` and `prodcheck.py` follow the r11
operator scripts already proven on team1, with the r11-specific hardcoded digests
**removed** and every expected value moved to the artifact's own provenance.

## 3. Actual pure test results

```
$ python3 -m unittest discover -s tests -v
Ran 224 tests in 6.268s
OK
$ python3 -O -m unittest discover -s tests -v
Ran 224 tests in 6.281s
OK
```

| Module | Tests | Scope |
|---|---:|---|
| `tests/test_prep.py` | 44 | archive/manifest/env/refusal plumbing (r11-era, extended) |
| `tests/test_parser_actual.py` | 50 | the ACTUAL frozen emission format |
| `tests/test_safety.py` | 42 | negative tests for B1–B6 and M1–M8 |
| `tests/test_safety_delta.py` | 42 | D1–D10 repair + real-r12 read-only acceptance |
| `tests/test_integration.py` | 14 | F1–F3 producer→consumer integration (real chain) |
| `tests/test_spawn_race.py` | 14 | F2 supervised JOIN-before-EXEC wrapper |

### 3a. `-O` gate proof (B2)

```
$ python3 -O tests/optimized_gates.py     -> "optimized": true,  "all_held": true
$ python3    tests/optimized_gates.py     -> "optimized": false, "all_held": true
$ python3 -O -m unittest discover -s tests -> Ran 194 tests ... OK
```

`assert` gates vanish under `python -O`, so `optimized_gates.py` re-checks **23**
refusals with assertions stripped: the original ten (no-args, execute-without-receipt,
receipt-not-PASS, host mismatch, missing stage/verify anchor, `NOT_CHECKED` non-zero,
ELF `NEEDED`-without-`INTERP`, absolute archive path, undeclared manifest file, wrong
`memory.max`) plus the D1–D10 set — missing/malformed anchor, wrong `run_dir`, stale
and future `generated_at`, handoff-pin mismatch, object tamper after verify, a
production `cgroup.kill` target, a controller inside the target, `--password=value`,
a nested manifest copy, and the removed bootstrap gate. All 23 hold in both modes.

Fixtures are built in `tests/fixtures_actual.py` from the Rust **format strings** —
no Rust test, Hydra process or fixture code is executed. Parity is asserted against
strings the Rust tests themselves check: `probe="core_consumer"`,
`buckets="approx_log2"`, `open_phase="recv_wait"`, `max_snapshot_gap_us=3000000`,
`delivered_events_in_commits=4` with `rows_accepted=0`.

Coverage of the required refusals:

| Requirement | Test(s) |
|---|---|
| Fake handoff missing digests is refused | `RequireKeys.*`, `StageRefusesBadInputs.test_missing_provenance_digest_refused` |
| Mismatched hashes refused | `Manifest.test_hash_mismatch_refused`, `ArchiveSafety.test_hash_mismatch_refused` |
| Wrong env refused | `OperatorEnv.*` (5 tests) |
| Unsafe PAX refused | `ArchiveSafety.*` (5), `EndToEndRefusals.test_stage_dry_run_refuses_symlink_archive` |
| Dropped mtime refused | `ArchiveSafety.test_dropped_nanosecond_mtime_refused`, `LegacyFingerprint.*` |
| No empty PASS | `ParserHonesty.*`, `EvidenceHonesty.*`, `VerifyNeverEmptyPass`, `UnknownAndEmpty.*` |
| Parser unknown schema honest | `UnknownAndEmpty.test_unknown_field_sets_schema_pending`, `test_unknown_histogram_name_flagged`, `test_short_histogram_flagged` |
| Startup + snapshot + final succeed | `ActualHappyPath.*` (7) |
| Error/cancel unfinished | `CancellationAndErrors.*`, `Algebra.test_many_unfinished_cycles_signal_cancel_or_error` |
| Cap truncation | `TruncationAndGaps.test_truncated_snapshot_series_is_flagged_not_failed` |
| 22 ms → bucket [16, 32) | `UnitsAndBuckets.test_22ms_is_bucket_16_to_32` |
| Explicit unit labels (bracket + colon) | `ExplicitUnitLabels.*` (7) |
| Malformed/truncated logs fail closed | `FailsClosed.*` (6) |
| Pipeline not vacuously refusing | `EndToEndRefusals.test_stage_dry_run_accepts_a_consistent_artifact` |

## 3b. Safety review findings — resolution

Each finding from
[`multi-backend-r12-operator-safety-review.md`](multi-backend-r12-operator-safety-review.md)
was reproduced against the code **before** any change, then fixed and pinned by a
negative test. "Verified" means the defect was observed, not merely read.

| ID | Verified how | Fix | Test |
|---|---|---|---|
| **B1** | `run_gate.py:25` defaulted `ROOT='.'` and `main()` chdir'd + launched with no guard | validation is the default; `--execute` opt-in; `--root` **required**; host + cgroup + PASS receipt + both external digests checked before any subprocess | `B1_ExecutionGuard.*` (11) |
| **B2** | `assert run(...) == 0` at `:115/:120/:127` | every gate is an explicit branch returning `REFUSED`; **no `assert` remains** in `run_gate.py` | `optimized_gates.py` under `-O` |
| **B3** | `data.count(b"DT_NEEDED") and …` returned **0 for libc (true 1)** and **0 for python3 (true 2)** | real ELF64 LE parser: bounds-checked phdr walk, endianness/class rejection, `DT_NEEDED` counted to `DT_NULL`, `PT_DYNAMIC` **and** non-empty RELA required | `B3_ElfNeededIsReal.*` (10, incl. live-libc cross-check) |
| **B4** | no external anchor existed; all digests came from the artifact itself | `--expected-artifact-sha256` + `--expected-handoff-sha256` **required** in `stage.py` and `verify.py`; the receipt must match the pinned provenance hash | `B4_ExternalAnchor.*`, `optimized_gates.py` |
| **B5** | `verify.py:176` returned 0 for `NOT_CHECKED` | `EXIT_PASS=0 / FAIL=1 / REFUSED=2 / NOT_CHECKED=3`; 0 only for a fully verified PASS | `B5_ExitCodes.*` |
| **B6** | `subprocess.run(timeout=)` killed only the direct child | `start_new_session=True`; SIGTERM/SIGINT forwarded to the group; timeout → SIGTERM, 5 s grace, SIGKILL; truthful JSON, no traceback | `B6_ProcessGroup.*` (3, incl. grandchild-survival check) |
| **M1** | `resolve_archive` accepted an absolute path | absolute and `..` refused; resolved path must stay under `--artifact-root` | `M1_ArchiveContainment.*` |
| **M2** | `check_manifest` never scanned for undeclared files | exact inventory: tree walk vs manifest, only `artifact-manifest.json` exempt | `M2_ManifestIsExact.*` |
| **M3** | bootstrap password was a literal in `argv` | argv password removed; bootstrap refused with an explicit status; argv values redacted in outcomes. The **secure route is TTY/PTY** (§1b), so this is a pending helper, not a product gap | `M3_BootstrapCredential.*` |
| **M4** | `time.mktime` interpreted UTC as local time | `datetime.fromisoformat` with explicit UTC; verified across four `TZ` values | `M4_UtcTimestamps` |
| **M5** | `filter="data"` needs 3.12, unstated | `require_python()` refuses < 3.12 in all entry points; RUNBOOK states it | `M5_PythonVersion.*` |
| **M6** | `"." not in raw` refused legitimate exact-second mtimes | exact-second accepted; precision loss refused; **exact ns** returned for comparison | `M6_PaxMtime.*` (3) |
| **M7** | global `/tmp/opencode` glob mis-attributes parallel runs | fixtures tracked under `<root>/fixtures/`; the global glob is gone | `M7_RunScopedFixtures.*` |
| **M8** | cgroup limits only *recorded* | asserted before launch: `memory.max=2147483648`, `memory.swap.max=0`, `cpu.max` prefix `200000`, lab-unit marker | `B1_ExecutionGuard.test_cgroup_*` |

### 3b-2. Delta findings D1–D10 — resolution

The second review found ten defects in the repair itself. All are fixed and pinned:

| ID | Fix | Test |
|---|---|---|
| **D1** | receipt anchors mandatory via `require_sha256`; absent/`deadbeef`/mismatch refuse | `D1_ReceiptAnchorMandatory.*` (5) |
| **D2** | receipt bound to `--root` (absolute, non-symlink, resolved-equal) + `generated_at` age and future-skew bounds | `D2_ReceiptBoundToRootAndFresh.*` (5) |
| **D3** | handoff has its own external pin; `verify_handoff_pin` hashes the actual file, receipt must echo it | `D3_HandoffPinIsCompared.*` (2) |
| **D4** | receipt records real `manifest`/`binaries.*`/`archive` digests; gate re-hashes before any launch (TOCTOU) | `D4_ReceiptCarriesObjectDigests.*` (2) |
| **D5** | `plan_cgroup_kill` refuses system/user slices, production units, root, and a controller inside the target; `kill_cgroup_workload` fail-closed | `D5_CgroupKillIsScoped.*` (6) |
| **D6** | signal handler records the signal, reaps the group, raises a controlled exception; outcome written atomically in `finally` | `D6_SignalWritesOutcome.*` (2) |
| **D7** | `reject_secret_argv` refuses `--password`/`--admin-password` in both spellings; `redact_argv` strips values | `D7_SecretFlagFormsRejected.*` (6) |
| **D9** | phantom bootstrap step and `bootstrap_supported()` removed, not flipped | `D9_CredentialScope.*` (5) |
| **D10** | manifest exemption is the root file only; `sub/artifact-manifest.json` is undeclared | `D10_ManifestExemptionIsRootOnly.*` (2) |

One real artifact-side bug was also found: `stage.load_inputs` hardcoded
`revision_target`, which the packaged handoff (`hydra.r12.handoff/v1`) does not carry,
so a genuine r12 artifact would have been refused. Fixed and pinned by
`RealR12ReadOnly.test_stage_accepts_the_packaged_handoff_revision_field`.

Read-only validation against the real artifact (`/tmp/opencode/hydra-m1-artifacts-r12`,
handoff `d6b67242…`): 36 manifest entries = 36 actual; archive 551 files / 127 dirs /
678 members inside the root; both binaries `DYN`, no `PT_INTERP`, `DT_NEEDED 0`.

Two corrections to the review itself, both verified:

1. **M6 was slightly off.** `tarfile` writes no PAX header for a whole second *and*
   for a float with a fraction it always writes one — so the "fractional without a
   header" shape is unreachable through `tarfile`. The test asserts the helper's
   defensive branch directly instead of pretending a fixture can reach it.
2. **M3 is not a redaction bug.** Source inspection shows the CLI offers argv or an
   `rpassword` TTY prompt. Redaction cannot fix an argv leak; the fix is to *use the
   TTY prompt*, which is proven feasible via PTY in §1b. The bundle now removes the
   argv password and refuses the step until that helper lands.

## 4. Pure helpers validated against the real r11 artifact

Read-only, to prove the tooling works on genuine data rather than only fixtures. This
is a **tooling** check, not an r12 result and not a re-opening of r11.

| Helper | Result on `/tmp/opencode/hydra-m1-artifacts-r11` |
|---|---|
| `check_manifest` | **PASS**, 40 entries / **40 actual files** — exact inventory, self-exclusion honoured |
| `validate_archive` | **PASS**, 550 regular files / 127 dirs, 3 real dotfiles, **550 exact-ns mtimes** captured |
| `elf_static_pie` | `hydra-core`/`hydra-proxy`: `DYN`, no `PT_INTERP`, `DT_NEEDED` **0**, `PT_DYNAMIC` + RELA corroborated |
| `legacy_fingerprint` | **exact match** `502676b0…cd3`, 279 files — reproduced purely, without executing archived Python |

Two things this proves beyond "it runs":

1. The **exact-inventory** check (M2) and the **corroborated ELF** check (B3) still
   *accept* a legitimate artifact. A hardening that refused everything would be
   useless, so `check_manifest` reports 40 listed == 40 actual and both binaries pass
   with real RELA evidence.
2. The legacy identity is verifiable **without** the trusted-execution opt-in, so the
   canonical digest is the only check that needs archived code to run.

## 5. The env contract (design §4)

`run_gate.py` refuses to launch unless all three hold:

| Variable | Required | Reason |
|---|---|---|
| `HYDRA_CONSUMER_PROBE` | `1` | enables the bounded per-cycle probe, read once |
| `HYDRA_CAPTURE_PROBE_PATH` | **absent** | keeps r11 `IngestTrace` off (its mutex/per-row scan leave `prepare`/`index`) |
| `RUST_LOG` | contains `hydra_core::app=info` | the probe's `target`, otherwise the flush is filtered out |

**Diagnostic difference, stated plainly:** r12 is *not* like-for-like with r11. With
the r11 observer absent, any r12 timing may be lower simply because less observation
runs. That is **not** a performance fix and must never be reported as one.

## 6. Exact future command inputs

Both digests come from the manager/reviewer **out-of-band**; the artifact never
supplies its own identity.

```bash
export R12_ART=/root/hydra-m1-artifacts-r12
export R12_RUN=/root/hydra-mb-run-r12-<UTCSTAMP>
export HANDOFF=/root/hydra-mb-stage-r12/r12-builder-handoff.json
export ART_SHA=<manager-approved sha256 of provenance.json>
export HANDOFF_SHA=<manager-approved sha256 of the handoff>

python3 stage.py  --artifact-root "$R12_ART" --run-dir "$R12_RUN" --handoff "$HANDOFF" \
                  --expected-artifact-sha256 "$ART_SHA" \
                  --expected-handoff-sha256 "$HANDOFF_SHA" --dry-run
python3 stage.py  --artifact-root "$R12_ART" --run-dir "$R12_RUN" --handoff "$HANDOFF" \
                  --expected-artifact-sha256 "$ART_SHA" \
                  --expected-handoff-sha256 "$HANDOFF_SHA"
python3 verify.py --run-dir "$R12_RUN" --artifact-root "$R12_ART" --handoff "$HANDOFF" \
                  --expected-artifact-sha256 "$ART_SHA" \
                  --expected-handoff-sha256 "$HANDOFF_SHA" \
                  --trusted-source-execution > "$R12_RUN/verify.json"
echo "verify exit=$?"          # 0 PASS, 1 FAIL, 3 NOT_CHECKED, 2 REFUSED
python3 prodcheck.py before "$R12_RUN/artifacts/production-before.json"

# validation only (starts nothing) - always safe
python3 run_gate.py --root "$R12_RUN"

# execution (no credential needed; refuses only on the real guards, see 1b)
systemd-run --unit=hydra-mb-r12-w1-01 --collect \
  --property=MemoryMax=2G --property=MemorySwapMax=0 --property=CPUQuota=200% \
  --property=WorkingDirectory="$R12_RUN" /usr/bin/python3 run_gate.py --execute \
      --root "$R12_RUN" --verify-report "$R12_RUN/verify.json" \
      --expect-host team-1 \
      --expected-artifact-sha256 "$ART_SHA" \
      --expected-handoff-sha256 "$HANDOFF_SHA"

python3 prodcheck.py after "$R12_RUN/artifacts/production-after.json"
python3 evidence.py "$R12_RUN"
python3 parse_consumer_probe.py "$R12_RUN"/artifacts/gate3-w1-attempt1-fixture/*/process.log \
      --expect-hash "$(python3 -c 'import json;print(json.load(open("'"$R12_ART"'/provenance.json"))["binary_build_provenance"]["build"]["canonical_after"])')"
```

Gate flags inside `run_gate.py` are unchanged:
`--no-concurrency-sweep --concurrency 1 --duration 60`, with **8 s** metadata, **15 s**
median, **60 s** ceiling, **90 s** publication wait, integrity, reasons and RSS. The
2 GiB cgroup on a ~4 GiB host is a lab bound, not a whole-machine 2 GiB proof.

## 7. Gates the bundle cannot cross on its own

- **Artifact identity.** `stage.py` refuses a missing digest, a hash mismatch, a
  non-zero build exit, a canonical change across the build, a non-static-PIE binary, an
  unsafe archive member, and a dropped nanosecond mtime. It never invents a value.
- **Canonical source.** Only recomputable by executing the archive's own
  `scripts/source-manifest.py`, so it is behind `--trusted-source-execution`. Without
  the flag the check is `NOT_CHECKED`, which is never a pass.
- **Parser.** Grammar read from the frozen source; `SCHEMA READY`, `hash_status
  PENDING_ARTIFACT_HASH` until the released canonical hash is supplied. No hash is
  hardcoded in the bundle.
- **Credential.** The bundle has no bootstrap step: `Fixture.start()` creates its user
  from the frozen published literal, so no operator secret exists to pass. The PTY
  transport is proven research for a future secret-bearing CLI (§1b) and no adapter is
  implemented here. Secret-bearing operator flag forms are refused outright.

## 7a. Interpreting the probe output

Rules the parser enforces so the report cannot drift:

- Phase text totals always print as `name=us:N`, i.e. **microseconds**, even for the
  millisecond phases. Only the *histogram* buckets carry per-phase units.
- Histogram units come from `Phase::unit`: **ms** for `recv_wait`, `live`, `tx`,
  `ack_rpc`, `cycle`; **µs** for `merge`, `apply_loop`, `prepare`, `index`,
  `ack_local`; raw **count** for `commit_events`, `commit_rows`.
- **Explicit unit labels are accepted** — the frozen form `tx[ms]:[…]`,
  `merge[us]:[…]`, `commit_rows[count]:[…]`, plus the label-free and colon spellings.
  A label that contradicts `Phase::unit` (`tx[us]:[…]`) is **FAIL_CLOSED**, because it
  would silently re-bucket a 22 ms value from bucket 4 `[16,32)` to bucket 14.
- `rows_accepted` (real rows) stays separate from `delivered_events_in_commits`
  (delivered events in those commits). Neither is an ACK floor — the spool ACK floor
  is a spool sequence that lives in the harness status, never in this probe.
- `tx` and `index` include SQLite mutex wait contended by concurrent live ingests.
- **`open_phase="none"` is the NORMAL value.** The snapshot is attempted at the loop
  top *before* `begin_cycle()`, so no phase is open; it is not an in-flight indicator.
- **`unfinished_cycles = 1` on a clean shutdown is NORMAL**: the writer returns out of
  `recv()` with a cycle open when the channel closes and `Drop` closes it. Only `> 1`
  is `CANCEL_OR_ERROR`, and even then it is data, not an auto-fail.
- `truncated=true` means the 256-snapshot cap was hit: the series is incomplete,
  cumulative totals and the final flush are unaffected.
- `UNKNOWN_MISSING_FINAL`, `UNKNOWN_MIXED_EPOCH`, `SCHEMA_PENDING` and `FAIL_CLOSED`
  are never a pass. Cumulative totals are never divided by an interval;
  `wall_time_claim` is always `none`.

### Offline CLI example (real output)

```bash
python3 parse_consumer_probe.py core-stderr.log --expect-hash <released-canonical>
```

```json
{
  "verdict": "PARSED",
  "hash_status": "PENDING",
  "validated_against_hash": "18b38ecee6aa42b975c2bb64829ac322c250903ea9f0889e8ed20dca0338cb92",
  "logs": {
    "core-stderr.log": {
      "status": "PARSED",
      "schema_status": "READY",
      "declared_unit_coverage": { "count": 12 },
      "final_view": {
        "algebra": { "unfinished_reading": "NORMAL_CLEAN_SHUTDOWN", "status": "CONSISTENT" },
        "snapshot_health": { "open_phase": "none" },
        "phases": { "phase_totals_us": { "tx": 22030 } },
        "histograms": { "tx": { "unit": "ms", "declared_unit": "ms" } }
      }
    }
  }
}
```

A contradicting label produces `"verdict": "FAIL_CLOSED"` with
`"problem": "declared unit contradicts Phase::unit"`.

`PARSED` means the emission matched the frozen grammar. It is **not** a latency
verdict and **not** a pass.

## 8. Retention and production safety

- Failing fixture workdir, `core.db`, store and keys: **remote `0700`, undeleted**,
  until the manager explicitly releases them. Bound ~2 GiB per fixture; on overflow
  stop the owned workload and preserve partial evidence, never auto-erase.
- No JWT, session, key or payload export. Synthetic trace and metadata only.
- Production before/after uses a **counter-free** `iptables -t nat -S` hash — a
  **rule-text** identity, not a packet-counter identity.
- `shutdown.json` is preserved with actual exit codes, signal path and `forced_kill`.
- After a provider/tool interruption: recover the existing owned bridge/run before
  duplicating; `stage.py` refuses a non-empty run dir.

## 9. Not done, not claimed

No trial run, no publication, no build, no Cargo, no Hydra, no SSH, no team1 command,
no source or harness edit, no commit, no subagent. The only commands run were pure
offline unit tests, the `-O` gate script, and read-only ELF probes on local binaries.

**Not deploy-ready, for one reason only:**

1. the D1–D10 guard repairs are complete and pure-tested, but no **independent**
   reviewer has yet checked that delta, and the manager has not authorised a team1
   run. The artifact exists (`/tmp/opencode/hydra-m1-artifacts-r12`, handoff
   `d6b67242…`) and validates read-only; it has not been staged or executed.

The credential is **not** a blocker: the bundle has no bootstrap step and the frozen
harness uses a published fixture literal (§1b).

Parser schema is **READY**; its hash is **PENDING_ARTIFACT_HASH**. Gate 3 stays
**FAILED** at 36.488 s; M2–M7 stay blocked. No performance, latency or M2 claim is
made anywhere. A hardened, fully-tested bundle is still not a result.

**Ready for the independent safety delta review**, not for a run.
