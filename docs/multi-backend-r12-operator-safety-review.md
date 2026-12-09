# r12 operator bundle — independent safety review (static)

**Verdict: NOT APPROVED as-is.** Six blockers, eight medium findings. The bundle is close: retention, the trusted-execution
gate, the counter-free production snapshot and the "PREPARED / NOT RUN" labelling are genuinely reusable. The blockers are
concentrated in `run_gate.py` (no execution guard, `assert`-based gating, no cgroup verification) and in two fail-open checks
(`elf_static_pie` DT_NEEDED, `verify.py` exit code on `NOT_CHECKED`).

**Scope and method.** Static review of the staged bundle only. No operator script was edited or executed; no `stage.py`,
`verify.py` or `run_gate.py` invocation was made against a real artifact; no network, SSH, Hydra, Cargo, capture or fixture.
The only commands run were read-only probes: `lib_common.elf_static_pie` on local binaries, and `tarfile` PAX-header
behaviour on synthetic in-memory archives. The parser worker owns `parse_consumer_probe.py`; parser-reason correctness is
explicitly out of scope here.

**Bundle state at review time** (hashes pin this review; parser files are actively changing):

| File | SHA-256 (first 16) | mtime (UTC) |
|---|---|---|
| `lib_common.py` | `5be3e30dff841f96` | 2026-12-03 14:01:51 |
| `stage.py` | `8e7afc15d2f71ecf` | 2026-12-03 14:00:34 |
| `verify.py` | `5dd2687ee8300342` | 2026-12-03 14:00:42 |
| `run_gate.py` | `3f03dbde13770361` | 2026-12-03 13:58:15 |
| `evidence.py` | `7616d76ccafab851` | 2026-12-03 14:02:31 |
| `prodcheck.py` | `7ab37c7cd8bec96e` | 2026-12-03 14:02:36 |
| `RUNBOOK.md` | `54da2ff50797b67a` | 2026-12-03 14:02:14 |
| `parse_consumer_probe.py` | `ffbdf54b946fbbeb` | 2026-12-03 14:30:23 (moved during review) |
| `tests/test_prep.py` | `a4adfa2ccbe53cbc` | 2026-12-03 14:21:46 |
| `tests/test_parser_actual.py` | `aea2d2501b9f0308` | 2026-12-03 14:30:49 |

## Blockers

### B1 — `run_gate.py` launches Hydra with no execution guard

`run_gate.py:25` defaults `ROOT` to `"."` when `HYDRA_R12_RUN_DIR` is unset, and `main()` (`:100-138`) immediately
`chdir`s, creates directories and executes both binaries (`:113-116`). There is **no** check that this is team1, no
`--dry-run`, no `--execute` opt-in, no check that `verify.py` returned PASS, and no cgroup assertion. Invoked from a
workstation it runs Hydra locally, which is the single most consequential failure this bundle can have.

The RUNBOOK does not compensate: §5 shows the `systemd-run` invocation, but nothing in the code enforces that it happened.

**Minimal fix.** Default to validation-only; require an explicit `--execute`. Before any `subprocess`, refuse unless:
`/etc/hostname` or an operator-supplied `--expect-host` matches; the required cgroup files exist and read
`memory.max=2147483648`, `memory.swap.max=0`, `cpu.max` prefix `200000`; and a `--verify-report` path contains
`verdict == "PASS"`. Fail closed with a JSON `REFUSED` and a non-zero exit.

### B2 — `assert` gating fails open under `python -O`

`run_gate.py:115`, `:120`, `:127` gate startup, bootstrap and preflight with `assert`. Under `python -O` (or `PYTHONOPTIMIZE`)
every assertion is removed, so a failed bootstrap or a missing capability no longer stops the run and `gate3-w1-attempt1`
executes anyway. This is a silent downgrade of the precondition set.

**Minimal fix.** Replace each `assert run(...) == 0` with an explicit `if run(...) != 0: return refuse(...)`.

### B3 — `elf_static_pie` reports `DT_NEEDED = 0` unconditionally (false pass)

`lib_common.py:221`:

```python
needed = data.count(b"DT_NEEDED") and _needed_count(data, e_phoff, e_phentsize, e_phnum)
```

`data.count(b"DT_NEEDED")` counts the **ASCII string**, which never appears in a real ELF (dynamic tags are numeric). It is
always `0`, so the `and` short-circuits and `_needed_count` is never called. Verified read-only on this host:

| File | true NEEDED | reported `DT_NEEDED` |
|---|---|---|
| `/lib64/libc.so.6` | 1 | **0** |

The binary was still rejected only because `PT_INTERP` was present. A `DYN` ELF with **no** `PT_INTERP` but real
`DT_NEEDED` entries would return `ok: True`, and `stage.py:115-117` hard-gates staging on `elf["ok"]` — so a not-actually-static
binary could be staged and executed on team1. The bundle's own fixture (`tests/test_prep.py:298-317`) has **no PT_DYNAMIC at
all**, so the defect is untested.

**Minimal fix.** `needed = _needed_count(...)` (drop the `and` guard). Add a regression fixture: a minimal ELF64 `DYN` with a
`PT_DYNAMIC` containing one `DT_NEEDED` and no `PT_INTERP`, asserting `ok is False`.

### B4 — every expected digest is circular; no externally pinned artifact identity

`stage.py:36-52` and `verify.py:69-90` take `archive.sha256`, `binaries.*.sha256`, `canonical_after`, `legacy_source` and
`stamp.sha256` **from the artifact's own `provenance.json`**. The handoff is only checked for `schema` and `revision_target`
(`lib_common.py:57-60`); none of its `tooling.files` digests are used. So the bundle proves the artifact is internally
consistent with a manifest the artifact itself supplies — exactly the circularity the review brief excludes.

**Minimal fix.** Add a required `--expected-artifact-sha256 <hex>` (and optionally `--expected-canonical <hex>`) supplied by
the reviewer out-of-band, and refuse when `provenance.json`'s digest does not match it. Record the pinned value in the report
so the evidence shows what was trusted, not just what was recomputed.

### B5 — `verify.py` exits `0` on `NOT_CHECKED`, contradicting the runbook

`verify.py:176` returns `0` for both `PASS` and `NOT_CHECKED`, while `RUNBOOK.md:72` says "proceed only if `verify.py` prints
verdict `PASS`". Any scripted or careless operator step that checks the exit code instead of the verdict proceeds on an
unverified canonical identity.

**Minimal fix.** Exit `0` only for `PASS`; use a distinct non-zero code (e.g. `3`) for `NOT_CHECKED` so a wrapper can
distinguish "refused" from "incomplete". Update RUNBOOK §3c accordingly.

### B6 — timeout and signals do not clean up scoped children

`run_gate.py:59-85` uses `subprocess.run(..., timeout=...)`. On `TimeoutExpired` only the direct child (the Python harness) is
killed; the `hydra-core` / `hydra-proxy` grandchildren it spawned can survive and keep running, and the driver has no `SIGTERM`
/ `SIGINT` forwarding. The brief requires scoped cleanup that never touches production. Today a timeout can leave lab
processes behind, and the failure path emits a traceback rather than truthful JSON (`:115-134`).

**Minimal fix.** Start each child in its own process group (`start_new_session=True`), install `SIGTERM`/`SIGINT` handlers that
`killpg` the group, and on `TimeoutExpired` kill the group before writing the outcome JSON with `timed_out: true`.

## Medium findings

| # | Position | Finding | Minimal fix |
|---|---|---|---|
| M1 | `stage.py:59-61` | `resolve_archive` accepts an **absolute** `provenance.archive.path`, so the archive may live outside `--artifact-root`. | Require the resolved path to stay under `artifact_root`; refuse otherwise. |
| M2 | `lib_common.py:143-167` | `check_manifest` verifies listed entries but never scans for **undeclared** files, so a smuggled extra file passes. | Compare the tree walk against `listed`; allow only `artifact-manifest.json`. |
| M3 | `run_gate.py:78`, `:120-125` | `argv` is written into `artifacts/*-outcome.json`, which embeds the bootstrap password. Synthetic and lab-only, but it is still a credential in exported evidence. | Redact `argv` (or drop it) and pass the password via stdin/env instead of argv. |
| M4 | `verify.py:26-28`, `:152-157` | `iso_to_epoch` uses `time.mktime`, which interprets the parsed UTC string in **local** time. `source.freshness` compares absolute file mtimes against that value, so a non-UTC host skews the check by the TZ offset. | Use `calendar.timegm` or `datetime.fromisoformat(...).timestamp()` with an explicit UTC tzinfo. |
| M5 | `lib_common.py:134` | `extractall(filter="data")` requires Python ≥ 3.12. team1 is 3.12 (Ubuntu 24.04, preflight line 242), so the target is fine; a 3.10/3.11 workstation fails at extraction with `TypeError`. | State `python3 >= 3.12` in the runbook, or fall back to a manual member loop with the existing `validate_archive` guarantees. |
| M6 | `lib_common.py:100-102` | The PAX rule requires `"."` in the raw mtime. `tarfile` writes no PAX mtime for whole-second values (verified), so a legitimate artifact with any exact-second mtime is **falsely refused**. Fail-closed, so not a safety hole, but it can block a valid r12. | Accept a missing header as whole seconds; only refuse when a *fractional* value would be lost. |
| M7 | `run_gate.py:30-31`, `:61-76` | Fixture attribution globs `/tmp/opencode/hydra-visible-traffic-*` and diffs before/after. With the parallelism now in use, a concurrent run can attribute another run's fixture. | Namespace the fixture parent per run (`HYDRA_FIXTURE_PARENT` under `ROOT`) or record the PID/run-id in the fixture. |
| M8 | `run_gate.py:88-97`, `:110-111` | `cgroup_facts` only **records** `memory.max`/`memory.swap.max`/`cpu.max`; nothing verifies 2 G / 0 swap / 200 %. A mistyped `systemd-run` property yields an unbounded run that still looks compliant. Children do inherit the unit's cgroup, so "both Core and Proxy" is satisfied structurally — but it is unproven. | Assert the three values before launching (fold into B1's precondition gate) and re-read after. |

## Confirmed good — keep as-is

- **Production snapshot is counter-free and read-only.** `prodcheck.py:19-34` uses `iptables -t nat -S` (no counters), `ss`,
  `systemctl show`; it mutates nothing and labels the hash a *rule-text* identity, explicitly not a packet-counter identity.
- **Retention is unconditional.** `run_gate.py:77-82` sets `fixture_retained: True` and never removes the workdir; RUNBOOK §7
  requires `0700`, undeleted, until manager release, and forbids erasing on overflow. No `rmtree` anywhere in the bundle.
- **No secrets copied.** `evidence.py` reads `process.log`, `shutdown.json` and `report.json` only; no DB, store, JWT, key or
  payload byte is exported. (M3 is the one argv leak.)
- **Trusted-execution gate matches the artifact auditor.** `verify.py:31-46` reports `NOT_CHECKED` by default and only runs
  archived Python with `--trusted-source-execution`; the legacy fingerprint is pure `hashlib` + `st_mtime_ns`
  (`lib_common.py:170-200`) with **no** hardcoded count, matching the harness algorithm and my auditor.
- **Staging is honest and refuses reuse.** `stage.py` checks manifest → archive → binaries before extracting, sets
  `status: STAGED_NOT_VERIFIED`, refuses a non-empty run dir, and offers `--dry-run`.
- **Labels are truthful.** RUNBOOK §1/§0: "PREPARED, NOT RUN", no performance-fix claim, no like-for-like comparison with r11,
  the 2 GiB cgroup explicitly a lab bound rather than a whole-machine proof.
- **Dotfiles are reported, not refused** (`lib_common.py:114-120`), consistent with the auditor's stance.

## Gate-status check

The bundle correctly states Gate 3 remains **FAILED at 36.488 s** (r11, which did run) and does not claim otherwise. No
contradiction found. The bundle is offline-prepared plumbing, not runtime proof, and is labelled as such.

## Recommended regression tests (minimal, pure)

1. `elf_static_pie` on a synthetic ELF64 `DYN` with `PT_DYNAMIC` + one `DT_NEEDED`, no `PT_INTERP` → `ok is False` (covers B3).
2. `run_gate` precondition gate: host mismatch, cgroup mismatch, missing verify report, and no `--execute` → `REFUSED`, exit
   non-zero, and **no** child process started (covers B1, B2, M8).
3. `verify.py` exit code is non-zero when the verdict is `NOT_CHECKED` (covers B5).
4. `stage.resolve_archive` refuses an absolute archive path outside `--artifact-root` (covers M1).
5. `check_manifest` refuses an undeclared extra file (covers M2).
6. Timeout path kills the whole process group and writes `timed_out: true` (covers B6) — unit-testable with a `sleep` child,
   no Hydra.

## Non-claims

This review ran no Hydra, fixture, capture, SSH or network action, and performed no build. It does not certify the parser
(`parse_consumer_probe.py` was being edited during review and its hash moved), does not certify the r12 artifact (which does
not exist), and does not reopen Gate 3. Approving this bundle would authorise **staging and a privileged team1 diagnostic
run**, not a latency fix or an M2 decision.

---

# Delta review — repaired bundle (2026-12-03, second pass)

**Verdict: `APPROVE_GUARDS_BOOTSTRAP_BLOCKED`.** The six blockers and eight medium findings from the first pass are
genuinely repaired and independently reproduced. The bootstrap blocker is held honestly and is **not** declared closed.
Seven new defects were found in the *repair itself*; two of them (D1, D2) make the external anchor chain fail open and
**must be fixed before the bootstrap unblock**, not before today's run — today the bootstrap refusal fires first, so no
Hydra process can start.

Everything below supersedes nothing: the first-pass findings stay as the historical record.

## Bundle state reviewed (parser edits had ended)

`logs/bundle-sha256.json` is present and matches every file. No file changed during this pass.

| File | SHA-256 (first 16) |
|---|---|
| `lib_common.py` | `50404baa64b46144` |
| `stage.py` | `b4d558e9558d21d9` |
| `verify.py` | `76fc314d0f486e94` |
| `run_gate.py` | `399786dedad92d9e` |
| `evidence.py` | `7616d76ccafab851` (unchanged) |
| `prodcheck.py` | `7ab37c7cd8bec96e` (unchanged) |
| `RUNBOOK.md` | `cccc18baea1d213c` |
| `parse_consumer_probe.py` | `6b4fdcc6aa9d6dd2` (edits ended) |
| `tests/test_safety.py` | `6c5bd2ea0d7078c8` |
| `tests/optimized_gates.py` | `4ebc96b6734e0ab5` |

## Independently reproduced (not taken on trust)

I re-ran the bundle's own pure suite and the `-O` gate script, and re-probed the repaired helpers read-only:

```
$ python3    -m unittest discover -s tests   -> Ran 152 tests ... OK
$ python3 -O -m unittest discover -s tests   -> Ran 152 tests ... OK
$ python3    tests/optimized_gates.py        -> "all_held": true
$ python3 -O tests/optimized_gates.py        -> "all_held": true
$ grep -c "assert " run_gate.py              -> 0
```

`elf_static_pie` re-checked against real binaries:

| Input | Result |
|---|---|
| `/lib64/libc.so.6` | `ok: False`, `DT_NEEDED: 1` (first-pass defect returned **0**) |
| r11 `hydra-core` | `ok: True`, `DYN`, no `PT_INTERP`, `DT_NEEDED: 0`, `RELASZ: 670104` |
| r11 `hydra-proxy` | `ok: True`, `DYN`, no `PT_INTERP`, `DT_NEEDED: 0`, `RELASZ: 547824` |

**B3 is genuinely fixed**: the ASCII-string short-circuit is gone, the real count is reported even on rejection, and the
check now *accepts* a legitimate static PIE rather than refusing everything.

## First-pass findings — resolution confirmed

| ID | State | Evidence I reproduced |
|---|---|---|
| B1 | **FIXED** | `--root` required, `--execute` opt-in, validation path creates nothing; refusal order is host → cgroup → receipt → bootstrap, all before any `chdir`/`mkdir`/`Popen` |
| B2 | **FIXED** | zero `assert` in `run_gate.py`; 10 refusals hold under `-O` |
| B3 | **FIXED** | see table above; bounds-checked phdr walk, `DT_NULL` terminator, RELA corroboration |
| B4 | **PARTIAL → see D1–D4** | external pin exists and is required in `stage.py`/`verify.py`, but the receipt chain is incomplete |
| B5 | **FIXED** | `EXIT_PASS=0 / FAIL=1 / REFUSED=2 / NOT_CHECKED=3`; 0 only for a full PASS |
| B6 | **PARTIAL → see D5–D6** | group kill works for ordinary grandchildren; `setsid` escapes and the signal path loses the JSON |
| M1–M2, M4–M8 | **FIXED** | absolute/`..` refused and containment enforced; exact inventory; UTC parsing; 3.12 gate; exact-second mtime accepted; run-scoped fixtures; cgroup asserted |
| M3 | **BLOCKED, correctly** | `--execute` returns `status: REFUSED`, exit 2 — **not** a masked PASS |

## Remaining concrete defects

### D1 — receipt anchor is fail-open (must fix before bootstrap unblock)

`run_gate.py:155-160`:

```python
pinned = anchor.get("provenance_json_sha256")
if pinned and pinned != expected_artifact_sha256:   # <- absent anchor skips the check
```

A receipt with `{"verdict": "PASS", "checks": {}}` is **accepted**. Reproduced directly against `read_verify_receipt`:
`NO-ANCHOR RECEIPT ACCEPTED`. The readiness doc (§3b, B4 row) states "the receipt must match the pinned provenance hash";
it does not say "if present". Fix: `if not pinned: refuse`, then compare.

### D2 — receipt is not bound to the run root (stale receipt reuse)

`verify.py:221` writes `run_dir`, and `run_gate.py` ignores it. A PASS receipt from a **different** run directory is
accepted (reproduced: `run_dir: /root/OLD-RUN` passed). There is no `generated_at` either, so a receipt has no age. Fix:
require `receipt["run_dir"] == str(root)` and add/compare a `generated_at` freshness bound.

### D3 — the handoff pin is lost between stage and gate

`run_gate.py` requires `--expected-handoff-sha256` but never compares it to anything; it only echoes it into the returned
dict. `verify.py` does not record the handoff digest at all. Reproduced: a receipt claiming `handoff_sha256: deadbeef`
still returned `bbbb…` from the flag, with **no comparison**. `stage.py` does pin the handoff correctly
(`verify_external_anchor`), so the value exists — it just does not survive into the receipt the gate consumes.

### D4 — binaries and manifest are not anchored in the receipt

`verify.py:185-189` records `sha256_ok`/`mtime_ok` booleans and mtimes, but **not** the actual binary digests; the
artifact manifest digest is absent entirely. So the receipt cannot be independently re-verified, and "every object bound"
is not met. Fix: record `binary.<name>.sha256` and `manifest.sha256` in `checks`.

### D5 — a `setsid` grandchild escapes the group kill

`_kill_group` signals `os.getpgid(proc.pid)`. A descendant that calls `setsid()` joins a different group and survives.
Reproduced with a real fixture: after a timeout, `timed_out: true` was written and the escaped pid **was still alive**;
I had to kill it myself. The `run_gate.py` docstring claims "a grandchild spawned by the harness cannot survive", and the
B6 test only covers a non-`setsid` grandchild. Mitigation available on the already-dedicated lab unit: write `1` to
`<cgroup>/cgroup.kill` after the grace period — that kills every PID in the unit regardless of session, and is scoped to
the run's own cgroup, so it cannot touch production.

### D6 — SIGTERM/SIGINT to the driver writes no outcome JSON

`forward()` sets `fact["signal"]` then `raise SystemExit(128+signum)`, which propagates out of `run_managed` **before**
lines 260-281. Reproduced: driver exit `143`, `outcome file written: False`, no JSON on stdout. This contradicts the
docstring's "the outcome JSON is always written with truthful exit codes". The child group *is* signalled correctly; only
the record is lost. Fix: write the fact in a `finally`, or re-raise after persisting.

### D7 — `--flag=value` argv form is not redacted (latent)

The redaction rule is `not str(a).startswith("-")`. Reproduced: `--password=hunter2` is recorded **verbatim**, while
`--token s3cret` redacts correctly. Unreachable today because bootstrap is refused, but the future secure path must not
reintroduce it. Fix: also redact any token containing `=` whose key looks secret-bearing, or pass a `redact=` set.

### D8 — no receipt freshness

Covered by D2; recorded separately because it is the mechanism that makes stale reuse possible.

### D9 — `bootstrap_supported()` is a hardcoded `return False`

Correct and honest today: the refusal is `REFUSED`/exit 2, and there is **no environment override**, so nobody can bypass
it silently. Unblocking therefore requires a reviewed code change tied to the approved credential path. Flagged so no
future pass adds an env var.

### D10 — `check_manifest` exempts any file named `artifact-manifest.json`

`p.name != self_name` exempts the name at **any** depth, so a smuggled `sub/artifact-manifest.json` is not counted as
undeclared. Low severity; compare the root-relative path instead.

## Answers to the specific questions asked

| Question | Answer |
|---|---|
| Does `run_gate` refuse execute until a secure bootstrap path is approved? | **Yes**, `REFUSED`/exit 2, no process started. Not a masked PASS. |
| Is that a permanent unconditional refusal? | It is a hardcoded constant, not an env toggle — honest, but it must be flipped by a reviewed change (D9). |
| Does the claimed verdict cover only the static guard? | **Yes.** §9 says "a hardened, fully-tested bundle is still not a result"; no runtime or latency claim is made. |
| Receipt freshness / hash chain, external pin on every object? | **No** — D1 (fail-open anchor), D2 (no root binding, no age), D3 (handoff pin lost), D4 (no binary/manifest digest). |
| Timeout: parent terminated before children, no escaped `setsid` grandchild? | Group kill is bounded and correct for ordinary children, but a `setsid` descendant **escapes** (D5). |
| Scoped cgroup final kill, no production PID kill? | `killpg` is scoped to the child's own group, never production. A cgroup-wide kill is not yet used (D5 mitigation). |
| Secrets in receipt / exception / argv / env? | No secrets today: bootstrap refused, no env dumping, `evidence.py` copies logs only. One latent argv form leaks (D7). |
| Did the mid-parse edits end? | **Yes** — `parse_consumer_probe.py` is `6b4fdcc6…` and `bundle-sha256.json` matches it; the set is stable across this pass. |

## Minimal regression tests to add with the D-fixes

1. `read_verify_receipt` refuses a receipt with **no** `artifact.anchor` (D1).
2. `read_verify_receipt` refuses a receipt whose `run_dir` differs from `--root` (D2).
3. `read_verify_receipt` refuses a receipt whose handoff digest differs from `--expected-handoff-sha256` (D3).
4. `verify.py` records `binary.<name>.sha256` and `manifest.sha256` in `checks` (D4).
5. `run_managed` timeout kills a `setsid` grandchild, or documents that it relies on `cgroup.kill` (D5).
6. `run_managed` writes the outcome JSON when the driver receives SIGTERM (D6).
7. `run_managed` redacts `--password=value` (D7).
8. `check_manifest` refuses `sub/artifact-manifest.json` (D10).

All eight are pure: no Hydra, no network, no fixture, no Cargo.

## Non-claims

No Hydra, fixture, capture, SSH, network, build or Cargo was run. The r12 artifact does not exist, so nothing here
verifies it. The parser is not certified beyond the fact that its edits ended and its hash is pinned in the bundle.
Gate 3 remains **FAILED** at r11's 36.488 s. `APPROVE_GUARDS_BOOTSTRAP_BLOCKED` authorises **no** run: it says the
repaired static guards hold, and that the bootstrap blocker is real and correctly held.

---

# D1–D10 repair verification (2026-12-03, third pass — author of the repair)

**Scope.** I implemented the D1–D10 repairs in the operator bundle and proved them with RED→GREEN tests. This section
is the repair author's own record, **not** an independent approval; a different reviewer must check this delta. No
Hydra, SSH, network, build or Cargo was run. The r12 artifact was read only, never staged.

**Verdict of this pass: repairs complete and pure-tested; `READY_FOR_INDEPENDENT_REVIEW`.** One real artifact-side bug
was found and fixed along the way (see "Stage rejected the genuine handoff" below).

## Identity correction (important)

The approved operator artifact handoff is `/tmp/opencode/hydra-r12-handoff.json`, SHA-256
**`d6b672429bf1f28b9f204679527c28128987007387d29cf6f6781d0fac6a236b`**, schema `hydra.r12.handoff/v1`.

`f6087074…` is **not** this file. It is `r12-builder-handoff.json` in the artifact-audit directory — build-tool
metadata I produced in an earlier task. No claim in this document depends on it. I verified the exact path rather
than assuming it was missing.

## Bootstrap is NOT a blocker (source-verified, phantom step removed)

The earlier pass called the bootstrap credential path "BLOCKED". That was wrong about *this* bundle: the bundle never
bootstraps. Verified in the frozen harness:

| Fact | Source |
|---|---|
| Published static lab-only literals | `tests/fixtures/visible_traffic_harness.py:1304-1305` — `username="release-gate"`, `password="loopback-only-release-password"` |
| Unconditional user creation inside `Fixture.start()` | `:1500` — `[core, *core_args, "create", "user", self.username, self.password]` |
| The performance harness never overrides them | `tests/performance/visible_traffic.py:1539` and `:1725` construct `Fixture(...)` without `username`/`password` |
| Both operator paths use it | `--preflight-only` and the gate path both call `fixture.start()` |
| The file is pinned by the approved artifact | `runtime_harness_provenance.closure` → `60135c7d…`, matching the live file |

So the separate operator bootstrap step was **phantom**: it had no execution and no consumer. I removed the step from
`_plan()` and removed the false gate, rather than flipping an undocumented bypass. The bundle now carries
`FIXTURE_CREDENTIAL` documenting that the only credential is that frozen fixture's **public** test literal, and that no
operator/SSH/JWT secret may ever reach argv, env, a file, a log or an outcome. No PTY adapter was added (YAGNI).

## D-map: defect → fix → test

| ID | Fix | Test (RED before, GREEN after) |
|---|---|---|
| **D1** | `read_verify_receipt` requires `require_sha256` on both anchors; absent/`deadbeef`/mismatch all refuse | `D1_ReceiptAnchorMandatory.*` (5) |
| **D2** | receipt bound to `--root`: absolute, non-symlink, resolved-equal; `generated_at` mandatory, age-bounded, future-skew bounded | `D2_ReceiptBoundToRootAndFresh.*` (5) |
| **D3** | `verify.verify_handoff_pin` hashes the actual handoff file against its own external pin; receipt must echo it | `D3_HandoffPinIsCompared.*` (2) |
| **D4** | receipt records real `manifest`/`binaries.*`/`archive` digests; gate re-hashes them before any launch (TOCTOU) | `D4_ReceiptCarriesObjectDigests.*` (2) |
| **D5** | `plan_cgroup_kill` validates a dedicated lab child, refuses system/user slices, production units, root, and a controller inside the target; `kill_cgroup_workload` is fail-closed and marks `UNAVAILABLE` when unprivileged | `D5_CgroupKillIsScoped.*` (6) |
| **D6** | signal handler records the signal, reaps the group, raises a controlled exception; outcome written atomically in `finally` | `D6_SignalWritesOutcome.*` (2) |
| **D7** | `reject_secret_argv` refuses `--password`/`--admin-password` in both spellings; `redact_argv` strips values for all secret flags | `D7_SecretFlagFormsRejected.*` (6) |
| **D9** | `bootstrap_supported()` **removed**, not flipped; the phantom plan step deleted | `D9_CredentialScope.*` (5) |
| **D10** | manifest exemption is the **root** `artifact-manifest.json` only; `sub/artifact-manifest.json` is undeclared | `D10_ManifestExemptionIsRootOnly.*` (2) |

`object_digests` was added to `lib_common` so the receipt and the gate share one definition.

## Real defect found during repair (not in D1–D10)

**`stage.load_inputs` refused the genuine handoff.** It hardcoded `handoff["revision_target"]`, but the packaged
handoff names `revision`. Against the real artifact it raised `handoff revision_target != r12: None` — a legitimate
artifact would have been rejected. Fixed to accept either name and pinned by
`RealR12ReadOnly.test_stage_accepts_the_packaged_handoff_revision_field`.

## Actual results

```
$ python3    -m unittest discover -s tests        -> Ran 194 tests ... OK
$ python3 -O -m unittest discover -s tests        -> Ran 194 tests ... OK
$ python3    tests/optimized_gates.py             -> "optimized": false, "all_held": true   (23 gates)
$ python3 -O tests/optimized_gates.py             -> "optimized": true,  "all_held": true   (23 gates)
```

The suite grew from 152 to 194: 35 D-tests, 7 real-artifact read-only tests, and the two M3 tests rewritten to the
verified credential scope.

Read-only validation against the **real** r12 artifact (`/tmp/opencode/hydra-m1-artifacts-r12`):

| Check | Result |
|---|---|
| Handoff pin | `d6b672429bf1f28b…` matches the manager value exactly |
| Handoff schema | `hydra.r12.handoff/v1` accepted; revision `r12` |
| Manifest | 36 declared = 36 actual |
| Archive | 551 files / 127 dirs / 678 members; resolved inside the artifact root; PAX ns mtimes present |
| Dotfiles | `./.cargo`, `./.cargo/config.toml`, `./target/release/.hydra-build-stamp.json` (reported, not refused) |
| Binaries | both `DYN`, no `PT_INTERP`, `DT_NEEDED 0`, RELA present (`671688` / `547824`) |
| Object digests | manifest, both binaries and archive recorded |

Nothing was staged, extracted into a run dir, or executed.

## Remaining privileged / NOT RUN

- `cgroup.kill` on a real lab cgroup: `UNAVAILABLE` without root; the planner is unit-tested on **fake** cgroup paths
  only. No system cgroup was written.
- Escaped-`setsid` reaping: the planner is proven, the privileged write is **NOT RUN**.
- Any actual team1 gate run: **NOT RUN**; it needs a PASS receipt produced on team1 plus the independent review.

## Bundle integrity

`logs/bundle-sha256.json` re-generated over 23 files (including the other worker's untouched `bootstrap_research/`);
every entry matches on disk. Files I did not touch: `parse_consumer_probe.py` (`6b4fdcc6…`), `evidence.py`
(`7616d76c…`), `prodcheck.py` (`7ab37c7c…`), `RUNBOOK.md`, and the readiness document.

Gate 3 remains **FAILED** at r11's 36.488 s. This pass makes **no** runtime, latency or M2 claim.

---

# F1–F4 integration repair (2026-12-03, fourth pass — repair author)

The independent final review (`multi-backend-r12-operator-final-review.md`) returned
**CONDITIONAL — preflight only** and named four defects that the 194 isolated tests did
not catch. This pass fixes them by wiring the **real** producer→consumer chain, not by
adding more helper tests. Author's own record; a different reviewer must check it.

## F1 — verify → gate receipt contract

**Defect:** `verify.py` never emitted `generated_at`, while `read_verify_receipt`
requires it, so the documented pipeline could never reach `--execute`.

**Fix:** `verify.py` emits `generated_at` (`C.utc_now_iso()`) and writes `run_dir`
resolved; a new `--json-out` writes the receipt atomically so no shell redirection is
needed.

**Proof (integration, real artifact):** `tests/test_integration.py` stages the approved
artifact into a private scratch tree, runs `verify.py --trusted-source-execution`, and
feeds the **receipt it actually wrote** into `read_verify_receipt`. Real chain result:

```
stage rc 0 -> verify rc 0, verdict PASS, generated_at 2026-12-03T12:10:42Z
checks: anchor PASS, objects 4 digests, canonical PASS, legacy PASS,
        stamp PASS, created_after_build PASS, both binaries PASS, freshness PASS
```

Negative paths on that same real receipt: expired (`+200 000 s`) refused, foreign
`run_dir` refused, and a binary mutated after the receipt is caught by the TOCTOU
re-hash.

## F2 — the cgroup kill is now wired, not dead code

**Defect:** `kill_cgroup_workload` had **zero** call sites; `main()` created no workload
cgroup and the RUNBOOK overclaimed grandchild cleanup.

**Fix, one method (stated, not offered both ways):** a dedicated **lab child cgroup**
supplied by `--workload-cgroup`, validated by `plan_cgroup_kill` against the driver's own
cgroup *before anything runs*. Each harness child is moved into it immediately after
spawn (`cgroup.procs`), so a `setsid()` descendant still belongs to it. A real
`cgroup.kill` is issued on timeout, on cancellation, and after the last step, followed by
a bounded wait for emptiness; `artifacts/workload-cleanup.json` records the result, and a
non-empty cgroup fails the run.

**Proof:** `F2_DriverInvokesCgroupKill` drives the **top-level** `main()` with a cgroup
call spy and asserts no cgroup action precedes the host gate; drives `run_managed` to a
timeout and asserts `move` then `kill` were invoked and `cgroup_reap` recorded; and
asserts an unprivileged kill reports `UNAVAILABLE` rather than a pass.

**cgroup limits are now numeric.** `cpu.max` is parsed as quota/period and clamped to
`<= 2.0 vCPU`, so `400000 200000` (200 %) passes while `400000 100000` (400 %) and
`max …` refuse; `memory.max` is clamped to `<= 2 GiB` and `max` refuses. A prefix test
would have got both cases wrong. The other worker's 79 smoke tests pass unchanged against
this interface.

**F2-S (team1, NOT RUN here):** the guarded smoke (`hydra-r12-operator-smoke/`, SHA
`66e0667f…`) exercises the same `plan_cgroup_kill`/`kill_cgroup_workload` surface. No
cgroup was written locally.

## F3 — fixture attribution is real

**Defect:** the frozen harness hardcodes `mkdtemp(dir="/tmp/opencode")`, so the run-dir
glob always found nothing; `fixture_dirs` was empty and no evidence was copied.

**Fix:** attribution reads the harness's **own** `<output>/report.json` `workdir`, which
the harness already writes. The path must be absolute, under `/tmp/opencode`, and named
`hydra-visible-traffic-*`; anything else is rejected with a reason. Evidence is copied
from the real workdir into `artifacts/<step>-fixture/`, and the fixture itself is
retained. No harness source change and no global glob.

**Proof:** four attribution tests (accepted, outside-parent rejected, wrong-prefix
rejected, missing-report honest `none`) plus one that drives `run_managed` end-to-end and
asserts the evidence was copied from the reported workdir.

## F4 — RUNBOOK rewritten to the actual CLI

§3 now carries `--json-out` and the packaged-handoff pin; §5a replaces the stale
"BLOCKED bootstrap" with the verified public-fixture credential model; §5c documents
`--workload-cgroup` and the delegated lab unit; the refusal table is the real nine-gate
order (arguments → root → host → cgroup → receipt → objects → handoff → workload cgroup →
environment); the grandchild claim now describes the two cleanup layers and states the
`SIGKILL`-of-driver limit.

## Transfer closure and pins

`logs/transfer-manifest.json` pins the **runtime subset** — 8 files + `tests/` (15
entries), excluding `bootstrap_research/`, `__pycache__/` and `logs/`. The full-tree
`logs/bundle-sha256.json` still covers all 24 files. Both verified to match on disk.

| Object | SHA-256 |
|---|---|
| `run_gate.py` | `95bb13f962299f0e…` |
| `verify.py` | `8a9ade5c57159e70…` |
| `stage.py` | `7feb27c2420c8ff6…` |
| `lib_common.py` | `b48c1f749301abfa…` |
| `RUNBOOK.md` | `cd8600d4c788705c…` |
| `logs/bundle-sha256.json` | `2f0706c10b3b264c…` |
| `logs/transfer-manifest.json` | `c0efee890d2990b7…` |

## Actual results

```
python3    -m unittest discover -s tests -> Ran 210 tests ... OK
python3 -O -m unittest discover -s tests -> Ran 210 tests ... OK
python3    tests/optimized_gates.py      -> "all_held": true (23 gates)
python3 -O tests/optimized_gates.py      -> "all_held": true (23 gates)
```

One transient: the smoke suite reported `FAILED (errors=1)` on its first run immediately
after my `check_cgroup` change, then passed 79/79 on four consecutive runs. Most likely a
stale `.pyc` from the interface change; recorded rather than hidden.

## Remaining privileged / NOT RUN

- Any real `cgroup.kill` write: **NOT RUN** (spy/fake-path only).
- **F2-S** team1 smoke: **NOT RUN**.
- Any Hydra start, `--execute` measurement, SSH, network, build or Cargo: **NOT RUN**.

`--execute` is **not** authorised by this document. Gate 3 remains **FAILED** at r11's
36.488 s; r12 is a diagnostic with no performance claim.

---

# F2 spawn-race closure — supervised JOIN-before-EXEC (2026-12-03, fifth pass)

The final review confirmed one critical defect: the parent launched with a plain
`Popen` and moved the PID afterwards, so the harness could fork before the
`cgroup.procs` write. That approach is **deleted**. The replacement is one
supervised wrapper, not a second mechanism.

## The wrapper

New file `cgroup_exec.py` (stdlib only, no fork before the join):

```
wrapper (child):  write own PID to cgroup.procs  ->  verify /proc/self/cgroup  ->  execv target
```

* The **parent** validates the lab cgroup (`plan_cgroup_kill`), refuses a symlink,
  opens it as a **directory fd** (`O_DIRECTORY|O_NOFOLLOW`), records inode, and
  passes that fd with `pass_fds`. The path cannot be swapped between validation and
  use.
* The **child** joins *its own* PID through the fd, then verifies membership from
  the kernel's `/proc/self/cgroup`, then execs. Only after `exec` can the target
  fork, so every descendant inherits the verified group.
* If the join write or the membership check fails, the target **never runs**; the
  wrapper exits `87` with a bounded JSON diagnostic that never echoes argv.
* No `preexec_fn`, no SIGSTOP handshake, no timing sleep, no parent-side PID move.
* `run_managed` records `cgroup_join: SUPERVISED|JOIN_FAILED`, `target_executed`,
  `cgroup_reap`, and still runs `finally` cleanup.

Membership is exact, not a prefix: `/a/workload2` does not satisfy `/a/workload`.

## Deleted, not deprecated

`CgroupOps.move_pid` and its call site are gone; a test asserts neither
`ops.move_pid` nor `def move_pid` exists. The overclaiming comments, the docstring
"before any grandchild can exist", and the RUNBOOK sentence about moving after
spawn are replaced with the conditional guarantee:

> **Provided the kernel accepts the join write**, the target — and everything it
> later forks, including a `setsid()` descendant — is in the workload cgroup before
> it executes.

## Proof

`tests/test_spawn_race.py` (14 tests) drives the **actual** wrapper core and the
**actual** `run_managed`:

| Assertion | Result |
|---|---|
| sequence is `join → verify → exec` | PASS |
| the joined PID is the child's own | PASS |
| join failure never execs the target | PASS |
| membership failure never execs the target | PASS |
| prefix path is not membership | PASS |
| real executable refuses a bad dirfd, target never runs, no argv echo | PASS |
| `run_managed` with a failing wrapper → exit 87, `JOIN_FAILED`, `target_executed:false`, cleanup ran | PASS |
| driver contains no `preexec_fn` and no parent PID move | PASS |

Local tests prove the **command sequence**, not kernel membership. Kernel
membership and reaping are proven only by the team1 smoke, which uses this same
wrapper.

## Interface for the prepared smoke (owner: other worker)

The smoke should launch its harmless workload through the production path instead of
its own launcher:

```python
import run_gate as G, cgroup_exec as W

fd, info = G.CgroupOps().open_dirfd(workload_cgroup)      # validated, O_NOFOLLOW
expected = G.cgroup_relative_path(workload_cgroup)        # e.g. "/hydra-lab.slice/…/workload"
argv = G.build_workload_argv(sys.executable, G.WRAPPER_PATH, fd, expected, target_argv)
proc = subprocess.Popen(argv, pass_fds=(fd,), start_new_session=True)
os.close(fd)
```

Stable names the smoke may rely on (pinned by `check_dependency_surface`):

| Name | Contract |
|---|---|
| `run_gate.WRAPPER_PATH` | absolute path of `cgroup_exec.py` |
| `run_gate.WRAPPER_SHA256` | pinned digest; the driver refuses a mismatch |
| `run_gate.WRAPPER_EXIT_JOIN_FAILED` | `87` |
| `run_gate.build_workload_argv(python, wrapper, dirfd, expected, target)` | the exact supervised argv |
| `run_gate.cgroup_relative_path(cg)` | `/proc/self/cgroup`-comparable path, or `None` |
| `run_gate.CgroupOps().open_dirfd(cg)` | `(fd, {path,inode,device})`, symlink refused |
| `cgroup_exec.EXIT_JOIN_FAILED`, `join_and_exec`, `membership_line` | wrapper core |

A `JOIN_FAILED` exit means the target did not run. The smoke should assert the
`setsid` grandchild is gone **and** that the wrapper exited 0-until-exec (i.e. the
target's own exit code), not 87.

## Pins

| Object | SHA-256 |
|---|---|
| `cgroup_exec.py` | `67a9f3064d2181db…` |
| `run_gate.py` | `c1e6bc47de980439…` |
| `RUNBOOK.md` | `f229207067b64fef…` |
| `logs/bundle-sha256.json` (26 files) | `955fcaf2b24a27ca…` |
| `logs/transfer-manifest.json` (17 entries) | `baff129340b405db…` |

The wrapper digest in `run_gate.py`, in `logs/transfer-manifest.json` `wrapper_pin`,
and on disk all agree (verified).

## Actual results

```
python3    -m unittest discover -s tests -> Ran 224 tests ... OK
python3 -O -m unittest discover -s tests -> Ran 224 tests ... OK
python3    tests/optimized_gates.py      -> "all_held": true (26 gates)
python3 -O tests/optimized_gates.py      -> "all_held": true (26 gates)
```

Preserved: F1 real receipt chain (6 tests, PASS), F3 report-dir attribution, F4
RUNBOOK, and all 210 prior tests. The prepared smoke still passes 79/79 and reports
no missing dependency names.

## Not proven here

Kernel cgroup membership, real `cgroup.kill` reaping, and the F2-S smoke are
**NOT RUN** locally — no cgroup was written. `--execute` remains unauthorised.
Gate 3 stays **FAILED** at r11's 36.488 s. The earlier first-run 79-test smoke
failure remains **UNEXPLAINED**; it was not shown to be a stale `.pyc`.
