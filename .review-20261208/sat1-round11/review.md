# SAT-1 fix round 11 review — REQUEST_CHANGES

Persisted by the parent architect on 2026-12-09 from the reviewer's returned content (session had no
write tool and denied shell). Content verbatim below.

**Task:** SAT-1 fix round 11 — run-2 blocker D5 (Core readiness, bootstrap lock, failure attribution,
postflight semantics)
**Reviewed revision:** repo `HEAD` `11cb3d64fa8eade6c948bd65c7c8fa823bee491a`, working tree as it
stands in `tests/operator/guard-resilience/` (read directly, cross-checked against
`.review-20261208/sat1-round11/prepost.diff`). Harness approval only — no runtime, saturation, loss
or release approval.

**Verdict: REQUEST_CHANGES** — one blocking finding (B1).

## Blocking finding

### B1 — `artifacts_unchanged_after` is written as result `NOT`, not `NOT RUN`, on exactly the abort path this round fixes

**Location:** `tests/operator/guard-resilience/driver.sh:606` (verdict produced at `:604-605`,
`NOT RUN` branch of the helper at `saturation_lib.sh:232-238`)

```sh
604:  verdict="$(sat_artifacts_verdict "$artifacts_changed" "$identity" "$identity_present" \
605:    "$identity_ok" "${SAT_CASE_REACHED_FINALIZE:-0}" "${SAT_ABORT_STAGE:-}")"
606:  record postflight "artifacts_unchanged_after" "${verdict%% *}" "${verdict#* *}"
```

`sat_artifacts_verdict` returns a **space-separated** string whose first token is now two words for
the new verdict: `NOT RUN case aborted before finalize (stage: bootstrap_user); executed identity was
never written`. `${verdict%% *}` strips at the **first** space, so the row emitted into `status.tsv`
is:

```
postflight<TAB>artifacts_unchanged_after<TAB>NOT<TAB>RUN case aborted before finalize (stage: bootstrap_user); executed identity was never written
```

**Triggering conditions (the run-2 scenario verbatim):** any case that aborts before
`SAT_CASE_REACHED_FINALIZE=1` with no `executed-identity.json` — i.e. abort at `core_start`
(`driver.sh:367-371`) or at `bootstrap_user` (`driver.sh:375-378`), which is precisely what run 2
did.

**Observed/reasoned failure and impact:**
- The result column contains `NOT`, an unknown value to every consumer. `read_status`
  (`verify_saturation.py:2233`) passes it through; `_acceptance_impl` (`:2776-2779`) only recognises
  `PASS` / `NOT RUN` / `SKIP`, so acceptance reports `gate artifacts_unchanged_after is NOT` as a
  hard problem and leaves `inconclusive=False` — an aborted run is classified as an unexplained
  failure instead of NOT RUN/inconclusive.
- `record` (`guard-team1/lib.sh:1112-1117`) prints nothing for an unknown result, so the gate
  silently disappears from the operator console.
- `result_count "NOT RUN"` (`lib.sh:1128`) and therefore `final_exit_code` (`:1132-1143`) do not see
  the row. Today a false-green (exit 0) is not reachable because an aborted case also fills the 21
  saturation rows as NOT RUN, but the row is invisible to the exit-code logic, which is the wrong
  property for the one gate that decides "did this run actually commit to running".
- The requirement being verified — "a case that aborted before finalize reports NOT RUN with the
  stage named" — is **not met in the emitted artifact**. The same false claim appears in
  `fix-report.md` §5, `fix-review-package.md` §4 and `README.md` §0e.

**Why the test suite did not catch it:** `test_shell.sh:472-477` asserts the helper's return string;
`test_producer_integration.sh:821` re-implements the split and then **re-joins** it (`printf
'ABORTED=%s %s %s\n' … "${verdict%% *}" "${verdict#* *}"`), so the assertion passes while the
production `record` call is broken. No test exercises `sat_postflight`'s `record` line, and no test
asserts a `status.tsv` row for this gate.

**Minimal fix (two parts):**
1. `driver.sh:606` — split on the two-word prefix explicitly:
```sh
case "$verdict" in
  "NOT RUN "*) record postflight "artifacts_unchanged_after" "NOT RUN" "${verdict#NOT RUN }" ;;
  *)           record postflight "artifacts_unchanged_after" "${verdict%% *}" "${verdict#* *}" ;;
esac
```
2. Add one assertion that inspects the **emitted row** (run the postflight artifact block in a child
   with `RESULTS_FILE` pointed at a temp file and require `^postflight\tartifacts_unchanged_after\tNOT RUN\t`),
   and change `test_producer_integration.sh:821` to assert the row rather than a re-joined string.
   Raise `MIN_CHECKS` accordingly.

## Verification results for the five assigned checks

**1. Readiness signal — correct in substance.**
- `app.rs:247` `TcpListener::bind(listen)` precedes `app.rs:304` `tracing::info!(%listen, "core management API ready")`, which follows `Database::open` migrations (`:166`), every module open (`:180-246`), `seed_snapshot` (`:235`) and the task spawns (`:251-303`). The old `ss`-only check was genuinely premature. Confirmed.
- No earlier line can match: `grep -F "core management API ready"` hits **only** `app.rs:304` in the whole tree (no other crate logs that text); the log is opened with `>` truncation into a freshly created lab (`sat_prepare_lab_root` refuses an existing lab root), so no stale-log false-ready.
- The line is emitted: `main.rs:3-9` installs a JSON subscriber to **stderr** with `EnvFilter` defaulting to `info`, and `lifecycle_start_core` redirects both streams to `logs/core.log`. Run-2 evidence confirms it (`docs/team1-guard-sat1-run-2.md:64`).
- Bounded (20 s at 0.1 s), fails fast on a vanished `/proc/$CORE_PID` (`saturation_lib.sh:909-920`), and the child-identity (`lifecycle_wait_own_child`) and lab-uid checks are untouched (`lifecycle_lib.sh:696-709`).
- Judgement: acceptable and correctly fail-closed. Two residual notes (non-blocking, see observations): it is coupled to `RUST_LOG`, and a token-free **stronger** signal does exist (an unauthenticated GET to `/api/v1/system/{proxy,guard}` expecting 401 proves the axum server is actually serving at `:353`); the "no unauthenticated readiness endpoint" argument is therefore true but slightly overstated.

**2. Retry bounds — correct.**
5 attempts (`sat_bootstrap_attempts`), retry only when the *whole* attempt log classifies `busy` on
`database is locked` / `database table is locked` / `SQLITE_BUSY` / `Error code 5`, break on any
non-busy error, break at the bound (`attempt < attempts`), so no unbounded loop. Actual sleeping is
1+2+4+8 = **15 s** (attempt 5 breaks before sleeping), so the "≤31 s" claim is a conservative
over-bound, not an under-bound. Same reviewed CLI (`bootstrap_user.py`), no direct SQL, no
pre-created user; `db/mod.rs:34-35` still 3 s `busy_timeout` + WAL (product untouched by this diff).
Password cleared on failure (`unset` + `=""`); per-attempt logs kept as `bootstrap-user.log` /
`bootstrap-user-attempt-N.log`, and no secret can reach them (password on stdin, echo cleared
parent+child in `bootstrap_user.py:29-33,75-85`, only the last line is printed).

**3. Attribution — correct.**
`core_start` and `bootstrap_user` are separate diagnostics; `sat_core_start_failure_reason`
distinguishes "did not start" (`/proc` absent) from "running but never logged startup-complete";
`sat_start_attribution` returns `bootstrap_user` only when `CORE_RUNNING=1`, and `CORE_RUNNING=1` is
set only after the readiness wait succeeds, so the "lab admin user was not created … (Core is
running)" message can never be produced under `core_start`. `SAT_ABORT_STAGE` is threaded into the
NOT RUN reason of every non-preflight phase (`driver.sh:627-632`). Only cosmetic imprecision: "…never
logged startup-complete **on the lab port**" — the marker is not port-related.

**4. Postflight semantics — helper correct, wiring broken (B1).**
`SAT_CASE_REACHED_FINALIZE` is assigned `0` unconditionally at library source
(`saturation_lib.sh:68`), so it cannot be spoofed from the environment; it is set to `1` only at the
end of the case body (`driver.sh:423`), i.e. after `executed-identity.json` is written (`:380`); the
driver runs exactly one case per process, so no carry-over from a previous case.
Completed-run-strict (FAIL) is preserved. The distinguishing flag is right — but the value it
produces is mis-recorded (B1).

**5. No regression to approved behaviour — confirmed.**
Diff scope is only `driver.sh`, `saturation_lib.sh`, `README.md`, `test_shell.sh`,
`test_producer_integration.sh`; `verify_saturation.py`, `saturate.py`, `kernel_counters.py`,
`resource_lib.sh`, `evidence/host-snapshot.sh` and the Python suites are outside the diff.
Spot-verified in the tree: `complete_window`-only bound gate (`verify_saturation.py:2053-2063`,
`SAT_SPOOL_BOUND` 17 MiB), strict `http://127.0.0.1:$API_PORT` + owned port, staged-probe rehash
before each execution (`saturation_lib.sh:1174-1179`), preflight buffering before lab creation,
probe approval/hash gating, durable pins `9178105a/1767072`, `fd217881/4226`, `e73ff881/15725`,
`1142a1f4`, `813db99a`, `c23a72a2` and superseded `f8169a`/`ed9a` refusals all present and
unchanged; thresholds and the 65 s/0.25 s sampler window untouched, so the +158 B (8,388,766 vs
8,388,608) spool observation stays an observation.

**6. Would a rerun reach the saturation gates? — Yes in principle; no deterministic blocker found,
one probabilistic risk and one certainty.**
- No deterministic blocker: the bootstrap CLI prompt path is proven on a VM
  (`docs/team2-guard-collector-run1.md:47-49`, "bootstrap printed a user id" with `core management API
  ready` present); `Crypto::load` creates the 0600 key if absent, so the key is not a blocker;
  `Database::open`'s migration transaction is short once the lock is won; the post-Core drain
  (`lifecycle_wait_ack … 120`) is ~121 coalesced commits for 14,546 events (`ConsumerConfig::default`:
  `max_batch_events 128`, coalescing), well inside the bound; `sat_executed_identity`, `spool_epoch`
  and T2 all had their inputs available in run 2.
- Probabilistic risk, acknowledged by the author: the lock is contended, not eliminated. 5 attempts ×
  3 s `busy_timeout` + 15 s of sleeps is a mitigation whose success is unproven; a lock hold beyond
  ~30 s still aborts (honestly, at `bootstrap_user`).
- Certainty: `host_attestation_operator` stays NOT RUN, so even a fully evaluated run exits **3**,
  not 0, until the external operator attestation exists. All 32 required rows (5 preflight / 21
  saturation / 6 postflight) become evaluable, but no PASS is predictable from here.

## Non-blocking observations

- **O1 — `RUST_LOG` coupling.** The readiness signal depends on `info`-level logging. `main.rs:7`
  falls back to `info` when `RUST_LOG` is unset, and the documented invocation does not set it, but
  an inherited `RUST_LOG=warn` in the operator shell would make *every* run abort at `core_start`.
  Cheap hardening: export an explicit level for Core in the start helper, or use the 401-probe signal
  above.
- **O2 — docs restate the B1 claim.** `README.md` §0e, `fix-report.md` §5 and
  `fix-review-package.md` §4 all say the status row reads `NOT RUN`; after fixing the code, keep the
  docs, otherwise correct them.
- **O3 — review package is incomplete.** `fix-review-package.md` §"Package contents" lists `diffs/
  pre/ post/ full-source/ mutation/run-mutations.sh`; only `logs/`, `prepost.diff` and the two `.md`
  files exist, so the advertised reproduce command (`bash mutation/run-mutations.sh …`) cannot be run
  from the package and the 10/10 mutation claims are not independently checkable here.
  `prepost.diff` was sufficient for this review.
- **O4 —** `sat_bootstrap_backoff_seconds` is tested by summing all five values (31 s) while the loop
  sleeps 15 s; harmless, but the test's number does not describe the loop.

## What the reviewer could not verify

- Anything runtime: the actual lock-contention distribution on the VM, whether 5 attempts suffice,
  the real drain/ACK timing, the marker's presence under the operator's exact environment, and all
  saturation/loss/resource behaviour. No build, VM, SSH, network, socket, BPF, netns or mount
  operation was performed, and none is claimed.
- Byte-level equality of the "unchanged" files (no shell available to hash); relied on the diff scope
  plus in-tree constant inspection.
- The mutation script itself (absent from the package).
- The rendered `status.tsv` / acceptance output of a real run; B1 is established by reading the shell
  expansion and `verify_saturation.py`, not by executing them.

**Return: REQUEST_CHANGES** — one blocking finding (B1), minimal fix above. Re-review should be
limited to `driver.sh:604-606`, its test, and the affected docs.
