# Multi-backend foundation — independent review (documentation amendment + team1 runner)

**Status:** review only. No edit, build, test, runtime, network, SSH, commit, push or subagent was used
to produce it. Every statement below is a static reading of the working tree, `git diff`, and greps
against the real checked-out architecture.
**Date:** 2026-12-01
**Reviewer:** independent read-only subagent pass
**Scope reviewed (uncommitted set only):**
`AGENTS.md`, `SPEC.md`, `REPOSITORY_STRUCTURE.md`, `IMPLEMENTATION_PLAN.md`, `DECISIONS.md`,
`docs/adr/ADR-041-multi-backend-network-plane.md`, `docs/multi-backend-progress.md`,
`docs/multi-backend-team1-preflight.md`, `scripts/multi-backend-team1-run.sh`.
**Reference input:** `docs/HYDRA_MULTI_BACKEND_SPEC.md` (approved design) and the real repository.
**Out of scope:** product code (`crates/hydra-domain/*`, `tests/e2e/browser_streams_workspace.py`),
`docs/multi-backend-baseline.md` content, and every unrelated change in the tree.

---

## 1. Summary

**Intent in one sentence:** amend the normative Hydra documents so that an optional, Aya-first eBPF
`hydra-guard` data plane and an independent diagnostic mirroring subsystem are permitted without
weakening the existing Core+Proxy product, and add a scoped, safety-gated runner for exercising the
existing e2e harnesses on the authorized team1 VM.

**Overall assessment:** the documentary amendment is unusually disciplined — the strict-response
gate, the "NOT RUN is never PASS" evidence rule, the baseline red-state acknowledgement and the
generated-protobuf reconciliation are consistent across all six documents, and the facts I could
check against the real tree are accurate. The problems are concentrated in two places:
(1) the runner script's path and cleanup handling, which do not meet its own safety claims, and
(2) a handful of normative statements that either contradict each other or quietly drop an existing
safeguard.

Verdict: **Request changes** — 11 must-fix items, 7 major, 13 minor/optional.

**Review status — this verdict is historical.** The "Request changes" verdict above describes the
revision reviewed in the first pass and is **superseded** by the rechecks:

- **Current:** normative documents = **approve, no blockers** (§9). Runner + preflight = **safety scope
  approved, no blockers** (§10: R1–R4 verified fixed, two mutation checks confirm the tests are
  sensitive). Neither approval is runtime, capture, e2e or performance evidence — the 128-flow/load gate
  and the baseline blockers remain **NOT RUN / open**.

---

## 2. Must-fix (safety, correctness, or a weakened safeguard)

### MF1 — Checkout guard is bypassable with a relative `--lab`; no `REPO_ROOT` containment check
`scripts/multi-backend-team1-run.sh:57-59`

```bash
case "$(cd "$LAB" 2>/dev/null && pwd -P || printf '%s' "$LAB")" in
  *vscodeprojects*|*ad-hydra*) die "lab directory is inside a developer checkout: $LAB" ;;
esac
```

`cd "$LAB"` fails when the lab does not exist yet, so the raw argument string is pattern-matched
instead of a resolved path. `--lab lab` run from the repository root resolves to `<repo>/lab`, matches
neither pattern, and the script then creates it with `mkdir -p` at line 104 — i.e. it runs inside a
developer checkout, which is exactly what the header comment (line 56) says it refuses.

The pattern is also over-broad in the other direction: a legitimate remote lab named
`/root/ad-hydra-lab` is rejected.

**Fix:** resolve the target independently of existence, then compare against the repository root:

```bash
resolved_lab=$(realpath -m -- "$LAB")
case "$resolved_lab" in
  "$REPO_ROOT"|"$REPO_ROOT"/*) die "lab directory is inside the checkout: $resolved_lab" ;;
esac
```

and keep the substring patterns only as a secondary heuristic.

### MF2 — A pre-existing `--lab` is overwritten destructively (violates "preserve user work")
`scripts/multi-backend-team1-run.sh:103-116`

There is no ownership marker and no refusal on a non-empty lab. Given an existing directory:

- `ln -sfn "$BIN_DIR/$b" "$LAB/target/$PROFILE/$b"` (line 107) **unlinks an existing regular file**
  and replaces it with a symlink — pointing `--lab` at a directory that already holds real
  `hydra-core`/`hydra-proxy` binaries (for example the staging directory named in the preflight §3.1)
  destroys them.
- `cp -f` (line 110) overwrites same-named harness files, `: > "$summary"` (line 115) truncates
  `artifacts/summary.tsv`, and `>"$log"` (line 129) truncates `logs/<suite>.log`.
- `chmod 700 "$LAB"` (line 105) silently changes the mode of a directory the script does not own.

The task requirement "cleanup only owned processes/files" is the inverse case, and it is equally
unmet: nothing proves the lab is Hydra-owned.

**Fix:** require `$LAB` to be absent or empty, or to contain a marker written by this script
(`.hydra-mb-lab` with the script name/date); refuse otherwise with exit 2. Create with
`mkdir -m 700` and never `chmod` an existing directory.

### MF3 — Relative `--bin-dir` produces broken symlinks
`scripts/multi-backend-team1-run.sh:70-72, 107`

`[ -x "$BIN_DIR/$b" ]` resolves against the caller's CWD, but `ln -sfn "$BIN_DIR/$b"` writes the
literal string into `$LAB/target/$PROFILE/`, where it resolves against the link's directory. With
`--bin-dir ./bin` the precondition passes and every suite then fails on a missing binary — a confusing
diagnostic for a runner whose purpose is evidence collection.

**Fix:** `BIN_DIR=$(realpath -- "$BIN_DIR")` (and the same for `LAB`) before use, or create links with
`ln -sfn "$(realpath -- "$BIN_DIR/$b")"`.

### MF4 — The script's own safety claim about `ip` is false
`scripts/multi-backend-team1-run.sh:11` vs `:62-67`; repeated in
`docs/multi-backend-team1-preflight.md:198`

Line 11: "Never runs sudo, systemctl, iptables, nft, **ip**, tc or a package manager."
Line 62: `ip -o -4 addr show 2>/dev/null | grep -qw "$TEAM1_ADDR"`.

The preflight repeats it: "No `sudo`, `systemctl`, `iptables`, `nft`, `ip`, `tc` or package manager is
ever run." An operator or reviewer who trusts that sentence will mis-state what the runner does on a
production host.

**Fix:** "runs no mutating network tooling; the only `ip` invocation is the read-only
`ip -o -4 addr show` used by the team1 identity gate."

### MF5 — "Team1 only" is self-asserted and trivially overridable
`scripts/multi-backend-team1-run.sh:26, 51-67`

The only hard gate is `HYDRA_MB_TEAM1_CONFIRM=yes` plus "this host owns the configured address". The
address itself is env-overridable (`HYDRA_MB_TEAM1_ADDR`), so `HYDRA_MB_TEAM1_ADDR=127.0.0.1
HYDRA_MB_TEAM1_CONFIRM=yes` passes on any machine — including a developer checkout that MF1 did not
catch. The requirement "must reject local execution, team1 only" is therefore enforced by operator
attestation only, while the script presents it as a hard refusal ("refusing to treat this as team1").

**Fix:** remove the address override (or require an explicit second flag such as
`--i-am-not-on-team1` that also disables the "team1" wording and records the deviation), and state in
the header that the identity check is an attestation, not a remote attestation.

### MF6 — A transient environment restriction was written into the permanent normative rules
`AGENTS.md:35`, `SPEC.md:162`, `IMPLEMENTATION_PLAN.md:38`

"…do not run Hydra, capture fixtures or e2e fixtures locally; runtime verification is authorized only
on the team1 VM…" now lives in `AGENTS.md` (persistent agent instructions) and in `SPEC.md` (product
truth). It contradicts the same files' standing obligations: `AGENTS.md:13` ("For every PR/phase
verify … per-crate tests …") and `AGENTS.md:40` ("run appropriate tests and linters, fix failures").
Any later agent reading `AGENTS.md` first will conclude that ordinary development verification is
forbidden.

**Fix:** keep the durable rule ("privileged/isolated network tests are a separate job; report NOT RUN,
never PASS") in `AGENTS.md`/`SPEC.md`, and move the date-stamped environment restriction into
`IMPLEMENTATION_PLAN.md` M0/`docs/multi-backend-progress.md` §1, where it is already correctly scoped.

### MF7 — "Sandboxed" was dropped from the exploit-worker default
`AGENTS.md:17`

Before: "Two permanent processes only (`hydra-proxy`, `hydra-core`); exploit workers are transient
**sandboxed** children."
After: "Exploit workers and request checkers are bounded transient or pooled children, not permanent
processes."

The sandbox requirement — the primary containment control for hostile exploit uploads, and still
stated in `SPEC.md:13` ("Spawn bounded, transient, sandboxed exploit subprocesses") and in
`DECISIONS.md` (2026-10-17 entry: host mode is operator-selected, the sandbox stays the default) —
disappears from the file agents read first. This looks accidental rather than intended.

**Fix:** "Exploit workers are bounded transient sandboxed children unless the operator explicitly
selected host mode (2026-10-17 amendment); request checkers are bounded transient or pooled children.
Neither is a permanent process."

### MF8 — `AGENTS.md` mixed-installation rule is weaker than `SPEC.md`/ADR-041
`AGENTS.md:8` and `AGENTS.md:28` vs `SPEC.md:152` and ADR-041 §1.3

`AGENTS.md` requires only "explicit non-overlapping enforcement ownership per service". `SPEC.md:152`
and ADR-041 §1.3 additionally require, for observation-only Guard coexisting with Proxy enforcement,
that "duplicate capture/mirror observations are deduplicated or labelled by source". Under the
`AGENTS.md` wording, Guard OBSERVE on a Proxy-enforced service is compliant with no dedup obligation,
which is exactly the duplicate-capture condition the design spec §7.3 and §8.1 care about.

**Fix:** add the dedup/label condition to both `AGENTS.md` bullets, or state explicitly that the
observation-only coexistence case is governed by SPEC §15.

### MF9 — The ledger's "files changed" claim is false for the working tree
`docs/multi-backend-progress.md:22` and `:206-216`

Line 22: "Only the documents listed in §7 changed." §7 does not list
`docs/multi-backend-team1-preflight.md` or `scripts/multi-backend-team1-run.sh`, both new and part of
the same uncommitted set. §1.4's preserve-list is also incomplete relative to the current tree (it
omits `crates/hydra-domain/src/backend.rs`, `crates/hydra-domain/tests/`,
`docs/multi-backend-baseline.md`, `docs/multi-backend-progress.md`, `docs/adr/`, and the two new
files).

**Fix:** add both files to §7, and either extend §1.4 or scope it to "the untracked paths observed at
the time of the M0 pass".

### MF10 — Dependency diagram and dependency table disagree for `hydra-guard`/`hydra-compression`
`REPOSITORY_STRUCTURE.md:224` vs `REPOSITORY_STRUCTURE.md:247`

Line 224: `hydra-compression ──> hydra-core, hydra-proxy, hydra-guard`.
Line 247: `| hydra-guard | domain, wire, filter-engine, ebpf-common, plus shared
checker/capture/stream/history/mirror crates | …` — compression is absent.

The table is the one the architecture checker enforces; the diagram is what reviewers read. An
implementer who adds `hydra-compression` to Guard on the diagram's authority will fail
`scripts/check-architecture.py` (which asserts `name in allowed[name]`).

**Fix:** add `hydra-compression` to the `hydra-guard` row, or remove it from the diagram.

### MF11 — The normative workspace-member snippet does not match the real workspace or the checker
`REPOSITORY_STRUCTURE.md:370-388`

The snippet lists `crates/hydra-testkit` (line 386) and omits `crates/hydra-rewrite`. Reality:
`Cargo.toml:3` has `hydra-rewrite` and no `hydra-testkit`; `scripts/check-architecture.py:8-18`
rejects any package not in its `allowed` dict, and `hydra-testkit` is not in it. Because
`REPOSITORY_STRUCTURE.md` is the Phase-0 acceptance artifact (`§11`), this snippet is read as the
target, and it currently tells an implementer to add a member the checker will reject while omitting a
member that exists.

This is pre-existing drift, but this amendment edited exactly this block (adding the commented Guard
members) and left the inconsistency in place.

**Fix:** align the snippet with `Cargo.toml`, and either add `hydra-testkit` to the checker's allowed
set or mark the line as a future member.

---

## 3. Major (scope, guarantee or evidence defects — fix before implementation reaches the milestone)

### MJ1 — Mirroring has no stated owner for the Proxy-backed default
`SPEC.md:159`, ADR-041 §5, `REPOSITORY_STRUCTURE.md:339-341`, `IMPLEMENTATION_PLAN.md` M5

The design input (`docs/HYDRA_MULTI_BACKEND_SPEC.md` §7.3) says mirroring "consumes bounded copies
from existing Proxy history/capture **or** Guard capture". The normative docs give `hydra-mirror` to
both planes, but the only runtime path added is `/var/lib/hydra/guard/mirror/`; no document says which
process owns the mirror queue, worker and bounded local archive when the active data plane is Proxy —
the default installation. M5's acceptance test ("a local echo service") does not name the backend.

Consequence if unresolved: M5 is implemented in Core (which would put a packet-rate consumer in the
control plane, contradicting `SPEC.md:100` and ADR-041:30 ("the packet path must never depend
synchronously on Core, SQLite, gRPC or the UI")) or is silently unsupported on the default install.

**Fix:** state per-backend mirror ownership (Proxy-side emitter + bounded sink for proxy-backed
services; Guard-side for guard-backed), add the corresponding runtime path, and name the backend under
test in M5.

### MJ2 — Operator-visible fail policy was dropped from the normative statement
Design spec §11 requires: "Default observation is non-disruptive; for enforcement the operator must
see the selected fail-open/fail-closed behavior and its consequence." `SPEC.md:154` keeps only
"declare … an unavailable policy"; ADR-041 §2.4 keeps only "never silently downgraded". Neither
requires the *consequence* to be visible in UI/API, and no M-milestone acceptance checks it.

**Fix:** add the visibility requirement to SPEC §15 and to the M1/M4 acceptance lines.

### MJ3 — The capability matrix is not carried into the normative docs
`SPEC.md:59` (filters amendment) and `SPEC.md:155` require per-tuple capability validation, but the
matrix itself exists only in the design input (§6). `docs/multi-backend-progress.md:199` defers only
the *encoding*. Without a normative matrix, M1/M3 can satisfy "capability validation" while
advertising asynchronous regex/Python semantics as synchronous.

**Fix:** reference the design spec's matrix as normative from SPEC §15 (or copy it), and add a
milestone acceptance line asserting each cell.

### MJ4 — Memory budgets do not reconcile
`SPEC.md:101`

The existing target "combined Core+Proxy idle RSS <=300 MiB" is retained, and new per-process targets
are added ("Core <=160 MiB, Guard <=160 MiB, checker pool <=128 MiB"). A mixed three-process
installation has no combined target, and Core+Guard alone (320 MiB) already exceeds the retained
combined Core+Proxy number. M7 is told to measure "RSS/CPU" without a budget to measure against.

**Fix:** state one combined budget per supported pair (Core+Proxy, Core+Guard, mixed) and derive the
per-process numbers from it.

### MJ5 — The runner cannot clear the gate the ledger is waiting on, and nothing says so
`docs/multi-backend-team1-preflight.md` §4-§5; `docs/multi-backend-progress.md:56`, `:166`, `:221`

The runner's `udp_accounting` suite is the D5 accounting gate
(`tests/e2e/udp_accounting.py:1-16`: "Real two-process UDP accounting gate (D5)"). The gate the
baseline doc says is unresolved (`docs/multi-backend-baseline.md:239-270`) is the **load** gate,
`tests/performance/visible_traffic.py`, which the runner does not stage or run and the preflight never
mentions. A green runner result is therefore very easy to record against the wrong gate — precisely
the "misleading completion status" failure mode this amendment is written to prevent.

**Fix:** add an explicit suite→gate mapping to the preflight and to the ledger's §4 table, and state
that the 128-flow load gate remains NOT RUN until `tests/performance/visible_traffic.py` is executed
with its traffic generator.

### MJ6 — No cleanup and no orphan detection
`scripts/multi-backend-team1-run.sh:125-150`

There is no `trap`, no process tracking and no post-run verification. On a suite timeout (rc 124/137)
`timeout` signals only the python process; the harness-spawned `hydra-core`/`hydra-proxy` children
(`tests/e2e/relay.py:81, 230, 301` and the equivalents in the other suites) are not reaped by it. The
lab directory is never removed. On a production CTF host this leaves stray listeners, temp state and
disk usage behind with no diagnostic.

**Fix:** install a `trap` that, for cleanup, kills only processes whose command line or CWD references
`$LAB` (`pgrep -f -- "$LAB"`), waits briefly, reports anything it could not stop, and then removes
`$LAB` unless `--keep-lab` was given. Never use a global `pkill` pattern.

### MJ7 — Documented stop conditions are not enforced
`docs/multi-backend-team1-preflight.md:275-277` vs `scripts/multi-backend-team1-run.sh:87`

The preflight lists stop conditions (host-key mismatch, `MemAvailable` < 512 MiB, < 2 GiB free, missing
`CAP_BPF`/`CAP_NET_ADMIN`, any Hydra unit failed). The script prints free space and nothing else, and
it never checks memory, capabilities or unit state.

**Fix:** implement the memory/disk checks (cheap and read-only), or label §6 explicitly as "manual
operator gates, not enforced by the script" so a reader does not assume the script fails closed.

---

## 4. Minor / optional

| # | Location | Finding |
|---|---|---|
| MN1 | `scripts/multi-backend-team1-run.sh:125-129` | `--suites` values are not validated; `--suites ../../etc/x` runs `python3 tests/e2e/../../etc/x.py`. `${SUITES//,/ }` is also unquoted, so globs expand. Validate against the staged file list. |
| MN2 | `scripts/multi-backend-team1-run.sh:31, 128` | `SUITE_TIMEOUT` is unvalidated; `--timeout 10m` becomes `"10ms"` and `timeout` errors out. No aggregate deadline (default 4×600 s) and no `ulimit` bound on a shared production host. |
| MN3 | `scripts/multi-backend-team1-run.sh:121` | `HYDRA_MB_TEAM1_CONFIRM=yes` is exported to the suites although only the runner reads it; a suite that shells back into the runner would auto-pass the gate. |
| MN4 | `scripts/multi-backend-team1-run.sh:63` | `grep -qw "$TEAM1_ADDR"` treats the address as a BRE (`.` matches any character) and matches inside longer tokens. Use `ip -o -4 addr show \| awk '{print $4}' \| cut -d/ -f1 \| grep -Fxq`. |
| MN5 | `scripts/multi-backend-team1-run.sh:85-86` | Only SHA256 is printed; no build stamp/version check, so a stale or production binary is not caught before the suites run. |
| MN6 | `docs/multi-backend-team1-preflight.md:27, 53, 63-65` | Leaks unrelated infrastructure (`~/.ssh/codex-key`, a different host and user) and states that a privileged-account password was supplied. Reduce to "an interactive credential exists for the authorized account; it was never used, stored or transmitted", and delete the unrelated host/user. |
| MN7 | `docs/multi-backend-team1-preflight.md:108-128` | The historical inventory lists real production ports and paths. It is labelled historical, but it belongs in the lab runbook rather than the review-facing doc. Optional. |
| MN8 | `docs/multi-backend-progress.md:53` | "Contradictions resolved rather than appended" is checked, while `docs/HANDOFF.md`, `docs/CTF_SANDBOX_WORKLOG.md` and older descriptive docs still say "two-process" (e.g. `docs/implementation-2026-10-20-protection-favorites.md:7`, `docs/sandbox-integration.md:69`). Scope the M0 criterion to the normative files and list the historical ones as intentionally unchanged. |
| MN9 | `SPEC.md:17`, `REPOSITORY_STRUCTURE.md:330` | `/run/hydra/proxy.sock` matches `apps/hydra-core/src/app.rs:14` but not the deployed installer (`scripts/install-hydra.sh:144,521` uses `/run/hydra-proxy/proxy.sock`). Decide the convention before `/run/hydra/guard.sock` becomes normative. |
| MN10 | `REPOSITORY_STRUCTURE.md:247` | `hydra-core` may depend on "shared mirror policy types", but the only mirror crate is `hydra-mirror` (policy **and** bounded sink). Put policy types in `hydra-domain` or split the crate, otherwise Core inherits sink dependencies. |
| MN11 | `REPOSITORY_STRUCTURE.md:173`, `SPEC.md:146` | The new `frontend/src/features/mirroring/` collides in name with the existing "TCP mirroring" forwarding label (`frontend/src/features/services/ServicesPage.vue:158`, `ForwardingForm.vue:20`). The distinction is documented once; consider naming the page "diagnostic mirroring". |
| MN12 | `docs/multi-backend-team1-preflight.md:154-159` | Suite runtimes ("~30 s", "≤60 s") were not measured. Label them as estimates. |
| MN13 | `AGENTS.md:9` | Lists the Core `mirroring` module in the module brace but not `infrastructure/backends` (`REPOSITORY_STRUCTURE.md:96`). Cosmetic asymmetry. |

---

## 5. What I verified as accurate (evidence for the reviewer)

Static checks against the real tree; all passed unless listed above.

| Claim in the amendment | Verification |
|---|---|
| Generated Rust location and `cargo:rustc-env=OUT_DIR` | `crates/hydra-wire/build.rs:64` emits it; `BUILD_OUT_DIR`/`INCLUDE_OUT_DIR` and the staging rename are as described. DECISIONS040 (`DECISIONS.md:600-630`) matches. |
| `unsafe_code = "forbid"` is not inherited everywhere | `crates/hydra-protocol-sdk/Cargo.toml` and `crates/hydra-protocol-runtime/Cargo.toml` have no `[lints]` block; `apps/hydra-core/Cargo.toml:44-47` mirrors the workspace lint manually with a documented reason. ADR-041 §8.4 / progress §6.5 are therefore accurate. |
| Architecture checker exists and enumerates packages/edges | `scripts/check-architecture.py:8-18`; it also asserts a single canonical `proxy.proto` path (`:34`), as progress §5 says. |
| Contract check exists and is proxy-only today | `scripts/check-contracts.sh:5` compiles only `contracts/hydra/proxy/v1/proxy.proto`; it calls `check-architecture.py` (`:8`). |
| Workspace crate inventory in progress §2 | Real `crates/` = compression, domain, filter-engine, protocol-runtime, protocol-sdk, rewrite, wire — matches the table; `hydra-rewrite` is a member (`Cargo.toml:3`). |
| Historical "TCP mirroring" label refers to forwarding | `frontend/src/features/services/ServicesPage.vue:158-159`, `ForwardingForm.vue:20` — accurate, and SPEC.md:146 correctly disambiguates it from the new MirrorPolicy. |
| `DECISIONS037` is the page-scoped Streams WebSocket | `DECISIONS.md:462`; `SPEC.md:91` cites it correctly. |
| Baseline red state (clippy fail, flaky settings test, unresolved 128-flow) | `docs/multi-backend-baseline.md:104, 110, 115, 239-270` — ADR-041 §10.1 and progress §4.1 quote it faithfully, including "829 passed, 1 ignored, 1 flaky" and "224 pass, 1 skip" frontend. |
| Harness reuse without editing test source | `tests/e2e/relay.py:15-16` defines `ROOT`/`BIN`; the other four files import only `relay` (and `utf8_telemetry`), and all five are the files staged at `scripts/multi-backend-team1-run.sh:109`. |
| "Every harness binds 127.0.0.1:0" | `tests/e2e/relay.py:21, 30, 34, 286`; `port()` helper is shared by the other suites. |
| Harnesses do not write outside the lab | Every invocation passes explicit `--config`, `--socket`, `--database`, `--key` inside the temp dir (`relay.py:81, 95, 228-230, 301`; `capture_relay.py:131-132, 216`; `udp_accounting.py:88-89, 114`; `utf8_dense_telemetry.py:103-104, 193`). Proxy state/history/samples derive from `state_file`'s parent (`apps/hydra-proxy/src/app.rs:12-63`); capture defaults to **disabled** (`apps/hydra-proxy/src/config/mod.rs:48, 71`) and the two suites that enable it pin `capture.path`/`spool_path` to the temp dir (`udp_accounting.py:80-82`, `capture_relay.py`). So the `/var/lib/hydra-proxy` default (`config/mod.rs:33-35`) is not reached. |
| Strict mode is never advertised as working | Consistent across ADR-041 §4, SPEC §15 "Strict gate", AGENTS:30, IMPLEMENTATION_PLAN M6, progress M6. |
| Progress ledger honesty | progress §0/§4/§4.1 mark every gate NOT RUN with a reason and attribute baseline numbers to the other pass; §5 and §6 name the real blockers. This is the right shape. |
| Preflight refused an unsafe credential channel | `docs/multi-backend-team1-preflight.md` §2.4 documents the `ssh2` default-host-verification gap with code references instead of sending a secret over an unverified channel. Correct call, and no secret is reproduced in the document. |

---

## 6. Questions for the author

1. Is `/run/hydra/guard.sock` a decision or a placeholder? The installer uses `/run/hydra-proxy/…`
   while the Core CLI default is `/run/hydra/…` (MN9); Guard should not inherit an unresolved
   convention.
2. Which process owns the mirror queue, worker and bounded archive for **proxy-backed** services
   (MJ1)? This determines whether `hydra-mirror` is a Proxy dependency, a Guard dependency, or both.
3. Should the team1 environment restriction survive this pass in `AGENTS.md`/`SPEC.md`, or is it
   scoped to the 2026-12-01 documentation amendment (MF6)?
4. Is the `HYDRA_MB_TEAM1_ADDR` override intended as an operator escape hatch (then it needs an
   explicit, visible flag) or as an oversight (then remove it) (MF5)?

---

## 7. Limitations of this review

- **Static only.** No build, test, formatter, clippy, runtime, capture fixture, network action, SSH or
  remote command was performed, per the review constraints. Nothing here is a PASS or FAIL of any
  gate; it is a reading of files.
- **Baseline numbers are quoted, not re-measured.** Where I say the amendment's baseline statements are
  consistent, I mean they match `docs/multi-backend-baseline.md`, which I did not validate.
- **Product code was not reviewed.** `crates/hydra-domain/src/backend.rs`, the `hydra-domain` changes
  and `tests/e2e/browser_streams_workspace.py` are owned by another agent and were excluded. Where
  documentation now describes state that code does not yet have (progress §2), the doc's own
  "re-check before implementation" caveat applies.
- **Shell semantics** (`ln -sfn` unlinking a regular destination, `realpath -m` behaviour) are asserted
  from GNU coreutils behaviour, not executed here.
- **No new product scope was demanded.** Findings are limited to the reviewed diff, the reference
  design document, and the safety claims the reviewed files make about themselves.

---

## 8. Recheck — runner, safety tests, preflight (2026-12-01, second pass)

Scope: `scripts/multi-backend-team1-run.sh` (348 lines), `tests/compatibility/team1_runner_safety.py`
(440 lines), `docs/multi-backend-team1-preflight.md` (384 lines). Normative-doc findings (MF6–MF11,
MJ1–MJ4, MN8–MN11, MN13) are deferred to the normative-docs owner's own report and are not re-scored
here. Owner claims were checked against source, not accepted.

**Safe verification executed** (pure, no Hydra binary, no e2e/capture fixture, no socket, no SSH):
`python3 tests/compatibility/team1_runner_safety.py` → `Ran 40 tests ... OK` in 1.74 s; plus two
throwaway bash process-group experiments in `/tmp` (deleted afterwards) to test the teardown mechanism.

### 8.1 Original runner findings — verified fixed in source

| ID | Evidence |
|---|---|
| MF1 | `:93` `realpath -m` before any check; `:98-100` containment vs `$REPO_ROOT`; `:102-104` substring demoted to secondary; `:105` `/` refused. Regression tests `:130-164`. |
| MF2 | `:109-111` refuses any pre-existing path; `:207` `mkdir -m 700` (no `-p`, atomic); `:212` marker; no `chmod` of an existing dir; `:268-270` removal requires opt-in **and** marker. |
| MF3 | `:94` `realpath` on bin-dir; `:144-147` regular/executable/non-symlink; `:215-219` **copied** + SHA256 equality, `chmod 500`. |
| MF4 | Header `:17-20` and doc §5 now say "only read-only `ip -o -4 addr show`"; test `:257-261` locks the wording. |
| MF5 | `:42` `readonly TEAM1_ADDR`, no env override; `:12-15` states attestation, not remote attestation; test `:228-231`. |
| MN1 | `:46,125-139` allow-list; `../../etc/passwd` refused (test `:108-113`). |
| MN2 | `:117-123` ranges + `:298-312` total deadline + `:296` `ulimit -c 0`. |
| MN3 | `:293` `unset HYDRA_MB_TEAM1_CONFIRM` before suites (test `:431-436`). |
| MN4 | `:158-159` `cut -d/ -f1` + `grep -Fxq`. |
| MN6 | §2.1/§2.2 of the doc: hosts, usernames and key names genericized. |
| MJ5 | Runner `:22-26, 200-201, 343`; doc §4 table + §8. `summary.tsv` gate column names "D5 UDP accounting", never a load/perf claim. Verified: no code path can mark 128-flow/perf as covered. |
| MJ6 | `:229-277` process-group teardown, `:253-260` report-only stragglers, marker-guarded `rm -rf`. |
| MJ7 | `:164-172` MemAvailable/free-space gates; doc §6 now splits enforced vs operator gates. |

**Trap cannot reach the parent or installed services — verified two ways.** Source review: every
signal targets `-- "-$pgid"` derived from `$!` under `set -m` (`:318-321`), never a pattern; `pgrep`
(`:259`) is report-only; no `pkill`/`killall`/`kill -9`. Experiment 1 (job control on): child PGID ==
`$!`, parent PGID distinct, `kill -TERM -- -$pgid` removed only that group and the script survived.
Experiment 2 (job control off): `-$!` names a non-existent group → `kill` is a harmless no-op; the
child is not reaped (degraded) but nothing else is signalled. Fail-safe in both branches.

### 8.2 Outstanding items for the runner files

**R1 — must-fix (small, honesty of the safety suite).** `tests/compatibility/team1_runner_safety.py:233-238`
runs the runner **without** `--dry-run` and relies on the local host not owning `10.58.57.1`. On team1
itself the gate passes, so the test would create a lab, stage the real `tests/e2e/*.py`, and execute the
four e2e suites against stub binaries — contradicting the module docstring (`:4-7`) and doc §5.2
("no sockets, no fixtures"). `test_dry_run_reports_without_creating` (`:241-247`) and
`test_dry_run_output_mentions_gate_scope` would also fail there (expect rc 2, get 0).
**Fix:** at import time, `ip -o -4 addr show` (read-only) and `raise unittest.SkipTest` when the host
owns the fixed address; or run `RunnerSafety` with a PATH shim for `ip` (as `RunnerLifecycle` already
does at `:350-353`) so the gate always refuses.

**R2 — minor.** `trap on_exit` is installed at `:277`, after lab creation (`:207`) and staging
(`:209-223`). Any `die` in staging exits 2 with `CREATED_LAB=1` and no trap, leaving an unremoved lab
that `--remove-lab` can no longer clean (the trap never runs). Install the trap immediately after
`CREATED_LAB=1`.

**R3 — minor.** `:262-273` calls `report_stragglers` and then `rm -rf`s the lab even when a straggler
was just reported, deleting binaries under a live process. Skip removal (and exit non-zero) when a
straggler was reported.

**R4 — minor (test coverage).** No test exercises `stop_group` against a live group; the teardown
assertions (`:308-312`) are static string checks only. A stub suite that spawns `sleep 60` would prove
group reaping and parent survival without any Hydra involvement.

**R5–R7 — nits.** Header `:35` says exit 1 means "a suite failed", but a skipped suite also yields 1
(`:347`); near the deadline `limit` (`:311-312`) can drop below the 30 s minimum, turning a skip into a
spurious TIMEOUT; preflight §9 files MN7 (a finding about this same document) under "out of scope".

**R8 — optional hardening.** Assert the group is ours before signalling
(`[ "$(ps -o pgid= -p "$pgid" | tr -d ' ')" = "$pgid" ]`). Not required: `set -m` guarantees it and the
no-job-control branch was measured to fail safe.

### 8.3 Recheck disposition

Runner and preflight: **materially fixed** — MF1–MF5, MJ5–MJ7, MN1–MN4, MN6, MN12 are closed in source
and regression-tested; MN5 remains partial (SHA256 printed and re-verified after copy, no version
stamp) and is acceptable. Remaining before this pair is "done": **R1** (safety-suite honesty on team1),
then R2/R3 (small correctness), R4 (coverage). No finding in this section asks for new product scope,
and none of the three files makes a performance, 128-flow or "Hydra ran" claim.

---

## 9. Recheck — normative documents (third pass, 2026-12-01)

Scope: `AGENTS.md`, `SPEC.md`, `REPOSITORY_STRUCTURE.md`, `IMPLEMENTATION_PLAN.md`, `DECISIONS.md`,
`docs/adr/ADR-041-multi-backend-network-plane.md`, `docs/multi-backend-progress.md`. Read-only; no
build, test, SSH, runtime or subagent.

**In-flight caveat.** These files were being edited by the normative-docs agent during this pass (mtimes
13:38–13:41). SHA256 of all seven was recorded at 13:42:24 and re-checked at 13:43:11 — identical, so the
findings below describe a stable snapshot, not a partially written revision. Re-check hashes before
treating this as frozen.

### 9.1 Original findings — verified against source

| ID | Current status |
|---|---|
| MF6 transient restriction in permanent rules | **Fixed.** `AGENTS.md:35-36`, `SPEC.md:176`, `IMPLEMENTATION_PLAN.md:38` separate the dated *where-runtime-evidence-may-run* restriction from permanent architecture and keep the static/unit-test obligation. `docs/multi-backend-progress.md:17-31` owns the dated rule. |
| MF7 sandbox dropped | **Fixed.** `AGENTS.md:17`: "bounded transient **sandboxed** children unless the operator explicitly selected host mode (2026-10-17 amendment)". Matches `SPEC.md:13,79`. |
| MF8 AGENTS weaker than SPEC on mixed installs | **Fixed.** `AGENTS.md:8` and `:28` now carry the dedup/label condition and cross-reference `SPEC.md` §15. |
| MF9 false "files changed" claim | **Fixed.** `progress.md:33-40` and `:239-257` split M0-owned docs from other agents' artifacts and list the preflight, runner, baseline and review files as not edited. |
| MF10 compression direction conflict | **Fixed.** `REPOSITORY_STRUCTURE.md:225` (diagram) and `:248` (enforced table) both give `hydra-guard` compression. |
| MF11 workspace example vs real workspace/checker | **Fixed.** `REPOSITORY_STRUCTURE.md:381-399` lists `hydra-rewrite`, drops `hydra-testkit`; `:147,256,409` mark `hydra-testkit` as future/not a member and require the checker edge in the same change. |
| MJ1 mirror owner unspecified | **Fixed.** `SPEC.md:159` and `AGENTS.md:31` place queue/worker/archive in the data plane owning the capture source (Proxy-side default), Core policy-only; `REPOSITORY_STRUCTURE.md:313` splits pure policy types (`hydra-domain`) from sink (`hydra-mirror`); all labelled "design proposal, not implemented". |
| MJ2 fail-policy visibility | **Fixed.** `SPEC.md:153` requires surfacing policy **and consequence**; `progress.md:78-87` adds it to M1 acceptance. |
| MJ3 capability matrix absent | **Fixed.** `SPEC.md:160-169` carries the matrix with per-cell status; `progress.md:80` requires validation against it. |
| MJ4 budget reconciliation | **Fixed as a doc decision.** `SPEC.md:101` and `ADR-041:290-294` keep ≤300/≤500 MiB as legacy Core+Proxy pair targets, mark ≤160/≤160/≤128 MiB as provisional per-process measurement inputs, and explicitly prescribe **no** derived Core+Guard or mixed pair sum — mixed is gated on measured whole-machine headroom under 2 GiB. |
| MN8 "contradictions resolved" overclaim | **Fixed.** `progress.md:69` scopes the claim to the normative set and names the historical docs left with dated notices. |
| MN9 socket convention | **Resolved** in `REPOSITORY_STRUCTURE.md:335-336,351` (deployed `/run/hydra-proxy/proxy.sock`, `/run/hydra-guard/guard.sock`; CLI default is a dev path). |
| MN10 `hydra-mirror` policy vs sink for Core | **Fixed.** `REPOSITORY_STRUCTURE.md:313` puts pure policy types in `hydra-domain` so Core inherits no sink dependencies. |
| MN11 page-name collision | **Fixed.** `REPOSITORY_STRUCTURE.md:173` labels it the diagnostic MirrorPage and distinguishes it from forwarding. |
| MN13 infrastructure adapters missing from AGENTS | **Fixed.** `AGENTS.md:9` adds `src/infrastructure/{db,proxy_client,backends,crypto,sandbox,storage}`. |

Also confirmed: **no strict availability is claimed anywhere** (`SPEC.md:15,155`, `AGENTS.md:30`,
`IMPLEMENTATION_PLAN.md` M6, `progress.md:133-140`, `DECISIONS.md` 041, `ADR-041:118-137`), and the
matrix labels every Guard cell "planned" with "must never be displayed as available".
**No resource number is promoted to a measurement** (`SPEC.md:101`, `progress.md:147` unchecked,
`progress.md:169` "NOT RUN; no RSS/CPU/latency claim is made"). **No 128-flow/perf coverage is claimed**
(`progress.md:173-184` suite→gate mapping; `:162` load gate NOT RUN).

### 9.2 Blockers

**None.** No contradictory scope, no misleading guarantee or completion status, no weakened existing
safeguard, and no invented measurement remains in the seven files at the inspected snapshot.

Non-blocking residuals (not requested changes): `SPEC.md:17` still names `/run/hydra/proxy.sock`, the
CLI/developer default, while `REPOSITORY_STRUCTURE.md:351` names the deployed path — one-line alignment
when convenient. `SPEC.md:3` still says "handoff 1.1" while `REPOSITORY_STRUCTURE.md` says v1.2.
`SPEC.md:162` labels STRICT_RESPONSE cells "planned" although M6 is a feasibility gate that may fail; the
footnote and §15 gate already prevent an availability claim.

### 9.3 Updated review status

**Historical:** the first pass (§1–§7) returned **Request changes** with 11 must-fix, 7 major and 13 minor
items against the then-current revision. That verdict describes that snapshot only and is superseded.

**Current:** normative documents = **approve**, no blockers, three non-blocking residuals above. Runner and
preflight = **materially fixed** (§8), with R1–R4 owned and in progress by the runner owner and not
re-reviewed here. The remaining release gate is evidence, not documentation: the baseline blockers
(clippy dead code, flaky settings test, unresolved 128-flow load gate) are still open and correctly
recorded as such in `progress.md:75-76,186-202,219-237`.

---

## 10. Recheck — runner R1–R4 (fourth pass, 2026-12-01)

Read-only except pure shimmed tests: `python3 tests/compatibility/team1_runner_safety.py` → **43 tests, OK**
in 3.0 s, no leftover processes, sentinel never written. Two mutation experiments ran against **copies** in
`/tmp` (deleted); the repository runner was never modified. No Cargo, Hydra, capture, e2e or SSH.

| Item | Verdict |
|---|---|
| **R1** deterministic gate | **Fixed.** `RunnerSafety` now routes every invocation through a non-team1 `ip` shim (`:33-36,49-53,79`), so refusals happen on any host including team1; `test_shim_makes_gate_deterministic_regardless_of_host` (`:270-279`) proves the shim itself. `bash -n` (`:94`) and the `ip` sanity check (`:275`) are the only non-shimmed calls and execute no runner. |
| **R2** staging teardown | **Fixed and verified by experiment.** Trap armed at `:279`, before lab creation at `:282`. Simulated a `cp` failure mid-staging: exit 2, lab kept with marker by default; with `--remove-lab` the lab was removed; no binary executed, no leftovers. |
| **R3** preserve lab on orphan | **Fixed.** `report_stragglers` returns non-zero (`:250-262`), `on_exit` refuses removal and forces `rc=1` (`:264-278`). Mutation (detection disabled) removed the lab and exited 0, so `test_lab_preserved_when_live_orphan_referenced` (`:513-541`) is genuinely mutation-sensitive. |
| **R4** teardown coverage | **Claim matches the test.** `test_stop_group_reaps_grandchild_and_keeps_parent_alive` (`:463-507`) spawns a real `sleep 60` in the suite's group; neutering `stop_group` on a copy left the grandchild alive → the test fails. The "parent survives" half is asserted via `returncode == 0` (`:485`) — adequate but indirect, since a self-group signal would also kill the test process. |
| Escaped straggler path | **Verified.** `start_new_session=True` child survives `stop_group` (`:519-521`), is detected by `pgrep -f "<lab>/target"`, and the assertions check all three outcomes: refusal message, non-zero exit, lab still present. |
| Skip/timeout edge (R5) | **Fixed.** Skip threshold now 30 s (`:318`), header documents "1 a suite failed or was skipped" (`:35-36`). |
| 128-flow / perf | **Still never claimed.** `:24-26`, `:201`, `:359`; `summary.tsv` gate column names "D5 UDP accounting". Preflight `:288,396` now say 43 tests. |

**Residual (non-blocking):** `report_stragglers` fails open if `pgrep` is missing (`2>/dev/null || true`), so an
orphan would not block lab removal on a host without procps; Ubuntu team1 has it.

**Disposition:** **runner safety scope approved — no blockers.** This approves only the script's safety
properties and its pure tests. It is **not** runtime, capture, e2e or performance evidence: nothing here
shows Hydra works, and the 128-flow/load gate plus the baseline blockers remain **NOT RUN / open**.
