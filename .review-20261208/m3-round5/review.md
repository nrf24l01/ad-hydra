# Independent review — M3 Guard mirror saturation harness, round 5

Persisted by the parent architect on 2026-12-08 from the reviewer's returned content, because the
reviewer sandbox has no shell and no write tool. Content verbatim.

**Verdict: REQUEST_CHANGES** (harness approval only — no runtime, counter, saturation, full-mirror
or release approval).

**Reviewed revision:** the on-disk candidate at `tests/operator/guard-mirror-saturation/` matching
`new-filemanifest.json` / `source-reference-hashes.txt` (reviewer could not independently hash: no
shell). No case was executed; the "249 passed" claim is **unverified**.

**Scope/limitation:** read the round-5 diff (`prepost.diff`), `fix-round5.patch`,
reports/manifests/logs, the current tree, and the product code the harness drives (`operations.rs`,
mirroring `service.rs/http.rs/repository.rs/dto.rs`, guard `engine.rs/grpc/mirror.rs`,
`hydra-domain/mirroring.rs`, `hydra-wire/mirror.rs`), plus the **proven M1 harness**
(`guard-mirror/driver.sh`, `verify_mirror.py`) that the reused `mirror_api.py` came from.
Behavioural claims below are static and reproducible from cited lines. No Hydra, socket, netns, BPF,
route, SSH or VM action was taken.

---

## 1. Critical findings

### C-A (Critical, new) The toggle sends the **global** desired revision as the policy `expected_revision`; every toggle returns **409 Conflict**, so all four cases fail at the first toggle

`m3_runtime._toggle_status` reads the top-level global revision and posts it as the policy optimistic
token:

- `m3_runtime.py:620-625` — `revision = status(...).get("desired_revision", 0)` then
  `body={"enabled":…, "expected_revision": revision}`.

The product's toggle CAS is against the **per-policy** `desired_revision`, not the global revision:

- `apps/hydra-core/src/modules/mirroring/service.rs:341-345` — `if policy.desired_revision != expected_revision { return Err(Error::Conflict{…}) }`.
- `apps/hydra-core/src/modules/mirroring/http.rs:295` — `set_enabled(id, body.enabled, body.expected_revision, …)` (passes the body value straight through).
- The proven M1 harness states the contract explicitly: `tests/operator/guard-mirror/driver.sh:658-665` — *"The toggle's expected_revision is the PER-POLICY desired revision (the optimistic-concurrency token), not the global snapshot revision."* (reads it from the created policy's `desired_revision`).
- Product test: `apps/hydra-core/src/modules/mirroring/service/tests.rs:877,883-889` calls `set_enabled(a.id, …, a.desired_revision, …)` and tracks the global separately.

Trace on a real Core (`saturation-baseline`):
1. open with allowlist `{A}` -> allowlist digest != seeded empty digest -> `mirror_config.revision` bumps (`repository.rs:333-370`, migration `0034` seeds revision 1) -> global ~2.
2. `_create_destination("A")` -> `create_destination` bumps (`repository.rs:447`) -> global ~3.
3. `_create_policy("A", enabled=False)` -> `upsert_policy` create bumps (`repository.rs:615`); policy `desired_revision = 1` (`hydra-domain/mirroring.rs:1205`).
4. `_toggle("A", True)` -> `_toggle_status` sends `expected_revision = status.desired_revision ~4`; `set_enabled` sees `policy.desired_revision (1) != 4` -> **409 `mirror_revision_conflict`** before `validate_for_persist` is ever reached.
5. `_toggle` raises `ToggleRefused`; `run_case` maps a post-`lab_started` exception to **FAIL** (`m3_runner.py:733-734`). Cases 1-3 fail at `m3_runtime.py:777-778, 808, 994`. Case 4 fails at `m3_runtime.py:1058` (phase-1 `_toggle("A", True)`), before the B rejection is ever attempted.

Why green tests missed it: the fake Core ignores `expected_revision` and returns 200 for any
allowlisted label (`test_round3_production.py:259-279`). It never models the CAS.

Impact: **none of the four cases can start on a real Core.** C-1 is also effectively unobservable:
the `collector_not_approved -> 400` path (`service.rs:526-535`, `http.rs:58-62`) is downstream of
the CAS, so the harness would get 409, not 400, even for the correctly-configured allowlist.

**Repro (pure, no runtime):** start Core exactly as `_core_argv` builds with `--operations` `{A}`;
create destination A, create policy A `enabled:false`, then
`POST .../toggle {"enabled":true,"expected_revision":<status.desired_revision>}` -> 409, not 200.

**Minimal fix:** in `_toggle_status`, read the target policy's own `desired_revision` from
`status["policies"]` (or capture the create response's `desired_revision`) and send that. Add a
production-path test whose fake Core **enforces** the CAS (`expected_revision ==
policy.desired_revision`) so a global value is rejected.

### C-B (Critical, new) `_refresh_pins` compares **per-policy** `applied_revision` to the **global** `applied_revision`; the pin set is always empty, so `_wait_applied` raises `WaitNotApplied` and every case is NOT RUN

- `m3_runtime.py:646-658` — `applied = status.get("applied_revision")` (global), then keeps policies where `policy["applied_revision"] == applied`.
- The product exposes **per-policy** `applied_revision` on each policy (`dto.rs:377-378`), set to the policy's own token, not the global revision: `repository.rs:709-714` (`UPDATE mirror_policies SET applied_revision=?1 … desired_revision=?1`, token = `SentPolicy.desired_revision` from `capture_send`, `reconcile.rs:201-210`).
- Product test proves the two counters differ: `service/tests.rs:293-298` asserts `after_success[0].applied_revision == Some(policy.desired_revision)` **and** `m.revision().applied == global`.
- The proven M1 harness proves the same distinction and the correct comparison: `verify_mirror.py:501-508` (per-policy `applied == desired`) vs `:510-526` (global `applied == desired`, and `global_desired >= policy desired`).

Trace (`saturation-baseline`): after A is applied, global `applied ~4` but policy A
`applied_revision = 2`; `_refresh_pins` keeps no policy -> `_wait_applied` raises `WaitNotApplied`
(`m3_runtime.py:642-643`) -> `case_exception` = NOT RUN (`m3_runner.py:733`). This hits every case:
`run_baseline:778`, `run_queue_full:809,843`, `run_collector_unavailable:995`, `run_limits:1059`.

Why green tests missed it: the fake status sets each policy's `applied_revision` to the **global**
applied (`test_round3_production.py:287-294`), so the filter matches under test only.

Impact: **all four cases are NOT RUN** on a real Core even after C-A is fixed.

**Repro (pure):** apply A, then call `_refresh_pins` against a status where global `applied=4` and
policy A `applied_revision=2` (the real shape) -> `policy_ids == ()` -> `WaitNotApplied`.

**Minimal fix:** select pins as `enabled and applied_revision is not None` (or
`policy["applied_revision"] == policy["desired_revision"]`), keeping `expect_applied_revision` = the
global applied (the probe compares that to the Guard's `mirror.applied_revision`, which is the
snapshot/global revision). Update the fake status to expose per-policy `applied_revision` != global
applied so the regression is caught.

### C-C (Critical) Case 4 phase-1 `desired == applied` is unsatisfiable: creating the B destination/policy bumps the **global desired** ahead of applied, so `phase1_core_rejects_b` FAILs on a real Core

`run_limits` creates destination B and a disabled policy B *before* reading `p1_after_b`:

- `m3_runtime.py:1068-1072` — `_create_destination("B")`, `_create_policy("B", enabled=False)`, toggle B, then `p1_after_b = status`.
- Both creates bump the global revision: `repository.rs:447` (destination create) and `repository.rs:615` (policy create); the reconcile only applies every 2 s (`reconcile.rs:52`).
- `phase1["desired_revision"]/["applied_revision"]` are taken from `p1_after_b` (`m3_runtime.py:1074-1075`).
- The gate requires equality: `m3_runner.py:581-582` (`phase1.desired_revision == phase1.applied_revision`).

So after the two B creates, global `desired = applied + 2` at the moment of the read (no wait for the
next reconcile), and `phase1_ok` is False -> `phase1_core_rejects_b` = FAIL
(`m3_runner.py:583-584`). The fake hides it: it only bumps desired for label `"A"`
(`test_round3_production.py:252-258`), so under test desired==applied after B is created.

Note the phase-1 B-toggle itself is correct in the product: `validate_policy` authorizes only
enabled collector policies (`service.rs:526-535`), so a disabled B policy is created and the toggle
(once C-A is fixed to send B's per-policy token) returns `400 collector_not_approved`. The equality
check, not the rejection, is the defect.

**Minimal fix:** capture `before_toggle = status` immediately before the B toggle and assert the
toggle did **not** advance either revision (`after_toggle.desired == before_toggle.desired` and
`after_toggle.applied == before_toggle.applied`), or create B earlier and wait for applied to catch
up before toggling. Do not require global `desired == applied` after unrelated creates.

## 2. Important findings

### I-A (Important) Case 2 has **no pacing**; the in-flight proof is a race that will usually FAIL on a fast veth, and the fix-report's "paces the client" claim is false

- The client loops as fast as possible with no sleep/interval: `m3_traffic.py:49-66`; `client_argv` has no pacing parameter (`m3_traffic.py:110-126`); `_start_continuous_client` passes only `requests`/`payload_bytes` (`m3_runtime.py:896-905`).
- `_await_progress` polls every 0.05 s (`m3_runtime.py:907-916`); a 200-request UDP echo over a veth finishes in tens of ms, so `alive_at_stop`/`client_alive_after_stop` are usually False -> `in_flight=False` (`m3_runtime.py:845-847`).
- The gate then FAILs because `core["stopped_during_traffic"] = in_flight` (`m3_runtime.py:866`) is a required conjunct (`m3_runner.py:412-418`). (The `or scope=="between_bounded_segments"` clause is dead, since `stopped_during_traffic` is the same value as `in_flight`.)
- The fix-report (`fix-report.md:80-83`) claims "the runtime still paces the client with a bounded plan" — there is no pacing in the code.

This is fail-closed (good), but case 2 is not reliably completable. Fix: pace the client (bounded
inter-request delay or a much larger fixed plan) and/or take the stop decision after observing a
fixed progress threshold with the client provably still alive, so overlap is deterministic.

### I-B (Important) Phase-1 "counters unchanged" is vacuous; the phase-1 gate never verifies it

- `m3_runtime.py:1081-1082` sets `phase1["runtime_counters_unchanged"] = _counters_unchanged(p1_counters, p1_counters)` — a value compared to itself, always True.
- The gated `runtime_counters_unchanged` (`m3_runner.py:611-614`) uses the **top-level** value, which is the phase-1->phase-2 comparison (`m3_runtime.py:1121`), so it is a real comparison — but the nested phase-1 field is a misleading vacuous claim and is not what the fix-report describes. Either remove the nested field or take a real post-rejection sample.

### I-C (Important) `a_applied_after_rejection` label/note overstate the truth

- `m3_runtime.py:1117-1119` computes `p2_after.applied_revision != ack.applied_revision`, i.e. "the applied revision did not change". The gate requires this to be `False` (`m3_runner.py:594`), which is the conservative B-never-applied check.
- But the gate note says *"A is NOT applied after a B-carrying snapshot is rejected"* (`m3_runner.py:608-609`). In reality A **remains applied at the previous revision R** — a rejected snapshot does not un-apply the last accepted snapshot. The value is correct and fail-closed; the wording should be corrected to "the applied revision did not advance; A is not applied at the new desired revision", so the evidence does not claim something false.

### I-D (Important) Derived collector socket path is not bounded against the 100-byte allowlist limit (and the 108-byte socket limit)

- `m3_contract.lab_root/evidence_root` (`m3_contract.py:157-162`) embed the operator token, and `render_core_operations`/`render_guard_toml` build `{lab_root}/collector/{label}.sock` (`m3_config.py:93, 201-203`).
- `MAX_COLLECTOR_PATH_BYTES = 100` (`hydra-domain/mirroring.rs:75`, checked at `:910`); the collector path is `46 + len(token)` bytes, so a token longer than ~54 bytes fails `ApprovedCollectorAllowlist::validate()` -> Core `Mirroring::open` errors and Guard `--check` refuses. The token regex allows up to 64 (`m3_contract.py:126,149-154`). The socket path (`…/run/guard.sock`) has a similar ~108-byte `sun_path` ceiling.
- Fix: bound the operator token so the derived paths stay under the limits (or validate the rendered path length and refuse early with a clear NOT RUN/refusal).

### I-E (Important, process) The over-deletion is honestly reported, but the claimed preservation is **not present in the delivered tree**

- `fix-report.md:118-134` and `new-filemanifest.json:2-14` claim `fix-round1/` and `fix-round2/` were removed but their raw logs "survive under `fix-round3/logs/` as `round2-*.log`", and that the round-4 baseline is reconstructed as `fix-round5/round4-baseline` (39 files). **None of these paths exist in the repository** (no `fix-round*` directories, no `round2-*.log`, no `round4-baseline`); the mutation log even shows the work was under `/tmp/opencode/.../fix-round5/`, outside the delivered tree.
- Auditability of **round 5** is nonetheless adequate: the round-4 baseline is independently auditable from `.review-20261208/m3-round4/` (`prepost.diff`, `fix-round4.patch`, `logs/round3-*.log`, round-4 logs), and the round-5 change is captured by `.review-20261208/m3-round5/prepost.diff`/`fix-round5.patch`. Round-1/2 reports/patches are lost, but their findings are summarized in the round-3/4 reports.
- Fix: stop claiming preservation that is not in the repo; if round-1/2 evidence is required, restore it from git/the still-live `/tmp` worktree before it is cleaned.

### I-F (Minor) Stale gate names and an unreachable fabricated id

- `COMMON_GATES`/README still list `host_route_table_unchanged` and `netns_inode_fresh` (`m3_contract.py:345-352`, `README.md:75`), but `m3_host.preflight` now emits `netns_inode_readable` and `route_table_digest`, and the route check is the 14-item host snapshot (`m3_runner.py:75-110`; `m3_host.py:145-163`). Rename for consistency.
- `m3_runtime.py:1006-1007` still has a `"collector-A"` literal fallback for `collector_error_evidence`; it is unreachable in normal flow (the preceding `_wait_applied` guarantees non-empty pins) and fails closed, but it is a residual fabricated id — drop it.

## 3. Prior-finding closure (production code, not tests)

| Prior finding | Status | Evidence |
|---|---|---|
| **C-1** no Core allowlist | **Schema-fixed but unreachable** | `render_core_operations` (`m3_config.py:183-211`) emits JSON matching `Settings` (`operations.rs:15-35,132-191`, serde_json) and the domain serde (`ApprovedCollectorAllowlist` `:1014-1026`, `CollectorEndpoint` `:897-903`, `CollectorAuth` `:966-991`); `_core_argv` passes `--operations` (`m3_runtime.py:519-529`); `_start_core` rewrites per phase (`:545-553`). The real 400 path exists (`service.rs:526-535`, `http.rs:58-62`, code `collector_not_approved` `mirroring.rs:145`). The allowlist is bounded to the owned lab (`ALLOWED_COLLECTORS={A,B}`, token lab root, `expected_uid=euid`, `lab_mode:false`). **But C-A makes the toggle 409 before the allowlist check.** |
| **C-2** A-stays-applied impossible | **Design correct; phase-1 gate broken** | Guard rejects snapshot-wide: `engine.rs:516-519`, `hydra-domain/mirroring.rs:1360-1368`; Core sends full allowlist (`service.rs:596-628`). Two-phase restart is the right workaround; `a_applied_after_rejection` recorded and required `False` (`m3_runtime.py:1117-1119`, `m3_runner.py:594`); `guard_rejects_b_only` removed, gate renamed (`m3_runner.py:599`). **But the phase-1 `desired==applied` conjunct is unsatisfiable (C-C).** |
| **I-9** burst seconds | **Closed** | `burst.seconds = outcome["seconds"]` and `post_stop_seconds` separate (`m3_runtime.py:848-857`); gate `0 < messages`, `0 < bytes`, `0 < seconds <= 25` (`m3_runner.py:359-370`); client finishes before graceful stop (`m3_runtime.py:828-831`, `918-928`); result file preserved (bounded wait then stop, `m3_traffic.py:180-182`). |
| **Residual `policy-A`** | **Closed** | `_active_policy_id` returns `None` (`m3_runner.py:207-216`); overflow/collector gates NOT RUN on no pin (`m3_runner.py:378-382, 476-483`). |
| **`_wait_applied`** | **Stricter, but C-B defeats it** | Requires `ack.applied is True` and non-empty pins (`m3_runtime.py:634-644`). Correct in intent; the pin set is always empty due to C-B. |
| **Probe refusal map** | **Closed** | `INELIGIBLE_PROBE_CATEGORIES={expectation,status,bracket,capture,connect,rpc}` and `tool_pin/output_missing/schema/usage/socket_path/output_path -> FAIL` (`m3_runtime.py:54-88`, `m3_probe.py:140-190`); test covers all six FAIL categories (`test_round5_production.py:191-195`). |
| **I-6 residue** | **Closed** | No `pretended_core_http_400`/`readonly_observation` in the limits data (`m3_runtime.py:1106-1155`); `_toggle_status` records the real status without raising (`:616-627`); no `_b_toggle_status`. (`run_collector_unavailable` still derives `readonly_observation` from a real directory observation — acceptable.) |
| **Case-2 in-flight** | **Closed (fails closed), completability at risk** | `in_flight = barrier && alive_at_stop && dead_now && stop.ok && client_alive_after_stop && progress_after_stop` (`m3_runtime.py:845-847`); `stopped_during_traffic = in_flight` (`:866`); gate requires it True (`m3_runner.py:412-418`). No false pass, but see I-A. |
| **Non-blocking: netns rename** | **Closed** | `netns_inode_readable` (`m3_host.py:155-157`; gate `m3_runner.py:102`). |
| **Non-blocking: route compare** | **Closed** | 14-item host snapshot is the route compare; `m3_host` no longer emits a route gate. (Stale names in README/COMMON_GATES — I-F.) |
| **Non-blocking: fixtures self-reported** | **Closed** | `fixtures.self_reported: True` (`m3_runtime.py:1138`) required by gate (`m3_runner.py:563`). |
| **Non-blocking: acceptance root separator** | **Closed** | `_inside_root` requires `root + os.sep` (`m3_acceptance.py:48-52`); test `test_round5_production.py:239-242`. |
| **Non-blocking: uid_probe re-pin delta** | **Documented** | delta chain `6206fe2d->ba649269->4009d6ff->7ccae39b` in `m3_contract.py:87-96`. Pin volatility is a real portability risk (below). |

## 4. Standing invariants re-verified

- Approved probe `b70905c3…71ef51`, size `1_851_600`, mode `0755`, source `/var/tmp/hydra-pinned-20261208/bin/guard-mirror-status-probe` (`m3_contract.py:27-40`) — matches manifest.
- Staged copy then execute with rehash before **each** sample (`_stage_probe` `m3_runtime.py:466-507`; `ProbeRunner.verify_tool` called in `sample` `m3_probe.py:156-162`).
- Same-token lab/evidence roots (`m3_contract.py:157-162`); 0700 dirs and `O_EXCL 0600` writes (`m3_runtime.py:93-119`); `run.json` no-clobber (`:1464-1468`).
- Per-sample capture health / `!no_engine` / epoch present / object `013e95e4…` / revision / policy (`m3_samples.py:540-555, 558-621, 634-709`).
- Heap-vs-wire units (`m3_contract.py:220-232`); four-part overflow conjunction and "no proof => NOT RUN" (`m3_samples.py:751-811`, `m3_runner.py:378-396`); fixed 12 MiB / 9000 / 25 s / 45 s (`m3_contract.py:236-243`); owned service allowlist (`m3_contract.py:270-278`, `m3_runner.py:113-133`).
- Offline export after cleanup with fail-closed sanitisation (`m3_runner.py:794-859`, `m3_runtime.py:1278-1381`); `run.json` matches the acceptance loader (`m3_runtime.py:1436-1469` vs `m3_acceptance.py:55-218`).
- No caller SHA/path/probe override; `_deps_factory` refused under `-O` (`m3_main.py:36-52, 140-146`); no route/qdisc/firewall mutation (host snapshot is read-only; `m3_host.capture_route` only reads).
- **Not satisfied:** per-case revision/policy pin correctness (C-A, C-B, C-C).

## 5. Per-case completability on a real Team2 host (skeptical)

All four are **NOT completable today**. C-A is the earliest blocker (409 at the first toggle). Even
after C-A and C-B are fixed, C-C blocks case 4 and I-A threatens case 2.

| Case | Completable today? | Single most likely remaining failure after C-A/C-B/C-C |
|---|---|---|
| `saturation-baseline` | **No** — C-A (toggle 409) then C-B (`WaitNotApplied`) | If fixed: the collector handshake/queue-zero observations (`collector_handshake_metadata_only`, `baseline_zero_before_traffic`) not observed in the sampled window, or the frozen artifact/probe-store absolute paths missing on Team2 (`host_frozen_pins` NOT RUN). |
| `saturation-queue-full` | **No** — C-A/C-B | **No in-flight overlap**: the unpaced 200-request client finishes before the stop -> `core_stopped_during_traffic` FAIL. Also the client must finish within the 10 s result wait or `burst` is 0 -> FAIL. |
| `saturation-collector-unavailable` | **No** — C-A/C-B | The lazy `CollectorSink` connect (`sink/collector.rs:292,363-386`) surfaces the error only on the first frame; with 3 bounded samples the `last_error_present`/`sink_drop_delta_positive` evidence may be NOT RUN. (The snapshot itself is not rejected on a missing socket, so the design is sound.) |
| `saturation-limits-and-rejection` | **No** — C-A (fails at the A toggle), then C-C (phase-1 `desired==applied`) | Phase-1 `desired==applied` FAIL (C-C); phase-2 Guard-rejection observability also depends on the 2 s reconcile (`reconcile.rs:52`) landing before the 1 s read (`m3_runtime.py:1100-1101`) — otherwise phase 2 is NOT RUN (never a false pass). |

## 6. Security / boundary assessment

Unchanged and sound: no caller-supplied probe path/SHA/endpoint, no fake-runtime CLI bypass (`-O`
refuses `_deps_factory`), same-token roots, 0700/0600 `O_EXCL` no-clobber writes, read-only
allowlisted-column export, sanitise-before-export fail-closed, no route/qdisc/iptables/BPF/VPN
change. The findings above are correctness/measurement-integrity, not exploitable vulnerabilities,
and the harness still fails closed (C-A/C-B/C-C produce FAIL/NOT RUN, never a false PASS). The one
place a *weaker* outcome can be recorded is the case-2 in-flight scope, which is fail-closed (FAIL) —
not a false pass.

## 7. What the reviewer could not verify (no shell)

- Could not run `./run_tests.sh`; the "249 passed" and RED logs are unverified (only read the logs).
- Could not hash the tree against `new-filemanifest.json` / `source-reference-hashes.txt`.
- Could not confirm the **frozen Core binary's** exact `/mirroring/status` and toggle behavior. C-A/C-B/C-C are proven against the reviewed source and the reused proven M1 harness (`driver.sh`, `verify_mirror.py`); if the frozen binary were somehow still on the old max-policy scheme, the harness's `wait_for_applied`/`has_enabled_policy` would itself be invalid — so the harness must be aligned to the global-revision source contract either way. This must be settled by a real (or faithful) run before any Team2 execution.
- Did not execute Hydra, open sockets, touch namespaces/BPF, or connect to any VM.

## 8. Decision

**REQUEST_CHANGES.** C-A, C-B and C-C are blocking and must be fixed before any Team2 run; I-A and
I-D are important for completability/robustness. The reused `uid_probe.py` is pinned at `7ccae39b…`
and is being edited by another workstream — that is a genuine portability risk (the pin can drift
after delivery) but not a defect of this round's logic. Harness approval only; no runtime, counter,
saturation or release PASS is claimed.
