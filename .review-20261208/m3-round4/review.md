# Independent review — M3 harness round 4

Persisted by the parent architect on 2026-12-08 from the reviewer's returned content, because the
reviewer sandbox has no write permission and no shell. Content verbatim.

**Verdict: REQUEST_CHANGES** (harness approval only — no runtime, counter, saturation, full-mirror
or release approval).

**Reviewed revision:** the on-disk round-4 candidate at `tests/operator/guard-mirror-saturation/`
matching `new-filemanifest.json` / `source-reference-hashes.txt` (reviewer could not independently
hash: no shell). No case was executed; the "233 passed" claim is **unverified**.

**Review-scope limitation:** read the round-4 diff (`prepost.diff`), reports/manifests/logs and the
current tree, plus the product code paths the harness drives. Could not run tests; behavioural
claims are static and reproducible from cited lines.

---

## 1. Critical findings

### C-1 (new) No Core operator collector allowlist is ever configured -> every case deterministically FAILs at the first toggle

`m3_runtime.py:473-482` (`_core_argv`) starts Core with
`--socket --guard-socket --database --key serve --snapshot --listen --origin`. It never passes
`--operations`. `Command::Serve` loads settings with `Settings::load(operations.as_deref())`
(`apps/hydra-core/src/app.rs:146-170`), and `Settings::load(None)` returns
`Settings::default()` (`apps/hydra-core/src/infrastructure/operations.rs:133-136`) whose
`mirror_allowlist` is `ApprovedCollectorAllowlist::default()` — **empty** (`operations.rs:33-34,47`;
`crates/hydra-domain/src/mirroring.rs:1019-1026`).

The lab destinations are `approved_collector` (`m3_config.py:183-190`). Enabling such a policy is a
hard Core error: `set_enabled` -> `validate_for_persist` -> `validate_policy`, which calls
`allowlist.authorize(collector_id)` for any enabled approved-collector policy
(`apps/hydra-core/src/modules/mirroring/service.rs:327-365, 494-501, 511-537`; `authorize` fails
for an empty list at `hydra-domain/src/mirroring.rs:1112-1125`). `Error::Invalid` maps to **HTTP
400** (`apps/hydra-core/src/modules/mirroring/http.rs:58-60`).

`_toggle` performs the raw POST and raises on non-2xx (`m3_runtime.py:554-566`); `run_case` maps
that to **FAIL** because `lab_started` is already true (`m3_runner.py:694-714`, esp. 707-708).

**Repro (pure, no runtime):** start Core exactly as `_core_argv` builds; create a destination
`{"kind":{"kind":"approved_collector","collector_id":"A"}}`; create a policy `enabled:false`
(succeeds); `POST .../toggle {"enabled":true}` -> `400
{"error":{"code":"collector_not_approved"}}`. On a real host all four cases stop here (the toggle is
the first allowlist-dependent call: `m3_runtime.py:698-700, 729-731, 892-894, 945-947`).

Why 233 green tests missed it: the fake HTTP transport models the toggle as unconditionally `200`
(`test_round3_production.py:223-232`), so production-path tests cannot observe this product rule.

**Minimal fix:** write a bounded Core operations file per case (`mirror_allowlist` collectors `A`
with `unix` endpoint `.../collector/A.sock`, auth `unix_local_socket` `expected_uid=lab_uid`,
matching `render_guard_toml`) and pass `--operations <file>` in `_core_argv`; add a production-path
test that the argv contains `--operations` and that the toggle is rejected when it is absent.

### C-2 (new) Case 4's "Core A+B / Guard A-only" asymmetry cannot satisfy `guard_rejects_b_only` and leave A applied

The Guard revalidates the **whole snapshot allowlist**, not just the policies used:
`snapshot.validate_against(local_allowlist, ...)`
(`apps/hydra-guard/src/capture/mirroring/engine.rs:502-519`; `apps/hydra-guard/src/app.rs:128-132`)
requires every collector in `snapshot.allowlist` to be locally approved with the exact
endpoint/auth (`crates/hydra-domain/src/mirroring.rs:1360-1368`). Core sends its **full** operator
allowlist in every snapshot (`apps/hydra-core/src/modules/mirroring/service.rs:596-628`;
`crates/hydra-wire/src/mirror.rs:544-553`).

Consequences with one static Core allowlist:

* `{A,B}` (README:298-302 design): the *baseline* snapshot already carries `B`, the Guard rejects it,
  A is never applied, `_wait_applied` times out with `applied_revision=0`, `_refresh_pins` pins
  revision 0, and `probe_argv` raises (`expect_applied_revision` must be >=1,
  `m3_contract.py:193-196`) -> FAIL for cases 1-4.
* `{A}`: `_toggle("B", True)` is refused by Core with 400 (`collector_not_approved`) -> `_toggle`
  raises -> case 4 FAIL; no Guard rejection reaches the history.

So `guard_rejects_b_only` (`m3_runner.py:561-577`) cannot be satisfied: rejection is snapshot-wide,
so any snapshot carrying B is rejected wholesale, including the one that must first apply A.

**Minimal fix (architect decision required):** either (a) two-phase startup — Core allowlist `{A}`
-> apply A at R, restart Core with `{A,B}` so the allowlist bump produces the
`collector_not_approved` history row while A stays applied at R, then add B; or (b) re-scope case 4
to the documented Core-side rejection and drop `guard_rejects_b_only`; or (c) request a product
change for per-policy rejection. Do not simply pin `{A,B}` and hope.

## 2. Important findings

### I-9 is **not** closed — `burst.seconds` is still the post-stop interval, and the burst-volume gate has no lower bound

`m3_runtime.py:769-776` still computes `"seconds": second_end - stop_time`; the runner gates exactly
that field (`m3_runner.py:359-369`). The client's own runtime is written to the result file
(`m3_traffic.py:67-77, 180-182`), read into `outcome` (`m3_runtime.py:836-844`), and then discarded.
Worse, the client is killed immediately after the Core stop (`m3_runtime.py:752`) so the result file
is often absent, and `messages`/`application_bytes` have **no lower bound** — the "burst within plan"
gate can PASS with 0 s / 0 messages. The round-4 test only asserts `<= 25`
(`test_round4_production.py:277-289`) and is vacuous (fake clock gives 0). This makes the fix-report
claim in §3 ("burst.seconds is now the client's own outcome['seconds']") false. **Fix:** `"seconds":
outcome.get("seconds")`, gate `messages > 0`, and report the post-stop interval separately.

### Residual fabricated pin fallback

`m3_runner.py:208-216`: `_active_policy_id(...) -> prepared.get("policy_id") or "policy-A"`.
`prepare_lab` now returns `policy_id: None`, so this is a literal fabricated id that would be
compared against real samples. Cannot yield a false PASS (it fails closed), but it contradicts C1's
contract. Return `None` and make the `overflow_proof`/`collector_error_evidence` gates NOT RUN when
no pin exists.

### `_wait_applied` ignores `ack["applied"]`; probe expectations can silently become empty

`m3_runtime.py:568-586` refreshes pins from whatever status exists even when the 15 s poll times
out. If `applied_revision` is 0, `probe_argv` raises a plain ValueError -> FAIL
(`m3_contract.py:193-196`) — but if `applied_revision >= 1` and no enabled policy matches,
`policy_ids=()` and both the probe (`guard-mirror-status-probe/src/project.rs:584-598`) and the
coordinator (`m3_samples.py:526-529`) **skip the policy-set check entirely**. Require
`ack.get("applied") is True` and a non-empty pin set before sampling.

### Probe-refusal mapping is too broad

`m3_runtime.py:602-604` raises `ProbeRefusal` for any non-ok probe result; `m3_runner.py:701-708`
maps it to NOT RUN. That includes `tool_pin` (tampered or missing staged probe,
`m3_probe.py:160-162`), `output_missing`, `schema`, and the probe's `usage`/`socket_path`/
`output_path` categories (exit 2). A tampered probe or a harness contract violation should be FAIL,
not "inconclusive". Map by category/exit code; only
`expectation`/`status`/`bracket`/`capture`/`connect`/`rpc` are legitimately NOT RUN.

### I-6 residue: one literal survives and one conjunct is vacuous

`m3_runtime.py:993` still sets `result["readonly_observation"] = True` for the limits case
(ungated, unused), and `pretended_core_http_400` (`m3_runtime.py:990`, gated at `m3_runner.py:596`)
can never be `True` because `_toggle` raises on any non-2xx (`m3_runtime.py:565-566`), so the
conjunct is vacuous. `_last_toggle_status` is never initialised in `__init__` (`_b_toggle_status` at
`:232` is dead). Drop the literal and the dead field; if "Core pretends" is to be detected, capture
the toggle status without raising.

## 3. Prior-finding closure (production code, not tests)

| Finding | Status | Evidence |
|---|---|---|
| **C1** fabricated pins | **Closed** (mod. Important 2/3) | `m3_runtime.py:402-406` (no pins), `568-589` (`_refresh_pins` from real `/mirroring/status`), `596-601` (probe uses them); `m3_runner.py:250-259` (`_resolve_pins`), `259-296`, `342-378`; probe accepts real values and rejects mismatch (`project.rs:575-598`); no wildcard flag (`m3_contract.py:173-199`). Core really returns the created UUID (`service.rs` create -> `PolicyView.id`) and applied>=2 (`repository.rs:695-731`). |
| **C2** one base sequence | **Closed** | `m3_acceptance.py:101-146` per-path sequence from filename + `sample_digests`; `m3_bindings.py:80-135`; `m3_runtime.py:1221-1261`; tests `test_round4_production.py:86-151` (4-sample accept, wrong-sequence refuse). |
| **I-3** compare argv order | **Closed** | `m3_runtime.py:1134-1139` (`compare --lab-root <lab> <before> <after> <out>`); pinned script parses only before positionals (`host-snapshot.sh:206-213`); test `:153-168`. Script untouched. |
| **I-4** partial cgroup leak | **Closed** | `m3_labnet.py:191-213` re-derives scope from token; `m3_runtime.py:349-357` persists `_partial_scope`, `1079-1081` passes it; test `:171-196`. |
| **I-5** removal while PIDs alive | **Closed** | `m3_runtime.py:1088-1096`; test `:199-213`. |
| **I-6** literal evidence | **Partial** | `applied`/`silent_downgrade` derived from history (`m3_runtime.py:1025-1063`), `readonly_observation` derived for the collector case (`:909-919`); residual literal/vacuous conjunct above. |
| **I-7** duplicate collector gate | **Closed** | `reconnect_bounded` gone (`m3_runtime.py:910-923`), gate de-duplicated (`m3_runner.py:454-462`). |
| **I-8** netns/object/epoch | **Closed** | `m3_labnet.py:130-156` (host vs lab inode), `m3_runtime.py:354-357` hard-stop; `m3_samples.py:540-555` + `616` + `694` enforce `013e95e4...` and `epoch_present`/`epoch_id` on every sample. |
| **I-9** burst seconds | **NOT closed** | see Important 1. |
| **I-10** vacuous regressions | **Closed** | real ordering via `_last_window_sequences` (`m3_runtime.py:755-762`) and 14-entry capture (`:278-300`); tests `:291-313`; missing-before refusal still covered (`test_round3_production.py:595-607`). |

## 4. Standing invariants re-verified

Approved probe `b70905c3...` at `/var/tmp/hydra-pinned-20261208/bin/guard-mirror-status-probe`
(`m3_contract.py:27,35-40`); staged copy then execute (`m3_runtime.py:420-461`, `326-336`;
`m3_probe.py:74-109, 156-190`) with size/mode/owner/SHA re-verified **before each sample**
(`m3_probe.py:160`). Same-token lab/evidence roots (`m3_contract.py:152-170`). 0700 dirs and
`O_EXCL 0600` outputs (`m3_runtime.py:66-92`), `run.json` no-clobber (`:1302-1306`). Per-sample
capture health/eligibility/`!no_engine`/epoch/object/revision/policy (`m3_samples.py:558-621,
672-698`). Heap-vs-wire units (`m3_contract.py:202-227`; `m3_runner.py:326-329`). Four-part
overflow conjunction (`m3_samples.py:749-806`); no overflow => NOT RUN (`m3_runner.py:377-391`).
Fixed budgets 12 MiB / 9000 / 25 s / 45 s (`m3_contract.py:231-234`). Owned service allowlist
(`m3_contract.py:270-278`; `m3_runner.py:114-134`). Offline export after cleanup with fail-closed
sanitisation (`m3_runner.py:789-833`; `m3_evidence.py:71-86`; `m3_runtime.py:1194-1219`). `run.json`
matches the acceptance loader (`m3_runtime.py:1274-1307` vs `m3_acceptance.py:58-188`). No caller
SHA/path/probe override (`m3_main.py:36-52`, `m3_contract.py:173-199`). No public fake-runtime
bypass (`m3_main.py:140-146`; `_deps_factory` is unreachable from the CLI). No
route/qdisc/iptables/firewall changes (`m3_labnet.setup_argv`, read-only host capture). **Not
satisfied:** "Guard A-only vs Core A+B via `/mirroring/history`" (C-1/C-2).

## 5. EXECUTABLE_RUNTIME_HARNESS_READY per case

* `saturation-baseline`: **NO** — C-1.
* `saturation-queue-full`: **NO** — C-1; plus I-9 (25 s budget unmeasured) and a plausible in-flight
  timing risk (see §7).
* `saturation-collector-unavailable`: **NO** — C-1.
* `saturation-limits-and-rejection`: **NO** — C-1; plus C-2 (case design unsatisfiable).

**Completable on a real Team2 host today? No.** C-1 makes every case FAIL deterministically; C-2
additionally makes case 4 unsatisfiable even after C-1 is fixed.

## 6. Non-blocking observations

* `m3_host.py:156-158`: preflight `netns_inode_fresh` now only proves the inode is readable — rename
  (the real proof is `prepare_lab`).
* `m3_host.py:134-154`: `route_table_unchanged` is first-read-vs-itself; the real route compare is
  the 14-item host compare.
* `m3_runtime.py:972-976` / `m3_runner.py:546-551`: `fixtures.core_paths`/`guard_trust_paths` are
  self-reported from the harness's own config, not observed from the Guard TOML.
* `m3_acceptance.py:72` uses a string prefix for `production_root` (no separator); `/rootevil` would
  pass.
* `m3_config.py` re-pin of `uid_probe.py` (`a51b7e3b...` -> `6206fe2d...`) is recorded as "changed
  externally"; the interface (`host_capture_report`, 14 entries) is intact (`uid_probe.py:625-640,
  705-849`), but a frozen-helper re-pin should carry its own reviewed delta.
* Deployment prerequisites (not code defects, unverified): the frozen artifacts are absolute operator
  paths (`/home/Technik12345/.guard-build/...`, `m3_contract.py:48-65`) and the probe store is
  `/var/tmp/hydra-pinned-20261208`; both must exist on Team2 or `host_frozen_pins` is NOT RUN and the
  binaries cannot start.

## 7. Genuine defects vs measurement-only NOT RUN

* **Genuine blocking defects:** C-1, C-2.
* **Genuine Important defects:** I-9 (still open), residual `"policy-A"` fallback, `_wait_applied`
  not requiring the ACK, over-broad ProbeRefusal mapping, I-6 residue.
* **Plausible (not proven) case-2 risk:** the continuous client is unthrottled (`requests=200`,
  `m3_runtime.py:814-823`); on a fast veth it can finish within the first 0.05 s progress poll,
  leaving `alive_at_stop`/`client_alive_after_stop` false -> `core_stopped_during_traffic` FAIL.
  Needs either pacing or a much larger plan; only a real run can settle it.
* **Measurement-only NOT RUN (not defects):** no live Guard/Core/collector/echo/BPF execution, no
  privileged network/BPF test, no Team2 run. The 233-test green claim is unverified (no execution).

## 8. Security / boundary assessment

Unchanged: no caller-supplied probe path/SHA/endpoint, no fake-runtime CLI bypass, same-token roots,
0700/0600 O_EXCL no-clobber writes, read-only allowlisted-column export, sanitise-before-export
fail-closed, no route/qdisc/firewall/VPN change. The `_deps_factory` seam is only reachable by import
and refused under `-O`. The findings above are correctness/measurement-integrity, not exploitable
vulnerabilities; the harness still fails closed (no false PASS path was found for
counters/saturation), except that the case-2 "burst within 25 s" gate is vacuous (I-9).

## 9. What the reviewer could not verify

No shell: could not run `run_tests.sh` (233 claim unverified), could not hash the manifest/files,
could not confirm the tree equals the declared candidate, and could not write `review.md` (no write
permission). Did not execute Hydra, open sockets, touch namespaces/BPF, or connect to any VM.