# Scoped re-review round 3 — M3 mirror-saturation harness

Persisted by the parent architect on 2026-12-08 from the reviewer's returned content, because the
reviewer sandbox denied writes to `/tmp/opencode` (`external_directory`). Content is verbatim.

## Review-scope limitation (recorded by parent)

The reviewer could not read `/tmp/opencode/...` inputs (fix-report, review-package,
field-to-producer-contract, prepost.diff, fix-round3.patch, manifests, logs, snapshots, round-1/2
reviews, probe review) and could not run shell. The review therefore covers the **current
repository tree at HEAD `11cb3d64fa8eade6c948bd65c7c8fa823bee491a`**, not a verified round-3
revision/diff. Manifest/hash claims and the "216 green" claim were not verified, and the tree was
not proven equal to the declared round-3 candidate. Findings are static and reproducible from the
cited lines.

---

**Verdict: REQUEST_CHANGES** (harness approval only — no runtime, counter, saturation, full-mirror
or release approval).

## 1. Round-2 blocker closure (production code, not tests)

| Blocker | Status | Evidence |
|---|---|---|
| R2-C1 sample-budget consistency through `run_case` | **Closed (code)** | `m3_runner.py:651-658` builds `plan_burst`/`sampling_plan` from `prepared` and passes them to all three traffic cases; `m3_contract.py:439-451` refuses out-of-range interval/count; `worst_case_sample_budget()` 103 <= `SEQUENCE_TOTAL_BUDGET` 900 <= 1000. Case 4 is `traffic:"none"` and gets `None` (no traffic, 2 samples) — acceptable. |
| R2-C2 staged verified lab copy executed | **Closed** | `m3_runtime.py:310-318` stages then `bind_tool(self._probe_tool())`; `m3_probe.py:156-168` executes `self._tool_path` (bound) and re-verifies size/mode/owner/SHA before each sample; `m3_runtime.py:392-433` verifies the staged bytes. No private-attribute *patching* in tests (only reads of `rt._db()` / `rt._probe_tool()`). |
| R2-C3 pressure window before release/recovery/restart | **Closed** | `m3_runtime.py:705-711`: window -> core-down sample -> `collector.release` -> `_poll_recovery` -> `_start_core`. |
| R2-C4 valid unicast hosts on the /30, real veth traversal | **Closed (code)** | `m3_contract.py:104-113` `.9/.10` on `192.0.2.8/30`; `m3_labnet.py:54-61` assigns both, no `lo` target; client sends to `.10` on-link via `lab1`->`lab0`. (`m3_labnet.py:8` docstring still says `192.0.2.11/30` — stale comment, code is correct.) |
| R2-C5 full 14-item host snapshot, fail-closed, no routes-only substitute | **Closed (code)** | `m3_runtime.py:260-282` uses pinned `host-snapshot.sh capture` + `uid_probe.host_capture_report`; `:1043-1048` refuses a missing before/after (no after->before fallback); `m3_evidence.py:244-296` requires all 14 entries + compare map. (See Important-3 for the compare-flag defect.) |

Important items: cgroup join is enforced (`m3_runtime.py:473-480` raises), sequence exhaustion maps
to NOT RUN (`m3_runner.py:664-677`), recovery uses a real echo (`:811-823`). **Not** satisfied:
partial-prepare cgroup teardown (Important-4) and "remove only after owned PIDs are dead"
(Important-5).

## 2. Critical findings

### C1 — Probe expectation pins are hardcoded constants, not derived from the Core ACK; every real sample is refused -> all four cases FAIL

`m3_runtime.py:375-378` returns `policy_id:"policy-A"`, `expect_applied_revision:1`,
`expect_policy_ids:("policy-A",)` from `prepare_lab`, i.e. **before** any policy exists. These flow
into the probe (`m3_runtime.py:544-548` -> `m3_contract.py:190-195` ->
`--expect-applied-revision 1 --expect-policy-id policy-A`) and into the coordinator's own pins
(`m3_runner.py:642-646` -> `m3_samples.py:523-529`).

Two independent mismatches with the actual product:

* **Policy id.** Core generates `uuid::Uuid::new_v4()` (`apps/hydra-core/.../service.rs:260`),
  returns it as `PolicyView.id` (`dto.rs:354`), sends it in the snapshot, and the Guard reports it
  (`apps/hydra-guard/src/grpc/mirror.rs:118`). The approved probe rejects any observed id not in
  the expected set (`tests/operator/guard-mirror-status-probe/src/project.rs:592-595`,
  `ExpectedPolicyUnexpected`).
* **Applied revision.** `bump_revision` runs on policy create and on toggle (`repository.rs:615`,
  `:675`), and `MirrorSnapshot.revision` is that global value (`repository.rs:803-820`). After
  `_create_policy("A")` + `_toggle("A", True)` (`m3_runtime.py:646-648`, `:677-679`, `:883-885`)
  the applied revision is >=2, never 1.

Reproduction (pure, no runtime): build a `prepared` whose ids/revision are Core-shaped (UUID id,
applied 2) and drive `run_case`; `_sample` -> `ProbeRunner.sample` returns
`{"ok":False,"category":"expectation"}` -> `m3_runtime.py:549-552` raises `RuntimeContractError`
-> `m3_runner.py:664-677` records `case_exception` **FAIL**. Even with the CLI flags removed,
`approved_sample` rejects the same samples on the policy-set and revision pins.

Impact: on a real Team2 lab the harness deterministically FAILs all four cases (no false PASS — it
is fail-closed — but the run is unusable, and the gates `queue_at_record_bound` /
`collector_error_evidence` also raise `SampleError` on the missing `policy-A`).

Minimal fix: drop the fabricated pins from `prepare_lab`; after `_wait_applied`/`_create_policy`,
record the real `applied_revision` and the created policy id(s) in `self._active_pins`, use them in
`_sample`, and return them in the case result so `run_case` builds `pins` from actual state (or
omit `--expect-*` and pin only on sample-internal consistency plus equality to the ACK).

### C2 — `--accept` validates every sample against one base sequence -> deterministic FAIL on a complete run

`m3_acceptance.py:120-124` uses `binding["sequence"]` (the case's *lowest* sequence,
`m3_runtime.py:1152`) as `expected_sequence` for **every** path in `item["sample_paths"]`, and
`finalize_run` writes *all* of the case's samples (`m3_runtime.py:1193-1199`). A baseline case has
4 samples; `samples.parse_sample` raises `sample.sequence N != filename M` for N!=M
(`m3_samples.py:479-482`), so the `samples` gate is FAIL.

Reproduction: `run.json` from a passing baseline case (`sample_paths` = sample-0..3,
binding.sequence 0) -> `evaluate()` -> `samples: FAIL`. The acceptance test only ever builds one
sample per case (`test_m3_acceptance.py:44-69`), so this is untested.

Impact: the harness cannot approve a correct run (fail-closed false negative). Minimal fix: derive
the expected sequence per path from the filename (or iterate `zip(sample_paths,
binding["sample_sequences"])`).

## 3. Important findings

**I-3 `host-snapshot.sh compare --lab-root` is silently ignored.** `m3_runtime.py:1053-1057` calls
`compare <before> <after> <out> --lab-root <lab>`, but the pinned script only parses `--lab-root`
*before* the positional args (`tests/operator/guard-identity/evidence/host-snapshot.sh:206-213`);
the first non-flag (`before`) breaks the loop, so `LAB_ROOT_ARG` stays empty and the lab-root line
filtering of `production-pids.txt` (`:169`) is never applied. Fail-closed (a lingering owned
process line yields `production_pids:false` -> FAIL), but the documented "compare with
`--lab-root`" claim is false. Fix: pass `--lab-root` before the positionals (or fix the script's
parse order in a separately reviewed change; the script is pinned, so prefer the caller).

**I-4 Partial `prepare_lab` leaks the owned cgroup scope.** `m3_labnet.py:141-155` creates the
cgroup dir then writes limits; on a write failure `create` returns `stage:"cgroup"` with the
scope, but `m3_runtime.py:328-333` raises and discards it, and `cleanup` calls
`labnet.destroy(token, None)` (`:1004-1008`), which skips the `rmdir` because `scope is None`
(`m3_labnet.py:172-183`). The netns/veth are torn down by token; the cgroup directory is not. Fix:
persist the scope path (or re-derive it from token + `current_cgroup_dir`) and remove it in
`destroy`.

**I-5 Cleanup removes the lab root even if owned PIDs are still alive.** `m3_runtime.py:992-1013`
stops children, then **unconditionally** `_remove_owned_state(...)`; `stopped["ok"]` is only used
for the `cleaned` flag. This contradicts the stated contract ("removes staged probe and collector
controls only after owned PIDs are dead"). The independent `verify_cleanup` catches the live PID
and fails the gate, so no false PASS, but the stated ordering is not implemented. Fix: skip
`_remove_owned_state` when `stopped["ok"]`/collector stops are false, keep evidence, and fail the
gate.

**I-6 Self-asserted ("hardcoded") evidence fields still gated.** `m3_runtime.py:981-987` returns
`applied:False`, `silent_downgrade:False` literally; `:925` `pretended_core_http_400:False`;
`:857` `readonly_observation:True`. The runner gates on these (`m3_runner.py:533-547`, `:562-567`,
`:425-431`), so those conjuncts are vacuous. The B-rejection is still fail-closed because
`error_code`/revision must match the real history, but the fields should be derived (e.g.
`applied` from the history entry, `silent_downgrade` from `desired!=applied` plus the history
entry).

**I-7 `reconnect_bounded` is mislabelled.** `m3_runtime.py:861` sets it from
`collector_error_evidence(...)["consistent"]` — the same evidence already required by
`last_error_present`/`sink_drop_delta_positive` — not from any reconnection observation. Rename to
what it measures or drop the gate.

**I-8 `netns_inode_fresh` is vacuous; `object`/`epoch` not pinned per sample.** `m3_host.py:156`
compares `/proc/self/ns/net` to its own first read (always equal); it does not prove the created lab
netns is fresh. `m3_samples.py:496-537` checks `kernel_object_sha256`/`epoch_id` *stability* only —
never equality to `013e95e4...` or `epoch_present:true` (indirectly covered by the Guard
TOML/`--check` and host pins, so not a false PASS, but the per-sample claim "object/epoch enforced"
is overstated).

**I-9 Queue-full `burst.seconds` is not the burst duration.** `m3_runtime.py:702/718` computes
`second_end - stop_time`, i.e. the time *after* Core stop until the result file is read — not the
client's runtime. The 25 s budget (`m3_runner.py:332-339`) is therefore not measured for this case;
the client's own `UdpEchoFixture.run` bound is not propagated. Fix: report the client's
`outcome["seconds"]` (and gate it) alongside the post-stop interval.

**I-10 Round-3 regressions for R2-C3/R2-C5 are vacuous.** `test_round3_production.py:440-452` only
asserts `queue_window_provenance` exists (nothing about ordering vs `collector.release`), and
`:469-482` only asserts that a capture and a compare argv occurred (nothing about 14 entries,
missing-before, or the compare map). A regression that reordered the window after release, or
replaced the snapshot with routes-only, would still pass. Fix: assert the call sequence/order and
the 14 manifest entries in the captured argv/output.

## 4. Non-blocking observations

* `m3_labnet.py:8` docstring says client `192.0.2.11/30` (broadcast); code uses `.9` (correct) —
  fix the comment.
* `m3_runner.py:667-677`: any post-lab exception (including a probe `exit 3` inconclusive/capture
  refusal) is mapped to **FAIL**, while README §3/§6 say an ineligible sample is **NOT RUN**.
  Consider mapping typed probe refusals to NOT RUN.
* `_deps.traffic` / `_deps.export` are constructed but unused (`m3_runtime.py:1439-1441`).
* `run_limits` samples are recorded but never schema-validated by the runner (`m3_runner.py:474-577`),
  unlike the other cases.

## 5. `EXECUTABLE_RUNTIME_HARNESS_READY` per case

* `saturation-baseline`: **no** (C1: every probe sample refused).
* `saturation-queue-full`: **no** (C1; plus I-9 unmeasured burst bound).
* `saturation-collector-unavailable`: **no** (C1; I-7 mislabel).
* `saturation-limits-and-rejection`: **no** (C1; plus C2 blocks the acceptance verdict).

## 6. Genuine defects vs measurement-only NOT RUN

* **Genuine defects (must fix before any run):** C1, C2, I-3...I-6, I-9, I-10.
* **Measurement-only NOT RUN limits (not defects):** no runtime/counter/saturation/full-mirror
  evidence exists; privileged network/BPF tests and the Team2 VM run are NOT RUN; the reviewer
  could not execute the pure suite, so the "216 green" claim is unverified. None of these is a PASS.

## 7. Security / boundary assessment

No new attack surface: no caller-supplied probe path/SHA/endpoint, no fake-runtime CLI bypass
(`m3_main.py:140-147`), same-token derived roots, 0700/0600 no-clobber writes, read-only DB export
of allowlisted columns only, sanitisation before export and fail-closed, no
route/qdisc/firewall/VPN change. The findings are correctness/measurement-integrity, not
exploitable vulnerabilities; the harness fails closed in every case found.

---

**Artifact note:** the required file
`/tmp/opencode/guard-mirror-saturation-review-20261206/scoped-rereview-round3.md` could not be
created by the reviewer (external-directory write denied); this file is the persisted content.
