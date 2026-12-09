# Review — M3 harness fix-round10 (persisted verbatim by parent; reviewer sandbox cannot write)

Reviewer session: ses_da806319cffeHcvxpEvOuDm82F (wf-reviewer). Verdict APPROVE_WITH_NOTES.
Parent disposition: notes 1-7 are presentation/coverage gaps with no false-PASS path in any
decisive shape (acceptance fails closed in all of them); NOT blocking for the bounded Team2 run.
Run instruction explicitly requires pre-creating the evidence root per README §7 step 6
(mitigating note 1's residual for this run). Notes kept on the ledger for a future harness round.

---

# Review — M3 harness fix-round10 (B1 + N1/N2/N4/N5/N6)

**Reviewed revision:** on-disk tree `/home/Technik12345/vscodeprojects/ad-hydra/tests/operator/guard-mirror-saturation/` at HEAD `11cb3d6` (harness untracked). Read-only; **no shell** in this session and `/tmp/opencode/...` is `external_directory`-denied, so `fix-round10/prepost.diff`, `fix-report.md` and the RED/GREEN logs are **not independently verified** — I reviewed the resulting tree (the 12 changed files are inferable: `m3_contract`, `m3_host`, `m3_process`, `m3_labnet`, `m3_runner`, `m3_runtime`, `m3_acceptance`, `m3_main`, `README.md`, `test_round10_production.py`, `test_m3_host.py`, `test_m3_process.py`) and treated the parent-verified items (placeholder key, `--accept` branches, N1 comment, truncated/absent/limit-failed proof lines) as established and did **not** re-derive them.

LSP note: diagnostics on `m3_process.CommandResult` and `m3_contract.HOST_PREFLIGHT_SCHEMA` are **stale index artifacts** (both attributes exist: `m3_process.py:35`, `m3_contract.py:416`); I did not treat them as defects.

---

# Verdict: **APPROVE_WITH_NOTES**

No blocking issue. B1 as specified (the operator window assertion and the measured container list must be traceable for a run that PASSed on a human assertion) is genuinely fixed, and no path can turn an unrecorded/unobserved host into a PASS. The notes below include one honest residual of the new *absolute* wording ("every `--execute` run … whatever the outcome") and three test-coverage gaps.

---

## Answers to the priority questions

### Q1 — B1 completeness and honesty

- **Built for every verdict/flag:** the record is produced *before* the preflight branch, so both PASS and NOT RUN cases carry it (`m3_runner.py:836-842`); `run_all` always calls `finalize_run` when the runtime provides it (`m3_runner.py:1096-1108`). ✅
- **Stale/partial record:** `_host_preflight_record` writes every key unconditionally (`.get()` → `None`), so no partial dict can appear (`m3_runner.py:183-217`). The run-level record is the **first** case's (`m3_runtime.py:1615-1620`); because `run_all` stops at the first non-PASS (`m3_runner.py:1057-1059`), all earlier cases are PASS, so a NOT RUN/FAIL record can never shadow a good one. Residual (cosmetic): if the host changes between cases, a *later* case's docker decision/assertion is not in `run.json` — see note 3.
- **Discipline:** `_write_private` = `O_WRONLY|O_CREAT|O_EXCL`, `0600`, fsync (`m3_runtime.py:106-111`, used at `:1642`); no-clobber on an existing `run.json` (`:1643-1644`). ✅
- **Placeholder fails closed:** `recorded: False` → NOT RUN, never PASS (`m3_acceptance.py:245-248`). ✅
- **The one gap — the directory itself (see note 1):** `finalize_run` bails out when the evidence root is not a directory (`m3_runtime.py:1598-1600`), and the **only** place that creates it is `prepare_lab` (`m3_runtime.py:377-385`), which `run_case` skips exactly when the preflight is not satisfiable (`m3_runner.py:843-848`). So on a preflight NOT RUN, `run.json` exists only if the operator pre-created `/root/hydra-mirror-saturation-evidence-<token>` (README §7 step 6, `README.md:489-492`), which the documented procedure does. Otherwise no `run.json` at all (`run_record_written` NOT RUN), i.e. *no* record.
- **PASS logic of the acceptance gate** — as implemented at `m3_acceptance.py:231-299`: record present **and** `recorded is not False` **and** schema match **and** `cgroup_dir` key present **and** `cgroup_delegated` is a bool **and** a structurally complete docker gate **and** no hydra-container without `FAIL` **and** no `PASS` over containers without `declared is True` **and** no `declared is True` over containers without `operator_assertion`. It is **looser** than the parent's summary in three respects (note 3): docker status `NOT RUN` (and even `FAIL` without a hydra list) yields gate `PASS`, `recorded` need not be `True`, and `cgroup_dir: None` / `cgroup_delegated: False` are accepted.

### Q2 — Acceptance pairing (TypeError fix)

Verified: `binding` is normalised to `None` for empty/non-dict (`m3_acceptance.py:105-113`) and **every** subsequent use is `(binding or {})` (`:126,132,149,164,170`); `grep 'binding\['` finds nothing. The real failing shape matches the fix: `finalize_run` writes `"binding": {}` for a NOT RUN case (`m3_runtime.py:1604`). A legitimate record is not rejected (checked the round-10 record shape end-to-end against the gate). Malformed records can pass the *recorded* gate in several non-decisive ways (note 3) — in every such shape the run has <4 bindings, so the aggregate verdict is FAIL/NOT RUN. No false acceptance.

### Q3 — N2 (`executable_missing`)

- Set **only** in the `FileNotFoundError` branch (`m3_process.py:93-98`); the timeout branch (`:86-92`) and the normal branch (`:99-102`) leave it `False`.
- `rc == 127 and executable_missing is True` → `absent`; **anything else** non-zero → `unavailable` → `docker_observation_failed` → NOT RUN (`m3_host.py:247-256`, `m3_runner.py:160-166`). `getattr(result, "executable_missing", False)` means a runner that cannot report the flag fails closed. ✅
- **No other caller is affected:** `127` is interpreted nowhere else (`grep`: only `m3_host.py:252` in production code); the new dataclass field is defaulted, so 5-positional construction stays valid; `as_dict()` is consumed only by `test_m3_process.py:62`; no equality/unpacking of `CommandResult` exists in production code.

### Q4 — N5 (init-cgroup honesty) and N6

- `_init_path` is set **before** the first write attempt (`m3_labnet.py:219-227`), and `destroy` derives the parent from the cached `_scope_parent` (`m3_labnet.py:287-288`, cached at `:194-196`), so the bogus `<init>/<scope>` path can no longer be produced. ✅
- `removed_scope=True` from `FileNotFoundError` now only ever means "that correctly-derived owned path is absent" — not "a mis-derived path that does not exist". ✅
- **Can it strand the harness in a new way?** If `makedirs` + the `cgroup.procs` write succeed and `cgroup.subtree_control` then fails, the PID ends up in `<parent>/hydra-m3-<token>-init` — still hierarchically inside the operator's bounded scope — and is reported twice: `init_cgroup{removed: false, reason: in_use_by_harness_process, released_by: operator_scope_teardown}` plus `reason: init_cgroup_remaining`, `ok: false` (`m3_labnet.py:311-324`), which flows into `cleanup_verified` via `m3_runtime.py:1401-1416`. If the `cgroup.procs` write itself fails, the directory is empty, `rmdir` succeeds, and `orphaned` stays `False` (it requires `removed is False`). The process runs out the (already NOT RUN) case and exits; the empty directory is the operator scope's to trim. No new stranding, no false "clean host".
- N6: `required_launch_command` is present on the limit-write branch (`m3_labnet.py:256-258`). ✅

### Q5 — Invariance

Verified unchanged: `PROBE_SHA256 b70905c3…71ef51` (`m3_contract.py:28`), kernel `013e95e4…d410` (`:68`), `host-snapshot.sh a41300aa…7ea8` with the round-8/UID note (`:173-196`, `test_round8_reuse_pin.py:45`), `12 MiB / 9000 / 25.0 / 45.0 / TINY_QUEUE 65536 B / 16 / OVERFLOW_WINDOW_SAMPLES 3 / OVERFLOW_EMITTED_FLAT_TOLERANCE 0` (`:339-377`), `LAUNCH_COMMAND_TEMPLATE` (`:400-406`), `HOST_GATES` (`:381-392`). **The only new constant is `HOST_PREFLIGHT_SCHEMA` (`:416`).** No caller-supplied override: `docker_opt_in` reaches `HostFacts` only from `--docker-window-safe` (`m3_main.py:174` → `m3_runtime.py:1860`), with no seam key for it; `_deps_factory` still refused in non-debug builds (`m3_main.py:166-167`).

### Q6 — Test quality

19 `test_` functions in `test_round10_production.py` (3+4+2+2+3+2+3), matching the claim. They drive the **real** `HostFacts.preflight`, real `_docker_gate`, real `run_case` + `finalize_run` + `json.load`, real `acceptance.evaluate`, and real `LabNet.create/destroy`; only fs reader/writer, `makedirs`, subprocess results, `stat` and `os.rmdir` are faked — no reimplementation of the logic under test. The plausible pre-fix passers are genuine guards, not weakened assertions: `test_a_genuinely_absent_docker_passes` (round-9 `rc127 → absent → PASS` produced the identical assertions — it now pins that the N2 tightening must not break genuine absence), `test_the_dry_run_states_no_declaration_without_the_flag`, and possibly `test_a_list_at_the_cap_is_not_marked_truncated` (pins the `>` not `>=` boundary). The round-10 edit to the existing `test_m3_host.py:180-186` **tightened** it (`missing=True` added) rather than loosening it. I cannot confirm the exact 17-RED / 2-pass split without the log.

---

## Non-blocking notes

**1. `run.json` is not guaranteed on a preflight NOT RUN — the new absolute wording is conditional (the one residual of B1).** `m3_runtime.py:1598-1600` refuses to write if the evidence root is absent; the root is created only at `m3_runtime.py:377-385` (`prepare_lab`), which is skipped on a host-preflight NOT RUN (`m3_runner.py:843-848`). Trigger: `--execute` on a host where any preflight gate is NOT RUN (root/undelegated/memory/docker standing without `--docker-window-safe`) and the operator did not pre-create `/root/hydra-mirror-saturation-evidence-<token>` as README §7 step 6 instructs. Observed/reasoned failure: `finalize_run` → `evidence_root_missing`, no `run.json`, `run_record_written` NOT RUN, and the measured container list / declaration is not on disk. Impact: acceptance still fails closed ("run.json missing" → NOT RUN), so there is no false PASS, but `README.md:381-384` and `m3_main.py:62-65` state the recording unconditionally. Cheap correction: create + `_private_dir`-check the evidence root at the start of `main`/`run_all` (before the first case) so the placeholder/record always has a home, and/or qualify "whatever the outcome". Note the placeholder at `m3_runtime.py:1621-1626` is reachable *only* when that directory already exists.

**2. `--accept` never surfaces `host_preflight` for a run that stopped at the preflight.** `m3_acceptance.py:93-97` returns at `case_count` before `_host_preflight_gate` (`:225`). Since `run_all` breaks on the first non-PASS (`m3_runner.py:1057-1059`), a preflight-NOT-RUN `run.json` has exactly one case, so the summary never prints the docker window — precisely when it matters most. The record is in the file and `m3_main._result_text` prints it at execute time (`m3_main.py:196-207`), so this is presentation, not integrity. Suggest evaluating the preflight gate before the `case_count` early return.

**3. Acceptance gate laxness (not decisive, but worth tightening).** `m3_acceptance.py:278-290`: a docker status of `NOT RUN` — and even `FAIL` if `hydra_containers` is empty — yields `host_preflight_recorded: PASS`; `:245` only checks `recorded is False` (so a record with no boolean `recorded` proceeds); `:252-255` accepts `cgroup_dir: None` and `cgroup_delegated: False`. Also `docker_gate.detail` is never cross-checked against `docker_observation` (a record whose gate says `PASS/[]` while `docker_observation.hydra_containers` is non-empty is accepted). Every realistic instance coincides with a <4-binding run whose aggregate verdict is already FAIL/NOT RUN, hence non-blocking. If you want the gate to mean "the window decision was auditable", require `recorded is True`, `isinstance(cgroup_dir, str)`, `cgroup_delegated is True`, and a `PASS`/`NOT RUN` status with a `reason`.

**4. The fail-closed placeholder is untested.** `m3_runtime.py:1621-1626` and `m3_acceptance.py:245-248` have no assertion: `test_prodpath_round2.py:212` calls `finalize_run(results=[])` but asserts only `runtime`/`ok`/mode, and `test_round10_production.py:256-261` covers only the *missing-key* branch. Suggested pair: `finalize_run(results=[])` → `payload["host_preflight"] == {schema, recorded: False, reason: host_preflight_not_reached}`, then `evaluate` over that tree → `host_preflight_recorded` NOT RUN.

**5. No end-to-end `--accept` test over a real `finalize_run` payload.** The round-10 acceptance tests hand-build `run.json` (`test_round10_production.py:205-217`); the TypeError this round fixed is only exercised by the synthetic `binding: {}` shape. `_run_and_finalize` already returns the payload (`:152-160`) — feeding it to `acceptance.evaluate` would have caught the original crash directly and would pin the real 1-case shape.

**6. Minor test/doc honesty.** `test_run_json_is_private_and_records_the_schema` (`:196-201`) asserts schema/`recorded` only, not `0600`/`O_EXCL`, despite its name (mode is covered at `test_prodpath_round2.py:216`). `m3_main._result_text` does not print the `run_record_written` gate, so when `run.json` is not written the operator only notices an absent `run.json:` line (`m3_main.py:208-210`) — relevant to note 1. `README.md:381-403` documents only the recorded shape; the `recorded: false` placeholder and its NOT RUN consequence are undocumented.

**7. Optional, pre-existing.** `run.json` is written *after* `sanitize_before_export` and is not covered by any hash/binding, so the new B1 evidence rests on the `0700` root-owned evidence directory rather than a digest. It now carries operator-controlled Docker strings, bounded at 64 × 4 × 128 chars — bounded and non-secret, so acceptable as-is.

---

## Missing evidence (would not change the verdict, but is unverified by me)

1. `fix-round10/prepost.diff` — I reviewed the resulting tree, not the delta; a change outside the 12 files above would not have been noticed.
2. `fix-round10/logs/*` — so the 17-RED/2-pass split, the exact RED error for each new test, and the "green suite" count are taken from the parent, not re-verified.
3. I ran no test (`no shell`); static reading plus stale-safe LSP inspection only.

Task ID: `m3 harness fix-round10`; reviewed revision: on-disk tree at HEAD `11cb3d6` (harness untracked). Verdict: **APPROVE_WITH_NOTES** (blocking: none; notes 1–7 above).
