# Python-decided INLINE drop (held verdict) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Python filter rules decide Guard INLINE verdicts: held packets are checked by the bounded Python pool; Match → action; Unknown → the rule's `inspection.on_error` (allow/deny), always counted.

**Architecture:** Engine blocks on `PythonPool::check` (deadline ≤1s) inside `process_packet`; kernel queue buffers arrivals (bounded, overflow counted). No new schema fields — `on_error` is the UI knob ("On inspection error"). Spec: `docs/superpowers/specs/2026-12-11-python-inline-drop-design.md`.

## Global Constraints
- `unsafe_code = "forbid"`; no kernel-crate changes; no proxy-path changes.
- hydra-guard default features unchanged; tests run with `--features kernel,inline`.
- fmt + clippy `-D warnings` after every task; honest NOT RUN discipline on live evidence.
- Do not touch production containers on team1; single inline scope per activation (disable `bazaar-guard` during verification, restore after).

### Task 1: `CompiledSnapshot::rule_action` accessor
**Files:** `crates/hydra-filter-engine/src/lib.rs` (+tests in file)
- [x] RED: test `rule_action(id)` returns the rule's `hydra_domain::Action` for a known id, `None` for unknown.
- [x] GREEN: accessor over the existing `rules: Vec<CompiledRule>`; `cargo test -p hydra-filter-engine`, fmt, clippy. Commit.

### Task 2: blocking checker access from `RuleCoordinator`
**Files:** `apps/hydra-guard/src/inspection/rules.rs`, `apps/hydra-guard/src/inspection/python.rs` (+tests)
- [x] RED: tests for (a) `PythonPool` gains a blocking `check_blocking(handle: Option<Handle>, rule_id, payload) -> PythonOutcome` that delegates to `check` via `Handle::block_on` and returns `Unknown("no_pool")` when the handle is `None`; (b) `RuleCoordinator` exposes `python_checker() -> Option<PythonChecker>` returning pool + the `tokio::runtime::Handle` captured at `set_python_pool` time.
- [x] GREEN: implement; `Handle::current()` captured in `set_python_pool` (called from `app.rs:222` inside the runtime — verify; if outside, capture in the caller). Existing capture-path `dispatch_python` unchanged. Commit.

### Task 3: engine held-verdict path
**Files:** `apps/hydra-guard/src/enforcement/inline/mod.rs` (+counters), `tests.rs`
- [x] RED: engine tests with a real temp-dir pool (`python.rs` test pattern): (1) python Match + `DropPacket` → Drop, `dropped` counter, `rule_hits` includes the rule; (2) all NoMatch → Accept; (3) Unknown (`no_program`) + rule `on_error: allow` → Accept + `checker_fail_allow == 1`; (4) same with `on_error: deny` → Drop + `checker_fail_deny == 1`; (5) regex rule explicitly dropping wins without the checker (no pool calls — pool absent → still Drop); (6) python Match with a non-`DropPacket` action → Accept; (7) no coordinator/pool at all → Unknown disposition applies (fail-open default), not silent accept without counter.
- [x] GREEN: in `process_packet`, after regex evaluation yields non-Drop: fetch `python_rule_ids_for(scope.service_id, transport)`; for each, check payload via `python_checker`; first `Match` decides; `Unknown` applies that rule's `on_error` and returns. Record `stats.hit`/`stats.unknown`. Add `checker_fail_allow`, `checker_fail_deny` to `InlineCounters` + `snapshot()`. fmt, clippy, full lib suite. Commit.

### Task 4: UI verification of the knob for python rules
**Files:** `frontend/src/features/filters/FilterEditorDialog.vue` (only if needed), frontend tests
- [x] Verify a `filter_type: python` filter row opened in the editor (regex tab default) shows "On inspection error"; if the section is conditional on something excluding python, fix the condition and add a bun test assertion. If already shown, no change — record the check.
- [x] `bun test`, `bun run build`. Commit only if changed.

### Task 5: live verification on team1
- [x] Build release, deploy, restart (established scp + ssh-mcp procedure).
- [x] Provision: disable `bazaar-guard`; inline service `inline-py` (host-bound TCP fixture port, e.g. 49630 python echo fixture via systemd-run); python rule (`filter_type: python`, enforce, packet_payload/both) with `on_error: allow`; program `<rule_id>.py` in the guard's configured `program_root` whose `check(payload)` returns True on `PYMARKER[0-9]+` else False.
- [x] Matrix: benign → delivered; PYMARKER payload → dropped (fixture log clean, `dropped` counter, `rule_hits`); program timing out (sleep > deadline variant or raised deadline) → Unknown → allow disposition releases; flip rule to `on_error: deny`, re-apply → same payload dropped + `checker_fail_deny`.
- [x] Cleanup: delete rule/service/program, re-enable `bazaar-guard`, stop fixture, `desired == applied`, `last_error: None`.
- [x] Commit any fixes discovered live. (No code fixes needed; findings recorded: 20 ms deadline < bwrap cold start → lab used 500 ms; program bind → restart to update; SIGTERM shutdown timeout — see live-lab addendum.)

### Task 6: docs + decisions
- [x] `DECISIONS060` (held verdict, on_error resolution, counters, live evidence + NOT RUNs); `docs/guard-userspace-implementation.md` honesty-contract amendment (first-packet enforcement bounded by checker deadline for python-governed scopes); `guard-live-lab-check.md` addendum; filter-engine doc comment ("host decides where those rules run" — packet path now includes guard inline).
- [x] Workspace gates (`cargo test --locked --workspace`, fmt, clippy), push, CI check; final wf-reviewer pass over the range. (wf-reviewer: CHANGES_REQUIRED at 96f52d2 → B1/B2 fixed with RED→GREEN tests in 5a612ca → APPROVE at 5a612ca. CI: 96f52d2 run failed on a pre-existing flaky hydra-proxy FD test (`breaking_a_disk_message_closes_its_file_descriptor`, 5/5 local pass, crate untouched); 5a612ca run pending at delivery — see DECISIONS060.)
