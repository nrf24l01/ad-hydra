# Sploitgen editor Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Turn "Create exploit" into an editor with four tabs (`requests`, `pwntools`, `adkit`, `raw`), value/step edits, seed and shuffle, Test against all teams and Add to Farm, with flag ids removed everywhere.

**Architecture:** The analysis (`http → values → plan`) is unchanged. Each tab is a renderer that turns the same `Plan` into Python; edits, seed and shuffle act on the plan. The `adkit` tab moves logic into `adkit.run(plan)`. `raw` splices replaced values into the captured bytes. Loops are checked against the recorded run without any network. Farm writes `adkit.py` beside a generated exploit and runs it once per enabled team.

**Tech Stack:** Rust (axum, utoipa, rusqlite through the existing `Database`), Python (`adkit.py`, generated scripts), Vue 3 + TypeScript + Bun, GitHub Actions.

**Spec:** `docs/superpowers/specs/2026-12-17-sploitgen-editor-design.md`

## Global Constraints

- Core never starts a Python process inside a request. `compile()` is removed; `syntax_ok` is `null`.
- `unsafe_code = "forbid"`; CI runs `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, `cargo test --workspace --locked`, `scripts/check-contracts.sh`, `python3 scripts/generate-frontend.py --check`, `python3 scripts/check-architecture.py`.
- Only Core owns SQLite. No new permanent process. No relay. No flag ids anywhere.
- A loop is printed as a loop only when every changing value passes its check; the notes say "checked against the recorded run", never "verified".
- The output script never contains the captured client or server IP. A captured address inside a body produces a note; `raw` refuses such a stream with `invalid`.
- Generated files are never hand-edited: regenerate `contracts/openapi.yaml` with `cargo run --locked --quiet -p hydra-core -- openapi`, then `python3 scripts/generate-frontend.py`. Build the frontend first (`bun run --cwd frontend build`) or Core's build script rejects the stale bundle.
- Runtime and network verification only on the team1 VM through SSH MCP in an isolated fixture. Never touch production containers on team1.
- Preserve the untracked `reports/` directory; never stage it. Commit on `main` by path after each task's checks.

## Review Focus

1. **A stream whose request body contains the client or server address** must not reach any tab's script as an address, and `raw` must refuse rather than splice. (Task 5, `raw_refuses_a_body_holding_a_captured_address`.)
2. **A body with no replaced value** must be sent whole in every tab; an empty body expression must never mean "no body". (Task 5, `raw_sends_an_unreplaced_body_whole`.)
3. **A loop whose counter does not fit every recorded iteration** (a skipped number, a changed width) must stay expanded and be named. (Task 3, `a_counter_that_fails_one_iteration_stays_expanded`.)
4. **Shuffle with a one-field body or a nested JSON body** must produce a valid script in every tab and never a `shuffle=` call argument. (Task 4, `shuffle_reaches_every_tab_without_a_call_argument`.)
5. **Add to Farm without `host_runtime`** must fail with Farm's own "host runtime not configured" on the first run, not with a confusing import or flag-id error; the window shows the run's error. (Task 7, `farm_exploit_runs_and_reports_flags_and_errors`.)

---

### Task 1: Remove flag ids

**Files:**
- Modify: `apps/hydra-core/src/modules/traffic/exploit/{values,names,plan,render,adkit}.rs`, `adkit.py`, `adkit_test.py`, `e2e_tests.rs`, `edit_tests.rs`, `plan_tests.rs`, `names.rs` tests
- Modify: `frontend/src/features/traffic/ExploitDialog.vue` (the `HYDRA_FLAG_IDS` note)

- [ ] **Step 1: Write the failing tests.** In `edit_tests.rs` change `flags_flag_ids_and_timestamps` to assert `kind_at(&analysis, "body.flag_id") == None` (an ordinary value). In `plan_tests.rs` rename `setup_and_exploit_are_split_at_the_first_flag_id` to `requests_are_printed_once_in_order` and assert `made.setup.len() == 3` and `made.exploit.is_empty()`. In `e2e_tests.rs` delete `.env("HYDRA_FLAG_IDS", "flag-1")` from both end-to-end runs. In `adkit_test.py` replace `test_flag_ids_come_from_the_environment_or_a_file` with `test_has_no_flag_ids(self): self.assertFalse(hasattr(adkit, "flagids"))`.
- [ ] **Step 2: Run** `cargo test --locked -p hydra-core --lib modules::traffic::exploit` and `python3 -m unittest adkit_test` — expect FAIL (the loop still needs a flag id; `flagids` still exists).
- [ ] **Step 3: Remove.** `Kind::FlagId` and its `name`/`parse`/choices entries; `names::Field::FlagId` and its dictionary; the `flag_steps`/`first_flag` split in `plan::plan` (all steps go to `setup`, `exploit` stays empty, `single` is not reintroduced); in `render.rs` the `for flag_id in adkit.flagids():` line (de-indent the body by one level) and the `"flag_id"` choice; `adkit.flagids()` and its `__all__` entry; the window's note sentence about `HYDRA_FLAG_IDS`. A `flag_id`/`flagid` field is now sent as captured.
- [ ] **Step 4: Run** the same two commands — expect PASS.
- [ ] **Step 5: Commit** `exploitgen: remove flag ids; the script runs once`

### Task 2: `compile()` out of the request path, `shuffle` as plan order

**Files:**
- Modify: `apps/hydra-core/src/modules/traffic/exploit/render.rs`
- Modify: `apps/hydra-core/src/modules/traffic/http.rs` (`ExploitInput` doc)
- Test: `apps/hydra-core/src/modules/traffic/exploit/e2e_tests.rs`

- [ ] **Step 1: Write the failing tests.** `shuffle_never_becomes_a_call_argument`: `Options { shuffle: true, ..options() }`, assert `!script.contains("shuffle=")`. `compile_is_not_run_in_the_request`: assert `exploit.syntax_ok == None` and `exploit.notes.iter().any(|n| n.contains("not compiled"))`.
- [ ] **Step 2: Run** `cargo test --locked -p hydra-core --lib modules::traffic::exploit::e2e_tests` — expect FAIL (`shuffle=True` is written; `syntax_ok` is `Some`).
- [ ] **Step 3: Implement.** Delete `compile`; set `syntax_ok: None`; push the note "Core does not compile the script. The first Farm run shows a syntax error." In `request_call` drop the `shuffle=True` argument; when `options.shuffle` and the body is form or JSON, `body()` emits `adkit.shuffled([(bytes, value), …])` pieces instead of a concatenation. The `ExploitInput.shuffle` doc says it orders form and JSON parts.
- [ ] **Step 4: Run** — expect PASS, and the end-to-end test still prints the flag with shuffle on (add `shuffle: true` to a copy of `options()` in that test).
- [ ] **Step 5: Commit** `exploitgen: order shuffled parts in the plan and stop compiling in the request`

### Task 3: Loop check against the recorded run; one `N` per loop

**Files:**
- Modify: `apps/hydra-core/src/modules/traffic/exploit/sources.rs`, `render.rs`
- Test: `apps/hydra-core/src/modules/traffic/exploit/e2e_tests.rs`

- [ ] **Step 1: Write the failing tests.** `a_counter_that_fails_one_iteration_stays_expanded` (transfers whose `id` jumps: `op0000, op0001, op0003, op0004, op0006…`): `script.matches("\"/transfer\"").count() == 6` and the notes name `body.id`. `server_state_must_appear_in_every_previous_response` (one iteration's response lacks the value): expanded. `two_loops_get_their_own_counts`: a stream with two separated runs of transfers; `script.contains("N = 12") && script.contains("N2 = 12")` and no `N3`.
- [ ] **Step 2: Run** — expect FAIL (one failing check and one `N`).
- [ ] **Step 3: Implement.** `sources::classify` takes the recorded values and responses: `counter` must equal `Counter::at(i)` for every `i`; server state must appear in *each* previous iteration's response. `render::script` names loop *k*'s count `N` (`k == 1`) else `N{k}`, and the loop body uses that name.
- [ ] **Step 4: Run** — expect PASS.
- [ ] **Step 5: Commit** `exploitgen: check every loop against the recorded run and give each loop its own count`

### Task 4: `pwntools` renderer

**Files:**
- Create: `apps/hydra-core/src/modules/traffic/exploit/render/{mod,requests,pwntools}.rs` (split `render.rs`: shared views/report/notes in `mod.rs`, today's statements in `requests.rs`)
- Modify: `apps/hydra-core/src/modules/traffic/exploit/mod.rs` (`Backend` reaches `render`)
- Test: `apps/hydra-core/src/modules/traffic/exploit/e2e_tests.rs`, `adkit_test.py` (the `Tcp` stubs)

**Interfaces:**
- Produces in `render/mod.rs`: `pub fn render(units, analysis, plan, options) -> Result<ExploitView, Error>` dispatching on `options.backend.unwrap_or(Backend::Requests)`; `pub(crate) fn declarations(...)`, `headers`, `cookies`, `rule_literal`, `redact` shared by tabs; `ExploitView.packages` = the tab's packages (`requests` → `["requests"]`, `pwntools` → `["pwntools"]`, `adkit` → `["requests"]`, `raw` → `[]`).
- `pub(crate) fn length_fields(step: &Step) -> Vec<(Range<usize>, usize, bool)>` in `render/mod.rs`: offsets where a 2- or 4-byte integer in `step.bytes` equals the length of the bytes after it, `(range, width, little_endian)`.

- [ ] **Step 1: Write the failing test.** `pwntools_tab_sends_bytes_and_waits_for_the_answer`: with the captured stream, `Options { backend: Some(Backend::Pwntools), ..options() }`; the script starts with `from pwn import *`, contains `remote(HOST, PORT)`, only `b"…"` literals for the body, `recvuntil(` on the response's first bytes, and `packages == ["pwntools"]`. It runs end to end when `pwntools` is installed, else prints SKIPPED.
- [ ] **Step 2: Run** — expect FAIL (`Backend::Pwntools` is refused as not available).
- [ ] **Step 3: Implement.** `render/pwntools.rs`: `context.log_level = "error"`; `io = remote(HOST, PORT)`; one `io.send(b"…")` per step with the body as bytes; `data = io.recvuntil(b"HTTP/1.1 ")` then `io.recvall(timeout=1)`; `adkit.FLAG.collect(data)`; a length field as `p16/p32/u16/u32(len(body))`; the name-taken retry as in `requests`. Drop the "only the requests backend is available" refusal for `Pwntools`.
- [ ] **Step 4: Run** — expect PASS.
- [ ] **Step 5: Commit** `exploitgen: pwntools tab`

### Task 5: `raw` renderer, byte for byte

**Files:**
- Create: `apps/hydra-core/src/modules/traffic/exploit/render/raw.rs`
- Test: `apps/hydra-core/src/modules/traffic/exploit/e2e_tests.rs`

- [ ] **Step 1: Write the failing tests.** `raw_tab_sends_the_captured_bytes`: the request line and headers exactly as captured (minus tool headers), the body as captured with replaced values spliced; `packages == []`; no `import requests`, no `import adkit` (the script carries the flag search inline). `raw_refuses_a_body_holding_a_captured_address`: body `host=10.1.2.3` with `client_address = "10.1.2.3"` → `Err(Error::Invalid(_))`. `raw_sends_an_unreplaced_body_whole`. `raw_length_field_becomes_len`: a body `\x05\x00hello` → `len(body)` in place of `\x05\x00`.
- [ ] **Step 2: Run** — expect FAIL (`Backend::Raw` refused).
- [ ] **Step 3: Implement.** `render/raw.rs`: `import socket, re, sys, time, urllib.parse`; one `socket.create_connection` per run; `sock.sendall(b"…")`; `recv` until the socket closes or the timeout; flag search on body and headers; the name-taken retry written out; a length field as `len(rest).to_bytes(2, "little")`. `ExploitView.raw_view: Vec<RawLine>` (offset, 16 bytes hex, text, replaced ranges) returned with the script so the window can draw it.
- [ ] **Step 4: Run** — expect PASS.
- [ ] **Step 5: Commit** `exploitgen: raw tab, byte for byte`

### Task 6: `adkit` tab (`adkit.run(plan)`)

**Files:**
- Modify: `apps/hydra-core/src/modules/traffic/exploit/adkit.py`, `adkit.rs` (`Config` gains the plan), `render/mod.rs`
- Create: `apps/hydra-core/src/modules/traffic/exploit/render/adkit_tab.rs`
- Test: `adkit_test.py`, `e2e_tests.rs`

- [ ] **Step 1: Write the failing tests.** `adkit_test.py`: `test_run_sends_steps_and_returns_flags` (a stub `Http`; plan with two steps and one `issued` rule; returns the flags; a taken name is retried; `shuffle` orders parts). `e2e_tests.rs`: `adkit_tab_runs_the_plan_from_the_library`: `script.contains("adkit.run(")`, `script.lines().count() < 40`, packages `["requests"]`.
- [ ] **Step 2: Run** both — expect FAIL.
- [ ] **Step 3: Implement.** `adkit.run(plan: dict, host: str, port: int) -> list[str]`: reads `plan["accounts"]` (shaped declarations), `plan["steps"]` (target, headers, body parts with `var`/`lit`, `extract` rule, `retry_taken`), runs them once, returns flags. The tab writes `PLAN = json.loads('''…''')` then `for flag in adkit.run(PLAN, HOST, PORT): print(flag)`. The plan JSON carries no captured address.
- [ ] **Step 4: Run** — expect PASS.
- [ ] **Step 5: Commit** `exploitgen: adkit tab runs a plan from the library`

### Task 7: Farm writes `adkit.py` beside a generated exploit

**Files:**
- Modify: `apps/hydra-core/src/modules/farm/service.rs` (`Manifest.generated: bool`, default false), `apps/hydra-core/src/infrastructure/host_process.rs`
- Test: `apps/hydra-core/src/modules/farm/tests.rs`, `host_process.rs` tests, `apps/hydra-core/src/modules/traffic/exploit/route_tests.rs`

**Interfaces:**
- Produces: `Manifest { …, generated: bool }` (`#[serde(default)]`, not part of `runtime_binding`); `host_process` writes `adkit.py` (the embedded `SOURCE`, rendered with the stream's flag pattern) mode 0o600 beside `exploit.py` when `generated`. `hydra-exploitgen` is not a crate; the source stays in `traffic::exploit::adkit::SOURCE` and `host_process` reads it through a `pub(crate)` re-export.
- Produces route: `POST /api/v1/traffic/flows/{id}/exploit/farm` body `ExploitInput + { name: String }` → `ExploitFarmView { exploit_id, version, backend, packages }`; audit `exploitgen.farm`.

- [ ] **Step 1: Write the failing tests.** `host_process.rs`: `generated_exploit_gets_adkit_beside_it` (the directory holds `adkit.py` containing `FLAG_PATTERN = "<stream pattern>"`) and `ungenerated_exploit_gets_no_adkit`. `farm/tests.rs`: `generated_defaults_false_and_does_not_change_the_binding`. `route_tests.rs`: `exploit_farm_saves_the_tab_as_an_exploit` (needs `host_runtime`; asserts one exploit with the stream's `service_id`, the tab's packages, `generated == true`).
- [ ] **Step 2: Run** `cargo test --locked -p hydra-core --lib` — expect FAIL (no field, no route).
- [ ] **Step 3: Implement.** Add the field with `#[serde(default)]`; in `host_process.rs` after `exploit.py` is written, `if job.manifest.generated { write adkit.py }`. Add the route in `traffic/http.rs`: calls `farm.upload(actor, id, version, script bytes)`, then `farm.exploit(actor, Exploit { id, version, manifest: Manifest { runtime: "python", mode: "per_target", timeout_seconds: 60, memory_mib: 64, cpu_percent: 50, python_packages: packages, generated: true }, target_ids: [], service_id: Some(stream's service), team_ids: [], interval_seconds: None, … })`. `raw` saves `generated: false`.
- [ ] **Step 4: Regenerate contracts** (`cargo run … openapi > contracts/openapi.yaml`, `python3 scripts/generate-frontend.py`), then run `scripts/check-contracts.sh` — expect PASS.
- [ ] **Step 5: Commit** `feat(farm): adkit beside a generated exploit and Add to Farm`

### Task 8: The editor window

**Files:**
- Rewrite: `frontend/src/features/traffic/ExploitDialog.vue` (rename `SploitgenDialog.vue`; update the import in `TrafficPage.vue`)
- Modify: `frontend/src/features/traffic/exploitApi.ts`
- Test: `frontend/tests/exploit-api.test.ts`

**Interfaces:**
- Consumes: `POST …/exploit` with `{ edits, backend, seed, shuffle }`; `POST …/exploit/farm` with `{ …, name }`.
- Produces: `generateExploit(flowId, { edits, backend, seed, shuffle }) -> ExploitView`; `addToFarm(flowId, { …, name }) -> { exploit_id, version }`.

- [ ] **Step 1: Write the failing test.** `exploit-api.test.ts`: the helper sends `edits`, `backend`, `seed`, `shuffle` in the body and returns `raw_view`; `addToFarm` posts to `/exploit/farm` with `name`.
- [ ] **Step 2: Run** `cd frontend && bun test tests/exploit-api.test.ts` — expect FAIL.
- [ ] **Step 3: Implement the helper**, then the window to the mockup: `Name` input; four tab buttons; a numbered editor (`<textarea>` in a `<pre>` wrapper, monospace, line numbers via CSS counters) that holds the generated text and takes hand edits; `Values` table with a kind `<select>` per row (choices from `ValueView.choices`, plus `payload` and `custom…` with an input); `Steps` checkboxes; `Seed` input and `Shuffle` checkbox; `Notes` and `What changes` disclosures; buttons `Regenerate`, `Copy`, `Download`, `Add to Farm`, `Close`. A changed edit, seed, shuffle or tab regenerates and overwrites the editor; `Copy`/`Download` take the editor text as it stands and also save `adkit.py` when `view.adkit` is set. `raw_view` (when the backend is `raw`) draws hex at the left and text at the right with replaced ranges marked.
- [ ] **Step 4: Run** `bun run typecheck`, `bun test`, `bun run build` — expect PASS.
- [ ] **Step 5: Commit** `feat(exploitgen): editor window with four tabs, edits, seed and shuffle`

### Task 9: Test against all teams

**Files:**
- Modify: `frontend/src/features/traffic/SploitgenDialog.vue` (the test panel)
- Modify: `frontend/src/features/traffic/exploitApi.ts`
- Test: `frontend/tests/exploit-api.test.ts`

**Interfaces:**
- Consumes: existing `POST /api/v1/farm/runs { exploit_id, revision }` (one run per team when `team_id` is absent); existing `GET /api/v1/farm/exploits/{id}/runs` and run detail (`status`, `stdout`, flag counts from `flag_counts::attach`).

- [ ] **Step 1: Write the failing test.** `exploit-api.test.ts`: `runAgainstAllTeams(exploitId, revision)` posts `{ exploit_id, revision }` with no `team_id`.
- [ ] **Step 2: Run** — expect FAIL.
- [ ] **Step 3: Implement.** `Test` saves the current tab to Farm (if it was not saved, or the text changed) and posts one run with no `team_id`. The panel polls the exploit's runs until every run for that exploit id is finished, then shows one row per team: team name (from the Farm team list), host, flags (`N flags (a new, b duplicate)`), `ok` or `error: …` (the run's status and the first error line of stderr), and `Output` (stdout, opened in a disclosure). The summary line counts flags and errors.
- [ ] **Step 4: Run** — expect PASS.
- [ ] **Step 5: Commit** `feat(exploitgen): test the chosen tab against all enemy teams`

### Task 10: Python tests in CI, docs and links

**Files:**
- Modify: `.github/workflows/ci.yml`, `DECISIONS.md` (071 rewritten), `docs/USAGE.md`, the 26 documents with deleted-plan links, `AGENTS.md`, `START_HERE.md`

- [ ] **Step 1: CI.** Add a step after `farm_host.py`: `python3 -m unittest discover -s apps/hydra-core/src/modules/traffic/exploit -p 'adkit_test.py'`; the tests skip themselves with a message when `requests` is absent.
- [ ] **Step 2: Docs.** Rewrite DECISIONS 071 to what shipped: four tabs, edits, loops checked against the recorded run (no network), `adkit.py` returned and written by Farm, no Python in the request, no flag ids, the test count. `docs/USAGE.md` gains: the four tabs, values and edits, loops and their `N`, `adkit.py`, Add to Farm and Test.
- [ ] **Step 3: Links.** For each of the 26 `(document → deleted path)` pairs, replace the link with plain text naming the document ("the plan `2026-12-10-guard-capture-filtering.md`, deleted in `06ca67d`"). `AGENTS.md` and `START_HERE.md`: stop citing `IMPLEMENTATION_PLAN.md` as current delivery order; `PROGRESS.md`, `PROCCESS.md`, `REPOSITORY_STRUCTURE.md`, `docs/*` keep their mentions as historical text, with the link markup removed.
- [ ] **Step 4: Run** the full gate (Global Constraints) — expect PASS. No link in a `.md` file points at a missing path under `docs/superpowers/` or at `IMPLEMENTATION_PLAN.md`: checked by a small script that extracts every markdown link target and tests the file exists.
- [ ] **Step 5: Commit** `docs+ci: exploitgen tests in CI, decisions and usage, and no links to deleted plans`

### Task 11: team1 verification

- [ ] **Step 1:** Build the static binaries; start an isolated lab with the CTF-like service (`ctf.py`).
- [ ] **Step 2:** Browser walk on the VM: Create exploit → the window opens; each of the four tabs generates; a kind edit (payload on `body.pass`), an excluded step, a seed and shuffle reach every tab; Download saves both files; the raw view shows hex and text with the replaced nick marked.
- [ ] **Step 3:** On the VM, save each tab's files and run the script against the lab service from the client namespace: `requests`, `adkit`, `raw` print the flag; `pwntools` when installed, else NOT RUN.
- [ ] **Step 4:** Add to Farm → Test against all teams: two enabled teams pointing at two lab services; both rows show the flag; a third team at a closed port shows `error: refused`. Remove the lab and verify cleanup.
- [ ] **Step 5:** Report: what works, test counts, screenshots, and anything NOT RUN.
