# Farm host-only execution + Python launcher selector — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make host child execution the only Farm execution mode, remove the bwrap/cgroup sandbox, and add a global `uv` vs `system python` launcher setting where system python gets dependencies pre-installed by Core into a persistent pip `--target` directory.

**Architecture:** `Settings` drops `execution_mode`/`sandbox` (fields deleted, `deny_unknown_fields` removed so legacy `operations.json` still parses; deprecated keys dropped on next save). `HostRuntimeSettings` gains `python_runtime` (`uv`|`system`, default `uv`) and `system_python` (default `/usr/bin/python3`). `host_process.rs` and the flag submitter branch on the launcher; with `system`, packages are installed by a bounded pip child into `<work_dir>/pylibs` with a package-list hash marker to skip reinstall, and runs get `PYTHONPATH=<work_dir>/pylibs`.

**Tech Stack:** Rust (tokio), axum/utoipa OpenAPI, Vue 3 + generated TS contracts, SQLite.

**Spec:** `docs/superpowers/specs/2026-12-11-farm-host-only-design.md`

## Global Constraints

- Workspace `unsafe_code = "forbid"`; keep it that way.
- All host-runtime paths validated absolute, no `..`, ≤4096 bytes (`config.rs::absolute`).
- Never run Hydra or network e2e fixtures locally (operator restriction); local runtime tests report NOT RUN. Static checks and non-network unit tests are mandatory.
- Generated code is never hand-edited: `contracts/openapi.yaml` regenerated via `cargo run --locked -p hydra-core -- openapi > contracts/openapi.yaml`; frontend contracts via `python3 scripts/generate-frontend.py`.
- Manifest `memory_mib`/`cpu_percent` fields STAY in the schema (validated, unused) — stored DB rows contain them and `deny_unknown_fields` would break parsing of old manifests.
- Python package validation stays `farm::packages::validate` (≤32 entries, name or `name==version`, no URLs/paths/flags).
- Every mutation keeps actor provenance/audit as-is; do not touch audit paths.

## Review Focus

1. Legacy `operations.json` containing `execution_mode`/`sandbox` must boot after this change — pinned by a parse test in Task 1.
2. `system` launcher with empty package list must never invoke pip — pinned in Task 3.
3. Changed package list must reinstall; unchanged list must skip pip — pinned in Task 3.
4. `uv` launcher behavior byte-for-byte unchanged (argv, env) — pinned by existing tests updated in Tasks 3/4.
5. Stored old manifests with `memory_mib`/`cpu_percent` still parse — pinned in Task 1.

---

### Task 1: Settings config surface (host-only + launcher fields)

**Files:**
- Modify: `apps/hydra-core/src/infrastructure/operations.rs`
- Modify: `apps/hydra-core/src/modules/settings/config.rs`
- Modify: `apps/hydra-core/src/modules/settings/tests.rs`
- Test: `apps/hydra-core/src/infrastructure/operations.rs` (cfg(test) mod at bottom)

**Interfaces:**
- Produces: `HostRuntimeSettings { uv: PathBuf, python_runtime: PythonRuntime, system_python: PathBuf, work_dir: PathBuf }` with `#[derive(Clone, Copy, Default, Deserialize, Serialize, PartialEq, Eq, utoipa::ToSchema)] #[serde(rename_all="snake_case")] pub enum PythonRuntime { #[default] Uv, System }`; `system_python` has `#[serde(default = "default_system_python")]` returning `/usr/bin/python3`, `python_runtime` `#[serde(default)]`. `Settings` loses `execution_mode` and `sandbox` fields and its `#[serde(deny_unknown_fields)]`. `Settings::flags()` sets `script_runtime: self.host_runtime.clone()`. `runner(host_runtime: Option<HostRuntimeSettings>, flags, db)` (Task 2 consumes). `validate()` (settings/config.rs): delete the execution_mode gate; require `system_python` absolute when `python_runtime == System`; keep uv/work_dir absolute checks.

- [ ] **Step 1: Write failing tests** in `operations.rs` test mod:

```rust
#[test]
fn legacy_config_with_deprecated_fields_still_parses() {
    let json = r#"{"traffic_history_per_service_mib":64,"execution_mode":"sandbox","sandbox":{"delegated_cgroup":"/x","runtime_dir":"/y","bwrap":"/b","ip":"/i","uv":"/u"},"flag_pattern":"[A-Z0-9]{31}=","auto_submit_captured":false}"#;
    let s: Settings = serde_json::from_str(json).unwrap();
    assert_eq!(s.execution_mode /* removed field — assert instead that fields are gone and defaults hold */);
}
```

Write it as: parse succeeds, `s.traffic_history_per_service_mib == 64`, `s.flag_pattern` preserved. Plus: `{"host_runtime":{"uv":"/u","work_dir":"/w"}}` parses with `python_runtime == PythonRuntime::Uv` and `system_python == /usr/bin/python3`; explicit `{"python_runtime":"system","system_python":"/opt/py"}` round-trips. In `settings/tests.rs`, replace the `ExecutionMode::Host` fixture (lines ~129-134) with a host_runtime-only fixture including `python_runtime: PythonRuntime::System, system_python: "/usr/bin/python3".into()`.

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test -p hydra-core --lib infrastructure::operations`
Expected: FAIL (fields still exist / deny_unknown_fields rejects legacy JSON)

- [ ] **Step 3: Implement** — delete `ExecutionMode`, `SandboxSettings`, `Settings::execution_mode`, `Settings::sandbox` (and `sandbox: None` in `Default`); remove `deny_unknown_fields` from `Settings`; add `PythonRuntime` + the two `HostRuntimeSettings` fields with defaults; update `flags()`; update `validate()` in `modules/settings/config.rs` (remove `execution_mode`/`sandbox` from `EditableConfig` too, add system_python validation); fix `settings/tests.rs` fixture and any `ExecutionMode` references.

- [ ] **Step 4: Run tests to verify they pass**

Run: `cargo test -p hydra-core --lib`
Expected: PASS except modules still referencing removed types (farm tests fixed in Task 2 — acceptable to defer if compile errors come only from Task 2's files; otherwise fix forward)

- [ ] **Step 5: Commit** `git commit -m "feat(farm): host-only settings, python launcher config, legacy sandbox keys parse-and-drop"`

### Task 2: Remove the sandbox engine and host-only runner

**Files:**
- Modify: `apps/hydra-core/src/infrastructure/operations.rs` (Runner, runner(), delete sandbox branch + `sandbox_outcome_state` + `persist_worker_output` if now unused)
- Modify: `apps/hydra-core/src/app.rs` (delete `SandboxChild`/`SandboxBridge` commands, update `runner(...)` call at ~line 195)
- Modify: `apps/hydra-core/src/infrastructure/mod.rs` (remove `pub mod sandbox;`)
- Delete: `apps/hydra-core/src/infrastructure/sandbox/` (whole directory incl. `runtime_path_tests.rs`, `python.rs`, `layout.rs`, `command.rs`, `cgroup.rs` and friends)
- Modify: `apps/hydra-core/src/modules/farm/tests.rs:103` (assertion on "sandbox prerequisites" message → new missing-runtime message)
- Test: same files

**Interfaces:**
- Consumes: Task 1 `runner(host_runtime, flags, db)`.
- Produces: `Runner { host_runtime: Option<HostRuntimeSettings>, flags, db }` implementing `farm::Runner`; `UnavailableRunner` in `farm/service.rs` stays unchanged.

- [ ] **Step 1: Update `farm/tests.rs`** to the new missing-runtime error text and remove sandbox references.
- [ ] **Step 2: Implement** — `Runner::run` becomes: `let settings = self.host_runtime.clone().ok_or("host runtime not configured")?; host_process::run(settings, job, cancel, flags, db).await`. Delete sandbox-only helpers that lose their last caller (`sandbox_outcome_state`, `persist_worker_output`) but KEEP `append_bounded` and `batch_captures` (used by `host_process.rs`). Remove `use ...sandbox` and unused `SocketAddr`/`uuid` imports if orphaned. In `app.rs`, `runner(settings.host_runtime.clone(), flags.clone(), auth.db.clone())`; delete the two sandbox `Command` variants and their match arms (the `worker_child` helper call and bridge).
- [ ] **Step 3: `git rm -r apps/hydra-core/src/infrastructure/sandbox`**
- [ ] **Step 4: Verify**

Run: `cargo test -p hydra-core --lib && cargo clippy -p hydra-core --all-targets -- -D warnings`
Expected: PASS, no warnings

- [ ] **Step 5: Commit** `git commit -m "refactor(farm): remove sandbox engine, host-only runner"`

### Task 3: System-python launcher in host_process.rs

**Files:**
- Modify: `apps/hydra-core/src/infrastructure/host_process.rs`
- Create: `apps/hydra-core/src/infrastructure/host_packages.rs` (pip `--target` install + marker logic) + `pub mod host_packages;` in `infrastructure/mod.rs`
- Test: unit tests in both files

**Interfaces:**
- Consumes: Task 1 `PythonRuntime`, `settings.system_python`.
- Produces: `pub(crate) async fn ensure_installed(settings: &HostRuntimeSettings, packages: &[String], deadline: tokio::time::Instant) -> anyhow::Result<PathBuf>` returning the pylibs path (empty packages → create nothing, return path without spawning pip; marker file `<pylibs>/.hydra-packages` holds sha256 of the joined sorted list; mismatch or missing dir → `<system_python> -m pip install --target <pylibs> <packages...>` as a killed-on-drop process-group child with pip cache under `<work_dir>/pip-cache`, missing pip exits with a clear error). `fn python_command(settings: &HostRuntimeSettings, entrypoint: &Path, packages: &[String]) -> anyhow::Result<(Command, bool)>` returning the command plus whether PYTHONPATH injection is needed (pure enough to test argv/env selection).

- [ ] **Step 1: Write failing tests**: (a) `python_command` for `Uv` produces argv `[uv, run, --no-project, --with, requests, python, -u, entrypoint]` and no PYTHONPATH; (b) for `System` produces `[system_python, -u, entrypoint]` plus PYTHONPATH=pylibs; (c) `ensure_installed` with empty packages returns path and creates no marker; (d) `ensure_installed` with a fake `system_python` script (like the existing uv fake at host_process.rs:797) installs into pylibs and writes the marker; second call with same list skips pip (marker mtime unchanged or a flag file the fake writes on each invocation is absent on 2nd run); changed list reinstalls.
- [ ] **Step 2: Run** `cargo test -p hydra-core --lib host_packages host_process` — Expected: FAIL
- [ ] **Step 3: Implement** — in `run()`, before the per-target loop and inside the deadline, for python runtime: `let pylibs = ensure_installed(...).await?` (skip entirely for shell/elf); replace the `"python"` command branch with `python_command(...)`; system branch env: same `env_clear`/PATH/HOME/HYDRA_* set as uv branch minus `UV_CACHE_DIR`/`UV_PYTHON_INSTALL_DIR`, plus `PYTHONPATH=&pylibs`. Keep `uv` path absolute check only when launcher is Uv; require `system_python` absolute when System (defense in depth).
- [ ] **Step 4: Run** tests — Expected: PASS
- [ ] **Step 5: Commit** `git commit -m "feat(farm): system-python launcher with pip --target package cache"`

### Task 4: Submitter uses the same launcher

**Files:**
- Modify: `apps/hydra-core/src/infrastructure/submitter_process.rs`
- Test: existing tests in that file (uv argv test ~line 356, pre-cancel test ~line 496)

**Interfaces:**
- Consumes: Task 3 `ensure_installed`, `PythonRuntime`.
- Produces: submitter command for `System` = `[system_python, -u, submit.py, FLAG...]` with `PYTHONPATH` set; packages installed via `ensure_installed` within the attempt timeout (existing rule: dependency prep counts inside timeout).

- [ ] **Step 1: Add failing test** mirroring the uv argv test: system launcher + packages → pip ran once (fake python writes a marker), argv correct, PYTHONPATH present.
- [ ] **Step 2: Run** `cargo test -p hydra-core --lib submitter_process` — Expected: FAIL
- [ ] **Step 3: Implement** — branch on `settings.python_runtime`; call `ensure_installed` before spawning when packages non-empty; reuse private dirs (`submitter/uv-cache` only for Uv).
- [ ] **Step 4: Run** tests — Expected: PASS
- [ ] **Step 5: Commit** `git commit -m "feat(flags): submitter honors python_runtime launcher"`

### Task 5: Settings view + frontend

**Files:**
- Modify: `apps/hydra-core/src/modules/settings/mod.rs` (remove `sandbox_configured` from `SettingsView` + `from_settings`; keep `worker_concurrency: 1` or drop both — drop `sandbox_configured` only)
- Modify: `frontend/src/features/settings/ConfigurationForm.vue` (remove Execution mode select + `execution()`/`sandbox()` handlers + sandbox field loop; remove default `work_dir` if referencing old path — keep `/var/lib/hydra-core/farm-host`; add `python_runtime` Select (uv/system) and `system_python` Input shown when `host_runtime` set; show uv fields conditionally: uv input only when `python_runtime === 'uv'` — server still requires uv path configured, so keep it as-is and always render it)
- Modify: `frontend/src/features/settings/SettingsPage.vue:28` (remove "Sandbox configured" row)
- Modify: `contracts/openapi.yaml` (regenerated)
- Modify: `frontend/src/generated/*` (regenerated)

**Interfaces:**
- Consumes: Task 1 schema changes surface in OpenAPI.
- Produces: `EditableConfig` generated type without `execution_mode`/`sandbox`, with `host_runtime.python_runtime`/`system_python`.

- [ ] **Step 1: Update** `SettingsView` + both Vue files per above.
- [ ] **Step 2: Regenerate contracts**

Run: `cargo run --locked -p hydra-core -- openapi > contracts/openapi.yaml && python3 scripts/generate-frontend.py && sh scripts/check-contracts.sh`
Expected: check-contracts exits 0 (openapi diff clean, protoc ok, architecture ok)

- [ ] **Step 3: Verify frontend**

Run: `cd frontend && bun install --frozen-lockfile && bun test && bun run build`
Expected: PASS

- [ ] **Step 4: Commit** `git commit -m "feat(settings): python launcher selector in console, drop sandbox UI"`

### Task 6: e2e fixtures, docs, governance

**Files:**
- Modify: `tests/e2e/farm_host.py`, `tests/e2e/python_submitter.py`, `tests/e2e/operations.py` (settings dicts: drop `execution_mode`/`sandbox` keys, add `python_runtime`/`system_python` where host runtime is used)
- Delete: `tests/e2e/farm_execution.py` (sandbox-only fixture)
- Modify: `docs/farm.md` (host-only config, launcher table, pip cache path, remove sandbox references incl. "legacy manifest's CPU/memory fields apply to sandbox runner" wording)
- Modify: `docs/superpowers/specs/2026-12-11-farm-host-only-design.md` — no change (already written)
- Modify: `SPEC.md` line ~3 (farm amendment: append dated note "2026-12-11: sandbox execution mode removed; farm runs host children only; global python launcher uv|system")
- Modify: `DECISIONS.md` (new DECISIONS entry, next number, cross-referencing the design doc)
- Modify: `README.md:83` if it mentions sandbox behavior (check; likely untouched)
- Delete: `docs/sandbox-integration.md` if referenced only by the deleted sandbox test (verify with grep first)

- [ ] **Step 1: Update fixtures and docs** per above; keep fixture behavior identical apart from config keys.
- [ ] **Step 2: Verify statically**

Run: `cargo build --locked -p hydra-core -p hydra-proxy && cargo test -p hydra-core --lib && cargo clippy -p hydra-core --all-targets -- -D warnings && sh scripts/check-contracts.sh`
Expected: all PASS. e2e runtime fixtures NOT RUN locally (operator restriction).

- [ ] **Step 3: Commit** `git commit -m "docs+tests: host-only farm amendment, fixture and doc updates"`

### Task 7: Whole-branch verification

- [ ] **Step 1:** `cargo test --workspace --lib && cargo clippy --workspace --all-targets -- -D warnings` — PASS
- [ ] **Step 2:** `cd frontend && bun test && bun run build` — PASS
- [ ] **Step 3:** `sh scripts/check-contracts.sh` — exit 0
- [ ] **Step 4:** Report what works / changed files / commands+results / NOT RUN items (runtime e2e deferred to team1 VM).
