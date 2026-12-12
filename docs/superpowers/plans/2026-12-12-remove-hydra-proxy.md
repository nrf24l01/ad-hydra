# Remove hydra-proxy Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Remove the hydra-proxy data plane entirely; the product becomes the Core + Guard pair with a single self-contained `guard.proto`.

**Architecture:** Seven-layer removal in dependency order — contracts/codegen first, then Core plumbing (hoisting the plane-neutral capture-consumer machinery out of `proxy_client`), Core features, domain narrowing + migration, frontend, installer/CI/tests, docs. Every task ends green on the repo gates.

**Tech Stack:** Rust workspace (tonic/prost via `hydra-wire` build), axum/utoipa OpenAPI, SQLite + migrations, Vue 3 frontend (bun), bash installer, GitHub Actions.

**Spec:** `docs/superpowers/specs/2026-12-12-remove-hydra-proxy-design.md` (read together with this plan; the spec's "Resolved builder-check findings" section is normative).

## Global Constraints

- `unsafe_code = "forbid"` everywhere (unchanged); no kernel-crate changes; Guard never imports Core.
- Core↔Guard ship as one paired-binary bundle: no wire-compat shims for the proto fold; field numbers of moved messages stay as they are today.
- Historical columns keep their names (`proxy_epoch_id`, `proxy_epoch`, `capture_source`); historical/progress/run documents are left untouched.
- DB artifact policy: rows asserting a live plane are deleted; historical findings (favorites, checker programs, activations) stay as inert history.
- The WASM plugin surface is retired: `hydra-protocol-sdk`, `hydra-protocol-runtime`, `plugins/` deleted; AGENTS.md norm amended.
- Every task's gates: `cargo fmt --all -- --check`, `cargo clippy --locked --workspace --all-targets -- -D warnings`, `cargo test --locked --workspace` (frontend tasks add `bun test` + `bun run build`; contract tasks add `sh scripts/check-contracts.sh`).
- Do not touch production containers on team1; live verification is the operator-authorized VM procedure only (final task).
- Honest evidence discipline: anything not run is reported NOT RUN, never PASS.

## Review Focus

1. **A database with legacy proxy rows and `backend`-absent services must open cleanly** — proxy rows deleted with an audit entry each, guard rows sanitized, revision bumped; a startup must never fail or silently keep an unservable proxy service. → Pinned by Task 5's migration tests.
2. **The proto fold must not change Guard's wire behavior** — same field numbers, same message shapes; a Guard built before the fold and a Core built after must still be contract-compatible in behavior (same JSON/OpenAPI surface minus proxy). → Pinned by Task 1's contract checks and Task 8's process-pair test.
3. **An upgrade over an existing proxy installation** — the installer must stop, disable and remove the old `hydra-proxy.service` and its files, not leave a running orphan. → Pinned by Task 7's installer tests.
4. **Capture rows with unknown/legacy epoch provenance** must route to the Guard body store, never to a deleted proxy socket. → Pinned by Task 4's `capture_body` test.
5. **Frontend must never reference a removed OpenAPI path or schema** — regeneration order (openapi → generate-frontend.py → build) leaves no dangling imports. → Pinned by Task 6's build + `check-contracts.sh`.

---

### Task 1: Fold shared wire messages into `guard.proto`; single-proto codegen

**Files:**
- Modify: `contracts/hydra/guard/v1/guard.proto`
- Delete: `contracts/hydra/proxy/v1/proxy.proto`
- Modify: `crates/hydra-wire/build.rs`, `crates/hydra-wire/src/lib.rs`
- Modify: `scripts/check-contracts.sh` (drop the proxy-only protoc pass), `scripts/check-architecture.py` (remove the `proxy.proto` path assertion at line 56; keep crate-edge checks until Task 2)

**Interfaces:**
- Produces: `hydra_wire::v1::*` resolves to every message previously under the proxy package (same type names); `hydra_wire::guard` remains a re-export alias of the same module. Consumers outside this task do not change imports.

- [ ] **Step 1:** Move every message/enum/service-request type `guard.proto` references (compiler-driven: delete the `import "hydra/proxy/v1/proxy.proto";` line, then move symbols until `protoc` passes) into `guard.proto` verbatim — same field numbers, same names; rewrite in-file references `hydra.proxy.v1.X` to local `X`. Proxy-only messages/services NOT referenced by guard.proto are deleted, not moved.
- [ ] **Step 2:** `crates/hydra-wire/build.rs`: one `tonic_build::compile_protos` for guard.proto; keep the staging-rename publish to `target/generated/hydra-wire` and the exported `OUT_DIR` exactly as-is (DECISIONS040 mechanism); `rerun-if-changed` on the single proto.
- [ ] **Step 3:** `crates/hydra-wire/src/lib.rs`: module tree `hydra::guard::v1` with `pub use hydra::guard::v1;` and `pub use hydra::guard::v1 as guard;` (both aliases, so `hydra_wire::v1::X` and `hydra_wire::guard::X` keep resolving).
- [ ] **Step 4:** Verify: `cargo build -p hydra-wire && cargo check --locked --workspace --all-targets` (Core/Guard compile unchanged — imports untouched); `sh scripts/check-contracts.sh` after regenerating `contracts/openapi.yaml` (`cargo run -p hydra-core -- openapi > contracts/openapi.yaml`) — requires frontend rebuild first per the established freshness order: `cd frontend && bun run build`.
- [ ] **Step 5:** Commit: `refactor(wire): fold shared messages into guard.proto; single-proto codegen`.

### Task 2: Delete the proxy crate and orphaned crates/plugins

**Files:**
- Delete: `apps/hydra-proxy/` (whole tree), `crates/hydra-protocol-runtime/`, `crates/hydra-protocol-sdk/`, `plugins/`
- Modify: root `Cargo.toml` (member + workspace-dependencies entries), `scripts/check-architecture.py` (remove hydra-proxy edges from the allowed/deny sets)
- Verify-then-decide: `crates/hydra-rewrite/`, `crates/hydra-compression/` — grep actual non-proxy consumers; delete only if none (record the check in the commit message)

**Interfaces:**
- Consumes: Task 1's single-proto build (workspace already compiles without proxy).
- Produces: `hydra-request-checkers` with `Runtime::Wasm` still present (removed in Task 3's scope? No — removed here if its only user was proxy's `request_checks`; verify by grep and remove the variant + wasmtime spawn path in the same commit if so).

- [ ] **Step 1:** Verify consumers: `grep -rn "hydra_protocol_runtime\|hydra_protocol_sdk\|hydra_rewrite\|hydra_compression" apps/hydra-core apps/hydra-guard crates --include=*.rs | grep -v hydra-proxy` — record findings; delete the crates with no surviving consumer (expected: protocol-runtime and protocol-sdk have none outside `plugins/`; rewrite/compression per the grep).
- [ ] **Step 2:** Delete `apps/hydra-proxy/`, confirmed-dead crates, `plugins/`; update root `Cargo.toml` (members + `workspace.dependencies` entries for deleted crates); update `scripts/check-architecture.py` edge sets (no `hydra-proxy` node).
- [ ] **Step 3:** If `Runtime::Wasm` had no surviving user: remove the variant, the wasmtime spawn path, and `wasmtime`/`wat` dependencies from `hydra-request-checkers` (keep `Runtime::Python` — Guard's only runtime).
- [ ] **Step 4:** Verify: full gate trio + `sh scripts/check-architecture.py` (or its caller) passes.
- [ ] **Step 5:** Commit: `refactor!: remove hydra-proxy and orphaned wasm/plugin crates`.

### Task 3: Hoist the capture-consumer machinery; delete `proxy_client`; Core app wiring

**Files:**
- Create: `apps/hydra-core/src/infrastructure/capture_consumer.rs` (module + `mod.rs` wiring)
- Move from: `apps/hydra-core/src/infrastructure/proxy_client/{capture.rs,capture/live_batch.rs,mod.rs (system_actor), body.rs helpers used by guard_client}` — move code verbatim with its tests
- Delete: `apps/hydra-core/src/infrastructure/proxy_client/` (remainder)
- Modify: `apps/hydra-core/src/infrastructure/guard_client/*` (imports only), `apps/hydra-core/src/app.rs` (remove proxy `--socket` arg, `ProxyView` state, proxy reconcile/consumer tasks, proxy parts of `apply`/`status` CLI subcommands — builder verifies which subcommand parts are proxy-only), `apps/hydra-core/src/infrastructure/capture_session.rs` (doc references)

**Interfaces:**
- Produces: `crate::infrastructure::capture_consumer::{CaptureConsumer, ConsumerConfig, CaptureAck}` and `capture_consumer::system_actor()` — same signatures as today's `proxy_client::capture::*` / `proxy_client::system_actor()`; `guard_client` compiles against the new paths with import-line changes only.

- [ ] **Step 1:** Move the plane-neutral items and their tests verbatim into `capture_consumer.rs`; re-point `guard_client` imports.
- [ ] **Step 2:** Delete the rest of `proxy_client/`; strip `app.rs` proxy wiring (socket arg, `ProxyView`, reconcile + spawn_capture_consumer tasks, proxy CLI portions). Guard tasks stay untouched.
- [ ] **Step 3:** Verify: full gate trio; `cargo test -p hydra-core --lib infrastructure` green (moved tests pass unchanged).
- [ ] **Step 4:** Commit: `refactor(core): hoist capture consumer to a neutral module; delete proxy_client`.

### Task 4: Core feature removal (API, protocols, checkers, traffic, settings, flags, maintenance)

**Files:**
- Modify: `apps/hydra-core/src/api/mod.rs` (remove `GET /api/v1/system/proxy`, `ProxyView`, OpenAPI paths/components + their tests), `apps/hydra-core/src/api/history_audit_tests.rs`
- Delete: `apps/hydra-core/src/modules/protocols/{service,deactivation}.rs` (activation RPCs; keep the registry/model that `protocol_id` uses), `apps/hydra-core/src/modules/filters/{checker_http.rs,checker_program_http.rs}`, the `preview_filter` proxy route in `apps/hydra-core/src/modules/filters/http.rs`
- Modify: `apps/hydra-core/src/modules/traffic/diagnostics.rs` (remove `ProxyDiagnosticsClient` + probe/favorites/WS-history-snapshot routes), `apps/hydra-core/src/modules/traffic/capture_body.rs` (unknown-epoch default `"proxy"` → `"guard"`; keep guard routing), `apps/hydra-core/src/modules/traffic/ws/history.rs` (drop proxy socket use), `apps/hydra-core/src/modules/traffic/tests.rs`
- Modify: `apps/hydra-core/src/modules/settings/mod.rs` (remove `proxy_view: Option<SharedView>` and the applied-confirmation fields only Proxy fed; keep operations settings), `apps/hydra-core/src/modules/flags/mod.rs` (`ingest_proxy` → `ingest_capture`, actor id `"proxy"` → `"guard"` where the batch is guard-sourced), `apps/hydra-core/src/infrastructure/maintenance.rs` (drop the proxy snapshot re-apply), `apps/hydra-core/src/modules/services/repository.rs` (remove proxy-ACK revision handling + `"proxy_sync"` actor; `control_counters.proxy_epoch` column untouched)

**Interfaces:**
- Consumes: Task 3's `capture_consumer` paths.
- Produces: regenerated `contracts/openapi.yaml` without proxy paths/schemas (feeds Task 6); `ingest_capture(&EventBatch, actor)` signature for remaining callers.

- [ ] **Step 1:** Remove the API surface + routes listed above; regen `contracts/openapi.yaml`; update the affected unit tests (deleted-route tests removed; `capture_body` unknown-epoch test flipped to expect guard routing — this is the Review-Focus-4 pin).
- [ ] **Step 2:** Rename `ingest_proxy` → `ingest_capture` at definition and surviving call sites (guard telemetry path); actor provenance per source.
- [ ] **Step 3:** Verify: full gate trio + `sh scripts/check-contracts.sh` (frontend rebuild first). Frontend build is expected broken until Task 6 — Rust gates only here.
- [ ] **Step 4:** Commit: `refactor(core)!: remove proxy-only APIs, protocol activation, checker management, traffic diagnostics`.

### Task 5: Domain narrowing + startup migration

**Files:**
- Modify: `crates/hydra-domain/src/backend.rs` (remove `BackendKind::Proxy`, `Backend::Proxy`, `ProxyEndpoints`, proxy capability matrix + `BufferedEnforcement`), `crates/hydra-domain/src/lib.rs` (remove `proxy_listen`/`proxy_upstream`/`proxy_endpoints`/`validate_proxy_service`; `backend` becomes required, guard-shaped — no omission-equals-proxy), keep `Block { http_status }` action
- Modify: `crates/hydra-wire/src/{capture,mirror}.rs` (`From<&Backend>` narrow to guard)
- Modify: `apps/hydra-core/src/modules/services/{http.rs,repository.rs}` — `ServiceInput` loses `listen_address`/`upstream_address`/TLS/forwarding/protection payload fields; backend required
- Create: `migrations/0032_remove_proxy.sql` (builder confirms next free number): rebuild `backend_instances` with CHECK `('guard')`, deleting `kind='proxy'` rows; leave all other tables
- Modify: `apps/hydra-core/src/modules/services/repository.rs` — startup migration for `control_state.services`: deserialize with a legacy-tolerant input shape; delete plain-proxy and `backend`-absent services with one audit entry per deleted service; strip `forwarding`/`listen_address`/`upstream_address`/TLS/protection from surviving guard services; rewrite the JSON; bump the revision

**Interfaces:**
- Consumes: Task 1's `hydra_wire::v1` single-module types; Task 4's service-HTTP shape.
- Produces: `Backend::Guard` as the only variant; the startup-migration function's signature for tests, e.g. `fn migrate_services_json(raw: &str) -> (String, Vec<AuditEntry>)` (builder may keep it inline in the repository if that matches existing patterns).

- [ ] **Step 1 (RED):** Test in `apps/hydra-core/src/modules/services/tests.rs` (or repository tests): a `control_state` JSON containing (a) an explicit proxy service, (b) a service with `backend` absent, (c) a guard service carrying `forwarding`+`listen_address` remnants — expect (a),(b) deleted with one audit entry each, (c) sanitized and kept, revision bumped, output re-serializes cleanly under the strict shape. Run: `cargo test -p hydra-core --lib services` — expect FAIL (no migration yet).
- [ ] **Step 2 (GREEN):** Implement the startup migration in the repository load path per the design's finding 1.
- [ ] **Step 3:** Domain/wire narrowing per the file list; fix all compile sites (services HTTP, guard_client, filter capability refs — `hydra-filter-engine` has none, verified).
- [ ] **Step 4:** Migration SQL per the existing migration style; add a migration test if the repo's pattern has one (check `migrations/` companions).
- [ ] **Step 5:** Verify: full gate trio. Commit: `refactor(domain)!: remove proxy backend; startup migration drops proxy services`.

### Task 6: Frontend

**Files:**
- Regenerate: `frontend/src/generated/contracts.d.ts`, `frontend/src/generated/operations.ts` (via `python3 scripts/generate-frontend.py` after Task 4/5's openapi)
- Modify: `frontend/src/components/layout/ConsoleLayout.vue`, `frontend/src/features/auth/SessionGate.vue` — poll `/system/guard` instead of `/system/proxy`; banner text "Guard connected/disconnected" (Review-Focus-5's surviving surface)
- Delete: proxy status polling remnants, `frontend/src/features/services/ServiceMetrics.vue` + `useServiceMetrics.ts` + `metrics.ts` forwarding-stats parts, `frontend/src/features/traffic/` favorites/probe UI + proxy provenance (`provenance.ts` narrows to `['guard']`), `frontend/src/features/filters/FilterTestDialog.vue`, `frontend/src/features/filters/RequestCheckerSettings.vue`, decoder-activation UI (`decoders.ts` activation path)
- Modify: `ServiceForm.vue` (backend always guard-shaped; drop proxy branch, forwarding/TLS/protection gating), `backend.ts`, `guardBackend.ts`, `guard.ts`, `filterState.ts`, `inspection.ts`, `FiltersPage.vue`, `FilterEditorDialog.vue`, `SettingsPage.vue`, traffic copy (`traffic.ts`, `historyErrors.ts`, `FlowConversation.vue`, `GlobalSearch.vue`), and their tests (`favorites.test.ts`, `shared/guard.test.ts`, others per failing `bun test`)

**Interfaces:**
- Consumes: Task 4/5's regenerated `contracts.d.ts`/`operations.ts`.

- [ ] **Step 1:** Regenerate contracts; fix every compile error by the deletion/re-point decisions above (no stub components).
- [ ] **Step 2:** Verify: `cd frontend && bun test` (all pass) && `bun run build` (clean) && `sh scripts/check-contracts.sh` (full chain green).
- [ ] **Step 3:** Commit: `refactor(frontend)!: remove proxy surfaces; guard-backed status banner`.

### Task 7: Installer, deploy, scripts

**Files:**
- Modify: `scripts/install-hydra.sh` — install/verify only `hydra-core` + `hydra-guard`; drop `proxy_config()`, `PROXY_UNIT`, `/etc/hydra/proxy.json`, core unit `After=hydra-proxy.service`; **add upgrade handling: stop, disable and `rm` a pre-existing `hydra-proxy.service` + `/etc/hydra/proxy.json` + `/var/lib/hydra-proxy` state on reinstall** (Review-Focus-3 pin); requirement set becomes `{CORE,GUARD} <= set(checks)`
- Delete: `deploy/systemd/hydra-proxy.service`, `config/proxy.example.json`, `scripts/redeploy-proxy-remote.sh`, `scripts/smoke-capture-body.sh`
- Modify: `deploy/systemd/hydra-core.service` (drop the proxy dependency), `scripts/redeploy-remote.sh` (core+guard only), `scripts/publish-s3.sh` (keys `hydra-core`, `hydra-guard`; note the S3 key-set change for the release notes), `deploy/README.md`

**Interfaces:**
- Consumes: Task 2's artifact set (no proxy binary exists to install).

- [ ] **Step 1:** Apply the edits; `bash -n scripts/install-hydra.sh` (syntax) and run the installer-compat checks updated in Task 9.
- [ ] **Step 2:** Verify: shellcheck if available (NOT RUN if absent — say so); full Rust gate trio untouched.
- [ ] **Step 3:** Commit: `build(installer)!: Core+Guard only; proxy upgrade cleanup`.

### Task 8: CI Core+Guard process-pair contract test

**Files:**
- Create: `tests/e2e/guard_pair.py` — spawn real `hydra-core` + `hydra-guard` (default features, no eBPF) as a two-process pair over the guard unix socket; assert: handshake/`connected`, service snapshot apply round-trip, honest `kernel_unavailable` refusal on capture apply, telemetry stream opens and closes cleanly, `desired == applied` bookkeeping. Model the process management on the existing e2e fixtures' pattern (pick the closest surviving helper; the proxy-pair harness is deleted in Task 9 — extract any reusable process-spawn helper into this file rather than inheriting proxy fixtures).
- Modify: `.github/workflows/ci.yml` — add `guard_pair.py` to the e2e job

**Interfaces:**
- Consumes: Task 1's contract; Task 7's binary set (`target/debug/hydra-core`, `target/debug/hydra-guard`).
- Produces: the CI-assertable Core+Guard evidence the spec's finding 3 requires (kernel attach stays team1-only, stated in the test's docstring).

- [ ] **Step 1 (RED):** Write `guard_pair.py`; run it locally with built binaries — Expected: FAIL or missing binaries before Tasks 1–7 land; after they land, PASS. (If run locally is blocked by the operator restriction, mark the local run NOT RUN and rely on CI; the restriction covers network/capture fixtures — this test opens no sockets beyond the UDS pair, but say so explicitly in the run notes.)
- [ ] **Step 2:** Wire into CI e2e job; commit: `test(e2e): Core+Guard process-pair contract smoke for CI`.

### Task 9: Test-tree cleanup

**Files:**
- Delete: `tests/e2e/{relay,proxy_runtime,udp_history,udp_accounting,capture_relay,forwarding,tls,tcp_framing_capture,http_filters,request_checkers,service_retry,diagnostics,utf8_telemetry,utf8_dense_telemetry,streams_workspace,browser,browser_streams_workspace,m1_mixed,m1_backend_registry}.py` (and any other suite spawning `hydra-proxy` — grep `tests/e2e` for `hydra-proxy`), `tests/fixtures/visible_traffic_harness.py`, `tests/performance/{loopback,history,visible_traffic}.py`, proxy-named compatibility checks
- Modify: `tests/compatibility/{installer.py,installer_config.py}` (assert Core+Guard artifacts; assert proxy upgrade cleanup from Task 7), `tests/compatibility/{team1_lab_safety.py,team1_runner_safety.py,visible_traffic_identity.py,visible_traffic_measurement.py}` (drop proxy references), `tests/operator/guard-team1/lib.sh` + README (drop proxy baseline references), `tests/diagnostics/*` minor references, remaining Core crate tests referencing proxy defaults (`guard_client/tests.rs`, `traffic/tests.rs`, `services/*`, `api/*`, `settings/tests.rs`)
- Delete: `apps/hydra-proxy` test references anywhere remaining (Task 2 should have removed the directory; this sweeps references)

**Interfaces:**
- Consumes: Tasks 2–7's final shapes.

- [ ] **Step 1:** `grep -rn "hydra-proxy\|hydra_proxy\|proxy.sock\|/system/proxy" tests/ scripts/ .github/ --include="*" | grep -v node_modules` — drive every hit to zero (historical docs excluded; `docs/` handled in Task 10).
- [ ] **Step 2:** Verify: full gate trio; CI workflow YAML parses (`python3 -c "import yaml,sys; yaml.safe_load(open('.github/workflows/ci.yml'))"` or equivalent).
- [ ] **Step 3:** Commit: `test: remove proxy-pair suites; compatibility asserts Core+Guard`.

### Task 10: Docs and governing documents

**Files:**
- Modify: `AGENTS.md` (rewrite topology: pair = Core+Guard; delete the 2026-12-05 note, proxy.proto preservation, proxy smoke obligations, WASM-plugin norm → amended to "native Rust parsing + python filter pool are the extension surfaces; WASM plugin surface retired 2026-12-12"), `REPOSITORY_STRUCTURE.md` (tree/dependency contract without proxy + orphaned crates), `SPEC.md` (amend §2/§4/§5/§6/§10/§11/§12/§15 to the two-process product), `DECISIONS.md` (new entry: the removal, superseded notes, migration policy, critical-stream honesty note, S3/CI release impact)
- Modify: `docs/INSTALL.md`, `docs/CONFIGURATION.md`, `docs/DEVELOPMENT.md`, `docs/REQUEST_CHECKERS.md`, `docs/CUSTOM_DECODERS.md`, `docs/CRITICAL_SPOOL.md` (mark the mechanism removed with proxy), `docs/PERFORMANCE.md`, `docs/flag-forwarding.md`, `docs/operator-ready-release-checklist.md`, `docs/guard-userspace-implementation.md` (peer-seam text referencing proxy types)

**Interfaces:**
- Consumes: the final state of Tasks 1–9 (docs describe what exists).

- [ ] **Step 1:** Apply the edits; historical progress/run/review docs untouched.
- [ ] **Step 2:** Verify: `grep -rn "hydra-proxy" AGENTS.md REPOSITORY_STRUCTURE.md SPEC.md docs/INSTALL.md docs/CONFIGURATION.md` → zero normative hits (historical docs may keep history).
- [ ] **Step 3:** Commit: `docs: Core+Guard-only product; proxy removal recorded`.

### Task 11: Full gates, live verification, review

- [ ] **Step 1:** Full local gates: fmt, clippy `-D warnings` (workspace + `hydra-guard --features kernel,inline`), `cargo test --locked --workspace`, frontend `bun test` + `bun run build`, `sh scripts/check-contracts.sh`.
- [ ] **Step 2:** Build release binaries (`cargo build --release --locked -p hydra-core -p hydra-guard --features hydra-guard/kernel,hydra-guard/inline`); deploy to team1 per the established procedure (upload → `install -m 0755` → restart); verify: Core+Guard pair active, `desired == applied`, `last_error: None`, Guard capture healthy on ens18 (`/system/guard`), no `hydra-proxy` unit on the machine (old unit stopped/disabled/removed by the installer path), production containers untouched.
- [ ] **Step 3:** Push; watch CI (expected green except the pre-existing browser-smoke failure if still present — call it out as pre-existing).
- [ ] **Step 4:** wf-reviewer fresh-context review over the whole removal range; implement findings; re-review to APPROVE.
- [ ] **Step 5:** Update the plan checkboxes; final DECISIONS touch-ups if the review changed anything.

## Out of scope (next plan)

- Filter-contract M1 (`2026-12-12-firegex-style-python-filters-design.md`) — unblocked by Task 2's single-consumer checker crate; planned and executed after this removal lands.
