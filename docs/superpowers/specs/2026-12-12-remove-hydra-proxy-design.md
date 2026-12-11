# Remove hydra-proxy — Core + Guard only product — design

Date: 2026-12-12
Status: draft for builder check
Operator direction: 2026-12-12 — "remove hydra proxy fully"; supersedes the 2026-12-05
delivery-scope note ("proxy code … must not be removed") and the SPEC §15
"no permanent code removal is authorised" paragraph. Recorded in DECISIONS at execution.

## Intent

The product is a **two-process pair: `hydra-core` + `hydra-guard`**. The buffered-relay proxy
data plane — its binary, its gRPC contract, its Core wiring, its UI surfaces, its installer
role, its tests — is removed. Guard (eBPF capture + INLINE enforcement) is the only data plane.
This simplifies the checker-crate consumer set to one (prerequisite for the filter-contract
work in `2026-12-12-firegex-style-python-filters-design.md`, planned after this removal).

## Goals

- G1: `apps/hydra-proxy` deleted; no workspace member, dependency edge, script, unit, CI step,
  or UI surface references it.
- G2: Core↔Guard contract becomes a single self-contained `guard.proto`; codegen regenerates
  from one proto with the shared `OUT_DIR` mechanism (DECISIONS040) unchanged in mechanism.
- G3: Existing databases keep loading: historical proxy rows/columns are handled by migration
  honestly, not by breaking startup.
- G4: Every standing gate still runs: fmt, clippy `-D warnings`, workspace tests,
  `check-contracts.sh`, `check-architecture.py`, Core+Guard two-process smoke.
- G5: AGENTS.md, REPOSITORY_STRUCTURE.md and DECISIONS.md reflect the new topology; historical
  documents are left as history.

## Non-goals

- N1: No replacement of proxy capabilities (TLS termination, forwarding, buffered enforcement,
  decoder/WASM activation, proxy request checkers, Traffic favorites/probe/WS-history) — they
  are removed, not ported to Guard. Guard-side equivalents (history, capture bodies, python
  filters) already exist or are separate designs (M2–M4 of the filter design).
- N2: No schema renaming of historical columns (`proxy_epoch_id`, `proxy_epoch`,
  `capture_source` values) — names stay, semantics documented.
- N3: No performance harness rework; the proxy-pair performance suites are deleted, a
  Guard-pair performance harness is a separate future task.
- N4: NoGuard feature additions ride along.

## Anti-goals (failure modes to avoid)

- Breaking Guard by deleting proxy.proto naively (guard.proto imports it; guard's gRPC surface
  is built from shared messages).
- A database with historical proxy rows failing to open or silently misreporting.
- Half-removed UI: an OpenAPI path gone but a frontend component still polling it.

## Approaches considered

- **A. Keep proxy.proto as a types-only file** — smallest diff, but permanently keeps a dead
  contract and the "preserve proxy descriptors" norms. Rejected: the operator wants proxy gone
  fully, and the wire-compat reason for preservation died with the proxy.
- **B. Fold shared messages into guard.proto (picked).** All shared message/service definitions
  move verbatim (same field numbers) into `contracts/hydra/guard/v1/guard.proto`, package
  `hydra.guard.v1`; proxy.proto deleted; `hydra-wire` compiles one proto; Guard/Core consumers
  re-point to the same type names under one module. Field numbers are unconstrained by any
  external peer (Core↔Guard ship as one paired bundle), so verbatim moves keep churn minimal.
- **C. New common.proto imported by guard.proto** — preserves separation for a future second
  data plane, but reintroduces a second proto file for zero current need. Rejected for now;
  a future data plane can re-split.

## The removal, area by area

### 1. Contracts / codegen

- Move the shared definitions (Actor, ServiceConfig, ApplyResult, EventBatch,
  AckCaptureRequest/Reply, GetFlowHistory*, GetCaptureBody*, Transport, Direction,
  InspectionMode, ApplyServiceSnapshotRequest, ApplyRuleSnapshotRequest, StreamTelemetryRequest
  and whatever else guard.proto references) from proxy.proto into guard.proto verbatim; rewrite
  in-file references from `hydra.proxy.v1.X` to local names; delete
  `contracts/hydra/proxy/v1/proxy.proto`.
- `hydra-wire/build.rs`: compile only guard.proto; keep the staging-rename publish and
  exported `OUT_DIR` (DECISIONS040 mechanism unchanged). `src/lib.rs`: single module path
  (`hydra::guard::v1`, re-exported as `hydra_wire::v1` so consumer churn is an import-line
  change).
- `scripts/check-contracts.sh`: drop the proxy-only protoc pass; keep include-imports
  validation + openapi diff + architecture check. `scripts/check-architecture.py`: remove the
  proxy deny-list edges and the `proxy.proto` path assertion; encode the new allowed edge set
  (no `hydra-proxy`).

### 2. Shared Core plumbing (the surprising coupling)

- Hoist the plane-neutral capture-consumer machinery — `CaptureConsumer`, `ConsumerConfig`,
  `CaptureAck`, `system_actor()`, body helpers used by `guard_client` — out of
  `infrastructure/proxy_client/` into a plane-neutral module (e.g.
  `infrastructure/capture_consumer/`); `guard_client` re-points; delete `proxy_client/`
  wholesale.
- `infrastructure/capture_session.rs` seam stays (it is the guard adapter's base).
- `modules/traffic/capture_body.rs`: guard rows remain; unknown-epoch default flips from
  `"proxy"` to `"guard"`.
- `modules/flags`: `ingest_proxy(&EventBatch)` renamed `ingest_capture` (same behaviour —
  Guard capture telemetry arrives in the same `EventBatch` shape); actor id `"proxy"` →
  the ingesting plane's id.
- `infrastructure/maintenance.rs`: drop the proxy snapshot re-apply; guard reconciliation
  already re-applies via its own client.

### 3. Core features that die with proxy (removed, not ported)

- `infrastructure/proxy_client/` (above); CLI `--socket` proxy arg, `apply`/`status`
  subcommands' proxy parts; the proxy reconcile/consumer tasks in `app.rs`; `ProxyView` state.
- `GET /api/v1/system/proxy` endpoint + `ProxyView` schema + OpenAPI paths/components.
- WASM decoder/protocol activation: `modules/protocols/{service,deactivation}.rs` RPCs to
  ProxyControlClient; the protocol registry data model stays (services keep `protocol_id`),
  activation UI/API goes.
- Request-checker settings/programs HTTP (`checker_http.rs`, `checker_program_http.rs`) —
  proxy-only management of proxy-run checkers; Guard python programs are provisioned on the
  Guard filesystem by design.
- Traffic diagnostics owned by the proxy socket: `probe_service`, favorites/history WS
  snapshots, `preview_filter` (FilterTestDialog). Guard-served history/bodies stay.
- `modules/settings`: `proxy_view` (applied-confirmation channel) removed; settings that only
  Proxy consumed (capture-store history/compression confirmation) drop their applied-reporting;
  operations settings untouched.
- `modules/services/repository.rs`: proxy ACK revision handling and `"proxy_sync"` audit actor
  removed; `control_counters.proxy_epoch` column stays (N2).

### 4. Domain model (crates)

- `hydra-domain`: remove `BackendKind::Proxy`, `Backend::Proxy`, `ProxyEndpoints`,
  `proxy_listen/proxy_upstream/proxy_endpoints`, `validate_proxy_service`, the proxy capability
  matrix and `BufferedEnforcement`; keep the `Block { http_status }` action in the rule schema
  (stored rows may reference it; compile-time validation already refuses it where
  unenforceable). `ServiceInput`/service HTTP: drop `listen_address`/`upstream_address`, TLS,
  forwarding, protection payload — the omission-equals-legacy-proxy rule dies: `backend` becomes
  required in input semantics, guard-shaped.
- Migration: new `migrations/00XX_remove_proxy.sql` — rebuild `services` (and any
  `backend_kind`-constrained tables) with CHECK `('guard')`, deleting proxy-backed rows
  (a removed product cannot serve them; the deletion is logged in the migration's
  companion note and visible via audit); historical event/epoch columns untouched.
- `hydra-wire` conversions (`From<&Backend> for v1::ServiceBackend`) narrow to guard.
- Crates orphaned by the removal: `hydra-protocol-runtime` (WASM host) — deleted with proxy;
  `hydra-protocol-sdk` — deleted if its only consumer is proxy (builder verifies; if Core's
  protocol registry uses types from it, keep the used subset); `hydra-rewrite` and
  `hydra-compression` — builder verifies actual Core usage; proxy-only → delete.
- `hydra-request-checkers`: remove `Runtime::Wasm`; the crate becomes Guard-only (this is what
  unblocks the filter-contract protocol change).

### 5. Frontend

- Regenerated: `contracts.d.ts`, `operations.ts` (proxy endpoint/schema gone).
- Removed: proxy status polling + header/banner copy (`ConsoleLayout.vue`, `SessionGate.vue`),
  proxy backend form paths + decoder activation gating (`ServiceForm.vue`, `backend.ts`,
  `guardBackend.ts`, `decoders.ts` activation), service metrics forwarding stats
  (`metrics.ts`, `useServiceMetrics.ts`, `ServiceMetrics.vue` — proxy-only feature),
  proxy provenance (`provenance.ts`), proxy copy in traffic/history/errors components,
  "pending proxy" settings copy, request-checker settings UI, filter preview dialog
  (proxy-port based) or its proxy wording if the feature survives without proxy.
- `bun test` suites updated; `bun run build` green; `check-contracts.sh` green after regen.

### 6. Installer / deploy / scripts / CI

- `scripts/install-hydra.sh`: stop installing/downloading/verifying the proxy binary; drop
  `proxy_config()`, `PROXY_UNIT`, core unit `After=hydra-proxy.service`; uninstall lists;
  `--config-only`; the `{CORE,PROXY} <= set(checks)` requirement becomes core+guard.
- Delete `deploy/systemd/hydra-proxy.service`, `config/proxy.example.json`;
  fix `hydra-core.service` dependencies; `deploy/README.md` rewritten for the pair.
- `scripts/redeploy-remote.sh` drops proxy targets; `redeploy-proxy-remote.sh` deleted;
  `scripts/publish-s3.sh` publishes core+guard keys (S3 key set changes — release note).
- `scripts/smoke-capture-body.sh` (Core+Proxy two-process smoke) deleted; the required
  two-process smoke becomes the existing Core+Guard smoke (run-8 pattern), kept and asserted
  in CI.
- CI (`.github/workflows/ci.yml`): musl release build `-p hydra-core -p hydra-guard`; e2e job
  drops all proxy-pair suites; compatibility tests updated (installer assertions no longer
  expect proxy artifacts); `m1_mixed.py` and the mixed-backend acceptance deleted (mixed
  three-process topology no longer exists).

### 7. Tests

- Deleted with the crate: `apps/hydra-proxy/**` including its integration tests;
  `tests/e2e/` proxy-pair suites (relay, udp_history/accounting, forwarding, tls, http_filters,
  request_checkers, service_retry, diagnostics, browser/stream suites that spawn proxy,
  `m1_*.py`); `tests/fixtures/visible_traffic_harness.py` and the performance suites using it;
  `tests/performance/` proxy-pair scripts.
- Updated in place: Core unit tests referencing proxy defaults/epochs (`guard_client/tests.rs`,
  `traffic/tests.rs`, `services/*`, `api/*`, `history_audit_tests.rs`, `settings/tests.rs`),
  `tests/compatibility/{installer,installer_config}.py`, operator-harness `lib.sh` references.
- Kept: all guard suites, e2e guard fixtures, farm/flags/operations e2e (Core-only paths),
  browser smoke (frontend build smoke — separate known-failure, unchanged).

### 8. Docs

- `AGENTS.md`: rewrite the topology sections (pair = Core+Guard; delete the preservation rules
  for proxy.proto and the 2026-12-05 note; keep everything else standing).
- `REPOSITORY_STRUCTURE.md`: remove `apps/` proxy + orphaned crates from the tree/dependency
  contract; update socket/path conventions.
- `DECISIONS.md`: new entry recording the removal, the superseded notes, the migration policy,
  and the S3/CI release-notes impact.
- `SPEC.md` §2/§4/§5/§6/§10/§11/§12/§15: amended to the two-process product (product truth must
  not contradict the tree); historical progress/review/run docs untouched.
- `docs/INSTALL.md`, `CONFIGURATION.md`, `DEVELOPMENT.md`, `REQUEST_CHECKERS.md`,
  `CUSTOM_DECODERS.md`, `CRITICAL_SPOOL.md`, `PERFORMANCE.md`, `flag-forwarding.md`,
  `operator-ready-release-checklist.md`: proxy sections removed or rewritten; historical
  run/progress docs untouched.

## Build order (each step gates: fmt, clippy, workspace tests, contracts/architecture checks)

1. Contracts fold + codegen (proto move, build.rs, lib.rs, guard re-point, scripts).
2. Core plumbing: hoist capture-consumer, delete proxy_client, app.rs/CLI/tasks.
3. Core feature removal: protocols activation, checker HTTP, traffic diagnostics proxy parts,
   settings proxy_view, repository/flags/maintenance.
4. Domain narrowing + migration.
5. Frontend removal + regen + tests.
6. Installer/scripts/CI/tests-tree cleanup.
7. Docs/AGENTS/DECISIONS/SPEC.

## Honest evidence

- Workspace gates green; `check-contracts.sh` (one proto) green; architecture check green.
- Core+Guard two-process smoke PASS (the only supported pair); Proxy pair: **N/A — removed**.
- Database migration verified against a DB containing a proxy-backed row (fixture or lab copy):
  startup succeeds, row deleted, audit note written.
- team1 live lab: Core+Guard pair restarts clean; `desired == applied`; Guard capture/enforcement
  unchanged (its status contract loses nothing it consumed — `ProxyView` was Core-side).
- CI: e2e suite list matches the remaining product; browser-smoke known failure unchanged.

## Resolved builder-check findings (2026-12-12)

1. **Migration model (the services store is JSON, not a table).** The canonical service store is
   `control_state.services` (migration 0002); `backend_instances` (0030) and `capture_source`
   (0031) are the per-plane tables. The migration is therefore a **Rust-side startup
   migration**: deserialize the services JSON with a legacy-tolerant input shape, then
   (a) **delete** every plain-proxy service (including `backend`-absent rows — omission meant
   legacy proxy) with an audit entry per deleted service, and (b) **sanitize-and-keep**
   guard-backed services by stripping the removed payload fields (`forwarding`,
   `listen_address`, `upstream_address`, TLS, protection) which would hard-fail
   `deny_unknown_fields`, rewriting `control_state.services` and bumping the revision.
   After startup migration, the domain shape is strict. No SQL JSON surgery.
2. **Critical stream dies with the proxy.** The durable critical-finding path
   (`stream_critical`/`ack_critical`, `critical_receipts`, `critical_spool_bytes`/
   `critical_dropped` status fields) is proxy-only and is removed. Guard's durable spool +
   ACK floor remains the loss-accounting mechanism; Guard flag ingestion is bounded/lossy
   parsed events, exactly as its wire contract states. The removal of the per-receipt
   durability guarantee is recorded in DECISIONS and the honesty doc — not silently dropped.
   `critical_receipts` rows stay as inert history (see 4).
3. **CI-assertable smoke.** The VM-only run-8 harness cannot run in CI (operator restriction is
   about this dev host; CI runners may run process pairs). CI gains a new
   `tests/e2e/guard_pair.py`: a real Core+Guard two-process pair over the unix socket with the
   default (non-kernel) Guard build — boots, handshakes, applies a service snapshot, reports
   honest `kernel_unavailable` refusal, streams telemetry. CI asserts the **control-plane
   contract**; kernel attach evidence remains team1-only (recorded as such — the honest split,
   not a downgrade).
4. **DB artifacts policy: rows that assert a live plane are deleted; historical findings are
   kept.** `backend_instances` `'proxy'` rows are deleted by the migration (and the
   fresh-install proxy backfill stops); `traffic_favorites`, checker settings/programs tables
   and `protocol_activations` rows stay as inert history (their UI/API is gone; irreversible
   drops are avoided). `backend_instances` itself survives single-plane with the guard row —
   capture-source routing still reads it.
5. **WASM plugin surface is retired product-wide.** With proxy gone, `hydra-protocol-runtime`
   has no consumer and Guard's extension paths are native-Rust compile-time parsing and the
   python filter pool (filter design M3/M1). The plugin concept is retired until a Guard-side
   design revives it: `hydra-protocol-sdk` and `hydra-protocol-runtime` are deleted,
   `plugins/` (whose examples depend on the sdk) is deleted, and the AGENTS.md rewrite amends
   the "WASM plugin is the hot-loaded extension format" norm accordingly. Git history keeps
   all of it for a future revival.
6. **UI: re-point where the data survives, delete where it doesn't.** The capture-health
   banner and login/readiness gating (`ConsoleLayout.vue`, `SessionGate.vue`) re-point from
   `/system/proxy` to `/system/guard` (GuardView already carries capture health, flows and
   revisions) — UX preserved, no proxy feature ported. Deleted outright: forwarding-stats
   metrics, Traffic favorites/probe/WS-history snapshots, `FilterTestDialog`/`preview_filter`
   (traffic preview dies as a user-facing capability until a Guard-side design exists),
   request-checker settings UI.

## What's left to the builder

- Exact list of messages guard.proto references (mechanical: move what fails to compile).
- `hydra-protocol-sdk` / `hydra-rewrite` / `hydra-compression` consumer verification (keep the
  used subset or delete).
- The settings-model shape after `proxy_view` removal (which confirmation fields survive).
- FilterTestDialog fate (feature removal vs rewording) once its backend dependency is clear.
- Migration SQL details per actual schema.
