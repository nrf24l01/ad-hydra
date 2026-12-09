# Multi-backend implementation notes — milestone M1 (backend abstraction)

**Date:** 2026-12-01
**Owner:** implementation subagent (sole product-code/build owner for this phase)
**Baseline evidence:** [`multi-backend-baseline.md`](multi-backend-baseline.md) (separate pass)
**Normative inputs:** `SPEC.md` §15, `AGENTS.md` (multi-backend amendment), `REPOSITORY_STRUCTURE.md`,
[`adr/ADR-041-multi-backend-network-plane.md`](adr/ADR-041-multi-backend-network-plane.md),
`docs/HYDRA_MULTI_BACKEND_SPEC.md`, `IMPLEMENTATION_PLAN.md` M1.
**Review received:** [`multi-backend-code-review.md`](multi-backend-code-review.md) (read-only, B1–B3,
S1–S3).

No commits, no push. Nothing here is claimed as a completed milestone: the runtime gate is **NOT RUN**
(§6).

## 1. Scope actually delivered

The M1 slice is a **backward-compatible backend abstraction**. Existing Proxy behaviour, filter
semantics and the two-process default are unchanged; Guard is a modelled, validated, *unapplied*
backend — there is no Guard binary, no apply loop and no status endpoint in this change.

| Area | Delivered |
| --- | --- |
| Domain model | `crates/hydra-domain/src/backend.rs`: `BackendKind`, `InspectionMode`, `UnavailablePolicy`, `Capability`, `GuardBackend`, `Backend`, `ProxyEndpoints`; `Service.backend` (default `proxy`, skipped when plain) and optional `listen_address`/`upstream_address`. |
| Validation | Split into `validate_proxy_service` / `validate_guard_service`; bounded Guard scope; unavailable modes refused; Guard/proxy-only features refused; duplicate Guard scope refused. |
| Wire | `contracts/hydra/proxy/v1/proxy.proto`: additive `optional ServiceBackend backend = 11` plus `BackendKind`/`InspectionMode`/`UnavailablePolicy`/`ServiceBackend`/`GuardScope`. No renumbering. Conversions in `crates/hydra-wire/src/lib.rs`. |
| Capability validation | `crates/hydra-filter-engine/src/capability.rs`, called from `CompiledSnapshot::compile`; derives requirements from the expression/action and the *service's* backend. |
| Core registry | `apps/hydra-core/src/infrastructure/backends/`: `route`, `services_for`, `snapshot_for`, `is_fully_proxy`, `rules_for`, `has_non_proxy_rule_scope`, the single `record_applied`/`record_error`/`record_unavailable` writers, and `Registry::{new, attach, status}`. |
| Proxy request plumbing | `proxy_client::proxy_request` is the single builder used by `apply_config` (daemon) and `apply` (CLI); it sends proxy services and proxy-scoped rules only. |
| Migration | `migrations/0030_backend_instances.sql`: per-backend desired/applied row, backfilled from `services_applied_revision`, Guard absent. |
| REST/OpenAPI | `ServiceInput.backend` (`BackendInput` tagged `kind`), optional endpoints, registered schemas; `contracts/openapi.yaml` and `frontend/src/generated/*` regenerated from the handlers. |
| Frontend | `frontend/src/features/services/backend.ts` + 8 tests; Services/Metrics/Protocols pages render a Guard scope instead of a fake listener, label an unavailable mode, and show the fail policy **and its consequence** (`on unavailable: allow · the service stays reachable` / `deny · the service is refused when Guard cannot inspect it`). |
| Baseline lint fixes | Clippy dead-code helpers (see §5) and the flaky settings test (§5). |

## 2. Compatibility contract (the part that must not regress)

1. **Legacy JSON.** A service document without `backend` deserializes to `BackendKind::Proxy`, and a
   plain proxy service serializes **without** a `backend` key and **with** both endpoints. Pinned by
   `crates/hydra-domain/tests/backend_model.rs::proxy_serialization_keeps_the_legacy_field_set`.
2. **Legacy protobuf.** An older Core omits field 11; the new parser maps absent to proxy and the new
   encoder keeps field 11 absent for a plain proxy service, so the wire form is byte-identical.
   Pinned by `crates/hydra-wire/src/lib.rs::absent_backend_field_means_proxy_and_stays_absent`.
3. **Old Proxy deployment.** `proxy_client::proxy_request` drops Guard services and Guard-scoped rules
   before conversion, and the result parses through the pre-M1 `ServiceSnapshot::try_from` parser
   (which requires both endpoints). Pinned by
   `apps/hydra-core/src/infrastructure/proxy_client/proxy_request_tests.rs` — these call the same
   function `apply_config` calls, not a test-only helper.
4. **Update omission.** A PATCH that omits `backend` keeps the stored backend (review B1). Pinned by
   `services/http.rs::backend_input_tests::an_update_that_omits_the_backend_preserves_a_guard_service`
   and `..._keeps_a_legacy_proxy_service`, through `into_service_with_previous` (the production path).
5. **Existing DB.** Migration 0030 backfills the proxy row from `services_applied_revision`; an
   existing install keeps its applied revision. Pinned by
   `infrastructure/backends/tests.rs::an_existing_installation_backfills_as_proxy_backed`.

## 3. Honesty rules enforced in code

- **No fabricated Guard status.** The Proxy ACK records only the `proxy` backend row. When a snapshot
  contains a Guard service, the `guard` row is written with `applied_revision = 0`, `connected = 0`
  and the structured reason `guard data plane is not available in this build`. When no Guard service
  remains, the row is deleted rather than left as a phantom backend.
- **No false whole-snapshot "applied".** `list` computes applied state per owning backend; a mixed
  snapshot reports `apply_status = "pending"`, the proxy service shows applied, the Guard service
  shows `applied_enabled = null`. A Guard-scoped rule keeps the filter list pending because the Proxy
  never received it.
- **`strict_response` is refused three times**: domain validation, capability validation, and the HTTP
  error message. `Capability::ResponseSuppression` is in no advertised set.
- **No silent downgrade.** A proxy backend with a Guard mode, a Guard backend with a listener/upstream/
  TLS/forwarding/protection budget, an unknown mode, and a duplicate Guard scope are all errors.

## 4. Reviewer disposition

| Finding | Status | Evidence |
| --- | --- | --- |
| **B1** PATCH resets backend | **Fixed** | `or_else(previous.backend)` + 3 tests through the production DTO path |
| **B2** Guard config reaches Proxy | **Fixed** | `proxy_request` choke point used by `apply_config` and `apply`; 4 tests incl. old-parser round trip and rule scoping |
| **B3** wildcard/multicast local addresses | **Fixed** | `GuardBackend::validate` rejects `is_unspecified`/`is_multicast`; IPv4+IPv6 test |
| **S1** duplicated/dead registry SQL | **Fixed** | one writer per outcome (`record_applied`/`record_error`/`record_unavailable`); unused async mutators removed; tests exercise the production writers |
| **S2** hardcoded `'proxy'` success attribution | **Fixed** | writers take `BackendKind`; proxy/guard rows proven independent |
| **S3** Guard scope overlap | **Fixed (stricter)** | duplicate `(interface, port)` is refused deterministically with a message that names the missing deduplication. Observation-only overlap is therefore also refused until M2 can label/dedupe observations. |
| **F1** cross-backend filter accepted then dropped by every plane | **Fixed** | `CompiledSnapshot::compile` rejects a rule whose service scope spans two backends (`filter … spans services of two backends`), before it can be stored. Proxy-only and guard-only shared rules unchanged. 3 filter tests + 1 API test. |
| **F2** `record_error` left `desired_revision` at 0 | **Fixed** | `record_error` takes the desired revision and advances it monotonically (`MAX`) while leaving `applied_revision` at the last success. Tests cover failure, stale failure and stale ACK. |
| **F3** Guard bookkeeping only on the success path | **Fixed** | Guard desired/unavailable bookkeeping now runs for every `services` revision regardless of the Proxy outcome, so a Proxy failure cannot leave a stale Guard row; the row is still removed when no Guard service remains. Test: `a_proxy_failure_never_leaves_a_stale_guard_row`. |
| **Follow-up review (final)** | **No blockers** | Reviewer verified F1–F3 closed on the frozen snapshot. The additive `backend_kind`/`inspection_mode` fields on `GET /api/v1/services` were added in the same pass so the runtime fixture can distinguish backends without inferring from an absent key. |

Rollback note raised by the review is accepted and recorded in §7: once a Guard service exists, a
pre-M1 Core cannot parse `control_state.services` (its `Service` has `deny_unknown_fields` and no
`backend`). Proxy-only installations are unaffected because plain proxy services serialize unchanged.

## 5. Baseline lint fixes (kept separate from the backend work)

1. **Clippy dead code (baseline F1, `38dc63b`).** `RefusalReason::as_str` is now the single reason
   vocabulary in `inspection/capture/store/mod.rs` (the file used to repeat `"message_cap"` literals);
   `CaptureStoreCounters::refused_for` is `#[cfg(test)]` because only tests read one reason — the
   status path reports the whole array. Nothing was deleted that production uses, and no lint was
   suppressed. `cargo clippy --workspace --all-targets -- -D warnings` now exits 0.
2. **Flaky `modules::settings::tests:313` (baseline F2).** Root cause: `hydra-compression` keeps the
   level in a process-global `AtomicI32`; `save_actor_audit_outcome_and_restart_view_are_real` writes
   it while the history test asserts it. Fixed by a `COMPRESSION_GLOBAL` mutex around the two tests
   that touch the global. **No assertion was changed or weakened.** 5/5 consecutive module runs green
   (previously 2/3 failed).
3. Two pre-existing clippy nits surfaced by `--all-targets` in `append.rs` (an unused test hook and a
   redundant `let n = n`) were removed for the same green gate.

## 6. Verification actually run (and what was not)

All numbers below were produced **after the source was frozen** for review (last product edit
`2026-12-01T11:50:42Z`; binaries built `11:47Z` proxy / `11:55Z` core, both newer than their own
newest source). They supersede the earlier partial table and are the only figures to cite for this
tree.

**Frozen source identity** (`/tmp/opencode/hydra-m1-artifacts/source-fingerprint.json`):

| Item | Value |
| --- | --- |
| `source_head` | `ff6a2aeadea747b3d0e141eedb7eabe2fad5242e` (branch `main`) |
| Tree state | dirty: uncommitted M1 work, **not** a clean-release claim |
| Tracked product diff (`git diff HEAD -- apps crates contracts migrations frontend/src tests scripts Cargo.*`) | sha256 `f9913f0b34de99f9c667bdecc1a3838be9d7ac55f0bc2980ce8c47bc782e17e2`, 184,405 bytes |
| Changed-file manifest (51 files, 17 untracked) | sha256 `f810395ac256ff37d9a8a6591caab5705d05db33129996ab56aedb51a6365611` |
| Embedded frontend bundle (37 files, 1,612,965 bytes) | sha256 `5903520a89f241d07b373d6f7da0c8c666e1e16ea6574e72f1e2bdfa1f0dc0af` |
| `Cargo.lock` / `rust-toolchain.toml` / `frontend/bun.lock` | `41f2cd3d…`, `2ad6f154…`, `53f521bb…` (full values in `provenance.json`) |

| Command | Result |
| --- | --- |
| `cargo fmt --all -- --check` | clean (exit 0) |
| `cargo check --locked --workspace --all-targets` | 0 errors |
| `cargo clippy --locked --workspace --all-targets -- -D warnings` | exit 0 (baseline was 101) |
| `./scripts/check-contracts.sh` | exit 0 (protoc descriptor + OpenAPI generate-and-diff) |
| `python3 scripts/check-architecture.py` | OK |
| `python3 scripts/generate-frontend.py --check` | OK |
| lib crates (`hydra-domain`, `-filter-engine`, `-rewrite`, `-compression`, `-wire`, `-protocol-sdk`) | **116 passed, 0 failed** |
| `hydra-protocol-runtime` | **131 passed, 0 failed** |
| `hydra-core --lib`, 18 non-network module filters | **224 passed, 0 failed** |
| `hydra-core --test identity` | **15 passed** |
| `hydra-proxy --lib`, 15 non-network module filters | **333 passed, 0 failed** |
| `hydra-proxy --test critical_spool` / `--test capture_spool` | **9** / **71 passed** |
| frontend `bun run typecheck` / `bun test` / `bun run build` | clean / **232 passed, 1 skip** / built, `dist` verified newer than `src` and embedded |

Rust subset totals: 116 + 131 + 224 + 15 + 333 + 9 + 71 = **899 passed, 0 failed, 1 ignored**.

Tests added by M1 (**63**): 17 domain `backend_model.rs`, 3 domain inline, 5 wire, 3 filter inline,
13 filter `capabilities.rs`, 7 `infrastructure::backends`, 4 `proxy_client::proxy_request_tests`,
11 `modules::services`. Growth vs baseline: `hydra-wire` 25 → 30, `modules::services` 17 → 32.

**NOT RUN (local restriction still in force):** any Hydra process, capture/relay fixture, e2e suite,
browser suite, performance/load matrix, `tests/compatibility/installer*.py`. `tests/e2e/*` and
`tests/performance/*` are **NOT RUN**, never PASS.

**Runtime gate: NOT RUN here.** M1 remains provisional until the team1 lab run of
`tests/e2e/m1_mixed.py` and `tests/e2e/m1_backend_registry.py` passes against the staged binaries
(artifact manifest and commands in §9).

## 7. Deferred, with reasons

- **Guard create/edit UI.** The Services form sends endpoints and no `backend`; a Guard service can be
  created through the API but not edited in the UI (the update is refused with a clear message rather
  than silently rewritten). A Guard form needs interface/port selection UX and belongs with M2, when a
  Guard data plane exists to validate against.
- **`/system/guard` status endpoint and Guard apply loop.** Not created: there is nothing to report
  and no honest apply state to show. `route`/`snapshot_for`/`rules_for` are the seams M2 fills.
- **Observation-overlap labelling/deduplication.** M1 refuses duplicate Guard scope outright. Relaxing
  it requires a source label on captured events, which does not exist yet.
- **Rollback note for operators.** Once a Guard service exists, downgrading to a pre-M1 Core fails to
  parse `control_state.services`. Proxy-only installations are unaffected. This must be in the M1/M2
  release note; it is not yet written into `docs/INSTALL.md` (docs owned by another agent).
- **Guard creation form and per-service fail-policy editing.** The API carries `backend.on_unavailable`
  and the UI displays its consequence, but there is no form to set it; that arrives with the M2 Guard
  data plane.
- **Per-message capture identity** (backend instance / source epoch) is untouched; that is M2/M3 work.
- **`serde_json` unused dependency warning in `hydra-protocol-sdk`** is pre-existing and unrelated; left
  alone rather than editing an unrelated crate.

## 8. Files changed

Product code: `crates/hydra-domain/{src/lib.rs,src/backend.rs,tests/backend_model.rs}`,
`crates/hydra-wire/src/lib.rs`, `crates/hydra-filter-engine/{src/lib.rs,src/capability.rs,tests/capabilities.rs,tests/semantics.rs}`,
`apps/hydra-core/src/{infrastructure/mod.rs,infrastructure/backends/*,infrastructure/proxy_client/mod.rs,infrastructure/proxy_client/proxy_request_tests.rs,modules/services/http.rs,modules/services/repository.rs,modules/services/tests.rs,modules/settings/tests.rs}`,
`apps/hydra-proxy/src/{transport/mod.rs,transport/routing.rs,transport/udp.rs,transport/tcp_tests.rs,transport/udp_tests.rs,inspection/mod.rs,telemetry/mod.rs,grpc/diagnostics.rs,forwarding/bridge.rs,history/mod.rs,history/active_tests.rs,inspection/capture/store/mod.rs,inspection/capture/append.rs,inspection/capture/relay/tests.rs,request_checks/mod.rs,state/tests.rs}`,
`contracts/hydra/proxy/v1/proxy.proto`, `contracts/openapi.yaml`, `migrations/0030_backend_instances.sql`,
`frontend/src/{features/services/backend.ts,features/services/backend.test.ts,features/services/ServicesPage.vue,features/services/ServiceMetrics.vue,features/services/forwarding.ts,features/protocols/ProtocolsPage.vue,generated/contracts.d.ts}`.

Docs: this file. `docs/multi-backend-baseline.md` gains a dated post-baseline section. Untouched:
`AGENTS.md`, `SPEC.md`, `REPOSITORY_STRUCTURE.md`, `DECISIONS.md`, `IMPLEMENTATION_PLAN.md`,
`docs/HYDRA_MULTI_BACKEND_SPEC.md`, `docs/adr/ADR-041-*`, `docs/multi-backend-code-review.md`,
`docs/multi-backend-team1-preflight.md`, `docs/team1-capture-verification.md`, and all untracked user
work (`tests/e2e/browser_streams_workspace.py`, `IDEA.md`, `.VSCodeCounter/`, `ad-test/`,
`plugins/examples/crypter-grpc/`, `scratch/`).

## 9. Release artifacts and remote M1 gate

> **Bundle history.** r2 (`/tmp/opencode/hydra-m1-artifacts`) was **rejected**: both binaries
> SIGSEGV'd on `--help` before any syscall. Root cause was a build-flag defect, not product code:
> `-C link-arg=-static` forced a non-PIE static link while rustc had already selected musl's
> static-PIE startup object, leaving `_DYNAMIC` undefined at address 0. See
> [`multi-backend-linker-review.md`](multi-backend-linker-review.md) and the runbook §1.1.
> The first attempt note's "GOT never filled" claim was **wrong**; the GOT was populated and the
> NULL was `_DYNAMIC`. r2 is retained unmodified as evidence. **r3 is the current bundle** and its
> executability is still pending the remote `--help` smoke.

### 9.1 r3 (current)

Built from the frozen tree in §6, one build invocation, no concurrent builds.

| Item | Value |
| --- | --- |
| Artifact root | `/tmp/opencode/hydra-m1-artifacts-r3` |
| `hydra-core` | `1d87d339a52d8e532db836806af228d2cd7e9ca5a4e08c0df7accb6cfa44dc6b`, 22,246,352 B (21.22 MiB) |
| `hydra-proxy` | `5d28f68e5a281267d0a915b5105f3d7eb7fa39f2c6d0add182503aaa66076ea9`, 12,839,616 B (12.24 MiB) |
| Combined | 35,085,968 B = **33.46 MiB** |
| Manifest | `artifact-manifest.json` = `{source_head, binaries:{hydra-core, hydra-proxy}}` |
| Provenance | `provenance.json` (build command, env, ELF tags, link manifest, locks, harness hashes) |
| Harness | 12 files (`harness/tests/e2e/*`, `harness/tests/fixtures/*`) — unchanged from r2 |
| Source | **unchanged from r2**: product diff `f9913f0b…`, `source_head ff6a2ae` |

Build: `cargo build --locked --release --target x86_64-unknown-linux-musl -p hydra-core -p hydra-proxy`
with a **fresh** `CARGO_TARGET_DIR`, and **no** `RUSTFLAGS`, `RUSTC_WRAPPER` or linker override.
Both are `e_type=DYN` with `PT_DYNAMIC`, `.rela.dyn` (27,849 / 22,797 relocations) and **no**
`PT_INTERP`; the entry's `lea _DYNAMIC` resolves to a real address. Already stripped by
`[profile.release] strip = true`; **no additional stripping or recompression** was applied.

`musl-gcc` is deliberately not used as the linker here: this host's `musl-gcc.specs` injects
`-dynamic-linker` unconditionally, which yields a `PT_INTERP` binary. On Ubuntu CI the same recipe
gives static-PIE, which is why the CI command line is not reproduced verbatim on this host.

**Not yet claimed:** executable validity. That needs the remote `--help` smoke (runbook §3.5); every
gate after it is unexecuted.

Operator note (for the docs agent, not fixed here): **changing a service's backend while shared
filters reference it requires re-scoping those filters first.** A filter whose service scope spans
two backends is now rejected, so the edit order is "narrow or split the filter, then switch the
backend", not the reverse.
