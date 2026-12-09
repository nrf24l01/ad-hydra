# Multi-backend extension — baseline verification report

**Date:** 2026-12-01
**Owner:** baseline verification subagent (sole local build/test owner for this phase)
**Purpose:** establish the real state of the checkout before any product change for the
2026-12-01 multi-backend amendment (`docs/HYDRA_MULTI_BACKEND_SPEC.md`, ADR-041), and name the
concrete code seams milestone 2 must touch.

This is a verification record, not a release note. Every number below was produced by a command in
this session on this host, except where a historical value is explicitly labelled as cited.

## 1. Local constraint honoured

Runtime work is **out of scope** for this pass and was not performed:

- No `hydra-core` or `hydra-proxy` process was started.
- No capture, relay, browser, e2e or performance fixture was run.
- No `cargo test` invocation that launches Hydra, binds a listener, or drives traffic was run.
  Test modules were selected after inspecting them; the selection is listed in §6 and the excluded
  set in §7.
- `scripts/check-contracts.sh` was run because its OpenAPI step is `cargo run -p hydra-core -- openapi`,
  which prints the generated YAML and exits. It starts no server, opens no socket and does not touch
  the database.

Remote runtime verification belongs to a different agent; see `docs/multi-backend-team1-preflight.md`
(currently `BLOCKED` at SSH authentication, no remote command executed).

## 2. Repository identity and working-tree inventory

| Item | Value |
| --- | --- |
| Branch | `main` |
| Local `HEAD` | `ff6a2aeadea747b3d0e141eedb7eabe2fad5242e` |
| Remote `origin/main` | `ff6a2aeadea747b3d0e141eedb7eabe2fad5242e` (identical; not ahead/behind) |
| HEAD subject | `test(capture): enumerate every capture reason and assert latency, not just arrival` (2026-11-29) |
| Working tree | not clean (see below); no commits, no staging, no push were performed |

### 2.1 Tracked modifications

| File | Delta | Owner | Action |
| --- | --- | --- | --- |
| `tests/e2e/browser_streams_workspace.py` | +641 / −13 | user work (Streams workspace assertions) | **preserved untouched**; not run |
| `AGENTS.md` | +23 / −10 | concurrent docs agent (multi-backend amendment) | not touched |
| `SPEC.md` | +63 / −39 | concurrent docs agent | not touched |
| `REPOSITORY_STRUCTURE.md` | +96 / −39 | concurrent docs agent | not touched |
| `DECISIONS.md` | +52 (ADR 041 index entry) | concurrent docs agent | not touched |
| `IMPLEMENTATION_PLAN.md` | +42 | concurrent docs agent (multi-backend milestones) | not touched |

The four normative documents (plus the delivery plan) were being amended by another agent while this
baseline ran; `IMPLEMENTATION_PLAN.md` changed *during* the session. That is allowed for docs-only
work and did not affect any check here: no product code changed during the session
(`git diff --stat -- apps crates migrations contracts frontend/src` is empty at the end of the pass).

### 2.2 Untracked, preserve as-is

| Path | Size | Note |
| --- | --- | --- |
| `docs/HYDRA_MULTI_BACKEND_SPEC.md` | 375 lines | user-provided specification, source of the amendment |
| `docs/adr/ADR-041-multi-backend-network-plane.md` | 23.5 KB | concurrent docs agent |
| `docs/multi-backend-team1-preflight.md` | — | concurrent docs agent, remote preflight |
| `docs/team1-capture-verification.md` | 287 lines | separate user work |
| `IDEA.md` | — | user work |
| `.VSCodeCounter/2026-10-17_22-35-03/` | 416 KB, 9 files | tool output, user work |
| `ad-test/ctfcup-2024-ad/` | 18 MB | user-supplied CTF sources |
| `plugins/examples/crypter-grpc/` | **2246 untracked files** | user-supplied plugin example |
| `scratch/` | 2.2 MB, 134 files | prior-session logs, reports and screenshots |

**Hygiene finding (not fixed):** `plugins/examples/crypter-grpc/target/` contributes 2246 of the
untracked files because that example has no `.gitignore`, unlike
`plugins/examples/length-prefixed/.gitignore`. Root `.gitignore` only ignores `/target/`. This makes
`git status -uall` unreadable and risks an accidental 2000-file commit. A nested
`plugins/examples/crypter-grpc/.gitignore` (or a `**/target/` rule) is the minimal fix. This is a
repository-hygiene change, not product code, and was left to the manager.

## 3. Environment (measured, not the 2 vCPU / 2 GiB target)

| Item | Value |
| --- | --- |
| Host | Arch Linux, **8 logical CPUs**, **31 GiB RAM**, ~13 GiB available, 15 GiB swap |
| Build parallelism | `2` jobs (`.cargo/config.toml` → `[build] jobs = 2`) |
| Rust | `cargo 1.100.0`, `rustc 1.100.0` (Arch package) |
| Pinned toolchain | `rust-toolchain.toml` = `1.99.0`; **`rustup` is not installed here**, so the pin is not enforced locally |
| Bun | `1.4.5` (CI pins `1.4.3`) |
| Node | `v22.23.5` |
| Python | `3.14.10` |

Consequence: local compiler is *newer* than the CI pin. That did not cause the failures in §5 —
CI failed on the same clippy step at the same commit with the same pinned toolchain.

No RAM/CPU measurement of a running Hydra is reported here. The only timings are build/test wall
clock on the 8-CPU host above, and they are not a 2 vCPU / 2 GiB result.

## 4. Checks executed

All commands were run from the repository root.

| # | Command | Exit | Result |
| --- | --- | --- | --- |
| 1 | `cargo fmt --all -- --check` | 0 | clean, no diff |
| 2 | `python3 scripts/check-architecture.py` | 0 | `Workspace dependency boundaries and canonical protobuf: OK` |
| 3 | `python3 scripts/generate-frontend.py --check` | 0 | generated helpers/types current |
| 4 | `python3 -m py_compile tests/e2e/*.py tests/compatibility/*.py` | 0 | syntax only, not behaviour |
| 5 | `cargo check --locked --workspace --all-targets` | 0 | 33.7 s wall; warnings only (see §4.1) |
| 6 | `cargo clippy --locked --workspace --all-targets -- -D warnings` | **101** | **FAIL — 2 dead-code errors, see §5.1** |
| 7 | `./scripts/check-contracts.sh` | 0 | protoc descriptor built; OpenAPI generate-and-diff empty; architecture OK |
| 8 | pure library crates (see §4.2) | 0 | 75 passed |
| 9 | `cargo test --locked -p hydra-protocol-runtime` | 0 | 131 passed |
| 10 | `hydra-proxy` lib, 15 module filters | 0 | 333 passed, 1 ignored |
| 11 | `cargo test -p hydra-proxy --test critical_spool` / `--test capture_spool` | 0 | 9 + 71 passed |
| 12 | `hydra-core` lib, 17 module filters | **101** | 195 passed, **1 flaky failure**, see §5.2 |
| 13 | `cargo test -p hydra-core --test identity` | 0 | 15 passed |
| 14 | `frontend`: `bun run typecheck` | 0 | clean |
| 15 | `frontend`: `bun test` | 0 | 224 pass, 1 skip, 0 fail, 966 `expect()` calls, 43 files |

Totals for the executed Rust subset: **829 passed, 1 ignored, 1 flaky failure** (which passes when
run alone — §5.2). Frontend: 224 passed, 1 pre-existing skip.

### 4.1 Compiler warnings at HEAD (not errors under `cargo check`)

- `hydra-proxy` lib: `RefusalReason::as_str` and `CaptureStoreCounters::refused_for` are unreachable
  public items (`inspection/capture/store/mod.rs:263`, `:304`) because `mod inspection` is private in
  `lib.rs`. These are the two clippy errors.
- `hydra-protocol-sdk`: unused dependency `serde_json`.
- `hydra-protocol-sdk` and `hydra-protocol-runtime`: `missing [lints] inheritance`, i.e. they do **not**
  opt into `[workspace.lints.rust]`. This matters for the amendment's `unsafe_code` boundary — see §9.10.

### 4.2 Pure library crate runs

`cargo test --locked -p hydra-domain -p hydra-filter-engine -p hydra-rewrite -p hydra-compression -p hydra-wire -p hydra-protocol-sdk`
→ 13 + 1 + 23 + 5 + 8 + 25 + 0 = **75 passed, 0 failed**.

`hydra-protocol-runtime` → 97 unit + 25 `decoders` + 9 `utf8_density` = **131 passed**.

## 5. Failures found (recorded, not fixed — baseline only)

### 5.1 F1 — Clippy is red at `HEAD`; CI has never been green for the capture rework

```
error: method `as_str` is never used   (apps/hydra-proxy/src/inspection/capture/store/mod.rs:263)
error: method `refused_for` is never used (…/store/mod.rs:304)
error: could not compile `hydra-proxy` (lib) due to 2 previous errors
```

Introduced by `38dc63b fix(proxy): derive capture retention from the byte quota with measured index
memory`. Both helpers are used only by `#[cfg(test)]` code in `inspection/capture/append.rs`, so the
non-test lib target sees them as dead.

**Confirmed on CI, not a local artefact.** GitHub Actions run
[46489194045](https://github.com/nrf24l01/ad-hydra/actions/runs/46489194045) for exactly `ff6a2ae`
is `failure`: step 12 `cargo fmt` passed, steps 13–16 passed, and **step 17
`cargo clippy --locked --workspace --all-targets -- -D warnings` failed**. Every later step —
`cargo test --workspace`, contracts, `cargo build`, and all 16 e2e suites — was **skipped**.

The last green run on `main` is
[45287978955](https://github.com/nrf24l01/ad-hydra/actions/runs/45287978955) for `c253b7b`
(2026-11-23). Everything after that — roughly 60 commits including the entire capture rework
(`74c2797` … `ff6a2ae`) — has **no green CI evidence**: the Actions history for `main` shows no run
at all between `c253b7b` and `ff6a2ae`, i.e. the whole batch was pushed together and only `HEAD` was
attempted, once, and it failed at clippy. The e2e capture gates (`capture_relay.py`,
`udp_accounting.py`, `utf8_dense_telemetry.py`) therefore have never executed in CI for any commit in
that range. Any "all gates green" claim for this range is unsupported.

Impact on the amendment: milestone 2 cannot land behind a red gate. This is a one-line-class fix
(use the helpers or mark them `#[cfg(test)]`/`pub(crate)`), but it is product code and was left to
the implementation phase by instruction.

### 5.2 F2 — Flaky core unit test under parallel execution

`modules::settings::tests::history_updates_are_live_audited_and_pending_until_proxy_acknowledges`
(`apps/hydra-core/src/modules/settings/tests.rs:313`).

| Invocation | Result |
| --- | --- |
| Test alone, 3 runs | 3/3 pass |
| Whole `modules::settings` module, default threads, 3 runs | **2/3 fail** (assertions at `:361`/`:365`) |
| Whole module, `--test-threads=1` | 8/8 pass |

Cause: `hydra-compression` keeps the level in a process-global `AtomicI32`
(`crates/hydra-compression/src/lib.rs:18-28`). The test asserts
`hydra_compression::level() == 7` and then `!compression_apply_pending`; a sibling test in the same
binary rebuilds settings with the default level and resets the global between those assertions.

This is a test-isolation defect (global mutable state + parallel tests), not a product regression.
It would surface intermittently as a red `cargo test --workspace` as soon as CI gets past clippy, so
it should be fixed before the amendment starts adding tests. Not fixed here.

### 5.3 F3 — No green baseline for the claimed capture fixes

`.superpowers/sdd/2026-11-28-visible-traffic-capture/release-checklist.md` marks D5 and D7 as
"fixed" with commit hashes, while the older `task-14-report.md` still states the load gate fails on
D7 and that no release claim exists for sustained-load capture. No frozen-tree re-run is recorded
between them. Treat both defect states as **claimed, not verified** (see §8).

## 6. Test selection actually run (repeatable)

Filters are module substrings passed after `--` to `cargo test`. Each was chosen after reading the
file and confirming it does not bind a listener, start a process, or drive traffic.

`hydra-proxy --lib` (15 invocations, 333 passed, 1 ignored):

```
inspection::capture  telemetry::  grpc::telemetry_batching  grpc::capture_ack  grpc::capture_status
history::  config::  samples::  state::  inspection::body_size  inspection::flags
inspection::protocols  transport::protection  transport::routing  forwarding::store
```

`hydra-core --lib` (17 invocations, 195 passed + the flake in §5.2):

```
api::  modules::services  modules::settings  modules::traffic::ingest  modules::traffic::tests
modules::traffic::search  modules::traffic::retention  modules::traffic::text
modules::traffic::ws::outbound  modules::farm  modules::flags::tests  modules::audit
infrastructure::db  infrastructure::proxy_client::capture  infrastructure::operations
infrastructure::sandbox::layout  infrastructure::sandbox::runtime_path
```

Integration binaries run: `hydra-proxy --test critical_spool`, `hydra-proxy --test capture_spool`,
`hydra-core --test identity`.

## 7. Deliberately NOT run, and why

`cargo test --locked --workspace` was **not** run. About 150 tests in 22 modules bind sockets, spawn
processes, or start an in-process server, which the local constraint forbids:

- `hydra-proxy`: `transport::tcp_tests` (13), `transport::udp_tests` (16, incl. the 128-client D5
  fixture), `grpc::capture_body` (17), `grpc::diagnostics` (4), `request_checks` (4),
  `forwarding::bridge` (1), `forwarding::tests` (2), `transport::tls` (1).
- `hydra-core`: `traffic::capture_body` (17), `traffic::ws_tests` (13), `traffic::ws_regression_tests`
  (4), `flags::script_tests` (17), `host_process` (13), `submitter_process` (7),
  `sandbox::{command,mod,python,bridge}` (13), `flags::adapters` (5), `traffic::diagnostics` (1),
  `protocols::deactivation` (1), `proxy_client::body` (1).

Also not run: every `tests/e2e/*.py`, `tests/performance/*`, `tests/compatibility/{installer,installer_config}.py`
(they start local HTTP fixtures), the embedded-Chromium browser smoke, `tests/e2e/browser_streams_workspace.py`
(the modified user file), and any release/musl build. **All of these are NOT RUN, not PASS.**

The 128-flow stress gate is the most important omission — see §8.

## 8. Unresolved 128-flow stress failure (NOT fixed, NOT re-verified)

The only recorded 128-flow evidence in the repository is the visible-traffic load sweep in
`.superpowers/sdd/2026-11-28-visible-traffic-capture/task-14-report.md`:

| flows | direct req / err | proxied req / err | capture |
| --- | --- | --- | --- |
| 1 | 8,812 / 0 | 7,655 / 0 | not reported per level |
| 16 | 9,881 / 0 | 15,130 / 0 | **40/40 flows with no rows** |
| 64 | 7,935 / 0 | 18,164 / 0 | dark (D7) |
| **128** | 10,086 / **0** | 18,512 / **3** | 0 captured, 40/40 flows without rows |

Two distinct defects were classified at 128 concurrent flows:

- **D5 — UDP datagram lost with no counted drop.** All 3 errors were `receive_timeout` on UDP at 128
  flows while `dropped_udp_datagrams` delta stayed **0**. The direct, no-Hydra baseline had 0 errors
  at every level, so the fixture was not the bottleneck. Root cause: the receive loop created each
  new session inline and stopped draining the socket.
- **D7 — capture spool halt was permanent.** The 64 MiB spool filled, `halt()` was called, and
  `resume()` was reachable only from a successful append, which could never happen while halted.
  Capture went dark from level 16 onward and stayed dark after the spool drained to 0 B / 100 % ACKed.

Commits `21ce509`+`a6b2e09`+`fb09620` (D5) and `e10a18a`+`5f77b71` (D7) are in `HEAD` and carry
plausible fixes with new unit tests, and `tests/e2e/udp_accounting.py` is now a CI gate. **But:**

1. No post-fix 128-flow load-gate run is recorded anywhere in the tree. The checklist's "fixed"
   entries are not backed by a frozen-tree result, and the older report still says the gate fails.
2. The gate cannot run in CI at all until §5.1 is fixed, because clippy fails before the e2e steps.
3. This pass could not run it (local constraint) and the remote agent is blocked at SSH.

**Status: unresolved and unverified. Do not describe 128-flow UDP delivery or sustained-load capture
as working.** The load gate (`tests/performance/visible_traffic.py`) must be run on the team1 VM (or
an authorized isolated host) against a stamped build before milestone 2 or any later milestone claims
the baseline is sound.

## 9. Milestone 2 (backend abstraction) — concrete code seams

Line numbers are from `ff6a2ae` plus the current working tree; re-check before editing. The blast
radius for `hydra_domain::Service` / `ServiceSnapshot` is **26 files** across both apps and two crates.

### 9.1 Domain model — `crates/hydra-domain/src/lib.rs`

- `Service` (`:13-33`) has required `listen_address`/`upstream_address: SocketAddr` and
  `#[serde(deny_unknown_fields)]`. Guard-backed services cannot express themselves here.
- Validation is `ServiceSnapshot::validate` (`:126-190`), currently proxy-shaped: duplicate listeners,
  self-referential endpoints, relay-loop rejection, `protocol_id` whitelist.
- **Recommendation:** add a `#[serde(default)] pub backend: ServiceBackend` with
  `#[serde(tag = "kind", rename_all = "snake_case")]` and a `Proxy` variant that reuses the existing
  fields, so every existing JSON document still deserializes (the default must mean proxy). Keep
  `inspection_mode` as its own field, never folded into `backend_kind`. Split validation into
  common + per-backend so `Guard` never requires listener/upstream and `Proxy` keeps every existing
  rejection. This one file is the whole milestone's foundation; land it with the wire and JSON
  round-trip tests in the same change.

### 9.2 Wire — `crates/hydra-wire/src/lib.rs` and `contracts/hydra/proxy/v1/proxy.proto`

- `From<&ServiceSnapshot>` (`:10-49`) and `TryFrom<&v1::ApplyServiceSnapshotRequest>` (`:50-100`) are
  the only conversion points. Round-trip assertions live at `:110-190`.
- `message ServiceConfig` is `proxy.proto:193-204` with fields 1–10 used. Adding a backend variant is
  **field 11** (`ServiceBackend`), plus a `BackendKind`/`InspectionMode` enum. Never renumber.
- Old Core → new Proxy and new Core → old Proxy must both work: absent field 11 must mean proxy.
  The existing test style (`assert!(…try_from(&r).is_err())`) already covers rejection paths; extend
  it with "absent backend ⇒ proxy" and "guard backend with listener fields ⇒ structured error".

### 9.3 Capability validation — `crates/hydra-filter-engine/src/lib.rs`

- `:64` accepts exactly one backend string: `rule.backend != "userspace"` is a compile error. That
  single string comparison is the whole current "capability model".
- `NetworkFilterBackend` trait (`:252-262`) and `UserspaceBackend` are the intended forward-compat
  boundary and are currently unused by the apps.
- **Recommendation:** add `Capability` (`NetworkPredicate`, `PacketLocalLiteral`, `StreamRegex`,
  `PythonChecker`, `SyntheticHttpStatus`, `DiagnosticTag`) and
  `validate_capability(service, backend, action, mode) -> Result<(), CompileError>` called from
  `CompiledSnapshot::compile(snapshot, services)`. Keep AST evaluation single-source; do not add a
  second kernel-side priority system. Reject unsupported tuples with a typed error — never downgrade.

### 9.4 Core services API — `apps/hydra-core/src/modules/services/http.rs`

- `ServiceInput` (`:74-92`) requires `listen_address`/`upstream_address` and uses
  `#[serde(deny_unknown_fields)]`. `:247` copies `listen_address` into the stored `Service`.
- Making these optional is a **public API change**: `contracts/openapi.yaml` and
  `frontend/src/generated/{operations.ts,contracts.d.ts}` must be regenerated
  (`scripts/generate-frontend.py`, `cargo run -p hydra-core -- openapi`), and the Services UI must
  show a backend selector instead of listener/upstream for Guard services.
- The repository layer stores the whole snapshot as one JSON blob
  (`migrations/0002_services_filters.sql:1` → `control_state.services`), loaded in
  `modules/services/repository.rs:61-77`. Additive serde fields therefore need **no** migration for
  the snapshot itself, but backend instance state (§9.5) does.

### 9.5 Persistence — `migrations/`

- Latest migration is `0029_capture_tombstone_epoch.sql`; the next is `0030_…`.
- Needed: `backend_instances` (id, kind, desired_revision, applied_revision, status, last_error,
  updated_ms) so desired/applied stay separate per data plane. `control_state` currently has only
  `services_applied_revision` / `rules_applied_revision` (`migrations/0002…:1`).
- Traffic is **not** source-aware today: `traffic_flows` (`0003_traffic.sql:1`) and
  `traffic_flows_zstd` (`0025…:25`) key on `service_id` only; `traffic_messages` likewise. Source
  identity (`backend_id`, `source_epoch`) needs either additive columns or a side table, plus
  `capture_floor` (`0028…`) which is currently spool-epoch-per-service, not per backend instance.
- Backfill rule from the spec: existing rows are proxy-backed. That is expressible as a column
  default, not a data migration.

### 9.6 Capture identity — proto and `crates/hydra-domain/src/capture.rs`

- `CaptureMessage` (proto `:492-531`) and its domain twin (`capture.rs:220-250`) carry `flow_id`,
  `service_id`, `generation`, `prefix_len` — **no backend instance and no source epoch**.
- The only store identity is `CaptureBodyRef.store_id` (proto `:484-490`), which is per capture-store
  instance and is the natural place to hang a backend id.
- `CaptureState` is per-message (started/pending/partial/final/aborted/opaque/incomplete). The spec's
  capture completeness (`complete_for_scope` / `partial` / `gap` / `opaque` / `unknown`) is a
  **scope-level** concept and must be a separate additive field/enum, not overloaded onto
  `CaptureState`. Getting this wrong is how "partial data produced a definitive negative regex result".

### 9.7 Proxy assumptions that must not leak into Guard

- `apps/hydra-proxy/src/transport/mod.rs:44-84`: `prepare()` binds `s.listen_address` and rejects
  local relay loops; `activate()` (`:85-150`) keys listeners by `(Transport, SocketAddr)`.
- `apps/hydra-proxy/src/state/mod.rs:25-33`: last-known-good is `Saved { snapshot, provenance, rules }`
  with `#[serde(deny_unknown_fields)]`, so a shared `Service` change must stay additive here too.
- `apps/hydra-core/src/infrastructure/proxy_client/mod.rs` is the single Core→Proxy adapter and is
  spawned from `app.rs` (`spawn_capture_consumer`). **Recommendation:** grow this into
  `infrastructure/backends/` with one adapter per data plane, rather than forking a second client that
  duplicates reconnect/ACK/capture-resume logic. Capture ACK discipline (Core ACKs only after its
  SQLite commit) must be shared, not re-implemented.

### 9.8 Request checkers — extract, don't copy

- `apps/hydra-proxy/src/request_checks/mod.rs` (722 lines) + `settings.rs` (483) + `worker.py` hold
  the sandboxed checker contract. Today they are coupled to `hydra_domain::Service`, `PathBuf`
  config, `tokio::process`, and Proxy-private registry paths.
- **Recommendation:** extract the transport-independent part (input framing: whole HTTP request /
  one UDP datagram / one TCP read; the 1 MiB cap; the worker stdin/stdout protocol; timeout and
  `on_error` policy; error classification) into `crates/hydra-request-checkers`, and leave filesystem
  registry, managed source and `/state` provisioning in each data plane. Guard must reuse the same
  contract so a checker's verdict means the same thing in both planes.
- Keep the four-checker cap, the 64 MiB worker budget and the networkless sandbox invariants
  (`docs/REQUEST_CHECKERS.md`) as shared constants, not per-plane copies.

### 9.9 Architecture checker — `scripts/check-architecture.py`

- `allowed` (`:8-18`) asserts **every** workspace package is listed, so adding `hydra-guard`,
  `hydra-ebpf-common`, `hydra-request-checkers`, `hydra-capture`, `hydra-mirror`, … fails until the
  map is updated. That is the intended behaviour; update it in the same PR that adds a crate.
- Add explicit assertions the amendment requires: `hydra-guard` ∌ `hydra-proxy`/`hydra-core`/
  `rusqlite`/`axum`/`jwt`; `hydra-ebpf-common` ∌ Tokio/HTTP/DB; `hydra-ebpf` ∌ any `hydra-*` app crate.
- The canonical-proto assertion (`:34-35`) still holds after `guard.proto` is added; add a sibling
  assertion that no second `guard.proto` exists.

### 9.10 Unsafe boundary — `Cargo.toml` and crate manifests

- `[workspace.lints.rust] unsafe_code = "forbid"` exists (`Cargo.toml`), but it is only applied to
  crates that opt in with `[lints] workspace = true`. `hydra-protocol-sdk` and
  `hydra-protocol-runtime` currently do **not** (the compiler warns about exactly this), so the
  "workspace-wide forbid" is not actually enforced everywhere today.
- **Recommendation:** make every crate inherit workspace lints, then give `hydra-ebpf` (and only it)
  a documented, narrow exception, and add an architecture-check assertion that enumerates the single
  crate permitted to contain `unsafe`. Do not weaken the workspace default.

### 9.11 CI — `.github/workflows/ci.yml`

- Fix §5.1 first; nothing else in the pipeline runs until clippy is green.
- Add the amendment's required matrix: a named two-process smoke for **Core+Proxy** (today only
  implied by the e2e suites, never asserted as its own gate) and for **Core+Guard** once Guard exists,
  plus a mixed three-process run that proves non-overlapping enforcement ownership.
- Privileged network/BPF tests must be a **separate job** that is reported NOT RUN when unavailable,
  never folded into the ordinary `verify` job.
- Consider `--test-threads=1` (or a serial-test attribute) for the settings module until §5.2 is fixed,
  so a real regression is not hidden behind a flake.

### 9.12 Mirroring

No code exists yet. `modules/mirroring` (Core) and a bounded sink worker are new; the spec's hard
constraints are: independent queue/worker/retention budget, no backpressure into service processing,
deduplicate observations, prevent recursive self-capture, never reuse a mirror response as the
original service response. `hydra_domain::forwarding::Forwarding` (flag substitution) must not be
reused or renamed for this.

## 10. Stale-document reconciliation

Documents that are wrong at `ff6a2ae` and will mislead the implementation phase. Not edited here
(docs are another agent's surface during this phase).

| Document | Claim | Actual state |
| --- | --- | --- |
| `docs/HANDOFF.md:3` | "Code baseline: `7629be1`" | `HEAD` is `ff6a2ae`, ~60 commits later |
| `docs/HANDOFF.md:38` | "Last recorded verification: run 44873454868 for `7629be1`" | Superseded by run 45287978955 for `c253b7b`; `HEAD` is red (run 46489194045) |
| `docs/HANDOFF.md:115-117` | "`docs/visible-traffic.md` still says the pipeline is unwired" | Already corrected; `visible-traffic.md` now states the pipeline is wired end to end |
| `docs/HANDOFF.md:120-122` | `capture_relay.py` "failed intermittently (2 of 21)" | Five capture-spool fix commits landed after that note; not re-measured, so neither confirmed nor denied |
| `PROGRESS.md:9` | "Last recorded successful CI: 44873454868 / `7629be1`" | One later green run exists (`c253b7b`) and `HEAD` is red |
| `docs/CTF_SANDBOX_WORKLOG.md:3-4,23-25,238-252` | snapshot at `c253b7b`; UTF-8 density fix and workspace UI are "uncommitted, unbuilt, unverified" | Both are committed (`c080b70` "chore: baseline UTF-8 density fix, traffic workspace, and capture plan"); `utf8_density.rs`, `workspaceState.ts`, `workspace-state.test.ts` and `utf8_dense_telemetry.py` are all tracked |
| `docs/CTF_SANDBOX_WORKLOG.md:206-229` | "no GREEN evidence exists for either fix" | `utf8_density` now runs 9/9 green locally (§4.2); the e2e half is still NOT RUN |
| `docs/PERFORMANCE.md:43` | "earlier exploratory run … exhausted the configured 128 flow mappings" | This is the D5/D7 128-flow failure; it is not merely exploratory and is still unverified (§8) |
| `.superpowers/sdd/…/release-checklist.md` | D5/D7 "fixed" | Contradicted by `task-14-report.md`; no frozen-tree re-run recorded (§8) |
| `DECISIONS.md` | ADR index jumps 016 → 018 and 021 → 024 | Pre-existing numbering gaps; harmless but confusing when citing "ADR 017" |
| `docs/HANDOFF.md` (whole file) | Written for a two-binary product | Amendment (ADR-041) makes Guard optional and eBPF permitted; the handoff has no Guard section |

One live inconsistency to resolve deliberately: `AGENTS.md` and ADR-041 now say generated Rust lives
in `<repo>/target/generated/hydra-wire` exported via `cargo:rustc-env=OUT_DIR` (DECISIONS 040), while
`HYDRA_MULTI_BACKEND_SPEC.md` §8.1 says "generated Rust stays in Cargo `OUT_DIR`". `AGENTS.md` already
declares this an open reconciliation item tracked in `docs/multi-backend-progress.md` — **that file
does not exist yet** and should be created when the first milestone lands.

## 11. What the manager needs to know before implementation starts

1. **The baseline is not green.** Clippy fails at `HEAD` and CI has been red since `c253b7b`. Fix
   `apps/hydra-proxy/src/inspection/capture/store/mod.rs:263,304` before anything else, or no gate in
   the pipeline can be trusted.
2. **One flaky core test** (`modules::settings::tests:313`) fails 2/3 in parallel; it will make
   `cargo test --workspace` unreliable as soon as clippy is fixed.
3. **The 128-flow stress failure is unresolved and unverified.** D5 (UDP loss with zero counted drops)
   and D7 (permanent capture-spool halt) have plausible fixes in `HEAD` with no post-fix evidence.
   Runtime verification belongs to the team1 agent, which is currently blocked at SSH auth.
4. **Everything the amendment needs to extend is in one place:** `hydra-domain::Service`,
   `hydra-wire`'s two conversions, `ServiceConfig` field 11, `hydra-filter-engine`'s single
   `backend != "userspace"` check, the `control_state` JSON blob, and `proxy_client`. Milestone 2 is a
   bounded change if the backend discriminator is additive and defaulted to proxy.
5. **Do not copy request-checker or capture-ACK logic into Guard.** Both have one shared contract that
   must be extracted, not duplicated.
6. **Repo hygiene:** 2246 untracked build files under `plugins/examples/crypter-grpc/` need a nested
   `.gitignore` before any commit sweep.

## 12. Evidence index

- Local commands and counts: §4, §6 (this document).
- CI status: runs 46489194045 (red, `ff6a2ae`), 45287978955 (green, `c253b7b`), 44873454868 (green,
  `7629be1`); job-level step list retrieved from the public Actions API. Job logs require
  authentication and were not retrieved (403), so the CI clippy error text is inferred from the
  failing step plus the identical local reproduction.
- 128-flow numbers: `.superpowers/sdd/2026-11-28-visible-traffic-capture/task-14-report.md`
  §"Direct (no Hydra) vs proxied", §"Defect ledger".
- Amendment decisions: `docs/adr/ADR-041-multi-backend-network-plane.md`, `DECISIONS.md` 041.
- Remote state: `docs/multi-backend-team1-preflight.md` (blocked, no remote command executed).

## 13. Post-baseline update — 2026-12-01 (implementation pass)

This section records what changed after the baseline above, so the two documents do not contradict
each other. It does not rewrite the historical findings.

| Baseline item | Status now | Evidence |
| --- | --- | --- |
| **F1** clippy dead-code helpers (`38dc63b`) | **Fixed minimally.** `RefusalReason::as_str` is now the single reason vocabulary; `CaptureStoreCounters::refused_for` is `#[cfg(test)]` because only tests read one reason. No lint suppressed, nothing production-used deleted. | `cargo clippy --locked --workspace --all-targets -- -D warnings` exits 0 (was 101) |
| **F2** flaky `modules::settings::tests:313` | **Fixed at the root cause.** `hydra-compression`'s process-global level was written by a sibling test. A `COMPRESSION_GLOBAL` mutex serializes the two tests that touch it; no assertion was weakened. | 5/5 consecutive `modules::settings` runs green (was 2/3 failing) |
| **F1 CI red since `c253b7b`** | Unchanged for this tree: CI still cannot be green until this work is committed and pushed. The local gate that failed on CI now passes. | Local only; **NOT RUN** on Actions |
| **§8 128-flow stress failure** | **Still unresolved and unverified.** No runtime work was performed (restriction in force); the team1 agent is still blocked at SSH auth. | **NOT RUN** |
| **§9 milestone-2 seams** | Implemented as M1: backend model, capability validation, Core registry, proxy request scoping, migration 0030, additive OpenAPI/proto, frontend display helpers. | See [`multi-backend-implementation.md`](multi-backend-implementation.md) |
| **M1 runtime gate** | **NOT RUN / provisional.** Needs a Core+Proxy two-process smoke on the team1 VM against a build of this tree, including a mixed snapshot and a pre-M1 Proxy acceptance check. | — |

The baseline's statement that "the baseline is not green" remains true for the *committed* tree; the
working tree now passes fmt, check, clippy, contracts, architecture, frontend typecheck/build/tests
and the non-network Rust test subsets listed in the implementation notes.
