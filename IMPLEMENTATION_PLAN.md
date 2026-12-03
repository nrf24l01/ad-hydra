# IMPLEMENTATION_PLAN.md — phased delivery and acceptance

This is a delivery order, not permission to stop after a planning document. Implement an actual running slice at each stage. Record completed steps in a simple `PROGRESS.md` or PR summaries. Prefer successive coherent commits, not one monolithic untestable change.

## Phase 0 — Repository foundation and contract validation
**First read and implement the mandatory `REPOSITORY_STRUCTURE.md` layout and dependency rules.** Create just the necessary real directories; no hundreds of empty placeholder crates.
**Deliver** Cargo workspace, rustfmt/clippy/test setup, `hydra-core` + `hydra-proxy` CLI entry points (`hydra-guard` is added by M2 of the multi-backend track), shared protobuf build generation, `openapi.yaml` validator, Linux launch README, CI commands. Audit provided draft contracts for field mismatches and create `DECISIONS.md`. Confirm no `hydra-core`↔`hydra-proxy` package dependency; generated protobuf lives only in `hydra-wire`; only Core owns SQLite; separate feature modules from HTTP/router, transport and storage.
**Accept** clean build/test; `protoc`/buf validates `.proto`; OpenAPI schema parses; the supported default pair launches independently on UDS. Repo architecture matches `REPOSITORY_STRUCTURE.md` (or documented deviations), with per-crate tests and shared contracts generated once.

## Phase 1 — Real data plane and control channel
**Structure enforcement:** implement real forwarding under `apps/hydra-proxy/src/transport/`, gRPC under `apps/hydra-proxy/src/grpc/`, protobuf in `crates/hydra-wire/` and Core gRPC client under `apps/hydra-core/src/infrastructure/proxy_client/`; no inlining all logic into `main.rs`.
**Deliver** TCP full-duplex relay with transparent raw bytes and graceful half-close; UDP relay with bounded flow table, correct upstream reply mapping; Core→Proxy config snapshots and Proxy status through gRPC/UDS; independent last-good local proxy config. Flow open/close parsed metadata stream.
**Accept** raw binary TCP echo and UDP echo integration tests; kill Core while relaying traffic; restart Core+Proxy and reapply revision; configuration ACK test. No arbitrary session-byte injection.

## Phase 2 — Users, JWT, audit, filter CRUD
**Structure enforcement:** keep auth/users/audit/filter feature modules separate, SQLite migrations in root `migrations/`, and pure filter evaluation in `hydra-filter-engine`.
**Deliver** SQLite migrations, CLI create user with safe prompt and explicit password argv form, Argon2id, JWT/login/logout/refresh/rotation/sessions, equal privileges, actor audit, REST and Swagger; rules AST, parser field registry, shadow mode, Proxy atomic apply, filter list date/author/hits, enabled toggle with pending/applied/error UI.
**Accept** tests for JWT TTL and absolute refresh session end, no registration, identity attribution; HTTP path/User-Agent rule blocks only intended requests; disabling rule restores passage; concurrent revision conflict returns 409.

## Phase 3 — Parse, plugins and Traffic Explorer
**Structure enforcement:** Rust-to-WASM plugin API in `hydra-protocol-sdk`, plugin host in `hydra-protocol-runtime`, examples in `plugins/`, Core traffic features in `modules/traffic`.
**Deliver** basic HTTP/1.1 parser, Rust protocol SDK, WASM plugin ABI/runtime limits/test/activate path, generic frame profiles, typed gRPC events, SQLite event indexing, flow/message UI, search, on-demand sample disk ring (not raw gRPC stream), SSE. Flag matcher across TCP chunks and plugin-decoded data.
**Accept** upload compiled sample decoder and activate live; malformed WASM doesn't crash proxy; unknown encrypted traffic untouched; gRPC flow records parsed only; same sample expires correctly. Demonstrate normal telemetry drop counter and bounded critical replay/ACK.

## Phase 4 — Farm and flag submission
**Structure enforcement:** farm/flags business modules in Core; sandbox mechanics in `infrastructure/sandbox`; checker adapters only in flags module; no extra permanent worker daemon.
**Deliver** exploit upload/versioning, sandbox subprocess, target allowlist, per-target/batch, interval/manual scheduling, cancel/timeout/limits/logs, regex extraction, captured/own_exposed/unknown separation, queue/dedup/retries, checker HTTP/TCP adapter interface, UI and audit.
**Accept** run sample test script against local allowlisted toy target, extract fake flag, submit to fake checker, review provenance, deny outbound to non-allowlisted host; own_exposed not automatically submitted. Restart Core and preserve queued jobs/submissions.

## Phase 5 — Product polish and resource validation
**Deliver** responsive compact browser UI for services, traffic, filters, protocols, farm, flags, users/audit, settings; API errors and status visibility, secure deployment systemd setup, backup/export, doc examples; performance and negative tests.
**Accept** one documented end-to-end demonstration, full test suite, contract generation, failure/restart handling, bounded queue/connection memory; measure Proxy+Core RSS and CPU on 2 vCPU/2 GiB. Report unmet targets honestly.

## Multi-backend delivery (explicit amendment 2026-12-01)

This ordered track implements [`docs/HYDRA_MULTI_BACKEND_SPEC.md`](docs/HYDRA_MULTI_BACKEND_SPEC.md) under [`docs/adr/ADR-041-multi-backend-network-plane.md`](docs/adr/ADR-041-multi-backend-network-plane.md) and DECISIONS041. It extends Phases 0–5; it does not replace their acceptance. Each milestone keeps a runnable build, regresses existing Proxy/Core behavior, and updates `docs/multi-backend-progress.md` with honest done/not-done status and evidence. Do not start a later milestone on an unverified baseline. No placeholder endpoints, fake applied status or simulated benchmarks.

**Current execution restriction (dated 2026-12-01, not permanent architecture).** While the operator restriction recorded in `docs/multi-backend-progress.md` §1 is in force, no Hydra runtime, capture fixture or end-to-end fixture is run locally; runtime/network verification happens only on the team1 VM `10.58.57.1` under operator authorization. Static checks and non-network unit tests remain expected. Record privileged or unavailable checks as **NOT RUN**, never PASS. Lifting the restriction is an operator action that edits that dated ledger section.

### Milestone M0 — Baseline and documentation amendment
**Deliver** the ADR, DECISIONS index, normative `SPEC.md`/`AGENTS.md`/`REPOSITORY_STRUCTURE.md` amendments, and `docs/multi-backend-progress.md`. Baseline evidence is owned by the concurrent `docs/multi-backend-baseline.md` pass; do not duplicate or invent it. Record the generated-protobuf location deviation from DECISIONS040 versus the design spec's `OUT_DIR` wording as a reconciliation item.
**Accept** documentation is internally consistent, no contradictory "two-process only"/"no eBPF" statements remain, and no code/build/runtime claim is made. **Done for this pass:** the documentation amendment. **Not done:** baseline verification, any implementation.

### Milestone M1 — Backend abstraction
**Deliver** typed service backend model (`backend_kind` separate from `inspection_mode`), capability validation per service/backend/action using the `SPEC.md` §15 matrix, Core backend registry and `infrastructure/backends/`, additive OpenAPI/protobuf, numbered migrations that backfill existing rows as proxy-backed, API/UI exposure of the configured fail policy **and its consequence**, and tests. Existing Proxy behavior unchanged.
**Accept** old database/config migrate; proxy-only deployment still works; old service/filter clients remain compatible; incompatible settings return structured errors and are never silently downgraded; every unsupported capability cell is rejected and never shown as available; the fail-open/fail-closed consequence is visible without reading logs. No BPF requirement.

### Milestone M2 — Guard capture-only (OBSERVE)
**Deliver** minimal Aya-first observation backend in `ebpf/hydra-ebpf` plus `apps/hydra-guard` for an isolated local-service topology; Guard status, bounded normalized events, source-aware Streams and explicit loss reporting; `contracts/hydra/guard/v1/guard.proto`; Guard disabled by default on existing installs. Add the architecture-checker edges in the same change.
**Accept** original TCP/UDP responses are byte-identical; no intentional block; loss counters increase under artificial saturation; identity tests cover concurrent flows, direction reversal, tuple reuse, restarts and multiple interfaces. Ordinary builds/tests do not require root, BPF toolchain or an attached interface. Privileged network job evidence is **NOT RUN** unless actually executed on an authorized host.

### Milestone M3 — Shared inspection and SHADOW
**Deliver** reuse existing regex/filters and checker implementation through extracted transport-independent pieces without altering Proxy semantics; capture completeness and resource bounds; hypothetical results with correct labels and capability badges.
**Accept** fragmented/reordered/retransmitted/incomplete/mid-flow-start TCP produces correct data or an explicit incomplete status; unsupported regex/Python semantics are not advertised as synchronous; no duplicate hit counts across stages; no new custom decoder feature.

### Milestone M4 — FAST enforcement
**Deliver** only supported kernel decisions, validated configuration revisions, documented fallback, attachment lifecycle and cleanup, and explicit per-service enforcement ownership for mixed installations, plus an operator-visible fail-open/fail-closed consequence including what happens when Guard is unavailable.
**Accept** a supported synchronous rule is tested on the actual packet path; fault tests cover Core/Guard/worker kill, socket disconnect, queue pressure, stale state, disk full and invalid revision before enablement; unsupported semantics remain unsupported; the selected fail policy and its consequence are shown for each enforcing service. Real service availability and declared fail behavior are checked. Cleanup after SIGKILL leaves no orphaned enforcement or traffic blackhole and touches only Hydra-owned resources.

### Milestone M5 — Independent mirroring
**Deliver** `MirrorPolicy`/destination CRUD, approved collector or bounded local archive, shared capture sources, an independent bounded queue/worker owned by the active data plane (Proxy-side first, because proxy-backed is the default installation; Guard-side once M2 exists), UI toggles and stats, audit, redaction and failure isolation. This is required in the release and does not depend on strict prototyping.
**Accept** a **proxy-backed** local echo service produces identical client-visible bytes with mirroring off/on; the collector receives the expected diagnostic copy; unavailable/slow/full collector does not break the service; disabling stops new copies without restarting the data plane; TCP and UDP including binary and empty datagrams; recursion prevention and deduplication. Guard-backed mirroring repeats the same checks after M2.

### Milestone M6 — STRICT_RESPONSE feasibility gate
**Deliver** documented exact supported scopes and failure semantics, plus a bounded lab prototype of the selected inline gate. This is a feasibility gate, not an automatic enablement.
**Accept** the release invariant is proven by external client receipt and packet observation for first-response, persistent-session, split-input, multiple-outstanding-request, incomplete-scope and response-first cases, including already-buffered data. If the invariant is not proven, STRICT_RESPONSE stays unavailable in UI/API and the existing buffered Proxy remains the supported option. A failed proof is a recorded blocker, not a reason for a misleading status.

### Milestone M7 — Packaging and rollout
**Deliver** optional Guard build/install artifacts, systemd unit and config examples, topology documentation, config backup/rollback, compatibility tests, load measurements and operator runbook. All earlier phases retain a working build.
**Accept** proxy-only and guard-only default pairs start as documented; mixed three-process deployment proves non-overlapping enforcement ownership; existing installation upgrades preserve configuration; privileged/network checks have real evidence or are reported **NOT RUN**. Measure on the 2 vCPU / 2 GiB target: the legacy Core+Proxy ≤300 MiB idle / ≤500 MiB load targets, the provisional per-process Core/Guard ≤160 MiB and checker pool ≤128 MiB, and whole-machine headroom for every supported pair including mixed; report actual RSS/CPU/loss/latency and do not assert the provisional 5% capture-only goal without measurement.

## End-to-end demo
1. Start toy HTTP, raw TCP and UDP services. Map ports through Proxy.
2. Create users `alice` and `bob` via CLI. Log in as each and confirm equal permissions.
3. Show parsed HTTP flow, define shadow HTTP filter, enable enforce, confirm proxy revision, attribution and counter, then toggle off.
4. Upload a sample Rust→WASM custom parser, activate with no restart and show parsed typed fields.
5. Launch sandboxed toy exploit against allowlisted test target, match fake flag, submit to mocked checker, review flag source and audit.
6. Kill Core; prove Proxy keeps forwarding TCP/UDP; restart and reconcile.
7. Multi-backend: with Guard built, observe a locally hosted service without changing its listener, show explicit capture completeness and loss; enable an independent mirror to an approved local collector and prove original bytes unchanged; attempt an unsupported strict configuration and show it is rejected/unavailable rather than silently weakened.

## Open issues for engineering decision (document choice, don't block entire project)
- Initial service mode is port mapping; original client IP at backend changes. Full transparent forwarding is separate, not implicitly promised.
- TLS data remains opaque without explicit termination/keys; don't invent universal encrypted parser.
- HTTP/2/WebSocket not required for first vertical slice; include extension points.
- Sandbox availability and permissions vary across Linux distributions; document supported kernel/cgroup prerequisites and refuse unsafe fallback for untrusted uploads.
- Generated protobuf location: keep the reproducible `<repository>/target/generated/hydra-wire` location exported as `OUT_DIR` (DECISIONS040), or move to Cargo's own `OUT_DIR` with an explicit reproducibility mechanism. Resolve and record before Guard protobuf generation; tracked in `docs/multi-backend-progress.md`.
- Guard topology support status: Docker/bridge/DNAT, multiple NICs, loopback and IPv6 must be explicitly labelled unsupported or tested before being advertised. First supported topology is locally hosted services on a configured interface validated in an isolated veth/network namespace.
- Kernel/BPF toolchain and CI: decide how the isolated kernel build and privileged network job are provisioned, and how ordinary CI proves "Guard absent is a normal degraded state" without requiring root.
