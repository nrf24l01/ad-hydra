# Hydra — mandatory repository structure & dependency architecture

**Status:** normative implementation specification, handoff v1.2 (multi-backend amendment 2026-12-01). This file is part of the acceptance criteria for GPT-6.1 Sol. Read together with `SPEC.md`, `AGENTS.md` and `IMPLEMENTATION_PLAN.md`. If a naming detail needs adjustment to make the code build, keep the architectural boundaries and document the change in `DECISIONS.md`.

## 1. Design objective

Develop a **scalable modular monorepo**, *not* a single enormous crate, *not* a collection of networked microservices, and *not* a crate for every file. Runtime is **`hydra-core` plus exactly one data plane by default** (`hydra-proxy` or `hydra-guard`), with an optional mixed three-process installation that has explicit non-overlapping enforcement ownership, plus bounded transient sandboxed exploit processes. The repo must support adding a new protocol/parser, a rule operator, a UI page, a checker adapter, an optional kernel-backed data plane and an independent mirror subsystem without moving unrelated files or introducing cyclic dependencies.

All file paths below are **relative to repository root**. This handoff bundle already contains `contracts/openapi.yaml` and `contracts/hydra/proxy/v1/proxy.proto`; **keep these canonical locations** (do not silently create a second copy). The multi-backend amendment adds one canonical `contracts/hydra/guard/v1/guard.proto`; it does not move or fork the proxy package.

## 2. Required target tree

The tree below is a **layout blueprint**. In Phase 0, create the directories/files needed by the current milestone. Do not generate hundreds of empty placeholder modules just to mirror the example.

```text
hydra/
├── Cargo.toml                          # Virtual Cargo workspace, shared dependencies/lints
├── Cargo.lock                          # Commit for reproducible binary builds
├── rust-toolchain.toml                 # Pinned tested stable toolchain
├── .cargo/config.toml                  # Optional local aliases/build settings
├── .gitignore
├── README.md                           # Build/run/test entry point
├── AGENTS.md                           # Binding coding-agent engineering rules
├── SPEC.md                             # Product source of truth
├── REPOSITORY_STRUCTURE.md             # This architecture contract
├── IMPLEMENTATION_PLAN.md
├── START_HERE.md
├── DECISIONS.md                        # Architecture decision log (ADR index)
│
├── apps/                               # Deployable Rust executables; NOT shared libraries
│   ├── hydra-proxy/
│   │   ├── Cargo.toml
│   │   ├── src/
│   │   │   ├── main.rs                 # CLI args, logger, graceful shutdown only
│   │   │   ├── lib.rs                  # App composition/testable entry points
│   │   │   ├── app.rs                  # Initialize transport, gRPC, rules, plugins
│   │   │   ├── config/                 # Parse/validate local proxy config
│   │   │   │   ├── mod.rs
│   │   │   │   └── validation.rs
│   │   │   ├── transport/
│   │   │   │   ├── mod.rs
│   │   │   │   ├── tcp/                 # Listener, relay, half-close/backpressure
│   │   │   │   └── udp/                 # Datagram relay, session map, eviction
│   │   │   ├── flows/                  # Connection ids, lifecycle, session tracking
│   │   │   ├── inspection/             # Parser wiring, bounded flag scan, event assembly
│   │   │   ├── filters/                # Apply compiled rule snapshots to live flows
│   │   │   ├── telemetry/              # Parsed batches, bounded queue, critical spool
│   │   │   ├── samples/                # Disk ring of *optional* raw samples
│   │   │   ├── grpc/                   # tonic server: control, telemetry, diagnostics
│   │   │   ├── state/                  # Last-known-good config, revision, shutdown
│   │   │   └── security/               # Unix socket permissions, peer authorization
│   │   └── tests/                      # Cargo integration tests for proxy executable
│   │
│   ├── hydra-guard/                    # OPTIONAL Linux data plane (multi-backend amendment)
│   │   ├── Cargo.toml
│   │   ├── src/
│   │   │   ├── main.rs                 # CLI/logging/bootstrap only
│   │   │   ├── lib.rs                  # Testable public composition
│   │   │   ├── app.rs                  # Lifecycle and dependency wiring
│   │   │   ├── config/                 # Load/validate/last-known-good
│   │   │   ├── capture/                # Normalize kernel records
│   │   │   ├── flows/                  # Identity, coverage, lifecycle
│   │   │   ├── enforcement/            # Backend policy and lifecycle
│   │   │   ├── inspection/             # Wire shared regex/checkers
│   │   │   ├── telemetry/              # Bounded batches, loss and ACKs
│   │   │   ├── grpc/                   # Local API handlers
│   │   │   ├── state/                  # Applied revision, snapshots, shutdown
│   │   │   └── security/               # Privilege and socket boundary
│   │   └── tests/
│   │
│   └── hydra-core/
│       ├── Cargo.toml
│       ├── src/
│       │   ├── main.rs                 # CLI dispatch/server entry point only
│       │   ├── lib.rs                  # Testable app assembly
│       │   ├── app.rs                  # Dependency wiring and lifecycle
│       │   ├── cli/                    # create user, safe password prompt, maintenance
│       │   ├── api/                    # axum router, shared errors, auth extractor, SSE
│       │   │   ├── mod.rs
│       │   │   ├── router.rs
│       │   │   └── error.rs
│       │   ├── modules/                # Vertical features; keep changes local
│       │   │   ├── auth/               # Login, JWT, refresh rotation, sessions
│       │   │   ├── users/              # CLI-managed accounts, account edits
│       │   │   ├── services/           # Backend-specific service config; preserve Proxy fields
│       │   │   ├── filters/            # Filter CRUD, enable/disable, audit, revisions
│       │   │   ├── traffic/            # Flow/message queries and sample references
│       │   │   ├── protocols/          # Plugin upload/test/activate/versioning
│       │   │   ├── mirroring/          # New: MirrorPolicy/destination API + business logic
│       │   │   ├── farm/               # Targets, exploits, jobs, sandbox scheduler
│       │   │   ├── flags/              # Flag extraction, provenance, submit queue
│       │   │   └── audit/              # Actor attribution, immutable audit events
│       │   ├── infrastructure/
│       │   │   ├── db/                 # SQLite pool/writer, transactions, migrations
│       │   │   ├── proxy_client/       # tonic client, reconnect, stream ACK/replay
│       │   │   ├── backends/           # Backend registry and Guard adapter
│       │   │   ├── crypto/             # Password hashing/JWT key management
│       │   │   ├── sandbox/            # bwrap/cgroups integration, allowlist enforcement
│       │   │   └── storage/            # Uploads/worker logs and quotas
│       │   └── background/             # Bounded tasks: submissions, event consumer
│       └── tests/                      # Cargo integration tests for HTTP and CLI
│
├── crates/                             # Small, reusable in-process Rust libraries
│   ├── hydra-compression/
│   │   ├── Cargo.toml
│   │   └── src/                         # Bounded zstd writes and legacy gzip reads
│   ├── hydra-domain/
│   │   ├── Cargo.toml
│   │   └── src/                         # Shared IDs, typed Flow/Event/Rule/Actor etc.
│   ├── hydra-rewrite/                   # Fixed-width flag format + framing spans (DECISIONS028)
│   │   ├── Cargo.toml
│   │   └── src/
│   ├── hydra-wire/
│   │   ├── Cargo.toml
│   │   ├── build.rs                     # tonic/prost compile from contracts/
│   │   └── src/                         # Generated code include + domain conversions
│   ├── hydra-filter-engine/
│   │   ├── Cargo.toml
│   │   └── src/                         # Rule AST compile/evaluate, backend *trait*
│   ├── hydra-protocol-sdk/
│   │   ├── Cargo.toml
│   │   └── src/                         # Versioned Rust-to-WASM parser API/helpers
│   ├── hydra-protocol-runtime/
│   │   ├── Cargo.toml
│   │   └── src/                         # WASM host, resource limits, built-in parsers
│   ├── hydra-ebpf-common/               # Kernel/userspace ABI; no_std-compatible, no app deps
│   │   ├── Cargo.toml
│   │   └── src/
│   ├── hydra-enforcement/               # Backend capability/interfaces (only when shared)
│   │   ├── Cargo.toml
│   │   └── src/
│   ├── hydra-request-checkers/          # Extract transport-independent checker code
│   │   ├── Cargo.toml
│   │   └── src/
│   ├── hydra-capture/                   # Normalized capture records and completeness
│   │   ├── Cargo.toml
│   │   └── src/
│   ├── hydra-stream/                    # Bounded reconstruction (only when reused by both planes)
│   │   ├── Cargo.toml
│   │   └── src/
│   ├── hydra-history/                   # Extract existing history store when shared
│   │   ├── Cargo.toml
│   │   └── src/
│   ├── hydra-mirror/                    # Mirror policy types + bounded sink abstraction
│   │   ├── Cargo.toml
│   │   └── src/
│   └── hydra-testkit/                   # Future dev-only crate; not a current member
│       ├── Cargo.toml
│       └── src/                         # Dev-only fixtures/toy TCP-UDP/HTTP servers
│
├── ebpf/                               # Isolated kernel build boundary; no app dependencies
│   └── hydra-ebpf/
│       ├── Cargo.toml
│       └── src/                         # Attachments, bounded classification, ABI
│
├── contracts/                          # Reviewed transport/API contracts, versioned
│   ├── openapi.yaml                    # Checked-in OpenAPI 3.1 generated snapshot
│   ├── buf.yaml                        # Add during Phase 0
│   └── hydra/
│       ├── proxy/v1/proxy.proto        # Canonical proxy protobuf source, v1 package
│       └── guard/v1/guard.proto        # New Guard-only operations; reuse common types
│
├── frontend/                           # Build-time SPA, NO production Node server
│   ├── package.json
│   ├── src/
│   │   ├── app/                        # Routing, app root, auth refresh handling
│   │   ├── features/
│   │   │   ├── filters/
│   │   │   ├── traffic/
│   │   │   ├── protocols/
│   │   │   ├── farm/
│   │   │   ├── flags/
│   │   │   ├── mirroring/              # New: diagnostic MirrorPolicy page (distinct from the
│   │   │   │                           # existing "TCP mirroring" forwarding label)
│   │   │   └── settings/
│   │   ├── shared/                     # Reusable UI, API client, common hooks
│   │   └── generated/                  # REST types/client generated from OpenAPI
│   └── dist/                           # Build output, GITIGNORED; embedded in Core
│
├── plugins/                            # Independently buildable sample plugins
│   ├── templates/rust-wasm/
│   ├── examples/length-prefixed/
│   └── fixtures/                       # Binary samples + expected parsed events
├── migrations/                         # Ordered SQLite migrations, CORE owns schema
│   ├── 0001_identity.sql
│   ├── 0002_services_filters.sql
│   ├── 0003_traffic.sql
│   └── 0004_farm_flags.sql
├── config/                              # Checked-in examples ONLY; no secrets
│   ├── core.example.toml
│   ├── proxy.example.toml
│   └── guard.example.toml               # Optional Guard; no kernel privileges by default
├── deploy/
│   ├── systemd/                         # Separate core/proxy units + optional guard unit
│   └── tmpfiles.d/                      # Socket/runtime directory ownership
├── tests/
│   ├── e2e/                             # Explicitly invoked system-level harness
│   ├── network/                         # Isolated topology, packet integrity (privileged job)
│   ├── compatibility/                   # REST/protobuf/plugin ABI compatibility
│   ├── resilience/                      # Core crash, data-plane restart, spool failures
│   └── performance/                     # 2 vCPU / 2 GiB bounded-load measurements
├── scripts/                             # Verify contracts, release bundle, smoke test
├── docs/
│   ├── ARCHITECTURE.md
│   ├── DEVELOPMENT.md
│   ├── SECURITY.md
│   └── adr/                              # Short trade-off decision records
└── .github/workflows/ci.yml
```

**Distinguish blueprint from deliverables:** example migration filenames describe ownership; do not write fake migrations ahead of actual schema. An initially empty `plugins/templates` directory is not a completed plugin SDK. Top-level `tests/e2e` will **not** be discovered automatically by `cargo test`: wire its harness explicitly into CI. Unit/integration tests for each crate belong under its `src`/`tests` and are discovered by Cargo.

## 3. Dependency directions (MANDATORY)

```text
hydra-domain ─────────────────────┐
                                 ├──> hydra-wire ───────────────┐
                                 ├──> hydra-filter-engine ──────┤
                                 │                              ├──> hydra-core
hydra-protocol-sdk ──> hydra-protocol-runtime ─────────────────┤
                                 │                              ├──> hydra-proxy
hydra-ebpf-common ──> ebpf/hydra-ebpf (kernel only)             └──> hydra-guard
hydra-ebpf-common ──> hydra-guard

hydra-compression ────────────────────────────────────> hydra-core, hydra-proxy, hydra-guard
hydra-request-checkers / hydra-capture / hydra-stream / hydra-history / hydra-mirror
    └──> hydra-proxy and/or hydra-guard (only when actually shared)

frontend ──HTTP/OpenAPI──> hydra-core
hydra-core ──gRPC/protobuf──> hydra-proxy  (RUNTIME only, no Cargo import)
hydra-core ──gRPC/protobuf──> hydra-guard  (RUNTIME only, no Cargo import)
```

Arrows from crates to consumers show library imports. The Core→data-plane gRPC arrows are **network interactions**, not Rust package dependencies. **No application crate may depend on another application crate.** `hydra-domain` must not depend on database, JWT, axum, tonic, Tokio or the UI. `hydra-filter-engine` must not reach into Proxy/Guard transport or Core's SQLite. `hydra-protocol-sdk` must compile independently for its documented WASM target and must not embed the host runtime. Heavy WASM dependencies appear only in `hydra-protocol-runtime`/Proxy, never Core. `hydra-ebpf-common` is a small ABI crate and must not depend on Tokio, HTTP, SQLite, UI or any application crate; `ebpf/hydra-ebpf` may depend only on that ABI and kernel-compatible crates.

For full clarity, allowed Cargo dependencies:

| Package | May depend on | Must not depend on |
|---|---|---|
| `hydra-compression` | anyhow, zstd, flate2 (legacy reads) | `apps/*`, domain, databases, networking |
| `hydra-rewrite` | `hydra-domain` | `apps/*`, db, networking, SQLite, Tokio, WASM host |
| `hydra-domain` | serde, lightweight value/ID types | `apps/*`, db, networking, axum, tonic |
| `hydra-wire` | `hydra-domain`, prost, tonic | `apps/*`, SQLite, WASM host |
| `hydra-filter-engine` | `hydra-domain`, regex/aho-corasick | `apps/*`, web framework, databases |
| `hydra-protocol-sdk` | small WASM-compatible type libraries | `apps/*`, Tokio, wasmi host |
| `hydra-protocol-runtime` | `hydra-protocol-sdk`, `hydra-domain`, bounded WASM runtime | `apps/*`, SQLite, UI |
| `hydra-proxy` | compression, domain, wire, filter-engine, protocol-runtime, plus shared checker/capture/history/mirror crates | hydra-core, hydra-guard, SQLite, UI/auth |
| `hydra-guard` | compression, domain, wire, filter-engine, ebpf-common, plus shared checker/capture/stream/history/mirror crates | hydra-core, hydra-proxy, SQLite, UI/auth |
| `hydra-ebpf-common` | kernel-compatible ABI dependencies only | apps, Tokio, HTTP, SQLite, UI, networking userspace |
| `hydra-request-checkers` | domain, checker isolation dependencies | apps, SQLite, UI, kernel code |
| `hydra-capture` | domain, bounded serialization | apps, SQLite, UI, kernel code |
| `hydra-stream` | domain | apps, SQLite, UI, kernel code |
| `hydra-history` | domain, compression, bounded storage | apps, SQLite, UI, kernel code |
| `hydra-mirror` | domain (policy types), compression, bounded sink dependencies | apps, SQLite, UI, kernel code |
| `hydra-core` | compression, domain, wire, filter-engine for validation, SQLite/axum/auth | hydra-proxy, hydra-guard, WASM host, raw socket transport, kernel code, mirror sink implementation |
| `hydra-testkit` | test fixtures and minimal domain types | production runtime dependency of Core/data planes; not a current workspace member |

**Code review check:** if shared business logic is duplicated across Core and the data planes, put the truly shared pure part in an existing appropriate crate. Never solve sharing by adding `hydra-core` as a dependency of a data plane, or a data plane as a dependency of another. Prevent dependency cycles using `cargo metadata` and CI boundary tests (`scripts/check-architecture.py`). Every new workspace member or allowed edge must be added to that checker in the same change; an unreviewed package or edge fails the check.

## 4. Vertical feature modules in Core

Each `apps/hydra-core/src/modules/<feature>/` grows by responsibility (create files when justified):

```text
modules/filters/
├── mod.rs              # Exports and feature wiring
├── http.rs             # Axum HTTP endpoints, JSON DTO validation and status codes
├── service.rs          # Filter business operations; actor and revision invariants
├── repository.rs       # SQL reads/writes; no HTTP or gRPC
├── dto.rs              # REST request/response schemas (not domain entities)
└── tests.rs            # Pure/service unit tests; external integration in tests/
```

The HTTP handler extracts authenticated actor and request ID → calls service → service performs validated/audited transactional state change through repository → the backend adapter applies versioned config → records the asynchronous applied state. Do not block an HTTP request indefinitely on a data plane; represent `pending/applied/error` accurately. **Only `infrastructure/db` manages SQLite connections, migrations and writer policy.** Feature repositories own their SQL statements; they cannot allocate their own independent write pools.

`modules/auth/` owns session state, JWT issuance/rotation and tokens. `modules/users/` manages account records and CLI use cases; no public registration. `modules/audit/` owns the shared audit write API. `modules/farm/` schedules jobs; `infrastructure/sandbox/` alone knows bubblewrap/cgroups mechanics. `modules/flags/` owns submission business policy; transport-specific checker adapters live underneath that feature's `adapters/` directory, not in a data plane. `modules/mirroring/` owns MirrorPolicy/destination business rules and audit; it never opens a service path. `infrastructure/backends/` owns the backend registry and the Guard adapter; `infrastructure/proxy_client/` remains the Proxy adapter. A feature never calls a data-plane gRPC method directly.

Do not create a giant `services.rs`, `models.rs`, `handlers.rs`, `utils.rs`, or `common.rs` holding unrelated features. Small local helper modules are fine when accurately named.

## 5. Data-plane layering

### Proxy

The **Proxy data path** must remain simple:

```text
transport/{tcp,udp} → flow tracking → optional protocol runtime/inspector
                   → local filter-engine → forward-or-reject decision
                                    └──→ bounded telemetry/sample queues
```

Transport owns sockets, TCP half-close/backpressure, UDP session mapping and correct raw-byte forwarding. No transport function calls a Core API, writes SQLite or blocks on gRPC. The `inspection/` module produces typed events, and **only** `telemetry/` batches/ships them. `filters/` applies already-compiled snapshots without calling Core. `grpc/` handles management calls, plugin upgrades and snapshot validation; it does not contain forwarding rules. `state/` persists last-known-good config and runtime versions.

For HTTP blocking, inspect before forwarding only when full/partial framing and bounded buffering make blocking possible. For unknown TCP, do not simulate `drop_message`; use pass-through or close-connection according to policy. Plugin failure must never crash Proxy or silently modify forwarded bytes.

### Guard (optional)

The **Guard data path** is a separate pipeline with a kernel/userspace split:

```text
TC ingress/egress hooks → bounded capture metadata → userspace normalization
  → flows (identity, coverage) → inspection (shared regex/checkers)
  → enforcement policy → supported kernel decision (later packets only)
  → bounded telemetry / history / mirror queues
```

`ebpf/hydra-ebpf` owns attachments and bounded classification only; it has no application, Tokio, HTTP, SQLite or general-regex dependency. `capture/` normalizes kernel records; `flows/` owns identity, coverage and lifecycle; `inspection/` reuses the shared compiled regex/checker contract; `enforcement/` owns policy and mode semantics — including the optional NFQUEUE INLINE backend under `enforcement/inline/` (feature `inline`), which owns only its `hydra_inline_<instance>` nft table — `telemetry/` owns bounded batches, loss and ACKs; `grpc/` validates snapshots and reports status; `state/` persists last-known-good config and applied revision; `security/` owns privilege and socket boundaries. No Guard function calls Core, writes SQLite or blocks the packet path on gRPC. Guard never enforces on a service owned by Proxy in a mixed installation, and no code path claims strict response suppression without the accepted inline gate.

Neither data plane imports the other. Shared logic lives in the shared crates listed above, not in a copy.

### Mirroring ownership (design proposal, no code yet)

The mirror queue, worker and bounded local archive belong to the **data plane that already owns the capture source**: Proxy-side for proxy-backed services, Guard-side for guard-backed services. Core owns `MirrorPolicy`, destination validation, desired/applied revision, aggregated stats and audit, and must not consume the mirror stream at packet rate. `hydra-mirror` holds reusable policy types and the bounded-sink abstraction; `hydra-domain` holds the pure policy types so Core does not inherit sink dependencies. A mirror response is never the service response, and turning mirroring on or off never changes service or filter state.

## 6. Contracts as single source of truth

**Protobuf:** `contracts/hydra/proxy/v1/proxy.proto` is canonical and versioned as package `hydra.proxy.v1`; `contracts/hydra/guard/v1/guard.proto` is canonical for Guard-only operations as package `hydra.guard.v1`. `crates/hydra-wire/build.rs` compiles them and `src/lib.rs` exposes generated modules and explicit conversion functions. **Never hand-edit generated Rust** or maintain a copied `.proto` in each app. Preserve removed protobuf field numbers with `reserved`. Run `buf lint` and `buf breaking` in CI when baseline is available. The legacy handoff protobuf is a draft: compile and correct before public adoption.

**Generated-code location (resolved 2026-12-01, Option A).** The literal rule above says Cargo `OUT_DIR`. The accepted implementation is the reproducible repository-relative location `<repository>/target/generated/hydra-wire`, exported to `include!` through `cargo:rustc-env=OUT_DIR`, so no absolute checkout/target path reaches the binary (DECISIONS040). This is a documented deviation from the literal wording, not permission to hand-edit generated code or to add a second copy. A future `guard.proto` is compiled by the **same** `hydra-wire` build into the **same** directory with the same staging-rename publishing; `proxy.proto` keeps its canonical path, package, field numbers and generated output; no codegen rewrite. The shared directory keeps DECISIONS040's caveat: do not run two builds of different revisions of one checkout concurrently. When `guard.proto` lands, `check-contracts.sh` compiles both protos with `--include_imports` and `check-architecture.py` asserts both canonical paths. See DECISIONS041 and ADR-041 §11.

**OpenAPI:** Public HTTP API is declared/annotated in Core (`utoipa` or equivalent). The checked-in `contracts/openapi.yaml` is the **generated version-controlled contract snapshot**, not a second manually maintained source. During Phase 0 reconcile existing draft with actual routes, generate deterministic YAML/JSON, and make CI fail if generated contract differs from committed snapshot. Frontend API types/client are generated from this contract under `frontend/src/generated/`; do not manually duplicate public API types. API version remains `/api/v1`. Keep `/docs` Swagger UI.

**Plugin SDK / WASM ABI:** `hydra-protocol-sdk` defines a versioned, bounded plugin interface independent of data-plane internals, including typed parsed message/event output, directional context, stateful session lifecycle, resource limits and ability to report decoder failure. Add `PLUGIN_ABI.md` (in `docs/` or SDK) specifying exact exported functions, memory ownership, version handshake, accepted WASM target, compatibility and errors. Do not promise hot load until a sample plugin loads, parses bytes and unloads safely. Native built-in parsers may implement the host's internal trait directly, sharing event semantics.

## 7. DB and runtime data ownership

**Only `hydra-core` writes SQLite.** Keep migrations under root `migrations/`, run transactionally on startup, with checksums/version tracking and backup instructions. Feature-specific repositories contain SQL, and the infrastructure DB module owns pool/writer configuration and busy/timeout policy. Use SQLite WAL, one bounded writer strategy, indexes based on actual Explorer filters, and explicit retention/quotas. Avoid placing large raw payloads as rows.

No runtime data in Git or the workspace build tree. Recommended Linux paths (adjust via config and documented systemd settings):

```text
/etc/hydra/core.toml                   # Non-secret Core config
/etc/hydra/proxy.toml                  # Non-secret Proxy config (proxy deployments)
/etc/hydra/guard.toml                  # Non-secret Guard config (guard deployments)
/run/hydra-proxy/proxy.sock            # Proxy UDS; deployed convention (installer/systemd)
/run/hydra-guard/guard.sock            # Guard UDS; same per-service-directory convention
/var/lib/hydra/core/hydra.sqlite3      # Persistent SQLite owned by Core
/var/lib/hydra/core/uploads/           # Authorized uploads + versions
/var/lib/hydra/core/keys/              # JWT key material; restrictive mode
/var/lib/hydra/proxy/last-good.json    # Last applied rule/service config
/var/lib/hydra/proxy/samples/          # Bounded raw ring files
/var/lib/hydra/proxy/spool/            # Bounded critical-event replay log
/var/lib/hydra/proxy/mirror/           # Optional bounded local mirror archive (proxy-backed)
/var/lib/hydra/guard/last-good.json    # Guard last applied config (schema-versioned)
/var/lib/hydra/guard/capture/          # Bounded Guard capture/history state
/var/lib/hydra/guard/spool/            # Bounded Guard critical-event replay log
/var/lib/hydra/guard/mirror/           # Optional bounded local mirror archive (guard-backed)
/var/log/hydra/                        # Optional logs (journald preferred)
```

**Socket convention (resolved 2026-12-01, documentation only).** The deployed convention is `/run/hydra-proxy/proxy.sock`, as used by the installer, the systemd units and `config/proxy.example.json`; Guard follows the same per-service directory pattern as `/run/hydra-guard/guard.sock`. The `hydra-core` CLI's compiled default `/run/hydra/proxy.sock` is a standalone/developer default and is **not** the deployment path; do not introduce a third convention, and do not change code as part of this documentation decision.

Use distinct service users and correct Unix permissions for each socket and file. Only Core accesses password hashes/refresh sessions and checker credentials. Neither data plane has SQLite access or user passwords. Guard runs with only the narrow kernel/attachment capabilities it needs; Core and the UI never hold them. No secrets in `config/*.example.toml`, audit payloads, saved network samples by default or stdout.

## 8. Adding features without architectural drift

**Add a protocol:** `plugins/templates/rust-wasm/` or `plugins/examples/<name>/` → code against `hydra-protocol-sdk` → fixtures/tests → Core `modules/protocols` upload/versioning → Proxy `hydra-protocol-runtime` loads plugin → typed fields can be referenced by `hydra-filter-engine`. No changes to TCP/UDP relay unless genuinely required.

**Add a filter operator:** pure AST/operator in `hydra-domain` → compile/evaluation in `hydra-filter-engine` → API schema/snapshot → tests for missing fields, limits, precedence and modes → frontend rule builder. Do not change the transport relay for field-level rules.

**Add a Flag Submitter adapter:** implement a trait under `apps/hydra-core/src/modules/flags/adapters/<name>.rs`; extend config/contract and tests using a toy checker. Never move submission/network credentials into a data plane.

**Add a farm runtime:** add one adapter under `modules/farm/runtimes/` while preserving the one sandbox orchestration boundary; don't add a permanent worker daemon unless explicitly approved.

**Add a network filter backend:** implement the existing `NetworkFilterBackend` trait, isolate backend-specific OS/platform code, and test the same semantics. Guard is the optional kernel-backed implementation under the 2026-12-01 amendment; a new backend still needs capability validation, bounded state, explicit loss and the same contract tests. Do not put a kernel program in Core, Proxy, the frontend or a shared domain crate.

**Add a mirror destination kind:** a bounded adapter behind `hydra-mirror` plus Core `modules/mirroring` policy validation; it must stay allowlisted, independently budgeted, audited and unable to alter the original service response. Never implement mirroring as a forwarding route.

**Add a REST page:** feature HTTP endpoints in Core → shared schema generation → generated frontend client → `frontend/src/features/<feature>/` page(s). No direct frontend-to-data-plane gRPC or browser access to SQLite.

## 9. Cargo workspace and CI rules

Initialize with a root **virtual workspace** (no root `[package]`). The following is the **target manifest after all justified crates exist**, not a demand to create empty placeholder packages in Phase 0; add workspace members as their actual modules are implemented:

```toml
[workspace]
resolver = "3"
# Must match the real root Cargo.toml; the architecture checker rejects any
# package it does not know, so add a member and its allowed edges together.
members = [
  "apps/hydra-core",
  "apps/hydra-proxy",
  # "apps/hydra-guard",              # add when the Guard milestone starts
  "crates/hydra-domain",
  "crates/hydra-rewrite",
  "crates/hydra-compression",
  "crates/hydra-wire",
  "crates/hydra-filter-engine",
  "crates/hydra-protocol-sdk",
  "crates/hydra-protocol-runtime",
  # "crates/hydra-ebpf-common",      # add with the Guard milestone
  # "crates/hydra-request-checkers",
  # "crates/hydra-capture",
  # "crates/hydra-stream",
  # "crates/hydra-history",
  # "crates/hydra-mirror",
]

[workspace.package]
edition = "2024"
version = "0.1.0"

[workspace.dependencies]
serde = { version = "1", features = ["derive"] }
tokio = { version = "1", features = ["macros", "rt-multi-thread", "net", "time", "sync"] }
# Add/centralize actual dependencies ONLY when required by implemented code.
```

`ebpf/hydra-ebpf` is a separate build boundary, not an ordinary workspace member with userspace dependencies. The snippet above reflects the real workspace: `hydra-rewrite` is a member and `hydra-testkit` is **not** (it does not exist yet). When `hydra-testkit` is eventually created it is a `dev-dependency`-only crate, must be added to `scripts/check-architecture.py` in the same change, and must not ship fixture/test servers. Keep heavy/proxy-only and kernel-only dependencies off Core, and vice versa. Each package has a short `lib.rs` public API and private modules as appropriate. Commit `Cargo.lock` for binaries. Pin a tested toolchain via `rust-toolchain.toml`; do not silently adopt toolchain upgrades.

Minimum CI checks (in addition to end-to-end smoke tests):

```bash
cargo fmt --all -- --check
cargo check --workspace --all-targets
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
# buf lint (and buf breaking against baseline once public)
# deterministic OpenAPI generate-and-diff check
# build frontend + frontend unit tests
# launch Core+Proxy, and Core+Guard when built, and run TCP/UDP/gRPC smoke tests
# privileged isolated network job separately; report NOT RUN when unavailable
```

CI should include code boundary checks for prohibited cross-dependencies and ensure no generated source is hand-maintained in multiple locations. New schema change requires regenerated contracts/types, migration as needed and tests. For production release, use `cargo build --release -p hydra-core -p hydra-proxy` and, when the Guard component ships, `-p hydra-guard`; bundle the frontend into Core at build time. Ordinary CI does not require root, a BPF toolchain or an attached interface.

## 10. Scalability means containment, not unlimited features

- **Codebase scalability:** new protocol, operator, submit adapter, mirror destination, data plane or UI page is implemented in a bounded set of directories.
- **Runtime scalability:** bounded queue sizes, UDP/session caps, per-flow parser budget, disk ring/spool quotas, kernel map sizes, mirror budgets, per-job CPU/memory limits. Explicit drop/loss metrics for low-priority telemetry.
- **Change safety:** versioned API, protobuf packages, kernel ABI, WASM ABI, SQLite schema and filter revisions, graceful reconcile on process reconnect.
- **Testing:** unit at module/crate, Cargo integration in each app, explicit full-system fixtures in root tests, isolated network fixtures for Guard, benchmarks tied to 2 vCPU/2 GiB.
- **Low overhead:** at most three long-lived binaries in a mixed installation and one data plane by default; no database or event-broker process, no full raw traffic over gRPC, no mandatory Docker/Suricata, and no mandatory eBPF for proxy-only deployments.

## Forwarding extension amendment (2026-10-22)

`crates/hydra-rewrite` is a justified pure shared library for fixed-width flag format validation, byte-preserving message framing and replacement spans. It depends on `hydra-domain`, never on an application, networking, SQLite, Tokio or the WASM host. Core and Proxy may both consume it. Proxy owns durable mappings under `src/forwarding/`; Core resolves configured team destinations within the services feature; the frontend uses public HTTP only. Existing dependency directions remain intact. See DECISIONS028.

## Multi-backend extension amendment (2026-12-01)

The approved design is [`docs/HYDRA_MULTI_BACKEND_SPEC.md`](docs/HYDRA_MULTI_BACKEND_SPEC.md); the decision record is [`docs/adr/ADR-041-multi-backend-network-plane.md`](docs/adr/ADR-041-multi-backend-network-plane.md) (DECISIONS041). It adds:

- **`apps/hydra-guard`** as an optional data plane with the `config/`, `capture/`, `flows/`, `enforcement/`, `inspection/`, `telemetry/`, `grpc/`, `state/`, `security/` split. It never imports Core or Proxy and never owns SQLite.
- **`ebpf/hydra-ebpf`** as an isolated Aya-first kernel build boundary and **`crates/hydra-ebpf-common`** as the versioned kernel/userspace ABI. Kernel code has no application, Tokio, HTTP, SQLite or general-regex dependency.
- **`contracts/hydra/guard/v1/guard.proto`** for genuinely new Guard operations, with compatible common types rather than a proxy clone.
- **`apps/hydra-core/src/modules/mirroring/`** and **`infrastructure/backends/`**, plus optional shared crates (`hydra-request-checkers`, `hydra-capture`, `hydra-stream`, `hydra-history`, `hydra-mirror`, `hydra-enforcement`) introduced only when a real consumer or isolation boundary exists.
- **`tests/network/`** for isolated topology and packet-integrity checks in a privileged separate job.

The default remains two processes: Core plus one data plane. A mixed three-process deployment requires explicit, non-overlapping enforcement ownership per service. The workspace `unsafe_code = "forbid"` remains; only the isolated kernel boundary may carry a narrow documented exception and review. Generated Rust is never hand-edited, and the reproducible repository-relative generation location is accepted as Option A (resolved 2026-12-01) in DECISIONS041, ADR-041 §11 and `docs/multi-backend-progress.md` §5.

## 11. Acceptance criteria for the coding agent

Phase 0 is **not accepted** until it contains:

1. Valid virtual Cargo workspace with independently runnable binary crates (Core and the data plane(s) actually implemented) and only justified library crates (no fake placeholder features).
2. `REPOSITORY_STRUCTURE.md` and `AGENTS.md` at repo root, with any deviations documented in `DECISIONS.md`.
3. Real `.proto` generation in `hydra-wire` from one canonical path per package and a validated OpenAPI strategy.
4. Successful `cargo check --workspace`, `cargo test --workspace` (to the extent code exists), lint/format pass, and a documented minimal two-process startup for the supported default pair.
5. An explicit dependency-boundary review documenting why Core cannot reach into data-plane modules and why a data plane cannot access Core persistence/auth or another data plane.
6. When Guard exists, a separate check that ordinary builds/tests do not require root, BPF toolchain or an attached interface, and that kernel code depends only on the ABI crate.

Every later phase must respect this structure. Refactors that cross ownership boundaries without strong justification and updated docs/tests are not acceptable. Prefer gradual extraction of modules as responsibilities grow over speculative empty directories.
