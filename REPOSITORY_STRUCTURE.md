# Hydra — mandatory repository structure & dependency architecture

**Status:** normative implementation specification, handoff v1.2 (multi-backend amendment 2026-12-01). This file is part of the acceptance criteria for GPT-6.1 Sol. Read together with `SPEC.md`, `AGENTS.md` and `IMPLEMENTATION_PLAN.md`. If a naming detail needs adjustment to make the code build, keep the architectural boundaries and document the change in `DECISIONS.md`.

## 1. Design objective

Develop a **scalable modular monorepo**, *not* a single enormous crate, *not* a collection of networked microservices, and *not* a crate for every file. Runtime is **`hydra-core` plus `hydra-guard`** (2026-12-12: the proxy data plane was removed product-wide), plus bounded transient host exploit processes. The repo must support adding a new protocol/parser, a rule operator, a UI page and an independent mirror subsystem without moving unrelated files or introducing cyclic dependencies.

All file paths below are **relative to repository root**. This handoff bundle already contains `contracts/openapi.yaml` and `contracts/hydra/guard/v1/guard.proto`; **keep these canonical locations** (do not silently create a second copy). The 2026-12-12 removal folds every wire type into the single `guard.proto`; there is no proxy package.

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
│   ├── hydra-guard/                    # The Linux data plane (kernel/userspace split)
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
│       │   │   ├── services/           # Service config; backend is required (guard-shaped)
│       │   │   ├── filters/            # Filter CRUD, enable/disable, audit, revisions
│       │   │   ├── traffic/            # Flow/message queries and capture body reads
│       │   │   ├── mirroring/          # New: MirrorPolicy/destination API + business logic
│       │   │   ├── farm/               # Targets, exploits, jobs, sandbox scheduler
│       │   │   ├── flags/              # Flag extraction, provenance, submit queue
│       │   │   └── audit/              # Actor attribution, immutable audit events
│       │   ├── infrastructure/
│       │   │   ├── db/                 # SQLite pool/writer, transactions, migrations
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
│   ├── hydra-wire/
│   │   ├── Cargo.toml
│   │   ├── build.rs                     # tonic/prost compile from contracts/
│   │   └── src/                         # Generated code include + domain conversions
│   ├── hydra-filter-engine/
│   │   ├── Cargo.toml
│   │   └── src/                         # Rule AST compile/evaluate, backend *trait*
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
│       └── guard/v1/guard.proto        # The single canonical protobuf (folded wire types)
│
├── frontend/                           # Build-time SPA, NO production Node server
│   ├── package.json
│   ├── src/
│   │   ├── app/                        # Routing, app root, auth refresh handling
│   │   ├── features/
│   │   │   ├── filters/
│   │   │   ├── traffic/
│   │   │   ├── farm/
│   │   │   ├── flags/
│   │   │   ├── mirroring/              # New: diagnostic MirrorPolicy page (distinct from the
│   │   │   │                           # existing "TCP mirroring" forwarding label)
│   │   │   └── settings/
│   │   ├── shared/                     # Reusable UI, API client, common hooks
│   │   └── generated/                  # REST types/client generated from OpenAPI
│   └── dist/                           # Build output, GITIGNORED; embedded in Core
│
├── migrations/                         # Ordered SQLite migrations, CORE owns schema
│   ├── 0001_identity.sql
│   ├── 0002_services_filters.sql
│   ├── 0003_traffic.sql
│   └── 0004_farm_flags.sql
├── config/                              # Checked-in examples ONLY; no secrets
│   ├── operations.example.json           # Core operations settings example
│   └── guard.example.toml                # Guard config; no kernel privileges by default
├── deploy/
│   ├── systemd/                         # Core + Guard units
│   └── tmpfiles.d/                      # Socket/runtime directory ownership
├── tests/
│   ├── e2e/                             # Explicitly invoked system-level harness
│   │   └── guard_pair.py                # Core+Guard two-process contract smoke (CI)
│   ├── compatibility/                   # Installer/config/rest compatibility checks
│   └── operator/                        # team1-only operator verification suites
├── scripts/                             # Verify contracts, release bundle, smoke test
├── docs/
│   ├── ARCHITECTURE.md
│   ├── DEVELOPMENT.md
│   ├── SECURITY.md
│   └── adr/                              # Short trade-off decision records
└── .github/workflows/ci.yml
```

**Distinguish blueprint from deliverables:** example migration filenames describe ownership; do not write fake migrations ahead of actual schema. Top-level `tests/e2e` will **not** be discovered automatically by `cargo test`: wire its harness explicitly into CI. Unit/integration tests for each crate belong under its `src`/`tests` and are discovered by Cargo.

## 3. Dependency directions (MANDATORY)

```text
hydra-domain ─────────────────────┐
                                 ├──> hydra-wire ───────────────┤
                                 ├──> hydra-filter-engine ──────┤
                                 │                              ├──> hydra-core
hydra-ebpf-common ──> ebpf/hydra-ebpf (kernel only)             ├──> hydra-guard
hydra-ebpf-common ──> hydra-guard

hydra-compression ────────────────────────────────────> hydra-core, hydra-guard
hydra-request-checkers / hydra-capture ──> hydra-guard (only when actually shared)

frontend ──HTTP/OpenAPI──> hydra-core
hydra-core ──gRPC/protobuf──> hydra-guard  (RUNTIME only, no Cargo import)
```

Arrows from crates to consumers show library imports. The Core→data-plane gRPC arrows are **network interactions**, not Rust package dependencies. **No application crate may depend on another application crate.** `hydra-domain` must not depend on database, JWT, axum, tonic, Tokio or the UI. `hydra-filter-engine` must not reach into Guard transport or Core's SQLite. `hydra-ebpf-common` is a small ABI crate and must not depend on Tokio, HTTP, SQLite, UI or any application crate; `ebpf/hydra-ebpf` may depend only on that ABI and kernel-compatible crates.

For full clarity, allowed Cargo dependencies:

| Package | May depend on | Must not depend on |
|---|---|---|
| `hydra-compression` | anyhow, zstd, flate2 (legacy reads) | `apps/*`, domain, databases, networking |
| `hydra-domain` | serde, lightweight value/ID types | `apps/*`, db, networking, axum, tonic |
| `hydra-wire` | `hydra-domain`, prost, tonic | `apps/*`, SQLite, WASM host |
| `hydra-filter-engine` | `hydra-domain`, regex/aho-corasick | `apps/*`, web framework, databases |
| `hydra-guard` | compression, domain, wire, filter-engine, ebpf-common, plus shared checker/capture crates | hydra-core, SQLite, UI/auth |
| `hydra-ebpf-common` | kernel-compatible ABI dependencies only | apps, Tokio, HTTP, SQLite, UI, networking userspace |
| `hydra-request-checkers` | domain, checker isolation dependencies | apps, SQLite, UI, kernel code |
| `hydra-capture` | domain, bounded serialization | apps, SQLite, UI, kernel code |
| `hydra-stream` | domain | apps, SQLite, UI, kernel code |
| `hydra-history` | domain, compression, bounded storage | apps, SQLite, UI, kernel code |
| `hydra-mirror` | domain (policy types), compression, bounded sink dependencies | apps, SQLite, UI, kernel code |
| `hydra-core` | compression, domain, wire, filter-engine for validation, SQLite/axum/auth | hydra-guard, raw socket transport, kernel code, mirror sink implementation |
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

`modules/auth/` owns session state, JWT issuance/rotation and tokens. `modules/users/` manages account records and CLI use cases; no public registration. `modules/audit/` owns the shared audit write API. `modules/farm/` schedules jobs; the farm host runner knows its own process mechanics. `modules/flags/` owns submission business policy; transport-specific checker adapters live underneath that feature's `adapters/` directory, not in a data plane. `modules/mirroring/` owns MirrorPolicy/destination business rules and audit; it never opens a service path. `infrastructure/backends/` owns the backend registry and the Guard adapter; `infrastructure/guard_client/` is the Guard adapter and `infrastructure/capture_consumer/` the plane-neutral durable consumer. A feature never calls a data-plane gRPC method directly.

Do not create a giant `services.rs`, `models.rs`, `handlers.rs`, `utils.rs`, or `common.rs` holding unrelated features. Small local helper modules are fine when accurately named.

## 5. Data-plane layering

The **Guard data path** is the pipeline with a kernel/userspace split:

```text
TC ingress/egress hooks → bounded capture metadata → userspace normalization
  → flows (identity, coverage) → inspection (shared regex/checkers)
  → enforcement policy → supported kernel decision (later packets only)
  → bounded telemetry / history / mirror queues
```

`ebpf/hydra-ebpf` owns attachments and bounded classification only; it has no application, Tokio, HTTP, SQLite or general-regex dependency. `capture/` normalizes kernel records; `flows/` owns identity, coverage and lifecycle; `inspection/` reuses the shared compiled regex/checker contract; `enforcement/` owns policy and mode semantics — including the optional NFQUEUE INLINE backend under `enforcement/inline/` (feature `inline`), which owns only its `hydra_inline_<instance>` nft table — `telemetry/` owns bounded batches, loss and ACKs; `grpc/` validates snapshots and reports status; `state/` persists last-known-good config and applied revision; `security/` owns privilege and socket boundaries. No Guard function calls Core, writes SQLite or blocks the packet path on gRPC. No code path claims strict response suppression without the accepted inline gate.

### Mirroring ownership

The mirror queue, worker and bounded local archive belong to the **data plane that owns the capture source** (the Guard). Core owns `MirrorPolicy`, destination validation, desired/applied revision, aggregated stats and audit, and must not consume the mirror stream at packet rate. The mirror policy types live in `hydra-domain` (pure) with the mirror sink types in the Guard-side mirroring modules; Core does not inherit sink dependencies. A mirror response is never the service response, and turning mirroring on or off never changes service or filter state.

## 6. Contracts as single source of truth

**Protobuf:** `contracts/hydra/guard/v1/guard.proto` is the single canonical contract (package `hydra.guard.v1`; since 2026-12-12 it also carries the folded wire types with their historical field numbers — there is no proxy package). `crates/hydra-wire/build.rs` compiles it and `src/lib.rs` exposes generated modules and explicit conversion functions. **Never hand-edit generated Rust** or maintain a copied `.proto` in each app. Preserve removed protobuf field numbers with `reserved` where a shape narrows. The legacy handoff protobuf is a draft: compile and correct before public adoption.

**Generated-code location (resolved 2026-12-01, Option A).** The literal rule above says Cargo `OUT_DIR`. The accepted implementation is the reproducible repository-relative location `<repository>/target/generated/hydra-wire`, exported to `include!` through `cargo:rustc-env=OUT_DIR`, so no absolute checkout/target path reaches the binary (DECISIONS040). This is a documented deviation from the literal wording, not permission to hand-edit generated code or to add a second copy. The single `guard.proto` is compiled by the same `hydra-wire` build into the same directory with the same staging-rename publishing; no codegen rewrite. The shared directory keeps DECISIONS040's caveat: do not run two builds of different revisions of one checkout concurrently. `check-contracts.sh` compiles the proto with `--include_imports` and `check-architecture.py` asserts the canonical path. See DECISIONS041 and ADR-041 §11.

**OpenAPI:** Public HTTP API is declared/annotated in Core (`utoipa` or equivalent). The checked-in `contracts/openapi.yaml` is the **generated version-controlled contract snapshot**, not a second manually maintained source. During Phase 0 reconcile existing draft with actual routes, generate deterministic YAML/JSON, and make CI fail if generated contract differs from committed snapshot. Frontend API types/client are generated from this contract under `frontend/src/generated/`; do not manually duplicate public API types. API version remains `/api/v1`. Keep `/docs` Swagger UI.

**Extension surfaces (amended 2026-12-12).** The WASM plugin SDK/runtime were retired with the proxy plane. Parsers extend at compile time (native Rust in the owning plane) and at runtime through the bounded Python filter pool (guard python filters, M1 design). `docs/PLUGIN_ABI.md` survives as retired history only.

## 7. DB and runtime data ownership

**Only `hydra-core` writes SQLite.** Keep migrations under root `migrations/`, run transactionally on startup, with checksums/version tracking and backup instructions. Feature-specific repositories contain SQL, and the infrastructure DB module owns pool/writer configuration and busy/timeout policy. Use SQLite WAL, one bounded writer strategy, indexes based on actual Explorer filters, and explicit retention/quotas. Avoid placing large raw payloads as rows.

No runtime data in Git or the workspace build tree. Recommended Linux paths (adjust via config and documented systemd settings):

```text
/etc/hydra/guard.toml                  # Non-secret Guard config
/run/hydra-guard/guard.sock            # Guard UDS; deployed convention (installer/systemd)
/var/lib/hydra/core/hydra.sqlite3      # Persistent SQLite owned by Core
/var/lib/hydra/core/uploads/           # Authorized uploads + versions
/var/lib/hydra/core/keys/              # JWT key material; restrictive mode
/var/lib/hydra/guard/last-good.json    # Guard last applied config (schema-versioned)
/var/lib/hydra/guard/capture/          # Bounded Guard capture/history state
/var/lib/hydra/guard/spool/            # Bounded Guard event replay log
/var/lib/hydra/guard/mirror/           # Optional bounded local mirror archive
/var/log/hydra/                        # Optional logs (journald preferred)
```

**Socket convention (documentation only).** The deployed convention is `/run/hydra-guard/guard.sock`, as used by the installer and the systemd units. Core's CLI compiled default `/run/hydra-guard/guard.sock` matches it; do not introduce a second convention.

Use distinct service users and correct Unix permissions for each socket and file. Only Core accesses password hashes/refresh sessions and checker credentials. Neither data plane has SQLite access or user passwords. Guard runs with only the narrow kernel/attachment capabilities it needs; Core and the UI never hold them. No secrets in `config/*.example.toml`, audit payloads, saved network samples by default or stdout.

## 8. Adding features without architectural drift

**Add a protocol parser:** native Rust in the owning plane (compile-time extension), or a bounded Python filter program for the Guard pool (runtime extension, M1 design). Typed fields are referenced by `hydra-filter-engine`. No kernel changes unless the kernel genuinely needs a new bounded classification primitive.

**Add a filter operator:** pure AST/operator in `hydra-domain` → compile/evaluation in `hydra-filter-engine` → API schema/snapshot → tests for missing fields, limits, precedence and modes → frontend rule builder. Do not change the transport relay for field-level rules.

**Add a Flag Submitter adapter:** implement a trait under `apps/hydra-core/src/modules/flags/adapters/<name>.rs`; extend config/contract and tests using a toy checker. Never move submission/network credentials into a data plane.

**Add a farm runtime:** add one adapter under `modules/farm/runtimes/` while preserving the one sandbox orchestration boundary; don't add a permanent worker daemon unless explicitly approved.

**Add a network filter backend:** implement the existing `NetworkFilterBackend` trait, isolate backend-specific OS/platform code, and test the same semantics. Guard is the kernel-backed implementation; a new backend still needs capability validation, bounded state, explicit loss and the same contract tests. Do not put a kernel program in Core, the frontend or a shared domain crate.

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
  "apps/hydra-guard",
  "crates/hydra-domain",
  "crates/hydra-compression",
  "crates/hydra-wire",
  "crates/hydra-filter-engine",
  "crates/hydra-ebpf-common",
  "crates/hydra-request-checkers",
  "crates/hydra-capture",
]

[workspace.package]
edition = "2024"
version = "0.1.0"

[workspace.dependencies]
serde = { version = "1", features = ["derive"] }
tokio = { version = "1", features = ["macros", "rt-multi-thread", "net", "time", "sync"] }
# Add/centralize actual dependencies ONLY when required by implemented code.
```

`ebpf/hydra-ebpf` is a separate build boundary, not an ordinary workspace member with userspace dependencies. The snippet above matches the real workspace (no `hydra-testkit`); when a dev-only crate is eventually created it is a `dev-dependency`-only crate, must be added to `scripts/check-architecture.py` in the same change, and must not ship fixture/test servers. Keep kernel-only dependencies off Core, and vice versa. Each package has a short `lib.rs` public API and private modules as appropriate. Commit `Cargo.lock` for binaries. Pin a tested toolchain via `rust-toolchain.toml`; do not silently adopt toolchain upgrades.

Minimum CI checks (in addition to end-to-end smoke tests):

```bash
cargo fmt --all -- --check
cargo check --workspace --all-targets
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
# buf lint (and buf breaking against baseline once public)
# deterministic OpenAPI generate-and-diff check
# build frontend + frontend unit tests
# launch the Core+Guard pair and run the contract smoke test
# privileged isolated network job separately; report NOT RUN when unavailable
```

CI should include code boundary checks for prohibited cross-dependencies and ensure no generated source is hand-maintained in multiple locations. New schema change requires regenerated contracts/types, migration as needed and tests. For production release, use `cargo build --release -p hydra-core -p hydra-guard`; bundle the frontend into Core at build time. Ordinary CI does not require root, a BPF toolchain or an attached interface.

## 10. Scalability means containment, not unlimited features

- **Codebase scalability:** new protocol, operator, submit adapter, mirror destination, data plane or UI page is implemented in a bounded set of directories.
- **Runtime scalability:** bounded queue sizes, UDP/session caps, per-flow parser budget, disk ring/spool quotas, kernel map sizes, mirror budgets, per-job CPU/memory limits. Explicit drop/loss metrics for low-priority telemetry.
- **Change safety:** versioned API, protobuf packages, kernel ABI, WASM ABI, SQLite schema and filter revisions, graceful reconcile on process reconnect.
- **Testing:** unit at module/crate, Cargo integration in each app, explicit full-system fixtures in root tests, isolated network fixtures for Guard, benchmarks tied to 2 vCPU/2 GiB.
- **Low overhead:** exactly two long-lived binaries (Core, Guard); no database or event-broker process, no full raw traffic over gRPC, no mandatory Docker/Suricata, and no mandatory eBPF for ordinary builds/tests.

## Multi-backend extension amendment (2026-12-01)

The approved design is [`docs/HYDRA_MULTI_BACKEND_SPEC.md`](docs/HYDRA_MULTI_BACKEND_SPEC.md); the decision record is [`docs/adr/ADR-041-multi-backend-network-plane.md`](docs/adr/ADR-041-multi-backend-network-plane.md) (DECISIONS041). It adds:

- **`apps/hydra-guard`** as the data plane with the `config/`, `capture/`, `flows/`, `enforcement/`, `inspection/`, `telemetry/`, `grpc/`, `state/`, `security/` split. It never imports Core and never owns SQLite.
- **`ebpf/hydra-ebpf`** as an isolated Aya-first kernel build boundary and **`crates/hydra-ebpf-common`** as the versioned kernel/userspace ABI. Kernel code has no application, Tokio, HTTP, SQLite or general-regex dependency.
- **`contracts/hydra/guard/v1/guard.proto`** as the single canonical contract; the folded wire types keep their historical field numbers.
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
