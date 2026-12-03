# ADR-041 — Multi-backend network plane: optional Guard, Aya-first eBPF, independent mirroring

**Status:** Accepted (explicit product amendment, 2026-12-01). Accepted for implementation;
runtime evidence gates remain open and no implementation is claimed by this ADR.
**Date:** 2026-12-01
**Index entry:** [`DECISIONS.md` 041](../../DECISIONS.md)
**Design input:** [`docs/HYDRA_MULTI_BACKEND_SPEC.md`](../HYDRA_MULTI_BACKEND_SPEC.md)
(user-supplied; untracked in the checkout at the time of this ADR).
**Live delivery ledger:** [`docs/multi-backend-progress.md`](../multi-backend-progress.md).
**Baseline evidence:** `docs/multi-backend-baseline.md`, owned by the concurrent baseline pass.
This ADR does not duplicate or replace that evidence.

## Context

Hydra was specified as a two-process product: `hydra-core` (control plane, sole SQLite owner)
plus `hydra-proxy` (the only data plane), with eBPF explicitly prohibited and Proxy mandatory for
inspection. The user has approved a product amendment that keeps the existing product but adds an
independent, optional Linux data plane (`hydra-guard`) and permits Aya-first eBPF inside that
Guard boundary. The amendment also makes Proxy optional, allows a mixed three-process installation,
and adds independent diagnostic mirroring to approved destinations.

The forces are:

- Existing services must be protectable without moving their listeners, changing their ports, or
  requiring application changes in the Guard path.
- Existing Proxy installations, buffering guarantees, TLS support, decoders, checkers, Streams,
  filters, auth, audit, farm and flags must keep working. This is an extension, not a rewrite.
- The deployment target remains Linux x86_64, 2 vCPU / 2 GiB, with no required external database,
  broker, container daemon, Suricata or additional permanent microservice.
- The packet path must never depend synchronously on Core, SQLite, gRPC or the UI.
- All bounded state, loss, incompleteness and degraded operation must be explicit. A capture path
  must never be presented as a synchronous enforcement guarantee.
- Guard is privileged. Its kernel surface, unsafe boundary, process boundary and approved
  destinations must be narrow and auditable.
- Authorized A/D CTF use only: no arbitrary-host execution, packet injection, third-party
  fan-out, automatic exploitation or offensive expansion.

The old constraints are therefore amended only where this ADR says so. Auth/session lifetimes,
equal account rights, audit provenance, farm semantics, flag submission rules, forwarding/flag
substitution, capture semantics, traffic retention and the existing public API remain in force.

## Decision

### 1. Process topology

1. `hydra-core` always runs and remains the only SQLite owner and the only HTTP/OpenAPI control
   plane.
2. The default deployment runs exactly **two** permanent processes: Core plus **exactly one**
   data plane, either `hydra-proxy` or `hydra-guard`.
3. A mixed deployment may run all three permanent processes only when every service has one
   explicit enforcement owner (`proxy`, `guard`, or none) and the enforcement scopes do not
   overlap. Observation-only Guard operation may coexist with Proxy enforcement only if Guard does
   not enforce and duplicate capture/mirror observations are deduplicated or explicitly labelled
   by source.
4. Proxy and Guard are independent data planes. Neither may depend on the other as a Cargo
   package, and neither imports Core. Core reaches each over a separate local protected Unix
   socket using peer credentials; actor fields are attribution, not credentials.
5. An unavailable optional data plane must not mark unrelated services failed or stall the control
   plane. Core reconciles desired/applied state per backend and reports a structured unavailable
   state.
6. Kernel programs are not permanent userspace processes. Checker children are bounded and
   transient or pooled only while needed; there is no one-worker-per-connection default.

### 2. Service backend model

1. A service keeps a stable UUID and common metadata, but transport configuration becomes a typed,
   discriminated backend configuration. `backend_kind` (`proxy` or `guard`) is separate from
   `inspection_mode`.
2. Existing Proxy service records must continue to deserialize and retain their listener,
   upstream, TLS, decoder and forwarding semantics. Guard records must not require meaningless
   listener/upstream addresses.
3. Core validates interface availability, interface ownership, supported topology, transport,
   configuration limits and backend capabilities. A backend string alone is not capability
   validation.
4. Incompatible settings are rejected with a structured error. A requested enforcement mode is
   never silently downgraded to a weaker mode. For every enforcing service the API/UI must expose
   the configured unavailable/fail policy **and its consequence** (continue uninspected vs refuse
   traffic), so fail-open versus fail-closed is never inferred from logs alone.
5. Existing Proxy service representation remains compatible at the wire/API boundary during
   migration. New fields are additive; old clients that omit them keep their current behavior.
6. Forwarding with reversible flag substitution remains a distinct Proxy feature. It is not
   mirroring and is not redefined by this ADR.

### 3. Guard data plane and kernel boundary

1. Guard uses **Aya-first** eBPF for selected-service observation, cheap bounded classification,
   capture metadata, bounded counters and application of already-established decisions. A
   deviation from Aya requires a separate recorded decision.
2. Kernel source lives in the isolated `ebpf/hydra-ebpf` tree; the kernel/userspace ABI lives in
   `crates/hydra-ebpf-common`. Kernel code depends only on its ABI and kernel-compatible
   dependencies: no Tokio, HTTP, SQLite, UI, application crates or general userspace libraries.
3. No Python, WASM, general regex interpreter, filesystem operation or application protocol
   parser runs in eBPF. Shared regex/checkers run in Guard userspace under the existing checker
   isolation contract.
4. The kernel surface stays small and verified: service-scope selection, bounded classification,
   capture metadata, bounded counters and supported decisions. Kernel memory is bounded and map
   pressure, failed updates, capture loss and unsupported packet shapes are reported.
5. Runtime rule updates must not require rebuilding the binary or BPF object. Compiled snapshots
   are immutable and replaced only after validation.
6. The kernel event ABI is versioned and tested separately from protobuf. Observation-only
   metadata is kept separate from enforcement-critical state. Eviction or missing state is
   explicitly unknown, never a successful inspection.
7. A decision that reaches a kernel hook is enforceable only on packets processed after that
   decision. An asynchronous RingBuf consumer cannot establish a guarantee for earlier packets.
   This is a semantic contract, not a performance claim.
8. Guard owns its managed attachments, packet metadata, local decisions, bounded capture history
   and local telemetry queue. It keeps only bounded local state and last-known-good configuration;
   it never owns SQLite or Core auth material.

### 4. Enforcement modes and the honesty gate

| Mode | Guarantee | Explicit limitation |
|---|---|---|
| Guard OBSERVE | No intentional enforcement; capture and diagnostic findings | Bounded observation may be incomplete |
| Guard SHADOW | Hypothetical verdicts, no intentional block | Does not demonstrate inline prevention |
| Guard FAST | Synchronous enforcement of supported packet/network predicates and already-published verdicts | No complete arbitrary TCP-stream regex or Python guarantee; asynchronous findings affect future traffic only |
| Guard STRICT_RESPONSE | Suppress response data until an applicable inbound decision exists, within documented framing/coverage/failure constraints | Does not undo application side effects; not universal for opaque/stateful protocols |
| Proxy | Existing buffered request/response behavior where supported | Terminates connections; requires existing proxy configuration |

1. `STRICT_RESPONSE` is **unavailable** in UI/API until the first-response, persistent-session,
   multiple-outstanding-request, incomplete-scope and fault tests in the design spec pass. It must
   not be presented as a working mode, and ordinary asynchronous capture must never be labelled
   strict.
2. The strict input scope, held response scope and configuration revision must be explicit. A
   verdict is associated with that scope and revision, not a permanent allow bit for a keep-alive
   connection.
3. The selected inline gate must prevent in-scope response bytes from leaving before the relevant
   check completes. Selective NFQUEUE is a candidate, not a proven implementation; hook ordering
   must be validated on the actual topology.
4. Authorized release requires a complete inspection for the declared scope, a matching valid
   decision and no unresolved data loss. Timeouts, uncertain scope, restarts, capacity exhaustion
   and worker errors require an explicit configured policy outcome.
5. For arbitrary unframed TCP, universal strict behavior is not claimed. Unsupported framing stays
   unavailable for strict mode or uses a documented weaker mode. The whole original connection,
   not a guessed application message, is the safe scope of a conservative block when message
   boundaries are unavailable.
6. A blocked response cannot reverse writes, crashes or other server-side effects caused by a
   delivered request. Where strict request prevention is required, the existing buffered Proxy
   capability remains the supported option rather than being silently weakened.

### 5. Mirroring — independent diagnostics, not forwarding

1. Mirroring copies selected traffic from team-owned services to an approved diagnostic
   destination. It is a separately enabled, separately budgeted resource, not a filtering mode and
   not a requirement for filtering.
2. Mirroring is not the existing forwarding feature and not a response-selection or substitution
   mechanism. It never changes the original byte path, response or acknowledgement.
3. Supported first-release destinations are a bounded local traffic archive or a team-owned
   diagnostic collector on an explicit allowlist. Arbitrary paths, non-allowlisted endpoints and
   fan-out to arbitrary or opposing hosts are rejected. A live staging-service destination needs
   explicit lab mode and known compatible application/session semantics; raw TCP packets are not a
   replayable TCP connection.
4. Mirroring defaults to disabled. Its queue, worker, retention and failure handling are
   independently bounded and cannot apply backpressure to service processing. Destination
   failure, queue overflow or shutdown drops/marks only mirror records and increments metrics.
5. Incomplete samples remain incomplete; missing data is never reconstructed by guessing.
   Observations of the same capture are deduplicated, recursive self-capture is prevented, and a
   mirror response is never used as the original service response. Do not automatically replay
   observed production requests or submit observed secrets; verify functionality with sanitized
   synthetic fixtures.
6. Mirror destinations and policies are first-class audited resources with desired/applied
   revisions. Credentials are references and are never logged or returned. Sensitive content,
   flags and credentials are masked by default; raw capture access remains audited.
7. Enabling or disabling mirroring does not change service or filter state. The acceptance test is
   that a local echo service produces identical client-visible bytes with mirroring off and on,
   and that an unavailable, slow or full collector does not break the service.
8. Ownership (design proposal; nothing implemented): the mirror queue, worker and bounded local
   archive belong to the **active data plane that already owns the capture source** — Proxy-side for
   proxy-backed services (the default installation), Guard-side for guard-backed services. Core
   owns policy, destination validation, desired/applied revision, aggregated stats and audit, and
   must not consume the mirror stream at packet rate. `hydra-domain` holds the pure policy types so
   Core does not inherit sink dependencies; `hydra-mirror` holds the bounded-sink abstraction. This
   is not a third process and creates no applied state.

### 6. Shared rules and operator workflow

1. There is one canonical rule model: stable id, service scope, direction, expression or checker
   reference, action, priority, mode, enabled flag, revision, authorship, timestamps and counters.
   Old records and ordering semantics are preserved.
2. Core derives the author from authenticated identity; it never accepts author from the request
   body.
3. Capability validation is per service/backend/action tuple. Unsupported combinations are rejected
   rather than silently reordered or weakened. Kernel and userspace rules are not independent
   priority systems. The capability matrix in `SPEC.md` §15 (derived from the design spec §6) is the
   normative table; each cell is labelled implemented or planned, and a planned cell must be
   rejected at validation time and never displayed as available.
4. Capture completeness (`complete_for_scope`, `partial`, `gap`, `opaque`, `unknown`) is tracked
   independently from verdict and enforcement outcome. Partial data must not produce a definitive
   negative regex result for bytes never inspected.
5. A checker timeout, invalid return, worker crash or unavailable worker becomes an explicit error
   verdict under the configured policy. User scripts never run in the kernel or Guard's privileged
   process.
6. Match counts, enforcement counts, discarded bytes/packets and failures are separate. The same
   finding reported by two stages is not double-counted.
7. The Filters UI keeps the existing list, regex/script quick-create, advanced conditions,
   creator/editor, date, ON/OFF, revision, hits and shadow preview. It adds a capability/guarantee
   badge and explicit pending/error/degraded state. Applied state changes only after the backend
   confirms the relevant revision.

### 7. Contracts, storage and revisions

1. `contracts/hydra/proxy/v1/proxy.proto` remains canonical for existing Proxy operations. Do not
   rename, renumber or remove fields, and do not create an incompatible clone of common event
   messages.
2. `contracts/hydra/guard/v1/guard.proto` is added only for genuinely new Guard control
   operations. Reuse compatible common wire types or add domain conversions. If extracting a
   common schema would break descriptors or clients, keep existing package paths.
3. Every event/reference carries backend instance identity, source epoch, sequence and
   service/flow identity where applicable. Capture completeness is separate from verdict and
   enforcement status. Existing capture ACK/replay discipline must survive multiple backend
   instances and reconnects.
4. Core must not ACK before the corresponding durable SQLite commit. Never stream raw packets by
   default; bounded explicit sample reads are authorized and audited.
5. Core SQLite remains canonical. Add numbered migrations using existing conventions; existing rows
   backfill as proxy-backed without data loss. Migration tests include an existing database fixture
   and a fresh install.
6. Guard persists an accepted configuration atomically with schema/version checks and retains the
   previous working state after a rejected update. Core stores desired and applied states
   separately. Do not claim cross-process global atomicity unless it is implemented and tested.
7. Public REST/OpenAPI changes are additive and regenerated from real handlers. Old service/filter
   clients and older Proxy deployments remain compatible; contract drift fails CI.
8. The frontend uses HTTP/OpenAPI and the existing page-scoped WebSocket behavior only. It never
   accesses internal gRPC, SQLite or kernel state.

### 8. Repository, dependency and unsafe boundary

1. The target tree and dependency directions are normative in `REPOSITORY_STRUCTURE.md`. New
   crates are created only when a concrete independent consumer or necessary isolation boundary
   exists. No empty crates, placeholder modules or a second monolith.
2. `apps/hydra-guard` and `ebpf/hydra-ebpf` are isolated. Guard may use shared domain, wire, filter,
   checker, capture, stream, history, mirror and enforcement libraries; it must not import Core or
   Proxy. Proxy must not import Guard. Core must not import either application crate.
3. The architecture checker (`scripts/check-architecture.py`) must be extended in the same change
   that adds a new workspace member or dependency edge. An unreviewed package fails the check.
4. The workspace keeps `unsafe_code = "forbid"`. Any unavoidable low-level kernel/Aya boundary
   requires a narrow, documented exception in the isolated kernel crate (or a narrowly scoped
   boundary crate), a safety review and tests. Existing ordinary Rust crates are not weakened, and
   there is no workspace-wide opt-out. The concurrent baseline pass found that
   `hydra-protocol-sdk` and `hydra-protocol-runtime` currently do not opt into the workspace lint,
   so the forbid is not yet enforced everywhere; that pre-existing gap must be fixed before a
   kernel exception is treated as a meaningful boundary.
5. `main.rs` stays thin. Guard is organized by `config/`, `capture/`, `flows/`, `enforcement/`,
   `inspection/`, `telemetry/`, `grpc/`, `state/` and `security/`, with tests. No giant catch-all
   `utils.rs` or `handlers.rs`.
6. Kernel code has no application, Tokio, HTTP or database dependency. The kernel ABI crate is
   `no_std`-compatible and is tested independently of the userspace control plane.

### 9. Privileges and security

1. Core and the UI never receive permanent kernel capabilities. Guard installation and kernel
   attachment are narrowly privileged; the ordinary Guard build/test path does not require root, a
   BPF toolchain or an attached interface.
2. Checker and collector subprocesses cannot access BPF state, privileged sockets, auth keys or the
   Core database.
3. Attachments are limited to explicitly configured services and interfaces. Do not attach
   wildcard interception, modify unrelated qdiscs/firewall/routing state or disturb other
   applications' BPF attachments.
4. The authorized target domain remains an explicit allowlist. There is no open arbitrary-host
   execution, packet injection or mirroring API.
5. Managed attachment cleanup must be independently verifiable after SIGKILL, not only on graceful
   shutdown. Clean up only Hydra-owned resources; never flush global firewall rules.
6. All mutations and sensitive diagnostic reads retain actor provenance and audit metadata. Secrets
   stay out of telemetry, worker environments and logs.

### 10. Verification and evidence

1. Baseline first: verify the actual checkout, existing regression status, local changes and CI
   before adding a producer or a new binary. Historical milestone claims are not current evidence.
   The concurrent baseline pass records a **red baseline** at the inspected commit (clippy failure,
   one flaky core test, unresolved 128-flow stress gate); those are implementation blockers, not
   reasons to weaken the amendment. See `docs/multi-backend-baseline.md` and
   `docs/multi-backend-progress.md`.
2. Every milestone keeps a runnable build and regresses existing Proxy/Core behavior. Assertions
   concern actual client-visible bytes and service side effects, not merely emitted verdict events.
3. Two-process smoke tests cover each supported default pair: Core+Proxy and, when the Guard
   component is built, Core+Guard. A mixed three-process test must prove non-overlapping enforcement
   ownership.
4. Ordinary builds/tests must not require root, BPF toolchain or a capture/e2e fixture. Privileged
   isolated network tests are a separate job. If the environment cannot run them, report
   **NOT RUN**, never PASS.
5. The operator execution restriction in force during this work window (no local Hydra runtime,
   capture or e2e fixtures; runtime/network verification only on the team1 VM `10.58.57.1` under
   operator authorization) is recorded as a **dated** constraint in `docs/multi-backend-progress.md`
   §1 and referenced from `AGENTS.md`/`SPEC.md`. It limits where runtime evidence may be produced;
   it is not permanent product architecture and does not forbid static checks or non-network unit
   tests. This ADR performed no SSH, runtime, build or test action.
6. The performance protocol remains conditional: record CPU, kernel, NIC/offload, workload,
   connection count, payload distribution and duration; measure throughput, p50/p95/p99 latency,
   whole-machine memory, per-process RSS/CPU, loss, queue high-water marks and recovery. The only
   retained whole-pair targets are the legacy Core+Proxy ones (`SPEC.md` §11: ≤300 MiB idle,
   ≤500 MiB under bounded load). The Guard/Core ≤160 MiB and checker-pool ≤128 MiB figures are
   provisional per-process measurement targets from the supplied design, not derived whole-pair
   ceilings. Every supported installation, including the optional mixed three-process one, must be
   shown by measurement to keep the whole machine within the 2 GiB target with service headroom;
   no pair sum is prescribed. The 5% capture-only regression goal is provisional, not a proven
   result.
7. No placeholder endpoints, fake applied status, simulated benchmark presented as real, or claim
   of complete prevention from asynchronous capture.

### 11. Generated protobuf location — resolved 2026-12-01 (Option A)

The new design spec says generated Rust stays in Cargo `OUT_DIR`. The existing implementation
(DECISIONS040) deliberately generates into `<repository>/target/generated/hydra-wire` and exports
that relative location through `cargo:rustc-env=OUT_DIR` so checkout/target paths do not reach the
binary and release builds stay byte-reproducible.

**Manager engineering decision, 2026-12-01: accept Option A.** The repository-relative location,
exported through `cargo:rustc-env=OUT_DIR`, is the accepted implementation of the spec's intent. It
is recorded as a documented deviation from the literal "Cargo-assigned `OUT_DIR`" wording, not an
open conflict. Rationale: reproducibility comes from the path being repository-relative, not from
which variable name carries it; moving to Cargo's own `OUT_DIR` would put the absolute target path
into `prost` panic locations and would need a `--remap-path-prefix`/`trim-paths` proof that does not
exist. The M2 design note reaches the same conclusion independently
(`docs/multi-backend-guard-capture-design.md` §10).

Binding conditions of the decision:

1. **Same build, same directory.** A future `contracts/hydra/guard/v1/guard.proto` is compiled by the
   **same** `crates/hydra-wire/build.rs` into the same `<repository>/target/generated/hydra-wire`,
   publishing each module with the existing staging-directory + atomic-rename discipline and
   exporting the same repository-relative `OUT_DIR` for `include!`. No second generated location and
   no per-app copy.
2. **No codegen rewrite.** The existing generation strategy, staging rename and
   `cargo:rustc-env=OUT_DIR` export are preserved; this is a documentation decision, and no code
   changed in this pass.
3. **Proxy generation compatibility.** `proxy.proto` keeps its canonical path, package and field
   numbers and continues to generate through the same build; the change must not alter existing
   Proxy generated output.
4. **No concurrent different-revision builds of one checkout.** The published directory is shared by
   every build of one checkout, so two builds of *different revisions* in the same checkout must not
   run concurrently. This caveat is unchanged from DECISIONS040 and stays in force.
5. **Never hand-edit generated code.** Generated modules are produced by the build only.
6. **CI checks follow.** When `guard.proto` is added, `scripts/check-contracts.sh` must compile both
   protos (with `--include_imports`) and `scripts/check-architecture.py` must assert both canonical
   paths and the absence of an app-local copy. Those script changes are part of the M2 change, not
   of this documentation decision.

**Not claimed:** no Guard protobuf generation is implemented, no Guard code exists, and this ADR did
not build, run or verify anything.

## Consequences

### Positive

- Existing Proxy installations keep working; Guard can be adopted independently.
- A single-process data plane remains the default, preserving the 2 vCPU / 2 GiB operating model.
- Aya-first eBPF gives kernel-level observation/enforcement without turning Core or the UI into a
  privileged component.
- Mirroring becomes an isolated diagnostic feature whose failure cannot alter service responses.
- The strict-mode gate prevents a dangerous false guarantee: asynchronous capture is never sold as
  inline prevention.
- Clear dependency and unsafe boundaries keep Guard reviewable.

### Negative

- Two data planes increase test, packaging and operational surface even though only one runs by
  default.
- eBPF adds kernel-version, privilege, topology and attachment-cleanup risk.
- Mixed installations require explicit ownership bookkeeping to avoid double enforcement.
- Strict response suppression may remain unavailable for important protocols; that is an honest
  limitation, not a temporary UI bug.
- The generated-protobuf location is an accepted documented deviation (Option A, resolved
  2026-12-01): Guard codegen must reuse the existing `hydra-wire` build and directory, so the only
  cost is the standing caveat that two different-revision builds of one checkout must not run
  concurrently.

### Neutral

- Existing Proxy/Core contracts and auth/farm/flags behavior are unchanged unless explicitly
  amended.
- Guard absence is a normal degraded state, not a control-plane failure.
- Mirroring remains off by default and is not part of the filter enforcement path.

## Alternatives considered

- **Mandatory transparent proxy for every service.** Rejected: moves listeners, changes topology,
  and does not satisfy the requirement to protect existing services without application changes.
- **Guard-only rewrite.** Rejected: discards working Proxy buffering, TLS, decoders, checkers and
  compatibility guarantees.
- **Async capture labelled strict.** Rejected: cannot prevent earlier packets or already-buffered
  responses; would be a false guarantee.
- **Mandatory eBPF in every build.** Rejected: breaks unprivileged builds/tests and the existing
  deployment model. Guard is optional.
- **NFQUEUE-only enforcement.** Not rejected as a candidate, but not accepted as proven. It must
  demonstrate hook ordering and the strict invariant on the real topology.
- **Mirroring as a forwarding mode or response selector.** Rejected: would change the original
  service answer and conflate diagnostics with enforcement.
- **A separate product/service for Guard.** Rejected: the user asked for an extension of Hydra in
  the existing repository, with shared types and one control plane.

## References

- [`docs/HYDRA_MULTI_BACKEND_SPEC.md`](../HYDRA_MULTI_BACKEND_SPEC.md) — approved design input.
- [`SPEC.md`](../../SPEC.md) — product truth, as amended 2026-12-01.
- [`AGENTS.md`](../../AGENTS.md) — persistent engineering rules, as amended.
- [`REPOSITORY_STRUCTURE.md`](../../REPOSITORY_STRUCTURE.md) — tree and dependency contract.
- [`IMPLEMENTATION_PLAN.md`](../../IMPLEMENTATION_PLAN.md) — ordered milestones.
- [`DECISIONS.md`](../../DECISIONS.md) — 041 index entry; 040 for the generated-protobuf location.
- [`docs/multi-backend-progress.md`](../multi-backend-progress.md) — honest status and gates.
- [`docs/HANDOFF.md`](../HANDOFF.md) and [`docs/CTF_SANDBOX_WORKLOG.md`](../CTF_SANDBOX_WORKLOG.md) —
  historical baseline, not modified by this ADR.
