# Hydra — Multi-Backend Network Plane

**Status:** proposed implementation specification / product amendment, 2026-12-01  
**Repository:** https://github.com/nrf24l01/ad-hydra — implement in the existing repository.  
**Audience:** autonomous coding agent (Sol or equivalent).  
**Scope:** defensive inspection of team-owned services and authorized competition lab infrastructure; independent diagnostic mirroring to approved collectors or team-owned staging services.

## 0. Assignment and source of truth

Implement a working extension of Hydra, not a rewrite or a second unrelated product. Start by inspecting the actual checked-out commit and working tree. Read `AGENTS.md`, `SPEC.md`, `REPOSITORY_STRUCTURE.md`, `DECISIONS.md`, `IMPLEMENTATION_PLAN.md`, `docs/HANDOFF.md`, `docs/REQUEST_CHECKERS.md`, `docs/CTF_SANDBOX_WORKLOG.md`, the active OpenAPI and protobuf contracts. Record the baseline commit, current test results, and any local changes before editing. Do not discard existing user work.

This specification proposes an explicit amendment to the old mandatory proxy-only architecture. Record it in an ADR and update the normative files before introducing new binaries or eBPF. Existing repository contracts remain authoritative outside the scope of this amendment. If the checkout differs from the public snapshot reviewed here, reconcile the actual implementation and document the differences instead of blindly creating files from this proposal.

Deliver a runnable vertical slice at every phase. No placeholder endpoints, fake applied statuses, simulated benchmarks presented as real measurements, or claims of complete prevention based on an asynchronous capture alone.

## 1. Product requirements

- Protect existing TCP and UDP services without moving their listeners, changing their ports, or requiring application modifications in the Guard path.
- Preserve the existing `hydra-proxy` backend, including its buffering guarantees, TLS and supported decoding, for installations that need it.
- Make `hydra-guard` an independent Linux data-plane process for monitoring and defensive enforcement.
- Use TC eBPF for selected-service observation, inexpensive kernel decisions and enforcement of already established decisions. Use a selective inline mechanism for a strong response-suppression guarantee; never label asynchronous observation as strict.
- Primary filter interfaces remain byte/stream regex and isolated Python request checkers. Preserve existing advanced expression support and existing decoders; new custom decoders are not required for this work.
- Mirroring is an independently enabled, independently budgeted feature, not a filtering mode. Its failure must not change the original service response.
- Keep existing Streams UI, raw history retrieval, filters, counters, authorship, authentication, audit, farm and flag modules. No expansion of offensive execution or submission functionality in this project phase.
- Maintain deployment target: Linux x86_64, 2 vCPU and 2 GiB RAM. Services may share this machine. Do not introduce external databases, brokers, obligatory container daemons or additional permanent microservices.
- All authenticated users retain equal full rights. Preserve current account lifecycle, CLI, JWT access 60 s / refresh 10 h absolute, and session revocation. Current repository also documents authenticated UI/API account creation; this amendment does not change it.
- Core remains the only SQLite owner. No synchronous Core/SQLite/gRPC/UI dependencies in the packet path.

### Non-goals

No mandatory transparent proxy, arbitrary packet injection, generic TLS decryption, arbitrary-host mirroring, target fan-out to third-party systems, automatic exploitation, new protocol plugin system, Round Manager or Service Monitor. No promise of universal complete TCP request prevention without a suitable framing and interception mechanism.

## 2. Baseline inventory and required delta

The public repository inspection established these concrete starting points (recheck on the actual checkout):

| Existing area | Required change |
|---|---|
| `Cargo.toml` | Add only justified workspace members; keep lockfile, toolchain and existing lint policy. BPF compilation may need an isolated toolchain/build boundary. |
| `crates/hydra-domain/src/lib.rs` | Current `Service` includes required listener/upstream addresses; introduce a typed backend-specific configuration. |
| `crates/hydra-domain/src/forwarding.rs` | Existing forwarding is a distinct feature. Preserve it; do not rename or silently change its semantics into mirroring. |
| `crates/hydra-filter-engine/src/lib.rs` | Current compile validation accepts `userspace`; add capability-aware validation without duplicating AST evaluation. |
| `apps/hydra-proxy/src/request_checks` | Reuse checker behavior, sandbox and error policies; extract only transport-independent pieces. |
| `contracts/hydra/proxy/v1/proxy.proto` | Preserve existing service and field numbering; add common backend/source metadata and Guard control in a compatible extension. |
| Existing Streams/capture/history | Reuse semantics and UI; account for multiple data sources and incomplete observations. |
| `AGENTS.md`, `REPOSITORY_STRUCTURE.md` | Amend two-binary constraint to two active default processes and optional third for mixed installations. Explicitly approve eBPF. |
| `docs/CTF_SANDBOX_WORKLOG.md` | Reproduce and verify existing telemetry-loss regression before adding another producer. Its documented fixes were not verified in the dated worklog. |

Do not infer that existing functionality is currently passing merely because a historical milestone says so. Verify the baseline with the repository's own commands.

## 3. Runtime architecture

```text
                      Browser / Swagger
                              |
                      hydra-core (SQLite)
                         /            \\
             local gRPC /              \\ local gRPC
                       /                \\
            hydra-guard                  hydra-proxy (optional)
            observation, rules           existing relay/TLS
            capture, history             buffered enforcement
            diagnostic mirror            existing capabilities
                  |
        TC ingress / egress + selective inline gate
                  |
            Existing game service ports
```

- Default Guard deployment: `hydra-core` + `hydra-guard`. Proxy-only installation: `hydra-core` + `hydra-proxy`. Mixed deployment: all three, with explicit non-overlapping ownership of enforcement per service.
- Kernel programs are not separate permanent userspace processes. Checker children are bounded and transient or pooled only while needed. No one worker per connection by default.
- Guard owns its managed attachments, packet metadata, local decisions, bounded capture history, and local telemetry queue.
- Core owns desired configuration, revision tracking, audit, UI, aggregation and authenticated reads. It cannot issue arbitrary kernel programs, commands or raw network injections through public endpoints.
- Proxy and Guard do not depend on each other as Cargo packages. Shared logic lives in reusable crates; neither imports Core.
- An optional backend being unavailable must not mark unrelated services as failed or stall the whole control plane.

## 4. Backend modes and guarantees

Keep `backend_kind` separate from `inspection_mode`. Mirror configuration is a separate resource.

| Mode | Guarantee | Explicit limitation |
|---|---|---|
| Guard OBSERVE | No intentional packet enforcement; capture and diagnostic findings | Bounded observation may be incomplete |
| Guard SHADOW | Report hypothetical verdicts, no intentional block | Does not demonstrate inline prevention |
| Guard FAST | Synchronous enforcement of supported packet/network predicates and already-published verdicts | No complete arbitrary TCP-stream regex or Python guarantee; asynchronous findings affect future traffic only |
| Guard STRICT_RESPONSE | Suppress response data until an applicable inbound decision exists, within documented framing/coverage/failure constraints | Does not undo application side effects; not universal for opaque/stateful protocols |
| Proxy | Existing buffered request/response behavior where supported by current transport/framing | Terminates connections; requires existing proxy configuration |

Do not present `STRICT_RESPONSE` as a working mode until the implementation passes the first-response, persistent-session and fault tests in §12. Until then advertise it as unavailable. Where strict request prevention is needed, retain the existing buffered Proxy capability rather than silently weakening it.

### 4.1 Service configuration (proposed domain contract)

Represent as a discriminated backend-specific configuration with a stable service UUID and common metadata. Existing proxy records must continue to deserialize. Guard records must not require meaningless listener/upstream addresses.

```yaml
# Illustrative desired state; exact API names follow current conventions.
id: demo-owned-service
transport: tcp
enabled: true
backend:
  kind: guard
  interfaces: [lab0]
  local_addresses: [192.0.2.10]
  service_ports: [8080]
  inspection_mode: shadow
  on_unavailable: allow
retain_history: true
```

Validate interface availability, ownership, supported topology, transport, configuration limits and backend capabilities. Do not attach wildcard interception outside explicitly configured service scope. Preserve the existing proxy representation at the wire/API boundary during migration. Reject incompatible settings with a structured error; do not silently downgrade requested enforcement.

### 4.2 Service identity and deployment topology

Capture identity must distinguish address family, transport, endpoints, direction, attachment/network namespace and flow generation. Do not use a source port or a per-CPU u32 counter alone as globally unique connection identity. Handle tuple reuse and expired state explicitly. Keep source identity and epoch on all retained references.

First supported topology: locally hosted TCP/UDP services on a configured interface, validated in an isolated veth/network-namespace test. Docker/bridge/DNAT, multiple NICs, loopback and IPv6 must have explicit support status and topology-specific tests before advertising support. Avoid duplicate observation on several interfaces. Do not modify unrelated qdiscs, firewall tables, routing rules or other applications' BPF attachments.

## 5. Guard data plane

### 5.1 Kernel plane

Use Aya-first and keep a small verified kernel surface. No Python, WASM, general regex interpreter, filesystem operations, or application protocol parser in eBPF. Kernel tasks: service scope selection, cheap bounded classification, capture metadata, bounded counters and application of supported decisions. Runtime rule updates must not require rebuilding the binary/BPF object.

Keep observation-only metadata separately from enforcement-critical state. Eviction or unavailable state is explicitly unknown; never treat missing state as a successful inspection. Bound kernel memory and report map pressure, failed updates, capture loss and unsupported packet shapes. Kernel event ABI must be versioned and tested separately from protobuf.

A Guard decision that reaches a kernel hook is enforceable only on packets processed after that decision. An asynchronous RingBuf consumer cannot establish a guarantee for earlier packets. This is a semantic contract, not merely a performance issue.

### 5.2 Userspace capture and inspection

Normalize observed data into one internal traffic record shape shared with existing history/inspection code. Preserve direction and original byte semantics. TCP observations require ordered stream reconstruction or an explicit incomplete marker; UDP maintains datagram boundaries. Handle retransmissions, gaps, reordering, truncation, session expiry and capture beginning mid-flow as distinct conditions.

Raw samples used for history are not automatically sufficient evidence for enforcement. Partial data must not produce a definitive negative regex result for bytes never inspected. Track capture coverage (`complete_for_scope`, `partial`, `gap`, `opaque`, `unknown`) independently from enforcement outcome. Avoid unbounded reassembly, expensive scanning of old data on every new segment, or unlimited decoding of untrusted data.

Reuse existing regex compilation and rule AST. Keep compiled snapshots immutable and replace only after validation. Run Python via the existing isolated checker contract where compatible. A checker timeout, invalid return, worker crash or unavailable worker must become an explicit error verdict under the configured policy. Do not execute user scripts in the kernel or Guard's privileged process.

### 5.3 Strict response suppression: contract before implementation

This is the central acceptance gate, not a name for ordinary asynchronous flow blocking.

- Establish the precise input scope that is checked and the response scope that is held. A verdict must be associated with that scope and configuration revision, not merely a permanent allow bit for an entire keep-alive connection.
- The selected inline gate must prevent response bytes in scope from leaving before the relevant check completes; the ordinary capture path alone cannot provide this property. Selective NFQUEUE is a candidate, not an already proven implementation. Validate real hook ordering on the actual topology.
- An authorized release requires a complete inspection for the declared scope, a valid matching decision, and no unresolved data loss. Timeouts, uncertain scope, restarts, capacity exhaustion and worker errors require an explicit policy outcome.
- Define the handling of TCP control traffic, multiple outstanding requests, server-first protocols, retransmissions and existing flows when a policy changes. Do not equate packet boundaries with TCP application-message boundaries.
- For arbitrary unframed TCP, there is no general way to know that all future input belonging to a request has arrived. Do not claim universal strict behavior. Unsupported framing must remain unavailable for strict mode or explicitly use a documented weaker mode.
- A blocked response cannot reverse writes, crashes, or other server-side effects caused by a delivered request.
- The entire original connection, rather than a guessed application message, is the safe scope of a conservative block when message boundaries are unavailable. Do not implement arbitrary stream rewriting in Guard.

Implement a lab-only prototype and write down its measured guarantee and known gaps before enabling strict operation in the normal UI. Use the existing Proxy for supported buffered semantics if the prototype cannot meet its stated invariant.

## 6. Filter engine and operator workflow

Maintain one canonical rule model. A rule has stable id, service scope, direction, expression or checker reference, action, priority, mode, enabled flag, revision, authorship, timestamps and counters. Preserve old records and existing ordering semantics. Core sets author from authenticated identity; never accept it from the request body.

Introduce capability validation for a service/backend/action tuple, rather than treating a new backend string as sufficient. Example capability matrix:

| Capability | FAST | STRICT_RESPONSE (after validation) | Proxy |
|---|---|---|---|
| Network metadata predicates | yes | yes | existing |
| Packet-local literal check | supported subset | yes | existing byte rules |
| Arbitrary regex over captured stream | observation only until decision | only for supported scope | existing bounded semantics |
| Python checker | asynchronous observation only | only for supported scope | existing |
| Synthetic HTTP status response | no | no | existing supported HTTP mode |
| Diagnostic tag / alert | yes | yes | yes |

Do not make kernel and userspace rules independent priority systems. Validate mixed rule behavior; unsupported combinations are rejected rather than silently reordered. No duplicate hit counts when the same finding is reported by two stages. Separate match counts, enforcement counts, bytes/packets discarded, and failures.

Filters UI remains the existing list with regex/script quick-create, advanced conditions, creator/editor, creation date, ON/OFF, revision status, hits and shadow preview. Add capability/guarantee badge and explicit pending/error/degraded state. Preview against incomplete data is labeled incomplete. Applied state changes only after the backend confirms the relevant revision.

## 7. Mirroring — standalone diagnostic subsystem

### 7.1 Definition

Mirroring copies selected traffic from team-owned services to an approved diagnostic destination. It is not the existing forwarding feature, not a response selection mechanism, and not a requirement for filtering. It defaults to disabled and does not change the original byte path or answer.

Supported first-release destinations: a bounded local traffic archive or a team-owned diagnostic collector on an explicit allowlist. For a live staging-service destination, require an explicit lab mode and known compatible application/session semantics; a capture of arbitrary TCP packets is not a replayable TCP connection. Do not provide fan-out to arbitrary or opposing hosts. Do not automatically replay production requests or submit any observed secrets. Use sanitized synthetic test fixtures to verify functionality.

### 7.2 Configuration and UI

New first-class `MirrorPolicy`: id, name, enabled, source service ids, directions, selection criteria, destination id, capture level, bounded queue quota, retention, timeouts, redaction policy, desired/applied revision, created_by/at, updated_by/at.

Destinations are independently managed and validated: kind, approved collector identity, endpoint or managed local archive id, credentials reference (never log credentials), enabled, owner. Reject arbitrary paths and non-allowlisted endpoints. Require destination authentication where applicable. Limit sensitive content, mask flags and credentials by default; raw capture access remains audited.

Add a `Mirroring` page with list, create/edit, ON/OFF, status, creator/date, queue size, forwarded records/bytes, filtered records, errors, dropped records and last error. Enable/disable does not affect service or filter state.

### 7.3 Runtime semantics

Consume bounded copies from existing Proxy history/capture or Guard capture. Normalize events once. No direct Core dependency on packet rate. Independently bounded mirror queue and worker, with no backpressure into service processing. Failure of destination, queue overflow or shutdown drops/marks only mirror records and increments metrics. Incomplete samples remain incomplete, never reconstruct missing data by guessing. Deduplicate observations of the same capture. Protect against recursive self-capture. Mirror response or acknowledgement is never used as the original service response.

Acceptance: local echo service produces identical client-visible response with mirror off/on; collector receives the expected diagnostic copy; collector unavailable, slow or full does not break service; turning mirror off stops new copies without restarting the data plane. Repeat for TCP and UDP, including binary data and empty UDP datagrams.

## 8. Internal and public API contracts

### 8.1 gRPC

Existing Proxy API is a compatibility boundary. Do not rename or renumber fields or create an incompatible clone of common event messages. Use `contracts/hydra/guard/v1/guard.proto` only for genuinely new Guard control operations and import/reuse compatible common wire types. If extracting a common schema would break descriptors or clients, retain existing package paths and add domain conversions instead. Generated Rust stays in Cargo `OUT_DIR`.

Proposed operations (names may align with checked-out implementation):

| API | Operations / behavior |
|---|---|
| Guard control | status/capabilities, apply validated config snapshot, desired/applied revision and structured failures |
| Guard telemetry | bounded parsed-event batches, critical-event replay and ACK after durable commit |
| Guard diagnostics | bounded read of retained sample/history, preview against stored observations |
| Mirror control | apply mirror snapshot and read applied status/counters; reuse shared config revision semantics |

Every event/reference includes backend instance identity, source epoch, sequence and service/flow identity where applicable. Separate capture completeness from verdict and enforcement status. Existing capture ACK/replay discipline must survive multiple backend instances and reconnects. Core must not ACK before the corresponding durable SQLite commit. Never stream raw packets by default; bounded explicit sample reads are authorized and audited.

Core connects to local protected Unix sockets; peer credentials and permissions authenticate the process. Actor fields are attribution, not credentials. The frontend never sees internal gRPC sockets. No public raw packet transmission or arbitrary command endpoint.

### 8.2 REST/OpenAPI

Keep existing endpoints compatible. Extend service schemas with backend-specific fields and status. Expose backend capability and applied revision information. Extend existing filters and Streams responses additively. Add authenticated MirrorPolicy and MirrorDestination CRUD, state toggles, and bounded stats/history queries under the existing API versioning convention. Reuse existing error model, optimistic revision conflict handling, pagination and WebSocket workspace behavior.

No new auth system or roles. All mutations and sensitive reads are audited. Do not return private key material, collector credentials, raw flags or host paths in default responses.

Regenerate `contracts/openapi.yaml` from real handlers and frontend types with existing scripts. Contract drift fails CI. Add explicit compatibility tests for old service/filter clients and older Proxy deployments.

## 9. Storage and configuration consistency

Core SQLite remains canonical. Add numbered migrations using the repository's existing migration conventions. Proposed additions: backend-specific service config, backend instance/applied-revision state, source identity for traffic and critical receipts, mirror destination/policy metadata and audit. Prefer extending existing counters/receipt tables rather than a per-packet verdict table. Existing rows backfill as proxy-backed without data loss. All migration tests include an existing database fixture and a fresh install.

Guard keeps only bounded local state and last-known-good configuration. Persist an accepted configuration atomically with schema/version checks. Core stores desired and applied states separately. Validate a complete snapshot before replacing current state. On failure retain previous working state and publish a structured reason; do not claim globally atomic updates across multiple processes unless implemented and tested. Reconciliation on restart is idempotent and revision-aware.

Keep raw history on the data-plane side under quotas. SQLite indexes parsed events, summaries and references; not every packet. Stable sample identifiers include backend/epoch so expired samples never resolve to unrelated bytes. Preserve existing Streams functionality (search, pagination, favorites, retained history, WebSocket reauth). Incomplete observations are visible.

## 10. Repository layout (mandatory dependency boundaries)

The following is a target blueprint, not a request to create empty modules. Preserve existing names where they already serve the responsibility. Introduce a crate only when it has a concrete independent consumer or necessary isolation boundary.

```text
ad-hydra/
├── apps/
│   ├── hydra-core/src/
│   │   ├── modules/
│   │   │   ├── services/             # Extend backend-specific service config
│   │   │   ├── filters/              # Extend capability/revision handling
│   │   │   ├── traffic/              # Source-aware indexing and queries
│   │   │   ├── mirroring/            # New: policy/destination API + business logic
│   │   │   └── audit/                # Reuse existing attribution
│   │   └── infrastructure/
│   │       ├── proxy_client/         # Preserve existing adapter
│   │       └── backends/             # Backend registry and Guard adapter
│   ├── hydra-proxy/                  # Existing transport; no dependency on Guard
│   └── hydra-guard/
│       ├── Cargo.toml
│       ├── src/
│       │   ├── main.rs               # CLI/logging/bootstrap only
│       │   ├── lib.rs                # Testable public composition
│       │   ├── app.rs                # Lifecycle and dependency wiring
│       │   ├── config/               # Load/validate/last-known-good
│       │   ├── capture/              # Normalize kernel records
│       │   ├── flows/                # Identity, coverage, lifecycle
│       │   ├── enforcement/          # Backend policy and lifecycle
│       │   ├── inspection/           # Wire shared regex/checkers
│       │   ├── telemetry/            # Bounded batches, loss and ACKs
│       │   ├── grpc/                 # Local API handlers
│       │   ├── state/                # Applied revision, snapshots, shutdown
│       │   └── security/             # Privilege and socket boundary
│       └── tests/
├── ebpf/hydra-ebpf/                  # Isolated kernel build, no app dependencies
│   └── src/                          # Attachments, bounded classification, ABI
├── crates/
│   ├── hydra-domain/                 # Pure types and policy semantics
│   ├── hydra-wire/                   # Protobuf generation and conversions
│   ├── hydra-filter-engine/          # Extend existing canonical engine
│   ├── hydra-protocol-sdk/           # Keep
│   ├── hydra-protocol-runtime/       # Keep existing decoders
│   ├── hydra-rewrite/                # Keep proxy feature
│   ├── hydra-compression/            # Keep
│   ├── hydra-ebpf-common/            # Kernel/userspace ABI, no_std-compatible
│   ├── hydra-enforcement/            # Backend capabilities/interfaces if shared
│   ├── hydra-request-checkers/       # Extract actual shared checker code
│   ├── hydra-capture/                # Normalized capture and completeness
│   ├── hydra-stream/                 # Bounded reconstruction, if reusable
│   ├── hydra-history/                # Extract existing history when shared
│   └── hydra-mirror/                 # Independent mirror policy and bounded sink
├── contracts/
│   ├── openapi.yaml
│   └── hydra/{proxy,guard}/v1/        # Preserve proxy.proto; add guard.proto
├── frontend/src/features/
│   ├── services/                    # Backend selector and capabilities
│   ├── filters/                     # Guarantee/status/author/toggle
│   ├── traffic/                     # Multiple sources and completeness
│   └── mirroring/                   # Independent page
├── migrations/                       # Core-only, numbered and tested
├── deploy/                           # Existing layout + optional Guard service
├── config/                           # Example configs, no secrets
├── tests/
│   ├── e2e/                          # Existing and cross-backend regression
│   ├── network/                      # Isolated topology, packet integrity
│   ├── resilience/                   # Kill, timeout, rollback, resource pressure
│   └── performance/                  # Reproducible measurements
├── scripts/                          # Build/install/check-contracts integration
└── docs/                             # Deployment, guarantees, limits and runbooks
```

Inside each substantial Core feature follow actual existing feature conventions: HTTP DTO/handler, application service, repository interface/implementation and tests are separate responsibilities. No SQL in transport handlers, no kernel logic in frontend/HTTP, no gRPC calls in domain models.

Dependency direction: `apps -> shared libraries -> domain`; wire conversion at boundaries. Kernel code depends only on its ABI and kernel-compatible dependencies. No app-to-app dependencies, no Core/SQLite dependency in Guard or Proxy, no Tokio/HTTP/DB dependencies in kernel ABI. Keep `main.rs` thin and no giant catch-all `utils.rs`. Update the architecture checker for new allowed dependencies. Preserve `unsafe_code = forbid` for existing ordinary Rust crates; any unavoidable low-level boundary requires a narrow documented exception and review, not a workspace-wide weakening.

## 11. Reliability, privileges and resource budgets

- Explicit policies for unavailable backend, timeout, capture loss, map/queue pressure and checker error. Default observation is non-disruptive; for enforcement the operator must see the selected fail-open/fail-closed behavior and its consequence. A strict guarantee is conditional on that policy.
- Preserve last working revision after rejected updates. No packet path calls Core. No unbounded channel, per-flow allocation, log volume, task count or sample disk growth.
- Crash/stop recovery: a managed attachment lifecycle with an independently verifiable cleanup/expiry strategy. Normal shutdown alone is insufficient for SIGKILL. Verify no orphaned enforcement or permanent traffic blackhole after failure. Clean up only Hydra-owned resources; do not flush global firewall rules.
- Separate queue budgets for enforcement, observation, history, critical telemetry and mirroring. Under overload discard optional diagnostics first; never silently convert an enforced rule into a weaker rule. Report degraded state.
- Do not give Core/UI permanent kernel capabilities. Guard installation and kernel attachment are narrowly privileged; checker and collector subprocesses cannot access BPF state, privileged sockets, auth keys or Core DB.
- Keep existing deployment compatible with proxy-only binaries. Guard is an optional release component with kernel capability probe and clear error; ordinary builds/tests do not require root, BPF toolchain or an attached interface.
- Initial *measurement targets*, not proven consumption: Core <=160 MiB RSS, Guard <=160 MiB RSS in representative light operation, checker pool <=128 MiB aggregate where feasible. Include kernel maps, socket buffers, page cache, capture and mirror in whole-machine accounting. Suggested initial capture and mirror queue budgets: 8 MiB each, configurable; no hardcoded promise. Measure and revise against real workload, never create an OOM risk just to meet a nominal RSS target.
- Default no busy-spin; bounded batching and timers; use profiling before adding Vectorscan, new dependencies or extra workers. Preserve existing resource budgets unless a measured reason justifies changing them.

## 12. Tests and acceptance gates

Use only isolated, authorized test services with synthetic secrets and traffic. Every phase includes regression of existing Proxy/Core behavior. Assertions concern actual client-visible bytes and service side effects, not merely emitted verdict events.

| Area | Acceptance |
|---|---|
| Install / compatibility | Old DB and config migrate; Proxy-only deployment still works; Guard mode leaves original service listeners unchanged. |
| Observe/shadow | TCP/UDP original responses remain byte-identical; no deliberate block; loss counters increase when capture is artificially saturated. |
| Identity | Concurrent flows, direction reversal, tuple reuse, restarts, multiple attached interfaces do not cross-attribute decisions or history. |
| TCP observation | Fragmented and reordered input, retransmissions, incomplete capture and mid-flow start produce correct data or an explicit incomplete status. |
| FAST | Supported synchronous rule tested on actual packet path; unsupported regex/Python semantics cannot be advertised as synchronous. |
| Strict prototype | Fast local responder, split input, persistent connection, multiple outstanding requests, incomplete scope and response-first cases. Any claim of strict suppression is verified by external client receipt and packet observation, including already buffered data. Unsupported cases rejected or clearly documented. |
| Fault policies | Core killed, Guard killed, worker killed/hung, socket disconnected, capture queue full, stale state, disk full and invalid revision. Check real service availability and declared fail behavior. |
| Mirror | Off/on, binary TCP/UDP, slow/unavailable collector, full queue, disable while active, recursion prevention; original bytes unchanged. |
| UI/API | Author/date, ON/OFF, pending/applied/error, revisions, equal user privileges, authentication, audit and expired sample references. |
| Contract | Existing protobuf descriptors and API consumers compatible; generated artifacts validated. |
| Security | No access outside approved service/collector scope, no secret leakage in default telemetry, no privilege escalation through checker/upload/API. |

### Performance test protocol

Run baseline without Guard, observe, shadow, FAST, supported strict prototype and mirror independently and in a mixed representative workload. Restrict host or VM to 2 vCPU / 2 GiB. Keep traffic generator separate when possible and record CPU, kernel, NIC/offload, workload, connection count, payload distribution and test duration. Measure throughput, p50/p95/p99 latency, whole-machine memory including kernel, per-process CPU/RSS, packet/capture/mirror loss, queue high-water marks and recovery duration. Repeat runs and record raw results. Target <=5% capture-only throughput regression as a provisional goal from the supplied plan, not a universal requirement already met. Establish an acceptable latency and availability baseline before enabling enforcement by default.

Use existing `scripts/check-contracts.sh`, frontend generation checks, workspace tests, format/clippy and e2e scripts from actual checkout. Add a privileged isolated network CI job separately from ordinary CI; if unavailable, report it as NOT RUN, not PASS.

## 13. Implementation milestones (ordered, each independently testable)

1. **Baseline + ADR:** verify repository state, existing regression and CI. Update `SPEC.md`, `AGENTS.md`, `REPOSITORY_STRUCTURE.md`, `DECISIONS.md` and delivery plan. Record unsupported cases and mirror boundary. Do not start with a mass rewrite.
2. **Backend abstraction:** introduce service backend model, capability validation, Core backend registry, additive contracts, migrations, tests. Existing Proxy behavior unchanged. No BPF requirement for this milestone.
3. **Guard capture-only:** build/load minimal observation backend for isolated local-service topology; integrate Guard status, bounded normalized events, source-aware Streams and loss reporting. Guard disabled by default on existing install.
4. **Shared inspection + shadow:** reuse existing regex/filters and checker implementation without altering Proxy semantics. Test capture completeness and resource bounds; expose hypothetical results with correct labels. Do not implement new custom decoder feature.
5. **FAST enforcement:** only supported kernel decisions, validated configuration revisions, documented fallback and attachment cleanup. Real fault tests before enablement. Keep enforcement ownership unambiguous in mixed installations.
6. **Independent mirroring:** integrate shared capture sources, MirrorPolicy CRUD, bounded archive/approved collector, UI toggles, stats, audit and failure isolation tests. This is required in the release and does not depend on successful strict prototyping.
7. **Strict response feasibility and bounded lab prototype:** document exact supported scopes and failure semantics; prove response release invariant in isolated tests. Advertise strict only for scopes that pass; otherwise leave unsupported and preserve the existing buffered Proxy option. No production enablement based on speculative correctness.
8. **Packaging / rollout:** build artifacts, optional Guard installation, topology documentation, config backup and rollback, compatibility tests, load measurements, operator runbook. All phases retain a working build.

## 14. Definition of done and agent reporting

A complete release includes functional Guard observe/shadow and supported FAST behavior, service backend selection, preserved Proxy, independent diagnostic mirror, real API/UI, compatibility migrations, resource accounting and fault-test evidence. STRICT_RESPONSE is a separate mandatory feasibility/verification gate: report the exact tested scope and do not claim completion for unsupported protocols. A failure to prove the invariant is a recorded blocker, not justification for a misleading UI status.

At each milestone report: baseline/commit, changed files, implemented behavior, test commands and results, skipped checks and reasons, measured resource usage, limitations, and ADRs. Update documentation alongside code. Do not overwrite unrelated working changes, invent performance numbers, or publish/deploy to live services without explicit authorization.

## 15. Source references and review limits

Public repository files inspected on 2026-12-01:
- https://github.com/nrf24l01/ad-hydra
- https://github.com/nrf24l01/ad-hydra/blob/main/AGENTS.md
- https://github.com/nrf24l01/ad-hydra/blob/main/Cargo.toml
- https://github.com/nrf24l01/ad-hydra/blob/main/REPOSITORY_STRUCTURE.md
- https://github.com/nrf24l01/ad-hydra/blob/main/crates/hydra-domain/src/lib.rs
- https://github.com/nrf24l01/ad-hydra/blob/main/crates/hydra-domain/src/forwarding.rs
- https://github.com/nrf24l01/ad-hydra/blob/main/crates/hydra-filter-engine/src/lib.rs
- https://github.com/nrf24l01/ad-hydra/blob/main/contracts/hydra/proxy/v1/proxy.proto
- https://github.com/nrf24l01/ad-hydra/blob/main/docs/REQUEST_CHECKERS.md
- https://github.com/nrf24l01/ad-hydra/blob/main/docs/CTF_SANDBOX_WORKLOG.md
- https://github.com/nrf24l01/ad-hydra/blob/main/PROGRESS.md

Supplied design: `2026-11-30_hydra-ebpf-mirror-plan.md` (especially compatibility, phases and acceptance sections). This specification adopts its shared rules, staged enforcement and bounded mirror concepts, but makes Proxy optional, removes dependence on proxy-leg correlation for direct services, and limits mirroring to independent authorized diagnostic capture. It does not adopt target response routing or content-based transmission to opposing systems.

Technical references:
- https://docs.kernel.org/bpf/ringbuf.html — bounded asynchronous capture, loss when reservation fails.
- https://wiki.nftables.org/wiki-nftables/index.php/Netfilter_hooks — topology-dependent hook placement.
- https://netfilter.org/projects/nftables/manpage.html — queue semantics.

This is a proposed engineering specification, not a patch. The source review did not execute a build, benchmark or kernel test. Current branch contents may change. The coding agent must verify actual checkout and implementation feasibility before making claims.
