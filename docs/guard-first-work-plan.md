# Guard-first implementation — current delivery priority

## Authority and scope

The user's latest direction is: Proxy is deprecated for this delivery; focus on
eBPF and diagnostic mirroring. This supersedes the earlier sequencing decision
that blocked Guard implementation on Proxy visibility/performance acceptance.
The historical failures remain recorded; their thresholds are not weakened.
Existing Proxy code and user work are preserved, not deleted or rewritten.

Product truth remains `SPEC.md`, the explicit amendment in
`docs/HYDRA_MULTI_BACKEND_SPEC.md`, ADR-041, and `REPOSITORY_STRUCTURE.md`.
`docs/multi-backend-guard-capture-design.md` supplies the already-developed
capture design; its old delivery-status and Proxy-gate blockers are historical.

## First runnable delivery

Core + Guard, with no Proxy process: explicitly scoped TCX observation,
bounded durable capture, source/completeness-aware traffic visibility, and
independently bounded diagnostic mirroring. Ship working paths, not placeholder
endpoints. Mirroring defaults off. STRICT_RESPONSE remains unavailable.
SHADOW/FAST are advertised only if their actual implementation and gates pass.

## Parallel ownership

| Owner | Exclusive implementation area |
|---|---|
| Kernel | `crates/hydra-ebpf-common/`, `ebpf/hydra-ebpf/`, `scripts/build-ebpf.sh`, ABI/kernel tests and kernel build notes |
| Guard | `apps/hydra-guard/` except `src/capture/mirroring/`; Guard config/example, lifecycle, loader, normalization, flows, telemetry/gRPC, state/security |
| Integration | root Cargo files, `hydra-wire`, `hydra-domain` except `src/mirroring.rs`, shared `hydra-capture` extraction, Core/backend/mirror API, migrations, contract checks/OpenAPI |
| Mirror | `crates/hydra-domain/src/mirroring.rs`, `apps/hydra-guard/src/capture/mirroring/`, focused pure mirror tests and sink format notes |
| Interface | frontend Mirroring page and existing service/backend controls, HTTP client/type integration after real API contracts exist |

Integration is the sole root-workspace Cargo/lockfile/codegen owner. Other
workers do not run root Cargo builds against changing peer files. The kernel
workspace is isolated and may build its own object; it never invokes hydra-wire.
New crates are created with their real implementation, not as empty placeholders.
Workers do not commit independently; functional commits follow integrated review.

## Shared seams and constraints

- Kernel: use the existing design's ABI v1, 128-byte preview, 208-byte event,
  primitive map arrays and safe userspace decode. Preserve explicit truncation;
  no claim that a preview is a full stream. Publish the exact ABI exports early.
- Guard: use that ABI, never import Proxy/Core. Two TCX links are fd-owned and
  unpinned; no qdisc/firewall/routing changes or netlink fallback.
- Durable capture: extract the existing bounded spool into `hydra-capture`;
  preserve tests, replay, epoch/loss proof, and commit-before-ACK. Core alone owns
  SQLite. Only legacy import rewiring, not new Proxy optimization, is in scope.
- Contracts: Guard protobuf imports compatible canonical Proxy wire types.
  Add coverage compatibly; preserve existing field numbers. Use the same
  hydra-wire staged generator and repository-relative generated directory.
- Mirror domain types are plain shared types, not transport/DB code. Core owns
  policy, destination validation, revisions, actors and audit. Guard owns queues,
  workers, collector connections and archive bytes. Core is not a packet relay.
- Mirror runtime exposes a nonblocking enqueue of a normalized observation,
  revisioned policy replacement, bounded stats, and bounded shutdown.
  Integration/Guard adapt to this API; no duplicate mirror engine.
- Approved collectors only; managed archive IDs, not user paths. Reject recursive
  destinations and unsupported session replay. No original-response substitution.
  Default to metadata-only/redacted output; raw content requires explicit audited
  policy. Never export credentials/flags by default.
- Guard service scope, backend source identity, completeness and verdict are
  separate. Do not silently downgrade an unsupported topology or requested mode.
- Preserve workspace `unsafe_code = "forbid"`; only the isolated kernel crate
  has the narrow documented kernel-boundary exception. No ordinary-crate Pod impl.

## Implementation and verification

1. Publish ABI and wire/domain seams; register genuine new packages.
2. Implement kernel capture, Guard lifecycle/normalization, and mirror sinks in
   parallel; retain focused pure-unit RED/GREEN evidence.
3. Integrate Core+Guard configuration, source-aware durable traffic, mirror CRUD,
   toggles/status/audit, and the real frontend controls.
4. Integration owner runs workspace formatting, strict lint, affected unit tests,
   contract/OpenAPI checks and dependency-direction checks after peer files freeze.
5. Build the isolated eBPF object and deployable Core/Guard artifacts; review them.
6. On team1 only, use an isolated netns/veth and synthetic TCP/UDP services:
   original-port byte integrity, small/large/empty samples, explicit truncation,
   saturation loss, Core reconnect/replay/ACK, and SIGKILL TCX auto-detachment.
7. Test mirror off/on, binary/empty traffic, bounded archive and approved collector,
   slow/unavailable/full sink, disable while active, deduplication and recursion.
   The original service must remain unchanged and cannot await the mirror.
8. Commit functional phases and produce installation/rollback/operator instructions.

No local Hydra server, capture fixture, live attachment or e2e run. Local static
checks and non-network unit tests remain mandatory. Privileged checks are
**NOT RUN** until actually executed on the authorized team1 VM. Do not modify its
production units, interception, service ports, firewall, routing or unrelated BPF.

## Delivery honesty

The immediate target is real eBPF capture plus bounded mirroring demonstrated on
team1. No guaranteed completion date, strict guarantee, throughput, latency or
whole-machine resource claim is inferred from unit tests. Unsupported modes stay
unavailable. The complete specification remains the eventual acceptance scope.
