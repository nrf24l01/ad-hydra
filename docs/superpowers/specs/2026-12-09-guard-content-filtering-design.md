# Guard content filtering: shared policy engine and packet INLINE

Date: 2026-12-09  
Status: **implementation-ready design, awaiting design approval**  
Repository inspected: `942d7c640115d77b12adbfb47722e686338cc377`  
Approved direction: shared engine, not a Guard-specific filtering engine.

Subsequent operator-authorized VM probes:
[`guard-content-team-vm-evaluation.md`](../../guard-content-team-vm-evaluation.md).
All four matcher strategies were exercised on both rebooted VMs, but the
short throttled runs do not meet the production selection gates below.
The VMs now expose SSE4.2/POPCNT but no AVX2; package compatibility must target
that measured baseline. Team1 unprivileged sandbox launch fails under AppArmor;
Team2 lacks bubblewrap. These are explicit packaging/isolation blockers, not
permission to weaken the sandbox.

## 1. Intent, scope and non-claims

Deliver defensive request/response content filtering for services operated by the
deployment owner, within **2 vCPUs / 2 GiB for the entire deployment**. REGEX is
built in and needs no extension process. PYTHON and WASM are optional evaluators
of the same policy, never owners of packet verdicts. Core alone owns SQLite.
Core + Guard remain the two permanent processes; bounded child workers are
allowed only while their configured work needs them.

Keep eBPF observation, capture reconstruction, spool/ACK, history, mirroring and
their loss semantics independent of enforcement. Neither NFQUEUE payloads nor
extension results replace the eBPF capture stream. Preserve existing metadata
rules, expression ordering, attribution and backwards-compatible clients.

This design adds **INLINE: inspect a queued packet's transport payload before
releasing that packet**. It does not provide complete-request rejection,
complete-response rejection, TCP message framing, TLS decryption, packet
rewriting or synthetic responses. Previously released bytes cannot be recalled.
STRICT_RESPONSE stays unavailable until its existing separate feasibility and
external-receipt gates pass. Proxy is not a fallback or deployment dependency.

NFQUEUE, regex backend and WASM runtime are not collectively preselected:
NFQUEUE is the first Linux enforcement candidate; native matcher and WASM
runtime selection use the experiments and deterministic decision rules below.
No benchmark numbers or packet-path correctness claims are invented here.

### Requirements trace

| Requirement | Design / verification |
|---|---|
| One shared engine; REGEX first | §§3–5; G1–G3 |
| Independent mode/type/scope/direction | §4; G1, G4 |
| Standard Linux INLINE | §§6, 12; G4, G11 |
| Preserve FAST/network rules | §§4.5, 6.1; G1, G4 |
| Binary safety and incomplete inspection | §§4.2–4.4, 5; G1–G4 |
| Vectorscan vs Rust; wasmi vs Wasmtime | §§5, 8.4; G2, G6 |
| Safe optional persistent extensions | §8; G5–G7 |
| Lifecycle, audit, compatibility | §§7, 9, 13; G8–G9 |
| UI and health | §§9–10; G10 |
| 2-vCPU/2-GiB measurement matrix | §§11–12; G12 |
| Capture/M3 regression preservation | §§3, 6.6, 12; G0, G13 |

## 2. Architectural decisions and alternatives

These are design decisions, not statements that implementations already exist.
On approval, record them in the next available `DECISIONS.md` entry and an ADR;
do not reuse historical decision numbers or rewrite historical acceptance.

| Decision | Choice and justification | Alternatives / cost |
|---|---|---|
| D1: evaluator ownership | Extend `hydra-filter-engine`; all matching, AST truth, priority, terminal actions and extension-result reduction live there. | Separate Guard engine rejected by user; duplicating semantics would make preview and enforcement disagree. |
| D2: INLINE mechanism | Evaluate NFQUEUE with owned nftables rules for local INPUT/OUTPUT service scope. No new daemon or service forwarding. Standard Linux artifact must include the working backend. | TC asynchronous capture cannot hold a packet; rebuilding Proxy violates scope. AF_XDP/transparent relay would add routing and stream-ownership changes without evidence. |
| D3: packet vs message | Initial INLINE scope is one complete queued transport payload only. Stream/message scopes are validated separately; no guessed chunk-to-message equivalence. | General TCP message gating is a different feasibility project and remains STRICT_RESPONSE-gated. |
| D4: regex selection | Compare Rust byte Regex, RegexSet, direct regex-automata and Vectorscan. Choose using §5; keep common policy semantics above adapters. | Selecting SIMD or Rust by reputation would bypass required measurements. |
| D5: WASM selection | Compare wasmi and Wasmtime in the same restricted child/ABI. Keep decoder ABI v1 unchanged. | Using existing wasmi automatically, or inheriting legacy Wasmtime CLI, skips compatibility/resource evaluation. |
| D6: extensions | Extract transport-independent subprocess lifecycle/isolation into `hydra-request-checkers`, as permitted by the repository blueprint. No new permanent worker service. | Importing Proxy/Core from Guard is forbidden. Farm's network-enabled/host-mode launcher is not a suitable default for filters. |
| D7: failure on death | Standard initial INLINE supports backend-unavailable **allow** with an honest in-flight-loss warning. Reject backend-unavailable **deny** until explicitly reconciled with no-orphan-enforcement constraints. Inspection-error deny while Guard is alive is supported. | Persistent drop rules after process death conflict with standing cleanup requirements. This design does not silently amend those requirements. |
| D8: schema evolution | Add shared domain inspection data; use Guard-specific RPC envelopes importing existing common wire types. Append INLINE to the common mode enum without changing old values. | A second full rule/service schema would duplicate contracts. Mapping INLINE to OBSERVE on the wire would silently weaken intent. |

D8 is an explicit **additive contract amendment**, not permission to change
Proxy behavior. Existing messages, RPCs, packages, field numbers and enum values
remain intact. Tests must prove the old descriptor is a compatible subset;
the generated common enum will gain one member, so generated bytes are not
claimed identical. Code generation remains `hydra-wire`'s current staging/rename
build into `target/generated/hydra-wire`; no codegen rewrite or handwritten output.

## 3. Repository integration and ownership

```mermaid
flowchart LR
  UI[Vue console] -->|HTTP OpenAPI| C[Core: policy, SQLite, audit]
  C -->|protected UDS: versioned config| G[Guard configuration coordinator]
  EB[Existing TCX eBPF capture] --> CP[Existing bounded capture / history / spool]
  CP -->|bounded observation tap; never awaited| SI[Inspection adapter]
  CP -->|existing telemetry / ACK| C
  NF[Owned INPUT / OUTPUT NFQUEUE] --> II[INLINE packet adapter]
  II --> E[hydra-filter-engine]
  SI --> E
  E -->|evaluation continuation| W[Bounded isolated Python or WASM child]
  W -->|policy result only| E
  E --> V[Guard enforcement adapter]
  V -->|accept or drop same queued packet| NF
  G -->|immutable generation| E
```

Protocol decoding is a source of context, not a matcher or enforcement backend.
`hydra-protocol-sdk` / `hydra-protocol-runtime` retain that boundary.

| Existing integration point | Concrete extension |
|---|---|
| `crates/hydra-domain/src/rules.rs` | Add versioned inspection specification, filter type, typed outcomes and new packet-drop action; preserve legacy defaults. Put substantive new types in `inspection.rs`, reexport from `lib.rs`. |
| `crates/hydra-domain/src/backend.rs` | Add `Inline`; refine capabilities by scope/type/action. Distinguish theoretical support from installed build/runtime availability. |
| `crates/hydra-filter-engine/src/expression.rs` | Expose three-valued evaluation plus reasons; compile byte regex as well as existing string regex. No lossy UTF-8 conversion. |
| Engine `lib.rs`, `budget.rs`, `capability.rs` | Add configurable compile profiles, context-aware evaluation and bounded extension continuations. Keep priority/tie/TTL/terminal behavior. Add focused `inspection.rs`, `regex_backend/`, `limits.rs`; avoid growing `lib.rs` into an orchestration module. |
| `apps/hydra-guard/src/inspection/mod.rs` | Replace OBSERVE-only mode gate when implementations pass; add `context.rs`, `observed.rs`, `inline.rs`, `stats.rs`. These adapt inputs, not implement another engine. |
| Guard `enforcement/manager.rs` | Preserve capture attachment manager. Add sibling `inline/{backend,nfq,ruleset,lifecycle}.rs` and `coordinator.rs` for dependent configuration. |
| Guard `capture/supervisor.rs`, `telemetry/` | Add nonblocking observation tap with its own byte/record budget. Capture admission does not wait on inspection, workers or verdicts. |
| Guard `flows/key.rs`, `table.rs` | Reuse endpoint normalization and generation semantics; do not make capture's 256-entry flow table a prerequisite for packet-local INLINE. |
| Guard `config/`, `state/`, `app.rs`, `grpc/` | Validate local limits, persist bounded LKG generation, wire evaluator/enforcement/runtime health and new RPCs. Keep bootstrap thin. |
| `apps/hydra-proxy/src/request_checks/{mod.rs,worker.py}` | Source of reusable child ownership, cancellation, retry and isolation patterns. Extract reusable mechanics, not registry/settings ownership or transport behavior. Preserved Proxy adapter keeps its old boolean API. |
| `apps/hydra-core/src/infrastructure/sandbox/{layout,cgroup}.rs` | Reuse or extract minimal runtime-layout and bounded-process primitives after tests. Do not copy Farm endpoint networking, package download or host-mode execution. |
| New `crates/hydra-request-checkers/` | Actual shared subprocess supervisor, IPC codec, sandbox specification, worker health and optional WASM adapters; implement only needed modules. Depends on domain/SDK, never apps. |
| `crates/hydra-protocol-sdk/src/lib.rs` | Keep decoder ABI v1. Add separate `filter.rs` portable filter ABI types, reexporting shared portable result types where possible; no Tokio/DB/network dependencies. |
| `crates/hydra-protocol-runtime/src/{decoder,wasm}.rs` | Keep parsing unchanged; extract only proven runtime-building primitives if useful. Do not install a second copy of policy logic here. |
| `contracts/hydra/guard/v1/guard.proto`; `crates/hydra-wire/src/` | Add config apply, validation, artifact transfer and inspection status; centralized lossless conversions in `inspection.rs`. |
| Core `modules/services/repository.rs` | Existing `Control`, global revision, attribution and `control_state` remain mutation authority. Extract new filter repository work into `modules/filters/repository.rs`, operating in the same transaction. |
| Core `infrastructure/backends/`, `guard_client/reconcile.rs` | Route full policy to Guard and acknowledge exact sent generation/digest/membership. Keep mirror reconcile independent. |
| Core `modules/filters/{http,checker*_http}.rs`, `api/guard.rs` | Extend existing filter endpoints; new Guard extension endpoints must not call `ProxyControlClient`. Backend-aware preview replaces hardcoded Proxy diagnostics for Guard. |
| Frontend `features/filters/`, `features/services/`, `shared/guard.ts` | Evolve existing simple regex editor, capability options and revision UI; add small extension/health components. |
| `deploy/systemd/`, `config/guard.example.toml`, installer/CI | Standard Guard Linux profile includes INLINE, owned cleanup, runtime preflight and dependency packaging. Existing installer/CI are still Proxy-oriented and need explicit Guard delivery paths. |

Dependencies: domain → engine/wire/SDK → consumers; new request-checkers library
uses portable interfaces, not the other way round. Engine has no subprocess,
filesystem, gRPC or privileged socket dependency. Optional native matcher
dependencies stay behind its matcher adapter. `unsafe_code = "forbid"` remains
on all application/shared Rust code. Review transitive unsafe dependencies;
no new local FFI exception is implicitly authorized.

## 4. Policy model and filtering semantics

### 4.1 Independent axes and backwards-compatible rule evolution

Keep existing `Rule` fields and `Expression` AST. Add:

```rust
// Proposed domain shape; names are the implementation contract.
enum FilterType { Regex, Python, Wasm } // serde snake_case; default Regex
enum InspectionScope {
    PacketPayload, Datagram, StreamWindow, ProtocolMessage, LegacyFields,
}
enum InspectionDirection { Both, ClientToServer, ServerToClient }
enum InspectionTarget { RawBytes, DecodedFields }
enum InspectionFallback { Allow, Deny }
struct RegexOptions {
    dialect: RegexDialect,           // HydraBytesV1 or LegacyRustUnicode
    case_insensitive: bool,
    multiline: bool,
    dot_matches_newline: bool,
}
struct InspectionSpec {
    version: u16,                    // 1
    scope: InspectionScope,
    direction: InspectionDirection,
    target: InspectionTarget,
    on_incomplete: InspectionFallback,
    on_error: InspectionFallback,
    regex: Option<RegexOptions>,     // required for new REGEX; absent for extensions
    window_bytes: Option<u32>,       // only stream_window; nonzero, locally capped
    extension: Option<ExtensionRef>, // id + immutable version digest + ABI version
}
// New Rule members:
// filter_type: FilterType, #[serde(default, skip_serializing_if = "is_regex")]
// inspection: Option<InspectionSpec>, #[serde(default, skip_serializing_if = "Option::is_none")]
```

Absent inspection means **legacy fields semantics**, not packet scope inferred
from backend. A migrated rule is never silently reinterpreted as packet content.
An absent filter type means native REGEX evaluator, which also evaluates the
existing non-regex metadata predicates. No `ExtensionRef` is allowed for REGEX;
PYTHON/WASM require a compatible immutable reference.

Add defaulted optional `GuardBackend.inspection_errors` for service-level
pre-evaluation/admission failure disposition; it is required explicitly for new
INLINE services and ignored only when no inspection is configured. Its wire
representation is the service-policy map in §9, not a change to old Guard service
fields. New packet rules require `HydraBytesV1`; existing field rules retain
`LegacyRustUnicode` unless explicitly migrated.

REGEX's expression remains the existing AST; simple content creation produces
`raw.bytes` + `Comparison::Regex` + a **string pattern** with byte-oriented
matching selected by target/spec. Do not put regex pattern syntax in a byte
literal `FieldValue`. Existing string-field regex remains Unicode-compatible.
For extension rules the AST is the applicability selector: native metadata
predicates only in ABI v1; after a definitive true selector, invoke the extension
and apply the rule action on a definitive extension match.

Rule `Mode::{Shadow,Enforce}` remains independent of service mode. A top-level
direction narrows applicability; existing `Expression::Scoped` clauses still
work and are intersected, not stripped or correlated across directions.
Wrong direction/service/expired/disabled is `not_applicable`, not failed input.

### 4.2 Inspection context, outcomes and evaluator interface

Add a context alongside existing `EvaluationContext`:

```rust
struct InspectionContext<'a> {
    version: u16,
    unit: InspectionUnitId,        // source epoch + monotonic local ticket
    flow: Option<FlowIdentity>,    // namespace/interface + tuple + generation
    service_id: &'a str,
    direction: RuleDirection,
    scope: InspectionScope,
    target: InspectionTarget,
    payload: &'a [u8],
    fields: &'a BTreeMap<String, FieldValue>,
    coverage: InspectionCoverage, // relative to requested scope, not whole connection
    input_state: InputState,
    config_generation: u64,
    monotonic_deadline: Deadline,
}
enum MatchTruth { Match, NoMatch, Unknown }
enum InspectionReason {
    Incomplete, Gap, Truncated, MidFlow, Opaque, UnsupportedProtocol,
    ParseError, RuntimeUnavailable, ExtensionError, Timeout,
    ResourceExhausted, InvalidResult, StaleGeneration,
}
struct InspectionOutcome {
    truth: MatchTruth,
    complete_for_scope: bool,
    reasons: BoundedReasonSet,
}
```

`InputState` carries raw/decoded/known-encrypted/unknown interpretation, separate
from completeness. Packet-local raw inspection can be complete for the
**ciphertext packet**; it never claims plaintext was inspected. If a policy asks
for plaintext decoded fields on TLS, return Opaque. Unknown protocols are
supported for raw packet bytes, but unsupported for unavailable decoded fields.

Engine API:

- `CompiledSnapshot::compile_with_limits(snapshot, services, limits, capabilities)`
  returns compiled immutable policy + resource report or structured errors.
- Keep `compile(...)` and `evaluate(...)` as legacy adapters with their current
  defaults, to preserve existing consumers and tests.
- `begin_inspection(context, scratch)` returns a bounded evaluation frame:
  completed native outcomes or one extension request.
- `resume_inspection(frame, result)` validates correlation and continues the
  **same** priority/terminal loop. An extension request cannot name a new action.
- Frame owns an `Arc` generation and bounded input reference; at most one frame
  per in-flight packet/observation. Guard schedules work; engine owns evaluation.
- Shared reduction produces requested policy action, hypothetical action,
  failure disposition and inspection outcomes. Only the enforcement adapter
  reports a successfully submitted network verdict.

Legacy boolean callers retain old behavior; new Guard/Core preview consumers
must use the outcome-aware API. Do not derive "successful no match" from an
empty hit list.

### 4.3 Truth, incompleteness and ordering

Preserve Kleene three-valued AST semantics: NOT Unknown is Unknown; ALL is false
if any child is false, unknown if unresolved otherwise; ANY is true if a child
is true, unknown if unresolved otherwise. Direction outside an expression scope
remains inapplicable/unknown as existing tests require, including under NOT.

For arbitrary regex over incomplete input, **both apparent positives and
negatives are Unknown** in v1. This avoids false positives from `$`, word
boundaries, missing prefix context and negation. A later optimization can prove
monotonic literals/expressions, but cannot simply treat every observed match as
conclusive. Observation may show `candidate_match`, never count it as a
definitive match or successful negative.

`complete_for_scope` means exactly the declared scope:

| Scope | Complete means | Initial support |
|---|---|---|
| packet_payload | All current queued packet L4 payload bytes available, valid bounded header interpretation | INLINE REGEX + compatible extensions; anchors reset each packet |
| datagram | Entire UDP datagram after validated reassembly | INLINE UDP after topology/fragmentation tests; otherwise typed unsupported |
| stream_window | Explicit byte range, boundaries and gaps known | Observation/SHADOW; not a whole-stream or INLINE guarantee |
| protocol_message | Decoder proves the whole declared message and its boundaries | Observation where complete data exists; STRICT_RESPONSE still unavailable |
| legacy_fields | Existing field availability semantics | Existing clients only; not silently converted to INLINE |

Current eBPF previews are only 128 bytes and capture's reassembly table is
bounded. A truncated preview cannot become a complete datagram or full message.
Observe/shadow stream windows must expose gaps/boundaries explicitly.

Evaluate priority descending, then rule ID, as today. For an applicable Unknown
rule, reduce its configured fallback **at that priority**, not after a lower
priority allow. Deny stops enforcing traversal; Allow records inspection bypass
for that rule and continues to later rules (it is not a fabricated explicit
`Action::Allow` match). A definitive explicit allow retains existing terminal
precedence. Shadow failure outcomes never enforce. OBSERVE rejects enforcing
actions as the existing capability regression tests require.

Maintain separate counts for evaluated, matched, candidate, unknown/error,
would-drop, fallback-allow, fallback-deny, verdict-submitted and verdict-failed.
Never set `RuleHit.blocked` merely because an evaluator requested a drop.

### 4.4 Actions

Keep existing metadata actions and their semantics. Add shared
`Action::DropPacket` for packet-scope INLINE; encode it in Guard rule metadata,
not by mapping to existing `DropConnection` or HTTP `Block`.

- `DropPacket`: drop the current packet only. TCP may retransmit; no connection
  termination or message rollback is promised.
- `DropDatagram`: allowed only for a complete UDP datagram at a validated hook.
- `DropConnection`: refuse for packet INLINE v1; silently dropping one segment
  is not connection closure. A later generation-aware deny table requires its
  own bounded-state and tuple-reuse tests.
- Synthetic HTTP `Block`, stream rewriting and forwarding: unsupported.
- Rate limit keys retain existing explicit semantics. A common gateway IP
  groups clients if an operator chooses that key; UI must warn about this.
  Do not auto-key persistent identity by source port.

### 4.5 Modes and compatibility

| Service mode | Content behavior | Enforcement |
|---|---|---|
| OBSERVE | Existing capture; optional diagnostic evaluation with honest completeness | No intentional block; enforce-only rules rejected |
| SHADOW | Same shared policy and outcomes on available captured input | Hypothetical results only; never queue/block production packets just to create shadow data |
| FAST | Preserve validated metadata/literal subset and future-packet published decisions, if actually implemented | No synchronous arbitrary content/extension guarantee; content requiring INLINE is rejected |
| INLINE | Full current NFQUEUE packet input; native/extension policy before packet release | Packet/datagram only, under declared failure policy |
| STRICT_RESPONSE | Separate held-message feasibility | Unavailable until original gates pass |

The current checkout's FAST is **not implemented** despite domain capability
tables permitting some rules. Preserve those existing validation semantics and
tests; do not advertise FAST operational until its actual packet path passes M4.
Do not silently reroute a FAST rule through INLINE. INLINE may evaluate metadata
and content in one ordered policy; this is not removal of network filtering.

## 5. Native regex experiments, syntax and limit reevaluation

### 5.1 What current limits actually protect

`hydra-filter-engine/src/lib.rs` currently sets 256 rules, 16 regex leaves,
512 snapshot nodes, 256 nodes/rule, depth 16, 1,024-byte patterns, 256-KiB
aggregate expected values and 256-KiB compiled/cache cap **per regex**.
`budget.rs` counts regex occurrences, not unique patterns, before compilation.
`CompiledSnapshot::compile` checks total rules first and then aggregate preflight.
These prevent aggregate allocation/CPU growth; no inspected source establishes
that 256/16 are benchmark-derived or permanent architecture.

Raising only the rule count would still reject 1,000 one-predicate rules at
the node/regex caps. Compiling separately per rule costs repeated scans and
potentially repeated compiled state; multi-pattern matching changes that cost.

Introduce `CompileLimits` with an unchanged `legacy` profile and an experimentally
qualified `linux_standard` profile. Defaults may change **only after** benchmark
evidence and migration tests. Local Guard limits are ceilings; Core cannot raise
them through remote policy. UI reports effective limits and rejection dimensions.

Candidate qualification profile, **not an already selected default**:
1,000 rules / 1,000 regex leaves / 8,192 total nodes / 2-MiB serialized expected
values / 64-MiB compiled snapshot / 8-MiB scratch per native worker; retain
depth 16, 256 nodes/rule and 1,024-byte patterns for the first comparison.
Test duplicate-pattern deduplication by target/scope/flags without deduplicating
rule priority, attribution or hit counters. Count source AST complexity before
deduplication so repetition cannot evade validation.

### 5.2 Candidate adapters

All adapters return a bounded set of matching pattern IDs; the shared engine
alone evaluates ASTs, priority and actions. Group patterns only when target,
byte/Unicode dialect, scope and flags agree. Never use Vectorscan logical
combinations as a replacement for the shared three-valued AST.

| Candidate | Experiment | Compatibility / resource question |
|---|---|---|
| `regex::bytes::Regex` | Precompiled per-pattern boolean baseline; worker-local clones/cache | Scan cost with many rules; conservative size limits; simplest binary-safe API |
| `regex::bytes::RegexSet` | One set per compatible group; return all matched IDs | Aggregate compilation and per-worker caches; mixed priority must not become "first match wins" |
| `regex-automata` | Multi-pattern meta matcher with `MatchKind::All`, explicit worker-local cache and correctly sized/reset pattern sets; compare bounded hybrid/DFA variants | `regex` already wraps regex-automata: this measures configuration/cache/multi-pattern strategy, not an unrelated engine |
| Vectorscan | Native multi-pattern block mode; separate streaming experiment for observation only | CPU compatibility, exact syntax, compile peak, database/scratch size, native library packaging, audited safe wrapper and license |

Vectorscan is not PCRE-compatible in every construct and reports matches in a
different order. Use only boolean match IDs for policy; sort/reduce in shared
code. No approximate/prefilter match may directly block traffic. Do not load
uploaded native libraries or remotely compiled databases. Pin the evaluated
Vectorscan version and use portable deployment CPU targets, not `-march=native`.

The published Rust `nfq` API is a direct-netlink candidate (§6), so missing
`libnetfilter_queue` does not by itself block INLINE. Vectorscan's `libhs`
absence locally is a missing benchmark dependency, not a performance result.

### 5.3 Syntax contract

New packet REGEX uses dialect `hydra_bytes_v1`: case-sensitive byte matching,
ASCII character classes/case folding, no implicit UTF-8 validation; flags `i`,
`m`, `s` are explicit, with dot excluding newline unless `s`. Include literals,
hex escapes, classes, alternation, grouping and bounded/unbounded regular
quantifiers and anchors. Reject backreferences, lookaround, recursion, callouts,
inline mode switches outside the documented dialect and empty-match expressions
for new simple packet rules. Escaped `\\x00` is a pattern encoding of a NUL byte.

Parse/normalize the dialect once in the shared engine, lower to candidate syntax
with golden tests (never textual substitution of arbitrary regex). If a
candidate cannot implement a valid dialect pattern, that policy cannot activate
on that candidate; no per-rule silent syntax weakening.

Legacy string regex keeps its existing Rust syntax/Unicode semantics, including
existing flags and patterns. A production backend must either support that
contract on preserved consumers or keep the existing native string adapter for
that dialect. This is two matcher adapters under **one engine**, not two policy
engines. API validation reports dialect, normalized flags, target, limits and
safe error location; it never tests with JavaScript RegExp as authority.

### 5.4 Experiment and selection procedure

Create `tests/performance/guard-content/` specifications and an independently
invoked native benchmark target. Do not run network fixtures locally.

- Rule counts: 1/10/100/1,000; payloads 0/64/512/1,500/16,384/65,507 bytes.
- Corpora: seeded random binary (including all byte values), plaintext synthetic
  HTTP-like messages, length-prefixed binary, repetitive/adversarial inputs;
  no production secrets. Positive rates 0/1/50/100%, shared prefixes, alternation,
  bounded repeats, anchors, duplicate patterns and heterogeneous priorities.
- Measure compile wall/CPU/peak RSS; database size, scratch/cache per worker;
  scan ns/unit and cycles/byte, p50/p95/p99, throughput and allocs after warmup.
  Include two simultaneous scanners and one policy replacement.
- Warm up 5 s; measure 30 s; three independent runs, fixed seeds and shuffled
  candidate order. Record exact inputs, versions, CPU features, toolchain,
  target/glibc, cgroup limits and complete results, including errors.
- Differential correctness precedes speed: all matching-ID sets and final
  policy outcomes must agree on common-dialect golden/generated inputs.
  Test unsupported syntax in a separate compatibility table, never omit it
  from the report or treat a compiler rejection as fast execution.

Eligible candidates must pass correctness, deployment CPU/linkage, no-local-unsafe
adapter review, peak-memory budgets and invalid-snapshot-retains-old tests.
Select the simplest eligible Rust strategy unless Vectorscan yields at least
20% lower median scan CPU on the equally weighted 100/1,000-rule corpus groups,
with no >10% p99 regression in any mandatory group and fits the same memory
envelope. A failing native candidate is documented with its exact cause, not
discarded without running the comparison. If no backend qualifies, record a
blocker rather than choose by theory. These selection thresholds are new design
criteria, not modifications to M3 gates.

Qualify new limits only when the complete deployment also passes §12 at those
limits. A microbenchmark can support an engine cap increase but cannot certify
1,000-rule deployment capacity by itself. Keep admission based on both count
and aggregate compiled/scratch resource budgets, not count alone.

## 6. INLINE backend and precise failure guarantees

### 6.1 Standard deployment, first supported topology

Standard Linux Guard artifact includes `kernel,inline-nfq`; the installer and
release job select that profile automatically. A portable/objectless build may
omit them and must explicitly report unavailable. Operators should not compile
features or assemble an extra daemon for normal Linux deployment. Policies still
start in OBSERVE; packaged availability is not automatic enforcement enablement.

Use the existing initial topology: one explicitly configured non-loopback
interface and local unicast IPv4 service address, selected TCP/UDP ports, in
Guard's network namespace. The gateway's common source address is normal:
normalize full local/remote endpoints, transport, namespace/interface and flow
generation. Source ports distinguish concurrent tuples only. Kernel queue IDs
are packet tickets, not persistent flow/client identities.

Do not advertise bridge/Docker/DNAT on the Guard host, forwarded traffic, IPv6,
loopback, multiple interfaces, tunnels or ambiguous NAT correlation until their
own topology tests pass. Upstream gateway NAT alone does not require guessing
pre-NAT client identities. Warn that upstream clients are indistinguishable by
IP; expose the tuple actually observed, not a fabricated originating IP.

The supported INPUT/OUTPUT profile must establish that IPv4 defragmentation
precedes port-based selection on the actual kernel. Otherwise non-initial
fragments could avoid a port selector entirely; a parser error after queueing
would not close that hole. Require the tested defrag prerequisites in the
standard package/preflight, and refuse that enforcing topology if they cannot
be established. Never work around this by queueing unrelated ports or claiming
an unseen fragment was inspected.

### 6.2 Queue plumbing and owned firewall changes

`enforcement/inline/backend.rs` defines fakeable `InlineBackend` operations:
probe, prepare generation, activate selectors, verdict, inspect status, rollback,
drain and remove owned resources. It is an enforcement adapter only.

Evaluate `nfq` 0.2.6 as the first binding: its published safe API exposes queue
binding, copy length, GSO, fail-open, max length, ENOBUFS and packet verdicts
without requiring `libnetfilter_queue`. Review source, transitive unsafe,
metadata/truncation handling, ACK/error handling and closure behavior before
pinning. If required UAPI metadata or correctness is missing, evaluate a
maintained safe alternative; do not introduce unchecked application FFI.

Manage nftables through a trusted, fixed-path `nft` subprocess with validated
JSON batches, no shell or user-supplied rule fragments. Installation owns the
helper path. No external service is introduced. Use a uniquely named
Hydra-owned `inet` table bound to instance/namespace, containing INPUT and OUTPUT
base chains at documented priority **10**, after normal local DNAT/filter-priority
0 processing. Match explicit interface, local IPv4, L4 protocol and service
port; request direction matches local destination, response direction local
source. Require observed interface/route facts; never queue every host packet.
Packet accept from Hydra is not permission to bypass other firewall chains.

Before mutation, detect queue-number/table ownership conflicts, unsupported
hook/offload facts and matching nft flowtable offload that could bypass queueing.
Refuse unsupported host configurations; never remove another application's
rules, disable offloads globally or flush a ruleset. Base-chain semantics and
actual first-packet ordering are lab gates, not inferred from priority numbers.

Use one queue per backend-unavailable failure class, initially only the supported
allow class; reserve separate deny-class queues for a future approved guarantee.
Queues are shared by scoped services, not allocated per connection. Default
queue length 128 packets; local ceiling 256. Set full packet copy range, enable
GSO metadata and ENOBUFS reporting explicitly (the candidate disables ENOBUFS
by default). Verify CAP_LEN/original length against actual copied bytes, headers,
GSO/checksum-not-ready flags and parser bounds before a complete result.
Never rewrite payload or use ACCEPT verdicts that replace packet bytes.

### 6.3 Packet evaluation lifecycle

1. Receive an owned queue message; assign monotonic ticket including queue
   instance/epoch and bind a validated immutable config generation.
2. Bounds-check L3/L4 and normalize service/direction. TCP pure control packets
   pass under the documented control path; SYN/FIN carrying payload are inspected.
   Empty UDP datagrams are legitimate units, not missing input.
3. Parse a complete current transport payload, or produce a typed failure.
   For initial local hooks, verify post-defragmentation behavior. Non-initial
   fragments, incomplete reassembly, unsupported headers and oversized/truncated
   GSO copies never produce a complete negative.
4. Evaluate shared native rules with reusable scratch. Extension continuations
   are admitted only within bounded outstanding frames/bytes/deadline.
5. Reduce failure policy/action, then submit exactly one verdict on the original
   queue ticket. Never batch verdicts over a range containing different outcomes.
6. Only a successful verdict submission increments submitted-drop/accept. Kernel
   and external-receipt tests verify effect; submission is not proof of receipt.
   Release generation/input memory and report bounded counters asynchronously.

Flow correlation is optional for stateless packet rules; absent capture flow
state must not disable packet-local filtering. No successful match becomes a
permanent connection allow bit. No queue message is sent to Core, SQLite,
mirroring or a collector as part of this decision.

Use a bounded event loop with at most 64 admitted userspace units / 4 MiB payload
plus kernel queue limits. The IO owner remains responsive while extensions run;
per-flow verdict order is preserved for concurrent extension calls by bounded
ticket ordering. No one-task-per-connection allocation. Admission-full applies
fallback immediately. Native scan calls are finite through input/compiled-work
limits; a Tokio timeout does **not** preempt a synchronous native call.

### 6.4 Failure matrix

Service `on_unavailable` is separate from rule `on_incomplete` / `on_error`.
Overload before a rule can be selected uses a service-level
`on_inspection_error` (default deny for a newly created INLINE service).
For applicable rule failures use that rule's fallback at its priority.

| Condition | Supported allow consequence | Supported deny consequence |
|---|---|---|
| Incomplete copy / parsing / semantic opacity | Release packet; mark uninspected | Drop current packet while Guard is alive |
| Python/WASM unavailable, error, timeout, invalid result | Release or continue policy per rule failure reduction | Drop current packet; no synthetic reply |
| Userspace capacity / byte budget exhausted | Immediate service fallback; increment overload | Immediate current-packet drop |
| Kernel NFQUEUE full | Explicit queue fail-open flag accepts new overflow packets | Queue fail-open off drops overflow packets, but unavailable-deny service class remains gated |
| No listener / socket closes | nft `bypass` accepts **new** packets | Kernel default could drop, but persistent unavailable-deny is rejected in v1 |
| Guard SIGKILL / OOM | Existing queued packets may be dropped by kernel; new packets bypass; owned cleanup follows | Unsupported as a continuous unavailable-deny guarantee under standing no-orphan rule |
| Guard SIGSTOP / stalled reader | Lease expires to bypass new packets; held packets may await socket death; watchdog kills stalled Guard | No claim of bounded fail-closed service recovery |
| Core death / gRPC loss | Continue validated LKG in Guard | Same; no per-packet dependency on Core |
| Capture queue/spool loss | Capture degrades honestly; independent full-packet INLINE can still inspect its own packet | Do not automatically block because an unrelated capture queue lost a record |
| Invalid config / runtime warmup failure | Keep previous working generation | Same; never install a partial new policy |
| Verdict send failure / queue resync | Mark ticket unresolved, stop new admission for queue and close/rebind under lifecycle | Never mark requested drop as confirmed; apply unavailable handling |

Initial INLINE accepts only `on_unavailable=allow`. It may still use deny on
inspection errors/timeouts while alive. Do not claim **lossless fail-open**:
queue-full bypass, netlink delivery errors, in-flight packets and process death
have different outcomes. A no-loss availability requirement cannot be satisfied
by merely setting two flags.

Own an activation lease set in the nft table (3-second timeout, refreshed every
500 ms by the IO lifecycle, not Core). Match queue selectors only while the
scope lease exists. No listener bypass handles death promptly; lease expiry
handles a stalled listener. Do not refresh leases if IO health fails.
`ExecStopPost` runs trusted idempotent cleanup for this instance; no permanent
cleanup daemon. Unmanaged crash can leave an inert owned table until cleanup,
but no active selector after lease expiry. Authorized test must verify no
orphaned enforcement/blackhole and cleanup touches only owned resources.

A future persistent unavailable-deny proposal needs a new explicit architecture
decision reconciling cleanup with intentional unavailability; it is not silently
enabled by `on_error=deny`. The API refuses unsupported combinations with the
actual consequences in the message.

### 6.5 Guarantee boundaries and retransmission

Dropping a segment may cause retransmission, timeout or partial application data.
A pattern split across TCP packets can evade a packet-only pattern. The UI and
docs must say so; tests demonstrate it deliberately. Inspect retransmissions
again; do not deduplicate them away from enforcement. Count packet evaluations
separately from unique application messages, which are generally unknown.

Ancillary packet metadata can be used without protocol interpretation; decoded
HTTP fields are not available in packet INLINE merely because the service's
decoder ID is HTTP. Reject `protocol_message`/decoded HTTP INLINE until a
separately tested framing implementation supplies complete context.

### 6.6 Capture isolation

The existing TCX ring and ABI are unchanged by NFQUEUE integration. An ingress
packet later dropped by NFQUEUE may already have been captured; an OUTPUT
response dropped before TCX egress may not appear in eBPF capture. Report
observation point/source accurately; this is not justification to inject NFQUEUE
payloads into capture or claim capture saw every attempted response.

Enforcement statistics have their own bounded telemetry lane and epoch. Do not
increment capture dropped-event counters for intentional packet drops. Existing
capture loss codes/counters remain intact. Inspection-tap queue loss has its own
reason and does not backpressure capture. Mirror toggles never change filtering.

## 7. Configuration lifecycle, revisions and rollback

### 7.1 Snapshot and concurrency contract

Core `Control` already stores services/rules together under one desired revision.
Extend this aggregate, not a second Guard policy database. Add a Guard config
envelope containing global generation, exact service/rule membership, inspection
specs, immutable artifact references and content digest. Runtime local limits,
trusted executable paths, queue range and namespace identity are not remotely
overridable.

`ApplyInspectionConfig` is full replacement, not ordered deltas. Same generation
+ same digest is idempotent; same generation + different digest is a conflict;
older generation is stale. Guard serializes apply with one coordinator mutex,
off the packet path. A packet binds one generation, not a mix of old rules and
new runtime result. An epoch change invalidates all outstanding worker results.

### 7.2 Apply state machine

`received → validating → preparing → activating → applied` or
`rejected / rolled_back / degraded`.

1. Core authenticates actor, checks expected revision, schema, known static
   capabilities, source/artifact quotas and rule syntax. Invalid mutations do
   not change desired state. Valid desired edit + attribution + audit commit
   together in SQLite; notify reconcile after commit.
2. Reconcile captures one transaction's exact services, rules, references and
   generation. Use existing `backends::rules_for` partitioning; a cross-backend
   rule is rejected whole. Old Guard receives only its existing OBSERVE service
   snapshots; never send INLINE to an unnegotiated peer.
3. Guard revalidates domain, local service scope, rules, runtime support, actual
   queue/kernel capabilities and budgets. Compile new immutable snapshots off
   the IO task; at most one candidate and one active generation. Abort another
   replacement until old frames retire. No default-policy change on failure.
4. Prepare referenced artifacts and bounded workers; readiness includes ABI,
   digest, isolation and a harmless health invocation. Reserve scratch and queue
   resources. Persist a private staged LKG bundle/journal before kernel changes.
5. Initially enforce only on already applied capture service scope. Enabling or
   widening a capture scope goes through existing `AttachmentManager` and must
   succeed first. If subsequent enforcement activation fails, retain/restore
   old enforcement; report capture and enforcement revisions separately.
   Unrelated capture remains active; do not claim cross-component atomicity.
6. For an existing scope, publish selectors only after new evaluation resources
   are ready. Each received packet pins the generation at **userspace admission**.
   Already queued/admitted packets may finish under the old generation, with
   their generation recorded. They are never retagged as evaluated by the new
   one. A rules edit is atomic for new admission, not for whole connections.
7. Service removal first stops new selection in an owned nft batch, drains
   admitted units under their pinned policy, then removes capture scope through
   its existing lifecycle. On incomplete drain use the declared unavailable
   disposition and surface unresolved tickets; do not silently free them.
8. Fsync/rename final LKG and report applied only once evaluator, selectors,
   runtime readiness and persistence agree. If finalize fails, rollback new
   selectors/evaluator to old generation. If rollback fails, stop new leases,
   report degraded/unknown enforcement and no successful new applied revision.
9. Core accepts only exact generation + digest ACK for the transmitted membership;
   update backend inspection applied state transactionally. A concurrent newer
   desired edit stays pending. ACK loss is resolved by GetInspectionStatus.

Capture/inspection/mirror revisions are separate. Existing
`backend_instances.applied_revision` and `GuardStatus.applied_services_revision`
continue to describe the existing service path; add explicit inspection
generation/digest fields instead of reinterpreting those values. Once an
enforcing service depends on both, the UI says effective only when the required
capture scope and inspection generations agree.

### 7.3 Restart, persistence and operational rollback

Add a bounded inspection LKG file beside `last-good.json`; use a versioned
manifest and content-addressed artifacts, not SQLite in Guard. Avoid increasing
the existing 256-KiB state-file bound to accommodate binary modules. Manifest
cap 2 MiB; artifact cache quota 32 MiB / 16 live versions including old referenced
versions. Atomically stage/rename and validate ownership/mode/digests on load.

On startup applied inspection starts at 0. Read any journal, enumerate only
owned nft resources, expire/remove stale selectors, revalidate LKG capabilities,
compile/prepare, and reapply before reporting applied. Persisted counters or
revisions never prove a live queue. Corrupt LKG makes inspection unavailable
but should not prevent independent capture from starting when its own state is
valid. Core reconcile can repair inspection without losing capture identity.

Rollback to previous policy is a **new Core generation** referring to known
immutable content, not a decreasing revision. Old binaries must refuse a new
enforcing manifest/schema, not start with empty rules. Downgrade requires
explicitly disabling INLINE, verifying owned selector removal, backing up Core
DB/artifacts and then installing compatible binaries. No silent downgrade.

## 8. Optional extensions and runtime evaluation

### 8.1 Versioned filter ABI v1

Add `hydra-protocol-sdk/src/filter.rs` as a separate namespace, not changes to
`hydra_decode` or `ABI_VERSION=1` for protocol decoders. Context schema:

```text
abi=1, request_id, config_generation, rule_id, program_digest,
service_id, flow_id? (opaque), direction, scope, target,
coverage, input_state, payload bytes, bounded typed metadata,
deadline_remaining_ms
```

Result: echoed ABI/request/generation/program identity; `match | no_match |
unknown | error`, stable optional reason code. Match selects the configured
rule action through shared reduction. It cannot provide a new IP, action,
queue ticket, network verdict, filesystem path, retry request or secret.
Host completeness checks dominate an extension's claimed `no_match`.

IPC uses a 4-byte big-endian bounded body length. Body is
`u32be(metadata_length) || UTF-8 JSON metadata || raw payload`; metadata contains
the exact payload length and all context fields above. Response body is a
bounded UTF-8 JSON result. This codec lives in SDK `filter.rs` for both runtimes,
uses existing serde/serde_json, rejects unknown fields/versions and needs no
tonic, host runtime or base64 expansion in the portable SDK. WASM input/output
memory contains the same body, with function length replacing the pipe prefix.
Payload ≤65,536 bytes, metadata ≤16 KiB, complete frame ≤96 KiB,
response ≤4 KiB; no compression/recursive unbounded fields. Zero-length or
oversized frames are errors. Max reason text 256 safe bytes; codes from a
closed set; discard program-provided arbitrary diagnostics.

One in-flight call per worker in ABI v1; exact request/generation/digest matching
rejects delayed/unsolicited responses. On cancellation/timeout retire, kill and
wait the worker before reuse; reuse the current legacy `WorkerSlot` ownership
principle that prevents abandoned decisions leaking into the next call.

Python callable: `inspect(context) -> FilterResult`, loaded once per immutable
program version. WASM exports `hydra_filter_abi_version`, bounded allocator and
`hydra_inspect(ptr,len)->packed(ptr,len)` with output validation. Initially
import-free core WASM; no WASI/preopens/network/clock/randomness unless a later
version explicitly adds capabilities. SDK examples include binary-safe request
and response evaluators, never exploit/replay code.

### 8.2 Isolation and existing infrastructure reuse

Extract networkless spawn/IPC/cancel/backoff from Proxy's request-checker code
and minimal layout/limit helpers where appropriate. Preserve old Proxy public
behavior through its adapter; do not start Proxy in Guard delivery.

The existing request-checker launcher already uses env clearing, bubblewrap,
new namespaces, cap-drop ALL and die-with-parent. It also exposes persistent
`/state`, has a legacy boolean protocol and discovers a Wasmtime CLI path.
Those are **not** inherited as filter ABI v1 defaults.

Launch a trusted small `hydra-filter-worker` binary from
`apps/hydra-guard/src/bin/`, with implementation in shared request-checkers.
It is a child, not a permanent application/service. A trusted launch stage
sets the child's delegated cgroup limits before it signals ready and before
untrusted module initialization. Validate exact executable, avoid shells.
Do not use unsafe `pre_exec` closures in application code.

Required boundary before program load:

- Dedicated network/user/mount/PID namespaces; no external network, BPF access,
  host IPC, `/sys/fs/bpf`, Core DB, Guard control socket, capture spool or keys.
- Drop permitted/effective/inheritable/ambient capabilities; NoNewPrivs, deny
  gaining user namespaces or mounting from untrusted execution. Inspect actual
  `/proc` capability sets in the isolation acceptance job.
- Read-only program + minimum runtime/libraries. No persistent writable state
  for new ABI; bounded private tmpfs only. No package installation or uv/PyPI.
  Python standard library is allowed; not claimed to be a language sandbox.
- Explicit FD allowlist (stdin/out IPC, bounded stderr sink); close-on-exec
  privileged FDs. Check descriptors in the child, not merely launcher options.
- Existing Python seccomp policy (in `worker.py`) is a reuse candidate after
  adapting the new launcher/ABI; it is defense in depth, not sole isolation.
- Per-worker cgroup memory/pids/CPU bounds, file-size/FD limits, kill whole
  owned process tree and reap on timeout. No host-mode fallback.

Filter execution inside the privileged Guard process is forbidden, including
WASM initialization. Parent applies deadlines using monotonic time and kills
unresponsive children. A worker cannot extend a deadline. Verify races around
process ownership/PID reuse and reap completion.

### 8.3 Scheduling, health and idle cost

Global cap: two live extension workers across both runtimes, with a 192-MiB
pool envelope and one call per worker. Default deadline 20 ms, configurable
1–100 ms locally; no unbounded wait queue. Busy becomes ResourceExhausted and
uses fallback, not an implicit successful allow. Startup prewarms only programs
referenced by active policies; reject activation if required pools cannot fit.

Inactive/unassigned runtimes have zero workers, no loaded engine/cache, no
polling task and target ≤1 MiB incremental steady RSS combined over REGEX-only.
Pause/unassign tears down idle workers within 5 s. Restart backoff 2/4/8/16/30 s,
cap 30 s, one attempt per program; invalid-result and crash circuits surface as
unhealthy. Do not restart once per packet.

Health per runtime/program: installed, enabled, validation, ready workers, busy,
timeouts/errors/restarts, last safe code, last health time and status stale age.
Keep capture health and native matcher health separate; no optional runtime can
make native REGEX unavailable.

### 8.4 wasmi vs Wasmtime; persistent CPython qualification

Compare both WASM engines with the **same ABI, modules, sandbox and deadlines**:
wasmi 0.40 as existing baseline; pin a reviewed toolchain-compatible Wasmtime
release for the experiment. Also document maintained-version/security review;
do not force retaining 0.40 in production solely because it is already present.

Measure cold validation/compile/startup CPU and peak RSS; warm p50/p95/p99 per
call at 64/512/1,500/16-KiB/64-KiB input; 1/2 workers; 1/4 resident programs;
memory growth, traps, busy loops, recursion, invalid memory/output and repeated
activation. Both enforce fuel, memory/table/stack limits; fuel units differ
and are calibrated, not equated. Parent wall deadline remains authoritative.

One worker is bound to one program version, so four simultaneously required
programs are initially an admission-rejection test, not permission to exceed the
two-worker pool. Report that point as unsupported unless a later measured
profile deliberately raises the pool within the same whole-host budget.

Default guest linear memory candidate 16 MiB, configurable to 32 MiB; total
worker memory.max 96 MiB includes host/runtime/JIT. Wasmtime's virtual address
reservations are not RSS: report VAS and cgroup/RSS separately, and do not
blindly reuse Python's RLIMIT_AS. Set compilation parallelism to one and bound
compilation memory/time. Never deserialize user-supplied native/JIT artifacts.

Both must pass isolation/semantic tests and stay within the same pool budget.
Select the simpler lower-footprint eligible engine unless the other reduces
warm p99 by ≥20% across compute-heavy module groups, cold initialization ≤1 s,
and introduces no >10% p99 regression on small modules. Publish results before
selecting. If neither meets limits, WASM remains unavailable with a blocker;
do not affect native REGEX or call runtime absence success.

CPython uses persistent workers (no interpreter per packet), `-I -S -B -u`,
immutable source ≤256 KiB and no dependencies beyond shipped runtime. Benchmark
the same call sizes/worker counts and adversarial scripts; resource failures
are expected typed outcomes. Stateful globals are process-local and not durable;
no exactly-once side effects or cross-worker state ordering is promised.

## 9. Wire models, Core storage and API

### 9.1 Wire additions and negotiation

Append `INSPECTION_MODE_INLINE = 5` to the canonical common enum (0–4 unchanged).
Guard-specific new messages live in `guard.proto`, importing Actor, ServiceConfig,
Rule and ApplyResult rather than cloning them:

```text
GuardRulePolicy {
  hydra.proxy.v1.Rule rule = 1;      // existing AST, metadata, priority, old action
  FilterType filter_type = 2;       // explicit; UNSPECIFIED rejected on new envelope
  InspectionSpec inspection = 3;
  GuardAction action_override = 4;  // only new drop_packet; no ambiguous dual actions
}
ApplyInspectionConfigRequest {
  uint64 generation = 1; string digest = 2;
  repeated hydra.proxy.v1.ServiceConfig services = 3;
  repeated GuardRulePolicy rules = 4;
  repeated ExtensionReference extensions = 5;
  hydra.proxy.v1.Actor actor = 6; string request_id = 7;
  uint32 schema_version = 8;         // 1; strict validation
  repeated ServiceInspectionPolicy service_policies = 9;
  // ServiceInspectionPolicy: service_id + pre-evaluation failure disposition.
}
```

For new drop_packet, the imported rule's scalar legacy action must be
`ACTION_UNSPECIFIED` (0), with empty action config, and
the Guard override is the sole action; converters reject both present. Existing
actions use imported action, no override. Domain code still has one Rule/action
model. Explicit native/inspection data cannot be silently stripped by the
legacy Proxy converter: reject non-default new features on that route.

New GuardControl RPCs:

- `ValidateInspectionConfig`: no activation; return syntax/capability/budget
  errors and selected engine/dialect identifiers, not a fake apply result.
- `ApplyInspectionConfig`: dependent full replacement; ACK generation/digest
  and active scope revision plus structured error/rollback state.
- `PutFilterArtifact`: bounded content-addressed upload (≤256 KiB Python,
  ≤4 MiB WASM); require actor, digest, declared type/ABI; no paths.
- `GetInspectionStatus`: schema version, supported type/scope/mode/action
  tuples, effective limits, active generation/digest, runtime health, bounded
  counters and timestamps.

Use a new apply reply containing imported ApplyResult plus digest, active
inspection generation and rollback state; don't add meanings to old ApplyResult
fields. New GuardStatus optional inspection summary appended after current
field 14. Old clients ignore it; absent summary means unknown/unavailable, not
zero successful inspection. Existing service/mirror/capture RPCs remain valid.

Negotiate schema/capabilities before sending new configuration. Guard rejects
unknown enums/version/extensions as unsupported, not defaults. Old Core/new
Guard remains OBSERVE-compatible; new Core/old Guard reports content filtering
unavailable. Current existing Guard mode gates remain until implementations pass.

### 9.2 Core migration and artifact ownership

Use next migration number after current `0034` (recheck at implementation):

- `filter_extensions`: UUID, type, immutable version digest, ABI, size,
  validation state, created/updated authenticated actor/time. Store source/WASM
  in Core's private bounded content-addressed storage, not large SQLite blobs.
- `backend_inspection_state`: backend/instance, desired generation,
  last acknowledged generation/digest, apply status/safe error/time.
- Add inspection metadata to serialized existing rule records using domain
  defaults; preserve missing-field legacy round trips. Existing `control_state`
  stays the transaction authority for service/rule edits.
- Persist bounded apply/audit history; high-rate counters are not SQLite writes
  per packet. Extension edits create immutable versions; deleting referenced
  versions returns conflict.

Per-rule counters are cumulative within `(Guard epoch, generation, rule_id,
source_kind)` and are bounded by active/retiring membership, not arbitrary
payload labels. Poll snapshots at the existing reconcile cadence; page with a
snapshot/epoch token and reject mixed-token pages. Core persists only aggregate
deltas with a cursor in the same SQLite transaction, so retrying a poll cannot
double count. A worker/Guard restart starts a new series, never a negative delta.
If a bounded telemetry/counter-retention buffer loses data, expose the gap and
leave exact totals unknown rather than inventing durable hit counts. Existing
legacy hit counters are not summed again with new per-packet statistics.

Stage a validated blob before the SQLite reference commit; filesystem+SQLite
is not one atomic transaction. A crash may leave an unreferenced blob, reclaimed
by bounded quota-aware GC. Never publish a reference before fsync/digest check.
GC retains current, staged and old in-flight versions until ownership release.
No upload is automatically executed.

### 9.3 HTTP surfaces and examples

Keep `/api/v1` and existing auth/error conventions in
`modules/services/http.rs`; do not introduce a second incompatible error envelope
or change all routes to problem+json in this scoped change. Add safe
`field_errors`, stable codes and request ID where required. Author is never a
request-body field. Mutation and sensitive source/preview reads are audited.

| Route | Contract |
|---|---|
| Existing `GET/POST /api/v1/filters`, `PUT/DELETE /api/v1/filters/{id}` | Add defaulted filter_type/inspection fields; expected_revision CAS; whole policy validation |
| `POST /api/v1/filters/validation` | Bounded candidate validation; no save or activation; native compiler for syntax and capabilities |
| Existing `POST /api/v1/filters/preview` | Route Guard to shared outcome-aware preview; cap retained sample reads; response includes completeness/reasons, never replay |
| `GET/POST /api/v1/filter-extensions` | Cursor-paginated metadata / create immutable source or WASM version with digest validation |
| `GET/DELETE /api/v1/filter-extensions/{id}` | Metadata / reject deletion while referenced; sensitive source content via separately audited `/content` read |
| `GET/POST /api/v1/filter-extensions/{id}/versions` | Cursor-paginated immutable versions / create a version with expected registry revision; never mutate an executing blob |
| `GET /api/v1/system/guard` | Extend existing view with nullable inspection summary and stale timestamp |
| `GET /api/v1/system/guard/filtering` | Detailed bounded health/statistics, limit/cursor ≤100 for per-rule rows |

Example additions to an otherwise unchanged existing `FilterInput`:

```json
{
  "expected_revision": 42,
  "filter_type": "regex",
  "inspection": {
    "version": 1,
    "scope": "packet_payload",
    "direction": "server_to_client",
    "target": "raw_bytes",
    "on_incomplete": "deny",
    "on_error": "deny",
    "regex": {
      "dialect": "hydra_bytes_v1",
      "case_insensitive": false,
      "multiline": false,
      "dot_matches_newline": false
    },
    "window_bytes": null,
    "extension": null
  },
  "expression": {
    "field": "raw.bytes",
    "op": "regex",
    "value": {"type": "string", "value": "SECRET_[A-Z0-9]{8}"}
  },
  "action": {"type": "drop_packet"}
}
```

This is a synthetic pattern, not a flag submit/replay mechanism.
The existing required name/service/mode/priority/backend fields remain required.
New Guard native rules use existing `backend="userspace"`; it is not the
filter type or service backend.

Validation response includes `valid`, dialect, engine/version, effective limits,
errors `[{code,field,message}]`, guarantee `packet_only`, and capability timestamp.
Saved edit returns desired revision with pending/applied distinction; never imply
an HTTP save means Guard applied it.

Errors: 400 invalid syntax/scope/config; 401 missing/expired authentication;
404 unknown resource; 409 expected revision/ref-in-use/digest conflict;
413 body/artifact size; 429 validation/upload admission busy (Retry-After);
503 runtime/backend unavailable for an operation requiring live validation.
Saving a paused optional program is allowed without a live runtime; activating
it is not reported applied until ready. Preserve the repository's existing
status-code behavior for legacy routes.

Preview of truncated history returns Unknown, even if a candidate pattern hits;
it never authorizes live message blocking. Pagination uses existing
`modules/services/http.rs` cursor conventions with stable ID tie-break, not
unbounded health lists. Only Core generates OpenAPI from annotated handlers,
then `scripts/check-contracts.sh` and `scripts/generate-frontend.py --check`
diff generated snapshots. No new handler/schema is claimed implemented here.

## 10. Frontend behavior

Extend `FilterEditorDialog.vue`, `FiltersPage.vue`, `FilterRow.vue`,
`ruleBuilder.ts`, `filterDirection.ts` and `shared/guard.ts`; do not add a parallel
Guard filter editor. Keep the existing advanced AST editor. New default simple
rule: REGEX, raw packet payload, both directions, service-selected mode with
visible guarantee. For migrated rules preserve legacy target/scope until an
operator explicitly changes them.

```text
Add filter
  Service       [game service]
  Type          [REGEX ▾]       Python / WASM under Optional extensions
  Pattern       [________________________]  Validate
  Direction     [Request | Response | Both]
  Scope         [Packet payload]
  On match      [Drop packet ▾]  [Shadow rule toggle]
  Guarantee     Packet only. Split messages may pass; prior bytes remain delivered.
  Failure       Incomplete: Drop packet   Error: Drop packet
  Backend down  Traffic continues uninspected; queued packets may be lost.
  Status        Desired 43 · Applied 42 · Pending
```

This is an implementation sketch, not a visual redesign. Use existing shadcn-vue
components/styles. No new gradients/animation/design system.

- Debounced server-side regex validation with cancellation and stale-response
  suppression; do not reject Rust syntax with JS RegExp.
- REGEX flow never asks users to install Python/WASM. Type switch to extension
  reveals program/version selector, ABI, resource use and validation state.
- Add `FilterExtensionManager.vue` for upload/source, immutable versions,
  assignment and deletion; start paused. No host paths, runtime binaries or
  arbitrary arguments.
- Add `FilteringHealth.vue` / `FilteringStats.vue`: capture, native matcher,
  INLINE queue, Python and WASM shown independently; unavailable/stale is not
  green or measured zero. Show actual engine/runtime versions.
- Add INLINE to Services options only when packaged and runtime/topology gates
  pass. Distinguish installed support from configured/enabled/current health.
  STRICT_RESPONSE stays disabled with its existing gate explanation.
- Show per-rule/aggregate evaluated/match/unknown/bypass/drop/error counters,
  time range, source epoch and reset behavior. Do not equate packet counts with
  requests or claim delivered/drop-confirmed from desired actions.
- Unsupported action/scope/direction combinations explain why and cannot save.
  Preserve unknown legacy fields rather than destructively rebuilding them.
- Extension source/error text is escaped; payloads/secrets are not shown in
  health. Preview/raw reads retain existing sensitive-access auditing.

Frontend tests extend `guard-backend`, `guard-capability`, `ruleBuilder`,
`filterDirection`, `pendingReconciliation` and script workflows with new
type/scope/revision/unknown-result cases. Keyboard labels and error focus use
existing form patterns.

## 11. Resource envelope and concurrency

Budgets below are **proposed admission limits and test criteria**, not measured
RSS or guaranteed capacity. Measure cgroup kernel/page-cache charges once;
do not sum overlapping RSS/shared pages as if they were exclusive memory.

| Whole 2-GiB host allocation | Envelope |
|---|---:|
| Core, including SQLite/cache/SPA | 256 MiB |
| Guard subtree including optional workers/transient compile children | 640 MiB |
| Extra kernel networking/BPF/socket allowance not already charged above | 128 MiB |
| OS + competition service reserve | 768 MiB |
| Unallocated headroom | 256 MiB |
| Total | 2,048 MiB |

Inside Guard: ≤384 MiB parent working set, ≤192 MiB extension pool, ≤64 MiB
additional transient allowance. Compile staging must fit these totals; no
unbounded third snapshot or unlimited retired generations. Native compiled
active+candidate target ≤128 MiB included in parent envelope, scratch ≤16 MiB
for two workers. Vectorscan compilation that cannot be bounded through its API
must use a reviewed transient compiler child with an explicit reservation
within this same subtree, or that candidate fails admission. Such a child
returns only its locally validated format; no arbitrary uploaded native artifact.
A compiled size cap alone is not a compile-peak cap.

Kernel queues default 128 packets, at most 256 each; report actual skb/netlink
charge rather than assuming MTU × count is all kernel memory. Netlink receive
buffer requested 4 MiB, verify effective kernel value/doubling and include it.
Userspace retained inspection payload ≤4 MiB and 64 units; observation tap
≤256 records / 1 MiB. Extension scratch/input is inside worker pool caps.

Keep existing capture budgets (32-MiB history, 4-MiB global pending, 64-MiB
**disk** spool in the example) and mirror budgets; count page cache and BPF maps
in measurements. Do not lower existing M3 fixture limits or change its pinned
traffic to fit this feature. Default capture max_flows=256 is a separate
constraint from 10,000 stateless INLINE connections; report capture degradation
honestly at high concurrency and qualify any increased capture cap separately.

Use bounded native scanner/IO concurrency ≤2 and at most one compiler at a
time. Extension workers share the host's two CPUs, not two extra CPUs. Whole
deployment cgroup CPU quota 200%, memory.max 2 GiB, swap disabled in tests;
Guard child delegation must not expose host cgroup/BPF control to untrusted
workers. Farm/other workloads are disabled for the isolated qualification and
reported as such, never silently excluded from a whole-production claim.

Local config additions live under `[inspection]`, `[inline]`, `[extensions]`
in `config/guard.example.toml`, with deny_unknown_fields and explicit bounds.
Ship effective compiled-profile ID, queue range, queue length, payload/frame
bytes, deadlines, pool size and aggregate memory ceilings. Operators cannot
choose arbitrary nft rules, plugin `.so` paths or privileged worker settings.

## 12. Acceptance plan and measurable gates

All network/privileged execution obeys current operator authorization and host
restrictions. No local Hydra, capture fixture or e2e run. Unit/engine-only
benchmarks are distinct. Missing dependencies/authorization are NOT RUN, never
PASS. Runtime test tools operate only on owned isolated synthetic services.

| Gate | Required evidence |
|---|---|
| G0 baseline | Exact revision/artifact hashes; actual shared-engine/domain/wire/Guard static+pure tests; M3 pure tests. Preserve historical failed runs. |
| G1 semantics | Golden/property tests for legacy and new axes; binary/NUL/invalid UTF-8, direction under NOT, unknown propagation, anchors/truncation, priority/TTL/terminal, transport actions and no cross-backend partial rule delivery. Zero unexpected outcome differences for legacy fixtures. |
| G2 native comparison | All four regex candidates attempted with §5 corpus; exact correctness and resource results; explicit reasons for unavailable/failed candidates. No production selection before this report. |
| G3 limits | Boundary−1/boundary/boundary+1 for counts/nodes/bytes/scratch/compiled peaks; 1/10/100/1,000-rule benchmarks; dedup and replacement memory measured. Invalid/oversized candidate retains old config and counters. |
| G4 INLINE packet path | External receiver plus independent packet observation: allowed bytes unchanged, blocked current payload absent in each direction; empty UDP, control+payload flags, fragmentation, GSO/truncation, retransmissions, common-gateway concurrent tuples and tuple reuse. Split TCP pattern demonstrates packet-only limitation. |
| G5 extension ABI | Both types use same context/result; wrong ABI/ID/digest/generation, excessive output, unsolicited/delayed reply and runtime absence are typed errors. No result can change network action. |
| G6 runtime comparison | wasmi vs Wasmtime and persistent CPython measured under common sandbox/input; fuel/deadline/memory/pids/compile/idle costs; choose runtime only after results. |
| G7 isolation/reliability | No child access to Core DB/auth, BPF/privileged sockets, host network/paths/cgroups; capability/FD checks; busy loop, crash, OOM, fork/FD/output abuse; kill/reap and recovery bounds. Real sandbox refusal is not skipped as success. |
| G8 lifecycle | Invalid syntax, stale revision, same-revision digest conflict, concurrent edit/ACK loss, runtime warmup failure, disk full, nft failure, crash at every apply state, rollback failure, restart with corrupt LKG. No false new applied ACK; old working config retained or explicit degraded. |
| G9 compatibility | Old/new Core/Guard negotiation, missing JSON fields and old DB migrations, action conversion refusal, protobuf old-descriptor subset, OpenAPI generated diff, downgraded binary refusal for new enforcing state. |
| G10 UI | Simple regex creation without runtimes; request/response and scope editing; real validation; immutable extension management; stale/unknown health; actual desired/applied status; rejected mode/action; sensitive read audit; keyboard form checks. |
| G11 standard package | Clean supported Linux install offers INLINE without compilation flags or extra daemon; capability preflight, service units, owned cleanup, uninstall and rollback. Kernel/socket permissions and worker limits verified on real host. |
| G12 resources | Matrix below; no OOM/swap/unbounded queue; whole-host/cgroup/parent/children/kernel measurements. Unsupported workloads listed, not excluded silently. |
| G13 capture / M3 | Existing Core+Guard capture byte integrity, identity, durability/ACK/loss and all M3 mirror saturation cases unchanged; repeat on new exact artifacts in OBSERVE and separately with INLINE mixed load. No M3 threshold/pin/traffic relaxation in this feature. |

### Full-deployment performance matrix

Offered workload points are **not throughput promises**:

- Rules: **1 / 10 / 100 / 1,000**.
- Concurrent established connections: **100 / 1,000 / 10,000**.
- Offered throughput: **10 / 100 / 500 / 1,000 Mbps**, explicit L4 payload vs
  wire-rate accounting, both recorded where available.
- All 48 combinations per primary TCP/UDP REGEX profile; plaintext synthetic
  binary/HTTP-like payloads with declared sizes and positive rate. A TCP
  connection count means live connections, not tasks or ephemeral source ports.
  UDP uses the analogous concurrent tuple count and labels it accordingly.
- For each point compare no-Hydra baseline, capture OBSERVE, SHADOW, INLINE
  REGEX; run extension-only and REGEX+one-active-extension representative
  subsets at each rule tier, then mixed diagnostic mirror load.
- Generator and independent receiver/observer outside the constrained deployment.
  Record bottlenecks of generator/NIC as INCONCLUSIVE, not Guard's capacity.
- Warmup 10 s + 60 s measured + ≤30 s recovery, three repeats. Sample resource
  counters every 250 ms with timestamps, retain missing samples/reset markers.
  Never increase load after failure until it passes.

Report achieved throughput/goodput, CPU user/system/softirq, parent+child RSS,
PSS where available, cgroup memory.current/peak/stat, BPF/socket/queue charge,
latency p50/p95/p99/max and timeouts, intended drops vs unexpected loss,
inspection Unknown/error/bypass, capture/mirror loss/replay lag, queue high
water, and recovery time. Separate TCP retransmissions, IP loss and application
message loss; don't infer packet loss from message counts alone.

Qualification safety criteria: zero disallowed complete-scope false
positive/negative in correctness workloads; zero packet-byte modification;
zero false applied acknowledgements; zero unexplained inspection failures
presented as success; no unowned host mutation; no OOM or growth beyond configured
budgets. Overload points may drop/bypass as configured but are not qualified
as fully inspected capacity.

Initial minimum release qualification is 10 native regex rules, 100 concurrent
connections, 10-Mbps offered on both supported transports/directions:
zero unexpected application loss/errors, achieved goodput ≥99% of offered
allowed payload, incremental p99 latency ≤5 ms over capture OBSERVE, and stable
queues/memory. This is a proposed modest **new feature release floor**, not a
claim the current implementation meets it or a relaxation of any existing gate.
Larger passing points define measured capacity, not automatic guarantees.

User-space admitted extension calls expire at their configured wall deadline
and are invalidated immediately; worker kill/reap target ≤100 ms after expiry
under the qualification workload. Native calls cannot be preempted by a timer;
measure maximum single-call and queue dwell, check deadlines between groups and
after a call, and reject production profiles whose scan time violates the floor.
No hard real-time claim under an unscheduled/stopped/OOM-killed process.
New-packet availability after Guard death/stall target ≤5 s on the tested healthy
host; already queued packet loss is explicitly recorded. Cleanup must find no
active owned selector or orphaned enforcement after stop.

M3 case-specific acceptance remains authoritative, including its distinctions
between FAIL, NOT RUN and bounded approvals. Feature performance floors do not
override existing strict-response, capture or mirror gates.

## 13. Migration, packaging and documentation changes

1. Additive models/converters and tests first. Old JSON keeps its exact missing
   fields/default semantics. Do not silently convert stored text rules to byte
   or packet rules. Record raw-byte capability only when implemented.
2. Core SQLite migration after current 0034, same-owner WAL/backup discipline.
   Existing attribution/revisions/hit counts stay intact. Extension registry
   is new; legacy Proxy managed programs are not automatically imported/executed.
3. Extend Guard wire contract and append common INLINE enum member; run old
   descriptor-subset test plus current contract checks. New action/inspection
   data uses Guard envelope; preserved Proxy path rejects new-only data rather
   than dropping it. No import of Proxy application from Guard.
4. Keep capture ABI/object unchanged for this feature unless separately justified.
   Its artifact hash must still be measured; don't reuse an old result because
   source was intended unchanged.
5. Standard Guard package includes INLINE and its trusted nft helper dependency;
   optional CPython/WASM runtime install can be selected later. Regex-only
   installation must neither require them nor start their processes.
6. `deploy/systemd/hydra-guard.service`: retain narrowly scoped privileges,
   explicitly review current capability discrepancy between checked-in unit and
   prior runtime notes, add owned cleanup/watchdog/delegated child limits where
   validated. Do not grant CAP_SYS_ADMIN to Guard or Core. Children have none.
   If OS sandbox/cgroup restrictions cannot support secure filters, expose
   extension-unavailable; do not weaken the unit silently.
7. Add Guard-first installer/release path in `scripts/install-hydra.sh` and CI.
   Existing script currently names Core+Proxy/static-musl artifacts; do not
   claim it already installs this design. Bundle/reproducibly link any selected
   native regex library with licenses and CPU baseline; do not require operators
   to resolve development headers. Preserve historical Proxy artifacts/code,
   without adding a current Proxy release gate.
8. After design approval update `SPEC.md` §15 (INLINE semantics, matrix,
   extension/policy separation and failure support); append `DECISIONS.md` /
   dedicated ADR; extend `IMPLEMENTATION_PLAN.md` M3/M4 and Guard content track
   without superseding mirror M3 evidence. Update architecture contract for the
   real shared extraction, config/examples, `docs/REQUEST_CHECKERS.md` with
   legacy/new distinction, security, deployment, handoff and delivery status.
9. Regenerate OpenAPI and frontend types from real implemented handlers only.
   Do not hand-edit snapshots during a design-only pass or mark planned
   capabilities available.

## 14. Implementation work packages and handoff contracts

These are concrete design boundaries, not completed tasks or a substitute for
the subsequent executable implementation plan.

| Order | Work package | Exit condition |
|---|---|---|
| 1 | Freeze baseline, compatibility corpus, docs/ADR amendments | Exact source/artifact scope recorded; existing G0/G13 pure gates; no unrelated changes |
| 2 | Shared context/outcomes, byte regex and compile-limit profiles | G1 tests; legacy adapters unchanged; truthful preview possible |
| 3 | Four-candidate native benchmarks and production selection | G2/G3 evidence + recorded selection; limits justified, no unmeasured increase |
| 4 | NFQUEUE probe/owned selectors/lifecycle, then INLINE integration | G4/G8 isolated evidence; standard-profile package support; no capture regression |
| 5 | Filter SDK ABI and shared subprocess isolation extraction | G5; old adapter behavior preserved; no app-to-app imports |
| 6 | wasmi/Wasmtime comparison, optional WASM and CPython workers | G6/G7 evidence; disabled-runtime overhead verified |
| 7 | Core aggregate/reconcile/API/migration, frontend workflows | G8–G10; exact revisions and audited management |
| 8 | Full resource/fault/capture/M3 acceptance and packaging | G11–G13; explicit unsupported workload table and release blockers |

Wire/domain schema work begins with shared semantics; UI may not expose
activation until actual backend gates pass. Benchmarks select adapters before
production integration, not after a speculative dependency becomes mandatory.

## 15. Evidence, limits of this design pass and source references

Executed on this design pass:

- `cargo test -p hydra-filter-engine --locked`: **40 PASS**
  (4 library + 13 capability + 23 semantic; 0 doc tests).
- `sh tests/operator/guard-mirror-saturation/run_tests.sh`: **469 PASS**,
  pure/model tests only, not the four-case VM runtime acceptance.
- Existing SDK/runtime lint-inheritance manifest warnings remain; not fixed by
  this documentation work.

Earlier audit: `pkg-config --modversion libhs libnetfilter_queue` exit 1.
Neither package discoverable locally; no deployment absence inference.
Native comparative benchmarks, wasmi/Wasmtime/CPython performance, isolation
runtime, NFQUEUE path, installation and the whole-host matrix: **NOT RUN**.
This design selects evaluation methods and constraints, not measured winners.

Primary upstream documentation inspected on 2026-12-09:

- [Rust byte regex](https://docs.rs/regex/latest/regex/bytes/index.html):
  arbitrary byte inputs, explicit Unicode-mode differences.
- [regex-automata 0.4.18 meta matcher](https://docs.rs/regex-automata/0.4.18/regex_automata/meta/struct.Regex.html):
  regex/RegexSet relationship, explicit caches, `MatchKind::All`,
  pattern-set capacity/reset pitfalls.
- [Vectorscan repository](https://github.com/VectorCamp/vectorscan) and
  [pattern compilation/semantics](https://github.com/VectorCamp/vectorscan/blob/develop/doc/dev-reference/compilation.rst):
  block/stream distinction, supported syntax, unordered match IDs,
  CPU/database compatibility, prefilter limitations. Pin a release at experiment time.
- [NFQUEUE library documentation](https://www.netfilter.org/projects/libnetfilter_queue/doxygen/html/group__Queue.html):
  queue-full flag vs GSO/CAP_LEN and verdict semantics.
- [nftables queue semantics](https://wiki.nftables.org/wiki-nftables/index.php/Queueing_to_userspace):
  no-listener bypass is separate from full-queue policy. Old wiki examples are
  reference semantics, not proof on the target kernel.
- [nfq 0.2.6](https://docs.rs/nfq/0.2.6/nfq/struct.Queue.html):
  direct-netlink safe public API; dependency source audit remains required.
- [wasmi 0.40 Config](https://docs.rs/wasmi/0.40.0/wasmi/struct.Config.html):
  fuel and parser/stack/compilation controls, defaults not automatically safe.
- [Wasmtime security](https://docs.wasmtime.dev/security.html):
  import-based capabilities, host responsibility and virtual-memory defenses;
  language isolation is not proof of process capability isolation.

## 16. Builder check and approval checklist

Self-reviewed against repository contracts, respecting the existing no-new-agent
work direction in `PLAN-20261209-M3.md`. No independent reviewer was dispatched;
this is not independent review approval.

- [x] One canonical policy engine and AST; adapters cannot own rule semantics.
- [x] Actual source paths, existing API/contract/lifecycle gaps identified.
- [x] INLINE packet scope distinguished from full-message strict gates.
- [x] All four regex candidates and both WASM engines have executable selection criteria.
- [x] Current rule/regex/node limits investigated, not made permanent.
- [x] Native compilation, queue memory, runtime/child and inactive costs addressed.
- [x] Core alone owns SQLite; capture/ACK/M3 and mirror independence preserved.
- [x] Invalid activation, ACK races, LKG restart and failed rollback defined.
- [x] Source-port identity and common-gateway semantics explicit.
- [x] Standard Linux packaging requirement, installer gap and failure-death limitations explicit.
- [x] Backend-unavailable deny is rejected, not weakened into a fake guarantee.
- [x] Existing schema/client behavior and migration/downgrade path defined.
- [x] API/frontend integration, measurable floor and full workload matrix specified.
- [x] Self-review closed codec portability, explicit regex-option storage, service failure-policy wire carriage, fragment-selector bypass prerequisites and retry-safe counter aggregation gaps.
- [ ] Human approval of this complete design.
- [ ] Implementation plan, implementation and measured acceptance.

Builder calls to confirm when approving: packet/datagram-only initial INLINE;
backend-unavailable allow with honest in-flight loss (deny on inspection errors
remains available); import-free/stateless extension ABI v1; provisional resource
envelopes and 10-rule/100-connection/10-Mbps release floor. None changes existing
M3 thresholds, makes theoretical throughput a promise or enables STRICT_RESPONSE.
