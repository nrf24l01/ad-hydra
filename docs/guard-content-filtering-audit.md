# Guard content filtering — initial repository audit

Date: 2026-12-09. Status: audit only; implementation and technology selection pending.

**Update 2026-12-10:** the follow-up design was approved and delivered under
`docs/superpowers/plans/2026-12-10-guard-capture-filtering.md` (commits for
Tasks 1–10 listed in `DECISIONS.md`). The audit's checklist below is therefore
historical: the shared engine, stream-window scopes, guard INLINE behind the
`inline` feature, python checker continuation, Core/UI integration and the
operator harness all exist in the tree now. What has **not** happened yet is
the authorized runtime acceptance: every live NFQUEUE/scenario result remains
NOT RUN (root + team1-only; see `docs/guard-live-lab-check.md`). The original
audit text follows unchanged.

Follow-up design: `docs/superpowers/specs/2026-12-09-guard-content-filtering-design.md` (`2026-12-09-guard-content-filtering-design.md`, deleted in 06ca67d).
The shared-engine approach is user-approved; the complete design awaits approval.
The follow-up inspection is grounded at `942d7c6`, after the existing Guard work
was committed outside this task; the dirty-checkout description below is the
historical initial audit, not a claim about that later revision.

## Scope and evidence

This audit follows the content-filtering assignment: Core + Guard, independent eBPF
capture, native REGEX by default, optional PYTHON/WASM, and packet-level INLINE
distinct from FAST and STRICT_RESPONSE. The entire deployment budget is 2 vCPUs /
2 GiB, including kernel queues, capture, Core, Guard and optional workers.

The checkout already contains extensive staged, unstaged and untracked work.
None was reverted or committed. Historical runtime results are not a baseline for
new filtering code. No Hydra process, capture fixture, network fixture, SSH,
firewall mutation or kernel attachment was run for this audit.

## Verified reuse points and gaps

| Area | Actual source | Finding |
|---|---|---|
| Product constraints | `SPEC.md` §15; `REPOSITORY_STRUCTURE.md`; `AGENTS.md` | Core alone owns SQLite; applications cannot import each other; Proxy remains preserved but retired from this delivery. |
| Guard mode validation | `apps/hydra-guard/src/inspection/mod.rs`; `config/scope.rs` | Only OBSERVE is implemented; SHADOW/FAST/STRICT_RESPONSE are refused. INLINE does not exist yet. |
| Kernel capture | `ebpf/hydra-ebpf/src/main.rs` | Observation-only, non-terminating TCX action. Capture must not become the synchronous enforcement path. |
| Configuration | `apps/hydra-guard/src/grpc/snapshot.rs`; `enforcement/manager.rs` | Existing service validation, applied revisions and attachment rollback are reuse points; these do not yet transact filtering policy. |
| Guard contract | `contracts/hydra/guard/v1/guard.proto` | Service and mirror apply RPCs exist; no rule-snapshot RPC. Common messages import the canonical Proxy package. |
| Core routing | `apps/hydra-core/src/infrastructure/backends/mod.rs` | Backend-specific snapshot/rule partitioning and desired/applied bookkeeping already exist. |
| Native engine | `crates/hydra-filter-engine/src/{lib,expression,capability,budget}.rs` | Immutable precompiled snapshots, priorities, actions, direction expressions, bounds and internal three-valued evaluation exist. |
| Binary regex | `crates/hydra-filter-engine/src/expression.rs` | Uses string `regex::Regex`; `FieldValue::Bytes` is not accepted by regex predicates. Do not convert payloads lossily to UTF-8. |
| Inspection outcome | `crates/hydra-domain/src/rules.rs` | Public evaluation reports hits/action/state exhaustion, not detailed inspection status. Internal Unknown is collapsed by `matches`; missing fields are not matches, but callers cannot distinguish them from successful negatives. |
| Capability checks | `crates/hydra-filter-engine/src/capability.rs` | Non-metadata predicates require stream capability. New packet-content scope must not inherit complete-stream guarantees. |
| Flow identity | `apps/hydra-guard/src/flows/{key,table}.rs` | Uses endpoints, transport, interface and generation; source ports are not permanent client IDs. Namespace/source-epoch binding must also be verified for enforcement state. |
| Protocol extensions | `crates/hydra-protocol-{sdk,runtime}` | Decoder ABI v1 is bounded and separate from policy; runtime currently uses wasmi 0.40, not Wasmtime. Do not reinterpret decoder output as an enforcement API. |
| Existing checkers | `docs/REQUEST_CHECKERS.md`; Core `modules/filters/checker*_http.rs` | Legacy Proxy-oriented boolean request checker contract, persistent subprocesses and sandbox assumptions require extraction/review, not an application dependency or Proxy revival. |
| UI | `frontend/src/features/filters/`; `frontend/src/shared/guard.ts` | Existing editor/direction helpers and capability-based mode availability are reusable. Runtime-specific health and filter-type management are not established Guard features. |
| Acceptance | `tests/operator/guard-mirror-saturation/`; `PLAN-20261209-M3.md` | Existing M3 mirror/capture gates remain independent and unchanged. Historical harness status pointers differ; consult exact run evidence before claiming any baseline. |

## Compatibility constraints

- Preserve protobuf packages, field numbers and old serialized rule semantics.
  Additive INLINE vocabulary requires an explicit compatibility decision because
  common mode types currently live in the preserved Proxy contract.
- `Rule` and `RuleSnapshot` use `deny_unknown_fields`; filter-type/scope additions
  need explicit defaults, migration/version handling and round-trip tests.
- Preserve request/response direction independently of filter kind, rule
  shadow/enforce selection, service enforcement mode and inspection scope.
- Current engine limits are 256 rules, 16 snapshot regexes, 1,024-byte patterns
  and 256-KiB per-regex compilation/cache caps. The 1,000-rule point is currently
  unsupported; benchmark candidate engines separately without changing product
  limits or presenting engine-only results as deployment support.
- Preserve capture completeness, spool/ACK semantics, loss reason counters,
  desired/applied separation and audit provenance.
- Workspace unsafe code is forbidden outside the documented kernel boundary.
  Native-library wrappers and NFQUEUE dependencies require a dependency/unsafe
  boundary review before adoption; do not casually add application FFI exceptions.

## Candidate evaluation requirements (not decisions)

1. Compare byte-oriented Rust Regex, RegexSet and regex-automata with Vectorscan
   using equivalent supported syntax and identical binary corpora. Include
   positive/negative, malformed UTF-8, NUL, overlapping matches, adversarial
   inputs, compilation costs, compiled memory and per-worker scratch/cache.
   Record CPU features, versions and missing dependencies. Never call an absent
   backend a losing performance result.
2. Evaluate NFQUEUE for explicitly owned service scopes. Verify actual hook order,
   gateway address/port normalization, both directions, fragmentation, offloads,
   truncated copies, queue pressure, retransmission, listener death and cleanup.
   Packet retention does not retain a complete TCP message; already released
   bytes cannot be recalled.
3. Keep successful negative, incomplete scope, opaque/encrypted input, unsupported
   protocol, parser failure, runtime unavailable, execution error, deadline and
   resource exhaustion distinct. Apply declared failure policy separately.
   A match on partial bytes is not necessarily conclusive for anchored patterns
   or expressions containing negation.
4. Define a versioned filter-extension inspection context/result contract separate
   from decoder ABI. Python and WASM return policy results, not network verdicts.
   Review sandbox escape boundaries, deadlines, memory, process trees, IPC sizes,
   secrets/FD inheritance and idle runtime costs.
5. Test fail-open/closed independently for no listener, full queues, worker death,
   Guard death, revision replacement and rollback. Do not advertise a guarantee
   unsupported by the actual queue/kernel configuration.
6. Preserve STRICT_RESPONSE's existing external-receipt and fault gates. INLINE
   must not enable STRICT_RESPONSE or claim atomic message rejection.
7. Measure the requested rule/connection/offered-throughput matrix under an
   isolated whole-deployment budget. Include CPU, RSS, kernel memory, achieved
   throughput, latency percentiles, packet loss, inspection errors and capture
   degradation; report unsupported/not-run points explicitly.

## Checks actually executed

- `cargo test -p hydra-filter-engine --lib --locked`: **PASS**, 4 unit tests.
  Existing manifest warnings: protocol SDK/runtime do not inherit workspace lints.
  This is not the engine's full integration suite or deployment acceptance.
- `pkg-config --modversion libhs libnetfilter_queue`: exit 1; neither package is
  discoverable through current pkg-config configuration. This does not establish
  absence on deployment hosts or rule out alternate bindings.
- Manifest/lock inspection: Rust regex and regex-automata are present; wasmi is
  present. No Wasmtime, NFQUEUE or Vectorscan implementation was selected.
- Regex comparative benchmarks, complete-deployment measurements, extension
  isolation, privileged INLINE and regression runtime tests: **NOT RUN**.

## Work ledger

- [x] Inspect layout, relevant specifications, decisions, contracts and acceptance sources.
- [x] Record initial compatibility gaps and bounded native-engine unit baseline.
- [x] Agree shared-engine architecture approach.
- [ ] Approve complete written design (follow-up document linked above).
- [ ] Write implementation plan; retain all existing M3 acceptance gates.
- [ ] Evaluate native engines and implement shared inspection/policy outcomes.
- [ ] Prototype and validate packet-level INLINE independently of capture.
- [ ] Define extension ABI, then evaluate/integrate optional runtimes.
- [ ] Integrate audited Core lifecycle, API and frontend.
- [ ] Execute authorized regression/reliability/resource acceptance; publish evidence.

Normative SPEC/DECISIONS/IMPLEMENTATION_PLAN updates follow the approved design;
this audit does not declare proposed technologies accepted or features available.
