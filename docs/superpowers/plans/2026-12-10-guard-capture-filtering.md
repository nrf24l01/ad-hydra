# Guard Defensive Capture & Filtering Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans (native, user-directed inline execution). Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Minimal working defensive capture and content-filtering path in the existing `hydra-guard`: bounded payload capture, bidirectional TCP/UDP inspection, Traffic Explorer integration, byte-oriented regex + reused Python checkers, synchronous NFQUEUE enforcement, live filter updates — measured on 2 vCPU / 2 GiB.

**Architecture:** Reuse the existing TCX capture → flows → history/spool pipeline unchanged in shape; extend payload bounds and add a Guard-side rule evaluation fed by the capture pipeline. Enforcement is a sibling NFQUEUE adapter in `hydra-guard/src/enforcement/inline/` with an owned nftables table, activation lease and fail-open semantics. Rules flow Core → Guard over a new `ApplyRuleSnapshot` RPC reusing the existing proxy `RuleSnapshot` message. Python checkers reuse the existing Proxy worker mechanics via a small shared crate.

**Tech Stack:** Rust (aya eBPF, tonic/prost, axum, nft subprocess with JSON batches, `nfq` crate, regex/regex-automata bytes), Vue 3 + shadcn-vue, Python checker worker (existing `worker.py`).

**Spec:** `docs/superpowers/specs/2026-12-09-guard-content-filtering-design.md` (§2 D1–D8, §4 policy model, §6 INLINE, §7 lifecycle, §9 wire/Core, §11 budgets). This plan implements the minimal slice approved by the operator on 2026-12-10; the four-candidate regex benchmark (§5.4) and wasmi/Wasmtime comparison (§8.4) programs are explicitly deferred; `regex::bytes` (via regex-automata meta already under `regex`) is the selected native matcher.

## Global Constraints

- Preserve existing service addresses/ports/Docker config; `unsafe_code = "forbid"` everywhere except the kernel crate's documented exception.
- Core remains the only SQLite owner; Guard never imports Core or Proxy; data planes never import each other.
- `strict_response` stays refused (`is_available()` unchanged); modes: OBSERVE (default), INLINE added, SHADOW not exposed this delivery.
- Keep protobuf field numbers; additive changes only; regenerate contracts via `hydra-wire` build, never hand-edit generated code.
- `on_unavailable` for INLINE: `allow` only (fail-open) per spec D7; deny on inspection error while Guard is alive is allowed.
- Async observation never claims first-response prevention: packet-only guarantee, split TCP messages may pass — API/UI must state this.
- Local runtime verification IS authorized for isolated synthetic services on the dev host (operator amendment 2026-12-10, recorded in DECISIONS.md); team-VM deployment remains separate.
- Existing M3/saturation/identity test thresholds unchanged; no unrelated module changes (forwarding, mirroring policy model, auth, Farm).
- Every task: test first, run, fix, commit.

## Review Focus

1. **Docker-forwarded traffic is not INPUT/OUTPUT** — a container-published service hits FORWARD; queue rules scoped only to INPUT/OUTPUT silently filter nothing there. Test: `tests/operator/guard-filtering` topology check must classify each service scope as `local | forwarded` and only activate the hook that can actually see it.
2. **Truncated capture must never yield a definitive negative** — a regex no-match over a 128-byte preview of a 4 KiB payload is Unknown, not safe. Test: engine unit test asserts `Truth::Unknown` for regex on `raw.bytes` when `truncated_bytes > 0`, per spec §4.3.
3. **Queue exhaustion / Guard death must not blackhole traffic** — fail-open on backend-unavailable; lease expiry releases selectors. Test: fake-backend unit tests + operator test killing Guard mid-traffic, asserting service stays reachable.
4. **Python checker timeout must not stall the packet path** — deadline kill/reap; busy checker → typed fallback, not silent allow. Test: checker worker sleeping > deadline in Guard evaluation tests.
5. **Binary payloads must render correctly in Traffic Explorer** — UTF-8-lossy preview only for text mode; hex view for binary; never lose bytes in the body path. Test: Core traffic body round-trip with NUL/high-byte payload.

---

### Task 1: Domain — additive inspection model

**Files:**
- Modify: `crates/hydra-domain/src/rules.rs` (add types, keep `Rule` serde-compatible)
- Test: `crates/hydra-domain/src/rules.rs` (inline `#[cfg(test)]`, existing style)

**Interfaces:**
- Produces: `FilterType` (default `Regex`), `InspectionScope { PacketPayload, Datagram, StreamWindow, LegacyFields }`, `InspectionDirection` (default `Both`), `InspectionFallback { Allow, Deny }`, `RegexOptions { case_insensitive, dot_matches_newline }` (dialect fixed `hydra_bytes_v1`), `InspectionSpec { version: u16, scope, direction, on_incomplete, on_error, window_bytes: Option<u32> }`, `Action::DropPacket`, `Rule.filter_type: FilterType` + `Rule.inspection: Option<InspectionSpec>` (serde default/skip-none). STRICT_RESPONSE unchanged.

- [ ] Step 1: Failing serde round-trip test: old JSON without new fields deserializes to `FilterType::Regex`/`None`; new JSON with inspection round-trips; unknown `filter_type` string rejected.
- [ ] Step 2: Run `cargo test -p hydra-domain` — fail (missing types).
- [ ] Step 3: Implement types with `#[serde(default, ...)]`, snake_case; `deny_unknown_fields` preserved.
- [ ] Step 4: Tests pass; commit `feat(domain): additive inspection spec and drop-packet action`.

### Task 2: Engine — byte-oriented regex + outcome truth

**Files:**
- Modify: `crates/hydra-filter-engine/src/expression.rs`, `lib.rs`
- Test: `crates/hydra-filter-engine/tests/semantics.rs`, `tests/capabilities.rs`

**Interfaces:**
- Produces: `Comparison::Regex` accepts `FieldValue::Bytes` input (compiled `regex::bytes::Regex`, pattern ≤ MAX_PATTERN_BYTES, binary-safe); new reserved field name `raw.bytes` (payload bytes in context) that legacy metadata contexts treat as missing (Unknown); truncation-aware evaluation: context gains `payload_truncated: bool` (default false via builder) — regex/`Prefix`/`Contains` on `raw.bytes` with truncation set return `Truth::Unknown` for negatives (matches may stay candidates = Unknown overall per spec §4.3: both positives and negatives Unknown on incomplete input); `CompiledSnapshot::compile` rejects `Action::DropPacket` for Proxy-backend services (Guard-only action) and rejects inspection-scoped rules where the service backend lacks content capability.
- Preserves: all 40 existing filter-engine tests unchanged.

- [ ] Step 1: Failing tests: (a) bytes regex match/mismatch incl. NUL + 0xFF bytes; (b) truncated payload → Unknown; (c) `raw.bytes` missing in legacy context → Unknown (not error); (d) DropPacket compile-rejected for proxy service, accepted for guard inline; (e) legacy string regex tests still pass.
- [ ] Step 2: Run — fail.
- [ ] Step 3: Implement in `expression.rs` (bytes path) + `lib.rs` (compile checks, context field).
- [ ] Step 4: `cargo test -p hydra-filter-engine` all pass; commit.

### Task 3: Kernel capture — bounded payload extension (ABI v2)

**Files:**
- Modify: `crates/hydra-ebpf-common/src/lib.rs` (ABI v2: `MAX_CAPTURE_BYTES` 128→512, `CaptureEvent` layout, `ABI_VERSION=2`, counter slot unchanged), `ebpf/hydra-ebpf/src/{capture.rs,classify.rs,maps.rs}` (configurable capture length from a `CONFIG` map entry, default 512, clamp 64..512; `MAX_PULL_BYTES` raised accordingly)
- Modify: `apps/hydra-guard/src/capture/mod.rs` (`MAX_PREVIEW_BYTES` 512, validate v2), `apps/hydra-guard/src/config/mod.rs` (`capture.preview_bytes` clamp 64..512, default 512)
- Test: `ebpf/hydra-ebpf/host-tests/`, `crates/hydra-ebpf-common/src/tests.rs`, `apps/hydra-guard/src/capture/tests.rs`

**Interfaces:**
- Produces: ABI v2 events (payload array 512); scope map unchanged; object hash changes → `guard.toml` `expected_object_sha256` updated at deploy; guard refuses v1 events from an old object after upgrade? No — accept only configured ABI version (refuse mismatched, counted).
- Preserves: observation-only semantics (TCX_NEXT always); ring sized to keep ≥512 events (raise to 2 MiB if needed).

- [ ] Step 1: Failing host tests: v2 event encode/decode round-trip, 512-byte payload capture, clamp at 512, truncated counter when payload_len > capture length.
- [ ] Step 2: Run host-tests — fail.
- [ ] Step 3: Implement ABI v2 + configurable length; update userspace validate/normalize; bump ring if needed.
- [ ] Step 4: `cargo test --manifest-path ebpf/hydra-ebpf/host-tests/Cargo.toml` + `-p hydra-ebpf-common` + `-p hydra-guard` pass; commit.

### Task 4: Flows — bidirectional stream window accumulator

**Files:**
- Modify: `apps/hydra-guard/src/flows/table.rs` (per-flow per-direction bounded contiguous window: in-order segments append to a 16 KiB sliding buffer; when extended, emit `MessageEvent` with `state: Partial`, new reason `stream_window`, payload = window content, `coverage` carries window bounds; retransmit/overlap/gap handling unchanged; gap → window reset marker event `Loss { reason: sequence_gap }` and window cleared)
- Modify: `apps/hydra-guard/src/config/mod.rs` (`capture.stream_window_bytes` 0=off | 1..=16384, default 4096)
- Test: `apps/hydra-guard/src/flows/tests.rs`

**Interfaces:**
- Produces: `MessageEvent { reason: "stream_window", payload: Arc<[u8]> (sliding window), payload_len, truncated_bytes (bytes evicted beyond window) }`; both directions independently; UDP unchanged (datagrams already complete units).
- Preserves: existing per-segment emission semantics and all ~28 flow tests.

- [ ] Step 1: Failing tests: (a) two in-order segments merge into one window payload; (b) direction separation (request+response windows independent); (c) window eviction sets truncated_bytes, oldest bytes dropped; (d) sequence gap clears window + Loss event; (e) window_bytes=0 disables (no window events); (f) existing tests pass unchanged.
- [ ] Step 2: Run — fail.
- [ ] Step 3: Implement in `table.rs` (window struct beside reassembler; not a synthetic full-message claim — window bounds are explicit).
- [ ] Step 4: Tests pass; commit.

### Task 5: Guard — rule coordinator + OBSERVE diagnostic evaluation

**Files:**
- Modify: `contracts/hydra/guard/v1/guard.proto` (add `ApplyRuleSnapshot(hydra.proxy.v1.ApplyRuleSnapshotRequest) returns (hydra.proxy.v1.ApplyResult)` to `GuardControl`; append `INSPECTION_MODE_INLINE = 5` to the common inspection-mode enum in proxy.proto — additive, existing values unchanged)
- Modify: `crates/hydra-wire/src/lib.rs` (mode enum conversion, rule snapshot passthrough conversion), `apps/hydra-guard/src/grpc/snapshot.rs`, `apps/hydra-guard/src/inspection/{mod.rs → +evaluate.rs}` (new `evaluate.rs`)
- Modify: `apps/hydra-core/src/infrastructure/guard_client/mod.rs` (apply rules after services, reconcile loop), `apps/hydra-core/src/infrastructure/backends/mod.rs` (route guard+inline-scoped rules)
- Test: `apps/hydra-guard/src/inspection/tests.rs` (new), `apps/hydra-core/src/infrastructure/guard_client/tests.rs`, wire conversion tests

**Interfaces:**
- Produces: Guard holds compiled `CompiledSnapshot` per applied generation (atomic swap under coordinator mutex, off IO path); `inspection::evaluate.rs` consumes `MessageEvent` stream from capture pipeline → builds `EvaluationContext`-shaped inspection context with `raw.bytes` + `payload_truncated` → engine evaluate → per-rule hit counters (atomic u64 map keyed (generation, rule_id)) + `RuleHit` records persisted to history metadata; OBSERVE mode: never enforces; INLINE mode: verdicts (Task 6).
- Wire: `ApplyRuleSnapshotRequest` reused verbatim from proxy.proto (no clone, no renumber); Core partitions rules via existing `backends::rules_for` — guard services get rules whose backend matches; proxy converters reject rules carrying `Action::DropPacket`/inspection spec (typed error, not silent strip).
- Preserves: `supported_inspection_modes` now `["observe", "inline"]` when NFQUEUE compiled; strict never advertised (existing test stays).

- [ ] Step 1: Failing tests: (a) wire conversion round-trips rule snapshot incl. DropPacket + inspection; (b) proxy conversion rejects DropPacket rule; (c) Guard applies snapshot → `GetStatus.applied_rules_revision` reflects it; (d) scripted-ring capture + applied rule matches a synthetic message → hit counter increments; truncated message → Unknown counted, no hit; (e) mode enum append converts old values unchanged.
- [ ] Step 2: Run — fail.
- [ ] Step 3: Implement proto (both files), wire conversions, Guard coordinator (state/LKG: rules in existing `last-good.json` envelope under new key, size-bounded), inspection evaluator, Core reconcile routing.
- [ ] Step 4: `cargo test -p hydra-wire -p hydra-guard -p hydra-core` pass; `./scripts/check-contracts.sh` pass; commit.

### Task 6: Guard — NFQUEUE INLINE enforcement

**Files:**
- Create: `apps/hydra-guard/src/enforcement/inline/{mod.rs,backend.rs,ruleset.rs,queue.rs,lifecycle.rs}` (+ fake backend for tests in `backend.rs` cfg(test))
- Modify: `apps/hydra-guard/src/enforcement/mod.rs` (sibling to capture attachment manager), `apps/hydra-guard/src/config/mod.rs` (`[inline] enabled, queue_start, queue_len_default 128 max 256, payload_budget_4MiB, units_64`), `crates/hydra-domain/src/backend.rs` (`InspectionMode::Inline` availability tied to compiled feature; capability: PacketPayload/Datagram scopes + DropPacket + SynchronousEnforcement for GUARD_INLINE)
- Modify: `Cargo.toml` (workspace): add `nfq = "0.2"` to hydra-guard (direct netlink, no libnetfilter_queue dependency — verify at implementation; if the crate requires kernel headers only, fine)
- Test: `apps/hydra-guard/src/enforcement/inline/tests.rs` (new)

**Interfaces:**
- Produces: `InlineBackend` trait: `probe() → QueueFacts`, `install_selectors(plan) → Result`, `verdict(ticket, accept|drop)`, `remove_all()`. `ruleset.rs` runs fixed-path `nft -j` subprocess with generated JSON batch: owned `inet hydra_inline_<instance>` table, INPUT/OUTPUT base chains priority 10 (+ FORWARD chain ONLY for scopes classified `forwarded` = explicit container local_address in docker bridge ranges present in the service scope), queue rules matching interface+local addr+proto+port → `queue num N bypass`; activation lease (nft named counter + 3 s timeout, refreshed 500 ms). `queue.rs`: per-queue worker (bounded: ≤2 queues concurrent evaluation, 64 admitted units / 4 MiB), parse skb payload (bounds-checked), evaluate compiled snapshot INLINE rules (scope packet_payload/datagram, direction from hook+local addr, DropPacket → NF_DROP else NF_ACCEPT; one verdict per ticket, never batched across outcomes). Backend-unavailable → allow (fail-open) with honest loss counter; inspection error while alive → rule fallback (allow/deny per spec).
- Non-claims (documented in module docs + UI text): no first-response guarantee; TCP retransmission re-inspected; DropPacket ≠ connection close; fragments/GSO-truncated → typed incomplete → rule `on_incomplete` disposition.
- Preserves: capture TCX programs untouched; no packet rewrite ever; verdict submission counted separately from receipt.

- [ ] Step 1: Failing tests with fake backend: (a) selector plan generated for local scope (INPUT) and forwarded scope (FORWARD) — JSON asserted; (b) payload match → drop verdict submitted exactly once per ticket; (c) non-matching → accept; (d) engine unavailable → accept + `unavailable_allow` counter; (e) admission full → immediate fallback disposition; (f) rule on_incomplete=deny + truncated payload → drop; (g) lease lifecycle: refresh, expiry removes selectors, crash simulation → `remove_all` idempotent; (h) strict/fast rules refused in inline compile.
- [ ] Step 2: Run — fail.
- [ ] Step 3: Implement modules; real backend behind `inline` feature, compiled in default Linux build.
- [ ] Step 4: `cargo test -p hydra-guard` pass (fake backend); `cargo build -p hydra-guard --features kernel,inline` compiles; commit.
- [ ] Step 5: Live-loopback smoke (authorized): attach to `lo`-scoped synthetic service, nc traffic, assert drop of matching payload + survival of non-matching; kill -9 Guard → traffic flows again ≤5 s. Record evidence. (Isolated, synthetic, local.)

### Task 7: Python checkers — shared extraction (minimal)

**Files:**
- Create: `crates/hydra-request-checkers/src/{lib.rs,ipc.rs,supervisor.rs}` — extract from `apps/hydra-proxy/src/request_checks/{mod.rs,worker.py}`: worker spawn (env clear, seccomp-confined worker.py reuse, persistent slot, 2 s restart delay, timeout kill/reap), length-prefixed IPC codec; `worker.py` copied verbatim into the crate (include_str! served to spawn).
- Modify: `apps/hydra-proxy/src/request_checks/mod.rs` — delegate spawn/IPC to the crate (public behavior preserved; old tests unchanged)
- Modify: `apps/hydra-guard/src/inspection/evaluate.rs` — PYTHON filter_type: extension continuation → checker worker with same IPC; timeout → typed `Timeout` → rule `on_error` disposition; ≤2 workers, 192 MiB pool envelope, deadline default 20 ms
- Test: `crates/hydra-request-checkers/tests/`, Guard evaluate tests

**Interfaces:**
- Produces: `hydra_request_checkers::{IpcCodec, WorkerSlot, spawn_worker(script_bytes, limits)}`; Proxy `Checker` keeps its public shape; Guard gets `filter_type: python` rules executing `check(context)->bool` mapped to Match/NoMatch/Unknown.
- Preserves: Proxy request-checker e2e tests pass unchanged.

- [ ] Step 1: Failing tests: codec round-trip/oversize rejection; supervisor timeout-kill (sleeping script); Proxy existing tests pass with delegate.
- [ ] Step 2: Run — fail.
- [ ] Step 3: Extract + delegate + Guard continuation (bounded outstanding frames).
- [ ] Step 4: `cargo test -p hydra-request-checkers -p hydra-proxy -p hydra-guard` pass; commit.

### Task 8: Core — Traffic Explorer integration for Guard capture

**Files:**
- Modify: `apps/hydra-core/src/modules/traffic/capture_body.rs` (route by provenance: guard-derived messages → `GuardDiagnostics.GetCaptureBody` via new `guard_client` call; proxy-derived unchanged), `apps/hydra-core/src/infrastructure/guard_client/mod.rs` (get_capture_body), `apps/hydra-core/src/modules/traffic/ingest/projection.rs` (store inspection hit summary per message: rule ids, action, verdict)
- Modify: `contracts/openapi.yaml` (message DTO: `inspection: {hits: [{rule_id, action, matched}], unknown_reason?}` additive), regenerate `frontend/src/generated/`
- Test: `apps/hydra-core/src/modules/traffic/tests.rs` (new: guard body routing, hit projection round-trip, binary NUL payload round-trip)

**Interfaces:**
- Produces: `GET /api/v1/traffic/messages/{id}/body` serves Guard-captured prefixes (binary-safe octet-stream, X-Hydra-* headers unchanged); message rows carry `inspection.hits` for UI badges; sensitive read audit preserved (existing audit on body reads extended to guard path).
- Preserves: proxy body path byte-identical behavior; DEFAULT_BODY_LIMIT unchanged.

- [ ] Step 1: Failing tests (three above).
- [ ] Step 2: Run — fail.
- [ ] Step 3: Implement + `cargo run -p hydra-core -- openapi` regen + `scripts/check-contracts.sh`.
- [ ] Step 4: Tests pass; commit.

### Task 9: Frontend — Traffic Explorer + filtering status

**Files:**
- Modify: `frontend/src/features/traffic/{FlowConversation.vue,HttpMessage.vue,CaptureBytes.vue}` (hex render already exists in FlowCapture — reuse for binary guard payloads; hit badges from `inspection.hits`; guarantee banner text: "Packet-level enforcement: split messages may pass; previous bytes remain delivered")
- Modify: `frontend/src/features/filters/` (FilterEditorDialog: type select regex/python, scope/direction/on_incomplete/on_error controls for guard+inline services; action `drop_packet` option shown only for guard-inline services; STRICT_RESPONSE stays disabled with gate text)
- Modify: `frontend/src/features/services/` guard backend section (inspection mode select gains `inline` when status reports support)
- Test: extend `frontend/src/features/services/forwarding.test.ts`-style unit tests: `filters` draft validation tests (scope/action compatibility, guarantee text presence)

**Interfaces:**
- Consumes: Task 8 DTO fields; `GET /api/v1/system/guard` (extend `supported_inspection_modes` — already exists).
- Produces: UI cannot save unsupported combos (packet_payload scope + Block action → rejected client+server side).

- [ ] Step 1: Failing bun tests for filter draft validation (new combo rules).
- [ ] Step 2: Run — fail.
- [ ] Step 3: Implement components (shadcn-vue only, no new design).
- [ ] Step 4: `bun test` + `bun run build` pass; commit.

### Task 10: Operator integration harness + measurements

**Files:**
- Create: `tests/operator/guard-filtering/{run_tests.sh,fixture_service.py,traffic_gen.py,test_filtering.py,test_failures.py,measure.py}`
- Modify: `docs/guard-live-lab-check.md` (results), `docs/DECISIONS` → `DECISIONS.md` (entry: scope, NFQUEUE approval, local-test authorization amendment, guarantees)

**Interfaces:**
- Consumes: deployed Core+Guard on isolated namespace; synthetic TCP echo + UDP echo services on host and in Docker (`docker run` on an internal bridge, published port) — existing services untouched.

- [ ] Step 1: Harness: starts Core+Guard (dev build) with synthetic service configs; asserts (a) TCP/UDP synthetic traffic visible in Traffic Explorer (API), (b) binary payload (NUL/0xFF) round-trips hex-exact, (c) regex rule drops matching TCP packet (NFQUEUE, live verdict — measure with tcpdump that matched payload never reaches service), (d) UDP datagram match dropped, (e) split-TCP pattern demonstrates packet-only limitation (two-segment pattern passes — documented behavior asserted, not a bug), (f) python checker timeout → fallback per policy, (g) queue exhaustion (flood) → fail-open + counted, (h) kill -9 guard → service reachable again ≤5 s, selectors gone, (i) live rule enable/disable without Guard restart (revision apply mid-traffic), (j) Docker topology: forwarded-scope service filtered via FORWARD queue; INPUT/OUTPUT-only misconfiguration detected and reported unsupported.
- [ ] Step 2: Measurements (measure.py): capture-only vs capture+observe-eval vs capture+inline (10 regex rules) — p50/p99 added latency via service-side timing, Guard RSS, CPU%, queue high-water, drop/accept counts, loss counters. 60 s runs, 3 repeats.
- [ ] Step 3: Run on dev host; record results in `docs/guard-live-lab-check.md` (NOT RUN for anything unmet — never PASS).
- [ ] Step 4: Commit harness + docs.

### Task 11: Docs, contracts, final verification

**Files:**
- Modify: `DECISIONS.md`, `SPEC.md` §15 (INLINE semantics + packet-vs-message guarantee wording), `docs/guard-content-filtering-audit.md` status update, `REPOSITORY_STRUCTURE.md` (new crate + guard modules), `frontend/src/generated/` regen check

- [ ] Step 1: `cargo fmt --all --check`, `cargo clippy --workspace --all-targets -- -D warnings` (baseline-tolerant per existing lints), `./scripts/check-contracts.sh`, full `cargo test --workspace --locked` (compare vs baseline counts; pre-existing flake `ws_tests::pause_stops_pushes` documented in DECISIONS053 not counted as regression if it alone fails).
- [ ] Step 2: Update docs; commit; final report with measured numbers.
