# Report remediation and Traffic workflow implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Correct defensive behavior in the supplied review and deliver the approved operator workflow.

**Architecture:** Guard owns observation, bounded packet decisions and raw history. Core owns SQLite, policy and authenticated APIs. One integrator publishes shared contracts and generated clients.

**Tech Stack:** Rust stable, Tokio, tonic/prost, axum, SQLite, Vue 3, TypeScript, Bun.

**Spec:** `docs/superpowers/specs/2026-12-12-report-remediation-and-traffic-design.md` at `7495ce2`.

## Global Constraints

- Baseline `0551fb7`. GLM-5.3-Flash workers. Read `REPOSITORY_STRUCTURE.md`; preserve Core + Guard only, separate desired/applied state, actor audit, strict mode gates, bounded memory/storage and explicit loss. No production container changes.
- Paths below use `G=apps/hydra-guard/src`, `C=apps/hydra-core/src`, `M=C/modules`, `T=M/traffic`, `F=frontend/src/features`, `I=G/enforcement/inline`, `S=crates/hydra-capture/src/spool`. Integrator owns `contracts/hydra/guard/v1/guard.proto`, migrations, generated snapshots, `DECISIONS.md` and `docs/report-remediation.md`. Workers never stage unrelated files. Runtime, network and e2e only on authorized team1.
- Each card uses the same five-step gate: write named regression with the given oracle → run and record RED → implement in listed paths → run the same suite GREEN → integrator checks diff and commits by card. Commands: `R(pkg,filter) = cargo test --locked -p <pkg> --lib <filter>`; `B = bun test --cwd frontend --only-failures`. Only failed behavior counts as RED; for stale claims record contrary evidence instead. `REPORT.md` references use section numbers for findings, `R1…43` for recommendations, `V1…10` for manual checks.

## Review Focus

1. Partially acknowledged unreadable active segment: replay resumes without skipping unseen records (1).
2. Rejected live update after a valid activation: previous lease, policy and revision survive (3).
3. Missing or expired object outside the current list: no unrelated bytes on a shared URL (10).
4. A byte sequence straddles a loss boundary: never invent a match (13).
5. Late detection under quota pressure: retain only available context with truthful loss markers (14).

---

### Task 1: Durable capture (critical 3–4, R1–2,11,33; V3)

**Files:** `S/{writer,recovery,admission,mod,format,tests}.rs`. **Interfaces:** keep replay/ACK signatures, surface poisoned writer separately from full admission.
- [ ] `quarantine_after_partial_ack`: ACK earlier records, quarantine unreadable segment, verify surviving replay IDs, active quota recovery, restart after failed state save. Mutate record lengths/checksums; no panic.
- [ ] RED → adjust logical head, rotate/quarantine active metadata with exact quota accounting, roll back `resolved_through`, bound writer failure reporting → GREEN `R(hydra-capture,spool)` → commit.

### Task 2: Verdict correctness (1,6; R3,22–24,28)

**Files:** `I/{mod,queue,tests}.rs`, `G/inspection/rules.rs`, `crates/hydra-filter-engine/src/{capability,lib,rate}.rs`. **Interfaces:** rule snapshot application, packet fallback and `InlineVerdict` retain current types.
- [ ] `udp_drop_datagram_is_terminal`, `incomplete_python_respects_direction`, `unknown_allow_does_not_shadow_match`, `stale_snapshot_is_rejected`: assert UDP drop, no TCP downgrade, applicable deny, lower match, only identical retries accepted. Check padded IP data and exhausted rate state separately.
- [ ] RED → correct packet bounds, rule ordering, capacity outcomes and supported policy mapping; reject unsupported guarantees → GREEN `R(hydra-guard,enforcement)` and `cargo test --locked -p hydra-filter-engine` → commit.

### Task 3: INLINE lifecycle (2,5,7–8; R3–6,16,29; V1–2)

**Files:** `I/{lifecycle,backend,ruleset,tests}.rs`, `G/{capture/supervisor,grpc/control}.rs`. **Interfaces:** `InlineLifecycle::update(&self, scopes: &[InlineScope]) -> Result<QueueFacts, InlineError>`; coordinated capture apply.
- [ ] `rejected_update_preserves_active_state`: force validation, bind, refresh, publication and teardown failures; assert prior state and revision or explicit degraded status when rollback fails. No lazy rebind after deactivate. Exercise failed verdict ownership without duplicate submissions.
- [ ] RED → preflight, commit or restore, decouple worker waits, clear dead engine, surface queue loss and live state. Confirm actual lease semantics under V1 before changing nft statements → GREEN `R(hydra-guard,inline)` → commit.

### Task 4: Flow identity, checker and diagnostics (R21,25–26; V5)

**Files:** `G/{flows/table,inspection/python,grpc/diagnostics}.rs`, `crates/hydra-request-checkers/src/supervisor.rs`.
- [ ] `repeated_tuple_never_reuses_live_generation`, `duplicate_prefix_with_missing_tail_breaks_window`: exceed tombstone capacity with one tuple; verify unique IDs and no cross-gap match. Assert missing diagnostic actor refused and bounded checker restart rate.
- [ ] RED → fix generation, gap and late packet accounting, rotating slots, safe program identity, IPC error categorization and spawn budgets → GREEN `R(hydra-guard,flows)`, `R(hydra-guard,python)`, `cargo test --locked -p hydra-request-checkers` → commit.

### Task 5: Capture health (9; R13–16,20,27; V4; after 3)

**Files:** `G/capture/{kernel/aya,manager,supervisor}.rs`, `G/grpc/control.rs`, `ebpf/hydra-ebpf/src/capture.rs`, `crates/hydra-ebpf-common/src/lib.rs`, `C/api/guard.rs`.
- [ ] `missing_counters_are_not_zero`, `outside_scope_is_not_loss`: distinguish unavailable, unrelated traffic, apply gaps and genuine loss; assert preview setting honored, cleanup evidence retained and timed-out drains stopped.
- [ ] RED → publish configuration/generation consistently, preserve map read failures and activation facts via additive status fields; version any changed kernel ABI → GREEN `R(hydra-guard,capture)` and kernel+inline checks → commit.

### Task 6: Mirror isolation (R12,30–33)

**Files:** `G/capture/mirroring/{engine,record,sink/archive}.rs`, `M/mirroring/{service,repository,http}.rs`.
- [ ] `mirror_inflight_is_charged`, `stale_apply_has_no_disk_effect`, `mirror_time_is_unix_ms`: prove fair progress, no I/O under queue lock, bounded malformed frames, retryable failed writes, no chmod on existing roots, no zero clock fallback or seconds in ms columns. Check mutation Origin.
- [ ] RED → fix bounded scheduling, archive accounting, clock, revision gating and origin validation → GREEN `R(hydra-guard,mirror)` and `R(hydra-core,mirror)` → commit.

### Task 7: Defensive Core limits and audit (10; R7–9,17–19,38; V6)

**Files:** `M/auth/mod.rs`, `C/api/static_files.rs`, `C/infrastructure/{db/mod,host_packages}.rs`, `M/flags/{mod,script_http,script_config}.rs`, `M/farm/runtimes/chunks.rs`.
- [ ] `login_budget_isolated`, `frame_ancestors_denied`, `output_is_bounded`: successes don't exhaust other users, unknown accounts get equivalent work, 429 is distinct; check redacted errors, audit provenance and bounded log retention.
- [ ] RED → bound auth and package output, add response protection, expose quota/config degradation, audit pruning and sanitize API errors. Record restricted execution/collection changes separately → GREEN `R(hydra-core,auth)`, `R(hydra-core,flags)` and relevant resource tests → commit.

### Task 8: Traffic integrity (11; R10,34–37; V9–10)

**Files:** `T/{retention,repository,tests,ws/subscribe,ws/session,ws/searching,ingest/probe_trace}.rs`.
- [ ] `evict_one_message_keeps_other_markers`: retain two of three markers; assert timestamp in milliseconds, bounded loss conversion, no missing-time bypass, and missing selection emits `flow_unavailable`.
- [ ] RED → remove flow-wide cascade, use proper clock and bounded trace, audit sensitive reads and rejected search attempts → GREEN `R(hydra-core,traffic)` → commit.

### Task 9: Editor and reconnect (12; R41; V7–8)

**Files:** `F/filters/ruleBuilder.ts`, `F/traffic/{liveSocket.ts,TrafficPage.vue}`, tests under `frontend/tests/`.
- [ ] `negated_direction_roundtrip`, `reauth_keeps_pages`, `reconnect_reloads_messages`: preserve NOT scope and finite double values; distinguish same-connection ready from new connection, expire stale requests and reload exactly once.
- [ ] RED → repair editor AST and socket request lifecycle → GREEN `B` → commit.

### Task 10: Shareable views and local sample scratchpad (after 8–9)

**Files:** `frontend/src/app/router/index.ts`, `F/{traffic/TrafficPage,filters/FiltersPage,farm/FarmPage,farm/SampleScratchpad}.vue`, `F/traffic/objectLinks.ts`.
- [ ] `object_link_roundtrip` covers reserved characters, sign-in, reload, unavailable IDs, back/forward. `sample_json_is_local` verifies inert text, malformed JSON errors and reset on exit.
- [ ] RED → `objectLink(kind: 'traffic'|'filters', id: string): string` uses encoded hash routes and existing authenticated ID reads, no payload in URL. Add a separate text/JSON scratchpad capped at 64 KiB without execution, persistence or network → GREEN `B` → commit.

### Task 11: Size filter (after 2,8–9)

**Files:** `I/{queue,mod}.rs`, `G/telemetry/mod.rs`, `T/{ingest/projection,repository,ws/session}.rs`, `F/{filters/fieldCatalog.ts,traffic/TrafficQuery.vue}`.
- [ ] `original_payload_size_survives_truncation` uses zero, missing, exact inclusive limits and packets on opposite sides of range in one flow (must not match).
- [ ] RED → populate `packet.size` and propagate optional `min_packet_bytes` / `max_packet_bytes` unsigned bounds for same-packet filtering in snapshot/live results. Refuse reversed ranges → GREEN Guard/Core and `B` → commit.

### Task 12: Real decoder profiles (after 4)

**Files:** `crates/hydra-domain/src/`, `M/services/http.rs`, `crates/hydra-wire/src/lib.rs`, `G/inspection/framing.rs`, `G/telemetry/mod.rs`, `F/services/ServiceForm.vue`.
- [ ] `framing_split_gap_and_oversize`: split valid frames, bound pending state, reset per direction on gaps, preserve bytes and reject impossible lengths. Verify existing profiles on captured data.
- [ ] RED → additive service configuration for `delimiter`, `fixed_size`, `length_prefix`, parameters for delimiter bytes, frame length, offset/width/endian/header semantics. Use 8192-byte frame cap, 1–64 delimiter bytes, 1/2/4/8-byte widths. Only offer supported tuples in dropdown → GREEN domain/wire, Guard/Core service tests and `B` → commit.

### Task 13: Bounded search (after 8–9, integrate 14)

**Files:** `T/{search,search_tests,ws/commands,ws/searching}.rs`, `F/traffic/{GlobalSearch.vue,liveSocket.ts}`.
- [ ] `search_modes_keep_literal_default`, `hex_matches_only_contiguous_bytes`: malformed regex/hex rejected, binary zero and non-UTF8 match; never cross missing ranges, directions or datagrams. Check cursor progress and audit on timeout.
- [ ] RED → optional `mode: text|regex|hex`, bounded Rust regex, exact hex pairs, 5000 rows / 750 ms / 32 MiB scan; search only retained original bytes for hex. Return coverage and resumable cursor → GREEN `R(hydra-core,search)` and `B` → commit.

### Task 14: Flagged-stream protection in Core (after 8,13; replaces the Guard archive design)

**Files:** `T/{retention,repository,ingest/projection,ingest/tests,text,ws/session}.rs`, `F/traffic/{terminal.ts,terminalColors.ts,FlowConversation.vue}`.

**Operator amendments:** Guard observes only the first 512 bytes of each packet and Core already stores them, so there is no Guard disk archive and no pre-detection RAM pool. The trigger is the configured flag pattern matched in Core.

- [ ] `flag_pattern_marks_a_stream_without_a_submission`, `flagged_stream_keeps_head_and_tail`, `unflagged_stream_evicts_as_before`: a stored message matching the pattern marks the flow (`has_flag`) and creates no flag/submission row; under quota pressure a flagged flow keeps its first 512 KiB and last 512 KiB in arrival order (no overlap) and the middle is evicted first; flagged rows count against the same per-service budget; a budget smaller than 1 MiB keeps as much head and tail as fits, reported explicitly.
- [ ] RED → additive Core-only marking at ingest plus head-and-tail-aware retention, with the marked state persisted so it survives restart → GREEN `R(hydra-core,traffic)` → commit.
- [ ] `highlight_covers_the_retained_stream`: viewer text and flag highlight cover the whole retained 1 MiB instead of 256 KiB / 64 KiB, with retained and observed totals shown → RED → GREEN `B` → commit.

### Task 15: Integration and evidence

- [ ] Track removed/refuted/unreachable findings (including 13, R39–40,42–43) and every live disposition in `docs/report-remediation.md`. Regenerate and diff-check OpenAPI, protobuf consumers and frontend bindings. Run `cargo fmt --all -- --check`, `cargo check --locked --workspace --all-targets`, `cargo clippy --locked --workspace --all-targets -- -D warnings`, `cargo test --locked --workspace`, `sh scripts/check-contracts.sh`, `python3 scripts/check-architecture.py`, `python3 scripts/generate-frontend.py --check`, `B`, `bun run build` in frontend. Expected: no failures.
- [ ] Run authorized isolated team1 pair smoke, browser and manual checks V1–10 where possible. Record **NOT RUN** otherwise. Review final diff and commit evidence separately.
