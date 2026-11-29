# Visible Traffic Capture — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Status: READY FOR EXECUTION.** The user approved the design on 2026-11-28 ("yes implement it") and
explicitly asked for implementation without a further approval gate. The design's remaining
"engineering sign-off" items are resolved in this plan as engineering calls (see
[Engineering-call defaults](#engineering-call-defaults-adopted)). PD-1 is out of scope.

**Goal:** Make captured traffic visible as raw bytes independent of parser success, by retaining the
entire HTTP message prefix (up to the approved 8 MiB cap), re-parsing it from byte 0 on bounded
workers, and delivering parsed results over a durable, replayable spool.

**Architecture:** Two layers. L1 boundary framing runs incrementally on the relay task (O(new bytes),
boundaries only). L2 re-parses the accumulated prefix from offset 0 on a bounded worker pool at
geometric milestones plus one mandatory final pass. Bytes live in a Proxy-owned capture store (RAM
tier ≤256 KiB, disk above it) with crash-safe append/recovery; parsed events travel on a live side
path plus a bounded, fsynced spool whose ACK is a Core SQLite watermark committed with
`synchronous=FULL`. Core stores one latest-only row per message and serves bounded, authenticated,
audited body fetches. Relay bytes, framing, filtering, enforcement and forwarding behaviour are
unchanged.

**Tech Stack:** Rust stable (edition 2024), Tokio, tonic/prost, axum, rusqlite (bundled, WAL),
`httparse`, `crc32c`, zstd via existing `hydra-compression`, Vue 3 + TypeScript + bun tests.

**Spec:** `docs/superpowers/specs/2026-11-28-heavy-load-streaming-capture-design.md`
(status APPROVED, SHA-256 `e0872bcf89ca09282428b31c9c3d8a745bde6f47ebb3ffc006ee022b221fba21`).
Read the spec's §5.9.1 ("Visible traffic": raw bytes first), §5.3–§5.5 (capture/store/schedule),
§8 (terminal barrier), §9 (durable spool), §10 (Core ingest/read model), §11 (contracts), §13
(bounds), §16 (verification). The spec is the authority; this plan is its execution order.

---

## Global Constraints

Copied verbatim from the approved spec. Every task implicitly includes these.

- `MAX_MESSAGE_BYTES = 8 * 1024 * 1024 = 8,388,608` bytes **per HTTP message** (not per flow, not
  per connection). Above it: stop appending, keep framing counters, `incomplete`,
  `reason="message_cap"`, `entire_parse=false`, relay unchanged. Exactly at the cap the final parse
  is allowed.
- Exactly two always-running binaries; no third daemon; no Core↔Proxy Cargo dependency; Core is the
  only SQLite and migration owner; Proxy owns only its private store/spool/history files.
- Relay bytes are byte-exact and forwarded unchanged. Capture is observational: capture events and
  previews never trigger `block`, `drop_connection`, `drop_datagram`, or a request checker. The
  request-checker `framing_failure` policy, flag substitution/restoration, and all current
  fail-open/fail-closed decisions are unchanged. PD-1 is not implemented or decided here.
- **"Visible traffic" = raw captured bytes first.** Bytes are viewable regardless of parser support,
  parser failure, `opaque`, or `incomplete`. Parsed fields are supplemental. Expired/evicted bytes
  are reported as `expired`/`evicted` with the last known `wire_bytes`, never as "no traffic". No new
  access surface: the same authenticated users, the same audit, the same bounded body route; no
  anonymous/bulk-PCAP/cross-service bypass.
- L1 boundary framing is O(new bytes) on the relay task. Per-TCP-chunk reparse on the relay task is
  forbidden. L2 runs only on bounded blocking workers, starts at byte 0, and reads through a bounded
  window.
- Geometric thresholds (`B0 = 4 KiB`, then doubling) are the **only** trigger for non-final passes.
  The 250 ms value is a coalescing gate; it never creates a pass. Total reparse per message is
  `< 3n`. A timer may only re-send an already published preview; it never schedules a pass.
- `final` requires both fences: `durable_prefix >= L1 final length` and a successful full-prefix
  parse. fsync failure, cap, eviction, queue-full, window-limit, or parse failure ⇒
  `incomplete`/`opaque`/`unavailable`, never `final`.
- Request and response directions are independent: one direction's failure never disables the other.
  `flow_closed` is emitted only after both directions finish or on flow-wide termination.
- Every queue/buffer/table/quota is bounded in **count and bytes**. Overload is counted and visible.
  No unbounded in-memory "seen IDs" set, no per-packet SQLite rows, no full raw stream over gRPC.
- Blocking I/O (append/fsync/unlink/reparse) never runs on Tokio worker threads; permits are acquired
  **before** spawning.
- All bound values are those in spec §13 (listed again under
  [Engineering-call defaults](#engineering-call-defaults-adopted)). Do not invent different limits.
- Wire/OpenAPI changes are additive and capability-gated; generated protobuf is never hand-edited;
  `contracts/openapi.yaml` is regenerated from handlers and diff-checked.
- Every mutation and sensitive read has actor provenance and audit metadata; no author from client
  input.
- **Repository preservation:** the working tree contains unrelated user work (see
  `Preserved user work`). Never `git add -A`, `git commit -a`, `git stash`, `git reset`,
  `git checkout`, `git clean`, or create branches/worktrees. Stage only the exact paths a task owns.
  Never commit `.github/workflows/ci.yml`, `DECISIONS.md`, `crates/hydra-protocol-runtime/src/utf8.rs`,
  `docs/HANDOFF.md`, `docs/traffic-workspace.md`, `frontend/src/features/traffic/TrafficPage.vue`,
  `frontend/src/features/traffic/workspaceState.ts`,
  `frontend/tests/workspace-state.test.ts`, `tests/e2e/browser_streams_workspace.py`,
  `tests/e2e/utf8_dense_telemetry.py`, `crates/hydra-protocol-runtime/tests/utf8_density.rs`, or any
  path under `ad-test/`, `scratch/`, `plugins/examples/crypter-grpc/`, `.VSCodeCounter/`.
  Do not edit the approved design document.
- No VM, deployment, service restart, or team-1 interception change.

### Preserved user work (verified 2026-11-28, HEAD `c253b7b6a6897e70db5d16f012bd9a33d2445e83`)

Tracked dirty: `.github/workflows/ci.yml`, `DECISIONS.md`,
`crates/hydra-protocol-runtime/src/utf8.rs`, `docs/HANDOFF.md`, `docs/traffic-workspace.md`,
`frontend/src/features/traffic/TrafficPage.vue`, `tests/e2e/browser_streams_workspace.py`.
Untracked: `.VSCodeCounter/`, `IDEA.md`, `ad-test/`,
`crates/hydra-protocol-runtime/tests/utf8_density.rs`, `docs/CTF_SANDBOX_WORKLOG.md`,
`docs/superpowers/specs/2026-11-28-heavy-load-streaming-capture-design.md`,
`docs/team1-capture-verification.md`, `frontend/src/features/traffic/workspaceState.ts`,
`frontend/tests/workspace-state.test.ts`, `plugins/examples/crypter-grpc/`, `scratch/`,
`tests/e2e/utf8_dense_telemetry.py`.
Baseline record: `/tmp/opencode/visible-traffic-baseline.md`; user-work diff:
`/tmp/opencode/visible-traffic-user-work.patch` (SHA-256
`2fdd5cfc32627d9544dda53cc8880823f56e098be2681a54cbd8f6a2613ec49a`).

Because three task-relevant files are user-dirty, this plan routes around them:

| Design intent | Dirty file | Plan instead |
| --- | --- | --- |
| UI raw viewer | `frontend/src/features/traffic/TrafficPage.vue` | extend clean `FlowConversation.vue` / `HttpMessage.vue`; new components; do not touch `TrafficPage.vue` |
| Streams e2e | `tests/e2e/browser_streams_workspace.py` | new `tests/e2e/visible_traffic.py` |
| ADR index append | `DECISIONS.md` | new `docs/adr/ADR-C-capture-rework.md`; index append is a documented follow-up for the user |
| CI wiring | `.github/workflows/ci.yml` | `scripts/check-visible-traffic.sh`; CI wiring documented as follow-up |

### Coordination with concurrent work

A baseline agent may hold the Cargo build lock and run workspace builds while this plan executes.
Do not kill other processes, do not run `cargo clean`, and do not change workspace-wide dependency
versions. If a `cargo` command blocks on the lock, wait and retry; if it fails with a lock timeout,
report it and continue with the next read-only step.

---

## Review Focus

Five input classes the spec implies but no single task's happy-path test covers. Each has a pinned
test in the task that owns the code.

1. **A response larger than the old 64 KiB limit, delivered in tiny chunks** — must produce one
   `final` message whose prefix is the whole message and whose reparse started at byte 0.
   Pinned: Task 3 `full_prefix_reparses_large_response_from_zero`, Task 7
   `relay_exact_bytes_with_100k_response_capture`.
2. **Traffic the parser cannot handle (smuggling shapes, cleartext h2, TLS passthrough, opaque
   overflow)** — raw bytes must stay visible and the other direction must keep working; no empty
   screen and no silent decoder disable. Pinned: Task 2 `smuggling_shapes_become_opaque`,
   Task 7 `one_direction_opaque_keeps_other_final`, Task 9 `opaque_message_still_shows_bytes`.
3. **Half-close / one-sided EOF** — only that direction finalizes; the other continues; close
   summaries appear for both directions. Pinned: Task 7 `half_close_finalizes_one_direction`.
4. **Crash or restart between append, fsync, metadata and unlink** — recovery must never claim
   `final`, must report `store_tail_lost`, and must republish a final with the same
   `event_id`/`revision`. Pinned: Task 4 `chunk_format_round_trips_and_detects_corruption`,
   Task 10 `replayed_final_is_idempotent`.
5. **Overload (append queue, RAM arena, worker queue, store quota, spool quota)** — explicit
   `incomplete`/`unavailable`/loss counters, relay bytes unchanged, no silent drop. Pinned: Task 4
   `ram_budget_marks_incomplete_without_blocking`, Task 5 `final_job_not_admitted_marks_incomplete`,
   Task 10 `spool_full_keeps_unacked_and_counts`.

---

## Delivery order and dependencies

| # | Task | Depends on | Ends with |
| --- | --- | --- | --- |
| 1 | Capture contracts and shared model | — | additive proto + domain/wire model, round-trip tests |
| 2 | L1 incremental boundary framing | 1 | pure framer, split-point and smuggling tests |
| 3 | L2 full-prefix parser and milestone schedule | 1, 2 | full-prefix parse + `<3n` schedule tests |
| 4 | Capture store and append pipeline | 1 | RAM+disk store, recovery, quota, TTL tests |
| 5 | Reparse workers and capture publication | 3, 4 | bounded workers, states, stale suppression tests |
| 6 | Core ingest of capture messages | 1 | projection/truncation, latest-only upsert tests |
| 7 | Proxy relay integration (first end-to-end capture) | 2, 4, 5, 6 | capture enabled on a service, `final` rows in Core |
| 8 | Bounded body fetch (Proxy RPC + Core REST) | 7 | authenticated, audited chunked body route |
| 9 | Raw-first visible traffic UI | 8 | bytes visible for `final`/`opaque`/`incomplete`/evicted |
| 10 | Durable capture spool producer | 5 | fsynced spool, sequence-on-append, recovery |
| 11 | Core durable consumer (ACK/replay/gaps) | 6, 10 | replay+tail, definitive gaps, durable ACK |
| 12 | Retention, terminal and lifecycle correctness | 7, 11 | floors/tombstones/synthetic flows/quota disposition |
| 13 | Status, config, ops and ADR record | 7, 10, 12 | counters, config validation, systemd/docs/ADR |
| 14 | Load harness, two-process smoke, crash matrix | 12 | reproducible measurements + e2e/resilience tests |
| 15 | Full verification and documentation | all | clean suite, contracts diff, honest report |

**First runnable deliverable:** Task 7 makes a real captured message appear in Core with a stable id,
state and counters; Task 8 makes its raw bytes fetchable through the authenticated API; Task 9 makes
those bytes visible in the UI with parsed fields as a supplement. Tasks 1–6 are the engine and store
that path requires — none of them adds a placeholder endpoint, a mock UI, or a user-facing route.

---

## Engineering-call defaults adopted

Spec §13 values are adopted as engineering calls (recorded as accepted ADRs in Task 13). Values not
listed here are not used.

| Bound | Value |
| --- | --- |
| `MAX_MESSAGE_BYTES` | 8,388,608 per message (user-approved) |
| `RAM_MESSAGE_THRESHOLD` | 256 KiB |
| RAM arena | 64 MiB, byte permits, RAII release |
| Capture store quota | 256 MiB global (validated 32 MiB–2 GiB) |
| Capture append queue | 256 chunks / 8 MiB, per-flow share |
| Capture store TTL | 1 h after final, or quota eviction |
| Capture workers | 2 (1–4), separate from relay and spool writer |
| Reparse job queue | 64 jobs / 8 MiB metadata |
| First threshold `B0` | 4 KiB, then geometric doubling |
| Coalescing gate | 250 ms (merges eligible passes; never creates one) |
| Reparse read window | 64 KiB |
| Blocking permits | 4 (store I/O + reparse), acquired before spawn |
| Pipeline open messages | 32 per direction |
| Body fetch chunk | ≤256 KiB per request |
| Capture content budget | 32 KiB; headers 12 KiB / 64 fields / 4 KiB value; trailers 4 KiB / 32 fields; preview 4 KiB raw + 4 KiB text; typed fields 8 KiB |
| Messages per feed | 64 (or 256 KiB consumed) |
| Request-method queue | 128 |
| Live preview coalescing | 250 ms or 4 KiB delta |
| Stale threshold | 30 s (label only, never closes) |
| Capture event encoded | 64 KiB admission guard (transport only) |
| Spool admission queue | 4 MiB / 4096 events |
| Spool quota | 64 MiB global (8–512 MiB), per-service reserve `quota / max(active_services,1)` |
| Spool segment | 8 MiB |
| Spool fsync boundary | 100 ms / 256 KiB |
| Replay/tail batch | ≤128 events / ≤256 KiB |
| Core reader queue | 64 batches / 8 MiB |
| Core WAL read pool | 2 connections, `query_only=ON` |
| Retention pass | 64 victims/service |
| Retention high-water | service limit + one batch |
| Floors/watermarks | 100,000 rows each, epoch/ACK-scoped |
| Tombstones | 100,000 rows / 24 h |
| Clock skew | 5 min, display only |

Additional engineering calls: `httparse` for one-pass header validation (raw ordered headers are
still scanned from the observed bytes); `crc32c` crate for chunk checksums (fallback: pure-Rust
Castagnoli table in `apps/hydra-proxy/src/inspection/capture/store/crc.rs` if the dependency cannot
be fetched); capture is off by default (`capture.enabled=false`) and enabled per Proxy config, per
spec §19.4; `capture_protocol_version=1` capability gate so an old Core never receives
`CaptureMessage`.

---

### Task 1: Capture contracts and shared model

**Files:**
- Modify: `contracts/hydra/proxy/v1/proxy.proto`
- Create: `crates/hydra-domain/src/capture.rs`; modify `crates/hydra-domain/src/lib.rs`
- Create: `crates/hydra-wire/src/capture.rs`; modify `crates/hydra-wire/src/lib.rs`
- Test: `crates/hydra-domain/src/capture.rs` (`#[cfg(test)] mod tests`), `crates/hydra-wire/src/capture.rs`

**Interfaces:**
- Consumes: nothing.
- Produces (exact names later tasks use):
  - `hydra_domain::capture::{MAX_MESSAGE_BYTES, RAM_MESSAGE_THRESHOLD, CAPTURE_B0, CAPTURE_READ_WINDOW, CAPTURE_PIPELINE_OPEN_MAX, CAPTURE_HEADER_BLOCK_MAX, CAPTURE_HEADER_FIELDS_MAX}`
  - `CaptureState { Started, Pending, Partial, Final, Aborted, Opaque, Incomplete }` with
    `as_str()`, `code() -> i32`, `from_code(i32) -> Option<Self>`
  - `CaptureDirection { ClientToServer, ServerToClient }` with `code() -> i32`
  - `CapturePlacement { Ram, Disk }`
  - `HeaderField { name: String, value: String }`
  - `CaptureCounters { wire_bytes, durable_prefix, entity_bytes, parsed_through, reparse_count, bytes_reparsed, body_bytes_seen, body_length: Option<u64> }`
  - `CaptureBodyRef { store_id, message_id, generation, prefix_len, placement }`
  - `PreviewMode { None, Delta, Snapshot }` with `as_str()`, `code() -> i32`, `from_code(i32) -> Option<Self>`
  - `CaptureMessage { message_id, flow_id, service_id, direction, protocol_id, message_type, state, revision, generation, prefix_len, ordinal, entire_parse, entire_parse_supported, headers, trailers, headers_truncated, trailers_truncated, preview_mode: PreviewMode, preview, preview_offset, preview_truncated, fields: BTreeMap<String, hydra_domain::FieldValue>, fields_truncated, reason, opaque_offset: Option<u64>, counters, placement, body_ref: Option<CaptureBodyRef> }`
  - `CaptureMessageId::new(flow_id: &str, direction: CaptureDirection, ordinal: u32) -> Self`, `as_string()`, `parse(&str) -> Option<Self>`
  - `hydra_wire::capture::{to_proto, from_proto, to_proto_ref, from_proto_ref}`

- [ ] **Step 1: Write the failing proto/model test**

```rust
#[test]
fn capture_message_round_trips_through_proto() {
    let message = sample_capture(CaptureState::Partial, 8192);
    let proto = hydra_wire::capture::to_proto(&message);
    let back = hydra_wire::capture::from_proto(&proto).unwrap();
    assert_eq!(back, message);
    assert_eq!(back.generation, 8192);
    assert_eq!(back.body_ref.as_ref().unwrap().placement, CapturePlacement::Ram);
}
#[test]
fn stable_message_id_is_flow_direction_ordinal() {
    let id = CaptureMessageId::new("f1", CaptureDirection::ServerToClient, 3);
    assert_eq!(id.as_string(), "f1:2:3");
    assert_eq!(CaptureMessageId::parse("f1:2:3"), Some(id));
    assert_eq!(CaptureMessageId::parse("f1:3:3"), None);
}
```

- [ ] **Step 2: Run to verify it fails**

Run: `cargo test -p hydra-domain capture && cargo test -p hydra-wire capture`
Expected: FAIL — module `capture` and conversion functions do not exist.

- [ ] **Step 3: Add the additive proto fields**

Add exactly: `HeaderField`, `CaptureState`, `PreviewMode`, `CaptureBodyRef`, `CaptureMessage`
(fields 1–32 as in spec §11.1, plus additive optional `durable_prefix = 33` and
`parsed_through = 34`); `Event.capture_sequence = 5`, `Event.spool_epoch_id = 6`,
`Event.payload.capture = 17`; `EventLoss.first_sequence = 3`, `last_sequence = 4`,
`spool_epoch_id = 5`; `StreamTelemetryRequest.capture_protocol_version = 2`,
`spool_epoch_id = 3`, `after_sequence = 4`; `ProxyStatus` capture counters at 21+; reserve nothing
else. Do not renumber existing fields. `opaque_offset = 22` is `optional uint64` so a failure at
byte 0 is distinguishable from an absent offset. Fields 33/34 are optional so an old sender's
absence reads as unknown (`0`), never as inferred durability or parse success. Do **not** add the
`AckCapture`/`GetCaptureBody` RPCs here: adding an RPC makes tonic's generated server trait require
the method, so each RPC is added in the task that implements it (Task 8 and Task 11). This keeps
`cargo check` green without a stub.

- [ ] **Step 4: Implement the domain model and wire conversions**

Domain types are pure (`serde` only). `to_proto` maps enums by `code()`; `from_proto` rejects
unknown enum values and empty ids with a typed `CaptureConversionError`. `from_proto` enforces
`prefix_len <= MAX_MESSAGE_BYTES`, `generation == prefix_len`, `preview.len() <= 4096`, and
`durable_prefix <= prefix_len`, `parsed_through <= prefix_len`. Typed `fields` use the existing
`hydra_domain::FieldValue` model and are converted through the existing wire value helpers, so
string/int/uint/double/bool/bytes/object/list values keep their type and bytes.

- [ ] **Step 5: Run tests**

Run: `cargo test -p hydra-domain capture && cargo test -p hydra-wire capture && cargo fmt --all -- --check`
Expected: PASS. Also run `protoc -I contracts --descriptor_set_out=/tmp/proxy.pb contracts/hydra/proxy/v1/proxy.proto`
and expect exit 0.

- [ ] **Step 6: Commit**

```bash
git add contracts/hydra/proxy/v1/proxy.proto crates/hydra-domain/src/capture.rs \
  crates/hydra-domain/src/lib.rs crates/hydra-wire/src/capture.rs crates/hydra-wire/src/lib.rs
git commit -m "feat(contracts): additive capture message and body-fetch contracts"
```

---

### Task 2: L1 incremental boundary framing

**Files:**
- Create: `crates/hydra-protocol-runtime/src/http_stream/mod.rs`, `boundary.rs`, `headers.rs`,
  `method_queue.rs`
- Modify: `crates/hydra-protocol-runtime/src/lib.rs` (export `http_stream`), `Cargo.toml` (add
  `httparse = "1"`)
- Test: `crates/hydra-protocol-runtime/src/http_stream/boundary.rs` (`#[cfg(test)] mod tests`)

**Interfaces:**
- Consumes: Task 1 constants and `HeaderField`.
- Produces:
  - `pub struct BoundaryFramer` with `new(direction: CaptureDirection) -> Self`,
    `feed(&mut self, bytes: &[u8], sink: &mut dyn BoundarySink) -> BoundaryOutcome`,
    `finish(&mut self, sink: &mut dyn BoundarySink) -> BoundaryOutcome`,
    `abort(&mut self, reason: &'static str, sink: &mut dyn BoundarySink) -> BoundaryOutcome`,
    `state(&self) -> FramingState`
  - `pub trait BoundarySink { fn message_started(&mut self, ordinal: u32, start: &StartLine, header_block: &[u8]); fn message_bytes(&mut self, ordinal: u32, bytes: &[u8]); fn message_complete(&mut self, ordinal: u32, end: &MessageEnd); fn message_aborted(&mut self, ordinal: u32, reason: &'static str, observed: u64); fn message_opaque(&mut self, ordinal: u32, reason: &'static str, offset: u64); }`
  - `pub struct StartLine { method: Option<String>, target: Option<String>, version: String, status: Option<u16>, reason: Option<String>, message_type: &'static str }`
  - `pub struct MessageEnd { framing: BodyFraming, body_bytes: u64, entity_bytes: u64, trailers: Vec<HeaderField> }`
  - `pub enum FramingState { Idle, Headers, Body, TunnelPending, Tunnel, Opaque, Done }`
  - `pub struct BoundaryOutcome { pub consumed: usize, pub messages_started: u32, pub messages_completed: u32, pub messages_opaque: u32 }`

- Event ordering and raw-byte ownership (manager ruling, fix round 1):
  - Framed message: `message_started` (raw header block) → `message_bytes`* → exactly one terminal
    (`message_complete` | `message_opaque` | `message_aborted`).
  - Unframed message (malformed/capped/h2 header block, or header block truncated by EOF):
    `message_bytes`* → one terminal, **no** `message_started`. Raw bytes stay visible when framing
    fails; `opaque`/`aborted` are never empty.
  - Every byte attributed to a message is delivered exactly once and in order; the terminal
    `offset`/`observed` equals the delivered byte count. Bytes after a terminal belong to no message.
  - `finish` is clean EOF (close-delimited completes at EOF); `abort(reason, sink)` is
    reset/timeout/shutdown and never reports an open message `complete`.
  - The sink owns accumulation and bounds it at `MAX_MESSAGE_BYTES`; L1 keeps framing counters past
    the cap so the store marks `incomplete` (`message_cap`) instead of L1 becoming `opaque`.
  - `BoundaryOutcome` counts starts/completions/opaques; aborted terminals are reported through
    `message_aborted` only.

- [ ] **Step 1: Write failing split-point and state tests**

```rust
#[test]
fn every_split_point_yields_the_same_boundaries() {
    let wire = b"POST /a HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\nhelloGET /b HTTP/1.1\r\nHost: y\r\n\r\n";
    let whole = run(&wire[..]);
    for split in 0..=wire.len() {
        let (a, b) = wire.split_at(split);
        assert_eq!(run_two(a, b), whole, "split at {split}");
    }
}
#[test]
fn header_terminator_scan_is_incremental() {
    let mut framer = BoundaryFramer::new(CaptureDirection::ClientToServer);
    let mut sink = Recorder::default();
    for _ in 0..64 {
        framer.feed(b"X-Pad: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n", &mut sink);
    }
    assert!(sink.header_scan_bytes <= 64 * 42);
}
#[test]
fn smuggling_shapes_become_opaque() {
    for (wire, reason) in [
        (b"POST / HTTP/1.1\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n".as_slice(), "conflicting_framing"),
        (b"POST / HTTP/1.1\r\nContent-Length: 4\r\nContent-Length: 5\r\n\r\n".as_slice(), "conflicting_content_length"),
        (b"POST / HTTP/1.1\r\nTransfer-Encoding: gzip\r\n\r\n".as_slice(), "unsupported_transfer_encoding"),
        (b"POST / HTTP/1.1\r\nX: a\r\n b\r\n\r\n".as_slice(), "obs_fold"),
        (b"POST / HTTP/1.1\r\nX : a\r\n\r\n".as_slice(), "whitespace_before_colon"),
        (b"GET / HTTP/1.1\nHost: x\n\n".as_slice(), "bare_lf"),
    ] {
        assert_eq!(first_opaque_reason(wire), Some(reason));
    }
}
```

- [ ] **Step 2: Run to verify it fails**

Run: `cargo test -p hydra-protocol-runtime http_stream`
Expected: FAIL — module missing.

- [ ] **Step 3: Implement the framer**

Per-direction state machine exactly as spec §5.2.3. Header terminator is a
`Start|CR|CRLF|CRLFCR|Done` scanner over new bytes only. Validate the completed header block once
with `httparse`; then scan the observed bytes once for ordered `{name, value}` (preserve casing,
duplicates, whitespace). On disagreement or any smuggling shape, deliver the observed header bytes
to the sink and emit one `opaque` with a bounded reason, then stop semantic framing for that
direction only. Field values are validated as raw octets: obs-text (0x80–0xFF) is legal and must not
become `opaque`; only owned trailer values carry a lossy UTF-8 view while the exact bytes stay in
the delivered prefix. Caps: 16 KiB header block, 128 fields, 8 KiB request target, 8 KiB field
value. `HEAD`/`1xx`/`204`/`304` have no body; 1xx does not consume the method; 101 and CONNECT enter
`TunnelPending` with a 16 KiB bounded pending counter; cleartext h2 preface and `Upgrade: h2c` mark
`http2_passthrough`; `Expect` starts accumulation at headers; pipelining is capped at 32 open
messages (consumer-owned) and 64 messages / 256 KiB per feed. `finish` is clean EOF;
`abort(reason)` is reset/timeout/shutdown and never completes an open message. All framing bytes,
chunk sizes/CRLFs and trailers are reported through `message_bytes` because L2 re-validates from 0.

- [ ] **Step 4: Run tests**

Run: `cargo test -p hydra-protocol-runtime http_stream && cargo clippy -p hydra-protocol-runtime --all-targets -- -D warnings`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/hydra-protocol-runtime/src/http_stream crates/hydra-protocol-runtime/src/lib.rs \
  crates/hydra-protocol-runtime/Cargo.toml Cargo.lock
git commit -m "feat(protocol): incremental L1 boundary framing for visible capture"
```

---

### Task 3: L2 full-prefix parser and milestone schedule

**Files:**
- Create: `crates/hydra-protocol-runtime/src/http_stream/reader.rs`, `full.rs`, `schedule.rs`
- Modify: `crates/hydra-protocol-runtime/src/http_stream/mod.rs`
- Test: same files, `#[cfg(test)] mod tests`

**Interfaces:**
- Consumes: Task 2 `MessageEnd`, `StartLine`, `BodyFraming`; Task 1 constants.
- Produces:
  - `pub trait MessageReader { fn len(&self) -> u64; fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, ReaderError>; }`
  - `pub fn parse_full(reader: &dyn MessageReader, direction: CaptureDirection, start: &StartLine, framing: BodyFraming, max_bytes: u64) -> Result<FullParse, ParseFailure>`
  - `pub enum ParseCompletion { Open, CleanEof, Aborted }` and `pub fn parse_full_with_completion(reader: &dyn MessageReader, direction: CaptureDirection, start: &StartLine, framing: BodyFraming, max_bytes: u64, completion: ParseCompletion) -> Result<FullParse, ParseFailure>`; `parse_full` is the `Open` form
  - `pub struct FullParse { pub fields: BTreeMap<String, Value>, pub headers: Vec<HeaderField>, pub trailers: Vec<HeaderField>, pub entity_bytes: u64, pub body_bytes_seen: u64, pub body_length: Option<u64>, pub entire_parse: bool, pub preview: Vec<u8> }`
  - `pub enum ParseFailure { WindowLimit, Incomplete, Malformed(&'static str), CapExceeded }`
  - `pub struct MilestoneSchedule` with `new() -> Self`, `observe(prefix_len: u64) -> Option<u64>`, `final_pass(prefix_len: u64) -> u64`, `passes(&self) -> &[u64]`; a returned non-final value is the exact immutable job prefix (`0..returned`)
  - `pub struct WorkCounter { pub bytes_read: u64, pub passes: Vec<u64> }`

- [ ] **Step 1: Write failing tests**

```rust
#[test]
fn full_prefix_reparses_large_response_from_zero() {
    let body = vec![b'x'; 300_000];
    let wire = response_with_body(&body); // Content-Length, no chunking
    let reader = SliceReader::new(&wire);
    let parsed = parse_full(&reader, CaptureDirection::ServerToClient, &response_start(), BodyFraming::Fixed, MAX_MESSAGE_BYTES).unwrap();
    assert!(parsed.entire_parse);
    assert_eq!(parsed.body_bytes_seen, 300_000);
    assert_eq!(parsed.fields["http.status_code"], Value::Unsigned(200));
    assert_eq!(parsed.preview.len(), 4096);
}
#[test]
fn milestone_passes_are_geometric_and_bounded_by_three_n() {
    let mut schedule = MilestoneSchedule::new();
    let mut counter = WorkCounter::default();
    let mut passes = vec![];
    for len in 1..=200_000u64 {
        if let Some(g) = schedule.observe(len) {
            passes.push(g);
            counter.bytes_read += g;
        }
    }
    let final_len = 200_000;
    counter.bytes_read += final_len;
    passes.push(final_len);
    assert_eq!(passes, vec![4096, 8192, 16384, 32768, 65536, 131072, 200000]);
    assert!(counter.bytes_read <= 3 * final_len);
}
#[test]
fn no_crossing_and_no_completion_schedules_no_non_final_pass() {
    let mut schedule = MilestoneSchedule::new();
    assert_eq!(schedule.observe(4095), None);
    assert_eq!(schedule.passes(), &[]);
}
#[test]
fn window_limit_is_explicit_not_silent() {
    // A reader that refuses offsets beyond 64 KiB yields WindowLimit, never a truncated "entire" parse.
}
```

- [ ] **Step 2: Run to verify it fails**

Run: `cargo test -p hydra-protocol-runtime http_stream::full`
Expected: FAIL — `parse_full` missing.

- [ ] **Step 3: Implement parser and schedule**

`parse_full` reads sequentially from offset 0 through the reader in 64 KiB windows, re-validates the
start line, ordered headers, framing (fixed/chunked/close), trailers and entity accounting; it never
trusts L1 hints beyond a cross-check. A header/trailer block >16 KiB is `WindowLimit` (bounded
reason), not a splice. `entire_parse=true` only after reading `0..len` **and** framing completing:
fixed/chunked framing completes from their own terminal bytes, while close-delimited framing
completes only with `ParseCompletion::CleanEof` (a reset/aborted or still-growing prefix is never
entire). Preview is the first 4 KiB of the raw prefix. Content-coding and non-identity
`Transfer-Encoding` codings (for example `deflate, chunked`) are dechunked/counted but never rendered
as `http.body_text`; their labels stay in `http.content_encoding`/`http.transfer_encoding`.
`MilestoneSchedule` crosses `B0 * 2^k`; it never uses time. The value it returns is the exact,
immutable prefix length of the job: the caller parses `0..returned` and publishes that generation, so
total work stays `< 3n`. The 250 ms gate lives in Task 5 because it needs a clock.

- [ ] **Step 4: Run tests**

Run: `cargo test -p hydra-protocol-runtime http_stream && cargo clippy -p hydra-protocol-runtime --all-targets -- -D warnings`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/hydra-protocol-runtime/src/http_stream crates/hydra-protocol-runtime/Cargo.toml Cargo.lock
git commit -m "feat(protocol): full-prefix HTTP reparse with geometric milestones"
```

---

### Task 4: Capture store and append pipeline

**Files:**
- Create: `apps/hydra-proxy/src/inspection/capture/mod.rs`, `store/mod.rs`, `store/ram.rs`,
  `store/disk.rs`, `store/format.rs`, `store/recovery.rs`, `store/crc.rs`, `append.rs`
- Modify: `apps/hydra-proxy/src/inspection/mod.rs`, `apps/hydra-proxy/src/config/mod.rs`,
  `apps/hydra-proxy/Cargo.toml` (add `crc32c = "0.6"` or use `store/crc.rs`)
- Test: `store/format.rs`, `store/recovery.rs`, `append.rs` (`#[cfg(test)] mod tests`)

**Interfaces:**
- Consumes: Task 1 `CaptureMessageId`, `CapturePlacement`, `MAX_MESSAGE_BYTES`, `RAM_MESSAGE_THRESHOLD`.
- Produces:
  - `pub struct CaptureStoreConfig { pub path: PathBuf, pub quota_bytes: u64, pub ttl_ms: u64, pub ram_bytes: u64, pub ram_threshold: u64, pub append_chunks: usize, pub append_bytes: u64 }`
  - `pub struct CaptureStore` with `open(&CaptureStoreConfig) -> anyhow::Result<Arc<Self>>`,
    `begin(id: CaptureMessageId, service_id: &str, first: &[u8]) -> Result<MessageHandle, StoreError>`,
    `append(&MessageHandle, chunk: &[u8]) -> Result<AppendOutcome, StoreError>`,
    `read_at(&MessageHandle, offset: u64, buf: &mut [u8]) -> Result<usize, StoreError>`,
    `seal(&MessageHandle, final_len: u64) -> Result<SealedMessage, StoreError>`,
    `abort(&MessageHandle, reason: &'static str)`,
    `evict_expired(now_ms: i64) -> EvictionReport`,
    `counters() -> CaptureStoreCounters`
  - `pub struct MessageHandle { pub store_id: String, pub id: CaptureMessageId, pub placement: CapturePlacement, pub generation: u64 }`
  - `pub enum AppendOutcome { Appended { prefix_len: u64 }, OverCap { prefix_len: u64 }, Backpressured }`
  - `pub struct SealedMessage { pub durable_prefix: u64, pub placement: CapturePlacement }`
  - `pub struct StoreError { pub kind: StoreErrorKind, pub reason: &'static str }`
  - `pub struct CaptureStoreCounters { pub bytes: u64, pub messages: u64, pub evicted: u64, pub ram_permits: u64, pub fsync_failures: u64, pub append_backpressure: u64 }`
  - `MessageReader` implementation for `MessageHandle` (delegates to `read_at`).

- [ ] **Step 1: Write failing store tests**

> **Ruling (Task 4 implementer, 2026-11-28):** the literal `30` below is an
> arithmetic slip. `GET / HTTP/1.1\r\n` is 16 bytes and `Host: x\r\n\r\n` is 11,
> so the prefix is **27** bytes. The byte count is authoritative; the test in
> `append.rs` seals at 27 and the recovery assertion is
> `27 - CHUNK_OVERHEAD - 11` (the first chunk survives, the corrupted second
> chunk is dropped). No interface changed.

```rust
#[test]
fn chunk_format_round_trips_and_detects_corruption() {
    let dir = tempdir();
    let store = CaptureStore::open(&config(&dir)).unwrap();
    let h = store.begin(id(1), "svc", b"GET / HTTP/1.1\r\n").unwrap();
    store.append(&h, b"Host: x\r\n\r\n").unwrap();
    let sealed = store.seal(&h, 27).unwrap();
    assert_eq!(sealed.durable_prefix, 27);
    assert_eq!(read_all(&store, &h), b"GET / HTTP/1.1\r\nHost: x\r\n\r\n");
    corrupt_last_chunk_byte(&dir);
    assert_eq!(recover(&dir).prefix_len, 27 - CHUNK_OVERHEAD - 11);
    assert_eq!(recover(&dir).reason, Some("store_tail_lost"));
}
#[test]
fn ram_budget_marks_incomplete_without_blocking() {
    // Fill the 64 MiB arena with active handles; the next begin returns a handle whose
    // append reports Backpressured and whose terminal state is incomplete/ram_budget.
}
#[test]
fn quota_evicts_finalized_oldest_first_and_pins_active() {
    // Two finalized messages + one active; after quota pressure the active handle still reads.
}
```

- [ ] **Step 2: Run to verify it fails**

Run: `cargo test -p hydra-proxy inspection::capture`
Expected: FAIL — module missing.

- [ ] **Step 3: Implement the store**

Layout `capture-store/<epoch>/<flow_hash>/<message_hash>.msg` + `.meta`; chunk record
`magic u32 | version u8 | chunk_len u32 | crc32c u32 | bytes`; metadata replaced temp→fsync→rename→
dir fsync at milestones only; permissions 0700/0600; `state.json` records the canonicalized path and
startup refuses a mismatch. Messages ≤`ram_threshold` live in the permit-budgeted arena; larger
messages are disk-backed. Append admission is a bounded byte- and count-accounted queue with a fair
per-flow share; the caller (relay) never awaits disk. `seal` fsyncs and returns the durable prefix;
fsync failure ⇒ `store_fsync_failed` and never `final`. Recovery scans metadata and valid CRCs,
truncates at the last valid chunk, marks the lost tail `store_tail_lost`, re-enqueues
durable-but-unparsed messages, and republishes a persisted final `event_id`/`revision` (Task 5 hook).
TTL and quota cleanup run in the store worker; active messages are pinned up to their cap.

- [ ] **Step 4: Run tests**

Run: `cargo test -p hydra-proxy inspection::capture && cargo clippy -p hydra-proxy --all-targets -- -D warnings`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add apps/hydra-proxy/src/inspection/capture apps/hydra-proxy/src/inspection/mod.rs \
  apps/hydra-proxy/src/config/mod.rs apps/hydra-proxy/Cargo.toml Cargo.lock
git commit -m "feat(proxy): bounded capture store with RAM tier, disk backing and recovery"
```

---

### Task 5: Reparse workers and capture publication

**Files:**
- Create: `apps/hydra-proxy/src/inspection/capture/workers/mod.rs`, `queue.rs`, `publish.rs`
- Modify: `apps/hydra-proxy/src/inspection/capture/mod.rs`, `apps/hydra-proxy/src/config/mod.rs`
- Test: `workers/queue.rs`, `workers/publish.rs` (`#[cfg(test)] mod tests`)

**Interfaces:**
- Consumes: Task 3 `parse_full`, `MilestoneSchedule`, `MessageReader`; Task 4 `CaptureStore`,
  `MessageHandle`; Task 1 `CaptureMessage`, `CaptureState`.
- Produces:
  - `pub struct WorkersConfig { pub workers: usize, pub jobs: usize, pub metadata_bytes: u64, pub gate_ms: u64 }`
  - `pub struct CaptureWorkers` with `start(store: Arc<CaptureStore>, publisher: Arc<dyn CapturePublisher>, config: WorkersConfig, shutdown: CancellationToken) -> Arc<Self>`, `observe(...) -> SubmitOutcome` (production milestone entry), `observe_final(...) -> SubmitOutcome` (production final entry), `counters() -> WorkerCounters`, `resume(&RecoveryReport) -> usize`
  - `pub struct ReparseJob { pub message_id: CaptureMessageId, pub service_id: String, pub direction: CaptureDirection, pub generation: u64, pub final_len: Option<u64>, pub start: StartLine, pub framing: BodyFraming, pub placement: CapturePlacement, pub completion: ParseCompletion, pub observed_len: u64, pub recovered: bool, pub checkpoint: Option<FinalCheckpoint>, pub recovery_reason: Option<&'static str> }`
  - `pub enum SubmitOutcome { Queued, Coalesced, Dropped, FinalRejected }`
  - `pub trait CapturePublisher: Send + Sync { fn publish(&self, event: CaptureEvent); }`
  - `pub struct CaptureEvent { pub event_id: String, pub message: CaptureMessage, pub terminal: bool }`
  - `pub struct WorkerCounters { pub queued: u64, pub dropped_non_final: u64, pub final_rejected: u64, pub stale: u64, pub rejection_dropped: u64, pub lag: bool }`
- Additive interface rulings (recorded in `task-5-report.md`):
  - `SubmitOutcome::Dropped` distinguishes a queue-full non-final from a coalesced one;
    returning `Queued`/`Coalesced` for a discarded job would be a false admission.
  - `ReparseJob::completion` carries Task 3's `ParseCompletion` so a close-delimited final uses
    `CleanEof` and a reset direction stays `aborted`, never `final`.
  - `observed_len` is the raw L1 byte total (`wire_bytes`); `generation` is the parsed prefix.
  - `recovered` + `checkpoint` + `recovery_reason` let Task 5 re-enqueue `RecoveryReport.messages`,
    republish the persisted final `event_id`/`revision` verbatim, and keep a torn recovery tail
    `incomplete` even if the shortened prefix happens to parse.
  - **Schedule ownership:** `MilestoneSchedule` is owned by this task's worker facade, not by the
    caller. Task 7 must call `observe`/`observe_final`; `ReparseJob::milestone` is the low-level
    path for recovery/tests and is not a production entry point, so a per-chunk caller cannot
    create a per-chunk pass and the `< 3n` bound has exactly one owner.
  - **Recovered final context:** the store persists the final `start`/`framing`/`completion` with
    the checkpoint. Bytes alone cannot reproduce a close-delimited final (`CleanEof`) or a
    bodyless-`HEAD` response (`BodyFraming::None`), so a recovered final without a persisted
    context is published under a fresh `event_id` and never reuses the final identity for a
    downgraded state.
  - **Fairness and lag:** the queue enforces a per-service share of the non-final budget in
    addition to the global count/byte bounds; `lag` reflects actual loss (dropped non-final,
    rejected final, dropped rejection), never stale coalescing.
  - **Rejections are off the caller's thread:** `submit` never calls the publisher; a rejected
    final is handed to a bounded rejection lane and published by a worker, so the relay never
    waits on the capture sink.
  - Task 4 gains `CaptureStore::handle(&CaptureMessageId)` (typed lookup, no I/O) and
    `CaptureStore::seal_durable(handle, final_len)`. `seal_durable` spills a RAM prefix to the disk
    tier and fsyncs before returning a durable fence; `seal` alone is only a process-local RAM
    fence and is **not** crash durability. Task 5 final jobs use `seal_durable`.
  - Milestones publish the immutable committed generation; `counters.durable_prefix` remains the
    separate crash-durability fence (0 until fsync). Only `final` requires
    `durable_prefix >= final_len`. This matches spec §5.4.3 (`pending` may precede durability).


- [ ] **Step 1: Write failing worker tests**

```rust
#[test]
fn gate_coalesces_but_never_creates_a_pass() {
    // The queue is clock-free: the worker loop owns the monotonic clock and calls
    // `open_gate()` when the stored deadline expires.
    let mut q = JobQueue::new(64, 8 * 1024 * 1024, 250);
    q.submit(job(4096, false));
    q.submit(job(8192, false)); // coalesces onto the 8192 generation
    assert!(q.take_eligible().is_empty()); // gate still closed
    q.open_gate();
    assert_eq!(q.take_eligible().len(), 1);
    assert!(q.take_eligible().is_empty()); // elapsed time alone creates nothing
}
#[test]
fn stale_generation_is_discarded() {
    let published = run_worker_with(job(4096, false), /*newer generation*/ 8192);
    assert!(published.is_empty());
}
#[test]
fn final_job_not_admitted_marks_incomplete() {
    // Fill the queue with non-final jobs, submit final; outcome is FinalRejected and a
    // worker publishes an incomplete event with reason "worker_queue_full".
}
```

- [ ] **Step 2: Run to verify it fails**

Run: `cargo test -p hydra-proxy inspection::capture::workers`
Expected: FAIL — module missing.

- [ ] **Step 3: Implement workers**

Two blocking workers (1–4 configurable), job queue bounded by count and metadata bytes with a
reserved final share; permits acquired before spawn; each job reads at most 64 KiB per step and
checks cancellation; results older than the latest generation are discarded; each successful
publication increments `revision` and maps to `partial` (non-final) or `final` (full-prefix pass over
`0..durable_prefix`). A non-final job parses exactly `0..generation` from `MilestoneSchedule` and
never reads the store's later length under that generation; a close-delimited final job uses
`parse_full_with_completion(..., ParseCompletion::CleanEof)`. `final` requires
`durable_prefix >= final_len`; otherwise publish `incomplete` with
`store_fsync_failed`/`store_tail_lost`. Blocking permits released on every path.

- [ ] **Step 4: Run tests**

Run: `cargo test -p hydra-proxy inspection::capture && cargo clippy -p hydra-proxy --all-targets -- -D warnings`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add apps/hydra-proxy/src/inspection/capture apps/hydra-proxy/src/config/mod.rs
git commit -m "feat(proxy): bounded reparse workers and capture event publication"
```

---

### Task 6: Core ingest of capture messages

**Files:**
- Create: `apps/hydra-core/src/modules/traffic/ingest/mod.rs`, `projection.rs`
- Modify: `apps/hydra-core/src/modules/traffic/repository.rs`,
  `apps/hydra-core/src/modules/traffic/mod.rs`
- Test: `ingest/projection.rs`, `repository.rs` tests

**Interfaces:**
- Consumes: Task 1 `CaptureMessage`, `CaptureState`, `hydra_wire::capture::from_proto`.
- Produces:
  - `pub struct ProjectedCapture { pub row: Value, pub truncation: TruncationFlags }`
  - `pub struct TruncationFlags { pub preview: bool, pub trailers: bool, pub headers: bool, pub fields: bool }`
  - `pub fn project_capture(event: &v1::Event, message: &v1::CaptureMessage) -> Result<ProjectedCapture, ProjectionError>`
  - `pub fn upsert_capture(tx: &rusqlite::Transaction<'_>, capture: &ProjectedCapture, revision: u64) -> anyhow::Result<UpsertOutcome>`
  - `pub enum UpsertOutcome { Inserted, Updated, Stale, Duplicate }`

- [ ] **Step 1: Write failing projection tests**

```rust
#[test]
fn projection_truncates_in_documented_order_and_always_fits() {
    let mut worst = maximal_capture(); // 12 KiB headers, 4 KiB trailers, 4 KiB preview of 0x00..0xFF
    for byte in 0u8..=255 { worst.preview.push(byte); }
    let projected = project_capture(&event(&worst), &worst).unwrap();
    assert!(serde_json::to_vec(&projected.row).unwrap().len() <= 65_536);
    assert!(projected.truncation.preview || projected.truncation.headers || projected.truncation.trailers);
}
#[test]
fn duplicate_event_id_is_a_no_op_and_poison_is_not_a_duplicate() {
    // Base-table ON CONFLICT(event_id) DO NOTHING: rows_changed==0 => Duplicate.
    // A CHECK violation returns a constraint error classified as poison, never Duplicate.
}
#[test]
fn latest_revision_wins_and_equal_revision_clears_nothing() {
    assert_eq!(upsert_revision(1), UpsertOutcome::Inserted);
    assert_eq!(upsert_revision(1), UpsertOutcome::Duplicate);
    assert_eq!(upsert_revision(2), UpsertOutcome::Updated);
    assert_eq!(upsert_revision(1), UpsertOutcome::Stale);
}
#[test]
fn empty_service_flow_event_or_message_id_is_rejected() {
    assert!(project_capture(&event_with_service(""), &capture()).is_err());
}
```

- [ ] **Step 2: Run to verify it fails**

Run: `cargo test -p hydra-core traffic::ingest`
Expected: FAIL — module missing.

- [ ] **Step 3: Implement projection and upsert**

Deterministic chain: serialize → if >65,536 drop preview → drop trailers from the end → drop headers
from the end → drop typed fields from the end → drop all content → reject only identity-only
oversize. Store one row per `message_id`; upsert with
`ON CONFLICT(id) DO UPDATE ... WHERE COALESCE(json_extract(hydra_text(data),'$.revision'),0) < ?revision`;
`traffic_events` gets only lifecycle/terminal/loss rows, never a row per milestone. Replace
`INSERT OR IGNORE` on `traffic_events_zstd` with `ON CONFLICT(event_id) DO NOTHING` and classify
`SQLITE_CONSTRAINT_CHECK` as poison. Persist `body_ref` (`store_id`, `generation`, `prefix_len`,
`placement`), `wire_bytes`/`durable_prefix`/`entity_bytes`/`parsed_through`/`reparse_count`/
`bytes_reparsed`, `parse_state`, `entire_parse`, `entire_parse_supported`, `body_availability`-inputs
and `reason` in the row so Task 8 can fetch and Task 9 can render without a second query. Legacy
`Event.message` still maps to a final row with `revision=1`.

- [ ] **Step 4: Run tests**

Run: `cargo test -p hydra-core traffic:: && cargo clippy -p hydra-core --all-targets -- -D warnings`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add apps/hydra-core/src/modules/traffic/ingest apps/hydra-core/src/modules/traffic/repository.rs \
  apps/hydra-core/src/modules/traffic/mod.rs
git commit -m "feat(core): project and upsert capture messages with explicit truncation"
```

---

### Task 7: Proxy relay integration (first end-to-end capture)

**Files:**
- Create: `apps/hydra-proxy/src/inspection/capture/relay.rs`
- Modify: `apps/hydra-proxy/src/transport/tcp.rs`, `transport/udp.rs`,
  `apps/hydra-proxy/src/inspection/mod.rs`, `apps/hydra-proxy/src/inspection/protocols.rs`,
  `apps/hydra-proxy/src/telemetry/mod.rs`, `apps/hydra-proxy/src/config/mod.rs`,
  `apps/hydra-proxy/src/app.rs`, `apps/hydra-proxy/src/grpc/telemetry.rs`
- Test: `apps/hydra-proxy/src/transport/tcp_tests.rs` (add cases), `relay.rs` tests

**Interfaces:**
- Consumes: Tasks 2–6.
- Produces:
  - `pub struct CapturePipeline` with `new(store: Arc<CaptureStore>, workers: Arc<CaptureWorkers>, service: &Service, flow_id: &str, direction: CaptureDirection, enabled: bool) -> Self`, `on_bytes(&mut self, bytes: &[u8])`, `finish(&mut self, reason: &'static str)`
  - `pub struct DecodeOutcome { pub messages: Vec<hydra_protocol_sdk::ParsedMessage>, pub direction_state: FramingState, pub reason: Option<&'static str> }`
  - `CapturePipeline` implements `BoundarySink`.
  - `Telemetry::set_capture_capable(&self, capable: bool)` (set from the `StreamTelemetryRequest`
    `capture_protocol_version`) and `Telemetry::capture(&self, event: CaptureEvent) -> bool`
    publishing `Payload::Capture` on the live path when capable, else incrementing
    `capture_unsupported_core` and returning `false`.

- [ ] **Step 1: Write failing relay tests**

```rust
#[tokio::test]
async fn relay_exact_bytes_with_100k_response_capture() {
    // Upstream writes a 100 KiB Content-Length response; client receives exactly those bytes.
    // Core receives one capture event with state=final, prefix_len == wire length, entire_parse=true.
}
#[tokio::test]
async fn one_direction_opaque_keeps_other_final() {
    // Request becomes opaque at the body level (e.g. a malformed chunk size) after its header block
    // was framed, so the request method is known. Request direction opaque, response direction
    // final; both close-time summaries emitted. Do not use a header-level smuggling shape here:
    // §5.2.3 then makes the response `method_unknown`/opaque, which is correct and must not be
    // weakened into a guessed HEAD/non-HEAD framing.
}
#[tokio::test]
async fn half_close_finalizes_one_direction() {
    // Client half-closes after a complete request; server replies afterwards.
    // Request direction completes, response direction continues, flow_closed after both.
}
```

- [ ] **Step 2: Run to verify it fails**

Run: `cargo test -p hydra-proxy transport::tcp`
Expected: FAIL — no capture assertions.

- [ ] **Step 3: Wire the pipeline into the relay**

Create one `CapturePipeline` per flow direction when `capture.enabled` and the service protocol is
native HTTP or UDP. Feed it every relay read **before** forwarding decisions but never await it; the
pipeline does L1 framing and non-blocking append admission only. Replace the single `decoder = None`
failure with per-direction `DecodeOutcome`; keep the existing enforcement path, `framing_failure`
policy and flag substitution untouched. Fix the close-time summary so each direction emits its own
summary independently of the other. Add UDP datagram capture (one datagram = one message, no
cross-datagram concatenation) and per-direction `opaque` for framing-profile overflow. Set
`entire_parse_supported=false` for WASM/UTF-8/raw decoders; do not change the SDK ABI (option A:
ABI v1 is explicitly unsupported above the effective bound). Capture events are emitted only when
`Telemetry` is capture-capable; otherwise count `capture_unsupported_core`.

- [ ] **Step 4: Run tests**

Run: `cargo test -p hydra-proxy && cargo test -p hydra-proxy transport::udp`
Expected: PASS, including all pre-existing relay byte-exactness tests.

- [ ] **Step 5: Commit**

```bash
git add apps/hydra-proxy/src/inspection/capture apps/hydra-proxy/src/inspection/mod.rs \
  apps/hydra-proxy/src/inspection/protocols.rs apps/hydra-proxy/src/transport/tcp.rs \
  apps/hydra-proxy/src/transport/tcp_tests.rs apps/hydra-proxy/src/transport/udp.rs \
  apps/hydra-proxy/src/telemetry/mod.rs apps/hydra-proxy/src/config/mod.rs \
  apps/hydra-proxy/src/app.rs apps/hydra-proxy/src/grpc/telemetry.rs
git commit -m "feat(proxy): capture entire HTTP messages on the relay path"
```

---

### Task 8: Bounded body fetch (Proxy RPC + Core REST)

**Files:**
- Create: `apps/hydra-core/src/modules/traffic/body.rs`
- Modify: `contracts/hydra/proxy/v1/proxy.proto` (add the `GetCaptureBody` RPC and its messages),
  `apps/hydra-proxy/src/grpc/diagnostics.rs`,
  `apps/hydra-core/src/modules/traffic/http.rs`, `apps/hydra-core/src/modules/traffic/mod.rs`,
  `apps/hydra-core/src/infrastructure/proxy_client/mod.rs`, `contracts/openapi.yaml`
- Test: `apps/hydra-core/src/modules/traffic/body.rs`, `apps/hydra-proxy/src/grpc/diagnostics.rs`

**Interfaces:**
- Consumes: Task 4 `CaptureStore::read_at`, Task 6 message rows, Task 1 `CaptureBodyRef`.
- Produces:
  - Proxy `GetCaptureBody(GetCaptureBodyRequest) -> GetCaptureBodyReply` reading the store by
    `flow_id`/`message_id`/`generation`/`offset`/`limit` only.
  - Core `Traffic::capture_body(id: String, generation: Option<u64>, offset: u64, limit: u32, actor: audit::Actor, request_id: String) -> Result<BodyChunk, BodyError>`
  - `pub struct BodyChunk { pub data: Vec<u8>, pub total_len: u64, pub generation: u64, pub eof: bool, pub placement: String, pub state: String, pub reason: String }`
  - `pub enum BodyError { NotFound, Pending, GenerationMismatch, Evicted(&'static str), Unavailable(&'static str) }`
  - Route `GET /api/v1/traffic/messages/{id}/body?offset=&limit=&generation=` returning
    `application/octet-stream` with `X-Hydra-Total-Len`, `X-Hydra-Generation`, `X-Hydra-Eof`;
    `limit` default 65,536, max 262,144.

- [ ] **Step 1: Write failing body tests**

```rust
#[test]
fn body_is_served_in_bounded_chunks_with_generation_guard() {
    assert_eq!(fetch(0, 65_536).data.len(), 65_536);
    assert_eq!(fetch(65_536, 65_536).eof, true);
    assert_eq!(fetch_with_generation(Some(8191)).unwrap_err(), BodyError::GenerationMismatch);
    assert_eq!(fetch_with_generation(Some(8192)).unwrap().generation, 8192);
}
#[test]
fn states_map_to_explicit_http_errors() {
    assert_eq!(status(BodyError::Pending), 409);
    assert_eq!(status(BodyError::Evicted("evicted")), 410);
    assert_eq!(status(BodyError::NotFound), 404);
}
#[test]
fn every_body_read_is_audited_without_content() {
    // Exactly one audit row with actor, request id, message id, offset, limit; no bytes.
}
```

- [ ] **Step 2: Run to verify it fails**

Run: `cargo test -p hydra-core traffic::body`
Expected: FAIL — module missing.

- [ ] **Step 3: Implement fetch**

Proxy validates the request (ids non-empty, `limit <= 262_144`), reads only within
`durable_prefix`, and returns `state`/`reason` without inventing bytes. Core authenticates, derives
the actor server-side, audits one row per request (`traffic.body.read`, no content), calls the RPC
with the actor and request id, and maps errors to 404/409/410 JSON. `offset+limit` beyond
`durable_prefix` is clamped and reported through `X-Hydra-Total-Len`. Regenerate
`contracts/openapi.yaml` with `cargo run -p hydra-core -- openapi`.

- [ ] **Step 4: Run tests**

Run: `cargo test -p hydra-core traffic::body && cargo test -p hydra-proxy grpc::diagnostics && ./scripts/check-contracts.sh`
Expected: PASS and OpenAPI diff empty.

- [ ] **Step 5: Commit**

```bash
git add apps/hydra-core/src/modules/traffic/body.rs apps/hydra-core/src/modules/traffic/http.rs \
  apps/hydra-core/src/modules/traffic/mod.rs apps/hydra-core/src/infrastructure/proxy_client/mod.rs \
  apps/hydra-proxy/src/grpc/diagnostics.rs contracts/openapi.yaml
git commit -m "feat: bounded authenticated capture body fetch"
```

---

### Task 9: Raw-first visible traffic UI

**Files:**
- Create: `frontend/src/features/traffic/CaptureBytes.vue`, `frontend/src/features/traffic/capture.ts`,
  `frontend/tests/capture-view.test.ts`
- Modify: `frontend/src/features/traffic/FlowConversation.vue`,
  `frontend/src/features/traffic/HttpMessage.vue`, `frontend/src/features/traffic/traffic.ts`,
  `frontend/src/features/traffic/live.ts`, `frontend/src/features/traffic/liveSocket.ts`,
  `docs/traffic-ws-frame-contract.md`
- Test: `frontend/tests/capture-view.test.ts`, `frontend/tests/traffic.test.ts` (add cases)

**Interfaces:**
- Consumes: Task 8 body route; Task 6 message row fields (`parse_state`, `prefix_len`,
  `durable_prefix`, `entire_parse`, `body_availability`, `retention_state`, `reason`,
  `generation`, counters).
- Produces:
  - `captureStateLabel(state: string): string` → `Capturing`, `Parsing`, `Partial`, `Complete`,
  `Opaque`, `Incomplete`, `Aborted`.
  - `captureReasonText(reason: string): string | undefined` with an allowlist (never renders raw
    server text).
  - `bodyAvailabilityText(state: string): string` → `Available`, `Evicted`, `Expired`,
    `Unavailable`.
  - `message_update` WS frame `{type:"message_update", generation, flow_id, message_id, revision, state, direction, prefix_len, body_bytes_seen, has_body_length, body_length, preview_mode, preview, preview_offset, preview_truncated, entire_parse}`.
  - `CaptureBytes.vue` props `{messageId, generation, prefixLen, state, reason}`; default view hex,
    explicit UTF-8/ASCII selectors, paged fetch (256 KiB), shows `wire_bytes` and state before the
    first byte arrives.

- [ ] **Step 1: Write failing UI tests**

```ts
test('opaque_message_still_shows_bytes', () => {
  const view = captureView({ parse_state: 'opaque', reason: 'obs_fold', prefix_len: 812 })
  expect(view.showBytes).toBe(true)
  expect(view.stateLabel).toBe('Opaque')
  expect(view.reasonText).toContain('header')
  expect(view.emptyMessage).toBeUndefined()
})
test('evicted body reports evicted with the last known byte count, never "no traffic"', () => {
  const view = captureView({ parse_state: 'final', body_availability: 'evicted', wire_bytes: 1048576 })
  expect(view.bytesLabel).toBe('1,048,576 bytes captured')
  expect(view.bodyState).toBe('Evicted')
  expect(view.emptyMessage).toBeUndefined()
})
test('parsed fields are supplemental, not a precondition', () => {
  expect(captureView({ parse_state: 'incomplete', fields: {} }).showBytes).toBe(true)
})
```

- [ ] **Step 2: Run to verify it fails**

Run: `cd frontend && bun test tests/capture-view.test.ts`
Expected: FAIL — module missing.

- [ ] **Step 3: Implement the raw-first view**

Render captured bytes for every captured message. Hex is the default; UTF-8/ASCII are explicit
views with replacement characters for invalid bytes. Parsed fields/headers render above or beside
the bytes and never gate them. Empty states distinguish `no captured message`, `pending`,
`incomplete`, `opaque`, `evicted`, `expired`, `metadata missing`, and never imply no traffic when
`wire_bytes > 0`. Replace the conversation counter's "decoded messages" wording with separate
`captured messages` and `decoded fields` counts. Emit `message_update` from the WS layer by merging
on `message_id` + `revision`; never append a row per milestone. Do not modify `TrafficPage.vue` or
`workspaceState.ts`.

- [ ] **Step 4: Run tests**

Run: `cd frontend && bun test && bun run typecheck`
Expected: PASS, including the existing workspace tests.

- [ ] **Step 5: Commit**

```bash
git add frontend/src/features/traffic/CaptureBytes.vue frontend/src/features/traffic/capture.ts \
  frontend/src/features/traffic/FlowConversation.vue frontend/src/features/traffic/HttpMessage.vue \
  frontend/src/features/traffic/traffic.ts frontend/src/features/traffic/live.ts \
  frontend/src/features/traffic/liveSocket.ts frontend/tests/capture-view.test.ts \
  frontend/tests/traffic.test.ts docs/traffic-ws-frame-contract.md
git commit -m "feat(ui): show captured bytes first with parser state as a supplement"
```

---

### Task 10: Durable capture spool producer

**Files:**
- Create: `apps/hydra-proxy/src/telemetry/spool/mod.rs`, `writer.rs`, `segments.rs`,
  `admission.rs`, `recovery.rs`, `loss.rs`
- Modify: `apps/hydra-proxy/src/telemetry/mod.rs`, `apps/hydra-proxy/src/config/mod.rs`,
  `apps/hydra-proxy/src/app.rs`, `apps/hydra-proxy/src/grpc/telemetry.rs`,
  `apps/hydra-proxy/src/grpc/control.rs`
- Test: `telemetry/spool/*` tests

**Interfaces:**
- Consumes: Task 5 `CaptureEvent`; Task 1 proto fields.
- Produces:
  - `pub struct CaptureSpoolConfig { pub path: PathBuf, pub quota_bytes: u64 }`
  - `pub struct CaptureSpool` with `open(&CaptureSpoolConfig) -> anyhow::Result<Arc<Self>>`,
    `try_admit(v1::Event) -> AdmissionOutcome`, `replay(epoch: &str, after: u64, max: usize) -> Result<Vec<v1::EventBatch>>`,
    `ack(epoch: &str, through: u64) -> Result<u64>`, `status() -> SpoolStatus`, `epoch() -> &str`
  - `pub enum AdmissionOutcome { Admitted, Oversize, QueueFull, QuotaFull }`
  - `pub struct SpoolStatus { pub epoch: String, pub durable_seq: u64, pub acked_floor: u64, pub bytes: u64, pub degraded: bool, pub path_hash: String }`
  - `pub struct LossLedger` counters per spec §9.9 (`admission_oversize`, `admission_queue_full`,
    `admission_budget`, `spool_write_error`, `spool_full`, `spool_tail_truncated`,
    `spool_state_missing`, `spool_reset`, …).

- [ ] **Step 1: Write failing spool tests**

```rust
#[test]
fn sequence_is_assigned_only_on_append() {
    assert_eq!(spool.try_admit(event()), AdmissionOutcome::Admitted);
    assert_eq!(spool.try_admit(oversize_event()), AdmissionOutcome::Oversize);
    assert_eq!(spool.status().durable_seq, 0); // before the writer batch
    spool.flush_for_test();
    assert_eq!(spool.status().durable_seq, 1); // only the admitted record consumed a sequence
}
#[test]
fn replay_then_tail_has_no_handoff_gap() {
    // Append 10, replay from 0, append 11 while replaying; delivered sequence is 1..=11 once.
}
#[test]
fn spool_full_keeps_unacked_and_counts() {
    // Fill quota with unacked records; next admission is QuotaFull, unacked records still replay.
}
#[test]
fn replayed_final_is_idempotent() {
    // Replaying the same final record twice returns the same event_id/revision and never
    // consumes a second sequence; Core's dedupe (Task 11) therefore sees one row.
}
```

- [ ] **Step 2: Run to verify it fails**

Run: `cargo test -p hydra-proxy telemetry::spool`
Expected: FAIL — module missing.

- [ ] **Step 3: Implement the spool**

One writer thread owns `epoch`, `state.json`, `segments/NNN.seg`; record
`magic u32 | version u8 | kind u8 | len u32 | seq u64 | occurred_ms i64 | event_id[16] | protobuf Event | crc32c u32`;
fsync on 100 ms or 256 KiB; sequence assigned on append and `durable_seq` advanced only after the
segment and state are fsynced; trim/unlink order state→unlink→dir fsync; startup recovery per spec
§9.7; admission queue 4 MiB/4096 with a 25% lifecycle/terminal reserve; quota 64 MiB with per-service
reserves; unacked data never overwritten. The live broadcast path stays separate and carries
`capture_sequence=0`.

- [ ] **Step 4: Run tests**

Run: `cargo test -p hydra-proxy telemetry::spool && cargo clippy -p hydra-proxy --all-targets -- -D warnings`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add apps/hydra-proxy/src/telemetry/spool apps/hydra-proxy/src/telemetry/mod.rs \
  apps/hydra-proxy/src/config/mod.rs apps/hydra-proxy/src/app.rs \
  apps/hydra-proxy/src/grpc/telemetry.rs apps/hydra-proxy/src/grpc/control.rs
git commit -m "feat(proxy): bounded durable capture spool with replay and loss ledger"
```

---

### Task 11: Core durable consumer (ACK, replay, gaps)

**Files:**
- Create: `apps/hydra-core/src/infrastructure/proxy_client/capture.rs`,
  `apps/hydra-core/src/modules/traffic/ingest/reorder.rs`,
  `apps/hydra-core/src/infrastructure/db/read_pool.rs`
- Create migration: `migrations/0028_capture_spool_state.sql`
- Modify: `contracts/hydra/proxy/v1/proxy.proto` (add the `AckCapture` RPC and messages),
  `apps/hydra-core/src/infrastructure/proxy_client/mod.rs`,
  `apps/hydra-core/src/infrastructure/db/mod.rs`,
  `apps/hydra-core/src/modules/traffic/ingest/mod.rs`, `apps/hydra-core/src/app.rs`
- Test: `capture.rs`, `reorder.rs`, `read_pool.rs`, migration test

**Interfaces:**
- Consumes: Task 6 projection/upsert, Task 10 spool RPCs.
- Produces:
  - `pub struct CaptureConsumer` with `new(traffic: Traffic, channel: Channel, shutdown: CancellationToken) -> Self`, `run(self)`.
  - `pub struct ReorderWindow` with `push(seq: u64, event: v1::Event) -> ReorderOutcome`,
    `drain_contiguous(&mut self, next_expected: u64) -> Vec<v1::Event>`,
    `overflow(&mut self) -> Vec<v1::Event>`
  - `pub enum ReorderOutcome { Contiguous, Held, Duplicate, Overflow }`
  - `pub struct ReadPool` with `open(path: &Path, connections: usize) -> anyhow::Result<Self>`, `run<T>(...)`.
  - Migration tables: `capture_ack(spool_epoch_id, last_committed_sequence, updated_ms)`,
    `capture_floor(service_id, epoch, evicted_through_seq, evicted_ms)`,
    `flow_message_watermark(flow_id, direction, max_ordinal, updated_ms)`,
    `traffic_flow_tombstones`, `traffic_message_tombstones`,
    `capture_loss(service_id, epoch, reason, first_seq, last_seq, count, bytes_rejected, updated_ms)`,
    plus `capture_sequence`/`spool_epoch_id` columns on retained rows where needed.

- [ ] **Step 1: Write failing consumer tests**

```rust
#[test]
fn ack_advances_only_after_commit_and_includes_the_watermark() {
    // Commit fails => no ACK; commit succeeds => capture_ack row and ACK carry the same sequence.
}
#[test]
fn out_of_order_is_held_and_a_gap_requires_spool_proof() {
    assert_eq!(window.push(2, event()), ReorderOutcome::Held);
    assert_eq!(window.push(1, event()), ReorderOutcome::Contiguous);
    assert_eq!(window.drain_contiguous(3), vec![1, 2]);
    // No gap row until the spool answers missing_range.
}
#[test]
fn gap_and_cursor_commit_atomically() {
    // Inject a commit failure between gap insert and cursor update; neither is visible.
}
#[test]
fn synchronous_full_is_set_and_read_back() {
    assert_eq!(pragma_synchronous(&db), 2);
}
```

- [ ] **Step 2: Run to verify it fails**

Run: `cargo test -p hydra-core proxy_client::capture`
Expected: FAIL — module missing.

- [ ] **Step 3: Implement the consumer**

Reader validates epoch/sequence, applies the reorder window (256 events/512 KiB), enqueues into a
64-batch/8 MiB accounted queue, and never drops silently. Writer takes one batch per transaction,
projects per event, applies `ON CONFLICT(event_id) DO NOTHING` + revision guard, writes poison/gap
aggregates and the `(epoch, last_committed_sequence)` watermark in the same transaction, commits,
then sends coalesced `AckCapture`. Set `PRAGMA synchronous=FULL` explicitly on the writer connection
and read it back into status. Replay and continuous tail are one ordered stream; gaps are committed
only on definitive spool proof (`spool_trimmed`, `missing_range`, epoch change).

- [ ] **Step 4: Run tests**

Run: `cargo test -p hydra-core proxy_client::capture && cargo test -p hydra-core infrastructure::db`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add apps/hydra-core/src/infrastructure/proxy_client/capture.rs \
  apps/hydra-core/src/infrastructure/proxy_client/mod.rs \
  apps/hydra-core/src/infrastructure/db/read_pool.rs apps/hydra-core/src/infrastructure/db/mod.rs \
  apps/hydra-core/src/modules/traffic/ingest/reorder.rs \
  apps/hydra-core/src/modules/traffic/ingest/mod.rs apps/hydra-core/src/app.rs \
  migrations/0028_capture_spool_state.sql
git commit -m "feat(core): durable capture consumer with ACK, replay and definitive gaps"
```

---

### Task 12: Retention, terminal and lifecycle correctness

**Files:**
- Create: `apps/hydra-core/src/modules/traffic/lifecycle.rs`
- Modify: `apps/hydra-core/src/modules/traffic/retention.rs`,
  `apps/hydra-core/src/modules/traffic/repository.rs`,
  `apps/hydra-core/src/modules/traffic/ingest/mod.rs`,
  `apps/hydra-core/src/modules/traffic/visibility.rs`
- Test: `lifecycle.rs`, `retention_tests.rs` (add cases), `repository.rs` tests

**Interfaces:**
- Consumes: Task 11 tables/watermark; Task 6 rows.
- Produces:
  - `pub fn infer_terminal(flow_closed: bool, producer_state: CaptureState, has_pending_final: bool, age_ms: i64) -> Option<InferredOverlay>`
  - `pub struct InferredOverlay { pub state: Option<&'static str>, pub reason: Option<&'static str>, pub terminal_unknown: bool }`
  - `pub struct RetentionPlan { pub victims: Vec<i64>, pub disposition: Option<QuotaDisposition> }`
  - `pub enum QuotaDisposition { Freed, QuotaExhausted { service_id: String, blocking_reason: &'static str } }`
  - `pub fn synthetic_flow(event: &v1::Event) -> Value` (`metadata_missing=true`, `synthetic=true`).

- [ ] **Step 1: Write failing lifecycle tests**

```rust
#[test]
fn flow_closed_before_final_sets_inferred_overlay_without_touching_producer() {
    let overlay = infer_terminal(true, CaptureState::Partial, false, 0).unwrap();
    assert_eq!(overlay.state, Some("incomplete"));
    assert_eq!(overlay.reason, Some("flow_closed_before_final"));
    assert!(overlay.terminal_unknown);
    assert_eq!(producer_revision_after(overlay), 7); // unchanged
}
#[test]
fn real_terminal_at_equal_revision_clears_overlay() {
    assert_eq!(apply_terminal(CaptureState::Final, 7, Some(overlay())), None);
}
#[test]
fn idle_active_flow_gets_stale_label_only() {
    assert_eq!(infer_terminal(false, CaptureState::Partial, false, 30_001).unwrap().state, Some("stale"));
}
#[test]
fn orphan_message_creates_synthetic_flow_and_merges_later() {
    // message with no flow_opened => synthetic row; later flow_opened merges and clears metadata_missing.
}
#[test]
fn quota_exhausted_rejects_only_that_service_and_advances_watermark() {
    // Protected rows fill the service; disposition is committed, other services ingest, cursor moves.
}
#[test]
fn late_final_after_floor_does_not_resurrect() {
    assert_eq!(replay_decision(seq_below_floor()), ReplayDecision::DropLateAfterFloor);
}
```

- [ ] **Step 2: Run to verify it fails**

Run: `cargo test -p hydra-core traffic::lifecycle`
Expected: FAIL — module missing.

- [ ] **Step 3: Implement lifecycle and retention**

Inferred overlay is stored separately and never rewrites `producer_state`/`producer_revision`.
Retention moves out of the ingest transaction into a writer-channel maintenance command with a
high-water of `service_limit + one_batch_bytes` and 64 victims/pass; the cannot-free case commits a
`quota_exhausted` disposition and rejects only that service's incoming capture while advancing the
watermark. Floors/watermarks are epoch/ACK-scoped, tombstones are TTL-scoped; a late final below a
floor or ordinal watermark is dropped and counted. Synthetic flows make orphans visible; search
includes `partial`/`aborted` rows with explicit coverage.

- [ ] **Step 4: Run tests**

Run: `cargo test -p hydra-core traffic:: && cargo clippy -p hydra-core --all-targets -- -D warnings`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add apps/hydra-core/src/modules/traffic/lifecycle.rs \
  apps/hydra-core/src/modules/traffic/retention.rs \
  apps/hydra-core/src/modules/traffic/repository.rs \
  apps/hydra-core/src/modules/traffic/ingest/mod.rs \
  apps/hydra-core/src/modules/traffic/visibility.rs \
  apps/hydra-core/src/modules/traffic/retention_tests.rs
git commit -m "fix(core): explicit terminal, gap and retention states for capture"
```

---

### Task 13: Status, config, ops and ADR record

**Files:**
- Create: `docs/adr/ADR-C-capture-rework.md`
- Modify: `apps/hydra-proxy/src/grpc/control.rs`, `apps/hydra-proxy/src/state/mod.rs`,
  `apps/hydra-proxy/src/config/mod.rs`, `apps/hydra-core/src/api/mod.rs`,
  `config/proxy.example.json`, `deploy/systemd/hydra-proxy.service`,
  `docs/CONFIGURATION.md`, `docs/traffic-view.md`
- Test: `config/mod.rs` tests, `api/mod.rs` status test

**Interfaces:**
- Consumes: Tasks 7, 10, 12 counters.
- Produces: `ProxyStatus` capture fields (store bytes/messages/evicted, spool epoch hash/durable
  seq/acked floor/degraded, worker queue depth, reparse lag, `capture_protocol_version`), config
  validation for `capture.store.path`/`capture.spool.path`/quotas, and documented operations.

- [ ] **Step 1: Write failing config/status tests**

```rust
#[test]
fn capture_paths_must_differ_and_quotas_are_bounded() {
    assert!(Config::validate(&config_with_equal_paths()).is_err());
    assert!(Config::validate(&config_with_quota(1024)).is_err());
    assert!(Config::validate(&config_with_quota(256 * 1024 * 1024)).is_ok());
}
#[test]
fn status_exposes_path_hash_not_path_contents() {
    let status = proxy_status(&fixture());
    assert_eq!(status.capture_spool_path_hash.len(), 64);
    assert!(!format!("{status:?}").contains("/var/lib/hydra"));
}
```

- [ ] **Step 2: Run to verify it fails**

Run: `cargo test -p hydra-proxy config:: && cargo test -p hydra-core api::`
Expected: FAIL.

- [ ] **Step 3: Implement status/config/docs**

Expose counters and `capture_protocol_version`; validate store/spool paths are distinct, absolute,
inside the Proxy state directory, and quotas in range; keep permissions 0700/0600. Document
enabling capture, the 8 MiB cap, raw-first visibility, quota/TTL, the Core-first upgrade order
(back up DB → Core → Proxy → verify capability/epoch/`synchronous=FULL` → enable per service) and
the rollback order, and that no performance number is claimed before Task 14. Write
`docs/adr/ADR-C-capture-rework.md` with ADR-C1..C9 marked Accepted and the adopted §13 defaults; add
a note that the `DECISIONS.md` index append is deferred because that file has uncommitted user work.
Do not modify `DECISIONS.md`.

- [ ] **Step 4: Run tests**

Run: `cargo test -p hydra-proxy config:: && cargo test -p hydra-core api:: && ./scripts/check-contracts.sh`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add docs/adr/ADR-C-capture-rework.md apps/hydra-proxy/src/grpc/control.rs \
  apps/hydra-proxy/src/state/mod.rs apps/hydra-proxy/src/config/mod.rs \
  apps/hydra-core/src/api/mod.rs config/proxy.example.json \
  deploy/systemd/hydra-proxy.service docs/CONFIGURATION.md docs/traffic-view.md
git commit -m "feat(ops): capture status, configuration and accepted ADR record"
```

---

### Task 14: Load harness, two-process smoke, crash matrix

**Files:**
- Create: `tests/performance/capture.py`, `tests/e2e/visible_traffic.py`,
  `tests/resilience/capture_restart.py`, `scripts/check-visible-traffic.sh`
- Modify: `docs/PERFORMANCE.md` (measurements section only), `tests/performance/loopback.py`
  (only if a shared helper is genuinely needed; otherwise leave unchanged)
- Test: the new harnesses themselves

**Interfaces:**
- Consumes: all prior tasks.
- Produces: reproducible commands and raw JSON output; a two-process smoke that starts real
  `hydra-core` + `hydra-proxy` on a private loopback fixture with capture enabled.

- [ ] **Step 1: Write the failing harness checks**

```python
def test_capture_matrix_cells_are_explicit():
    report = run_matrix(sizes=[1024, 65536, 1048576, 8388608, 8388609])
    assert report["8388609"]["state"] == "incomplete"
    assert report["8388609"]["reason"] == "message_cap"
    assert report["8388608"]["entire_parse"] is True
    assert all(cell["relay_bytes_exact"] for cell in report.values())
def test_two_process_smoke_shows_raw_bytes_after_parser_failure():
    # Start core+proxy, send an opaque/smuggling request, fetch /body, assert bytes match.
```

- [ ] **Step 2: Run to verify it fails**

Run: `python3 tests/performance/capture.py --self-check` and `python3 tests/e2e/visible_traffic.py --self-check`
Expected: FAIL — scripts missing.

- [ ] **Step 3: Implement harnesses**

Cover the spec §16.6 matrix dimensions that fit the 2 vCPU/2 GiB target: message sizes
(1 KiB/64 KiB/1 MiB/8 MiB/>cap), chunk sizes (1 B/1 KiB/16 KiB/64 KiB), concurrency
(1/16/64/128), placement (RAM/disk/threshold mix), overload (RAM full, store full, queue full,
tmpfs disk-full), restart (before/after chunk fsync, metadata, rename, unlink), and mixed workload.
Every cell asserts forwarded bytes exactly equal received bytes. Record RSS/CPU from `/proc` with
exact commands. `tests/e2e/visible_traffic.py` covers: >64 KiB response, chunked upload, `Expect`,
WebSocket upgrade passthrough, cleartext h2 preface, malformed/smuggling, body paging, and the
`opaque`-but-visible case. `tests/resilience/capture_restart.py` kills Core/Proxy mid-capture and
asserts replay/idempotency/gap markers. Do not modify `tests/e2e/browser_streams_workspace.py` or
`.github/workflows/ci.yml`; `scripts/check-visible-traffic.sh` runs the local gates and is documented
as the CI wiring follow-up.

- [ ] **Step 4: Run harnesses**

Run: `cargo build --release -p hydra-core -p hydra-proxy && python3 tests/performance/capture.py --duration 15 && python3 tests/e2e/visible_traffic.py && python3 tests/resilience/capture_restart.py`
Expected: PASS; raw JSON saved under `/tmp/opencode/visible-traffic/`.

- [ ] **Step 5: Commit**

```bash
git add tests/performance/capture.py tests/e2e/visible_traffic.py \
  tests/resilience/capture_restart.py scripts/check-visible-traffic.sh docs/PERFORMANCE.md
git commit -m "test: visible-traffic load, e2e and crash-recovery harnesses"
```

---

### Task 15: Full verification and documentation

**Files:**
- Modify: `docs/traffic-view.md`, `docs/DEVELOPMENT.md`, `PROGRESS.md`, `README.md` (only the
  capture/run sections)
- Test: full suite

**Interfaces:**
- Consumes: everything.
- Produces: a clean, reproducible verification report with measured numbers and honest limitations.

- [ ] **Step 1: Run the full gate**

```bash
cargo fmt --all -- --check
cargo check --workspace --all-targets
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
./scripts/check-contracts.sh
( cd frontend && bun test && bun run typecheck && bun run build )
python3 tests/e2e/visible_traffic.py
python3 tests/performance/capture.py --duration 15
```

Expected: all pass. Record exact commands, raw JSON paths, RSS/CPU, and any cell not measured as
"not measured".

- [ ] **Step 2: Verify preservation**

```bash
git status --porcelain=v1
git log --oneline -20
```

Expected: the user's dirty paths are still dirty and uncommitted; no commit contains them; the
baseline patch SHA is unchanged.

- [ ] **Step 3: Update docs**

Document enabling capture, the raw-first viewer, the body route and its audit, quota/TTL/retention
states, the 8 MiB cap, the WASM ABI limitation, and the explicit non-guarantees. Do not claim a
performance number that was not measured.

- [ ] **Step 4: Commit**

```bash
git add docs/traffic-view.md docs/DEVELOPMENT.md PROGRESS.md README.md
git commit -m "docs: visible traffic capture operation and measured limits"
```

---

## Self-review (performed by the plan author)

1. **Spec coverage.** §5.2 → Task 2; §5.3–§5.5 → Tasks 3–5, 7; §5.6 → Task 3; §5.7 → Tasks 7, 13;
   §5.8 → Tasks 1, 5, 6; §5.9/§5.9.1 → Tasks 6, 8, 9; §5.10 → Task 7; §5.11 → Task 7; §5.12 →
   Task 9; §5.13 → Tasks 3, 14; §6 (unchanged enforcement) → Global Constraints + Task 7; §7 →
   Task 6; §8 → Tasks 7, 12; §9 → Task 10; §10 → Tasks 6, 11, 12; §11 → Tasks 1, 8, 11, 13; §13 →
   defaults table; §14 → Review Focus + Tasks 4, 5, 10, 12; §15 → delivery order; §16 → Task 14;
   §17 → Task 13; §18/§19 → status + Global Constraints. No task implements PD-1.
2. **Step scan.** Every step names one action and a checkable result. No step says "handle edge
   cases" or "add validation" without naming the exact case and expected value.
3. **Type consistency.** `CaptureMessage`, `CaptureMessageId`, `CaptureState`, `CapturePlacement`,
   `MessageReader`, `BoundarySink`, `CapturePipeline`, `CaptureWorkers`, `CapturePublisher`,
   `CaptureStore`, `CaptureSpool`, `ReorderWindow`, `BodyChunk` are defined once and referenced with
   the same names later.
4. **Review Focus.** Five lines, each pinned to a named test in the owning task (listed above).
5. **Proportion.** Task bodies are signatures and assertions, not implementations. The plan is
   longer than the spec's summary but shorter than the spec; no task transcribes a function body
   except where the spec fixes an algorithm (projection chain order, schedule, spool record layout).

### Deliberate deviations, recorded here and in Task 13

- `DECISIONS.md` is not edited (uncommitted user work); ADR-C1..C9 go to
  `docs/adr/ADR-C-capture-rework.md` and the index append is a documented follow-up.
- `.github/workflows/ci.yml` is not edited (uncommitted user work); a local script carries the gates
  and CI wiring is a documented follow-up.
- `TrafficPage.vue`, `workspaceState.ts`, `workspace-state.test.ts` and
  `browser_streams_workspace.py` are not edited; the UI work lands in `FlowConversation.vue`,
  `HttpMessage.vue`, new components and a new e2e file.
- Capture is off by default (`capture.enabled=false`) per spec §19.4; tests and the smoke harness
  enable it explicitly.
