# Entire-message capture and durable telemetry spool — design

**Status: APPROVED — capture rework approved by the user 2026-11-28 ("yes implement it"). Design document only; no implementation, commit, deployment, or VM change has been made.**

**Approval state.**
- **Approved:** the capture rework described here (entire raw message prefix, disk-backed, durable replay, bounded workers/resources, explicit loss states), and `MAX_MESSAGE_BYTES = 8 * 1024 * 1024 = 8,388,608` bytes per HTTP message.
- **Confirmed unchanged:** existing filtering, enforcement, `framing_failure` policy, forwarding and substitution behaviour.
- **Not a delivery blocker:** PD-1 (large/streamed body enforcement) is now an **optional future** decision. Capture ships without it; current enforcement behaviour stays.
- **Still needs sign-off before code:** the designer-call defaults in §13 (except the cap) and the contract/migration details in §11. These are engineering review items, not product blockers.

> **Prior approval is obsolete.** Revisions 2/3 were incremental-only and forbade full accumulated reparse. Revisions 4–7 implement the user's requirement to retain the **entire raw message prefix** and re-parse it **from byte 0**. Any approval or implementation plan based on revision 3's capture semantics is void.

## Summary for approval (start here)

**Capture requirement.** Retain the **entire accumulated raw message prefix** per HTTP message and per direction (not the whole TCP connection), and re-parse it **from byte 0** on geometric block milestones (4 KiB, 8, 16, 32 … with a 250 ms coalescing gate that merges eligible passes but never creates one), plus one mandatory **full parse at completion**. Boundary framing stays incremental and cheap on the relay task; the full reparse runs on bounded workers. Nothing blocks forwarding.

**Cap (approved).** `MAX_MESSAGE_BYTES = 8,388,608` bytes (8 MiB) **per message**. Above it, capture stops and the message is explicitly `incomplete` with the observed prefix; there is no full capture or full reparse beyond the cap. This is a finite bound, not unlimited capture.

**Backing.** Disk-backed: messages ≤256 KiB in a permit-budgeted RAM arena (64 MiB), larger messages in a bounded capture store (256 MiB quota, 1 h TTL), one raw copy, crash-safe append and recovery from persisted bytes.

**Delivery.** Durable replay is retained unchanged: optional live side path plus a bounded, fsynced event spool with epoch/sequence, ACK only after a crash-durable SQLite commit, replay-then-continuous-tail, explicit gaps. The capture store is separate and has no ACK/replay.

**Bounded resources, explicit loss.** Fixed worker pool, blocking permits acquired before spawn, bounded job/append queues with per-flow shares, bounded fds and store quota. Overload, cap, eviction, fsync failure, or an unsupported plugin yields `incomplete`/`unavailable` with a reason — never a false `final`.

**"Visible traffic" (user clarification).** Raw captured bytes are the primary visible artifact: they are viewable **independent of parser success**, including when the parser is unsupported, disabled, or reports `opaque`/`incomplete`. Parsed fields are **supplemental** on top of the raw bytes, never a precondition for visibility. Availability is bounded by the store quota and TTL: an expired or evicted body is reported as `expired`/`evicted`, not as "no traffic", and no fetch is promised outside the configured quota. This does **not** add a new arbitrary raw export or widen access: the same authenticated, authorized product permissions apply, with the same audit and the same bounded fetch API (§5.9).

**Existing behaviour is unchanged.** Relay bytes, framing, filtering, request-checker `framing_failure` policy, flag-substitution forwarding, and the current fail-open/fail-closed decisions stay exactly as they are. This is a **capture-only rework**.

**What stays current on unsupported/enforcement cases (so this approval is not misleading):**
- Requests/streams the native HTTP parser cannot frame remain byte-transparent passthrough; capture marks them `opaque`, relay continues, and the raw bytes remain visible.
- Enforcement still runs only where the relay already buffers a complete framed request; there is no new buffering and no new blocking point.
- Large/streamed/chunked bodies are **not** content-blocked; body-content rules stay observational. `Expect: 100-continue` handling is unchanged.
- Response blocking is not implemented.
- Capture events never trigger a block, drop, or checker.

**PD-1 is optional and not a delivery blocker.** It decides whether large/streamed bodies may later be buffered and blocked. It is not answered here, and nothing in this capture rework chooses allow or reject. Capture-only delivery ships with today's filtering/security promise intact; a later enforcement change is a separate decision with its own approval and ADR.

**Remaining before code:** sign off the §13 defaults and §11 contracts. No performance claim is made; the §16.6 benchmark matrix must run before any number is quoted.

- Date: 2026-11-28
- Repository: `/home/Technik12345/vscodeprojects/ad-hydra`
- Baseline: `c253b7b6a6897e70db5d16f012bd9a33d2445e83` (`main`) plus the uncommitted user work listed in §0.1
- Product truth: `SPEC.md`; delivery order: `IMPLEMENTATION_PLAN.md`; layout contract: `REPOSITORY_STRUCTURE.md`
- Scope of this revision: **this one file only**. It does not edit `SPEC.md`, `DECISIONS.md`, contracts, code, migrations, tests, deployment, or the team-1 host.
- Approval gate: the design is approved for the capture rework; the §13 defaults and §11 contracts still need engineering sign-off before code. PD-1 is an optional future decision and not a blocker. Defaults marked **[designer call]** remain proposals.

---

## 0. How to read this document

### 0.1 Preserved work and investigation basis

`git status` at design time contains unrelated user work: modified `.github/workflows/ci.yml`, `DECISIONS.md`, `crates/hydra-protocol-runtime/src/utf8.rs`, `docs/HANDOFF.md`, `docs/traffic-workspace.md`, `frontend/src/features/traffic/TrafficPage.vue`, `tests/e2e/browser_streams_workspace.py`; untracked `IDEA.md`, `ad-test/`, `crates/hydra-protocol-runtime/tests/utf8_density.rs`, `docs/CTF_SANDBOX_WORKLOG.md`, `docs/team1-capture-verification.md`, `frontend/src/features/traffic/workspaceState.ts`, `frontend/tests/workspace-state.test.ts`, `plugins/examples/crypter-grpc/`, `scratch/`, `tests/e2e/utf8_dense_telemetry.py`.

This design does not overwrite, revert, or depend on any of those changes. Where it cites a dirty file (`utf8.rs`), it treats committed behaviour as the baseline and the local change as unverified.

Evidence used:

- Read-only local investigation `/tmp/opencode/hydra-missing-streams-investigation.md` (H1–H10, repros, exact source lines).
- Read-only team-1 audit `/tmp/opencode/hydra-team1-live-audit-20261128.md` (installed state, loss, orphans, retention).
- Committed source, contracts, migrations, docs. Every claim below was re-checked against the repository.

### 0.2 Decision labels

| Label | Meaning |
| --- | --- |
| **SPEC** | Required by `SPEC.md` or an explicit amendment |
| **ADR** | Required by an accepted `DECISIONS.md` entry |
| **Designer call** | Proposed default/behaviour in this draft; needs approval |
| **PD** | Product decision that the designer must not make alone; listed in §20 |

### 0.3 Correct core distinction (revised)

TCP reads are **arbitrary byte chunks**, not protocol messages. One read can contain half a header, three pipelined requests, one whole body, or the tail of a chunked body plus the start of the next response. Therefore the design uses two layers:

- **L1 — boundary framing** runs incrementally on the relay task. It answers only "where does this message start and end, and how many bytes belong to it". It is O(new bytes) and makes no semantic-completeness claim.
- **L2 — semantic reparse** runs on a bounded worker. It retains the **entire message prefix** and re-parses it **from byte 0** at scheduled milestones and once at protocol completion. This is the user's explicit requirement ("re-parsing the accumulated buffer", "entire message").
- Re-parsing the accumulated buffer **per TCP chunk on the relay task** is still forbidden; that is what would be O(n²) on the hot path and would block forwarding.
- Scheduled full-message reparse on a worker is not free: geometric thresholds bound it at `< 3n` total bytes; §5.5.2 and §5.13 quantify it.
- A live progress update is not a message boundary and is not an enforcement point.

### 0.4 Revision-5 corrections (delta from revision 4)

| Review item | Correction |
| --- | --- |
| Thresholds vs timer | §5.5.2: geometric thresholds are the **only** trigger; 250 ms is a coalescing gate, never a pass-creating timer; optional UI refresh is display-only with no O(n) guarantee; `< 3n` proven by a work-counter schedule test |
| Missing durable ranges | §9.10/§10.4: out-of-order is held in a bounded reorder window and never inferred as a gap; a gap aggregate and cursor advance commit atomically only when the spool's valid-segment index proves absence |
| Final vs durability | §5.4.3/§5.5.3: `final` requires `durable_prefix >= L1 final length`; fsync failure → `incomplete`; recovery length = last valid CRC chunk; sidecar persists final `event_id`/`revision` and republish is idempotent |
| Upgrade/CONNECT | §5.2.3: new `tunnel_pending` state; post-request bytes are never reparsed as new HTTP until the response; bounded and non-blocking |
| Per-direction EOF | §8.1: each direction finishes independently; `flow_closed` only after both or flow-wide termination; half-close preserved |
| Parse vs availability | §5.8/§5.9: `parse_state`, `body_availability`, `retention_state` are independent; fetch validates generation/prefix and returns `410` on expiry/shorter recovery |
| SQL dedup | §10.3: `ON CONFLICT(event_id) DO NOTHING` on the base table; `INSERT OR IGNORE` is rejected because it swallows CHECK violations and misreports poison as duplicate |
| Loss ledger / permits | §9.9/§5.4.1: added `append_queue_full`, `ram_budget`, `store_tail_lost`, `store_fsync_failed`, `window_limit`, `reorder_window_overflow`; RAII permits; append queue counts chunks with per-flow share |
| Cap scope | §5.3.5/§18: `MAX_MESSAGE_BYTES = 8,388,608` bytes (8 MiB) **per message, user-approved 2026-11-28**; the whole-message guarantee is bounded by it |
| WASM bounds/metadata | §5.7: both raw 65,536 and encoded 512 KiB bounds; `serde(default)` capability plus version gate because `ParserMetadata` uses `deny_unknown_fields` |
| Blocking I/O | §5.4.3/§5.5.4: dedicated bounded blocking threads with permits acquired before spawn; fd/job bounds |
| Module layout | §12: all capture code under `inspection/capture/`, no top-level `capture/` without an ADR |

---

## 1. Problem statement and verified evidence

### 1.1 What fails today

| Failure | Current mechanism | Evidence |
| --- | --- | --- |
| HTTP response over 64 KiB permanently disables response decoding | `LIMIT = 65_536`; any error sets `failed=true` and clears buffers; later feeds return empty | `crates/hydra-protocol-runtime/src/http_response.rs:5,26,42,140,203`; investigation H1 |
| One direction suppresses the other direction's close-time summary | `Flow::drop` emits `byte_summary` only when `!reported_message` | `apps/hydra-proxy/src/telemetry/mod.rs:468`; `apps/hydra-proxy/src/transport/tcp.rs:415`; investigation H4 |
| Request parser rejects common HTTP and disables the whole flow | rejects `Transfer-Encoding`, `Upgrade`, `Expect`; request body > 49 KiB; > 64 KiB read; exact `HTTP/1.1` only | `crates/hydra-protocol-runtime/src/http.rs:77,95,132-164,187`; investigation H2 |
| Header scan is O(n²) for slow header arrival | `self.buffer.windows(4).position(...)` rescans the whole buffer on every feed | `crates/hydra-protocol-runtime/src/http.rs:87-91`; `http_response.rs:49` |
| Framing overflow leaves a request-only flow | `max_frame` overflow clears both buffers and permanently disables inspection | `crates/hydra-protocol-runtime/src/framing.rs:67-100`; `tcp.rs:443-519`; investigation H3 |
| Normal telemetry is lossy and has no replay | `broadcast::channel(1024)`; no subscriber or lag increments `dropped`; only critical flags have a spool | `apps/hydra-proxy/src/telemetry/mod.rs:52,319-324`; `grpc/telemetry.rs:81-125`; investigation H7 |
| Core ingestion is all-or-nothing per batch | every event is converted before one transaction; one bad event drops up to 64 healthy events | `apps/hydra-core/src/infrastructure/proxy_client/mod.rs:153-162`; `modules/traffic/repository.rs:221-228`; investigation H8 |
| Orphan messages are invisible | `traffic_messages` rows can exist with no `traffic_flows` row; list reads only flows; no reconciliation | audit §D; investigation §8b.7 |
| Retention deletes whole streams silently | 256 MiB/service; deletes whole closed sessions; `decoded_incomplete` only for active trimming | `modules/traffic/retention.rs:2,56-70,106-109`; audit §F |
| Raw history TTL looks like data loss | 24 h TTL deletes history on Proxy start | audit §"Why old streams have metadata but no raw bytes"; `apps/hydra-proxy/src/history/storage.rs` TTL |
| Empty `service_id` is accepted by Core | `convert` checks only `len() <= 128`, not non-empty | `apps/hydra-core/src/modules/traffic/repository.rs:578-585` |
| SQLite durability is not explicitly pinned | `open` sets WAL, `busy_timeout`, `wal_autocheckpoint`, `journal_size_limit`; no `synchronous` pragma, so the effective level is build-dependent and unverified | `apps/hydra-core/src/infrastructure/db/mod.rs:23-28` |

### 1.2 Team-1 measurements that constrain the design

The 2026-11-28 audit is the current production reference:

- Interception is **absent** since the 2026-11-26 reboot: zero `hydra-*` NAT rules; public traffic bypasses Hydra. The Proxy had `events_received=0` before probes. This is an operator/deployment gate, not a code fix (§19).
- When traffic reached the listeners, Proxy → Core → SQLite → history → API worked end to end with zero drops (2 marked probe flows).
- 51 flows / 1,737 message rows had **no `flow_opened`**, so they were invisible; 1,678 `subscriber_lag` markers summed **6,589,739 skipped events** over the retained window.
- 6 of 82,164 flows were genuinely request-only with non-zero response bytes, all UDP vault, all `decoder_warnings: []` — the silent one-direction suppression shape.
- Four services were at the 256 MiB decoded cap; retention deletes oldest closed sessions, and `decoded_incomplete` was false on all 82,164 flows.
- The old raw histories were gone because the 24 h TTL elapsed during a ~34.5 h outage.

These numbers are not a new SLO. They show that **decoded-row loss and invisible flows dominate**, and that a correct fix must preserve relay bytes while making capture state explicit.

---

## 2. Requirements

### 2.1 Functional

| ID | Requirement |
| --- | --- |
| F1 | Retain the **entire message** per direction and re-parse the accumulated prefix **from byte 0** at scheduled milestones and at protocol completion. Boundary framing stays incremental and cheap on the relay task. |
| F2 | Live parsed data appears when a message starts and updates from completed reparse milestones; the message is `final` only after the full-prefix pass succeeds. |
| F3 | Stable message IDs and generations across updates/replay; monotonic producer revisions; `pending`/`partial`/`final`/`aborted`/`opaque`/`incomplete` states explicit. |
| F4 | Request and response directions are independent; failure/limit in one never disables the other. |
| F5 | Preserve raw ordered headers/trailers (casing, duplicates, whitespace) per ADR020, bounded. |
| F6 | Fixed-length, chunked, close-delimited, HEAD, 1xx, 204/304, 101 Upgrade, CONNECT, cleartext HTTP/2 passthrough, malformed opaque fallback. |
| F7 | Accurate per-direction and per-message totals: wire bytes, entity bytes, parsed-through offset, opaque bytes, message counts, reparse count/amplification, capture state. |
| F8 | Bounded live fan-out with coalesced progress updates; bounded full-body fetch; no unbounded replay/storage. |
| F9 | Bounded durable spool for parsed capture events with nonblocking admission, dedicated writer, explicit fsync/commit boundary, epoch/sequence, quota, replay, ACK. |
| F10 | Core ACKs only after a crash-durable SQLite `COMMIT`; replay is idempotent including revisions; poison events cannot wedge replay. |
| F11 | Reconnect/crash gaps are explicit markers; crash-window truth is documented and observable. |
| F12 | Core decouples receive from writer with byte-accounted bounded queues, per-event validation isolation, periodic bounded retention, WAL reads, synthetic flow rows for orphans, bounded tombstones/floors. |
| F13 | Filtering/enforcement semantics remain those of `SPEC.md`/ADRs; capture and previews are observational. |
| F14 | No new permanent process, no Core↔Proxy Cargo dependency, Core-only SQLite, no raw packet stream on telemetry. |
| F15 | A capture store keeps raw message bytes once (RAM threshold + disk backing), distinct from the durable event spool, with quota, retention, cleanup, and recovery. |
| F16 | Full body access is a bounded, authenticated, audited chunked fetch, not a huge JSON row or WS frame. |

### 2.2 Non-functional

| ID | Requirement |
| --- | --- |
| N1 | Relay is async and nonblocking; no disk I/O, SQLite, gRPC await, or unbounded allocation on the relay task. |
| N2 | Every queue, parser buffer, message count, preview, spool, and metadata table has a hard bound, bound in **both count and bytes**. |
| N3 | Overload degrades capture visibly; forwarded bytes remain exact. |
| N4 | Boundary framing is O(new bytes); semantic reparse work is bounded per job and scheduled, with cost stated as O(sum of prefix lengths) / O(n²/B) for fixed blocks, never mislabeled O(n). No rule evaluation from capture events. |
| N5 | Disk budgets are separate: capture store, capture spool, raw history, decoded SQLite, logs. |
| N6 | Memory fits the SPEC proposed targets (≤300 MiB idle, ≤500 MiB bounded load on 2 vCPU/2 GiB) under a documented workload; no claim until measured. |
| N7 | Sensitive captured content follows product authentication/permissions; spool files are private; no secret is logged or exposed outside the authenticated API. |
| N8 | Audit/provenance rules for reads/writes are unchanged. |
| N9 | Wire/OpenAPI changes are additive and capability-gated; Core-first upgrade. |
| N10 | Reproducible tests and a throughput sweep/baseline exist before any performance claim. |

### 2.3 Explicit non-goals

- No HTTP/2 semantic decoding, no WebSocket frame decoding, no TLS decryption without termination.
- No full packet capture, no per-packet SQLite rows, no raw packet broadcast.
- No arbitrary-host execution, packet injection, or new network surface.
- No guarantee of zero loss before durable admission or beyond quotas.
- No promise that streamed body previews can block/drop a message before it is forwarded.
- No new permanent daemon, broker, Redis, PostgreSQL, eBPF, Suricata, or Docker daemon.

### 2.4 Hard architectural constraints

- Exactly two always-running binaries; no third daemon and no Core↔Proxy Cargo dependency (`REPOSITORY_STRUCTURE.md:159-176`).
- Core is the only SQLite owner and the only migration owner; Proxy owns only its private store/spool/history files.
- The relay path never awaits disk, SQLite, gRPC, auth, or UI work; capture append admission is nonblocking, and reparse runs on bounded workers.
- Telemetry carries parsed events, never raw packet streams; raw bytes stay in the bounded capture store/history and are fetched in bounded chunks.
- Unknown protocols and malformed/unsupported HTTP remain byte-transparent passthrough.
- Every queue/buffer/table/quota has an explicit bound in count and bytes; overload is counted and visible.
- A message above the configured cap is explicitly incomplete, never silently complete or unbounded.
- Mutations and sensitive reads keep actor provenance/audit; no author is accepted from client input.
- Contract changes are additive and capability-gated; generated protobuf is never hand-edited.
- No VM/team-1 change is authorized by this document.

---

## 3. Approaches considered

### 3.1 Incremental-only parsing — rejected by explicit user direction

Keep the existing incremental decoders, add bounded previews, and never retain the whole message.

- **Pros:** cheapest per byte; no capture store; no reparse amplification; smallest RAM/disk.
- **Cons:** does not meet the user requirement. It cannot answer questions that require the whole message (late headers, trailer-dependent semantics, final framing validation, a true entity view), and it is the source of the current one-direction-disable and 64 KiB failure modes.
- **Verdict:** **rejected.** The user explicitly asked to retain and re-parse the accumulated buffer, entire message. Revision 3's incremental-only approval is obsolete.

### 3.2 Full-RAM entire-message reparse

Retain every message in RAM, reparse the accumulated prefix from zero on milestones and at final.

- **Pros:** simplest ownership; no disk I/O; lowest parse latency; easy contiguous parser input.
- **Cons:** RAM scales with concurrent message size. A handful of 8 MiB uploads plus pipelining can exceed the 2 GiB host budget; giant or slow messages can evict everything; no recovery after restart; violates the "all state bounded" rule unless the message cap is very small.
- **Verdict:** rejected as the default. Viable only for small messages, which is why it survives as the **RAM tier** below the threshold (§5.4).

### 3.3 Disk-backed entire-message reparse — selected (recommended)

Keep a small RAM threshold for small messages, spill larger messages to a bounded disk-backed capture store, and reparse the accumulated prefix from zero on bounded workers.

- **Pros:** meets the full-message requirement; bounded RAM independent of message size; survives restart and can reparse from persisted bytes; one raw copy; fits the 2 vCPU/2 GiB target.
- **Cons:** disk I/O and quota management; parse latency depends on the store; needs crash-safe append/recovery; requires a bounded read-window parser rather than a single contiguous buffer.
- **Verdict:** **selected.** The RAM tier remains for small messages; disk backing handles the long tail. This is the manager-recommended direction and the user delegated the architecture.

### 3.4 Delivery remains hybrid: live side path + durable event spool

The capture architecture above is about **how bytes are retained and reparsed**. Delivery of parsed results keeps the previously selected hybrid:

1. **Live side path:** parsed milestone events are broadcast immediately for low latency. Live events carry `event_id` and cannot advance the durable ACK.
2. **Durable path:** the same events are admitted nonblockingly to a bounded spool; a dedicated writer assigns sequence and fsyncs; Core replays and continuously tails the spool.

Idempotency by `event_id` and monotonic revisions makes duplicate delivery harmless. ACK is a durable watermark over **spool** sequences only. The capture store is **not** the spool and has no ACK/replay semantics (§5.4.5).

- **Verdict:** retained. The user's new requirement changes capture/parse, not the durability contract.

---

## 4. Architecture

### 4.1 Component diagram

```mermaid
flowchart LR
  C[Client] -->|TCP bytes| P[hydra-proxy]
  P -->|exact bytes| U[Upstream]
  U -->|exact bytes| P
  P --> C

  subgraph Proxy["hydra-proxy (data plane)"]
    RELAY[transport TCP/UDP relay]
    L1[L1 boundary framing<br/>incremental, relay task]
    STORE[(capture store<br/>RAM tier + disk backing<br/>raw message bytes)]
    L2[L2 reparse workers<br/>bounded pool]
    EVT[telemetry/events<br/>stable IDs + preview + body ref]
    LIVE[broadcast live ring]
    ADM[spool admission<br/>accounted queue]
    SPOOL[telemetry/spool<br/>single writer + fsync + quota]
    GRPC[grpc/telemetry<br/>stream + ack]
    RELAY --> L1
    L1 -->|append prefix| STORE
    STORE -->|bounded read window| L2
    L2 -->|milestone/final| EVT
    EVT -->|live side path| LIVE --> GRPC
    EVT -->|durable path| ADM --> SPOOL --> GRPC
  end

  subgraph Core["hydra-core (control plane)"]
    RX[proxy_client reader<br/>accounted queue]
    WR[traffic writer<br/>per-event projection + tx]
    DB[(SQLite WAL, synchronous=FULL<br/>Core-only)]
    READ[infrastructure/db read pool<br/>WAL reads]
    WS[WS/SSE fan-out<br/>coalesced]
    RET[retention command<br/>executed by writer]
    GRPC --> RX --> WR --> DB
    WR --> WS
    READ --> WS
    WR --> RET --> DB
  end

  GRPC -->|EventBatch| RX
  WR -->|AckCapture after durable COMMIT| GRPC
  WS -->|live frames| UI[Browser]
  UI -->|REST/WS + bounded body fetch| Core
  Core -->|GetCaptureBody| STORE
```

The **live side path** (`L2 → EVT → LIVE → GRPC`) and the **durable path** (`EVT → ADM → SPOOL → GRPC`) are drawn separately. Only the durable path has sequence/ACK/replay; the live path is optional latency.

### 4.2 Process and ownership rules

- Exactly two always-running binaries; no new process (`SPEC.md` §2, `REPOSITORY_STRUCTURE.md:159-176`).
- Core owns SQLite and migrations; Proxy owns the capture store, spool, and history files; neither imports the other.
- Telemetry carries parsed events, never raw packet streams (`SPEC.md` §2, §7; ADR021). Raw message bytes live in the capture store and are fetched in bounded chunks.
- The relay task never awaits disk, SQLite, gRPC, or worker completion. It appends through a bounded admission path and returns to forwarding.
- All state that can grow is bounded by count, bytes, time, or quota (§13).

### 4.3 End-to-end event flow

1. Relay reads a chunk and forwards it unchanged.
2. L1 framing consumes the chunk incrementally, finds message boundaries, and appends the bytes to the message's capture-store prefix.
3. At geometric milestones and on completion, L2 workers reparse the prefix **from byte 0** using bounded read windows.
4. A successful L2 pass publishes a milestone/final event with fields, a bounded preview, and a `body_ref` (never the full body).
5. Events go to the live side path and the spool admission queue.
6. The spool writer assigns a sequence on append, fsyncs, and makes the record replayable.
7. Core's reader validates epoch/sequence, enqueues byte-accounted batches, and detects gaps.
8. Core's writer projects each event independently, applies upserts in a transaction, commits with the durable watermark, then acknowledges the spool.
9. Core publishes committed updates to WS; the UI merges by `message_id`/revision. Full bodies are fetched on demand in bounded chunks.

---

## 5. Capture architecture: incremental boundaries + full-message reparse

### 5.1 Two layers, and what each may claim

The user requirement is explicit: retain the **entire message** and **re-parse the accumulated buffer from byte zero**. That supersedes the earlier incremental-only draft. The architecture separates two layers so the relay stays cheap:

| Layer | Runs where | Cost | What it may claim |
| --- | --- | --- | --- |
| **L1 — boundary framing** | Relay task, incremental | O(new bytes) per read | Message boundaries, body framing, byte counts, `started`/`aborted`/`opaque`. **No semantic completeness claim.** |
| **L2 — semantic reparse** | Bounded worker, off the relay task | O(prefix length) per pass; scheduled | Fields, headers, body/entity semantics for the prefix parsed. `entire_parse=true` only after a pass read `0..prefix_len`. |

L1 never re-parses the accumulated buffer. L2 always starts at byte 0 of the message prefix. The earlier statement "re-parsing the accumulated buffer on every chunk is forbidden" is narrowed to: **per-TCP-chunk reparse on the relay task is forbidden**. Scheduled full-message reparse on workers is the selected design.

Per-direction L1 states: `idle` (no bytes/between messages), `headers` (bounded header block), `body` (framing body, appending), `tunnel_pending` (101/CONNECT awaiting the response; post-request bytes are opaque and never reparsed as HTTP), `tunnel` (established, opaque), `opaque` (malformed, no further semantic parse), `done` (direction ended). These are framing states, not parse-completeness states. Per-message parse states are `started`, `pending`, `partial`, `final`, `aborted`, `opaque`, `incomplete` (§5.8); `stale` is a Core overlay, never a parser state.

A message is visible early (`started`) from L1 headers, becomes `partial` after an L2 milestone, and becomes `final` only after L1 reports completion **and** an L2 pass over the full prefix succeeds. Overload produces `incomplete`/`unavailable`, never `final complete`.

### 5.2 Layer 1 — incremental framing for boundaries only

#### 5.2.1 Header validation and raw preservation

- Add `httparse` to `hydra-protocol-runtime` (designer call; small, mature, no_std-capable). Use it to validate request/status lines, header syntax, and header count **once**, after the header block is complete.
- **Do not** use `httparse` as the storage representation. ADR020 requires observed header order, duplicate names, original casing, and whitespace. After validation, scan the raw header block **once** and retain ordered `{name, value}` slices exactly as observed, bounded by §7.
- If `httparse` and the raw scan disagree, treat the header block as malformed (`opaque`) rather than inventing a normalized view.
- Header blocks are ≤16 KiB, so the L2 parser can always read the whole header block contiguously even when the body is disk-backed.

#### 5.2.2 Incremental header terminator scanner

Replace the current `windows(4).position(...)` rescan (`http.rs:87-91`, `http_response.rs:49`) with a small state machine that advances only over newly appended bytes:

```text
state ∈ {Start, CR, CRLF, CRLFCR, Done}
for each new byte: advance; on Done record header_end; stop scanning.
```

This makes boundary detection O(new bytes) instead of O(buffer). The scanner state is per direction and resets after each message.

#### 5.2.3 Boundary state machine

```text
Idle
  -> Headers (accumulate up to 16 KiB; no message emitted)
  -> MessageStarted (header block complete; method queue updated here)
       -> BodyFixed { remaining }
       -> BodyChunked { size-line | data | data-crlf | trailers }
       -> BodyCloseDelimited
       -> NoBody (HEAD / 1xx / 204 / 304)
       -> Tunnel (101 / CONNECT)
  -> MessageComplete (framing done; final L2 job queued)
  -> Idle (next message) | Tunnel | Opaque
```

Rules:

- **Header accumulation** is bounded: 16 KiB total, 128 fields, 8 KiB request target, 8 KiB field value. On overflow: emit one `opaque` marker with `reason="header_limit"`, close the accumulator, and continue relaying; do not disable the other direction.
- **Fixed body:** track `remaining: u64` and append each received byte to the message accumulator (§5.3); do not discard it.
- **Chunked body:** parse size lines incrementally (hex, bounded digits, max chunk size), then data bytes, then CRLF, then trailers with the same header caps. Chunk extensions are skipped with a bound. **All chunk framing bytes, data bytes, and trailers are appended to the accumulator** because L2 re-validates them from zero.
- **Close-delimited body:** append until EOF. `complete` at clean EOF; `aborted` on reset/error with observed length.
- **HEAD:** response has no body regardless of `Content-Length`; complete at headers. The request-method queue is updated **at request header completion**, not at body completion, so a slow upload does not delay response interpretation. Queue cap 128; on overflow, mark the response direction `opaque` with `reason="method_queue_limit"` instead of failing the flow.
- **Unknown request method:** if the response direction cannot associate a method (queue empty because the request was opaque or was a tunnel), the response is **`opaque`** with `reason="method_unknown"`. Never guess HEAD vs non-HEAD.
- **1xx:** each informational response is its own message (`message_type="informational"`); it does not consume the request method. The final response follows.
- **204/304:** no body; complete at headers.
- **101 Switching Protocols:** complete the 101 response, then enter **`TunnelPending`** for both directions. In `TunnelPending`, bytes after the 101 are treated as opaque tunnel payload and are **never** interpreted as a new HTTP message until the tunnel is established; nothing is reparsed as HTTP. No WebSocket parsing is invented.
- **CONNECT:** complete the CONNECT request, then enter `TunnelPending`. After a 2xx response the directions become `tunnel`; a non-2xx response returns to normal HTTP parsing. While pending, post-request bytes are opaque and are **not** parsed as a new request, so a client that sends early tunnel data cannot be misread as a second HTTP message.
- **TunnelPending is bounded and non-blocking:** its pending bytes are counted and dropped/opaque-marked at a small cap (e.g. 16 KiB; designer call) and are never queued for HTTP reparse. It never delays relay; the relay forwards immediately regardless of the pending state.
- **HTTP/2:** only **cleartext** signals are detectable: the client preface `PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n` and an `Upgrade: h2c` request. TLS ALPN is not a signal here because the Proxy offers only `http/1.1` (`apps/hydra-proxy/src/transport/tls.rs:4-5,58,100`). Mark the flow `http2_passthrough`; no semantic parsing in either direction; relay unchanged. Do not claim TLS h2 detection.
- **Expect: 100-continue:** headers are forwarded immediately; accumulation starts at the header block; the body may arrive after an interim `100 Continue` or never. L1 does not wait for the body before forwarding headers. On timeout/close, the message becomes `aborted` with observed bytes.
- **Pipelining:** loop over messages in one chunk. Cap work per feed (64 messages or 256 KiB consumed) and continue on the next feed; never drop unconsumed bytes. Completed messages awaiting L2 are bounded by the pipeline cap (§5.3.4).
- **Malformed/unsupported:** one `opaque` marker with a bounded reason code and byte offset; close the accumulator; no more semantic parsing in that direction. The other direction continues.
- **Request smuggling / ambiguity (reject as `opaque`, never guess):**
  - both `Content-Length` and `Transfer-Encoding` present;
  - multiple `Content-Length` values that differ (identical duplicates are still ambiguous for capture; mark `opaque` with `reason="conflicting_content_length"`);
  - `Transfer-Encoding` where `chunked` is not the final coding;
  - obs-fold (a header line starting with SP/HTAB);
  - whitespace before the colon in a field name;
  - bare LF line endings where CRLF is required.

#### 5.2.4 Location

- Pure boundary/parser code lives in `crates/hydra-protocol-runtime/src/http_stream/`. No Tokio, no SQLite, no Proxy types; unit-testable with byte slices.
- Proxy wiring lives in `apps/hydra-proxy/src/inspection/capture/`.
- The existing `http.rs`/`http_response.rs` may remain as compatibility paths during migration; the new path is selected by capability/config and must be the only path before rollout completion.

### 5.3 Layer 2 — entire-message accumulation

#### 5.3.1 Unit of accumulation

The unit is **one HTTP message** (request or response), per direction. It is **not** the whole TCP connection:

- keep-alive starts a new accumulator for each request/response;
- pipelined messages each get their own accumulator, even though they share a connection;
- 1xx responses are separate accumulators;
- a tunnel ends HTTP accumulation for that direction.

An accumulator holds the bytes from the first byte of the start line through the current prefix end, exactly as received. The prefix is **immutable at each length**: appending creates a new generation `g = new_length`; existing prefixes are never rewritten.

#### 5.3.2 Raw wire bytes vs entity bytes

| Term | Meaning | Stored? |
| --- | --- | --- |
| **Raw wire bytes** | Start line + headers + CRLFs + body bytes **including** chunk sizes/CRLFs and trailers | **Yes**, once, in the capture store. This is what L2 re-parses. |
| **Entity bytes** | Transfer-decoded body (chunk framing removed; fixed/close body unchanged) | **No** by default; derived as a view during L2. |
| **Content-decoded bytes** | After `Content-Encoding` (gzip/br) | **No**; only if an explicit decoder exists, and never claimed universally. |
| **Preview** | Bounded 4 KiB slice of raw or entity for display | Yes, bounded, in events/rows. |

Entity bytes are **not** stored as a second copy by default. A full entity fetch is derived on demand from the raw store with bounded streaming (§5.9). This avoids the redundant-copy trap: one raw copy in the capture store, one bounded preview in telemetry, and the existing bounded history tail are the only copies.

#### 5.3.3 Ownership and copy discipline

- The **capture store** owns the bytes. A message record owns a handle `{store_id, message_id, generation, prefix_len, placement}`.
- L2 workers borrow **read-only windows** from the store; they never own or clone the full body.
- Telemetry events carry `body_ref` (store id, message id, generation, prefix length, placement class) plus a bounded preview. They never carry the full body.
- Core stores metadata, parsed fields, and preview; it does **not** store the raw body in SQLite. Full-body reads go through an authenticated bounded fetch (§5.9).
- The existing raw history tail (64 KiB/direction) remains a separate bounded feature. It may overlap the last bytes of the capture store; the overlap is bounded and small. Consolidating history onto the capture store is a future option, not required here.

#### 5.3.4 Keep-alive, pipelining, Expect, tunnels

- **Keep-alive:** each message is independent; the next accumulator starts after the previous message's framing ends.
- **Pipelining:** at most `PIPELINE_OPEN_MAX` (default 32; designer call) completed-but-not-yet-final-parsed messages per direction. If the cap is reached, intermediate milestones for the oldest messages are coalesced or skipped, but the **final** job is retained. The relay never waits.
- **Expect:** headers start the accumulator; the interim 1xx is its own message; the body appends when it arrives. No body-before-header wait.
- **Tunnels:** after 101/CONNECT 2xx, accumulation stops; bytes are opaque and counted, not parsed.
- **Request/response correlation** uses the bounded method queue from L1; a missing method makes the response `opaque`, never guessed.

#### 5.3.5 Message size cap and incomplete passthrough

- `MAX_MESSAGE_BYTES = 8 * 1024 * 1024 = 8,388,608` bytes **per HTTP message (user-approved 2026-11-28; not per flow, not per connection)**. The user's words were "8 mib is enough". Changing it later requires a new product decision, not a config default change.
- **The entire-message guarantee is qualified by this finite cap.** "Entire message" means the whole raw message prefix *up to `MAX_MESSAGE_BYTES`*. Beyond the cap there is no full capture and no full reparse, only an explicit `incomplete` prefix. Changing the value later requires a new product decision, not a config default change.
- Above the cap: stop appending, keep framing counters, set `capture_incomplete=true`, `entire_parse=false`, `reason="message_cap"`, and continue relaying unchanged. The existing enforcement policy is untouched (PD-1).
- Exactly at the cap: the final parse is allowed (8,388,608 bytes inclusive).
- A message whose cap is exceeded is never shown as `final complete`; it is `incomplete` with the observed prefix length.
- UDP datagrams use the same cap but are naturally bounded by the datagram size; oversized datagrams are counted and not accumulated beyond the cap.

### 5.4 Capture store: RAM threshold plus disk backing

#### 5.4.1 Placement policy

- `RAM_MESSAGE_THRESHOLD` default **256 KiB** (designer call). Messages at or below it live in a bounded RAM arena; larger messages are disk-backed from the first byte (or spill at the threshold, whichever is simpler and measured).
- Append admission is **off the relay task**: L1 hands byte chunks to a bounded, byte-accounted append queue. The queue is bounded by **both chunk count and bytes** (e.g. 256 chunks / 8 MiB; designer call) with a **fair per-flow share** so one giant upload cannot consume the whole queue. A store worker performs the RAM copy or file append. The relay never awaits disk, fsync, or a worker. If the queue or the flow's share is full, the message is marked `incomplete` (`reason="append_queue_full"`) and relay continues.
- The queue holds **chunks, not whole messages**; a large message does not occupy one slot for its whole lifetime.
- The RAM arena is permit-budgeted in **bytes** (default 64 MiB total; designer call). A message acquires permits as it grows. If permits are unavailable:
  1. spill the message to disk if disk quota allows;
  2. otherwise mark `capture_incomplete=true`, `reason="ram_budget"`, stop accumulating, and continue relaying.
- **Permits are RAII and released exactly once**, on spill completion, final publication, abort, or eviction. A message that spills releases its RAM permits after the disk copy is durable; a message that ends releases them in its terminal path. There is no path (error, panic, or cancellation) that leaks arena permits, because the permit holder is owned by the message record.
- Disk-backed messages append to a per-message file. No full-body RAM copy is kept for them; only bounded read windows.
- The placement decision is recorded in the message metadata so recovery and fetch use the same location.

#### 5.4.2 File format and metadata

- Root: configured **only** in the Proxy config as `capture_store.path` (default `/var/lib/hydra-proxy/capture-store/`), separate from `history/`, `critical/`, and the event spool. `state.json` records the canonicalized path; startup refuses a mismatched path rather than mixing stores.
- Layout: `capture-store/<epoch>/<flow_hash>/<message_hash>.msg` plus a sidecar `<message_hash>.meta` (or a single append-only metadata log). Hashes avoid path-length and unsafe-name problems.
- Message file: append-only chunk records `magic | version | chunk_len u32 | crc32c | bytes`. The sidecar records `flow_id, message_id, direction, ordinal, created_ms, updated_ms, prefix_len, max_bytes, placement, state, reason, generation`.
- Metadata is replaced atomically (temp → fsync → rename → dir fsync) at milestones, not per chunk.
- Permissions `0700`/`0600`; one Proxy owner; no web server serves the path.

#### 5.4.3 Durability and recovery

- Append is buffered. The store fsyncs at **message final** and periodically for long messages (e.g. every 4 MiB or 1 s; designer call). The fsynced length is the **`durable_prefix` fence** (§5.5.3).
- `parse_state=pending` may be shown before the append is durable; **`final` requires `durable_prefix >= L1 final length` plus a successful full-prefix parse**.
- If an fsync fails, the message becomes `incomplete` (`reason="store_fsync_failed"`); it is never `final`.
- On crash, startup scans the metadata and valid chunk CRCs:
  - `durable_prefix` is recovered from the **last valid CRC chunk**, not from the sidecar's optimistic length;
  - truncate at that chunk; the lost tail is `capture_incomplete`, `reason="store_tail_lost"`;
  - messages with durable bytes but no successful final parse are re-enqueued for reparse from zero; the persisted message start, direction, ordinal, and recovered prefix are the recovery boundary, and L2 re-derives framing from byte 0;
  - the sidecar persists the final `event_id` and final `revision`; if the capture spool never persisted that final event, startup **republishes the same `event_id`/`revision`** (idempotent at Core, §5.5.3);
  - messages whose metadata exists but no valid bytes are marked `unavailable`, not `final`.
- Recovery is bounded by the store quota and by a startup time budget; it never blocks the relay (capture starts degraded and catches up).
- **Blocking I/O never runs on Tokio worker threads.** Append, fsync, and unlink run on dedicated bounded blocking threads (or `spawn_blocking`) with a fixed permit count acquired **before** the work is spawned; a saturated pool applies backpressure to the append queue instead of starving the async runtime. Open file descriptors are bounded by the permit count plus the open-message cap.

#### 5.4.4 Quotas, retention, cleanup

- Global store quota default **256 MiB** (designer call; configurable 32 MiB–2 GiB), with per-service fair shares/reserves (same pattern as §9.4).
- Eviction order: finalized messages oldest-first; **active** messages are pinned up to their cap. Evicting an active message because the quota is exhausted marks it `incomplete`/`unavailable` and is explicit, never silent.
- Retention: default **1 hour after final** or until quota pressure (designer call). Body fetch returns `404/410` with an explicit `evicted` reason after removal.
- Cleanup runs in the store worker, crash-safely (metadata first, then unlink, then dir fsync). It never deletes a message that is still referenced by a pending parse job.
- The store has no ACK/replay semantics; it is a bounded cache of raw message bytes, not a durable delivery log.

#### 5.4.5 Distinct from the durable event spool

| Property | Capture store | Durable event spool (§9) |
| --- | --- | --- |
| Content | Entire raw message bytes | Parsed events + bounded previews + body refs |
| Size class | Large (MiB), quota 256 MiB | Small (KiB), quota 64 MiB |
| Durability | Final fsync + recovery | Per-batch fsync + ACK/replay |
| Retention | 1 h / quota eviction | Until ACK, then trim |
| Consumer | L2 workers, body fetch | Core ingest, UI |
| Replay | No; reparse from persisted bytes | Yes; idempotent by `event_id`/sequence |

The spool never contains the full body, and the store never replaces the spool. This is the explicit answer to "avoid redundant unbounded copies".

### 5.5 Reparse workers and schedule

#### 5.5.1 Job identity

A job is `(message_id, generation, prefix_len, final, service_id, direction, placement)`. `generation == prefix_len` for a message. A job is stale if a newer generation exists and the job is not final. Stale jobs are skipped, counted, and never overwrite newer results.

#### 5.5.2 Milestones: geometric thresholds are the only trigger

- **Geometric byte thresholds:** a non-final pass becomes *eligible* when the prefix crosses `B0 = 4 KiB`, then 8, 16, 32, … doubling up to `MAX_MESSAGE_BYTES` (designer call; B0 configurable).
- **The 250 ms is a coalescing gate, not a timer.** No pass is ever *created* by elapsed time. A threshold crossing creates a pending job; the gate only decides whether an already-eligible job is dispatched now or merged with the next crossing. With no threshold crossing and no completion, no pass runs.
- **Final pass:** always enqueued at message completion, regardless of thresholds or the gate, and always reads the full prefix.
- **Small messages:** below `B0`, only the final pass runs.
- **Coalescing:** if several thresholds are crossed before the gate opens, they collapse into one job at the latest generation. The final job is never coalesced away.
- **Optional UI refresh timer (not a parse trigger):** if a periodic display refresh is desired, it may re-send the last published preview/state at a bounded rate (≤1/s). It must not schedule a reparse, and it carries **no** O(n) or freshness guarantee. It is a presentation timer with its own budget, never a parser input source.

**Proven bound.** With geometric thresholds and no timer, reparse bytes for a message of length `n` are
`≤ B0 + 2·B0 + … + n + n < 3n`, i.e. **O(n) total with a constant < 3**, independent of chunk size and elapsed time. A schedule test with a `WorkCounter` asserts the exact pass list (`B0, 2B0, 4B0, …, n`) and that `bytes_reparsed ≤ 3 × prefix_len`. The fixed-block schedule `B, 2B, 3B, …` is `O(n²/B)` and is **not** the default; it is retained only as a documented comparison.

No claim is made that either schedule meets a given load until §16.6 is measured.

#### 5.5.3 Final pass, durable fence, and completion barrier

- On L1 completion, the message enters `parse_state=pending`, a final job is enqueued, and the flow may close without waiting.
- **`final` requires both fences:**
  1. **Store durability fence:** `durable_prefix >= L1 final length`, i.e. every byte through the message's last byte has been appended and fsynced (or the message is RAM-placed and its arena is durable by construction). If the store fsync fails, the message becomes `incomplete` (`reason="store_fsync_failed"`) and is never `final`.
  2. **Parse fence:** the L2 final pass over `0..durable_prefix` succeeds.
- On recovery, `durable_prefix` is the length of the **last valid CRC chunk**, not the sidecar's optimistic length. A shorter recovery length makes the message `incomplete` (`reason="store_tail_lost"`) unless L1 had not yet reported completion.
- The sidecar persists the final `event_id` and final `revision` **before** publishing. If the capture spool did not persist the final event (crash between store fsync and spool append), startup re-publishes that exact `event_id`/`revision` from the sidecar. Core dedupes by `event_id`, so a republished final is idempotent and cannot create a second row or bump the revision twice.
- If the final pass fails, the message becomes `opaque` or `incomplete` with a reason; it is never `final`.
- If the store evicts the message before the final pass, it becomes `unavailable`.
- The relay and socket close never await the capture job. There is no blocking join on the network task.

#### 5.5.4 Worker pool, queues, fairness, stale suppression

- `CAPTURE_WORKERS` default **2** (designer call; 1–4) on the 2 vCPU target, separate from the relay and from the spool writer. These are blocking workers with permits acquired before spawn (§5.4.3), not Tokio tasks doing disk work.
- **Blocking work never runs on Tokio worker threads.** Store append/fsync, eviction/unlink, and L2 full-prefix reparse run on dedicated bounded blocking threads (or `spawn_blocking`) with a fixed permit count. The permit is acquired **before** spawning, so a saturated blocking pool applies backpressure to the capture queue instead of starving the async runtime. Fd usage is bounded by the permit count plus the open-message cap; the job queue is bounded independently.
- Job queue bounded by **count and metadata bytes** (default 64 jobs / 8 MiB; designer call). Body bytes stay in the store and are not duplicated in the queue.
- Per-service fair scheduling with a small reserve for final jobs. If the queue is full: drop non-final jobs, keep final jobs in the reserve, set `capture_lag=true`, and count the drop. The relay is never blocked.
- A final job that cannot be admitted marks the message `incomplete` (`reason="worker_queue_full"`), not `final`.
- CPU budget: workers yield between jobs; a single job reads at most `READ_WINDOW` (default 64 KiB) at a time and checks cancellation. A giant message cannot monopolize a worker without bounded checkpoints.
- Stale suppression uses generation and revision; a late result for an older generation is discarded before publication.

#### 5.5.5 Parser input contract

- Native HTTP L2 consumes a `MessageReader` over the store: `read_at(offset, len)` with a bounded window (default 64 KiB), sequential from offset 0.
- "Entire-message reparse" means **the parse starts at byte 0 and consumes every byte up to `prefix_len`**, using bounded windows. It does **not** mean a single contiguous allocation of the whole message.
- Headers/trailers are ≤16 KiB, so they are always contiguous. Body parsing streams. If a parser step needs contiguity beyond the window, it must either use a larger bounded window or mark the message `incomplete` with `reason="window_limit"`; it must not silently parse a slice and claim the whole message.
- Parsers that require a single contiguous full input (notably the WASM ABI) are handled explicitly in §5.7.

### 5.6 Native HTTP entire-message parser

- The native parser implements a full pass from byte 0: start line, ordered raw headers, framing (fixed/chunked/close), body/entity accounting, trailers, and bounded preview extraction.
- It may use L1 boundary metadata as a hint, but it re-validates everything; a mismatch yields `opaque`/`incomplete`, never a silent splice.
- Intermediate passes produce partial fields (method/path/status, headers, `body_bytes_seen`, partial preview). Body-derived fields are marked partial until the final pass.
- `entire_parse=true` is set only when the pass read `0..prefix_len` and framing completed. `entire_parse=false` is explicit for cap-exceeded, window-limited, evicted, or failed messages.
- **Feasibility:** the native parser needs contiguity only for the ≤16 KiB header/trailer blocks; body framing is sequential. A 64 KiB read window is therefore sufficient to reparse an 8 MiB message without a full-body allocation.
- The parser is pure and bounded: no Tokio, no SQLite, no Proxy types; it reads through the `MessageReader` trait.

### 5.7 WASM and other plugin decoders (ABI constraint)

Verified current ABI:

- `hydra_protocol_sdk::MAX_INPUT = 65_536`, `MAX_OUTPUT = 65_536`, `MAX_STATE = 65_536` (`crates/hydra-protocol-sdk/src/lib.rs:6-9`).
- `DecodeInput { direction, bytes: Vec<u8>, state: Vec<u8> }` — a **single** `bytes` buffer per call (`:30-35`).
- `hydra-protocol-runtime/src/wasm.rs:194` rejects `bytes.len() > MAX_INPUT`; `:205-212` additionally rejects the **JSON-encoded** input above `512 * 1024` bytes, and fuel scales with input+state.
- Therefore there are **two** independent bounds: raw `bytes` ≤ 65,536 and encoded `DecodeInput` JSON ≤ 512 KiB, the latter including direction, metadata envelope, state, and JSON escaping/array expansion. The effective limit is the *smaller* of the two after overhead; it is not simply `min(65536, 512KiB)`.
- A WASM decoder cannot receive an entire message larger than 64 KiB in one call. Feeding a sliced prefix would be a bounded-window parse, not an entire-message parse, and must not be labeled as one.

**Metadata compatibility (verified).** `ParserMetadata` carries `#[serde(deny_unknown_fields)]` (`crates/hydra-protocol-sdk/src/lib.rs:78-86`) and is decoded from the plugin's JSON (`wasm.rs:164-165`). Adding a `full_message_capable` field is therefore **backward-incompatible for old hosts**: an old host would reject new metadata. Consequences:

- The new field must be `#[serde(default)]` so new hosts read old metadata that lacks it.
- An old host reading new metadata fails hard; so the capability must be **version-gated**, not just additive. Either bump `ABI_VERSION` for plugins that set it, or keep the capability in a separate versioned manifest entry that old hosts ignore. Do not ship a field that makes existing plugins unloadable.
- Tests must cover: old metadata without the field → new host treats it as `false`; new metadata with the field → old-host simulation rejects it (documented), new host accepts; worst-case byte serialization of the encoded input at the boundary.

Policy for this revision:

| Decoder | Entire-message reparse | Behaviour |
| --- | --- | --- |
| Native HTTP | Yes, up to `MAX_MESSAGE_BYTES`, via bounded windows | Authoritative full pass at final. |
| Framing profiles | Boundary framing yes; entire frame payload only if the frame fits the window and the decoder supports full input | Otherwise `entire_parse=false`. |
| WASM plugin, message ≤ effective bound | Conditional | Allowed only if the plugin declares `full_message_capable` **and** the encoded `DecodeInput` fits 512 KiB with state; the host resets state and calls with the whole prefix each milestone. |
| WASM plugin, message above effective bound | **No** under ABI v1 | Keep existing incremental decode for live preview; set `entire_parse=false`, `entire_parse_supported=false`; never claim the whole message. |
| UTF-8 / raw streams | No message boundary | Keep bounded chunk events; no entire-message claim. |

Two options for plugin parity, neither silently applied:

- **A. Explicit unsupported (default):** document that ABI v1 WASM decoders cannot provide entire-message reparse above the effective bound. No false claim; UI shows `entire_parse_supported=false`.
- **B. ABI v2 contract revision (requires separate approval):** add `offset`, `total_len`, `final`, and a `full_message_capable` capability with a version gate. The host may call the plugin with bounded windows and the plugin must be re-entrant from offset 0. Breaking ABI change with its own migration and tests; not part of this draft's approval.

No universal decryption or "entire parse" claim is made for compressed/encrypted bodies.

### 5.8 Message identity, revisions, and state transitions

- **Stable ID:** `message_id = "{flow_id}:{direction}:{ordinal}"`, `ordinal` allocated **once per header-block attempt**. Failed headers reuse the same ordinal (§5.2.1), so a failure cannot create a duplicate ID or a gap.
- **Generation:** equals the current `prefix_len`; monotonically increasing per message. Immutable prefixes.
- **Producer revision:** incremented on each **successful L2 publication** (milestone or final), not per append. A failed/stale pass does not increment it.
- **Direction:** `1=client_to_server`, `2=server_to_client`.
- **Event identity:** `event_id` (UUIDv4) for spool dedupe.
- **Parse state:** `pending` (bytes durable, job queued/running), `partial` (milestone published), `final` (full-prefix pass succeeded), `incomplete` (cap/overload/evicted/window), `opaque`, `aborted`.
- **`parse_state` is independent of body availability and retention**; those are separate axes evaluated at fetch time (§5.9). A `final` message can have evicted bytes.
- **Completion flag:** `capture_complete=true` only for `final`; never for `pending`/`partial`/`incomplete`/`opaque`/`aborted`.
- **Stale suppression:** results with an older generation or revision are discarded; the latest generation wins.
- **Core inferred overlay** (`stale`, `terminal_unknown`) remains separate and never bumps the producer revision (§8.2).

### 5.9 Totals, previews, and full-body access

Per message, three **independent** axes — never collapsed into one flag:

| Axis | Values | Meaning |
| --- | --- | --- |
| `parse_state` | `started`/`pending`/`partial`/`final`/`incomplete`/`opaque`/`aborted` | Whether the reparse reached `final`. |
| `body_availability` | `available`/`evicted`/`unavailable` | Whether the raw bytes can still be fetched **now**. Computed at fetch time, not stored as a promise. |
| `retention_state` | `retained`/`partial`/`expired` | Retention/quota outcome. |

- A message can be `parse_state=final` and `body_availability=evicted` at the same time; the UI must show both.
- Availability is evaluated **at fetch time** against the live store index. A persisted `available=true` bool is not trusted and is not used to promise future fetches.

Per message counters:

| Field | Source |
| --- | --- |
| `wire_bytes` / `prefix_len` | Raw accumulator length |
| `durable_prefix` | Last fsynced length (§5.5.3) |
| `entity_bytes` | Transfer-decoded (dechunked) body length, derived |
| `content_decoded` | `false` unless an explicit content decoder ran |
| `body_bytes_seen` | L1 framing |
| `body_length` | Declared/known where available; optional |
| `parsed_through` | Highest byte offset a successful L2 pass read |
| `reparse_count`, `bytes_reparsed` | Work accounting |
| `amplification` | `bytes_reparsed / max(prefix_len,1)` |
| `entire_parse` | True only for a successful full-prefix pass |

Labels must be accurate: `wire_bytes` is the raw message as received (chunk framing included); `entity_bytes` is dechunked; `content_decoded=false` means the body may still be gzip/br and is **not** presented as decoded text.

#### 5.9.1 "Visible traffic": raw bytes first, parsed fields supplemental

User clarification 2026-11-28: *"better not decoded but visible traffic"* is interpreted as:

- **The raw captured bytes are the primary visible artifact.** A captured message is viewable as bytes even when the parser is unsupported, disabled, failed, or reports `opaque`/`incomplete`. Parser output is **supplemental**: when it succeeds it adds fields, headers, and a text preview on top; when it does not, the bytes remain visible.
- **No parser precondition.** Visibility does not depend on `entire_parse`, `parse_state=final`, or any decoder being enabled. A message with `parse_state=opaque` still exposes its captured prefix through the bounded body fetch and the hex view.
- **Honest states, not empty screens.** An expired or evicted message shows `expired`/`evicted` with the reason and the last known `wire_bytes`, never an empty view that implies "no traffic". An `incomplete` message shows the observed prefix and the cap/overload reason.
- **No promise outside the quota.** Visibility is bounded by the capture store quota (256 MiB), the per-message cap (8,388,608 bytes), and the 1 h TTL. Beyond those, data is gone and is reported as such. Nothing here promises retention of arbitrary history or a complete transcript.
- **No new access surface.** This is not a new arbitrary raw-export API and does not widen authorization. Raw bytes use the same authenticated product permissions, the same audit trail, and the same bounded `GET .../body` route as decoded data; there is no anonymous, unauthenticated, bulk-PCAP, or cross-service bypass. All authenticated users keep their existing equal full rights (`SPEC.md` §3); no role or scope is added.
- **Raw is a view, not a fabricated decode.** Hex/raw rendering never invents parsed content. UTF-8/ASCII remain explicit views with replacement characters for invalid bytes.

- **Preview:** 4 KiB snapshot from the latest successful pass; live preview is a bounded delta from the last milestone. Preview is transport/display only and is **never** fed back as parser input.
- **Full body access:** authenticated `GET /api/v1/traffic/messages/{id}/body?offset=&limit=&generation=` with `limit ≤ 256 KiB` (designer call), served by Core via Proxy `GetCaptureBody` over the capture store.
  - The request must name the expected `generation`; a mismatch returns `409` rather than serving a different prefix.
  - `offset+limit` beyond the current `durable_prefix` is clamped and reported via `X-Hydra-Total-Len`; a recovery-shortened message returns `410` with `reason="store_tail_lost"`.
  - Expired/evicted returns `410`; pending returns `409`; unknown returns `404`.
  - Chunked, resumable by offset, audited. Full bodies are **never** sent through WS or as one huge JSON row.
- **UI:** shows preview and byte totals plus the three independent axes; "Open full body" uses the bounded fetch and re-checks availability on each open. A pending message shows "parsing"; an incomplete one shows the reason and observed bytes.

### 5.10 Request/response independence and fallback

- Request and response have separate boundary state, accumulators, method queues, counters, and opaque flags.
- A request framing failure sets **request** `opaque` only; the response continues. A response failure sets **response** `opaque` only; the request continues.
- The close-time byte summary is emitted per direction whenever that direction has no decoded messages; it is never suppressed because the other direction decoded something (fixes H4).
- Capture-store failure for one direction marks that direction `incomplete`/`unavailable`; the other direction is unaffected.
- If the native path is unavailable, the service falls back to its configured decoder/raw path exactly as today; unknown protocols pass through unchanged.
- Decoder outcomes are **non-fatal per direction** (`DecodeOutcome { messages, direction_state, reason }`), not a single `Err` that sets the whole decoder to `None` (`apps/hydra-proxy/src/transport/tcp.rs:509`). This is additive for native decoders and must not break the WASM ABI.

### 5.11 UDP, framing profiles, UTF-8, raw

- **UDP:** one datagram is one message. Accumulate the datagram (bounded by the datagram size and `MAX_MESSAGE_BYTES`), reparse it at completion, and keep the existing datagram sequence/bounds. No cross-datagram concatenation.
- **Framing profiles:** L1 boundaries stay incremental; overflow becomes per-direction `opaque` instead of disabling both directions (`framing.rs:67-100`). Entire-frame reparse is claimed only when the frame fits the bounded window and the decoder supports full input.
- **UTF-8:** stream-oriented, no protocol message. Keep ADR038 grouping by source bytes and bounded chunk events; do not claim entire-message reparse.
- **Raw:** no invented decoded content; per-direction summaries and explicit capture state.

### 5.12 UI contract

- Flow card: `parse_state`/`entire_parse` badges, per-direction `final/partial/pending/incomplete/opaque`, and a `capture gap` badge when a spool gap exists.
- Conversation: `started` row appears from L1; `partial` updates replace it; `final` shows the full-prefix result; `pending` shows "parsing"; `incomplete`/`opaque` show the reason and observed bytes.
- **Raw bytes are always available as a view** for any captured message, independent of parser state (§5.9.1). Hex is the default; UTF-8/ASCII are explicit views. Parsed fields are shown alongside or above the raw bytes, never as a replacement gate.
- Totals come from the server (`wire_bytes`, `entity_bytes`, `parsed_through`, `amplification`); the UI never infers them from a preview.
- Empty states distinguish "no decoded messages", "capture pending", "capture incomplete", "opaque", "evicted", "expired", and "metadata missing". No empty state may imply that no traffic existed when bytes were captured.
- Search includes partial/aborted rows with an explicit `partial=true` and coverage; it never claims completeness.

### 5.13 Cost model and what is not promised

- L1 is O(new bytes) per read and is the only work on the relay task.
- L2 is O(prefix length) per pass. Geometric thresholds are the only trigger; the 250 ms gate coalesces but never creates a pass. Total reparse for a message is `< 3n`; the fixed-block schedule is O(n²/B) and is not the default.
- No timer-driven reparse exists. An optional UI refresh timer only re-sends the last published state and carries no freshness guarantee.
- Full-body RAM copies are avoided by disk backing and bounded windows; blocking I/O runs on bounded blocking threads with permits acquired before spawn.
- No zero-loss, no "entire parse" claim for capped/evicted/plugin-unsupported messages, and no new SLO.
- **The entire-message guarantee is bounded by the user-approved `MAX_MESSAGE_BYTES` = 8,388,608 bytes per message.**
- PD-1 (enforcement on large/streamed bodies) remains open; this architecture does not answer it and does not change current enforcement behaviour.

## 6. Enforcement boundary (capture vs. enforcement)

### 6.1 Current behaviour that must be preserved

- Enforcement is **only** on complete framed requests where the relay already buffers a decision. `http.rs` buffers until `end + length` before emitting a request (`crates/hydra-protocol-runtime/src/http.rs:160-186`).
- The request-checker framing policy is `framing_failure` (`apps/hydra-proxy/src/request_checks/mod.rs:232-238`): no checker → allow; with a checker, a framing failure returns `service.forwarding.is_none() && Fallback::Allow`. This is the existing fail-open/fail-closed decision and is **not** changed by this design.
- Response blocking is not implemented (ADR019: passive inspection only).

### 6.2 Why capture must be separate from enforcement

- Capture is off the enforcement path: L1 only frames, the capture store append is nonblocking, and L2 reparse runs on separate bounded workers. The enforcement buffer is a **separate, bounded structure** with its own lifetime, capacity, and policy; capture state never consumes enforcement capacity and enforcement buffering never depends on capture progress.
- `Expect: 100-continue` makes body-before-header buffering unsafe: a client may wait for `100 Continue` before sending the body. If the Proxy waits for the body before forwarding the request headers, both sides wait and the request stalls until timeout. Any body-buffering policy must either forward the header block first, or synthesize a local `100 Continue`/`417` response.
- A streamed preview is not a safe framing guarantee; blocking on partial content would be a new, unapproved semantics.

### 6.3 PD-1 — large/streamed body enforcement (optional future decision)

**Status: OPEN, OPTIONAL, NOT A DELIVERY BLOCKER. The designer does not choose. Current behaviour (Option A) remains in force. The user's approval of entire-message capture/reparse does not answer this policy question and must not be read as choosing allow or reject.**

| Option | Behaviour | Consequences |
| --- | --- | --- |
| **A. Preserve current behaviour (default until decision)** | Enforce only where the relay already buffers a complete framed request, with existing caps (49 KiB request body, 64 KiB frame) and the existing `framing_failure` policy. Capture is observational. | No new latency, memory, or deadlock risk; no new body-content blocking for larger/chunked uploads; those fall to the current opaque/raw path. No partial-content-block promise. |
| **B. Bounded buffered enforcement for larger bodies (opt-in per service)** | Buffer up to `N` bytes (e.g. 1 MiB) before forwarding; handle `Expect` by forwarding headers first or responding locally; above `N`, fall back to A. | Enables body-content rules up to `N`; adds bounded memory per flow and latency; must define `N`, timeout, and `Expect` handling; still cannot promise for bodies > `N`. |
| **C. Header/metadata-only enforcement; stream all bodies** | Enforce on method, path, headers, declared length, and typed header fields; stream the body. | No body buffering or `Expect` deadlock; body-content rules become observational; no block on body bytes. |

Until PD-1 is decided:

- The capture path emits previews but never triggers `block`, `drop_connection`, or a request checker.
- The enforcement path keeps its existing bounded buffer and policy unchanged.
- No documentation or UI claims "content blocking" for streamed bodies.

### 6.4 What is not promised

- No partial-content block/drop.
- No retroactive response blocking.
- No change to `framing_failure` defaults or forwarding/substitution behaviour.
- No new buffering mode without PD-1 approval and a new ADR.

### 6.5 What remains current (capture-only rework)

Approving this design changes **capture and telemetry only**. These behaviours stay exactly as implemented today:

| Case | Current behaviour retained |
| --- | --- |
| Request the native parser cannot frame | Byte-transparent passthrough; capture marks the direction `opaque`; relay continues. Existing `framing_failure` policy decides checker behaviour; no new fail-open/closed. |
| Request larger than the enforcement buffer | Not buffered for enforcement; relayed as today. Capture may still retain up to `MAX_MESSAGE_BYTES`. |
| Chunked/streamed upload | Not content-blocked; forwarded as today. Capture reparses it. |
| `Expect: 100-continue` | Unchanged: no body-before-header wait; no local 100/417 synthesis added. |
| Response content | Not blocked (ADR019 passive inspection). |
| Unknown/encrypted protocol | Unchanged passthrough; no capture claim. |
| Capture overload/cap | `incomplete`/`unavailable` marker only; no effect on relay or enforcement. |

Therefore a capture-only rework can ship **without** changing the existing filtering or security promise. Any later enforcement change for large/streamed bodies is a separate PD-1 decision with its own ADR.

---

## 7. Coherent size model (wire, fields, JSON, SQLite)

**Encoded protobuf size is not a bound on the JSON row size.** Bytes fields become JSON number arrays, control characters escape to `\u00XX` (6 bytes per input byte), and many small fields compound. The current code has three different limits:

| Limit | Value | Source |
| --- | --- | --- |
| Proxy batch byte cap | 256 KiB encoded | `apps/hydra-proxy/src/grpc/telemetry.rs:14` |
| Proxy "solo event" field budget | 49,152 encoded | `grpc/telemetry.rs:18` |
| Core field budget | 49,152 counted bytes (strings/bytes/keys) | `modules/traffic/repository.rs:675-714` |
| Core JSON row cap | 65,536 bytes after serialization | `modules/traffic/repository.rs:658` |
| SQLite compressed blob CHECK | 65,792 bytes | `migrations/0025_decoded_service_zstd.sql` |

### 7.1 Capture event ladder (designer call)

| Bound | Value | Enforced by |
| --- | --- | --- |
| `CAPTURE_EVENT_ENCODED_MAX` | 64 KiB | Proxy admission guard — **transport only**, not a JSON bound |
| `CAPTURE_CONTENT_BUDGET` | 32 KiB (sum of header/trailer/preview/typed content) | Proxy assembler |
| `HEADER_CONTENT_MAX` | 12 KiB total | Proxy assembler |
| `HEADER_FIELD_MAX` | 64 fields | Proxy assembler |
| `HEADER_VALUE_MAX` | 4 KiB | Proxy assembler |
| `TRAILER_CONTENT_MAX` | 4 KiB / 32 fields | Proxy assembler |
| `PREVIEW_RAW_MAX` | 4 KiB | Proxy assembler |
| `PREVIEW_TEXT_MAX` | 4 KiB | Proxy assembler |
| `TYPED_FIELD_BUDGET` | 8 KiB | Proxy/Core |
| `CORE_FIELD_BUDGET` | 49,152 | Core `repository::field` (existing) |
| `CORE_JSON_ROW_MAX` | 65,536 | Core `convert` (existing) |

### 7.2 Core projection with explicit truncation

For capture events, Core `convert` does not reject a valid event just because worst-case JSON escaping would exceed 65,536. Instead it applies a **deterministic serialized-size projection chain**, re-serializing and re-measuring after each step, and **never assumes a bounded pre-encoding fits JSON**:

1. Serialize the full event; if `len <= 65,536`, store as-is.
2. Drop `preview` (set empty, `preview_truncated=true`); re-serialize and measure.
3. Drop `trailers` entries from the end (set `trailers_truncated=true`); re-measure.
4. Drop `headers` entries from the end (set `headers_truncated=true`); re-measure.
5. Drop typed-field bytes from the end (set `fields_truncated=true`); re-measure.
6. Drop **all** content (headers/trailers/preview/fields), keeping only identity, state, counts, and flags; re-measure.
7. If even the identity/state/counts-only row exceeds 65,536 (only possible with a malformed identity), reject as poison (§9.8).

Every step is deterministic and ordered, so the same event always projects to the same row. The final row is proven to fit by measurement, not by an assumption about encoded size.

This makes the size model coherent and testable:

- A maximal header (12 KiB) + maximal trailer (4 KiB) + maximal binary preview (4 KiB) + typed fields (8 KiB) event must pass `convert` with explicit truncation flags, never a whole-event rejection.
- The Proxy content budget (32 KiB) keeps the encoded event under 64 KiB, but that is **not** claimed to bound JSON; the projection chain is what guarantees the row fits.
- `CORE_EVENT_BUDGET` (49,152) remains the solo-event guard in `grpc/telemetry.rs`; capture events are constructed to fit it, and Core still projects if escaping expands.
- Tests include binary previews of every byte value `0x00..0xFF` (worst-case `\u00XX` expansion) and duplicate/oversized header sets to prove the chain terminates within the cap.

### 7.3 Empty service id

Core currently accepts an empty `service_id` (`repository.rs:578-585` checks only length). Capture events must reject empty `service_id`/`flow_id`/`event_id`/`message_id` at the Proxy (never emit) and at Core (explicit rejection, counted). This prevents unattributable rows and orphan-like states.

---

## 8. Terminal barrier and stale handling

### 8.1 Per-direction termination and the flow barrier

TCP half-close is per direction and must be preserved (current behaviour joins both directions with `try_join!`, `apps/hydra-proxy/src/transport/tcp.rs:97`):

1. **Client→server EOF** finishes only the client direction: L1 completes/aborts its open messages, the upstream write half is shut down, and the server→client direction continues until its own EOF.
2. **Server→client EOF** likewise finishes only that direction.
3. `flow_closed` is emitted only when **both** directions have finished, or on a genuine flow-wide termination (reset, timeout, shutdown, enforced drop).
4. On flow-wide termination, each open message is finalized as `aborted`/`incomplete` per direction, then `flow_closed` is emitted.
5. No direction's EOF cancels the other direction's messages, jobs, or milestones.

For each finished direction, the barrier guarantees no milestone event after its terminal event. `flow_closed` is last among L1 lifecycle events, but a message's `final` may arrive after it. A message is `pending` between `flow_closed` and its final L2 result; Core shows pending, not complete. If the final job cannot be admitted or the store is evicted, the message becomes `incomplete`/`unavailable`; it is never `final`. If the spool admission queue is full, terminal events use the reserved share (§9.4); if still dropped, emit a loss marker and set `terminal_unrecorded=true`. **No terminal guarantee beyond quota.**

### 8.2 Core-side reconciliation (inferred overlay, never producer state)

Core-derived terminal/incomplete/stale information is stored in a **separate inferred overlay**, never by rewriting the producer's `capture_state` or bumping the producer `revision`:

| Field | Meaning |
| --- | --- |
| `producer_state` | The last state received from the Proxy (`started`/`pending`/`partial`/`final`/`aborted`/`opaque`). |
| `producer_revision` | The last producer revision, unchanged by Core inference. |
| `inferred_state` | `incomplete`/`terminal_unknown`/`stale`, or null. |
| `inferred_reason` | Bounded reason code. |
| `inferred_at_ms` | When Core inferred it. |

Rules:

- On `flow_closed`, a message still `pending` (final job queued) **stays pending** with a bounded wait; Core does not infer `incomplete` while the final job can still complete.
- On `flow_closed`, a message still `started`/`partial` with no final job gets `inferred_state=incomplete`, `inferred_reason="flow_closed_before_final"`, `terminal_unknown=true`. `producer_state` and `producer_revision` are **not** changed.
- If the pending wait expires or the final job fails/evicts, Core sets `inferred_state=incomplete` with the producer-reported or `final_job_timeout` reason.
- If a terminal event is poison (malformed), write a **minimal marker** row (identity/state/counts only, no preview) and count it in the loss ledger; this is an inferred overlay, not a producer revision.
- Stale sweep (periodic, bounded):
  - flow **closed** and message `started`/`partial` older than `STALE_MS` without a pending final job → `inferred_state=incomplete`, `terminal_unknown=true`;
  - flow **active** and message `started`/`partial`/`pending` older than `STALE_MS` → `inferred_state=stale` only; keep `producer_state`; **do not close** the flow or message.
- **Precedence:** a real producer terminal (`final`/`aborted`/`opaque`) always wins. If it arrives with a revision **equal** to the last producer revision while an inferred overlay exists, the overlay is cleared and the producer state is applied; the overlay never blocks an equal-revision authoritative event. If it arrives with a lower revision, it is stale and ignored (producer guard), but the overlay remains until a valid terminal or the flow's retention state resolves.
- An idle live TCP connection is not evidence of closure. Only `flow_closed`, reset, or an explicit producer terminal closes a flow.
- The read model exposes `producer_state`, `producer_revision`, `inferred_state`, and a derived display state; the UI never treats `inferred_state` as a producer terminal.

### 8.3 Ordering across replay

- Replay is applied in spool sequence order. A `flow_closed` replayed before a message `final` (because the final was dropped) sets the inferred overlay (§8.2) on commit; a later real `final` (if it exists) clears the overlay and wins, including at equal producer revision.
- A `final` replayed after `flow_closed` is allowed and sets the producer terminal state; it does not reopen the flow.

---

## 9. Durable capture spool

### 9.1 Purpose and honest guarantees

The spool exists so a **transient** Core restart, slow writer, or short subscriber lag does not silently lose parsed capture events. It does **not** make capture lossless:

- Events can be lost **before admission** (queue full, oversize, budget).
- Events can be lost **after admission but before fsync** (crash/power loss).
- Events can be lost **beyond quota** (disk full, unacked data consumes the budget).
- Raw bytes are not in the spool; only parsed events and bounded previews.
- Live-only events (not admitted) cannot advance ACK.

Every loss mode increments a separate counter and, where possible, produces an `EventLoss`/gap marker with a reason and range.

### 9.2 Directory and configuration

- Directory: configured **only** in the Proxy config as `capture_spool.path` (designer call; default `/var/lib/hydra-proxy/capture-spool/`). Core never configures this path.
- Consistency check: `state.json` records the canonicalized `spool_path`; startup refuses to serve if the configured path differs, rather than mixing two directories.
- Files: `epoch` (UUID text), `state.json`, `segments/NNNNNNNNNNNNNNNN.seg`.
- Separate from `history/` and `critical/`; permissions `0700`/`0600`; one Proxy owner.
- Proxy status exposes the path **hash**, not the path contents, plus counters.

### 9.3 Sequence assignment and live path

- **Live path:** assembled events are broadcast with `event_id` only (`capture_sequence=0`). Live delivery is best-effort and **cannot advance ACK**.
- **Durable path:** the relay calls `try_admit(event)`:
  - reject if `encoded_len() > CAPTURE_EVENT_ENCODED_MAX` (count `admission_oversize`); no sequence consumed;
  - `try_send` into a byte-accounted bounded queue (§10.1);
  - on queue full: drop, count `admission_queue_full`, remember the drop in the loss ledger; no sequence consumed.
- **Sequence is assigned only by the single disk writer when it appends a record.** This makes the sequence a property of durable ordering, not of enqueue order, and means a crash before append leaves no phantom sequence.
- The writer appends in queue order, assigns `seq = last_appended + 1`, writes the record, and advances `durable_seq` only after fsync (§9.5).
- **Admission loss does not consume a sequence.** A drop before append is reported through the loss ledger (§9.9) and, when admitted, an `EventLoss` marker; the durable sequence stays contiguous. Sequence gaps therefore indicate recovery/truncation or a crash between append and state commit, not ordinary queue overflow. This keeps "gap in sequence" a trustworthy signal rather than a routine event.

### 9.4 Quota, priority, and reserves

- Default global quota **64 MiB** (designer call; configurable 8–512 MiB), separate from raw history (128 MiB/service) and decoded SQLite (256 MiB/service).
- **Global quota with fair per-service reserves:** each configured service gets a reservation (e.g. `quota / max(active_services, 1)`, capped, designer call). A service may borrow unused reservation from others, but when the spool is under pressure it is trimmed/admitted against its own reservation first. This prevents one busy service from starving the rest while avoiding idle partitions.
- **Admission priority:** lifecycle and terminal events (`flow_opened`, `flow_closed`, `final`/`aborted`/`opaque`, rule hits, flag findings) outrank `started`, which outranks `partial`. Reserve a bounded share of the queue (25%; designer call) for lifecycle/terminal; progress uses the remainder and is dropped first. Priority is not a guarantee: if the reserve is full, lifecycle events still drop with an explicit marker.
- Unacked data is never overwritten. When the quota is reached: stop admitting (`spool_full`), keep unacked data, emit a loss marker, and set `capture_spool_degraded=true`.
- Acked segments are deleted oldest-first, crash-safely (§9.7).

### 9.5 Writer, fsync, and crash-durable commit

- One dedicated disk worker owns the directory (pattern from `docs/CRITICAL_SPOOL.md`).
- Append boundary: drain the queue, append records, fsync on **100 ms or 256 KiB**, whichever comes first (designer call), or immediately on shutdown.
- Record format (little-endian): `magic u32 | version u8 | kind u8 | len u32 | seq u64 | occurred_ms i64 | event_id[16] | protobuf Event | crc32c u32`. Segment max 8 MiB.
- `durable_seq` advances only after the segment data and the commit watermark are fsynced.
- **Core durability requirement:** set `PRAGMA synchronous=FULL` explicitly on the writer connection and verify the effective value at startup; fail or degrade visibly if it cannot be set.
  - Factual correction: WAL mode does **not** automatically imply `NORMAL`. In the bundled SQLite, `SQLITE_DEFAULT_SYNCHRONOUS` is `2` (FULL) and `SQLITE_DEFAULT_WAL_SYNCHRONOUS` inherits it (`libsqlite3-sys` bundled `sqlite3.c`), so the effective default is usually FULL. The current `Database::open` does not set `synchronous` (`apps/hydra-core/src/infrastructure/db/mod.rs:23-28`).
  - The design therefore does **not** claim the current connection is NORMAL, nor that it is FULL. It requires an explicit `synchronous=FULL` and a runtime read-back of `PRAGMA synchronous` recorded in status, because a compile-time or build change could alter the default.
  - Rationale: ACK is only meaningful if the commit that ACK covers is crash-durable. FULL is the conservative choice regardless of the build default.
- Core writes `(spool_epoch_id, last_committed_sequence, updated_ms)` **in the same SQLite transaction** as the data rows. ACK is sent only after that transaction commits and returns.
- If the transaction fails, no ACK; the spool retains the records and replay retries.
- ACK is a watermark: `through_sequence=N` means every durable sequence `≤ N` is committed or explicitly rejected; Proxy trims records `≤ N`; a missing sequence is a gap, not a trim.
- ACK is coalesced (e.g. every 100 ms or after each writer batch) and idempotent.

### 9.6 Crash-safe write/state/unlink ordering

Work is grouped into **fsync batches** (100 ms or 256 KiB, §9.5). Within one batch:

1. Append each record's bytes to the current segment (no per-record fsync).
2. At batch end, `sync_data` (or `sync_all`) the segment once.
3. Write `state.json.tmp` with the batch's new `durable_seq`/floor; `sync_all` the temp file.
4. `rename(state.json.tmp, state.json)`.
5. `sync_all` the spool directory.
6. Only then expose the new `durable_seq` to replay/ACK.

**Segment rotation:** after appending the final record that fills a segment, `sync_all` the old segment, create the new segment, `sync_all` the directory (so the new directory entry is durable), then update `state.json` with the segment index using steps 3–5. A crash before the directory fsync leaves the old segment valid and the new file ignored; a crash after it leaves an empty new segment that recovery skips.

**Sequence on retained rows:** every retained flow/message/event row stores the spool-assigned `capture_sequence` and `spool_epoch_id`. This is what makes floors, gap detection, and "late after floor" checks possible after restart; the sequence is not only a spool-file field.

Trim/unlink order:

1. Update `state.json` with the new `acked_floor` (same temp/fsync/rename/dir-fsync sequence).
2. Unlink segments whose every record is `≤ acked_floor`.
3. `sync_all` the directory.

If a crash happens between (1) and (2), the state still shows the old floor and the acked segments remain; startup deletes them only when it can prove `segment.max_seq ≤ state.acked_floor`. If a crash happens between (2) and (3), the state is already durable; leftover segments are deleted on startup because they are provably acked. No valid unacked segment is deleted.

**Compaction is never in place:** write a new segment to `segments/NNN.tmp`, fsync, rename to `.seg`, fsync the directory, update state, then unlink the old segments and dir-fsync.

### 9.7 Startup recovery

- Enumerate segments in numeric order; scan each record; validate CRC; stop at the first invalid record and truncate the tail with `spool_tail_truncated` (counted).
- Build an index of valid sequence ranges **from the segments themselves**, not only from `state.json`.
- Read `state.json`:
  - missing/corrupt → treat all valid records as unacked; replay may duplicate; idempotency handles it; emit `spool_state_missing`.
  - valid → records `≤ acked_floor` are acked; records `> acked_floor` are unacked.
- Distinguish:
  - **acked-missing**: a sequence `≤ acked_floor` with no valid record → expected after trim; not corruption; no action.
  - **unacked-corrupt**: an invalid record `> acked_floor` → truncate from there; emit `spool_tail_truncated`; the gap is explicit.
  - **orphan segment**: a segment not referenced by state but with valid records → index it; if fully `≤ acked_floor`, delete after dir fsync; otherwise keep it and treat its records as unacked. Never delete valid orphan segments blindly.
- A corrupt header/epoch file quarantines the directory (rename with timestamp), starts a new epoch, and emits `spool_reset`; it never renumbers silently.
- A corrupt spool does not prevent the relay from starting (capture is not safety-critical), unlike the critical flag spool. Degradation is explicit.

### 9.8 Poison-event disposition (no wedged replay)

A poison event is one Core cannot store after projection (malformed identity, unsupported payload, depth > 16).

- **Proxy guard:** content budget (§7) keeps events within Core's field budget; the encoded cap is transport-only.
- **Core isolation:** project/convert each event independently:
  - accepted → normal rows;
  - poison → increment `index_rejected` and record a **bounded aggregate** rejection `(epoch, first_seq, last_seq, count, reason, updated_ms)` in the **same transaction** as the accepted neighbours;
  - commit;
  - ACK through the rejected sequence **only after** the rejection aggregate commits.
- The spool advances past poison; it never replays forever.
- If the rejection aggregate cannot be written (disk error), Core does not ACK; the spool retains the range and the condition is visible. This is a deliberate stop.
- Terminal poison gets a minimal marker row (§8.2) so the UI does not hang.

### 9.9 Loss ledger (bounded, separate counters)

Counters are separate by phase, never merged into one "dropped":

| Counter | Phase |
| --- | --- |
| `admission_oversize` | before queue |
| `admission_queue_full` | before queue |
| `admission_budget` | before queue (per-service reserve) |
| `spool_write_error` | writer append/fsync |
| `spool_full` | quota |
| `spool_tail_truncated` | startup recovery |
| `spool_state_missing` | startup recovery |
| `spool_reset` | epoch/corruption |
| `index_rejected` | Core projection/convert |
| `late_after_floor` | replay below retention floor |
| `quota_exhausted` | Core retention cannot free protected data |
| `floor_metadata_full` | floor cap reached without expiring a live floor |
| `capture_store_full` | capture store quota |
| `capture_store_io` | capture store append/fsync |
| `capture_store_evicted` | active message evicted before final parse |
| `append_queue_full` | L1→store append queue or per-flow share full |
| `ram_budget` | RAM arena permits unavailable and spill impossible |
| `store_tail_lost` | recovery truncated at last valid CRC chunk |
| `store_fsync_failed` | store fsync error before the durability fence |
| `window_limit` | parser could not satisfy contiguity within the bounded window |
| `reorder_window_overflow` | held out-of-order events dropped pending an authoritative spool answer |
| `capture_cap_exceeded` | message above `MAX_MESSAGE_BYTES` |
| `reparse_queue_full` | L2 queue exhausted; final not admitted |
| `reparse_stale` | generation/revision superseded (informational) |

A bounded `capture_loss` row holds `(service_id, epoch, reason, first_seq, last_seq, count, bytes_rejected, updated_ms)`. `service_id` is required and non-empty; `bytes_rejected` is the sum of dropped/refused bytes where meaningful (0 for pure event-count losses); `reason` is one of the codes above. The table (or an aggregate in `control_state`) is rate-limited and capped (e.g. 1,000 rows / 24 h; designer call). Loss is never represented as one `traffic_events` row per dropped event.

### 9.10 Durable delivery: replay, continuous tail, idempotency, gaps

**The durable stream is the spool-assigned sequence, and it never stops at the replay boundary.** Core's capture consumer does two things in one continuous loop:

1. **Replay** records with `seq > after_sequence` from the spool backlog, in sequence order.
2. **Tail** the spool continuously: as the writer appends and fsyncs new records, it delivers them in the same sequence order. There is no separate "live after replay" mode and no handoff gap; replay and tail are the same ordered stream, distinguished only by whether the record predates the subscription.

- The `capture_sequence=0` broadcast (§9.3) is a **separate, optional low-latency side path** for UI responsiveness. It is not the durable stream, it is not replayed, and it cannot advance ACK. A UI may show a live event from the side path before the durable row commits; it reconciles by `message_id`/revision when the committed row arrives.
- On subscribe, Core sends `spool_epoch_id` and `after_sequence` (last durable committed). Proxy starts at `seq = after_sequence + 1` (or the earliest retained record, with a `spool_trimmed` marker) and keeps reading new appends.
- If `after_sequence` is behind the earliest retained record, emit `EventLoss{reason:"spool_trimmed"}` and replay from earliest.
- If `after_sequence` is ahead of `durable_seq`, clamp to `durable_seq`; the missing range is a gap, not a false replay.
- Duplicate delivery is expected. Core dedupes by `event_id`: an existing `event_id` **skips the row insert** (`INSERT OR IGNORE` semantics) but the transaction still **advances the contiguous durable watermark** to that sequence, because the sequence is committed and the duplicate is a no-op, not a hole. Message revisions apply monotonically: `>` update, `==` no-op, `<` ignore and count `stale_revision`.
- **Gap handling is definitive, not inferred.** Core never declares a gap merely because a higher sequence arrived. Out-of-order or interleaved delivery is normal during replay/tail handoff and must not be mistaken for loss.
  - Core maintains `next_expected` = highest contiguous committed sequence + 1.
  - On `seq == next_expected`, commit and advance.
  - On `seq > next_expected`, hold the event in a bounded reorder window (default 256 events / 512 KiB; designer call) and do **not** emit a gap. If the missing sequences arrive, drain in order.
  - A gap is committed only when the **spool proves** the range is absent: the spool's durable segment index (recovered from valid records) reports `next_expected` below its earliest retained sequence, or the spool returns a definitive `missing_range(first,last)` for records that were never durable (e.g. crash between append and state commit, or truncation at the last valid CRC).
  - When proven, Core writes **one** `EventLoss{reason:"capture_gap", first_sequence, last_sequence}` row and advances `next_expected` past the range **in the same transaction**. The gap row and the cursor advance commit atomically; a crash cannot leave a gap recorded but the cursor behind, or vice versa.
  - If the reorder window fills without the missing sequences and the spool has not proven absence, Core does not invent a gap; it drops the held events, counts `reorder_window_overflow`, and asks the spool for an authoritative range. The next definitive answer drives the atomic gap+cursor commit.
  - `seq <= highest_committed` is duplicate/stale; it never moves the cursor backwards.
  - Different epoch → reset `next_expected=0`, commit `EventLoss{reason:"spool_epoch_change"}`, and replay from the new spool's earliest retained sequence.
- Replay/tail is bounded by batch size (≤128 events / 256 KiB, §10.2) and quota; a backlog drains over multiple batches while new appends wait their turn in the same queue.
- **Engineering call:** ACK trims immediately and crash-safely (no post-ACK replay window). A Core DB restore behind the trim point yields `spool_trimmed`/gap, not silent loss.

### 9.11 Disk-full, I/O error, and corruption

- `ENOSPC`: `spool_full`; stop admitting; keep unacked; expose status; do not delete unacked.
- `EIO`/permission: `spool_write_error`; stop admitting; log only error kind; keep data.
- Corrupt record: truncate tail at last valid CRC; `spool_tail_truncated`.
- Corrupt header/state: quarantine + new epoch; `spool_reset`.
- Startup validates before serving; relay starts regardless.

### 9.12 Separate budgets

| Budget | Owner | Default | Eviction |
| --- | --- | --- | --- |
| Capture store (raw message bytes) | Proxy | 256 MiB global | finalized oldest; active pinned until cap; 1 h TTL |
| Capture spool (parsed events) | Proxy | 64 MiB | acked segments only; unacked preserved |
| Raw flow history | Proxy | 128 MiB/service | oldest completed records |
| Decoded SQLite | Core | 256 MiB/service | oldest closed sessions / active trim |
| Farm logs / uploads | Core | existing quotas | existing rules |
| Critical flag spool | Proxy | 2 MiB live + 2 MiB replacement | existing rules |

The capture store never evicts the spool and the spool never evicts the store. History remains per-service. The capture spool is global with per-service reserves (§9.4); the store is global with per-service fair shares (§5.4.4).

---

## 10. Core ingest and read model

### 10.1 Byte-accounted bounded queues

Every queue is bound in **count and bytes** using one `AccountedQueue` primitive:

- a `tokio::sync::Semaphore` with permits in KiB for bytes;
- an `mpsc` channel for count;
- acquire bytes → `try_send`/`send`; release on send failure or after processing.

Applies to spool admission, Core reader queue, Core writer input, and WS outbound. A count-only or bytes-only bound is not acceptable.

### 10.2 Reader/writer decoupling

Current `proxy_client::session` awaits `traffic.ingest` in the stream loop (`apps/hydra-core/src/infrastructure/proxy_client/mod.rs:153-162`), so a slow SQLite/retention operation stops reads.

- **Reader task:** reads `EventBatch`, validates epoch/sequence, applies gap detection, enqueues into the accounted queue (64 batches / 8 MiB encoded; designer call). If full, awaits capacity; the spool absorbs the backlog. It never drops silently.
- **Writer task:** takes **at most one reader batch per transaction** (≤128 events, ≤256 KiB encoded — matching the Proxy's `MAX_BATCH_EVENTS`/`MAX_BATCH_BYTES`), projects per event, writes, commits, publishes, and advances the durable watermark. A batch above either cap is a protocol error, not a silent truncation.
- **Precise caps:** `MAX_BATCH_EVENTS=128`, `MAX_BATCH_BYTES=256 KiB` (`grpc/telemetry.rs:12-14`); per-event `CORE_FIELD_BUDGET=49,152` and `CORE_JSON_ROW_MAX=65,536` (`repository.rs:658,675-714`). These are the only size caps; there is no separate writer size bound.
- Critical stream remains separate and is not blocked by normal capture backlog.

### 10.3 Per-event validation isolation and exact SQL semantics

- Replace whole-batch `map(convert).collect::<Result<Vec<_>>>()?` (`repository.rs:221-228`) with a loop: project/convert one event; on poison, count and aggregate; continue; accepted events proceed.
- **Dedup must be uniqueness-only.** The current code uses `INSERT OR IGNORE INTO traffic_events_zstd ...` (`repository.rs:247`), and the file's own comment at `:656` notes that `INSERT OR IGNORE` treats a `CHECK` violation as an ignored row, which is then misreported as a duplicate. `traffic_events_zstd` has `event_id TEXT UNIQUE` and `data BLOB CHECK(length(data)<=65792)` (`migrations/0025_decoded_service_zstd.sql:39`).
- Use an explicit conflict clause against the **underlying base table**, not the view and not `OR IGNORE`:
  ```sql
  INSERT INTO traffic_events_zstd(event_id, flow_id, kind, service_id, data)
  VALUES (?1, ?2, ?3, ?4, hydra_zstd(?5))
  ON CONFLICT(event_id) DO NOTHING;
  ```
  `traffic_events` is a view with an `INSTEAD OF INSERT` trigger, so the statement targets `traffic_events_zstd` directly; the same rule applies to `traffic_messages_zstd(id)` and `traffic_flows_zstd(id)`.
- **Duplicate vs poison is then unambiguous:**
  - `rows_changed == 0` → duplicate `event_id`; idempotent no-op; advance the watermark.
  - `SQLITE_CONSTRAINT_CHECK` → the row is invalid (e.g. oversize), **not** a duplicate. Count it as poison and record the aggregate rejection in the same transaction; never silently treat it as a duplicate.
  - Other errors → transaction failure; no ACK; retry.
- One poison event cannot discard healthy neighbours (H8); the transaction commits accepted rows and the poison aggregate together.
- If the poison aggregate itself cannot be written, no ACK; the spool retains the range (§9.8).

### 10.4 Transactions and durable ACK

- The writer transaction writes: `traffic_events` (valid upsert, §10.3), flow open/close upserts, message upserts by `message_id` with revision guard, synthetic flow rows, rejection/gap aggregates, and the `(epoch, last_committed_sequence)` watermark.
- A duplicate `event_id` is a committed no-op: the insert is skipped by a uniqueness-only conflict clause, but the transaction still advances the contiguous watermark to that sequence. Otherwise a duplicate would look like a gap forever and block ACK progress.
- A proven missing range commits its `capture_gap` aggregate and the cursor advance in the same transaction (§9.10); there is no window where one exists without the other.
- `synchronous=FULL` (§9.5) makes the commit crash-durable; the effective pragma value is read back and exposed in status.
- After commit, send `AckCapture` (coalesced).
- On failure, no ACK; retry with bounded backoff.

### 10.5 Retention high-water and bounded no-progress disposition

- Retention is **not** run inside every ingest transaction (`repository.rs:257` currently does).
- The writer maintains a per-service high-water: `admission_limit = service_limit + one_batch_bytes`.
- Ingest admits while `service_bytes + batch_bytes <= admission_limit`; if it would exceed, it enqueues a `Maintenance::Retention{service}` command **to the same writer channel** and defers that batch. Overshoot is bounded by **at most one precise batch**, measured on that batch's compressed bytes; it is not accumulated across passes.
- Retention executes in the writer connection with a bounded victim count per pass (64/service; designer call). **No second write connection**; SQLite remains single-writer.
- **Cannot-free case (bounded no-progress disposition).** If a pass cannot free bytes because the remaining rows are favourites/protected (`retention.rs:56-82` currently reaches `anyhow::ensure!(!events.is_empty(), "decoded service quota exhausted by protected lifecycle data")`, which fails the ingest transaction and can block that service), the writer must **not** retry indefinitely and must **not** exceed the ceiling by repeated one-batch overshoot. Instead, in the same transaction:
  1. Mark the service `quota_exhausted=true` with the current byte count and the blocking reason.
  2. Record a **compact aggregated** `quota_exhausted` loss disposition `(service_id, epoch, first_seq, last_seq, count, bytes_rejected, updated_ms)` in `capture_loss`.
  3. **Reject the incoming capture data for that service** (counted; no rows written) so the durable cursor can advance and other services are not blocked.
  4. Preserve a bounded reserve for lifecycle/loss events (§9.4) so the exhaustion itself remains recordable; if that reserve is also full, increment an explicit `quota_exhausted_unrecorded` counter.
  5. Clear `quota_exhausted` when a later pass frees space or the service's budget changes.
- Favourites are **never** silently evicted to satisfy the quota. The disposition is explicit, observable, and bounded; it does not create global head-of-line blocking because only that service's capture is rejected, and the writer continues with other services and the durable watermark.
- Deletion is coherent: flow + messages + events for a closed session together; active sessions keep their card and a bounded tail with `decoded_incomplete=true`.

### 10.6 WAL read pool

- Read-only connections live in `apps/hydra-core/src/infrastructure/db/` (new `ReadPool`), not in feature modules.
- 2 connections (designer call), `query_only=ON`, WAL snapshots.
- Flow list, message pages, search, and detail reads use the pool; the writer is not blocked.
- `busy_timeout` is bounded; a read that cannot get a snapshot fails with a retryable error.
- SQLite remains Core-only; no Proxy access.

### 10.7 Retention floors and replay resurrection

- `capture_floor(service_id PRIMARY KEY, epoch, evicted_through_seq, evicted_ms)` records the highest sequence whose rows were evicted.
- `flow_message_watermark(flow_id, direction, max_ordinal, updated_ms)` records the highest message ordinal evicted from an **active** flow (bounded tail trim).
- On replay:
  - `seq <= capture_floor` for the same epoch → drop, count `late_after_floor`; do not resurrect.
  - message ordinal `<= flow_message_watermark` and the row is missing → drop as evicted; do not resurrect.
- Epoch change resets floors with an explicit gap; floors from an older epoch do not apply.
- **Clock skew:** ordering and retention decisions use spool sequence and Core receipt time, never event wall-clock. `occurred_ms` is display-only. A bounded `CLOCK_SKEW_TOLERANCE` (5 min; designer call) applies only to display/ordering hints, never to eviction.
- **Floor lifetime is epoch/ACK-scoped, not wall-clock-scoped.** A floor/watermark is retained for as long as its `spool_epoch_id` is live and until the spool's acked floor has passed it; it is **not** expired by a fixed 24 h TTL while the epoch can still replay below it. Expiring a floor early would allow a replay to resurrect evicted rows. Floors are removed only when the epoch changes (with an explicit gap) or when the spool proves no record at or below the floor can be replayed (acked floor advanced past it). The row count remains capped (100,000/service; designer call) and overflow is an explicit `floor_metadata_full` disposition, never silent eviction of a live floor.
- Tombstones (flow/message) may use a 24 h TTL because they answer "was this recently evicted?", not "can this sequence replay?"; a missing tombstone leads to the bounded synthetic-flow path, never to resurrection of a floor-protected range.

### 10.8 No invisible orphan flows; search coverage

- Message/close for a flow with no `flow_opened`:
  1. flow tombstone `evicted` → drop, count `late_after_eviction`;
  2. else create a **synthetic flow row** with `metadata_missing=true`, `synthetic=true`, `occurred_ms` = first event, unknown endpoints left empty, and `producer_state` from the event (never an inferred terminal);
  3. emit a `flow` live event with `recovered=true`;
  4. if the real `flow_opened` later arrives, merge and clear `metadata_missing`.
- This makes the audit's 51 orphan flows visible without inventing endpoints.
- Search (engineering call): include `partial`/`aborted` messages and rows with a `stale` overlay, with an explicit `partial=true` label and `coverage.partial_messages`; never claim completeness. Search does not read raw history.

### 10.9 Tombstones and late revisions

- `traffic_flow_tombstones(flow_id, service_id, evicted_ms, reason)`, TTL 24 h, max 100,000 rows.
- `traffic_message_tombstones(message_id, flow_id, evicted_ms, reason)`, TTL 24 h, max 100,000 rows; inserted only for individual trims, not whole-flow eviction.
- Late `final`/revision: tombstone → drop + count; flow absent and no tombstone → synthetic flow (bounded by replay window); flow present → normal upsert.
- Tombstones have a separate small cap and do not count against the decoded payload budget.
- No unbounded in-memory "seen IDs" set.

### 10.10 Bounded metadata

- One message row per `message_id`, updated in place; progress revisions are **not** appended to `traffic_events`.
- `traffic_events` receives only lifecycle/terminal/loss/gap events (`started`, `final`, `aborted`, `opaque`, `EventLoss`, rejection): O(1) per message. Partial milestone events update the message row and are not appended as event rows.
- Gap/rejection markers are aggregated per batch and capped.
- Tombstones, floors, watermarks, and synthetic flows all have explicit caps; floors/watermarks are epoch-scoped and tombstone/synthetic metadata is TTL-scoped (never the reverse).

### 10.11 Latest-only rows and bounded body fetch

- Core stores **one message row per `message_id`**, updated in place with the latest producer revision. Milestone results replace the row; they are never appended as separate rows or `traffic_events` entries.
- The row stores parsed fields, a bounded preview, `body_ref`, `generation`, `prefix_len`, `parse_state`, `entire_parse`, and counters. It does **not** store the full body.
- Full-body reads go through the authenticated REST endpoint (§11.2), which Core serves by calling Proxy `GetCaptureBody` with the actor/request id. Core never buffers the whole body; it streams the bounded chunks.
- If the capture store evicted the body, the endpoint returns `410` with `reason="evicted"`; if the message is still pending, it returns `409` with `reason="pending"`; if unknown, `404`.
- Audit records one row per body-read request (flow id, message id, offset/limit, actor, request id), never the body content.
- The WS/SSE path carries previews only. There is no "send whole body over WS" mode.

---

## 11. Contracts, compatibility, and migrations

### 11.1 Protobuf (additive)

Canonical file: `contracts/hydra/proxy/v1/proxy.proto`. Generated Rust stays in `hydra-wire` OUT_DIR.

**One capture shape**, no variants:

```proto
message HeaderField { string name = 1; string value = 2; }

enum CaptureState {
  CAPTURE_STATE_UNSPECIFIED = 0;
  CAPTURE_STATE_STARTED = 1;
  CAPTURE_STATE_PENDING = 2;    // L1 complete or durable append; final L2 job queued/running
  CAPTURE_STATE_PARTIAL = 3;    // milestone pass published
  CAPTURE_STATE_FINAL = 4;      // full-prefix pass succeeded
  CAPTURE_STATE_ABORTED = 5;
  CAPTURE_STATE_OPAQUE = 6;
  CAPTURE_STATE_INCOMPLETE = 7;
}

enum PreviewMode {
  PREVIEW_MODE_NONE = 0;
  PREVIEW_MODE_DELTA = 1;
  PREVIEW_MODE_SNAPSHOT = 2;
}

message CaptureBodyRef {
  string store_id = 1;
  string message_id = 2;
  uint64 generation = 3;
  uint64 prefix_len = 4;
  string placement = 5;         // "ram" | "disk"
}

message CaptureMessage {
  string message_id = 1;
  string flow_id = 2;
  Direction direction = 3;
  string protocol_id = 4;
  string message_type = 5;
  CaptureState state = 6;
  uint64 revision = 7;
  bool has_body_length = 8;
  uint64 body_length = 9;
  uint64 body_bytes_seen = 10;
  repeated HeaderField headers = 11;
  repeated HeaderField trailers = 12;
  bool headers_truncated = 13;
  bool trailers_truncated = 14;
  PreviewMode preview_mode = 15;
  bytes preview = 16;
  uint64 preview_offset = 17;
  bool preview_truncated = 18;
  FieldObject fields = 19;       // typed decoder fields, bounded
  bool fields_truncated = 20;
  string reason = 21;
  uint64 opaque_offset = 22;
  uint64 ordinal = 23;
  bool terminal_unknown = 24;
  uint64 generation = 25;
  uint64 prefix_len = 26;
  bool entire_parse = 27;
  uint64 entity_bytes = 28;
  uint64 bytes_reparsed = 29;
  uint32 reparse_count = 30;
  CaptureBodyRef body_ref = 31;  // no full body on the wire
  bool entire_parse_supported = 32;
}
```

`Event` gains additive fields (5, 6 are free):

```proto
message Event {
  // existing 1..4
  uint64 capture_sequence = 5;   // 0 for live-only events; durable sequence otherwise
  string spool_epoch_id = 6;
  oneof payload {
    // existing 10..16
    CaptureMessage capture = 17;
  }
}
```

- Keep SDK/wire `ParsedMessage` unchanged; it is the decoder output, portable, stateless (`docs/team1-capture-verification.md` §11). `CaptureMessage` is the capture envelope.
- Existing `Event.message` remains valid for non-streaming decoders and finalized messages. Core maps a legacy `message` to a final capture row with `revision=1`. Full-message-capable native HTTP emits `CaptureMessage` only, so the same message is not written twice.
- Old consumers ignore unknown fields/variants; capability negotiation prevents the Proxy from sending `capture` to an old Core.
- `EventLoss` gains optional `first_sequence`, `last_sequence`, `spool_epoch_id` and reasons (`spool_overflow`, `spool_full`, `spool_trimmed`, `spool_reset`, `spool_gap`, `index_reject`, `capture_store_full`, `capture_cap_exceeded`, `append_queue_full`, `ram_budget`, `store_tail_lost`, `store_fsync_failed`, `window_limit`, `reorder_window_overflow`, `reparse_queue_full`).
- `ProxyStatus` gains spool/capture-store counters/epoch/degraded/path-hash, worker queue depth, and reparse lag.
- New `AckCapture` RPC and `StreamTelemetryRequest` fields `capture_protocol_version`, `spool_epoch_id`, `after_sequence` (0 = legacy).
- New bounded body-read RPC (additive):

```proto
rpc GetCaptureBody(GetCaptureBodyRequest) returns (GetCaptureBodyReply);

message GetCaptureBodyRequest {
  string flow_id = 1;
  string message_id = 2;
  uint64 generation = 3;
  uint64 offset = 4;
  uint32 limit = 5;          // ≤262144
  Actor actor = 6;           // audit provenance
  string request_id = 7;
}
message GetCaptureBodyReply {
  string message_id = 1;
  uint64 generation = 2;
  uint64 offset = 3;
  bytes data = 4;
  uint64 total_len = 5;
  bool eof = 6;
  string placement = 7;
  string state = 8;          // final/partial/pending/incomplete/evicted
  string reason = 9;
}
```

### 11.2 OpenAPI (additive)

- Flow/message schemas gain `producer_state`, `producer_revision`, `inferred_state`, `inferred_reason`, `body_availability`, `retention_state`, `body_bytes_seen`, `has_body_length`, `body_length`, `generation`, `prefix_len`, `entire_parse`, `entire_parse_supported`, `entity_bytes`, `content_decoded`, `bytes_reparsed`, `reparse_count`, `amplification`, `capture_incomplete`, `metadata_missing`, `synthetic`, `capture_gap`, `terminal_unknown`.
- `body_availability` is returned as the **current** answer for this response only; clients must not cache it as a promise that a later fetch will succeed.
- `stale` is exposed as a derived read-model overlay flag (`inferred_state=stale`), not a producer `capture_state` value.
- Existing fields unchanged; `include_pending` optional (default false).
- New bounded body endpoint: `GET /api/v1/traffic/messages/{id}/body?offset=<u64>&limit=<u32>` with `limit` default 65536 and max 262144. Returns `application/octet-stream` with `X-Hydra-Total-Len`, `X-Hydra-Generation`, `X-Hydra-Eof`, and a JSON error body on `404/410` (`evicted`/`unavailable`). Authenticated and audited; never returns the full body in one JSON/WS response.
- No new public endpoint for the spool; status via `/system/proxy` additive fields.
- Regenerate `contracts/openapi.yaml` from handlers and diff-check in CI (`AGENTS.md`).

### 11.3 WebSocket frame contract (additive)

- `message_update` frame:
  ```json
  {"type":"message_update","generation":1,"flow_id":"...","message_id":"...","revision":7,
   "state":"partial","direction":1,"prefix_len":8192,"body_bytes_seen":8192,"has_body_length":true,
   "body_length":1048576,"preview_mode":"delta","preview":"...","preview_offset":4096,
   "preview_truncated":false,"entire_parse":false}
  ```
- Existing `message` frame remains the final authoritative row (plus `revision`/`capture_state`).
- `flow` frames gain `capture_state` and per-direction states.
- `loss` gains spool/gap reasons; no raw payload.
- Update `docs/traffic-ws-frame-contract.md` and frontend tests at implementation.

### 11.4 Migration notes

- New migration `0028_capture_spool_state.sql` (designer call; final number at implementation):
  - `capture_ack(spool_epoch_id, last_committed_sequence, updated_ms)`;
  - `capture_floor(service_id, epoch, evicted_through_seq, evicted_ms)`;
  - `flow_message_watermark(flow_id, direction, max_ordinal, updated_ms)`;
  - `traffic_flow_tombstones`, `traffic_message_tombstones`;
  - `capture_loss(service_id, epoch, reason, first_seq, last_seq, count, bytes_rejected, updated_ms)` or counters in `control_state`;
  - indexes only on lookup/lifetime columns.
- No change to the zstd view/trigger shape if revisions/capture states live in JSON. If a column is added, recreate the view/triggers consistently and test against the 0025 schema.
- Message upsert: `UPDATE ... WHERE id=? AND COALESCE(json_extract(data,'$.revision'),0) < ?`; insert if absent and no tombstone; existing triggers maintain budget/favorite accounting.
- Migration is Core-only. Proxy spool and capture-store formats are private and versioned; the capture store needs no SQL migration.
- `capture_loss` stores `service_id`, `bytes_rejected`, and the reason codes from §9.9; older rows without them are not fabricated.
- Downgrade: pre-migration Core cannot understand new fields/events; back up the DB first. Documented order is **Core first, then Proxy**, with capability negotiation. A Proxy-only rollback keeps the old live path; the new spool must not replay unsupported variants to an old Core.

### 11.5 Upgrade/rollback order

1. Back up the Core DB.
2. Upgrade Core (understands new contracts, still accepts old events).
3. Upgrade Proxy (emits new events).
4. Verify capability negotiation, `synchronous=FULL`, spool epoch, no degradation.
5. Enable entire-message capture per service/global.
6. Rollback: disable flags, roll back Proxy, restore the pre-upgrade DB if needed; never point a new Proxy at an old Core without gating.

---

## 12. Module boundaries

| Concern | Location | Must not |
| --- | --- | --- |
| Incremental boundary framing | `crates/hydra-protocol-runtime/src/http_stream/` | Tokio, SQLite, Proxy types, axum |
| Full-message HTTP parser | `crates/hydra-protocol-runtime/src/http_stream/` (`full.rs`) | Tokio, SQLite, Proxy types |
| Capture assembly/coalescing | `apps/hydra-proxy/src/inspection/capture/` | Disk I/O, gRPC awaits on relay task |
| Capture store (RAM/disk) | `apps/hydra-proxy/src/inspection/capture/store/` | Core imports, SQLite, web serving |
| Reparse workers/scheduler | `apps/hydra-proxy/src/inspection/capture/workers/` | Relay task blocking, unbounded queues |
| Spool | `apps/hydra-proxy/src/telemetry/spool/` | Core imports, SQLite, web serving |
| Telemetry gRPC/ACK | `apps/hydra-proxy/src/grpc/telemetry.rs` | Parsing/transport logic |
| Relay | `apps/hydra-proxy/src/transport/` | SQLite, auth, unbounded queues |
| Core ingest reader/writer | `apps/hydra-core/src/modules/traffic/ingest/` | Socket transport, Proxy imports |
| Core read model/search | `apps/hydra-core/src/modules/traffic/` | Raw packet access |
| Core body fetch | `apps/hydra-core/src/modules/traffic/` + `infrastructure/proxy_client/` | Storing full bodies in SQLite |
| Core DB/WAL read pool | `apps/hydra-core/src/infrastructure/db/` | Feature-specific SQL |
| Proxy client/ack/gaps | `apps/hydra-core/src/infrastructure/proxy_client/` | Parsing/transport |
| Contracts | `contracts/` + `hydra-wire` build.rs | Hand-edited generated code |
| Frontend | `frontend/src/features/traffic/` | Direct Proxy/gRPC access |

No new crate is required. All capture code stays under the existing `inspection/capture/` module (`REPOSITORY_STRUCTURE.md` places parser wiring, bounded flag scan and event assembly there); a top-level `src/capture/` is **not** introduced without an ADR. If a pure capture model needs sharing, prefer `hydra-domain`/`hydra-protocol-runtime`; document deviations in `DECISIONS.md`.

---

## 13. Bounds and proposed defaults

All values are **[designer call]** unless marked **user-approved**, SPEC or ADR. They are chosen to fit the 2 vCPU/2 GiB target and existing budgets; they are not measured guarantees. The design is approved for the capture rework; these defaults still need engineering sign-off (except the user-approved cap).

| Bound | Default | Rationale |
| --- | --- | --- |
| HTTP header block | 16 KiB / 128 fields / 8 KiB target | Existing ADR020 bounds |
| `MAX_MESSAGE_BYTES` | 8,388,608 per message | **User-approved**; above → incomplete passthrough |
| `RAM_MESSAGE_THRESHOLD` | 256 KiB | Small messages stay in RAM; larger disk-backed |
| RAM arena budget | 64 MiB total, byte permits | Bounded RAM independent of message size |
| Capture store quota | 256 MiB global (32 MiB–2 GiB) | Raw message bytes, separate from spool/history |
| Capture append queue | 256 chunks / 8 MiB, fair per-flow share | Chunks, not whole messages |
| Capture store retention | 1 h after final or quota eviction | Bounded; body fetch 404/410 after |
| Capture workers | 2 (1–4) | Separate from relay and spool writer |
| Reparse job queue | 64 jobs / 8 MiB metadata | Body bytes stay in store |
| Reparse first threshold `B0` | 4 KiB, then geometric doubling | Only trigger for passes |
| Reparse coalescing gate | 250 ms | Merges eligible thresholds; never creates a pass |
| Reparse read window | 64 KiB | Bounded contiguous parser window |
| Blocking permits | 4 (store I/O + reparse) | Acquired before spawn; bounds fds and threads |
| Pipeline open messages | 32 per direction | Bounds completed-awaiting-parse |
| Body fetch chunk | ≤256 KiB per request | Chunked, not huge JSON/WS |
| Capture content budget | 32 KiB | Keeps encoded event under 64 KiB |
| Header content | 12 KiB / 64 fields / 4 KiB value | Bounded capture event |
| Trailer content | 4 KiB / 32 fields | Bounded |
| Preview | 4 KiB raw + 4 KiB text | Existing 4096 preview |
| Typed fields | 8 KiB | Below Core 49,152 field budget |
| Messages per feed | 64 | Bounds per-read CPU |
| Request-method queue | 128 | Existing response bound |
| Live preview coalescing | 250 ms or 4 KiB delta | Bounds live display traffic |
| Stale threshold | 30 s | Label only, never closes |
| Live WS queue | 4 MiB / 64 frames (existing) | ADR037 |
| Capture event encoded | 64 KiB | Admission transport guard |
| Spool admission queue | 4 MiB / 4096 events | Accounted |
| Spool quota | 64 MiB global (8–512 MiB) | Separate from history |
| Per-service reserve | `quota / max(active_services,1)`, capped | Fairness |
| Spool segment | 8 MiB | Bounded rotation |
| Spool fsync boundary | 100 ms / 256 KiB | Bounded durability window |
| Spool replay/tail batch | ≤128 events / ≤256 KiB | Same cap as Core writer (§10.2) |
| Core reader queue | 64 batches / 8 MiB | Accounted |
| Core writer batch | 1 reader batch: ≤128 events / ≤256 KiB | Matches Proxy caps |
| Core WAL read pool | 2 connections | Reads without writer starvation |
| Retention pass | 64 victims/service | Bounded maintenance |
| Retention high-water | service limit + one batch | Max overshoot one batch |
| Floors/watermarks | 100,000 rows each | Epoch/ACK-scoped, not TTL-expired while live |
| Tombstones | 100,000 rows / 24 h | Bounded "recently evicted" lookup |
| Clock skew tolerance | 5 min, display only | Never affects eviction |

Memory sanity (not a claim): headers 16 KiB × 2 × 128 flows ≈ 4 MiB; RAM arena 64 MiB cap; previews 4 KiB × 2 × 128 ≈ 1 MiB; spool queue 4 MiB; Core queue 8 MiB; plus existing buffers. The RAM arena, not message size, bounds RAM. Compatible with the SPEC targets only after measurement; a giant-message benchmark is required.

---

## 14. Failure modes and explicit non-guarantees

| Failure | Behaviour | Observable |
| --- | --- | --- |
| Relay read error/reset | Message `aborted`; flow close reason preserved | `aborted`, close reason |
| HTTP header overflow | Direction `opaque`; relay continues | `opaque` reason `header_limit` |
| Message above `MAX_MESSAGE_BYTES` | Stop appending, keep framing counts, relay continues | `incomplete`, `reason=message_cap`, `entire_parse=false` |
| Chunked malformed / smuggling | Direction `opaque` at the failure offset | reason/offset |
| One direction opaque | Other direction continues | per-direction states |
| RAM arena exhausted | Spill to disk if quota allows, else `incomplete` | `capture_incomplete`, `reason=ram_budget` |
| Capture store full | Evict finalized oldest; active eviction → `incomplete`/`unavailable` | `capture_store_full`, `capture_store_evicted` |
| Capture store I/O error | Stop appending for affected messages; keep relay | `capture_store_io` |
| Reparse queue full | Drop non-final jobs; final reserve; message `incomplete` if final cannot run | `reparse_queue_full`, `capture_lag` |
| Final job fails | `opaque`/`incomplete` with reason; never `final` | `parse_state`, `reason` |
| Crash before store fsync | Truncate tail; reparse durable bytes; lost tail `incomplete` | `store_tail_lost` |
| Admission queue full | Drop + loss ledger | `admission_queue_full` |
| Spool fsync crash | Sequence gap (if appended) or no gap (if not) | `capture_gap` |
| Spool disk full | Stop admitting; keep unacked | `spool_full`, degraded |
| Spool corrupt | Truncate/quarantine + new epoch | `spool_tail_truncated`/`spool_reset` |
| Core rejects event | Skip + aggregate rejection; ACK after commit | `index_rejected` |
| Core DB busy | Reader backpressure; spool retains | spool depth |
| Retention eviction | Floor/tombstone; explicit state | `evicted`/`partial` |
| Retention cannot free (protected/favourites) | Reject that service's capture with committed `quota_exhausted` disposition; no silent favourite eviction; no global HOL | `quota_exhausted`, `quota_exhausted_unrecorded` |
| Floor metadata cap reached | Explicit disposition; never expire a live floor silently | `floor_metadata_full` |
| Late final after eviction | Drop + count; no resurrection | `late_after_floor` |
| Idle live TCP | Core `stale` overlay only; producer state unchanged | `inferred_state=stale`, never closed |
| UI queue overflow | `loss` + close 1013; resync | WS close/resync |

Explicit non-guarantees:

- No zero loss before admission, during the fsync window, or beyond quota.
- No complete raw transcript; the capture store is bounded by message cap, quota, and TTL, and history remains a bounded tail.
- **No promise that raw bytes remain fetchable outside the configured quota/TTL.** Visibility is "raw bytes first" (§5.9.1) but bounded: expired/evicted is reported as such, not retained forever.
- No `entire_parse=true` for capped, window-limited, evicted, or ABI-unsupported messages. Raw bytes may still be visible for those messages; parsed fields may not.
- No enforcement from capture events or previews.
- No new raw-access surface: no anonymous, bulk-PCAP, arbitrary-export, or cross-service bypass; existing authentication and audit apply.
- No HTTP/2/WebSocket semantic decode; no TLS ALPN h2 detection.
- No silent favourite/protected eviction: when retention cannot free space, that service's capture is explicitly rejected as `quota_exhausted` rather than silently deleting protected rows or overshooting forever.
- No performance number until the §16.6 benchmark matrix is run.

---

## 15. Staged delivery

### Stage 0 — Contracts and scaffolding (no behaviour change)

- Additive proto/OpenAPI/WS fields and capability flags.
- `httparse` dependency and pure parser skeleton with exhaustive unit tests.
- Migration for ack/floors/tombstones behind a disabled flag.
- **Gate:** contracts validate; existing tests unchanged; no production path uses new fields.

### Stage 1 — Entire-message capture and full reparse (highest value)

- L1 boundary framing, per-direction isolation, stable IDs, opaque fallback, header preservation, smuggling rejection.
- Capture store with RAM threshold and disk backing; bounded append admission; quotas/retention/cleanup; crash-safe append and recovery.
- L2 workers with geometric milestones, time throttling, stale suppression, final barrier, and bounded read windows.
- Native HTTP full-prefix parser; explicit WASM/plugin limitations; `entire_parse` flag.
- Core upsert by message ID/generation/revision; per-event projection/truncation; synthetic flow rows; bounded body fetch.
- UI pending/partial/final/incomplete states, preview only, explicit empty states.
- **Gate:** large responses (100 KiB+), chunked upload, HEAD/1xx/101/CONNECT/cleartext HTTP2, malformed/smuggling, per-direction tests, full-prefix reparse assertions, exact relay bytes.

### Stage 2 — Durable spool

- Accounted admission, single writer, sequence on append, fsync/commit, quota/reserves, ACK-after-durable-commit, replay, poison disposition, gap markers, disk-full/corruption, fairness, startup recovery.
- Capability-gated; disabled by default until Stage 3 verifies.
- **Gate:** Core restart replay, crash window, disk-full on tmpfs, poison batch, ACK loss, startup recovery with stale state; no relay regression.

### Stage 3 — Core decoupling and retention states

- Reader/writer queues, `synchronous=FULL`, WAL read pool, retention high-water + writer maintenance, floors/watermarks, tombstones, late revisions, stale sweep.
- **Gate:** search under ingest, retention under load, orphan visibility, no writer starvation, no false close of idle flows.

### Stage 4 — UI/search/operations

- Progress frames, capture badges, retention/gap/stale notices, search coverage, status counters.
- **Gate:** browser tests; no misleading "complete" state.

### Stage 5 — Measurement and rollout

- Run the §16.6 benchmark matrix: amplification, job lag, RSS/disk/CPU, giant messages, concurrent slow streams, disk-full, restart.
- Operator rollout gates §19.
- **Gate:** reproducible numbers recorded; no SLO claim beyond measurement.

---

## 16. Verification plan

### 16.1 Unit tests

- Parser: every split point of a message (byte-by-byte), pipelining, chunked sizes/extensions/trailers, fixed/close-delimited, HEAD/1xx/204/304, 101/CONNECT, cleartext HTTP/2 preface/h2c, malformed, header/field limits.
- Smuggling: CL+TE, conflicting CL, non-final chunked, obs-fold, whitespace-before-colon, bare LF → `opaque` with the expected reason.
- Boundary cost: `WorkCounter` asserts header scan/httparse/raw scan visit ≤ c × input; zero rule evaluations per capture event.
- Reparse schedule: a `WorkCounter` asserts the exact geometric pass list (`B0, 2B0, 4B0, …, n`) and `bytes_reparsed ≤ 3 × prefix_len`; no pass is scheduled by elapsed time alone; a "no crossing, no completion" case produces zero non-final passes. The fixed-block comparison documents O(n²/B) without being the default.
- Full-prefix pass: a parser reads `0..prefix_len`; `entire_parse=true` only then; a window-limited or capped message sets `entire_parse=false` with a reason.
- Stable IDs: same flow/ordinal across replay; revision monotonicity; a failed header marker and a re-attempt reuse the same ordinal (no duplicate ID, no gap).
- Header preservation: order, duplicates, casing, whitespace; `httparse` agreement.
- Totals: parsed + opaque + pending reconciles with forwarded bytes on close.
- Size model: worst-case projection chain over maximal header+trailer+binary preview+typed fields, including every byte value `0x00..0xFF` in a binary preview and duplicate/oversized headers; each step re-measures and the final row is proven `<= 65,536`; never whole-event rejection for expansion.
- Empty service/flow/event/message IDs rejected.
- Capture events never increment rule hit counters or invoke a checker; exactly one enforcement evaluation per complete framed request.

### 16.2 Proxy tests

- Relay byte-exactness with entire-message capture enabled (TCP echo, HTTP, chunked, large response, upgrade, CONNECT).
- One direction opaque/aborted, other final; close-time summaries both directions.
- Terminal barrier: per-direction EOF finishes only that direction; `flow_closed` after both or flow-wide termination; half-close preserved; no milestone after a direction's terminal.
- Spool: admission/oversize/drop, sequence-on-append, fsync boundary per batch, segment rotation dir fsync, replay then continuous tail with no handoff gap, ACK trim, epoch mismatch, stale state vs valid records, corrupt tail/header, orphan segments, disk full, queue fairness, no relay blocking.
- Crash-safe ordering: kill between append/fsync/state/rename/unlink; verify no valid unacked segment is deleted and no false ack.
- No disk I/O on the relay task (instrumentation/test hook).
- Capture store: RAM threshold placement, spill, quota eviction, TTL cleanup, crash between chunk/fsync/metadata/rename/unlink, recovery re-enqueues durable-but-unparsed messages, corrupt tail truncation, active-message eviction.
- Durable fence: `final` is refused when `durable_prefix < L1 final length`; fsync failure yields `incomplete`; recovery uses the last valid CRC chunk length; a final republished from the sidecar carries the same `event_id`/`revision` and is idempotent.
- Half-close: client EOF finalizes only the client direction while the server direction continues; `flow_closed` only after both or flow-wide termination.
- Tunnel: post-101/CONNECT request bytes stay opaque in `tunnel_pending` and are never reparsed as a new HTTP message; pending bytes are bounded and never block relay.
- Availability axes: `parse_state`, `body_availability`, `retention_state` are independent; fetch validates `generation` and returns `410` after expiry or a shorter recovery.
- Reparse workers: geometric thresholds only, 250 ms coalescing gate (no timer-created pass), stale generation suppression, final job reserve, queue-full disposition, blocking permits acquired before spawn, no relay blocking, final result after `flow_closed`.
- Body fetch: bounded chunks, offset/eof/total-len, evicted/pending/unavailable status, audit row, never a full-body WS frame.
- UDP datagram boundaries unchanged.

### 16.3 Core tests

- Per-event poison isolation: one bad event among healthy neighbours; accepted rows committed; rejection recorded; ACK advances only after commit.
- `synchronous=FULL` is set and read back; simulated power loss after ACK does not lose the committed row (fault-injected commit).
- Idempotent replay: duplicate `event_id` uses `ON CONFLICT(event_id) DO NOTHING` on the base table, skips the row, and still advances the contiguous watermark; a CHECK violation is poison, not a duplicate; stale/equal/new revisions.
- Definitive gaps: out-of-order arrival inside the reorder window never emits a gap; a gap aggregate and the cursor advance commit atomically only after the spool proves the range absent.
- Durable delivery: replay backlog then continuous spool tail with no gap or reordering; a live `capture_sequence=0` event never advances ACK.
- Gap marker on missing seq/epoch change.
- Synthetic flow for orphan message; merge when `flow_opened` arrives.
- Tombstone/floor: late final after eviction does not resurrect; ordinal watermark; floors retained while epoch live (not TTL-expired); tombstone TTL; clock-skew display-only.
- WAL read while writer commits; retention high-water overshoot ≤ one batch and never accumulated; maintenance command executes on the writer.
- Retention cannot-free: protected/favourite rows produce a committed `quota_exhausted` disposition, the incoming batch is rejected for that service only, the watermark advances, other services proceed, and no favourite is evicted.
- Terminal reconciliation: `flow_closed` before final sets an inferred overlay without changing `producer_revision`; a real terminal at equal producer revision clears the overlay and wins; poison terminal gets a minimal marker; idle active flow gets `inferred_state=stale`, not closed.
- `capture_sequence`/`spool_epoch_id` persisted on retained rows and used by floors/gap checks.
- Empty `service_id` rejected.
- Body fetch: Core streams chunks from `GetCaptureBody`, audits the actor/request id, and never stores the full body; `409 pending`/`410 evicted`/`404 unknown` mapped explicitly.
- Latest-only rows: milestone and final results update one row per `message_id`; no per-milestone `traffic_events` append.

### 16.4 End-to-end / browser

- `tests/e2e/http_filters.py`-style: 100 KB response, chunked upload, `Expect`, WebSocket upgrade passthrough, cleartext HTTP/2 preface, malformed/smuggling.
- `tests/e2e/relay.py`: exact TCP/UDP bytes with capture on.
- `tests/e2e/streams_workspace.py`: live preview → final, per-direction states, gap/partial/stale notices.
- New: Core kill/restart with traffic in flight; Proxy kill/restart; disk-full (tmpfs); malformed flood; UI search; per-direction capture.

### 16.5 Performance and soak

- Throughput sweep: message sizes (1 KiB/16 KiB/64 KiB/1 MiB/8 MiB/cap-exceed), chunk sizes (1 B/1 KiB/16 KiB/64 KiB), concurrent flows (1/16/64/128), HTTP vs raw.
- Mixed sustained: TCP/UDP/HTTP, valid and malformed, capture store on/off, reparse on/off, spool on/off.
- Soak: bounded duration (e.g. 1 h) with RSS/CPU/disk samples; assert no unbounded growth.
- Restart/disk-full/crash-window matrix.
- Record exact commands and raw JSON; compare idle ≤300 MiB and load ≤500 MiB as **SPEC proposed targets**, not claims.
- Existing `tests/performance/loopback.py` remains the baseline; extend it or add a sibling, do not silently change its meaning.

### 16.6 Benchmark matrix (required before any performance claim)

| Dimension | Values | What is measured |
| --- | --- | --- |
| Message size | 1 KiB, 64 KiB, 1 MiB, 8 MiB, >8 MiB cap | `bytes_reparsed`, amplification, final-pass duration, `entire_parse` |
| Schedule | geometric vs fixed block; gate on/off | pass list, `bytes_reparsed`, amplification, CPU, update lag |
| Chunk/read size | 1 B, 1 KiB, 16 KiB, 64 KiB | L1 overhead, append rate, job coalescing |
| Concurrency | 1, 16, 64, 128 flows; 1–8 slow readers | RSS, worker queue depth, stale-job rate, p95/p99 lag |
| Placement | RAM-only, disk-only, threshold mix | RSS, disk I/O, spill count, read-window efficiency |
| Overload | RAM arena full, store full, queue full, disk-full (tmpfs) | explicit `incomplete`/`unavailable`, relay byte exactness |
| Restart | crash before/after chunk fsync, metadata, rename, unlink | recovered prefixes, reparse re-enqueue, lost-tail reporting |
| Giant messages | 8 MiB and 64 MiB bodies, fixed and chunked | cap behaviour, memory ceiling, relay continuity |
| Mixed workload | HTTP + TCP + UDP + malformed | CPU split (relay/worker/spool/Core), RSS/disk |
| Assertion | every scenario | forwarded bytes exactly equal received bytes; no silent `final` |

Report per-cell raw JSON plus a short interpretation. A cell that is not run is marked "not measured", never inferred. No SLO is claimed from this matrix; it establishes the baseline and the safe defaults.

---

## 17. Proposed ADRs (append to `DECISIONS.md` only after approval)

### ADR-C1 — Hybrid live broadcast plus bounded durable capture spool

**Status:** Proposed. **Context:** telemetry is lossy (`broadcast(1024)`, no replay); team-1 measured 6.5 M skipped events and 51 orphan flows. **Decision:** one event model, two paths: live broadcast for latency; nonblocking admission to a bounded, fsynced spool for replay. Live events carry `event_id` only and cannot advance ACK; only writer-assigned durable sequences are acked. **Alternatives:** memory-only (no durability); spool-only (latency/disk churn). **Consequences:** two paths share ordering/dedupe; finite durability with explicit gaps.

### ADR-C2 — Incremental boundary framing plus scheduled full-message reparse

**Status:** Proposed. **Context:** the current parser rescans buffers, caps at 64 KiB, permanently disables on error, and lets one direction suppress the other. The user requires retaining and re-parsing the entire message, not incremental-only parsing. **Decision:** L1 uses a per-direction incremental state machine for boundaries only (`httparse` once per header block, raw ordered-header scan once, O(new bytes)); L2 reparses the accumulated prefix from byte 0 on bounded workers at geometric milestones and at final. Bodies are accumulated per message (not per connection), with a finite cap. HEAD/1xx/204/304/101/CONNECT/cleartext HTTP2 and smuggling cases are explicit; malformed becomes `opaque` in that direction only. **Alternatives:** incremental-only (rejected by user direction); reparse per TCP chunk on the relay task (rejected: O(n²) hot path, blocks forwarding); buffer whole bodies in RAM only (rejected: unbounded). **Consequences:** capture store and workers; reparse amplification; explicit incomplete/cap states; native parser supports full prefix via bounded windows.

### ADR-C3 — Stable capture message IDs, generations, and monotonic revisions

**Status:** Proposed. **Context:** live updates and replay need identity; the entire-message prefix grows, so a single revision is ambiguous. **Decision:** `message_id = flow_id:direction:ordinal`; `generation = prefix_len` (immutable prefixes); `revision` increments on each successful L2 publication, not per append; milestone results are `partial`, the full-prefix result is `final`; Core stores one row per message and ignores stale generations/revisions. **Alternatives:** random ID per update; store every prefix; treat every append as a revision. **Consequences:** upsert/merge logic; stale-job suppression; final is authoritative; progress may be coalesced away.

### ADR-C4 — Bounded capture spool with writer-assigned sequence, durable ACK, and explicit gaps

**Status:** Proposed. **Context:** Core restart/backpressure loses normal telemetry; the critical flag spool is separate and fail-closed; history is raw bytes. **Decision:** separate spool (64 MiB global, per-service reserves), nonblocking accounted admission, one writer assigns sequence on append, fsync/commit watermark, replay from `after_sequence`, `AckCapture` only after `synchronous=FULL` commit that also stores the epoch/sequence. Loss before admission/fsync/beyond quota is counted and marked. Poison is isolated and acked after a committed aggregate. **Alternatives:** reuse critical spool (different semantics); unbounded spool; no spool. **Consequences:** new files/RPC/status; finite durability; explicit degradation.

### ADR-C5 — Core receive/writer decoupling, per-event isolation, synthetic flows, bounded floors

**Status:** Proposed. **Context:** Core awaits ingest in the stream loop, rejects whole batches, and can persist messages without a flow row. **Decision:** accounted reader queue + single writer; per-event projection/truncation; WAL read pool in `infrastructure/db`; retention high-water + writer maintenance with a bounded `quota_exhausted` disposition; synthetic flow rows; epoch-scoped floors/watermarks and bounded TTL tombstones; inferred terminal/stale overlay that never bumps producer revision. **Alternatives:** all-or-nothing (H8); unconditional flow rows (invented metadata); unbounded tombstones; repeated one-batch overshoot. **Consequences:** more tasks/tables; explicit states; reads during ingest; explicit capture rejection when protected data fills a service.

### ADR-C6 — Additive, capability-gated contracts; Core-first upgrade

**Status:** Proposed. **Context:** separate binaries; old peers must not receive unknown variants or trim unverified spools. **Decision:** additive proto/OpenAPI/WS; `capture_protocol_version` (0 = legacy); `AckCapture`; Core-first upgrade; DB backup; documented rollback. **Alternatives:** break the wire; version the whole stream; no negotiation. **Consequences:** handshake complexity; safe mixed-version rollout.

### ADR-C7 — Capture is observational; enforcement unchanged (PD-1 optional future)

**Status:** Proposed. **Context:** `SPEC.md` §5–§6 and ADR019/020 define valid blocking; capture accumulation is not a safe framing guarantee; `Expect` makes body-before-header buffering unsafe. **Decision:** capture events and previews never trigger block/drop/checker; the enforcement buffer and `framing_failure` policy are unchanged; response blocking remains unsupported. PD-1 is an optional future decision and does not block this capture rework. **Alternatives:** enforce on partial content (unsafe); fail closed on parser error (changes semantics). **Consequences:** capture is visibility, not prevention; filtering/security promise unchanged.

### ADR-C8 — Bounded capture store (RAM threshold + disk backing) separate from the event spool

**Status:** Proposed. **Context:** entire-message reparse needs all bytes, but unbounded RAM violates the product constraints and duplicate copies waste disk. **Decision:** retain one raw copy per message in a capture store; small messages in a permit-budgeted RAM arena (256 KiB threshold, 64 MiB arena), larger messages disk-backed; 256 MiB global quota, per-service fair shares, 1 h TTL after final; crash-safe append/recovery; full-body reads via bounded authenticated fetch. The store is distinct from the durable event spool and carries no ACK/replay. **Alternatives:** RAM-only (unbounded); no store (cannot reparse entire messages); store full bodies in SQLite (bloats the DB); duplicate raw+entity copies (waste). **Consequences:** disk I/O and recovery; explicit incomplete/unavailable on quota/eviction; one raw copy plus bounded preview.

### ADR-C9 — Entire-message reparse is native-first; WASM ABI v1 is explicitly limited

**Status:** Proposed. **Context:** the SDK caps `MAX_INPUT` at 65,536 and passes a single `bytes` buffer per call, so a plugin cannot receive an entire message above 64 KiB. **Decision:** native HTTP claims full-prefix reparse up to `MAX_MESSAGE_BYTES` via bounded read windows. WASM plugins above 64 KiB are explicitly `entire_parse=false`/`entire_parse_supported=false` under ABI v1; plugins at or below 64 KiB may opt in with `full_message_capable`. ABI v2 (offset/total/final windows) is a separate, approval-gated contract revision. **Alternatives:** silently feed sliced prefixes and claim the whole message (false); raise `MAX_INPUT` without an ABI change (still a single-call contract and unbounded memory); block the feature on ABI v2 (delays native value). **Consequences:** plugin parity is explicit, not implied; native path is authoritative; ABI v2 is future work with its own tests.

---

## 18. Approval checklist

**Approved (user, 2026-11-28):** the capture rework as designed (entire raw message prefix reparse from 0, disk-backed store, durable replay, bounded workers/resources, explicit loss states, "visible traffic" = raw bytes first) and `MAX_MESSAGE_BYTES = 8 * 1024 * 1024 = 8,388,608` bytes per HTTP message. Filtering/enforcement unchanged. PD-1 is optional future work, not a delivery blocker.

**Remaining engineering sign-off (not product blockers):**
- [ ] Confirm the **[designer call]** defaults in §13 (RAM threshold/arena, store quota/TTL, worker/job counts, `B0`, gate, read window, body-fetch chunk).
- [ ] Confirm the additive proto/OpenAPI/WS fields and the `0028` migration in §11, including the `ON CONFLICT(event_id) DO NOTHING` change.
- [ ] Confirm the §16.6 benchmark matrix and that no performance claim is made before it runs.

**Explicitly recorded:**
- [x] Revision 3's incremental-only approval is obsolete.
- [x] `MAX_MESSAGE_BYTES` = 8,388,608 bytes per message, not per flow.
- [x] "Visible traffic" = raw captured bytes viewable independent of parser success/unsupported; parsed fields supplemental; expired/evicted/incomplete states explicit; no promise outside quota; no new access surface.
- [x] Existing filtering, `framing_failure`, forwarding and substitution behaviour unchanged.
- [x] PD-1 remains open and does not block this capture rework.
- [ ] After engineering sign-off: append ADR-C1..C9 to `DECISIONS.md`, update `SPEC.md` only where the user explicitly amends it, then implement Stage 0/1.

> Implementation is delegated to the separate plan; this document is design-only. No code, commit, deployment, or VM change is part of this document.

---

## 19. Operator rollout gates

1. **No VM change without explicit authorization.** The team-1 audit found interception absent after the 2026-11-26 reboot (0 `hydra-*` rules). This design does not re-apply rules, install persistence, restart units, or edit host files.
2. **Team-1 restoration is a separate authorization:** re-apply the 10 reviewed REDIRECT rules from `/root/hydra-deploy/hydra-intercept/apply.sh` (or reviewed equivalent), install reboot persistence, and verify `hydra-proxy` owns each listener. Until then, "no new streams" is a deployment state, not a capture bug.
3. **Deployment order:** Core first, then Proxy; capability negotiation; DB backup; verify `/system/proxy` shows expected versions/epoch and no spool degradation.
4. **Feature flags:** entire-message capture off by default; enable per service/global after Stage 1. Spool starts in observe-only (admission/counters, no replay) if needed, then replay.
5. **Healthy-window check:** fixed window of `events_received`, `telemetry_dropped`, `indexing_dropped`, spool depth/ack/gap counters, per-direction final/aborted/opaque counts. A short window proves only that window.
6. **Rollback:** disable flags, roll back Proxy/Core in order, restore DB if needed; keep the backup.
7. **Do not probe competition services** to test capture; use owned loopback fixtures.

---

## 20. Product decision PD-1 — large/streamed body enforcement (optional future)

**Status: OPEN but NOT A DELIVERY BLOCKER.** Capture ships without it. Current behaviour (Option A) stays in force. The user has not chosen allow or reject.

The designer must not choose this boundary. The three options and consequences are in §6.3. The decision changes:

- whether the relay buffers more than the current bounded request frame;
- whether `Expect: 100-continue` gets a local response or header-first forwarding;
- the maximum body size for which content rules can block;
- the latency/memory cost per flow.

Until and unless it is decided:

- no new buffering mode;
- no body-content block claim for streamed bodies;
- no change to `framing_failure` or forwarding/substitution;
- capture events/previews remain observational.

The user's approval of entire-message capture/reparse **does not answer PD-1**. It does not mean "allow all bodies", "reject all bodies", or "block on content". Option A remains current. A later enforcement change is a separate decision with its own approval and ADR.

---

## 21. Sources

### Product and architecture

- `SPEC.md` §2 (two processes, plugins, persistence), §4 (TCP/UDP relay), §5 (protocol/inspection, flag scan, inspect-before-forward), §6 (filter actions, safe HTTP blocking), §7 (Traffic Explorer, bounded history, critical spool), §11 (resource targets), §13 (precedence).
- `AGENTS.md` (two binaries, Core-only SQLite, bounds, audit, no arbitrary execution, phase reporting).
- `REPOSITORY_STRUCTURE.md:159-176` (mandatory dependency directions; neither app depends on the other; no SQLite/auth in Proxy; no transport in Core).
- `IMPLEMENTATION_PLAN.md` Phases 1–5.
- `DECISIONS.md` ADR019 (passive responses, 64 KiB), ADR020 (live parsed traffic, ordered headers), ADR021 (bounded history), ADR036 (batching), ADR037 (WS streams), ADR038 (UTF-8 grouping).
- `docs/CRITICAL_SPOOL.md` (one disk thread, fsync/atomic replace, epoch/sequence, bounded quota).
- `docs/PERFORMANCE.md` (measured baseline; not a lossless claim).
- `docs/team1-capture-verification.md` §11 (keep canonical Event/EventBatch; no shared mutable catch-all; no third process).
- `docs/traffic-workspace.md`, `docs/traffic-ws-frame-contract.md`.

### Current code

- `crates/hydra-protocol-runtime/src/http.rs:37,67,77,87-91,95,132-164,187` (request parser limits, O(n²) header scan, disable).
- `crates/hydra-protocol-runtime/src/http_response.rs:5,26,42,49,55,140,203,208` (response 64 KiB limit/permanent disable, rescan).
- `crates/hydra-protocol-runtime/src/framing.rs:67-100` (frame cap clears both directions).
- `crates/hydra-protocol-sdk/src/lib.rs:6-9,30-35` (`MAX_INPUT=65_536`, `MAX_OUTPUT`, `MAX_STATE`, single `DecodeInput.bytes` buffer).
- `crates/hydra-protocol-runtime/src/wasm.rs:194-212` (input limit check, encoded input, fuel).
- `apps/hydra-proxy/src/transport/tcp.rs:188,296-304,356-363,415,443-519` (decoder disable, pending fallback, summary suppression).
- `apps/hydra-proxy/src/transport/tls.rs:4-5,58,100` (ALPN offers http/1.1 only; no TLS h2 detection).
- `apps/hydra-proxy/src/telemetry/mod.rs:52,319-324,366,408,468` (broadcast ring, drop counter, `reported_message`).
- `apps/hydra-proxy/src/telemetry/critical.rs:379-419` (temp → sync_all → rename → dir sync pattern).
- `apps/hydra-proxy/src/grpc/telemetry.rs:12-18,46,81-125` (batch caps, `CORE_EVENT_BUDGET`, lag markers).
- `apps/hydra-proxy/src/request_checks/mod.rs:232-238` (`framing_failure` policy).
- `apps/hydra-core/src/infrastructure/db/mod.rs:10-28,63-82` (single connection, 32 slots, WAL/busy_timeout, **no `synchronous` pragma; effective level unverified**).
- `apps/hydra-core/src/infrastructure/proxy_client/mod.rs:153-162` (ingest in stream loop, batch drop).
- `apps/hydra-core/src/modules/traffic/repository.rs:221-228,252-257,578-585,658,675-714` (all-or-nothing convert, per-batch retention, empty-ID gap, JSON/field budgets).
- `apps/hydra-core/src/modules/traffic/retention.rs:2,56-70,106-109` (256 MiB/service, whole-session deletion, `decoded_incomplete`).
- `migrations/0025_decoded_service_zstd.sql` (zstd views/triggers, 65,792 blob CHECK).
- `contracts/hydra/proxy/v1/proxy.proto:320-340` (EventBatch/Event), `:431` (ParsedMessage.message_id), `:462` (EventLoss).
- `contracts/openapi.yaml` traffic paths.

### Investigation and audit

- `/tmp/opencode/hydra-missing-streams-investigation.md` §2 (repros), H1–H10, §8b (corrections), §9.
- `/tmp/opencode/hydra-team1-live-audit-20261128.md` verdict, §C (loss), §D (orphans), §E (request-only), §F (retention), §G (order trap), §H (confidence).

---

## 22. Closing statement

**This revision is approved for the capture rework and changes the capture architecture, not the durability contract.** It implements the user's requirement to retain the **entire message** and **re-parse the accumulated prefix from byte zero**:

- L1 boundary framing stays incremental and cheap on the relay task (O(new bytes)).
- L2 retains every message byte in a bounded capture store (256 KiB RAM threshold, disk backing above) and reparses `0..prefix_len` at geometric thresholds and at final.
- Cost is bounded: geometric thresholds with a coalescing gate (never a timer) give `< 3n` total reparse; no O(n) claim is made per pass, and no load promise is made before §16.6.
- `final` requires `durable_prefix >= L1 final length` **and** a successful full-prefix pass; fsync failure, cap, eviction, or overload yields explicit `incomplete`/`unavailable`, never a false complete.
- The entire-message guarantee is qualified by the approved finite cap: `MAX_MESSAGE_BYTES = 8,388,608` bytes per message.
- **"Visible traffic" means raw captured bytes first**: viewable independent of parser success or support, with parsed fields supplemental, explicit `incomplete`/`expired`/`evicted` states, no promise outside the configured quota, and no new access surface (§5.9.1).
- Native HTTP supports full-prefix reparse up to the cap via bounded windows. WASM ABI v1 has two bounds (raw 65,536 and encoded 512 KiB) and is explicitly limited; above them, `entire_parse=false` unless a separate ABI v2 revision is approved.
- The capture store is distinct from the durable event spool; the spool/ACK/replay correctness from revision 3 is retained, with `body_ref` instead of full bodies.
- Full bodies are fetched in bounded authenticated chunks; Core/UI keep latest-only rows and previews.
- Filtering, enforcement, `framing_failure`, forwarding and substitution are unchanged. PD-1 remains open, optional, and is **not** a delivery blocker.

It preserves the two-binary architecture, Core-only SQLite, nonblocking relay, and bounded memory/CPU/disk. It is intentionally conservative: no zero-loss guarantee, no new SLO, no enforcement from capture, no VM change. Remaining before code: engineering sign-off on the §13 defaults and §11 contracts. No implementation has been started.
