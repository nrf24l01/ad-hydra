# Firegex-style python filter contract (multi-handler files, typed context) — design

Date: 2026-12-12
Status: draft for builder check
Prior art: Firegex `@pyfilter` API (RawPacket / HttpRequest / HttpHistory, ACCEPT/DROP/REJECT, stream limits)
Current implementation: DECISIONS060, `apps/hydra-guard/src/inspection/python.rs`, `crates/hydra-request-checkers/`

## Intent and why

The python filter authoring experience is a bare `check(request: bytes) -> bool` — no direction,
no transport context, unreadable boolean returns. Firegex demonstrates a nicer contract: typed
context objects, verdict constants, and one file inspecting several dimensions of the traffic
(raw bytes, parsed HTTP, connection history). The operator wants both the authoring ergonomics
and the capabilities, while keeping Hydra's policy model (the UI rule, not the code, decides
what a verdict means — audited, counted, dispositioned).

## Approach picked (from A / B / C)

**C: multi-handler files within a rule, with A's milestone ladder.** One program file per rule
(unchanged identity/audit/counter boundary). The file may define several handler functions;
each registered handler receives a typed context; the first returned verdict decides. The
program's verdict maps onto the rule's configured action and `on_error` disposition exactly as
today — `DROP` → the rule's action, `ACCEPT` → pass, and every failure stays a counted
`Unknown`. Approach B ("code is policy") was rejected: it conflicts with standing audit
provenance and Core-policy-ownership norms and would need a product amendment. Approach A
(single handler per rule) is the same policy stance with a thinner file contract; C was chosen
because the operator explicitly wants the Firegex authoring shape.

## Goals

- G1: Firegex-style authoring — typed context objects, `ACCEPT`/`DROP` constants, `direction` /
  `is_input` on packets, multiple handler functions in one rule file.
- G2: Honest failure semantics unchanged — every crash/timeout/missing handler path is a counted
  `Unknown` mapped by `on_error`; no silent skip, no code-decided enforcement.
- G3: No legacy support — the old `check(request) -> bool` contract is removed, not shimmed.
  The feature shipped 2026-12-11 with no programs in the wild (lab fixtures deleted), and
  keeping a legacy framing would force fragile version negotiation between old and new workers.
  The protocol change ships in the paired-binary installer bundle; operator direction
  2026-12-12: no legacy support needed.
- G4: Sandbox, pool bounds (2 workers, 64 MiB each, deadline), program provisioning and
  per-rule counters unchanged.

## Non-goals

- N1: The program never chooses the enforcement action beyond match/no-match. `REJECT` is not an
  author-selectable verdict in this design's first milestone (see M2).
- N2: No HTTP/2 or HTTP/3 parsing in this program of work.
- N3: No Core distribution of programs yet (the Guard-local `program_root` deviation stands,
  recorded at Task 11 of the checker delivery).
- N4: No stateful mutation from filters (a filter cannot mark or mutate flow state; M4 history
  is a read-only snapshot).

## Anti-goals (failure modes to avoid)

- A filter file that silently does nothing (e.g. misnamed handler) must not look like a working
  filter: a file that defines none of the known handlers, or a handler returning a wrong type,
  is a counted `Unknown` with a diagnosable reason string.
- The IPC extension must not let an oversized or malformed envelope wedge the persistent worker
  (same discipline as the existing `MAX_REQUEST` refusal).

## Constraints

- The worker is a persistent bwrap+seccomp process (`crates/hydra-request-checkers/src/worker.py`)
  owned by Guard. The proxy consumer of this crate is being removed entirely (operator direction
  2026-12-12, separate task) — after that, the checker crate has exactly one consumer and the
  request/reply protocol can change without compatibility shims. `Runtime::Wasm` belongs to the
  proxy path and leaves with it.
- `unsafe_code = "forbid"`; no kernel-crate changes; Guard never imports Core.
- 64 MiB `RLIMIT_AS` per worker — context objects must be cheap (plain attribute holders built
  from the envelope, no heavy framework import).
- The inline verdict path blocks the NFQUEUE worker thread (deadline-bounded); context
  construction is on the Rust side and must stay allocation-light.

## Resolved builder-check findings (2026-12-12)

1. **Worker slots are not bound to one program (confirmed defect, fixed by this design).**
   `WorkerSlot::take_or_spawn` reuses any live worker regardless of the requested script while
   `Worker::start` bind-mounts one program at `/checker`, so with ≥2 python rules a worker keeps
   deciding for the first rule it served. Fix: the worker bind-mounts the **whole**
   `program_root`; every request frame carries the rule id; the worker loads the program per
   request with an mtime-invalidated module cache. This also removes the stale-program-on-
   replace limitation (program replacement takes effect without a Guard restart) recorded in
   DECISIONS060.
2. **Diagnosability channel:** the reply protocol gains a third form — `0x02` followed by a
   bounded reason string — for program-load and handler-classification failures
   (`no_handler`, `duplicate_handler`, `bad_return`, `ambiguous_program`). Worker stderr stays
   null; the reason travels in the reply and surfaces as the `Unknown(reason)` string.
3. **No negotiation problem:** without legacy framing there is no hello/banner — every worker
   speaks exactly one protocol version (compiled into the binary; only program files persist
   across upgrades).
4. **Proxy/WASM call sites:** none remain after the proxy removal; the checker crate is
   Guard-only and `Runtime::Wasm` is removed with the proxy.
5. **Truncation:** `RawPacket` gains `truncated: bool` (standing norm: partial data must never
   produce a definitive negative). The envelope always carries it; the telemetry
   (`dispatch_python`) path marks payloads with `truncated_bytes > 0`; the inline path never
   dispatches incomplete packets (its flag is always `false`). `direction`/`transport` are
   always present at today's call sites; the envelope schema marks them optional so a future
   call site without direction yields `None` rather than a guess.
6. **Precedence pinned now:** when several handler kinds exist in one file they are called in
   the fixed order raw → http → history; first returned verdict decides. Registered-but-inert
   kinds (e.g. `http_filter` before M3) are skipped.
7. **Frame budget:** the payload budget stays 1 MiB; the metadata envelope is bounded
   separately (4 KiB); the frame bound is `1 + envelope + payload`. A payload of just under
   1 MiB must not flip to `oversize` because of its envelope.

## The contract (stable across milestones)

A rule file is an ordinary Python module executed by the worker runner. The runner injects a
tiny `hydra_filters` module (stdlib-level, no dependencies) providing verdict constants and
context types. Handler resolution:

```python
from hydra_filters import ACCEPT, DROP, RawPacket

def raw_filter(packet: RawPacket) -> verdict:
    # packet.data: bytes (the captured payload)
    # packet.direction: "client_to_server" | "server_to_client"
    # packet.is_input: bool (True == client_to_server)
    # packet.transport: "tcp" | "udp"
    if packet.is_input is False and b"FLAG{" in packet.data:
        return DROP
    return ACCEPT
```

- `DROP` maps to the rule's Match outcome (the rule's configured action applies — e.g.
  `drop_packet`); `ACCEPT` maps to NoMatch. The legacy `check(request) -> bool` form is removed
  — a file defining `check` and no known handler is `Unknown("no_handler")`.
- Exactly one handler of each kind is honoured; duplicate definitions of the same kind are an
  `Unknown("duplicate_handler")`. Unknown-kind handlers (e.g. `http_filter` before M3) are
  inert, never called, and reported as inert in diagnostics — a file may register them ahead of
  a capability landing.
- A module defining none of the known handlers → `Unknown("no_handler")`.
- A handler returning anything but a verdict constant → worker raises → the reply carries the
  typed reason → `Unknown("bad_return")`.
- Per-call metadata (direction, transport, truncated) travels in the request envelope together
  with the rule id; the worker builds the context object. The Rust side owns the truth; the
  program cannot spoof it.
- Handler precedence is fixed: raw → http → history; the first returned verdict decides.

## Milestone ladder

**M1 — ergonomics (this design's build target).** Typed `RawPacket` context with
`data`/`direction`/`is_input`/`transport`; `ACCEPT`/`DROP` constants; multi-handler file shape;
back-compat `check()`. IPC protocol versioning: request frame gains a versioned envelope
(metadata + payload); decision byte keeps `0`/`1` semantics (NoMatch/Match) for M1 —
`REJECT` needs a third reply value and an enforcement primitive, so it does not exist yet.

**M2 — REJECT primitive (separate design when reached).** Proxy backend: synthetic HTTP status
(the `Block { http_status }` action already exists there). INLINE backend: active refusal
(TCP RST / ICMP reject) — this touches the packet-injection boundary and needs its own
first-response and scope gates, like STRICT_RESPONSE's. Reply vocabulary extends to `2`; the
UI gains a reject-capable action gated per backend capability.

**M3 — parsed HTTP requests (separate design).** Native Rust HTTP/1.1 parser as a compile-time
extension in Guard feeding an `HttpRequest` context (`method`, `url`, `headers`, `body`,
direction); `http_filter` handlers start being called. HTTP/2/3 explicitly out of scope until
a parser exists behind the protocol layer.

**M4 — flow history (separate design).** `FlowHistory` context built from the Guard flow table
(request counts, per-direction byte counts, connection age) as a read-only snapshot passed to
`history_filter` handlers. Rate-limit decisions remain per-call; no filter-writable state.

## M1 implementation shape (what the builder plans from)

1. **IPC (`hydra-request-checkers/src/ipc.rs`):** request frame becomes
   `u32 len + 1 byte kind + body` where the body is a JSON metadata envelope
   (`{"v":1,"rule":...,"kind":"raw","direction":...,"transport":...,"truncated":...}`,
   bounded at 4 KiB) followed by a `0x00` separator and the payload bytes. There is no
   legacy kind: one protocol, one version. The decision reply is one byte `0`/`1`
   (NoMatch/Match) or `0x02` + a length-prefixed bounded reason string for program
   failures. Frame bound = `1 + envelope + payload`; the payload budget stays 1 MiB.
2. **Worker (`worker.py`):** bind-mount of `program_root`; per request, decode the
   envelope, load (and mtime-cache-invalidate) the named rule's module, build the
   `RawPacket` context from the injected `hydra_filters` module, call the resolved
   handler (precedence raw → http → history, inert kinds skipped), map the return to
   the decision byte, and answer load/classification failures with the `0x02` reason
   form.
3. **Supervisor/pool (`supervisor.rs`, guard `python.rs`):** `PythonPool::check` gains a
   metadata parameter (rule id, direction, transport, truncated) supplied by both call
   sites — `dispatch_python` (capture/telemetry path) and `decide_python` (inline verdict
   path) — both already hold `evaluation_fields` with `direction` and the scope's
   transport. The worker pool stays bounded at 2 concurrent checks; the
   `Unknown("busy")`/backpressure semantics are unchanged.
4. **UI/filters:** no schema change (`filter_type: python` stays); editor helper text updated to
   document the new file shape; docs updated (`docs/guard-userspace-implementation.md` §7 stays
   truthful — the contract bullet list gains the multi-handler mapping and handler precedence,
   and the DECISIONS060 "program replacement needs a restart" limitation is superseded by the
   mtime cache).
5. **Tests:** worker-level tests (a `raw_filter` receives correct
   `direction`/`is_input`/`transport`/`truncated`; duplicate/none/bad-return → typed reason
   replies; inert `http_filter` not called; mtime change reloads the program without a worker
   restart; a check for rule B never executes rule A's program — pinning the cross-rule defect
   fix); pool tests with metadata; inline engine test proving a `raw_filter` using
   `packet.is_input` drops only the outgoing direction; capture-path telemetry test with a
   truncated payload marking `packet.truncated`; supervisor tests for the reason-reply form.

## What's left to the builder

- Exact JSON envelope field names.
- Whether `RawPacket` is a `NamedTuple`/`SimpleNamespace`/dataclass — must be cheap and
  read-only-feeling.
- The module-cache eviction detail (mtime granularity, bounded cache size) within the worker's
  64 MiB budget.
- Test file placement following existing crate test conventions.

## Amendment (2026-12-12, explicit operator direction: "create them from ui")

N3 is superseded: Core owns program distribution. The standing pattern (services, rules, mirror
policies: authored in Core with provenance and audit, shipped over `guard.proto`, Guard owns local
state) applies to programs too.

- **Core storage:** migration `0036_python_programs.sql` — `python_programs(filter_id TEXT PRIMARY
  KEY, source TEXT NOT NULL CHECK(length(source) <= 65536), sha256 TEXT NOT NULL, created_at,
  updated_at, created_by, updated_by)`, `REFERENCES filters(id) ON DELETE CASCADE`. Programs are
  keyed by the filter id (`program_root/<filter_id>.py` is the Guard path, unchanged).
- **`guard.proto`:** `StorePythonProgram` (id, source ≤ 64 KiB, request_id, actor) and
  `RemovePythonProgram` (id, request_id, actor), both returning `ApplyResult` semantics (honest
  applied revision, structured `error_code`). `GuardStatus` gains
  `python_programs: map<filter_id, sha256>` (bounded at 16) so Core's reconcile re-ships on drift
  and removes orphaned files after a filter delete.
- **Save-time validation (the spec's anti-goal, enforced):** on store, the Guard runs a one-shot
  sandbox load pass (validation mode in the worker) and replies with the typed reason
  (`syntax_error`, `no_handler`, `duplicate_handler`, `bad_return`) instead of accepting a silent
  file; the Core API surfaces that error on the dialog. Store of a validated file writes
  `program_root/<filter_id>.py` (mtime cache makes it live without a restart) and returns the
  written sha256.
- **UI:** the Filter editor gains a Python tab when `filter_type: python` is selected — code
  editor for the program source, inline contract docs (the `hydra_filters` cheatsheet), and
  save-time validation errors. Save order: save the filter (mints the id), then store the
  program.
- **Guard last-known-good:** programs are files, not config; a Guard restart re-reads whatever is
  on disk. Core's reconcile re-ships on drift, so a reset Guard is repopulated automatically.
