# Firegex-style Python Filters (M1 + UI authoring) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Firegex-style python filters — typed `RawPacket` context, `ACCEPT`/`DROP`, multi-handler files — plus full UI authoring: programs authored in Core, shipped to the Guard over `guard.proto`, save-time validated.

**Architecture:** the checker crate speaks a new versioned envelope protocol (metadata + payload) with a reason-reply form; the worker bind-mounts `program_root` and loads each request's rule module via an mtime cache; Core stores program source with provenance and ships it to the Guard via new `guard.proto` RPCs that sandbox-validate before writing; the Filter editor gains a Python tab.

**Tech Stack:** existing crates — `hydra-request-checkers` (ipc/worker/supervisor), Guard `inspection/python.rs` + `rules.rs`, `hydra-wire` codegen, Core `modules/filters`, frontend `FilterEditorDialog` + `CodeEditor`.

**Spec:** `docs/superpowers/specs/2026-12-12-firegex-style-python-filters-design.md` (with the 2026-12-12 UI-authoring amendment; the plan argues from it).

## Global Constraints

- No legacy support: the `check(request) -> bool` contract is removed, not shimmed; a file defining only `check` is `Unknown("no_handler")`.
- Worker budget unchanged: 64 MiB `RLIMIT_AS`, 2 MiB `RLIMIT_FSIZE`, 64 `RLIMIT_NOFILE`; seccomp deny clone/fork/execve/socket (worker.py `confine()`).
- Frame budget: payload ≤ 1 MiB (`MAX_PAYLOAD`), metadata envelope ≤ 4 KiB, frame bound = `1 + envelope_len + payload_len`; a payload just under 1 MiB must not flip to `oversize` because of its envelope.
- Pool bounds unchanged: 2 workers, per-check deadline, `Unknown("busy")` backpressure.
- `unsafe_code = "forbid"`; no kernel-crate changes; Guard never imports Core; proxy stays deleted.
- Program source ≤ 65536 bytes in Core; Guard `program_root` must be absolute; exactly one handler per kind; precedence raw → http → history (http/history inert in M1).
- Every failure is a counted `Unknown` with a diagnosable reason string; partial data must never produce a definitive negative (`truncated` flag on the envelope).
- Verdict mapping unchanged: `DROP` → the rule's action, `ACCEPT` → NoMatch; `REJECT` does not exist in M1.

## Review Focus

1. **Cross-rule worker contamination** (the confirmed defect): a check for rule B must never execute rule A's program — pinned by a pool test in Task 3.
2. **Silent filter files:** a file with no known handler / duplicate handler / bad return must be a typed reason at save time AND at run time — pinned by worker tests in Task 2 and the Guard store-validation test in Task 7.
3. **Partial data:** a truncated telemetry payload must carry `truncated: true` on the context, never a definitive negative — pinned by a dispatch test in Task 4.
4. **Envelope-vs-frame budget boundary:** a payload of exactly `MAX_PAYLOAD` with a non-empty envelope must still be accepted; `MAX_PAYLOAD + 1` must be `oversize` — pinned in Task 1's codec tests.
5. **Drift after Guard reset:** Core restart or Guard reset must re-ship programs whose file hash differs from Core's store — pinned by a reconcile test in Task 9.

---

### Task 1: Checker IPC protocol v2 (envelope + reason reply)

**Files:**
- Modify: `crates/hydra-request-checkers/src/ipc.rs` (rewrite; keep `MAX_PAYLOAD = 1024*1024` as the old `MAX_REQUEST`)
- Test: `crates/hydra-request-checkers/src/ipc.rs` (existing `mod tests` extended)

**Interfaces:**
- Produces:
  - `pub struct Metadata { pub rule_id: String, pub kind: String, pub direction: Option<String>, pub transport: Option<String>, pub truncated: bool }` (serde `Serialize`/`Deserialize`)
  - `pub struct Request { pub metadata: Metadata, pub payload: Vec<u8> }`
  - `pub enum Decision { NoMatch, Match, Failure(String) }`
  - `pub async fn write_request<W: AsyncWriteExt + Unpin>(sink: &mut W, request: &Request) -> io::Result<()>` — frame = `u32 len + [metadata JSON] + 0x00 + payload`; bound = `1 + envelope + payload`; oversize → `ErrorKind::InvalidData` before any write
  - `pub async fn read_request<R: AsyncReadExt + Unpin>(source: &mut R) -> io::Result<Request>`
  - `pub async fn write_decision<W: AsyncWriteExt + Unpin>(sink: &mut W, decision: &Decision) -> io::Result<()>` — `0x00`/`0x01`, or `0x02 + u16 len + reason bytes` (reason ≤ 512, UTF-8)
  - `pub async fn read_decision<R: AsyncReadExt + Unpin>(source: &mut R) -> io::Result<Decision>`
  - `pub const MAX_ENVELOPE: usize = 4096;`

- [ ] **Step 1: Write the failing tests**

```rust
#[tokio::test] async fn codec_round_trips_envelope_payload_and_decisions() {
    // Request{metadata: Metadata{rule_id:"r1",kind:"raw",direction:Some("client_to_server"),
    //   transport:Some("tcp"),truncated:false}, payload: b"hello"} round-trips byte-exact.
    // Decision::NoMatch -> 0x00; Match -> 0x01; Failure("no_handler") -> 0x02 + len + bytes.
}
#[tokio::test] async fn payload_at_max_with_envelope_is_accepted() {
    // payload vec![0x7f; MAX_PAYLOAD] with a non-empty envelope round-trips (Review Focus 4).
}
#[tokio::test] async fn oversized_payload_or_envelope_is_rejected_before_any_write() {
    // payload MAX_PAYLOAD+1 -> InvalidData, sink empty; envelope > MAX_ENVELOPE -> InvalidData.
}
#[tokio::test] async fn malformed_frames_are_protocol_errors() {
    // missing 0x00 separator; oversized reason reply (>512); invalid decision byte.
}
```

- [ ] **Step 2: Run to verify RED** — `cargo test -p hydra-request-checkers` → compile errors (new types missing).
- [ ] **Step 3: Implement** the wire format exactly as Produces specifies (serde_json for the envelope; `0x00` separator between envelope and payload).
- [ ] **Step 4: Run to verify GREEN** — `cargo test -p hydra-request-checkers` → all pass (old ipc tests removed: the single-payload round-trip test is replaced by the envelope tests).
- [ ] **Step 5: Commit** `feat(checkers): versioned envelope IPC with reason replies`

### Task 2: Worker v2 — program_root, hydra_filters, handler resolution

**Files:**
- Modify: `crates/hydra-request-checkers/src/worker.py` (rewrite)
- Modify: `crates/hydra-request-checkers/src/supervisor.rs` — `SpawnOptions` becomes `{ program_root: PathBuf, state: PathBuf, runtime: Runtime }` (bind `--ro-bind <program_root> /programs`, keep the runner bind and the `/state` bind); the request side is rebuilt: `pub struct WorkerRequest { pub metadata: Metadata, pub payload: Vec<u8> }` encoded via Task 1's `write_request`, and `read_decision` returns Task 1's `Decision` (Failure carries the reason string); the deadline/timeout/restart-delay machinery is unchanged
- Test: `crates/hydra-request-checkers/src/worker_tests.rs` (new; drives the real worker through bwrap — present on this host)

**Interfaces:**
- Consumes: Task 1's `Request`/`Decision`/`Metadata` (via the supervisor's `WorkerRequest`).
- Produces: the worker binary protocol of Task 1 exactly. Worker behavior:
  - injects an in-memory `hydra_filters` module: `ACCEPT = "accept"`, `DROP = "drop"`, context classes `RawPacket` (read-only attrs `data: bytes`, `direction: Optional[str]`, `is_input: Optional[bool]`, `transport: Optional[str]`, `truncated: bool`); `is_input` is derived (`direction == "client_to_server"`) when direction is present, else `None`.
  - per request: loads module at `/programs/<rule_id>.py` with an mtime-invalidated `sys.modules`-style cache (bounded at 16 entries, LRU-evicted, tracked per `(path, mtime_ns)`); missing file → `Failure("no_program")`.
  - handler resolution in the loaded module: `raw_filter` → `http_filter` → `history_filter`; first present kind is called (M1: only `raw_filter` is called, `http_filter`/`history_filter` are inert); duplicate definition of the same kind → `Failure("duplicate_handler")`; none → `Failure("no_handler")`; `check` alone counts as nothing.
  - return value must be `ACCEPT` or `DROP` (exact string constants) → `Match`/`NoMatch`; anything else → `Failure("bad_return")`. Module import errors → `Failure("syntax_error: <bounded message>")`.
  - kind `"validate"` in the envelope: no payload, no handler call — only load + resolution, answering `Match` (ok) or `Failure(reason)`; used by save-time validation.

- [ ] **Step 1: Write the failing worker tests** (new `worker_tests.rs`, using `Supervisor::spawn` from Task 3's shape — see Task 3 Step 1 note: write these as the *specification* first, then Task 3 makes them compile)

```rust
#[tokio::test] async fn raw_filter_receives_typed_context() {
    // program writes json({data_len, direction, is_input, transport, truncated}) into /state/out;
    // request payload b"ab", direction client_to_server, transport tcp, truncated false ->
    // data_len 2, direction "client_to_server", is_input true, transport "tcp", truncated false.
}
#[tokio::test] async fn drop_and_accept_map_to_decision_bytes() { /* DROP -> Match; ACCEPT -> NoMatch */ }
#[tokio::test] async fn no_handler_duplicate_and_bad_return_are_typed_failures() {
    // module without handlers -> "no_handler"; two raw_filter defs -> "duplicate_handler";
    // raw_filter returning "yes" -> "bad_return"; syntax error -> Failure starting "syntax_error".
}
#[tokio::test] async fn validate_kind_resolves_without_a_payload() { /* empty payload, ok module -> Match; broken -> Failure reason */ }
#[tokio::test] async fn check_for_rule_b_never_executes_rule_a() {
    // rule A writes "A" to /state/out, rule B writes "B"; two requests -> out == "B" (Review Focus 1).
}
#[tokio::test] async fn mtime_change_reloads_the_program_without_a_worker_restart() {
    // serve rule r with v1, overwrite v2 on disk, second request reflects v2.
}
#[tokio::test] async fn inert_http_filter_is_never_called() { /* file defines http_filter writing a marker + raw_filter; marker absent */ }
```

- [ ] **Step 2: Run to verify RED** — `cargo test -p hydra-request-checkers` → compile error (`SpawnOptions` has no `program_root`, no `WorkerRequest`).
- [ ] **Step 3: Implement** worker.py + the supervisor bind/envelope changes. The worker keeps `confine()`, `RLIMIT_*`, umask, stderr redirect exactly as today.
- [ ] **Step 4: Run to verify GREEN** — `cargo test -p hydra-request-checkers` → all pass (bwrap is present on this host).
- [ ] **Step 5: Commit** `feat(checkers): Firegex-style worker contract (typed context, multi-handler, per-request programs)`

### Task 3: PythonPool metadata + call-site wiring

**Files:**
- Modify: `apps/hydra-guard/src/inspection/python.rs` — `pub struct CheckRequest { pub rule_id: String, pub payload: Vec<u8>, pub direction: Option<String>, pub transport: Option<String>, pub truncated: bool }`; `pub async fn check(&self, request: CheckRequest) -> PythonOutcome` (`Failure(reason)` → `Unknown(reason)`; `Match`/`NoMatch` unchanged); drop the separate `validate` path if one exists — save-time validation is a `check` with `kind:"validate"` built by the Guard gRPC layer
- Modify: `apps/hydra-guard/src/inspection/rules.rs` — `dispatch_python` builds `CheckRequest` from `context.fields` (`raw.bytes`) + `evaluation_fields` direction + the scope's transport + `truncated: false` for the inline path
- Test: `apps/hydra-guard/src/inspection/python.rs` (existing `mod tests` extended)

**Interfaces:**
- Consumes: Task 1's `Request`/`Decision` (via supervisor), Task 2's worker behavior.
- Produces: `PythonPool::check(CheckRequest) -> PythonOutcome` — the single entry point both call sites use.

- [ ] **Step 1: Write the failing tests**

```rust
#[tokio::test] async fn pool_forwards_metadata_to_the_worker() { /* real bwrap program dumping the metadata; asserts direction/transport/truncated arrive */ }
#[tokio::test] async fn pool_maps_failure_reason_to_unknown() { /* no_handler module -> Unknown("no_handler") */ }
#[tokio::test] async fn a_check_for_rule_b_never_executes_rule_a() { /* two rules, real programs — Review Focus 1 at pool level */ }
```

- [ ] **Step 2: Run to verify RED** — compile error (`CheckRequest` undefined).
- [ ] **Step 3: Implement** the metadata plumbing through supervisor request construction.
- [ ] **Step 4: Run to verify GREEN** — `cargo test -p hydra-guard --lib inspection::python` → pass.
- [ ] **Step 5: Commit** `feat(guard): python pool carries per-check metadata`

### Task 4: Inline directional drop + telemetry truncation wiring

**Files:**
- Modify: `apps/hydra-guard/src/inspection/rules.rs` — `dispatch_python` (inline path): `truncated: false`; capture/telemetry path (`dispatch_python` used from the capture pipeline, if a second call site exists — grep confirms one; otherwise extend the capture consumer's python dispatch to set `truncated` from the capture record's `truncated_bytes > 0`)
- Test: `apps/hydra-guard/src/inspection/tests.rs` (or the file holding the inline engine tests — the 2026-12-11 python-drop tests)

**Interfaces:**
- Consumes: Task 3's `CheckRequest`.

- [ ] **Step 1: Write the failing tests**

```rust
#[tokio::test] async fn raw_filter_using_is_input_drops_only_the_outgoing_direction() {
    // INLINE engine: rule filter_type python, raw_filter returning DROP when
    // packet.is_input is False; marker c2s delivered, marker s2c dropped — the
    // 2026-12-11 matrix shape with the new contract.
}
#[tokio::test] async fn truncated_capture_payload_marks_the_context() {
    // capture path with truncated_bytes > 0 -> worker sees truncated=true (Review Focus 3).
}
```

- [ ] **Step 2: Run to verify RED** — first test fails (direction metadata absent → both directions dropped or neither), second fails (`truncated` always false).
- [ ] **Step 3: Implement** the wiring (inline path sets truncated false; capture path derives it from the record).
- [ ] **Step 4: Run to verify GREEN** — `cargo test -p hydra-guard --lib inspection` → pass.
- [ ] **Step 5: Commit** `feat(guard): directional python verdicts and truncation honesty`

### Task 5: guard.proto program RPCs + status map

**Files:**
- Modify: `contracts/hydra/guard/v1/guard.proto` — `service GuardControl` gains `rpc StorePythonProgram(StorePythonProgramRequest) returns (ApplyResult);` and `rpc RemovePythonProgram(RemovePythonProgramRequest) returns (ApplyResult);`; new messages `StorePythonProgramRequest { string filter_id = 1; bytes source = 2; string request_id = 3; Actor actor = 4; }`, `RemovePythonProgramRequest { string filter_id = 1; string request_id = 2; Actor actor = 3; }`; `GuardStatus` gains `map<string, string> python_programs = N;` (next free field number; `filter_id -> sha256`, bounded at 16 — the handler refuses to report more)
- Test: `apps/hydra-guard/src/grpc/tests.rs` (extended)

**Interfaces:**
- Produces: wire messages regenerated into `hydra-wire`; `GuardStatus.python_programs`.

- [ ] **Step 1: Write the failing test**

```rust
#[tokio::test] async fn status_reports_python_programs_map() { /* rpc() with a seeded state -> map field present, bounded */ }
```

- [ ] **Step 2: Run to verify RED** — `cargo build -p hydra-wire` then `cargo test -p hydra-guard` → compile error (no `python_programs`).
- [ ] **Step 3: Implement** the proto + codegen + status projection (`state/mod.rs` seed: empty map).
- [ ] **Step 4: Run to verify GREEN** — `cargo test -p hydra-guard --lib grpc` → pass.
- [ ] **Step 5: Commit** `feat(wire): python program store/remove RPCs and status map`

### Task 6: Guard program store/remove handlers (save-time sandbox validation)

**Files:**
- Modify: `apps/hydra-guard/src/grpc/control.rs` — implement both RPCs: validate `filter_id` (same charset as rule ids — the existing `name()` rules), source ≤ 65536; build `CheckRequest { rule_id, kind: "validate", payload: [], ... }` and run it through the pool with a *candidate file* written to a temp path inside `program_root` (e.g. `.<filter_id>.candidate.py`, bind-mounted with the root); on `Match` → write `program_root/<filter_id>.py` (0600, fsync, temp-rename), reply `ApplyResult{applied: true, applied_revision: <current>}`; on `Failure(reason)` → `applied: false, error_code: "python_program_invalid", error_message: reason`; remove → delete the file, reply applied.
- Modify: `apps/hydra-guard/src/state/mod.rs` — `python_programs` populated from `program_root` listing (`<filter_id>.py` → sha256), bounded 16, only when `program_root` is configured
- Test: `apps/hydra-guard/src/grpc/tests.rs` (extended)

**Interfaces:**
- Consumes: Task 2's validation mode; `program_root` config.
- Produces: the gRPC surface Task 8's Core client uses.

- [ ] **Step 1: Write the failing tests**

```rust
#[tokio::test] async fn store_a_valid_program_writes_the_file_and_status_reports_it() { /* sha256 in status map */ }
#[tokio::test] async fn store_an_invalid_program_is_refused_with_a_typed_reason() { /* no_handler -> error_code python_program_invalid, message contains no_handler, file absent */ }
#[tokio::test] async fn remove_deletes_the_file_and_status_drops_the_entry() { }
#[tokio::test] async fn store_rejects_oversize_source_and_bad_filter_id() { }
```

- [ ] **Step 2: Run to verify RED** — compile error (no `StorePythonProgram` in the trait).
- [ ] **Step 3: Implement** the handlers + status projection.
- [ ] **Step 4: Run to verify GREEN** — `cargo test -p hydra-guard --lib grpc` → pass (requires bwrap; present).
- [ ] **Step 5: Commit** `feat(guard): sandbox-validated python program store/remove`

### Task 7: Core storage + HTTP API + reconcile shipping

**Files:**
- Create: `migrations/0036_python_programs.sql` — `CREATE TABLE python_programs(filter_id TEXT PRIMARY KEY REFERENCES filters(id) ON DELETE CASCADE, source TEXT NOT NULL CHECK(length(source) <= 65536), sha256 TEXT NOT NULL, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, created_by TEXT NOT NULL, updated_by TEXT NOT NULL);` (checker pattern: migration number is next free = 0036, verified in Task step)
- Modify: `apps/hydra-core/src/modules/filters/` — new `program.rs` (repository: get/set/delete/list, provenance via `audit`; service: validation ≤ 65536 + audit actions `filter.program.store` / `filter.program.remove`) and `program_http.rs` (`PUT /api/v1/filters/{id}/program` body `{source: string, expected_guard_sha256?: string}`, `GET` returns `{sha256, size, updated_at, updated_by}` never the source? — the source IS the user's own file; return it: `GET` returns `{source, sha256}`; `DELETE` removes)
- Modify: `apps/hydra-core/src/infrastructure/guard_client/reconcile.rs` — after the ACK paths, ship programs: list Core rows (`sha256`) vs `status.python_programs`; for each Core row missing/mismatched → call `StorePythonProgram`; for each Guard entry absent from Core rows → `RemovePythonProgram`; rate-limited like the apply (only on mismatch)
- Modify: `apps/hydra-core/src/api/openapi` registrations (`utoipa::path` on the handlers, registered in the filters OpenApi paths + components)
- Test: `apps/hydra-core/src/modules/filters/program_tests.rs` (new)

**Interfaces:**
- Consumes: Task 5's wire types (`hydra_wire::guard::v1`), Guard adapter pattern from `guard_client`.
- Produces: `PUT/GET/DELETE /filters/{id}/program`; `Control`-level shipping method `ship_python_programs(&guard_client_channel, &status)` (test-invoked).

- [ ] **Step 1: Write the failing tests**

```rust
#[tokio::test] async fn program_store_updates_provenance_and_audits() { /* PUT twice -> updated_by changes, audit rows exist, source > 65536 -> 400 */ }
#[tokio::test] async fn program_get_returns_source_and_delete_removes() { }
#[tokio::test] async fn reconcile_ships_mismatched_programs_and_removes_orphans() {
    // fake Guard client/channel? No — like the removal's reconcile tests, drive the
    // shipping decision function directly: given Core rows {r1: h1, r2: h2} and
    // status map {r1: h1, r3: h3} -> ship r2, remove r3, skip r1. Extract the diff
    // computation as a pure fn `program_ship_plan(core_rows, guard_map) -> (ship, remove)`
    // and test it; the IO wrapper calls it.
}
```

- [ ] **Step 2: Run to verify RED** — compile error (no `program` module).
- [ ] **Step 3: Implement** migration + repository + service + HTTP + reconcile wiring (the guard client call reuses `guard_client::connect`).
- [ ] **Step 4: Run to verify GREEN** — `cargo test -p hydra-core --lib filters` → pass.
- [ ] **Step 5: Commit** `feat(core): python program storage, API, and reconcile shipping`

### Task 8: Frontend Python editor

**Files:**
- Modify: `frontend/src/features/filters/FilterEditorDialog.vue` — when `filterType === 'python'`, show a Python tab: `CodeEditor` (existing component), a `hydra_filters` cheatsheet block (constants, `RawPacket` attrs, handler names + precedence), and the save flow
- Modify: `frontend/src/features/filters/` — new `programState.ts` (save/get program via the program endpoints; error mapping) with tests
- Modify: `frontend/src/generated/contracts.d.ts` + `operations.ts` — regenerate after OpenAPI (Task 7's handlers registered)
- Test: `frontend/src/features/filters/programState.test.ts`

**Interfaces:**
- Consumes: Task 7's HTTP endpoints; Task 2's contract for the cheatsheet text.

- [ ] **Step 1: Write the failing tests**

```ts
test('program save posts the source and surfaces the typed validation reason', () => { /* mock 400 {error:{code:'python_program_invalid',message:'no_handler'}} -> dialog error text contains no_handler */ })
test('program save is skipped for non-python filters', () => {})
```

- [ ] **Step 2: Run to verify RED** — `bun test` fails (module missing).
- [ ] **Step 3: Implement** `programState.ts` + the editor tab (save order: filter → program; both errors shown; program optional — a python filter without a program is allowed and shows "no program provisioned" with the failure-open warning).
- [ ] **Step 4: Run to verify GREEN** — `bun test` pass; `bun run build` clean.
- [ ] **Step 5: Commit** `feat(frontend): python filter program editor`

### Task 9: Docs, DECISIONS, final gates

**Files:**
- Modify: `docs/guard-userspace-implementation.md` §7 — multi-handler mapping + precedence + reason replies; the DECISIONS060 restart limitation superseded by the mtime cache
- Modify: `docs/CONFIGURATION.md` — python filter authoring from the UI
- Modify: `DECISIONS.md` — entry 062 (M1 contract + UI authoring; N3 superseded)
- Modify: `contracts/openapi.yaml` — regenerate

**Steps:**
- [ ] **Step 1:** apply doc edits; regenerate `contracts/openapi.yaml` if Task 7 handlers changed it (they did — regenerate in Task 7 already; verify here)
- [ ] **Step 2:** full gate trio + `sh scripts/check-contracts.sh` + frontend `bun test`/`bun run build` + `cargo test -p hydra-guard --lib --features hydra-guard/kernel,hydra-guard/inline inspection::python`
- [ ] **Step 3:** commit `feat: firegex-style python filters M1 with UI authoring`

### Task 10: Live evidence (team1)

**Steps:**
- [ ] **Step 1:** build release binaries (`-p hydra-core -p hydra-guard --features hydra-guard/kernel,hydra-guard/inline`), upload, install, restart the pair
- [ ] **Step 2:** create a python filter from the API/UI path (PUT filter + PUT program), verify the Guard applied it and the file exists under the Guard's `program_root`
- [ ] **Step 3:** live matrix — filter dropping a marker only on `is_input` false; verify drop/accept against the real traffic path (the 2026-12-11 matrix shape, M1 contract), counters reconcile
- [ ] **Step 4:** record outcomes in `DECISIONS.md` entry 062; NOT RUN only for what the lab cannot do

## Review Focus (with owning tasks)

1. Cross-rule worker contamination → Task 2 (`check_for_rule_b_never_executes_rule_a`) + Task 3 (pool level).
2. Silent filter files → Task 2 (typed failures) + Task 6 (save-time refusal).
3. Truncated partial data → Task 4 (`truncated_capture_payload_marks_the_context`).
4. Envelope/frame budget boundary → Task 1 (`payload_at_max_with_envelope_is_accepted`).
5. Guard reset drift → Task 7 (`reconcile_ships_mismatched_programs_and_removes_orphans`) + Task 10 live check.
