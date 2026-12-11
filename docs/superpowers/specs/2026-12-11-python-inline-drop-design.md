# Python-decided inline drop (held verdict) — short design (2026-12-11)

## Intent

`filter_type: python` rules currently do nothing on the Guard INLINE packet
path: the pure engine skips them, so a packet whose only governing rules are
Python is always accepted. This change makes Python rules decide INLINE
verdicts: the queued packet is held while the existing bounded checker pool
runs the rule's program, and the verdict follows the program's answer.

User-approved direction: held verdict (Approach A), fail disposition
configurable from the web UI, sequenced after the IPv6 delivery.

## Mechanism

`InlineEngine::process_packet` runs the regex evaluation as today. If the
verdict would be **Accept** and the snapshot has enabled Python rules
governing the packet's service/transport, the engine resolves the payload
(`raw.bytes`, already extracted) and, per rule in order:

1. calls the checker pool (`PythonPool::check(rule_id, payload)`) — blocking,
   bounded by the pool's per-check deadline (1..=1000 ms, operator-
   configurable, default 20 ms);
2. `Match` → the rule's action decides (`DropPacket` → Drop; every other
   action → Accept, identical to the regex mapping);
3. `NoMatch` on every governing rule → Accept;
4. `Unknown(reason)` (timeout, busy pool, spawn failure, missing program,
   oversize payload) → the **rule's `inspection.on_error`** decides:
   `allow` → Accept (+ `checker_fail_allow`), `deny` → Drop
   (+ `checker_fail_deny`).

`rule_hits` stays honest: `Match` records `stats.hit`, `Unknown` records
`stats.unknown` — the same records the capture path makes.

The verdict is submitted exactly as today (inside `process_packet`, worker
thread single-threaded). A held packet blocks the worker for at most
`rules × deadline`; packets arriving meanwhile accumulate in the kernel
queue, whose max-len is bounded and whose overflow is already counted
(`kernel_overflow`) and surfaced in status. The kernel queue *is* the
pending buffer — no userspace pending map, no sweeper, no out-of-order
verdicts.

## Fail-disposition knob — resolved to the existing `on_error`

The earlier sketch proposed a new `on_checker_timeout` field. Recon shows it
would be a duplicate: the checker pool folds timeout and every other failure
into one typed `PythonOutcome::Unknown(reason)` — at the decision site they
are indistinguishable — and `InspectionSpec.on_error` is already the per-rule
allow/deny fallback, already accepted by the filters API, already rendered as
"On inspection error" in the filter editor (`FilterEditorDialog.vue`), and
already the disposition the Guard capture path applies to `Unknown`. The
INLINE path now honors the same knob. Guard reads one source of truth;
the script-policy `allow_on_error` (proxy request-checker path) is untouched.

## Bounds and invariants

* Pool: ≤2 concurrent workers, 64 MiB address-space cap each, pooled
  envelope budgeted 192 MiB (unchanged, `MAX_PYTHON_WORKERS`).
* Per-check deadline: 1..=1000 ms operator-configurable; blocking is local
  to the Guard worker thread — never on Core, gRPC, SQLite, or frontend
  (data-path invariant preserved; checkers are host-only children per
  DECISIONS057).
* Payload oversize → `Unknown`, never a truncated silent match.
* Worker single-threaded by design; worst added per-packet latency is
  documented as `governing python rules × deadline`.
* Every release path is counted: `checker_fail_allow`, `checker_fail_deny`
  (new), `kernel_overflow` (existing) — a fail-open is never silent.

## Honest-contract change

INLINE enforcement for Python-governed scopes now provides first-packet
enforcement bounded by the checker deadline (previously: Python rules were
invisible on the packet path). The "no first-response guarantee" INLINE
caveat is amended accordingly in the userspace implementation doc and
DECISIONS060.

## Non-goals

* No async pending-map/sweeper variant — the kernel queue buffers held
  packets with existing bounds and counters.
* No proxy-path or script-policy changes.
* No new schema fields or OpenAPI surface (the knob exists).
* No kernel changes.

## Left to the builder

* Expose the pool + runtime handle from `RuleCoordinator` for blocking
  checks (the inline worker is a std thread; `Handle::block_on` needs a
  handle captured where the pool is attached inside the runtime).
* `CompiledSnapshot::rule_action(rule_id)` accessor for the python rule's
  action.
* Engine tests: real temp-dir pool programs (existing pattern) covering
  match-drop, nomatch-accept, unknown-allow, unknown-deny, and precedence
  over regex.
* Live verification on team1: benign accept, marker drop via a real
  program, slow program (sleep > deadline) exercising both dispositions.
