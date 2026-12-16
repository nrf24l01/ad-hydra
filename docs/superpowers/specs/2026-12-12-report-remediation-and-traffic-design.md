# Report remediation and Traffic workflow

Baseline: `0551fb7` (Core + Guard). Design for approval, 2026-12-12.

## Outcomes and scope

Operators need to trust an applied verdict, recover retained traffic after faults,
locate a stream by content or packet size, and share its exact view with a teammate.
Inputs are the supplied `reports/REPORT.md` (review of `8e5553d`) and operator
feedback on December 11–12. The two local reports are user material, not build
inputs. Keep a tracked disposition by report section + path or item number,
including all 43 recommendations and 10 manual checks. Verify findings against
current code: a line-number match or a reviewer count is not evidence of a defect.

All numbered findings, recommendations and manual checks below refer to `REPORT.md`.
The separate `reports/exploitgen (2).md` (§§1–11 and MVP) proposes converting
captured flows into attacks on other teams.
For Farm, offer an offline scratchpad for pasted synthetic sample
output (plain text or JSON) with JSON syntax diagnostics and formatting; no
execution, network, upload, autosave, or
automatic forwarding to a run. Keep samples in component memory and clear on exit.
No resurrected Proxy, WASM, forwarding or rewrite features.

## Approaches

* **Operator amendment, 20:00: first and last 512 KiB.** Keep the first
  524,288 bytes and most recent 524,288 bytes of a flagged stream in arrival
  order, both directions combined. Keep overlap only once. The middle may be
  absent, even when it held the match. See §4 for where those bytes live
  (Core's stored packets) and what marks a stream.
* **Superseded: tail only.** Lower RAM use but fails to retain early context.
* **Superseded: Guard-side disk archive with a pre-detection RAM pool.** The
  byte trace showed Guard already forwards every byte it observes to Core, so
  the archive would have duplicated Core's rows.
* Raising every 64 KiB constant would conflate UI pages, SQLite row bounds, and
  reassembly with durable history. Keep each bound independent.

## Delivery order and acceptance

### 1. Guard correctness and spool recovery

- Report 1–9, Guard medium/low items and recommendations 1–6, 11–16, 20–29.
  Correct UDP datagram drops only for supported UDP scope, refusing unsupported
  tuples at compilation. Verify the lease refresh on real nft before deciding
  whether replacement is needed. A rejected update must preserve the previous
  effective configuration, last-good state and applied revision; check queue
  ownership before publication. Report observed activation, lease and losses
  independently of build capabilities. Clear stale engines and sockets.
- Distinguish service unavailability, incomplete data, and checker errors. Reject
  unavailable guarantees rather than promising fail-closed behavior beyond Guard's
  control. Evaluate applicable Python incomplete fallbacks and continue past
  unknowns to a later match, respecting priority and direction. Keep same-revision
  identical retries idempotent and reject older or conflicting snapshots.
- Account for verdict errors, overflow, exhausted rate keys, spawn pressure,
  stale diagnostics, capture counter faults, and reconfiguration gaps. Verify
  queue API ownership before attempting bounded retry; no duplicate verdicts.
  Keep lifecycle locks off waits. Preserve IP payload boundaries, TCP sequence
  gaps and flow generations, and distinguish out-of-scope traffic from loss.
- Spool quarantine must preserve logical cursor and byte accounting, including
  active segment rotation, commit rollback and restart. Expose writer failure
  rather than blaming overload. Exercise corrupt records, partial writes, failed
  state persistence, and prior ACKs with bounded deterministic tests.

### 2. Core, mirroring and frontend reliability

- Address report 11–12, applicable medium/low findings, and recommendations
  10, 13–21, 30–38, 41 within the defensive scope. Fix missing selections,
  repeat auth vs. reconnect, pending requests/timeouts, page preservation,
  numeric round trips and NOT/direction semantics. Preserve existing actions
  and disclose uneditable expressions rather than silently changing them.
- Correct millisecond timestamps, terminal-event ownership, quota accounting,
  loss saturation, time filtering and diagnostic provenance. Audit rejected
  searches without logging query contents. Separate auth throttling from
  credentials, bound keys and work, apply equivalent password verification cost,
  enforce mutation origin policy and prevent framing the console.
- Keep mirror sink I/O outside packet-path locks. Charge queued and in-flight
  bytes, schedule fairly, validate revisions before side effects, reject unsafe
  directories, account failed writes and permit bounded recovery. Validate
  damaged archive records without unbounded allocation.
- For Farm/Flags (including report 10 and recommendations 7–9, 17–18), limit
  changes to defensive resource limits, audit, privacy, configuration health,
  accurate error/status reporting and safe cleanup. Track out-of-scope execution,
  collection or submission improvements explicitly. Never mark them fixed.
- Retire findings on removed components (including recommendations 39–40,
  42 and removed targets of 34/43); test still-live equivalents. Preserve the
  report's six refutations and mark unreachable cases with supporting invariants.

### 3. Traffic tools

- **Packet size:** use original transport payload bytes per packet/datagram,
  not captured prefix length, total flow bytes or HTTP entity size. Source from
  trustworthy lengths; missing is unknown. Expose numeric comparisons in Filters
  and inclusive min/max in Traffic, where a flow qualifies if an observed packet
  satisfies both bounds. Include zero; preserve direction and TCP/UDP semantics.
- **Decoder:** keep the existing Services dropdown, verify real decoding for
  Raw, UTF-8 and HTTP/1.x. Add bounded delimiter, fixed-size and length-prefix
  profiles per SPEC §5, including validated parameters and transport constraints.
  Do not advertise missing runtime support. Preserve raw bytes, reset parser
  state on gaps, distinguish view-only rendering from enforcement.
- **Search:** `Text | Regex | Hex bytes`. Preserve default case-insensitive
  literal search and existing callers. Use bounded Rust regex compilation and
  strict hex pairs with optional spaces. Match bytes on available original
  payloads only, never on a hex dump or lossy UTF-8 conversion. Preserve scan,
  concurrency, continuation and audit budgets. Allow contiguous same-direction
  TCP matches across retained chunks; never join across gaps or UDP datagrams.
  Return explicit partial/unavailable counts and reject invalid patterns.
- **Links:** authenticated `#/traffic/:id` and `#/filters/:id` using the existing
  hash router. Copy link, direct open after sign-in, back/forward, reload and
  missing/expired states must work outside the current list page. Resolve stable
  identities with source/epoch checks. Never put secrets, source or payloads in URLs.

### 4. Promoted history and integration

**Operator amendment (traced).** A trace at the working tree showed Guard's kernel
capture keeps the first 512 bytes of each packet (`MAX_CAPTURE_BYTES`), sends
exactly those to Core, and Core already stores them in SQLite. No larger copy
exists anywhere. A Guard disk archive and a pre-detection RAM pool are
therefore **dropped**; nothing is saved on the Guard side.

- **Trigger (operator choice: flag regex from configuration).** Core marks a
  stream when bytes in its stored messages match the configured defensive flag
  pattern. Display and retention only: it never auto-submits and creates no
  submission record. A highlight match still does not by itself create a finding;
  the mark is the protection signal.
- **Protection (operator choice: keep what Guard observes).** A marked stream is
  protected from per-service quota eviction while it fits the budget, in two
  parts: the first 512 KiB and the most recent 512 KiB in arrival order (kept
  once, no overlap). The middle is released to the budget first. No kernel
  change and no Guard change; per-packet bytes beyond 512 are still never
  observed, so bulk transfers keep gaps and the viewer labels them.
- **Viewer.** Stream text and flag highlighting are computed over the whole
  retained 1 MiB (the current 256 KiB text cap and 64 KiB highlight scan become
  server-side or raised accordingly); the retained and observed totals are
  shown. The cap is a maximum, not a promise of full capture: it covers only
  bytes that were observed. No change to enforcement buffering.

## Integration and verification

Use the existing Rust/Vue boundaries and GLM-5.3-Flash workers with disjoint
ownership. One integrator owns shared migrations, Guard ABI/protobuf and generated
OpenAPI/TypeScript. Preserve existing interfaces with additive, optional fields
and tested defaults. Decisions on helper names and test layout belong to workers.
Each batch needs a failing regression, focused checks and integration verification.
Run fmt/check/clippy/workspace tests, frontend typecheck/tests/build, architecture
and contract checks. Runtime, privileged checks and pair smoke are team1-only in
temporary isolated fixtures under operator authorization; never modify production
containers. Record actual evidence or **NOT RUN** against each manual check.
Do not treat unverified lease or kernel behavior as established.
