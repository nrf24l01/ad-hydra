# ADR-C — Visible traffic capture rework

Status: **Accepted** (engineering sign-off for implementation; operator rollout still gated).
Date: 2026-11-28 (approved) / 2026-11-29 (recorded).
Scope: Proxy capture of raw HTTP message prefixes, bounded reparse, bounded body fetch, durable
event spool, Core projection. Source of truth: `SPEC.md`; design:
[`docs/superpowers/specs/2026-11-28-heavy-load-streaming-capture-design.md`](../superpowers/specs/2026-11-28-heavy-load-streaming-capture-design.md);
plan: [`docs/superpowers/plans/2026-11-28-visible-traffic-capture.md`](../superpowers/plans/2026-11-28-visible-traffic-capture.md).
Operator guide: [`docs/visible-traffic.md`](../visible-traffic.md).

These decisions are recorded here, not in `SPEC.md`. `SPEC.md` changes only on explicit user
amendment. The `DECISIONS.md` index entry is **039**.

## Context

The previous capture path was a bounded decoded-text/history tail. It could not show a raw message
whose parser failed, had no entire-message reparse, and could not answer "what bytes were actually
on the wire" for large or malformed messages. The user requirement is *visible traffic*: raw bytes
first, parsed fields supplemental. The rework must not weaken the data path, add a process, or
change enforcement.

## Decisions

### ADR-C1 — Hybrid live broadcast plus bounded durable capture spool

Parsed capture events travel on the existing telemetry stream (best effort) and, when the durable
spool is active, through a bounded on-disk spool with writer-assigned sequence numbers and Core
ACK. Live-only events carry `capture_sequence = 0` and can never advance ACK. The spool is not
lossless: loss before admission, before fsync, and beyond quota is counted, never hidden.
Consequence: an operator sees explicit loss/degraded states instead of a silent gap.

### ADR-C2 — Incremental boundary framing plus scheduled full-message reparse

Layer 1 (on the relay task) only finds message boundaries. Layer 2 re-parses **from byte 0** over
bounded 64 KiB read windows, at geometric milestones (`B0 = 4 KiB`, then 8, 16, 32, … doubling)
and mandatorily at EOF. The 250 ms gate coalesces an already-eligible pass; it never creates one.
Total reparse work is `< 3n` for a message of `n` bytes. Consequence: no timer-driven parse, and no
O(n²) fixed-block schedule by default.

### ADR-C3 — Stable capture message IDs, generations, and monotonic revisions

A message has one stable `message_id`; each append publishes a new immutable generation equal to
the new prefix length. Revisions increase monotonically; a late result for an older generation is
discarded before publication. Consequence: the UI can update one row instead of inventing new
messages, and a stale worker cannot overwrite newer truth.

### ADR-C4 — Bounded capture spool with writer-assigned sequence, durable ACK, and explicit gaps

Sequence numbers are assigned only by the single spool writer at append, so a crash before append
leaves no phantom sequence. Core ACKs a watermark only after the SQLite transaction that covers it
commits, with `PRAGMA synchronous=FULL` verified at startup. A sequence gap therefore means
recovery/truncation, not routine queue overflow. Consequence: ACK is meaningful, and gaps are
trustworthy.

### ADR-C5 — Core receive/writer decoupling, per-event isolation, synthetic flows, bounded floors

Core reads capture batches on a bounded byte-accounted queue and writes on a separate writer; a
poison event is counted and skipped without wedging the stream. Retention floors, tombstones and
watermarks are epoch/ACK-scoped and bounded. Consequence: one bad event cannot stop capture for
every service, and retention cannot resurrect evicted rows.

### ADR-C6 — Additive, capability-gated contracts; Core-first upgrade

All protobuf/OpenAPI/WS changes are additive: new optional fields and new RPCs only, no renumbered
or removed fields. Capture delivery is gated by `capture_protocol_version`; an older Core is never
sent capture events. Capture rollout upgrades **Core first, then Proxy** (the general
Proxy-first rule in `docs/HANDOFF.md` applies to other additive wire features, not to capture).
Consequence: mixed versions degrade to "no capture", never to a protocol error.

### ADR-C7 — Capture is observational; enforcement unchanged (PD-1 optional future)

Capture never blocks, delays or rewrites forwarding. All capture limits produce an explicit
`incomplete`/`opaque` state and the relay continues byte-for-byte. Large or streamed body
*prevention* (PD-1) is **not** implemented by this rework: showing up to 8 MiB of captured bytes is
not the same capability as blocking a large body before forwarding.
Consequence: existing enforcement behaviour, and its documented HTTP-only limits, are unchanged.

### ADR-C8 — Bounded capture store (RAM threshold + disk backing) separate from the event spool

The store holds entire raw message prefixes: RAM arena below a 256 KiB per-message threshold,
disk-backed above it, global quota 256 MiB, retention 1 h after final or quota eviction. The spool
holds small parsed events with its own 64 MiB budget. They are different lifetimes, formats and
consumers; neither replaces the other and no second full-body copy is kept.
Consequence: bounded memory and disk with explicit eviction, and no unbounded raw archive.

### ADR-C9 — Entire-message reparse is native-first; WASM ABI v1 is explicitly limited

The native HTTP parser re-parses the full prefix from byte 0. WASM ABI v1 is limited to 64 KiB
input/output/state, so a plugin decoder cannot claim entire-message reparse above that; its raw
bytes remain visible and the parsed fields are marked incomplete. Consequence: "entire message"
is claimed only where the parser actually read `0..prefix_len`.

## Adopted bounds (engineering calls)

These are the accepted values; they are not performance promises.

| Bound | Value |
| --- | --- |
| Per-message capture cap | 8,388,608 bytes (8 MiB, user-approved) |
| RAM placement threshold | 256 KiB per message |
| RAM arena | 64 MiB, byte permits, RAII release |
| Capture store quota | 256 MiB (validated 32 MiB–2 GiB) |
| Capture store retention | 1 h after final, or quota eviction |
| Append queue | 256 chunks / 8 MiB, fair per-flow share |
| Reparse workers | 2 (1–4), separate from relay and spool writer |
| Reparse job queue | 64 jobs / 8 MiB metadata |
| Milestone schedule | `B0 = 4 KiB`, geometric doubling, final at EOF |
| Coalescing gate | 250 ms (merges eligible passes; never creates one) |
| Reparse read window | 64 KiB |
| Body fetch chunk | ≤ 256 KiB per request |
| Durable event spool quota | 64 MiB (validated 8–512 MiB) |
| Spool fsync boundary | 100 ms / 256 KiB |
| Spool segment | 8 MiB |

## Contract deviations recorded here

1. `CaptureMessage.opaque_offset` is `optional uint64 = 22`. Presence is meaningful: a parser
   failure at byte **0** is a real observation and must not be confused with an absent offset.
   Consumers must test presence, never treat `0` as "unknown".
2. `CaptureMessage.durable_prefix = 33` and `parsed_through = 34` are `optional`. Absent means
   **unknown** (an older sender), not "zero durable bytes" and not "no successful pass". Both are
   bounded by `prefix_len` when present.
3. `CaptureState` keeps `CAPTURE_STATE_UNSPECIFIED = 0`; `opaque` is `6`, not `0`. No existing
   enum value was renumbered.
4. New RPCs `AckCapture` (control) and `GetCaptureBody` (diagnostics) are additive. The body
   request accepts no path and no store id, and never returns a whole 8 MiB body.

## Consequences and limits

- Enforcement is unchanged; PD-1 (large/streamed body prevention) remains open.
- Capture is **opt-in**. The compiled default is `capture.enabled=false`, so a legacy config, an
  unprivileged development run, or any config without a `capture` block does not capture. A **new**
  install turns capture on only through the installer's explicit `capture` block
  (`enabled: true`, `path: /var/lib/hydra-proxy/capture-store`); an upgrade preserves the existing
  `proxy.json` and therefore stays off until an operator adds that block. Neither path enables
  capture implicitly, and no default install shows captured traffic without that block.
- No RSS, CPU or load guarantee is claimed. Measurements belong in `docs/PERFORMANCE.md` only after
  they are actually run.
- The 8 MiB cap, the 256 MiB store quota and the 1 h TTL are hard limits: beyond them data is gone
  and is reported as `incomplete`/`evicted`/`expired`, never as a complete capture.
