# r13 live-ingest batching — independent design review

Date: 2026-12-03. Design only. No code, build, Hydra, fixture, SSH, network or
cgroup write. Sources verified at the frozen r12 baseline (`4328b715…` /
`apps/**` working tree); the r12 artifact `d6b67242…` is untouched.

**Verdict: APPROVE the mechanism and the test-first plan, with 5 required scope/
semantic corrections.** The hypothesis is falsifiable and correctly targeted: r12's
independent phase review shows live at **87.9 %** of writer time during the actual
load window. Nothing here asks for another diagnostic run or a budget/queue/SLO
change.

## 1. Source facts — verified, and one earlier claim corrected

| Claim in the design | Verified |
|---|---|
| `capture.rs:607-621` ingests **one event per call** | **yes**, verbatim |
| `ingest` does per-event `prepare`, then **one** `db.run` | **yes** (`repository.rs:261-272`) |
| `db.run` = 32-slot `try_acquire_owned` (non-blocking), `spawn_blocking`, conn mutex | **yes** (`db/mod.rs:81-95`) |
| one FULL-sync transaction per `ingest` | **yes** (`tx.commit()` `:321`; `synchronous=FULL` `db/mod.rs:31-36`) |
| `ingest` caps a batch at 256 events | **yes** (`:256`) |
| normal telemetry passes a batch | **yes** (`proxy_client/mod.rs:273`) |
| **critical lane "ingests a single event"** | **WRONG — it passes a batch** (`critical.rs:80` → `losses.events`, 0..N loss payloads) |
| `capture.rs:613` is the only per-event caller | **yes** — production callers are `mod.rs:273` (batch), `critical.rs:80` (batch), `capture.rs:613` (single) |

So the batch primitive already exists and is **already production-exercised with
N > 1** on two lanes. This change does not invent a batch path; it routes one lane
through the existing one. That materially lowers the risk, and the design should
say so explicitly instead of implying a new primitive.

**Core has no `sync_data`/`save_state`** — correct; those are Proxy spool calls.
Core's per-live-event cost is projection + semaphore + `spawn_blocking` + mutex +
one FULL transaction.

## 2. S1 (required) — the scope list contradicts §6; the probe **must** change

§9 says "exactly four files" and lists `consumer_probe.rs` as untouched, but §6
requires renaming `live[ms]` → `live_batch[ms]` **and** adding a `live_batches`
counter. That cannot be done without editing the probe:

* `histograms()` derives each histogram name from `phase.as_str()`
  (`consumer_probe.rs:354-363`) and `Phase::Live` → `"live"` (`:149`), the *same*
  string used for the phase total `live=us:` (`:317-330`). Renaming `as_str`
  would rename the total too;
* `live_batches` is a new field in `Counters` (`:196-210`).

**Minimal resolution:** add a per-phase histogram-name hook (e.g.
`fn hist_name(self)` returning `"live_batch"` for `Live`, `as_str()` otherwise),
keep `live` for the total, add `live_batches` to `Counters` and to the flush line.
That is `consumer_probe.rs` in scope (5 files, not 4).

**Consequence the manager must accept:** the operator's parser is frozen on the
exact names. `parse_consumer_probe.py` sets `HIST_NAMES = PHASES + ("cycle",
"commit_events", "commit_rows")` and `COUNTERS = (…)`, and any **unknown histogram
or counter** yields `unknown_fields` → `status = SCHEMA_PENDING`
(`:155-158`, `:194-200`, `:465`), which is **fatal** in `overall_verdict`. So an
r13 run without a parser update parses as `SCHEMA_PENDING`, not as data. The
parser (`parse_consumer_probe.py`) must be updated in the same change and the
operator closure re-frozen — a data-only re-pin, no rebuild.

**Cheaper alternative if that re-pin is unwanted now:** keep the histogram named
`live`, do **not** add `live_batches`, and publish per-flush duration only through
the existing total. That is *worse* — a batch duration under a per-event name is
exactly the false-improvement trap §6 warns about — so I recommend the rename plus
the parser update, done once.

## 3. S2 (required) — the T1 counter must count **committed** transactions

§7 says the counter is "incremented in `run()`". Counting on entry would also count
the `try_acquire_owned` failure that returns `database busy` **without** a
transaction, so T4 (forced saturation) would show a phantom commit and the metric
would be wrong in exactly the failure case it is meant to police.

**Minimal resolution:** increment **after** the operation closure returns `Ok`
(inside `spawn_blocking`, after `operation(&mut guard)`), so a rolled-back or
refused `run` is never counted. Document that the counter counts successful `run`
invocations, and that in the T1 window the only successful `run`s are `ingest`
transactions. Keep it `#[cfg(test)]`, per-`Database` instance (no global), so
parallel tests cannot interfere — the design already says this; make it explicit
that the increment site is `Ok`, not entry.

## 4. S3 (required) — retention runs once per batch, not once per event

`ingest` calls `enforce_bounded(&tx, SERVICE_BYTES + MAX_BATCH_BYTES, "")` **once
per call** (`repository.rs:296`; `MAX_BATCH_BYTES = 256 KiB`, `:143`). Today N
per-event calls run up to N maintenance passes; batched, one. Also, a batch of N
live rows can exceed the 256 KiB slack (rows are capped at 65 536 B), so the
budget may be exceeded by more between passes than the constant assumes.

This is a real behavioural difference, not just the `quota_exhausted` reporting
change §5 mentions. It is defensible — the durable capture path already ingests
≤256-event batches with a single pass at `repository.rs:1752` — but it must be
stated as an accepted equivalence, and the live batch should be capped by **bytes**
as well as events (e.g. the same 256 KiB slack) so the maintenance assumption
holds. Live stays best-effort and never ACKs, so the risk is bounded; say it.

## 5. S4 (required) — T1's expectation is mis-stated

`ceil(N / cap)` with `cap = 256` and a delivered batch of at most 128 events
(`max_batch_events = 128`, `capture.rs:95`) always equals **1 per `apply`**, not a
general ceiling. And a live run split by a durable event produces **two** flushes
(T5's `[live A, live B, durable C, live D]` → 2). Restate the acceptance as
"one commit per contiguous live run within a delivered batch, plus one per
durable chunk", and make T1 assert that number for its specific shape (RED today:
N; GREEN: 1). Otherwise the test passes for the wrong reason.

Also state explicitly that `Database::run` is generic, so any other successful
`run` inside the measured window (e.g. `commit_durable` in T5) counts — the tests
must snapshot around a window that contains only the calls they intend.

## 6. S5 (required) — a saturated DB now drops the **whole** live batch

Today a `database busy` refusal loses one event; batched it loses N. Live is
best-effort and never ACKed, so this is acceptable, but it must be documented and
asserted (T4 already asserts zero rows, `live_events += N`, `live_ingested`
unchanged — keep that and add a sentence to the design's §5 error policy).

## 7. Confirmed sound

* **Batch primitive semantics equal single-event semantics.** `ingest` iterates
  `prepared` in order, projects per event, writes per event, hydrates lifecycle
  notifications inside the transaction, commits once and publishes **after**
  commit in input order. Poison is filtered per event (`rejected = n`, `Ok`
  returned) — so a batch never discards healthy neighbours, and no per-event
  fallback is needed unless that ever changes (the design's hard constraint is
  correct to keep).
* **Rollback.** One `db.run` = one `Transaction`; an error drops it, SQLite rolls
  back, nothing is written. No new rollback path.
* **Cursor safety.** Live events carry `capture_sequence == 0` and are prepared
  with `None`, so they never advance `next_expected`, never ACK, and cannot
  resurrect rows.
* **Fairness.** The writer still coalesces at most `MAX_COALESCE_BATCHES`; the
  live flush is bounded by 256 events (an already-supported `ingest` bound) and
  flushes before durable work, so it cannot extend capture starvation beyond an
  existing normal-telemetry batch.
* **Ordering.** Flush-before-durable preserves "live before the durable event
  that followed it"; two flushes keep arrival order; notifications stay once per
  committed event, after commit.
* **Probe truthfulness.** `note_live` stays per event, so `live_events` /
  `live_ingested` remain event counts and `live total ÷ live_events` stays a
  truthful mean; the nine phases, `residual_us` and `accounting_violations`
  invariants are untouched.
* **Scope of the change.** Four files plus the probe (S1); no Proxy, no
  contracts, no migrations, no harness, no SLO fixture, no `synchronous`/WAL/ACK
  change. Reverting restores r12 exactly.

## 8. Decision

**APPROVE for implementation** once S1–S5 are folded into the plan:

1. **S1** add `consumer_probe.rs` (histogram name hook + `live_batches`) and the
   operator parser `parse_consumer_probe.py` to scope; accept the data-only
   closure re-pin.
2. **S2** count commits on success, not on entry.
3. **S3** document the single-retention-pass change and byte-bound the live batch.
4. **S4** restate T1's expectation per contiguous live run; snapshot windows that
   contain only the intended calls.
5. **S5** document the "one refusal loses the batch" policy.

Then implement test-first exactly as ordered (RED → wire → T4 → full lib suite →
clippy/fmt → rename + docs in one change), and only then the single r13 w1 under
the unchanged recipe. **No throughput or SLO claim is made here, and none should
be made before that run.** Gate 3 remains **FAILED at r12's 39.058 s**; r11's
36.488 s is historical.
