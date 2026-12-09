# r7 team1 — HELD, not executed (instrument unusable for probe attribution)

**Status:** **HOLD. Nothing was run on team1.** The r7 artifact was staged locally and
verified by hash, then halted after the independent review found the tracer cannot identify
the probe. No lab directory, staging dir, fixture, cgroup scope or listener was created on
the host.

**Date:** 2026-12-02 · **Artifact:** `/tmp/opencode/hydra-m1-artifacts-r7/`

---

## 1. What I confirmed myself (read-only, local source inspection)

I extracted `hydra-m1-gate3-source-r7.tar`
(`1a6c988ca0c36af896bdd1b5df73bf53e65f0b0c7271d43ed2716c8ccb243255`) locally and checked
each blocker against the actual code, rather than taking the review on trust. **No Hydra
process was started.**

### BLOCKER 1 — the prefix cannot name the probe. CONFIRMED.

| Claim | Source | Verified |
|---|---|---|
| `message_id` is `flow_id:direction:ordinal` | `crates/hydra-domain/src/capture.rs:270-276` (`format!("{}:{}:{}", self.flow_id, dir.code(), self.ordinal)`) | yes |
| `flow_id` is a fresh random UUID per connection | `apps/hydra-proxy/src/telemetry/mod.rs:704` (`let id = uuid::Uuid::new_v4().to_string();` in `open`) | yes |
| Tracer matches `message_id.starts_with(&prefix)` | Proxy `probe_trace.rs:189`, Core `probe_trace.rs:113` | yes |
| The doc's enable value is the harness tag | `multi-backend-r7-instrumentation.md:111` — `export HYDRA_CAPTURE_PROBE_PREFIX=<the probe tag prefix>` | yes |

The harness tag lives in the URL path (`/p/{tag}/fixed`), never in the flow id, and the
harness only learns `flow_id` **after** `target.flow()` returns. So the documented value
matches **nothing**, and any short hex prefix that does match also matches unrelated traffic.

### BLOCKER 2 — 128-entry ring vs a 4 000-final backlog. CONFIRMED.

- `TRACE_CAPACITY: usize = 128` (`probe_trace.rs:26`)
- `Stage::COUNT = 9` (`probe_trace.rs:55`), nine stages per message ⇒ **~14 messages** retained
- `struct Entry` fields are exactly: `stage, offset_us, generation, worker, aux` (`probe_trace.rs:100-111`) — **no message id, no flow id**

So retained entries cannot be mapped back to the harness's `flow_id` / `row_message_id`.
The artifact's own doc says the same thing at line 32: "An entry is a stage tag plus
integers — no message ids".

### BLOCKER 3 — Core trace rebuilt per commit. CONFIRMED.

| Claim | Source | Verified |
|---|---|---|
| `IngestTrace::from_env()` inside `commit_durable` | `repository.rs:1568` | yes — single call site |
| Clock resets per batch | `probe_trace.rs:77, :92` (`started: Instant::now()`) | yes |
| `summary()` fires per commit | `repository.rs:1689-1691`, inside the commit path | yes — unbounded lines, and log I/O inside the measured path |
| `probe_id` is the first non-empty flow id in the batch | `repository.rs:1570-1577` (`events.iter().find(...)`) | yes — not the matching event |
| Proxy and Core filter on different identifiers | Proxy: `message_id:dir:ordinal`; Core: `flow_id` | yes |

---

## 2. What r7 does get right (verified, keep)

These matter because the owner should preserve them while fixing the keying:

- **Genuinely measurement-only.** `queued_finals()` is a pure read
  (`queue.rs:243-245`: `self.jobs.iter().filter(|j| j.is_final()).count()`). `gate_ms` is
  still **250** (`workers/mod.rs:102`); no admission, fence or budget value changed.
- **Off by default.** Tracing is inert unless the env var is set.
- **Proxy flush path is real on graceful stop.** `impl Drop for CaptureWorkers`
  (`workers/mod.rs:685+`) stops, closes the queue, notifies and joins, so the summary does
  run on SIGTERM. It is lost on SIGKILL (`timeout --kill-after`) and on `process::exit`.
- **Proxy stage placement is honest**: `enqueue_attempt` → `enqueued` (with finals queued)
  → `dequeue_start` (finals ahead, worker ordinal) → `seal_begin/end` →
  `checkpoint_begin/end` → `parse_end` → `publish`.
- **The harness side is sound and needs no tracer.** `probe_attempts_detail` records, on one
  **monotonic process clock** (`time.monotonic()`, so no cross-clock problem):
  `tag`, `client_port`, `t_sent`, `flow_id`, `t_flow_found`, `metadata_seconds`,
  `t_row_found`, `row_message_id`, `row_revision`, `row_generation`,
  `row_capture_sequence`, `publish_seconds`, `error`
  (`tests/e2e/visible_traffic.py:587-650`).

---

## 3. Why the run was not attempted

The stated purpose was **one real w1 gate workload with per-stage probe attribution**.
That cannot be delivered: with the prefix set broadly the probe's own ~9 entries are
overwritten by other traffic long before shutdown, and with the prefix narrow nothing is
recorded. Running would spend a full gate cycle and produce a timeline that **cannot be
attributed to the probe**.

Per instruction, I did not "waste the run". No substitute prefix was invented, and no
all-traffic sampling was used — neither is valid.

---

## 4. What r6 already established (unchanged, still the best evidence)

From the r6 one-level gate, still valid:

- **attempt 1**: `Core did not index the visible-http flow for client port 34434` ⇒ flow
  indexing **> 8 s**.
- **attempt 2**: publish latency **52.971 s**, measured, byte-exact, 0 errors.
- Segment average: 331 ev/s admitted / 323 ev/s ACKed, end backlog 459 — an average only.
- `reparse_lag 811` = cumulative refused non-final reparse jobs; `worker_queue_depth 0` at
  both ends. Neither is a causal proof.

The internal publish breakdown (queue wait vs fence wait vs Core commit vs index vs query)
remains **unmeasured**.

---

## 5. What the next artifact needs (owner)

1. Filter on the **harness tag**, or on a `flow_id` learned at attempt 1 and pinned for
   attempt 2 — not on a random UUID the operator cannot know in advance.
2. Store a **probe key** in `Entry` so retained records are attributable, and size the ring
   (or ring-per-stage) so one probe's stages survive ~4 000 finals.
3. Move Core's `IngestTrace` to a process-wide `OnceLock`, summarise **once at shutdown**,
   and take ids from the **matching** event, not the first in the batch.
4. Use one identifier on both sides of the pipe.

---

## 6. State

| Check | Result |
|---|---|
| team1 lab / staging / cgroup scope created | **none** |
| team1 commands executed | **none** |
| Local artifact hashes verified | yes (core `d1a6b2fc…`, proxy `8654b184…`) |
| Production binaries / listeners / NAT | untouched (no contact this pass) |
| Bridge | never opened |
| r3/r4/r5/r6 labs | retained unmodified |

Local source extraction used for verification was removed after inspection (reproducible
from the tar hash above).

---

## 7. Not claimed

- r7 is **not** PASS, **not** FAIL — it is **NOT RUN**.
- No per-probe stage attribution exists. The publish 52.971 s breakdown is unknown.
- Gate 3 remains **NOT PASSED**; full 128 is not attempted.
- No source, product, build, commit or push change.

---

## 8. Decision recorded: no traces-off w1 run either

A traces-off w1 run was considered and **declined**. The manager's reasoning, recorded
because it closes the question:

- The r6 attempt IDs (`flow_id`, client port) are **stale**. A fresh run mints new random
  UUIDs, so re-running would not bind the old IDs to anything.
- r8 must prove **deterministic pre-completion identity** with pure tests regardless, so a
  150 s run buys no advance on the fix.

So the r6 harness-side split stands as the best available evidence, and the r7
`probe_attempts_detail` improvement is **retained and bundled for r8** rather than spent
now.

---

## 9. Ready state (verified)

| Check | State |
|---|---|
| Bridge process | **none** |
| Bridge port file | **absent** (only `bridge.js`, `hostkey-check.js` in the dir) |
| Listeners on any prior bridge port | **none** |
| Local test processes (`hydra-visible-traffic`, diagnostics) | **none** |
| Stale local staging (`/tmp/m1x4`, `/tmp/m1x6`) | **removed** (reproducible from the artifact dirs) |
| r7 source extraction | removed after inspection |
| Artifact dirs r3–r7 | **intact**, unmodified |
| Production binaries / listeners / NAT | untouched — no contact this pass |

**Ready for the r8 handoff.** Next expected sequence: source owner implements deterministic
cross-process probe identity plus persistent per-process clock, one flush at shutdown, and
per-probe ring retention; that lands as **pure tests first**, then review, then the release
build. Nothing is staged or pending on the team1 side.
