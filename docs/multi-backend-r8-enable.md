# r8 — how to enable the probe trace (measurement only)

**This is not a fix.** Gate 3 remains **NOT PASSED**. r8 exists to say *where* the
52.971 s went. No latency improvement is claimed.

## 1. What r8 measures

Two independent traces, both **off by default**, both bounded, both secret-free:

| Side | Stages | Key |
| --- | --- | --- |
| Proxy | `enqueue_attempt`, `enqueued`, `dequeue_start`, `seal_begin`, `seal_end`, `checkpoint_begin`, `checkpoint_end`, `parse_end`, `publish` | `MessageKey(flow, direction, ordinal)` × pass (`milestone` / `final`) |
| Core | `core_commit_begin`, `core_commit_end`, `core_index_ready` | `MessageKey(flow, direction, ordinal)`, reduced per key to the highest `(revision, terminal)` |

Plus the harness's `probe_attempts_detail`: per attempt, `flow_id`, `row_message_id`,
`row_revision`, `row_generation`, `row_capture_sequence`, `t_sent`, `metadata_seconds`,
`publish_seconds`.

## 2. Enable it

Both processes read the **same** variable, once, at first use:

```bash
export HYDRA_CAPTURE_PROBE_PATH=/p/zzprobe
```

That value is exact and is printed by the harness as `probe_path_prefix`. It is probe-only:
the fixture generates the probe tag as `zzprobe` + 16 hex chars, and every other path uses
a hex-only tag, so `/p/zzprobe` cannot match matrix or load traffic.

Scoped log filtering, so the trace lines are visible without turning on debug everywhere:

```bash
export RUST_LOG=info,hydra_proxy::inspection::capture::workers=info,hydra_core::app=info
```

Start both processes **with the variable exported** — it is read at construction, not per
request:

```bash
export HYDRA_CAPTURE_PROBE_PATH=/p/zzprobe
export RUST_LOG=info,hydra_proxy::inspection::capture::workers=info,hydra_core::app=info
./hydra-proxy --config "$RUN/proxy.json"      # keep stderr
./hydra-core  --socket ... serve ...          # keep stderr
```

## 3. Run the gate unchanged

```bash
python3 tests/e2e/visible_traffic.py --no-concurrency-sweep --concurrency 1 --duration 60
```

No assertion, budget or threshold changed: `PROBE_LATENCY_LIMIT_SECONDS` 15,
`PROBE_LATENCY_CEILING_SECONDS` 60, `PROBE_WAIT_BUDGET_SECONDS` 90.

## 4. Read the result

**Harness report** — `probe_attempts_detail` splits the two quantities that were conflated
in r6:

- `metadata_seconds` — send → flow found (attempt 1 timed out at 8 s in r6)
- `publish_seconds` — send → terminal row found

**Two trace lines**, one per process, emitted **once at shutdown**:

```
capture probe trace (overflowed=0): flow=<uuid> dir=1 ord=1 pass=final: enqueue_attempt@1234+1024[7],enqueued@1240+1024[412],dequeue_start@…,seal_begin@…,seal_end@…,checkpoint_begin@…,checkpoint_end@…,parse_end@…,publish@… | flow=<uuid> dir=2 ord=1 pass=final: …
core ingest probe trace (overflowed=0): flow=<uuid> dir=1 ord=1: core_commit_begin@…+gen1024rev1t0[n1],core_commit_end@…,core_index_ready@… | flow=<uuid> dir=2 ord=1: …
```

Field meanings: `@offset_us` is microseconds since that process's start; `+<generation>`
is the parsed prefix length; `[aux]` is finals-queued-at-enqueue or worker-ordinal-at-dequeue
(Proxy); `rev` and `t` are the producer revision and terminal flag (Core).

## 5. How to read the timeline

| Pattern | Interpretation |
| --- | --- |
| large `dequeue_start − enqueued` | queue position: the probe waited behind other finals |
| large `seal_end − seal_begin` | store durability fence on the worker thread |
| large `checkpoint_end − checkpoint_begin` | the second fence round-trip |
| large `core_commit_end − core_commit_begin` | Core transaction cost for that batch |
| harness `metadata_seconds` large but `publish_seconds` small | metadata lookup, not publication |
| harness `publish_seconds` large with small Proxy deltas | spool→Core or Core→HTTP visibility |

## 6. Limits — stated, not glossed

- **Proxy coverage ends at spool admission.** The writer's durable sequence assignment and
  its fsync are **not** traced, and neither is the spool→Core hop. A report must not claim
  end-to-end publish coverage.
- **Core `core_commit_begin` is the batch start**, captured before the transaction and
  attached post-hoc to the rows that actually published. It is a real timestamp for that
  batch, not a per-row arrival clock.
- **A response committed before its request is projected** cannot be identified: a response
  row carries no `http.path`. It is not traced and **not claimed**.
- **Cross-process absolute alignment** relies on the wall clock not stepping. Each process
  records offsets from its own start; the per-process decomposition needs no mapping.
- **Flush happens on graceful shutdown only.** SIGTERM reaches both processes (Proxy via its
  Drop after joining workers, Core after the serve loop). **SIGKILL loses the trace.**

## 7. Bounds

| Bound | Value |
| --- | --- |
| Pinned flows | 8 per process |
| Messages per flow | 4 (request + response + two ordinals) |
| Passes per message (Proxy) | 2 (milestone, final) |
| Group set (Core) | ≤ the 256-event batch cap |
| Ring | fixed slot array, one entry per stage — cannot grow |
| Overflow | counted in the flush line, never evicts a traced message |

Disabled cost: one cached-flag branch. No allocation, no env read, no log.
