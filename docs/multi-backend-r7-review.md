# r7 — measurement-only instrumentation review

**Verdict: artifact is valid and genuinely measurement-only, but the tracer CANNOT target the probe as
documented. `HYDRA_CAPTURE_PROBE_PREFIX` filters on a randomly generated UUID, so no operator-supplied
prefix can isolate one probe.** Two further defects make the Core side non-comparable. Do not run the r7
gate expecting a per-probe timeline.

Static only; no build/runtime/SSH/edits.

## BLOCKER 1 — the prefix cannot name the probe

`message_id` is `flow_id:direction:ordinal` (`crates/hydra-domain/src/capture.rs:272-277`), and **`flow_id`
is `uuid::Uuid::new_v4()`** (`apps/hydra-proxy/src/telemetry/mod.rs:704`). The tracer does
`message_id.starts_with(&ring.prefix)` (`probe_trace.rs:189`, Core `:113`), so the prefix must be a *flow UUID prefix*.

The harness's tag (`/p/{tag}/fixed`) lives in the URL path, **not** in the flow id, and the harness only
learns `flow_id` **after** `target.flow()` returns — a new UUID per attempt. So:

- the documented `export HYDRA_CAPTURE_PROBE_PREFIX=<the probe tag prefix>` (`multi-backend-r7-instrumentation.md`
  §8) **matches nothing**;
- any short hex prefix that *does* match also matches ~1/16 of unrelated traffic.

## BLOCKER 2 — a 128-entry global ring vs a 4 000-final backlog

`TRACE_CAPACITY = 128` shared by all stages, both sides. Nine Proxy stages per message ⇒ **~14 messages**
retained. With a broad prefix the probe's own entries are overwritten long before shutdown; with a narrow
prefix nothing is recorded. There is no per-run filter reset, no keying by probe, and `Entry` carries **no
message id** — only `generation`/`worker`/`aux` — so retained entries cannot be mapped back to the
harness's `flow_id`/`row_message_id`. `generation` values collide across messages by construction.

## BLOCKER 3 — Core trace is rebuilt per commit, so offsets are not a timeline

`let probe = super::ingest::probe_trace::IngestTrace::from_env();` is created **inside `commit_durable`**
(`modules/traffic/repository.rs:1568`). Consequences:

1. `started: Instant::now()` resets on **every** batch, so `offset_us` is per-batch, not a run timeline;
   cross-batch and cross-process comparison is meaningless.
2. `summary()` fires **once per commit** (`:1689-1691`) — with ~4 000 commits the log line count is unbounded,
   contradicting "bounded … summarised once at shutdown". It also adds log I/O inside the very path being
   measured.
3. `from_env()` allocates a `String` per commit even when disabled — the "no allocation on the normal
   path" claim (`probe_trace.rs` module doc) holds for Proxy but **not** Core.

Also: `probe_id` is the **first non-empty `flow_id` in the batch** (`:1570-1577`), so a probe sharing a
batch with other flows is silently skipped, and Core filters on `flow_id` while Proxy filters on
`message_id:dir:ordinal` — two different identifiers for the same message.

## Verified good

- **Scope is measurement-only.** `queued_finals()` (`queue.rs:243-245`) is a read-only `iter().filter()`;
  no worker, queue, `gate_ms`, admission, fence or budget value changed. Harness diff only adds
  `probe_attempts_detail` fields; `PROBE_LATENCY_LIMIT_SECONDS` 15, `_CEILING_` 60, `_WAIT_BUDGET_` 90 all
  unchanged.
- **Off by default, secret-free.** Proxy reads env once at construction (`workers/mod.rs:462`); `Entry` is
  24/32 bytes, no ids/payloads, with size asserts in tests. No read endpoint.
- **Proxy flush path is real.** Summary runs in `impl Drop for CaptureWorkers` (`workers/mod.rs:704`) after
  joins; SIGTERM is handled (`app.rs:160-167`) → `shutdown.cancel()` → normal return, so Drop runs on
  graceful stop. **It is lost on SIGKILL** (`timeout --kill-after`) and on any `process::exit`.
- **Proxy stage placement is honest**: `enqueue_attempt`→`enqueued`(with `queued_finals`)→`dequeue_start`
  (finals ahead, worker ordinal)→`seal_begin/end`→`checkpoint_begin/end`→`parse_end`→`publish`.
- **Core `commit_end` is after the durable transaction** (`:1675` follows `.await?` of `db.run`), and
  `index_ready` is the fan-out send (`:1685`), not an HTTP-visibility claim. No overclaim.
- **925 = 914 + 11** confirmed by count (6 Proxy + 5 Core `#[test]`s).
- Artifact: core `d1a6b2fc…`, proxy `8654b184…`, source `439dbbd2…` **279 files reproduced**, product diff
  `b81a16b4…` reproduced, both ELF `DYN`.

## Missing stage — visibility limitation (keep as stated)

The Proxy timeline stops at `publish` = **spool admission**, not the writer's `T_seq`/fsync. The durable
sequence and spool→Core hop are *not* traced. So r7 can never attribute time to the spool writer; any
report must keep that limitation explicit and must not claim end-to-end publish coverage.

## Minimum to make it usable (owner, next artifact)

1. Filter on the **harness tag**, not the flow id: pass the tag into `CaptureMessageId`/flow at relay time,
   or add a second opt-in match on `flow_id` learned at attempt 1 and reused by pinning the connection.
2. Store a **probe key** (16-bit tag hash) in `Entry` so retained records can be attributed.
3. Move Core's `IngestTrace` to a **process-wide `OnceLock`** created at startup, summarised once at
   shutdown, with ids taken from the *matching* event rather than the first event of the batch.
4. Size the ring to the stages needed (or ring-per-stage) so one probe's nine entries survive 4 000 finals.

Until then the only sound use of r7 is the **harness-side** `probe_attempts_detail` (lookup vs publish
split with real `flow_id`/`row_message_id`), which is genuinely useful and needs no tracer.
