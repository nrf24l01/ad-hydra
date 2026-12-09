# r10 team1 — scoped-lookup one-worker diagnostic

Date: 2026-12-02. **EXECUTED, FAILED (exit 1). Gate 3 NOT PASSED.**
The r10 scoped lookup worked as designed: attempt 2 found and identity-verified the
**current** flow in **2.104 s**. The run still failed the **unchanged 15 s median**
capture-publish bound at **35.19 s** (the 60 s ceiling passed). Attempt 1 saw **zero**
matching rows for its whole 8 s budget. No full 128-flow sweep, no release gate and no
r10 Gates 1–2 followed. M2–M7 remain unstarted.

## Provenance verified on team1

| Item | Value |
|---|---|
| Bundle | `14bd4a7257b40333a9f159e6fbaa04a0bdda0d417e0ef2256e3f24e4ef26872b` |
| Artifact manifest | `61375a3c8e6d861e307aa92ef579e2f6dc05d71eaf97d7e5bd97bbe46a20859a`, 48 files |
| Source PAX archive | `0eba2ee25eaba2edb6f3930083f3b1853d2d4bbcda699d35aafb27923280ccc3`, 676 entries |
| Core binary | `8750afed9c7c0962c65fe7510b08279eb4b240617494ca8061daa4a4524219f1`, 22 283 568 B |
| Proxy binary | `df29c7f171ef5b7dd11d119eb51c53842ab5fa0fe9f4108ae209825d28424857`, 12 875 232 B |
| Original r9 stamp | `5748da9d4d2d5f840983c5bab7492f090a85fd81a854db2cb68c0fb5dc1b9cae`, 649 B, **not restamped** |
| Runtime harness canonical, 548 inputs | `d24dbbd38210cdae48958c3b48bcacbf67f888e13a959ee1effecf8fb2ebdfd1` |
| Legacy compiler-inputs, 279 files | `6bcc3c35d8559194f8ef4367baefc7baea2444908b1ac4f413084e60676f0cd3` |

Every manifest entry was re-hashed on team1; both archives were entry-validated before
extraction (no absolute/`..` paths, links, devices, excluded user trees or secret-file
suffixes). PAX nanosecond mtimes were restored explicitly and the two source identities
were then reproduced from the staged tree. Both binaries match the stamp's hashes **and**
original mtimes; the freshness guard reports `fresh` and `stale_vs_source=false`.
`created_at` remains the original `2026-12-02T05:54:13Z` stamp time. Gitless empty
HEAD/`dirty=0` is unavailable metadata, **not** a clean checkout.

The two provenances stay separate: the binaries were built from the r9 canonical
`2c268918…`, while this run executes the r10 **harness** canonical `d24dbbd3…`. Only the
three reviewed Python files differ.

Startup `--help`/`--version`: **0/0/0/0**. Private CLI bootstrap: **0**.
`--preflight-only`: **0**. All inside the lab unit. The deployed Proxy was copied
read-only into the private lab as `hydra-proxy-pre-m1`; its compatibility RPC test was
**NOT RUN** because the one-worker gate failed first.

## Lab bounds

`hydra-mb-r10-w1-01` scope: `memory.max=2147483648`, `memory.swap.max=0`,
`cpu.max=200000 100000`, effective CPUs `0-1`. Peak scope memory **534 069 248 B
(~509 MiB)**, `memory.events` `max 0 / oom 0 / oom_kill 0`. This bounds the lab on the
**~4 GiB** host; it is not a whole-machine 2 GiB result.

## Result

| Check | Result |
|---|---|
| Matrix | **15/15**, 0 failures (single-level; **not** the 128-flow sweep) |
| Mixed load | **9 220 requests**, **0 client errors**, 461 826 112 B, 152.72 req/s |
| Direct control | 1 891 requests, 0 errors, 376.74 req/s |
| Probe identity | attempt 2 **verified**; attempt 1 not found in budget |
| `integrity_verified` | **1** (exact raw prefix, verified flow) |
| Capture-publish latency | **35.19 s vs 15 s median → FAIL** (60 s ceiling passed) |
| Combined RSS peak | 97 857 536 B (~93.3 MiB) |

Counters kept separate: `telemetry_dropped 38 052` (best-effort broadcast only),
`capture_reparse_lag 443` (cumulative refused non-final jobs, not seconds of lag),
`store_evicted 0`, `indexing_dropped 0`, `rejected_flows 0`,
`dropped_udp_datagrams 0`, `spool_degraded false`, end `worker_queue_depth 0`
(end gauge, not a high-water mark). Final spool durable sequence and ACK floor both
**15 655**; store 5 851 messages / 137 721 569 B (51.31 % of quota).
Coverage sample: 60 flows, 120 rows, 31 captured, 89 explicitly unavailable
(`store_evicted`), **0** flows without rows, **0** silently empty.

## Per-attempt lookup evidence

| Fact | Attempt 1 | Attempt 2 |
|---|---|---|
| Client port | 51343 | 59987 |
| Reserved / connect-start / receipt epoch ms | 1796226344189 / 1796226344190 / 1796226344197 | 1796226352754 / 1796226352755 / 1796226352760 |
| Scoped window width | 7 ms | 5 ms |
| Polls | 49 | 11 |
| Pages | 49 (32 sampled, 17 dropped) | 11 (all sampled) |
| Rows returned | **0** | 1 (poll 11) |
| `last_query_complete` | true | true |
| Stop reason | `end` | `end` |
| Rejections | `no_match` 49 | `no_match` 10 |
| Query time / elapsed | 3.149 s / 8.057 s | 1.097 s / 2.098 s |
| Selected flow | **none** | `60b8488a-0cd9-44f5-9684-9a43da438614` |
| Metadata | timeout at 8 s | **2.104 s** |
| Terminal row | — | `60b8488a…:2:0`, gen **32768**, rev **1**, capture seq **15655** |
| Send → row | — | **37.294 s** |

The attempt-2 flow is the **current** connection, not a reused port: its row matched the
reserved endpoint, client IP, upstream `127.0.0.1:<backend>`, numeric TCP transport,
non-stub metadata, and `occurred_ms` inside the 5 ms bounds, and the subsequent request-URI
association passed. Fixed reply bytes were **not** used as identity evidence.

Attempt 1 returned **no rows at all** — not a predicate rejection. The scoped query
completed each poll with zero matches, so either its FlowOpened row was not yet visible or
its `occurred_ms` fell outside the 7 ms window. **This run cannot separate those two**:
the fixture workdir was deleted after the log/shutdown snapshot, so the row for the other
pinned flow is no longer queryable. That is a real evidence limitation of this pass, and
it is the one thing r9 did retain.

### Attempt 1 is genuinely unknown — the terminal batch does not explain it

Attempt 1's scoped `flows` query returned **0 rows for its whole 8 s**. That query reads
the **flow/connection listing**, a different visibility plane from the terminal
capture-message index (`core_index_ready` / `CoreMessageIndexReady`) in the Core trace.
Both probes' terminal keys did share one Core batch (`n74`), but that batch's `index_ready`
is **not** the instant the flow listing becomes visible, so it **cannot** explain attempt
1's zero rows.

An earlier draft inferred a single shared visibility point from batch co-membership plus the
two clocks. **That inference is withdrawn**: it conflated the terminal capture index with
FlowOpened/flow-listing visibility. The competing explanation — attempt 1's `occurred_ms`
outside its 7 ms connection window — is also not excluded, and the fixture DB was deleted,
so its row can no longer be queried. Attempt 1's cause is therefore **unknown and preserved
as unknown**, not attributed to `n74`.

## Stage evidence

Both trace summaries are present with **`overflowed=0`**. Core header exactly:
`core ingest probe trace (overflowed=0 pinned=2 messages=4 rows_seen=31310)`; Proxy header
exactly: `capture probe trace (overflowed=0)`. This trace build emits **no `unmatched`
counter** — Core's only header fields are those four, Proxy's only field is `overflowed`,
and `pinned=2 / messages=4` are the two probe flows' request + response terminals. Proxy has
six entries — four `final` (request + response for each probe) and two `milestone`. The
`milestone` passes carry only admission/dequeue stages and **no** checkpoint, because they
are not terminal.

The Proxy trace carries **generation but not revision**; revision **1** comes from the Core
trace and matches the harness's terminal row (`60b8488a…:2:0`, gen **32768**, rev **1**,
capture seq **15655**). Generation matches across planes: requests gen128, responses gen32768.

### `Stage::Publish` is a publication *entry* marker, not admission

Source call path, verified in-tree:

| Step | Location |
|---|---|
| `Stage::Publish` marked | `inspection/capture/workers/mod.rs:1306` |
| `publish(...)` called | `:1313` |
| index lock / per-message serial lock / reserve | `:1503` / `:1511` / `:1514` |
| `Stage::CheckpointBegin` | `:1594` |
| blocking `record_final_checkpoint` | `:1604` |
| `Stage::CheckpointEnd` | `:1609` |
| `publisher.publish` → `Telemetry::capture` | `:1645` → `telemetry/mod.rs:451` |
| `spool.try_admit` | `telemetry/mod.rs:475` |

The trace `publish` timestamp is therefore taken **before** the index/serial lock, **before**
the blocking `record_final_checkpoint`, and **before** `Telemetry::capture`/`spool.try_admit`.
It bounds the **start** of the admission path, not its completion. The earlier label of these
numbers as "spool admission" is **withdrawn/replaced**; the raw offsets are unchanged.

### Full final-entry timeline (µs from that entry's own `enqueue_attempt`)

| Stage | A1 req (gen128) | A1 resp (gen32768) | A2 req (gen128) | A2 resp (gen32768) |
|---|---:|---:|---:|---:|
| enqueue_attempt | 0 | 0 | 0 | 0 |
| enqueued | 3 | 2 | 4 | 4 |
| dequeue_start | 51 | 102 | 654 | 967 |
| seal_begin | 58 | 107 | 663 | 973 |
| seal_end | 15 302 | 19 608 | 17 707 | 22 984 |
| parse_end | 15 388 | 19 748 | 17 772 | 23 155 |
| **publish (entry)** | **15 397** | **19 749** | **17 773** | **23 156** |
| checkpoint_begin | 15 411 | 19 760 | 17 786 | 23 171 |
| checkpoint_end | 27 096 | 23 783 | 27 126 | 26 692 |

Attempt-2 response derivations: serial/index wait `checkpoint_begin − publish` = **15 µs**;
blocking `record_final_checkpoint` = `checkpoint_end − checkpoint_begin` = **3 521 µs**;
`enqueue → checkpoint_end` = **26 692 µs**. The dominant Proxy stage is `seal`
(≈22 ms of the 26.7 ms). Admission (`spool.try_admit`) lies **after** `checkpoint_end` and
is untraced, so it is only lower-bounded by `checkpoint_end` plus a small in-process call —
**not** equal to the 23.156 ms marker and not equal to `checkpoint_end`.

### Cross-process clock anchors and true bounds

Proxy `Instant`→Python-monotonic offset, from attempt 1's request enqueue vs `t_sent`:
`540 734.057392 s`; it then predicts attempt 2's `t_sent` to within **−120 µs**, so the
offset is stable to ≈0.12 ms. Python-monotonic→wall from Core's shutdown log
(`540 856.724565649` ↔ `15:46:31.035711Z`).

| Event (attempt 2) | Wall (approx) | After send |
|---|---|---:|
| probe send | `15:45:52.755Z` | 0 |
| response `publish` (entry) | `15:45:52.781Z` | **+25.877 ms** |
| response `checkpoint_end` | `15:45:52.785Z` | **+29.413 ms** |
| flow-listing metadata found (`t_flow_found`) | `15:45:54.859Z` | +2.104 s |
| terminal row found (`t_row_found`) | `15:46:30.049Z` | **+37.294 s** |

Core batch `n74` (`begin@121 521 952`, `end@121 617 418`, `index_ready@121 620 097` µs of
Core `Instant`): Begin→End **95.466 ms**, End→IndexReady **2.679 ms**, Begin→IndexReady
**98.145 ms**; requests gen128, responses gen32768, revision 1. Core's management API became
ready at `15:44:28.208Z`; anchoring the index offset to that gives `index_ready` ≈
`15:46:28.8–29.8Z`, i.e. **≈0.2–1.2 s before** `t_row_found`, consistent with `index_ready`
being the visibility event the harness then read (bounded by the unmeasured
process-start→ready interval).

Therefore **`publish`-entry → `Core commit_begin` ≈ 36–37 s**. This is not assumed: it follows
from `(t_row_found − publish) − 0.098145 s − p`, where `98.145 ms` is the traced
Begin→IndexReady and `p` is the harness index→row-find delay (sub-second); even `p = 0`
caps it at **37.17 s**, and a ~1 s poll puts it near **36 s**. That untraced span is the
**durable-spool → Core ingest backlog**, not Proxy publish processing: the Proxy reached
`checkpoint_end` ≈29.4 ms after send, yet the terminal row did not index until
≈`15:46:29.7`. The 35.19 s gate number is measured from metadata completion:
**`35.190 s = t_row_found − t_flow_found = 37.294 s − 2.104 s`**, i.e. send→terminal-row-visible
minus the metadata wait.

The fast flow-listing metadata (`2.104 s`) and the terminal capture row (`37.294 s`) are
**different planes**; fast metadata does not imply the capture row was nearly ready.

Fixity: the attempt-1 UUID `51bd7003…` is identified by `/p/zzprobe` path pinning plus publish
spacing — A1 response publish `75 846 326 µs` and A2 request publish `84 404 604 µs` differ by
**8.558 s**, matching the **8.565 s** between sends. Its client port is **not** re-derivable
without the deleted DB.

## Shutdown

`shutdown.json` retained: Core PID 195642 exit **0**, no forced kill, **31.978 ms**;
Proxy PID 195641 exit **0**, no forced kill, **63.784 ms**. Core logged shutdown start at
`15:46:31.035711Z`, a **non-empty** ingest trace at `.036522Z` with
`shutdown_joins_complete=true` and all five join outcome flags true; Proxy trace at
`.068239Z`. The trace was therefore neither empty nor lost, and no SIGKILL influenced the
outcome.

## Production untouched

Before/after compared with a **counter-free** `iptables -t nat -S` snapshot:

- Core `fdbbad92b257e64f8bfd01c7af09f552d48eca0840a589ca49778693c2491639`,
  Proxy `0c82f9d1f0df797d832c1a219d0586a36e4ce6a56f3f47684d4d1eac383364c5` — identical.
- Units active, `NRestarts=0`, PIDs unchanged (684 / 683).
- 31 listeners, sorted-list hash
  `635753c037bf906e88ecdffca624f39a714a23910eacc9c7a3e399a54622b9b0` — identical.
- NAT rule text `156e842232f9e3e012be972d082f5a05b872b9281390abcb069a18d651e9f47f`,
  **0** Hydra rules — identical. This comparison is counter-free, unlike r9's
  `iptables-save` hashes; r9's own caveat is unchanged and is not retroactively fixed.

No package install, service/user change, listener, routing, firewall or qdisc change.
Only the owned transfer stage was removed; the run directory, logs, artifacts and the
private bootstrap DB are retained. r3–r9 evidence untouched.

## Evidence

Remote `<run>/r10-evidence.tar`, local
`/tmp/opencode/hydra-team1-r10-evidence/evidence.tar`,
SHA-256 **`99e986b87c27a750e2487bb6d7f86c945a0060ed6960e4a92af96bf47c97df14`**
(30 files, each re-verified against `evidence-sha256.json` after extraction).
Contains reports, raw synthetic process logs, `shutdown.json`, startup/outcome records,
cgroup readback, production before/after. No DB, keys, credentials or payload exports.

The complete raw `capture probe trace` + `core ingest probe trace` lines were additionally
extracted privately to `analysis/raw-probe-traces.txt` (mode 0600, SHA-256
`bf5c80078d763ba8780e8615b563cfe1f253010f1cc25f9bb3e4794d11ee6052`) from the verified
`process.log` (`01835983…`). This is additive; the verified `evidence.tar` is untouched.

## What r10 established and what it did not

Established: the scoped lookup is **identity-correct and effective** — it selected the
real current flow, excluded port reuse and passed URI association, with bounded
diagnostics retained. The 1000-row blind spot is fixed. The existing trace also localizes
the 35 s latency to the **durable-spool → Core ingest backlog** (`publish`-entry →
`Core commit_begin` ≈36–37 s), not to Proxy publish processing (`checkpoint_end` ≈29.4 ms
after send).

Not established: the 15 s median, and the *cause* within that backlog (writer sequence/fsync
cost vs Core ingest rate vs queue depth). Attempt 1's >8 s flow-listing outcome is
unclassifiable because its fixture DB was not retained; it is not explained by the terminal
batch and stays unknown.

**Retention (operator discipline, no harness feature needed):** the harness does **not**
auto-delete fixtures (`visible_traffic.py` leaves `report["workdir"]` in place; there is no
`rmtree`). The r10 DB loss was operator cleanup, not harness behavior. Future failing
fixtures/stores/private keys will be retained **remote, mode 0700**, under the lab account,
bounded to ≈2 GiB per fixture with a host-safe guard, until the manager explicitly releases
them — never exported with JWT keys or session data even for lab.

**Proposed next evidence (only if the existing trace is judged insufficient; not
authorized):** one bounded single-worker repeat with the fixture retained and a few 1 Hz
ACK-floor samples, so the attempt-1 row can be queried read-only and the backlog at
admission measured. That distinguishes "row not indexed within 8 s" from "`occurred_ms`
outside the narrow window" and separates writer cost from Core ingest rate. No budget,
worker, queue or assertion change is warranted. No new runtime will start until the manager
approves after reviewing this trace.

Gate 3 is **NOT PASSED**; M2 stays blocked. No product edits, Cargo/build, local Hydra
runtime, commits, pushes or subagents in this pass.
