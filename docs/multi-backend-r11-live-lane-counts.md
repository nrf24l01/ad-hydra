# r11 M1 — read-only live-lane row counts on the retained team1 fixture

Date: 2026-12-03. **Read-only inspection only.** No Hydra/load/runtime/capture/e2e run, no
build, no code change, no checkpoint/vacuum/migrate, no Core startup. Gate 3 remains
**NOT PASSED (36.488 s)**; M2–M7 stay blocked. This tests the **volume premise** of
hypothesis H-B from [`multi-backend-r11-source-analysis.md`](multi-backend-r11-source-analysis.md)
§3/§4-M1. It cannot establish dominant time on its own.

Machine-readable evidence: `/tmp/opencode/hydra-r11-live-lane-counts.json`
(SHA-256 `44d12dbf…dead`). Remote copies: `/root/m1-counts.json`, `/root/hydra-m1-readonly-counts.py`.

## Method
SQLite **3.45.1**, opened `file:…?mode=ro` with `PRAGMA query_only=1`. **`immutable=1` was
deliberately not used**, so any committed WAL frames would be honoured rather than silently
ignored. Base tables only — the `traffic_events` **view** applies `hydra_text(data)`, so it
was never queried; no blob was decompressed. `users`, `sessions`, `refresh_tokens` and
`audit` were not read. No index or schema object was created. Each scan ran under a 20 s
wall-clock progress-handler budget; the largest scan took **0.022 s**.

Actual schema (it differs from a guess — there is no `ts`/`at` column):

```sql
CREATE TABLE traffic_events_zstd(seq INTEGER PRIMARY KEY AUTOINCREMENT, event_id TEXT UNIQUE NOT NULL,
  flow_id TEXT NOT NULL, kind TEXT NOT NULL, service_id TEXT NOT NULL, data BLOB NOT NULL);
CREATE TABLE capture_ack(spool_epoch_id TEXT PRIMARY KEY, last_committed_sequence INTEGER, updated_ms INTEGER);
```

Indexes on the table: `event_id` (unique), `(flow_id,seq)`, `(service_id,seq)`, `(flow_id,kind)`.
There is **no index on `kind` alone**; the grouped count is a full scan of 38 040 rows.

```sql
SELECT kind, count(*) FROM traffic_events_zstd GROUP BY kind ORDER BY 2 DESC;
SELECT count(*), min(seq), max(seq) FROM traffic_events_zstd;
```
## Observed counts — per fixture, never merged

| Fixture | rows | capture_terminal | live-lane | event_loss | live:capture |
|---|---:|---:|---:|---:|---:|
| **r11-gate** `t22d9nzp` | 38 040 | **15 223** | **21 116** | 1 701 | **1.39 : 1** |
| r11-preflight `zgjpme8y` | 5 | 1 | 3 | 0 | — |
| dec02-b `abrco13a` | 34 073 | 13 245 | 19 285 | 1 543 | **1.46 : 1** |
| dec02-a `86qwnhje` | 5 | 1 | 3 | 0 | — |

r11-gate live breakdown: `flow_opened` **5 447**, `flow_closed` **5 405**, `message`
**10 264**, `rule_hit` **0**. By service the live lane is dominated by `visible-http`
(4 362 + 4 360 + 8 168). The two 540 KB fixtures are bootstrap/preflight runs and are shown
only for completeness — they are **not** evidence of a load phase.

## Consistency checks that passed

- `capture_terminal` rows **15 223** == `capture_ack.last_committed_sequence` **15 223** ==
  the r11 report's final durable sequence and ACK floor. The capture side landed
  **completely**; the live volume is not an artefact of capture truncation.
- `core.db` **byte-identical before/after** (`sha256` equal) for all four fixtures;
  mtime still `2026-12-03T08:07:53.926Z`, the original shutdown instant.
- `capture_loss` table is empty and `capture_floor` is empty, so no eviction floor applies.
- Arithmetic closes: 15 223 + 21 116 + 1 701 = 38 040.
- `sqlite_sequence` = 48 454 vs 38 040 retained → 10 414 sequence numbers were consumed by
  replaced/pruned rows. **The seq range is not a row count**; retained rows are the evidence.
## Attempt attribution — not separable, and not claimed

r11 attempt 1 (no rows, port 55669) and attempt 2 (selected, port 56359) ran inside **one
fixture and one run**, so they share **one** `core.db`. The schema has no per-attempt
partition and the client port exists only inside the zstd payload blob, so separating the
two attempts would require payload decode, which is out of scope. No per-attempt split is
claimed.

## Does the data support H-B?

**Volume: supported.** Core's single writer loop had to ingest **21 116** live events — each
in its **own** transaction on the same `synchronous=FULL` connection — against **15 223**
capture events, a **1.39:1** ratio, reproduced independently at **1.46:1** by the dec02-b
fixture. Live ingestion is therefore a large, separate, per-event transactional volume, not
a rounding error.

**Timing: not established.** Row counts carry no timing, cannot partition load from drain,
and cannot attribute any part of the 36.488 s. Landed rows are a **floor** on offered live
events; the run's `telemetry_dropped = 30 752` is a separate cumulative counter over the
whole ~109 s window and **must not** be added to, or equated with, the 21 116 landed rows to
derive an offered rate.

## Remaining uncertainty

1. The live-vs-capture cost split inside the writer cycle — needs the M2 counters
   (`live_events`, `live_us`, `cycle_us`), not this data.
2. Whether delivery starvation (H-A) or coalescing collapse also contributed during load.
3. Per-commit timing (H-C/H-D), unresolvable at 1 Hz.
4. Attempt 1's zero-row cause — retained but unqueried, and unseparable here.

## Side effects and preservation

Opening a WAL-mode DB read-only created an **empty** `core.db-wal` (0 B) and a 32 KB
`core.db-shm` in the r11-gate fixture directory; they did not exist before. No data was
written and `core.db` is unchanged. The fixture, its store and its keys stay **remote,
`0700`, undeleted**. Nothing was exported off the host. Production PIDs 683/684 were
already running and were not touched; no Hydra process was started.

**Verdict: H-B volume premise supported; dominant-time attribution not established.**
Gate 3 is **NOT PASSED**; M2–M7 remain blocked. No instrumentation or profile is authorised
yet.
