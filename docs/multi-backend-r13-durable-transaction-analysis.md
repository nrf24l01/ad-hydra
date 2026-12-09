# r13 — durable Core transaction cost: read-only source investigation

Date: 2026-12-03. **Source/static analysis only.** No build, Cargo, test run, Hydra,
fixture, SSH, runtime, network, cgroup write or code change. Canonical
`4700cb1a86edccfd94fe0e94827e5380b936848c8501ad9269066b35ebc219fb` (551 inputs).

**Measured fact being explained:** r13 w1 durable `tx` = 34.089 s over **194** commits,
**13 356** rows → **175.7 ms/commit**, **68.8 rows/commit**. That is a *mean*; the probe
cannot split it, so this document enumerates what a transaction provably does and names
no bottleneck.

> **Errata (2026-12-03, independent source fact-check).** rusqlite `cache` is **ON** by
> default — `prepare_cached` is simply unused, needing no dependency work; "one fsync" is
> one **WAL** sync, checkpointing commits add ≥2, syscall count **UNKNOWN**; ≈690
> statements is an **input-dependent hypothesis**. Details §1, §2, §5.

## 1. One durable transaction, exactly (source map)

`Writer::commit_chunk` → `Traffic::commit_durable`
(`apps/hydra-core/src/modules/traffic/repository.rs:1604`).

| Step | Where |
|---|---|
| validation, destructure (pure) | `:1605-1618` |
| `Phase::Prepare`; per-event projection **outside** the TX (JSON + `refit` + `to_string`) | `:1657`, `:1660-1683` |
| `Phase::Tx`; one `db.run` → one `Transaction` (permit + `spawn_blocking` + **one** mutex) | `:1717`, `:1718-1722` |
| per-item `resurrects`, then `ingest_capture` (§2) | `:1733`, `:1743-1744` |
| one `enforce_bounded` pass (§3) | `:1753-1754` |
| `write_loss` (0 rows here), cursor upsert (0–1 write) | `:1757-1759`, `:1762-1765` |
| **`tx.commit()`** — one WAL sync by source; checkpoint commits add ≥2, count **UNKNOWN** | `:1766` |
| `Phase::Index`, in-process publish | `:1782`, `:1804-1806` |

Exactly **one** `db.run` and **one** `tx.commit()` per `commit_durable`
(`repository.rs:1718-1722`, `:1766`). `Database::run` is non-blocking 32-slot permit →
`spawn_blocking` → single connection mutex → closure (`infrastructure/db/mod.rs:90-118`;
permit `:98`, `spawn_blocking` `:103`, `lock()` `:106`).

**Sync: one WAL fsync at commit by source construction — not "exactly one fsync".**
`synchronous=FULL` is set *and read back* at open (`db/mod.rs:39-45`), WAL is on
(`:35`), `wal_autocheckpoint=1000` (`:51`), `journal_size_limit=16 MiB` (`:52`). With
WAL + `FULL`, `walFrames(isCommit=1)` issues **one** `sqlite3OsSync` on the WAL file.
But a commit that pushes the WAL past 1000 frames runs a **passive checkpoint**, and
with `synchronous=FULL` that checkpoint syncs **both** the WAL **and** the database file,
so a checkpointing commit costs **≥3 syncs, not 1**. How many commits checkpointed in
this run is **not measured**. The **actual syscall count and its time share are
UNKNOWN**. **Core has no `sync_data` and no `save_state`** — those are Proxy
capture-spool calls (`apps/hydra-proxy/src/telemetry/capture_spool/*`,
`forwarding/store.rs`); they are not on this path.

## 2. Per-row SQL inventory (`ingest_capture`, `:864-915`)

For one capture message row:

| # | Statement | Source |
|---|---|---|
| 1–3 | `resurrects`: `capture_floor`, `traffic_flow_tombstones`, `traffic_messages_zstd` **EXISTS** (ordinal always present for capture) | `:1932-1974` |
| 4 | `quota_exhausted`: `traffic_quota_state` SELECT | `:1052-1058`, called `:877` |
| 5 | `pinned`: `traffic_favorites` EXISTS SELECT | `:1061-1067`, called `:882` |
| 6 | `upsert_capture`: `SELECT hydra_text(data) … WHERE id=?1` | `:1220-1223` |
| 7 | `INSERT … traffic_messages_zstd(… hydra_zstd(?5))` or `UPDATE …` | `:1240`, `:1324-1328` |
| 8 | `ensure_flow_stub`: `traffic_flows_zstd` EXISTS SELECT | `:1413-1417`, called `:1334` |
| 9–12 | terminal only: re-read committed row, marker UPDATE, marker EXISTS, marker INSERT | `:1338-1342`, `:1466-1483` |

So a **non-terminal** row is **8 statements**, a **terminal** row **12**, plus one stub
INSERT (`:1428`) once per flow with no `flow_opened`. At 68.8 rows/commit that is
**≈690 statements per commit only under an assumed terminal ratio** (~1/3 terminal:
68.8 × 8 = 550; ~690 needs ≈1/3 at 12). The true figure is **input-dependent**: the
terminal/non-terminal mix, whether a flow is pinned (`pinned()` adds a second query),
whether `quota_exhausted`/`pinned` **short-circuit** a row (removing its remaining
statements), and the per-commit statements (retention SELECT, cursor upsert, BEGIN) are
all unmeasured. Treat ≈690 as an **upper-bound hypothesis consistent with the mean**,
never as a deterministic count. These are **top-level statements**; trigger bodies are
not counted separately.

**Statement cache: available, unused.** `apps/hydra-core/Cargo.toml:55-57` sets
`features = ["bundled", "functions"]` with **no `default-features = false`**, and
`rusqlite-0.38.0/Cargo.toml` declares `default = ["cache"]`; `Cargo.lock` lists
`hashlink` under rusqlite, so **the `cache` feature is ON**. What is true is that
`prepare_cached` is never called (`grep -rn prepare_cached apps crates` → 0 hits), so
every `tx.query_row`/`tx.execute` prepares, runs and finalizes its own statement: the
same 8 SQL strings are re-prepared ~68× per commit. Any future `prepare_cached` change
therefore needs **no new dependency and no feature edit** — only the code change and its
review.

**Duplicate flow work.** `ensure_flow_stub` (row 8) repeats per row of a flow — O(rows),
not O(flows) — though it is an indexed PK probe.

## 3. Compression, retention, schema multipliers

* `hydra_zstd` is a **per-connection** `RecordEncoder` behind a `Mutex`
  (`compression.rs:19-31`) — reused, so no per-call 256 KiB allocation; level is
  `hydra-compression`'s own. Each row is **compressed once**, and **decompressed at least
  once** for the functional index over `hydra_text(data)` (§3, last bullet). Reading a
  previous revision (`:1221`), the committed re-read (`:1339`) and the retention victim
  scan (`retention.rs:110`) decompress too.
* `enforce_bounded` (`retention.rs:31-140`) runs **once per commit** (`:1754`), starting
  with one `SELECT service_id … WHERE bytes>?1` (`retention.rs:36`) that returns at once
  when nothing is over budget; victims are bounded to `VICTIMS_PER_PASS = 64` (`:4`). So
  retention is **not** the per-row cost — an inference from the budget table.
* From `migrations/0025_decoded_service_zstd.sql` (nothing later drops these):
  `traffic_messages_zstd` has **4** indexes (`:51-54`), the last
  `(flow_id, json_extract(hydra_text(data),'$.direction'), seq)` **decompressing on every
  write**; `traffic_flows_zstd` 5, two functional (`:46-50`); `traffic_events_zstd` 3,
  one functional (`:55-57`).
* **Hot-row triggers**: every insert/update fires `*_budget_insert`/`*_budget_update`
  (`:61-78`) doing `UPDATE traffic_budget … WHERE id=1` and
  `INSERT INTO traffic_service_budget … ON CONFLICT DO UPDATE`; an UPDATE fires **two**
  budget writes. Write-after-write on one or two pages, ~68× per commit.
  `traffic_favorites` triggers (`:62,66,68,72`) only touch pinned flows.

Consequence at 68 rows (hypothesis, not measured): ≈550–690 top-level statements,
≈68 compressions, ≥68 index decompressions, ≈136 hot-row writes, ≈270 index inserts —
all inside one transaction whose sync count is itself unknown (§1).

## 5. What the 175.7 ms mean does and does not tell us

**It does not tell us the split.** `Phase::Tx` brackets the whole `db.run` (`:1717` →
`:1782`), so it contains mutex wait, statement prepare, per-row SELECTs, compression,
decompression, index maintenance, hot-row triggers, the retention SELECT, the cursor
write and the WAL sync. `Phase::Live` contains the *same* mutex and SQLite machinery for
live rows; both share one connection and cannot be separated.

**Unknowns, stated plainly**

* The fsync vs SQL vs compression vs preparation split, and whether the per-commit fixed
  cost is the sync or the `spawn_blocking` + mutex handoff.
* The terminal/non-terminal mix (8 vs 12 statements), and whether rows short-circuit.
* Whether `prepare_cached` helps — plausible, unmeasured, **no** dependency work needed.
* Whether hot-row `traffic_budget` writes are visible; page-cache/WAL state (not recorded).

**Explicitly not claimed:** that compression, SQL count, index maintenance, statement
preparation or fsync is the bottleneck — counting statements is not profiling them.

## 6. One discriminating test (recommended, not authorised)

**Goal:** separate *per-row* from *per-commit* cost — only one can be the lever, and they
need different fixes. **Shape:** one `#[cfg(test)]` module, two sweeps over the **existing**
fixtures (`Traffic::open` + `Database::open` on a temp dir, as `capture/tests.rs:18-31`
and `ingest/tests.rs:19-30` do): synthetic capture events, ephemeral schema, no Hydra.

| Sweep | Fixed | Varied | Reads |
|---|---|---|---|
| A (row axis) | 8 commits | rows/commit ∈ {8, 32, 68, 128, 256} | slope = per-row, intercept = per-commit |
| B (commit axis) | 256 rows | commits ∈ {1, 2, 4, 8} | slope = per-commit (tx + sync) |

256 is the existing `ingest`/`commit_durable` cap (`repository.rs:256`, `:1607`).

**Deterministic assertions (CI-safe, no wall clock):** `IngestResult`/`DurableOutcome`
totals identical at every point; persisted semantic rows identical (frozen synthetic
timestamps, so no `now_ms()` drift); capture cursor/ACK scalar identical. Statement
counts are **not** asserted — that needs the `trace` feature and would be a product
feature change.

**`synchronous=FULL` vs `OFF` (ephemeral test DB only).** This is a **mechanistic
calibration**, not a direct sync measurement: changing `synchronous` also changes
checkpoint and I/O behaviour, so the delta is *not* attributable to `fsync` alone, and
the local filesystem is not team1's. It may still bound the sync contribution from
above. It is never a product or runtime setting.

**Timing is printed, never asserted** (the repo forbids wall-clock assertions). If
statement counts are ever wanted, rusqlite `profile` needs `features = ["trace"]` —
zero new crates, one Cargo word — but that is a product feature change and is not part
of this plan.

**Interpretation rule, fixed in advance:** flat `t` vs rows but rising with commits →
**per-commit** cost dominates (batching more rows is the lever); proportional to rows but
flat vs commits → **per-row** cost dominates (the lever is inside `ingest_capture`);
both rising → mixed, report both slopes and pick neither.

**Guardrails:** no optimization, no new CLI/metrics, no worker-queue change, no fsync or
`synchronous` product change, no SLO/timeout change, no live-cap sweep, no schema change.
Capture semantics stay byte-identical: field numbers, `body_ref`, resurrection/tombstone/
floor logic, commit-then-ACK ordering, `metadata_missing`/completeness.

## 7. Preservation

Artifact, operator bundle, parser, handoffs, r3–r12 artifacts and the retained team1
fixture are untouched; no source file changed; canonical still `4700cb1a…`. Nothing here
is a fix, and no second TX optimisation is planned before the probe's flow-selection
issue is resolved and this test has run.
