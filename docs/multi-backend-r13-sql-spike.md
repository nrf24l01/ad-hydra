# r13 — durable Core transaction cost: disposable pure-DB unit benchmark

Date: 2026-12-03. **Disposable spike, local calibration only. Nothing selected, nothing
shipped.** Product source, artifact, operator bundle and parser are untouched: every
number here comes from a throwaway copy of the approved tree.

> **LOCAL CALIBRATION — NOT TEAM1 EVIDENCE.** The filesystem is a local NVMe, not
> team1's, the build is `debug` (not the release profile the gate ran), and the row
> content is synthetic. Nothing here proves or refutes a share of the r13 gate's
> 34.089 s, and nothing here is a fix.

Gate status unchanged: **latest measured latency r12 FAIL 39.058 s**, **r13 UNMEASURED**.

## 1. What was measured, and in what

| | |
|---|---|
| Source | approved archive `d23ba32e…` extracted to `/home/Technik12345/.r13/sql-spike/workspace`; canonical check inside the copy → `4700cb1a…`, 551 inputs |
| Production code in copy | **byte-identical** to approved (verified: stripping the two spike files restores `4700cb1a…`) |
| Only deltas | 1 new `#[cfg(test)] mod sql_spike_tests;` module (620 lines) + the `mod.rs` hook line |
| Build | repo-pinned cargo/rustc **1.99.0**, `debug` test profile, fresh isolated `CARGO_TARGET_DIR` on `/home`, `TMPDIR` on `/home`, kache wrapper bypassed |
| Storage | **real private file DB per point** (`Database::open` + real `migrations/*` + real `Traffic::open`), never `:memory:`; `journal_mode=wal`, `page_size=4096`, `wal_autocheckpoint=1000` |
| Code under test | real `Traffic::commit_durable` → real `db.run` → real `upsert_capture` / `ensure_flow_stub` / retention |
| Not used | no Hydra, fixture, app, listener, network, Telegram bot, HTTP, SSH, cgroup |
| Commands | `cargo test --locked -p hydra-core --lib sql_spike --no-run`, then `… sql_spike_durable_commit_cost -- --ignored --nocapture` (twice), `… sql_spike_row_cost_shape -- --ignored --nocapture`, plus one non-ignored guard test |
| Results | `spike_durable_commit_cost` **1 passed** (29.0 s / 28.8 s), shape **1 passed** (2.8 s), guard **1 passed** (0.04 s), 411–412 filtered out — **no other test ran** |

Each point uses a **fresh DB** and runs 3 times; a second full sweep was run to measure
run-to-run stability. Synthetic rows are terminal capture messages with a **frozen**
`occurred_at` (asserted stored: `sql_spike_frozen_timestamp_is_stored`), unique flow and
event ids, no payload beyond a small preview, no secrets.

## 2. Sweep A — row axis (8 commits, vary rows/commit), median of 3

| rows/commit | total rows | FULL total | FULL per commit | FULL per row | OFF total | FULL−OFF |
|---:|---:|---:|---:|---:|---:|---:|
| 8 | 64 | 67.10 ms | 8.47 ms | 1058 µs | 58.44 ms | 8.66 ms (12.9 %) |
| 32 | 256 | 231.80 ms | 28.57 ms | 893 µs | 219.97 ms | 11.83 ms (5.1 %) |
| 68 | 544 | 484.49 ms | 60.81 ms | 894 µs | 475.55 ms | 8.93 ms (1.8 %) |
| 128 | 1024 | 931.98 ms | 115.78 ms | 905 µs | 914.18 ms | 17.80 ms (1.9 %) |
| 256 | 2048 | 1857.51 ms | 233.38 ms | 912 µs | 1841.84 ms | 15.68 ms (0.8 %) |

Marginal cost of each **added row** (not the mean): **858 → 877 → 932 → 904 µs**. The
relationship is strikingly **linear in rows**; per-row cost is essentially constant from
32 rows/commit upward.

## 3. Sweep B — commit axis (256 rows total, vary commits)

| commits | rows/commit | FULL total | FULL per commit |
|---:|---:|---:|---:|
| 1 | 256 | 213.14 ms | 213.14 ms |
| 2 | 128 | 222.84 ms | 111.42 ms |
| 4 | 64 | 217.84 ms | 54.46 ms |
| 8 | 32 | 239.98 ms | 30.00 ms |

Total time for the **same 256 rows is flat within 26.8 ms across an 8× commit range**
(OFF: 14.1 ms). Least-squares fit: **per-commit intercept ≈ 0.2 ms**, **per-row slope
≈ 906 µs**. The 7 extra commits therefore cost ≈ **3.8 ms each** at most — in `debug`,
on this filesystem.

**544 rows in 8 commits predicts 62.5 ms/commit**; the field mean is **175.7 ms/commit**
at 68.8 rows. The spike explains the *shape*, not the field's *magnitude*.

## 4. `synchronous=FULL` vs `OFF` (ephemeral test DB only)

Across all 9 matched points, FULL − OFF = **1.97 % of total** (largest single case 12.9 %
at the smallest workload, 64 rows). At 544 rows: **8.9 ms of 484.5 ms (1.8 %)**.

**Interpretation, corrected:** this is **not** "the fsync is 2 % of the transaction".
Changing `synchronous` also changes checkpoint policy and OS write behaviour, and a
local NVMe page cache absorbs syncs far more cheaply than team1's disk may. What it does
bound: on *this* machine, with *this* row content, the entire difference between
`FULL` and `OFF` — every sync and every changed checkpoint — is small relative to the
SQL work. The **actual sync count and cost on team1 remain UNKNOWN**.

## 5. Row-cost shape (fixed 64 rows, 1 commit): statement count vs content

| preview | terminal (12 stmt) | non-terminal (8 stmt) | delta |
|---:|---:|---:|---:|
| 0 B | 872.5 µs/row | 565.0 µs/row | **+307.6 µs** for 4 statements |
| 1 KiB | 944.8 | 677.7 | +267.1 |
| 4 KiB | 1322.9 | 952.6 | +370.3 |

* **≈ 85 µs per extra top-level statement** (debug), i.e. the 8→12 statement difference
  costs ~0.3 ms/row.
* **Content costs ≈ 97–113 µs per KiB** of stored JSON (compression + functional-index
  decompression + blob write). Zero-content 8-statement row = **565 µs**, of which
  roughly 8 × 70 µs is statement overhead.

So per-row cost has **three** comparable contributors at these sizes — statements,
compression/index, and the base write path — and none of them is the WAL sync (§4).

## 6. What this establishes, and what it does not

**Supported by the data (local only):**

1. Durable per-row cost is **linear in row count** and **nearly independent of commit
   count** at 256 rows — commit frequency is not the dominant lever *in this harness*.
2. Per-commit fixed cost (permit + `spawn_blocking` + mutex + BEGIN/COMMIT + sync) is
   **≤ ~4 ms/commit** here, i.e. **≤ ~2 %** of the field's 175.7 ms/commit.
3. `synchronous=FULL` vs `OFF` differs by **1.97 %** overall on this machine.
4. Per-row cost scales with **statement count** and **content bytes**, both at the
   ~10² µs scale — so the field's 2.55 ms/row (68.8 rows) is ~2.8× this synthetic row.

**NOT established:**

* Any share of the **real** 34.089 s. Different filesystem, `debug` vs release, synthetic
  vs real capture content (real rows carry headers/trailers/fields/body_ref and reach the
  64 KiB cap).
* That fsync is or is not material **on team1**.
* That reducing statements (`prepare_cached`, hoisting `ensure_flow_stub` per flow) or
  reducing content would change the gate. The spike says both *could* matter at the
  per-row level; it does not say which dominates for real rows.
* Anything about the probe's flow-selection failure, which is a separate active
  investigation and must not be duplicated here.

## 7. The one hypothesis this narrows to (not an optimisation)

> **Per-row durable work — statement count and stored-row content — is the dominant
> durable cost; per-commit fixed cost is small.**

That inverts the earlier "more commits, more fixed cost" reading: with 194 commits at
68.8 rows, fixed cost can account for at most a few hundred ms of 34.089 s locally. The
next discriminating step, **only after** the probe can measure latency, is to add the
**real-content axis**: repeat this sweep with rows built from the fixture's actual
capture shapes (large headers/trailers/preview) rather than minimal synthetic rows, and
compare per-row slope with the field's 2.55 ms/row. If the slope then matches, the lever
is inside `ingest_capture`/compression; if it does not, the remaining gap is release-vs-
debug or filesystem, and no product change is justified.

No optimisation is chosen, no code is proposed, and no `prepare_cached`/cap/queue/fsync
change is recommended from this data.

## 8. Errata applied to the source analysis

`docs/multi-backend-r13-durable-transaction-analysis.md` was corrected: rusqlite `cache`
is **ON** by default (`prepare_cached` merely unused, no dependency work needed); "one
fsync" is one **WAL** sync with checkpointing commits adding ≥2 and the real count
**UNKNOWN**; ≈690 statements is an **input-dependent hypothesis**, not a count; and the
FULL/OFF delta is a **mechanistic** contrast, not a direct sync measurement.

## 9. Evidence

`/home/Technik12345/.r13/sql-spike/evidence/` — `metrics.json`, `metrics2.json` (two
independent sweeps), `shape.json`, `bench2.log`, `bench3.log`, `shape2.log`,
`compile3.log`, `guard.log`, `combine.py`, `fit.py`, `run.sh`, the spike module and both
`mod.rs` versions. Workspace copy kept at `/home/Technik12345/.r13/sql-spike/workspace`
(canonical `4700cb1a…` + the test module); the isolated 3.2 GB target dir and the scratch
DB dir were deleted after the run. Nothing in the product checkout, artifact, operator
bundle or handoffs changed.
