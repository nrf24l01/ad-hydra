# r13 durable-transaction analysis — source fact check

Date: 2026-12-03. Source-only: `apps/hydra-core/Cargo.toml`, `Cargo.lock`, the
vendored `rusqlite-0.38.0` and `libsqlite3-sys-0.36.0` registry sources, and
`db/mod.rs` / `repository.rs` at the frozen `4700cb1a…`. No build, Cargo, test,
Hydra, fixture, network, SSH or cgroup write.

**Verdict: claim 1 is wrong (and it changes the remedy's cost); claim 2 is right
in its narrow form but over-stated as "one fsync per TX"; the ~690-statement figure
is a legitimate inventory hypothesis, not a deterministic count.** Neither
statement should drive an optimisation decision yet.

## 1. "No statement cache, because the `cache` feature is off" — WRONG

`apps/hydra-core/Cargo.toml:55-57` sets `features = ["bundled", "functions"]` with
**no `default-features = false`**. In `rusqlite-0.38.0/Cargo.toml`:

```
[features]
cache = ["hashlink"]
default = ["cache"]
```

so defaults apply and **`cache` is enabled**. `Cargo.lock` confirms it: the
`rusqlite 0.38.0` entry lists **`hashlink`** among its dependencies — that
dependency only appears when `cache` is on. `src/cache.rs` is therefore compiled
(`use hashlink::LruCache`).

What *is* true: **`prepare_cached` is never used** — `grep -rn prepare_cached apps/
crates/` returns **0** hits. So no statement is cached in practice; every
`tx.query_row` / `tx.execute` prepares and finalizes its own statement.

Two consequences the analysis gets wrong:

* the stated *reason* ("feature off") is false; the behaviour is "API available,
  unused";
* the *remedy cost* is false: `prepare_cached` needs **no new dependency** and no
  feature change — `hashlink` is already linked into the binary. The only cost is
  the code change plus its review.

**Record the fix explicitly** in the analysis: either say "`prepare_cached` unused
although the feature is enabled by default features", or, if dropping the
dependency is really wanted, add `default-features = false` and re-measure — a
separate product-wide decision, not this analysis's scope. Do not leave "cache off"
in a doc that will justify a change.

## 2. "One fsync per transaction" — true for the WAL commit sync, over-stated as a total

The commit path is as described: one `db.run` → one `Transaction` → one
`tx.commit()`. From the vendored `sqlite3.c`:

* `walFrames(..., isCommit=1)`: `if( isCommit && WAL_SYNC_FLAGS(sync_flags)!=0 )`
  → **one `sqlite3OsSync(w.pFd, …)` on the WAL file** (`~:70927-70945`). The comment
  above it is explicit: padding and syncing "only occur if this set of frames
  complete a transaction and if PRAGMA synchronous=FULL".
* `unixSync` → `full_fsync(h, isFullsync, isDataOnly)`; with `SQLITE_SYNC_NORMAL`
  and not data-only this is a plain **`fsync()`**.

So "one fsync at commit" is right. But it is **not** "exactly one fsync per TX":

* `wal_autocheckpoint=1000` (`db/mod.rs:51`) runs a **passive checkpoint** on a
  commit that pushes the WAL past 1000 frames. `walCheckpoint` syncs **both**
  `pWal->pWalFd` and `pDbFd` when `CKPT_SYNC_FLAGS != 0` — and with
  `synchronous=FULL`, `pPager->walSyncFlags` sets both halves
  (`walSyncFlags = syncFlags<<2; if fullSync { |= syncFlags }`, `~:62566-62568`).
  A checkpointing commit therefore costs ≥3 syncs, not 1.
* the *count* of checkpointing commits is not measured, so "1 fsync/TX" cannot be
  converted into "fsync cost = 175.7 ms".

**Also:** timing cannot prove fsync dominance. §6 of the analysis says so, but its
table row "**1 fsync**" reads as measured. Label it: *one WAL fsync by source
construction; actual syscall count and time share UNKNOWN.*

## 3. "~690 statements per commit" — inventory is sound, the number is not

The per-row inventory checks out against `repository.rs`: 8 statements for a
non-terminal row (`resurrects` 3, `quota_exhausted` 1, `pinned` EXISTS 1,
`upsert_capture` SELECT 1 + write 1, `ensure_flow_stub` EXISTS 1), 12 for a
terminal row. Plausible, but **input-dependent**:

* it needs the **terminal/non-terminal ratio**, which is not measured (68.8 rows ×
  8 = 550; reaching ~690 needs roughly a third of rows terminal);
* `pinned()` runs a second query only when the flow is pinned — another unknown;
* per-commit statements (retention SELECT, cursor upsert, transaction begin/commit)
  are not in the 8/12 inventory;
* `quota_exhausted`/`pinned` can **short-circuit** the row, removing the remaining
  6 statements for it.

So ~690 is an **upper-bound hypothesis consistent with the observed mean** — do not
let it become "690 deterministic statements" downstream.

Instrumentation caveat: `sqlite3_profile` "is invoked as each SQL statement
finishes" (`sqlite3.c ~:3851`) — **top-level statements only**; trigger statements
are not reported separately. Fine here (Core's writes are direct), but call it a
top-level-statement count, not total SQL.

## 4. Minimal discriminating measurement (recommended, still not authorised)

The cheapest test needs **no product change and no new feature**:

1. **Sweep A/B as proposed** (8 commits × rows ∈ {8,32,68,128,256}; 256 rows ×
   commits ∈ {1,2,4,8}) on a temp DB, timings **printed** in an `#[ignore]`d test,
   never asserted. Two slopes separate per-row from per-commit cost.
2. **Add one axis the analysis lacks:** repeat the sweep at `synchronous=FULL` and
   at `synchronous=OFF` on the ephemeral test DB only. The delta is the sync
   contribution, measured directly — far cheaper and more honest than counting
   syscalls, and it changes no product pragma.
3. **If statement counts are wanted:** `trace = []` really is zero new crates, so
   `Connection::profile` costs one Cargo word. Since `cache` is already on (§1),
   `prepare_cached` on the 8 hot strings needs no dependency work either — measure
   it, do not assume it.

Do **not** pick an optimisation from the current numbers. Both candidate levers
(fewer rows per commit vs fewer statements per row) remain live, and §2's fsync
share is still unmeasured.

## 5. Non-claims

No product change, no optimisation, no claim that fsync or statement preparation
dominates, no Gate 3 verdict. The r13 probe-selection failure is the blocking
measurement issue and is separate from this analysis.
