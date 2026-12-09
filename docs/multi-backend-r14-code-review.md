# r14 live committed-ID coalescer — independent spec + quality code review

Date: 2026-12-03. Read-only review of the implementation report, design, plan, the
prior design review, the five source files, `DECISIONS042` and
`/home/Technik12345/.r14/hydra-r14-code.diff`. No source, feature, operator, parser,
Hydra, fixture, SSH, network, runtime, cgroup, Cargo, build, subagent, commit or push
action was taken. This file and a machine copy under `~/.r14/review/` are the only writes.

**Verdict: APPROVE BUILD of the exact source manifest
`760f02c5adbe605661fd3866cb94bb163af2d53d7faa7738636d7930c34facb0` (553 inputs). No code
blocker found. Two Important *bundle-evidence* findings (I1, I2) must be closed before
this bundle is archived as review-complete; neither changes the binary.** The cache is a
correct bounded performance filter; the DB remains authoritative and no first-seen event
is suppressed.

## 1. Frozen scope — exactly five source files

`python3 scripts/source-manifest.py --check 760f02c5…` → **OK**, 553 inputs. Baseline
`4700cb1a…` is 551. The manifest delta is exactly:

| File | Bytes | State | Git blob |
|---|---|---|---|
| `apps/hydra-core/src/modules/traffic/ingest/committed_ids.rs` | 6 630 | new | `4560c8c` |
| `apps/hydra-core/src/modules/traffic/live_cache_tests.rs` | 25 335 | new | `5566517` |
| `apps/hydra-core/src/modules/traffic/ingest/mod.rs` | 4 741 → 4 809 | modified | `9350469` |
| `apps/hydra-core/src/modules/traffic/mod.rs` | 1 043 → 1 078 | modified | `948d1e3` |
| `apps/hydra-core/src/modules/traffic/repository.rs` | 96 881 → 106 720 | modified | `9c213bb` |

`repository.rs` final SHA-256 is `dce382a4…`, matching the final manifest and the working
tree. No `Cargo.toml`/`Cargo.lock`, `contracts/`, migration, Proxy, frontend, queue,
worker, fsync/WAL or gate file changed. `HEAD` remains `ff6a2ae`; the two new files are
untracked and the three edits are unstaged — no commit or push exists.

## 2. Spec compliance

| Requirement | Result |
|---|---|
| Core-only, no new process/crate/dependency | Pass — five files under `modules/traffic`; manifest shows no Cargo change |
| All state bounded | Pass — 32 768-entry FIFO, one `Arc<str>` per unique ID, no TTL, no unbounded queue |
| DB remains authoritative | Pass — cache populated only after `tx.commit()`; eviction falls back to `UNIQUE(event_id)` |
| No proto/OpenAPI/API/config/status change | Pass — no contract or handler surface touched |
| `commit_durable`/ACK/capture/reparse untouched | Pass — cache is `Prepared::Legacy` + live only; `commit_durable` has no cache reference |
| `unsafe_code = "forbid"` | Pass — no `unsafe`; workspace lint unchanged |
| No secrets/payload retained or logged | Pass — key is `event_id` only; poison logging is the pre-existing error line |
| D1 prepare-first, poison preserved | Pass — `prepare` runs for every capped event before the cache filter |
| D2 explicit bounded extension | Pass — `DECISIONS042` states the known-ID suppression window and that it is not existing semantics |
| No SLO/gate claim | Pass — report/ledger state r12 39.058 s FAIL, r13 UNMEASURED, r14 NOT RUN |

`DECISIONS042` is appended after the existing `DECISIONS041`; the diff appends at the
tail and does not overwrite a prior decision. The operator stage script
(`scripts/multi-backend-team1-stage.sh`) reads a build manifest's `source_head` and
binary hashes and has no hardcoded 551/4700/760f value, so the r14 build manifest is
schema-compatible without a stage-script change.

## 3. Code correctness

* **Order is D1-correct.** `ingest` keeps `ensure!(len <= 256)` first, runs the existing
  `prepare` loop for every event (`repository.rs:297-317`), then takes the cache lock only
  for the prepared-row filter (`:321-337`). Malformed reuse therefore stays `rejected` and
  keeps the `proxy_client` `indexing_dropped`/poison path.
* **M1 is carried.** `front_duplicates` is seeded into the closure's `IngestResult`
  (`:360,376-381`) and authoritative drops are added to the same field; the all-cached
  return also carries it (`:339-345`). A mixed `[cached A, new B]` batch reports the hit.
* **Authoritative re-check is inside the serialized section.** It runs in the `db.run`
  closure under the connection mutex, before `db.transaction()` (`:360-383`). If nothing
  remains, it returns without SQL/retention (`:378-381`). The loser of a concurrent race
  therefore cannot open a second transaction.
* **Only persisted IDs are published.** For each `Prepared::Legacy` row the delta
  `accepted + duplicates` is measured around `ingest_legacy` (`:391-410`); rejected,
  refused, stale and pinned rows do not increment either and are not cached. Capture rows
  are never cached. Insert happens after `tx.commit()?` while the connection lock is held
  (`:444-458`), so a rollback/error skips it and a concurrent waiter sees the ID.
* **Lock order is safe.** Connection → cache only on the authoritative path; the front
  filter takes the cache alone and releases before `db.run`; `prepare`/projection and
  `.await` never run under the cache guard. Poison is recovered with `into_inner()`; no
  panic path in the cache code. `with_runtime` clones the same `Arc<Mutex<…>>` (`:238-250`).
* **The collection is bounded and exact.** `insert` rejects empty/`>128` bytes, does not
  refresh FIFO on re-insert, evicts oldest at capacity, and shares one `Arc<str>` between
  set and queue (`committed_ids.rs:42-66`). `estimated_bytes` includes the Arc header,
  set slots plus control byte and queue slots (`:83-89`); measured 3 203 072 B typical
  (36-byte) and 6 217 728 B worst case (128-byte), not an RSS promise.
* **Error paths are negative-cache-free.** Semaphore-busy never reaches the closure; the
  injected failure is before `tx.commit()`; a rollback caches nothing; the one-shot hook
  uses `swap(false)` and the barrier self-clears. No first-seen ID can be a hit.

## 4. Test quality

The log at `~/.r14/logs/core-lib-tests.log` shows **440 passed, 0 failed, 1 ignored**
(the pre-existing cgroup/sandbox test). `committed_ids_` is 8/8; the new
`live_cache_tests` module has 23 tests. The coverage is the right shape:

* **M1:** mixed cached+new `(1,1,0)`, repeated `(0,2,0)`; mixed cached+new+poison
  `(1,1,1)` then `(0,2,1)`.
* **D1:** a malformed reuse of a committed ID stays `(1,0,1)`, writes no row, and is
  still rejected on retry; the healthy neighbour is cached.
* **D2:** the retention event-row delete suppresses the known ID (`(0,1,0)`, no SQL), and
  FIFO eviction re-enables the DB path and re-inserts (`accepted == 1`).
* **Concurrency:** the barrier is a genuine both-miss race — both futures pass the front
  filter, wait, then serialize on the connection; `tx_attempts == 1`, outcomes
  `{accepted, duplicates} == {1,1}`, one flow row. Both futures are awaited by
  `tokio::join!`; the only timeout is a 5 s non-blocking check after the barrier clears.
  No timing-based assertion can make it flaky.
* **Isolation and bypass:** clones share, separate instances do not; capture and
  `commit_durable` never populate the cache; empty/all-rejected skip `db.run`; SSE order is
  preserved and a hit publishes nothing; eviction falls back to SQL dedup.

Minor test gaps (not blockers): no test poisons the cache mutex to exercise `into_inner()`;
no test for `CommittedLiveIds::new(0)` clamping to 1. Both are structurally evident.

## 5. Important findings (bundle evidence, not code)

**I1 — the code diff is against `HEAD`, not the 4700 baseline.** `repository.rs`'s diff
base is `568a227` = `HEAD:…repository.rs` (89 554 B), while the 4700 baseline is 96 881 B
and the final is 106 720 B. The diff therefore re-adds pre-existing r12 consumer-probe
work (`consumer_probe`, `probe_trace`, `probe_frame_tests`, the `commit_durable` probe
calls) and `DECISIONS041`, none of which is r14. The r14 `repository.rs` delta is the
cache code (~9.8 KB), and the manifest delta is the exact scope proof. **Minimal fix:**
regenerate the bundle diff against the 4700 snapshot, or label it "cumulative HEAD diff"
and add a five-file r14-only diff. Do not attribute the probe hunks to r14.

**I2 — clippy/fmt evidence predates the final test file.** `clippy.log` is 22:02:10;
`live_cache_tests.rs` is 22:06:20 and grew from 21 429 B (22:05 after-fmt manifest) to
25 335 B. The 22:10 test run compiles the final file, so compilation is proven, but
`clippy --all-targets` and `fmt --check` on the final 23-test file are not in the saved
logs. **Minimal fix:** re-run `cargo fmt --all -- --check` and
`cargo clippy --locked --workspace --all-targets -- -D warnings` on the exact 760f tree
before release. No source change is expected; the added tests use the existing style.

## 6. Minor findings

* **M1 — green snapshot is pre-fmt.** `repository.rs.green` is `2ffe952e…` (106 746 B)
  while the final is `dce382a4…` (106 720 B). The only delta is a rustfmt line join in
  `fail_next_commit_for_test`; the RED logic is identical. The "byte-identical restore"
  claim is true for the pre-fmt file; the RED logs are described but not saved. State
  "pre-fmt" or save the RED logs.
* **M2 — retention test is narrower than its name.** `live_cache_hit_after_retention_flow_delete_suppresses_reinsert`
  deletes only `traffic_events_zstd` rows; the real `retention.rs:73` flow-eviction branch
  also deletes messages and the flow row. The cache hit is independent of the flow row, so
  the behavior is proven, but rename the test or extend the delete to the full branch.
* **M3 — stale comment.** `proxy_client/mod.rs:82-86` still says v1 replaces the live
  broadcast; the duplicate finding and this change rely on it *adding* a second copy. The
  report flags it as a follow-up; do not silently fix it inside this isolated patch.
* **M4 — ledger label.** `docs/multi-backend-progress.md` and report §9 present
  `hydra-r14-code.diff` as the r14 diff; it is cumulative (I1). Correct the label.
* **M5 — unsaved command logs.** Report §6 items 6–8 (`--no-run`, architecture,
  contracts) have no saved logs; the clippy workspace build covers the Proxy compile, and
  the two scripts are static. Optional to save them.
* **M6 — filtered-test count is off by two.** Report §6 says `live_` **48** (23 new + 25
  pre-existing); the final log has **50** test lines containing `live_` (23 new
  `live_cache_tests` + 27 pre-existing). The full-suite 440/0/1 result is unaffected;
  correct the count to 50.

## 7. Not claimed

No 8 s/15 s/60 s/90 s change, no gate verdict, no latency or throughput number, no
projection-cost claim (D1 keeps projection on a hit). Gate 3 remains **FAILED at r12's
39.058 s**; r13 is **UNMEASURED**; r14 is **NOT RUN**; M2–M7 stay blocked. No SQL
statement-cache optimisation is mixed into this patch.

## 8. Recommendation

**Approve the build of exact `760f02c5…`.** Close I1 (diff scope) and I2 (fmt/clippy on
the final test file) in the bundle before archiving; they are evidence corrections, not
source changes. The code, tests, memory bound, D1/M1/D2 semantics and the no-runtime
claims are consistent with the manager's ruling.
