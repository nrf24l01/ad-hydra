# r13 operator readiness — consumer-probe parser (r12 + r13)

Date: 2026-12-03. **Parser-only preparation, validated against the frozen r13 source.**
No Rust edit, Cargo, build, SSH, cgroup write, Hydra, fixture or network was run.

Inputs: the frozen implementation
[`r13 implementation`](multi-backend-r13-implementation.md), the approved design
[`r13 live-ingest design`](multi-backend-r13-live-ingest-design.md) §6, and the actual
Rust formatter `apps/hydra-core/src/modules/traffic/ingest/consumer_probe.rs` +
`infrastructure/proxy_client/capture.rs` (`Writer::flush_live`).

Gate 3 remains **FAILED at r12's 39.058 s** median (60 s ceiling passed,
`integrity_verified=1`, 7 848 requests, 0 errors). **r13 has NOT been run.** No fix is
claimed and the r12 kernel smoke is not repeated for a parser-only change.

## 1. Frozen r13 source identity

| Item | Value |
|---|---|
| r13 canonical source | `4700cb1a86edccfd94fe0e94827e5380b936848c8501ad9269066b35ebc219fb` |
| inputs | **551** (r12: 550; `capture/live_batch.rs` added) |
| changed files | `capture.rs`, `capture/tests.rs`, `db/mod.rs`, `ingest/consumer_probe.rs` + the new `capture/live_batch.rs` |
| Core lib | 409 passed / 0 failed / 1 ignored |
| r12 canonical (immutable history) | `4328b715e13fe6d9ff3724fd2d49c45f4fcf60f4b6f5e0d60c257e359c69b37a` |

The parser does **not** hardcode either hash. Identity comes from the packaged
artifact's `provenance.json`, passed with `--expect-hash`.

## 2. The actual contract, derived from source (not from a fixture)

The validation harness (`validate_parser_contract.py`) reads `consumer_probe.rs` and
derives the schema instead of trusting a hand-written sample. Everything below is what
the source says, confirmed mechanically.

**Phase totals** (`View::phases`, `Phase::ALL`): all nine print `name=us:N` and `live`
keeps its name — the total is unchanged in name, unit and meaning.

| phase total | r12 | r13 |
|---|---|---|
| `live=us:N` | per-event sum | per-flush sum (**same name, same unit**) |
| the other eight | unchanged | unchanged |

**Histograms** (`View::histograms` iterates `Phase::ALL` then appends `cycle`,
`commit_events`, `commit_rows`), `Phase::hist_name()` maps `Live -> "live_batch"`:

```
recv_wait[ms]  merge[us]  apply_loop[us]  live_batch[ms]  prepare[us]
tx[ms]  index[us]  ack_rpc[ms]  ack_local[us]  cycle[ms]
commit_events[count]  commit_rows[count]
```

- **12 histograms in both revisions.** `live` is **replaced** by `live_batch` in the
  `Live` slot (index 3), never appended and never added alongside.
- `Phase::unit()` gives `live_batch` **milliseconds** (`RecvWait | Live | Tx | AckRpc =>
  Millis`); every other unit is unchanged.
- `Phase::Live.as_str()` is still `"live"`, so the phase total and the histogram can no
  longer be confused.

**Counters** (`View::counters` format string, 16 in order):

```
events_delivered batches_delivered tx_commits chunk_commits epoch_reset_commits
zero_row_commits commit_failures rows_accepted delivered_events_in_commits
live_events live_ingested live_batches ack_calls ack_failures uncommitted_cycles
unfinished_cycles
```

`live_batches` is the one new counter, sitting between `live_ingested` and `ack_calls`.
`live_events` and `live_ingested` are **unchanged per-event counts**.

**Parser agreement, asserted mechanically:** the derived r13 histogram set, r12
histogram set, all units and all 16 counters match the parser constants exactly, and
the count is 12 in both revisions.

## 3. Semantics confirmed from `Writer::flush_live`

```rust
if live.is_empty() { return true; }        // empty: no span, no count
let events = live.take(); let count = events.len();
probe.phase(Phase::Live);                  // opens the batch span
let ingested = self.traffic.ingest(...).await.is_ok();
for _ in 0..count { probe.note_live(ingested); }
probe.note_live_batch();                   // counts flushes, unconditionally
probe.phase(Phase::ApplyLoop);             // closes the span -> one histogram sample
```

| Case | Histogram | `live_batches` | `live_events` / `live_ingested` | Parser |
|---|---|---|---|---|
| normal flush | +1 sample | +1 | +N / +N | `OK` |
| **empty** flush | none | none | none | `OK` (0 == 0) |
| **failed** flush (`ingest` Err) | +1 sample | **+1** | +N / **+0** | `OK` (1 == 1) |
| abort **before** `note_live_batch` | none | none | none | `OK` |
| abort **between** `note_live_batch` and `phase(ApplyLoop)` | **none** | **+1** | +N / +N | **`MISMATCH` → SCHEMA_PENDING** |

That last row is a real, narrow window: `note_live_batch()` precedes
`phase(ApplyLoop)`, so an abort in between increments the counter without closing the
span. The implementation report says an interrupted flush "adds neither"; by source
order that holds only **before** `note_live_batch`. The parser does not hide it — it
reports `MISMATCH` and `SCHEMA_PENDING`, never a false pass.

**`live_ingested` is not committed rows.** `note_live(ingested)` adds one per event
when the batch's `ingest` returned `Ok`, and `ingest` returns `Ok` even when it
internally rejects poison events (`rejected = n`). So `live_ingested` counts event
**attempts that succeeded at the batch level**, including poison, and a whole-batch
failure moves N events to `live_events - live_ingested`. Live rows were never part of
`rows_accepted`/`tx_commits` and still are not. The parser reports the two separately
and manufactures no `rows == live_ingested` claim.

## 4. Validation results (actual source + actual emission)

| Log | Mode | Histogram | Denominator | Check | Histograms | Schema |
|---|---|---|---|---|---|---|
| **actual r13 emitted line** | r13 | `live_batch[ms]` | `live_batches` = 1 | **OK** | 12 | READY_DECLARED |
| **real r12 attempt-4 raw** | r12 | `live[ms]` | `live_events` = 15 148 | **OK** | 12 | READY_DECLARED |

The r13 line is the **verbatim** string emitted by
`probe_reports_event_counts_and_one_batch_sample_per_flush`
(`live=us:7 … live_events=8 live_ingested=8 live_batches=1 … live_batch[ms]:[1,0,…]`).
Parsed: `live_events=8`, `live_batches=1`, `histogram_count=1`, `live` total `7 µs`,
average `0.875 µs/event`, no unknown fields, `PARSED`.

The r12 log reproduces the published numbers exactly: `live_events=15148`,
`live_us=82 856 659`, histogram sum `15 148`, average **5 469.81 µs/event**
(= 5.470 ms/event). **R12 regression holds on real data.**

The fixture is no longer a design approximation: `histograms_block_batch` now places
`live_batch` in the `Live` slot, and `ACTUAL_R13_EMITTED_FINAL` /
`ACTUAL_R13_EMITTED_SNAPSHOT` are the verbatim emitted strings.

## 5. Tests — 86, zero skips

```
normal:  Ran 86 tests  OK   (exit 0)
-O:      Ran 86 tests  OK   (exit 0)
skips:   0 in both
```

New `ActualR13Emission` coverage (6 tests): the verbatim emitted final line; the
`live_batch` slot position; the emitted snapshot classifies as snapshot (not final);
empty flush adds neither span nor count; failed flush keeps one batch and its span;
`live_ingested` is not committed rows. The earlier `LiveMetricRevisions` coverage
(r12 legacy, r13 batch, both-histogram and mixed rejections, missing denominator,
mismatch, average labelling, cross-revision equality) is preserved.

Logs: `logs-unit-tests.txt`, `logs-unit-tests-O.txt`; machine-readable contract and
sample results: `validation.json`; harness: `validate_parser_contract.py`. The
abort-window case (`live_batches=1`, histogram sum `0`) is proven by
`verify_doc_and_abort.py` to report `MISMATCH` / `SCHEMA_PENDING`.

## 6. Frozen parser and evidence pins

| File | SHA-256 |
|---|---|
| **`parse_consumer_probe.py` (frozen)** | **`312ebce71aa765d214019e9cda4533bf5bdf8fd6e7a73a4972318749971df143`** |
| `tests/fixtures_actual.py` | `a48ec2b936df47b7cd0c40f7ee89806a7515fd4e0e4938e9f97f417254c3f19e` |
| `tests/test_parser_actual.py` | `af581e1e7db5248f53732015b69292ab823ecf9afaf18683114ff1e36d42f061` |
| `logs-unit-tests.txt` | `f47f863c8c76e6960d0e42a3eac4ad70aaa7dc9fb9c9ef79230c76877b415040` |
| `logs-unit-tests-O.txt` | `9273533e04da7857a8036a30e64672d2b0b3d70c6187c0bd33120a6ad9ed2444` |
| `validation.json` | `c9ae55c2ee5df71586b7008c741aa0a552e3585a7ed7e649202f48692a158564` |
| `validate_parser_contract.py` | `fe151b6faf4638f211be215c0308ba4180fc66079e6cb16925af900edabd956a` |
| `verify_doc_and_abort.py` | `aa73ba054008c50602b9540a1822745fc0c62954f1a307d91f81c731a35729dd` |

The parser is **byte-identical** to the revision the owner already exercised
(`312ebce7…`): source validation required **no parser change**. Only the fixtures and
tests were brought to the actual formatter shape.

**Location and environment deviation.** `/tmp` is at its per-user quota (`EDQUOT`; a
1-byte write produces a 0-byte file), so nothing could be written there. The read-only
parser bundle `/tmp/opencode/hydra-r13-operator-prep/` was read in place; all new
evidence is on disk-backed `/home/Technik12345/.r13/operator-prep-validation/`. No
user or artifact data was deleted and no failed write was retried.

## 7. Approved files reused byte-identical (not modified)

| File | SHA-256 | Status |
|---|---|---|
| `run_gate.py` | `5cf4cca9e00fc12255c550f6b595dad651e3fef42dab70535eed485ba16d523f` | unchanged |
| `verify.py` | `a72f7fdd5a0121ec9ea8e4dd677f3f6d32c3851a28e896aaeb40b485e4f2198c` | unchanged |
| `lib_common.py` | `6ce8a0f300e7302861ba8baacb2646b17b5efa6eb273878d30310d02a88a2a6e` | unchanged |
| `cgroup_exec.py` (wrapper) | `67a9f3064d2181dbd2218ad84f68f5ee7a296891747af675810ff655b249b47f` | unchanged |
| `lab_launch.py` | `2100ae2c3b477aaa81481e889f085441a9730453bf03df2258a531753699b117` | unchanged |
| `lab-launch-manifest.json` | `eff378bc4fb0addd304101bc44ae86dcf56e3f7733038f9980ab6995bce4e395` | unchanged |
| `smoke_cgroup_cleanup.py` | `5dcddf35ebff8a005a1b21a33495635efec7f1fd656b6150138e3ea7ded94d05` | unchanged |

No plumbing rewrite: `run_gate.py`, `verify.py`, `lib_common.py`, `stage.py`,
`evidence.py`, `prodcheck.py`, the launcher and the wrapper are unchanged because
attempt 4 proved the full chain end to end. **Only the parser differs from r12**
(r12 `6b4fdcc6…` → r13 `312ebce7…`), and it is a superset that still parses r12.

## 8. Next: r13 operator composition plan (pointer, not executed)

The r13 operator bundle is **not assembled here**; this is the plan for the separate
build task, after the r13 binary build is reviewed.

**Source of each runtime file**

| Group | Files | Origin |
|---|---|---|
| unchanged approved runtime | `run_gate.py`, `verify.py`, `lib_common.py`, `stage.py`, `evidence.py`, `prodcheck.py`, `cgroup_exec.py` | r13 build output (same hashes as r12) |
| **replaced** | `parse_consumer_probe.py` | **`312ebce7…`** (this revision) |
| tests | `tests/*` | r13 build output; parser tests from this revision |
| launcher | `lab_launch.py` + manifest | `2100ae2c…` / `eff378bc…`, unchanged |
| smoke | `smoke_cgroup_cleanup.py` | `5dcddf35…`, unchanged |

**Composition rules**

1. New r13 operator directory (e.g. `/tmp/opencode/hydra-r13-operator-prep/`), not an
   edit of the r12 directory.
2. **Distinct directories preserved:** source root (`--run-dir`), operator dir
   (`--bundle`), artifact root — the corrected receipt chain from attempt 4. Do **not**
   reintroduce the old `run_gate.py` `71419c47…` or a parser that only understands r12.
3. `verify.py` must still emit `checks.artifact.paths` (`artifact_root`, `source_root`)
   and the 8 absolute-path objects; `read_verify_receipt` → `verify_staged_objects` →
   `run_gate.main()` unchanged.
4. **No r13 kernel cleanup smoke is needed for this change:** the parser and the live
   SQL batching do not touch `cgroup_exec.py` or the launcher. The attempt-2 smoke proof
   stands; do not repeat it.
5. **Do not modify the r12 artifact or restamp any old source/binary.** The r12
   `provenance.json` `1605dee5…`, handoff `d6b67242…`, Core `8ad3b2f7…`, Proxy
   `a42da889…` and source `4328b715…` remain immutable history.
6. **New metadata only after the binary build review:** the r13 main transfer manifest
   and the external closure must be regenerated from the *built* r13 tree. The parser
   hash change alone will move the manifest; pinning it now would pin an intermediate
   state. The 551-input canonical is the build's output, not this task's.
7. The r13 runtime gate must still use the unchanged recipe and gates (8 s metadata /
   15 s median / 60 s ceiling / 90 s publication wait, reason, RSS, integrity).

## 9. Status

- **Parser: FROZEN and validated against the actual r13 formatter.** `312ebce7…`.
- **Actual schema: READY** — r13 `live_batch[ms]` per flush with `live_batches`,
  r12 `live[ms]` per event with `live_events`, 12 histograms each, nine phase totals
  unchanged, denominator cross-checked.
- **Not ready to run:** no r13 artifact/binary exists yet, and the r13 manifest/closure
  must be produced after the build review.
- **Gate 3: FAILED at r12's 39.058 s.** **r13: NOT RUN.**

## 10. Operator command (offline, after the r13 bundle exists)

```bash
python3 parse_consumer_probe.py <core-log> [<core-log> ...]
python3 parse_consumer_probe.py --expect-hash <r13-canonical-sha256> <core-log>
```

Read-only and pure text; it never starts Hydra, opens the DB, touches the network or
writes outside stdout. `--expect-hash` records the asserted identity; the authoritative
hash is the packaged artifact's `provenance.json`.

## 11. Non-claims

- No r13 fix, no throughput conclusion, no SLO pass, no r13 runtime result.
- `live[ms]` (r12, per event) and `live_batch[ms]` (r13, per flush) are never compared;
  only the cumulative `live` total and `live_events` are comparable.
- No per-event cost is inferred from a histogram distribution.
- `live_ingested` is not rows and not durability.
- No r12 artifact/source/proof was restamped; no Rust, Cargo, build, SSH, cgroup write,
  Hydra or network action was taken.
