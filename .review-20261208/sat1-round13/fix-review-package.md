# Fix round 13 — review package (D6)

Reviewer index for `fix-report.md`. **READY FOR INDEPENDENT REVIEW, not accepted.
No self-approval. SAT-1 runtime NOT approved / NOT run. Run 3's 30 PASS / 0 FAIL /
2 NOT RUN stands and is not re-litigated.**

## Base / workspace

- Repository: `/home/Technik12345/vscodeprojects/ad-hydra`
- HEAD: `11cb3d64fa8eade6c948bd65c7c8fa823bee491a` (unchanged)
- Input evidence: `/tmp/opencode/team1-sat1-run3-20261209-c66e3366/`
- Scope: `tests/operator/guard-resilience/` + this package. 0 tracked
  modifications attributable to this task. No build/Git write/VM/SSH/network/
  socket/BPF/Hydra/capture/netns/mount. Pure offline tests.
- Changed: `verify_saturation.py`, `saturation_lib.sh`, `driver.sh`,
  `test_saturation.py`, `test_shell.sh`, `README.md`.
- Unchanged (byte-identical): `saturate.py`, `kernel_counters.py`,
  `guard_pair.py`, `resource_lib.sh`, `evidence/host-snapshot.sh`,
  `test_guard_pair.py`, `test_selftest.py`, `selftest/run_selftest.py`,
  `test_host_snapshot.sh`, `test_producer_integration.py`-suite.

## D6 in one line

The per-flow message pagination allowance is now derived from the observed durable
sequence instead of a fixed 8 pages, so a legitimate 15,429-message burst flow can
be exhausted; the global page bound, the flow-page bound and a new wall-clock
budget all remain, and any cap still yields `complete=false` → **NOT RUN**.

## The API has no size (read, not assumed)

`apps/hydra-core/src/modules/traffic/repository.rs:157-161`:
`pub struct Page { items: Vec<Value>, next_cursor: Option<i64> }`;
`contracts/openapi.yaml` `Page` requires only `items`. `next_cursor` says "more
exists", never "how much". No total, no per-flow count.

## The allowance

```
allowance = min( ceil(durable_seq / page_size) + MESSAGE_PAGE_MARGIN,
                 MAX_TOTAL_MESSAGE_PAGES )
MESSAGE_PAGE_MARGIN = 2 ; MAX_TOTAL_MESSAGE_PAGES = 2048 ; MAX_SCAN_SECONDS = 600
```

`durable_seq = 15,446` → `157` pages → `15,700` messages per flow (the flow held
15,429). Without an observed sequence the fixed 8-page floor applies (fail-closed).

Wiring: `sat_scan_durable_bound` = `max(T1, T2)` durable →
`verify_saturation.py flows --durable-seq` → `scan_out_of_scope(durable_seq=...)`.

## Before / after on production-shaped data

Before (`logs/red-d6-production-shape.log`):

```
scan_out_of_scope(production shape) -> {"complete": false, "pages": 12,
  "flows": 4, "messages": 814, "unscanned_flows": 1}
```

After (`logs/green-d6-production-shape.log`):

```
message_page_allowance(15446)   = 157 pages -> 15700 messages/flow
scan -> {"captured": false, "complete": true, "flows": 4,
         "message_page_allowance": 157, "messages": 15443, "pages": 159,
         "reason": "", "unscanned_flows": 0}
gate  -> ('PASS', 'out_of_scope_port=21999 echoed=True captured=False scanned_flows=4 pages=159')
RESULT: complete=True captured=False gate=PASS
```

## Bounds and fail-closed behaviour retained

| Bound | Value | On hit |
|---|---|---|
| per-flow allowance | derived, ≤ 2048 | `complete=false` → NOT RUN |
| `MAX_TOTAL_MESSAGE_PAGES` | 2048 (unchanged) | `complete=false` → NOT RUN |
| `MAX_SCAN_PAGES` | 64 (unchanged) | `complete=false` → NOT RUN |
| `MAX_SCAN_SECONDS` | 600 (new) | `complete=false` → NOT RUN, reason names the budget |

Memory: page items are counted, never retained.

## Detection semantics unchanged

`upstream.port == out_of_scope_port` on a flow or a message, or the marker in a
message `preview`, still sets `captured = true`. The gate is untouched: `PASS`
requires `complete && captured is False && fixture echoed`; capture is `FAIL`;
incomplete is `NOT RUN`.

## Counts

| Suite | Round 12 | Round 13 |
|---|---|---|
| `test_saturation.py` | 359 | **380** |
| `test_guard_pair.py` | 49 | 49 |
| `test_selftest.py` | 20 | 20 |
| `selftest/run_selftest.py` | 8 | 8 |
| `test_shell.sh` | 156 | **164** |
| `test_host_snapshot.sh` | 30 | 30 |
| `test_producer_integration.sh` | 53 | 53 |
| **TOTAL** | **675** | **704** |

RED before GREEN: `test_saturation.py` failed on the production shape
(`complete=false`) and on the missing `message_page_allowance` helper.

## Mutation evidence — `logs/mutation-evidence.log` (8/8)

```
M1 the fixed 8-page cap makes the production shape incomplete (the D6 bug)
M2 the global page bound is still enforced
M3 a short scan can never claim completeness
M4 an out-of-scope flow port is still detected
M5 the marker detection is still enforced
M6 the wall-clock budget really bounds the scan (its failure names the budget)
M7 the observed durable sequence is really forwarded to the scan
M8 no durable sequence is ever invented
```

Reproduce from the repo root:
`bash mutation/run-mutations.sh tests/operator/guard-resilience "$PWD"`.

## Nothing forbidden changed

By value comparison against the pre-change snapshot: `SAT_QUOTA_BYTES` (8,388,608),
`SAT_SPOOL_BOUND`, `SAT_SEGMENT_MAX`, `PROBE_CANDIDATE_SHA`/`SIZE`,
`PROBE_HANDOFF_SHA`/`SIZE`, `TRUSTED_MANIFEST_SHA`/`SIZE`,
`PROBE_APPROVAL_REPORT_SHA`, `IDENTITY_REVIEW_SHA`, `MAX_TOTAL_MESSAGE_PAGES`,
`MAX_SCAN_PAGES` — all unchanged. Sampler window, `complete_window`, capability
contract, privilege-drop, 16-row preflight and every other gate's strictness are
untouched. The +374 B overshoot stays an observation.

## Reviewer checklist

1. Confirm only the six listed files differ; the rest byte-identical.
2. Confirm `repository.rs` `Page` has no total (the derivation's premise).
3. Confirm `message_page_allowance` is capped and fails closed without a sequence.
4. Confirm all four bounds still produce `complete=false` (M1/M2/M6).
5. Confirm detection semantics and the gate predicate are unchanged (M4/M5).
6. Confirm the gate PASSes on the production-shaped scan
   (`logs/green-d6-production-shape.log`).
7. Re-run the mutation script: expect 8/8.
8. Note `host_attestation_operator` stays NOT RUN → driver exits 3, not 0.

## Package contents (all present — `sha256sum -c package-sha256.txt`)

```
fix-report.md  fix-review-package.md  prepost.diff  package-sha256.txt
diffs/        6 per-file unified diffs
pre/          pre snapshot (16 files) + pre-sha256.txt + pre-manifest.txt
post/         post-sha256.txt + post-manifest.txt
full-source/  full current tree (16 files, identical to the worktree)
logs/         RED (2), GREEN (7), production-shape before/after, mutation, summary
mutation/     run-mutations.sh
```
