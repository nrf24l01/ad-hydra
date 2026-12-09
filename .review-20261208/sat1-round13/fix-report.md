# Fix round 13 — D6: the out-of-scope scan can complete on a legitimate burst

**Status: D6 fixed. The gate keeps its claim and its fail-closed behaviour; it is
now *achievable* on production-shaped data.** SAT-1 runtime is NOT approved and
was NOT run by this round. Run-3 evidence is preserved as produced and is not
re-litigated: **30 PASS / 0 FAIL / 2 NOT RUN** stands.

- **Repository:** `/home/Technik12345/vscodeprojects/ad-hydra`
- **HEAD:** `11cb3d64fa8eade6c948bd65c7c8fa823bee491a` (unchanged)
- **Input evidence:** `/tmp/opencode/team1-sat1-run3-20261209-c66e3366/`
- **Scope:** only `tests/operator/guard-resilience/` + this package. **0 tracked
  modifications** attributable to this task. No build, Git write, VM/SSH/network/
  socket/BPF/Hydra/capture/netns/mount operation. Pure offline tests.
- **Changed:** `verify_saturation.py` (the D6 fix), `saturation_lib.sh`,
  `driver.sh`, `test_saturation.py`, `test_shell.sh`, `README.md`.
- **Unchanged (byte-identical):** `saturate.py`, `kernel_counters.py`,
  `guard_pair.py`, `resource_lib.sh`, `evidence/host-snapshot.sh`,
  `test_guard_pair.py`, `test_selftest.py`, `selftest/run_selftest.py`,
  `test_host_snapshot.sh`, `test_producer_integration.sh`.

---

## 1. D6 — verified in source and reproduced

`scan_out_of_scope` capped each flow at `MAX_MESSAGE_PAGES_PER_FLOW = 8` pages
(800 messages at `page_size = 100`). Run 3 had one legitimate flow with **15,429
messages**, so `artifacts/flows.json` recorded:

```json
{"complete": false, "pages": 11, "flows": 3, "messages": 812,
 "unscanned_flows": 1, "reason": "message pagination cap reached; 1 flow(s) not fully scanned"}
```

`sat_out_of_scope_untouched` was therefore **NOT RUN** — correct, but
structurally unreachable on any successful `spool_cap` run.

**Reproduced before the fix** (`logs/red-d6-production-shape.log`), same shape,
4 flows:

```
MAX_MESSAGE_PAGES_PER_FLOW = 8
MAX_TOTAL_MESSAGE_PAGES    = 2048
page size                  = 100 -> per-flow capacity 800 messages
scan_out_of_scope(production shape) -> {"captured": null, "complete": false,
  "flows": 4, "messages": 814, "pages": 12, "unscanned_flows": 1,
  "reason": "message pagination cap reached; 1 flow(s) not fully scanned"}
complete = False | unscanned_flows = 1
```

## 2. The API exposes no size — read, not assumed

`apps/hydra-core/src/modules/traffic/repository.rs:157-161`:

```rust
pub struct Page {
    pub items: Vec<Value>,
    pub next_cursor: Option<i64>,
}
```

and `contracts/openapi.yaml` `Page` requires only `items` (`next_cursor` is
`integer|null`). The handler `messages` (`modules/traffic/http.rs:83`) returns that
`Page` unchanged. `next_cursor` is `Some(rows[limit-1].0)` only when another row
exists — it says **"more exists"**, never **"how much"**. There is no total and no
per-flow message count, so the scan cannot ask the API for the size.

## 3. The new per-flow allowance and how it is derived

The only sound upper bound on one flow's message count is the observed **durable
sequence**: it is a global, monotonically increasing row id, so no single flow can
hold more messages than the whole database.

```python
MESSAGE_PAGE_MARGIN = 2
MAX_SCAN_SECONDS = 600

def message_page_allowance(durable_seq, page_size=100):
    if not isinstance(durable_seq, int) or isinstance(durable_seq, bool) or durable_seq <= 0:
        return MAX_MESSAGE_PAGES_PER_FLOW          # conservative floor, fail-closed
    pages = -(-durable_seq // page_size) + MESSAGE_PAGE_MARGIN
    return min(pages, MAX_TOTAL_MESSAGE_PAGES)
```

For run 3's `durable_seq = 15,446`: `ceil(15,446 / 100) + 2 = 157` pages =
**15,700 messages per flow**, which covers the 15,429-message flow with 271
messages of headroom.

**Wiring.** `sat_scan_durable_bound` takes `max(T1 durable_seq, T2 durable_seq)`
(conservative; an unreadable state contributes nothing) and `sat_flows_scan`
forwards it as `verify_saturation.py flows --durable-seq`. With no observed
sequence the fixed 8-page floor still applies, so any other caller is unchanged
and fail-closed.

## 4. Proof the gate can now PASS on production-shaped data

`logs/green-d6-production-shape.log` — the real `scan_out_of_scope` against a fake
Core that pages exactly like the real endpoints (cursor = last seq of the page, so
no row is skipped), with the measured run-3 shape:

```
message_page_allowance(15446)   = 157 pages -> 15700 messages/flow
scan -> {"captured": false, "complete": true, "flows": 4,
         "message_page_allowance": 157, "messages": 15443, "pages": 159,
         "reason": "", "unscanned_flows": 0}
gate  -> ('PASS', 'out_of_scope_port=21999 echoed=True captured=False scanned_flows=4 pages=159')
RESULT: complete=True captured=False gate=PASS
```

Every message is scanned (15,429 + 10 + 2 + 2 = 15,443), no flow is unscanned,
and `sat_out_of_scope_untouched` evaluates to **PASS**.

## 5. Still bounded, still fail-closed

- `MAX_TOTAL_MESSAGE_PAGES = 2048` is unchanged and caps the derived allowance.
- `MAX_SCAN_PAGES = 64` still bounds flow pagination.
- `MAX_SCAN_SECONDS = 600` (new) bounds the whole scan in wall-clock time, checked
  before every flow page and every message page; exceeding it returns
  `complete: false` with a reason naming the budget.
- Memory stays bounded: a page's items are counted, never retained.
- Hitting **any** cap — derived per-flow allowance, global page bound, flow-page
  bound or time budget — yields `complete: false`, and the caller reports
  **NOT RUN**. No short scan can claim completeness.

## 6. Detection semantics unchanged

```python
if (flow.get("upstream") or {}).get("port") == out_of_scope_port: captured = True
...
if (message.get("upstream") or {}).get("port") == out_of_scope_port: captured = True
if marker and marker in str(message.get("preview", "")): captured = True
```

The gate is untouched: `PASS` requires `complete && captured is False &&
fixture echoed`; a capture is `FAIL`; an incomplete scan is `NOT RUN`.

## 7. Run-3 observation recorded in the README (supporting evidence only)

All five lab flows carried `upstream_port = 21090`; none carried the out-of-scope
port `21999`. That is consistent with "out-of-scope never captured" and is now
documented in `README.md` §0g as **supporting evidence, not a substitute for the
complete scan** — the gate still requires `complete: true`.

## 8. Tests (RED first, then GREEN)

**RED** (`logs/red-test_saturation.log`, `logs/red-d6-production-shape.log`): the
production shape yielded `complete=false, unscanned_flows=1`, and the new test
failed with `AttributeError: module 'verify_saturation' has no attribute
'message_page_allowance'` (interface-missing).

**GREEN** — new coverage:

| Assertion | Suite |
|---|---|
| the derived allowance covers 15,429 messages (157 pages) | `test_saturation.py` |
| the allowance never exceeds `MAX_TOTAL_MESSAGE_PAGES` | `test_saturation.py` |
| no observed sequence → fixed floor (fail-closed) | `test_saturation.py` |
| the production-shaped scope completes, all 15,443 messages scanned | `test_saturation.py` |
| `sat_out_of_scope_untouched` can **PASS** on that scan | `test_saturation.py` |
| a flow beyond the allowance is incomplete / unscanned / no capture claim | `test_saturation.py` |
| an incomplete scan keeps the gate **NOT RUN** | `test_saturation.py` |
| an enormous sequence is capped by `MAX_TOTAL_MESSAGE_PAGES`; global bound still fails closed | `test_saturation.py` |
| the out-of-scope flow port is still detected; gate **FAIL** | `test_saturation.py` |
| the marker in a preview is still detected | `test_saturation.py` |
| an empty scope completes with `captured=False` | `test_saturation.py` |
| an exceeded wall-clock budget fails closed and names the budget | `test_saturation.py` |
| `sat_scan_durable_bound` = observed value, max(T1,T2), 0 when unreadable/absent | `test_shell.sh` |
| `sat_flows_scan` forwards `--durable-seq` only for a real observed bound | `test_shell.sh` |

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

All `EXIT=0`; `test_shell.sh` stderr 0 bytes; `py_compile` and `bash -n` clean;
`--dry-run` rc 0; `kernel_ring`/`resource` rc 3; no-confirm rc 2.

## 9. Mutation evidence (`logs/mutation-evidence.log`) — 8/8

Each mutation runs on a private `/tmp` copy, never the working tree.

```
MUTATION-PASS  M1 the fixed 8-page cap makes the production shape incomplete (the D6 bug)
MUTATION-PASS  M2 the global page bound is still enforced
MUTATION-PASS  M3 a short scan can never claim completeness
MUTATION-PASS  M4 an out-of-scope flow port is still detected
MUTATION-PASS  M5 the marker detection is still enforced
MUTATION-PASS  M6 the wall-clock budget really bounds the scan (its failure names the budget)
MUTATION-PASS  M7 the observed durable sequence is really forwarded to the scan
MUTATION-PASS  M8 no durable sequence is ever invented
```

## 10. Nothing forbidden was changed

Verified by value comparison against the pre-change snapshot: `SAT_QUOTA_BYTES =
8,388,608`, `SAT_SPOOL_BOUND`, `SAT_SEGMENT_MAX`, the probe pins
(`PROBE_CANDIDATE_SHA`/`SIZE`, `PROBE_HANDOFF_SHA`/`SIZE`), `TRUSTED_MANIFEST_SHA`/
`SIZE`, `PROBE_APPROVAL_REPORT_SHA`, `IDENTITY_REVIEW_SHA`,
`MAX_TOTAL_MESSAGE_PAGES` and `MAX_SCAN_PAGES` are all unchanged. The sampler
window, the `complete_window` requirement, the capability contract, the
privilege-drop mechanism, the 16-row preflight and every other gate's strictness
are untouched. The +374 B overshoot (8,388,982 vs 8,388,608) stays an observation;
the threshold was not moved.

## 11. Package contents (verified — `sha256sum -c package-sha256.txt` passes)

```
fix-report.md  fix-review-package.md  prepost.diff  package-sha256.txt
diffs/        6 per-file unified diffs
pre/          pre snapshot (16 files) + pre-sha256.txt + pre-manifest.txt
              (reconstructed from fix-round12/full-source = the verified round-12
              tree, so it is byte-identical to fix-round12/post and the round-13
              RED test appears in the post diff)
post/         post-sha256.txt + post-manifest.txt
full-source/  full current tree (16 files, verified identical to the worktree)
logs/         RED (2), GREEN (7), production-shape before/after, mutation, summary
mutation/     run-mutations.sh (runnable from the package)
```

## 12. Remaining limitations

- `host_attestation_operator` stays NOT RUN (external), so a rerun still exits 3.
- The allowance is derived from the observed durable sequence, so a run whose
  durable sequence grows by more than `MESSAGE_PAGE_MARGIN × page_size` (200)
  messages *after* the T2 sample and before the scan would still fail closed
  (NOT RUN) rather than pass on a short scan. That is the intended direction.
- No self-approval: **READY FOR INDEPENDENT REVIEW**, not accepted.
