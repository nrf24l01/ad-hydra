# SAT-1 fix round 13 (D6) — independent harness review

Persisted by the parent architect on 2026-12-09 from the reviewer's returned content (reviewer shell
permission-denied, no write tool). Content verbatim.

**Verdict: `APPROVE_FOR_TEAM1_SAT1_RERUN`**

**Can `sat_out_of_scope_untouched` now legitimately PASS?** **Yes — on a complete scan.** Run-3
arithmetic (durable 15,446 = 15,443 messages + 3 flow-lifecycle records; big flow 15,429 msgs) fits
inside `message_page_allowance(15446)=157` pages = 15,700 msgs, and total scanned pages (~158) stay
far under the 2048-page global bound, so `complete:true` is reachable. This is **harness approval
only** — no runtime, saturation, loss or release claim.

## Blocking findings

**None.**

## Verification against the six points

1. **Derivation sound — OK.** Allowance = `min(ceil(durable_seq/page_size)+MESSAGE_PAGE_MARGIN, MAX_TOTAL_MESSAGE_PAGES)` (`verify_saturation.py:3224-3244`); `15446→157`, `10**7→2048`. **No total / per-flow count exists**: `Page{items,next_cursor}` (`repository.rs:156-161`), `next_cursor=rows[limit-1].0` only (`:592`), handler returns `Json<Page>` (`http.rs:82-94`), OpenAPI `Page` has only `items`+`next_cursor` (`openapi.yaml:4289-4302`). So the derivation is **not** unnecessarily loose. `durable_seq` is the spool durable record-count watermark; each record yields <=1 `traffic_messages` row (upsert by `message_id`), so total messages <= records = `durable_seq`, hence per-flow <= `durable_seq`. (README's "global monotonic row id" phrasing is loose — it's a record watermark, not Core's `seq` — but the numeric bound holds. An under-counted drain fails closed, never falsely PASSes.)

2. **Gate keeps its claim — OK.** `complete=True` only when flow pagination reaches `next_cursor is None` **and** every flow's messages reach `msg_after is None` (`:3288-3290,3344-3347,3369-3379`). Every cap returns `complete=False, captured=None` (`:3276-3297,3313-3368`). Gate: `complete is not True → NOT RUN` (`:2177-2182`); PASS only on `complete is True and echoed and captured is False` (`:2184-2190`). Missing `flows.json` defaults to `{}` (`driver.sh:435`) → NOT RUN. A raised allowance can only let a flow reach `next_cursor is None`; an un-exhausted flow is still appended to `unscanned` → incomplete.

3. **Detection unchanged — OK.** Flow `upstream.port` (`:3305`), message `upstream.port` (`:3337`), marker-in-preview (`:3339`) still set `captured=True`; predicate unchanged (`:2187`); tests at `test_saturation.py:848-862`.

4. **Bounds real and enforced — OK.** `MAX_TOTAL_MESSAGE_PAGES=2048` caps the allowance (`:3244`) and the loop (`:3313-3314,3351`). `MAX_SCAN_SECONDS=600` is checked via `deadline` in both loops (`:3277,3315`) and set in `cmd_flows` (`:3405`); `deadline=0.0` test fails closed (`test_saturation.py:870-882`). Memory: pages counted, messages not retained, `flows` bounded <=6400; no infinite loop.

5. **Fail-closed without a sequence — OK.** Floor `MAX_MESSAGE_PAGES_PER_FLOW=8` for `None`/non-int/bool/`<=0` (`:3240-3242`); `sat_flows_scan` forwards `--durable-seq` only for a positive int (`saturation_lib.sh:1416-1428`); `sat_scan_durable_bound` returns 0 on missing/unreadable (`:1400-1413`); shell tests at `test_shell.sh:560-611`.

6. **No regression — OK.** `SAT_QUOTA_BYTES=8388608`, `SAT_SPOOL_BOUND` (17 MiB) unchanged (`:52-56`); `sat_spool_bytes_bounded` still requires `coverage==complete_window` and `0<peak<=SAT_SPOOL_BOUND` (`:2052-2065`) → the **+374 B overshoot remains an observation**. Probe pins (`9178105a…`, 1,767,072, `1142a1f4…`, `fd217881…`) and superseded refusals (`f8169a`,`ed9a`,`d691`,`3e1a`) unchanged (`:847-885,128-130`); capability contract intact (`:1074-1085`); privilege-drop untouched.

## Judgment questions

- **600 s acceptable?** Yes for this bounded run: a legit scan is ~160 loopback GETs (seconds); 600 s is a fail-closed safety cap, worst case ~600 s + one <=15 s in-flight request, and it only ever yields NOT RUN.
- **Perturbation?** No material risk. The scan runs **after** the burst and after spool/DB evidence are captured (`driver.sh:361-367`, scan at `:372`), is read-only against Core, writes nothing, WAL allows concurrent readers; the later recovery gate uses its own fixture traffic. It cannot move the saturation/loss/ACK numbers it validates.

## Optional observations (non-blocking)

- Flow with neither `flow_id` nor `id` is skipped without joining `unscanned` (`:3307-3309`); real rows always carry `flow_id` (`repository.rs:978-979`) — theoretical, pre-existing.
- Empty scope completes `captured=False` and can PASS (`test_saturation.py:864-868`); degenerate but total capture failure is caught by other gates — pre-existing.
- `2048` global pages (204,800 msgs) far exceeds the 30,000-packet burst cap; a 30k run needs ~302 per-flow pages — global bound won't block a legit run.

## What the reviewer could not verify

- **Could not execute** the Python/bash test suites (read-only; shell denied). Logic verified by source reading; LSP shows **no syntax errors** (only pre-existing Pyright warnings).
- **No** live/VM/saturation reproduction; **did not** connect to any VM.
- **Could not** re-derive run-3 artifacts on this host; relied on the stated numbers, whose arithmetic was cross-checked.
- **Could not write** `.review-20261208/sat1-round13/review.md` — the `shell` tool is permission-denied (no other write tool available). This inline report is the deliverable; the parent must persist it.
- **Tooling caveat (not a finding):** the `read`/`grep` display layer rendered some `epoch`/`evidence` tokens as `epopoch`/`epovidence` at `verify_saturation.py:2155-2159` and `test_saturation.py:430-431`. Byte-level checks (`grep "\bepopoch\b"` → no match; `grep "\bepoch\b"` → matches those lines) and LSP hover (`epoch: str | None`, `burst_start_epoch: float | None`) confirm the real tokens are `epoch`/`burst_start_epoch`/`evidence` and the file is valid Python. **Display artifact, not a defect.**

**Verdict returned to parent: `APPROVE_FOR_TEAM1_SAT1_RERUN`** for task **SAT-1 fix round 13 (D6)**,
reviewed revision = working tree at 2026-12-09. Harness approval only — no runtime, saturation, loss
or release approval.
