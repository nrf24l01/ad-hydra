# Team2 TB-05 distinct-UID run 11 — TCP PASS 53/53; UDP blocked by a round-13 gate defect (`ACK 16 is beyond the durable sequence 14`)

**Date:** 2026-12-09 (executed 2026-12-08 ~21:39–21:50 UTC)
**Status:** **BLOCKED at `distinct-uid --transport udp`** — TCP is fully green, UDP fails one gate for
a **harness** reason. Preflight **16/16 PASS**; **TCP 53 PASS / 0 FAIL (rc 0)**; **UDP 52 PASS /
1 FAIL (rc 1)** with `uid_capture_works`: **`ACK 16 is beyond the durable sequence 14`**.
`postflight` NOT RUN (stop on first FAIL); acceptance **exit 1**, FAIL only on the UDP report.
Nothing is claimed as accepted; production release remains blocked.

**Authority:** `.review-20261208/uid-round13/review.md` — APPROVE_FOR_BOUNDED_TEAM2_UID_RUN.
**Authorization:** explicit user direction (Team2 exclusive; Team1 untouched).
**Evidence:** `/tmp/opencode/team2-identity-run11-20261209-omq6vkis/`.

## 1. Counts

| Phase | Result | Rows |
|---|---|---|
| stage (regenerated from round-13 harness) + transfer | **OK** | `source-26` 26/26 (`6a8fb8f4…`), `stage-all` 33/33 (`0a4916d1…`), 5 pins exact |
| `preflight` | **PASS rc 0** | **16/16** |
| `distinct-uid --transport tcp` | **PASS rc 0** | **53 PASS / 0 FAIL** / 9 diagnostics NOT RUN |
| `distinct-uid --transport udp` | **FAIL rc 1** | **52 PASS / 1 FAIL** / 9 diagnostics NOT RUN |
| `postflight` | **NOT RUN** | 0 |
| acceptance `--require-both --require-bindings` | **FAIL** | **exit 1** |

Static suites `test_uid.py` 553/0, `test_shell.sh` all passed. Contracts unchanged (16 preflight
rows, `GUARD_CAP_MASK` `0xc000001000`, gates 46/7/26).

## 2. `uid_capture_works` — TCP passed via the confirmation series

TCP reason (verbatim): *"durable_sequence=20 ack=20 rows={flows:5,messages:10} spool_bytes=0 …;
transient recorded: capture was not durable at the first sample (durable=False, durable_sequence=0,
acked_floor=0, spool_bytes=0) and became durable (durable_sequence=20) after 1289 ms under the same
instance/epoch/spool"*. Series: non-durable at 2 ms and 528 ms, durable seq=20/ack=20 from 1289 ms
through 14806 ms. The run-10 transient is now **recorded**, not failed.

## 3. UDP — the real cause (harness defect, not product)

UDP reason: **`ACK 16 is beyond the durable sequence 14`**. Series (bound 15000 ms, one
instance `90f80aaa-…` / epoch `10557d99-…`):

| elapsed_ms | durable | durable_sequence | acked_floor |
|---|---|---|---|
| 2 / 506 | false | 0 | 0 |
| 1279 … 9300 | true | **14** | 14 |
| **12061 / 14807** | true | **16** | **16** |

Core: `ack=16`, `traffic_counts={"flows":2,"messages":12}`, `traffic_storage="zstd"`; after
negatives `flows=4, messages=24, ack=30`. **Mechanism:** `_confirmed_capture` returns the *first*
durable sample, and `gate_capture_works` compares Core's ACK against that sample's sequence. Capture
legitimately keeps advancing while the fixture sends, so the first durable sample (14) lags Core's
ACK (16) — and the **same series' later samples already report seq 16/ack 16**, i.e. the Guard
agrees with Core. Comparing against the **latest/max** durable sequence would satisfy `ACK 16 ≤ 16`.

The product is consistent (Guard reaches seq 16 inside the bound; Core ACK 16 matches; UDP
`uid_traffic_rows_scoped` and `uid_positive_continues_after_negative` PASS with rows projected).
Per the stop rule this was **not** worked around.

## 4. Per-transport measurement

| Item | TCP | UDP |
|---|---|---|
| `traffic_storage` | zstd | zstd |
| Positive flows / messages / rows | 5 / 10 / 5 | 2 / 12 / 2 |
| After negatives flows / messages | 10 / 20 | 4 / 24 |
| Core `capture_ack` positive → after | 20 → 40 | 16 → 30 |
| Negative peers rows | 0 / 0 / 0 | 0 / 0 / 0 |
| Guard caps (all five) | `000000c000001000` | `000000c000001000` |
| `NoNewPrivs` | 1 | 1 |
| `uid_negative_no_telemetry` | PASS (counters recorded: 16→17, 17→18) | PASS (same) |
| Gates | **53 PASS / 0 FAIL** | **52 PASS / 1 FAIL** |

## 5. Acceptance

`verify_uid.py acceptance --require-both --require-bindings` over both status files and both
`run-bindings.json`: **`FAIL <udp>/status.tsv`, exit 1**. Both bindings were accepted (no binding
mismatch); the only FAIL is UDP `uid_capture_works`.

## 6. Host integrity and secrets

Host compare before→after **all `true`**; nft identical ignoring counters. After cleanup: 0 `/run`
lab, 0 `/opt` stage, 0 `hydra-*` processes, 0 netns, 0 `vhid*` veth; `passwd`/`group` unchanged;
ids 61000–61006 never owned; no remount/bind/setcap; local pinned store untouched.
Secrets: **99 files, 0 hits**; both secret gates PASS on both transports.

## 7. Not claimed / NOT RUN

`postflight` never ran. All nine diagnostics remain NOT RUN on both transports
(`uid_kernel_capability_probe`, worker/collector isolation, systemd, TLS, DB WAL/SHM, journald,
git provenance, account provisioning). No whole-product or release claim. Prior history
(runs 1–10, M1 run 3, Team1 lifecycle, collector run 3) unchanged.

## 8. Next exact step (not done here)

Reviewed round-14 fix: `gate_capture_works` must compare Core's ACK against the **latest/max**
durable sequence in the confirmation series, not the first durable sample's sequence (the early
stop exists to end sampling, not to freeze the expected sequence). Keep every existing requirement
(identity pinned across samples, `durable` + `durable_sequence>0` + `acked_floor>0`, Core agreement,
bound cap, transient recording) and add a test where the series advances 14 → 16 with Core ACK 16
and must PASS. Then re-run preflight → tcp → udp (fresh tokens) → postflight → acceptance. No
inline fix, no workaround, no permission widening.