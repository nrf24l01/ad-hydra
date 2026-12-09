# Team1 Guard SAT-1 run 4 — 31 PASS / 1 NOT RUN, acceptance exit 0 (`ok:true`) (2026-12-09)

**Status:** **EXECUTED, INTERNAL GATES GREEN.** Every evaluable SAT-1 gate
PASSes: **31 PASS / 0 FAIL / 1 NOT RUN**. The single NOT RUN is
`host_attestation_operator`, which only an independent external operator
attestation can satisfy. `finalize` exit 0 (`result: PASS`, host unchanged),
`acceptance` exit **0** with `ok:true`, `inconclusive:false`, `problems:[]`.
Driver exit **3** is the documented consequence of that one external NOT RUN.

This is bounded measured evidence from one case on one host. It is **not** a
self-approval, **not** a release or packaging approval, and **not** a
whole-product or whole-machine claim.

- **Authority:** `.review-20261208/sat1-round13/review.md`
  `APPROVE_FOR_TEAM1_SAT1_RERUN` (harness only; no blocking findings).
- **Repo HEAD:** `11cb3d64fa8eade6c948bd65c7c8fa823bee491a`.
- **Harness:** `driver.sh` `207e1a93…`, `saturation_lib.sh` `bbbe354f…`,
  `verify_saturation.py` `4236c233…`, `test_shell.sh` `c66e4b67…`,
  `test_producer_integration.sh` `4af5bf6f…`, `README.md` `8471d7c6…`; local
  suites green (saturation, shell, 53 producer-integration checks, host-snapshot,
  resource, selftest).
- **Token:** `4bf3348f`; lab `hydra-guard-resilience-20261209T004500Z-4bf3348f`.
- **Evidence:** `/tmp/opencode/team1-sat1-run4-20261209-4bf3348f/` (576 KB,
  compact: bulk lab DB and staged probe copy deliberately not retained).

## 1. Inputs verified

Six pinned inputs and five product artifacts matched on the build host and again
on staged Team1 bytes (Guard `6f835ffa…`, Core `89f41a8c…`, object `013e95e4…`
= embedded object, load-only probe v4 `6c1d94da…`, config `705c8eda…`; probe
`9178105a…`, handoff `fd217881…`, identity record `e73ff881…`, reviews
`1142a1f4…`/`813db99a…`/`c23a72a2…`). Probe staged 0700.

## 2. Round-13 allowance verified before the run

| input | allowance |
|---|---|
| `None`/`0`/`-1`/`True` | 8 (fixed floor, fail-closed) |
| 15446 | **157** |
| 30000 | 302 |
| 10**7 | **2048** (clamped) |

`MAX_SCAN_PAGES=64`, `MAX_TOTAL_MESSAGE_PAGES=2048`, `MAX_SCAN_SECONDS=600`
unchanged; `driver.sh:372` forwards `sat_scan_durable_bound "$t1" "$t2"`.

## 3. Measured evidence

Preflight **5/5 PASS** under `MemoryMax=2G / MemorySwapMax=0 / CPUQuota=200%`;
Guard ingress+egress attached; pre/post fixtures `ok:true`; sampler started
**3.3 ms before** the burst (1 pre-burst sample, 260 post-burst, max gap 0.252 s,
ended after burst end → `complete_window`); burst 30,000 UDP × 512 B =
15,360,000 B at 750 pps for 40 s with identical sender/sink digests; spool
6,351 B → **8,388,955 B** peak over the 8,388,608 B quota (+347 B).

Probe **T0/T1/T2 all measured**, complete untruncated maps:

| Field | T0 | T1 | T2 |
|---|---|---|---|
| `durable_sequence` | 0 | 15446 | 15446 |
| `acked_floor` | 0 | 0 | 15446 |
| `spool_bytes` | 0 | 8,388,576 | 0 |
| `dropped_events` | 0 | 14,572 | 14,572 |
| `loss` | `kernel_unsupported_shape:2` | `admission_queue_full:1`, `admission_quota_full:14571`, `kernel_preview_truncated:30004`, `kernel_scope_miss:52`, `kernel_unsupported_shape:24` | identical |

`sat_loss_counters_monotonic` PASS (`dropped=[0,14572,14572]`, 5 reasons, all
non-decreasing, `t0<=burst<=t1<core<=t2`). Every code preserved with its count,
none zeroed. Core drained `ack=15446=durable`, holes empty, no
semantic/unknown/other-epoch/other-service loss rows, no duplicates (messages
15441/15441, flows 3/3, events 13/13), correct capture-source identity, recovery
0 → 15,453, no OOM.

## 4. `sat_out_of_scope_untouched` — completed and PASSED

```json
{"captured": false, "complete": true, "flows": 3,
 "message_page_allowance": 157, "messages": 15441,
 "out_of_scope_port": 21999, "pages": 158, "reason": "",
 "unscanned_flows": 0}
```

Gate reason: `out_of_scope_port=21999 echoed=True captured=False
scanned_flows=3 pages=158`. The dominant flow holds **15,429** messages (155
message pages); the derived allowance of **157** let the scan exhaust every
`next_cursor` (`unscanned_flows=0`). Total 158 pages vs the 2048 global bound;
scan completed in seconds vs the 600 s cap. **No cap, threshold or detection rule
was changed by this run and no load was raised.**

Read-only corroboration (not a gate, `raw/flow-port-summary.txt`): the lab DB
holds 5 flows, **all** with `upstream_port 21090`;
`flows_with_out_of_scope_port_21999: 0`; 15,453 message rows.

## 5. Gate results

`status.tsv` (32 rows): **31 PASS / 0 FAIL / 1 NOT RUN**.

- PASS: 5 preflight; **all 21 saturation gates** (including
  `sat_out_of_scope_untouched` and `sat_loss_counters_monotonic`); 5 postflight
  (artifacts unchanged after, no BPF pin, no stale lab mount, netns cleanup,
  owned resources released).
- NOT RUN: `host_attestation_operator` (external operator attestation only).

`finalize` exit 0 (`result: PASS`, host unchanged, after bound to
`status_sha256=19c1dd05…`); `acceptance` exit 0 (`ok:true`,
`inconclusive:false`, `problems:[]`). Driver exit 3 by design.

Diagnostics: `sat_admission_queue_full_observed` PASS
(`admission_queue_full=1`), `sat_loss_reset_across_core` PASS;
`sat_channel_backpressure_observed` / `sat_kernel_ring_counter_crosscheck` NOT
RUN (internal-only / unavailable `kernel_ring` case).

## 6. Harness defects found

**None in this run.** Round 13's allowance fix behaved exactly as reviewed; no
new deterministic or probabilistic defect surfaced.

Carried-forward context (fixed earlier, re-verified in production here): 0700 lab
layout (D1), netns ownership recording (D2), executable staged probe with honest
exit status (D3), honest missing-identity reporting (D4), readiness via
`core management API ready` plus bounded bootstrap busy retry (D5), B1 row split,
and the durable-derived scan allowance (D6).

Non-blocking observations, no gate affected: the bootstrap busy retry fired again
(attempts 1–3 `database is locked`, attempt 4 created the user) inside the
reviewed bound; T1/T2 report `degraded: true` with
`kernel_preview_truncated: 30004` and `kernel_scope_miss: 52`, which are real
measured facts that must not be silently dropped later.

## 7. Host hygiene

Before/after snapshots identical (`state_sha256=c7c5decc…9fd9`,
`state_complete=1`, no unavailable items), taken outside the lab after owned
teardown and bound to this run's status (`status_sha256=19c1dd05…`). After
teardown: no Guard/fixture/probe processes, no netns, `/run/netns` absent, 0 BPF
pins, no resilience cgroup, lab/stage/scope removed. Production `hydra-core`
pid 684 untouched; prior labs untouched. Secrets scan: 97 files, **0 hits**.

## 8. Not run / not claimed

- `host_attestation_operator`: **NOT RUN** — the only remaining gate; requires an
  independent external operator attestation. Not faked.
- SAT-2 `kernel_ring` and TB-RES `resource`: UNAVAILABLE by design.
- Proxy, mixed three-process, mirror, SHADOW/FAST/STRICT_RESPONSE, TB-05: out of
  scope, **NOT RUN**.
- No whole-machine 2 GiB claim (lab cgroup on a ~4 GiB VM). No release,
  packaging or product-readiness claim; no self-approval.

## 9. Next exact action

Obtain the independent external operator attestation for
`host_attestation_operator` (raw PASS is rejected by design; the raw status must
stay a NOT RUN pending row satisfied only by that attestation), then re-run
`finalize` + `acceptance` on this retained evidence. Separately, the delivery
ledger still lists SAT-2, TB-RES, TB-05 and release packaging as NOT RUN /
UNAVAILABLE; none is affected by this run.