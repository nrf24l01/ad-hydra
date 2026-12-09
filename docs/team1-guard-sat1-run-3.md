# Team1 Guard SAT-1 run 3 — 30 PASS / 2 NOT RUN, acceptance exit 1 (2026-12-09)

**Status:** **EXECUTED; 30 of 32 required gates PASS, 0 FAIL, 2 NOT RUN.**
`finalize` is `PASS` (exit 0) with the host state unchanged; acceptance is
`ok:false`, `inconclusive:true`, exit **1** on exactly one gate:
`sat_out_of_scope_untouched` **NOT RUN**. `host_attestation_operator` is NOT RUN
by design. This is **not** a SAT-1 PASS, not a release approval, and not a
whole-product claim.

- **Authority:** round-11 review (one blocking finding B1) plus the
  parent-verified round-12 fix (B1 row split, explicit `RUST_LOG=info` for the
  Core child, corrected 15 s backoff test). Harness approval only.
- **Repo HEAD:** `11cb3d64fa8eade6c948bd65c7c8fa823bee491a`.
- **Harness:** `driver.sh` `cf7906fd…`, `saturation_lib.sh` `0ff690f7…`,
  `verify_saturation.py` `6093ebba…` (unchanged), `test_shell.sh` `cea36226…`,
  `test_producer_integration.sh` `4af5bf6f…`, `README.md` `8c059958…`; local
  suites green (53 producer-integration checks + saturation/shell/host/resource/
  selftest).
- **Token:** `c66e3366`; lab `hydra-guard-resilience-20261209T001500Z-c66e3366`.
- **Evidence:** `/tmp/opencode/team1-sat1-run3-20261209-c66e3366/`.

## 1. Inputs verified

Six pinned inputs and five product artifacts matched on the build host and again
on staged Team1 bytes (Guard `6f835ffa…`, Core `89f41a8c…`, object `013e95e4…`
= embedded object, load-only probe v4 `6c1d94da…`, config `705c8eda…`; probe
`9178105a…`, handoff `fd217881…`, identity record `e73ff881…`, reviews
`1142a1f4…`/`813db99a…`/`c23a72a2…`). Probe staged 0700.

## 2. Round-11/12 fixes confirmed working

- Core readiness now waits for the real `core management API ready` line:
  `core_start PASS (Core management API ready; startup seeding complete)`.
- `bootstrap_user` is a separate diagnostic; it is never reported as "Core did
  not start".
- The bounded busy retry fired exactly as reviewed: attempts 1–3 returned
  `Error code 5: database is locked`, attempt 4 created the lab admin user. The
  retry bound was not increased and Core was not changed.
- B1's row split is in `saturation_lib.sh` (`sat_record_artifacts_verdict`) and
  the production row emitted `PASS` here; the NOT RUN branch is covered by the
  round-12 row-level tests.

## 3. Measured evidence

Preflight **5/5 PASS** under `MemoryMax=2G / MemorySwapMax=0 / CPUQuota=200%`;
Guard ingress+egress attached; pre- and post-burst fixtures `ok:true`; sampler
started **3.3 ms before** the burst with 1 pre-burst sample and 260 post-burst
samples (max gap 0.252 s, ended after burst end → `complete_window`); burst
30,000 UDP × 512 B = 15,360,000 B at 750 pps for 40.0 s with identical sender/
sink digests; spool 6,366 B → **8,388,982 B** peak over the 8,388,608 B quota.

Probe **T0/T1/T2 all measured** with complete untruncated loss maps
(`loss_truncated:false`, `loss_omitted_count:0`):

| Field | T0 | T1 | T2 |
|---|---|---|---|
| `durable_sequence` | 0 | 15446 | 15446 |
| `acked_floor` | 0 | 0 | 15446 |
| `spool_bytes` | 0 | 8,388,603 | 0 |
| `dropped_events` | 0 | 14,572 | 14,572 |
| `loss` | `kernel_unsupported_shape:3` | `admission_quota_full:14572`, `kernel_preview_truncated:30004`, `kernel_scope_miss:53`, `kernel_unsupported_shape:24` | same, `kernel_unsupported_shape:25` |

`sat_loss_counters_monotonic` PASS: `dropped=[0,14572,14572]`, 4 reasons, every
reason non-decreasing, order `t0 <= burst <= t1 < core <= t2`. All loss codes
preserved with counts, none zeroed. Core drained to `ack=15446=durable`, holes
empty, no semantic/unknown/other-epoch/other-service loss rows, no duplicates
(messages 15441/15441, flows 3/3, events 13/13), correct capture-source identity,
recovery 0 → 15,453, no OOM (`oom=0 oom_kill=0 swap=0`).

## 4. Gate results

`status.tsv` (32 rows): **30 PASS / 0 FAIL / 2 NOT RUN**.

- PASS: 5 preflight; 20 of 21 saturation (transport, config budget, config check,
  guard ready, core-not-consuming, fixture bounded, service bytes, guard
  capturing without core, spool pressure, loss reported, spool bound, no OOM,
  core drains, ACK within durable, no semantic hole, no duplicate rows, capture
  source identity, loss counters monotonic, recovery, no forward loss in
  observe); 5 postflight (artifacts unchanged after, no BPF pin, no stale lab
  mount, netns cleanup, owned resources released).
- NOT RUN: `sat_out_of_scope_untouched` (bounded scan incomplete) and
  `host_attestation_operator` (external).

`finalize` exit **0** (`result: PASS`, host unchanged); `acceptance` exit **1**
(`ok:false`, `inconclusive:true`, only problem `sat_out_of_scope_untouched is NOT
RUN`).

## 5. Real harness defect (reported, not fixed inline)

**D6 — blocking for a green acceptance.** `verify_saturation.py`
`MAX_MESSAGE_PAGES_PER_FLOW = 8` (100/page → 800 messages) cannot exhaust a
legitimate `spool_cap` burst flow: this run had one flow with **15,429**
messages, so `scan_out_of_scope` marked it unscanned → `complete=false` →
`sat_out_of_scope_untouched` NOT RUN. The gate is structurally unreachable on a
successful `spool_cap` run and acceptance can never be green. It **fails closed**
(no false PASS), so truthfulness is intact.

Evidence: `flows.json` = `{"complete": false, "pages": 11, "flows": 3,
"messages": 812, "unscanned_flows": 1}`; DB per-flow counts 15429/10/10/2/2.
Candidate fixes for a reviewed round: raise the per-flow cap within
`MAX_TOTAL_MESSAGE_PAGES = 2048` (≈155 pages), scale the budget with the observed
durable sequence, or prove the property at flow granularity (a flow is the
5-tuple, so an in-scope 21090 flow cannot carry an out-of-scope 21999 message).

Observation only, not a gate claim: all 5 lab flows carry `upstream_port 21090`;
none carries 21999, and `captured` stayed `null` because the scan never
completed.

## 6. Host hygiene

Before/after snapshots identical (`state_sha256=c7c5decc…9fd9`,
`state_complete=1`, no unavailable items), taken outside the lab after owned
teardown and bound to this run's status (`status_sha256=c6bbf4bc…dfc6`). After
teardown: no Guard/fixture/probe processes, no netns, `/run/netns` absent, 0 BPF
pins, no resilience cgroup, lab/stage/scope removed. Production `hydra-core`
pid 684 untouched; prior labs untouched. Secrets scan: 100 files, **0 hits**.

## 7. Not run / not claimed

`sat_out_of_scope_untouched` and `host_attestation_operator` NOT RUN; SAT-2 and
TB-RES UNAVAILABLE by design; Proxy/mixed/mirror/SHADOW/FAST/STRICT_RESPONSE/
TB-05 out of scope. No whole-machine 2 GiB claim.

## 8. Next exact action

Reviewed round-13 fix for D6 (per-flow message page budget for the burst shape,
with a test that a 15k-message single flow scans to completion and that an
incomplete scan still fails closed), then re-run **preflight →
sampler-before-burst burst → T0/T1/T2 probe → pressure → recovery → postflight →
acceptance** on Team1. `host_attestation_operator` stays NOT RUN, so the driver
will still exit 3 until an independent external operator attestation exists.