# Delivery status — current operational snapshot

**Single entry point for "where the delivery stands now".** This page is a **summary of record**,
not new evidence: every statement below is a pointer to a dated in-repo entry or to a review
artifact under `/tmp/opencode/`, and nothing here re-measures or promotes a gate.

- **Snapshot date:** 2026-12-09. **Repository:** `/home/Technik12345/vscodeprojects/ad-hydra`,
  `HEAD` `11cb3d6` (`11cb3d64fa8eade6c948bd65c7c8fa823bee491a`), working tree **dirty by design**
  — 257 entries at the audit snapshot, 260 at the 2026-12-06 consolidation snapshot, **270 when this
  2026-12-09 update began** (other owners' files move it — it changed again while this page was
  being edited; it is a snapshot, **not** a fixed count). No release commit exists, nothing is staged
  by this documentation work.
- **Newest dated evidence (2026-12-09):** SAT-1 run 4 (`31 PASS / 1 external NOT RUN`, acceptance
  `ok:true`), **distinct-UID run 13 — both transports PASS (TCP 53/0, UDP 53/0), postflight 7/7 on
  both, acceptance exit 0** (runs 9–12 are the preceding sequence; run 11's UDP FAIL and run 12's
  NOT RUN stay as history), M3 harness round-7 approval. See §0 for the delta; every number below is
  a pointer to a dated entry, not a new measurement.
- **Revision note (2026-12-09, second pass):** run 11 reported after the first pass of this page and is
  **consumed here**. It changes the §0 Distinct-UID row, the §4 G9 row, §8 item 2 and one §9 sentence;
  no other row, no dated entry and no gate is altered, and nothing is promoted past its own evidence.
- **Revision note (2026-12-09, third pass):** run 13 reported after the second pass and is **consumed
  here**. It changes the header evidence bullet, the §0 Distinct-UID row, the §4 G9 row, §8 items 2–3,
  one §9 bullet and the §10 pointers. No dated entry, no historical row and no other gate is altered,
  and the G9 promotion stops at the bounded run-13 evidence.
- **Nothing here is release, production, whole-product, least-privilege, Proxy or mixed-plane
  approval.** See §9 for the explicit non-claims.
- Historical dated entries in [`PROCCESS.md`](../PROCCESS.md),
  [`docs/multi-backend-progress.md`](multi-backend-progress.md),
  [`docs/HANDOFF.md`](HANDOFF.md) and [`PROGRESS.md`](../PROGRESS.md) are **preserved unchanged**;
  where they disagree with this page, this page is the newer summary and the dated entry remains
  the historical record.

---

## 0. Delta at this snapshot (2026-12-09)

Additive summary only. Every row points at a dated entry or review artifact; nothing here
re-measures, and no gate is promoted past its own evidence.

| Item | What changed since 2026-12-06 | Where |
|---|---|---|
| SAT-1 G8a | **Substantially green.** Run 4 on Team1 `10.58.57.1`: **31 PASS / 0 FAIL / 1 NOT RUN** across 32 required rows; `acceptance` exit **0** (`ok:true`, `inconclusive:false`, `problems:[]`); driver exit **3** **only** because `host_attestation_operator` is an external attestation. Saturation genuinely observed (spool 6 351 → **8 388 955 B** over the 8 388 608 B quota, complete-window sampler), 15 446 durable records, ACK == durable, holes empty, no duplicates; `sat_loss_counters_monotonic` and `sat_out_of_scope_untouched` PASS from real probe maps | [`docs/team1-guard-sat1-run-4.md`](team1-guard-sat1-run-4.md), `PROCCESS.md` §49, §4 G8a |
| SAT-1 harness | Rounds 8–13 fixed **real** defects found by runs 1–3: lab `core/` 0755 vs required 0700, netns ownership not recorded, probe accepted non-executable and masked exec failures, missing executed identity reported as "changed", readiness at socket-listen instead of startup-complete, bootstrap DB-lock contention (bounded retry now), NOT RUN row split producing result `NOT`, per-flow message-page cap of 8 making the out-of-scope gate unreachable | `.review-20261208/sat1-round{8,9,11,13}/`, `PROCCESS.md` §46–§49 |
| Distinct-UID G9 | **Bounded runtime gate PASS — both transports, run 13; not whole-product or release approval.** Run 13 on Team2 `10.58.57.3` (tokens `476ncnou` TCP / `pl4o855q` UDP): preflight **16/16 PASS**; **TCP 53 PASS / 0 FAIL**; **UDP 53 PASS / 0 FAIL**; postflight **7/7 on both**; acceptance `--require-both --require-bindings` **PASS, exit 0** (`PASS distinct-uid acceptance`). `uid_guard_caps_exact` PASS both — Inh/Prm/Eff/Amb/Bnd exactly `CAP_BPF+CAP_NET_ADMIN+CAP_PERFMON` (`0xc000001000`), `NoNewPrivs=1`. `uid_capture_works` PASS both — TCP `durable_sequence 20 / ack 20`, rows `{flows:5, messages:10}`, transient recorded (not durable at first sample; durable after **1 324 ms**); UDP `durable 16 / ack 16`, rows `{flows:2, messages:12}`, transient recorded (durable `seq=14` after **1 293 ms**, advanced to 16 at **12 118 ms**, ACK compared against the latest). `uid_root_not_authorized` PASS both via the **status-failure** shape (OS connect `connected_then_eof`, `bytes_sent=0`, uid 0/gid 0/groups [61000], plus Guard status failure → drop; `guard_source_rows=0`, `traffic_rows=0`) — the round-15 bare-string path was **not exercised** by this run and its unconditional FAILs did not fire. `uid_negative_no_telemetry` PASS both (no projected traffic row, no rejected/dropped counter increase, no ACK advance; kernel-side loss counters moved and are recorded as **non-attributable**, e.g. negative-61003 `unsupported_shape` 15→16, negative-61004 16→17). `uid_child_cannot_read_core_db`, `uid_child_cannot_read_guard_state` and `uid_production_unchanged` PASS both (postflight: production listeners/containers/routes/BPF/qdisc/mounts unchanged). Host compare **13/13 dimensions `true`** (bpf_links, bpf_pins, bpf_progs, containers, group, iptables, listeners, mounts, nft, passwd, production_pids, qdisc, routes); **0 secret hits** over 105 files on the raw re-read (101 recorded when the run report was written). Reached only after **rounds 14 and 15 were approved**: round 14 replaced the frozen-durable-sequence comparison (and closed a late-identity-change coverage gap); round 15 fixed root-peer classification **and** closed a real round-14 false-PASS hole — a negative peer holding a projected traffic row could pass under the status-failure shape, so `traffic_rows` / `guard_source_rows` / `bytes_sent` / backend-connected are now **unconditional FAILs before any shape decision**. **Nine diagnostics NOT RUN** on both transports: `uid_kernel_capability_probe`, `uid_worker_isolation`, `uid_collector_isolation`, `uid_systemd_unit_behavior`, `uid_tls`, `uid_db_wal_shm_mode`, `uid_journald_secret_scan`, `uid_git_provenance`, `uid_production_account_provisioning` | [`docs/team2-guard-identity-run13.md`](team2-guard-identity-run13.md), `PROCCESS.md` §51 (run 13) and §49 (TB-05 run 11), `.review-20261208/uid-round14/review.md`, `.review-20261208/uid-round15/review.md`; evidence `/tmp/opencode/team2-identity-run13-20261209-476ncnou/`; prior sequence [`docs/team2-guard-identity-run9.md`](team2-guard-identity-run9.md), [`docs/team2-guard-identity-run10.md`](team2-guard-identity-run10.md), [`docs/team2-guard-identity-run11.md`](team2-guard-identity-run11.md), §4 G9 |
| M3 counters | Harness **round 7** `APPROVE_FOR_BOUNDED_TEAM2_M3_RUN`, no false-PASS path found; **case 4 is expected to report NOT RUN** on the probe's exact policy-set pin after phase-1 quiescence. **Approved, not yet run; no measurement exists** | `.review-20261208/m3-round7/review.md`, §5 |
| Evidence ownership | The `raw/` subtrees of the SAT-1 **run-1 and run-2** `/tmp` packages were deleted at **~00:37** by the **parent's deliberate `/tmp` cleanup** (superseded by run 3, whose report/gate-table/acceptance/hashes were retained) — **not** by any run's own commands and **not** by `systemd-tmpfiles`. Run-3/run-4 packages verify fully; run-1/run-2 top-level deliverables still verify and their measured numbers survive in the dated docs | §7 item 2, `PROCCESS.md` §49–§50 |
| Infrastructure | The earlier `10.58.57.0/24` blocker is **closed for these hosts** by the successful 2026-12-08/09 runs on Team1 `10.58.57.1` and Team2 `10.58.57.3`; the dated 2026-12-06 entry stays as history | §6 |

---

## 1. Delivery scope

| Item | Status |
|---|---|
| Supported pair | **`hydra-core` + `hydra-guard` only** |
| Proxy | **Deprecated for this delivery by explicit user direction** — quoted: *"Proxy is deprecated, no proxy, we capture via ebpf"*. No Proxy delivery artifact, build, deploy, acceptance or release gate. Preserved code, contracts, tests and every historical Core+Proxy result stay in the tree as **out of delivery scope** (not a new PASS, not a blocker) |
| Mixed Core+Proxy+Guard | **Out of delivery**; not claimed validated |
| Modes | OBSERVE + diagnostic mirroring only. SHADOW, FAST and STRICT_RESPONSE remain **unavailable / unsupported (future)** |
| Authority | [`SPEC.md`](../SPEC.md) §15, [`AGENTS.md`](../AGENTS.md), [`DECISIONS.md`](../DECISIONS.md) DECISIONS046 (D1–D9), [`docs/adr/ADR-041-multi-backend-network-plane.md`](adr/ADR-041-multi-backend-network-plane.md) |

---

## 2. Frozen baseline identities (the five artifacts every bounded result is attached to)

Re-hashed independently on 2026-12-06; measured record:
`/tmp/opencode/guard-baseline-identity-record-20261206/identity-list.json` (host path, not a repo
file — recorded as code, not linked).

| Role | SHA-256 | Size (B) | Notes |
|---|---|---|---|
| Guard (`guard_new`) | `6f835ffa65c1eafaceb5d00140fa3e812cf85bfb0691e7162307a2e6a81203dd` | 6 075 760 | GLIBC 2.34; BuildID `e729f84e…`; embeds the kernel object at offset 495225 |
| Core | `89f41a8c996d45a282c3cda2414f89b7e33ad03f99c9a02877247f9eb52ae6bd` | 23 741 976 | GLIBC 2.39 |
| Kernel object | `013e95e4b61d0f7d8c5cdee698c56b7b9c28767a08e0d8fac2af096b36dab410` | 182 368 | `target/generated/hydra-ebpf/guard-ebpf.o`; sidecar matches |
| Load-only probe v4 | `6c1d94da3b3063c3920d4726717e1944877d29f2b3c1612e3bda86e934eee1e2` | 967 560 | `guard-load-only` (verifier helper, **not** the GetStatus probe) |
| Example config | `705c8eda7a4b55cd936cf4292d0cbef5671d3eda45b993954bf45d6f47476e33` | 4 498 | repo alias `config/guard.example.toml` is byte-identical |

**Baseline identity record (new, replaces the missing pair manifest).**

| Field | Value |
|---|---|
| Path | `/tmp/opencode/guard-baseline-identity-record-20261206/identity-list.json` |
| SHA-256 / size | `e73ff88197ba6039c90bf64d7777024283778c7c02196688077079442a2f4903` / 15 725 B |
| Schema / kind | `hydra-guard-baseline-identities/1` / `IDENTITY_MEASUREMENT` |
| Approval | `/tmp/opencode/guard-baseline-identity-review-20261206/report.md` (`813db99a8a5a67759e232ffba8f137e0206639e013a636bf61844c26b29ba989`) — **`APPROVE_IDENTITY_RECORD_FOR_BOUNDED_SAT1_STAGING`** |
| Scope | Exact identity allowlist for bounded SAT-1 staging, **component metadata only** — not harness, runtime, saturation, pair or release approval |
| Superseded original | `3e1a6c0f08253c9f1829b4fc576a64cd225f5191b70656e38b92723f0e7b168f` (`approved-pair-manifest.json`) is **MISSING** and is **never reconstructed**; it is explicitly refused as superseded |
| Adoption | SAT-1 harness now pins it: `tests/operator/guard-resilience/verify_saturation.py` `TRUSTED_MANIFEST_SHA = e73ff881…`, `TRUSTED_MANIFEST_SCHEMA = hydra-guard-baseline-identities/1`; `verify_saturation.py identity` → `ok:true` |

---

## 3. Test tools (component approvals — none of these is a measurement)

| Tool | Identity | Approval | State |
|---|---|---|---|
| **GetStatus probe** (SAT-1) | `9178105a190b3f723a8ae2cfc00934ac2790bad31c2e08265689d47bdc0fbeb0`, 1 767 072 B, GLIBC 2.34; source 18 files `4cc9bed688ae2ad4b5d4a7c63268190cab421559c6b3f05c692f7500e8d68b7d` | `/tmp/opencode/guard-status-probe-rebuild-review-20261206/report.md` (`1142a1f4484f29f26963d78ee90e637eb10440e929dc9ce0abd3c9ab0e0262bf`) — `APPROVE_PROBE_FOR_BOUNDED_GETSTATUS_TEST` | Component/tool only. Handoff `f0af57dfda7232b55d14396664350129d028be2b6d0ec2714654f4659999cfb7` (23 274 B) is the 2026-12-06 record; the SAT-1 runs staged a **regenerated** handoff `fd217881…` (4 226 B) alongside the same probe bytes `9178105a…` (0700). **Executed in runs 2–4** (run 1 staged it but blocked before the probe phase; run 2 produced the first real T0/T1) |
| Superseded probe | `ed9a7d783ef04acd1b10e15817861e072a14fa5234fd7faf276138c37019a404` (1 766 832 B), handoff `d6910093…`, review `f5caf699…` | originally approved, now superseded | **MISSING and not restored**: offline rebuild yields different bytes (rustc 1.100.1 vs the original 1.100.0; 1.100.0 not installed). Not forged, not re-pinned |
| **Mirror-status probe** (M3) | `b70905c33e672f63885b03d5c4bfaafbd5abefe8804d78549537be26b371ef51`, 1 851 600 B, GLIBC 2.34 | `/tmp/opencode/guard-mirror-status-probe-review-20261206/scoped-rereview-round1.md` — `APPROVE_PROBE_FOR_BOUNDED_MIRROR_STATUS_TEST` | Component/tool only. Its harness is now **approved for a bounded Team2 run** (§5, round 7). Never executed |

---

## 4. Gate matrix — bounded evidence only

Legend: **PASS bounded** = a recorded run passed on the five frozen artifacts; not a current test of
future code, not whole-product or release approval. **NOT RUN** = no execution evidence.
**BLOCKED** = a prerequisite outside the code prevents execution. **Deferred** = explicitly future
work, not waived.

| # | Gate | Status | Exact bounded evidence | Claim boundary |
|---|---|---|---|---|
| G0 | Core+Guard two-process smoke | **PASS bounded** | Run 8: TCP **62/62**, UDP **62/62**, acceptance `ok:true` ([`docs/team1-guard-runtime-run8.md`](team1-guard-runtime-run8.md), `PROCCESS.md` §28, DECISIONS046 D9) | Smoke only; no snapshot-apply/applied-revision claim |
| G1 | Load-only verifier on object `013e95e4…` | **PASS bounded** | Run 7 load-only **33/33**; run 8 `verifier_accepts_both_programs` **2/2** (`PROCCESS.md` §25, §28) | Load-only; not a full verifier matrix |
| G2 | TCX attach / chain, TCP and UDP | **PASS bounded** | Run 8 ids **413/414**, **419/420**; chain counters both directions (`PROCCESS.md` §28) | — |
| G3 | TCP capture, byte integrity, preview/ACK, Core ingest | **PASS bounded 62/62** | 20 messages (10 C2S + 10 S2C), ACK 40, non-empty `capture_source.instance_id`, no loss ([`docs/team1-guard-runtime-run8.md`](team1-guard-runtime-run8.md) §2) | — |
| G4 | UDP capture, byte integrity, preview/ACK, Core ingest | **PASS bounded 62/62** | 24 messages / 3 flows; **27 durable/ACK records = 3 `flow_opened` + 24 message observations**; stored as **24 message rows** and **19 event rows** (3 `flow_opened` + 16 `capture_terminal`); the **8 partial-coverage datagrams have no terminal row**. Not 27 event rows (§3) | — |
| G5 | `SIGKILL` auto-detach, no pin, Core survives | **PASS bounded** | Runs 5–8; both program ids released, `net_seen 1→0` (`PROCCESS.md` §19, §22, §25, §28) | — |
| G6 | TB-02b restart/upgrade, five cases | **PASS bounded** | Lifecycle run 5: **68 rows / 67 PASS / 1 pending NOT RUN** (`host_hygiene_operator`), five-case matrix **`ok:true`**; OLD `4438e6f0…` → NEW `6f835ffa…`, epoch `d5576fa2…` preserved ([`docs/team1-guard-lifecycle-run5.md`](team1-guard-lifecycle-run5.md), `PROCCESS.md` §33) | **TCP same-epoch only**; no UDP, stale-epoch, restart-recovery, production-upgrade or release claim |
| G7 | Mirroring | **PARTIAL** | Archive: off **19/19**, archive-tcp **31/31**, archive-udp **31/31**, `ok:true` ([`docs/team2-guard-mirror-run3.md`](team2-guard-mirror-run3.md), §35). Unix collector: **140/140** (20/36/36/26/22), `ok:true` ([`docs/team2-guard-collector-run3.md`](team2-guard-collector-run3.md), §41) | Dedupe + recursive self-capture **implemented and unit/component-proven**; real-path dedupe is **unreachable** today (the dedupe key includes a freshly minted `observation_id`), so the window may be **inert — UNDER REVIEW, not confirmed, not fixed, not waived**. Self-capture runtime, production slow / full-queue pressure, production distinct-UID collector and the `SPEC.md` §15 secret/replay/credential obligations are **NOT RUN**. HMAC/TLS collectors and STRICT_RESPONSE/SHADOW/FAST are **unsupported/future — not new delivery gates** |
| G8a | SAT-1 `spool_cap` saturation/loss | **PASS bounded (31 PASS / 0 FAIL / 1 external NOT RUN)** | Run 4 (Team1 `10.58.57.1`): 32 required rows → **31 PASS / 1 NOT RUN**, `acceptance` exit **0** (`ok:true`, `inconclusive:false`, `problems:[]`), `finalize` exit 0, driver exit **3** only for the external row. Measured: spool 6 351 → **8 388 955 B** over the 8 388 608 B quota with a complete window (sampler started 3.3 ms before the burst; 1 pre-burst + 260 post-burst samples, ended after burst end); burst 30 000 UDP × 512 B = 15 360 000 B at 750 pps for 40 s; **15 446 durable records**, ACK == durable, holes empty, no duplicates. Probe **T0/T1/T2 all measured** with complete untruncated maps: T0 `{kernel_unsupported_shape:2}`; T1/T2 `{admission_queue_full:1, admission_quota_full:14571, kernel_preview_truncated:30004, kernel_scope_miss:52, kernel_unsupported_shape:24}`; `dropped [0,14572,14572]`, every reason non-decreasing, no zeroed codes. `sat_loss_counters_monotonic` and `sat_out_of_scope_untouched` PASS (`complete:true`, `unscanned_flows:0`, `message_page_allowance:157`, `pages:158`, `messages:15441`, `captured:false`) ([`docs/team1-guard-sat1-run-4.md`](team1-guard-sat1-run-4.md), `PROCCESS.md` §49) | **One bounded case on one host on the five frozen artifacts** — not a threshold change (no cap, allowance, detection rule or load was raised) and not a resource/whole-machine claim (lab cgroup on a ~4 GiB VM). **`host_attestation_operator` is NOT RUN** and only an independent external operator attestation can satisfy it; a raw PASS is rejected by design. T1/T2 `degraded:true` with `kernel_preview_truncated:30004` and `kernel_scope_miss:52` are **real observed facts**, not failures and not to be dropped later. SAT-2 `kernel_ring` and TB-RES `resource` remain **UNAVAILABLE by design** (G8b) |
| G8b | SAT-2 `kernel_ring`, TB-RES `resource` | **UNAVAILABLE (exit 3) — deferred, not waived** | `tests/operator/guard-resilience/verify_saturation.py` refuses explicitly before any mutation | Each needs a separately reviewed fix; no PASS claimed, and SAT-1 run 4 does not change this |
| G9 | TB-05 distinct-UID socket path | **PASS (bounded)** — both transports, one host, five frozen artifacts | Team2 `10.58.57.3`, **run 13** (tokens `476ncnou` TCP / `pl4o855q` UDP; runs 9–12 are the preceding sequence). `preflight` **16/16 PASS** (rc 0); `distinct-uid --transport tcp` **53 PASS / 0 FAIL**; `--transport udp` **53 PASS / 0 FAIL**; `postflight` **7/7 PASS on both**; acceptance `--require-both --require-bindings` **PASS, exit 0** — `PASS distinct-uid acceptance`, both status files 53/0, both bindings re-hashed clean. `uid_guard_caps_exact` PASS both: Inh/Prm/Eff/Amb/Bnd exactly `CAP_BPF+CAP_NET_ADMIN+CAP_PERFMON` (`0xc000001000`), `NoNewPrivs=1`. `uid_capture_works` PASS both: TCP `durable_sequence 20 / ack 20`, rows `{flows:5, messages:10}`, startup transient recorded (not durable at first sample; durable after 1 324 ms); UDP `durable 16 / ack 16`, rows `{flows:2, messages:12}`, transient recorded (durable `seq=14` after 1 293 ms, advanced to 16 at 12 118 ms, ACK compared against the latest). `uid_root_not_authorized` PASS both on the **status-failure** shape: OS connect `connected_then_eof`, `bytes_sent=0`, uid 0 / gid 0 / groups [61000], plus Guard status failure (drop), with `guard_source_rows=0` and `traffic_rows=0` — the round-15 **bare-string path was not exercised** by this run and its unconditional FAIL conditions did not fire. `uid_negative_no_telemetry` PASS both: no projected traffic row, no rejected/dropped counter increase, no ACK advance; kernel-side loss counters moved and are recorded as **non-attributable** (e.g. negative-61003 `unsupported_shape` 15→16, negative-61004 16→17). `uid_child_cannot_read_core_db`, `uid_child_cannot_read_guard_state` and `uid_production_unchanged` PASS both (postflight: production listeners / containers / routes / BPF / qdisc / mounts unchanged). Host compare **13/13 dimensions `true`** (bpf_links, bpf_pins, bpf_progs, containers, group, iptables, listeners, mounts, nft, passwd, production_pids, qdisc, routes); secrets **0 hits** over 105 files on the raw re-read (101 recorded at write time) ([`docs/team2-guard-identity-run13.md`](team2-guard-identity-run13.md), `PROCCESS.md` §51, `.review-20261208/uid-round14/review.md`, `.review-20261208/uid-round15/review.md`) | **DECISIONS 047 basis, stated honestly:** the kernel verifier refused the object's map-pointer arithmetic for `!root` (`pointer arithmetic with it prohibited for !root`, exact text in [`docs/team2-guard-identity-run8.md`](team2-guard-identity-run8.md)); earlier capture runs passed **only because Guard ran as root**; the user explicitly chose **CAP_PERFMON** over rewriting the kernel object or running Guard as root. **How it was reached, kept as the record:** run 11 had TCP PASS and one UDP FAIL that was a **harness** defect (ACK compared against a frozen `durable_sequence`), and run 12 hit a mandatory NOT RUN — both needed harness work, not product work: **round 14** (approved) replaced the frozen-durable-sequence comparison with the maximum durable sequence over the series, checking identity on every sample and closing a late-identity-change coverage gap; **round 15** (approved) fixed root-peer classification **and** closed a real round-14 **false-PASS** hole in which a negative peer holding a projected traffic row could pass under the status-failure shape — `traffic_rows`, `guard_source_rows`, `bytes_sent` and backend-connected are now **unconditional FAILs before any shape decision**. **Bounded only:** one run, one host, the five frozen artifacts, and **not** whole-product, release, production, least-privilege, Proxy or mixed-plane approval; the exact three-capability set is a measured narrow capability set, **not** a least-privilege audit. **All nine diagnostics remain NOT RUN on both transports:** `uid_kernel_capability_probe`, `uid_worker_isolation`, `uid_collector_isolation`, `uid_systemd_unit_behavior`, `uid_tls`, `uid_db_wal_shm_mode`, `uid_journald_secret_scan`, `uid_git_provenance`, `uid_production_account_provisioning` |
| G10 | Resource measurements (2 vCPU / 2 GiB target) | **NOT RUN** | `PROCCESS.md` §29 G10 | No threshold invented |
| G11 | Release bundle from the current reviewed object | **NOT DONE** | `PROCCESS.md` §29 G11 | FINAL tarball `9127b193…` is **obsolete** (embeds rejected `56585906…`) — **do not load, repack or distribute** |
| G12 | Functional-phase commits | **NOT DONE** | Dirty working tree (257 entries at the audit snapshot, 260 at the 2026-12-06 snapshot, **270 when the 2026-12-09 update began** — other owners' files move it); `git log -1` = `11cb3d6` | No commit or push authorised |

---

## 5. M3 mirror counters

| Item | State |
|---|---|
| Probe | `b70905c3…71ef51` — `APPROVE_PROBE_FOR_BOUNDED_MIRROR_STATUS_TEST`, **component/tool only** |
| Harness | `tests/operator/guard-mirror-saturation/` — rounds **0–7** delivered |
| Round-2 review | **`REQUEST_CHANGES`**, `EXECUTABLE_RUNTIME_HARNESS_READY: no`, all four cases "no" (`/tmp/opencode/guard-mirror-saturation-review-20261206/scoped-rereview-round2.md`) — historical |
| Rounds 4–6 reviews | **`REQUEST_CHANGES`** each, with its own `fix-report.md`, `prepost.diff` and source hashes under `.review-20261208/m3-round{4,5,6}/` — historical, superseded by round 7 |
| **Round-7 review** | **`APPROVE_FOR_BOUNDED_TEAM2_M3_RUN`** — approved for a bounded Team2 M3 run, harness/static only; **no false-PASS path found** (each substantive gate is bound to real probe/Core/Guard output; empty or mismatched samples route to NOT RUN) — `.review-20261208/m3-round7/review.md` |
| **Case 4 expectation** | The phase-1 `_quiesce()` applies the B-create snapshot, so the Guard reports `{A, B(disabled)}` while the harness pins only enabled policies (`{A}`); the approved probe's **exact policy-set check** therefore refuses the phase-2 sample and **case 4 is expected to report NOT RUN** (with `_counters_unchanged` additionally seeing the applied revision advance). A NOT RUN, not a false PASS |
| Executable readiness | **Approved for a bounded run** — approval is for the harness revision only; it does **not** approve any runtime execution, counter, saturation, full-mirror or release claim |
| Measurement | **No counter, saturation, queue-full or drop-rate measurement exists.** M3 is **NOT RUN** |

---

## 6. Infrastructure blocker (dated history; closed for these hosts)

- **Historical (2026-12-06):** the private lab route **`10.58.57.0/24` was absent**. At UID run 5
  Team2 `10.58.57.3` (vmid 722) did not answer: 100 % ICMP loss, TCP/22 timeout, four SSH-MCP
  handshake timeouts; the prefix routed via the public default gateway, no route in any table, 0/25
  Tailscale peers advertising `10.58.x`. Workstation control (local gateway) was healthy
  (`docs/team2-guard-identity-run5.md`). That entry stays as history.
- **Closed for these hosts by measurement, not by inference:** SAT-1 runs 1–4 reached Team1
  `10.58.57.1` and distinct-UID runs 8–10 reached Team2 `10.58.57.3` on 2026-12-08/09; run 10 and
  run 11 are the current Team2 sequence.
- **No claim beyond that:** connectivity for any other host, subnet or future time is not asserted,
  and **no global route, VPN, Tailscale or hypervisor change was performed or is proposed** by this
  delivery stream.

---

## 7. Provenance limits

1. The raw `/tmp` run roots for **run 8, lifecycle run 5, M1 mirror, M2 collector and UID run 4**
   have been **cleared**. The bounded results above remain valid **as recorded** in the in-repo
   reports, but they are **not locally re-inspectable** and cannot be re-derived here.
2. **SAT-1 run-1 / run-2 `raw/` subtrees (2026-12-09, ~00:37).** The `raw/` subtrees of the
   `/tmp/opencode/team1-sat1-run-20261208-4f7c2a91` and `team1-sat1-run2-20261208-b2d6dedc`
   packages were deleted by the **parent session's deliberate `/tmp` cleanup**, because both are
   **superseded by run 3**, whose report, gate table, acceptance output and hash manifests were
   retained. They were **not** removed by any run's own commands and **not** by
   `systemd-tmpfiles-clean`. Recorded so the deletion is not mistaken for evidence tampering or an
   unexplained loss: run-3 and run-4 packages verify fully against their own `package-sha256.txt`
   (103/103 and 99/99 files), the run-1/run-2 **top-level** deliverables still verify, and their
   measured numbers survive in [`docs/team1-guard-sat1-run-1.md`](team1-guard-sat1-run-1.md),
   [`docs/team1-guard-sat1-run-2.md`](team1-guard-sat1-run-2.md) and `PROCCESS.md` §46–§49.
3. Of the bounded-run evidence artifacts, only the **five frozen baseline identities** remain on
   this host (plus the obsolete FINAL tarball, which must not be used). Older historical archives
   exist locally, as does the `9178105a…` probe; the probe is bounded-run evidence **as executed in
   SAT-1 runs 2–4** (staged but not reached in run 1), and the archived binaries are **not**.
4. **Missing originals, listed as missing and never reconstructed:** pair manifest `3e1a6c0f…`,
   probe `ed9a7d78…`, handoff `d6910093…`, probe review `f5caf699…`, prior probe package
   `/tmp/opencode/guard-status-probe-20261205/`.
5. Source identity for the frozen artifacts comes from the recorded reviews, **not** from a Git tag;
   the working tree is dirty by design.

---

## 8. Next order (prepare only — nothing here authorises execution)

Hosts are exclusive and serial; do not run two Hydra/fixture workloads on one host.

1. **SAT-1 (G8a) — finish, do not re-run.** Obtain the **independent external operator
   attestation** for `host_attestation_operator`, then re-run **`finalize` + `acceptance` on the
   retained run-4 evidence**. Do not synthesise the gate, do not raise any cap/allowance/threshold,
   and do not treat run 4 as accepted before that attestation exists. SAT-2 `kernel_ring` and TB-RES
   `resource` stay **UNAVAILABLE** and each needs its own reviewed fix.
2. **Distinct-UID (G9) — closed as a bounded runtime gate; no re-run needed.** Run 13 passed both
   transports (TCP 53/0, UDP 53/0), postflight 7/7 on both and both-transport acceptance (exit 0)
   after rounds 14 and 15 were approved; the round-14/15 defect history above stays as the record of
   how it was reached. What remains is **not** another run but the **nine diagnostics** in item 3.
   Do not widen permissions, caps or scope to close a diagnostic, and do not read this bounded PASS
   as whole-product, release, production, least-privilege, Proxy or mixed-plane approval.
3. **Nine distinct-UID diagnostics — outstanding, NOT RUN on both transports.** Each needs its own
   reviewed scope before it can run; none is claimed, and none may be inferred from the 53-row
   transport PASS:
   `uid_kernel_capability_probe`, `uid_worker_isolation`, `uid_collector_isolation`,
   `uid_systemd_unit_behavior`, `uid_tls`, `uid_db_wal_shm_mode`, `uid_journald_secret_scan`,
   `uid_git_provenance`, `uid_production_account_provisioning`.
4. **M3 counters — needs its run.** Harness round 7 is approved for a bounded Team2 M3 run; case 4
   is **expected** to report NOT RUN on the probe's exact policy-set pin. No measurement exists yet.
5. **Then:** G10 resource measurements (2 vCPU / 2 GiB target) → G11 release bundle from the current
   reviewed object → G12 functional-phase commits.

---

## 9. Explicit non-claims

- **No release, production, whole-product or auth/security approval.**
- **No least-privilege claim.** The root same-uid lab is not least privilege. Run 13's distinct-UID
  **both-transport PASS is a bounded runtime gate result**, not a least-privilege audit: DECISIONS 047
  shows Guard attaches with exactly `CAP_BPF+CAP_NET_ADMIN+CAP_PERFMON` (`0xc000001000`,
  `NoNewPrivs=1`), which is a **narrower, measured capability set**, and the boundaries that set does
  not cover — worker and collector isolation, WAL/SHM modes, TLS, journald, git provenance and
  production-account provisioning — are among the **nine diagnostics that remain NOT RUN**.
- **No Proxy delivery** and **no mixed Core+Proxy+Guard** validation.
- **No resource measurement** (G10) and **no M3 counter/saturation measurement**. SAT-1's
  saturation, loss, monotonicity and out-of-scope results are **bounded single-case facts on the
  five frozen artifacts** (G8a), not a resource, capacity, whole-machine or product claim; and
  `host_attestation_operator` is still NOT RUN.
- **No full-mirror claim**; dedupe/self-capture are unit/component-proven only and the real-path
  dedupe window may be inert (under review).
- **No SHADOW / FAST / STRICT_RESPONSE / HMAC/TLS** support.
- **No re-scoring of historical results**; an earlier FAIL stays a FAIL (SAT-1 runs 1–3 remain the
  recorded failures whose defects rounds 8–13 fixed).
- **No acceptance of SAT-2 `kernel_ring` or TB-RES `resource`**; both remain UNAVAILABLE.

---

## 10. Canonical pointers

| Topic | Where |
|---|---|
| Process journal, gate checklist, artifact inventory | [`PROCCESS.md`](../PROCCESS.md) — §6 matrix, §7 blockers, §8 next steps, §9 hashes, §28 run 8, §29 gates, §33 lifecycle run 5, §35 mirror M1, §41 collector M2, §42/§43 UID runs 4–5, §46–§49 SAT-1 runs 1–4, §49 UID run 11, §50 this snapshot update, §51 UID run 13 |
| Multi-backend ledger, milestones, dated updates | [`docs/multi-backend-progress.md`](multi-backend-progress.md) |
| Continuation handoff | [`docs/HANDOFF.md`](HANDOFF.md) |
| Historical milestone ledger (older, superseded) | [`PROGRESS.md`](../PROGRESS.md) |
| Documentation index | [`docs/README.md`](README.md) |
| Run reports | [`docs/team2-guard-identity-run13.md`](team2-guard-identity-run13.md), [`docs/team1-guard-sat1-run-4.md`](team1-guard-sat1-run-4.md), [`docs/team2-guard-identity-run11.md`](team2-guard-identity-run11.md), [`docs/team2-guard-identity-run9.md`](team2-guard-identity-run9.md), [`docs/team2-guard-identity-run10.md`](team2-guard-identity-run10.md), [`docs/team1-guard-runtime-run8.md`](team1-guard-runtime-run8.md), [`docs/team1-guard-lifecycle-run5.md`](team1-guard-lifecycle-run5.md), [`docs/team2-guard-mirror-run3.md`](team2-guard-mirror-run3.md), [`docs/team2-guard-collector-run3.md`](team2-guard-collector-run3.md), [`docs/team2-guard-identity-run4.md`](team2-guard-identity-run4.md), [`docs/team2-guard-identity-run5.md`](team2-guard-identity-run5.md) |
| Run evidence (`/tmp`, host paths — not links) | `/tmp/opencode/team2-identity-run13-20261209-476ncnou/` (run 13), `…/team1-sat1-run4-20261209-4bf3348f/` (run 4), `…/team1-sat1-run3-20261209-c66e3366/` (run 3), `…/team2-identity-run11-20261209-omq6vkis/` (run 11), `…/team2-identity-run10-20261209-v9nahg6x/`, `…/team2-identity-run9-20261208-qkye4glt/` |
| Artifact/hash reference | [`docs/guard-release-artifacts.md`](guard-release-artifacts.md) |
| Harnesses | [`tests/operator/guard-resilience/README.md`](../tests/operator/guard-resilience/README.md) (SAT-1), [`tests/operator/guard-identity/README.md`](../tests/operator/guard-identity/README.md) (TB-05), [`tests/operator/guard-mirror-saturation/README.md`](../tests/operator/guard-mirror-saturation/README.md) (M3), [`tests/operator/guard-mirror-status-probe/README.md`](../tests/operator/guard-mirror-status-probe/README.md), [`tests/operator/guard-status-probe/README.md`](../tests/operator/guard-status-probe/README.md) |
| Independent audit (read-only) | `/tmp/opencode/guard-release-gap-audit-20261206/report.md` |
| Identity record + review | `/tmp/opencode/guard-baseline-identity-record-20261206/identity-list.json`, `/tmp/opencode/guard-baseline-identity-review-20261206/report.md` |
| SAT-1 round-7 review | `/tmp/opencode/guard-resilience-review-20261206/scoped-rereview-round7.md` |
| TB-05 round-7 review | `/tmp/opencode/guard-identity-review-20261206/scoped-rereview-round7.md` |
| GetStatus probe review | `/tmp/opencode/guard-status-probe-rebuild-review-20261206/report.md` |
| Mirror-status probe review | `/tmp/opencode/guard-mirror-status-probe-review-20261206/scoped-rereview-round1.md` |
| M3 harness reviews | `/tmp/opencode/guard-mirror-saturation-review-20261206/{report.md,scoped-rereview-round1.md,scoped-rereview-round2.md}`, `.review-20261208/m3-round7/review.md` (**`APPROVE_FOR_BOUNDED_TEAM2_M3_RUN`**) |
| SAT-1 harness reviews (rounds 8–13) | `.review-20261208/sat1-round{8,9,11,13}/review.md` — round 13 is `APPROVE_FOR_TEAM1_SAT1_RERUN` |
| Distinct-UID harness reviews | `.review-20261208/uid-round8/review.md`, `.review-20261208/uid-round13/review.md`, `.review-20261208/uid-round14/review.md` and `.review-20261208/uid-round15/review.md` (all three later rounds **`APPROVE_FOR_BOUNDED_TEAM2_UID_RUN`**; round 13's approval produced run 11, round 14's produced run 12, round 15's produced run 13) |

**Maintenance rule.** Update this page only from a dated entry or a reviewed artifact; never promote
a gate, never invent a number, never rewrite history. If a fact changes, add a dated line here and
in the owning document's current summary.
