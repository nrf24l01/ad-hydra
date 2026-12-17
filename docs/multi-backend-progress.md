# Multi-backend network plane — implementation progress and gates

> **2026-12-04 — delivery priority superseded (user direction).** The latest user direction makes
> Guard-first the delivery: Proxy is deprecated for *this* delivery, and the historical Proxy
> Gate 3 / throughput / visibility acceptance is **no longer a blocker for Guard**. The failures
> below are retained truthfully and their thresholds are **not** relaxed; they simply stop gating
> Guard implementation. Guard + independent mirroring is being implemented as the new default
> pair (Core + Guard). See [`docs/guard-first-work-plan.md`](guard-first-work-plan.md),
> DECISIONS043 and [`docs/guard-mirroring-implementation.md`](guard-mirroring-implementation.md),
> [`docs/guard-kernel-implementation.md`](guard-kernel-implementation.md). No runtime, eBPF
> attach, capture fixture or e2e test has been run locally; those remain **NOT RUN** until the
> team1 VM under operator authorization. Static/unit verification for the Guard-first source is
> recorded in DECISIONS043.

## Dated status pointer — 2026-12-09 (Team2 M3 Guard mirror saturation run 2: BLOCKED, 0 cases measured)

The harness is still **not executable** on a real host. `m3_main --all --execute` raises
`KeyError: 'runner'` on the first host fact (`m3_runtime.py:1812-1819` has no production default for
`seams["runner"]`/`seams["spawn"]`; `m3_main.py:156-158` passes no seams), so no `host_*` gate row
exists and no case starts. Two further harness defects were measured behind it:
`m3_host.py:18,120-122` reads `/sys/fs/cgroup/{memory,swap,cpu}.max` at the cgroup-v2 hierarchy root
(no such files; `null` → NOT RUN, while a bounded cgroup namespace reads `2147483648`/`0`/
`200000 100000`), and `m3_labnet.py:90-100,165-179` creates the lab cgroup under a parent that holds
the process, so controllers cannot be enabled (`PermissionError` everywhere except the hierarchy
root, where the preflight read fails). **D2/D3 are mutually incompatible as written.** The host gate
`host_no_docker_conflict` is also NOT RUN because Team2 runs a standing 8-container CTF lab. No
counter, queue-bound, drop, saturation or mirroring claim exists; case 4's reviewed NOT-RUN
expectation was not exercised. Pins are exact and the harness suite is **300 tests OK**. Report:
[`docs/team2-guard-m3-run2.md`](team2-guard-m3-run2.md); evidence
`/tmp/opencode/team2-m3-run2-20261209-m3r2k9x/` (372 K, secrets CLEAN).

## Dated status pointer — 2026-12-09 (Team2 M3 Guard mirror saturation run 3: BLOCKED, 0 cases measured)

The round-7+round-8/9/10 harness still cannot run its production path as documented; **no case was
measured** (0 probe samples, 0 counters; case 1 FAIL exit 1, cases 2–4 not attempted). Two
deterministic, independent harness defects: **(D1)** fixture children are `python3 -m m3_traffic` /
`-m m3_collector` (`m3_traffic.py:100,120`, `m3_runtime.py:177`) spawned with `env=None, cwd=None`
(`m3_process.py:104-109`), while `LAUNCH_COMMAND_TEMPLATE` (`m3_contract.py:400-406`) names no
working directory and uses a repo-root-relative entrypoint — `No module named m3_traffic` from the
stage root, `rc=0` only from the harness directory, so the echo server never writes `echo-ready` and
`_start_echo_server` times out after 10.0 s (`m3_runtime.py:801-820`; measured 10.43 s). **(D2)**
`ProcessManager.start` records `pid_identity` before `ip netns exec` performs `setns`+`exec`
(`m3_process.py:140-150`; `exe` and `netns_inode` both change, recorded `4026531840` = the initial
netns), so `stop()` returns `identity_changed`, `cleanup_verified` FAILs and owned lab state is
preserved — `alive()` would also be false for a live echo/client. A CWD-only relaunch would still
fail; both need a reviewed fix. **(D3, minor)** `ip netns add` leaves an empty `/run/netns` tmpfs.
What did work on the real host: the bounded delegated scope (`own_cgroup`, `memory.max=2147483648`,
`swap.max=0`, `cpu.max=200000 100000`, `reason: ok`), the clean-host docker gate
(`observed_count: 0`, no `--docker-window-safe`), the round-10 `run.json` + `host_preflight` record,
`verify_production_inputs()` clean, 112/112 staged files identical, 354 harness tests OK, and
`--accept` FAIL exit 1 (`case_count` 1 vs 4). The DECISIONS 048 bracket was executed and verified:
8 containers recorded, stopped, and restored with the **same IDs/names**; the raw before/after
compare's six `false` items are all attributable to that authorized restart and become identical
after normalising only the restart token, while the harness-internal pair is true on 12/13 (only the
owned nsfs mounts removed). Team2 left clean; ≈101 MB removed there, 660 K evidence kept. Case 4's
reviewed NOT-RUN expectation was not exercised. Report:
[`docs/team2-guard-m3-run3.md`](team2-guard-m3-run3.md); evidence
`/tmp/opencode/team2-m3-run3-20261209-m3r3k2p9/` (660 K, secrets CLEAN). No counter, saturation,
mirroring or release claim.

## Dated status pointer — 2026-12-09 (Team1 SAT-1 run 4: 31 PASS / 1 NOT RUN, acceptance exit 0 `ok:true`)

**SAT-1 `spool_cap` is internally green for the first time.** With the round-13 harness on Team1,
**all 21 saturation gates PASS** plus 5/5 preflight and 5/5 non-external postflight:
**31 PASS / 0 FAIL / 1 NOT RUN**. `finalize` exit 0 (`result: PASS`, host unchanged); `acceptance`
exit **0** with `ok:true`, `inconclusive:false`, `problems:[]`. Driver exit **3** solely because
`host_attestation_operator` is NOT RUN (external operator attestation only; a raw PASS is rejected
by design).

- **`sat_out_of_scope_untouched` completed and PASSED** (`complete:true`, `unscanned_flows:0`,
  `message_page_allowance:157`, `pages:158`, `messages:15441`, `captured:false`). The dominant flow
  held **15,429** messages (155 message pages); round 13's durable-derived allowance
  (`ceil(15446/100)+2 = 157`) is exactly what let the scan exhaust every `next_cursor`. No cap,
  threshold or detection rule was changed by this run; no load was raised. Read-only corroboration:
  all 5 lab flows carry `upstream_port 21090`, none 21999.
- **`sat_loss_counters_monotonic` PASS** with five real probe reasons
  (`admission_queue_full:1`, `admission_quota_full:14571`, `kernel_preview_truncated:30004`,
  `kernel_scope_miss:52`, `kernel_unsupported_shape:24`; T0 `{kernel_unsupported_shape:2}`),
  `dropped=[0,14572,14572]` non-decreasing, untruncated maps, every code preserved with its count.
- **Measured:** preflight 5/5; Guard ingress+egress attached; sampler started 3.3 ms before the burst
  (1 pre-burst + 260 post-burst samples, max gap 0.252 s, `complete_window`); 30,000 UDP × 512 B =
  15,360,000 B at 750 pps for 40 s with identical sender/sink digests; spool 6,351 → **8,388,955 B**
  over the 8,388,608 B quota (+347 B, an observation); `ack=15446=durable`, holes empty, no
  semantic/unknown loss rows, no duplicates (messages 15441/15441, flows 3/3, events 13/13), correct
  capture-source identity, recovery 0 → 15,453, no OOM.
- **No harness defect in this run**; D1–D6 were re-verified in production. Host clean: before/after
  identical (`c7c5decc…`), no processes/netns/BPF/cgroup/residue, production untouched; secrets scan
  97 files / 0 hits; evidence package kept compact (576 KB).
- **Remaining NOT RUN:** `host_attestation_operator` only. SAT-2 / TB-RES stay UNAVAILABLE by design;
  Proxy/mixed/mirror/SHADOW/FAST/STRICT_RESPONSE/TB-05 out of scope. **No release claim, no
  self-approval** — this is one bounded case on one host under a 2 GiB lab cgroup on a ~4 GiB VM.
  Details: [`docs/team1-guard-sat1-run-4.md`](team1-guard-sat1-run-4.md), `PROCCESS.md` §49;
  evidence `/tmp/opencode/team1-sat1-run4-20261209-4bf3348f/`.

## Dated status pointer — 2026-12-09 (Team1 SAT-1 run 3: 30 PASS / 2 NOT RUN, acceptance exit 1)

SAT-1 reached and evaluated its **full saturation phase for the first time** on Team1 with the
round-12 harness: **30 of 32 required gates PASS, 0 FAIL, 2 NOT RUN**; `finalize` exit 0
(`result: PASS`, host state unchanged), `acceptance` exit **1** (`ok:false`, `inconclusive:true`).

Measured: preflight 5/5; Guard ingress+egress attached; pre/post fixtures `ok:true`; sampler started
3.3 ms **before** the burst (1 pre-burst sample, 260 post-burst, max gap 0.252 s,
`complete_window`); 30,000 UDP × 512 B = 15,360,000 B at 750 pps for 40 s with identical sender/sink
digests; spool 6,366 → **8,388,982 B** over the 8,388,608 B quota; probe **T0/T1/T2 all measured**
with complete untruncated loss maps (`admission_quota_full 14572`, `kernel_preview_truncated 30004`,
`kernel_scope_miss 53`, `kernel_unsupported_shape 3→24→25`, none zeroed);
`sat_loss_counters_monotonic` **PASS** (`dropped=[0,14572,14572]`, all reasons non-decreasing); Core
drained `ack=15446=durable`, holes empty, no semantic/unknown loss rows, no duplicates (messages
15441/15441, flows 3/3, events 13/13), correct capture-source identity, recovery 0 → 15,453, no OOM.
Round-11/12 fixes confirmed: readiness waits for `core management API ready`; `bootstrap_user` is a
separate diagnostic; the bounded busy retry fired (attempts 1–3 `database is locked`, attempt 4
succeeded); B1 row split present.

The only non-external NOT RUN is **`sat_out_of_scope_untouched`**, blocked by a **real harness defect
D6**: `verify_saturation.py MAX_MESSAGE_PAGES_PER_FLOW = 8` (800 messages) cannot exhaust a
legitimate burst flow — one flow held **15,429 messages**, so the scan returned `complete=false` and
the gate is structurally unreachable on a successful `spool_cap` run. It fails closed (no false
PASS). `host_attestation_operator` remains NOT RUN by design. Host clean: before/after identical
(`c7c5decc…`), no processes/netns/BPF/cgroup/residue, production untouched; secrets scan 100 files /
0 hits. Details: [`docs/team1-guard-sat1-run-3.md`](team1-guard-sat1-run-3.md), `PROCCESS.md` §48;
evidence `/tmp/opencode/team1-sat1-run3-20261209-c66e3366/`. No SAT-1 PASS, no release claim.

## Dated status pointer — 2026-12-08 (Team1 SAT-1 run 2: BLOCKED at admin-user bootstrap)

Round-9's four fixes are **confirmed working on Team1** (exact 0700 lab layout; `netns_dir_cleanup`
and `owned_resources_released` PASS on the absent-baseline host; staged probe executable and
executed; honest "executed identity artifact is missing"), and the approved probe produced SAT-1's
**first real T0/T1 measurements**: T0 `dropped_events 0`, `loss {kernel_unsupported_shape: 2}`;
T1 `dropped_events 14,572`, `loss {admission_quota_full: 14572, kernel_preview_truncated: 30004,
kernel_scope_miss: 53, kernel_unsupported_shape: 20}`, `loss_truncated false`,
`loss_omitted_count 0`. The burst was bounded and clean (30,000 UDP × 512 B, 750 pps, 40 s,
identical sender/sink digests; complete-window sampler started before the burst; spool peak
8,388,766 B over the 8,388,608 B quota; T1 `durable_seq 15446`).

The run is nevertheless **BLOCKED / INCONCLUSIVE**, acceptance exit **1**: Core started
(`core management API ready`, DB WAL, migrations 34) but the admin-user bootstrap failed with
**`database is locked`** (`users = 0`) because the `create user` CLI re-opens the DB and runs
migrations in a write transaction while live Core is still seeding startup state; the harness then
records the misleading `core_start FAIL (Core did not start)`. Status **9 PASS / 1 FAIL / 22 NOT
RUN** — every saturation gate and `host_attestation_operator` NOT RUN; `sat_spool_bytes_bounded`
NOT RUN (no complete-window evaluation); `sat_loss_counters_monotonic` NOT RUN (T2 absent); no loss
PASS claimed. **Real harness defect D5** (bootstrap concurrency, newly exposed by the D1 fix).
Host clean: before/after snapshots identical (`c7c5decc…`), no processes/netns/BPF/cgroup/residue,
production untouched; secrets scan 72 files / 0 hits. Details:
[`docs/team1-guard-sat1-run-2.md`](team1-guard-sat1-run-2.md), `PROCCESS.md` §47; evidence
`/tmp/opencode/team1-sat1-run2-20261208-b2d6dedc/`. No PASS, no release claim, no gate promoted.

## Dated status pointer — 2026-12-08 (Team1 SAT-1 run 1: BLOCKED at preflight/Core start)

Team1 `10.58.57.1` was exclusively available and the approved round-8 SAT-1 harness ran
with all pins/artifacts verified. The run is **BLOCKED / INCONCLUSIVE**, acceptance exit
**1**: preflight 5/5 PASS, Guard ingress+egress attached, pre-burst fixture `ok:true`, peak
sampler started ≈5 ms before the burst (1 pre-burst sample), 30,000 UDP × 512 B
(15,360,000 B, 750 pps, 40 s) with identical sender/sink digests, and spool peak
**8,388,751 B** over an 8,388,608 B quota. Then **Core did not start**:
`database parent must be an owned private directory (0700)` because the lab `core/` is
0755; no saturation gate was recorded. Status **7 PASS / 3 FAIL / 22 NOT RUN**; every
saturation gate and `host_attestation_operator` NOT RUN; `sat_loss_counters_monotonic`
NOT RUN (probe T0 not executed); no loss claim. **Real harness defects:** D1 `core/`
never made 0700; D2 `sat_create_netns` never records `/run/netns` ownership (cleanup
FAILs when absent at baseline); D3 non-executable probe accepted / misleading `exit 0`;
D4 missing executed-identity reported as "artifact changed". Host clean: before/after
snapshots identical (`c7c5decc…`), no processes/netns/BPF/cgroup/residue, production
untouched. Details: [`docs/team1-guard-sat1-run-1.md`](team1-guard-sat1-run-1.md),
`PROCCESS.md` §46; evidence `/tmp/opencode/team1-sat1-run-20261208-4f7c2a91/`. No PASS,
no release claim, no gate promoted.

## Current-state update — 2026-12-06 (readiness reconciliation, docs only: bounded baseline stands; latest runtime is TB-05 run 5 BLOCKED)

**Docs only — no source, artifact, pin, contract, codegen, build, runtime, network, SSH, BPF or
Git write.** This entry reconciles the summary tables below with the dated entries; it creates
**no new PASS**, no threshold, no count and **no release approval**.

- **Latest executed runtime:** Team2 TB-05 distinct-UID **run 5 — BLOCKED before preflight,
  0 phases / 0 gate rows** (`10.58.57.3` unreachable; entry below and `PROCCESS.md` §43).
- **Bounded Guard baseline unchanged, same five frozen pins only** (Guard `6f835ffa…`, Core
  `89f41a8c…`, object `013e95e4…`, config `705c8eda…`, probe `6c1d94da…`): Core+Guard smoke
  TCP 62/62 + UDP 62/62 `ok:true`; lifecycle five-case matrix `ok:true` with bounded **TCP
  same-epoch** `upgrade_in_place` OLD `4438e6f0…`→NEW `6f835ffa…`; mirror archive 19/19 + 31/31
  + 31/31; Unix collector 20/36/36/26/22 = 140 PASS.
- **Still open, not silently failed:** SAT-1 `spool_cap` **NOT RUN**. The approved probe
  `ed9a7d78…` + handoff `d6910093…` are absent and the offline byte restore **failed**
  (`rustc 1.100.0` unavailable); the replacement `9178105a…` is **separately component-approved**
  (`1142a1f4…`) with handoff `f0af57df…`, and the harness round-4 re-pin is **done**. The identity
  record `e73ff881…` (15,725 B, review `813db99a…`,
  `APPROVE_IDENTITY_RECORD_FOR_BOUNDED_SAT1_STAGING`) is **approved and adopted**, replacing the
  missing `3e1a6c0f…` (still MISSING, never reconstructed). The harness/join is **round 7
  `APPROVE_FOR_BOUNDED_TEAM1_SAT1_RUN`** (572 pure checks) with **two residual non-blocking
  Important**; **runtime is NOT RUN** and only the operator-restored lab route plus the run itself
  remain.
  SAT-2 `kernel_ring` / TB-RES `resource` **UNAVAILABLE by design — deferred, not waived**; TB-05
  distinct-UID **BLOCKED**; resources **NOT RUN**; release bundle **NOT DONE**; phase commits
  **NOT DONE**. Mirroring is **partial**: dedupe and recursive self-capture are **implemented and
  unit/component-proven**, runtime **NOT RUN**, and real-path dedupe is **unreachable** today (the
  key includes a freshly minted `observation_id`) — the window looks **inert in production, under
  review, not confirmed, not waived, not fixed**; `SPEC.md` §15 secret/replay/credential
  obligations have no runtime proof. **M3 counters:** probe `b70905c3…71ef51` is
  **component-approved**; the harness has rounds 0–3, round 2 returned `REQUEST_CHANGES`, round 3
  delivered production paths and **216 pure tests** and is **awaiting independent review**, so
  executable readiness is **partial/unverified** and there is **no counter or saturation
  measurement**.
  **Triage:** actual NOT RUN items are the self-capture runtime scenario, the **production**
  distinct-UID collector (blocked on TB-05), the §15 runtime obligations and production slow /
  full-queue pressure (the M2 lab slow-reader gate `collector_slow_service_ok` is **not** M3
  queue pressure); HMAC/TLS collectors and FAST/STRICT_RESPONSE/SHADOW are
  **unsupported/future (not a new delivery gate)**.
- **Follow-up 2026-12-06 (later the same day).** The sentence in this entry that called the
  mirror-status probe "unapproved" is superseded here: `b70905c3…71ef51` is now approved as a
  **tool** for a bounded mirror-status test, and M3 still has no harness review and no runtime.
  No counter measurement, saturation, full-mirror or release claim is added.
- **Follow-up 2 — 2026-12-06 (third docs pass).** The earlier "`ed9a` restoration in progress"
  wording in this entry is superseded: the restore **failed**; `9178105a…` is component-approved
  via review `1142a1f4…` with handoff `f0af57df…`; the harness pin is updated, but the join review
  and the missing identity list still block SAT-1. The earlier "M3 harness implementation pending"
  wording is also superseded: the harness **exists but is unreviewed and has no runtime adapter**.
  No availability, execution, counter, saturation or release claim is added.
- **Status consolidation — 2026-12-06 (authoritative snapshot now
  [`docs/DELIVERY_STATUS.md`](DELIVERY_STATUS.md)).** This supersedes the follow-up-2 sentence
  above about the SAT-1 join review and identity list. Newest facts: SAT-1 harness/join **round 7
  = `APPROVE_FOR_BOUNDED_TEAM1_SAT1_RUN`** (`EXECUTABLE_RUNTIME_HARNESS_READY: YES`, 572 pure
  checks) with **two residual non-blocking Important** and **runtime NOT RUN**; the **identity
  record `e73ff881…` (review `813db99a…`) is approved and adopted** by the harness, replacing the
  missing `3e1a6c0f…` (still MISSING, never reconstructed); **M3 harness round 3 delivered**
  (production paths, 216 pure tests) **awaiting independent review** after the round-2
  `REQUEST_CHANGES`; the **mirror-status probe `b70905c3…` is component-approved** while **its
  harness is unapproved**; **TB-05 UID run 5 stayed BLOCKED** on connectivity (0 phases / 0 gates).
  No gate is promoted; all runtime remains NOT RUN behind the private lab route.
- **Gate 3 is a Proxy gate** and, like the rest of the Proxy delivery, is **out of delivery** for
  this Guard-only pair. The M0/M1/M2 checklist text in §3 below is the pre-2026-12-05 delivery
  state; its "M2 blocked on Gate 3" status does not describe the Guard work that has since run.
- **Evidence durability:** the reports in `docs/` and `PROCCESS.md` carry the counts and verdicts,
  but the raw `/tmp` roots for run 8, lifecycle run 5, M1, M2 and UID run 4 are cleared — those
  bounded results cannot be re-inspected locally. Of the **bounded-run evidence artifacts**, only
  the five frozen baseline identities remain (Guard `6f835ffa…`, Core `89f41a8c…`, object
  `013e95e4…`, config `705c8eda…`, probe v4 `6c1d94da…`), plus the obsolete FINAL tarball
  `9127b193…` (embeds rejected `56585906…`; do not load, repack or distribute). Older historical
  archives and the new `9178…` probe candidate exist locally too but are **not** bounded-run
  evidence. Historical PASS/FAIL entries are preserved unchanged.

## Current-state update — 2026-12-06 (team2 TB-05 distinct-UID run 5: BLOCKED before preflight — Team2 `10.58.57.3` unreachable)

**Team2-only, Guard-only.** Input: re-review **APPROVE** (`scoped-rereview-round7.md`, `/opt`
exec staging). Report: [`docs/team2-guard-identity-run5.md`](team2-guard-identity-run5.md);
process journal [`PROCCESS.md`](../PROCCESS.md) §43; evidence
`/tmp/opencode/team2-identity-run5-20261206-0851-u5k7m2xq/`.

- **BLOCKED at connectivity — 0 phases, 0 rows.** `10.58.57.3` (vmid 722) never answered:
  100 % ICMP loss, TCP/22 timeout, **four SSH-MCP handshake timeouts** (`u5`/`u5b`/`u5c`
  @120 s/`u5d` @45 s). Lab prefix now routed via the **public** default gateway
  (`via 192.168.10.1`; traceroute dies at ISP), **no** route in any table, **0/25** Tailscale
  peers advertise `10.58.x`, neighbours `.1/.2/.4` DOWN. **Control:** local gateway 0 % loss
  / 0.31 ms → workstation healthy. Environment outage, not harness/credential. Last good
  contact run 4 ≈2026-12-05T21:05Z.
- **Team2 untouched** (never reached): no `/opt` stage, `/run` lab, account, mount, process
  or file created/changed/removed. **No global state change attempted** (no route add, no
  Tailscale/VPN change, no hypervisor access, no remount).
- **Round-7 harness verified (static):** 11/11 vs manifest, `post/`==tree; suites **258/0**
  and **342 ok**; contract **16 / 46+7 / 9 / 25**. **m1 prose-only:** code places
  `exec_stage_permitted` **after `approved_scope`** — contract correct. `pre/` UNAVAILABLE,
  no invented diff.
- **Fresh stage built + frozen:** 11 round-7 harness + 3 Team1 + 14 product + copy-only
  artifacts; source-25 `86fd24f3…` (25/25); stage-32 `26131d7e…`; tar `ffa0a957…`
  (31 610 880 B); token **`u5k7m2xq`** (8 chars, veth 13≤15); pins guard `6f835ffa…`, core
  `89f41a8c…`, probe `6c1d94da…`, config `705c8eda…`, object `013e95e4…`; no toolchain.
  Pair manifest **absent → omitted, not forged** (`3e1a6c0f…` constant unchanged).
- **NOT RUN:** preflight (16), `distinct-uid tcp`/`udp`, acceptance, and every UID
  capability/connect/capture/ACK/audit/boundary/postflight gate. Round-7 **Important**
  (`/opt` install→marker→audit→probe→cleanup never exercised; m3 unchecked marker write)
  stands unexercised.
- **Next:** restore the `10.58.57.0/24` path to vmid 722 (host-side/operator, out of scope
  here), then run this exact frozen stage (preflight → tcp → udp fresh token → acceptance
  `--require-both --require-bindings`); confirm `/opt` holds no `hydra-guard-uid-*`.

## Current-state update — 2026-12-05/06 (team2 TB-05 distinct-UID run 4: preflight PASS 15/15; BLOCKED at case TCP by `/run` being `noexec`)

**Team2-only, Guard-only, exclusive host.** Input: re-review **APPROVE**
(`scoped-rereview-round6.md`); fresh round-6 harness stage (not run-3). Report:
[`docs/team2-guard-identity-run4.md`](team2-guard-identity-run4.md); process journal
[`PROCCESS.md`](../PROCCESS.md) §42; evidence
`/tmp/opencode/team2-identity-run4-20261206-0015-a1b2c3/`.

- **Preflight PASS 15/15**; `numeric_uid_launch` shows the Defect-A correction
  **`fixture=61006:61006+61000`** (all six roles measured from `/proc/self/status`, all caps
  zero); `lab_ids_available` PASS; passwd/group unchanged.
- **Round-6 host-capture fix VERIFIED on Team2:** `before.capture.json` = `ok:true`,
  `manifest_entries: 14`, `empty_files: ['bpf-pins.txt']`, `content_files_verified: 13`,
  `producer_order_matched: true`, `problems: []`; producer order with `facts.txt` last.
  Round-5 Critical/Important closed at runtime.
- **BLOCKED at case TCP, rc 2, 0 gate rows:** Team2 **`/run` is `noexec`**; the harness stages
  `hydra-guard`/`hydra-core` under `/run/hydra-guard-uid-<token>/bin` and executes them, so
  Guard start fails `setpriv: failed to execute …/bin/hydra-guard: Permission denied`
  (`Permission denied` even for root under `/run`). Preflight misses it because it execs
  `python3` in `/usr/bin` (helper `.py` only read). No remount/`exec` escape in the harness;
  README precondition is *traversable*, not exec.
- **Attempt 1 (my error):** 12-char token → veth name 17 > 15 → `uid_config` refused at render,
  nothing created; reran once with an 8-char token.
- **UDP NOT RUN**; acceptance impossible.
- **Integrity:** 11/11 harness (`fix-round6`), 25/25 source `49ba78ac…`, 33/33 stage
  `18af3ea8…` before+after, stage tar `fab32cd7…`; pins guard `6f835ffa…`, core `89f41a8c…`,
  object `013e95e4…`, config `705c8eda…`, probe `6c1d94da…`, pair `3e1a6c0f…`; no toolchain;
  suites 212/0, 254 ok.
- **Host/cleanup:** 16 groups — 15 SAME; only `production-pids` DIFF (kworker churn +
  operator `sleep`/`bash`/`ps` + transient CTF `php`), 0 hydra rows; zero residue; 8 docker /
  20 listeners; passwd/group unchanged; PWB1 → 0 `__pycache__`; secret scan 214 files /
  0 evidence hits.
- **Next:** reviewed round 7 / operator decision — allow `/run` exec, or move execution to an
  `exec`-capable path (e.g. `/root/hydra-guard-uid-bin-<token>/` via shared group, or a
  bind-mounted `exec` region) keeping the 0750 root/`61003` denial/privacy invariants, plus a
  `run_exec_permitted` preflight gate; then rerun preflight + TCP + UDP.
- **NOT RUN:** all UID case gates (Guard caps, Core zero caps, socket 0660/owner, connect,
  capture/ACK, audit, boundaries, negative peers, secrets), `uid_git_provenance`, systemd,
  worker/collector isolation, TLS, DB WAL/SHM, journald.

## Current-state update — 2026-12-05 (team2 M2 collector run 3: all five cases PASS, acceptance `ok:true`)

**Team2-only, Guard-only, exclusive host.** Explicit user authorization *"You can also use
team2 vm to parallel test"*; no Proxy artifact/build/test/deploy and no product/pin/config
change. Report: [`docs/team2-guard-collector-run3.md`](team2-guard-collector-run3.md); process
journal [`PROCCESS.md`](../PROCCESS.md) §41; evidence
`/tmp/opencode/team2-collector-run3-20261205-2350-b7c4e1a2/`.

- **All five cases green, serial, explicit (never `--phase all`):** off **20/20**, on-tcp
  **36/36**, on-udp **36/36**, peer-uid-mismatch **26/26**, negatives **22/22** — **140 PASS
  / 0 FAIL / 0 NOT RUN**. Each case `rc 0`, lab removed, zero residue.
- **Acceptance PASS:** `--phase collector --require-bindings` on exactly the five fresh paths
  → **rc 0, `ok:true`, verdict `pass`**, `bindings.matched:true`, **11/11** gates true.
- **Round-3 stats-freshness fix VERIFIED on the VM:** helper accepts each snapshot
  (`stats-fresh-v1`, `reason "fresh"`, generation `2 → 3`); stats artifacts v2
  (`fixture-v2`, generation 4, `observed_ns >= request_ns`); no unlink/rename/reopen. Run-2
  `-tcp` blocker closed.
- **Authoritative evidence:** `collector_handshake` HYMCOL1 v1 accepted once;
  `collector_peer_uid_positive` = VM OS `SO_PEERCRED` observation; uid case proves
  owner/peercred mismatch refused with service served and **no frames**; off/on byte
  identical; completeness truthful; disable stops writes; actor audited; negatives rejected.
- **Integrity:** 19/19 harness, 5/5 M1, frozen **26-file** manifest `3e1f104c…` re-hashed
  **26/26** before and after on host; stage tar `c062b86f…` identical; pins guard `6f835ffa…`,
  core `89f41a8c…`, object `013e95e4…`, config `705c8eda…`, probe `6c1d94da…`, pair
  `3e1a6c0f…`; no VM toolchain; AST closure 7+4+1+2; host import proof cwd `/` (11 OK,
  negative control reproduces `ModuleNotFoundError`).
- **E1:** single 26-file manifest frozen before cases; roots derived from the driver's own
  functions and confirmed by `--dry-run` and by created directories; sidecar records run
  id/UTC/roots. Operator record only; no cryptographic common-run enforcement claimed.
- **Host/cleanup:** per-case before/after IDENTICAL; baseline→final 15/15 groups SAME (incl.
  passwd/group); 0 processes/netns/pins; 8 docker / 20 listeners; uid 60044 available; PWB1
  → 0 `__pycache__`; no `token*`; secret scan 699 files / 0 evidence hits.
- **NOT RUN:** M3 counters, saturation, dedupe, HMAC/TLS, distinct-UID production,
  Proxy/mixed, `STRICT_RESPONSE`/`SHADOW`/`FAST`, full mirror, release, production.

## Current-state update — 2026-12-05 (team2 TB-05 distinct-UID run 3: preflight PASS 15/15; BLOCKED at case TCP by two case-phase defects)

**Team2-only, Guard-only, exclusive host.** Explicit user authorization *"You can also use
team2 vm to parallel test"*; no Proxy artifact/build/test/deploy and no
product/pin/config change. Report:
[`docs/team2-guard-identity-run3.md`](team2-guard-identity-run3.md); process journal
[`PROCCESS.md`](../PROCCESS.md) §40; evidence
`/tmp/opencode/team2-identity-run3-20261205-2345-e26b/`.

- **Round-3 numeric-launch fix VERIFIED:** `preflight` **15/15 PASS**, `numeric_uid_launch`
  measured all six roles from each child's `/proc/self/status` with all five capability
  vectors exactly zero (guard 61001:61000, core 61002:61002+[61000], wrong-uid 61003,
  wrong-group 61004+[61000], untrusted 61005, fixture 61006). Collision clean
  before/after; probe helper removed; no account/group created. Both earlier preflight
  blockers (run 1 layout, run 2 unsatisfiable NSS gate) are closed, and the review's open
  `setpriv` 2.39.3 ordering question is answered **by measurement for the probe child**.
- **Integrity:** 11/11 harness files match `fix-round3/newfile-manifest.txt`; frozen
  28-file source manifest `36e26ab4…` re-hashed 28/28 on host; stage tar `688e9952…`
  identical; Guard `6f835ffa…`, Core `89f41a8c…`, object `013e95e4…`, config `705c8eda…`,
  probe `6c1d94da…`, pair `3e1a6c0f…`; no VM toolchain. Pure suites 172/0 and 197 ok.
- **BLOCKED at case TCP, rc 2, 0 gate rows** by two defects in files byte-identical to
  round 2 (`uid_lib.sh` `64d52c9c…`), invisible until a run reached a case phase:
  - **A (fatal):** fixture launched uid `61006` `--clear-groups` (`driver.sh:904-915`)
    cannot traverse the `0750 root:61000` lab root (`uid_lib.sh:371`) →
    `[Errno 13] Permission denied` on `fixture/fixture.py` →
    `REFUSED: fixture server did not become ready`. The review's permission walk omitted
    the fixture role, which also lacks group 61000.
  - **B (mandatory NOT RUN):** `capture_host` (`uid_lib.sh:584-587`) calls
    `evidence/host-snapshot.sh <dir>` but the script requires `capture <dir>` (`:217-226`);
    both call sites (`driver.sh:1177`, `:1447`) leave `artifacts/host/{before,after}`
    empty, so `uid_host_unchanged` can never PASS.
- **UDP NOT RUN** (same layout and fixture); acceptance impossible.
- **Host/cleanup:** 15/15 host groups identical (incl. run-hydra, passwd, group); zero
  owned residue; no `token*`; secret scan 158 files / 0 hits.
- **Next:** reviewed harness fix round 4 — fixture traversal (e.g. `--groups 61000` or
  stage the script outside the `0750` root, keeping 61003 denied), the `capture` subcommand
  in `capture_host`, plus tests that assert the argv and exercise `start_fixture`'s
  privilege model; then rerun preflight + TCP + UDP.

## Current-state update — 2026-12-05 (team2 M2 collector run 2: Option A staging fix verified; BLOCKED at case 2 by a stats unlink defect)

**Team2-only, Guard-only, exclusive host; staging-only correction (no harness or product
source change).** Explicit user authorization *"You can also use team2 vm to parallel
test"*. Report: [`docs/team2-guard-collector-run2.md`](team2-guard-collector-run2.md);
process journal [`PROCCESS.md`](../PROCCESS.md) §39; evidence
`/tmp/opencode/team2-collector-run2-20261205-2300-c91d/`.

- **Staging correction VERIFIED.** Runtime closure derived by AST graph: 10 Python modules
  (6 collector + `mirror_api`, `mirror_archive`, **`mirror_config`**, `verify_mirror`) +
  `mirror_lab.sh` + 2 Team1 helpers = **24** files. Edges the review missed:
  `collector_frames → mirror_archive`, `verify_collector → verify_mirror → mirror_api →
  mirror_config`. `mirror_config.py` at approved `2f28b458…`; 17/17 collector files
  unchanged; 4 reused M1 files byte-identical to run 1; frozen 24-entry manifest
  `5fa6049c…` re-hashed 24/24 on host; standalone host import proof plus a negative
  control reproducing the run-1 error.
- **`collector-off`: PASS 20/20** — first green M2 case.
- **`collector-on-tcp`: 16 PASS / 19 NOT RUN / 1 FAIL (36 rows), rc 1**; the FAIL is
  `collector_lab_removed` (lab kept on purpose), the 16 PASS are the real pre-traffic gates.
- **Blocking defect (harness, deterministic).** `driver.sh:687-701` `rm -f`s the stats
  path then signals SIGUSR1 and polls; `collector_fixture.py` opened the file **once at
  startup** (`:549-556`) and writes via that **held fd** (`:741-747`) — so the write goes
  to an **unlinked inode** and the path never reappears. Excluded: dead fixture, missing
  fd, timing. Affects `:792/:805/:814` (tcp/udp) and `:880` (owner-mismatch);
  `collector_peercred_attempt` is unaffected.
- **E1:** frozen manifest before cases; five roots derived from the driver's own functions
  and **confirmed by the actual created roots**, correcting the run-1 sidecar mapping by
  proof (run-1 history preserved). No cryptographic common-run enforcement claimed.
- **Host/cleanup:** 14/14 groups identical per case (incl. passwd/group); 0 owned
  processes/netns/pins; evidence + `-tcp` failure lab retained (`0700`); no `token*`;
  secret scan 279 files / 0 real hits; 8 `__pycache__` files created during the runs were
  removed and the 24 frozen files re-verified 24/24.
- **NOT RUN:** cases 3–5, acceptance, all post-traffic collector gates, M3 counters,
  saturation, dedupe, HMAC/TLS, distinct-UID production, Proxy/mixed, release.
- **Next:** reviewed harness fix round 3 — replace the `rm -f` with a **freshness check**
  (mtime-ns + size must change, then parse as JSON); deleting the unlink alone would let a
  stale snapshot satisfy `[ -s ]`, and the fixture's pre-opened fd must be kept for the
  post-drop `peercred` mode. Add a producer-shaped test (including stale-second-snapshot
  rejection), optionally export `PYTHONDONTWRITEBYTECODE`; then rerun the five cases.

## Current-state update — 2026-12-05 (team2 M2 collector run 1: BLOCKED at case 1 by a missing read-only dependency)

**Team2-only, Guard-only, bounded, exclusive host.** Explicit user authorization *"You can
also use team2 vm to parallel test"*; no Proxy artifact/build/test/deploy and no
product/pin/config change. Report:
[`docs/team2-guard-collector-run1.md`](team2-guard-collector-run1.md); process journal
[`PROCCESS.md`](../PROCCESS.md) §38; evidence
`/tmp/opencode/team2-collector-run1-20261205-2235-b8e1/`.

- **Integrity both ends:** 17/17 collector harness files match
  `fix-round2/manifest-post.txt`; 6/6 reused helpers match a frozen 23-entry manifest
  (`20df0c1b…`, re-hashed on host 23/23 OK); stage tar `666480d6…` identical; Guard
  `6f835ffa…` (6 075 760 B), Core `89f41a8c…` (23 741 976 B), object `013e95e4…`, config
  `705c8eda…`, probe `6c1d94da…`, identity-pair `3e1a6c0f…` all match; no VM toolchain.
  Pure suites green (87 Python + 78 shell; self-check counts 20/36/36/26/22).
- **E1 (review condition) executed before cases**, with one recorded correction: the
  harness doubles the evidence prefix (`…-evidence-hydra-mirror-collector-<utc>-<token>-<suffix>`),
  so the sidecar's `evidence_root` was mis-mapped; no wrong path was used and the corrected
  mapping is in the run's `acceptance/evidence-root-mapping-CORRECTION.md`. Acceptance does
  not cryptographically enforce a common run; the sidecar is an operator record.
- **Preflight PASS**; **`collector-off` REFUSED, exit 1, 0 rows**: `mirror_api.py:52`
  `from mirror_config import …` → `ModuleNotFoundError`. The reviewed staging list omits
  `mirror_config.py` (stdlib-only, `2f28b458…`); the fail-closed sanitizer hit the same
  import and kept lab/evidence, skipping verify/bindings. Cases 2–5 not run (stop rule).
- **Host/cleanup:** 14/14 host groups identical before/after including `/etc/passwd` and
  `/etc/group`; 0 owned processes/netns/pins; failure lab + evidence retained (`0700`);
  no `token*`; secret scan 116 files / 0 hits.
- **NOT RUN:** all five collector gate sets, acceptance, M3 counters, saturation, dedupe,
  HMAC/TLS, distinct-UID production, Proxy/mixed, release, production readiness. M1 run-3
  green, Team1 five-case green and UID BLOCKED runs unchanged.
- **Next:** (A) fresh stage adding read-only `mirror_config.py` + re-frozen 24-entry E1
  manifest + corrected sidecar; or (B) reviewed harness change decoupling `mirror_api` from
  `mirror_config` with an import-closure test. `--phase all` does not stop on first failure.

## Current-state update — 2026-12-05 (team2 TB-05 distinct-UID run 2: BLOCKED at preflight by a mutually-exclusive gate pair)

**Team2-only, Guard-only, bounded retry** after the approved round-2 layout fix. Explicit user
authorization *"You can also use team2 vm to parallel test"*; no Proxy
artifact/build/test/deploy and no product/pin/config change. Report:
[`docs/team2-guard-identity-run2.md`](team2-guard-identity-run2.md); process journal
[`PROCCESS.md`](../PROCCESS.md) §37; evidence
`/tmp/opencode/team2-identity-run2-20261205-2210-a4f7/`.

- **Round-2 fix confirmed working:** the 18-directory `0700` evidence tree was created on
  Team2 with no literal-brace directory and `preflight/status.tsv` was emitted.
- **Integrity both ends:** 11/11 harness files match `fix-round2/newfile-manifest.txt`;
  14/14 product source refs present; stage tar `73679212…` identical; Guard `6f835ffa…`
  (6 075 760 B), Core `89f41a8c…` (23 741 976 B), embedded object `013e95e4…`, config
  `705c8eda…`, probe v4 `6c1d94da…`, identity-pair manifest `3e1a6c0f…` all match; no VM
  toolchain. Pure suites green locally (152 checks / 0 failed; shell 150 `ok`).
- **BLOCKED at `preflight`, exit 1, 14 PASS / 1 FAIL / 0 NOT RUN (15 rows).** `driver.sh:379-389`
  `numeric_uid_resolution` probes `id -u 61001…61006`; GNU `id` resolves only a uid with a
  passwd entry (measured 0→root rc0, 65534→nobody rc0, 1000→error rc1, 61001→`no such user`
  rc1) while `setpriv --reuid 61001` gives `/proc/self/status` `Uid: 61001`. The gate is
  mutually exclusive with `lab_ids_available` (which forbids such an entry) so preflight can
  never pass, and it has **zero test coverage** (grep → 0 in both suites). Run 1 blocked on
  the layout before reaching it, so both reviews missed it.
- **Host/cleanup:** preflight ran in the driver's private mount namespace; independent
  snapshots before/after **14/14 groups identical** including `/etc/passwd` and `/etc/group`;
  no global accounts; 0 labs, 0 netns, 0 Hydra processes, 0 pins; baseline 8 containers /
  20 listeners; `collision.json` `ok=true`, NSS exit 2; secret scan 76 files / 0 hits.
- **Environment note:** Team2 `setpriv` is util-linux 2.39.3 with all required flags; the
  documented 2.42.4 ordering is NOT RUN — actual `/proc` vectors are what the gates measure.
- **NOT RUN:** `distinct-uid` tcp/udp, acceptance, and every UID gate (capability, socket,
  connect, capture/ACK, audit, boundary, negative peers, secrets, postflight).
- **Next:** reviewed harness fix round 3 replacing the `id -u <num>` probe with a
  bare-numeric-capable probe plus a pinning test (or dropping the redundant gate), then a
  fresh manifest and rerun.

## Current-state update — 2026-12-05 (team2 TB-05 distinct-UID run 1: BLOCKED at preflight by a reviewed-harness brace-expansion defect)

**Team2-only, Guard-only, bounded.** Explicit user authorization *"You can also use team2 vm
to parallel test"*; no Proxy artifact/build/test/deploy and no product/pin/config change.
Report: [`docs/team2-guard-identity-run1.md`](team2-guard-identity-run1.md); process journal
[`PROCCESS.md`](../PROCCESS.md) §36; evidence
`/tmp/opencode/team2-identity-run1-20261205-2140-c7d2/`.

- **Integrity both ends:** 11/11 harness files match `fix-round1/newfile-manifest.txt`;
  14/14 product source refs present; stage tar `10b8cc42…` identical; Guard `6f835ffa…`
  (6 075 760 B), Core `89f41a8c…` (23 741 976 B), object `013e95e4…`, config `705c8eda…`,
  probe v4 `6c1d94da…`, identity-pair manifest `3e1a6c0f…` all match; no VM toolchain.
- **Host preflight facts:** owns `10.58.57.3`, not `10.58.57.1`; glibc 2.39; kernel
  `6.8.0-149`; cgroup2; `/run` writable; all tools present; ids `61000..61006` free
  (`getent` full enumeration exit 0 = NSS healthy, per-id exit 2 = not found, never 1);
  fresh baseline 8 containers / 20 listeners.
- **BLOCKED at `preflight`, exit 2, zero gate rows.** `uid_lib.sh:385-391`
  `create_evidence_layout` uses a brace expansion split across newlines; a newline
  terminates the word so the literal `{…}` reaches `mkdir` (ENOENT) and `|| die` aborts.
  Reproduced on Team2 in isolation (single-line EXPANDED, multi-line NOT_EXPANDED). Both
  entry points call it (`driver.sh:511`, `driver.sh:1306`). The staged file hashes
  `3a26935a…` = reviewed manifest → defect is in the reviewed artifact, not the host. The
  round-1 review's `--dry-run`/pure tests cannot reach the layout writer.
- **Nothing created:** no lab, netns/veth, process, BPF attach or pin; empty evidence root
  removed after verification; `/etc/passwd` and `/etc/group` unchanged; independent host
  snapshots before/after cleanup **14/14 groups identical**; secret scan 70 files / 0 hits.
- **NOT RUN:** `distinct-uid` tcp/udp, acceptance, and every UID gate (capability,
  capture/ACK, audit, boundary, secret, host). No whole-UID, production or release claim.
  Team1's five-case lifecycle green and M1 mirror run-3 remain prior evidence.
- **Environment note:** Team2 `setpriv` is util-linux 2.39.3 vs the README's 2.42.4; the
  caps gate measures actual `/proc` vectors, so a difference would surface as a real gate
  result — untested here, watch on rerun.
- **Next:** reviewed harness fix round 2 for `create_evidence_layout` plus a shell test
  that invokes it against a temporary `EVIDENCE_ROOT`, then a fresh manifest and rerun.

## Current-state update — 2026-12-05 (team2 mirror run 3: all three cases green, acceptance ok:true)

**Team2-only, Guard-only, bounded rerun** after the approved round-5 readiness fix. Explicit
user authorization *"You can also use team2 vm to parallel test"*; no Proxy
artifact/build/test/deploy and no product/pin/config change. Report:
[`docs/team2-guard-mirror-run3.md`](team2-guard-mirror-run3.md); process journal
[`PROCCESS.md`](../PROCCESS.md) §35; evidence
`/tmp/opencode/team2-mirror-run3-20261205-2030-5b21/`.

- **Integrity both ends:** 15/15 harness files match `fix-round5/manifest-post-fix.txt`;
  21/21 product source refs unchanged; stage tar `b510f6e3…` identical; Guard `6f835ffa…`,
  Core `89f41a8c…`, object `013e95e4…` identical both ends; no VM toolchain.
- **Fresh Team2 preflight PASS:** owns `10.58.57.3`, not `10.58.57.1`; glibc 2.39; kernel
  `6.8.0-149`; `MemAvailable` 2 848 MiB; `10.213.77.0/30` free; fresh baseline 8 containers /
  20 listeners; 0 Hydra units/processes; 0 netns; 28/1/1/0 BPF; scope attestation `root 0600`.
- **`mirror-off`: PASS 19/19.**
- **`mirror-archive-tcp`: PASS 31/31** — 10 records parsed from a real `HYMARCH1` v1 archive
  (1 778 B); metadata-only (`captured_len=0`); 127/128 `complete`, 129/200 `partial` + source
  `truncated`; length matrix and binary payload byte-exact; off/on byte-identical; disable
  4→5 with copies stopped; four audit actions on the JWT subject.
- **`mirror-archive-udp`: PASS 31/31** — 12 records parsed from a real `HYMARCH1` v1 archive
  (2 122 B); zero-length datagram mirrored (2 empty records); 0/4/127/128 `complete`,
  129/200 `partial` + `truncated`; length matrix both directions.
- **Run-2 defect fixed:** `mirror_apply_acked` PASS in both archive cases after the bounded
  readiness poll caught up (sample 8) rather than reading the ~2 s-lagging
  `/system/guard` projection once; a timeout still maps to NOT RUN, never PASS.
- **Acceptance: `ok:true`, exit 0** over the three original reports + valid bindings
  (`actual.guard == pins.guard`, `actual.core == pins.core`); no failed/unproven/misphased/
  stray/duplicate rows.
- **Host/cleanup:** independent snapshots before/after each phase; per-case diff 0; final vs
  baseline all 13 groups SAME; residual 0 labs, 0 netns, 0 Hydra processes, 8 containers,
  20 listeners, 0 BPF pins.
- **Secrets:** `sanitize-evidence` `ok:true` per case and before export; no `token*` file;
  count-only scan evidence roots 0 hits, export 486 files 0 hits.
- **NOT RUN:** M2 collector (stub), M3 counters/saturation, real-path dedupe, HMAC/TLS,
  distinct-UID, resources, upgrade, production readiness. Bounded M1 archive slice only —
  not whole-mirror or release approval. Team1's lifecycle five-case green is its own run-5
  evidence.
- **Next:** M2 (approved Unix collector) and M3 (counter visibility) each need their own
  reviewed harness slice.

## Current-state update — 2026-12-05 (team2 mirror run 2: mirror-off PASS 19/19, mirror-archive-tcp BLOCKED by a lagging Core projection)

**Team2-only, Guard-only, bounded rerun** after the approved auth/security fix (round 4).
Explicit user authorization *"You can also use team2 vm to parallel test"*; no Proxy
artifact/build/test/deploy and no product/pin/config change. Report:
[`docs/team2-guard-mirror-run2.md`](team2-guard-mirror-run2.md); process journal
[`PROCCESS.md`](../PROCCESS.md) §34; evidence
`/tmp/opencode/team2-mirror-run2-20261205-2005-9d3f/`.

- **Integrity both ends:** 15/15 harness files match `fix-round4/manifest-post-fix.txt`;
  21/21 product source refs unchanged; stage tar `86e6aeef…` identical; Guard `6f835ffa…`,
  Core `89f41a8c…`, object `013e95e4…` identical both ends; no VM toolchain; contract
  counts 19/31/31.
- **Fresh Team2 preflight PASS:** owns `10.58.57.3`, not `10.58.57.1`; glibc 2.39; kernel
  `6.8.0-149`; `MemAvailable` 2 837 MiB; `10.213.77.0/30` free; fresh baseline 8 containers /
  20 listeners; 0 Hydra units/processes; 0 netns; 28/1/1/0 BPF; scope attestation `root 0600`.
- **`mirror-off`: PASS 19/19** (default off, no engine, no archive root, applied_revision 0,
  TCP+UDP byte-exact, lab removed, 10 host groups unchanged).
- **`mirror-archive-tcp`: 30 PASS / 1 FAIL.** Real `HYMARCH1` v1 archive (1 778 B, dir 0700 /
  file 0600) with 10 parsed records, metadata-only (`captured_len=0`), capture-scope
  completeness truthful (127/128 complete; 129/200 partial + source `truncated`), length
  matrix and binary byte-exact, off/on byte-identical, disable 4→5 and stops copies, four
  audit actions on JWT subject `663c1710-…`, no out-of-scope records.
- **The FAIL is a harness/evaluator defect, not product.** `mirror_apply_acked` requires
  `/api/v1/system/guard.mirror_enabled=true`, a projection refreshed only on the next 2 s
  reconcile tick (`reconcile.rs` `tick_once` → `view.record` → `apply_mirror`;
  `api/guard.rs::GuardView::record`). The driver read it 181 ms after the ACK while Core
  already reported `desired=applied=4`, `has_enabled_policy=true`. Evaluator path unchanged:
  `verify_mirror.py:566-581`.
- **`mirror-archive-udp`: NOT RUN; acceptance `ok:false` exit 1** (missing udp case; bindings
  valid for both available reports).
- **Host/cleanup:** independent snapshots identical to baseline except `fwupd.service`
  idle-exit (host churn); per-case diffs 0; residual 0 labs, 0 netns, 0 Hydra processes,
  8 containers, 20 listeners.
- **Secrets:** `sanitize-evidence` `ok:true` per case and before export; no `token*` file;
  count-only scan evidence roots 0 hits, export 344 files 0 hits.
- **NOT RUN:** `mirror-archive-udp`, three-case acceptance, M2 collector, M3 counters, dedupe
  real-path, HMAC/TLS, distinct-UID, resources, upgrade, production readiness.
- **Next:** reviewed harness fix round 5 for `gate_apply_acked` (ACK from
  `/api/v1/mirroring/status`, bounded `/system/guard` poll, or Guard `GetMirrorStatus`) plus a
  pinning test, then a fresh three-case rerun.

## Current-state update — 2026-12-05 (team2 mirror run 1: preflight PASS, mirror-off BLOCKED by a harness token-file defect)

**Team2-only, Guard-only, bounded.** Explicit user authorization *"You can also use team2 vm to
parallel test"*; no Proxy artifact/build/test/deploy and no product/pin/config change. Report:
[`docs/team2-guard-mirror-run1.md`](team2-guard-mirror-run1.md); process journal
[`PROCCESS.md`](../PROCCESS.md) §32; evidence
`/tmp/opencode/team2-mirror-run1-20261205-1555-7c4a/`.

- **Integrity both ends:** 15/15 harness files match `manifest-post-fix.txt`; 21/21 product
  source refs unchanged; stage tar `a2f0ac4e…` identical local/remote; Guard `6f835ffa…`
  (6 075 760 B) and Core `89f41a8c…` (23 741 976 B) identical both ends; no VM toolchain.
- **Fresh Team2 preflight PASS:** owns `10.58.57.3`, not `10.58.57.1`; Ubuntu 24.04.2, kernel
  `6.8.0-149`, glibc 2.39; `MemAvailable` 2 764 MiB; `10.213.77.0/30` free; 8 containers,
  20 listeners; 0 Hydra units/processes; 0 netns; 0 BPF pins. Private scope attestation
  `root 600`.
- **Driver `preflight` PASS** (rc 0, 10/10, `MemoryMax=2G`/`MemorySwapMax=0`/`CPUQuota=200%`).
- **`mirror-off` FAILED at Core login** before any gate-producing traffic: 19 rows =
  **14 PASS / 1 FAIL / 4 NOT RUN**. Cause is a **harness** defect: `mirror_api.py:569` writes
  `{"access_token": …}` while `read_token_file` (`:439-450`) returns raw text, so `:573` sends
  `Bearer <json>` and urllib rejects the header. Pure tests only write a raw token, so this is
  uncovered. The JWT also leaked into `logs/me.log` via the error text (evidence sanitized; the
  raw on-host log is secret-bearing until redacted). Not a product defect: login/user creation
  succeeded, Core API was ready, Guard captured from the startup snapshot.
- **Acceptance:** `mirror_acceptance.py --phase archive <off>/status.tsv` → **`ok:false`, exit
  1** (NOT RUN/FAIL rows + missing tcp/udp cases); no bindings. No M1 gate is PASS.
- **Host/cleanup:** independent host snapshots (host init mount namespace) before/after each
  phase are identical to baseline; all 10 `host_*_unchanged` PASS; owned lab removed with
  reviewed semantics; 0 labs/netns/Hydra processes; stage + evidence retained.
- **NOT RUN:** `mirror-archive-tcp`, `mirror-archive-udp`, acceptance, M2 collector, M3
  saturation/counters, dedupe, HMAC/TLS, distinct-UID, resources, upgrade, production readiness.
- **Next:** reviewed harness fix round 3 (token writer/reader agreement, JWT log redaction,
  producer-shaped `login`→`me`→`status` test), re-review + re-issue manifest, then re-run the
  same three cases on Team2.

## Current-state update — 2026-12-05 (team1 lifecycle run 5: case 5 upgrade ACCEPTED; five-case matrix green)

**Team1-only, Guard-only, bounded.** Explicit standing user authorization for `10.58.57.1`; no
Proxy artifact/build/test/deploy and no product/pin/config change. Report:
[`docs/team1-guard-lifecycle-run5.md`](team1-guard-lifecycle-run5.md); out-of-repo evidence
`/tmp/opencode/team1-lifecycle-run5-20261205-906d5717/report.md`. Input: scoped re-review round 6
**APPROVE** a fresh bounded `upgrade_in_place`, the round-6 same-source ACK/durable fix, and the
pair review (`APPROVE_PAIR_FOR_BOUNDED_UPGRADE_TEST`, manifest `3e1a6c0f…`).

- **Staged identity verified both ends, round-6 post:** `driver.sh 6ee091b0…`,
  `lifecycle_lib.sh 7dd94353…`, `cases.sh ae16b5ce…` (unchanged), `lifecycle.py 99a50d84…`,
  `test_lifecycle.py a8aeba5c…`, `README.md 58fd971c…` (round-6 post), `test_shell.sh d20a807d…`
  (unchanged), helper `6c1d94da…`; 148 shell checks / 136 Python tests reproduced.
- **Exact pair:** OLD `4438e6f0…` 6 075 872 B BuildID `262ea302…` → NEW `6f835ffa…` 6 075 760 B
  BuildID `e729f84e…`; both GLIBC 2.34 and embedding `013e95e4…`. Core `89f41a8c…`, kernel
  object, probe, config `705c8eda…`, pair manifest `3e1a6c0f…` and artifact manifest
  `34e1d019…` unchanged. The historical `0444` artifact was never chmod'd; an owned `0755` copy
  was staged beside `artifact/config/` so `guard_example_config` resolves.
- **Case 5: 68 rows — 67 PASS / 0 FAIL / 1 pending NOT RUN** (driver exit 3, 9 s). The fixed gate
  `upgrade_ack_advances_within_durable` now compares Core DB `capture_ack` with the same-epoch
  spool `state.durable_seq`: `db_ack_before=20 db_ack_after=40 spool_durable=40` (epoch
  `d5576fa2…`) → **PASS**, cached REST pair diagnostic only. Upgrade semantics all PASS: preserved
  epoch `d5576fa2…` and instance `guard-team1-daa238bb`, applied 1→1, Core survived, exact fixture
  round trip, staged identity unchanged, capture works (events 10→20), no `spool_epoch_change`,
  no duplicate rows (20/20 events, 20/20 messages), no extra loss, bad config refused with live
  state preserved. Spool `durable_seq 40 / acked_floor 40 / holes_complete`.
- **Finalize PASS** with 12 source-identity files (7 harness files + helper + approved pair
  manifest + artifact manifest + host snapshot scripts), raw status `788d450f…` immutable;
  **`acceptance ok:true`**; **five-case matrix `ok:true`** with the original accepted run-2 cases
  1–3 and run-3 case 4 plus fresh run-5 case 5, each with its own attestation and original
  absolute paths/mtimes — all five green, `problems: []`. Run-4's failing status `07a81522…` was
  not used or reinterpreted.
- **Host hygiene:** normalised host digest `63b1f9c1261d7f45…` identical before/post-driver/after
  (`diff` empty); mount digest `8e303ff6…` unchanged; `/run/netns` absent → empty dir → removed →
  absent (all stages recorded); netns 0; BPF 28/1/1/0; qdisc unchanged; production `hydra-core`
  684 / `hydra-proxy` 683 read fresh and untouched, no `hydra-guard`; iptables/nft identical;
  Docker 8; 0 lab processes. No production binary or unit upgraded.
- **Scope limits:** bounded TCP same-epoch upgrade only; no UDP or stale-epoch claim, no
  production upgrade, restart-recovery, release or whole-product approval. Mirroring (blocked on
  auth), collector, saturation/loss, distinct-UID, resources/soak, bundle and production readiness
  remain **NOT RUN**.

## Current-state update — 2026-12-05 (team1 lifecycle run 4: case 5 upgrade BLOCKED by a harness cross-source gate defect)

**Team1-only authorization; Guard/eBPF only, no Proxy.** Report:
[`docs/team1-guard-lifecycle-run4.md`](team1-guard-lifecycle-run4.md); out-of-repo evidence
`/tmp/opencode/team1-lifecycle-run4-20261205-e02c0eba/report.md`. Input: scoped re-review round 5
**APPROVE** a bounded fresh `upgrade_in_place`, plus the pair review
(`APPROVE_PAIR_FOR_BOUNDED_UPGRADE_TEST`, manifest `3e1a6c0f…`).

- **Staged identity verified both ends, equal to the accepted round-5 post-hashes:** `driver.sh
  6ee091b0…`, `cases.sh ae16b5ce…`, `lifecycle.py 9f8b1469…`, `test_lifecycle.py 184381c5…`,
  `README.md 5ca64436…`, `lifecycle_lib.sh 7dd94353…` and `test_shell.sh d20a807d…` unchanged;
  148 shell checks / 127 Python tests reproduced.
- **Exact pair:** OLD `4438e6f0…` 6 075 872 B BuildID `262ea302…` → NEW `6f835ffa…` 6 075 760 B
  BuildID `e729f84e…`; both GLIBC 2.34 and embedding `013e95e4…`. Core `89f41a8c…`, kernel
  object, probe and config unchanged. The historical `0444` artifact was never chmod'd; an owned
  `0755` copy was staged beside `artifact/config/` so `guard_example_config` resolves.
- **Case 5: 68 rows — 66 PASS / 1 FAIL / 1 NOT RUN** (driver exit 1). The upgrade itself was
  correct: preserved epoch `659724ae…` and instance, applied 1→1, Core survived, exact fixture
  round trip, staged identity unchanged, capture works (events 10→20), no `spool_epoch_change`,
  no duplicate rows (20/20 events, 20/20 messages), no extra loss, bad config refused with live
  state preserved. Spool `durable_seq 40 / acked_floor 40 / holes_complete`.
- **The single FAIL is a harness cross-source defect.** `upgrade_ack_advances_within_durable`
  compares **Core DB `capture_ack` (40)** with the **Guard REST cached `durable_sequence` (20)**
  and reports "ack exceeds the durable watermark", while the same snapshot's
  `spool.state.durable_seq` is **40** (so DB 40 ≤ 40 and API 20 ≤ 20 both hold). The API view is
  served from a ≈2 s reconcile cache and `lifecycle_wait_ack` waits on the DB ACK, not the cache.
  Not fixed here; no gate weakening.
- **No attestation fabricated:** `finalize` was deliberately not run for a failing status.
  `acceptance` → `ok:false` (gate FAIL + attestation missing); five-case matrix with the four
  earlier originals → four **green** with `problems: []`, `upgrade_in_place` not green,
  `matrix.ok:false`. No old status/attestation copied, edited or recomputed.
- **Host hygiene:** normalised host digest `63b1f9c1261d7f45…` identical before/post-driver/after
  (`diff` empty); mount digest `8e303ff6…` unchanged; `/run/netns` absent → empty dir → removed;
  netns 0; BPF 28/1/1/0; qdisc unchanged; production `hydra-core` 684 / `hydra-proxy` 683 read
  fresh and untouched, no `hydra-guard`; iptables/nft identical; Docker 8. No production binary
  or unit upgraded; failure lab and raw `status.tsv` preserved.
- **Still NOT RUN:** actual-upgrade PASS, restart-recovery, mirroring (blocked on auth),
  collector, saturation/loss, distinct-UID, resources/soak, bundle, production readiness.

## Current-state update — 2026-12-05 (delivery scope: Guard-only; Proxy gates out of delivery)

**Explicit user delivery amendment.** Verbatim: *"Proxy is deprecated, no proxy, we capture via
ebpf"*. Decision record: DECISIONS046; process journal: [`PROCCESS.md`](../PROCCESS.md) §29. For
this delivery the supported pair is **Core + Guard only**, and the only required two-process smoke
is Core+Guard.

- **Required two-process smoke: CLOSED by run 8 (bounded).** The run-8 Core+Guard slice *is* the
  delivery's two-process smoke — real Core control plane (startup with a validated one-service
  config/snapshot, capture ingest, commit and ACK; no snapshot *apply* is claimed) plus real Guard
  TCX attach, TCP/UDP capture, byte integrity and `SIGKILL` detach, **TCP 62/62 and UDP 62/62,
  acceptance `ok:true`** (run-8 update below, `docs/team1-guard-runtime-run8.md`, DECISIONS046 D9).
  This closes the *smoke obligation* only; it is not whole-product acceptance, not an
  authentication/security review, and not release or production readiness.
- **Proxy gates leave the delivery.** No Proxy **delivery** artifact, build, deploy, acceptance or
  release gate is part of this delivery. R5/TB-06 — the **Core+Proxy** smoke task, class C,
  required only if the Proxy pair is advertised and it is not here — is a different pair from the
  closed run-8 Core+Guard smoke and stays out of delivery, together with the unrebuilt Proxy
  release repack and every Proxy performance/visibility gate: all **out of delivery scope — not a
  new PASS and not a blocker**. Workspace compilation and static/contract compatibility checks of
  the preserved Proxy code remain allowed where the host permits builds; they are preservation
  checks, not Proxy delivery gates, and no new dedicated Proxy testing is required.
- **Nothing Proxy is deleted or rewritten.** `apps/hydra-proxy`, the canonical proxy proto and its
  field numbers, Proxy tests/docs/artifacts and every historical Core+Proxy result (including the
  Gate 3 latency failures) are preserved exactly as recorded.
- **Mixed Core+Proxy+Guard is out of delivery** and is not claimed validated; the mixed topology
  stays permitted by `SPEC.md` §15 for a future delivery only.
- **Architecture and modes unchanged.** Core is still the only SQLite owner, Guard stays
  independent with bounded local state, kernel observations stay bounded, OBSERVE plus diagnostic
  mirroring only, and SHADOW/FAST/STRICT_RESPONSE stay unavailable and unadvertised.
- **Runtime placement.** Local runtime remains forbidden. The user's exact words for the second VM
  are *"You can also use team2 vm to parallel test"*; applied narrowly for **this session only**,
  that plus the Team1 authorization covers **team1 and team2 as target VMs** for Guard-only runtime
  work; gateway/ForcAD are excluded and no other host is authorized (DECISIONS046 D7).
- **Production processes and services untouched.** On **Team1**, the run-8 observation of
  production `hydra-core` 684 / `hydra-proxy` 683 (no `hydra-guard`) is a dated snapshot — not a
  permanent current-state claim — and must not be killed, restarted, reconfigured or attached to.
  On **Team2** the 2026-12-05 preflight found **no Hydra state at all** (0 hydra units, 0 matching
  processes, 0 netns, no Hydra BPF/qdisc/firewall/pins) while eight existing Docker CTF containers
  and their ~20 published listeners are live operator services to preserve. This scope change is
  not authorization to disrupt anything actually present.
- **Open Guard gates are unchanged:** TB-02b restart/upgrade (next), mirroring runtime (including
  the `SPEC.md` §15 secret/replay/credential/audit obligations), saturation/loss, distinct-UID,
  resource measurements, release bundle. Current bounded facts stay as recorded in the run-8 update
  below: TCP 62/62 and UDP 62/62 on Guard `6f835ffa…`.

Status: **M0 documentation amendment complete; M1 source review APPROVED; Gate 3 NOT PASSED. Latest runtime is r14 attempt 1 on team1: the r14 chain (stage STAGED 681 revision_target r14 -> verify PASS 8 absolute-path objects distinct roots -> one w1 gate, six boundaries) ran end to end and the r14 probe contract held on real data (live_batch[ms] sum == live_batches == 410, 12/12 declared, unknown_fields none). Gate 3 latency is UNMEASURED: the probe's flow listing returned 0 rows on BOTH complete attempts (no_match 36/37, selected_flow_id null), the same measurement-selection class as r13. No store-eviction attribution is made: the store_evicted counts are the coverage sample, not the probe, and this export has no identity/body-call proof. The last MEASURED latency remains r12 39.058 s FAIL. r13 latency also UNMEASURED. M2-M7 not started, blocked in delivery order.**
Date: 2026-12-03.
Decision: [`docs/adr/ADR-041-multi-backend-network-plane.md`](adr/ADR-041-multi-backend-network-plane.md) (DECISIONS041).
Design input: [`docs/HYDRA_MULTI_BACKEND_SPEC.md`](HYDRA_MULTI_BACKEND_SPEC.md).
Delivery order: [`IMPLEMENTATION_PLAN.md` — the implementation plan (deleted, 06ca67d) "Multi-backend delivery".
M1 evidence: [`docs/multi-backend-implementation.md`](multi-backend-implementation.md) (implementer), [`docs/multi-backend-code-review.md`](multi-backend-code-review.md) (source review, approved), [`docs/multi-backend-team1-m1-r3.md`](multi-backend-team1-m1-r3.md) (r3 gates 1–2, historical), [`docs/multi-backend-team1-gate3.md`](multi-backend-team1-gate3.md) (r3 Gate 3), [`docs/multi-backend-team1-r6-f1.md`](multi-backend-team1-r6-f1.md) (r6 one-level Gate 3), [`docs/multi-backend-r6-review.md`](multi-backend-r6-review.md) (r6 review), [`docs/multi-backend-team1-r10-trace.md`](multi-backend-team1-r10-trace.md) (latest r10 runtime), [`docs/multi-backend-r10-publication-review.md`](multi-backend-r10-publication-review.md) (r10 publication-stage review), [`docs/multi-backend-r7-instrumentation.md`](multi-backend-r7-instrumentation.md) and [`docs/multi-backend-r7-review.md`](multi-backend-r7-review.md) (r7 built, tracer on hold), [`docs/multi-backend-r11-review.md`](multi-backend-r11-review.md) (r11 reviews: first MUST FIX B1/B2, second MUST FIX admission/evidence, third **APPROVE BUILD**) and [`docs/multi-backend-r11-review-response.md`](multi-backend-r11-review-response.md) (r11 fixes + strict-lint cleanup), [`docs/multi-backend-team1-r11-trace.md`](multi-backend-team1-r11-trace.md) (r11 one-worker run, 36.488 s FAIL, Core ingest backlog) and [`docs/multi-backend-r11-source-analysis.md`](multi-backend-r11-source-analysis.md) (Core consumer evidence, corrected) and [`docs/multi-backend-r12-consumer-diagnostic-design.md`](multi-backend-r12-consumer-diagnostic-design.md) (M2 diagnostic design, awaiting approval) and [`docs/multi-backend-r11-live-lane-counts.md`](multi-backend-r11-live-lane-counts.md) (M1 read-only counts) and [`docs/multi-backend-team1-r4-f2.md`](multi-backend-team1-r4-f2.md) (r4, historical). Counter meanings: [`docs/telemetry-counters.md`](telemetry-counters.md).
Baseline evidence: `docs/multi-backend-baseline.md`, owned by the concurrent baseline pass. This file does not duplicate it and must not be used in place of it. At the time of writing, that report exists and records a **red baseline**: clippy fails at `HEAD`, one core unit test is flaky under parallel execution, and the 128-flow UDP/capture stress gate is unresolved and unverified. Those findings are the baseline pass's evidence, not this pass's runs.

## Current-state update — 2026-12-05 (team1 lifecycle run 3: fresh core_restart accepted; four supported cases green)

**Team1-only authorization; Guard/eBPF only, no Proxy.** Report:
[`docs/team1-guard-lifecycle-run3.md`](team1-guard-lifecycle-run3.md); out-of-repo evidence
`/tmp/opencode/team1-lifecycle-run3-20261205-4e0b5291/report.md`. Input: scoped re-review round 4
**APPROVE** a fresh `core_restart` plus reuse of the accepted run-2 cases 1–3 (case 5 NOT RUN).

- **Staged identity verified both ends, equal to the accepted round-4 post-hashes:** `driver.sh
  7551e1a2…` (unchanged), `lifecycle_lib.sh 7dd94353…`, `cases.sh d01bae77…`, `lifecycle.py
  14eb132c…`, `test_lifecycle.py d06cb379…`, `test_shell.sh d20a807d…`, `README.md 924b5a60…`.
  Artifacts unchanged: Guard `6f835ffa…`, Core `89f41a8c…`, object `013e95e4…`, probe
  `6c1d94da…`, config `705c8eda…`, manifest `34e1d019…`. 148 shell checks / 107 Python tests
  reproduced. The round-4 readers return the real nested envelope from the preserved run-2
  case-4 spool file (`durable_seq 40`, `acked_floor 20`); `--host-*-digest` still refused.
- **Fresh `core_restart`: accepted.** 63 rows, **62 PASS / 0 FAIL / 1 NOT RUN** (host pending),
  no duplicate gates. `core_pid_replaced_owned` (1847803→1848210), `core_restarted`,
  `core_restart_resume_from_committed_cursor` (ack 20, max 20→60, rows ≤ ack 10→10),
  `core_restart_no_duplicate_rows` (0/0), `core_restart_ack_advances` (20→60),
  `core_restart_no_epoch_change` (0 resets), **`capture_continued_while_core_down` (durable
  20→40 — the run-2 blocker)**, `core_restart_no_loss` — all PASS. Finalize PASS with 9 bound
  source identities; acceptance **`ok:true`**.
- **Four supported cases all green** (`problems: []`, per-case `ok:true`, 65/67/66/63 rows):
  `guard_restart_same_epoch`, `guard_restart_new_epoch`,
  `guard_restart_new_epoch_empty_spool` (run-2 originals, statuses and attestations unmodified)
  plus the fresh `core_restart`. `upgrade_in_place` `covered:false / not_run:true` — no distinct
  approved pair. The harness aggregate `matrix.ok` is `false` **solely** because case 5 is
  uncovered: `matrix()` requires all five green by design (its own tests assert this). No matrix
  relaxation, no harness edit.
- **Host hygiene:** normalised host digest `63b1f9c1261d7f45…` identical before/after (`diff`
  empty); mount digest `8e303ff6…` unchanged; `/run/netns` absent → empty dir → removed (recorded
  per stage); netns 0; BPF 28/1/1/0; qdisc unchanged; production `hydra-core` 684 /
  `hydra-proxy` 683 unchanged, no `hydra-guard`; iptables/nft identical; Docker 8.
- **Still NOT RUN:** mirroring, saturation/loss, distinct-UID, resource/soak, release bundle,
  actual upgrade, production readiness. Bounded lifecycle slice only.

## Current-state update — 2026-12-05 (team1 lifecycle run 2: cases 1–3 accepted, case 4 blocked by a harness spool-reader defect)

**Team1-only authorization; Guard/eBPF only, no Proxy.** Report:
[`docs/team1-guard-lifecycle-run2.md`](team1-guard-lifecycle-run2.md); out-of-repo evidence
`/tmp/opencode/team1-lifecycle-run2-20261205-5654a2b3/report.md`. Input: scoped re-review round 3
**APPROVE** for bounded cases 1–4 (F1/F2 verified fixed; runtime NOT RUN).

- **Staged identity verified both ends, equal to the accepted round-3 hashes:** `driver.sh
  7551e1a2…`, `lifecycle_lib.sh 1c329250…`, `lifecycle.py 9896fb55…`, `test_lifecycle.py
  b30d17c3…`, `test_shell.sh b9700dbe…`, `README.md da6923e4…`, `cases.sh b8deaf80…`. Artifacts
  unchanged: Guard `6f835ffa…`, Core `89f41a8c…`, object `013e95e4…`, probe `6c1d94da…`, config
  `705c8eda…`, manifest `34e1d019…`. 124 shell checks / 96 Python tests reproduced. The removed
  `--host-*-digest` flags are refused (rc=2); `host_hygiene_operator` is a pending lifecycle gate
  and `no_unowned_lab_process` is postflight-only.
- **Cases 1–3 accepted (`ok:true` each).** Fresh lab per case, serial, 2 GiB / 200 % scope, driver
  exit 3 (pending host gate only, no other FAIL/NOT RUN/duplicate), then `finalize` + `acceptance
  --attestation`:
  - same epoch — 64 PASS / 1 NOT RUN; epoch and instance preserved, durable 0→40, ACK 20→40,
    applied 1/1, resume at committed cursor, 0 duplicate rows, no epoch-change loss.
  - new epoch — 66 PASS / 1 NOT RUN; E1→E2 with first sequence **1**, **exactly one
    `spool_epoch_change`** marker (range 1..1, presence only), **old epoch not ACKed**, one source
    row per epoch, no silent merge.
  - empty new spool — 65 PASS / 1 NOT RUN; 10 s / 21-sample idle with **no error, no premature
    ACK, no reset row**, then first batch seq 1 with the reset row; old epoch not ACKed.
- **Case 4 `core_restart`: FAIL — harness defect, not product.** Driver exit 1, 46 PASS / 1 FAIL
  / 16 NOT RUN. Product was correct (`durable_seq 40`, ACK stayed 20 while Core was down,
  during-Core-down client 5/5 exact). `lifecycle_lib.sh:813-823` reads `durable_seq` at the top
  level while the file nests it under `state` (`lifecycle.py:2089` is correct), so the wait always
  times out. Helper used only by `case_core_restart`; cases 1–3 unaffected. No attestation
  fabricated for case 4.
- **Matrix:** `ok:false` — three green, `core_restart` not green, `upgrade_in_place`
  `covered:false` (**NOT RUN**, no distinct approved pair).
- **Host hygiene:** normalised host digest `63b1f9c1261d7f45…` identical before/after every case;
  mount digest `8e303ff6…` unchanged; `/run/netns` mount absent and its empty directory recorded
  per stage then removed; netns 0; BPF 28/1/1/0; qdisc unchanged; production `hydra-core` 684 /
  `hydra-proxy` 683 unchanged, no `hydra-guard`; iptables/nft identical; Docker 8.
- **Still NOT RUN:** upgrade, mirroring, saturation/loss, distinct-UID, resource/soak, mixed
  Core+Proxy, production readiness. Bounded lifecycle slice only.

## Current-state update — 2026-12-05 (team1 lifecycle run 1: case 1 substantively green, BLOCKED by a harness duplicate-gate defect)

**Team1-only authorization; Guard/eBPF only, no Proxy.** Report:
[`docs/team1-guard-lifecycle-run1.md`](team1-guard-lifecycle-run1.md); out-of-repo evidence
`/tmp/opencode/team1-lifecycle-run1-20261205-0b2d0077/report.md`. Input: scoped re-review round 2
**APPROVE** for the bounded 4 cases (runtime NOT RUN). Prerequisite met: run-8 TCP/UDP each 62/62 PASS.

- **Staged identity verified on both ends:** `driver.sh 0c0037d0…`, `lifecycle_lib.sh 92de8248…`,
  `cases.sh b8deaf80…`, `lifecycle.py 1e39a4e5…`, `test_lifecycle.py f28e52b5…`,
  `README.md fc387eb5…`, `test_shell.sh 9c34b25c…`, helper `6c1d94da…`; Guard `6f835ffa…`,
  Core `89f41a8c…`, config `705c8eda…`, manifest `34e1d019…`. Local suites reproduced 114 shell
  checks / 81 Python tests. Layout must be sibling to `guard-team1` (`driver.sh:44`). Separate
  `scope=guard-lifecycle` attestation created at `/root/guard-lifecycle-scope.txt` and accepted.
- **Case 1 `guard_restart_same_epoch`: executed, substantively green.** Exit 3,
  `PASS=65 FAIL=0 NOT_RUN=1`, 66 rows, **65 distinct required gates all PASS** — same epoch
  `b7c39ca9…` preserved, instance `guard-team1-08c7e81c` preserved, durable 0→40, ACK 20→40,
  applied revision 1/1, resume from committed cursor with 0 duplicate rows, no epoch-change loss,
  single `capture_source` row, object `013e95e4…`, observe-only, Guard restarted with an owned
  fresh PID, Core survived, fixture round trip PASS.
- **BLOCKER — duplicate required gate.** Acceptance returns `ok:false` with exactly
  `gate no_unowned_lab_process recorded 2 times (expected exactly once)`.
  `no_unowned_lab_process` is a **lifecycle**-phase gate in `COMMON_SHELL_CONTRACT`, but
  `driver.sh:417` runs `lifecycle_fill_missing_not_run "lifecycle"` **before** the only producer
  (`driver.sh:421`), which hard-codes `record lifecycle`; the filler writes `NOT RUN` and the
  producer then writes `PASS`. `POSTFLIGHT_GATES` does not contain the gate, so no other phase
  absorbs it. Unconditional ordering ⇒ **all five cases** affected, none can reach `ok:true`.
  No harness edit, no `status.tsv` edit, no retry. Suggested owner fix: move the producer call
  before the fill, or record it under `postflight` and add it to `POSTFLIGHT_GATES`.
- **Secondary — `host_hygiene_operator` ordering.** The gate compares the two digests **at driver
  start**, but the README asks for a before/after measurement around the case, so a truthful after
  value cannot exist at argv time in one pass. Handled without fabrication: measured before,
  supplied for both flags, measured again and verified equality — raw before/after byte-identical
  (`54d1b6df…`, 185 lines each, `diff` empty). The PASS is verified true and raw outputs are
  preserved (addressing the run-8 summary-only limit).
- **Host hygiene:** host mount digest `8e303ff6…` unchanged; `/run/netns` absent → empty dir →
  removed; netns 0; BPF 28/1/1/0; qdisc unchanged; production `hydra-core` 684 / `hydra-proxy` 683
  unchanged, no `hydra-guard`; listeners 31; iptables/nft identical.
- **Matrix:** 1 EXECUTED (65/65 gates PASS, acceptance `ok:false` on the duplicate); 2, 3, 4
  **NOT RUN** (stopped at the harness defect); 5 `upgrade_in_place` **NOT RUN** (no distinct
  approved pair). No restart-recovery, upgrade, mirror, saturation/loss, distinct-UID, mixed
  Core+Proxy or release claim.

## Current-state update — 2026-12-05 (team1 run 8: TCP 62/62 PASS, UDP 62/62 PASS, acceptance ok:true)

**Team1-only authorization for this bounded crash validation; no other host.** Report:
[`docs/team1-guard-runtime-run8.md`](team1-guard-runtime-run8.md); out-of-repo evidence
`/tmp/opencode/team1-runtime-run8-20261205-74464eb9/report.md`. Input: independent integration
review **APPROVE** for exactly this TCP/UDP crash validation on Guard `6f835ffa…`.

- **Artifacts (copy-only, re-hashed both ends):** Guard `6f835ffa…` (6 075 760 B, GLIBC 2.34),
  Core `89f41a8c…` (2.39), test binary `1a02740d…`, probe v4 `6c1d94da…` (2.34), config
  `705c8eda…`, embedded object `013e95e4…` (182 368 B at offset 495 225). Fresh stage; no VM
  build; FINAL tarball neither used nor repacked. The driver's `DEFAULT_CORE_BIN` still resolves
  to the prior capture-fixes tree (review M2), so **all** paths were passed explicitly and every
  artifact byte was staged.
- **TCP `--phase crash --transport tcp`: PASS 62/62.** 20 messages (10 C2S + 10 S2C), 10 flows,
  20 events, lengths 127/128/129/200/200 per direction per run, preview 128 cap with truthful
  truncation; `capture_source.instance_id = "guard-team1-03c212cc"` (equal to the Guard's
  advertised id), spool `durable_seq 40` = ACK 40, no loss; attach ids 413/414,
  `sigkill_auto_detach` (`net_seen 1→0`), no pin, Core survived. **Identical to run 7 — no
  regression.**
- **UDP `--phase crash --transport udp`: PASS 62/62.** The run-7 failure is fixed:
  `udp_len_127/128/129/200` now PASS with `udp_len_0/4`, preview bound and zero-flow
  distinctness. Measured **24 messages** (12 per direction), lengths
  `{0:4,4:4,127:4,128:4,129:4,200:4}`, **3 flows**, `body_bytes_seen` = exact sent length for all
  24, preview `min(len,128)`, truncation only 129/200, coverage `partial` **per message** (no
  flow-wide complete claim). ACK 27 = durable 27; no loss rows.
- **Prediction vs actual:** predicted 24 messages / 3 flows / 27 events — messages and flows match,
  and 27 matches at the durable/ACK record level, but the persisted `traffic_events_zstd` table
  holds 19 rows (3 `flow_opened` + 16 `capture_terminal`). The 8 messages without a terminal row
  are exactly the 8 partial-coverage datagrams (observed 16/16 complete have one, 8/8 partial do
  not). No loss; recorded as an observed accounting difference, not a gate failure. Kernel
  counters were not re-collected (optional; would have required repeating the case).
- **Acceptance (both reports, 62 rows each):** `ok: true`, exit 0 — `problems: []`, required
  gates present/pass, one ownership branch each, `both_cases_green` and `no_duplicate_cases` true.
- **Host hygiene:** host mount digest `8e303ff6…` unchanged after each case; `/run/netns` mount
  absent throughout (empty dir removed); netns 0; BPF 28/1/1/0; qdisc unchanged; production
  `hydra-core` 684 / `hydra-proxy` 683 unchanged, no `hydra-guard`; iptables `dc7db177…` and nft
  `843395f2…` identical.
- **Still NOT RUN:** TB-02b restart/upgrade (`guard_restart_*`, `core_restart`,
  `upgrade_in_place`), the concurrent `guard-lifecycle` harness, mirroring, saturation/loss,
  distinct-UID path, Core+Proxy/mixed smoke, resource measurements, production readiness. The
  Guard contains the stale-epoch fix but the crash phase has no restart, so no stale-epoch or
  recovery behaviour is exercised or claimed.

## Current-state update — 2026-12-05 (UDP + stale-epoch Guard TEST pin built; runtime NOT RUN)

**Scope: build/static + test-pin docs only.** One new kernel-feature Guard is built from the four
reviewed Guard sources (UDP datagram-boundary fix `flows/table.rs`/`flows/tests.rs`; stale-epoch fix
`grpc/telemetry.rs`/`grpc/tests.rs`) and pinned as a **TEST** artifact for the upcoming Team1
TCP/UDP crash validation. No product source/test/kernel/Core/probe/config change and no Git write;
the 238-entry dirty tree and 9 pre-existing staged renames are preserved. Inputs:
`/tmp/opencode/udp-datagram-review-20261205/report.md` and
`/tmp/opencode/guard-stale-epoch-review-20261205/report.md` (both **APPROVE**, source-level).
Integration record: `/tmp/opencode/udp-epoch-guard-integration-20261205/`.

- **New Guard (static identity).** `6f835ffa65c1eafaceb5d00140fa3e812cf85bfb0691e7162307a2e6a81203dd`,
  6 075 760 B, GLIBC 2.34; embeds kernel object `013e95e4…` (182 368 B, `cmp` identical). Built
  `--features kernel --release --locked --offline` in a fresh isolated target, kache bypassed, zero
  network fetch. Reviewed sources: `flows/table.rs` `b9ebb8ea…`, `flows/tests.rs` `1e83624b…`,
  `grpc/telemetry.rs` `89dd4723…`, `grpc/tests.rs` `d00d3e3e…`.
- **Unchanged artifacts (re-hashed, no rebuild).** Core `89f41a8c…`, test binary `1a02740d…`, probe
  v4 `6c1d94da…`, config `705c8eda…`. Old Guard `4438e6f0…` preserved immutable as historical, not
  rejected.
- **TEST pin, not a release.** This pin is an approved bounded-validation test artifact for the
  Team1 TCP/UDP crash run; it is **not** production release approval. Production release remains
  **blocked** on TB-02b. Staging this test artifact must not be read as release approval, and the
  earlier "release/pin blocked pending runtime" wording must not circularly block staging it.
- **Evidence boundary.** Run-7 stands unchanged: TCP `62/62` PASS, UDP `61 PASS / 1 FAIL`
  (`decoded_preview_and_coverage`), acceptance `ok: false`. TCP/UDP on the new Guard are **NOT RUN**;
  TB-02b restart/upgrade is **NOT RUN**. Report corrections carried (owner report/raw logs not
  rewritten): 257 pre-existing + 7 new = 264 tests (six defect-revealing RED + one prior-passing
  truncation-prefix guard); coverage is per-message at emission, not flow aggregate; `scope_changed`
  uses `start_observed=false` for UDP too.

## Current-state update — 2026-12-05 (Guard stale-epoch source reviewed; docs prerequisite P1 closed; runtime NOT RUN)

**Scope: documentation only.** DECISIONS044 review-round-3 addendum, `docs/guard-shared-interfaces.md`
epoch contract, PROCCESS §26. No source/test/artifact/pin/harness/contract/build change and no Git
write; the 238-entry dirty tree is preserved. Inputs: implementer
`/tmp/opencode/guard-stale-epoch-fix-20261205/report.md`; independent review
`/tmp/opencode/guard-stale-epoch-review-20261205/report.md` (**APPROVE — source-level**).

- **Reviewed Guard source contract.** A non-empty `spool_epoch_id` that differs from the current
  Guard epoch is a capture-epoch change: serve the **current** epoch from sequence 0 and stamp
  every batch with it, never resume the stale cursor. Matching/empty epochs keep their existing
  cursor semantics; ACK stays strict on the current epoch; no silent merge/renumber. A new empty
  spool opens idle; Core learns the epoch from the first delivered batch (not `GetStatus`) and
  records the `spool_epoch_change` reset then. That row counts reorder-window drops and uses the
  fixed `1..1` marker — not a quantified old-epoch loss. `capture_source` stays one row per
  `(backend_kind, epoch)` naming the latest non-empty serving instance.
- **Historical scoping.** The earlier transport/identity slices did not fix this; their
  "separate follow-up / no restart recovery" statements remain true for those slices. This update
  records the follow-up as source-reviewed, not runtime-proven.
- **Artifacts unchanged.** The fix is **not** in run-7 Guard `4438e6f0…` or the current pin; no
  rebuild, no new Guard hash (unknown until a future reviewed build), Core `89f41a8c…` and object
  `013e95e4…` remain normative. Run-7 stands: TCP `62/62` PASS, UDP `61 PASS / 1 FAIL`, acceptance
  `ok: false`.
- **Gate effect.** Review P1 (stale docs) is closed; release/pinning remains blocked on TB-02b,
  whose same-epoch, new-epoch, empty-spool, Core-restart, upgrade and host-hygiene cases are all
  **NOT RUN**. P2 is deferred to a focused test/runtime case; P3/P6/P7 are accepted minors; P4/P5
  are recorded as fix-report wording/count corrections without editing the other owner's report
  or raw logs.

## Current-state update — 2026-12-05 (team1 run 7: load-only PASS, wire 4/4, TCP 62/62 PASS, UDP 1 gate FAIL)

**Team1-only authorization for this bounded sequence; no other host.** Report:
[`docs/team1-guard-runtime-run7.md`](team1-guard-runtime-run7.md); out-of-repo evidence
`/tmp/opencode/team1-runtime-run7-20261205-447f1307/report.md`. Input: independent integration review
**APPROVE** for exactly `load-only` → four wire tests → TCP → UDP.

- **Artifacts (copy-only, re-hashed both ends):** object `013e95e4…` (182 368 B), Guard `4438e6f0…`
  (GLIBC 2.34), Core `89f41a8c…` (GLIBC 2.39), test binary `1a02740d…`, probe v4 `6c1d94da…`,
  config `705c8eda…`. Fresh stage; no VM build; FINAL tarball neither used nor repacked.
- **Phase 1 — `--phase load-only`: PASS 33/33.** First verifier PASS for `013e95e4…`:
  `attached=false`, `pinned=false`, `maps_created=4`, both programs `2/2`, no residue, all
  `production_*_unchanged` PASS.
- **Phase 2 — four UDS wire tests: PASS 4/4** on `1a02740d…`, each `1 passed`; the fresh-ingest and
  resume tests assert `capture_source.instance_id == "guard-wire-test"`.
- **Phase 3a — TCP: PASS 62/62.** F-A and F-B both fixed and measured: `capture_source.instance_id =
  "guard-team1-78eacef6"` (equal to the Guard's advertised id), ACK 40, 20 messages (10 C2S + 10 S2C,
  5 per direction per client), byte-exact lengths with preview 128 cap, spool `durable_seq 40` = ACK =
  DB 40 records (predicted 40 vs the old 30). Kernel counters: `payload_read_failed` **0** (was 0→10),
  `preview_truncated` 12 (6/run, was 3), `reserve_failed` 0.
- **Phase 3b — UDP: FAIL 61/1/0.** `decoded_preview_and_coverage` fails (`udp_len_127/128/129/200`
  false). Fixture round trip PASS (all six lengths echoed exactly), but Core stored only 16 messages
  (8 per direction) with lengths **0, 4, 123, 1** per direction per run while the kernel reported
  `scope_matched` 24 (12/run = 6 × 2 directions), `payload_read_failed` **0**, `preview_truncated` 8
  (4/run) and no loss rows. That is a UDP-specific record length/count discrepancy, not the fixed TCP
  egress linearisation bug; root cause **not established**.
- **Acceptance (both reports, 62 rows each):** `ok: false`, exit 1 — TCP problems `[]`, UDP problems
  `["gate decoded_preview_and_coverage is FAIL"]`. **NOT ACCEPTED.**
- **Host hygiene:** host mount digest `8e303ff6…` unchanged after every phase; `/run/netns` mount absent
  throughout (empty dir removed); netns 0; BPF 28/1/1/0; qdisc unchanged; production `hydra-core` 684 /
  `hydra-proxy` 683 unchanged, no `hydra-guard`; iptables `dc7db177…` and nft `843395f2…` identical.
- **Still NOT RUN:** Guard stale-epoch/restart recovery, mirroring, saturation/loss, upgrade in place,
  distinct-UID path, Core+Proxy/mixed smoke, production readiness.

## Current-state update — 2026-12-05 (capture fixes consolidated: reviews APPROVE, artifacts built; runtime NOT RUN)

**Scope: artifact/pin integration only.** Inputs: kernel delta review #5
(`/tmp/opencode/kernel-egress-review-20261205/report.md`, **APPROVE_COMPONENT_FOR_LOAD_TEST**
for object `013e95e4…`), the kernel fix package
(`/tmp/opencode/kernel-egress-fix-20261205/{report,review-package}.md`), the Core F-A
identity review (`/tmp/opencode/core-source-identity-review-20261205/report.md`,
**APPROVE**), and the build-only artifacts
(`/tmp/opencode/core-identity-artifacts-20261205/{report.md,artifact-manifest.json}`).
Integration record: `/tmp/opencode/capture-fixes-integration-20261205/`. No kernel/Core
source edit, no proto/OpenAPI/migration/frontend change, no runtime, no Git write; the
237-entry dirty tree is preserved.

- **F-B kernel object promoted and pinned.** The exact reviewed bytes
  `013e95e4b61d0f7d8c5cdee698c56b7b9c28767a08e0d8fac2af096b36dab410` (182 368 B)
  were promoted to `target/generated/hydra-ebpf/guard-ebpf.o` plus sidecar by the
  existing atomic publication procedure (no rebuild). Kernel source unchanged
  (bundle `8c43b9fb…`); classifier/maps sections byte-identical to `ff02c40c…`.
  Object component approved; **verifier load is NOT RUN**.
- **Kernel-enabled Guard rebuilt** (`4438e6f0…`, 6 075 872 B, GLIBC 2.34); build
  script exported `HYDRA_GUARD_EBPF_SHA256=013e95e4…`, embedded object extracted at
  offset 495278, 182 368 B, `cmp`-identical to the candidate. Static identity only.
- **F-A Core reused from the reviewed build.** `hydra-core` `89f41a8c…`
  (23 741 976 B, GLIBC 2.39) and test binary `1a02740d…` (484 423 872 B, GLIBC
  2.39) were hash-verified, not rebuilt (no redundant LTO). The four temp-UDS wire
  tests remain **compiled, NOT RUN**.
- **Probe/helper v4 and config.** Probe `6c1d94da…` (967 560 B, GLIBC 2.34) pins
  the new object; the old-object refusal test was RED before the pin refresh and
  GREEN after. `config/guard.example.toml` (`705c8eda…`) now names the embedded
  object. Driver/README/test pins and default paths point at the staged
  `~/.guard-build/artifact/capture-fixes-20261205/` tree.
- **Runtime unchanged.** Run 6 still stands: TCP **60 PASS / 2 FAIL** (F-A, F-B),
  UDP **NOT RUN**, acceptance `ok: false`. No F-A/F-B gate is marked green by this
  integration. Guard stale-epoch asymmetry and mirroring/saturation/upgrade/
  distinct-UID stages remain pending.

## Current-state update — 2026-12-05 (F-A Guard source identity fixed in source; static only; runtime NOT RUN)

**Scope: Core identity only.** Implementation
`/tmp/opencode/core-source-identity-fix-20261205/report.md`; independent review
`/tmp/opencode/core-source-identity-review-20261205/report.md`; decision: DECISIONS044
review-round-2 addendum. No proto, schema, OpenAPI, migration, frontend, Guard, kernel or pin
change; no gate weakened; no Git write.

- **Implemented.** The Guard adapter returns the `GuardStatus.instance_id` it observes in the
  **same** readiness observation (`CaptureReadiness { ready, source }`); `CaptureSession::source()`
  is removed. The consumer stamps that source onto every committed batch, so
  `capture_source.instance_id` is the advertised Guard id instead of `""`. Proxy remains
  `CaptureSource::proxy()` with its current empty id. A ready Guard that advertises an empty id
  is rejected fail-closed: no stream, no commit, no ACK, one WARN per failure streak. A Guard
  with no spool/epoch is still "wait", not an error.
- **Storage limit.** `capture_source` stays one row per epoch and the upsert keeps the latest
  non-empty `instance_id`; a different instance serving the same epoch overwrites the
  attribution. This is **not** per-batch history; no schema change and no multi-instance claim.
  The bound is 128 **characters** in Core (matching `backend_instances`); Core does not enforce
  the Guard's 128-**byte** validator, and a nonconforming id can be truncated (deferred F-2).
- **Verification (static only).** `fmt`/`check`/`clippy -D warnings`/`check-architecture.py`
  pass; **78 distinct tests green across 5 filtered runs (82 executions, not 82 distinct
  tests)**. The Guard/Proxy temp-UDS wire tests are **compiled (`--no-run`), NOT RUN**;
  `check-contracts.sh` **NOT RUN** (no contract change). Runtime acceptance remains **NOT RUN**.
- **Artifacts.** Approved Core `0ab8fcb2…` **does not include** this change; a new Core/test
  build is required before the team1 re-run. No Guard/kernel/helper/config pin was refreshed and
  no binary/tarball rebuilt. The F-A gate `guard_capture_source_present` (non-empty producer
  `instance_id`) stays red until Phase A/B passes on team1.
- **F-B diagnostic (separate task, bounded).** The egress diagnostic
  (`/tmp/opencode/team1-egress-diagnostic-20261205-b9aa232a/report.md`) measured
  `kernel_payload_read_failed` **0 → 5 → 10**, 1:1 with the 10 stored ClientToServer messages
  and zero ServerToClient messages. Diagnostic only: the run-6 TCP case still has its two
  failures, UDP is still **NOT RUN**, and no kernel fix, new object, static review, approval or
  runtime pass is claimed here; the kernel-side fix is a separate in-progress task.
- **Deferred minors (accepted, no source/test change here).** F-1 latest-serving storage
  semantics; F-2 char-vs-byte bound; F-3 missing multibyte test; F-5 count wording.

## Current-state update — 2026-12-05 (team1 run 6: four wire tests PASS; TCP case 2 gates FAIL)

**Team1-only authorization remains in force for this bounded validation; no other host.** Report:
[`docs/team1-guard-runtime-run6.md`](team1-guard-runtime-run6.md); out-of-repo evidence
`/tmp/opencode/team1-runtime-run6-20261205-139a32f3/report.md`.

- **Phase A — four UDS wire tests: PASS 4/4** on the approved clean binary `04c90f6e…` (483 761 976 B,
  GLIBC 2.39) under the 2 GiB / 200 % scope: ingest, resume-at-committed-epoch-and-cursor,
  waits-when-spool-unavailable, proxy-streams telemetry, each `1 passed`; regression groups 59/2/1/1.
  No root/BPF/netns/network. (A first attempt hit a `sun_path` limit from a too-long `TMPDIR`; re-run
  with a short temp dir, same binary/filters — recorded as an operator setup error, not a result.)
- **Phase B — TCP case: 60 PASS / 2 FAIL / 0 NOT RUN.** The Core↔Guard transport fix is proven:
  Core ingested Guard telemetry — `core_persisted_rows` PASS (10 messages/flows, 20 events),
  `capture_after_counter_removal` PASS (5→10), ACK **30**, a `guard` source row, no loss. Attach,
  `SIGKILL` detach and byte-exact round trip still PASS.
- **F-A (contract):** `guard_capture_source_present` false because `capture_source.instance_id = ""`
  (`guard_client/session.rs:48`); the verifier requires non-empty. Decision needed, not an ingest bug.
- **F-B (Guard-side):** `tcp_binary_direction` false — all 10 messages are `direction: 1`; no
  ServerToClient message. Not a Core drop (spool 30 = ACK 30 = DB 30 records); egress traffic flowed
  (clsact 2→22). Cause not established; needs a dedicated Guard-side investigation.
- **Acceptance:** `case_config.py acceptance --phase crash` = `ok: false` (62 rows,
  `required_gates_present: true`, `required_gates_pass: false`); UDP **NOT RUN** per the stop rule.
- **Host hygiene:** host mount digest identical before/after, `/run/netns` mount absent and its empty
  directory removed, netns empty, BPF 28/1/1/0, qdisc unchanged, production `hydra-core` 684 /
  `hydra-proxy` 683 unchanged, iptables/nft rule sets byte-identical after independent normalisation.
- **Unchanged NOT RUN:** mirroring runtime stage, saturation/loss, upgrade in place, distinct-UID
  path, Core+Proxy and mixed smoke, production readiness; Guard stale-epoch (M8) still pending.

## Current-state update — 2026-12-05 (Core capture-session seam implemented; runtime NOT RUN)

**Scope: Core only, completion of the approved design §7 seam.** Diagnosis:
`/tmp/opencode/guard-core-ingest-diagnosis-20261204/report.md`. Decision: DECISIONS044. No proto,
Guard, kernel, migration, contract or frontend change; no gate weakened; no mode enabled; the 233
pre-existing dirty entries were preserved and no Git write was made.

- **Root cause (established 2026-12-04).** The shared Core `CaptureConsumer` hard-wired the Proxy
  transport. On the Guard UDS its first RPC was `hydra.proxy.v1.ProxyControl/GetStatus` and its
  stream would have been `hydra.proxy.v1.ProxyTelemetry/StreamTelemetry`; `hydra-guard` serves only
  `hydra.guard.v1.*`, so every session ended `UNIMPLEMENTED` before a stream existed and was logged
  only at `debug`. That is exactly run 5: healthy Guard spool, zero Core rows/source/ack, silent
  `core.log`.
- **Implemented.** A backend-neutral `infrastructure/capture_session` seam
  (`readiness`/`open`, with readiness carrying the resolved source) is injected into
  `CaptureConsumer` exactly like `CaptureAck`.
  `ProxyCaptureSession` reproduces the old Proxy behavior; `GuardCaptureSession` uses
  `GuardControl/GetStatus` + `GuardTelemetry/StreamTelemetry`. Guard readiness is the Guard's own
  wire contract (`capture.spool_epoch_id` non-empty and `!capture.halted`); no Proxy
  `capture_protocol_version` is invented for the Guard. Epoch selection, cursor resume, reorder,
  gap proof, coalescing, commit-then-ACK and resync are unchanged; the Guard stamps the
  advertised `instance_id` onto its batches, the Proxy source keeps its current empty
  `instance_id`, and a ready Guard that advertises no id fails closed (no stream/commit/ACK)
  instead of writing an unattributed row.
- **First-failure visibility (small, isolated).** The supervisor now emits one WARN per consecutive
  failure streak (then `debug`); the text is the same bounded tonic/io error already logged at
  debug. No payload or secret. Independently revertible.
- **Verification actually run (local, static/non-network).** `cargo check -p hydra-core
  --all-targets`, `cargo clippy -p hydra-core --all-targets -- -D warnings`, `cargo fmt -p
  hydra-core -- --check`, `python3 scripts/check-architecture.py`; socket-free tests green (57
  capture/consumer tests incl. the new injected-session selection/resume/readiness/WARN cases, 2
  Guard readiness/source tests, 2 Proxy readiness/source tests). **RED** re-derived by compiling
  the same tests against the pre-fix files: `E0432 unresolved import
  crate::infrastructure::capture_session`. The temp-UDS Guard/Proxy wire tests are **compiled
  (`--no-run`) and NOT RUN** under the local-runtime restriction.
- **New Core artifact (source-identity only).** `hydra-core` `0ab8fcb256ec8aa1ec0a01b309aa353d82219fb4fe8e20ddbc05ef272d2e9250`,
  `23 733 912` B, GLIBC `2.39`, built from `HEAD 11cb3d6` + the dirty tree at
  `CARGO_TARGET_DIR=$HOME/.guard-build/core-ingest-fix-20261205/target` (incremental release
  build; no clean-build or reproducibility claim). Guard `7c49999e…`, object `ff02c40c…`, helper
  `7e2214ba…` and example config `d57660d2…` are **byte-identical and unchanged**; the obsolete
  FINAL tarball labelling is preserved.
- **Still NOT RUN / not claimed.** Any Hydra runtime, UDS/TCP capture chain, e2e, mirroring,
  saturation, upgrade-in-place, production readiness. Team1 acceptance for the new Core pin is a
  separate authorized task. The Guard stale-epoch `FAILED_PRECONDITION` asymmetry is a **separate
  follow-up**; no restart recovery is claimed.
- **Review round 1 (2026-12-05, tests/docs only).** Independent review
  (`/tmp/opencode/core-guard-ingest-review-20261205/report.md`) returned conditional APPROVE.
  Disposition: **I1 rejected on byte evidence** — `repository.rs:1843` already reads
  `ON s.epoch=a.spool_epoch_id`, no spaces around `=` (ON-clause hex
  `4f4e20732e65706f63683d612e73706f6f6c5f65706f63685f6964205c`); the reported
  `s.epo.spool_epoch_id` is that text with `=a` lost in rendering, the same artifact class noted in
  the task. No product SQL changed. The valid half — a non-discriminating fixture — is fixed: the
  mixed fixture now makes the **Proxy** epoch newest and asserts both sources' epochs/cursors, a
  companion test proves a kind-agnostic query fails on it (RED reproduced by restoring the old
  fixture), and a third test prepares the exact product query literal on the real schema. I2 is
  closed by a fresh empty `CARGO_TARGET_DIR` build with the kache wrapper disabled
  (`RUSTC_WRAPPER=`, unwrapped `CC/CXX/HOST_CC/HOST_CXX`), offline and sequential; test binary
  `04c90f6e…` (483 761 976 B, GLIBC 2.39). I3 adds Guard `StreamTelemetry` request assertions
  (fresh and resumed) plus a not-ready test that proves no stream was sent. I5 removes the
  VM-rebuild instruction: copy the binary, verify its SHA-256, pass the GLIBC ≥ 2.39 preflight.
  M3's WARN streak reset is kept and documented as a bounded limitation. The release artifact
  `0ab8fcb2…` and all pins are unchanged because no product source changed.

## Current-state update — 2026-12-04 (team1 runtime run 5: corrected harness, TCP capture FAIL at Core ingest)

**Team1-only authorization remains in force for this bounded retest; no other host.** Report:
[`docs/team1-guard-runtime-run5.md`](team1-guard-runtime-run5.md) §8; out-of-repo evidence
`/tmp/opencode/team1-runtime-run5-20261204-2bfc4784/report.md`.

- **Harness F1/F2/F3 verified on the VM.** One-service case config accepted by Guard
  (`guard_config_single_service`, `case_config_render` PASS), private mount namespace
  (`mount_namespace_private` PASS, `mnt:[4026532808]`), truthful `/run/netns` ownership
  (`netns_mount_owned id=857 fstype=tmpfs`, `netns_dir_cleanup` PASS), and `verify.py api
  --service` now yields structured gates instead of an argparse error.
- **Kernel path is green end-to-end for the TCP case.** Verifier 2/2, TCX attach
  (`tcx_attachment_baseline` ids 360/361), chain counters in both directions, byte-exact
  `fixture_round_trip`, `SIGKILL` auto-detach (`net_seen 1→0`), no pin, Core survived. Guard
  itself reports `guard capture started from startup snapshot revision=1` and its durable spool
  reached `durable_seq: 30`, `holes_complete: true`.
- **Capture ingest is the new blocker.** Core persisted **0** rows with **no** `capture_source`
  and **no** `capture_ack` (`sources: []`), so `core_persisted_rows`,
  `capture_after_counter_removal`, `core_capture_source_and_ack` and
  `decoded_preview_and_coverage` FAIL. `core.log` has 59 `proxy disconnected` warnings and zero
  Guard lines (the Guard client logs failures only at `debug`). The failure is downstream of the
  kernel and of Guard's spool commit, in the Core↔Guard telemetry ingest path; **root cause is
  not established** and belongs to a separate task.
- **Run result:** TCP case `--phase crash --transport tcp` = 58 PASS / 4 FAIL / 0 NOT RUN, driver
  exit 1; UDP case **NOT RUN** (stop rule); machine-checked
  `case_config.py acceptance --phase crash` = `ok: false` (`required_gates_present: true`,
  `required_gates_pass: false`). Acceptance is **NOT ACCEPTED**.
- **Host hygiene:** host mount digest identical before/after (`8e303ff6…`), `/run/netns` mount
  absent throughout, netns list empty, BPF 28/1/1/0 unchanged, qdisc unchanged, production
  `hydra-core` 684 / `hydra-proxy` 683 unchanged, iptables and nft rule sets byte-identical after
  independent re-normalisation.
- **Unchanged NOT RUN:** mirroring runtime stage, saturation/loss, upgrade in place, distinct-UID
  path, Core+Proxy and mixed smoke, production readiness.

## Current-state update — 2026-12-04 (team1 runtime run 4: load-only PASS, capture chain FAIL)

**Operator-authorized bounded team1 run only.** The user authorized this specific run on team1
(`10.58.57.1`); it does not lift §1's local-runtime restriction and does not authorize any other
host. Report: [`docs/team1-guard-runtime-run4.md`](team1-guard-runtime-run4.md); out-of-repo
evidence `/tmp/opencode/team1-runtime-20261204-69a3742f/report.md`.

- **`--phase load-only`: PASS**, driver exit 0, 32 PASS / 0 FAIL / 0 NOT RUN. The reviewed object
  `ff02c40c…` (172 408 B, embedded in the loose Guard `7c49999e…`) loads through the Aya 0.16
  helper: `maps_created=4`, `guard_ingress` and `guard_egress` both verifier-accepted (`2/2`),
  `attached=false`, `pinned=false`, no residual programs/maps, all nine `production_*_unchanged`
  digests and `no_stale_lab_mount` PASS. **First verifier PASS for that object**; run 3's
  `56585906…` FAIL is not rewritten.
- **Capture chain: FAIL** (driver exit 1, 47 PASS / 5 FAIL / 2 NOT RUN). Guard refused to attach:
  `unsupported_scope — the first Guard slice observes exactly one service on one interface`, while
  the harness config declares two services (`guard-tcp:21080`, `guard-udp:21090`). No capture
  reached Core (`traffic_messages_zstd=0`), so `core_persisted_rows`,
  `capture_after_counter_removal` and `core_capture_source_and_ack` FAIL. `decoded_preview_and_coverage`
  also FAILs on an independent harness bug (`verify.py api` rejects the `--service` flag the driver
  passes). Synthetic traffic itself was correct: byte-exact round trip and both TCX counter
  directions advanced.
- **Crash/detach: NOT RUN** — nothing was attached to detach. **Mirroring: NOT RUN** (stage
  unimplemented). Saturation/loss, upgrade in place, distinct-UID path, Core+Proxy/mixed smoke and
  production readiness: **NOT RUN / NOT CLAIMED**.
- **Host hygiene.** Driver released all owned PIDs and both netns and kept its labs as evidence. The
  one residue created by the run — the `/run/netns` tmpfs self-bind mount from `ip netns add` — was
  removed by the operator (`umount` + `rmdir`); the mount-table digest then equalled the driver's
  own baseline. Production `hydra-core` (pid 684) and `hydra-proxy` (pid 683), BPF state (28 programs,
  1 link, 0 pins), qdisc and iptables/nft were unchanged.
- **Handoff:** F1 two-service vs one-service attach mismatch (product-owner decision), F2
  `verify.py api --service` harness bug, F3 `/run/netns` cleanup gap. Fixing them is a separate
  debugging task; no code, pin or harness file was changed by this run.

## Current-state update — 2026-12-04 (Team1 harness F1/F2/F3 fixed + review round 1; STATIC ONLY; runtime NOT RUN)

Harness/tests/docs correction of the run-4 findings. **No** product source, Cargo,
contract, migration, kernel object, product binary or pin changed; no Hydra/Guard/
fixture/eBPF/SSH/VM/network command was run by this pass. Runtime remains **NOT RUN**
for the corrected harness.

- **F1.** The one-service Guard slice is intentional; the harness now runs **two
  sequential single-service cases** (TCP `guard-tcp:21080`, UDP `guard-udp:21090`).
  Each case renders exactly one Guard service and one Core service, uses a
  case-scoped fixture/DB/API check, and a fresh lab. Both case reports are required;
  a TCP-only or UDP-only report is not acceptance. `case_config.py` is the pure
  renderer/one-service self-check/acceptance helper; the run-4 two-service config is
  a RED fixture and is rejected before Guard starts. `unsupported_scope` and
  `single_attach` are unchanged.
- **F2.** `verify.py api` now has a real `--service` expected set plus `--transport`;
  `_attach` preserves `service_id`, `service_scope` checks every returned flow/message,
  and `expected_services_present` replaces `both_services_present`. The flows fetch
  stays unfiltered so out-of-scope rows remain visible. Tests cover foreign-service,
  missing-service and out-of-scope-with-expected-service datasets, not CLI parsing
  alone.
- **F3.** Capture phases re-exec once under
  `unshare --mount --propagation private`; a fail-closed check refuses a non-private
  or shared mount namespace. Baseline `/run/netns` ownership is captured before
  `ip netns add`; cleanup leaves a pre-existing mount untouched and removes only an
  empty tmpfs mount this driver created after mount-id/fstype/entry checks. No
  `umount -l`, no recursive system-directory removal, and `production_mounts_unchanged`
  is not weakened.
- **Evidence.** RED observed before each fix; GREEN local static suites: `test_shell`
  164 checks, `test_case_config` 15 tests, `test_verify` 18 tests, `test_load_report`
  16 tests/67 checks, `test_secret` 2 tests, `selftest` 4 checks; `bash -n` and
  `py_compile` clean. Privileged mount/netns/TCX behavior is **NOT RUN**.
- **Independent review round 1 (conditional APPROVE) → fixed.** I1: acceptance now
  enforces an explicit per-phase required-gate contract (every gate present exactly
  once, under its phase, with PASS; sparse/truncated/empty/duplicate-conflicting
  reports rejected; a report with only `case_transport` fails). I2:
  `netns_mount_owned` is recorded only for a mount the driver created; an inherited
  `/run/netns` records `netns_mount_preexisting` and its identity is re-verified at
  cleanup. I3: docs state `production_mounts_unchanged` is measured inside the
  private mount namespace, host invariance is structural, and the operator records
  an independent host before/after digest. Deferred minors M-1…M-6 are recorded in
  `PROCCESS.md` §18.1 and cannot turn a failure into a pass.
- **Artifacts.** `ff02c40c…`, `7c49999e…`, `7e2214ba…`, `db59dfc9…`, `d57660d2…`
  unchanged. Harness working-tree pins refreshed in `PROCCESS.md` §9; no stage
  tarball was rebuilt. Run-4 evidence is historical. The retest contract is
  `docs/team1-guard-runtime-run5.md`; independent review and operator authorization
  are still required.

## Current-state update — 2026-12-04 (Guard-first source integrated; STATIC/UNIT ONLY; runtime NOT RUN)

Source-only integration of the Guard-first delivery. **No** Hydra process, UDS, capture fixture,
network, collector, eBPF load/attach/TCX probe, SIGKILL cleanup, frontend browser or team1 action
was run by this pass. Everything below is compile / non-network unit / static contract evidence.

- **Root workspace.** Registered real packages only: `crates/hydra-capture`,
  `crates/hydra-ebpf-common`, `apps/hydra-guard`; `ebpf/hydra-ebpf` stays `exclude`d and is not an
  ordinary member. Pinned toolchain 1.99 unchanged; no global override; build target dir under
  `$HOME/.guard-build/integration` (not `/tmp`).
- **Contracts.** `contracts/hydra/guard/v1/guard.proto` (`hydra.guard.v1`, imports proxy, reuses
  common types) and additive `CaptureMessage.coverage = 35` compile through the **same** `hydra-wire`
  build into the same `target/generated/hydra-wire`. `scripts/check-contracts.sh` descriptor-checks
  both protos (`guard` with `--include_imports`); `contracts/openapi.yaml` regenerated from the real
  handlers (guard + mirroring routes) and deterministic; `check-architecture.py` passes.
- **Shared capture.** Proxy's approved durable spool extracted to `crates/hydra-capture`; all **76**
  spool tests moved with import-only edits and pass unchanged. Proxy re-exports the same types
  (327 proxy lib + 9 spool-target tests pass).
- **Resulting test evidence** (fresh target dir, `--offline`): workspace
  `check --all-targets` and `clippy --all-targets -D warnings` clean (only the pre-existing
  protocol-sdk/runtime manifest lint gap); `cargo fmt --all --check` clean; `hydra-core --lib` 460
  passed/1 ignored; `hydra-guard` 188 (default); `hydra-guard --features kernel` compiles against
  the frozen ABI crate; `hydra-wire` 44; `hydra-capture` 76; `hydra-domain`/`compression`/`rewrite`
  green. `/api/v1/mirroring/*` + `/api/v1/system/guard` are real handlers, not placeholders.
- **Honest gaps.** `STRICT_RESPONSE`/`FAST`/`SHADOW` are not advertised as working beyond the
  capability matrix; the first slice is OBSERVE. Guard kernel load/verifier/TCX/byte-integrity,
  mirror collector/archive, SIGKILL cleanup and Core↔Guard two-process smoke are **NOT RUN** until
  the team1 VM under operator authorization. No performance/RSS/loss claim is made from unit tests.

### Component-review status (blocking) — 2026-12-04

These findings are **open**; the checks above are a **PRE_REVIEW_FIX snapshot, not final approval
and not a fresh-final I2 timestamp**. They were produced before the Guard, Mirror and Kernel
repairs were frozen. The component owners are repairing their own files; this integration pass does
not rewrite them. Re-run the whole checks after all three freezes; the snapshot numbers below must
not be presented as final.

- **Kernel review** (`docs/guard-kernel-review.md`): **B1** `TC_ACT_OK` short-circuits other
  TCX/classic-tc; **B2** short egress UDP reads 20 bytes. Kernel owner repaired B1/B2 (`TCX_NEXT =
  -1` return + UDP strict 8-byte read). A **second** delta `ffd0ba2a…` (176 968 B) is **NOT
  APPROVED**: its predicted possibly-zero-size helper (26/68) risks verifier rejection, so the kernel
  owner is repairing again; the next SHA is required. The prior object `673fcf7…` (175 328 B) and
  `ffd0ba2…` **must not be loaded or packaged** as an accepted Guard kernel. ABI and map names are
  unchanged, so the Core default compile / contracts / source integration continue. **The
  `hydra-guard --features kernel` compile in this pass is against an OLD, pre-repair object:
  compile-only, source evidence, NOT runtime proof.** A final kernel-feature build requires a **new
  reviewed object SHA** from the kernel owner; the Guard `build.rs` already declares
  `rerun-if-changed` on both the object and its `.sha256`, so a new object/digest re-runs the build
  and re-exports the new SHA (no stale embedding).
- **Mirror review** (`docs/guard-mirroring-review.md` → response `docs/guard-mirroring-review-response.md`):
  raw-approval prefix bypass (full-frame + large `CapturedPrefix` could emit raw bytes without
  audit), full-payload `Arc` metadata retained on the heap, wrong completeness, archive cross-policy
  cleanup, and Unix peer-cred/auth/deadline/`rev 0`/UTF-8-panic issues. **Source is now FROZEN**
  (domain 50 / engine 73 isolated green; focused independent re-review running). Engine API is
  stable; retained queue accounting changed internally only. A reported budget-test failure was a
  `DuplicateScope` (same `TEST_ARCHIVE_ID`), not a UID issue — the owner changed the second archive
  UUID. Final root `fmt`/`clippy`/domain/Guard/Core mirror tests must be re-run after freeze.
- **Domain model** (Mirror-owned, frozen): API fields unchanged; `expected_uid` is **required** for
  Unix auth (`None` is rejected by allowlist validation), and `CapturedPrefix>128` / `RawCaptured`
  require `raw_content_approved`. `MirrorPolicy::revise` resets approval when
  `redaction`/`capture_level`/`selection` changes. Core delegates to the domain validator (no
  duplicate) and has adapted to this: `CollectorAuthInput::UnixLocalSocket { expected_uid: u32 }`
  is required; a raw-exposure create/update is stored **pending approval** (visible, never applied —
  excluded from the applied snapshot) until `POST /policies/{id}/raw-approval` records approval;
  any other validation error stays a hard `400`.
- **Authorized Cargo change (this pass).** `apps/hydra-guard/Cargo.toml` `nix` features extended to
  `["user","time","socket","poll"]` (merged into the existing entry, no duplicate) so the Mirror
  repair can use the **safe** `nix` 0.30 `getsockopt::<PeerCredentials>` connected-UID path and
  non-blocking socket/`poll` with absolute deadlines, and the Guard clock can use the **safe**
  `clock_gettime(CLOCK_MONOTONIC)` to stop the wall-vs-kernel-time base bug — no unsafe/unstable-
  syscall workaround. This is a feature extension only; no new crate, no workspace-wide unsafe
  change; ordinary Guard remains `forbid(unsafe_code)`. `--locked` stays consistent (feature-only,
  no new lock entries).
- **API freeze point (done).** `docs/guard-shared-interfaces.md` and `contracts/openapi.yaml`
  publish the real routes: `/api/v1/mirroring/*` and `GuardView` at `/api/v1/system/guard`. The
  frontend peer aligns its generated types to these actual server contracts; this pass edits no
  frontend code.
- **Guard userspace review** (`docs/guard-userspace-review.md`): **B1** capture app startup / config
  / runtime `Apply` is never actually started; **B2** Aya probe+attach double-loads
  (`AlreadyLoaded`) and link ownership is global-vs-attachment; **B3** wall-ms vs kernel-time-ns
  idle expiry mixes bases; **B4** Mirror RPC is defined but not wired; **B5** ScopeIndex applied at
  runtime is stale. Also: body-ref generation, restart IDs, frozen live-capture status,
  pending-bytes, empty-apply detachment, SIGTERM, capabilities. Guard owner is doing the full
  production-lifecycle TDD repair. **Do not deploy the current Guard/Core pair** — a unit pass does
  not prove the actual execution chain. Core `GetStatus` already reads the Guard's *live* status
  (not a cached connect probe); live capture/ScopeIndex truthfulness and `ApplyResult` ack-only-
  after-real-runtime land in the Guard repair, and Core's applied revision stays the Guard's own.
  - **Update:** Guard userspace repair **source is now FROZEN** (owner-isolated 224 default + 224
    kernel green, clippy/fmt clean; an independent userspace delta reviewer is running, so source
    may still get findings — not packaged/accepted yet). The new `CaptureSupervisor` owns real
    startup + RPC `Apply` map/link/scope/drain lifecycle, startup config, real mirror RPC,
    monotonic ticks, per-run replay-stable IDs, live status, empty-detach, SIGTERM and unit
    capabilities (B1–B11). **This pass's evidence is compile-only against that frozen source:** a
    focused `cargo check -p hydra-core -p hydra-guard` (default **and** `--features kernel`) is
    clean using the **real generated `hydra.guard.v1` types** (not an isolated harness), so the
    Core↔Guard wire method/field names align. No Guard file was edited. This is source evidence,
    **NOT** a runtime/execution-chain proof; no Guard/Hydra process, socket or network was run.

- **Core mirroring review repaired (C1/C2/M1 + Majors)** — response:
  [`docs/guard-core-mirroring-review-response.md`](guard-core-mirroring-review-response.md). The
  review's two blockers were real and are fixed as one revision/transaction bundle: a **global
  monotonic snapshot revision** (`mirror_config` in migration `0034`, bumped in the same transaction
  as every snapshot-affecting mutation) replaces the per-policy `MAX`; and ACK applies **exactly the
  sent membership** (id + desired token captured at send time), never a recomputed current snapshot.
  M1 (persist cleared applied), M2 (SQL CAS on `expected_revision`), M3 (credential preserved on
  rename), M4 (referenced destination disable refused `409`), M5 (operator allowlist wired from
  `Settings.mirror_allowlist`, re-checked in `snapshot`), M6 (audit in the mutation transaction).
  Focused evidence: `mirroring` 22, `guard_client` 9, `api::` 14, `services` 32, `traffic` 209;
  clippy/`fmt`/`check-contracts.sh` clean. **Source-only** — runtime/VM and the final root sweep
  still gated on the kernel new-object review and the Guard freeze. Re-review requested on C1/C2/M1
  + R1-R9.
- **Core mirroring residual I1–I4 repaired** — response §"Residual review delta". **I1** (blocking):
  `repository::snapshot()` now reads policies + destinations + `mirror_config.revision` in one SQLite
  read transaction; `apply_mirror` uses `snapshot.revision` as the sole identity (no second read that
  could stamp a newer number on older content). **I2**: `0034` seeds from the legacy
  `MAX(desired_revision)`; a Guard reporting a higher applied revision is adopted (desired advanced to
  `guard_applied+1`, full current config sent), never treated as proof of content. **I3**:
  `mirror_config.allowlist_sha256` digest reconciled at open bumps the revision on an operator
  allowlist change (typed identities only, no credentials; never HTTP). **I4**: `upsert_policy`
  create is a plain INSERT, update/toggle is a plain `UPDATE ... WHERE id AND desired_revision`
  (cannot resurrect a deleted policy; `0` rows → Conflict). **B1** (blocking, from the next review):
  the I3 revision bump alone did **not** clear a de-authorized collector — `snapshot()` returned
  `Err`, no RPC was sent, the old copy kept running. Fixed as a recognized **suspension**:
  `service::snapshot()` omits an enabled collector policy whose collector is no longer in the
  allowlist (alongside pending-approval), so the Guard receives a valid clearing snapshot carrying
  the narrowed allowlist and unrelated valid policies; the policy is kept in the DB (visible via
  `suspended_policy_ids()` and a sanitized status row), never silently deleted/approved/switched.
  Reducing controls stay available (`set_enabled(false)` and `set_raw_approval(false)` work after
  de-auth); enabling/approving an unapproved collector is still a hard error. Allowlist digest is
  sorted by `collector_id` (reorder-idempotent) and the bump writes a `mirror.config.system_adjust`
  audit row. **Final independent Core review: APPROVE_COMPONENT** — exact 4 candidate hashes verified, B1/B2/B3 all closed, no source fix requested. **B2** (Important): a suspended
  policy kept `applied_revision == desired_revision` (UI "Applied/On" for a cleared copy) — fixed by
  clearing the stale applied claim from the **immutable omitted identities captured at send** (exact
  version guard: a stale ACK never clears a newer version). **B3** (Minor): the suspension status row
  is now written only while an apply is pending, deduped by `(revision, code)` with a distinct
  `collector_suspended` code — no history flood, no new in-memory state. Regression suite now **35**
  mirroring + **9** guard_client; full Core lib **488 passed / 1 ignored**. Frozen-candidate static
  verification (fresh, post-fix): workspace `check`/`clippy -D warnings` 0 errors, `fmt` 0 diffs,
  contracts/OpenAPI/architecture/frontend-gen in sync, kernel-feature compile exports
  `HYDRA_GUARD_EBPF_SHA256=56585906…` (new object, not cached). Report:
  [`docs/guard-final-integration-verification.md`](guard-final-integration-verification.md). No
  DTO/schema/HTTP change; 4 Core files changed (reconcile/repository/service/service-tests).
- **Peer review status now:** Mirror **APPROVE_COMPONENT** (production 52 domain / 92 engine; only a
  test-race stabilization remains, no production change); Guard userspace **APPROVE_COMPONENT**
  (249 tests, source frozen; non-blocking residuals N1/N2/N5/N6 recorded). Kernel **independent
  APPROVE_COMPONENT_FOR_LOAD_TEST** — artifact SHA
  `56585906e244a03209a4579652ad156abae6ef948adacad85734566076c3967f` (171 008 B). That is an
  artifact-load approval, **not** a runtime/VM proof; `ffd0ba2...`/`673fcf7...` must never load.

Do not claim "no outstanding blockers" until the kernel load test runs on team1 and the final root
checks are re-run after this frozen Core review approval.

## Guard Aya load-only probe (test-only) — 2026-12-04

Root cause of team1 run-1 `load-only` failure: `bpftool`/libbpf refuses the object's legacy `maps`
section in userspace before any syscall (test-loader incompatibility, not a verifier verdict). The
production Aya 0.16 loader supports it; object `56585906…` unchanged, no rebuild. Implemented a
**test-only** standalone crate `tests/operator/guard-load-only/` (own `[workspace]`, not a root
member; `aya 0.16` never reaches Core/Proxy) that loads via the same Aya path
(`EbpfLoader::load` + `SchedClassifier::load`, no attach/pin) and emits a strict
`guard-load-only/1` JSON report on stdout consumed by `tests/operator/guard-team1/load_report.py`.
14 pure unit tests (mock backend, no `Ebpf::load`); 6 protocol fixtures evaluate correctly through
the real `load_report.py` (14/14 harness tests pass). Release probe
`$HOME/.guard-build/artifact/guard-load-only/guard-load-only` sha256
`a611d897…ff2a2` (966 784 B), GLIBC_2.34, libc/libgcc only, x86_64. Report:
[`docs/guard-aya-load-probe.md`](guard-aya-load-probe.md). **NOT RUN:** helper execution, BPF load,
attach, capture. No production binary/object change.

## Guard Aya load-only probe — run-2 verifier-log diagnosis (logging-only revision)

team1 run-2 (`docs/team1-guard-runtime-run2.md`): Aya created all 4 maps (obj `56585906…`), but both
programs `BPF_PROG_LOAD` returned **EACCES** on 6.8 — a real verifier rejection whose fatal line was
lost at 8,205 B `[truncated]`. Root cause (actual Aya source): helper used
`VerifierLogLevel::VERBOSE|STATS` = kernel `log_level` 7 (max per-instruction verbose), which fills the
log buffer before the verdict; Aya grows the buffer only on `ENOSPC`, so `EACCES` stops at the 10 KiB
attempt; the helper then kept the **head** (dropping the tail). Fix (logging only, no object/kernel
change): `VerifierLogLevel::DEBUG` (basic) + tail-retained bounded error with an explicit
`[truncated <n> bytes; showing tail, limit <max>]` marker (UTF-8 safe, `<= 8 KiB`). Protocol unchanged
(`program.error: string|null`, `stage=program_load`, single JSON stdout). 17 pure tests (14 + 3
logging); fixtures re-validated through `load_report.py` (16/16 harness). New probe
`…/guard-load-only-v2-b4e56d970339` sha256 `b4e56d97…22911` (967 064 B, GLIBC_2.34); old
`a611…` kept historical. Report: [`docs/guard-aya-load-probe.md`](guard-aya-load-probe.md). **Capture
of the kernel reason still PENDING on VM** (bounded verifier-only re-run after review); no speculative
kernel fix; production/object/FINAL tar unchanged.

## Candidate release artifacts — 2026-12-04 (BUILT, static-inspected; NOT deployed; runtime NOT RUN)

Core+Guard release artifacts built from the approved frozen source (HEAD `11cb3d6`, dirty tree;
source manifest before == after, no drift). **No binary executed.** Report:
[`docs/guard-release-artifacts.md`](guard-release-artifacts.md).

- **Binaries** (`$HOME/.guard-build/artifact/bundle/bin/`): `hydra-core` `db59dfc9…` (23 691 672 B),
  `hydra-guard` `16ca775f…` (6 057 344 B, `--features kernel`). Bundle archive
  `hydra-core-guard-candidate.tar.gz` `2d2ff06d…` (12 154 334 B, 12 entries, no DB/keys/secrets/git).
- **Frontend**: `bun run build` deterministic (`a0751c60…`, 41 files, 1.68 MB); Core embeds the SPA
  at compile time (no Node on the deployment machine).
- **Guard embeds the approved object** `56585906…` (171008 B): build-script stdout exported the
  digest, and the embedded 171008-byte window in the binary hashes to `56585906…` (static proof, no
  execution).
- **Dynamic link**: `hydra-core` needs GLIBC_2.39, `hydra-guard` GLIBC_2.34. team1 preflight implies
  Ubuntu 24.04 (glibc 2.39) — **inference only**, VM `ldd`/`getconf` must confirm before load.
- **NOT RUN**: two-process smoke, eBPF load/verifier/TCX, byte-integrity, mirror live, SIGKILL
  cleanup, VM link check. Load test on team1 is a separate operator-authorized step.

### Artifact review P1/P3/P5 (2026-12-04) — fixed, repack pending

Review [`docs/guard-release-artifact-review.md`](guard-release-artifact-review.md)
APPROVE_ARTIFACT_FOR_ISOLATED_LOAD_TEST. **P1** (two-process blocker: Core could not `EACCES`-reach
the `0750` `/run/hydra-guard` dir / `0660` socket) fixed in the bundle Core unit via
`SupplementaryGroups=hydra-guard` (existing Guard group, no kernel caps / no Guard DB access; dir not
chmod'd world-writable). The README now requires the operator to resolve the real Core uid (`id -u
hydra-core` → `allowed_core_uid`, no assumed 995) and verify group membership read-only before start;
**P5** TLS mention corrected (Core = plain HTTP loopback, TLS terminates at a fronting proxy, no TLS
keys shipped). **P2** Guard-owner config **frozen** at `guard.example.toml` sha256 `d57660d2…` (stale
`673…` pin gone, real-UID instruction), verified by hash + TOML parse and **repacked**. Final archive
`hydra-core-guard-candidate-FINAL-9127b193d699.tar.gz` `9127b193d699…` (12 154 350 B); `-P2`
(`65a8e0ec…`) and `2d2ff06d…` retained as historical. Final delta vs P2 = README + SHA256SUMS only;
README now requires `socket_mode = 0o660` for a distinct-user install (bundled example keeps safe
`0600`); release-doc Core-unit hash corrected `59fda7ca…`→`a164d0a8…`. No rebuild. Binaries/approved source **unchanged** (Core `db59dfc9…`, Guard `16ca775f…`,
embedded `56585906…`) — only deployment config/unit/README changed. README group check fixed:
`SupplementaryGroups` is applied by systemd at start (not a persistent `usermod`; `id -Gn` may not
list it), verified read-only via `getent group` + `systemctl show … -p SupplementaryGroups`. Response:
[`docs/guard-release-artifact-review-response.md`](guard-release-artifact-review-response.md).

## Current-state update — 2026-12-03 (r14 BUILT, packaged, preflighted, audited; NO runtime)

- **One fresh release build of both binaries from the approved 760f source**, exit 0,
  4m 06s, canonical `760f02c5…` identical before/after, `kache` zero activity, pinned
  cargo/rustc 1.99.0. Core `57fe3ef2…` (22,364,624 B); Proxy `a0879cb3…` (12,900,064 B).
  The Proxy bytes equal r13 because the Proxy tree is unchanged (fresh inode/mtime,
  deterministic); Core grew +16,384 B from the approved delta.
- **Artifact** `/home/Technik12345/.r14/hydra-m1-artifacts-r14/`: PAX source archive
  554 regular files + 127 dirs, post-build stamp, provenance, self-excluded manifest
  (51 entries), `scope/` (5-file 4700→760 delta), harness closure, fresh evidence logs.
  `provenance.json` `bff26322…`; artifact-manifest `74f9de66…`.
- **Operator bundle** `/home/Technik12345/.r14/hydra-r14-operator/` (19 runtime files,
  r14 RUNBOOK rendered with the actual pins; everything else byte-identical to the
  approved r13 closure): bundle `7060109b…`, manifest `7dad0c32…`.
- **Handoff** `/home/Technik12345/.r14/hydra-r14-handoff.json` (schema
  `hydra.artifact.builder-handoff/v1`, `revision_target` `r14`), external SHA
  `321abace…`. Not embedded in the artifact (no circular identity).
- **Whole-chain preflight PASS** (file IO only): real `stage.py` → `STAGED` r14
  (manifest 51) → real `verify.py --trusted-source-execution` → `PASS`, 8 absolute
  objects, distinct artifact/src roots → `read_verify_receipt` pins match →
  `verify_staged_objects` ok → actual `run_gate.main()` exit 0 with the six app
  boundaries recorded (host/cgroup/run_managed the only substituted seams). The
  operator's parameterised receipt-chain suite passed **12/12** for r14, including the
  tampered-artifact and tampered-staged-binary refusals.
- **Static artifact audit PASS_WITH_CAVEATS**: default **30/0/3**, trusted
  (`--trusted-source-execution`, our 760 snapshot only) **31/0/2**. The NOT_CHECKED
  labels are honest (labels-not-runtime, self-signed, and default-mode canonical).
- **I1/I2 closed**: exact `4700→760` scope diff (`e0469822…`, 2 new + 3 modified)
  replaces the cumulative `HEAD` diff (retained as `hydra-r14-CUMULATIVE-head.diff`);
  fresh `fmt --check` and `clippy -D warnings` on the final 760 tree both exit 0.
- **No runtime.** Gate 3 remains **FAILED at r12's 39.058 s**; r13 **UNMEASURED**;
  r14 **NOT RUN**. Held for independent artifact review before any team1 run.
- Reports: [`multi-backend-r14-build.md`](multi-backend-r14-build.md),
  [`multi-backend-r14-review-response.md`](multi-backend-r14-review-response.md),
  [`multi-backend-r14-implementation.md`](multi-backend-r14-implementation.md).

## Current-state update — 2026-12-03 (r14 live committed-ID coalescer: source implemented, NO runtime)

- **Local implementation + TDD only, held for independent review.** `Traffic::ingest`
  now keeps a per-instance bounded FIFO (32 768) of committed live Legacy `event_id`s
  in `Arc<Runtime>`, so the second copy of a duplicate live event from Core's v0 and
  v1 subscribers skips the second SQL transaction and retention pass. Manager rulings
  M1/D1/D2/C1–C8 are implemented; `prepare` still runs first for every capped input
  event (D1), so a malformed reuse stays `rejected` and poison warnings/`indexing_dropped`
  are unchanged. **Projection is not eliminated** on a hit; this is not a
  projection-cost or latency claim.
- **Five source files:** new `ingest/committed_ids.rs`, new `live_cache_tests.rs`,
  and edits to `ingest/mod.rs`, `traffic/mod.rs`, `traffic/repository.rs`. No proto,
  schema, `Cargo.toml`, Proxy, frontend, `commit_durable`, ACK, retention-policy,
  queue, worker, fsync or gate change.
- **Measured locally (pinned cargo/rustc 1.99.0):** TDD RED duplicate transaction
  count **2** → GREEN **1**; M1 RED `(1,0,0)` → GREEN `(1,1,0)`; D1 guard RED
  `(1,0,0)` (poison muted) → GREEN `(1,0,1)`. Core lib **440 passed, 0 failed, 1
  ignored** (r13 baseline 409 + 31 new); `committed_ids_` 8/8; `live_` 48;
  `fmt --all -- --check`, `clippy --locked --workspace --all-targets -D warnings`,
  `cargo test --locked -p hydra-core -p hydra-proxy --no-run`, architecture and
  contracts all exit 0.
- **Memory (structural + payload, not allocator RSS):** 32 768 typical 36-byte IDs
  ≈3 203 072 B; 32 768 worst-case 128-byte IDs ≈6 217 728 B. No 2 MiB promise.
- **D2 is an explicit bounded extension:** a known committed ID is suppressed after
  retention deletes its row, until FIFO eviction (≤32 768 entries). Recorded in
  DECISIONS042; not claimed as existing live semantics. First-seen events unaffected.
- **Source frozen at `760f02c5adbe605661fd3866cb94bb163af2d53d7faa7738636d7930c34facb0`,
  553 inputs** (r13 `4700cb1a…`, 551). Exact scope diff (4700→760, 5 files)
  `/home/Technik12345/.r14/hydra-r14-scope.diff`; the earlier cumulative HEAD diff is
  retained separately as `hydra-r14-CUMULATIVE-head.diff` and is not the r14 scope.
- **No runtime, no Gate 3 claim.** Gate 3 remains **FAILED at r12's 39.058 s**; r13 is
  **UNMEASURED**; r14 is **NOT RUN**. Next: independent spec/quality review, then any
  release build/team1 run.
- Report: [`multi-backend-r14-implementation.md`](multi-backend-r14-implementation.md).

## Current-state update — 2026-12-03 (r13 live-ingest batching: source frozen, NO runtime)

- **Local implementation only.** The live-only capture lane now groups a contiguous
  live run inside one delivered batch and calls the existing production
  `Traffic::ingest` once, bounded by the existing 256-event cap and a 256 KiB
  input-weight bound. Five Rust files; no `repository.rs`, contract, schema,
  Proxy, frontend or harness change.
- **Measured locally (pinned cargo/rustc 1.99.0):** T1 RED `64` transactions →
  GREEN `1` for one contiguous 64-event live run; Core lib **409 passed, 0 failed,
  1 ignored**; capture suite 53; probe suite 25; `fmt --check`, `clippy --workspace
  --all-targets -D warnings`, `cargo test -p hydra-core -p hydra-proxy --no-run`,
  architecture and contracts all exit 0.
- **New canonical source:** `4700cb1a86edccfd94fe0e94827e5380b936848c8501ad9269066b35ebc219fb`,
  **551 inputs** (r12 `4328b715…`, 550). Diff against the pre-edit copies is
  `/home/Technik12345/.r13/hydra-r13-source.diff` (`/tmp` was at quota).
- **Probe contract for the operator parser:** `live=us:` total unchanged,
  histogram `live[ms]` **replaced** by `live_batch[ms]` (still 12 histograms), new
  `live_batches` counter (+1 per non-empty flush), `note_live` still per event.
- **Code review APPROVE BUILD; release built, packaged, statically audited.** One
  fresh pinned-1.99 musl build of both binaries from `4700cb1a…` (551 inputs) into a
  fresh `/home` target dir: `hydra-core` `0b3859fb…` (22,348,240 B), `hydra-proxy`
  `a0879cb3…` (12,900,064 B). Artifact
  `/home/Technik12345/.r13/hydra-m1-artifacts-r13/`, handoff
  `/home/Technik12345/.r13/hydra-r13-handoff.json`. Static
  audit `PASS_WITH_CAVEATS` (trusted 31 PASS / 0 FAIL / 2 NOT_CHECKED; default 30/0/3).
  The Proxy does **not** reproduce r12's `a42da889…`; the source delta is Core-only and
  the build is deterministic (two fresh builds identical), but the r12/r13 byte cause is
  not asserted. Operator bundle `58a60120…` with the r13 parser `312ebce7…`.
- **Artifact review BLOCKED one staging literal; fixed operator-only.** `stage.py`
  pinned `revision != "r12"`, so the genuine r13 handoff was refused. The literal is
  removed and revision identity is delegated to `lib_common.require_handoff_schema`
  (known schema + non-empty revision); the trusted revision is the externally pinned
  handoff. RED reproduced the refusal, GREEN staged/verified/parsed on the real r13
  artifact (STAGED, verify PASS, 8 objects, 6 app-boundary calls, no Hydra). Tests are
  now parameterised over the pinned r12 **and** r13 artifacts. Operator bundle
  `4c1dca91…`, manifest `86d0879d…`, new handoff `-r2` `f842a9f9…`; the 43-file artifact
  and the original handoff are byte-unchanged.
- **No runtime, no Gate 3 claim.** Gate 3 remains **FAILED at r12's 39.058 s**; this
  change is a mechanism hypothesis, not an SLO fix. Next gate is the short focused
  staging review, then one unchanged-recipe r13 w1.
- Reports: [`multi-backend-r13-implementation.md`](multi-backend-r13-implementation.md),
  [`multi-backend-r13-build.md`](multi-backend-r13-build.md),
  [`multi-backend-r13-artifact-review.md`](multi-backend-r13-artifact-review.md),
  [`multi-backend-r13-staging-review-response.md`](multi-backend-r13-staging-review-response.md).

## Current-state update — 2026-12-03 (r14 attempt 1: pipeline PASS, latency NOT MEASURED)

- **The r14 chain works end to end.** Fresh root `/root/hydra-mb-run-r14-20261203-2300` with distinct
  `artifact/` / `src/` / `operator/`; `stage.py --dry-run` -> `DRY_RUN_OK` (no writes), real `stage.py` ->
  **`STAGED` 681 members `revision_target r14`**, `verify.py` -> **exit 0, `PASS`, 8 absolute-path objects**
  with distinct absolute roots and no `NOT_CHECKED`. `stage.py` accepted r14 through the **generic
  non-empty-revision rule** — no version literal, so the r13 staging bug did not recur.
- **Arrival pins all exact:** provenance `bff26322…`, manifest `74f9de66…` (51 entries), Core `57fe3ef2…`
  (22 364 624 B), Proxy `a0879cb3…` (12 900 064 B), source archive `becda811…` (554 regular / 127 dir),
  stamp `37618932…`, handoff `321abace…`, operator `7060109b…` / `b1f63b0b…`. Source staged at the original
  build mtimes with nanoseconds intact (no manual restamp); `src/` source-only.
- **r14 probe contract holds on real data** (parser `312ebce7…` unchanged): `live_batch[ms]`,
  `sum(live_batch) == live_batches == 410` -> `OK`, 12/12 declared, `unknown_fields` none,
  `PARSED` / `READY_DECLARED`. The parser's `mode: r13` is the **metric shape** label (identical by design),
  not a revision claim; the handoff is `revision_target: r14`.
- **Cumulative phases:** live 42.786 s (45.7 %), tx 32.686 s (34.9 %), recv_wait 12.652 s (13.5 %),
  prepare 3.342 s (3.6 %); total 93.620 s, `residual_us` 0, `accounting_violations` 0, 246 completed cycles,
  1 unfinished (normal), 83 uncommitted live-only. `longest_cycle_us` 1.211 s (r13 1.309 s, r12 7.078 s).
  Counts separate: `rows_accepted` 10 884 == `delivered_events_in_commits`; `tx_commits` 163 == `ack_calls`,
  `ack_failures` 0; `live_events` 16 334 == `live_ingested` (no failed flush — but poison is possible and
  **unmeasured**; the live lane has no poison counter).
- **NO latency verdict.** `median_arrival_seconds` null, `integrity_verified` 0, both probe attempts
  `last_query_complete: True` with `no_match` 36/37 and `selected_flow_id: null`. Same measurement-selection
  class as r13.
- **Cause NOT attributed.** The `store_evicted` figures (84/120 aggregate, 57/80 segment) are the **coverage
  sample**, a Proxy body-store accounting number — **not** the probe listing. No identity/body-call proof
  exists in this export, so no eviction attribution is made. R13's DB investigation found delayed visibility
  with all predicates matching, but that is **not re-derived** for r14 here. The 8 s metadata budget and the
  8/15/60/90 gates are unchanged.
- **Coalescer claims kept to what is provable.** R14 changed product SQL only. There is **no new production
  counter** for cache hits or coalesced events, so no count of eliminated transactions is invented and no
  claim is made that TX fell because of it. `Phase::Live` may include a fast cache path, but the v0 copy is
  **unmeasured**. No projection-removal claim. Live totals are **not comparable across runs** (r14 5 424
  requests vs r13 6 660 vs r12 7 848) so 2 619.46 µs/event is a ratio on a different load, not a speed-up.
- **Production untouched** (PIDs 684/683, `NRestarts=0`, 31 listeners, identical counter-free NAT rule-text
  hash, 0 Hydra rules). Shutdown clean: Core and Proxy both returncode 0, no forced kill. RSS peak Core
  45.2 MiB / Proxy 47.4 MiB, combined 89.2 MiB; CPU 73.29 % / 37.62 % of one core on a ~4 GiB host (lab
  bound). Fixture retained 0700, 197 MiB.
- **Gate 3 remains NOT PASSED**; r14 and r13 latency UNMEASURED, last measured r12 39.058 s. M1 remainder
  unchanged: 5 compatibility, 6 regression, full 128-flow Gate 3, release22. M2–M7 blocked.
- Evidence: `team1-r14-w1-evidence.tar` SHA-256 `aafed1fd…aae6`, 15 files.
  See [r14 trace](multi-backend-team1-r14-trace.md).

## Current-state update — 2026-12-03 (r13 attempt 1: pipeline PASS, latency NOT MEASURED)

- **The r13 chain works end to end.** Fresh root `/root/hydra-mb-run-r13-20261203-2030` with distinct
  `artifact/` / `src/` / `operator/`; `stage.py --dry-run` -> `DRY_RUN_OK` (no writes), real `stage.py` ->
  **`STAGED` 679 members** `revision_target r13`, `verify.py` -> **exit 0, `PASS`, 8 absolute-path objects**
  with distinct declared roots and no `NOT_CHECKED`. Source staged at the original build mtimes with
  nanoseconds intact; `src/` source-only (no operator/source overlap).
- **The r13 probe contract holds on real emitted data** (frozen parser `312ebce7…`, unchanged):
  `mode r13`, `live_batch[ms]`, `sum(live_batch) == live_batches == 414` -> check `OK`, 12/12 histograms
  declared, `unknown_fields` none, `PARSED` / `READY_DECLARED`. `live` keeps its name and µs unit as a
  cumulative total; `live_events`/`live_ingested` stay per-event.
- **The batching mechanism is real:** 18 630 live events took **414 transactions** (45 per flush) instead of
  one each — the 45× reduction the design claimed. Cumulative live 40.981 s (43.1 %) vs tx 34.089 s (35.9 %),
  recv_wait 14.848 s (15.6 %), prepare 3.022 s (3.2 %); residual 0, accounting_violations 0, 281 completed
  cycles, 1 unfinished (normal), 87 uncommitted live-only. Average live 2 199.73 µs/event vs r12's 5 469.81 —
  **not a controlled A/B**: r13's mixed segment offered 6 660 requests vs r12's 7 848 (**15 % lower**) over
  the same 60.515 s, spans differ (91.906 s vs 121.447 s), and the r13 latency path never completed.
  Multi-second writer cycles did vanish (longest 1.309 s vs 7.078 s; 0 vs 5 cycles >= 2 s) — **consistent
  with** the mechanism, not causal proof, given the different loads.
- **NO latency verdict.** `median_arrival_seconds` null, `integrity_verified` 0, 2 built-in probe attempts
  both failed with `returned_rows: 0` and `selected_flow_id: null` — the listing returned nothing, so no
  message body was ever read. **The earlier `store_evicted` attribution is WITHDRAWN** (see the correction
  below): it came from the mixed-*segment* coverage sample, not the probe. This is a measurement-selection
  failure, not a latency FAIL.
- **Retained-DB query (read-only) corrects the cause.** Both probe flows **exist** in
  `traffic_flows_zstd` with `occurred_ms` **inside** their exact windows (lo+2 ms and lo+1 ms), unique
  candidates, `service_id='visible-http'`, `client_ip='127.0.0.1'`, complete indexed lifecycles
  (`flow_opened` 1, `message` 2, `flow_closed` 1, `capture_terminal` 2) and non-stub `data` (343/342 B).
  So "never reached the DB" and "outside the window" are both **eliminated**. `capture_floor` is **empty** —
  nothing was ever evicted — and `capture_ack` shows the backlog fully drained (13 356 = `rows_accepted`).
  Leading cause: **delayed visibility** behind the durable-capture commit backlog (lag 6 408 / 4 445 at probe
  time, store at 49.89 %, `spool_degraded: false`). **Not excluded:** exclusion by the listing's
  transport/destination filters, which read the `data` BLOB that was deliberately not decoded. No plaintext
  port column exists, so identity is a strong unique-candidate match, not port/UUID-pinned.
- **Flow-metadata decode (2 records only, authorised narrow scope) PINS the identity.** `data` decoded with a
  ctypes/libzstd decoder mirroring `hydra_compression::decode` (zstd, `windowLogMax` 23, caps 65 792 B
  compressed / 65 536 B decoded, content size checked before allocation). Both records give
  **`client.port` 40 657 / 33 317 — exactly the probe ports**, `transport=1`, `client.ip=127.0.0.1`,
  `upstream.ip=127.0.0.1`, and **no** `metadata_missing`/`synthetic`. So **filter exclusion is eliminated** and
  every listing predicate passes. **Delayed visibility** is logically inferred (all complete polls returned 0
  before the 8 s budget, qualifying row exists later); the persist time cannot be dated beyond the last
  successful poll. Source note: `merge_flow_stub` (`repository.rs:1108-1141`) can hydrate a
  `metadata_missing` stub later, so "not yet inserted" and "stub awaiting hydration" are both possible and are
  not separated by this export. **Scope guard:** Core's empty `capture_floor` says nothing about the Proxy
  capture-store body budget — the 56 `store_evicted` are a separate Proxy-side body-eviction count.
- **414 flushes is a measured flush count, not a DB transaction counter.** `live_batches` counts non-empty
  flushes; `flush_live` early-returns on empty and otherwise calls `ingest` once, which does one `db.run` /
  one `tx.commit`. `live_ingested == live_events` proves no flush returned `Err`, so 414 transactions is a
  sound **source-derived inference**. The "instead of 18 630" is a same-workload counterfactual; r12 actually
  ran 15 148 per-event transactions. 45 events/flush is a mean over a **1–256** range. `live_ingested ==
  live_events` does **not** mean all events were stored — poison is possible and the live lane has no poison
  counter.
- **Observation to carry forward, cause open:** `tx` rose 26.1 s -> 34.1 s while rows fell 15 189 -> 13 356.
  Arithmetic exact: 194 x 175.7 ms vs 129 x 202.5 ms; per-commit cost fell because each commit carried fewer
  rows (117.7 -> 68.8). A consistent explanation is that a cheaper live lane returns the writer to `recv()`
  sooner, so `drain_ready` coalesces fewer batches and cycles carry fewer events. **Queue depth is not
  instrumented, so this stays a hypothesis** — not a Core TX regression, not a fixed-cost change.
- **Production untouched** (PIDs 684/683, `NRestarts=0`, 31 listeners, identical counter-free NAT rule-text
  hash, 0 Hydra rules). Shutdown clean: Core and Proxy both returncode 0, no forced kill. RSS peak Core
  43.7 MiB / Proxy 53.7 MiB, combined 93.7 MiB; CPU peak 80.44 % / 56.72 % of one core on a 2 vCPU /
  ~4 GiB host (lab bound, not a whole-machine proof). Fixture retained 0700, 215 MiB.
- **Gate 3 remains NOT PASSED**; last measured latency is r12's 39.058 s. M1 remainder unchanged: 5
  compatibility, 6 regression, full 128-flow Gate 3, release22. M2-M7 blocked.
- Evidence: `team1-r13-w1-evidence.tar` SHA-256 `2e35dfea…3552`, 17 files.
  See [r13 trace](multi-backend-team1-r13-trace.md).

## Current-state update — 2026-12-03 (r12 attempt 4: FIRST REAL MEASUREMENT)

- **The receipt-chain fix works end to end.** Attempt 4 passed the real consumer chain
  statically (8 absolute-path objects, `verify_staged_objects` PASS) and then ran the
  gate on team1: startup 0/0/0/0, preflight 0, gate FAILED at **39.058 s vs 15 s**.
- **Phase shares of writer busy time** (123.223 s accounted, residual 0, 0 violations):
  **live ingest 67.2 %**, **SQLite tx 21.2 %**, recv_wait 9.3 %, prepare 1.4 %,
  ack_rpc 0.5 %, index 0.3 %. **Correction (independent review):** the earlier
  "load 75.0 % live / drain 58.7 % tx / two independent limiters" reading is
  **withdrawn** — those were window artefacts (the "load" was the first 61 intervals,
  spanning warm-up + load + ~29 s after). Corrected wall windows: load 11–71 s = 87.9 %
  live; pure drain 113–121 s = 92.6 % tx, 0.0 % live. The **work mix** changes, not a
  proven limiter; live and tx share the same single SQLite connection mutex.
- Means (not marginal costs): live **5.470 ms/event**; tx **202.5 ms/commit** over
  117.7 rows (1.72 ms/row — a mean, cannot predict a 256-row commit). The two
  histograms (`tx` 92 of 129 in 128–512 ms; `commit_events` 51+29 in 128–512) are
  **marginal and cannot be joined**. `rows_accepted` 15 189 ==
  `delivered_events_in_commits` 15 189.
- **New finding (stands):** two whole-live cycles of **6.143 s** (t≈69.9) and
  **7.078 s** (t≈76.0), each 100 % live / 0 % tx / 0 capture commits; the `live`
  histogram has no span ≥ 256 ms, so each is many sub-256 ms live spans, not one call.
  No exact live-events-per-cycle counter exists — no per-event figure is quoted.
- Probe integrity: 80 × 1 Hz snapshots, `truncated=false`, max gap 7.078 s, units
  **12/12 declared**, parser PARSED, `accounting_violations` 0, unfinished_cycles 1
  (normal channel-close), 106 uncommitted (live-only) cycles.
- **Next (manager-selected):** a bounded live SQL-batch hypothesis test, not another
  measurement-only run; no Core TX per-row work changes until the next data.
- **No fix claimed.** Gate 3 remains **FAILED**; M2–M7 blocked. M1 remainder unchanged:
  5 compatibility, 6 regression, full 128-flow Gate 3, release22.
- **Production untouched** (PIDs 684/683, `NRestarts=0`, 31 listeners, identical
  counter-free NAT rule-text hash, 0 Hydra rules). Fixture retained 0700 / 225 MiB.
- Evidence: `hydra-team1-r12-attempt4-evidence.tar` SHA-256 `652f4577…eceb`, 9 files.

## Current-state update — 2026-12-03 (r12 attempt 3: gate blocked by a frozen guard defect)

- **Staging is now correct.** Distinct `artifact/`, `src/`, `operator/` directories; the
  trusted receipt binds to `src`; all six pins exact; the launcher built the intended
  argv (`--root $RUN/src`, `--bundle $RUN/operator`) and `run_gate.py` executed.
- **The gate is unreachable because of two defects in `run_gate.py` `71419c47…`:**
  1. **dict-shape mismatch** — `read_verify_receipt` returns a *flat* dict (no `checks`
     key) while `verify_staged_objects` reads `receipt["checks"]["objects"]`, so it
     always sees `{}` and always refuses. **No `verify.py` receipt can pass.**
  2. **object root mismatch** — objects are resolved relative to `--root` (`src`), but
     the artifact lives at `artifact/`.
  Proven read-only on team1 with the real receipt; both are fatal.
- **STOPPED per rule** — no retry, no alternate flags, no receipt reshaping, no patch.
  The owning worker must fix `run_gate.py`; this is not an operator workaround.
- **Zero load:** no Hydra, no harness, no preflight, no gate artifact, no fixture. Unit
  exited 2 in 155 ms at the refusal, before any app subprocess.
- **Smoke proof from attempt 2 still stands** (`cgroup.kill` on a `setsid`-escaped
  grandchild, all 12 assertions, F2 join-before-exec) — attempt 3 reused that evidence
  rather than repeating it.
- **No r12 measurement.** Gate 3 remains **FAILED at 36.488 s**; M2–M7 blocked.
  Production unchanged (PIDs 684/683, `NRestarts=0`, 31 listeners, identical
  counter-free NAT rule-text hash, 0 Hydra rules).
- Evidence: `hydra-team1-r12-attempt3-evidence.tar` SHA-256 `a208f67c…dc11`, 8 files.

## Current-state update — 2026-12-03 (r12 attempt 2: smoke PASSED, gate blocked at setup)

- **Privileged smoke PASSED on team1** — the first real proof. `cgroup.kill` reaped a
  `setsid`-escaped grandchild through the production JOIN-before-EXEC wrapper
  (`67a9f306…`), all **12** assertions observed true, `status COMPLETE`,
  `ready_for_gate_permit TRUE`, exit 0, budget exact (2 GiB / 0 swap / 200 %).
  **F2 spawn-race fix proven on a real kernel.**
- **The conditional w1 gate never ran.** It stopped at an *operator staging error*
  (mine): `stage.py --run-dir` extracted the source tree over the operator directory,
  so `run_gate.py` was absent and the unit exited 2 in 94 ms. **Zero Hydra processes,
  zero fixtures, zero gate artifacts.** The guards themselves behaved correctly and
  refused before any write.
- Per the standing rule (setup FAIL → STOP, no retry/bypass), no re-run was attempted.
  The corrected staging needs separate source-root and operator directories, with the
  receipt at `<root>/verify.json`.
- **No r12 measurement exists.** Gate 3 remains **FAILED at 36.488 s** (r11); M2–M7
  blocked. Production unchanged (PIDs 684/683, `NRestarts=0`, 31 listeners, identical
  counter-free NAT rule-text hash, 0 Hydra rules).
- Evidence: `hydra-team1-r12-attempt2-evidence.tar` SHA-256 `4b1c7965…b7ae`, 9 files.
  See [r12 trace](multi-backend-team1-r12-trace.md) ATTEMPT 2.

## Current-state update — 2026-12-03 (r12 team1 attempt 1, BLOCKED at the smoke)

- **r12 transfer + preflight PASSED on team1; the real privileged smoke returned
  `FATAL_NOT_RUN` (exit 3). The conditional w1 diagnostic was NOT started.** Every
  arrival hash matched its pin, PAX nanosecond build mtimes survived, and
  `verify.py --trusted-source-execution` produced a `PASS` receipt with canonical
  `4328b715…` and legacy `e25d4c1b…` (280 files) recomputed. See
  [r12 trace](multi-backend-team1-r12-trace.md).
- **Root cause, measured:** systemd nests dash-separated slices
  (`hydra-lab.slice` → `hydra.slice/hydra-lab.slice`), and the frozen smoke's
  delegation precondition (`parent must already list +memory +cpu`) is unsatisfiable
  by any `systemd-run --property=Delegate=yes` layout: with the driver inside the
  service cgroup the no-internal-process rule blocks enabling controllers
  (`write=FAIL`); with `DelegateSubgroup=supervisor` enabling works (`write=OK`) but
  `cgroup.subtree_control` starts empty. **Remedy needs a reviewer/manager decision**
  (add `DelegateSubgroup=supervisor` and enable controllers before the smoke starts);
  no guard, script or product file was modified.
- **No privileged cleanup proof, no F2 join-before-exec pass and no r12 measurement
  exist.** Gate 3 stays **FAILED at 36.488 s** (r11); M2–M7 blocked.
- **Production untouched:** identical binaries, PIDs 684/683, `NRestarts=0`, 31
  listeners, and an identical **counter-free** NAT rule-text hash with 0 Hydra rules.

## Current-state update — 2026-12-03 (r11 runtime, supersedes the r11-pending text below)

- **Latest actual team1 result: r11 workers=1 FAILED** on the unchanged **15 s median** at
  **36.488 s** (60 s ceiling passed, `integrity_verified=1`). The r11 tracing **closed the
  36 s accounting exactly**: Proxy publish-entry→`spool_durable` **0.127 s**, then
  `spool_durable`→`core_batch_recv` **≈25.2–26.1 s** (bounded, unsubdividable hop), then
  Core **`channel_admit`→`channel_dequeue` 13.923 s**, then prepare/commit/index **24.5 ms**,
  then index→row **≤0.15 s**. Sum **40.218 s** = the measured send→row.
- **Direct backlog measurement (not an inference):** at probe send the sampler shows
  **11 787 sequences durably spooled but not yet committed** (durable head 15 221, ACK floor
  3 434). The probe's own response was sequence **15 223**, i.e. it joined the tail of that
  backlog. Single epoch `2fb6a767…`, `epoch_compatible=true`, 104 × 1 Hz samples, 0 dropped.
  The earlier "Core keeps up 97.6 %" inference stays **withdrawn**; the r11 window uses
  status-read midpoints (**109.563 s**), not the load.
  **Correction (2026-12-03, second pass): the "~347 seq/s drain" figure is withdrawn.** It
  was a burst-window aggregate. Re-derived from the same 104 samples: whole run
  **134.0 ACK/s** (14 666 over 109.473 s) against **138.8 durable/s** (15 191), final backlog
  **525**; wait-phase average **232.5/s**, active seconds **340/s**, load-phase average
  **48.3/s**. The sampled ACK floor is **lagged** — the row at seq 15 223 was visible while
  the ACK sample was still ≤14 698. See
  [`multi-backend-r11-consumer-review.md`](multi-backend-r11-consumer-review.md) addendum and
  [`multi-backend-r11-source-analysis.md`](multi-backend-r11-source-analysis.md).
- **Proxy is not the bottleneck:** for the selected response, admission
  (`spool_admit_ok`) is 18 851 µs from enqueue, writer queue wait 104 094 µs, segment
  `sync_data`+`save_state` 2 826 µs. Prepare 1.848 ms, commit 22.03 ms, index 0.497 ms.
- **Not established:** any fix, any throughput conclusion, and any separation of gRPC
  transport versus reader-side permit blocking inside the 26 s hop. Attempt 1 again returned
  **0 rows** (8.101 s, one `query_error`); its DB is retained this time but unqueried, so no
  cause is claimed. See [r11 runtime](multi-backend-team1-r11-trace.md).
- **M1 read-only live-lane counts DONE** (no runtime/build): the retained r11-gate fixture
  holds **15 223 `capture_terminal`** rows (== final durable seq and ACK floor) against
  **21 116 live-lane** rows (`flow_opened` 5 447, `flow_closed` 5 405, `message` 10 264), a
  **1.39:1** live-to-capture transaction ratio, independently reproduced at **1.46:1** on the
  dec02-b fixture. H-B's **volume premise is supported**; it does **not** establish dominant
  time, and landed rows are a floor that must not be equated with `telemetry_dropped`.
  All four fixture `core.db` files were byte-identical before/after. See
  [live-lane counts](multi-backend-r11-live-lane-counts.md).
- **First-probe (r11 attempt 1) RESOLVED — late visibility, not a drop, not a filter bug.**
  One bounded read-only query on the retained gate DB shows `bef9de34…` **exists and is
  hydrated** (`client_ip='127.0.0.1'`), `flow_opened` count **1**, and `occurred_ms`
  `1796285224159` **exactly on the window's inclusive lower bound** — so the predicate
  passes and the row would have been selected had it been visible. Under one in-order live
  lane its ingest is bounded by attempt 2's visibility, so it became queryable **0–4.35 s
  after** the 8 s budget expired. The earlier "2 163 stubs / 28.4 %" base-rate framing is
  **withdrawn** for this probe. See
  [first-probe analysis](multi-backend-r11-firstprobe-analysis.md).
- **Production untouched** with a **counter-free** `iptables -t nat -S` snapshot matching
  (`156e8422…`, 0 Hydra rules), identical binaries/PIDs/31 listeners, `NRestarts=0`.
- **Retention:** failing fixture retained **remote, 0700, 229 MiB**, with store and keys; no
  JWT/session/key/payload export. r3–r10 artifacts retained.

## Current-state update — 2026-12-02 (supersedes historical r6–r9 status below)

- **r10 source/artifact APPROVED:** a **3-file Python-only scoped-lookup fixture correction**; the **exact r9 binaries were reused, with no rebuild**. The scoped lookup is identity-correct and effective, and the previous 1000-row blind spot is fixed. Approval is not runtime acceptance.
- **Latest actual team1 result: r10 workers=1 FAILED** on the unchanged **15 s median** capture-publish bound at **35.19 s** (60 s ceiling passed). Attempt 2 full-identity/URI-verified the **current** flow in **2.104 s**; attempt 1 returned **0 rows for 8 s** and is **UNKNOWN** because the fixture DB was deleted — no causality claim. Matrix **15/15**, **9220 requests / 0 client errors**, `integrity_verified=1`. Core and Proxy exited **0**, all join outcomes true, traces present with `overflowed=0`. RSS peak **93.3 MiB**; lab-scope peak **509 MiB**, no OOM in the 2 GiB cgroup on the **~4 GiB host** (not whole-machine 2 GiB). No full Gates 1–3, 128-flow sweep or release followed. See [r10 runtime](multi-backend-team1-r10-trace.md).
- **Trace semantics corrected:** `Stage::Publish` is **publication entry**, before checkpoint, `Telemetry::capture` and spool admission — **not admission**. Earlier "~25 ms admitted" claims are withdrawn as historical error. Selected response: queue **967 µs**, seal **~22 ms**, serial/index **15 µs**, blocking checkpoint **3.521 ms**, `checkpoint_end` **26.692 ms**; Core commit/index **98.145 ms**. The untraced `checkpoint_end` → Core batch start span is **~35.7–37.2 s**. Queue/fences were fast **for this probe only**; do not generalize. Locate admission, writer/fsync, network delivery, Core queue and prepare; do not assume `events_core` is the limiter. See [publication review](multi-backend-r10-publication-review.md).
- **Harness counter-window defect confirmed:** `status_after` is sampled after the probe but the durable delta is divided by the **60.37 s load window**, giving a false **258.79/s**. The actual status window is **~106–107 s** → **~145.5–146.8 events/s**. The earlier **"Core keeps up 97.6%"** inference is **WITHDRAWN** as not strong evidence; raw counters stand. The exact missing hop is unmeasured, so a throughput deficit is **not ruled out**.
- **r11 is MEASUREMENT ONLY; source, targeted pure/static checks, the authorized release build and artifact packaging are COMPLETE; runtime is PENDING on team1.** Build: frozen canonical `5bb4428b…` (549 inputs), repo-pinned cargo/rustc 1.99.0, plain static musl, `hydra-core` `15f3f77f…` / 22,307,184 B and `hydra-proxy` `a42da889…` / 12,891,872 B, exit `0`, canonical hash identical before/after; stamp `53bc8086…` created after the build by the real helper; PAX source archive `42497f66…` (550 members, ns mtimes, no binaries) round-trips both source identities. Bundle `/tmp/opencode/hydra-m1-artifacts-r11/`, handoff `/tmp/opencode/hydra-r11-handoff.json`. **No Hydra process was started here.** [`multi-backend-r11-instrumentation.md`](multi-backend-r11-instrumentation.md) records the covered stages: Proxy `spool_admit_attempt` at `try_admit` entry, `spool_admit_ok` only after a successful `try_send`, `spool_admit_drop` on refusal, writer `spool_assigned/durable` (durable only after segment `sync_data` **and** `save_state`), Core `batch_recv → channel_admit → channel_dequeue → prepare_begin/done` plus the existing commit/index markers attributed to the committed chunk range, with min/max bounds cleared on an incomplete merge. The report now uses the **status-read window** (midpoint to midpoint) and a bounded **<=1 Hz** head/ACK sampler. The first independent review ([r11 review](multi-backend-r11-review.md)) returned **MUST FIX**; B1 (no partial range presented as exact) and B2 (exact source-epoch isolation) plus the non-blocking findings were fixed. The second review returned **MUST FIX** on a pre-send `Admitted` that could report a refused `try_send` as a success and on stale evidence; both were fixed, the obsolete tracer `clear`/adapter retraction was removed, and a forced post-reservation `Full` test asserts `Attempt,Dropped` with no `Admitted`. The third review **APPROVED BUILD** at `cf80ba00…`; a post-approval strict-lint cleanup (`mark_rows_at` test-only, `covers_interval` slice, `MergedBounds`/`RecordedObservation` aliases) changed no behavior and `cargo clippy --locked -p hydra-core -p hydra-proxy --all-targets -- -D warnings` now exits `0`. Pure evidence: **12 Python + 20 identity + 35 Core probe + 37 Core proxy_client + 1 repository + 14 Proxy probe + 76+76 spool tests**, `fmt` clean, strict clippy clean; current log `hydra-r11-strict-2026-12-03T064943Z.log`; frozen source manifest **`5bb4428b…`, 549 inputs**. **No performance fix, queue/worker/gate change or SLO relaxation**; build done, no runtime. Preserve **8 s metadata / 15 s median / 60 s ceiling / 90 s publication wait**, reason, RSS and integrity assertions.
- **Gate 3 NOT PASSED; M2–M7 not started/blocked as ordered; baseline blocked.** r3–r10 artifacts retained. `HEAD` is `ff6a2ae`, tree dirty; no deployment, commit or push. Production binaries, units and listeners were untouched; r10's **counter-free NAT snapshot matched with 0 Hydra rules**, stronger than r9's counter-inclusive caveat (r9 history unchanged).
- **Retention:** the operator **MUST retain private owned failing DB/store until the manager releases it**. The harness does not auto-delete; r10's loss was operator cleanup, so **no new "keep" feature is required**. Never export keys or session data. Execution restriction in §1 remains in force. This documentation update ran no build, test, SSH or runtime.

The dated r3–r9 entries below are preserved as history, including their then-current holds and proposed next actions. They do not supersede this update.

## 0. Evidence rules for this ledger

1. A checked box means the **artifact or decision exists**, not that a runtime behavior passed.
2. Any test or runtime check that was not executed is written **NOT RUN** with the reason. Never infer PASS from a historical milestone, a previous CI run, or a code read.
3. Baseline facts belong in `docs/multi-backend-baseline.md`. This ledger records delivery state and gates; when the two disagree about the baseline, the baseline document wins until re-measured.
4. `docs/HANDOFF.md` and `docs/CTF_SANDBOX_WORKLOG.md` carry dated current-state notices; their historical results are preserved as written.
5. **Milestone status vocabulary.** "Implemented" means the source exists and the implementer ran the listed local checks. It does not mean reviewed, accepted, committed, CI-verified or runtime-verified. Only a reviewed frozen tree plus recorded runtime evidence can move a milestone past "provisional".

## 1. Current execution constraints (dated 2026-12-01 — not permanent architecture)

These are the operator's execution rules for the current work window. They are recorded here, in a dated
section, so the permanent normative documents do not hard-code a transient restriction.

- **In force now (user instruction, 2026-12-01):** no Hydra runtime, capture fixture or end-to-end fixture
  may be run locally by this work stream. Runtime and network verification is authorized only on the team1
  VM `10.58.57.1` under operator authorization. Static checks, non-network unit tests and **local builds**
  remain allowed and expected — including the isolated kernel/BPF build — so this restricts *where runtime
  evidence is produced*, not whether code may be compiled or verified.
  **Narrow authorization recorded 2026-12-04:** the user authorized one bounded team1 run for this work
  stream (the documented `--phase load-only` gate plus the next cumulative documented phase). That
  authorization covers **that run only**; it does not lift the local restriction above and does not
  authorize any other host. Evidence: [`docs/team1-guard-runtime-run4.md`](team1-guard-runtime-run4.md).
  **Narrow authorization recorded 2026-12-05 (this session):** the user's exact words for the
  second VM are *"You can also use team2 vm to parallel test"*. Applied narrowly, that plus the
  Team1 authorization covers Guard-only lab runtime work on **team1 and team2 as target VMs** for
  this session inside the delivery target scope. Gateway/ForcAD are excluded, no other host is
  authorized, Proxy and mixed runtime gates are not covered, and the local restriction above is
  **not** lifted. Recorded as the user's quote plus the applied scope; decision record
  DECISIONS046 D7.
- **Status of that restriction:** it is a session/work-window restriction. Lifting it is an operator action
  recorded by editing this section; it is not a product guarantee that local capture is permanently
  forbidden.
- Authorized use remains defensive A/D CTF work on team-owned services and the explicit competition allowlist.
- No product code, build, test, commit, push or subagent was used for the M0 documentation pass. The
  documentation files that pass touched are listed in §7; it did not touch the runner, preflight, product
  code, contracts, migrations, tests or CI.
- Preserve all existing user work, including modified `tests/e2e/browser_streams_workspace.py` and every
  untracked path observed at the time of the M0 pass: `.VSCodeCounter/`, `IDEA.md`, `ad-test/`,
  `docs/HYDRA_MULTI_BACKEND_SPEC.md`, `docs/team1-capture-verification.md`,
  `plugins/examples/crypter-grpc/`, `scratch/`, `docs/multi-backend-baseline.md`,
  `docs/multi-backend-team1-preflight.md`, `scripts/multi-backend-team1-run.sh`,
  `docs/multi-backend-foundation-review.md`, and any code-agent work under `crates/hydra-domain/`,
  `crates/hydra-wire/` and `contracts/`. Do not revert, delete or "clean" them.

## 2. Observed checkout facts (inspection only, not a test result)

Observed during this documentation pass; re-check before implementation because other agents work in the same checkout.

| Fact | Observation | Consequence |
|---|---|---|
| Branch / HEAD | `main` at `ff6a2ae` when inspected | Record the real baseline commit in `docs/multi-backend-baseline.md`; do not assume this is still HEAD |
| Application crates | `apps/hydra-core`, `apps/hydra-proxy` only | `apps/hydra-guard` does not exist yet |
| Kernel tree | no `ebpf/` | Kernel boundary is not implemented |
| Workspace crates | domain, rewrite, compression, wire, filter-engine, protocol-sdk, protocol-runtime | `hydra-ebpf-common`, checker/capture/stream/history/mirror/enforcement crates do not exist yet |
| Contracts | `contracts/hydra/proxy/v1/proxy.proto` only | No Guard proto yet; do not create one before M2. `ServiceBackend` field 11 was added by M1. |
| Core modules | `infrastructure/backends` added by M1; no `modules/mirroring` | Mirroring is not implemented; backend registry exists but is not runtime-verified |
| Generated protobuf | `<repository>/target/generated/hydra-wire`, exported through `cargo:rustc-env=OUT_DIR` | Reproducible location; differs from the new spec's "Cargo OUT_DIR" wording (see §5) |
| Workspace lints | `unsafe_code = "forbid"` | Must remain; kernel exception must be narrow and documented |
| Architecture checker | `scripts/check-architecture.py` enumerates allowed packages/edges | New members/edges must be added there in the same change |

## 3. Milestone checklist

Legend: `[x]` artifact/decision present; `[ ]` not started or not verified; **NOT RUN** = no execution evidence in this environment.

**Dated status pointer — 2026-12-06.** This checklist records the **pre-2026-12-05** delivery
state (Proxy pair, Gate 3 as the load gate). For the current Guard-only delivery the authoritative
status is `PROCCESS.md` §29 plus the dated current-state entries at the top of this file: Guard
M2 exists and has bounded runtime evidence (capture, crash, lifecycle, mirror archive/collector);
M3 inspection/SHADOW, M4 FAST, M6 STRICT_RESPONSE, HMAC/TLS collectors and M7 packaging remain
**not started / unavailable**, and Gate 3 is a **Proxy** gate now **out of delivery** (not a Guard
blocker). The `[ ]`/`[x]` marks below are preserved as history.

### M0 — Baseline + documentation amendment

- [x] ADR-041 written and accepted as the explicit 2026-12-01 product amendment.
- [x] DECISIONS041 index entry added.
- [x] `SPEC.md` amended in place (topology, service backend model, Guard/eBPF, modes, mirroring, capabilities, contracts, resources, acceptance, tree, §15).
- [x] `AGENTS.md` amended in place (topology, kernel boundary, mirroring, privilege/unsafe boundary, evidence discipline, generated-protobuf location resolution).
- [x] `REPOSITORY_STRUCTURE.md` amended in place (tree, dependency directions, Guard layering, contracts, runtime paths, workspace/CI, acceptance).
- [x] `IMPLEMENTATION_PLAN.md` amended in place (M0–M7 order and gates).
- [x] Contradictions resolved rather than appended **in the normative set** (`AGENTS.md`, `SPEC.md`, `REPOSITORY_STRUCTURE.md`, `IMPLEMENTATION_PLAN.md`, `DECISIONS.md`, ADR-041): "two processes only", "no eBPF", "Proxy mandatory" and "generated Rust in Cargo OUT_DIR" are either amended or explicitly recorded as deviations. Historical documents (`docs/HANDOFF.md`, `docs/CTF_SANDBOX_WORKLOG.md`, `docs/implementation-2026-10-20-protection-favorites.md`, `docs/sandbox-integration.md`) intentionally still describe the pre-amendment two-process product and carry dated notices instead of being rewritten.
- [x] Transient execution restriction moved out of permanent rules: `AGENTS.md` and `SPEC.md` now reference this ledger's dated §1 instead of forbidding local runtime work unconditionally.
- [x] Baseline report recorded by the concurrent baseline pass in `docs/multi-backend-baseline.md`. This pass did not run or validate it.
- [x] Baseline lint blockers fixed by the implementation pass (per `docs/multi-backend-implementation.md` §5): clippy dead-code helpers resolved (`RefusalReason::as_str` is now the single reason vocabulary; `refused_for` is `#[cfg(test)]`; no lint suppressed, nothing production-used deleted) and the flaky `modules::settings::tests:313` race fixed with a `COMPRESSION_GLOBAL` mutex, assertions unchanged, 5/5 consecutive module runs green. **Scope caveat:** this is the implementer's own local evidence on an 8-CPU/31 GiB host, not a CI run; CI remains red for the committed tree until this work is committed and pushed.
- [ ] CI green for a committed tree. **Not yet:** CI is still red at `c253b7b..ff6a2ae`; the local gate that failed on CI now passes, but no Actions run exists for this uncommitted work.
- [ ] 128-flow load/capture gate resolved with post-fix evidence. **Still open:** not run in this pass or by the baseline pass; required before Guard adds another producer.

**Done for the M0 documentation pass:** the documentation amendment. **Fixed since, by the M1 implementation pass:** the two local baseline lint blockers. **Not done:** CI-green evidence, the 128-flow gate, and acceptance of any later milestone. M1 now has an approved source review, runtime compatibility gates 1–2 passing on team1 (r3), and a 128-flow Gate 3 that **executed and failed**; Gate 3 blocks M2, and none of that is a completion claim.

### M1 — Backend abstraction

Implemented by the product agent; evidence in [`docs/multi-backend-implementation.md`](multi-backend-implementation.md). This ledger records what landed and its status, not an acceptance.

- [x] Typed service backend model: `crates/hydra-domain/src/backend.rs` (`BackendKind`, `InspectionMode`, `UnavailablePolicy`, `Capability`, `GuardBackend`, `Backend`, `ProxyEndpoints`), `Service.backend` defaulting to proxy and omitted when plain, optional `listen_address`/`upstream_address`.
- [x] Validation split into `validate_proxy_service`/`validate_guard_service`: bounded Guard scope, wildcard/multicast local addresses refused, unavailable modes refused, Guard-only features on proxy (and vice versa) refused, duplicate Guard scope refused.
- [x] Capability validation per service/backend/action: `crates/hydra-filter-engine/src/capability.rs` called from `CompiledSnapshot::compile`, deriving requirements from expression/action and the service's backend; `strict_response` refused at domain, capability and HTTP layers.
- [x] Core backend registry: `apps/hydra-core/src/infrastructure/backends/` with `route`, `services_for`, `snapshot_for`, `is_fully_proxy`, `rules_for`, `has_non_proxy_rule_scope`, and single kind-aware `record_applied`/`record_error`/`record_unavailable` writers.
- [x] Proxy request scoping: `proxy_client::proxy_request` is the one builder used by both `apply_config` and the CLI `apply`, sending proxy services and proxy-scoped rules only (pre-M1 Proxy compatibility).
- [x] Additive contracts: `optional ServiceBackend backend = 11` plus `BackendKind`/`InspectionMode`/`UnavailablePolicy`/`ServiceBackend`/`GuardScope`, no renumbering; OpenAPI and frontend generated types regenerated.
- [x] Numbered migration: `migrations/0030_backend_instances.sql` with per-backend desired/applied rows backfilled from `services_applied_revision`, Guard absent.
- [x] API/UI fail-policy consequence: `ServiceInput.backend`, Guard scope rendering instead of a fake listener, and explicit consequence text ("on unavailable: allow · the service stays reachable" / "deny · the service is refused when Guard cannot inspect it").
- [x] Tests: legacy JSON/protobuf compatibility, old-Proxy round trip, update-omission preserving backend, DB backfill, mixed-snapshot ACK honesty, capability refusals. 60 new tests reported.

**Status: source review APPROVED; r5/r6 deliver real F1 (bounded coalescing) + F2, chunk-ACK durability reviewed; single-level Gate 3 FAILED on publish latency only; 128-flow Gate 3 NOT PASSED — provisional, no whole-task completion claim.** Evidence: [`docs/multi-backend-code-review.md`](multi-backend-code-review.md) (source review), [`docs/multi-backend-team1-m1-r3.md`](multi-backend-team1-m1-r3.md) (r3 gates 1–2, historical), [`docs/multi-backend-team1-gate3.md`](multi-backend-team1-gate3.md) (r3 Gate 3), [`docs/multi-backend-team1-r6-f1.md`](multi-backend-team1-r6-f1.md) (r6 one-level Gate 3), [`docs/multi-backend-r6-review.md`](multi-backend-r6-review.md) (r6 review), [`docs/multi-backend-r7-instrumentation.md`](multi-backend-r7-instrumentation.md) (r7, unmeasured), [`docs/telemetry-counters.md`](telemetry-counters.md). What is settled: the reviewed source, the local static/unit evidence below, r3 gates 1–2, and the r6 single-level result. What is **not** settled: Gate 3 at other levels or full, the r7 measurement, and therefore M2.

**Local checks reported by the implementer** (8 CPUs / 31 GiB, not a 2 vCPU / 2 GiB measurement): `cargo fmt --check` clean; `cargo check --workspace --all-targets` 0 errors; **`cargo clippy --workspace --all-targets -- -D warnings` exit 0** (was 101 at baseline); `check-architecture.py` OK; `check-contracts.sh` exit 0; `generate-frontend.py --check` OK; `cargo test` for domain/filter-engine/wire/rewrite/compression/protocol-sdk 113 passed; `hydra-protocol-runtime` 131 passed; `hydra-proxy --lib` non-network filters + `critical_spool`/`capture_spool` 413 passed / 1 ignored; `hydra-core --lib` non-network filters 220 passed plus `--test identity` 15; frontend typecheck clean, `bun test` 232 passed / 1 skip, `bun run build` built. For **r4** the implementer reported **905 Rust tests** (F2 only). For **r5/r6** the reported counts are **911** (F2 + 6 F1 tests) and **914** (r5's 911 + 3 reorder-safety tests; the r6 review reproduces the 122+131+233+15+333+9+71 = 914 arithmetic and confirms no test was removed). For **r7** the reported count is **925** (914 + 11 tracer tests). All of these are **implementer-reported and unverified here** — no build artifacts or logs are bundled.

**NOT RUN locally:** any Hydra process, capture/relay fixture, e2e suite, browser suite, performance/load matrix, musl/release build (the local restriction is unchanged).

**r3 runtime evidence — historical, and distinct from r6.** Product source was `ff6a2ae` with a dirty tree (tracked-diff `f9913f0b…`); binaries `hydra-core 1d87d339…`, `hydra-proxy 5d28f68e…`. Startup `--help`/`--version` exited 0 for both under `MemoryMax=2G CPUQuota=200% MemorySwapMax=0`. **Gate 1 passed**: `m1_mixed` 3/3 (proxy-only applied; mixed snapshot applied the proxy subset with the Guard service at `applied_revision=0`/`applied_enabled=null` and no `guard` in last-good; pre-M1 Proxy accepted the scoped request) and `m1_backend_registry` 2/2 (backfill/idempotence with no invented Guard row; cross-backend filter rejected 400). **Gate 2 passed**: six suites — `relay`, `proxy_runtime` (8192 verified exchanges at 128 sessions), `udp_history`, `udp_accounting`, `capture_relay`, `utf8_dense_telemetry` — all exit 0, zero skips. Production binaries, units (`NRestarts=0`), listeners (`c8efcd64…`/31) and NAT (`50dd8c4d…`, 0 hydra rules) were byte-identical before and after. r3's Gate 3 scope read back `memory.max = 2 GiB`, `cpu.max 200000 100000`, cpus `0-1`, with combined process RSS peak **≈123 MiB** (Core 44.7, Proxy 85.8). **These gates were not re-run on r5/r6/r7** — they remain r3 evidence only.

**r3 Gate 3 — EXECUTED, FAILED (`docs/multi-backend-team1-gate3.md`).** Provenance was unblocked for real: the archive and stamp hashes matched, extraction was entry-safe, the helper's `source.hash` reproduced exactly (`53983ad2…`, 276 files) and `--preflight-only` went from `no_build_stamp` to exit 0. The performance harness then **failed (exit 1, 459 s)** with `mixed.integrity_verified == 0` at all four concurrency levels: the fixture's flow lookup never matched its client port — **including at workers = 1**, so this is not simply load lag. **Body integrity was therefore never reached.** The probe's effective wait is short: an independent static review of the staged source (`docs/multi-backend-gate3-probe-review.md`) finds `visible_traffic.py:581` calls `Fixture.flow()` with `timeout=8` twice (≈16.5 s total with the 0.5 s sleep), while the matrix cells in the same run used the **20 s default** and passed 15/15 and the release probe uses an explicit **30 s** — so the failing probe is the one with the tightest budget. That is a static reading, not a measured cause. What did pass: matrix **15/15 cells with exact relay bytes** and **22 406 requests, 0 client errors**. The separate functional release gate passed **22/22** (`release_evidence: true`), including its own `mixed_concurrency_integrity` case — the two harnesses disagree, and that disagreement is the finding, not a reason to prefer the green one. No evictions (`capture_store_evicted 0`), `indexing_dropped 0`, `spool_degraded false`, `reparse_lag 480`. **No root cause is assumed** — an unlabelled (`client: null`/synthetic) row, a slow index and a never-stored flow were all still open at that point. **Gate 3 was not passed.**

**r4 — F2-only (historical, superseded by r5/r6).** Measured on team1 ([`docs/multi-backend-team1-r4-f2.md`](multi-backend-team1-r4-f2.md)). r4 contained the reusable per-connection record encoder (**F2**) only; F1 was absent from that build. Startup passed and F2's allocation hotspot was measurably gone, but the deficit persisted — which is why r5/r6 followed.

- **Matched-backlog bench (confound removed):** both phases drained fully to zero from the same ~6 000 target backlog — quiet **201.5 ev/s**, polled **204.2 ev/s**, i.e. an observer cost of **~1 %**. The earlier "79.8 % observer cost" figure is **not reproduced** for this workload and must not be quoted.
- **Pure-burst producer test (decisive):** 2 824 requests in 20 s (141 req/s) admitted **5 517 durable events ≈ 276 ev/s**; drain after the burst was 5 068 in 29.85 s = **169.8 ev/s**. Producer 276 vs drain 169.8 leaves a **≈1.6× deficit** — halved from r3's 3.6×, **not closed**.
- **Probe under live backlog (the actual Gate 3 condition):** metadata arrived at **15.55 s** (r3 30.6/31.0 s) against the harness's **8 s** budget, and the capture row at **34.96 s** (r3 50.7/64.0 s). The probe still **misses the 8 s budget**, so Gate 3 would fail at the same assertion.
- **F2 did what it claimed:** the `memset` allocation hotspot is **absent from the top** of the r4 profile (6.86 % in r3), the profile is flat, and `pwrite64` fell 2.5× while `fsync` rose 5×. The limiter has moved off the allocation path onto the commit/telemetry path.
- **No root cause is claimed fixed.** F2 is justified by measured allocation and a matching profile signature, not by a recovered call graph; the r3 `memset` caller chain was never recovered. The 192 ev/s commit-rate ceiling is a consistency argument, not proof.

**r4 gate status: Gate 3 NOT PASSED, and the full gates 1–3 were NOT RUN on r4** — after the shape run showed the deficit, the instruction was no full gate until the cause is understood. The r3 gates 1–2 result therefore remains **historical evidence for r3, not for r4**.

**Withdrawn F1 claim (historical).** The earlier `PERFORMANCE-FIX.md` §4 text describing F1 as "already implemented, tested" was **false for r4** and stays withdrawn with its audit trail ([`docs/multi-backend-performance-fix.md`](multi-backend-performance-fix.md) §7). **That is history, not current state.** Real F1 (bounded group commit) landed in **r5** and is present in **r6**.

**r5/r6 — real F1 (bounded coalescing) + F2 encoder reuse.** r6's staged source contains `MAX_COALESCE_BATCHES = 64`, `MAX_EVENTS_PER_COMMIT = 256`, a non-blocking `try_recv` drain and chunked commits (`infrastructure/proxy_client/capture.rs`). r6 = `hydra-core 792cdb64…`, `hydra-proxy 55923725…` (unchanged from r4/r5, since F1 is Core-only), source `3e504e36…` / 277 files, product diff `908c64e0…`, stamp `3e188a2e…`; startup and CLI bootstrap passed under the 2 GiB / 200 % scope. **914 local Rust tests reported** (r5's 911 + 3 reorder-safety tests), unverified here.

**r6 chunk-ACK durability — reviewed and approved, with explicit capacity-resync limits.** [`docs/multi-backend-r6-review.md`](multi-backend-r6-review.md) confirms partial-chunk failure ACK is correct (chunk N commits and ACKs, a later chunk failure leaves `next_expected` and the durable cursor at the last committed `through`, replay resumes there, duplicates rejected), no ACK precedes a commit and no floor advances over uncommitted data — **no data loss or ACK bug found**. Two residual shapes are an **accepted documented contract**, not approved-for-all-inputs: a *full* 256-event window plus a late expected head still triggers `Overflow`/resync because the pre-drain releases nothing, and the pre-drain is **event-count-gated**, so a **byte-full** window (~31 held 16 KiB events against a 512 KiB window) still resyncs while `free_events()` is far from zero. Both are bounded capacity resync with spool replay from the committed prefix. The overbroad in-code "must not overflow" comment is **known and tracked for the next code build**, r6 source is frozen and not claimed clean, and the two boundary tests **do not exist** (recommendations only).

**r6 one-level Gate 3 (workers=1) — FAILED on capture-publish latency only.** `docs/multi-backend-team1-r6-f1.md`: matrix **15/15**, **byte-exact integrity PASS**, **0 client errors** (of 9 976 requests), **0 flows without rows** (of 60), **0 evictions**, `indexing_dropped`/`rejected_flows`/dropped UDP all 0, RSS peak ≈**102 MiB**. The **only** failing assertion was publication latency **52.971 s against the 15 s median bound** (`PROBE_LATENCY_LIMIT_SECONDS`); the 60 s ceiling passed, so the sample was accepted and verified. Counters kept separate: `telemetry_dropped 43 738` (best-effort broadcast only), `capture_reparse_lag 811` (cumulative **refused non-final jobs**, not a lag or a final-queue wait), `worker_queue_depth 0` (end-of-run only), `store_evicted 0`.

- **Where the 52.971 s went is NOT known.** Probe attempt 1 failed the 8 s metadata lookup (flow not indexed in time); attempt 2 found the flow and then took 52.971 s to publish — that clock starts *after* indexing, so both stages are slow and separate. The probe's internal stage breakdown is unmeasured.
- **Segment averages do not explain the probe wait.** Over the 60.3 s segment, durable admission ≈**331 ev/s** and ACKed ≈**323 ev/s** with an end backlog of **459 events**; that is a segment average and says nothing about this probe's instantaneous queue position or final-job wait.

**Scope of the r6 run.** Full Gates 1–2, the r6 full 128-flow sweep and the release gate were **NOT RUN** (the instruction was to stop on the one-level failure). **r3's gates 1–2 PASSED remain r3 historical evidence and are distinct from r6.** **Gate 3 is NOT PASSED** and M2 stays blocked.

**r7 — built, but the tracing run is ON HOLD and its measurement is unusable.** `docs/multi-backend-r7-instrumentation.md` adds bounded opt-in Proxy and Core stage traces plus per-attempt probe records, default **OFF** (`HYDRA_CAPTURE_PROBE_PREFIX`), with **no** queue, worker-count, gate, budget or durability change — it only observes. **925 local Rust tests reported** (914 + 11 tracer tests); source is **279 files** (r6: 277) because of the instrumentation. The independent review ([`docs/multi-backend-r7-review.md`](multi-backend-r7-review.md)) is no longer merely "pending" — it found **three blockers that make the tracer unable to measure the probe**:

1. **The prefix cannot name the probe.** `message_id` is `flow_id:direction:ordinal` and `flow_id` is a random `Uuid::new_v4()`, while the harness tag lives in the URL path and `flow_id` is only learned *after* the request. So the documented `HYDRA_CAPTURE_PROBE_PREFIX=<tag>` matches nothing, and any short hex prefix that does match also catches unrelated traffic.
2. **A 128-entry global ring across a ~4 000-final backlog.** Nine stages per message means roughly 14 messages retained, `Entry` carries no message id, and there is no per-probe keying or per-run reset — so retained entries are overwritten or cannot be attributed back to the harness's `flow_id`/`row_message_id`.
3. **The Core trace is rebuilt per commit.** `IngestTrace::from_env()` is created inside `commit_durable`, so `started` resets every batch (offsets are not a run timeline), `summary()` fires once per commit (unbounded log lines, plus log I/O inside the path being measured), and `from_env()` allocates per commit even when disabled.

The review also records that the Proxy timeline stops at `publish` = **spool admission**, not the writer's durable sequence/fsync, so r7 could never attribute spool-writer time.

**Consequence: the team1 tracing run is ON HOLD and no r7 measurement is usable.** The r7 gate must not be run expecting a per-probe timeline, and **no new runtime outcome exists**. The owner is fixing it with a bounded deterministic probe identity, per-probe retention instead of a global ring, and a process-wide clock/single shutdown log — with **pure tests and a static review before the next release build (r8)**. The only sound use of r7 as it stands is the **harness-side** `probe_attempts_detail` (lookup vs publish split with real `flow_id`/`row_message_id`), which needs no tracer.

**No r7 claim is made beyond "built".** Nothing here fixes the r6 finding: the **one-level Gate 3 latency failure is unchanged**, **Gate 3 is NOT PASSED**, and **M2 stays blocked**.

**r2 artifact defect (historical, preserved).** Attempt 1/r2 shipped binaries that SIGSEGV'd before `main()` — a musl static-PIE CRT linked as non-PIE static (`e_type=EXEC`, no `PT_DYNAMIC`/`.rela.dyn`, `lea _DYNAMIC(%rip)` → 0). That was an **artifact/link defect, not product behaviour**: no suite reached a product assertion. The corrective build (CI link recipe, no `-C link-arg=-static`) is the r3 artifact above. Both failure records stay in the tree as evidence.

**Deferred inside M1 (recorded, not defects):** Guard create/edit form and per-service fail-policy editing (arrive with M2), `/system/guard` endpoint and Guard apply loop, observation-overlap labelling/deduplication (M1 refuses duplicate scope outright), per-message capture identity (M2/M3), and the operator rollback note that a pre-M1 Core cannot parse `control_state.services` once a Guard service exists (proxy-only installs unaffected).

**Open dependency:** none for codegen — the generated-protobuf location is resolved (Option A, §5). M1 itself needs no Guard codegen.

### M2 — Guard capture-only (OBSERVE)

- [ ] `apps/hydra-guard` scaffold with the required module split.
- [ ] `ebpf/hydra-ebpf` isolated kernel build and `hydra-ebpf-common` ABI.
- [ ] `contracts/hydra/guard/v1/guard.proto`; generated code in `hydra-wire` build.
- [ ] Architecture-checker edges for Guard, ABI crate and kernel boundary.
- [ ] Guard status, bounded normalized events, source-aware Streams, loss reporting.
- [ ] Guard disabled by default on existing installs.
- [ ] Ordinary builds/tests without root, BPF toolchain or attached interface.

**Status:** not started, and **blocked** because the 128-flow Gate 3 has never passed; latest **r10 workers=1 failed capture-publish latency at 35.19 s vs 15 s**, with the exact remaining hop unmeasured (see current-state update above). Adding a Guard producer before the load gate passes is not allowed. **Gate:** original TCP/UDP responses byte-identical; identity tests for concurrent flows/direction reversal/tuple reuse/restarts/multiple interfaces; privileged network evidence **NOT RUN** unless executed on an authorized host.

**Dated status pointer — 2026-12-06.** Superseded for the Guard-only delivery: the Guard M2
source exists, is component-approved, and has bounded runtime evidence on Guard `6f835ffa…` —
load-only verifier, TCX attach/chain, TCP+UDP capture with byte integrity/ACK/Core ingest,
`SIGKILL` detach, and the five-case lifecycle matrix (`PROCCESS.md` §25, §28, §33). Gate 3 is a
**Proxy** load gate and is out of delivery; it does not gate the Guard pair. **Still NOT RUN:**
saturation/loss (SAT-1 — probe `ed9a` not restored, `9178105a…` component-approved, pin updated,
identity record `e73ff881…` approved and adopted, harness/join
`APPROVE_FOR_BOUNDED_TEAM1_SAT1_RUN` with two residual non-blocking Important, **runtime NOT
RUN**; SAT-2 and TB-RES **deferred by design, not waived**),
TB-05 distinct-UID (BLOCKED on lab connectivity), resource measurements and release packaging.
Bounded evidence is not whole-product or release approval.

### M3 — Shared inspection and SHADOW

- [ ] Reuse existing regex/filter AST and checker behavior through extracted shared pieces.
- [ ] Capture completeness model (`complete_for_scope`, `partial`, `gap`, `opaque`, `unknown`) separate from verdict.
- [ ] Capability/guarantee badges and explicit pending/error/degraded state.
- [ ] Tests: fragmented/reordered/retransmitted/incomplete/mid-flow TCP; unsupported semantics not advertised as synchronous.

**Status:** not started.

### M4 — FAST enforcement

- [ ] Supported kernel decisions only; runtime rule updates without rebuild.
- [ ] Validated configuration revisions and documented fallback.
- [ ] Managed attachment lifecycle and independently verifiable cleanup after SIGKILL.
- [ ] Explicit per-service enforcement ownership for mixed installations.
- [ ] Operator-visible fail-open/fail-closed consequence for each enforcing service, including what happens when Guard is unavailable.
- [ ] Fault tests: Core/Guard/worker kill, socket disconnect, queue pressure, stale state, disk full, invalid revision.

**Status:** not started. **Gate:** no enablement before real fault tests and cleanup evidence.

### M5 — Independent mirroring

- [ ] `MirrorPolicy` and destination CRUD with audit and desired/applied revisions.
- [ ] Approved collector or bounded local archive; allowlist and credential references.
- [ ] Independent bounded queue/worker owned by the active data plane (Proxy-side first, since proxy-backed is the default installation); Core never consumes the mirror stream.
- [ ] UI toggles, queue/bytes/errors/dropped stats, last error.
- [ ] Deduplication and recursive self-capture prevention.
- [ ] Tests: identical client-visible bytes off/on on a **proxy-backed** service; collector unavailable/slow/full; disable while active; TCP/UDP binary and empty datagrams.

**Status:** not started. This milestone is required in the release and does not depend on strict prototyping. Guard-backed mirroring is the same policy surface with a Guard-side sink; it is validated only after M2 exists.

**Dated status pointer — 2026-12-06.** Partly executed for the Guard-only delivery: the managed
local archive (M1 run 3: off 19/19, archive-tcp 31/31, archive-udp 31/31, `ok:true`) and the Unix
collector (M2 run 3: 140 PASS, `ok:true`, incl. the **lab** slow-reader gate
`collector_slow_service_ok`) are bounded green — `PROCCESS.md` §35, §41. Dedupe and recursive
self-capture are **implemented and unit/component-proven**; runtime is **NOT RUN**, and real-path
dedupe is **unreachable** today (the key includes a freshly minted `observation_id`), so the window
looks **inert in production — under review, not confirmed, not waived, not fixed**. Also NOT RUN:
the self-capture runtime scenario, production slow / full-queue pressure (M2's lab slow case is
**not** M3 queue pressure), production distinct-UID collector, plus the `SPEC.md` §15
secret/replay/credential obligations. HMAC/TLS collectors are **unsupported/future (not a new
delivery gate)**. Mirroring stays diagnostics-only and default-off; no waiver is claimed.

### M6 — STRICT_RESPONSE feasibility gate

- [ ] Document exact supported input scope, held response scope and failure semantics.
- [ ] Bounded lab prototype of the selected inline gate (NFQUEUE is a candidate, not proven).
- [ ] External-client proof for first-response, persistent-session, split-input, multiple outstanding requests, incomplete scope and response-first cases, including already-buffered data.
- [ ] Reject or explicitly document unsupported framing; do not advertise strict.

**Status:** not started. **STRICT_RESPONSE is unavailable in UI/API until this gate passes.** A failed proof is a recorded blocker, not a misleading status.

### M7 — Packaging and rollout

- [ ] Optional Guard build/install artifacts, systemd unit and config example.
- [ ] Topology documentation with explicit support status for Docker/bridge/DNAT, multiple NICs, loopback and IPv6.
- [ ] Config backup/rollback and compatibility tests.
- [ ] Load measurements on 2 vCPU / 2 GiB: legacy Core+Proxy ≤300 MiB idle / ≤500 MiB load, plus per-process Core/Guard ≤160 MiB and checker pool ≤128 MiB as provisional measurement targets; every supported pair, including mixed, shown by measurement to stay within the 2 GiB target with service headroom.
- [ ] Operator runbook.

**Status:** not started.

## 4. Verification gates (explicit)

Each gate must produce a command, a result and an environment. A gate that cannot run is recorded as **NOT RUN**, with the reason. The table below records **this** documentation pass, which ran nothing. For measurements taken by the concurrent baseline pass, see §4.1; those are that pass's runs on its own host, not this pass's.

| Gate | Command / method | Current status |
|---|---|---|
| Formatting | `cargo fmt --all -- --check` | **NOT RUN** (docs-only pass; no build allowed here) |
| Workspace check | `cargo check --workspace --all-targets` | **NOT RUN** |
| Clippy | `cargo clippy --workspace --all-targets -- -D warnings` | **NOT RUN** |
| Workspace tests | `cargo test --workspace` | **NOT RUN** |
| Contracts | `scripts/check-contracts.sh` (protoc descriptor + OpenAPI diff + architecture check) | **NOT RUN** |
| Frontend | Bun unit tests and generation checks from the actual checkout | **NOT RUN** |
| Two-process smoke (Proxy) | Core+Proxy startup and TCP/UDP/gRPC smoke | **OUT OF DELIVERY SCOPE (2026-12-05)** — not run, not a blocker, not a PASS; this is R5/TB-06 (class C, required only if the Proxy pair is advertised), a different pair from the closed run-8 Core+Guard smoke. See DECISIONS046 D3 |
| Two-process smoke (Guard) | Core+Guard startup with a validated one-service config, capture ingest/ACK and TCP/UDP data path | **CLOSED by run 8 — bounded** (TCP 62/62, UDP 62/62, `ok:true`; `docs/team1-guard-runtime-run8.md`, DECISIONS046 D9). Closes the smoke obligation only, not whole-product acceptance, auth/security review or release/production readiness |
| Mixed three-process ownership | Core+Proxy+Guard with non-overlapping enforcement | **OUT OF DELIVERY SCOPE (2026-12-05)** — not run, not claimed validated, not a blocker |
| Privileged network / packet integrity | Isolated veth/netns job | **NOT RUN** (separate privileged job; not available here) |
| Runtime (Guard, current) | Guard-only on `10.58.57.1`/`10.58.57.3` under operator authorization | **Latest executed runtime: Team2 TB-05 run 5 BLOCKED before preflight (0 phases, 0 rows, `10.58.57.3` unreachable).** Latest *bounded PASS* is Team1 run 8 on Guard `6f835ffa…` (TCP 62/62, UDP 62/62, `ok:true`); lifecycle run 5 five-case matrix `ok:true`. SAT-1, TB-05, resources and release packaging **NOT RUN / NOT DONE**. Dated 2026-12-06 reconciliation above |
| Runtime (Proxy, historical) | Only on `10.58.57.1` under operator authorization | **OUT OF DELIVERY (2026-12-05)** — historical r10 workers=1 FAILED: publish latency 35.19 s vs 15 s median; attempt 2 identity verified, attempt 1 UNKNOWN; full gates/sweep/release NOT RUN after failure. r3 gates 1–2 PASS are historical. Preserved, not re-scored, not a Guard gate |
| Performance | 2 vCPU / 2 GiB measurement protocol from the design spec | **NOT RUN**; no RSS/CPU/latency claim is made. team1 is ~4 GiB, so tests apply a 2 GiB cgroup bound to the lab scope, not the whole machine |

No result above may be upgraded without a recorded run. Historical CI results in `docs/HANDOFF.md` and `docs/CTF_SANDBOX_WORKLOG.md` are evidence for older commits only.

### 4.0 Suite → gate mapping (do not record a green suite against the wrong gate)

| Gate the milestone needs | Suite that can prove it | In the team1 runner? |
|---|---|---|
| Two-process relay smoke, Core outage/restart | `tests/e2e/relay.py` | yes |
| Capture byte-exactness, durable spool, Core capture row | `tests/e2e/capture_relay.py` | yes |
| UDP accounting (D5) | `tests/e2e/udp_accounting.py` | yes |
| UTF-8 dense telemetry loss (the telemetry-loss fix) | `tests/e2e/utf8_dense_telemetry.py` | yes |
| **128-flow load / capture gate (D5+D7, the unresolved one)** | `tests/performance/visible_traffic.py` **with its traffic generator** | **no — must be run separately** |
| Release matrix / capture reason set | `tests/e2e/visible_traffic_release.py` | no |

A green `udp_accounting` result is the D5 accounting gate, **not** the 128-flow load gate. The 128-flow load gate remains **NOT RUN** until `visible_traffic.py` is executed against a stamped build on an authorized host. Recording one as the other is exactly the misleading-status failure this amendment exists to prevent.

### 4.1 Baseline results recorded by the concurrent pass

Quoted from `docs/multi-backend-baseline.md`; **not re-run here**. Treat the baseline document as authoritative for details and numbers.

| Baseline check | Recorded result at baseline | Status after the M1 implementation pass |
|---|---|---|
| `cargo fmt --all -- --check` | clean | clean |
| `scripts/check-architecture.py` | pass at `HEAD` | OK |
| `scripts/check-contracts.sh` | pass at `HEAD` | exit 0; still only the proxy proto, must be extended with Guard at M2 |
| `cargo check --locked --workspace --all-targets` | pass with warnings | 0 errors |
| `cargo clippy --locked --workspace --all-targets -- -D warnings` | **FAIL** (dead-code in proxy capture store) | **fixed locally, exit 0**; implementer evidence, no CI run for the uncommitted tree |
| `cargo test` selected non-network modules | 829 passed, 1 ignored, **1 flaky failure** | **flake fixed** with a `COMPRESSION_GLOBAL` mutex, assertions unchanged, 5/5 module runs green; local only |
| frontend typecheck / unit tests | pass (224, 1 skip) | clean / 232 passed, 1 skip, build ok |
| 128-flow UDP/capture stress | **NOT RUN / unresolved** | **r3**: FAILED (`integrity_verified 0`). **r4**: F2-only, still failing. **r6 (workers=1)**: everything passed except publish latency 52.971 s vs the 15 s median bound; full 128 **NOT RUN** |
| CI at `HEAD` | red at clippy; later steps skipped | **unchanged**; CI cannot be green until this work is committed and pushed |

The two local lint fixes are the implementer's own evidence from `docs/multi-backend-implementation.md` §5–§6 on an 8-CPU/31 GiB host. They do not create CI evidence, do not cover runtime behavior, and do not close the 128-flow gate.

## 5. Generated protobuf location — resolved (Option A, 2026-12-01)

**Resolution.** Manager engineering decision: accept the existing repository-relative
`<repository>/target/generated/hydra-wire`, exported through `cargo:rustc-env=OUT_DIR`, as the
implementation of the design spec's "generated Rust stays in Cargo `OUT_DIR`" intent. It is a
**documented deviation** from the literal wording, not an open conflict. DECISIONS040's
reproducibility rationale is preserved unchanged: the path is repository-relative so no
checkout/target path reaches the binary; Cargo's own `OUT_DIR` would put absolute target paths into
`prost` panic locations and would need a `--remap-path-prefix`/`trim-paths` proof that does not
exist. The M2 design note (`docs/multi-backend-guard-capture-design.md` §10) independently reaches
the same conclusion.

**Binding conditions:**

1. A future `contracts/hydra/guard/v1/guard.proto` is compiled by the **same**
   `crates/hydra-wire/build.rs` into the **same** `<repository>/target/generated/hydra-wire`,
   published with the existing staging-directory + atomic-rename discipline, and included through
   the same exported `OUT_DIR`. No second generated location, no per-app copy.
2. `proxy.proto` keeps its canonical path, package, field numbers and generated output; Proxy
   generation compatibility is unchanged.
3. No codegen rewrite; the existing build strategy is kept.
4. Generated code is never hand-edited.
5. The DECISIONS040 caveat stays in force: because that directory is shared by every build of one
   checkout, **do not run two builds of different revisions of the same checkout concurrently**.
6. When `guard.proto` is added, `scripts/check-contracts.sh` must compile both protos with
   `--include_imports` and `scripts/check-architecture.py` must assert both canonical paths and the
   absence of an app-local copy. Those are M2 change items, not part of this decision.

**Status:** resolved for documentation; it no longer blocks Guard protobuf generation. **No Guard
codegen is implemented, no Guard code exists, and nothing was built or run in this pass.**

## 6. Genuinely blocking ambiguity

**No product ambiguity blocks this documentation amendment.** There are, however, real baseline blockers recorded by the concurrent pass that block an implementation *claim* until fixed:

1. ~~Clippy dead-code failure at `HEAD`.~~ **Cleared locally by the M1 implementation pass** (exit 0); still no CI evidence for the uncommitted tree.
2. ~~Flaky `modules::settings::tests:313`.~~ **Cleared locally** with a `COMPRESSION_GLOBAL` mutex, assertions unchanged.
3. The 128-flow UDP/capture load gate is the hard producer gate before M2, and it has **never passed**. r3 failed on the probe (`integrity_verified 0`). **r6** (with real F1 + F2) at **workers=1** passed matrix 15/15, byte-exact integrity, 0 client errors, 0 flows without rows and 0 evictions, and failed **only** on capture-publish latency **52.971 s vs the 15 s median bound** (the 60 s ceiling passed). **Where that time went is unmeasured**; the r6 segment averages (≈331 ev/s admitted, ≈323 ev/s ACKed, 459-event end backlog) do not explain a per-probe wait, and `reparse_lag 811` is a cumulative refused-job count, not final-queue latency. No sustained-load or capture-integrity claim may be made until the gate passes.
4. ~~The generated-protobuf reconciliation in §5 must be decided before Guard codegen.~~ **Resolved 2026-12-01 (Option A):** the repository-relative generated location is accepted; §5 records the binding conditions and the unchanged concurrency caveat.
5. The workspace `unsafe_code = "forbid"` is not inherited by `hydra-protocol-sdk` and `hydra-protocol-runtime` at baseline, so the unsafe boundary is not yet enforced everywhere. Fix lint inheritance before granting the kernel crate its narrow exception.

The following are implementation decisions that can be made safely and recorded when their milestone starts:

- Exact `guard.proto` operation names and message reuse strategy (must be additive and descriptor-compatible).
- Exact capability matrix encoding in REST/protobuf and how a pending/unsupported strict mode is represented without implying it works.
- Whether `hydra-request-checkers`, `hydra-capture`, `hydra-stream`, `hydra-history` and `hydra-mirror` are extracted as separate crates or start as modules. The rule is: create a crate only for a concrete independent consumer or isolation boundary.
- Exact mirror destination adapter set for the first release (bounded local archive plus allowlisted collector are the approved kinds).
- How the privileged isolated network CI job is provisioned and how ordinary CI proves Guard absence is a normal degraded state.

Escalate only if a choice would change exposed protocol compatibility, the authorized competition scope, or a product guarantee above.

## 7. Files changed by the M0 documentation pass

Documentation owned and edited by the M0 pass:

- `docs/adr/ADR-041-multi-backend-network-plane.md` (new).
- `DECISIONS.md` (041 index entry).
- `AGENTS.md` (topology, kernel boundary, mirroring, evidence, generated-protobuf location resolution).
- `SPEC.md` (inline amendments plus §15).
- `REPOSITORY_STRUCTURE.md` (tree, dependency directions, Guard layering, contracts, paths, CI, acceptance).
- `IMPLEMENTATION_PLAN.md` (M0–M7 delivery order).
- `docs/multi-backend-progress.md` (this file).
- `docs/telemetry-counters.md` (operator reference for counter meanings; added during the r4 review and still current).
- `docs/HANDOFF.md` and `docs/CTF_SANDBOX_WORKLOG.md` (dated current-state notices only, added by a later pass; historical results preserved).

Owned by other agents, **not** edited by the M0 pass:

- `docs/multi-backend-implementation.md` (implementation agent; M1 evidence), `docs/multi-backend-code-review.md` (source review), `docs/multi-backend-foundation-review.md` (documentation review pass), `docs/multi-backend-baseline.md` (baseline pass), `docs/multi-backend-team1-preflight.md` and `scripts/multi-backend-team1-run.sh` (remote/runtime pass), `docs/multi-backend-team1-m1-attempt1.md`, `docs/multi-backend-team1-m1-r3.md`, `docs/multi-backend-team1-gate3.md`, `docs/multi-backend-team1-r4-f2.md`, `docs/multi-backend-team1-r6-f1.md` (remote run reports), `docs/multi-backend-r4-review.md`, `docs/multi-backend-r6-review.md`, `docs/multi-backend-r7-review.md`, `docs/multi-backend-telemetry-counter-review.md`, `docs/multi-backend-gate3-probe-review.md`, `docs/multi-backend-ingest-review.md`, `docs/multi-backend-linker-review.md` (independent reviews), `docs/multi-backend-performance-fix.md`, `docs/multi-backend-r7-instrumentation.md` and `docs/multi-backend-guard-capture-design.md` (owner design/fix/instrumentation notes).
- Product code: `crates/hydra-domain/`, `crates/hydra-wire/`, `contracts/hydra/proxy/v1/proxy.proto` and any other code-agent changes in flight.
- `tests/e2e/browser_streams_workspace.py` (user work), `docs/HYDRA_MULTI_BACKEND_SPEC.md` (user-supplied input), `docs/team1-capture-verification.md`, `scratch/`, `ad-test/`, `plugins/examples/crypter-grpc/`, `.VSCodeCounter/`, `IDEA.md`.

## 8. Review and remote status (historical through r7; current update above)

- **Independent code review: source APPROVED.** [`docs/multi-backend-code-review.md`](multi-backend-code-review.md) began as an early review (blockers B1–B3, should-fix S1–S3), all six were fixed, and the follow-up pass records **all three remaining gaps closed and test-covered** (mixed proxy+guard rule scope rejected with a 400; `record_error` no longer touches applied; Guard desired independent of the Proxy ACK) with "no blockers and no regression of the previously verified invariants". That is an approval of **source**, explicitly not of runtime behaviour.
- **Runtime/remote access: resolved.** The team1 access blocker is closed. `docs/multi-backend-team1-preflight.md` records verified SSH via a pinned loopback bridge and a **read-only Phase A inventory collected 2026-12-01**: Ubuntu 24.04.2, kernel `6.8.0-149-generic`, **2 vCPU**, **3915 MiB (~4 GiB) total memory, no swap**, 12 G free disk, BTF present, `unprivileged_bpf_disabled=2`, and no `clang`/`rustc`/`cargo` on the host. The existing Hydra installation was **not** changed by that pass.
- **Runtime acceptance: r6 single level FAILED on publish latency; Gate 3 never passed.** r3 ([`multi-backend-team1-m1-r3.md`](multi-backend-team1-m1-r3.md)) passed gates 1–2 and then failed its Gate 3 ([`multi-backend-team1-gate3.md`](multi-backend-team1-gate3.md)); those gates remain **r3** evidence. **r5/r6 carry real F1 + F2**, and r6's chunk-ACK durability was reviewed and approved with documented capacity-resync limits ([`multi-backend-r6-review.md`](multi-backend-r6-review.md)). The r6 **workers=1** gate ([`multi-backend-team1-r6-f1.md`](multi-backend-team1-r6-f1.md)) passed matrix 15/15, byte-exact integrity, 0 client errors, 0 flows without rows and 0 evictions, and failed **only** on capture-publish latency **52.971 s vs the 15 s median bound**. Full gates 1–2, the full 128-flow sweep and the release gate were **NOT RUN** on r6. **Gate 3 is NOT PASSED.**
- **r7 is built but its tracing run is ON HOLD; no usable measurement.** [`multi-backend-r7-instrumentation.md`](multi-backend-r7-instrumentation.md) adds bounded, default-**OFF** Proxy/Core stage traces and per-attempt probe IDs intended to locate *where* the publish time goes; it changes **no** queue, worker count, gate, budget or durability behaviour (source 279 files, r6: 277). The independent review ([`multi-backend-r7-review.md`](multi-backend-r7-review.md)) found **three blockers**, so the tracer cannot target the probe as documented: the prefix filters a random `flow_id` UUID while the harness tag is in the URL path; a 128-entry global ring retains ~14 messages against a ~4 000-final backlog and `Entry` carries no message id, so records are overwritten or unattributable; and Core's `IngestTrace` is rebuilt inside `commit_durable`, giving a per-batch clock, one log line per commit and an allocation even when disabled. The Proxy timeline also stops at spool admission, not the durable fsync. **The team1 tracing run is ON HOLD, no r7 measurement is usable and no outcome is claimed**; the owner is delivering bounded deterministic probe identity, per-probe retention and a process-wide clock/log with pure tests and static review before **r8**.
- **r2 artifact failure preserved.** [`docs/multi-backend-team1-m1-attempt1.md`](multi-backend-team1-m1-attempt1.md) records the earlier SIGSEGV: a musl static-PIE CRT linked as non-PIE static. It was an artifact/link defect, not product behaviour, and the corrective build is the r3 pair.
- **Host sizing caveat.** team1 is a ~4 GiB machine, not a 2 GiB machine. Upcoming load and Guard tests must therefore apply a **cgroup memory bound of 2 GiB to the lab scope** to emulate the target; that is a bounded-scope measurement and must never be reported as a whole-machine 2 GiB result. Whole-machine figures from team1 describe a ~4 GiB host.
- **r6 resources and production state.** r6 ran under `MemoryMax=2G CPUQuota=200% MemorySwapMax=0` — a **lab scope on the ~4 GiB VM**, not a whole-machine budget proof. cgroup readback `memory.max 2147483648`, `cpu.max 200000 100000`, cpus `0-1`; combined RSS peak **≈102 MiB**; host memory unchanged. Production was untouched before and after: `hydra-core fdbbad92…`, `hydra-proxy 0c82f9d1…`, units active with `NRestarts=0`, listeners `c8efcd64…`/31, NAT `50dd8c4d…` with 0 hydra rules. The r3/r4/r5 labs were retained unmodified.
- **Counter meanings.** `telemetry_dropped`, `events_received`, `indexing_dropped`, `reparse_lag` and `worker_queue_depth` are easy to misread; their exact scope and the known exposure gaps are in the operator reference [`docs/telemetry-counters.md`](telemetry-counters.md). Do not infer packet or raw-capture loss from normal-telemetry drops.

## 9. Next actions, in order

**Dated status pointer — 2026-12-06.** The r11-era Proxy diagnostic ordering below is
**superseded for this delivery** by the dated 2026-12-05/06 Guard-only entries at the top of this
file and by `PROCCESS.md` §29. Proxy Gate 3, the r11 diagnostic choice and the 128-flow sweep are
**out of delivery** (not a Guard gate, not a blocker, not re-scored). Current Guard-only order:
SAT-1 `spool_cap` once the operator route is restored and the run is executed (probe
`9178105a…` component-approved, harness pin updated, identity record `e73ff881…` approved and
adopted, harness/join `APPROVE_FOR_BOUNDED_TEAM1_SAT1_RUN`; `ed9a` is not restored)
→ SAT-2 `kernel_ring` and TB-RES `resource` (**deferred by design, not waived**) on Team1; TB-05
distinct-UID (frozen stage `ffa0a957…`, token `u5k7m2xq`; preflight → tcp → udp → acceptance) → M3
mirror counters on Team2, once the round-3 harness (216 pure test functions, **awaiting
independent review**, round-2 verdict `REQUEST_CHANGES`, no reviewed runtime adapter) is reviewed
and given an adapter and the VM route/runtime is available — the probe
itself is already component-approved (`b70905c3…71ef51`), and no counter measurement exists today.
The operator-restored `10.58.57.0/24` path is required for both hosts (run-5 diagnostics also saw
neighbours `.1/.2/.4` DOWN; Team1 has not been re-checked since, so no connectivity is claimed
either way). Each host exclusive. Items 1–7 below are
preserved as history.

1. **r11 ran and failed; choose ONE minimal diagnostic before any fix** — the r11 build (`5bb4428b…`, `15f3f77f…`/`a42da889…`) executed on team1 at workers=1: median **36.488 s** vs the 15 s bound, 60 s ceiling passed, matrix 15/15, 7 594 requests, 0 errors ([r11 trace](multi-backend-team1-r11-trace.md)). The same 104 samples re-derive to a whole-run **134.0 ACK/s** against **138.8 durable/s** (final backlog 525), a load-phase **48.3/s** and a wait-phase **232.5/s** (active seconds 340/s), with the sampled ACK floor lagging the committed cursor. **No capacity ceiling and no "unreachable" claim is established**; the earlier "~347 seq/s" figure is withdrawn. Ranked source hypotheses and the minimal discrimination plan (M0 free series split, M1 read-only DB kind counts, M2 bounded default-OFF aggregate counters, M3 symbolised profile) are in [`multi-backend-r11-source-analysis.md`](multi-backend-r11-source-analysis.md). **No fix, no queue/worker/priority/encoder/durability change and no SLO relaxation is authorised**; the manager picks the diagnostic.
2. After the manager's decision, run that one diagnostic on team1 with the private failing **DB/store retained until manager release**; classify attempt 1 and separate delivery, commit, ACK and live-ingest time. Do not re-run the full level just to re-observe the same aggregate. Preserve **8 s metadata / 15 s median / 60 s ceiling / 90 s publication wait**, reason, RSS and integrity assertions. Do not infer a cause from `events_core` alone. **Gate 3 has never passed**, still blocks M2, and r3 gates 1–2 do not transfer to later builds.
3. Re-run the existing regression on that stamped build and record the result. Do not add a Guard producer before the 128-flow gate passes.
4. Carried-over r6 items for the next real code build (not gate conditions): correct the overbroad "must not overflow" comment and add the two missing boundary tests (full-window + late head, byte-full + ready head). Both shapes stay documented capacity resync today.
5. Start M2 per `docs/multi-backend-guard-capture-design.md`; codegen location is already resolved (§5). Remaining M2 prerequisites are the unsafe-lint inheritance gap and a **pinned isolated local BPF build toolchain** (local builds are authorised; no separate build machine is required).
6. Continue the remaining milestones in this fixed order, each with recorded evidence: **M2 Guard capture-only (OBSERVE) → M3 shared inspection + SHADOW → M4 FAST enforcement → M5 independent mirroring → M6 STRICT_RESPONSE feasibility gate → M7 packaging/rollout.** M6 stays a feasibility gate, not an enablement; M5 does not depend on M6.
7. Keep this ledger's status and gates current; no milestone is "done" without review plus evidence.

**Dated status pointer — 2026-12-08 (TB-05 distinct-UID run 6, Team2).** Team2 `10.58.57.3`
was reachable and the approved round-7 harness ran, but **preflight BLOCKED at
`exec_stage_permitted`**: uid `61003` executed the `0750 root:61000` `/opt` main stage
(`rc=0`) because the reviewed `setpriv` argv (`--bounding-set=-all --inh-caps=-all
--ambient-caps=-all --nnp`) leaves `CAP_DAC_OVERRIDE` effective at `execve`; a caps-clearing
`setuid` exec denies correctly (EACCES). With the documented bounded scope preflight is
**15/16** (attempt 1 was 12/16 from a plain session scope — environment error, not product).
No case phase ran; acceptance is NOT RUN/impossible. Host left unchanged (no `/opt`/`/run`
residue, no processes, `nft` identical ignoring counters). Details:
[`docs/team2-guard-identity-run6.md`](team2-guard-identity-run6.md), evidence
`/tmp/opencode/team2-identity-run6-20261208-w66ibh6u/`. TB-05 remains blocked on a reviewed
round-8 harness fix that clears the effective capability set before `execve` and unit-tests
`exec_stage_preflight_check`; then preflight → tcp → udp → acceptance. No Proxy involvement.

**Dated status pointer — 2026-12-08 (TB-05 distinct-UID run 7, Team2).** Round-9 harness ran on
Team2: preflight **15/16**, blocked by a **real harness defect** — the preflight exec-stage
probe launches the uid-0 `root` row as `uid_exec.py drop-exec --uid 0` **without
`--allow-uid-zero`**, so the shim refuses (rc 125, no record) and `exec_stage_permitted` can
never pass on any host. Round 9's own fixes are confirmed: `61003/main` now returns **rc=126
(denied)** where run 6 measured rc=0, and the uid-0 capability judgement follows the reviewed
rule (`CapBnd==CapAmb==0`, verified, uid/gid 0; `CapInh/CapPrm/CapEff` recorded only). No case
phase ran; acceptance is NOT RUN (exit 2). Host left unchanged (no `/opt`/`/run` residue, no
processes, `nft` identical ignoring counters). Details:
[`docs/team2-guard-identity-run7.md`](team2-guard-identity-run7.md), evidence
`/tmp/opencode/team2-identity-run7-20261208-olvb6h9x/`. TB-05 stays blocked pending a reviewed
round-10 fix (flag in `uid_lib.exec_stage_argv` for the root role + tests), then preflight →
tcp → udp → acceptance. No Proxy involvement.

**Dated status pointer — 2026-12-08 (TB-05 distinct-UID run 8, Team2).** **Preflight now passes
16/16** — round 10's `--allow-uid-zero` fixes are confirmed on the real host and
`exec_stage_permitted` PASSes. The TCP case then **BLOCKED on a real product defect**: the Guard's
embedded eBPF program is rejected by the kernel verifier (`BPF_PROG_LOAD` EACCES, "pointer
arithmetic with it prohibited for !root") while Guard runs with exactly CAP_BPF+CAP_NET_ADMIN and
no CAP_PERFMON, so capture never attaches ("Guard serves control only"). Consequence: 6 gate FAILs
(capture source, capture durability, applied revision, post-negative continuation, traffic rows)
plus 2 required NOT RUN; udp/postflight/acceptance NOT RUN (exit 3). `uid_production_unchanged` is a
**false FAIL from counter/pid noise** (nft identical ignoring counters) — a harness measurement bug,
not a host change. Host left clean. Details:
[`docs/team2-guard-identity-run8.md`](team2-guard-identity-run8.md), evidence
`/tmp/opencode/team2-identity-run8-20261208-lep32ocn/`. TB-05 now needs a **product** decision on
the kernel object's verifier requirements vs the CAP_BPF+CAP_NET_ADMIN contract, then a re-run
(preflight → tcp → udp → acceptance). No Proxy involvement.

**Dated status pointer — 2026-12-09 (TB-05 distinct-UID run 9, Team2).** DECISIONS 047 capability
work is **confirmed**: preflight **16/16**, Guard live vectors exactly `0xc000001000`
(CAP_BPF+CAP_NET_ADMIN+CAP_PERFMON), TCX **attached** and capture **durable** (`durable_sequence`
20→40, `acked_floor` 40). TCP then BLOCKED: **49 PASS / 4 FAIL**, because Core projects **zero
traffic rows** (`traffic_rows=0`, `traffic_counts={}`) even though it ACKed 40 capture records and
holds the `capture_source` row, while the Guard reports `degraded: true` with
`kernel_unsupported_shape` 18–24 losses. All four FAILs are this capture→projection outcome plus
one volatile-counter `uid_negative_no_telemetry` (non-monotonic loss counters). udp/postflight/
acceptance NOT RUN (exit 1). `uid_production_unchanged` now PASSES (round-11 fix). Host left clean.
Details: [`docs/team2-guard-identity-run9.md`](team2-guard-identity-run9.md), evidence
`/tmp/opencode/team2-identity-run9-20261208-qkye4glt/`. TB-05 now needs product work on the
capture→projection path (retain spool/Core counts on failure to discriminate classification vs
projection), then a re-run (preflight → tcp → udp → acceptance). No Proxy involvement.

**Dated status pointer — 2026-12-09 (TB-05 distinct-UID run 10, Team2).** Round-12 storage fix
**confirmed**: the probe reads `traffic_storage = "zstd"` and Core genuinely projects rows
(positive `flows=5 messages=10`, after negatives `flows=10 messages=20`, negatives `rows=0`), so
run 9's zero-row result was the `type='table'` probe bug, not truncation/classification. Capture is
attached and durable (Core `capture_ack` 20→40, `capture_source` row, `wait_for_capture` ok). TCP
still BLOCKED at **52 PASS / 1 FAIL**: `uid_capture_works` sampled a single `positive-after` Guard
status read that transiently reported `durable=false seq=0` while the same instance/epoch reported
`durable=true seq=20` two seconds later (product `/status` cutover transient + single-sample gate).
udp/postflight/acceptance NOT RUN (exit 1). Host left clean. Details:
[`docs/team2-guard-identity-run10.md`](team2-guard-identity-run10.md), evidence
`/tmp/opencode/team2-identity-run10-20261209-v9nahg6x/`. TB-05 needs one reviewed fix (harness
confirmation read **or** product status-hold), then a re-run (preflight → tcp → udp → acceptance).
No Proxy involvement.

**Dated status pointer — 2026-12-09 (TB-05 distinct-UID run 11, Team2).** Round-13 confirmation
series works: **TCP PASSED 53/53 (rc 0)** with `uid_capture_works` recording the startup transient
(not durable at 2/528 ms; durable `seq=20` after 1289 ms). **UDP 52 PASS / 1 FAIL** on
`uid_capture_works` = `ACK 16 is beyond the durable sequence 14` — a **harness defect**, not a
product fact: the gate pins the *first* durable sample (14) while the same series reaches
`seq 16 / ack 16` at 12061 ms and 14807 ms and Core ACKs 16. Both transports show
`traffic_storage="zstd"` with real rows (TCP 5/10 then 10/20; UDP 2/12 then 4/24), negatives rows=0,
Guard caps `0xc000001000`. postflight NOT RUN; acceptance exit 1 (FAIL only on the UDP status).
Host left clean. Details: [`docs/team2-guard-identity-run11.md`](team2-guard-identity-run11.md),
evidence `/tmp/opencode/team2-identity-run11-20261209-omq6vkis/`. TB-05 needs the round-14 fix
(compare against latest/max durable sequence + advancing-series test), then a full re-run
(preflight → tcp → udp → postflight → acceptance). No Proxy involvement.

**Dated status pointer — 2026-12-09 (SAT-1 G8a run 4, Team1).** SAT-1 `spool_cap` is
**substantially green, not accepted**: run 4 on Team1 `10.58.57.1` recorded **31 PASS / 0 FAIL /
1 NOT RUN** across 32 required rows with `acceptance` exit **0** (`ok:true`, `inconclusive:false`,
`problems:[]`), `finalize` exit 0 and driver exit **3** only because `host_attestation_operator`
requires an **independent external operator attestation**. Saturation was genuinely observed: spool
**6,351 → 8,388,955 B** against the 8,388,608 B quota with a complete window (sampler started 3.3 ms
before the burst; 1 pre-burst + 260 post-burst samples, ended after burst end); 30,000 UDP × 512 B =
15,360,000 B at 750 pps for 40 s; **15,446 durable records**, ACK == durable, holes empty, no
duplicates. Probe T0/T1/T2 were all measured with complete untruncated loss maps — T0
`{kernel_unsupported_shape:2}`; T1/T2 `{admission_queue_full:1, admission_quota_full:14571,
kernel_preview_truncated:30004, kernel_scope_miss:52, kernel_unsupported_shape:24}`; `dropped
[0,14572,14572]`, every reason non-decreasing, no zeroed codes. `sat_out_of_scope_untouched` PASSed
(`complete:true`, `unscanned_flows:0`, `message_page_allowance:157`, `pages:158`, `messages:15441`,
`captured:false`). Harness rounds 8–13 fixed **real** defects found by runs 1–3 (lab `core/` 0755 vs
required 0700; netns ownership not recorded; probe accepted non-executable and masked exec failures;
missing executed identity reported as "changed"; readiness at socket-listen instead of
startup-complete; bootstrap DB-lock contention, now a bounded retry; a NOT RUN row split that
produced the result `NOT`; and the per-flow message-page cap of 8 that made the out-of-scope gate
unreachable). **T1/T2 `degraded:true` with `kernel_preview_truncated 30004` and `kernel_scope_miss
52` is a real observed fact, not a failure.** SAT-2 `kernel_ring` and TB-RES `resource` remain
**UNAVAILABLE by design**. Next: external operator attestation, then `finalize` + `acceptance` on the
retained evidence. Details: [`docs/team1-guard-sat1-run-4.md`](team1-guard-sat1-run-4.md),
`PROCCESS.md` §49; evidence `/tmp/opencode/team1-sat1-run4-20261209-4bf3348f/`.

**Dated status pointer — 2026-12-09 (TB-05 distinct-UID runs 9–10 and round 13; Team2).** Runs 9–10 on Team2 `10.58.57.3` produced the first genuine progress on the distinct-UID
path: preflight **16/16 PASS** (finally, after harness rounds 8–12), Guard attaching with exactly
`CAP_BPF+CAP_NET_ADMIN+CAP_PERFMON` (mask `0xc000001000`, `NoNewPrivs=1`) per **DECISIONS 047**,
capture **durable** (run 9 `durable_sequence` 20→40; run 10 Core `capture_ack` 20→40 with a
`capture_source` row and `wait_for_capture` ok), and `traffic_storage: "zstd"` with **genuine**
projection — positive `flows=5 / messages=10 / ack=20`, after the negatives `10 / 20 / 40`, and all
three negative peers `rows=0`. **DECISIONS 047 basis, stated honestly:** the kernel verifier refused
the object's map-pointer arithmetic for `!root` (`pointer arithmetic with it prohibited for !root`;
exact text in [`docs/team2-guard-identity-run8.md`](team2-guard-identity-run8.md)); earlier capture
runs passed **only because Guard ran as root**; the user explicitly chose **CAP_PERFMON** over
rewriting the kernel object or running Guard as root. Run 10 then stopped at **52 PASS / 1 FAIL**
(`uid_capture_works`, one transient `/status` read during a legitimate startup cutover). Harness
**round 13** replaced that single-sample gate with a bounded confirmation series
(`CAPTURE_DURABLE_BOUND_MS=15000`) and was approved
(`APPROVE_FOR_BOUNDED_TEAM2_UID_RUN`, `.review-20261208/uid-round13/review.md`). **Run 11 was still in
progress when this entry was written and is deliberately not consumed here — it is not a result of
this entry**, and **both-transport acceptance had not been reported as of this entry**, so no
distinct-UID case, capability, capture, ACK, audit or boundary gate is accepted by this pointer. Details: [`docs/team2-guard-identity-run9.md`](team2-guard-identity-run9.md),
[`docs/team2-guard-identity-run10.md`](team2-guard-identity-run10.md); evidence
`/tmp/opencode/team2-identity-run10-20261209-v9nahg6x/`.

**Dated status pointer — 2026-12-09 (M3 mirror counters, harness round 7 approved, NOT RUN).** The
M3 harness is **`APPROVE_FOR_BOUNDED_TEAM2_M3_RUN`** at round 7
(`.review-20261208/m3-round7/review.md`; no false-PASS path found — every substantive gate is bound
to real probe/Core/Guard output and empty or mismatched samples route to NOT RUN). Approval is for
the harness revision only: it authorises **no** runtime execution, counter, saturation, full-mirror
or release claim. **Case 4 is expected to report NOT RUN** on the approved probe's exact policy-set
pin after the phase-1 quiescence applies the B-create snapshot. **No counter, saturation,
queue-full or drop-rate measurement exists yet.**

**Dated status pointer — 2026-12-09 (SAT-1 evidence-deletion ownership).** The `raw/` subtrees of the
SAT-1 **run-1** (`/tmp/opencode/team1-sat1-run-20261208-4f7c2a91`) and **run-2**
(`/tmp/opencode/team1-sat1-run2-20261208-b2d6dedc`) `/tmp` packages were deleted at **~00:37** by the
**parent session's deliberate `/tmp` cleanup**, because both are **superseded by run 3**, whose
report, gate table, acceptance output and hash manifests were retained. The deletion was **not**
issued by any run's own commands and **not** by `systemd-tmpfiles-clean`. Run-3 and run-4 packages
verify fully against their own `package-sha256.txt` (103/103 and 99/99 files); the run-1/run-2
top-level deliverables still verify, and their measured numbers survive in
[`docs/team1-guard-sat1-run-1.md`](team1-guard-sat1-run-1.md),
[`docs/team1-guard-sat1-run-2.md`](team1-guard-sat1-run-2.md) and `PROCCESS.md` §46–§47. Recorded so
the ledger does not imply those raw subtrees are still inspectable.

**Dated status pointer — 2026-12-09 (TB-05 distinct-UID run 12, Team2).** Round-14 durability fix
**confirmed on both transports**: TCP `uid_capture_works` PASS (durable seq=20 after 1375 ms) and
UDP PASS (durable seq=14 after 1284 ms, **advanced to seq=16 at 12157 ms**, ACK compared against
`durable_sequence_max` — the run-11 failure shape now passes). **TCP 53 PASS / 0 FAIL (rc 0)**;
postflight **7/7 PASS on both**; `traffic_storage="zstd"` with real rows (TCP 5/10 → 10/20; UDP
2/12 → 4/24); negatives rows=0; Guard caps `0xc000001000`. **UDP 52 PASS / 0 FAIL / 1 mandatory
NOT RUN** — `uid_root_not_authorized`, a **fail-closed harness classification defect**: the OS
probe shows `connected_then_eof` (uid 0, bytes_sent=0) with `guard_source_rows=0`/`traffic_rows=0`,
but Core persisted the bare `"guard backend is not connected"` rather than the status-failure shape,
and the gate only accepts the latter; the same UDP run PASSed negative-61004 with the status shape,
so it is a race, not a regression. Acceptance NOT RUN (exit 3). Host left clean. Details:
[`docs/team2-guard-identity-run12.md`](team2-guard-identity-run12.md), evidence
`/tmp/opencode/team2-identity-run12-20261209-3toqdz3p/`. TB-05 needs the round-15 classification fix
(accept bare connect-failure when the OS probe proves accept-then-EOF with zero rows), then a full
re-run (preflight → tcp → udp → postflight → acceptance). No Proxy involvement.

**Dated status pointer — 2026-12-09 (TB-05 distinct-UID run 13, Team2) — DONE for the bounded gate.**
Round-15 harness passed **both transports end to end**: preflight **16/16**, **TCP 53 PASS / 0
FAIL (rc 0)**, **UDP 53 PASS / 0 FAIL (rc 0)**, postflight **7/7 both**, and acceptance
`--require-both --require-bindings` **PASS (exit 0)** — the first run to complete the whole sequence.
Round-14 durability fix confirmed (TCP durable seq=20 at 1324 ms; UDP durable seq=14 at 1293 ms
advancing to 16 at 12118 ms, ACK compared against the latest). `traffic_storage="zstd"` with real
rows (TCP 5/10 → 10/20 ack 20→40; UDP 2/12 → 4/24 ack 16→30); negatives rows=0; root peer PASS on
both via the status-failure shape (bare-shape path not exercised; its unconditional FAILs did not
fire); Guard caps `0xc000001000`, `NoNewPrivs=1`. Host left clean. Details:
[`docs/team2-guard-identity-run13.md`](team2-guard-identity-run13.md), evidence
`/tmp/opencode/team2-identity-run13-20261209-476ncnou/`. The nine diagnostics remain NOT RUN;
this is not a whole-product or release approval. No Proxy involvement.

**Dated status pointer — 2026-12-09 (M3 Guard mirror saturation run 1, Team2) — BLOCKED before
preflight.** The round-7-approved M3 harness did **not** start: **0 of 4 cases, 0 gate rows, 0
probe samples, 0 counters.** Two blockers. (1) **No SSH credential** for `root@10.58.57.3` in the
execution environment — Team2 is reachable (TCP/22, `SHA256:Rooligim…9jJQw`) and offers
`publickey,password`, but every local key was rejected, no agent exists and no
`TEAM2|HYDRA_M3|SSH_PASS|ROOT_PASS` variable is present; nothing was guessed. (2) **Harness pin
drift**: `m3_main.verify_production_inputs` refuses `--execute` (exit 2) because
`tests/operator/guard-identity/evidence/host-snapshot.sh` is `a41300aa…7ea8` while
`m3_contract.REUSE_EXECUTABLES` pins `36e77c43…a33e`; the file was edited **2026-12-08 23:42**,
after the **23:02** M3 round-7 review, by the distinct-UID workstream (nft packet/byte counter
normalisation and harness-self-PID filtering). The harness suite is therefore **279/280**; the
imported closure is still exact. Fix requires a reviewed re-pin (or an authorised staged copy of
the pinned bytes) plus the Team2 credential — not an inline harness edit. Case 4 remains expected
to report NOT RUN on the probe's exact policy-set pin; that path was not exercised. Pins verified
ready: probe `b70905c3…`, guard `6f835ffa…`, core `89f41a8c…`, object `013e95e4…`, config
`705c8eda…` (exact sizes/modes). Team2 untouched; no fabricated attestation. Details:
[`docs/team2-guard-m3-run1.md`](team2-guard-m3-run1.md), evidence
`/tmp/opencode/team2-m3-run1-20261209-m3b1/`. No counter, saturation or release claim.

## Dated status pointer — 2026-12-09 (Team2 M3 Guard mirror saturation run 4: BLOCKED, 0 cases measured)

The round-13 harness starts its production path for the first time (the round-11/12/13 fixes hold on a
real host) but **case 1 `saturation-baseline` FAILs** (exit 1) ~1 s after `prepare_lab`, and `run_all`
hard-stops, so **0 of 4 cases, 0 probe samples, 0 mirror counters**. Cause (measured, not inferred):
`prepare_lab` writes the kernel object's **filesystem path** into `[kernel].expected_object_sha256`
(`m3_runtime.py:420` → `:478` → `m3_config.py:123`), while the pinned Guard requires a 64-hex digest
(`apps/hydra-guard/src/config/mod.rs:158-162`); `hydra-guard --config <rendered> --check` exits 1
(`expected_object_sha256 must be 64 hex characters`) and `m3_runtime.py:639` raises
`RuntimeContractError` → `case_exception` FAIL. The same bytes with
`expected_object_sha256 = 013e95e4…b410` pass `--check` (rc 0). This is a **new harness defect**
(rounds 9–13 only asserted argv/config text, never validated the rendered config against the product
binary); the minimal fix shape is `object_sha=contract.sha256_file(self._kernel_object)` — **not
applied**, no workaround attempted, no retry. Newly proven on the real host: the round-11 D1
CWD/PYTHONPATH fix (echo fixture child reaches `exe=/usr/bin/python3.12` inside the lab netns), the
round-11/12/13 identity proof (`owned_pids_spawn_identity` trampoline `ip`/host netns → accepted
post-exec `python3.12`/lab netns `4026532285`, `stop()` `{"ok": true, "reason": "terminated"}`), and
the round-11 D3 `/run/netns` create-and-remove (`unmounted: true, removed: true, umount_rc: 0`).
Preflight/scope/docker gate/pins/staging all clean (delegated `hydra-m3-m3r4d9k2.scope`, `reason: ok`,
2 GiB/0/200 %, `observed_count: 0`, no `--docker-window-safe`, 133/133 stage files identical, 403 tests
OK on Team2). Cleanup verified, harness-internal host compare 12/13 true (only the owned `/run/netns`
mount). DECISIONS 048 bracket executed: 8 containers recorded, stopped, restored with the **same
IDs/names**; the operator before/after compare's five `false` items are all attributable to that
restart. `--accept` FAIL exit 1 (`case_count` 1 vs 4). Case 4's reviewed NOT-RUN expectation was not
exercised. Secondary evidence gap for the parent: `run.json` persists no per-case gate rows, so a
failure reason is not self-describing after exit. Report:
[`docs/team2-guard-m3-run4.md`](team2-guard-m3-run4.md); evidence
`/tmp/opencode/team2-m3-run4-20261209-m3r4d9k2/` (secrets CLEAN, 0 hits). No counter, saturation,
mirroring or release claim.

## Dated status pointer — 2026-12-09 (Team2 M3 Guard mirror saturation run 5: BLOCKED, capture degraded; new cleanup defect)

The round-14 harness attaches for the first time — the rendered `expected_object_sha256` passes
`guard --check`, Guard attaches with the pinned object (`kernel_object_sha256 = 013e95e4…b410`,
`attachment_count: 1`, `tcx_probe: ok`), so round-14 review note 1 is resolved in the good direction —
but **case 1 `saturation-baseline` FAILs** (exit 1) and `run_all` hard-stops: **0 of 4 cases, 0 eligible
samples, 0 mirror counters**. Two measured causes. **P1:** capture is `degraded` with one recognized
`kernel_unsupported_shape` loss entry (count 9, present before the burst), `durable_sequence: 0`,
`spool_bytes: 0`, `capture_durable: false`; the probe gate is `eligible_for_baseline: false`
(`capture_degraded`, `capture_loss_recorded`), so the baseline gates are NOT RUN and the 400-message
baseline burst produced no durable capture record (whether the `lab0` attachment is on the two-netns
echo path is not established). Core was healthy (destination/policy created and enabled, revision 2
and 5 applied, expected policy id). **P2 (new harness defect, blocking):** `cleanup_verified` FAIL —
`m3_runtime._remove_owned_state` cannot remove the Guard-created `guard/spool/segments/`
(`0000000000000001.seg`, 248 218 B), `run/guard.sock` or Core's `core/{exploits,protocols}/.lock`, so
`owned dir not empty` is reported for `guard/spool`, `guard`, `core`, `run` and any FAIL gate makes the
case FAIL; no healthy case can PASS with this build. Not fixed, not worked around, no retry. Preflight
clean (delegated scope 2 GiB/0/200 %, `observed_count: 0`, five pins exact, 134/134 stage files
identical, 412 tests OK on Team2). `--accept` FAIL exit 1 (`case_count` 1 vs 4). DECISIONS 048 bracket
executed: 8 containers recorded, stopped, restored with the same IDs/names; the operator before/after
compare's five `false` items are all attributable to that restart. Case 4's reviewed NOT-RUN
expectation remains unexercised. Host left clean (≈71 MB removed; package 460 K, secrets 0 hits).
Report: [`docs/team2-guard-m3-run5.md`](team2-guard-m3-run5.md); evidence
`/tmp/opencode/team2-m3-run5-20261209-m3r5d9k2/`. No counter, saturation, mirroring, capability or
release claim.

## Dated status pointer — 2026-12-09 (Guard counter/observability fixes for DECISIONS 049 item 2)

Two product-side counter defects from the run-5 diagnosis (`docs/team2-guard-m3-run5.md` §7 findings
1–2) are fixed in the Guard product, with RED/GREEN unit evidence only. **(a) Admission labelling.**
`CaptureSpool::try_admit` now returns its own `AdmissionOutcome::Busy` when the byte-account
`try_lock` fails, instead of `QueueFull`; the Guard pipeline counts it in a new
`PipelineStats::admission_busy` and `GuardCaptureStatus.loss` carries `admission_busy` as a separate
reason. `admission_queue_full` is now emitted only when the bounded queue itself is full
(`Verdict::QueueFull` or the post-reservation channel send). Contention is still a lost, counted event
(`dropped_admission` + a loss entry) — it is only attributed correctly. **(b) Ambient frames are not
capture loss.** The kernel classifier returns a new `ClassifyError::NotIpv4` for frames that provably
cannot match an IPv4 scope (non-IPv4 ethertype on ingress, non-IPv4 version nibble at egress); the
bump site counts those in a new appended counter slot 8 `ambient_non_ip` and everything else
(IPv4 fragments, non-TCP/UDP, malformed, truncated, unattributable ifindex) stays
`unsupported_shape`. Userspace reports `kernel_ambient_non_ip` in the loss map but
`KernelCounters::indicates_loss`/`capture_degraded` exclude it, so ambient ARP/IPv6 ND no longer forces
`degraded`; in-scope shapes still do (fail closed). **ABI:** `COUNTER_SLOTS` 8→9 with
`COUNTER_SLOTS_V1 = 8`; append-only, `ABI_VERSION` stays 1 because the 208-byte record is unchanged,
and the Aya reader tolerates an object that exposes only the eight v1 slots (absent slot reads as
zero; a short map or a failed guaranteed-slot read is still an explicit error). **Object:** rebuilt
locally with `scripts/build-ebpf.sh` (static checks pass), new
`sha256 e0e1ccc390de58a8b8afa05aea804c07daa6bf14945e6a22d30b4434320f7e62` (183 912 B) replacing the
run-5 pin `013e95e4…b410`, which is **superseded-pending-review** — no re-pin, `/var/tmp/hydra-pinned-20261208`
untouched, no attach/load/verifier claim (NOT RUN, team1 only). Recognition sets updated additively
(`guard-mirror-status-probe` `KNOWN_LOSS_CODES`, `m3_samples.py` `LOSS_REASONS`); no harness gate
semantics changed. Known follow-up outside this change: `tests/operator/guard-resilience/kernel_counters.py`
still pins `max_entries == 8` for the Guard `COUNTERS` map and will refuse the new 9-slot object until
its owner updates the constant. No runtime, saturation, mirroring or release claim.
