# Team2 M3 Guard mirror saturation run 5 — BLOCKED: capture stays degraded, and cleanup cannot clear Guard/Core-written state

**Date:** 2026-12-09 (Team2 host clock `2026-12-09T08:33:04Z`–`08:34:51Z`)
**Host:** Team2 `10.58.57.3` (hostname `team-2`), root, kernel `6.8.0-149-generic`, glibc `2.39`,
systemd `255 (255.4-1ubuntu8.18)`, Python `3.12.3`.
**Harness:** `tests/operator/guard-mirror-saturation/` at HEAD `11cb3d6` (untracked) — round-7
`APPROVE_FOR_BOUNDED_TEAM2_M3_RUN` plus reviewed rounds 8–14 (`.review-20261208/m3-round14/review.md`,
`APPROVE_WITH_NOTES`; parent disposition APPROVED). **No harness file was edited; no flag, cap or pin
was changed.**
**Authority for the host bracket:** DECISIONS 048 (Team2 CTF quiesce/restore for M3 windows).
**Evidence:** `/tmp/opencode/team2-m3-run5-20261209-m3r5d9k2/` (460 K, 76 files; secrets scan **0
hits**). Pins: probe `b70905c3…71ef51`, Guard `6f835ffa…03dd`, Core `89f41a8c…e6bd`, object
`013e95e4…b410`, config `705c8eda…6e33` — all verified before and after staging; 134/134 stage files
identical; **412 harness tests OK on Team2** before the run.
**Result:** **BLOCKED. 0 of 4 cases PASS, 0 eligible probe samples, 0 saturation counters.** Case 1
`saturation-baseline` is a measured **FAIL** (exit 1); cases 2–4 were not attempted (`run_all` stops at
the first non-PASS). No case is INCONCLUSIVE/NOT RUN by verdict and none is PASS.

## 1. What was measured

**P1 — capture is never eligible (product-side measurement).** Guard **attached** with the pinned
kernel object: every sample reports `kernel_object_sha256 = 013e95e4…b410` (identical to the staged,
pin-verified `guard-ebpf.o`), `kernel_available: true`, `attachment_count: 1`, `tcx_probe: ok`, mode
`observe`. The round-14 review's note 1 is therefore resolved **in the good direction**: `guard
--check` shape validation and the attach-time digest **equality** against the object embedded in
`hydra-guard` both held for the two pinned artifacts. Core applied mirror revision 5 with the expected
policy id (`b4fe48a5-…`), the guard history shows revision 2 and 5 `applied: true`, and the probe's
three RPCs returned `ok`.

Capture is nevertheless **degraded** and captured **nothing durable**; the identical pre- and
post-burst state is `healthy: false`, `health: "degraded"`, `completeness: "complete_for_scope"`,
`loss: [{code: "kernel_unsupported_shape", count: 9, recognized: true}]`, `durable_sequence: 0`,
`spool_bytes: 0`, `dropped_events: 0`, `capture_durable: false`. The probe's own gate reports
`eligible_for_baseline: false` with reasons `["capture_degraded","capture_loss_recorded"]`, so all four
samples (sequences 0–3) are ineligible: baseline gates are NOT RUN, and the 400-message / 80 000-byte
baseline burst produced **no durable capture record**. The 9 `kernel_unsupported_shape` events already
exist before the burst, so they are not the echo traffic; whether the Guard's `lab0` attachment is on
the path of the two-netns echo fixture is **not established** by this run and was not worked around.

**P2 — new harness defect (converts the case to FAIL).** `cleanup_verified` is **FAIL**:
`m3_runtime._remove_owned_state` unlinks a fixed list plus the **direct children** of `guard/spool`, so
it cannot remove the Guard-created `guard/spool/segments/` directory (with
`0000000000000001.seg`, 248 218 B, sha256 `252193d6…c959`), the Guard-created `run/guard.sock`
socket, or Core's `core/exploits/.lock` / `core/protocols/.lock`. Reported failures:
`/root/…/guard/spool/segments`, then `owned dir not empty` for `guard/spool`, `guard`, `core`, `run`;
`cleanup.ok: false`, `evidence_preserved: true`. Because `cleanup_verified` is a common gate and
`verdict_for` maps any FAIL to FAIL, **no healthy case can PASS** with this build. Not fixed, not
worked around; the lab root was removed by the operator after the evidence copy. This path was never
reached in rounds 9–14 because no earlier run got Guard/Core running.

## 2. Per-case result

| # | Case | Status | queue at record bound | drop delta | last_error | emitted |
|---|---|---|---|---|---|---|
| 1 | `saturation-baseline` | **FAIL** (exit 1) — `cleanup_verified` FAIL; baseline gates NOT RUN (capture ineligible) | not measured (0/0 observed on ineligible samples) | 0 observed | absent | 0 |
| 2 | `saturation-queue-full` | **NOT ATTEMPTED** | not measured | not measured | not measured | not measured |
| 3 | `saturation-collector-unavailable` | **NOT ATTEMPTED** | not measured | not measured | not measured | not measured |
| 4 | `saturation-limits-and-rejection` | **NOT ATTEMPTED**; reviewed NOT-RUN expectation **not exercised** (neither confirmed nor refuted) | not measured | not measured | not measured | not measured |

## 3. Preflight/scope/staging that worked

Delegated `hydra-m3-m3r5d9k2.scope` (`own_cgroup`, `reason: ok`, `memory.max=2147483648`,
`swap.max=0`, `cpu.max=200000 100000`, headroom 17 626 136 576 B); `host_no_docker_conflict` PASS with
`observed_count: 0` and `operator_declared_window_safe: false` (**no** `--docker-window-safe`); all five
pins exact, `frozen_pins_ok: true`; reuse closure `ok: true` with only the declared-volatile
`uid_probe.py` drift; run reached the full production path (echo server, Guard, Core bootstrap/login,
destination + policy create/enable, collector handshake, 2+2 samples around the burst, bounded export)
and tore down every owned child, both lab netns (rc 0) and `/run/netns` (`unmounted/removed true, rc 0`).

## 4. Acceptance

`--accept`: **FAIL (exit 1)** — `production_marker`/`production_root`/`token` PASS, `case_count` FAIL
(1 case in `run.json` vs the 4-case freeze). It returns at `case_count`, so `samples`, `cleanup`,
`attestation` and `host_preflight_recorded` are not evaluated for this run.

## 5. Host bracket (DECISIONS 048)

Standing list recorded **before** stopping: 8 containers (`Up 20 minutes`), six compose projects under
`/srv/ctf-services/*`; `ctf-services.service` active/exited. `docker stop $(docker ps -q)` → 8 stopped,
**0 running**, docker daemon active; no stop failure. After owned teardown,
`systemctl restart ctf-services.service` (rc 0) → unit active, **8/8 running with the same IDs and
names** (`139ae511970a`, `4efcd117000a`, `52dfeeda62a8`, `687849888bf8`, `7453432bc2f0`,
`97b86254a762`, `e337d4f2b2d1`, `e37a10b4dbc8`).

Real raw host before/after outside any namespace (pinned producer `a41300aa…7ea8`, 14 observations,
14 digests recorded per side, `production-pids.txt` empty on both sides): outer compare **9 `true`,
5 `false`**, each false item attributable to the authorized CTF restart — `routes`/`qdisc` only `veth*`
names and their `fe80::` routes, `mounts` only `/run/docker/netns/*` names, `listeners` only
`docker-proxy` pids on identical ports, `bpf_progs` only systemd/docker `sd_*` `loaded_at`/ids (no
Hydra object). The harness-internal pair compares 12/13 `true` (only `mounts`). No
`hydra-m3|hydra-mirror|/run/netns|guard-mirror-status-probe|m3r5d9k2` residue in the post-run snapshot.

## 6. Host left clean

Team2: no `/root/m3r5-*`, no `/root/hydra-mirror-saturation*`, no `/var/tmp/hydra-pinned-20261208`,
`ip netns list` empty, `/run/netns` absent, no `hydra-m3-*` cgroup or unit, no Hydra/probe/fixture
process, `/opt` unchanged, **8 CTF containers running**, `ctf-services` active. Removed there ≈71 MB
(stage tree ≈34 M, tar 35 102 720 B, probe store 1.8 M, evidence + snapshots ≈46 K); local scratch
≈68 M removed; package kept (460 K, 76 files). Credential used only as `sshpass -f <parent-created
0600 file>`, never printed/copied; `/var/tmp/.lab-cred-t2` and the build-host pinned store untouched.

## 7. Post-run diagnosis addendum (2026-12-09, parent + debugger session, read-only)

The §1 statement "not established" is superseded by the completed diagnosis below; §1 numbers
stand as measured. Sources: raw sample brackets in
`evidence/hydra-mirror-saturation-evidence-m3r5d9k2/artifacts/mirror-status/sample-*.json`
(verified from raw bytes by the parent) and code traces in `apps/hydra-guard`,
`crates/hydra-capture`, `ebpf/hydra-ebpf` (debugger, file:line cited).

**Confirmed: the burst WAS captured.** Post-burst brackets (sample-2/3) show
`kernel_preview_truncated: 0→400` — exactly the 400 UDP datagrams (200 B payload > 128 B preview
cap, by design) — `kernel_unsupported_shape` 9→11, `durable_sequence` 0→3, `dropped_events` 0→5.
No `kernel_scope_miss` ever; `completeness` stays `complete_for_scope`. §1's "no durable capture
record" was a single-sample snapshot of a mid-commit writer, not a capture failure.

**Reconciliation of 400 captured → durable 3 / spool_bytes 0 / 248 KB segment (no accounting
bug).** The spool commits in batches (≤1024 records / 256 KiB, `hydra-capture` writer.rs:1022),
publishing `durable_sequence`/bytes only at commit end (:296-339, :397-413); the 248 KB segment
holds the next in-flight batch (~396 records × ~620 B — exact fit). `spool_bytes: 0` with
`durable_sequence: 3` is correct because Core ACKed and trimmed seq 1–3:
`capture.acked_floor == 3` in the raw samples 2/3 (parent-verified), and `ack_within_durable` is
true throughout. Also corrected: §1's pre-burst `capture_durable` was False in the raw samples
(consistent with `durable_seq = 0`); the "TRUE" reading was a parent extraction slip, since
corrected. Precedent: SAT-1 run 2 showed durable=15446 with acked=0, i.e. the watermarks move
independently by design.

Findings carried forward (recorded, not fixed; all non-blocking for Guard correctness):

1. **Product semantics (drives the case FAIL):** `kernel_unsupported_shape` is bumped before the
   scope check and conflates `UnsupportedShape` with `Truncated`
   (ebpf/hydra-ebpf/src/capture.rs:60-71), so ambient ARP/IPv6 ND on an uplink makes
   `indicates_loss()` true → capture `degraded` (capture/mod.rs:246-252, control.rs:44-46) →
   `eligible_for_baseline:false` (probe project.rs:496-501; harness m3_samples.py:658-667).
   Team1's own lifecycle docs call small counts of this "expected non-IP frames" — the
   baseline gate demanding zero loss entries is unsatisfiable on a live veth.
2. **Product observability (minor):** `admission_queue_full: 1` was account-mutex contention
   (`try_lock` failure → `AdmissionBusy`), not a queue overflow (QUEUE_COUNT=4096 vs ~400
   events); the spool's `AdmissionBusy` ledger is not surfaced in `GuardCaptureStatus.loss`.
3. **Probe measurement hygiene:** a single GetStatus bracket can snapshot a mid-commit writer;
   the baseline eligibility verdict does not depend on this (it reads pre-traffic samples), but
   post-burst durability claims should poll to stability.
4. **Harness:** P2 teardown fixed and reviewed (round-15, APPROVE_WITH_NOTES,
   .review-20261208/m3-round15/review.md, parent disposition APPROVED). The baseline-gate
   semantics (finding 1) is a gate-semantics decision reserved to the operator; not implemented.

## 8. Non-claims

No counter, queue-bound, drop-delta, saturation, mirroring, throughput, capability, least-privilege,
runtime or release claim. No case is PASS or INCONCLUSIVE. No harness edit, no cap/flag change, no
retry, no self-approval. `docs/DELIVERY_STATUS.md` untouched.
