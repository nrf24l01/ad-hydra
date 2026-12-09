# Team1 Guard SAT-1 run 1 — BLOCKED at preflight/Core start (2026-12-08)

**Status:** **EXECUTED, BLOCKED, INCONCLUSIVE.** The approved SAT-1 harness ran
on Team1 `10.58.57.1` only (exclusive; Team2 untouched), passed read-only
preflight and the pre-burst fixture, drove the full bounded UDP burst, then
failed when **Core would not start**. No saturation gate was recorded; acceptance
is `ok:false`, `inconclusive:true`, exit **1**. This is **not** a PASS, not a
release approval, and not a whole-product claim.

- **Authority:** `.review-20261208/sat1-round8/review.md`
  `APPROVE_FOR_BOUNDED_TEAM1_SAT1_RUN` (harness only) plus the round-7 review.
  The run produced its own evidence; none was inherited.
- **Harness:** working tree `tests/operator/guard-resilience/` at repo HEAD
  `11cb3d64fa8eade6c948bd65c7c8fa823bee491a`; local pure suite (607 checks)
  passed before staging. No inline harness edit was made.
- **Token:** `4f7c2a91` (8 hex, zero pre-existing host residue for this token).
- **Evidence:** `/tmp/opencode/team1-sat1-run-20261208-4f7c2a91/`
  (`report.md`, `status.tsv`, `acceptance.out`, `gate-table.tsv`,
  `host-before.txt`, `host-after.txt`, raw lab artifacts, sanitized commands,
  secrets scan 61 files / 0 hits).

## 1. Inputs verified before the run

Six pinned inputs in `/var/tmp/hydra-pinned-20261208/` matched exactly: probe
`9178105a…` (1,767,072 B), handoff `fd217881…` (4,226 B), identity record
`e73ff881…` (15,725 B, `hydra-guard-baseline-identities/1`), and reviews
`1142a1f4…`, `813db99a…`, `c23a72a2…`. Five product artifacts matched on the
build host and again on the staged Team1 bytes: Guard `6f835ffa…` (6,075,760),
Core `89f41a8c…` (23,741,976), object `013e95e4…` (182,368; equals the embedded
object), load-only probe v4 `6c1d94da…` (967,560), config `705c8eda…` (4,498).
No substitution, no relaxed pin, no `/tmp` authority.

## 2. What was measured before the stop

- Preflight **5/5 PASS** (`sat_artifacts_unchanged`, `sat_bounds_scope`,
  `sat_case_id`, `sat_scope_attestation`, `sat_network_isolated`) under
  `MemoryMax=2G / MemorySwapMax=0 / CPUQuota=200%`.
- Guard attached `guard_ingress` + `guard_egress` (ingress/egress `attached`,
  capture enabled). Pre-burst fixture `ok:true`, six gates true.
- Peak sampler started **before** the burst: `started_at=1796760779.089055`,
  `burst_start=1796760779.094101` (≈5 ms later), 1 pre-burst sample, 260
  post-burst samples, max gap 0.252 s.
- Burst: 30,000 UDP packets × 512 B = 15,360,000 B at 750 pps for 40.0 s;
  sender and sink digests identical (`0454243a…5e3`).
- Spool pressure was physically observed: baseline 6,366 B → peak
  **8,388,751 B** against an 8,388,608 B (8 MiB) quota; T1 spool
  `durable_seq=15446`, `acked_floor=0`, holes complete. **Raw pressure ≠ gate
  PASS.**

## 3. Failure (first FAIL; no retry)

**Core did not start.** `core.log`:

```
Error: database parent must be an owned private directory (0700)
```

The lab `core/` directory is `0755 root:root`; the harness never makes it 0700,
while `apps/hydra-core/src/infrastructure/db/mod.rs:208` requires it. The case
returned before recording any saturation gate; `executed-identity.json` was
never written.

The probe also failed earlier: `probe-t0.stderr` shows
`Permission denied` because the probe was staged **0400** instead of the required
**0700**. The harness accepted a non-executable root-owned file and printed a
misleading `probe invocation failed (exit 0)`.

## 4. Gate results

`status.tsv`: **7 PASS / 3 FAIL / 22 NOT RUN**.

- PASS: 5 preflight + `no_bpf_pin_created` + `no_stale_lab_mount`.
- FAIL: `artifacts_unchanged_after`, `netns_dir_cleanup`,
  `owned_resources_released`.
- NOT RUN: all 21 saturation gates and `host_attestation_operator`.
  `sat_spool_bytes_bounded` is NOT RUN (no `complete_window` evaluation);
  `sat_loss_counters_monotonic` is NOT RUN (no probe measurement); no loss map
  exists, so no loss claim is made.

`finalize` exit **2** (no executed identity). `acceptance` exit **1**
(`ok:false`, `inconclusive:true`). The failed report is preserved as produced.

## 5. Real harness defects reported (not fixed inline)

| ID | Severity | Defect |
|---|---|---|
| **D1** | Blocking | `sat_prepare_lab_root` creates `core/` 0755 and no later step makes it 0700, so Core rejects the lab DB and SAT-1 cannot reach saturation on this Core build. |
| **D2** | Blocking | `sat_create_netns` never calls `record_netns_ownership()`, so when `/run/netns` is absent at baseline the mount created by `ip netns add` is untracked and `netns_dir_cleanup` / `owned_resources_released` fail closed. |
| **D3** | Minor | Probe pre-exec check requires root-owned/non-writable but not executable; `sat_probe_call` reports `exit 0` because `$?` is read after `if !`. |
| **D4** | Minor | `artifacts_unchanged_after` reports "changed" when `executed-identity.json` is merely absent. |

Run-precondition error (probe 0400) is the operator's; D3 is why it was not
refused as a staging error.

## 6. Host hygiene

Before and after host snapshots are identical
(`state_sha256=c7c5decc…9fd9`, `state_complete=1`, no unavailable items). After
owned teardown there were no Hydra Guard/fixture/probe processes, no netns, no
BPF pins, no resilience cgroup, `/run/netns` absent, and the lab/stage/scope
files were deleted. Production `hydra-core` pid 684 was untouched. No prior
historical labs were deleted.

## 7. Saturation verdict

**INCONCLUSIVE / NOT RUN.** Saturation was physically observed in the raw
sampler, but the mandatory gates were never evaluated because the case aborted
at `core_start`. I did not raise load or relax thresholds. Remaining NOT RUN:
all SAT-1 saturation gates (21) and `host_attestation_operator` (external).

## 8. Next exact action

Reviewed harness fix for D1/D2 (and D3/D4 as diagnostics), re-run the pure suite,
then repeat **preflight → bounded burst with sampler-before-burst → T0/T1/T2
probe → pressure → recovery → postflight → acceptance** on Team1 with the probe
staged **0700**. No inline fix, no gate weakening, no load increase after a
miss, no pin change.