# Team1 SAT-1 `spool_cap` run 1 — BLOCKED at preflight/Core start (2026-12-08)

**Verdict: BLOCKED / INCONCLUSIVE.** The approved harness started, passed all five
read-only preflight gates and the five pre-burst fixture gates, drove the full
bounded UDP burst, and then failed when Core would not start. No SAT-1 saturation
gate was recorded. Acceptance is `ok:false`, `inconclusive:true`, exit **1**.
There is **no PASS claim** and no release claim.

- **Task:** SAT-1 `spool_cap`, Team1 `10.58.57.1` only (exclusive; Team2 untouched).
- **Authority:** `.review-20261208/sat1-round8/review.md`
  `APPROVE_FOR_BOUNDED_TEAM1_SAT1_RUN` plus the round-7 review: harness approval
  only. This run produces its own evidence and does not inherit a runtime PASS.
- **Harness revision:** working tree `tests/operator/guard-resilience/` at repo
  HEAD `11cb3d64fa8eade6c948bd65c7c8fa823bee491a` (harness files are untracked
  by design; local pure suite passed before staging).
- **Run token:** `4f7c2a91`; lab `hydra-guard-resilience-20261208T201500Z-4f7c2a91`.
- **Evidence:** this directory (`/tmp/opencode/team1-sat1-run-20261208-4f7c2a91/`).

## 1. Pin and artifact verification (before any lab)

All six pinned inputs in `/var/tmp/hydra-pinned-20261208/` matched exactly:

| Input | Expected SHA-256 | Size | Result |
|---|---|---|---|
| `bin/guard-status-probe` | `9178105a…0fbeb0` | 1,767,072 | MATCH |
| `approved-tool-handoff.json` | `fd217881…133b45` | 4,226 | MATCH |
| `artifacts/identity-list.json` | `e73ff881…2f4903` | 15,725 | MATCH (`hydra-guard-baseline-identities/1`) |
| `reviews/guard-status-probe-rebuild-review.md` | `1142a1f4…0262bf` | 21,020 | MATCH |
| `reviews/guard-baseline-identity-review.md` | `813db99a…9ba989` | 13,962 | MATCH |
| `reviews/guard-resilience-round7.md` | `c23a72a2…e949073` | 17,938 | MATCH |

All five product artifacts matched again on the build host **and on the staged
Team1 bytes before execution**:

| Artifact | SHA-256 | Size | Result |
|---|---|---|---|
| Guard | `6f835ffa…a81203dd` | 6,075,760 | MATCH |
| Core | `89f41a8c…52ae6bd` | 23,741,976 | MATCH |
| kernel object | `013e95e4…b36dab410` | 182,368 | MATCH; equals embedded object `013e95e4…` |
| load-only probe v4 | `6c1d94da…4eee1e2` | 967,560 | MATCH (never substituted by the status probe) |
| example config | `705c8eda…7476e33` | 4,498 | MATCH |

No pin was relaxed, no binary substituted, and no `/tmp` copy was used as
authority. The staged `artifact-verify.json` reports `ok:true`, `problems:[]`,
`embedded_object_sha256` `013e95e4…`, identity record bound to the reviewed
`e73ff881…`, and the probe handoff `fd217881…` approving `9178105a…`.

## 2. What ran, in order

1. Read-only host baseline outside the lab: `state_sha256=c7c5decc…9fd9`,
   `state_complete=1`, `unavailable_items=` (empty).
2. `systemd-run --scope` with `MemoryMax=2G`, `MemorySwapMax=0`,
   `CPUQuota=200%`; the driver re-execed into its private mount namespace.
3. Preflight gates all PASS: `sat_artifacts_unchanged`, `sat_bounds_scope`,
   `sat_case_id`, `sat_scope_attestation`, `sat_network_isolated`
   (`vrd27e0bea-s`/`-c` on `10.213.77.0/30`).
4. Guard started and attached: `guard_ingress` + `guard_egress`, ingress and
   egress `attached`, `capture_enabled:true`, Guard pid 3517588.
5. Pre-burst fixture (`pre`): `ok:true`, all six fixture gates true
   (round trip, logs, out-of-scope exercised and excluded, zero-byte UDP,
   service received original bytes).
6. Peak sampler started **before** the burst (ready handshake, 0.25 s):
   `started_at=1796760779.089055`, `burst_start=1796760779.094101`
   (≈5 ms later), `samples_before_burst=1`, `samples_after_burst=260`,
   `samples=261`, `max_gap_s=0.252`. This is a complete-window sampler shape.
7. Burst: 30,000 UDP packets × 512 B = 15,360,000 B at 750 pps for 40.0 s;
   sender and sink digests both `0454243a…5e3` (byte-identical).
8. Spool pressure was physically observed: baseline 6,366 B → peak
   **8,388,751 B** against a `spool_quota_bytes` of 8,388,608 (8 MiB), growth
   8,382,385 B; T1 spool `durable_seq=15446`, `acked_floor=0`, holes complete.
9. **Core start failed** and the case aborted. No T1/T2 probe measurement, no
   post-burst fixture, no DB/ACK/recovery/out-of-scope evidence, and no
   saturation gates were produced.

## 3. Failure evidence (first failure wins; no retry)

### 3.1 Probe T0 was not executed (staging permission error)

`logs/probe-t0.stderr`:

```
timeout: failed to run command ‘/root/sat1-stage-4f7c2a91/bin/guard-status-probe’: Permission denied
```

Cause: I staged the probe **0400** instead of the required **0700** (README §5,
"staged root-owned 0700"). The harness's staged-file check accepts a
non-executable root-owned 0400 file, then `sat_probe_call` reports
`probe invocation failed (exit 0)` because it reads `$?` after the `!` negation.
Consequences: `sat_probe_t0` FAIL, `sat_probe_t1` NOT RUN, and the pre-Consumer
probe measurement is absent, so `sat_loss_counters_monotonic` can never be PASS.

### 3.2 Core did not start — harness never makes `core/` private 0700

`logs/core.log`:

```
Error: database parent must be an owned private directory (0700)
```

The lab's `core/` directory is `0755 root:root` (all other probe-required
directories are `0700`). `apps/hydra-core/src/infrastructure/db/mod.rs:208`
requires the DB parent to be owned and free of group/world bits. The resilience
driver's `sat_prepare_lab_root` chmods only the lab root, and
`sat_probe_prepare_layout` chmods `run`, `artifacts`, and `guard` — never
`core/`. Result: `core_start` FAIL → `sat_run_spool_cap` returns before
recording any saturation gate; `executed-identity.json` is never written, so
`artifacts_unchanged_after` also FAILs (it cannot distinguish "missing" from
"changed").

### 3.3 `/run/netns` cleanup attribution is never recorded

`netns_dir_cleanup` FAIL:

```
refusing to unmount /run/netns (tracked=0 other=0 id_ok=0 fstype=tmpfs empty=1)
```

Team1 had no `/run/netns` mount at baseline. `ip netns add` created a tmpfs mount
there, but `sat_create_netns` never calls `record_netns_ownership()`, so
`NETNS_CREATED_MOUNT_ID` stays empty and `cleanup_netns_mount` cannot prove
ownership; it correctly refuses to unmount. `cleanup_owned` then returns
non-zero, which is also why `owned_resources_released` FAILs. This reproduces on
any host where `/run/netns` is absent before the run.

### 3.4 Gate results

`status.tsv`: **7 PASS / 3 FAIL / 22 NOT RUN**.

- PASS: the 5 preflight gates + `no_bpf_pin_created` + `no_stale_lab_mount`.
- FAIL: `artifacts_unchanged_after`, `netns_dir_cleanup`,
  `owned_resources_released`.
- NOT RUN: all 21 saturation gates and `host_attestation_operator`.
  `sat_spool_bytes_bounded` is **NOT RUN**, not PASS: no `complete_window`
  gate was ever evaluated. `sat_loss_counters_monotonic` is **NOT RUN**: the
  probe measured nothing. No loss map was produced, so no loss claim is made.

`sat_spool_pressure_observed` is also NOT RUN even though the raw sampler
measured 8,388,751 B over an 8,388,608 B quota. Measured pressure ≠ gate PASS.

## 4. Acceptance and attestation

- `finalize` exit **2**: `no --executed-identity supplied; the executed binary is
  unbound` (the file does not exist because Core never started).
- `acceptance` exit **1**: `ok:false`, `inconclusive:true`, with the three FAILs
  above, all 22 NOT RUNs, and no attestation file.
- This is an honest failed report, preserved as produced. Nothing was rewritten
  green, no gate was waived, and no load was raised after the miss.

## 5. Saturation: INCONCLUSIVE

Saturation was **physically observed** in the raw measurements (spool exceeded
the 8 MiB quota; 15,446 durable records; 15.36 MB byte-identical burst), but the
mandatory saturation gates were never evaluated because the case aborted at
`core_start`. Per the contract, a partial/unevaluated window is **NOT RUN** and
the run is **INCONCLUSIVE**. I did not raise load or relax a threshold.

## 6. Host hygiene

- Host snapshot before and after are **identical**: `state_sha256=c7c5decc…9fd9`,
  `state_complete=1`, no unavailable items; `netns` fact digest identical.
- After owned teardown: `ip netns list` empty, no Hydra Guard/fixture/probe
  process, `/sys/fs/bpf` empty (0 pins), no
  `hydra-guard-resilience-*` cgroup, `/run/netns` absent, lab/stage/scope
  files deleted. Production `hydra-core` pid 684 was never touched.
- Before/after snapshots are `host-before.txt` and `host-after.txt`; the
  after snapshot is bound to this run's `status.tsv`
  (`status_sha256=5b571b56…99b4` in the snapshot header).

## 7. Real harness defects found (report, not fixed inline)

| ID | Severity | Defect | Evidence |
|---|---|---|---|
| **D1** | **Blocking** | `sat_prepare_lab_root` creates `core/` 0755 and no later step makes it 0700; Core rejects it, so SAT-1 can never reach saturation. | `logs/core.log`; `db/mod.rs:208`; lab `core/` mode 0755. |
| **D2** | **Blocking** | `sat_create_netns` never records the `/run/netns` ownership created by `ip netns add`; on a host without a pre-existing mount, `netns_dir_cleanup` and `owned_resources_released` fail closed. | status reasons; `guard-team1/lib.sh` `record_netns_ownership` never called from `saturation_lib.sh`. |
| **D3** | Minor (diagnostic) | Probe pre-exec check requires root-owned/non-writable but not executable; `sat_probe_call` prints `exit 0` on a failed exec because `$?` is read after `if !`. | `probe-t0.stderr` vs diagnostics `exit 0`; `sat_staged_file_decision(1,0,…)`. |
| **D4** | Minor | `artifacts_unchanged_after` reports "changed" when `executed-identity.json` is simply absent. | `sat_postflight` re-hash + missing JSON. |

The run-precondition error (probe staged 0400) is mine, not a harness
product defect, but D3 is why it surfaced as a misleading probe failure rather
than a staging refusal.

## 8. Not run / not claimed

- Every saturation gate, including spool bound, loss reporting, monotonic
  counters, ACK-within-durable, semantic holes, duplicates, recovery, source
  identity and out-of-scope isolation: **NOT RUN**.
- `host_attestation_operator`: **NOT RUN** (external operator attestation).
- SAT-2 `kernel_ring` and TB-RES `resource`: UNAVAILABLE by design.
- Proxy, mixed three-process, mirror, SHADOW/FAST/STRICT_RESPONSE, TB-05:
  out of scope, **NOT RUN**.
- No whole-machine 2 GiB claim: the 2 GiB bound was a lab cgroup on the ~4 GiB
  VM and produced no resource PASS.

## 9. Package contents

- `status.tsv`, `acceptance.out`, `finalize.out` (raw failed report)
- `gate-table.tsv` (gate → producer → evidence file → validator → result)
- `host-before.txt`, `host-after.txt`, `raw/cleanup-state.txt`
- `raw/hydra-guard-resilience-20261208T201500Z-4f7c2a91/` (status, diagnostics,
  artifact-verify, spool T0/T1/peak, cgroup T0/T1, fixture, send/sink, guard
  attachment, guard/core/probe logs, source manifest)
- `raw/sat1-driver-4f7c2a91.log` (full driver output)
- `sanitized-commands.md`, `package-sha256.txt`
- `secrets-scan.txt` — 61 files scanned, **0 hits** for the Team1 credential,
  PEM private keys, JWT-shaped strings and `checker_secret` assignments.