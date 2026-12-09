# Team2 M3 Guard mirror saturation run 6 — NOT RUN: first kernel-attached end-to-end measurement; baseline gate disqualifies on three attributed loss codes

**Date:** 2026-12-09 (Team2 host clock `2026-12-09T13:00Z`–`13:25Z`)
**Host:** Team2 `10.58.57.3` (hostname `team-2`), root, kernel `6.8.0-149-generic`, Python `3.12.3`.
**Harness:** `tests/operator/guard-mirror-saturation/` — round-17 (F1 corrections: pin-coupled
`AMBIENT_LOSS_BY_KERNEL_OBJECT`, scoped `ambient_degraded_ok` provenance, counter-reset
disqualification). **453 harness tests OK on Team2** before the run (and again after the guard-pin
update below). No gate, cap or threshold was changed during this run.
**Authority for the host bracket:** DECISIONS 048 (Team2 CTF quiesce/restore for M3 windows).
**Evidence roots:** `/root/hydra-mirror-saturation-evidence-m3r6d9k2c` (official `--all` attempt) and
`/root/hydra-mirror-saturation-evidence-m3r6d9k2h` (full single-case diagnostic run with all four
probe samples). Failed reports preserved; nothing overwritten.
**Result:** **NOT RUN.** Case 1 `saturation-baseline` reached the delta gate for the first time with
the kernel attached and was disqualified on measured loss deltas; cases 2–4 were not attempted
(`run_all` stops at the first non-PASS, `m3_runner.py:1128`). No case is PASS.

## 1. Pre-run corrections (recorded, all verified)

1. **Stage artifact directory.** The re-extraction of the prefixed stage tree replaced the first
   extraction and dropped `artifact/`; it was re-transferred and sha256-verified file-by-file before
   the first `--execute`.
2. **Guard binary was built without `--features kernel`.** The first run-6 attempt (token
   `m3r6d9k2`) failed closed with `RuntimeContractError: missing pinned artifact guard` (artifact
   restored) and then, with artifacts present, with every sample reporting
   `kernel_object_sha256: ""`, `kernel_available: false`, `attachment_count: 0`,
   `tcx_probe: "unsupported"` — the default build embeds no kernel object
   (`apps/hydra-guard/Cargo.toml:7-11`, `kernel = ["dep:aya"]`). A `WaitNotApplied
   (applied=2 desired=5)` in a later attempt was the same root cause: the Guard had exited, so no
   mirror revision was ACKed. Guard was rebuilt `cargo build --release -p hydra-guard --features
   kernel` → `3302d311b7de4e9f165d031e5beb31cabe2a44f54ebbdf8e6b81d39bb2688ccf` (6 071 200 B;
   embedded object bytes verified byte-identical to `guard-ebpf.o` inside the binary). The pin was
   updated in `m3_contract.py` (build host + Team2 stage), `/var/tmp/hydra-pinned-20261209/
   pinned-inputs.json` (corrected note appended to the existing entry; old value never silently
   replaced), and the build-host artifact store. **453 harness tests re-run OK after the pin update.**
   Core `89f41a8c…`, object `e0e1ccc3…`, probe `639a1c1c…`, config `705c8eda…` byte-unchanged.
3. **Host bracket per DECISIONS 048:** 8 CTF containers recorded (`/root/m3r6-ctf-containers-before.txt`),
   `docker stop $(docker ps -q)` → 0 running, run window, `systemctl restart ctf-services.service`
   → **8/8 containers verified running** after the run; docker and `ctf-services` active throughout.

## 2. What was measured (diagnostic run, token `m3r6d9k2h`, run-id `m3r6h-20261209`)

For the first time in the M3 series the full baseline path executed end-to-end with the kernel
attached: `guard --check` PASS; Guard alive in the server netns (stderr captured via a spawn tee —
`INFO guard capture started from startup snapshot revision=1`); Core started, bootstrap, policy A
created and enabled, mirror revision 5 ACKed (`WaitNotApplied` resolved); metadata_only collector
started and joined; 4 probe samples (sequences 0–3, root euid 0, three-RPC set, pins held,
`completeness: "complete_for_scope"` throughout, `kernel_scope_miss` never present).

The baseline burst **was captured**: 400 events (200 requests + 200 responses, 80 000 payload
bytes), `durable_sequence` advancing, ack within durable, `emitted_records: 300` by the first
post-burst sample. The capture path is functional at baseline load.

## 3. The delta gate disqualifies on three codes (`baseline_eligible: NOT RUN`)

Per-sample bracket loss (recognized codes; probe `sample-*.json` in the `m3r6d9k2h` evidence root):

| code | T0 (seq 0/1) | window (seq 2/3) | attribution |
|---|---|---|---|
| `kernel_ambient_non_ip` | 9 | 11 (+2) | the fixture's own first packets to the service address trigger ARP/IPv6 ND on the lab link |
| `kernel_preview_truncated` | 0 | 400 | every event: 200 B payload > the pinned `preview_bytes = 128` (`m3_config.py` DEFAULT_CAPTURE) |
| `mirror_dropped` | 0 | 35 | peak queue 64 (pinned cap) + 35 dropped = 99 outstanding; worker emitted 300 immediately after |

Gate reasons recorded: `loss_grew:kernel_ambient_non_ip:9->11`,
`loss_grew:kernel_preview_truncated:0->400`, `loss_code_not_tolerated:kernel_preview_truncated`,
`loss_grew:mirror_dropped:0->35`, `loss_code_not_tolerated:mirror_dropped` — exactly what
DECISIONS 049/050 as written require (strict no-growth; non-tolerated codes disqualify). The harness
faithfully implemented the operator decision; the gate is not malfunctioning.

## 4. Per-code analysis (facts with file:line; no fixes applied)

1. **`kernel_ambient_non_ip` growth (+2) is traffic-induced, not loss.** Run 5 showed the identical
   9→11 shape under the old object's `kernel_unsupported_shape` (`docs/team2-guard-m3-run5.md` §7).
   The product deliberately keeps ambient non-IP out of severity: `KernelCounters::indicates_loss()`
   excludes it ("out-of-scope non-IP frame … must not make a live link read as degraded forever",
   `apps/hydra-guard/src/capture/mod.rs:258-268`), and the kernel bumps it before the scope check.
   DECISIONS 049's strict "tolerated while it does not grow" cannot hold for the baseline case
   because the measured window itself generates ambient frames. This is a gate-semantics gap in
   049/050 discovered by measurement — **reserved to the operator**.
2. **`kernel_preview_truncated` is not record loss.** The kernel counts records that *reached the
   ring* with a bounded preview ("a truncated record dropped by a failed reserve appears in
   `reserve_failed`, not here", `ebpf/hydra-ebpf/src/capture.rs:116-124`; 128-byte preview by
   design, `ebpf/hydra-ebpf/src/classify.rs:28-39`). The product reports it in the status loss map
   for visibility but excludes it from `indicates_loss()` and `capture_degraded`
   (`apps/hydra-guard/src/grpc/control.rs:366-370`: "Counted and visible, but out of scope:
   reported, never severity-driving"). The M3 delta gate counts it as disqualifying loss. Also
   present in run 5 (§7 finding: "by design"). **Gate-semantics decision reserved to the operator.**
3. **`mirror_dropped: 0→35` is new versus run 5** (run 5's window had `dropped_events: 0→5` only).
   Mechanism: the baseline burst is **unpaced** (`client_argv` without `interval_ms`,
   `m3_runtime.py:911-914`, `m3_traffic.py:111-118` default 0), while the harness pins the baseline
   mirror policy queue to the deliberately small `{"queue_bytes": 65536, "queue_records": 64}`
   (`m3_runtime.py:559-561`; the queue-full case pins 16 records). The unpaced 400-event burst
   momentarily overflows the 64-record budget; the single worker (workers=1) drains 300 records by
   the first post-burst sample. Run 5 with the same queue did not drop — the outcome is
   scheduling-dependent (flaky fixture calibration, not a product queue-capacity defect: product
   defaults are 8 MiB / 65 536 records, `crates/hydra-domain/src/mirroring.rs:55-57`). Whether to
   pace the baseline burst, widen the baseline queue pin, or treat injection-rate drops distinctly
   is **reserved to the operator**; a product-side fix is not implicated by this run alone.

## 5. Non-claims

No saturation, throughput, queue-bound, capability or release claim. No case is PASS or
INCONCLUSIVE. No gate/threshold was moved. The failed official attempt (`m3r6d9k2c`) and all
diagnostic evidence (`m3r6d9k2h`) are preserved. `docs/DELIVERY_STATUS.md` untouched. SAT-1
external attestation remains outstanding; UID nine diagnostics remain NOT RUN.
