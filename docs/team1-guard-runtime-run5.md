# Team1 Guard runtime run 5 — retest contract and result

**Date:** 2026-12-04
**Status:** **EXECUTED — TCP case FAILED, UDP case NOT RUN.** Sections 1–7 are
the contract written before the run and are preserved unchanged as the plan.
Section 8 records what actually happened on team1. The corrected harness is
genuinely fixed (single-service scope, private mount namespace, `/run/netns`
ownership, `verify.py api --service`), and the kernel path is green through
attach, capture and `SIGKILL` detach — but the **TCP case failed four
Core-ingest gates**: Guard committed 30 durable capture events to its own spool
while Core persisted zero rows and recorded no capture source. Machine-checked
acceptance returned `ok: false`, so the UDP case was not started.
**Inputs:** corrected harness in `tests/operator/guard-team1/` (pins in
`PROCCESS.md` §9 / `docs/guard-team1-acceptance.md`), unchanged artifacts
`ff02c40c…` (object), `7c49999e…` (load-test Guard), `7e2214ba…` (helper),
`db59dfc9…` (Core), `d57660d2…` (example config).
**History:** run 4 (`docs/team1-guard-runtime-run4.md`) remains the authoritative
previous runtime record: load-only PASS, capture chain FAIL on the two-service
config and `verify.py api --service`, crash NOT RUN.

## 1. What changed since run 4 (harness only)

- **F1:** two sequential single-service cases, TCP (`guard-tcp:21080`) then UDP
  (`guard-udp:21090`). Each case has exactly one Guard service and one Core
  service; `--transport` is required for the capture phases. Both case status
  files are required for acceptance.
- **F2:** `verify.py api --service` is a real expected-service gate over every
  returned flow/message `service_id`; the flows fetch stays unfiltered so
  out-of-scope rows remain visible.
- **F3:** capture phases run in a private mount namespace; a pre-existing
  `/run/netns` is never unmounted, and only an empty tmpfs mount the driver
  created is removed after ownership checks.

No product source, kernel object or binary pin changed.

## 2. Preconditions (operator, on team1 only)

1. Independent review of the corrected harness is complete; this file does not
   authorize the run.
2. Fresh stage directory (0700) containing the whole corrected harness plus the
   approved bundle; **do not reuse** the run-4 stage or tarball.
3. On the VM, before execution:
   - `sha256sum` every staged file and compare with the local pins;
   - `bash -n driver.sh lib.sh load_only_inner.sh test_shell.sh`;
   - `python3 -B -m py_compile *.py`;
   - `python3 embed_object.py list <guard-bin>` → exactly one `EM_BPF` object,
     172 408 B, `ff02c40c…`.
4. Host baseline (read-only): `ip netns list`; `/run/netns` existence, mount ID,
   fstype, owner/mode and directory entries; `/proc/self/mounts` digest; BPF
   programs/links/pins; qdisc; production PIDs/listeners; iptables/nft. Confirm
   no `hydra-guard` process and record the production `hydra-core`/`hydra-proxy`
   PIDs. Do not touch production units.
5. `HYDRA_GUARD_TEAM1_CONFIRM=yes` and the private root-owned
   `/root/guard-team1-scope.txt` are present. The run must be inside the
   `MemoryMax=2G MemorySwapMax=0 CPUQuota=200%` transient scope.

## 3. Commands (sequential, fresh lab each)

Run TCP first, then UDP. Both are cumulative (`load-only` + `capture-chain` +
`crash`). Do not run them concurrently and do not run `--phase all` until the
mirror stage exists.

```sh
HYDRA_GUARD_TEAM1_CONFIRM=yes timeout -k 10 540 systemd-run --scope --quiet \
  --unit=hydra-guard-team1-<epoch>-tcp \
  -p MemoryMax=2G -p MemorySwapMax=0 -p CPUQuota=200% \
  <stage>/driver/driver.sh \
    --approved-scope /root/guard-team1-scope.txt \
    --core-bin <stage>/bundle/bin/hydra-core \
    --guard-bin <stage>/bundle/bin/hydra-guard \
    --load-helper <stage>/driver/guard-load-only \
    --load-helper-sha256 7e2214ba67c64e6744d2bd040f0b3199ab69b55ea44a848bcdaadc7d3895e7b4 \
    --load-helper-glibc 2.34 \
    --phase crash --transport tcp --keep-lab
```

```sh
HYDRA_GUARD_TEAM1_CONFIRM=yes timeout -k 10 540 systemd-run --scope --quiet \
  --unit=hydra-guard-team1-<epoch>-udp \
  -p MemoryMax=2G -p MemorySwapMax=0 -p CPUQuota=200% \
  <stage>/driver/driver.sh \
    --approved-scope /root/guard-team1-scope.txt \
    --core-bin <stage>/bundle/bin/hydra-core \
    --guard-bin <stage>/bundle/bin/hydra-guard \
    --load-helper <stage>/driver/guard-load-only \
    --load-helper-sha256 7e2214ba67c64e6744d2bd040f0b3199ab69b55ea44a848bcdaadc7d3895e7b4 \
    --load-helper-glibc 2.34 \
    --phase crash --transport udp --keep-lab
```

## 4. Required gates per case

Both case status files must satisfy the **machine-checked** required-gate
contract in `case_config.py` (`case_required_gates("crash")`). Acceptance is not
a manual list any more: every gate below must be present exactly once, under its
own phase, with result `PASS`; a missing, duplicated, mis-phased or non-PASS
required gate is a rejection. Gates that a crash-phase report legitimately does
not contain (mirror stage, `capture_after_counter_removal_baseline`,
`load_only_prerequisite`) are not required.

- preflight: `glibc_2_39_or_newer`, `kernel_6_6_or_newer`, `bpftool_present`,
  `unshare_present`, `core_binary`, `guard_binary`, `guard_example_config`,
  `load_helper_present`, `load_helper_binary`, `load_helper_arch`,
  `load_helper_glibc`, `lab_subnet_free`, `preflight_gate`;
- load-only: `embedded_object_identity`, `load_report_protocol`,
  `load_only_contract`, `loader_opens_both_programs`,
  `verifier_accepts_both_programs`, `load_only_no_residual_programs`,
  `load_only_no_residual_maps`, `load_only_gate`;
- capture-chain: `case_transport`, `mount_namespace_private`,
  `lab_subnet_free_at_capture`, **exactly one of**
  `netns_mount_owned` / `netns_mount_preexisting`, `isolated_netns`,
  `case_config_render`, `guard_config_single_service`, `guard_config_check`,
  `fixture_server_ready`, `guard_socket_ready`, `core_uid_matches_allowed`,
  `core_api_ready`, `tcx_chain_counter_installed`, `out_of_scope_client`,
  `tcx_chain_out_of_scope_ingress`, `tcx_chain_out_of_scope_egress`,
  `in_scope_client`, `core_persisted_rows`, `tcx_chain_ingress_in_scope`,
  `tcx_chain_egress_in_scope`, `fixture_round_trip`,
  `tcx_chain_counter_removed`, `capture_after_counter_removal`,
  `core_capture_source_and_ack`, `decoded_preview_and_coverage`;
- crash: `tcx_attachment_baseline`, `sigkill_auto_detach`, `no_bpf_pin_created`,
  `core_survives_guard_crash`;
- postflight: `owned_resources_released`, `netns_dir_cleanup`,
  `production_{pids,listeners,iptables,nft,bpf-progs,bpf-links,bpf-net,qdisc,mounts}_unchanged`,
  `no_stale_lab_mount`.

`decoded_preview_and_coverage` must additionally carry `service_scope` and
`expected_services_present` for the case service (TCP gates in the TCP case, UDP
gates in the UDP case) with no foreign service and no out-of-scope tuple.

Then run the acceptance helper over both reports:

```sh
python3 <stage>/driver/case_config.py acceptance --phase crash \
  --status <tcp-lab>/status.tsv --status <udp-lab>/status.tsv
```

It must print `"ok": true` with `tcp_case_present`, `udp_case_present`,
`required_gates_present`, `required_gates_pass` and `both_cases_green` all true.
A TCP-only or UDP-only report is not acceptance, and a report with only a
`case_transport` row is rejected.

## 5. Host mount invariance (operator measurement, outside the driver)

The driver's `production_mounts_unchanged` digest is captured **inside its
private mount namespace**, so it proves the driver did not change its own view;
host invariance is **structural** because `ip netns add` happens in that private
namespace. The operator must therefore measure the host independently and record
it with the run evidence:

```sh
# before the run, on the host
awk '{print $2}' /proc/self/mounts | sort > host-mounts-before.txt
sha256sum host-mounts-before.txt | tee host-mounts-before.sha256
ip netns list > host-netns-before.txt; ls -la /run/netns >> host-netns-before.txt 2>&1 || true

# after the run and after the driver's own cleanup
awk '{print $2}' /proc/self/mounts | sort > host-mounts-after.txt
sha256sum host-mounts-after.txt | tee host-mounts-after.sha256
ip netns list > host-netns-after.txt; ls -la /run/netns >> host-netns-after.txt 2>&1 || true
diff -u host-mounts-before.txt host-mounts-after.txt
```

The two digests must match (empty `diff`), and `/run/netns` must be absent or
exactly the pre-existing baseline recorded before the run. Record both digests in
the run report. This external measurement — not the in-namespace gate — is what
verifies the host invariant; do not describe the driver's digest as a host
before/after measurement.

## 6. Stop conditions

- Any required gate missing, duplicated, non-PASS or recorded under the wrong
  phase: stop; preserve the lab and stage; report the fatal tail. Do not retry
  with a weakened config or a hand-edited status file.
- `mount_namespace_private` FAIL: stop; do not fall back to host `/run/netns`
  cleanup.
- `netns_dir_cleanup` FAIL: stop; leave `/run/netns` for the operator and record
  the exact state.
- Host `host-mounts-before`/`host-mounts-after` digests differ: stop and report;
  do not attribute the difference to the lab without evidence.
- Do not unmount a pre-existing/shared `/run/netns`; do not use `umount -l` or
  recursive deletion.
- Do not run `--phase all` before the mirror stage exists.

## 7. Evidence to record

Both lab roots and stage directory (preserved), both `status.tsv` files, both
`artifacts/*.json`, Guard/Core logs, the acceptance helper output, the host
baseline/postflight digests (`host-mounts-before/after`), the host netns listing,
and the exact artifact hashes. This file remains **NOT RUN** until that evidence
exists; do not rewrite run 4.

---

## 8. Actual result — 2026-12-04 (executed)

**Authorization.** The standing explicit user authorization for **Team1 only**
(`10.58.57.1`, vmid721) covered this bounded retest; it does not lift §1's local
restriction and does not authorize any other host. Gateway/team2/forcad were not
contacted. Credentials are not recorded in this file or any evidence artifact.

**Harness actually used (working tree == local stage == remote stage).**
`driver.sh d5249e8d…c94de`, `lib.sh 8a624be7…159c9`, `case_config.py
355e778e…5c379`, `test_case_config.py 00d6b994…bbcf2c1`, `verify.py
159a88e1…80be3`, `fixture.py 61b12150…333e`, `test_verify.py 5648467d…8d57`,
`test_shell.sh 52d5baf7…6c14`, `README.md 49dc2a99…f650` — identical to the
scoped re-review. Artifacts unchanged: object `ff02c40c…` (172 408 B), Guard
`7c49999e…`, helper `7e2214ba…`, Core `db59dfc9…`, config `d57660d2…`. Fresh
stage `/root/guard-team1-runtime-run5-20261204-2bfc4784`; the run-4 stage was
not reused.

**Static verification.** Locally and on the VM: `bash -n` ×4 clean,
`py_compile` clean, `case_config` 15 tests, `verify` 18, `load_report` 16,
`secret` 2, `selftest` 4, one embedded object `ff02c40c…` 172 408 B.
`test_shell.sh` is fully green in the repository tree (164 checks); on the VM
stage **161 ok / 3 FAIL**, and those three are the assertions that read
repo-tree paths absent from a driver stage (probe `src/lib.rs`, probe
`src/main.rs`, this document). Recorded as a limitation, not fixed here.

**Run.** TCP case only, cumulative `--phase crash --transport tcp --keep-lab`,
inside the `MemoryMax=2G MemorySwapMax=0 CPUQuota=200%` scope, driver exit **1**,
lab `/root/hydra-guard-team1-20261204T204436Z-ea3724fd`, elapsed ≈ 60.6 s.
Result **58 PASS / 4 FAIL / 0 NOT RUN**.

The F1/F2/F3 corrections are verified on the VM, not assumed:

- `guard_config_single_service` + `case_config_render` PASS — one `guard-tcp`
  service in both desired snapshots; Guard no longer refuses the scope.
- `mount_namespace_private` PASS (`mnt:[4026532808]`, no shared mounts);
  `netns_mount_owned` PASS (`id=857 fstype=tmpfs`); `netns_dir_cleanup` PASS.
- `verify.py api --service` accepted the case service and produced structured
  gates instead of an argparse error.
- Kernel path green: verifier 2/2, `tcx_attachment_baseline` (ids 360/361),
  `sigkill_auto_detach` (both released, `net_seen 1→0`), `no_bpf_pin_created`,
  `core_survives_guard_crash`; Guard logs `guard capture started from startup
  snapshot revision=1 started=true` and `last-good.json` shows
  `kernel_available: true`, `applied_revision: 1`, `last_good: [guard-tcp]`.
- Traffic path green: out-of-scope echoed and advanced the isolated counter both
  ways, `fixture_round_trip` PASS (byte-exact TCP round trip).

Failures, all at one boundary — Core never ingested Guard's capture:

| Gate | Reason |
|---|---|
| `core_persisted_rows` | `no Core rows within 30 s` |
| `capture_after_counter_removal` | `no new rows after clsact removal (0 -> 0)` |
| `core_capture_source_and_ack` | `db.json`: `sources: []`, `ack: null` |
| `decoded_preview_and_coverage` | `api.json`: `flows: 0`, `records_present: false` |

Isolating evidence: Guard spool `durable_seq: 30`, `resolved_through: 30`,
`holes_complete: true`, 8 653 B segment containing `guard-tcp` records; Core DB
`capture_source`/`capture_ack`/`capture_loss` all **0** and `traffic_*` all
**0**; `core.log` has 59 `proxy disconnected; retrying` warnings and **zero**
Guard lines (Core's Guard client logs failures only at `debug`,
`guard_client/reconcile.rs:418`). The failure is therefore downstream of kernel
capture and of Guard's durable spool commit, in the Core↔Guard telemetry ingest
path. **Root cause is not established by this run** and belongs to a separate
root-cause task; no code, config, pin or harness change was made.

**Machine-checked acceptance (no manual override).**

```sh
python3 <stage>/driver/case_config.py acceptance --phase crash --status <tcp-lab>/status.tsv
```

`ok: false`, exit 1, `required_gates_present: true` (62 rows), `required_gates_pass:
false` with the four gates named, `tcp_case_present: true`, `udp_case_present:
false`. The I1 contract is satisfied structurally; the failure is a real gate
failure.

**Host invariance (independent, §5 method).** Host `/proc/self/mounts` digest
`8e303ff62ee90bbdc42f670223e17e579994657c622c0f45a6562dc5e21c685c` before and
after — `diff` empty; `/run/netns` mount absent throughout; the empty
`/run/netns` directory the driver leaves was removed by the operator so the host
matches the pre-run baseline exactly; `ip netns list` empty; BPF 28 programs /
1 map / 1 link / 0 pins unchanged; qdisc digest unchanged; production `hydra-core`
pid 684 and `hydra-proxy` pid 683 unchanged, no `hydra-guard`; iptables and nft
rule sets byte-identical after independent re-normalisation (raw digests differ
only in packet counters).

**UDP case: NOT RUN** — not started after the TCP failure, per §6. **Acceptance:
NOT ACCEPTED.** Mirroring, saturation/loss, upgrade in place, distinct-UID path,
Core+Proxy / mixed smoke and production readiness remain **NOT RUN**.

**Evidence.** `/tmp/opencode/team1-runtime-run5-20261204-2bfc4784/report.md`
plus `console-tcp.log` and `evidence/`. Remote: stage
`/root/guard-team1-runtime-run5-20261204-2bfc4784`, lab
`/root/hydra-guard-team1-20261204T204436Z-ea3724fd`.

**Next exact task.** A separate root-cause task for the Core↔Guard capture
ingest boundary (Guard spool → Core `capture_source`/`capture_ack` →
`traffic_*`), with no change to kernel object, pins or the acceptance contract;
then re-run this exact two-case contract on a fresh stage.
