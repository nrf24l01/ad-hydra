# team1 Guard runtime — run 4 (load-only PASS; capture chain FAIL; crash NOT RUN)

**Date:** 2026-12-04 (UTC 18:56–19:00)
**Author:** runtime operator subagent (DeepSeek V4.1 Flash); parent session was
manager/architect only.
**Scope:** execute the next documented step — PROCCESS.md §8 item 3, a bounded
`--phase load-only` run of the reviewed object `ff02c40c…` with the approved loose
artifacts — then, because that gate was green, the next cumulative documented phase
(`--phase crash`, which runs load-only + capture-chain + crash). No product code, pin,
harness file, artifact or release tarball was changed. No local Hydra/Guard/probe run.

**Authorization.** Explicit operator authorization for **this run only** on team1
(`10.58.57.1`, vmid721). It does not lift the local-runtime restriction in
`docs/multi-backend-progress.md` §1 permanently and does not authorize any other host.
Gateway/team2/forcad were not contacted. Credentials are not recorded anywhere.

**Result:** load-only **PASS** (32/32). Capture chain **FAIL** (4 gates, two
deterministic causes). Crash/detach **NOT RUN** (nothing was attached to detach).
Driver exit 1 on the second run. Full report and evidence:
`/tmp/opencode/team1-runtime-20261204-69a3742f/report.md` (out-of-repo evidence).

## Access path

| Item | Value |
|---|---|
| transport | direct SSH2 → `10.58.57.1:22`, user `root` |
| host key | pinned `SHA256:zI6YZyNR1tLhcXYAlqy3eo4DztMfbYjG35EBCqxgL8c` (matched, never disabled) |
| credential | supplied by the operator, passed only through the SSH tool's credential field; never in argv/env/files/logs |
| identity proof | `hostname=team-1`, `10.58.57.1/31` on `ens18`, uid 0, `Linux 6.8.0-149-generic`, GLIBC 2.39 |
| scope file | reused `/root/guard-team1-scope.txt` (`0600 root:root`), content identical to run 3 |

## Staging (fresh, nothing overwritten)

`/root/guard-team1-runtime-20261204T185649Z-69a3742f` (0700):

```
driver/            driver.sh lib.sh *.py load_only_inner.sh guard-load-only
bundle/bin/        hydra-core  hydra-guard (load-test 7c49999e…)
bundle/config/     guard.example.toml
```

All 18 files SHA-256 verified on the VM against local values before execution; `bash -n`
×4 and `python3 -B -m py_compile` clean there; `embed_object.py list` reported exactly
one `EM_BPF` object, 172 408 B, `ff02c40c…`, offset 488390. The obsolete FINAL tarball
was not used.

## Command (PROCCESS.md §10 with explicit remote paths)

```sh
HYDRA_GUARD_TEAM1_CONFIRM=yes timeout -k 10 180 systemd-run --scope --quiet \
  --unit=hydra-guard-team1-<epoch> \
  -p MemoryMax=2G -p MemorySwapMax=0 -p CPUQuota=200% \
  <stage>/driver/driver.sh \
    --approved-scope /root/guard-team1-scope.txt \
    --core-bin <stage>/bundle/bin/hydra-core \
    --guard-bin <stage>/bundle/bin/hydra-guard \
    --load-helper <stage>/driver/guard-load-only \
    --load-helper-sha256 7e2214ba67c64e6744d2bd040f0b3199ab69b55ea44a848bcdaadc7d3895e7b4 \
    --load-helper-glibc 2.34 \
    --phase load-only --keep-lab
```

Second run: same command with `--phase crash` and `timeout -k 10 540`. Driver-proven
bounds: `memory.max=2147483648 cpu.max=200000 100000`.

## Run A — load-only: PASS (exit 0)

Lab `/root/hydra-guard-team1-20261204T185722Z-624f4dd5`,
`PASS=32 FAIL=0 NOT_RUN=0 SKIP=0`.

| Gate | Result |
|---|---|
| `embedded_object_identity` | PASS — `ff02c40c…`, 172 408 B |
| `load_report_protocol` | PASS — `guard-load-only/1`, `stage=ok`, helper rc 0 |
| `load_only_contract` | PASS — `attached=false`, `pinned=false` |
| `loader_opens_both_programs` | PASS — `maps_created=4` |
| `verifier_accepts_both_programs` | PASS — `guard_ingress` and `guard_egress` both `loaded=true` |
| `load_only_no_residual_programs` / `_maps` | PASS — 0→0 / 1→1 |
| `load_only_gate` | PASS |
| postflight | `owned_resources_released` + all nine `production_*_unchanged` PASS |

**This is the first verifier PASS for the reviewed object `ff02c40c…`.** The run-3
`56585906…` rejection is superseded for the object, not rewritten.

## Run B — capture chain: FAIL (4 gates); crash: NOT RUN (exit 1)

Lab `/root/hydra-guard-team1-20261204T185741Z-626501a5`,
`PASS=47 FAIL=5 NOT_RUN=2 SKIP=0`. Load-only passed again (8/8).

Passing: isolated netns on `10.213.77.0/30`, `guard_config_check`, fixture server,
Guard socket `0600`, Core uid/API, isolated clsact counter, out-of-scope ingress/egress
counter advances, in-scope client, `fixture_round_trip` (exact bytes, zero-byte UDP,
out-of-scope not in scope), `tcx_chain_counter_removed`.

Failing:

1. **`core_persisted_rows`**, **`capture_after_counter_removal`**,
   **`core_capture_source_and_ack`** — Guard never attached:

   > `WARN startup capture did not attach; Guard serves control only code="unsupported_scope" detail=the first Guard slice observes exactly one service on one interface`

   The driver's generated config declares **two** services (`guard-tcp:21080`,
   `guard-udp:21090`) on one interface; the first Guard slice holds exactly one attach
   plan (`apps/hydra-guard/src/grpc/snapshot.rs:96-117`). `guard/last-good.json`:
   `applied_revision=0`, `kernel_available=false`; spool `durable_seq=0`; Core DB
   `traffic_messages_zstd=0`. The TCX counter still advanced because it is the driver's
   own `clsact matchall` counter, not Guard.
2. **`decoded_preview_and_coverage`** — harness defect independent of capture:
   `verify.py: error: unrecognized arguments: --service guard-tcp --service guard-udp`.
   `driver.sh:938-945` passes `--service` to `verify.py api`, but only `db` defines it.
3. **`sigkill_auto_detach` / `tcx_attachment_baseline` NOT RUN** — no attachment existed
   to baseline or kill; correctly not claimed.
4. **`production_mounts_unchanged` FAIL** — `ip netns add` self-bind-mounts
   `/run/netns`; the driver removes the netns but not that mount. Only that one line
   differed. Removed by the operator (`umount` + `rmdir`, both rc 0); the mount-table
   digest then equalled the driver's own baseline
   `8e303ff62ee90bbdc42f670223e17e579994657c622c0f45a6562dc5e21c685c`.

No retry, no downgrade, no configuration change, no `--phase all`.

## Cleanup / final remote state

Both labs kept as evidence; stage dir kept. Owned PIDs and both netns released by the
driver. After the operator removed the `/run/netns` residue: mount digest = baseline,
`/run/netns` absent, netns list empty, 0 `guard_*` programs, 0 pins, 28 BPF programs /
1 link, qdisc digest unchanged (`9473a0ac…`), `hydra-core` pid 684 and `hydra-proxy`
pid 683 unchanged, no `hydra-guard`.

## Handoff findings (for a separate debugging task, not fixed here)

- **F1 (blocking):** harness generates a two-service snapshot; Guard's first slice
  accepts one service (`unsupported_scope`). Product-owner decision needed.
- **F2 (blocking, harness):** `verify.py api` rejects `--service`, which the driver
  passes; `decoded_preview_and_coverage` cannot pass as written.
- **F3 (minor, harness cleanup):** unmount `/run/netns` during cleanup so the
  `production_mounts_unchanged` gate is truthful.

## Not run (unchanged, never PASS)

Mirroring runtime stage, saturation/loss, upgrade in place, distinct-UID socket path,
Core+Proxy / mixed three-process smoke, production readiness.
