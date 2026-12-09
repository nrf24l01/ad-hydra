# Multi-backend runtime results — team1

**Status:** read-only preflight **COMPLETE**; runtime lab **READY, NOT RUN** pending the
final M1 artifacts. No suite has been executed, so no runtime PASS exists anywhere in
this document. No production service, listener, firewall rule, route, qdisc, container or
installed binary was modified.

**Date:** 2026-12-01
**Host:** team1 `10.58.57.1` (`team-1`), authorized by the user.
**Owner of this file:** the remote/runtime pass. Product code is not edited here.

---

## 1. What is established

| Item | State |
|---|---|
| Remote access | **Working** via a pinned loopback bridge (§2). |
| Read-only Phase A inventory | **Collected** (see [`multi-backend-team1-preflight.md`](multi-backend-team1-preflight.md) §3). |
| Bounded-lab runner | **Executed** on team1; evidence in [`multi-backend-team1-m1-attempt1.md`](multi-backend-team1-m1-attempt1.md). |
| Secret-free staging | **Executed** on team1; hashes verified (§3.1). |
| M1 mixed-backend fixture | **Executed** — Gate 1 FAILED at artifact startup, not at an assertion. |
| M1 runtime acceptance | **NOT PASSED** — the handed-off binaries cannot execute (§8). |
| 128-flow performance gate | **NOT RUN** — correctly gated behind Gates 1–2. |
| Production interception | **Found inactive** (pre-existing; §6). |

The M1 gate attempt is recorded in
[`multi-backend-team1-m1-attempt1.md`](multi-backend-team1-m1-attempt1.md): both artifact
binaries SIGSEGV before `main()`, so no product acceptance was executed. Gate results are
infrastructure-startup failures, not product verdicts.

---

## 2. Access path

Loopback bridge, verified earlier in this session:

```text
ssh-mcp --password--> 127.0.0.1:<ephemeral>  [in-memory RSA host key]
                             |
                             +--> 10.58.57.1:22 root
                                  hostVerifier pinned to
                                  SHA256:zI6YZyNR1tLhcXYAlqy3eo4DztMfbYjG35EBCqxgL8c
```

- Inbound auth is accepted only after the outbound hop verifies the pin and authenticates.
- Pin proven **before** any credential use: a synthetic ed25519 blob was rejected; the real
  team1 key was accepted with a matching digest.
- Password exists only in memory; never in argv, environment, a file, a log or source.
- Bounds for lab work: one inbound connection, 3 auth attempts, 200 execs, 15 min idle,
  **60 min total**, loopback bind only, port file removed on exit.

The bridge is local tooling, not a Hydra process, and is not part of the product.

---

## 3. Staging (secret-free, locally tested)

`scripts/multi-backend-team1-stage.sh` prepares a bounded transfer; it never transmits.
It writes a small plan directory and the operator sends it.

**Mode `sftp` (default, verified on team1).** The binaries are written as separate local
files and uploaded over the SSH SFTP subsystem, so **no file content ever enters a shell
command line**. The plan contains:

| File | Purpose |
|---|---|
| `00-prepare.sh` | creates `/root/hydra-mb-stage-<ts>` (0700), refuses if it exists |
| `hydra-core`, `hydra-proxy` | the payload, uploaded via `ssh_upload_file` |
| `plan.tsv` | `local → remote` mapping with expected sha256 and byte counts |
| `99-verify.sh` | re-hashes both files, writes `PROVENANCE`, removes the dir on mismatch |

Every script in this mode stays under 4 KiB.

**Mode `chunks` (fallback).** Numbered append scripts, each ≤128 KiB including its
header, plus `50-finalize.sh` and the same verify step. No single call is large enough to
threaten an exec channel's argument limit.

Both modes enforce: `source_head` required; per-binary SHA256 match; non-symlink regular
files; combined cap **128 MiB** (measured headroom for a real release pair, not the old
arbitrary 32 MiB); remote dir only under `/root/hydra-mb-stage-*`; fresh local out-dir.

### 3.1 Verified transport (team1, 2026-12-01)

A synthetic 300 000 B + 200 000 B pair was transferred over SFTP through the pinned
bridge to `/root/hydra-mb-stage-sftptest-20261201`:

```text
upload hydra-core ....... Successfully uploaded
upload hydra-proxy ...... Successfully uploaded
remote sha256 core ...... f79e89f3…56a01  == local
remote sha256 proxy ..... cf56146f…385c482 == local
dir mode ................ drwx------ (0700)
cleanup ................. removed; no /root/hydra-mb-stage-* remains
```

The chunk fallback was verified locally end-to-end: prepare → append → finalize → verify
reconstructed a 300 KiB random binary **byte-identical** and wrote `PROVENANCE`.

### 3.2 Required artifact source schema

```json
{
  "source_head": "<40-hex git commit>",
  "binaries": {
    "hydra-core":  "<64-hex sha256 of the file>",
    "hydra-proxy": "<64-hex sha256 of the file>"
  }
}
```

The current `/tmp/opencode/hydra-m1-artifacts/source-fingerprint.json` has
`head ff6a2ae…` but **no `binaries` block**, which is why no transfer has run.

---

## 4. Bounded lab runner

`scripts/multi-backend-team1-lab.sh` runs on team1 only.

**Isolation and bounds**

| Aspect | Value |
|---|---|
| Location | fresh `/root/hydra-mb-run-<ts>`, `mkdir -m 700`, ownership marker, never adopted |
| CPU / memory | `systemd-run --scope -p MemoryMax=2G -p CPUQuota=200% -p MemorySwapMax=0` |
| Scope | the **lab** is capped, not the VM. The host has ~4 GiB; the cap proves the test workload stayed under 2 GiB / 2 vCPU |
| Ordering | suites run **sequentially**, never alongside the performance run |
| Timeouts | 600 s per suite, 3600 s total; `ulimit -c 0` |
| Process control | per-suite process group; `TERM` to that group only; orphan detector required (`pgrep`) |
| Binaries | **copied** from staging, hash-verified, mode 0500; production is never replaced |
| Pre-M1 proxy | copied read-only from `/usr/local/bin/hydra-proxy` to `hydra-proxy-pre-m1`; never stopped |
| Logs | `$RUN_DIR/logs` 0700, never printed; only `suite/exit/seconds/gate` leaves |

**Refusals verified locally:** missing confirm token, unknown `--phase`, run/stage/harness
paths outside their approved roots, unknown suite (path traversal), missing
`pgrep`/`systemd-run`/cgroup2.

**Phase semantics.** `--phase` is validated against `baseline|performance` and selects
what actually runs:

- `baseline` runs the functional suites and prints that the 128-flow load gate was
  **NOT run**.
- `performance` runs only `tests/performance/visible_traffic.py` (the 128-flow load gate,
  60 s, concurrency sweep), staged at `tests/performance/` with its
  `tests/fixtures/visible_traffic_harness.py` dependency, and prints that the functional
  suites were not run. It refuses if either file is missing.

**Not yet verified:** the cgroup cap under real load — it is exercised on the first real run.

---

## 5. M1 runtime acceptance (fixture ready, NOT RUN)

`tests/e2e/m1_mixed.py` drives a real Core+Proxy pair on ephemeral loopback ports with all
state in a temp dir. It creates the Core user via CLI before `serve` (Core has no bootstrap
user), and boots every Proxy **empty** so a revision can only arrive from Core.

| Case | Claim |
|---|---|
| `test_a_proxy_only_snapshot_applies` | proxy-only snapshot applies; `/services` reports `apply_status == "applied"` |
| `test_b_mixed_snapshot_applies_proxy_subset_and_leaves_guard_pending` | Proxy boots empty; Core applies revision 2; `/services` reports `apply_status == "pending"`, `web` applied at 2 with non-null `applied_enabled`, `game` at 0 with `applied_enabled == null`; persisted last-good contains no `"guard"`; `/system/guard` 404 as a secondary check |
| `test_c_pre_m1_proxy_accepts_core_scoped_request` | pre-M1 Proxy boots empty, Core drives it, `applied_services_revision` reaches 2; **FAILS** (not skips) when no pre-M1 copy is staged |

Guard scope in the fixture is inert: interface `hydra-synth0`, address `192.0.2.10`
(RFC 5737 TEST-NET-1), port `21080`. No production NIC, address or console port appears.

**Skip handling.** A suite whose output reports `skipped=N` is recorded as `skipped` in
`summary.tsv` and forces a non-zero exit — "NOT RUN is never PASS" holds at the summary
level, not only inside unittest.

---

## 6. Pre-existing finding: production interception is inactive

`iptables -t nat -S PREROUTING` on team1 returns only `-P PREROUTING ACCEPT` and
`-A PREROUTING -m addrtype --dst-type LOCAL -j DOCKER`. **Zero `hydra-` rules.**

The host rebooted 2026-11-26 09:32 and, as
[`team1-capture-verification.md`](team1-capture-verification.md) §7 predicted, the
runtime-only REDIRECT rules did not survive. Game traffic currently reaches containers
directly through `docker-proxy`; Hydra's listeners are bound but receive nothing, so no
capture is produced.

This is **recorded, not repaired**. Restoring interception is the staged `hydra-intercept`
procedure and an explicit operator action, outside this pass.

---

## 7. Resource peaks

**No runtime peak is claimed**, because no suite has run. The preflight snapshot is in
[`multi-backend-team1-preflight.md`](multi-backend-team1-preflight.md) §3:

- 2 vCPU, 3915 MiB total / 2772 MiB available, no swap, load 0.63
- 12 G free on `/`, Core DB 3.3 G
- Hydra core ~25 MiB, proxy ~65 MiB RSS at rest

Per-suite and whole-lab peaks will be filled from the cgroup's `memory.peak` and
`cpu.stat` after the first real run.

---

## 8. How the run will be executed (once artifacts exist)

```bash
# 1. Local: build the transfer plan from the build owner's manifest
scripts/multi-backend-team1-stage.sh \
  --bin-dir <artifact-dir> --manifest <manifest.json> \
  --out-dir /tmp/mb-plan-<ts> --remote-dir /root/hydra-mb-stage-<ts>

# 2. Over the bridge: run 00-prepare.sh, upload the two binaries with
#    ssh_upload_file (paths from plan.tsv), then run 99-verify.sh.
#    No file content passes through a shell command line.

# 3. Stage harness sources into the same private dir, then run baseline:
HYDRA_MB_TEAM1_CONFIRM=yes scripts/multi-backend-team1-lab.sh \
  --stage-dir /root/hydra-mb-stage-<ts> \
  --run-dir   /root/hydra-mb-run-<ts> \
  --harness-src /root/hydra-mb-stage-<ts> \
  --pre-m1-proxy /usr/local/bin/hydra-proxy \
  --suites relay,capture_relay,udp_accounting,utf8_dense_telemetry,m1_mixed \
  --phase baseline
```

Then, separately and **not** alongside the baseline, the load gate:

```bash
HYDRA_MB_TEAM1_CONFIRM=yes scripts/multi-backend-team1-lab.sh \
  --stage-dir /root/hydra-mb-stage-<ts> \
  --run-dir   /root/hydra-mb-run-<ts>-perf \
  --harness-src /root/hydra-mb-stage-<ts> \
  --phase performance
```

`--phase performance` stages `visible_traffic.py` and its
`visible_traffic_harness.py` dependency and runs the 128-flow load gate under the same
cgroup cap. A green baseline run does **not** cover that gate, and vice versa.

---

## 9. Limitations

- Runtime evidence exists, but it is **negative**: the artifact binaries cannot start.
  See [`multi-backend-team1-m1-attempt1.md`](multi-backend-team1-m1-attempt1.md).
- M1 runtime acceptance is **NOT PASSED**. It is unexecuted, not failed on product
  behaviour: no suite reached an assertion about M1 semantics.
- The cgroup bound is a lab-scope bound, not a whole-machine 2 GiB claim.
- The M1 fixture is static-reviewed and compiles, but its API assumptions
  (`/services`, `/system/proxy`, `/system/guard` 404) are confirmed only by the first run.
- Production interception is inactive; capture-dependent suites run against their own
  synthetic loopback services, not the game services.
- Staging defaults to SFTP; the chunk fallback is verified locally but not yet exercised
  over the bridge against team1.
- The combined binary cap is 128 MiB. A larger pair needs a raised `--max-bytes` plus
  re-verification, not an assumption.
- No commit, push, subagent, deployment or package install was performed.
