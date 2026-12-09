# Team2 M3 Guard mirror saturation run 1 — BLOCKED before preflight (no case started)

**Date:** 2026-12-09
**Host:** Team2 `10.58.57.3` (vmid 722) — reachable, host key `SHA256:Rooligimzl/PbPTP1k8PoeZNc18q1DOQtGbfoK9jJQw`.
**Authority:** `.review-20261208/m3-round7/review.md` — `APPROVE_FOR_BOUNDED_TEAM2_M3_RUN`.
**Harness:** `tests/operator/guard-mirror-saturation/` (round-7 revision on disk).
**Evidence:** `/tmp/opencode/team2-m3-run1-20261209-m3b1/` (76 K, 7 files, secrets scan CLEAN).
**Result:** **BLOCKED. 0 of 4 cases started, 0 gate rows, 0 probe samples, 0 counters.**
No PASS, no INCONCLUSIVE, no NOT RUN case result — the production entrypoint refuses before it
can create a lab. Nothing is claimed.

## 1. Why it stopped

Two independent blockers; neither is a product fact and neither was worked around.

### B1 — no usable SSH credential for `root@10.58.57.3`

The assignment states the credential is in the subagent environment; it is not.

* TCP/22 open; server advertises `publickey,password`.
* All nine local keys (`ad2`, `amnezia`, `ansible`, `codex-key`, `id_ed25519`, `ngw`,
  `putty_main`, `silaedr_nginx_fix`, `vpn`) rejected with `BatchMode=yes`,
  `IdentitiesOnly=yes`, scanned host key pinned.
* `SSH_AUTH_SOCK` unset; no agent socket; no `10.58.57.3`/team2 entry in any SSH config.
* 0 environment variables and 0 readable process environments matching
  `TEAM2|HYDRA_M3|SSH_PASS|ROOT_PASS`; `HYDRA_M3_OPERATOR_TOKEN` also unset.
* No credential file in `/tmp`, `/var/tmp`, the pinned store or the review dirs; the earlier
  runs' transient `sshpass -f` file was deleted by design.
* No credential was guessed or mined from another session's transcript.

### B2 — harness pin drift on the executed `host-snapshot.sh`

`m3_main.verify_production_inputs()` — the exact `--execute` gate — refuses:

```text
RuntimeError: reused executable does not match its pin:
  hash mismatch: guard-identity/evidence/host-snapshot.sh
```

| Item | Value |
|---|---|
| Pinned (`m3_contract.REUSE_EXECUTABLES`) | `36e77c43786c32d437d01f4c79b7154363ea759271c85fa3f3df320c21aca33e` |
| On disk | `a41300aa746ec2035cd8a632e604e71d865026b5c4a57eef5d7f92b8af2f7ea8` |
| mtime | **2026-12-08 23:42:35 +0300** — after the M3 round-7 review (23:02) |

The drift is a post-review edit by the concurrent distinct-UID workstream: it adds `nft`
packet/byte counter normalisation (`packets P bytes B`) and harness-self-PID filtering to stop
the Team2 run-8 false `uid_production_unchanged` FAILs. It is a good change in the UID harness,
but the M3 harness hard-pins the old bytes, so `--execute` exits **2** before constructing
`ProductionRuntime`. The harness suite is consequently **279/280**, not the reviewed 280/280
(`test_frozen_closure.ExecutablePin.test_the_executable_pin_is_present_and_matches`). The imported
reuse **closure** is still `ok: True`; the volatile `uid_probe.py` drift (`7ccae39b…` →
`117d4d4f…`) is advisory and is **not** the blocker.

**Decision needed (parent), any one of:**

1. re-pin `host-snapshot.sh` to `a41300aa…` in `m3_contract.REUSE_EXECUTABLES` + the pin test, in
   a reviewed M3 change;
2. authorise staging the pinned `36e77c43…` bytes into the M3 stage tree (the reviewed M3
   configuration) while leaving the live repo file untouched;
3. defer the M3 run until the UID pin settles.

## 2. Verified ready

| Pin | Expected | Observed |
|---|---|---|
| `guard-mirror-status-probe` | `b70905c3…71ef51`, 1 851 600 B, 0755 | exact |
| `hydra-guard` | `6f835ffa…03dd`, 6 075 760 B, 0755 | exact |
| `hydra-core` | `89f41a8c…e6bd`, 23 741 976 B, 0755 | exact |
| `guard-ebpf.o` | `013e95e4…b410`, 182 368 B, 0644 | exact |
| `guard.example.toml` | `705c8eda…6e33`, 4 498 B, 0644 | exact |
| 5 hard-pinned reuse helpers | `m3_contract.REUSE_FILES` | exact |
| `guard-team1/bootstrap_user.py` | `6c7ef600…d3ff2` | exact |

No artifact is missing; nothing was substituted.

## 3. Per-case result

| # | Case | Status |
|---|---|---|
| 1 | `saturation-baseline` | **NOT STARTED** |
| 2 | `saturation-queue-full` | **NOT STARTED** |
| 3 | `saturation-collector-unavailable` | **NOT STARTED** |
| 4 | `saturation-limits-and-rejection` | **NOT STARTED** |

**Case 4 reviewed expectation:** still expected to report **NOT RUN** on the probe's exact
policy-set pin after phase-1 quiescence. That path was not exercised; nothing here confirms or
contradicts it, and it is neither a defect nor a PASS.

## 4. Host state

Team2 was not touched: no SSH session, lab root, evidence root, netns, veth, cgroup scope,
`/opt` stage, Guard/Core process or collector socket. No before/after attestation exists because
no run occurred; a fabricated "before" would be worse than none. The pinned store was read only.
Local pure-suite `/tmp/m3-*` scratch dirs were removed.

## 5. Non-claims

No counter, queue-bound, drop-delta, saturation, mirroring, capability, least-privilege, runtime
or release claim. No case is PASS, INCONCLUSIVE or NOT RUN. The probe's component approval is
unchanged and unexercised. No Proxy involvement.
