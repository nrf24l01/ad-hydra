# Team2 Guard mirror M1 run 1 — BLOCKED at Core login (harness token-file defect)

**Date:** 2026-12-05
**Status:** **BLOCKED.** Preflight PASS; `mirror-off` failed at Core login before any
gate-producing traffic. `mirror-archive-tcp`, `mirror-archive-udp` and acceptance of
the three-case contract are **NOT RUN**. No M1 gate is claimed PASS.
**Authorization:** explicit user direction *"You can also use team2 vm to parallel
test"*. Guard/eBPF only; no Proxy artifact, build, test or deployment.
**Input:** `/tmp/opencode/guard-mirror-review-20261205/scoped-rereview-round2.md`
(**APPROVE** for this bounded three-case run), harness fix round 2
(`/tmp/opencode/guard-mirror-harness-20261205/fix-round2/`).
**Report / evidence:** `/tmp/opencode/team2-mirror-run1-20261205-1555-7c4a/`
(on-host stage `/root/team2-mirror-stage-20261205-1555-7c4a/`, evidence
`/root/hydra-mirror-evidence-7c4a-{preflight,off}/`).

## 1. What ran

- **Integrity (both ends):** 15/15 harness files match `manifest-post-fix.txt`;
  21/21 product source refs unchanged (0 drift); stage tar
  `a2f0ac4e…` identical local and remote; Guard `6f835ffa…` (6 075 760 B) and Core
  `89f41a8c…` (23 741 976 B) identical on both ends; VM has no Rust toolchain.
- **Team2 preflight (fresh, independent):** owns `10.58.57.3`, **not**
  `10.58.57.1`; Ubuntu 24.04.2, kernel `6.8.0-149`, glibc **2.39**; 2 vCPU,
  3 915 MiB, 0 swap; `MemAvailable` 2 764 MiB; 18 G free; all required tools
  present; cgroup2; `10.213.77.0/30` free; 8 Docker containers, 20 listeners;
  0 Hydra units/processes; 0 netns; 0 BPF pins.
- **Scope:** private `/root/guard-mirror-scope.txt` (`root 600`,
  `scope=guard-mirror team=team2 address=10.58.57.3 vmid=722 authorized=yes`).
- **Driver `preflight` phase:** **PASS**, rc 0, 10/10 preflight checks
  (`memory.max=2147483648`, `cpu.max=200000 100000`, `MemorySwapMax=0`).
- **Driver `mirror-off`:** **FAILED** at Core login. Report: 19 rows =
  **14 PASS / 1 FAIL / 4 NOT RUN**.

## 2. Root cause (harness, not product)

`tests/operator/guard-mirror/mirror_api.py`:

- line **569** `login --token-out` writes `{"access_token": "<jwt>"}`;
- lines **439–450** `read_token_file` returns the raw file text;
- line **573** every consumer sends `Authorization: Bearer <raw text>`.

So the request header becomes `Bearer {"access_token": …}` and urllib raises
`ValueError: Invalid header value`. Login itself succeeded (lab user created; Core
API ready on `127.0.0.1:27770`); Guard started and captured from the startup
snapshot. The failure is entirely the harness client's token handling.

Pure tests missed it: `test_mirror_api.py` only writes a **raw** token and asserts
`read_token_file == TOKEN`; there is no real `login --token-out` → `read_token_file`
round-trip test.

**Secondary finding:** the header `ValueError` echoed the short-lived JWT into
`logs/me.log`, violating the harness's own "token never in a log" contract. The
collected evidence was sanitized (`<REDACTED-JWT>`); the raw on-host log still
contains it and should be treated as secret-bearing until the harness redacts it.

Not a product defect: no mirror record, archive, or Core mirror API call was made.

## 3. Acceptance

`mirror_acceptance.py --phase archive <off>/status.tsv` → **`ok:false`, exit 1**
(NOT RUN gates, `mirror_lab_removed` FAIL because the lab was kept on failure, and
missing `mirror-archive-tcp` / `mirror-archive-udp` cases). No bindings were written
because the case failed before `write_run_bindings`.

## 4. Host and cleanup

Independent host snapshots from the host init mount namespace
(`self_ns_mnt == pid1_ns_mnt`) before/after each phase: listeners, containers,
routes, BPF progs/maps/links/pins, qdisc, counter-normalized iptables/nft, netns,
`/proc/1/mounts`, processes, services. All snapshots are **identical to the
baseline** (all 10 `host_*_unchanged` gates PASS). The owned lab was removed with
reviewed semantics (strict `/root` child, normalised, marker present, no live refs,
`rm -rf --one-file-system`). Result: 0 labs, 0 netns, 0 Hydra processes; stage and
evidence roots retained.

## 5. Not run / not claimed

M1 archive gates (off-on-disable, `HYMARCH1`/`HYMR` parse, metadata-only,
completeness, binary/zero-length, actor/audit, revisions, out-of-scope), M2
collector, M3 saturation/counters, dedupe, HMAC/TLS, distinct-UID, resources,
upgrade and production readiness remain **NOT RUN**. No whole-mirror or release
approval.

## 6. Next exact step

A reviewed **harness fix round 3**: make the token writer/reader agree (write the
raw token, or parse the JSON object), redact the JWT from error text before logging,
and add a producer-shaped `login`→`me`→`status` test that asserts
`Authorization: Bearer <raw token>` plus a log-redaction test. Re-review, re-issue
the manifest, then re-run the same three cases on Team2. Do not patch the staged
harness in place.
