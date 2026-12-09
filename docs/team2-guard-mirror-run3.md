# Team2 Guard mirror M1 run 3 — all three cases green, acceptance `ok:true`

**Date:** 2026-12-05
**Status:** **DONE for the bounded M1 managed-archive slice.** `preflight` PASS,
`mirror-off` **19/19**, `mirror-archive-tcp` **31/31**, `mirror-archive-udp`
**31/31**, and `mirror_acceptance.py --phase archive --require-bindings` over the
three original `status.tsv` reports with their run bindings = **`ok:true`, exit 0**.
Not whole-mirror acceptance and not a release approval; M2 collector and M3
counters remain **NOT RUN**.
**Authorization:** explicit user direction *"You can also use team2 vm to parallel
test"*; Guard/eBPF only, no Proxy.
**Input:** `scoped-rereview-round5.md` (**APPROVE** for this bounded rerun);
harness fix round 5.
**Report / evidence:** `/tmp/opencode/team2-mirror-run3-20261205-2030-5b21/`
(on-host stage `/root/team2-mirror-stage-20261205-run3-5b21/`, evidence
`/root/hydra-mirror-evidence-r3-{preflight,off,tcp,udp}/`).

## 1. Integrity and preflight

- 15/15 harness files match `fix-round5/manifest-post-fix.txt` on both ends; 21/21
  product source refs unchanged; stage tar `b510f6e3…` identical local/remote; Guard
  `6f835ffa…` (6 075 760 B), Core `89f41a8c…` (23 741 976 B), object `013e95e4…`
  (182 368 B) identical both ends; no VM toolchain.
- Pure suites green before staging (archive/config/api/verify/shell, self-check,
  `--dry-run`); contract counts 19/31/31. `test_producers.py` flaked once (host
  baseline comparison) then passed 184/0 — documented host-quietness dependence,
  not a code defect.
- Fresh Team2 preflight: owns `10.58.57.3`, not `10.58.57.1`; Ubuntu 24.04.2,
  kernel `6.8.0-149`, glibc 2.39; `MemAvailable` 2 848 MiB; `10.213.77.0/30` free;
  freshly verified 8 containers / 20 listeners; 0 Hydra units/processes; 0 netns;
  28/1/1/0 BPF. Scope attestation `root 0600`. Driver `preflight` rc 0, 10/10,
  inside `MemoryMax=2G / MemorySwapMax=0 / CPUQuota=200%`.

## 2. Results

| Case | Rows | Result | Records | Sanitizer |
|---|---|---|---|---|
| `mirror-off` | 19 | **19 PASS** | none | `ok:true` |
| `mirror-archive-tcp` | 31 | **31 PASS** | 10 parsed | `ok:true` |
| `mirror-archive-udp` | 31 | **31 PASS** | 12 parsed | `ok:true` |

The run-2 defect is fixed: `mirror_apply_acked` PASS in both archive cases
(`applied_revision=4 ACKed; mirror_enabled=true`) after the bounded readiness poll
caught up on sample 8, instead of reading the ~2 s-lagging Core projection once.

Real archive evidence parsed from the actual bytes: TCP `mirror-…-1.hym` 1 778 B,
UDP `mirror-…-1.hym` 2 122 B, both magic `HYMARCH1`; root/dir 0700, files 0600, no
symlink. Metadata-only truth on every record (`payload_included=false`,
`captured_len=0`, `original_len` truthful, source truncation preserved). Capture-scope
completeness: 127/128 → `complete`; 129/200 → `partial` + source `truncated`
(no whole-message claim). UDP zero-length datagram mirrored (2 empty records).
Length matrices both directions (TCP 127/128/129/200; UDP 0/4/127/128/129/200);
binary TCP payload `44cae5223d43…` byte-exact. Off baseline is post-traffic empty;
policy created disabled → enabled → disabled with applied 4→5, record counts stable
over a 2.5 s window, Guard pid/start/exe/netns unchanged; off/on bytes identical;
no out-of-scope records; four audit actions on the **JWT subject** UUID.

## 3. Acceptance and host

- Acceptance over the three original reports with bindings: **`ok:true`, exit 0**;
  no failed/unproven/misphased/stray/duplicate rows, no missing gates; bindings
  `matched=true`, `actual.guard == pins.guard`, `actual.core == pins.core`.
- Independent host snapshots (host init mount namespace) before/after **each** phase:
  per-case diff 0; final vs baseline all 13 groups **SAME**. Residual: 0 labs,
  0 netns, 0 Hydra processes, 8 containers, 20 listeners, 0 BPF pins.
- Secrets: `sanitize-evidence` `ok:true` per case and before export; no `token*`
  file; count-only scan evidence roots **0 hits**, export 486 files **0 hits**.
  Run-1 (contained) and run-2 evidence preserved untouched.

## 4. Not run / not claimed

M2 collector (stub exits 2), M3 saturation/counter visibility (Core HTTP exposes no
mirror counters), real-path dedupe, HMAC/TLS, distinct-UID, resources, upgrade and
production readiness remain **NOT RUN**. Not claimed: whole-mirror acceptance,
release approval, mixed three-process, `STRICT_RESPONSE`/`SHADOW`/`FAST`.
Team1's lifecycle five-case green is prior evidence from its own run-5 report; Team1
was not contacted, staged or run here.

## 5. Next exact task

M1 managed-archive slice is closed for this harness generation. The next independent
Guard gates are M2 (approved Unix collector) and M3 (counter visibility), each
requiring its own reviewed harness slice; neither is started here.
