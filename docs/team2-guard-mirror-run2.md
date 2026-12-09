# Team2 Guard mirror M1 run 2 — `mirror-off` PASS 19/19, `mirror-archive-tcp` BLOCKED by a lagging Core projection

**Date:** 2026-12-05
**Status:** **BLOCKED.** Fresh round-4 harness and fresh labs. `preflight` PASS,
`mirror-off` **PASS 19/19**, `mirror-archive-tcp` **30 PASS / 1 FAIL** at
`mirror_apply_acked`; `mirror-archive-udp` **NOT RUN**; acceptance **`ok:false`,
exit 1**. No M1 three-case acceptance.
**Authorization:** explicit user direction *"You can also use team2 vm to parallel
test"*; Guard/eBPF only, no Proxy.
**Input:** `scoped-rereview-round4.md` (**APPROVE** for this bounded rerun);
harness fix round 4.
**Report / evidence:** `/tmp/opencode/team2-mirror-run2-20261205-2005-9d3f/`
(on-host stage `/root/team2-mirror-stage-20261205-run2-9d3f/`, evidence
`/root/hydra-mirror-evidence-r2-{preflight,off,tcp}/`).

## 1. Integrity and preflight

- 15/15 harness files match `fix-round4/manifest-post-fix.txt` on both ends;
  21/21 product source refs unchanged; stage tar `86e6aeef…` identical local/remote;
  Guard `6f835ffa…` (6 075 760 B) and Core `89f41a8c…` (23 741 976 B) identical
  both ends; object `013e95e4…` (182 368 B); no VM toolchain.
- Pure suites green locally before staging (archive/config/api/verify/producers,
  shell, self-check, `--dry-run`); contract counts **19/31/31**.
- Fresh Team2 preflight: owns `10.58.57.3`, not `10.58.57.1`; Ubuntu 24.04.2,
  kernel `6.8.0-149`, glibc 2.39; `MemAvailable` 2 837 MiB; `10.213.77.0/30` free;
  fresh baseline **8 Docker containers / 20 listeners**, 0 Hydra units/processes,
  0 netns, 28 BPF progs / 1 map / 1 link / 0 pins. Scope attestation `root 0600`.
- Driver `preflight`: **PASS**, rc 0, 10/10, inside `MemoryMax=2G /
  MemorySwapMax=0 / CPUQuota=200%`.

## 2. Results

| Case | Rows | Result |
|---|---|---|
| `mirror-off` | 19 | **19 PASS** |
| `mirror-archive-tcp` | 31 | **30 PASS / 1 FAIL** (`mirror_apply_acked`) |
| `mirror-archive-udp` | — | **NOT RUN** (stopped at first FAIL) |

Real product evidence from the TCP case: managed archive with a real `HYMARCH1` v1
file (1 778 B, dir 0700 / file 0600), **10 records** parsed from the actual bytes,
metadata-only (`payload_included=false`, `captured_len=0`), completeness truthful
per capture scope (127/128 `complete`, 129/200 `partial` + source `truncated`),
TCP length matrix 127/128/129/200 both directions, binary payload byte-exact,
off/on byte-identical service, disable advanced applied 4→5 and stopped new copies,
four audit actions attributed to the **JWT subject** `663c1710-9805-47cf-ac64-a1320cc1b07a`,
and no out-of-scope records.

## 3. The failure

`mirror_apply_acked` FAIL — "Guard does not report mirroring enabled".

Evidence that the mirror really was applied and emitting: Core
`status-enabled.json` `desired_revision=4, applied_revision=4,
has_enabled_policy=true`; `history.json` revisions 1,3,4,5 all `applied=true`;
`status-disabled-2.json` applied 5; 10 archive records written while enabled.

Mechanism: `/api/v1/system/guard.mirror_enabled` is a **lagging projection**. The
Core reconcile loop does `tick_once` → `view.record(...)` → `apply_mirror(...)`
(`apps/hydra-core/src/infrastructure/guard_client/reconcile.rs`), and
`GuardView::record` replaces the view from the tick's pre-apply status
(`apps/hydra-core/src/api/guard.rs`), so `mirror_enabled` flips only on the next
2 s tick. The driver read the view **181 ms** after the ACK
(`status-enabled.json` 16:49:34.514 → `guard-status-on.json` 16:49:34.695).

Evaluator path (unchanged, no inline fix):
`tests/operator/guard-mirror/verify_mirror.py:566-581` `gate_apply_acked`
requires `view["mirror_enabled"] is True` from a single non-polling
`/system/guard` read in `driver.sh`.

Classification: harness defect (single-shot read of a lagging projection used as a
synchronous ACK assertion), **not** a product defect and **not** a security issue.

## 4. Acceptance, host, secrets

- Acceptance over the two available reports: **`ok:false`, exit 1**
  (`failed_row=true`, no duplicates/misphased/stray rows,
  `missing_cases=["mirror-archive-udp"]`). Bindings present and valid for both.
- Independent host snapshots (host init mount namespace) before/after every phase:
  all 13 groups identical to baseline except `fwupd.service` idle-exiting between
  cases (host daemon churn, not one of the 10 driver host gates); per-case
  before/after diffs are **0**. Residual: 0 labs, 0 netns, 0 Hydra processes,
  8 containers, 20 listeners.
- Secrets: `sanitize-evidence` `ok:true` for every case and again before export;
  no `token*` file; count-only scan → evidence roots **0 hits**, export 344 files
  **0 hits**; stage hits are reviewed harness fixtures/regexes only.

## 5. Not run / not claimed

`mirror-archive-udp` (31 gates), three-case acceptance, M2 collector, M3
saturation/counter visibility, dedupe through the real path, HMAC/TLS,
distinct-UID, resources, upgrade and production readiness remain **NOT RUN**.
No whole-mirror or release approval. Team1's five-case lifecycle green is prior
evidence from its own run 5 report; it was not re-run or touched here.

## 6. Next exact step

Reviewed **harness fix round 5** for `gate_apply_acked` (and the matching driver
read): take the ACK from Core `/api/v1/mirroring/status`, or poll
`/system/guard` with a bounded wait, or read Guard `GetMirrorStatus`; add a test
that pins the ACK source. Then a fresh three-case rerun. Do not patch the staged
harness in place.
