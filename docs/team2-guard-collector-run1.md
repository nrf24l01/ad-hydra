# Team2 M2 Guard Unix collector run 1 — BLOCKED at case 1 by a missing read-only dependency

**Date:** 2026-12-05
**Status:** **BLOCKED.** Preflight PASS. Case 1 `collector-off` refused with
`Core login failed` because the staged read-only M1 helper `mirror_api.py` imports
`mirror_config`, which the reviewed staging list omits. The harness's own fail-closed
sanitizer hit the same import error, kept the evidence, and refused
verification/bindings. **0 of 5 cases ran; 0 gate rows produced.**
**Authorization:** explicit user direction *"You can also use team2 vm to parallel
test"*; Guard/eBPF only, no Proxy, exclusive Team2 host.
**Input:** `guard-mirror-collector-review-20261205/scoped-rereview-round2.md`
(**APPROVE** for the bounded five-case run); harness fix round 2.
**Report / evidence:** `/tmp/opencode/team2-collector-run1-20261205-2235-b8e1/`
(on-host stage `/root/team2-collector-stage-20261205-run1-b8e1/`).

## 1. Counts

| Case | Result | Rows |
|---|---|---|
| `preflight` | **PASS** | n/a |
| `collector-off` | **REFUSED, exit 1** — `Core login failed` | **0** |
| `collector-on-tcp` / `-udp` / `-peer-uid-mismatch` / `-negatives` | **NOT RUN** | 0 |
| `collector_acceptance --phase collector` | **NOT RUN / impossible** | — |

Expected contract for a complete run: 20 / 36 / 36 / 26 / 22 (self-check reproduced).

## 2. Exact cause

`tests/operator/guard-mirror/mirror_api.py:52`:

```python
from mirror_config import POLICY_LIMITS, case_spec, validate_limits  # noqa: E402
```

The collector driver invokes that module for `login`, `me`, `status`, `guard-status`,
`wait-applied`, `toggle` and `sanitize-evidence`. The review's staging list (§8) names
four read-only M1 files and **omits `mirror_config.py`** (stdlib-only), which is a hard
module-level import. With it absent:

```
login.log  : ModuleNotFoundError: No module named 'mirror_config'  (mirror_api.py:52)
sanitize.log: same error -> sanitizer fails closed
console    : REFUSED: Core login failed
             WARN: evidence sanitisation failed; keeping the lab and refusing verification
```

Guard, Core and the lab-user bootstrap all succeeded (`guard capture started from startup
snapshot revision=1`; `core management API ready listen=127.0.0.1:34356`; bootstrap printed
a user id), so this is purely the helper import closure.

**Required runtime closure (read from imports):** `mirror_lab.sh` (sourced),
`mirror_api.py`, **`mirror_config.py`**; `mirror_archive.py`/`verify_mirror.py` are not
used by the collector runtime. The correct read-only set is **five** files, not four.

## 3. Integrity and E1

- 17/17 collector harness files match `fix-round2/manifest-post.txt` on both ends;
  6/6 reused helpers match the frozen manifest; stage tar `666480d6…` identical; Guard
  `6f835ffa…` (6 075 760 B), Core `89f41a8c…` (23 741 976 B), object `013e95e4…`, config
  `705c8eda…`, probe v4 `6c1d94da…`, identity-pair manifest `3e1a6c0f…` all match; no VM
  toolchain. Pure suites green locally (87 Python + 78 shell; acceptance self-check
  `ok:true`).
- **E1 done before any case:** one frozen 23-entry SHA manifest
  (`20df0c1b8b9a4098e8998a88b677c9db48c5af254321bb24824985865356433a`), re-hashed on the
  host (23/23 OK), plus an operator run-identity sidecar with pins and the five planned
  roots. **Correction recorded:** the harness doubles the evidence prefix
  (`…-evidence-hydra-mirror-collector-<utc>-<token>-<suffix>`); my sidecar's
  `evidence_root` field was mis-mapped. No wrong path was used (no acceptance ran); the
  corrected mapping is in `acceptance/evidence-root-mapping-CORRECTION.md`. Acceptance
  still does not cryptographically enforce a common run — this sidecar is the operator
  record, not an enforcement claim.

## 4. Host, cleanup, secrets

Host snapshots (host init mount namespace) before/after: **14/14 groups identical**,
including `/etc/passwd` and `/etc/group` (no global account created). Zero owned live
state: no Hydra/collector/fixture process, 0 netns, no `/run` lab, 0 BPF pins. Baseline
verified 8 containers / 20 listeners.

Retained per the reviewed fail path: failure lab
`/root/hydra-mirror-collector-20261205T1935-b8e1a4f7-off` (`root:root 0700`, socket 0600)
and its evidence root. **No `token*` file** exists in either; nothing was exported as
acceptance. Count-only secret scan: 116 files, 0 real hits (three stage matches are the
harness's own fake-token fixtures).

## 5. Not claimed

No collector gate ran (mirror-off default, destination/policy ACK, handshake/frames,
peer-uid owner and peercred mismatch, negatives, byte integrity, completeness, audit,
host gates). M3 counters, saturation, dedupe, HMAC/TLS, distinct-UID production, Proxy/
mixed, `STRICT_RESPONSE`, full mirror, release and production readiness remain **NOT
RUN**. Prior history unchanged: M1 all-three green (run 3), Team1 lifecycle five-case
green, UID run 1/2 BLOCKED with their own causes.

## 6. Next exact step

**Option A (no harness change; preferred):** fresh stage adding
`tests/operator/guard-mirror/mirror_config.py`
(`2f28b458af5367cc8b5f73002e8b8c6f640f98d63551101aacc0161cfded18f2`) to the read-only
M1 set, re-freeze the E1 manifest to 24 entries, re-issue the sidecar with the corrected
evidence-root naming, then run the five cases serially and accept.

**Option B (harness change):** decouple the collector's `mirror_api` use from
`mirror_config` (lazy import or move the three symbols), with a test pinning the runtime
import closure of the staged helper set.

Also worth fixing: `--phase all` does **not** stop at the first failure (it continues to
the next case), which is why this run used explicit serial cases.
