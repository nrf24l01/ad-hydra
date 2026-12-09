# Team2 M2 Guard Unix-collector run 3 — all five cases PASS, acceptance `ok:true`

**Date:** 2026-12-05
**Status:** **DONE.** After the round-3 held-FD / freshness harness fix, a **fresh** stage of
the **26-file** runtime closure executed all five collector cases **serially** on an
exclusive Team2 host. Every gate passed — **20 / 36 / 36 / 26 / 22 = 140 PASS, 0 FAIL, 0 NOT
RUN** — and `collector_acceptance.py --phase collector --require-bindings` over exactly the
five original evidence paths returned **rc 0, `ok:true`, verdict `pass`**, all eleven
acceptance gates true, `bindings.matched:true`.

The run-2 blocker (the driver unlinking the stats path the fixture writes through a held FD)
is **confirmed fixed on the real VM**: each requested snapshot was accepted by the new
freshness helper (`schema guard-mirror-collector-stats-fresh-v1`, `reason "fresh"`, strict
generation advance `prior_generation 2 → 3`), the stats artifacts are the v2 producer shape
(`guard-mirror-collector-fixture-v2`, `stats_snapshot_generation 4`, `stats_observed_ns >=
request_ns`), and no unlink/rename/reopen occurred.

**Authorization:** explicit user direction *"You can also use team2 vm to parallel test"*;
Guard-only, exclusive Team2 host, no Proxy.
**Input:** `scoped-rereview-round3.md` — **APPROVE** for a fresh bounded five-case run (+E1).
**Report / evidence:** `/tmp/opencode/team2-collector-run3-20261205-2350-b7c4e1a2/`
(on-host stage `/root/team2-collector-stage-20261205-run3-b7c4e1a2/`).

## 1. Counts

| Case | Expected | Raw | Result |
|---|---|---|---|
| `preflight` | — | — | **PASS** (identity, scope, bounds, pins, free /30) |
| `collector-off` | 20 | 20 PASS / 0 FAIL / 0 NOT RUN | **PASS**, rc 0 |
| `collector-on-tcp` | 36 | 36 PASS / 0 FAIL / 0 NOT RUN | **PASS**, rc 0 |
| `collector-on-udp` | 36 | 36 PASS / 0 FAIL / 0 NOT RUN | **PASS**, rc 0 |
| `collector-peer-uid-mismatch` | 26 | 26 PASS / 0 FAIL / 0 NOT RUN | **PASS**, rc 0 |
| `collector-negatives` | 22 | 22 PASS / 0 FAIL / 0 NOT RUN | **PASS**, rc 0 |
| acceptance `--require-bindings` | — | — | **PASS**, rc 0, `ok:true`, verdict `pass` |

Each case ran under `systemd-run --scope -p MemoryMax=2G -p MemorySwapMax=0 -p
CPUQuota=200%`, invoked **explicitly** (never `--phase all`), and ended
`{"counts":{"FAIL":0,"NOT RUN":0,"PASS":N},"ok":true}`. No case was retried.

## 2. What the five cases proved

- **off (20):** config default off, no allowlist, no engine, status not applied, service
  bytes identical, no socket connection, host unchanged, lab removed, no stale lab mount.
- **tcp (36):** **HYMCOL1 v1 handshake for `lab-collector` accepted once**; records parse;
  metadata-only no payload; completeness truthful (≤128 complete, >128 partial, no
  truncated capture claimed complete); **`collector_peer_uid_positive` — VM OS
  `SO_PEERCRED` observation** (socket owner == expected_uid and fixture accepted the Guard
  peer uid); never responds; slow/sentinel service ok; disable stops writes; actor audited;
  binary tcp record; tcp length matrix; off/on byte-identical; no out-of-scope records.
- **udp (36):** same contract on UDP, byte-exact, handshake once, completeness truthful.
- **uid (26):** `owner_mismatch_refused`, `peercred_mismatch_refused`, `…_service_ok`,
  `…_peercred_service_ok`, `…_no_frames` — authoritative peer-credential refusals with the
  service still served and **zero** frames from the mismatched peer; actor audited.
- **neg (22):** `unauthenticated_rejected`, `unapproved_policy_rejected`,
  `unapproved_destination_unreferenced`, approved destination/policy created, actor audited.

The captured stream (`collector-stream.bin`, 1777 B) begins with the `HYMCOL1` magic; socket
mode `0600`; stats artifacts `guard-mirror-collector-fixture-v2`, generation 4.

## 3. Round-3 stats freshness, verified on the VM

| Case | freshness record | stats artifact |
|---|---|---|
| tcp | `reason "fresh"`, `prior_generation 2 → generation 3` | v2, generation 4 |
| udp | `reason "fresh"`, `prior_generation 2 → generation 3` | v2, generation 4 |
| uid | `reason "fresh"`, `null → generation 1` (owner-mismatch stats) | v2 |

No `rm -f`, rename, path reopen or last-snapshot fallback in the run path; the fixture wrote
each snapshot through the descriptor it opened as root before the drop, and the helper
accepted only a **strictly advanced generation** on the **same inode/device** with
`stats_observed_ns >= request_ns` — the exact path the pure suites cannot see and run 2
failed.

## 4. E1 run identity (operator record — not cryptographic)

```
frozen 26-file manifest sha256 = 3e1f104c0a3ac28d99754b14b49d9ac7d8ed44d6dbd1a529b6760f9419d7e5dd
entries = 26 (19 harness + 5 read-only M1 + 2 Team1)  → re-hashed 26/26 after the run
```

The five lab and five evidence roots were **derived from the driver's own functions**
(`case_lab_suffix`/`case_lab_root`/`case_evidence_root`, doubles-prefix form), confirmed by
`driver --dry-run --phase all` before execution, then **confirmed by the directories reality
created** (`-off`, `-tcp`, `-udp`, `-uid`, `-neg`). `acceptance/run-identity-sidecar.json`
records run id, UTC, frozen manifest SHA, base lab root, token `b7c4e1a2`, transient uid
`60044`, and all ten roots. **Operator record only** — the harness `run-bindings.json` has no
run-id field, so acceptance cannot *cryptographically* prove a common run; the review
accepted this under the E1 condition. Each case's bindings matched its own `status.tsv` SHA
and the reviewed pins; no historical evidence was mixed in.

## 5. Integrity (both ends)

| Check | Result |
|---|---|
| 19 harness files vs `fix-round3/manifest-post.txt` (local + host) | **19/19** |
| 5 M1 helpers vs the round-5 M1 manifest | **5/5** |
| Frozen 26-file source manifest on host (before + after) | **26/26**, `3e1f104c…` |
| Stage tar SHA-256 local == remote | `c062b86f816bc6bbaa8da09de6db7ce3135b2e83b15a8370328b7e2240f6d9da` |
| Guard / Core | `6f835ffa…` (6 075 760 B) / `89f41a8c…` (23 741 976 B) |
| probe v4 / config / identity pair / object | `6c1d94da…` / `705c8eda…` / `3e1a6c0f…` / `013e95e4…` |
| VM toolchain | absent (copy-only) |

Closure independently re-derived by **AST import graph** over the seven harness entry points:
7 harness + 4 M1 (`mirror_api`, `mirror_archive`, `mirror_config`, `verify_mirror`) +
`mirror_lab.sh` + 2 Team1. Standalone import proof on the host (Python 3.12.3, **cwd `/`**,
`PYTHONPATH` unset): all 11 modules import OK; acceptance self-check `ok:true`
(20/36/36/26/22); negative control reproduces `ModuleNotFoundError`.

## 6. Host, cleanup, secrets

- Independent **RAW host snapshots** (host init mount namespace, `self_ns == pid1_ns`) before
  and after **each** case: all five before/after diffs **IDENTICAL**; baseline-0 vs final-post
  **15/15 groups SAME** — listeners, containers, routes, bpf progs/maps/links/pins, qdisc,
  iptables.norm, nft.norm, netns, `run-hydra`, pid1-mounts, **passwd**, **group**.
- Zero owned residue after every case and at the end: 0 collector/Hydra/fixture processes, 0
  netns, 0 BPF pins; 8 Docker / 20 listeners (baseline); no lab left; passwd/group
  byte-identical to baseline.
- Transient uid **60044** checked before any chown/setuid: `getent passwd` rc 2, `getent
  group` rc 2, `pgrep -u` rc 1; full `getent` rc 0/0. No account or group created.
- `driver.sh` exports `PYTHONDONTWRITEBYTECODE=1`; **0** `__pycache__`/`.pyc` on the stage
  after the run (closing the run-2 hygiene observation).
- Count-only secret scan over stage + five evidence roots + hoststate: **699 files, 3 hit
  files** — all three harness **source** fixtures (`test_collector_api.py` fake JWT literal;
  `mirror_api.py`/`README.md` `access_token` doc strings); **0 hits** in any evidence root or
  host snapshot. No `token*` file anywhere.

## 7. Not claimed

Cases are metadata-only / write-only diagnostics — not selectors, replay, full-L7 verdict, or
HMAC/TLS features. **NOT RUN:** M3 counters, saturation, dedupe-through-capture, HMAC/TLS,
distinct-UID production (TB-05), Proxy / mixed three-process, `STRICT_RESPONSE` / `SHADOW` /
`FAST`, full-mirror acceptance, release and production readiness. Run-1 (missing closure) and
run-2 (`-tcp` raw FAIL) are history and give **no** credit; every one of the five reports in
this acceptance came from this fresh run.
