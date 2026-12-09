# Team2 M2 Guard Unix collector run 2 — staging fix verified, BLOCKED at case 2 by a stats unlink defect

**Date:** 2026-12-05
**Status:** **BLOCKED.** The parent-approved Option A staging correction is **verified
working**: adding the read-only M1 `mirror_config.py` closes the runtime import closure,
and case 1 `collector-off` is now **PASS 20/20** (run 1 reached no case at all). Case 2
`collector-on-tcp` then failed at the **first collector-stats snapshot** for a reason
unrelated to staging: the driver deletes the stats path immediately before signalling the
fixture, while the fixture writes through a file descriptor opened at startup, so the
bytes land in an unlinked inode and the path never reappears. Cases 3–5 did not run;
acceptance is impossible.
**Authorization:** explicit user direction *"You can also use team2 vm to parallel
test"*; Guard-only, exclusive Team2 host, no Proxy.
**Input:** `scoped-rereview-round2.md` (**APPROVE**); parent-approved Option A staging
correction (no harness or product source change).
**Report / evidence:** `/tmp/opencode/team2-collector-run2-20261205-2300-c91d/`
(on-host stage `/root/team2-collector-stage-20261205-run2-c91d/`).

## 1. Counts

| Case | Expected | Result | Rows |
|---|---|---|---|
| `preflight` | — | **PASS** | — |
| `collector-off` | 20 | **PASS 20/20** (rc 0) | 20 PASS |
| `collector-on-tcp` | 36 | **FAILED**, rc 1 | **16 PASS / 19 NOT RUN / 1 FAIL** |
| `collector-on-udp` | 36 | **NOT RUN** | 0 |
| `collector-peer-uid-mismatch` | 26 | **NOT RUN** | 0 |
| `collector-negatives` | 22 | **NOT RUN** | 0 |
| acceptance `--phase collector` | — | **NOT RUN / impossible** | — |

## 2. Staging correction verified

The runtime closure was derived from an **AST import graph** over the six collector
runtime entries plus a shell source/invocation scan, not assumed. It needs **10 Python
modules** (6 collector + `mirror_api`, `mirror_archive`, **`mirror_config`**,
`verify_mirror`), `mirror_lab.sh` (sourced), and the two Team1 helpers — **24 staged
files** (17 collector + 5 M1 + 2 Team1).

Notable edges that make `mirror_archive` and `verify_mirror` mandatory (the review's
four-file list understated the closure): `collector_frames → mirror_archive` and
`verify_collector → verify_mirror → mirror_api → mirror_config`.

- `mirror_config.py` = `2f28b458af5367cc8b5f73002e8b8c6f640f98d63551101aacc0161cfded18f2`,
  matching the M1 approved source manifest.
- All 5 M1 files match the latest M1 approved manifest (round 5); the 4 reused ones are
  byte-identical to run 1, so the only delta is the added module.
- 17 collector harness files still **17/17** against `fix-round2/manifest-post.txt`.
- Frozen 24-entry manifest `5fa6049c…`, re-hashed **24/24 on the host**; stage tar
  `1947fe48…` identical both ends.

**Standalone import proof** (local and on Team2 with host Python 3.12.3): all 8 modules
import from the stage with cwd `/`; every CLI the driver invokes returns 0; acceptance
self-check `ok:true` with 20/36/36/26/22. A negative control without the M1 directory
reproduces the run-1 `ModuleNotFoundError`, so the fix is the added module, not a path
trick.

## 3. The blocking defect

`snapshot_collector_stats` (`driver.sh:687-701`) does:

```bash
rm -f -- "$out"                                  # unlinks the path
signal_pid_checked "$COLLECTOR_PID" USR1 || die   # asks the fixture to write stats
while [ "$waited" -lt 50 ]; do [ -s "$out" ] && return 0; sleep 0.1; done
die "collector stats snapshot did not appear: $out"
```

`collector_fixture.py` opens the stats file **once at startup** (`:549-556`,
`O_WRONLY|O_CREAT|O_TRUNC`) and writes through that **held fd** (`stats_sink`,
`:741-747`: `os.lseek`/`os.ftruncate`/`os.write`). It never reopens the path. So the
driver unlinks the inode the fixture still holds; the SIGUSR1 write goes to the unlinked
inode; the path never returns; the driver dies after 5 s.

Excluded alternatives, with evidence:
- the fixture was alive and identity-verified (`signal_pid_checked` succeeded — the die
  message was "stats snapshot did not appear", not "cannot signal collector");
- the fixture reached `listen()` and wrote `collector.ready` (`listen_uid 0,
  process_uid 0, socket_mode 384`), and `ready` is written **after** the stats fd is
  opened, so a missing fd is excluded;
- timing is excluded: `listener.settimeout(0.5)` (`:736`) and the flag checks at the top
  of both loops (`:229`, `:276`) service a request within ~0.5 s, versus a 5 s poll.

Affected call sites — four of the five cases: `:792`, `:805`, `:814` (all in `case_on`,
i.e. tcp and udp) and `:880` (owner-mismatch stats). `collector_peercred_attempt`
(`:558-578`) does **not** unlink first, so that path is not affected.

Observed: no `collector*stats*` file anywhere in the evidence root; 16 pre-traffic gates
PASS; `collector_lab_removed` FAIL because the lab was deliberately kept; no
`run-bindings.json`; no token.

## 4. E1 run identity

The frozen 24-entry manifest was written and hashed **before** any case and re-hashed on
the host (24/24). The five lab/evidence roots were **derived from the driver's own
functions** (`case_lab_suffix`/`case_lab_root`/`case_evidence_root`, extracted verbatim
and evaluated), using the doubles-prefix form
`/root/hydra-mirror-collector-evidence-hydra-mirror-collector-<utc>-<token>-<suffix>`.
Reality confirmed the prediction: case 1 created exactly the `-off` root and case 2
exactly the `-tcp` root — so the run-1 sidecar mapping error is corrected **by proof**,
and run-1 history is preserved unchanged. As the review states, acceptance does not
cryptographically enforce a common run; this remains an operator record.

## 5. Integrity, host, secrets

- 17/17 collector harness files, 5/5 M1 files at the approved hashes, 24/24 frozen
  manifest on both ends; Guard `6f835ffa…` (6 075 760 B), Core `89f41a8c…`
  (23 741 976 B), object `013e95e4…`, config `705c8eda…`, probe `6c1d94da…`, identity
  pair `3e1a6c0f…`; no VM toolchain.
- Independent host snapshots (host init mount namespace) before/after each case:
  **14/14 groups identical** (`off` diff 0, `tcp` diff 0, baseline→post all SAME),
  including `/etc/passwd` and `/etc/group`. Zero owned live state afterwards: no
  collector/Hydra/fixture process, 0 netns, 0 pins, 8 containers, 20 listeners.
- Membership probes before any chown/setuid: transient uid 60485 → `getent` rc 2 / rc 2,
  `pgrep -u` rc 1 (available); no global account created.
- Retained per the reviewed fail path: `-off` and `-tcp` evidence roots plus the `-tcp`
  failure lab (`0700`). No `token*` file in any owned root. Count-only secret scan: 279
  files / 0 real hits (3 stage matches are the harness's own fake-token fixtures); the
  exported tar has 0 JWT hits across 243 members.
- Staging observation: the driver does not export `PYTHONDONTWRITEBYTECODE`, so
  `__pycache__` appeared during the runs (8 files). They were removed and the 24 frozen
  files re-verified 24/24 — no source file changed.

## 6. Required next step (not done here)

A reviewed **harness fix round 3**. Trap to avoid: merely deleting the `rm -f` is not
enough, because `[ -s "$out" ]` would then match the **previous** snapshot and return a
stale read.

1. Keep the fixture's pre-opened fd (needed for post-privilege-drop writes) and replace
   the unlink with a **freshness check**: record `stat` (mtime-ns + size) before
   signalling and wait until it changes and parses as JSON.
2. Alternative: fixture reopens the path per emit, but only for same-uid modes — the
   `peercred` mode drops uid after `listen()` and cannot traverse the root-0700 parent,
   which is why the fd is pre-opened.
3. Add a producer-shaped test that drives the **real** `snapshot_collector_stats` against
   a fixture holding a fd: assert a fresh non-empty file appears **and** that a second
   snapshot is not satisfied by the first one's content.
4. Optional: export `PYTHONDONTWRITEBYTECODE=1` for fixture/API subprocesses.

Then re-review, re-issue the manifest, and rerun the five cases explicitly and serially.

## 7. Not claimed

Handshake/frames, byte integrity under mirroring, completeness/truncation truth,
peer-uid owner and peercred mismatch, negatives, disable-stop, audit actor, out-of-scope
and length matrices are **NOT RUN**. M3 counters, saturation, dedupe-through-capture,
HMAC/TLS, distinct-UID production, Proxy/mixed, `STRICT_RESPONSE`, full mirror, release
and production readiness remain NOT RUN. M1 run-3 all-green, Team1 lifecycle five-case
green and the two UID BLOCKED runs are unchanged.
