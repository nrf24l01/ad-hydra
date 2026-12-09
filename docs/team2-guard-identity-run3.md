# Team2 TB-05 distinct-UID run 3 — preflight PASS 15/15; BLOCKED at case TCP by two case-phase defects

**Date:** 2026-12-05
**Status:** **BLOCKED.** The round-3 numeric-launch fix is **verified on the real host**:
`preflight` passes **15/15** including `numeric_uid_launch`, which measured all six
uid/gid/group identities from each child's own `/proc/self/status` with **all five
capability vectors exactly zero**. Both earlier preflight blockers (run 1 layout, run 2
unsatisfiable NSS gate) are closed.

The run then stopped at the first case, `distinct-uid --transport tcp`, on **two
case-phase defects never exercised before**, because runs 1 and 2 blocked at preflight:

- **A (fatal, observed)** — the fixture is launched as uid `61006` with `--clear-groups`,
  but the lab root is `0750 root:61000`, so `61006` cannot traverse it →
  `[Errno 13] Permission denied`, then `fixture server did not become ready`.
- **B (mandatory NOT RUN)** — `capture_host` calls `evidence/host-snapshot.sh <dir>`
  while that script requires `capture <dir>`; it prints usage and exits 2 at **both**
  call sites, so `artifacts/host/{before,after}` stay empty and `uid_host_unchanged` can
  never be PASS.

UDP was not invoked (same lab layout and fixture, it would fail identically). No case gate
row was produced. **Authorization:** explicit user direction *"You can also use team2 vm to
parallel test"*; Guard-only, exclusive Team2 host, no Proxy.
**Report / evidence:** `/tmp/opencode/team2-identity-run3-20261205-2345-e26b/`
(on-host stage `/root/team2-identity-stage-20261205-run3-e26b/`, evidence
`/root/hydra-guard-uid-evidence-e26bpreflight` and `…-e26btcp01`).

## 1. Counts

| Phase | Result | Rows |
|---|---|---|
| `preflight` | **PASS**, rc 0 | **15/15** (exact contract, one row each) |
| `distinct-uid --transport tcp` | **REFUSED**, rc 2 | **0** (died at `start_fixture`) |
| `distinct-uid --transport udp` | **NOT RUN** | 0 |
| acceptance `--require-both` | **NOT RUN / impossible** | — |

## 2. What the preflight proved (the round-3 gain)

`numeric_uid_launch` PASS with per-role measured identities, all
`source=/proc/self/status`:

| role | Uid[4] | Gid[4] | groups | CapInh/Prm/Eff/Amb/Bnd |
|---|---|---|---|---|
| guard | 61001 | 61000 | — | all 0 |
| core | 61002 | 61002 | [61000] | all 0 |
| wrong-uid | 61003 | 61003 | — | all 0 |
| wrong-group | 61004 | 61004 | [61000] | all 0 |
| untrusted | 61005 | 61005 | — | all 0 |
| fixture | 61006 | 61006 | — | all 0 |

Collision clean before and after launch, the `/run/hydra-guard-uid-probe-<token>/` helper
removed, no account/group created. This answers the review's open `setpriv` **2.39.3**
ordering question **by measurement for the probe child** — not for the Guard/Core case
gates, which remain NOT RUN.

## 3. Defect A — fixture cannot traverse the lab root (fatal)

`uid_lib.sh:371` creates the lab root `0750 root:61000`; `driver.sh:907-911` launches the
fixture as uid `61006` gid 61006 with `--clear-groups`, running
`$LAB_ROOT/fixture/fixture.py`. Traversal needs `x` for owner (0), group (61000) or other
(none); `61006` has neither. Observed verbatim:

```
python3: can't open file '/run/hydra-guard-uid-ed0a1b7a/fixture/fixture.py': [Errno 13] Permission denied
REFUSED: fixture server did not become ready
```

The inner `fixture/` dir (`0700 61006`, `uid_lib.sh:379`) is irrelevant — the parent
denies. The round-3 review's permission walk checked `/run`, the probe dir, the helper and
"lab root denies 61003 / allows 61001+61002", but never the **fixture role 61006**, which
also lacks group `61000`; so the reviewed design is internally inconsistent for the
fixture.

## 4. Defect B — `capture_host` calls the snapshot script with the wrong signature

`uid_lib.sh:584-587` runs `bash "$SCRIPT_DIR/evidence/host-snapshot.sh" "$out"`, but that
script requires a subcommand (`:217-226`, `usage: host-snapshot.sh capture|compare …`,
exit 2). Both call sites (`driver.sh:1177` before the lab, `:1447` after teardown) pass
only the directory. Result: `artifacts/host/before/` and `.../after/` exist with **0
files**, and `startup-attestation.json.host_before_digests_sha256` is **empty**. If A were
fixed, `host-snapshot.sh compare` at `:1448` would have nothing to compare and
`uid_host_unchanged` would be **NOT RUN** (acceptance exit 3) — also blocking.

Both defects are in files **byte-identical to round 2** (`uid_lib.sh` `64d52c9c…`), which
is why four review rounds could not see them: no run had reached a case phase.

## 5. Integrity, host, secrets

- 11/11 harness files match `fix-round3/newfile-manifest.txt` on both ends; the frozen
  28-file source manifest (11 harness + 3 Team1 + 14 product) re-hashed **28/28** on the
  host, SHA `36e26ab4…` identical locally and remotely; stage tar `688e9952…` identical;
  Guard `6f835ffa…` (6 075 760 B), Core `89f41a8c…` (23 741 976 B), object `013e95e4…`,
  config `705c8eda…`, probe `6c1d94da…`, identity pair `3e1a6c0f…`; no VM toolchain.
- Pure suites before staging: `test_uid.py` **172/0**, `test_shell.sh` **197 ok** — the
  review's exact counts.
- Independent host snapshots (host init mount namespace) before/after and at the end:
  **15/15 groups identical**, including a new `run-hydra` listing group and
  `/etc/passwd`, `/etc/group`. Case TCP before/after diff: 0 lines.
- Zero owned residue: no uid lab, no probe dir, 0 netns, 0 pins, no processes;
  8 containers / 20 listeners. The driver removed its own lab and probe helper on the
  failure path.
- No `token*` file in either evidence root; count-only secret scan over stage + both
  evidence roots: **158 files, 0 hits**. UID availability probed before any chown/setuid
  (full `getent` rc 0; each id passwd 2 / group 2 / pgrep 1).

## 6. Not claimed

No UID gate ran. Guard exact `CAP_BPF`+`CAP_NET_ADMIN`, Core all-zero case caps, socket
`0660`/owner, authorized connect, capture source/ACK, audit actor, permission boundaries,
the three negative peers, secret gates and all postflight host gates are **NOT RUN**.
`uid_git_provenance`, worker/collector isolation, systemd, TLS, DB WAL/SHM and journald
remain NOT RUN. The probe child's zero caps are a launch-scope property, not a Guard/Core
case claim. Prior history unchanged: M1 run 3 all-three green, Team1 lifecycle five-case
green, UID runs 1–2 BLOCKED, collector run 1 blocked / run 2 `collector-off` 20/20.

## 7. Next exact step

Reviewed **harness fix round 4** with two minimal changes and the tests that would have
caught them:

1. **Fixture traversal** — launch the fixture with `--groups 61000` as a supplementary
   group (keeping the lab root `0750`), or stage the fixture script outside the `0750` lab
   root as already done for the probe helper. The option chosen must keep uid `61003` (no
   group) denied so `uid_wrong_uid_refused` still proves filesystem denial.
2. **`capture_host`** — pass the `capture` subcommand so `artifacts/host/{before,after}`
   really contain captures and `uid_host_unchanged` can be PASS.
3. **Tests** — assert the exact `capture_host` argv, and add a producer-shaped case-phase
   test that exercises `start_fixture`'s privilege model against a real `0750` lab root.

Then re-review, re-issue the manifest, and rerun preflight + TCP + UDP on Team2.
