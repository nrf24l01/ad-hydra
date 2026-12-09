# Team2 TB-05 distinct-UID Guard run 2 — BLOCKED at preflight by a mutually-exclusive gate pair

**Date:** 2026-12-05
**Status:** **BLOCKED.** The round-2 layout fix works (18-directory `0700` evidence
tree created, rows emitted) and 14 of 15 preflight gates PASS. The run then fails
`numeric_uid_resolution`, which is a **harness design defect that can never pass** in
the intended lab configuration: `id -u <num>` needs a passwd entry for that numeric
uid, while `lab_ids_available` requires that no such entry exists. No lab, netns,
process or BPF object was created; host unchanged; no UID case reached.
**Authorization:** explicit user direction *"You can also use team2 vm to parallel
test"*; Guard/eBPF only, no Proxy.
**Input:** `guard-identity-review-20261205/scoped-rereview-round2.md` (**APPROVE** for
a fresh-stage retry); harness fix round 2.
**Report / evidence:** `/tmp/opencode/team2-identity-run2-20261205-2210-a4f7/`
(on-host stage `/root/team2-identity-stage-20261205-run2-a4f7/`, evidence
`/root/hydra-guard-uid-evidence-a4f7preflight/`).

## 1. Counts

| Phase | Result | Rows |
|---|---|---|
| `preflight` | **exit 1** | **14 PASS / 1 FAIL / 0 NOT RUN** (15 rows) |
| `distinct-uid --transport tcp` | **NOT RUN** | 0 |
| `distinct-uid --transport udp` | **NOT RUN** | 0 |
| acceptance `--require-both` | **NOT RUN / impossible** | — |

## 2. The round-2 fix is confirmed working

`create_evidence_layout` (explicit `EVIDENCE_LAYOUT_SUBDIRS` array) built the real
evidence tree on Team2: root `0700`, 18 subdirs, no literal-brace directory, and
`preflight/status.tsv` was written. The run-1 blocker is genuinely gone.

## 3. The blocking gate

`driver.sh:379-389` `numeric_uid_resolution` probes `id -u <uid>` for
`61001/61002/61003/61004/61005/61006` and requires it to echo the same number.

Measured on Team2 (GNU coreutils 9.4):

| uid | passwd entry | `id -u` | rc |
|---|---|---|---|
| 0 | root | 0 | 0 |
| 65534 | nobody | 65534 | 0 |
| 1000 | none | error | **1** |
| 61001 | none | `id: '61001': no such user` | **1** |

`id -u <num>` resolves only a uid that **has** a passwd entry. Its own comment ("numeric
ids must also resolve without a passwd entry") is false for `id` — it is true of
`setpriv`, which does accept bare numeric ids:

```
setpriv --reuid 61001 --regid 61001 --clear-groups awk '/^Uid:/{print $2}' /proc/self/status
-> 61001
setpriv --reuid 61002 --regid 61002 --groups 61000 id -u
-> 61002
```

**Mutually exclusive with `lab_ids_available`,** which PASSes only when
`61001..61006` are *unowned by accounts, groups and live processes*: any passwd entry
that makes `id -u` resolve fails the collision gate, and any host without entries fails
`numeric_uid_resolution`. There is no passing configuration.

**Zero test coverage:** `grep -rc numeric_uid_resolution test_uid.py test_shell.sh` →
`0` / `0`. Both reviews read the code and ran the pure suites; the gate only executes on
a real host, and run 1 blocked earlier (layout) so it was never reached.

## 4. Integrity and host

- 11/11 harness files match `fix-round2/newfile-manifest.txt` on both ends; 14/14
  product source refs present; stage tar `73679212…` identical; Guard `6f835ffa…`
  (6 075 760 B), Core `89f41a8c…` (23 741 976 B), embedded object `013e95e4…`, config
  `705c8eda…`, probe v4 `6c1d94da…`, identity-pair manifest `3e1a6c0f…` all match; no
  VM toolchain. Pure suites green locally (152 checks / 0 failed; shell 150 `ok`).
- Preflight ran inside the driver's private mount namespace. Independent host snapshots
  (host init mount namespace) before/after: **14/14 groups identical** including
  `/etc/passwd` and `/etc/group`; no global account created. Owned residue: 0 labs,
  0 netns, 0 Hydra processes, 0 pins. Baseline verified 8 containers / 20 listeners.
- `lab_ids_available` evidence: `collision.json` `ok=true`,
  `source=getent+passwd+group+proc`; `getent` enumeration exit 0 (NSS healthy), per-id
  exit 2 (not found). Count-only secret scan: 76 files, 0 hits.
- `setpriv` is util-linux **2.39.3** with every required flag present; 2.42.4 ordering
  compatibility is **NOT RUN** (the harness measures actual `/proc` vectors).

## 5. Not claimed

No UID case ran: capability assertions, socket mode/owner, authorized connect,
capture/ACK/source identity, audit actor, permission boundaries, the three negative
peers, secrets and postflight host gates are unreached. Diagnostics
(`uid_git_provenance`, worker/collector isolation, systemd, TLS, DB WAL/SHM, journald)
remain NOT RUN. No whole-UID, least-privilege, production or release claim. Team1
lifecycle five-case green and M1 mirror run-3 green are prior evidence, not re-run.

## 6. Next exact step

Reviewed **fix round 3**: replace the `id -u <num>` probe with one that works for bare
numeric ids (e.g. `setpriv --reuid <uid> --regid <gid> --clear-groups` and read back
`/proc/self/status`), add a test that pins the gate's decision so it cannot stay
untested, and decide whether the gate is needed at all (the case phases already prove
`setpriv` launches work). Then re-review, re-issue the manifest, and rerun the three
phases on Team2.
