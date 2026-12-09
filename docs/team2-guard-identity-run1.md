# Team2 TB-05 distinct-UID Guard run 1 — BLOCKED at preflight by a reviewed-harness defect

**Date:** 2026-12-05
**Status:** **BLOCKED.** The `preflight` phase refuses (exit 2) before any gate row is
produced: `create_evidence_layout` in the reviewed `uid_lib.sh` uses a brace
expansion split across newlines, which bash never expands, so `mkdir` receives a
literal `{…}` path. No lab, netns, process or BPF object was created; host unchanged.
No UID gate is PASS, FAIL or NOT RUN — the harness never reached one.
**Authorization:** explicit user direction *"You can also use team2 vm to parallel
test"*; Guard/eBPF only, no Proxy.
**Input:** `guard-identity-review-20261205/scoped-rereview-round1.md` (**APPROVE** for
bounded Team2 UID TCP/UDP); harness fix round 1.
**Report / evidence:** `/tmp/opencode/team2-identity-run1-20261205-2140-c7d2/`
(on-host stage `/root/team2-identity-stage-20261205-run1-c7d2/`).

## 1. Integrity and preflight facts

- 11/11 harness files match `fix-round1/newfile-manifest.txt` on both ends; 14/14
  product source refs present; stage tar `10b8cc42…` identical local/remote; Guard
  `6f835ffa…` (6 075 760 B), Core `89f41a8c…` (23 741 976 B), object `013e95e4…`,
  config `705c8eda…`, probe v4 `6c1d94da…`, identity-pair manifest `3e1a6c0f…` all
  match; no VM toolchain.
- Pure suites green locally before staging: `test_uid.py` 152 checks / 0 failed,
  `test_shell.sh` PASS, `bash -n`/`py_compile` clean, `--dry-run` correct.
- Team2 owns `10.58.57.3`, not `10.58.57.1`; glibc 2.39; kernel `6.8.0-149`; cgroup2;
  `/run` writable; all required tools present (`setpriv`, `getent`, `bpftool`,
  `iptables-save`, `nft`, `docker`, `tc`, `capsh`).
- Candidate ids `61000..61006` are free: no passwd/group entry, no live process; full
  `getent` enumeration exit 0 (NSS healthy) and per-id probes exit 2 (not found), never
  1 (service error).
- Fresh baseline: **8 Docker containers / 20 listeners**, 0 Hydra units/processes,
  0 netns, 28/1/1/0 BPF.

## 2. The blocker (exact)

`tests/operator/guard-identity/uid_lib.sh:385-391`:

```bash
create_evidence_layout() {
  mkdir -m 0700 -- "$EVIDENCE_ROOT" || die "cannot create evidence root"
  mkdir -m 0700 -- "$EVIDENCE_ROOT"/{artifacts,artifacts/proc,artifacts/stat,artifacts/api,
    artifacts/db,artifacts/access,artifacts/secrets,artifacts/host,artifacts/host/before,
    artifacts/host/after,artifacts/identity,artifacts/connect,artifacts/mounts,
    logs,fixture,guard,core,preflight} || die "cannot create evidence layout"
}
```

A newline terminates a bash word, so the brace list never expands; `mkdir` gets the
literal `{…}` string and fails with `ENOENT`, and `|| die` aborts with exit 2.

Call sites — **both** entry points are blocked: `driver.sh:511` (`preflight`) and
`driver.sh:1306` (`distinct-uid`).

Differential proof on Team2 (bash 5.2.21): single-line `{a,b,c}` → **EXPANDED**;
the same list split across newlines → **NOT_EXPANDED**. The staged file hashes
`3a26935a…`, exactly the reviewed manifest value, so this is the reviewed artifact's
own defect, not a transfer or host issue.

The round-1 review could not catch it: its only end-to-end command was
`driver.sh --dry-run`, which returns before the layout writer runs, and the pure suites
do not exercise `create_evidence_layout`.

## 3. Counts and acceptance

| Phase | Result | Gate rows |
|---|---|---|
| `preflight` | **REFUSED, exit 2** | **0** |
| `distinct-uid --transport tcp` | **NOT RUN** | 0 |
| `distinct-uid --transport udp` | **NOT RUN** | 0 |
| acceptance `--require-both` | **NOT RUN / impossible** | — |

Raw: 0 PASS / 0 FAIL / 0 NOT RUN. Effective: **unproven**. No `status.tsv` exists.

## 4. Owned state and host

- Nothing was created: no lab, no netns/veth, no Hydra or helper process, no BPF
  attach, no pin. The empty evidence root was removed after verifying it was empty,
  non-symlink and inside its own prefix.
- `/etc/passwd` and `/etc/group` unchanged (digests identical).
- Independent host snapshots (host init mount namespace) before and after cleanup:
  **14/14 groups identical** — listeners, containers, routes, bpf progs/maps/links/pins,
  qdisc, iptables.norm, nft.norm, netns, pid1-mounts-summary, passwd, group.
- Two earlier invocations refused on the `--evidence-root` name pattern with zero side
  effects (argument rejection, not a gate result); the third reached the real defect.
- Count-only secret scan of owned evidence: 70 files, **0 hits** (no lab password or
  JWT was ever created).

## 5. Environment note for the rerun

Team2's `setpriv` is **util-linux 2.39.3**, while the README documents 2.42.4 ordering.
The harness measures the real `/proc/<pid>/status` capability vectors, so a difference
would surface as a real `uid_guard_caps_exact` result rather than a silent pass — but
it is untested and must be watched on the rerun.

## 6. Not claimed

No UID gate reached; no OS peer-credential, capability, capture/ACK, audit, boundary,
secret or host gate exercised. `uid_git_provenance`, worker/collector isolation,
systemd unit behaviour, TLS, DB WAL/SHM and journald remain NOT RUN diagnostics. No
whole-UID, production, release or mixed three-process claim. Team1's lifecycle five-case
green and the M1 mirror run-3 green are prior evidence, not re-run here.

## 7. Next exact step

Reviewed **fix round 2** for `create_evidence_layout` (single-line brace list, or an
explicit `install -d` loop) plus a shell test that actually invokes it against a
temporary `EVIDENCE_ROOT`, then a fresh manifest and a fresh three-phase Team2 run. No
inline patch of the staged harness.
