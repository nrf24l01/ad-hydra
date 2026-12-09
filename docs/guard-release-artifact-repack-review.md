# Guard release artifact — P2 repack independent verification

**Date:** 2026-12-04
**Reviewer:** independent subagent (static only; no artifact execution, no build, no VM)
**Scope:** the P2 repack `$HOME/.guard-build/artifact/hydra-core-guard-candidate-P2.tar.gz`
against [`docs/guard-release-artifact-review.md`](guard-release-artifact-review.md) (prior
APPROVE_FOR_ISOLATED_LOAD + P1/P2/P3/P5) and
[`docs/guard-release-artifact-review-response.md`](guard-release-artifact-review-response.md).
No tar, source, build, codegen, runtime, binary, socket, network, BPF, SSH or Git action was
performed; this document is the only repository write. This is a narrow repack review; it does
not re-audit the kernel or Core architecture.

## Verdict

**APPROVE_ARTIFACT_FOR_SCOPED_TEAM1_TESTS** — the P2 archive is byte-identical to the claimed
identity, safe to extract, ships unchanged approved binaries, and its P1/P2/P3/P5 delta is the
four deployment files only. Two **Minor documentation** inconsistencies are recorded (M1, M2);
neither is an artifact-safety or integrity blocker and neither affects the scoped same-uid team1
driver. The **glibc ≥ 2.39** host check remains **NOT RUN** and is still an operator prerequisite.
This approves *what the bytes are* for scoped tests, not that they run, and it is not VM
authorization.

## Verified identity (actual, streamed from the archive)

| Item | Expected | Observed |
|---|---|---|
| archive `hydra-core-guard-candidate-P2.tar.gz` | `65a8e0ec…c9138d` | **match**, 12 154 325 B, 12 entries |
| `bin/hydra-core` | `db59dfc9…e0612a` | **match**, 23 691 672 B |
| `bin/hydra-guard` | `16ca775f…ca7503` | **match**, 6 057 344 B |
| `config/guard.example.toml` | `d57660d2…7fcbea` | **match** |
| `config/operations.example.json` | `bb1ce693…27f9ec` | **match** |
| `README.md` | — | `f0db1e52…4bafd9` |
| `systemd/hydra-core-guard.service` | — | `a164d0a8…c77023` |
| `systemd/hydra-guard.service` | `8c306c90…74ea61` | **match** |
| embedded kernel object | `56585906…c3967f` | **match**, 171008 B at `0x773c6` |

Member hashes were computed by streaming out of the tar (`tar -xzOf … | sha256sum`), not from the
bundle directory, and agree with the bundle `SHA256SUMS` and with
`docs/guard-release-artifacts.md`. `sha256sum -c SHA256SUMS` → **7 OK**. The bundle directory and
the tar are byte-identical for all 7 files.

## Delta vs the superseded archive

`hydra-core-guard-candidate-PRE-P2-superseded-2d2ff06d.tar.gz`
(`2d2ff06da43fa32133e409fb43d013b8dc9efca53a68052f8e3bd37a161829f4`, 12 154 334 B) is retained
as **historical/superseded** (its filename and `docs/guard-release-artifacts.md` both say so; it
is not a deploy candidate).

Comparing members between the two archives, exactly **four** changed, all deployment files:

```
bundle/config/guard.example.toml
bundle/README.md
bundle/SHA256SUMS
bundle/systemd/hydra-core-guard.service
```

Both binaries, `config/operations.example.json` and `systemd/hydra-guard.service` are
byte-identical. This confirms the response's "binaries/approved source unchanged, no rebuild"
claim: the approved source/binaries are unchanged and only packaging/config changed, so no
rebuild is needed.

## Archive safety

- 12 members = 4 directories + 8 regular files (`tarfile` type `5`/`0` only). No symlink,
  hardlink, char/block device or FIFO.
- No absolute path and no `..` component in any member; all owned `0/0`; dirs `0755`, binaries
  `0755`, configs/units `0644`; no duplicate names; no PAX/global header.
- The gzip stream consumes exactly the 12 154 325 file bytes (no trailing garbage / polyglot
  payload); the decompressed tar is 29 777 920 B.
- No `.git`, SQLite DB, `.pem`/key material, JWT/auth secret, spool, capture history, mirror
  archive, `.env` or evidence file by name or by content. Text members contain no
  `BEGIN … PRIVATE`/`password=`/`secret=`/`token=` strings; neither binary contains a full PEM
  block (the `PRIVATE KEY` occurrences are frontend placeholder text and PEM-format label
  constants, not key material). `hydra-core` embeds the SQLite library magic string, not a
  database file.
- Largest members are the two binaries; the rest are small text.

## Embedded kernel object

Exactly one `EM_BPF` (machine 247) ELF exists in `hydra-guard` (offset `0x773c6`), 171008 B, and
its extracted bytes hash to `56585906e244a03209a4579652ad156abae6ef948adacad85734566076c3967f` —
unchanged. `hydra-core` contains zero `EM_BPF` ELFs. The integration build-script stdout still
exports `cargo:rustc-env=HYDRA_GUARD_EBPF_SHA256=56585906…`, so the embedded object is the
approved one.

## P1 / P2 / P3 / P5 in the actual bundle

- **P1 (Core could not reach the Guard socket).** `systemd/hydra-core-guard.service` now sets
  `SupplementaryGroups=hydra-guard` (with an explanatory comment). Core still has **no**
  `AmbientCapabilities`/`CapabilityBoundingSet`, `ReadWritePaths=/var/lib/hydra/core` only, and no
  reference to the Guard state/DB. Guard keeps `RuntimeDirectoryMode=0750` and
  `AmbientCapabilities=CAP_BPF CAP_NET_ADMIN` only, with `PrivateDevices`, `ProtectSystem=strict`,
  writable roots only `/var/lib/hydra/guard` + `/run/hydra-guard`. The socket mode is set in the
  Guard config, not chmod'd world-accessible.
- **P2 (stale `673fcf7…` pin).** The `673fcf7…` hash is **gone**; the example now carries a
  reviewed-artifact placeholder with an explicit "do not hardcode a hash" instruction. The frozen
  `guard.example.toml` is `d57660d2…`, matching the repo copy and `SHA256SUMS`.
- **P3 (placeholder UID).** The example's `allowed_core_uid` is commented out with an explicit
  "set the actual `id -u hydra-core`, not a placeholder or guess" instruction. README step 4 says
  the same and uses `getent group hydra-guard` + `systemctl show … -p SupplementaryGroups` to
  verify, and explicitly states `id -Gn hydra-core` may not list the group (unit-only membership,
  not a persistent `usermod` requirement).
- **P5 (TLS mention).** README states Core listens on plain HTTP loopback (`127.0.0.1:8080`,
  `--origin https://localhost:8080`), TLS is not handled by Core in this bundle and terminates at
  a fronting reverse proxy if needed, and TLS private keys are not shipped.

## Fail-closed config and validator

The example comments `allowed_core_uid` out, so the shipped default is `None`. In the actual Rust
validator/authorizer:

- `Config::default()` sets `allowed_core_uid: None`, `socket_mode: 0o600`.
- `Config::validate()` requires `socket_mode ∈ {0o600, 0o660}` (never world-accessible).
- `security::authorize(peer_uid, allowed, process_uid)`: `allowed = None` accepts **only** the
  Guard process uid (`RejectUid` otherwise); `Some(expected)` accepts only that uid; an unknown
  peer is `RejectUnknown`. There is **no root-uid guess and no privileged bypass**.
- `bind()`/`validate_parent` refuse a world-writable socket parent.

So copying the example with `allowed_core_uid` unset is fail-closed: Core (a different uid) cannot
connect. That is the expected "template not runnable by default" state; the artifact does not claim
ready two-process (README: "candidate build for review/load-test; not authorized for production
deployment. Runtime gates are NOT RUN"). The operator must set the actual uid (and, for the
distinct-user Core-managed case, `socket_mode = 0o660`) before a two-process run.

## Privilege and secret shape

- **Core:** unprivileged, no kernel capabilities, loopback API, owns SQLite under
  `/var/lib/hydra/core`; no Guard DB path.
- **Guard:** `CAP_BPF` + `CAP_NET_ADMIN` only; no `CAP_SYS_ADMIN`; no Proxy; no Core DB/auth.
- No arbitrary world permissions (UMask `0077`; runtime/state dirs `0750`/`0700`).
- No packaged secrets: JWT key, TLS material and real collector credentials are not in the
  bundle; `operations.example.json` has an empty collector allowlist; mirroring is disabled.
- Binaries: ELF64 PIE x86-64, stripped, no RPATH/RUNPATH; NEEDED only `libgcc_s.so.1`, `libm.so.6`,
  `libc.so.6`, `ld-linux-x86-64.so.2` (no libssl/libcrypto).

## Findings (Minor — documentation only, non-blocking)

**M1 — README says the Guard socket is `0660`, but the shipped example sets `socket_mode = 0o600`.**
The PRE-P2 example had `socket_mode = 0o660`; the P2 config freeze changed it to the `0600`
developer default (and commented out the uid). The config comment does explain "0660 = … use it for
a Core-managed deployment running as a DIFFERENT user, together with `allowed_core_uid`", but
README install step 4 only asserts the socket "is `0660`" and never says to change
`socket_mode = 0o660`. Following the example literally for a distinct-user systemd install yields
a `0600` socket and Core still gets `EACCES` despite `SupplementaryGroups=hydra-guard` — fail-closed,
no security effect, but the documented two-process install would not connect.
*Impact:* does not affect the scoped team1 driver, which generates its own same-uid config
(`socket_mode = 0o600`, `allowed_core_uid = $(id -u)`) and uses the bundle binaries only.
*Fix:* add an explicit "set `socket_mode = 0o660` for the Core-managed install" to README step 4
(or ship the example at `0o660` and comment the same-uid alternative). Not required for
`APPROVE_ARTIFACT_FOR_SCOPED_TEAM1_TESTS`.

**M2 — `docs/guard-release-artifacts.md` per-file table lists a stale Core-unit hash.**
The table row says `systemd/hydra-core-guard.service` = `59fda7ca…68be1535` (the PRE-P2 value),
while the archive, bundle `SHA256SUMS` and streamed member are `a164d0a8…c77023`. The prose and
the authoritative `SHA256SUMS`/tar are correct; only the table row is stale.
*Fix:* update the table row to `a164d0a8…`. Not an artifact defect (integrity is verified from the
tar + `SHA256SUMS`).

## NOT RUN — no pass claimed

- **glibc host check remains NOT RUN and is an operator prerequisite.** `hydra-core` requires
  `GLIBC_2.39`, `hydra-guard` `GLIBC_2.34`. The preflight inference (Ubuntu 24.04) is not an
  observed `getconf GNU_LIBC_VERSION`; a 22.04 (2.35) host would start Guard but fail Core. The
  operator must confirm with `ldd`/`getconf` on the VM before any run.
- Two-process Core+Guard smoke; eBPF load/verifier/TCX attach; TCP/UDP byte integrity; capture
  loss/saturation; mirror collector/archive live; SIGKILL cleanup; upgrade-in-place; any network
  or `/tmp` job. These remain operator-authorized, post-repack, and are **not** granted by this
  review.

## Conditions

1. The P2 archive (`65a8e0ec…c9138d`) may be used for the scoped team1 tests that the acceptance
   driver defines (same-uid, its own generated config).
2. Before any **distinct-user systemd** two-process install, apply M1 (explicit `socket_mode =
   0o660` + real `allowed_core_uid`) and fix M2 for doc accuracy.
3. Confirm glibc ≥ 2.39 on the VM before the two-process smoke.
4. This review authorizes nothing on the VM by itself; load, attach, capture, mirroring and
   cleanup gates stay open and operator-authorized.

**Verdict: APPROVE_ARTIFACT_FOR_SCOPED_TEAM1_TESTS** for the P2 archive at
`65a8e0ece3539ae25ece29084eda0d1aaa3fd47b5e99feead4c47e5287c9138d`, with M1/M2 as non-blocking
documentation fixes and glibc 2.39 still NOT RUN.

---

## FINAL delta verification (M1/M2 closure) — 2026-12-04

Narrow re-check of the final archive against the approved P2 baseline. No source,
artifact, build, runtime, binary execution, network, SSH, subagent or Git action was
performed; this append is the only repository write.

**Verdict: APPROVE_ARTIFACT (scoped team1 tests).** Exact artifact:
`hydra-core-guard-candidate-FINAL-9127b193d699.tar.gz` sha256
`9127b193d6996ff20bee51181f9246a781c215ef88c748312f4c6987147c8673`,
12 154 350 B, 12 entries. M1 and M2 are closed in the actual bytes and docs. The final archive differs from approved P2 by exactly the
two documentation members; the binaries, guard example config and both units are
byte-identical. This is artifact approval only — the driver is under separate
review and the VM glibc 2.39 check is still **NOT RUN**.

### Identity (streamed from the tar)

| Item | Expected | Observed |
|---|---|---|
| `hydra-core-guard-candidate-FINAL-9127b193d699.tar.gz` | `9127b193…7c8673` | **match**, 12 154 350 B, 12 entries |
| `bin/hydra-core` | `db59dfc9…e0612a` | **match**, unchanged |
| `bin/hydra-guard` | `16ca775f…ca7503` | **match**, unchanged; embedded object `56585906…` (171008 B @ `0x773c6`) unchanged |
| `config/guard.example.toml` | `d57660d2…7fcbea` | **match**, unchanged |
| `config/operations.example.json` | `bb1ce693…27f9ec` | **match**, unchanged |
| `systemd/hydra-core-guard.service` | `a164d0a8…c77023` | **match**, unchanged |
| `systemd/hydra-guard.service` | `8c306c90…74ea61` | **match**, unchanged |
| `README.md` | `963076c6…9abdfcc` | **match**, changed (M1 fix) |
| `SHA256SUMS` | `5678b335…d212d` | **match**, changed; 7 entries, `sha256sum -c` → **7 OK** |

Delta vs approved P2 (`65a8e0ec…`): same 12-member list; exactly
`bundle/README.md` and `bundle/SHA256SUMS` differ. All other six files are
byte-identical, so no rebuild is implied or needed.

### M1 closed

New README install step 4 is now "**Distinct-user install — set `socket_mode =
0o660` AND the real Core uid**" and states both requirements explicitly:
`socket_mode = 0o660` for the Core+Guard distinct-user install, the bundled
`guard.example.toml` ships the safe **same-uid** `socket_mode = 0o600` default, a
`0600` distinct-user install cannot connect, `0660` must never be world-accessible,
and `allowed_core_uid = <actual uid>` from `id -u hydra-core`. It retains the
`SupplementaryGroups=hydra-guard` guidance and the read-only verification
(`getent group hydra-guard`, `systemctl show … -p SupplementaryGroups`, with the
`id -Gn` caveat). The guard example itself is unchanged at the fail-closed `0600`
default, so the "safe default same-uid documented, no other bits" claim holds.

### M2 closed

`docs/guard-release-artifacts.md` now lists the Core unit as `a164d0a8…c77023`
(was the stale `59fda7ca…`), adds the corrected `README.md` `963076c6…` and
`SHA256SUMS` `5678b335…` rows, and names the FINAL archive
(`9127b193…`, 12 154 350 B, 12 entries) as the current artifact with P2/PRE-P2
marked historical, not deploy candidates. The remaining `59fda7ca…` occurrences
are in historical review/response prose, not the release table.

### Safety re-check

4 directories + 8 regular files, no symlink/hardlink/device/FIFO, no absolute path
or `..`, all `0/0`, dirs `0755`/binaries `0755`/configs `0644`, no duplicate names,
gzip consumes exactly 12 154 350 B (no trailing garbage). No secret-like strings in
text members and no packaged keys/DB/spool.

### Boundaries

Artifact approval covers **what the bytes are** for the scoped team1 tests, not
execution. The acceptance driver is under a separate review, and the VM
`getconf GNU_LIBC_VERSION` / `ldd` check for `GLIBC_2.39` (Core) remains **NOT RUN**;
two-process smoke, eBPF load/attach, byte-integrity, capture loss, mirror live,
SIGKILL cleanup and upgrade remain operator-authorized and unrun.
