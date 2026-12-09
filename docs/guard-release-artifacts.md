# Guard release artifacts — candidate build (NOT approved, NOT deployed)

**Status:** candidate release build for review / first load test only. **No runtime was executed**
(no `--help`, `--version`, server, listener, capture, e2e, network, SSH). **No Git write.** All source
is approved (Core final review APPROVE_COMPONENT; Guard/Mirror APPROVE_COMPONENT; kernel object
`56585906…` FOR-LOAD). The runtime gate (isolated-namespace load test on team1) is a **separate,
future, operator-authorized** step.

> **OBSOLETE FOR LOAD TESTING (2026-12-04, after kernel delta review #4).** This tarball's
> `bin/hydra-guard` (`16ca775f…`) embeds the object `56585906…`, which the team1 verifier rejected
> (B5). It must not be used for a load test. The reviewed replacement object is
> `ff02c40c…` (172 408 B), embedded in the loose load-test build
> `$HOME/.guard-build/artifact/guard-kernel-loadtest-7c49999eb4d9/hydra-guard`
> (`7c49999e…`). Everything below is preserved as the historical packaging record; repacking is a
> separate release-owner step and was **not** performed here.

**Base commit:** `11cb3d6` (working tree is dirty by design — no release commit exists; source
identity below is explicit, not a Git tag).
**Toolchain:** `rustc 1.100.0 (0ef1bc386, 2026-11-09)` / `cargo 1.100.0` (the pinned
`rust-toolchain.toml` 1.99.0 is not active in this environment; `rustup` absent — same as every
prior run). Offline; `CARGO_TARGET_DIR=$HOME/.guard-build/integration`.

## Artifact paths and hashes

Bundle dir: `$HOME/.guard-build/artifact/bundle/`
Archive: `$HOME/.guard-build/artifact/hydra-core-guard-candidate-FINAL-9127b193d699.tar.gz`
(`9127b193d6996ff20bee51181f9246a781c215ef88c748312f4c6987147c8673`, 12 154 350 B, 12 entries).
Prior archives are retained as **historical** (not deploy candidates):
`…-P2.tar.gz` (`65a8e0ec…`, superseded by the README fix) and
`…-PRE-P2-superseded-2d2ff06d.tar.gz` (`2d2ff06d…`).

**Repack provenance (final):** this archive differs from `-P2` by exactly **two members** —
`README.md` (`963076c63268d3112498d5d1b42b3238ca311f7b051c20f9c52ce2f3c9abdfcc`) and the regenerated
`SHA256SUMS` (`5678b3355105188d9b9946b886e158cc21a029b53d3047086863cb6bc16d212d`). The **binaries,
approved Rust source, guard example config (`d57660d2…`) and both unit files are unchanged**
(Core `db59dfc9…`, Guard `16ca775f…`, embedded object `56585906…`). No rebuild was performed.

| File | sha256 | size |
|---|---|---|
| `bin/hydra-core` | `db59dfc92724a09f6a7883f09141cc3ea83b487099e1c347eeeec0e9b0e0612a` | 23 691 672 |
| `bin/hydra-guard` | `16ca775f1c53d211d95c835a7b57abe45fbda92ada3c8679707e6d0b92ca7503` | 6 057 344 |
| `config/guard.example.toml` | `d57660d21a4776b8afdeedfc49fffa0ba98a424d5c0da0db170ac230737fcbea` | — |
| `config/operations.example.json` | `bb1ce69357163a6de1ec98d3cbb0578f8d0d2542d313e789fbdd8d0ab127f9ec` | — |
| `systemd/hydra-guard.service` | `8c306c90c97d7db3f49d6b5ef885a11f396f26979c91497076370cc4bd74ea61` | — |
| `systemd/hydra-core-guard.service` | `a164d0a8a398867bb2f3adaa6759d26b88860c1fddb29cfb6fed145c55c77023` | — |
| `README.md` | `963076c63268d3112498d5d1b42b3238ca311f7b051c20f9c52ce2f3c9abdfcc` | — |
| `SHA256SUMS` | `5678b3355105188d9b9946b886e158cc21a029b53d3047086863cb6bc16d212d` | — |

Both binaries: `ELF 64-bit LSB pie, x86-64`, dynamically linked, `interpreter /lib64/ld-linux-x86-64.so.2`,
stripped, `for GNU/Linux 4.4.0`.

## Loose load-test Guard (NOT a release artifact)

Built after kernel delta review #4 so the diagnostic load-only gate has a Guard
binary that embeds the reviewed object. It is **not** packaged, **not** a
candidate and **not** deployed; it is staged loose for the operator.

| Item | Value |
|---|---|
| path | `$HOME/.guard-build/artifact/guard-kernel-loadtest-7c49999eb4d9/hydra-guard` |
| SHA-256 | `7c49999eb4d9a1618e3be4ebd0684139b00af78d4ce1614d9318111cb314c286` |
| size | 6 058 800 B |
| embedded object | `ff02c40cd75917720ccc6d08aa2ccb334282710d837f7dc439357a8349fcc94d`, 172 408 B at offset 488390 |
| max GLIBC | 2.34 (`libgcc_s.so.1`, `libm.so.6`, `libc.so.6`, `ld-linux-x86-64.so.2`) |
| build | `cargo build -p hydra-guard --features kernel --release --offline`, `CARGO_TARGET_DIR=$HOME/.guard-build/artifact-refresh-20261204/target` |

Provenance: `PROVENANCE.txt` beside the binary. The bytes are a static identity
claim only — the binary was not executed here.

## Loose load-test Core (2026-12-05, Guard capture-ingest fix)

Built for the Core-only `CaptureSession` fix (DECISIONS044) that lets the shared durable consumer
speak `hydra.guard.v1.GuardTelemetry` on the Guard socket instead of the hard-wired Proxy contract.
It is **not packaged, not a candidate and not deployed**. The FINAL tarball above remains
**obsolete for load testing** and is preserved unchanged as the historical packaging record.

| Item | Value |
|---|---|
| path | `$HOME/.guard-build/core-ingest-fix-20261205/target/release/hydra-core` |
| SHA-256 | `0ab8fcb256ec8aa1ec0a01b309aa353d82219fb4fe8e20ddbc05ef272d2e9250` |
| size | 23 733 912 B |
| max GLIBC | 2.39 |
| source identity | `HEAD 11cb3d6` + dirty working tree (233 pre-existing entries preserved), DECISIONS044 |
| build | `cargo build -p hydra-core --release --offline`, `CARGO_TARGET_DIR=$HOME/.guard-build/core-ingest-fix-20261205/target` |
| toolchain | `rustc 1.100.0 (0ef1bc386, 2026-11-09)` / `cargo 1.100.0` (pinned 1.99.0 not active here, same as every prior run) |
| Guard / object / helper / config | unchanged and byte-identical: `7c49999e…` / `ff02c40c…` / `7e2214ba…` / `d57660d2…` |

Provenance is a static identity claim only: incremental release build in a dedicated target
directory, no clean-build or byte-reproducibility claim, and the binary was **not executed** here.
The new Core's static probe (embedded gRPC paths) is recorded in
`/tmp/opencode/core-guard-ingest-fix-20261205/report.md`.

## UDP + stale-epoch TEST staging (2026-12-05, current for the Team1 crash validation)

The reviewed UDP datagram-boundary fix and Guard stale-epoch fix are built into
one new kernel-feature Guard and staged for the **Team1 TCP/UDP crash
validation**. This is an **approved bounded-validation TEST artifact**, **not a
production release**; production release remains **BLOCKED** on TB-02b. The
capture-fixes staging below is retained as historical (Guard `4438e6f0…`).

| Item | Value |
|---|---|
| root | `$HOME/.guard-build/artifact/udp-epoch-20261205/` |
| `bin/hydra-guard` | `6f835ffa65c1eafaceb5d00140fa3e812cf85bfb0691e7162307a2e6a81203dd`, 6 075 760 B, GLIBC 2.34 |
| embedded object | `013e95e4…`, 182 368 B at offset 495225; `cmp` identical to the promoted object |
| reviewed sources | `flows/table.rs` `b9ebb8ea…`, `flows/tests.rs` `1e83624b…`, `grpc/telemetry.rs` `89dd4723…`, `grpc/tests.rs` `d00d3e3e…` |
| `bin/hydra-core` | `89f41a8c…`, 23 741 976 B — byte-identical unchanged copy |
| `config/guard.example.toml` | `705c8eda…`, 4 498 B — unchanged |
| `bin/guard-load-only` | `6c1d94da…`, 967 560 B, GLIBC 2.34 — unchanged v4 |
| build | `cargo build -p hydra-guard --features kernel --release --locked --offline` in a fresh isolated target; kache bypassed; no network fetch |
| runtime | TCP/UDP on the new Guard **NOT RUN**; TB-02b restart **NOT RUN** |

## Capture-fixes consolidated staging (2026-12-05, historical after the UDP+stale-epoch TEST pin)

> Retained for the run-6/run-7 capture-fixes identity (Guard `4438e6f0…`); not
> current for the Team1 crash validation.

| Item | Value |
|---|---|
| root | `$HOME/.guard-build/artifact/capture-fixes-20261205/` |
| `bin/hydra-guard` | `4438e6f0e9835f8c61fe57c8a070b0b0e6bb81f1c0c22451d76512e9664e556f`, 6 075 872 B, GLIBC 2.34 |
| embedded object | `013e95e4…`, 182 368 B at offset 495278; `cmp` identical to the reviewed candidate |
| `bin/hydra-core` | `89f41a8c996d45a282c3cda2414f89b7e33ad03f99c9a02877247f9eb52ae6bd`, 23 741 976 B, GLIBC 2.39 |
| `config/guard.example.toml` | `705c8eda7a4b55cd936cf4292d0cbef5671d3eda45b993954bf45d6f47476e33`, 4 498 B |
| `guard-load-only/guard-load-only-v4-6c1d94da3b30` | `6c1d94da3b3063c3920d4726717e1944877d29f2b3c1612e3bda86e934eee1e2`, 967 560 B, GLIBC 2.34 |
| `testbin/hydra_core-df334fa627298f6b` | `1a02740d1a7b7e278f469ab02266b1ed30b84cfed8676b7a2d5dbc0295e43bed`, 484 423 872 B, GLIBC 2.39; four wire tests compiled, **NOT RUN** |
| build | Guard: `cargo build -p hydra-guard --features kernel --release --offline` in a fresh isolated target; Core/probe as recorded in their build reports |

Provenance: `PROVENANCE.txt` beside the tree. Static identity only; no binary
was executed and no verifier/attach/capture claim is made.

## Build commands and results

| Step | Command | Exit | Notes |
|---|---|---|---|
| frontend | `cd frontend && bun run build` (bun 1.4.5; runs `vue-tsc --noEmit && vite build`) | 0 | `dist` deterministic: tree sha256 `a0751c60…` before == after; 41 files, 1 682 512 B |
| core | `cargo build -p hydra-core --release --offline` | 0 | 3 m 28 s |
| guard+kernel | `cargo build -p hydra-guard --features kernel --release --offline` | 0 | 1 m 30 s |

Logs: `$HOME/.guard-build/artifact/build-core.log`, `build-guard-kernel.log`.

## Guard embeds the approved kernel object — statically proven (no execution)

- Build script stdout (observed): `cargo:rustc-env=HYDRA_GUARD_EBPF_SHA256=56585906e244a03209a4579652ad156abae6ef948adacad85734566076c3967f`.
- Static byte extraction: located the embedded 171008-byte object window in `bin/hydra-guard` and
  hashed it → `56585906e244a03209a4579652ad156abae6ef948adacad85734566076c3967f` — **matches the
  approved object**. (The runtime `GuardStatus.kernel_object_sha256` is computed from these embedded
  bytes, not from a file.)
- `target/generated/hydra-ebpf/guard-ebpf.o` was `56585906…`/171008 B before and after the build.

## Source identity (dirty-tree manifest)

- Candidate source manifest (sha256 of every `.rs/.sql/.proto/.yaml` in the involved crates +
  `Cargo.toml/lock` + frontend `dist`): `$HOME/.guard-build/artifact/manifest-candidate-source.txt`.
- Re-hashed after both builds: **identical** (no source drift during build):
  `manifest-candidate-source-postbuild.txt`.
- Frontend source manifest: `manifest-frontend-src-pre.txt`.
- This is **not** a Git release tag: HEAD `11cb3d6` is the base; the tree is dirty. The manifest is
  the authoritative source identity.

## Dynamic-link compatibility (read-only, no `ldd` execution)

| Binary | NEEDED | max GLIBC symbol |
|---|---|---|
| `hydra-core` | libgcc_s.so.1, libm.so.6, libc.so.6, ld-linux-x86-64.so.2 | **GLIBC_2.39** |
| `hydra-guard` | libgcc_s.so.1, libm.so.6, libc.so.6, ld-linux-x86-64.so.2 | **GLIBC_2.34** |

**Compatibility unknown (must verify on the VM, not runnable here):** the preflight
(`docs/team1-guard-capability-preflight.md`) shows systemd `255.4-1ubuntu8.18` + kernel
`6.8.0-149-generic`, i.e. **Ubuntu 24.04 (glibc 2.39)** — which would satisfy both binaries
(`hydra-core` is exactly at the 2.39 boundary). This is **inference, not an observed `getconf
GNU_LIBC_VERSION`**; if team1 were Ubuntu 22.04 (glibc 2.35) `hydra-core` would fail to start. The
operator must confirm `ldd`/`getconf GNU_LIBC_VERSION` on the VM before the load test. No
compiler/toolchain is installed on the VM (binaries are prebuilt here).

## Config / privileges

- **Core**: unprivileged; no `CAP_BPF`/`CAP_NET_ADMIN`; owns SQLite; loopback API.
  `SupplementaryGroups=hydra-guard` only so Core can traverse the `0750` Guard runtime directory and
  connect to the `0660` socket (see P1 below) — no kernel capabilities and no Guard DB access.
- **Guard**: `AmbientCapabilities=CAP_BPF CAP_NET_ADMIN`, `CapabilityBoundingSet=CAP_BPF
  CAP_NET_ADMIN` only; no `CAP_SYS_ADMIN`; no Proxy; no Core DB/auth.
- `inspection_mode = "observe"` only; `strict_response`/`fast`/`shadow` unavailable in this build.
- Mirroring **disabled by default**, metadata-only; collector allowlist empty unless an operator
  approves specific collectors. No HTTP path widens the allowlist.
- Two processes only (Core + Guard); no Proxy. No production ports/listeners/interception changed.

## Artifact-review findings mapping (P1/P2/P3/P5)

Review: [`docs/guard-release-artifact-review.md`](guard-release-artifact-review.md)
(APPROVE_ARTIFACT_FOR_ISOLATED_LOAD_TEST; binary integrity verified).

| ID | Owner | Fix |
|---|---|---|
| **P1** (Important, two-process) | **Core/integration (done)** | The bundle Core unit `systemd/hydra-core-guard.service` now sets `SupplementaryGroups=hydra-guard`, so Core traverses the `0750` `/run/hydra-guard` directory and connects to the `0660` socket. No kernel caps, no Guard DB access. The README instructs the operator to resolve the real Core uid (`id -u hydra-core`) into `allowed_core_uid` and to verify group membership read-only before start; directory perms are not chmod'd world-writable. The repo `deploy/systemd/hydra-core.service` (proxy-era, unmodified user work) is not the Guard bundle unit. |
| **P2** (must fix) | **Guard owner (done, frozen)** | `config/guard.example.toml` frozen at sha256 `d57660d2…`: the stale `673fcf7…` pin is gone (replaced by a reviewed-artifact placeholder, not a hardcoded hash) and the UID example is a clear "set the actual `id -u hydra-core`" instruction. Verified by hash + TOML parse before copy; repacked into the P2 archive. |
| **P3** (runtime prep) | **Core README (done) + Guard config (done)** | README requires the operator to set `allowed_core_uid` to the actual `id -u hydra-core` (no assumed 995), matching the uid Core runs as. Group access is via the unit's `SupplementaryGroups=hydra-guard` applied by systemd at start — **not** a persistent `usermod`; verify read-only with `getent group hydra-guard` + `systemctl show hydra-core-guard.service -p SupplementaryGroups` (`id -Gn` may not list it, which is expected). |
| **P5** (doc nit) | **Core README (done)** | README clarifies Core listens on plain HTTP loopback (`127.0.0.1:8080`, `--origin https://localhost:8080`); TLS is not handled by Core in this bundle and terminates at a fronting reverse proxy if needed; TLS private keys are not included. |

`systemd-analyze verify systemd/hydra-core-guard.service` (static, no execution) parses clean and
only reports the expected missing `/usr/local/bin/hydra-core` on the build host.

## Bundle safety

The archive contains only `bin/`, `config/` (non-secret examples), `systemd/`, `README.md`,
`SHA256SUMS`. It does **not** include the Core SQLite DB, JWT/auth keys, TLS material, real collector
credentials, spool/capture data, private evidence, or `.git`. It is not the whole workspace.

## NOT RUN (no pass claimed)

Two-process Core+Guard smoke; eBPF load / verifier / TCX attach / `TCX_NEXT`; UDP 0/4-byte and TCP
byte-integrity; capture loss/saturation; mirror collector/archive live; SIGKILL cleanup;
upgrade-in-place; any `/tmp` quota or network job; VM `ldd`. Privileged/network checks run only on
team1 under operator authorization. No SSH/VM/process/privilege/Git commit/push/subagent was used.

## Pre-existing known item (not a release blocker)

Repeated *rejected-apply* history cadence (a permanently rejected config re-issues the apply and
appends a history row per tick; bounded to 200) remains a known minor, tracked, with no runtime claim.

## Verdict

Build + static artifact inspection are **green** on the approved frozen source. This is a **candidate
bundle**, not a deployment approval. Packaging/loading on team1 is a separate operator-authorized
step after this artifact verification and the final review sign-off.
