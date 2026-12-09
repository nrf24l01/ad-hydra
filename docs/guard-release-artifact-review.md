# Guard release artifact — independent static verification

**Date:** 2026-12-04
**Reviewer:** independent subagent (static only; no artifact execution, no build)
**Scope:** `$HOME/.guard-build/artifact/` (archive, bundle contents, build logs,
manifests) and this document. No source, bundle, script, object or Cargo file was
modified; no binary, server, socket, network, eBPF or SSH action was performed.

## Verdict

**APPROVE_ARTIFACT_FOR_ISOLATED_LOAD_TEST** — artifact integrity, safety and
privilege shape are verified. **One Important runtime-prep blocker (P1) blocks
the two-process Core+Guard smoke, not the isolated Guard load test**, plus three
smaller must-fix items (P2–P4) listed below.

This approves *what the bytes are*, not that they run. Verifier load, TCX
attach, capture, mirroring and `SIGKILL` cleanup remain **NOT RUN**.

## Verified identity

| Item | Expected | Observed |
|---|---|---|
| archive `hydra-core-guard-candidate.tar.gz` | `2d2ff06d…a161829f4` | **match**, 12154334 B |
| `bin/hydra-core` | `db59dfc9…e0612a` | **match**, 23691672 B |
| `bin/hydra-guard` | `16ca775f…92ca7503` | **match**, 6057344 B |
| `config/guard.example.toml` | `37890f98…d61110a8` | **match** |
| `config/operations.example.json` | `bb1ce693…127f9ec` | **match** |
| `systemd/hydra-guard.service` | `8c306c90…bd74ea61` | **match** |
| `systemd/hydra-core-guard.service` | `59fda7ca…68be1535` | **match** |

Member hashes were computed by streaming members out of the archive
(`tar -xzOf … | sha256sum`), not from the bundle directory, and independently
agree with the bundled `SHA256SUMS` and with `docs/guard-release-artifacts.md`.

## Archive safety

12 entries = 4 directories + 8 files, all unique, no PAX/global headers, all
owned `0/0`, dirs `0755`, binaries `0755`, configs/units `0644`.

- No absolute paths, no `..` component, no symlink/hardlink/device/FIFO entry
  (`tar -tv` shows only `-` and `d`).
- No `.git`, SQLite DB, `.pem`/key material, JWT/auth secret, spool, capture
  history, mirror archive, `.env` or evidence file by name or by content.
- Largest members are the two binaries; the only non-binary payload is 4 small
  text files (README, example config, example operations, two units).

## Embedded kernel object — statically proven

Exactly one `EM_BPF` ELF exists in the whole binary (offset `0x773c6`), it is
171008 bytes, and it is byte-identical to the approved object:

```
56585906e244a03209a4579652ad156abae6ef948adacad85734566076c3967f
```

`hydra-core` contains zero occurrences of that object (whole or 4 KiB prefix).
The guard build-script stdout in
`$HOME/.guard-build/integration/*/build/hydra-guard/*/run/stdout` exports
`cargo:rustc-env=HYDRA_GUARD_EBPF_SHA256=56585906…` and declares
`rerun-if-changed` on both the object and its `.sha256`, so a stale cached
object cannot satisfy the build silently. The repository object was still
`56585906…`/171008 B after the build.

## Binary properties (readelf only, nothing executed)

Both: ELF64 LSB **PIE** (`DYN`), x86-64, dynamically linked,
`/lib64/ld-linux-x86-64.so.2`, **stripped** (no `.symtab`/`.debug_info`),
`.note.ABI-tag` = Linux 4.4.0, **no RPATH/RUNPATH**. NEEDED set is only
`libgcc_s.so.1`, `libm.so.6`, `libc.so.6`, `ld-linux-x86-64.so.2`.

Max versioned symbol: **GLIBC_2.39 (hydra-core)**, **GLIBC_2.34
(hydra-guard)** — matches the source doc. Consequence: Core requires a host
glibc ≥ 2.39; team1 is inferred to be Ubuntu 24.04 (2.39) from the preflight,
but this is **not observed** and `hydra-core` sits exactly on the boundary. A
22.04 host (2.35) would start Guard and fail Core.

## Privilege and default-config audit

- **Guard unit:** `AmbientCapabilities=CAP_BPF CAP_NET_ADMIN`,
  `CapabilityBoundingSet=CAP_BPF CAP_NET_ADMIN` only — no `CAP_SYS_ADMIN`,
  `NoNewPrivileges=true`, `ProtectSystem=strict`, `ProtectHome`,
  `PrivateTmp`, `PrivateDevices`, `ProtectKernelTunables/Modules/ControlGroups`,
  writable roots only `/var/lib/hydra/guard` and `/run/hydra-guard`. That is the
  correct minimal set for load + TCX attach on ≥6.6 (load needs `CAP_BPF`,
  attach needs `CAP_NET_ADMIN`).
- **Core unit:** no `AmbientCapabilities`, no `CapabilityBoundingSet` →
  unprivileged; listens on `127.0.0.1:8080` only; owns SQLite under
  `/var/lib/hydra/core`. No kernel capability string appears in either binary.
- **Defaults:** `inspection_mode = "observe"` only; `[mirror] enabled = false`;
  `mirror_allowlist.collectors = []`, `lab_mode = false`; capture enabled but
  observation-only; no service-port, interception or routing change; Guard never
  opens the service port. No Proxy process in the bundle.
- Guard state/spool/history/mirror paths all sit under `/var/lib/hydra/guard`,
  matching `StateDirectory` and `ReadWritePaths`; Core DB/key under
  `/var/lib/hydra/core`, matching its `StateDirectory`.

## Findings

**P1 — Important (runtime prep, two-process only). Core cannot reach the Guard
socket with the shipped pair.** Guard's `RuntimeDirectoryMode=0750` creates
`/run/hydra-guard` owned `hydra-guard:hydra-guard`; the Core unit runs as
`hydra-core:hydra-core` and sets no `SupplementaryGroups=`. Directory search
permission is therefore absent and `connect()` to
`/run/hydra-guard/guard.sock` fails with `EACCES` even though the socket is
`0660` and `allowed_core_uid` is set. Fix by adding `hydra-core` to the
`hydra-guard` group in `/etc/group` (systemd initializes supplementary groups
for `User=`) or by adding `SupplementaryGroups=hydra-guard` to the Core unit;
the README install steps currently mention neither. This does not affect the
isolated Guard load test.

**P2 — Must fix before any operator copies the example.** `guard.example.toml`
still carries a commented
`expected_object_sha256 = "673fcf7bbda238f6caea4db50b16c1dff592dea8ddf87270842e3885bc158a57"`,
i.e. the **blocked** object that must never load. It is inert while commented
and fails closed if uncommented (the binary embeds `56585906…`, so the check
would refuse to load), but it is a stale reference to a forbidden artifact.
Update it to `56585906…` or drop the line.

**P3 — Runtime prep.** `allowed_core_uid = 995` is a concrete guess in the
example. The operator must confirm the real `hydra-core` uid on the VM, or the
Guard socket will refuse Core.

**P4 — Minor hygiene.** `hydra-guard` embeds five absolute build paths
(`/home/Technik12345/.guard-tools/cargo-home/registry/src/.../aya-ebpf-0.3.0/...`)
as panic-location strings. No secret is exposed, but the build user's home and
toolchain layout leak into the binary. Cosmetic for a lab artifact; worth
remapping for any wider distribution.

**P5 — Documentation nit.** README step 6 says to provision "the JWT key + TLS
cert/key as the units expect", but neither unit references a TLS certificate
(Core listens on plain HTTP loopback with `--origin https://localhost:8080`).
Clarify that TLS terminates elsewhere or drop the TLS mention.

## Toolchain / reproducibility honesty

Confirmed: repo `rust-toolchain.toml` pins `1.99.0`, but the actual build used
`rustc 1.100.0 (0ef1bc386 2026-11-09)` / `cargo 1.100.0` (Arch packaged), and
`rustup` is absent, so the pin is **not enforced**. `docs/guard-release-artifacts.md`
states this explicitly and neither document claims bit-for-bit reproducible
binaries (only that the frontend `dist` tree hash was equal before/after, which
is a narrower claim). 1.100.0 is a stable release, so the "Rust stable"
requirement holds; the mismatch with the 1.99.0 pin is disclosed, not hidden.
The source manifest is identical pre/post build
(`50eed3148049ac027d7de52e5a52d3f9de50d3bb994d495cc38c82cc0c4fc698`), so no
source drift occurred during the build.

## NOT RUN — no pass claimed

Verifier load, program attach, TCX chain behaviour, 0/4-byte UDP and TCP
byte-integrity, capture loss/saturation, mirror collector/archive, `SIGKILL`
cleanup, upgrade-in-place, two-process smoke, VM `ldd`/`getconf`, and any
network or `/tmp` job. Static inspection of an ELF is not evidence that the
kernel verifier accepts the embedded program.

## Conditions

1. Isolated Guard load test may proceed on team1 with this archive after the
   operator confirms glibc ≥ 2.39 for Core (Guard alone needs only 2.34).
2. Before the two-process smoke, resolve **P1** and **P3**, and update **P2**.
3. This review authorizes nothing on the VM by itself: attachment, capture,
   mirroring and cleanup gates stay open and operator-authorized.
