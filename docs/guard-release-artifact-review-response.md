# Guard release artifact — review response (P1/P2/P3/P5)

Response to [`docs/guard-release-artifact-review.md`](guard-release-artifact-review.md)
(**APPROVE_ARTIFACT_FOR_ISOLATED_LOAD_TEST** — integrity/safety/privilege shape verified; P1
blocks the two-process smoke). Scope: packaging + docs only; **no** approved Rust / lock / wire / DTO
change and **no binary rebuild**.

## What was fixed (Core/integration ownership)

- **P1 (Important, two-process) — Core could not reach the Guard socket.** The Guard runtime
  directory `/run/hydra-guard` is `0750` owned `hydra-guard:hydra-guard`, and the socket is `0660`, so
  a Core unit with no supplementary group could not `connect()` (`EACCES`). Fix in the bundle Core
  unit `systemd/hydra-core-guard.service`: added `SupplementaryGroups=hydra-guard`. Core joins the
  **existing Guard group** (no new group invented), gaining only directory-search + socket access.
  It still receives **no** kernel capabilities and **no** Guard-private DB access. Paired with Guard's
  `allowed_core_uid` check; the directory is **not** chmod'd world-accessible/writable.
  - The repo-tracked `deploy/systemd/hydra-core.service` is a proxy-era unit and unmodified user
    work; the Guard bundle ships its own `hydra-core-guard.service`, which is the one fixed here.
- **P3 (runtime prep) — placeholder UID.** The README now requires the operator to resolve the real
  Core uid (`id -u hydra-core`) into `allowed_core_uid` (no assumed 995), and to verify membership
  read-only before start (`id -Gn hydra-core | … grep -x hydra-guard`, `getent group hydra-guard`).
- **P5 (doc nit) — TLS mention.** README corrected: Core listens on plain HTTP loopback
  (`127.0.0.1:8080`, `--origin https://localhost:8080`); TLS is not handled by Core in this bundle and
  terminates at a fronting reverse proxy if needed; TLS private keys are not shipped.

## Peer-owned (now frozen, repacked)

- **P2 (must fix) — stale `expected_object_sha256 = 673fcf7…`** in `config/guard.example.toml` and its
  guessed UID example. The Guard owner froze a corrected example
  (`sha256 d57660d21a4776b8afdeedfc49fffa0ba98a424d5c0da0db170ac230737fcbea`): the stale pin is gone
  (replaced by a reviewed-artifact placeholder) and the UID is a clear "set the actual `id -u
  hydra-core`" instruction. Verified by hash + TOML parse before copying; repacked.
- **Note (peer driver docs):** `tests/operator/guard-team1/…` driver docs may still describe P1 as
  pending — it is fixed in this bundle. Not edited here (peer-owned); recorded in this response and
  in `docs/guard-release-artifacts.md`.

## Repack (final, after README doc-only fix M1/M2)

Final archive `hydra-core-guard-candidate-FINAL-9127b193d699.tar.gz`
(`9127b193d6996ff20bee51181f9246a781c215ef88c748312f4c6987147c8673`, 12 154 350 B, 12 entries).
It differs from the prior `-P2` archive by exactly two members — `README.md`
(`963076c6…`) and `SHA256SUMS` (`5678b335…`); binaries/config/units are unchanged (no rebuild).
**M1:** the README distinct-user install step now requires setting `socket_mode = 0o660` alongside
`allowed_core_uid` (the bundled example keeps the safe same-uid `0600`; `0o660` is not
world-accessible — zero other-bits). **M2:** the stale Core-unit hash `59fda7ca…` in the release doc
was corrected to the actual `a164d0a8…`.
Distinguishes **(a) binaries/approved source unchanged** (Core `db59dfc9…`, Guard `16ca775f…`,
embedded object `56585906…`) from **(b) deployment config changed** (Core unit + README + frozen
`guard.example.toml` `d57660d2…` + regenerated `SHA256SUMS`). Verified by extracting the tar and
comparing per-file checksums to the bundle (identical) and `sha256sum -c SHA256SUMS` (7 OK). The
earlier `2d2ff06d…` archive is retained as **historical/superseded**, not a deploy candidate.

## Static validation

`systemd-analyze verify systemd/hydra-core-guard.service` parses clean and reports only the expected
missing `/usr/local/bin/hydra-core` on the build host (no execution). No Hydra CLI, server, listener,
network, e2e, VM, SSH, or Git action was used.

## Unchanged / still open

- Binaries and approved source unchanged (no rebuild): the P1/P3/P5 delta is unit + README + docs.
- **glibc**: `hydra-core` requires GLIBC_2.39, `hydra-guard` 2.34 — team1 must confirm with
  `ldd`/`getconf` before the two-process smoke (inference from the preflight, not observed).
- **NOT RUN**: isolated load test, TCX attach, byte-integrity, capture loss, mirror live, SIGKILL
  cleanup, two-process smoke, VM link check. These remain operator-authorized, post-repack.
