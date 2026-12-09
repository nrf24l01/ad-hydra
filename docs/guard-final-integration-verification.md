# Guard final integration verification (candidate)

**Status:** candidate evidence, **NOT release approval**. Static / non-network verification of the
frozen Core mirroring candidate (B1 closed, B2/B3 repaired). Runtime gates remain **NOT RUN**.
This snapshot is **historical**: it predates the B5 kernel fix, so the object identity it records is
superseded. See §6 for the current identity.

**Baseline commit:** `11cb3d6` (all reviewed files are uncommitted working-tree state).
**Kernel object at the time of this snapshot:** `56585906e244a03209a4579652ad156abae6ef948adacad85734566076c3967f`
(171008 B), verified unchanged before/after. **Now DO NOT LOAD** — the team1 verifier rejected it
(B5); superseded by the reviewed `ff02c40c…` (§6).
**Environment:** system `rustc`/`cargo` 1.100.0 (the pinned `rust-toolchain.toml` 1.99.0 is not active
here — `rustup` is absent; this is consistent with every prior run in this environment).
`CARGO_TARGET_DIR=$HOME/.guard-build/integration`, `TMPDIR=$HOME/.guard-build/tmp`, `--offline`.
Logs under `$HOME/.guard-build/integration/*.log`.

## 1. Source hash manifest (relevant candidate files)

Pre-fix manifest: `$HOME/.guard-build/integration/candidate-manifest-pre.txt`.
Post-fix manifest: `$HOME/.guard-build/integration/candidate-manifest-post.txt`.

The **B2/B3 fix changed exactly four files** (pre → post sha256):

| File | pre | post |
|---|---|---|
| `apps/hydra-core/src/modules/mirroring/repository.rs` | `cd126e34…2ea40` | `cd39df57…5cb77` |
| `apps/hydra-core/src/modules/mirroring/service.rs` | `18d1fd1a…5622c` | `e405c03e…bd639` |
| `apps/hydra-core/src/modules/mirroring/service/tests.rs` | `be3e9dd0…6a031` | `a5baa563…105a1` |
| `apps/hydra-core/src/infrastructure/guard_client/reconcile.rs` | `8f4cf9e4…bc7a4` | `04a9550f…6cccf` |

Unchanged by the fix (so the earlier whole-check evidence still applies to them): `dto.rs`, `http.rs`,
`mod.rs`, `api/guard.rs`, `guard_client/{mod,tests}.rs`, `migrations/0034_*`, `hydra-wire/*`,
`contracts/*`, `contracts/openapi.yaml`. **No DTO/schema/HTTP change** — the frontend contract is
unchanged; the B2 fix makes the already-shipped `applied >= desired` badge render "Pending apply"
truthfully by clearing the stale `applied_revision`.

## 2. Commands, exit codes, counts

| Check | Command | Exit | Result |
|---|---|---|---|
| fmt | `cargo fmt --all -- --check` | 0 | 0 diffs |
| check | `cargo check --workspace --all-targets --offline` | 0 | 0 errors |
| clippy | `cargo clippy --workspace --all-targets --offline -- -D warnings` | 0 | 0 errors (only pre-existing protocol-sdk/runtime manifest lint-gap warnings) |
| contracts | `sh scripts/check-contracts.sh` (protoc 36.1; both protos `--include_imports`; OpenAPI diff; `check-architecture.py`) | 0 | protobuf descriptors OK, OpenAPI snapshot in sync, dependency boundaries OK |
| frontend gen | `python3 scripts/generate-frontend.py --check` | 0 | generated types/ops in sync (incl. `has_enabled_policy`, `LimitsView`) |
| kernel feature | `cargo build -p hydra-guard --features kernel --offline` (after `cargo clean -p hydra-guard`, object+digest touched) | 0 | build script exported `HYDRA_GUARD_EBPF_SHA256=56585906…` (observed in `…/hydra-guard/*/run/stdout`); artifact dep-info embeds `target/generated/hydra-ebpf/guard-ebpf.o` — the **new** object, not a cached old one |

### Per-crate NON-NETWORK unit tests (`--lib`)

| Crate | Passed | Failed |
|---|---|---|
| hydra-domain | 52 | 0 |
| hydra-wire | 44 | 0 |
| hydra-capture | 76 | 0 |
| hydra-ebpf-common | 19 | 0 |
| hydra-compression | 8 | 0 |
| hydra-rewrite | 5 | 0 |
| hydra-filter-engine | 4 | 0 |
| hydra-protocol-sdk | 0 | 0 |
| hydra-protocol-runtime | 97 | 0 |
| hydra-core | **488** (1 ignored) | 0 |
| hydra-proxy | 327 (1 ignored) | 0 |
| hydra-guard (default) | 249 | 0 |

`hydra-core` mirroring subset: **35/35** (was 31; +3 B2/B3 regressions +1 approve-gap test). `guard_client`: 9/9.

## 3. B2/B3 repair summary (this delta)

- **B2 (Important):** a suspended (de-authorized collector) policy kept `applied_revision ==
  desired_revision`, so the shipped UI showed "Applied / On" for a copy the Guard had cleared.
  Fixed by capturing the **immutable omitted identities** (id + desired token) from the same atomic
  snapshot at **send** time (`snapshot_with_omitted`) and, in the successful clearing ACK
  transaction, `UPDATE … SET applied_revision=NULL WHERE id=?1 AND desired_revision=?token`. The
  exact-version guard means a stale ACK never clears a newer version, and a concurrent edit/reapprove
  is not clobbered. Tests: `suspended_policy_reports_no_applied_revision`,
  `stale_ack_does_not_clear_a_newer_version`.
- **B3 (Minor):** the suspension status row was written every 2 s tick, flooding the 200-row history
  in ~7 min. Fixed: the suspension row is now written only **while an apply is pending** (after the
  `needs_apply` gate, so a successful clearing is never contradicted), deduped by
  `(revision, code)` via `Repository::latest_status`, with a distinct `collector_suspended` code (not
  "failed apply"). No new unbounded in-memory state. Test: `suspension_status_is_deduped`.

## 4. Local execution restriction — compliance and NOT RUN

The work window forbids starting Hydra/Guard/help/server/socket listeners/fixtures/network/e2e/
capture tests. The root `tests/` harness (`e2e`, `network`, `performance`, `compatibility`,
`diagnostics`, `sandbox`, `fixtures`) is **not a workspace member**, so `cargo test --workspace`
does not discover it; the `--lib` runs above execute hermetic in-process unit tests only (temp-dir
SQLite / in-memory scaffolding — the same basis as the accepted 484/327 baselines).

**NOT RUN (runtime / privileged — no pass claimed):** Core+Guard two-process smoke; eBPF load /
verifier / TCX attach / `TCX_NEXT`; UDP 0-byte / 4-byte / TCP byte-integrity; loss / saturation;
mirror collector / archive live; SIGKILL cleanup; upgrade-in-place; any `/tmp` quota or network job.
No SSH/VM/process/privilege/Git commit/push/subagent was used. No release artifact was built or
deployed.

## 5. Verdict

Static / non-network candidate checks are **green** on the frozen Core B1/B2/B3 source. This is
**candidate evidence, not release approval**; the runtime gates above remain open and must run on the
authorized team1 VM after the final review sign-off.

## 6. Refresh after kernel delta review #4 — 2026-12-04 (static only)

The kernel object was replaced after B5. This section records the refreshed identity; it does **not**
re-score §1–§5, which stay as they were observed.

| Item | Value |
|---|---|
| reviewed kernel object | `ff02c40cd75917720ccc6d08aa2ccb334282710d837f7dc439357a8349fcc94d`, 172 408 B |
| approval scope | kernel delta review #4: **FOR LOAD TEST ONLY** (`docs/guard-kernel-review.md`) |
| source bundle | `57e0747f6142ffc110139d38dfe309007e0080bf963e0b1941d7aad88d4f35cc` |
| load-test Guard binary | `7c49999eb4d9a1618e3be4ebd0684139b00af78d4ce1614d9318111cb314c286`, 6 058 800 B |
| embedded object | offset 488390, 172 408 B, `ff02c40c…`; `cmp` against the checkout object: identical |
| load helper v3 | `7e2214ba67c64e6744d2bd040f0b3199ab69b55ea44a848bcdaadc7d3895e7b4`, 967 064 B, GLIBC 2.34 |
| Core binary | `db59dfc92724a09f6a7883f09141cc3ea83b487099e1c347eeeec0e9b0e0612a` (unchanged) |
| example config | `d57660d21a4776b8afdeedfc49fffa0ba98a424d5c0da0db170ac230737fcbea` (unchanged) |

Refresh build (static evidence, no execution):

| Check | Command | Exit | Result |
|---|---|---|---|
| kernel feature | `cargo build -p hydra-guard --features kernel --release --offline` with `CARGO_TARGET_DIR=$HOME/.guard-build/artifact-refresh-20261204/target` | 0 | build-script stdout exported `cargo:rustc-env=HYDRA_GUARD_EBPF_SHA256=ff02c40c…c94d` |
| embedded bytes | `embed_object.py list/extract` + `cmp` | 0 | one `EM_BPF` object, 172 408 B, `ff02c40c…`, byte-identical to the checkout object |
| helper v3 | `cargo build --release --offline` in `tests/operator/guard-load-only` | 0 | `7e2214ba…`, 967 064 B, GLIBC 2.34, x86_64 |
| harness suites | `test_shell.sh`, `test_load_report.py`, `test_verify.py`, `test_secret.py`, `selftest.py`, `cargo test` (helper) | 0 | 115 / 16 (67) / 11 / 2 / 4 checks; 18 helper tests |

Toolchain disclosure unchanged: `rustc 1.100.0 (0ef1bc386)` / `cargo 1.100.0`; the pinned
`rust-toolchain.toml` 1.99.0 is not active in this environment and `rustup` is absent. No binary
reproducibility is claimed.

**Still NOT RUN:** verifier load of `ff02c40c…`, TCX attach/chain, capture, byte integrity, preview
boundaries, `SIGKILL` cleanup, saturation, mirroring, upgrade-in-place, production readiness. The
FINAL tarball `9127b193…` remains obsolete for load testing because its Guard embeds the rejected
`56585906…`.

## 7. Core capture-ingest fix refresh — 2026-12-05 (static only)

The Core-only `CaptureSession` seam fix (DECISIONS044) changes the Core binary; nothing else in
this document is re-scored. §1–§6 stay as observed. The Guard, kernel object, helper and example
config are unchanged and byte-identical.

| Item | Value |
|---|---|
| Core binary | `0ab8fcb256ec8aa1ec0a01b309aa353d82219fb4fe8e20ddbc05ef272d2e9250`, 23 733 912 B, GLIBC `2.39` |
| Core source | `HEAD 11cb3d6` + dirty tree (233 pre-existing entries preserved) |
| build | `cargo build -p hydra-core --release --offline`, `CARGO_TARGET_DIR=$HOME/.guard-build/core-ingest-fix-20261205/target` (incremental; no clean-build claim) |
| load-test Guard binary | `7c49999e…` (unchanged) |
| embedded object | `ff02c40c…`, 172 408 B (unchanged) |
| load helper v3 | `7e2214ba…` (unchanged) |
| example config | `d57660d2…` (unchanged) |

Active pins updated: `tests/operator/guard-team1/driver.sh` `APPROVED_CORE_SHA` and the README
default-hash text. The FINAL tarball `9127b193…` remains obsolete for load testing (its Guard
embeds the rejected `56585906…`).

**Still NOT RUN:** the new Core was not executed; TCX attach/chain, capture, byte integrity,
preview boundaries, `SIGKILL` cleanup, saturation, mirroring, upgrade-in-place and production
readiness remain open. Runtime acceptance for the new Core pin is a separate authorized team1 task.


## 8. Capture-fixes consolidated refresh — 2026-12-05 (static only)

> Historical after the UDP + stale-epoch Guard **TEST** pin (Guard `6f835ffa…`,
> same object `013e95e4…`). This §8 records the capture-fixes Guard `4438e6f0…`
> identity; it is not the current test pin. Production release remains blocked
> on TB-02b.

The kernel egress fix (delta review #5) and the Core F-A identity fix are staged
together. This section records the refreshed identity; §1–§7 stay as observed.

| Item | Value |
|---|---|
| reviewed kernel object | `013e95e4b61d0f7d8c5cdee698c56b7b9c28767a08e0d8fac2af096b36dab410`, 182 368 B |
| approval scope | kernel delta review #5: **FOR LOAD TEST ONLY** (`docs/guard-kernel-review.md`) |
| source bundle | `8c43b9fb3acb5f9ce7e5b60aa7dc7a265a02ee45104c89900e2b033918cf3661` |
| kernel Guard binary | `4438e6f0e9835f8c61fe57c8a070b0b0e6bb81f1c0c22451d76512e9664e556f`, 6 075 872 B |
| embedded object | offset 495278, 182 368 B, `013e95e4…`; `cmp` against the promoted checkout object: identical |
| load helper v4 | `6c1d94da3b3063c3920d4726717e1944877d29f2b3c1612e3bda86e934eee1e2`, 967 560 B, GLIBC 2.34 |
| Core binary | `89f41a8c996d45a282c3cda2414f89b7e33ad03f99c9a02877247f9eb52ae6bd`, 23 741 976 B, GLIBC 2.39 |
| test binary (four wire tests compiled, NOT RUN) | `1a02740d1a7b7e278f469ab02266b1ed30b84cfed8676b7a2d5dbc0295e43bed`, 484 423 872 B, GLIBC 2.39 |
| example config | `705c8eda7a4b55cd936cf4292d0cbef5671d3eda45b993954bf45d6f47476e33`, 4 498 B |

Static checks: object promoted by atomic publication and re-hashed; Guard rebuilt
from those bytes and the embedded object extracted/`cmp`-identical; helper v4
pinned to the new object (old-object refusal RED→GREEN); `check-ebpf-b3.py` and
`check-ebpf-copy.py` pass; classifier/maps sections byte-identical to
`ff02c40c…`; kernel host tests 43/0 and ABI 19/0; harness suites green
(`test_shell` 166 checks, case-config 15, verify 18, load-report 16/67, secret 2,
selftest 4). Toolchain disclosure unchanged: host `rustc`/`cargo` 1.100.0; the
pinned 1.99.0 is not active here and `rustup` is absent.

**Still NOT RUN:** verifier load of `013e95e4…`, TCX attach/chain, capture, byte
integrity, preview boundaries, UDP, `SIGKILL` cleanup, saturation, mirroring,
upgrade-in-place, production readiness. The FINAL tarball remains obsolete and
was not repacked.
