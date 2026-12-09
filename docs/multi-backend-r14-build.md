# r14 — release build, packaging and static artifact audit

Date: 2026-12-03. **Built, packaged, preflighted and statically audited. NOT
authorised for execution.** No Hydra process, fixture, e2e, network, SSH, cgroup
write, commit or push was run. Gate 3 remains **FAILED at r12's 39.058 s**; r13 is
**UNMEASURED**; **r14 is NOT RUN**.

Source: frozen canonical
`760f02c5adbe605661fd3866cb94bb163af2d53d7faa7738636d7930c34facb0`, **553 inputs**
(r13 baseline `4700cb1a…`, 551). Approved by independent review
[`multi-backend-r14-code-review.md`](multi-backend-r14-code-review.md) —
**APPROVE BUILD**, no code blocker; the two bundle-evidence findings I1/I2 are closed
by [`multi-backend-r14-review-response.md`](multi-backend-r14-review-response.md).

> Self-reference note: this document is packaged **inside** the artifact, so it cites
> only the stable canonical source and binary digests. The artifact-level digests
> (`provenance.json`, `artifact-manifest.json`, stamp, source archive) live in
> `provenance.json` itself; the builder-handoff digest is external by design and is
> supplied out of band by the manager. None of those are repeated here, which keeps
> this file's own content from feeding a digest that names it.

## 1. Build

One authoritative fresh build of **both** binaries with the proven r13 recipe,
plain repo-pinned toolchain:

```
cargo build --locked --release --target x86_64-unknown-linux-musl \
    --manifest-path Cargo.toml -p hydra-core -p hydra-proxy
```

* Toolchain: repo-pinned **cargo 1.99.0 (5f94df478)** / **rustc 1.99.0 (b940084d7)**
  from `~/.rustup/toolchains/1.99.0-x86_64-unknown-linux-gnu/bin`. The host
  `/usr/bin/cargo` 1.100.0 was **not** used.
* Fresh `CARGO_TARGET_DIR=/home/Technik12345/.r14/hydra-r14-target-1.99`, on `/home`
  (≈1.0 TB free), **not** the 16 G `/tmp` tmpfs (user quota → `EDQUOT`).
* `TMPDIR=/home/Technik12345/.r14/tmp`.
* 15 variables unset: `RUSTFLAGS`, `CARGO_BUILD_RUSTFLAGS`, `RUSTC_WRAPPER`,
  `RUSTC_WORKSPACE_WRAPPER`, `CC`, `CXX`, `LD`, `AR`, `RANLIB`, `CFLAGS`, `LDFLAGS`,
  `CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER`,
  `CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_RUSTFLAGS`,
  `CC_x86_64_unknown_linux_musl`, `AR_x86_64_unknown_linux_musl`.
* **No** `-static`, **no** linker override, **no** musl-CC override.
* The user-level `~/.cargo/config.toml` sets `rustc-wrapper = "kache"` and
  `HOST_CC = "kache cc"`. It is **explicitly bypassed** via cargo `--config`
  (`build.rustc-wrapper=""`, `env.HOST_CC="cc"`, `env.HOST_CXX="c++"`,
  `env.CC_KNOWN_WRAPPER_CUSTOM=""`). `kache stats` are **byte-identical before and
  after** the build (`local 1228 / dup 62 / miss 1527`, `Hit rate 43.6%`), i.e. **zero
  cache activity**.

Result: **exit 0**, `Finished \`release\` profile` in **4m 06s**, canonical
`760f02c5…` identical **before and after**, no source swap, no old-revision reuse.

### Binaries

| | bytes | SHA-256 |
|---|---|---|
| `hydra-core` | 22,364,624 | `57fe3ef2cbee9df27a921815de2a0ddb317ef1b4ca350d3d0b79afe83db1d22e` |
| `hydra-proxy` | 12,900,064 | `a0879cb35d5ab9c3f323f76ace6b35b5014e7c86f009dd6f5cc529a2c58ed849` |

Both are x86-64 ELF `DYN` (static-pie) with `PT_DYNAMIC` and `.rela.dyn`, **no**
`PT_INTERP`, **no** `DT_NEEDED`.

**Proxy identity is the same bytes as r13 — stated exactly, not hidden.** The r14
source delta is **Core-only** (`consumer_probe.rs` and the Proxy tree are
byte-identical), so a deterministic build reproduces r13's Proxy hash
`a0879cb3…`. This is a **fresh** build, not a reuse: new inode, new mtime, fresh
target dir, and `kache` shows zero activity. Core changed from r13's
`0b3859fb…` (22,348,240 B) to `57fe3ef2…` (22,364,624 B, **+16,384 B**), consistent
with the approved Core source delta. No section-level causal claim is made for the
Core delta; the byte growth is not attributed beyond the source change.

## 2. Packaging

Artifact root: **`/home/Technik12345/.r14/hydra-m1-artifacts-r14/`** (on `/home`,
not the quota-limited `/tmp`).

| Item | Where |
|---|---|
| Binaries | `bin/hydra-core`, `bin/hydra-proxy` (full SHA-256 + bytes above) |
| Source archive (PAX, ns mtimes) | `gate3-source/hydra-m1-gate3-source-r14.tar` |
| Build stamp (post-build, real helper) | `gate3-source/hydra-build-stamp-r14.json` |
| Provenance | `provenance.json` |
| Artifact manifest (self-excluded) | `artifact-manifest.json` |
| r14 scope comparison package | `scope/` (5 files: 2 new, 3 modified) |
| Runtime harness closure | `harness/` (14 files, static import closure) |
| Evidence logs | `logs/` (build, I2 strict, Core 440 test, memory, diffs, manifests) |

* Archive: **PAX with nanosecond mtimes**, **554 regular files** (553 canonical inputs
  + the stamp) + **127 directory members**; no symlinks, hardlinks, devices, keys,
  `.env`, databases or binaries inside.
* Source archive round trip reproduces canonical `760f02c5…` **and** the legacy
  compiler-input fingerprint; the helper's freshness guard is true.
* Legacy fingerprint: **283** inputs (r13 281; +2 new `.rs`), derived by the actual
  helper `tests/fixtures/visible_traffic_harness.py`.
* The stamp was produced by the **real helper** (`write_build_stamp('release')`) after
  the build; its `created_at` is stamp time (after build finish), not build time.
* `provenance.json` records `source_head = ff6a2ae` and the current dirty-entry count
  explicitly; the working tree carries the uncommitted r12/r13/r14 user work, which is
  preserved and not rewritten.

## 3. Preflight — the whole real chain, file IO only

Run **outside** the operator bundle against the frozen artifact and handoff, with the
manager-supplied external pins (`provenance.json` sha + handoff sha):

```
real stage.py --dry-run      -> DRY_RUN_OK (creates nothing)
real stage.py                -> STAGED, revision_target r14, manifest.entries matches artifact-manifest.json
real verify.py --trusted-source-execution -> exit 0, verdict PASS, 8 objects
read_verify_receipt          -> both external pins match
verify_staged_objects        -> ok (artifact binaries + staged binaries re-hashed)
actual run_gate.main()       -> exit 0, six app boundaries recorded
```

* Receipt objects (8, absolute): `artifact.archive`, `artifact.binary.hydra-core`,
  `artifact.binary.hydra-proxy`, `artifact.manifest`, `artifact.stamp`,
  `staged.binary.hydra-core`, `staged.binary.hydra-proxy`, `staged.stamp`.
* `artifact_root` and `source_root` are absolute, distinct, symlink-free.
* The six app boundaries (`startup-hydra-core --help/--version`,
  `startup-hydra-proxy --help/--version`, `preflight`, `gate3-w1-attempt1`) were
  **mocked only at `run_managed`**; host/cgroup reads were substituted. **No Hydra
  binary, fixture, cgroup or network was touched.**
* The operator's own parameterised receipt-chain suite was run for the r14 case:
  **12/12 pass**, including the tampered-artifact-binary and tampered-staged-binary
  negatives (both `REFUSED` before the app boundary) and the wrong-pin refusal.

Reports (external, not embedded in the artifact/handoff):
`/home/Technik12345/.r14/logs/preflight-chain.log`,
`/home/Technik12345/.r14/logs/preflight-suite.log`,
`/home/Technik12345/.r14/r14-chain-fixture.json`.

## 4. Static artifact audit

Tool `/tmp/opencode/hydra-artifact-audit/audit_artifact.py`
(SHA-256 `cee034eb90b71d0083498f2c9b78156369d7b5f02bb4440ec1ec7229d51caf7a`),
`--temp-root /home/Technik12345/.r14/tmp` (not `/tmp`).

| Mode | Result |
|---|---|
| default | **PASS_WITH_CAVEATS** — 30 PASS / 0 FAIL / 3 NOT_CHECKED |
| `--trusted-source-execution` (our reviewed 760 snapshot only) | **PASS_WITH_CAVEATS** — 31 PASS / 0 FAIL / 2 NOT_CHECKED |

The remaining `NOT_CHECKED` items are honest labels, not runtime proof:
`binary.labels_not_runtime` (embedded labels prove compilation only),
`trust.self_signed` (hashes are self-consistent evidence, not authorship), and in the
default mode also `source.canonical` (declined without the explicit trusted flag).

Reports: `/home/Technik12345/.r14/audit-r14/report-default.json`,
`/home/Technik12345/.r14/audit-r14/report-trusted.json`.

## 5. Bundle-evidence closure (I1 / I2)

* **I1** — the old `hydra-r14-code.diff` was against `HEAD`, not the `4700` baseline.
  It is now retained as **`hydra-r14-CUMULATIVE-head.diff`** (explicit cumulative
  history) and is **not** the r14 scope. The exact r14 scope diff (`4700 → 760`, two
  new + three modified source files only) is
  **`hydra-r14-scope.diff`**, generated from the extracted r13 source archive and
  verified to apply to a fresh 4700 extract and reproduce all five files byte-exactly.
  The `DECISIONS.md` change is a separate doc diff.
* **I2** — the earlier fmt/clippy logs predated the final test file. Fresh
  `cargo fmt --all -- --check` and
  `cargo clippy --locked --workspace --all-targets -- -D warnings` were re-run on the
  exact `760` tree with pinned 1.99.0: **both exit 0**, source still `760`/553.

Both are evidence corrections; **no source changed**. The approved canonical remains
`760f02c5…`.

## 6. Bounds and memory

Committed live-ID cache: 32 768-entry FIFO, full 1..=128-byte `event_id`, one
`Arc<str>` per unique ID. Structural + payload accounting (not allocator RSS):
**≈3.20 MiB** for 36-byte IDs, **≈6.22 MiB** worst case for 128-byte IDs at the cap.
No 2 MiB promise. D2 is an explicit bounded known-ID suppression window (≤32 768),
recorded in DECISIONS042; first-seen events are never suppressed.

## 7. Not claimed

No 8 s / 15 s / 60 s / 90 s change; no gate verdict; no latency or throughput number;
no projection-cost claim (D1 keeps projection on a hit). Gate 3 remains **FAILED at
r12's 39.058 s**; r13 **UNMEASURED**; r14 **NOT RUN**; M2–M7 blocked. No runtime was
executed locally; runtime is team1-only and remains gated on independent artifact
review.
