# r14 — I2 clippy evidence closure (fresh, uncached run)

Date: 2026-12-03. Evidence-only follow-up to
[`multi-backend-r14-artifact-review.md`](multi-backend-r14-artifact-review.md) §6. **No
product/source, artifact, provenance, manifest, handoff or operator change. No rebuild of
binaries, no Hydra, no fixture, no network, no binary execution.** This document and the
new log under `/home/Technik12345/.r14/logs/` are the only writes.

Source remains frozen at
`760f02c5adbe605661fd3866cb94bb163af2d53d7faa7738636d7930c34facb0` (553 inputs). The
artifact (`provenance.json` `bff26322…`, `artifact-manifest.json` `74f9de66…`, 51 entries),
the operator bundle (`b1f63b0b…`) and the handoff (`321abace…`) are **byte-unchanged**;
the runtime pins for the parallel team1 `w1` are therefore untouched.

## 1. What the review found

The review observed that the saved `logs/i2-fmt-clippy.log` showed
`Finished dev profile … in 0.10s` and that **no file under `target/debug` was newer than
the run**, so cargo reused fingerprints and clippy produced **no lint analysis of the
final 23-test `live_cache_tests.rs`**. The production files were linted earlier, so the gap
was test-code only, and no source/artifact change was implied.

## 2. What this run does (unambiguous fresh target)

A single fresh, **uncached** clippy run in a brand-new `CARGO_TARGET_DIR`, with the
`rustc`/`clippy` cache wrapper explicitly bypassed, so no reused fingerprint and no cache
hit can mask the analysis:

```
env -u RUSTFLAGS -u CARGO_BUILD_RUSTFLAGS -u RUSTC_WRAPPER -u RUSTC_WORKSPACE_WRAPPER \
    -u CC -u CXX -u LD -u AR -u RANLIB -u CFLAGS -u LDFLAGS \
    -u CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER \
    -u CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_RUSTFLAGS \
    -u CC_x86_64_unknown_linux_musl -u AR_x86_64_unknown_linux_musl \
    PATH=<pinned-1.99-bin>:$PATH \
    CARGO_TARGET_DIR=/home/Technik12345/.r14/lint-final-unique \
    TMPDIR=/home/Technik12345/.r14/tmp \
    cargo clippy \
        --config 'build.rustc-wrapper=""' \
        --config 'env.HOST_CC="cc"' \
        --config 'env.HOST_CXX="c++"' \
        --config 'env.CC_KNOWN_WRAPPER_CUSTOM=""' \
        --locked --workspace --all-targets -- -D warnings
```

The `--config` overrides come **before** `--` so cargo applies them; the wrapper bypass is
what makes the fresh target meaningful.

## 3. Result — PASS (exit 0), fresh and complete

| Fact | Value |
|---|---|
| Log | `/home/Technik12345/.r14/logs/i2-uncached-clippy.log` |
| Toolchain | `cargo 1.99.0 (5f94df478)` / `rustc 1.99.0 (b940084d7)` / `clippy 0.1.100` |
| Start → end (UTC) | `19:56:40Z` → `19:57:36Z` |
| Wall time | **55.39 s** (`Finished dev profile … in 55.39s`), a full build, not `0.10 s` |
| Exit | **0** (`clippy_exit=0`) |
| Fresh target | absent before; **2 789 files** after; **0** files older than the run start |
| Rust crates checked | **261** `Checking`/`Compiling` lines (no cache-served Rust build) |
| Source before → after | `OK 760f02c5…` → `OK 760f02c5…` (unchanged) |

The final test module is genuinely in the linted target: the fresh
`target/debug/deps/hydra_core-887a1b4b88e9bd85.d` (`test-lib-hydra_core`) lists
`apps/hydra-core/src/modules/traffic/live_cache_tests.rs`, and that file contains **23**
`#[test]`/`#[tokio::test]` functions. So `cargo clippy --all-targets -D warnings` checked
the final 23-test file and passed.

## 4. Wrapper bypass — proven, with the one honest nuance

* **Rust lint path is uncached.** Attempt 1 of this evidence run (preserved as
  `i2-uncached-clippy-attempt1-argorder-error.log`) placed `--config` after `--`, so cargo
  forwarded it to `clippy-driver` and the ambient `kache` wrapper stayed active — the log
  showed `process didn't exit successfully: 'kache … clippy-driver …'`. In the authoritative
  run the wrapper is bypassed: **no `kache … clippy-driver` / `kache … rustc` invocation
  appears**, every Rust crate is compiled directly by `clippy-driver`, and the run takes
  55.39 s over a fresh target.
* **Honest nuance (C side only).** `kache`'s global counter moved by **+57 local / +7 dup**
  during the run. That is the C build scripts (`zstd-sys`, `ring`, `libsqlite3-sys`): the
  fresh `libzstd.a` embeds `/kache/cc-root`, i.e. a `cc` shim. This is **not** the Rust
  lint analysis — a cache-served Rust build would have shown ~261 local hits (the crate
  count), not 57. It cannot affect whether clippy linted `live_cache_tests.rs`, because the
  Rust crates were compiled by `clippy-driver` directly into the empty target.

No lint failure occurred. Nothing was hot-fixed; no source file was touched.

## 5. Honest correction of the earlier I2 wording

The earlier "I2 closed" statement relied on a `clippy` run whose `Finished … in 0.10 s`
reused cargo fingerprints, so the final test file was not demonstrably linted. That
statement is superseded: this fresh, uncached run **closes** the gap. It is a new,
unambiguous run that passes; it is **not** a reproduction of a prior failure, because there
was no lint defect — only a stale-evidence gap.

## 6. What this does and does not claim

* It claims: the frozen `760f02c5…` source, including the final 23-test
  `live_cache_tests.rs`, passes `cargo clippy --locked --workspace --all-targets -- -D
  warnings` in a fresh target with the Rust cache wrapper bypassed.
* It does **not** claim any runtime result. Gate 3 remains **FAILED at r12's 39.058 s**;
  r13 **UNMEASURED**; **r14 NOT RUN**; 8/15/60/90 s unchanged; M2–M7 blocked. The r14
  binaries and the one team1 `w1` remain the operator's step.
* No blanket "all gates pass": this is one closed evidence item, not a gate verdict.
