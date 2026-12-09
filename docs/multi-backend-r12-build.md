# r12 — release build, packaging and static audit

Date: 2026-12-03. **Built, packaged, statically audited. NOT authorised for
execution.** The operator's safety review is pending; no runtime, no team1
evidence, no performance or Gate 3 claim.

Source: frozen canonical
`4328b715e13fe6d9ff3724fd2d49c45f4fcf60f4b6f5e0d60c257e359c69b37a`, **550 inputs**.
Gate 3 remains **FAIL** (r11: 36.488 s vs 15 s); M2–M7 blocked.

## 1. Build

One fresh build of **both** binaries, per
`/tmp/opencode/hydra-r12-build-plan.json`:

```
cargo build --locked --release --target x86_64-unknown-linux-musl \
    --manifest-path Cargo.toml -p hydra-core -p hydra-proxy
```

* Toolchain: repo-pinned **cargo 1.99.0** / **rustc 1.99.0** (never the host
  `/usr/bin/cargo` 1.100.0).
* Fresh isolated `CARGO_TARGET_DIR` outside the working tree.
* 17 variables unset (`RUSTFLAGS`, `CARGO_BUILD_RUSTFLAGS`, `RUSTC_WRAPPER`,
  `RUSTC_WORKSPACE_WRAPPER`, `CC`/`CXX`/`LD`/`AR`/`RANLIB`, `CFLAGS`/`LDFLAGS`,
  the target-specific variants, and both musl linker/rustflags overrides).
  No `-static`, no linker override, no musl-CC override.
* Window `11:37:53Z → 11:40:09Z`, **exit 0**, 2 m 16 s. Canonical hash identical
  before and after.

**Attempt 1 failed and the failure is recorded, not hidden.** `ld` terminated with
**SIGBUS** while the target dir was on the 16 G `/tmp` tmpfs (3.2 G free, swap
exhausted). The remedy was the **same recipe** with a fresh target dir on `/`
(1014 G free) — no flag, toolchain or command was changed in response to it.

| | bytes | SHA256 |
|---|---|---|
| `hydra-core` | 22,340,048 | `8ad3b2f7943a4b345af5a0919c5f3ce8bea1ffd830e6948534e533a811429cd7` |
| `hydra-proxy` | 12,891,872 | `a42da889ce51c6829db6fcb3e60fed213617f6234581f8182286cc91ccc62945` |

Both are x86-64 ELF `DYN` with `PT_DYNAMIC` and `.rela.dyn`, **no** `PT_INTERP`,
**no** `DT_NEEDED`.

### The Proxy hash equals r11's — and why that is not a reuse

r12 changes **only Core** inputs; no Proxy source differs between `5bb4428b` and
`4328b715`. The fresh build therefore reproduced the r11 Proxy binary **byte for
byte**. Proof it is a new file, not a copy: a different inode, a build-time mtime
(`2026-12-03 14:38:05`), and byte identity with the isolated target dir. Nothing
was copied out of `hydra-m1-artifacts-r11/` and nothing was re-stamped. This is a
reproducibility result and is the strongest available statement that the Proxy was
not silently altered.

## 2. Packaging — `/tmp/opencode/hydra-m1-artifacts-r12/`

| Item | Value |
|---|---|
| `artifact-manifest.json` (36 entries) | `08b68cfb2b4dba7be879b5bcd4cf76850a3cea79ed65aa13cc18b1469743b56b` |
| `provenance.json` | `1605dee51d6ae3be0454619ebf3a361a4f50edde61ca14380ba4f1a7e2e9db8b` |
| `RUNBOOK.md` | `3853c94f9c881df3ed5634ed0c7d0e0de1bbca428e768db4df2fb2479a5b0087` |
| Source archive (551 regular + 127 dirs) | `2de6e68bd3d7e3b07edf31397de3fad2e5334c2a045f7da67ff4c13d93780bce`, 7,178,240 B |
| Build stamp | `21fd6d216ecc71bc835d284efc7a5613c0a7a4fcab29d2a57900415e3e3ae760` |
| Canonical manifest copy | `97a0bcf0b667af225d436c2e6c37a879efe337779d9c1cbfab58d89f29d5fb48` |

* The stamp was created **after** the build by the real helper, pointed at the
  isolated binary dir while reading the real repository's head/dirty/fingerprint.
  `created_at` is stamp time, not build time; the stamp's command is the helper
  template and `provenance.json` is authoritative.
* Legacy compiler inputs: **280**, `e25d4c1b821c47bbf33a41349376631dfbcb63d9adf1e459483ea2e481604363`,
  head `ff6a2ae…`, working tree explicitly **dirty (160)**. No clean claim.
* Archive: PAX with nanosecond mtimes, **551 regular files** (550 canonical inputs
  + the stamp) and **127 directory members** counted separately. No binaries,
  symlinks, devices, keys, `.env`, databases or user scratch. The round trip
  reproduces canonical `4328b715…` **and** legacy `e25d4c1b…`, and the helper's
  freshness guard is true.
* Harness closure: **14 files**, including the new pure measurement helper.
* Logs are **copied** from the completed pre-build run, not rerun: probe 32,
  capture 39, repository 1, traffic 176, Core lib **393** with 1 ignored, fmt and
  both clippy runs exit 0, architecture `OK`, contracts exit 0, measured
  `size_of::<State>() = 1928` bytes.

## 3. Static audit

`/tmp/opencode/hydra-artifact-audit/audit_artifact.py`, 25 tool tests already
completed and not rerun.

| Posture | Verdict | PASS | FAIL | NOT_CHECKED |
|---|---|---:|---:|---:|
| `--trusted-source-execution` | **PASS_WITH_CAVEATS** | 31 | **0** | 2 |
| default (no execution) | **PASS_WITH_CAVEATS** | 30 | **0** | 3 |

The trusted flag was used **only** because this is our own frozen snapshot: the
archive ships `scripts/source-manifest.py`, and verifying the canonical identity
means executing archived Python. It must never be used on a third-party bundle.

The two `NOT_CHECKED` items are honest, not passes:

* `binary.labels_not_runtime` — a compiled stage-label string is compilation
  evidence, never runtime proof.
* `trust.self_signed` — the hashes are internally consistent, not a cryptographic
  trust anchor; the tool cannot prove authorship.

The default posture additionally leaves `source.canonical` `NOT_CHECKED`, because
it declines to execute the archived recipe.

**One FAIL was found and fixed during packaging:** the first inventory was written
before `RUNBOOK.md` existed, so `manifest.self_exclude` failed. The inventory was
regenerated (36 entries) and both postures now report 0 FAIL.

## 4. Handoff

`/tmp/opencode/hydra-r12-handoff.json`, SHA256
`d6b672429bf1f28b9f204679527c28128987007387d29cf6f6781d0fac6a236b`, schema
`hydra.r12.handoff/v1`: exact paths, full hashes and byte sizes for both binaries,
the archive, the stamp, the manifest, the provenance and the strict log, plus the
operator toggle, the known limits and an explicit external-pin note so the
canonical hash can be anchored outside the bundle rather than trusted circularly.

## 5. Not claimed

* Not ready for team1 execution: the operator's safety review is blocking.
* No runtime, no capture, no e2e, no network, no SSH, no commit or push here.
* No Gate 3 pass, throughput, latency or root-cause claim; r12 is a diagnostic and
  fixes nothing.
* The r11 log does not prove this code passes.
* `unfinished_cycles=1` is normal on a clean shutdown, not an error.
* The B1 fix rests on inspection: no test fails if the `ack_local` mark regresses
  to the adjacent placement.
