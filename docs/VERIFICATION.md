# Reproducible verification

Use the versions in `rust-toolchain.toml` and `.github/workflows/ci.yml`. Install prerequisites from the [developer guide](DEVELOPMENT.md). The workflow file is the exact CI command reference; the commands below are its application checks, run from repository root.

Release binaries are reproducible with no build flags. `crates/hydra-wire/build.rs` generates the canonical protobuf module into `<repository>/target/generated/hydra-wire` and exports that path as `OUT_DIR` through `cargo:rustc-env`, so the only path string the generated module contributes to `.rodata` is the relative `crates/hydra-wire/src/../../../target/generated/hydra-wire/hydra.proxy.v1.rs`. Nothing under `CARGO_TARGET_DIR` or the checkout directory reaches the binary through that module, which removes the earlier need for `--remap-path-prefix`.

Reproduce it from a clean checkout of one commit with an unchanged `frontend/dist`:

```bash
python3 -m pip install -r scripts/requirements.txt
(cd frontend && bun install --frozen-lockfile && bun run build)
CARGO_TARGET_DIR=/tmp/repro-a cargo build --locked --release -p hydra-core -p hydra-proxy
CARGO_TARGET_DIR=/tmp/repro-b cargo build --locked --release -p hydra-core -p hydra-proxy
sha256sum /tmp/repro-a/release/hydra-core /tmp/repro-b/release/hydra-core \
          /tmp/repro-a/release/hydra-proxy /tmp/repro-b/release/hydra-proxy
```

Measured 2026-11-29 on Rust 1.99.0, `x86_64-unknown-linux-gnu`, `--release`, default features, one identical `frontend/dist` (sha256 of every asset compared first): two independent clones of commit `be906fd` building into two fresh target directories produced `hydra-core` `4f41f0dcbf5e30146596c476bfc6c605be96022bbb2ecf2a19d0a58a3d972e94` (21 931 624 bytes) and `hydra-proxy` `c93d071d96a4cf43a7b003ba61733bd211b468206694442958052ae86ba9ae19` (12 625 952 bytes) in both. Earlier, with the target-directory path still embedded, the same pair differed only in that one `.rodata` string plus the ~56 KB of shifted data and the `.rela.dyn`/`.text` words that referenced it. The hashes change with the source and with the frontend bundle, so compare two builds of one commit, not against these literal values.

What is not guaranteed: cross-toolchain or cross-host byte equality, and builds with a different `CARGO_HOME`. Third-party crates still contribute absolute `~/.cargo/registry/src/<registry>-<hash>/<crate>-<version>/...` panic locations, so equality holds for a fixed toolchain and registry path, which is what CI's single pinned toolchain provides. `--features docs-ui` is the exception: it still embeds `<target>/release/build/utoipa-swagger-ui-<hash>/out/embed.rs`, a panic location from that dependency's own build script writing into its `OUT_DIR`. Measured 2026-11-29 that this single string is the only difference between two `docs-ui` builds of one commit, and that `RUSTFLAGS="--remap-path-prefix=<target dir>=/build"` restores equality there. The feature is default-off and never enabled for release artifacts, so it does not affect a plain release build.

`target/generated/hydra-wire` is shared by every build of one checkout. Concurrent builds with different `CARGO_TARGET_DIR` values write identical bytes, and the staged rename keeps readers on a complete file; the `cargo:rerun-if-changed` entry on the published module makes a build script regenerate it after `target/generated` is deleted, instead of leaving a fresh fingerprint pointing at a missing include. The one case cargo would normally separate by `OUT_DIR` is two builds of *different revisions* of the same checkout: they share the file and the last writer wins, so such builds must not run concurrently.

The repository deliberately sets no global `rustflags`: `.cargo/config.toml` only pins `[build] jobs`, so a caller's `RUSTFLAGS` or CI's `RUSTC_WRAPPER` cannot silently drop a remap and the plugin target is unaffected. Verified 2026-11-29 that `cargo build -p hydra-protocol-sdk --target wasm32-unknown-unknown` and the `plugins/examples/length-prefixed` release build still succeed.

`rust-embed`'s `deterministic-timestamps` feature is enabled through Core's direct `rust-embed` dependency, so assets embedded by the optional `docs-ui` feature carry a fixed timestamp (`Some(0)`) instead of the modification times of the extracted crate sources.

The Swagger UI at `/docs` is a default-off `docs-ui` feature (`cargo build -p hydra-core --features docs-ui`), so release binaries do not embed the swagger assets. `/openapi.yaml` and `/api-docs/openapi.json` are always served with or without the feature.

Build the frontend before Cargo checks so Core can embed it:

```bash
python3 -m pip install -r scripts/requirements.txt
(cd frontend && bun install --frozen-lockfile && bun run typecheck && bun run test && bun run build)
cargo fmt --all -- --check
cargo check --locked --workspace --all-targets
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
scripts/check-contracts.sh
python3 scripts/generate-frontend.py --check
python3 tests/compatibility/frontend_build.py
python3 tests/compatibility/installer.py
cargo build --locked --workspace
```

Run relevant real-process fixtures after building:

```bash
python3 tests/e2e/relay.py
python3 tests/e2e/proxy_runtime.py
python3 tests/e2e/udp_history.py
python3 tests/e2e/forwarding.py
python3 tests/e2e/tls.py
cargo build --locked --release --manifest-path plugins/examples/length-prefixed/Cargo.toml --target wasm32-unknown-unknown
HYDRA_WASM_SAMPLE="$PWD/plugins/examples/length-prefixed/target/wasm32-unknown-unknown/release/hydra_length_prefixed_example.wasm" python3 tests/e2e/http_filters.py
python3 tests/e2e/flags_controls.py
python3 tests/e2e/python_submitter.py
python3 tests/e2e/operations.py
python3 tests/e2e/request_checkers.py
python3 tests/e2e/service_retry.py
python3 tests/e2e/diagnostics.py
HYDRA_VERIFY_EMBEDDED=1 python3 tests/e2e/browser.py
cargo build --locked --release --workspace
```

The WASM target must be installed before building the standalone sample. Python submission checks require `uv` (CI pins 0.10.9); the browser smoke requires Chromium or Google Chrome and OpenSSL. Request-checker fixtures require Bubblewrap, libseccomp and permitted user namespaces. See [request checkers](REQUEST_CHECKERS.md), [sandbox prerequisites](sandbox-integration.md) and the CI workflow's Ubuntu AppArmor setup when a host denies namespace creation. Do not disable checks to disguise a missing prerequisite.

Ordinary fixtures use temporary files and owned local listeners. The operations fixture reports a failed Farm job when its execution sandbox is not configured. Request-checker and Python submitter fixtures do launch local workers; they do not contact competition targets. The separate Farm execution/kernel suites remain explicit opt-ins as described below. Build/package downloads can require network access. No Docker daemon is required.

For a focused change, run the affected crate/feature and corresponding fixture first; use the full sequence for integration/release. `HYDRA_BUILD_PROFILE=release` selects built native release binaries, or `HYDRA_BUILD_PROFILE=x86_64-unknown-linux-musl/release` selects built static binaries. Do not run the embedded browser smoke concurrently with frontend rebuilds: it temporarily hides `frontend/dist` to prove assets are embedded.

Resource smoke command, if systemd user scopes are available:

```sh
systemd-run --user --scope --quiet -p MemoryMax=2G -p CPUQuota=200% /usr/bin/python3 tests/e2e/relay.py
python3 tests/e2e/udp_history.py
```

Proxy sizes Tokio workers from available CPUs and bounds its blocking pool; Core uses its configured two workers. The relay test additionally sets two CPU affinity slots. Results and limitations belong in PROGRESS.md. Do not infer sustained performance from this short check.

`tests/sandbox/run-linux.py` and `tests/e2e/farm_execution.py` are explicit opt-in execution fixtures. They are excluded from ordinary CI. The former performs provisioning only within its own transient delegated test scope. They are not run when the operator requests no exploit-execution testing.
