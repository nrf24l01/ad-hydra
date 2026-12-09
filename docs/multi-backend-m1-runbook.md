# M1 remote runtime gate — runbook for the team1 lab agent

**Artifacts:** `/tmp/opencode/hydra-m1-artifacts` (see `provenance.json`, `artifact-manifest.json`)
**Source:** `ff6a2ae` + uncommitted M1 work, frozen. Product diff sha256
`f9913f0b34de99f9c667bdecc1a3838be9d7ac55f0bc2980ce8c47bc782e17e2` (184,405 B).
**Status of this document:** instructions only. Nothing here has been executed; no Hydra process was
started locally. Every check below is **NOT RUN** until you run it on the lab host.

## 1. Binaries

| Binary | sha256 | bytes | MiB |
| --- | --- | --- | --- |
| `hydra-core` | `1d87d339a52d8e532db836806af228d2cd7e9ca5a4e08c0df7accb6cfa44dc6b` | 22,246,352 | 21.22 |
| `hydra-proxy` | `5d28f68e5a281267d0a915b5105f3d7eb7fa39f2c6d0add182503aaa66076ea9` | 12,839,616 | 12.24 |

Combined **35,085,968 B = 33.46 MiB**. Both are `x86_64-unknown-linux-musl` static-PIE
(`e_type=DYN`, `PT_DYNAMIC`, `.rela.dyn`, **no** `PT_INTERP`), already stripped by
`[profile.release] strip = true`. No extra stripping or recompression was applied; set the transfer
cap from the measured sizes plus headroom.

**r2 is retained unmodified** at `/tmp/opencode/hydra-m1-artifacts` as failed-run evidence. This
bundle is a fresh directory; nothing was replaced in place.

**Build recipe (r3, verified coherent).** No flags:

```bash
cargo build --locked --release --target x86_64-unknown-linux-musl \
  --manifest-path Cargo.toml -p hydra-core -p hydra-proxy
```

`+crt-static` and `-static-pie` are rustc defaults for this target, so the CI recipe's extra
`RUSTFLAGS` are unnecessary, and the r2 bundle's `-C link-arg=-static` was the defect (see §1.1).
The linker override (`CARGO_TARGET_..._LINKER=musl-gcc`) is deliberately **not** used on the build
host: its `musl-gcc.specs` injects `-dynamic-linker` unconditionally, which produces a
`PT_INTERP` binary that needs `/lib/ld-musl-x86_64.so.1` on the target. On Ubuntu CI the same recipe
yields static-PIE because that spec has no such entry.

### 1.1 Why the r2 binaries could not start (corrected)

r2 was built with `RUSTFLAGS="-C target-feature=+crt-static -C link-arg=-static"`. rustc already
selects musl's **static-PIE** startup object (`rcrt1.o`) and passes `-static-pie`; the extra bare
`-static` was appended *after* it, so GNU ld's last mode flag won and produced a **non-PIE static**
link. `rcrt1.o` then had no `PT_DYNAMIC` and no `.rela.dyn`, so its first act,
`lea _DYNAMIC(%rip),%rsi`, assembled to **address 0** and `_dlstart_c` dereferenced NULL —
`SIGSEGV` before any syscall, on `--help`, with no harness involved.

Correction to the first attempt note: **the GOT was fine.** Every `.got` slot in the r2 binaries was
populated; the NULL was `_DYNAMIC`, not a GOT entry. "Fill the GOT" (`-C relocation-model=static`)
would have addressed a problem that did not exist.

| Bundle | e_type | PT_DYNAMIC | .rela.dyn | PT_INTERP | entry `lea` target | Runnable |
| --- | --- | --- | --- | --- | --- | --- |
| r2 (broken) | EXEC | absent | absent | none | **0** | no |
| r3 (this bundle) | **DYN** | 1 | 1 (27,849 / 22,797 relocs) | **none** | real address | pending remote `--help` |

## 2. Layout on the lab host

The fixtures resolve binaries and helpers from **their own location**, not from an environment
variable:

```python
ROOT = pathlib.Path(__file__).resolve().parents[2]   # every fixture that needs a root
BIN  = ROOT / "target" / os.environ.get("HYDRA_BUILD_PROFILE", "release")
```

`parents[2]` means the file must sit **exactly two directories below the run root**, i.e.
`<run>/tests/<subdir>/<file>.py`. This nesting is load-bearing:

| Staged at | `parents[2]` resolves to | Result |
| --- | --- | --- |
| `<run>/tests/e2e/relay.py` | `<run>` | correct |
| `<run>/tests/fixtures/visible_traffic_harness.py` | `<run>` | correct |
| `<run>/tests/performance/visible_traffic.py` | `<run>` | correct |
| `<run>/relay.py` (flattened) | parent of `<run>` | **broken** — `BIN` points outside the run |

So **do not flatten the `.py` files into one directory.** Staging the bundle's nested
`harness/tests/.` tree onto `<run>/tests/` is the supported layout, and it needs no lab-script change
because it is exactly the repo layout the fixtures were written for:

```bash
RUN=/root/hydra-mb-run/$(date -u +%Y%m%dT%H%M%SZ)
umask 077 && mkdir -p "$RUN/target/release" "$RUN/tests"
# from the transferred artifact root:
cp -a bin/hydra-core bin/hydra-proxy "$RUN/target/release/"
cp -a harness/tests/. "$RUN/tests/"
cd "$RUN"
sha256sum target/release/hydra-core target/release/hydra-proxy   # must match §1
```

`harness/tests/.` copies `e2e/` and `fixtures/` as subdirectories, which preserves the two-level
depth. If the lab script prefers a flat `--harness-src`, it must place each file at
`tests/<subdir>/` rather than copying every `.py` into one directory; the bundle cannot be flattened
without breaking `ROOT`.

### 2.1 Staged harness inventory (12 files, closure-verified)

The bundle is a verified closure: every non-stdlib import of every fixture resolves inside it (static
AST scan with a fixpoint over `tests/e2e`, `tests/fixtures`, `tests/performance`; no `importlib`,
`__import__`, `exec` or `sys.path` tricks beyond the two documented `tests/fixtures` inserts).

| Staged path | Origin in repo | Bytes |
| --- | --- | --- |
| `tests/e2e/m1_mixed.py` | `tests/e2e/m1_mixed.py` | 14,079 |
| `tests/e2e/m1_backend_registry.py` | `tests/e2e/m1_backend_registry.py` | 11,631 |
| `tests/e2e/relay.py` | `tests/e2e/relay.py` | 17,553 |
| `tests/e2e/utf8_telemetry.py` | `tests/e2e/utf8_telemetry.py` | 32,221 |
| `tests/e2e/utf8_dense_telemetry.py` | `tests/e2e/utf8_dense_telemetry.py` | 15,329 |
| `tests/e2e/capture_relay.py` | `tests/e2e/capture_relay.py` | 25,294 |
| `tests/e2e/udp_accounting.py` | `tests/e2e/udp_accounting.py` | 8,653 |
| `tests/e2e/udp_history.py` | `tests/e2e/udp_history.py` | 19,299 |
| `tests/e2e/proxy_runtime.py` | `tests/e2e/proxy_runtime.py` | 4,303 |
| `tests/e2e/visible_traffic_release.py` | `tests/e2e/visible_traffic_release.py` | 60,300 |
| `tests/e2e/visible_traffic.py` | `tests/performance/visible_traffic.py` | 66,217 |
| `tests/fixtures/visible_traffic_harness.py` | `tests/fixtures/visible_traffic_harness.py` | 78,925 |

`visible_traffic.py` originates in `tests/performance/` and is staged under `tests/e2e/`; both
locations sit at the same depth, so `parents[2]` is the run root either way. Per-file SHA-256 values
are in `provenance.json` under `harness`.

## 3. Isolation (matches the authorized cgroup envelope)

Run everything inside a 2 GiB / 200 % CPU scope; nothing may touch an installed Hydra unit, its
database, its socket, its ports, or any game service:

```bash
systemd-run --scope --quiet -p MemoryMax=2G -p CPUQuota=200% \
  --unit hydra-mb-$RANDOM bash -lc 'cd '"$RUN"' && python3 tests/e2e/m1_mixed.py -v'
```

All state is created in a fresh `tempfile.mkdtemp()` per test and removed afterwards; every listener
is bound to `127.0.0.1:0`. The Guard scope in the fixtures is synthetic (`hydra-synth0`,
`192.0.2.10`, port `21080`) and no Guard binary exists, so nothing can attach to a real interface.

## 3.5 Mandatory `--help` smoke (run this first)

Before Gates 1–2, prove the binaries are executable at all:

```bash
cd "$RUN"
./target/release/hydra-core  --help; echo "core exit=$?"
./target/release/hydra-proxy --help; echo "proxy exit=$?"
```

Both must exit **0**. A 139 (SIGSEGV) means the artifact is still incoherent and every later gate is
meaningless — stop and report the exit code with `readelf -h`/`readelf -l` output. This smoke is the
only execution that distinguishes "valid ELF" from "runnable binary"; the build host cannot run it.

## 4. Gate 1 — M1 acceptance (required)

```bash
cd "$RUN"
python3 tests/e2e/m1_mixed.py -v
python3 tests/e2e/m1_backend_registry.py -v
```

`m1_mixed.py` needs a **pre-M1 proxy** for case (c). Copy the deployed old Proxy read-only to
`$RUN/target/release/hydra-proxy-pre-m1` first; without it case (c) **fails by design** (absence is
never converted into a pass). Confirm the copy is the old build, e.g.
`sha256sum target/release/hydra-proxy-pre-m1` against the installed binary's hash.

| Case | Claim | Pass means |
| --- | --- | --- |
| a | proxy-only snapshot applies | `apply_status == "applied"`, relay works |
| b | mixed snapshot | `apply_status == "pending"`, proxy service applied at the new revision, Guard service `applied_enabled == null` and `applied_revision == 0`, proxy last-good contains **no** `"guard"` and no `backend` key, `/system/guard` is 404, relay still byte-exact |
| c | pre-M1 Proxy compatibility | old Proxy ACKs the scoped request (never sees a Guard service), its last-good has no `"guard"` and no `backend` key |
| d | migration/backfill | dropping `backend_instances` + the version-30 row and restarting recreates the table, backfills the proxy row **with the pre-existing applied revision**, invents no guard row, and a second restart adds no duplicate `control.apply` audit row |
| e | cross-backend filter | `POST /api/v1/filters` spanning a proxy and a guard service returns **400** containing `two backends`, and nothing is stored |

Record for the report: exit codes, per-case assertion output, the `backend_instances` rows printed by
case (d), and the 400 body from case (e).

## 5. Gate 2 — existing regression suites (required)

```bash
cd "$RUN"
python3 tests/e2e/relay.py
python3 tests/e2e/proxy_runtime.py
python3 tests/e2e/udp_history.py
python3 tests/e2e/udp_accounting.py
python3 tests/e2e/capture_relay.py
python3 tests/e2e/utf8_dense_telemetry.py
```

These are the unchanged suites from the tree; they prove M1 did not disturb relay bytes, UDP
accounting, durable capture, or UTF-8 density handling. Capture suites need the capture block the
fixtures already write into their own temp config.

`utf8_dense_telemetry.py` imports `utf8_telemetry` (`MAX_DIRECTION_BYTES`, `read_exact`), which in
turn imports `relay` (`BIN`, `port`); both helpers are in the bundle (§2.1). If either is missing the
suite fails at import with `ModuleNotFoundError` — that is a staging defect, not a product failure.

## 6. Gate 3 — the unresolved 128-flow stress gate (baseline §8)

The baseline could not run this and it is still **NOT RUN**. It is the only evidence that would close
the D5/D7 128-flow finding, so run it after Gates 1–2 pass:

```bash
cd "$RUN"
python3 tests/e2e/visible_traffic.py --help          # confirm the flags on this copy
python3 tests/e2e/visible_traffic_release.py --help
```

Run the release gate and the mixed sweep at 1/16/64/128 flows as `visible_traffic.py` documents,
with the report written under `$RUN`. Report throughput, p50/p95/p99 latency, RSS/CPU per process,
`telemetry_dropped`, `capture_store_evicted`, `capture_spool_degraded`, `reparse_lag`,
`dropped_udp_datagrams` and any client errors **exactly as measured**. Do not describe a partial run
as passing, and do not restate the provisional 5 % capture-only goal as met.

## 6.5 Gate 3 prerequisites (build stamp + scoped source)

Gate 3 refuses to run without `target/release/.hydra-build-stamp.json`, and the stamp is validated
against `source_fingerprint()`, which hashes 276 source files **including nanosecond mtimes**.
`gate3-source/hydra-m1-gate3-source.tar` carries exactly those inputs plus the authentic stamp; it
contains **no binaries** and does not replace r3. Extract it at the run root, verify
`source.hash == 53983ad2…`, then run the gate. Full details and the honest caveats are in
`gate3-source/GATE3-UNBLOCK.md`.

## 7. Reporting back

Send: run directory path, the `sha256sum` output from §2, per-gate exit codes, the case-(d) rows, the
case-(e) 400 body, and for Gate 3 the raw report path plus its headline numbers. Anything not executed
must be reported as **NOT RUN**, not omitted.
