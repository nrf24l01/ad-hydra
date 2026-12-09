# M1 artifacts r3 — independent static verification

**Verdict: coherent static-PIE, hashes and provenance exact. NO static blocker.** Executable validity
is **NOT** claimed — team1 `--help` is still required. Read-only: `readelf`/`objdump`/`nm`/`sha256sum`
on the bundle and this host's linker files; no execution, Cargo, SSH or edits.

## Hashes — match

`hydra-core` `1d87d339a52d8e532db836806af228d2cd7e9ca5a4e08c0df7accb6cfa44dc6b` (22,246,352 B) and
`hydra-proxy` `5d28f68e5a281267d0a915b5105f3d7eb7fa39f2c6d0add182503aaa66076ea9` (12,839,616 B) both
match. Product diff still `f9913f0b…`, `source_head ff6a2ae`, `tree_dirty: true`. **r2 bundle
unmodified** (`3542817495…` / `538431fb…` retained as failed-run evidence).

## ELF — coherent static-PIE (r2 defect gone)

| Property | core | proxy | required |
|---|---|---|---|
| `e_type` | `DYN` | `DYN` | PIE |
| `PT_DYNAMIC` / `.rela.dyn` | 1 / 1 | 1 / 1 | present |
| relocations | 27,849, 100 % `R_X86_64_RELATIVE` | 22,797, same | self-reloc |
| `PT_INTERP` / `DT_NEEDED` | 0 / 0 | 0 / 0 | absent (static) |
| `ldd` | statically linked | statically linked | — |
| `PT_GNU_RELRO` | 1 | 1 | now consistent |

**`_DYNAMIC` resolves to the real dynamic section — the exact r2 fix:**

```
core  0xe3201: lea 0x1448ee0(%rip),%rsi  # 0x152c0e8  == PT_DYNAMIC vaddr 0x152c0e8
proxy 0xbf6ae: lea 0xb77deb(%rip),%rsi   # 0xc374a0   == PT_DYNAMIC vaddr 0xc374a0
```

r2 read `# 0x0` at the same instruction. `RELACOUNT` equals the actual count in both; `FLAGS_1: NOW PIE`
confirms the link mode.

## Arch `musl-gcc` trap — independently verified, not assumed

`/usr/bin/musl-gcc` force-adds `/usr/lib/musl/lib/musl-gcc.specs`, which is **structurally PIE-only**:

```
*link:      -dynamic-linker /lib/ld-musl-x86_64.so.1 -nostdlib %{shared:-shared} %{static:-static} …
*startfile: %{!shared: /usr/lib/musl/lib/Scrt1.o} /usr/lib/musl/lib/crti.o crtbeginS.o%s
```

It injects `-dynamic-linker` unconditionally and hardcodes the **S-variant** startfiles (`Scrt1.o`,
`crtbeginS.o`), so r2's `-C link-arg=-static` could not yield a coherent non-PIE static: ld switched the
output to `EXEC` while the static-PIE startup object stayed.

Object-level proof — `rcrt1.o` (Arch musl and rustc's self-contained copy are identical) carries:

```
lea 0x0(%rip),%rsi        # R_X86_64_PC32  _DYNAMIC-0x4
```

`_DYNAMIC` is undefined in a non-PIE static link, so the relocation resolves to **0** and the `_start_c`
prologue dereferences NULL before any syscall — the observed `SEGV_MAPERR si_addr=NULL`. Supersedes
attempt-1's "unfilled `.got`" wording (`.got` has zero all-zero quadwords).

## Provenance — exact, no flags

`RUSTFLAGS`, `CARGO_BUILD_RUSTFLAGS`, `RUSTC_WRAPPER` and `CC_x86_64_unknown_linux_musl` all **unset**;
command is plain `cargo build --locked --release --target x86_64-unknown-linux-musl -p hydra-core -p
hydra-proxy`; fresh `CARGO_TARGET_DIR` preserving r2. Self-contained musl CRT + `libc.a` from rustc, host
`cc` as a dumb driver — consistent with `DT_NEEDED` = 0.

**Parity note (not a blocker):** r3 also leaves `CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER` unset, so
it does not reproduce `.github/workflows:137-138` (`LINKER=musl-gcc`). The artifact is valid either way
(rustc supplies its own CRT/libc) but the release pipeline's musl-gcc path is unexercised here.

## Harness — 12 files, closed

All 12 bundled `.py` files are **byte-identical to the repo**, including the previously missing
`utf8_telemetry.py` (`24a2533d…`, 32,221 B) imported by `utf8_dense_telemetry.py:30`. `visible_traffic.py`
is the repo's `tests/performance/` file staged at `tests/e2e/` — same content (`b7ee9e6e…`), same
`parents[2]` depth, documented in RUNBOOK §2.

## Required before any artifact-valid claim

1. `./hydra-core --help` and `./hydra-proxy --help` → exit 0 **on team1**; a static check cannot prove it.
2. `python3 tests/e2e/m1_mixed.py` and `m1_backend_registry.py` under the 2 GiB / 200 % scope.
Until (1) passes this is a statically coherent artifact, not a proven-runnable one.
