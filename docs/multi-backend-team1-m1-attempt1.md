# M1 team1 runtime gate — attempt 1 result

**Status:** **BLOCKED — artifact defect, not a product defect.** The handed-off binaries
crash at ELF startup, before `main()`, on team1. No gate can be evaluated against them.

**Date:** 2026-12-01 · **Host:** team1 `team-1` (kernel `6.8.0-149-generic`)
**Artifacts:** `/tmp/opencode/hydra-m1-artifacts` (r2), transferred intact and hash-verified.
**Run dir on host:** `/root/hydra-mb-run-20261201T1203Z` (0700, evidence retained).

---

## 1. Result

| Gate | Result | Cause |
|---|---|---|
| Gate 1a `m1_mixed.py` | **FAILED** (exit 1, 3/3 cases) | `create user` returns `-11` (SIGSEGV) |
| Gate 1b `m1_backend_registry.py` | **FAILED** (exit 1, 2/2 cases) | same |
| Gate 2 (six suites) | **FAILED** (6/6, exit 1) | proxy/core cannot start |
| Gate 3 (128-flow) | **NOT RUN** | correctly gated behind Gates 1–2 |

Every failure has one root cause. No suite reached an assertion about product behaviour.

---

## 2. Transfer was correct

| Binary | Expected sha256 | On host |
|---|---|---|
| `hydra-core` | `354281749591215be647303aec919321c9d7a74262d5edf96c24b533e742b096` | match |
| `hydra-proxy` | `538431fba51bf64b942c4466f6a6afcc5bb38618c62b8c62b17446847c39de7b` | match |

Harness tree staged to the nested execution layout the fixtures require
(`<run>/tests/e2e/*`, `<run>/tests/fixtures/*`). `utf8_telemetry.py` was already present
and hash-verified (`24a2533d…`, 32 221 B) — the reviewer's bundle gap did not affect the
outcome. `hydra-proxy-pre-m1` was copied read-only from `/usr/local/bin/hydra-proxy` and
verified as the deployed build (`0c82f9d1…`).

---

## 3. Root cause

Both artifacts die on `--help`, with no Python, no cgroup and no harness involved:

```
./hydra-core --help  -> exit 139
./hydra-proxy --help -> exit 139
```

`strace` shows `execve(...) = 0` followed immediately by
`SIGSEGV {si_code=SEGV_MAPERR, si_addr=NULL}` — **before any syscall**. The crash is in
ELF startup, not application code.

ELF shape differs from the known-good deployed pair on the same host:

| | `e_type` | `.rela.dyn` | `DYNAMIC` phdr | `--help` |
|---|---|---|---|---|
| artifact `hydra-core` | 2 (EXEC, non-PIE) | **absent** | **absent** | 139 |
| deployed `hydra-core` | 3 (DYN, static-PIE) | present | present | 0 |

### 3.1 Verified mechanism

Independently proven by [`multi-backend-linker-review.md`](multi-backend-linker-review.md)
and re-confirmed here against the bundle with `objdump`:

```
0x4401bb:  xor    %rbp,%rbp
0x4401be:  mov    %rsp,%rdi
0x4401c1:  lea    -0x4401c8(%rip),%rsi   # _DYNAMIC -> resolves to 0x0
...
0x44024f:  mov    %rsi,%rdx              # rdx = 0
0x440258:  mov    (%rdx),%rax            # NULL deref; this is the dmesg ip
```

The entry point is musl's **static-PIE self-relocating CRT (`rcrt1.o`)**, which expects
the linker to define `_DYNAMIC`. In this non-PIE static link `_DYNAMIC` is not an object,
so `lea _DYNAMIC(%rip)` assembles to address 0 and `_dlstart_c` dereferences it.

`provenance.json` records `RUSTFLAGS="-C target-feature=+crt-static -C link-arg=-static"`.
For `x86_64-unknown-linux-musl` rustc already selects `rcrt1.o` and `-static-pie`; the
extra `-C link-arg=-static` forces GNU ld into a **non-PIE static** link while the
static-PIE CRT stays. Repo CI builds with **no `RUSTFLAGS` at all**.

### 3.2 Correction to the original hypothesis

The first version of this section said the `.got` is never filled and that a GOT slot is
dereferenced. **That was wrong**, and the raw evidence is kept below unchanged so the
error stays auditable.

Re-measured against the bundle:

```
.got quadwords = 2480, all-zero = 14   (reserved/header slots, not the fault)
RELA sections  = 0
```

The GOT is overwhelmingly populated; the NULL is `_DYNAMIC`, not a GOT entry. Any fix
aimed at "filling the GOT" (e.g. `-C relocation-model=static`) addresses a problem that
does not exist.

Original raw evidence, retained verbatim:

```
dmesg: segfault at 0 ip 0000000000440258 ... error 4
Code: ... 48 83 c2 10 <48 8b 02>  ->  mov rax,[rdx]
strace: execve(...) = 0 ; SIGSEGV {si_code=SEGV_MAPERR, si_addr=NULL}
```

**Fix (build owner, not applied):** drop `-C link-arg=-static`; drop `+crt-static` too,
since musl already defaults to it. Use the CI recipe verbatim. Verify `./hydra-core
--help` exits 0 before publishing a new manifest.

`e_type=3` is **not** an acceptance criterion in itself. A coherent static `EXEC` build
is equally valid; what matters is that the binary executes. The shape difference is
diagnostic evidence, and execution (`--help` exit 0) is the only acceptance test.

Full evidence is stored on the host at `<run>/artifacts/ROOT-CAUSE.txt`.

---

## 4. Attempts (nothing masked)

| Attempt | Setting | Outcome |
|---|---|---|
| 1 | default `HYDRA_BUILD_PROFILE` (→ `target/debug`) | Gate 2 exited 1 on `FileNotFoundError`; my invocation error, evidence kept in `gate2-summary.tsv` |
| 1 | Gate 1 | failed at `create user` (`-11`) |
| 2 | `HYDRA_BUILD_PROFILE=release` | Gate 2 exited 1 on artifact proxy/core SIGSEGV; evidence in `gate2-summary-attempt2.tsv` |

Attempt 1 is retained, not overwritten. Attempt 2's failure is the real signal; attempt 1
was a path mistake on my side.

### 4.1 `--version` capability

Both binaries declare `#[command(version, about = …)]` in clap derive
(`apps/hydra-core/src/app.rs:12`, `apps/hydra-proxy/src/main.rs:4`), with `clap 4` and the
`derive` feature. So `--version` is expected to be supported and to exit 0 on a healthy
build.

It was **not** used as evidence here: the binaries crash before clap parses anything. The
startup probe now classifies flag outcomes rather than assuming them:

| Outcome | Meaning | Startup verdict |
|---|---|---|
| `ok` | exit 0 | pass |
| `unsupported` | exit 2 (clap usage error) | pass, recorded as a capability note |
| `crash:<rc>` | signal death or other | **fail** |

`--help` must be `ok`. `--version` may be `ok` or `unsupported`; only a crash fails. That
keeps a future build that drops `#[command(version)]` from being misreported as an
artifact defect.

---

## 5. Resources

- Lab ran under `systemd-run --scope -p MemoryMax=2G -p CPUQuota=200% -p MemorySwapMax=0`.
  The scope bounds the **lab**, not the VM (~4 GiB total).
- No peak is claimed: each scope exits within ~1 s because the binaries die immediately,
  so no meaningful `MemoryPeak` was recorded.
- Host memory unchanged (1127 MiB used before and after).

---

## 6. Production untouched (before/after identical)

| Check | Before | After |
|---|---|---|
| `hydra-core` sha256 | `fdbbad92…` | `fdbbad92…` |
| `hydra-proxy` sha256 | `0c82f9d1…` | `0c82f9d1…` |
| units | active, `NRestarts=0` | active, `NRestarts=0` |
| listeners hash / count | `c8efcd64…` / 31 | `c8efcd64…` / 31 |
| NAT hash / `hydra-` rules | `50dd8c4d…` / **0** | `50dd8c4d…` / **0** |

Production interception remains inactive, as found — recorded, not repaired.

**Cleanup:** staging dir removed; run dir kept as evidence; no stray lab processes; bridge
stopped, listener closed, port file removed; local staging deleted.

---

## 7. Not claimed

- No product behaviour is implicated: the binaries never reach `main()`.
- M1 runtime acceptance is **NOT PASSED** — it is unexecuted, because the artifact cannot run.
- The 128-flow gate remains **NOT RUN**.
- No commit, push, subagent, deployment or package install.
