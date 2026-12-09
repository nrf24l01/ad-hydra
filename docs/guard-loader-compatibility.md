# Guard loader compatibility — team1 load-gate diagnosis (libbpf vs Aya)

> **Historical finding (superseded object).** This document analyses the object
> `56585906…` as it stood at the time. That object is now **DO NOT LOAD**: the
> kernel verifier rejected it on team1 run 3 (variable-length preview copy, B5),
> and it is superseded by the reviewed `ff02c40c…`. The *loader* conclusion below
> (Aya 0.16 supports legacy `maps`; `bpftool`/libbpf does not) is unchanged and
> still applies to the current object. Current pins are in
> `tests/operator/guard-team1/driver.sh` and `docs/guard-team1-acceptance.md`.

**Date:** 2026-12-04
**Owner:** kernel owner (diagnosis only). No source, object, Cargo, driver or
production file was changed by this pass.
**Scope:** explain the team1 run-1 `load-only` failure and decide whether it is a
production object defect or a test-loader incompatibility, then state the minimal
fix and its owner. **No fix was implemented.**
**Evidence:** `docs/team1-guard-runtime-verification.md` and
`$HOME/.guard-build/team1-preflight/team1-guard-run1-evidence.tar.gz`
(SHA-256 `4ff214b783025ce69af452e7698e2e62c6ac5298bdda1c1a12137cf551b89972`),
plus the pinned crate sources `aya-ebpf 0.3.0`, `aya-obj 0.6.0`, `aya 0.16.0`.

## 0. Verdict

**The team1 `load-only` failure is a test-loader incompatibility, not a
production object defect and not a kernel verifier rejection.**

- The gate used `bpftool` (libbpf 1.3.0). libbpf v1.0+ **removed** support for
  legacy `maps` sections, so `bpf_object__open` failed in **userspace** before any
  `BPF_PROG_LOAD` syscall. The kernel verifier never ran.
- The production Guard loader is **Aya 0.16.0** (`aya::Ebpf::load`), whose parser
  (`aya-obj 0.6.0`) **does** support legacy `maps` and whose map creator
  (`bpf_create_map`) handles `Map::Legacy`. A pure-parse run of Aya's own parser on
  the exact object succeeds locally (§3).
- **The object `56585906…` does not need to be rebuilt for the Aya loader.** Its
  maps/ABI/SHA are unchanged and correct. The kernel verifier verdict via Aya is
  still **UNTESTED** and remains the team1 gate (§6).

Corrected status of `56585906…`: **Aya actual load UNTESTED; libbpf-unsupported.**
It is **not** a kernel-verifier failure and **not** a proven object defect.

## 1. Observed failure (exact)

`bpftool-load.log` from the team1 evidence bundle:

```
libbpf: elf: legacy map definitions in 'maps' section are not supported by libbpf v1.0+
Error: failed to open object file
```

`status.tsv`: `load-only embedded_object_identity PASS` (SHA
`56585906e244a03209a4579652ad156abae6ef948adacad85734566076c3967f`),
`load-only verifier_accepts_both_programs FAIL`. Preflight passed (glibc 2.39,
kernel 6.8.0-149-generic, bpftool v7.4.0 / libbpf 1.3.0). The failure text is a
**libbpf** diagnostic (`libbpf: elf:`), emitted by `bpf_object__open`; no
`BPF_PROG_LOAD` was reached. `bpftool gen skeleton` fails identically.

The gate name `verifier_accepts_both_programs` is the driver's label for "both
programs load and pin". It is misleading here: the failure is ELF open, not the
verifier.

## 2. Object format (why libbpf refuses it)

From the team1 evidence (`obj-sections.txt`, `obj-symbols.txt`) and confirmed
locally on `target/generated/hydra-ebpf/guard-ebpf.o`:

| Fact | Value |
|---|---|
| machine | `EM_BPF`, 24 sections |
| map section | `maps` (PROGBITS), size **112 B** |
| BTF map section | **absent** (no `.maps`) |
| map entries | 4 × **28-byte** `struct bpf_map_def` |
| map symbols | `COUNTERS` off 0, `EVENTS` off 28, `SCOPES` off 56, `SCOPE_COUNT` off 84 |
| programs | `guard_ingress`, `guard_egress` (64-byte symbols in `classifier`) |

28 bytes = seven `u32` fields (`type`, `key_size`, `value_size`, `max_entries`,
`map_flags`, `id`, `pinning`) — the legacy `bpf_map_def`. This is exactly what
`aya-ebpf 0.3.0` emits:

- `aya-ebpf 0.3.0` `macros::map` sets `link_section = "maps"` (verified in
  `aya-ebpf-macros-0.4.0/src/map.rs`).
- `aya-ebpf 0.3.0` `maps::MapDef` wraps `bindings::bpf_map_def`
  (`aya-ebpf-0.3.0/src/maps/mod.rs`).
- `aya-ebpf-bindings 0.3.0` `bpf_map_def` is seven `c_uint` fields = 28 bytes
  (`aya-ebpf-bindings-0.3.0/src/lib.rs:118`).

libbpf v1.0 dropped the legacy `maps` syntax (the removal is the reason
`aya-obj 0.6.0` documents its `LegacyMap` type against the libbpf v1.0 roadmap).
So libbpf 1.3.0 refuses this object **by design**, regardless of whether the
programs are valid.

## 3. Aya 0.16 loader does support this object (evidence, no guess)

### 3a. Parser (`aya-obj 0.6.0`)

- `EbpfSectionKind::from_name` maps `"maps"` → `Maps` and `".maps"` → `BtfMaps`
  (`aya-obj-0.6.0/src/obj.rs:1021-1023`).
- `parse_maps_section` parses each symbol as a 28-byte `bpf_map_def` into
  `Map::Legacy(LegacyMap { … })` (`aya-obj-0.6.0/src/obj.rs:760`), i.e. legacy
  maps are a first-class supported input, not an error.

### 3b. Map creation (`aya 0.16.0`)

- `Ebpf::load` parses, then for each map calls `MapData::create` →
  `bpf_create_map` (`aya-0.16.0/src/bpf.rs`, `src/maps/mod.rs:903`).
- `bpf_create_map` fills `bpf_attr` from `def.map_type()/key_size()/…` for any
  `aya_obj::Map`, and only special-cases `Map::Btf` for BTF type IDs. A
  `Map::Legacy` simply skips the BTF-type branch and is created normally
  (`aya-0.16.0/src/sys/bpf.rs:54-125`). There is **no** rejection of legacy maps.

### 3c. Empirical pure-parse proof on the exact object

A local harness depending only on `aya-obj 0.6.0` (the parser `aya 0.16` uses),
calling `Object::parse(&bytes)` — **no BPF syscalls, no `Ebpf::load`** — on
`target/generated/hydra-ebpf/guard-ebpf.o` (SHA `56585906…`) prints:

```
AYA_PARSE_OK maps=4 programs=2
has_btf_relocations=false
maps: ["COUNTERS", "EVENTS", "SCOPES", "SCOPE_COUNT"]
map COUNTERS: kind=Maps type=6 key=4 value=8 max=8
map EVENTS: kind=Maps type=27 key=0 value=0 max=1048576
map SCOPES: kind=Maps type=2 key=4 value=1024 max=1
map SCOPE_COUNT: kind=Maps type=2 key=4 value=4 max=1
```

So Aya's parser accepts the object and recovers all four maps with the exact ABI
definitions. `has_btf_relocations=false` means `Ebpf::load` will not require
target-BTF CO-RE relocation for these programs.

### 3d. What `Ebpf::load` does and does not do

`Ebpf::load` builds `ProgramData` for both programs and creates the maps, but it
does **not** call `BPF_PROG_LOAD`; programs load on `SchedClassifier::load()`
(`aya-0.16.0/src/programs/tc.rs:220`, `load_program_without_attach_type(
BPF_PROG_TYPE_SCHED_CLS, …)`). So a genuine load-only gate must call
`program.load()` per program after `Ebpf::load`.

## 4. Root cause

| Layer | Behaviour | Evidence |
|---|---|---|
| object | legacy `maps`, 4 × 28-byte `bpf_map_def`, no `.maps` | team1 `obj-sections.txt`, local ELF |
| `bpftool`/libbpf 1.3.0 | refuses legacy `maps` at `bpf_object__open` | team1 `bpftool-load.log` |
| kernel verifier | **never invoked** | no `BPF_PROG_LOAD` reached |
| Aya 0.16 parser (`aya-obj 0.6.0`) | accepts legacy `maps` → `Map::Legacy` | §3a, §3c |
| Aya 0.16 loader | creates `Map::Legacy` via `bpf_create_map` | §3b |

Root cause: **the load-only gate used the wrong loader (`bpftool`/libbpf) for an
Aya-produced object.** The production loader (Aya 0.16) supports the object.

## 5. Minimal fix plan — test-only Aya load-only helper (NOT implemented)

Run the load-only gate through the **same Aya 0.16 loader the product uses**,
without attaching. This keeps the object, maps, ABI and SHA (`56585906…`)
unchanged. No kernel map rewrite is required or recommended.

### 5a. Behaviour (exactly the gate)

```
sha256(object) == expected 56585906…
Ebpf::load(object)                 # parse + create 4 maps (needs CAP_BPF)
SchedClassifier::load()            # guard_ingress  -> BPF_PROG_LOAD (verifier)
SchedClassifier::load()            # guard_egress   -> BPF_PROG_LOAD (verifier)
drop(Ebpf)                         # close map/program fds
# NO attach, NO pin, NO netlink, NO qdisc
```

### 5b. API contract (proposed)

```rust
// test-only crate, e.g. tests/loader/guard-load-only/  (standalone workspace)
pub struct LoadReport {
    pub object_sha256: String,
    pub programs: Vec<ProgramOutcome>, // "guard_ingress", "guard_egress"
}
pub struct ProgramOutcome {
    pub name: String,
    pub loaded: bool,
    pub error: Option<String>, // includes the verifier log on failure
}
pub enum LoadError {
    ShaMismatch { expected: String, actual: String },
    ObjectLoad(String),        // Ebpf::load error (parse or map create)
    ProgramMissing(String),    // program name not in object
    ProgramType(String),       // not a SchedClassifier
}

pub fn load_only(object: &[u8], expected_sha256: &str) -> Result<LoadReport, LoadError>;
```

CLI (test binary, not a product command):
`guard-load-only <path/to/guard-ebpf.o> <expected-sha256>`; exit 0 iff both
programs load. On failure, print each program's error/verifier log.

### 5c. Dependencies

- `aya = "0.16"` — the exact production loader crate/version (already used by
  `apps/hydra-guard`; no new loader, no version drift).
- `sha2 = "0.10"` — SHA-256 verify of the object bytes (already in `Cargo.lock`).

No other dependencies; no `bpftool`, no libbpf.

### 5d. Placement and compile owner

- **Recommended:** a standalone test-only crate with its **own `[workspace]`**
  (like `ebpf/hydra-ebpf`), so it never becomes a root-workspace member and never
  adds `aya` to Core/Proxy. Placement `tests/loader/guard-load-only/` requires the
  integration owner to add it to the root `exclude` (root Cargo is integration-owned;
  the kernel owner must not edit it).
- **Compile owner:** build/release/integration owner — **not** the kernel owner.
  team1 has no Rust toolchain, so the helper must be **prebuilt on the build host**
  and transferred with the gate (test-only artifact, not shipped as a product CLI).
- **Alternative (Guard-owned):** a feature-gated test binary inside
  `apps/hydra-guard` reusing `EMBEDDED_OBJECT` + the `AyaKernel` load path. This is
  a Guard source change (peer owner) and adds a bin target; it avoids a separate
  crate but touches product code. Not preferred.

### 5e. Driver change (harness owner)

Replace the `bpftool prog load` step of the `load-only` phase with the
`guard-load-only` binary above. Keep `embedded_object_identity` as-is. Do not
rename the gate to imply a verifier verdict it did not obtain; report
`aya_load_only_accepts_both_programs`. The `production_iptables_unchanged` false
positive is a separate harness fix (counter/timestamp-free normalisation).

## 6. What remains UNTESTED

- **Kernel verifier via Aya:** `BPF_PROG_LOAD` for `guard_ingress`/`guard_egress`
  through Aya 0.16 — **NOT RUN** (needs the team1 Aya load-only helper).
- TCX attach, capture chain, byte integrity, `TCX_NEXT` chain proof, SIGKILL
  auto-detach, mirroring: **NOT RUN**.
- The Aya `Ebpf::load` map-creation step and `program.load()` were **not** run
  locally (they are privileged `BPF_*` syscalls); only the pure `Object::parse`
  was run locally.

## 7. Rejected alternative — do not rewrite the kernel maps now

Emitting BTF-defined `.maps` (aya-ebpf `btf_maps`) would make the object openable
by libbpf tools, but it is **not required** for the Aya production loader, would
change the object and its SHA, and would need a full kernel re-review. The
instruction is to avoid rewriting approved kernel maps unnecessarily. Keep the
legacy `maps` object; use the Aya loader for the gate. Revisit only if a libbpf
tool (bpftool/gen skeleton) must inspect the object in future.

## 8. Reproduction (local, non-privileged)

Pure parse of the exact object (no BPF syscalls), using `aya-obj 0.6.0`:

```sh
# isolated harness in /tmp with its own workspace; deps: aya-obj = "0.6.0"
cargo run --offline -- target/generated/hydra-ebpf/guard-ebpf.o
# -> AYA_PARSE_OK maps=4 programs=2 ; has_btf_relocations=false
```

The privileged load-only gate (Aya `Ebpf::load` + `SchedClassifier::load`) must run
on team1 only, via the helper in §5.

## 9. Status changes

- Object `56585906e244a03209a4579652ad156abae6ef948adacad85734566076c3967f`
  (171008 B): **Aya actual load UNTESTED; libbpf-unsupported.** Not a kernel
  verifier failure; not a proven object defect.
- Older `673fcf7b…`, `ffd0ba2a…`, `732a71ce…`: still superseded / do not load.
- Kernel verifier, attach, capture, SIGKILL: **NOT RUN.**
