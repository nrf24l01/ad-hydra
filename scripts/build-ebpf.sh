#!/usr/bin/env bash
# Build the Hydra Guard TCX observation object in an isolated kernel toolchain.
#
# This script never attaches a program, never loads a map, never touches an
# interface and never runs Hydra. It only produces the ELF object and its
# SHA-256 under target/generated/hydra-ebpf/ and performs static ELF checks.
#
# Pins (see docs/guard-kernel-implementation.md):
#   nightly-2026-10-23 -> rustc 1.101.0-nightly (7189d39d9 2026-10-22)
#                         LLVM 23.1.4
#   bpf-linker 0.13.0   -> LLVM 23.1.4
#
# The toolchain and bpf-linker are resolved from $HOME/.guard-tools by default;
# nothing is installed and no global/system toolchain is changed.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
tools_dir="${GUARD_TOOLS_DIR:-$HOME/.guard-tools}"
toolchain_dir="$tools_dir/toolchain"
nightly="${GUARD_NIGHTLY:-nightly-2026-10-23}"
bpf_linker="${BPF_LINKER:-$tools_dir/bin/bpf-linker}"
crate_dir="$repo_root/ebpf/hydra-ebpf"
out_dir="$repo_root/target/generated/hydra-ebpf"
out_obj="$out_dir/guard-ebpf.o"
out_sha="$out_obj.sha256"

fail() {
    printf 'build-ebpf: %s\n' "$*" >&2
    exit 1
}

need() {
    command -v "$1" >/dev/null 2>&1 || fail "missing required tool: $1"
}

# --- toolchain resolution ---------------------------------------------------
using_local_toolchain=0
if [[ -x "$toolchain_dir/bin/cargo" && -x "$toolchain_dir/bin/rustc" ]]; then
    cargo_cmd=("$toolchain_dir/bin/cargo")
    using_local_toolchain=1
elif command -v rustup >/dev/null 2>&1; then
    cargo_cmd=(rustup run "$nightly" cargo)
else
    fail "no isolated toolchain at $toolchain_dir/bin (expected cargo+rustc); install $nightly with rust-src there (see docs/guard-kernel-implementation.md) or provide rustup"
fi

[[ -x "$bpf_linker" ]] || fail "missing bpf-linker at $bpf_linker (expected v0.13.0, LLVM 23.1.4)"
if [[ "$using_local_toolchain" -eq 1 && ! -f "$toolchain_dir/lib/rustlib/src/rust/library/core/src/lib.rs" ]]; then
    fail "rust-src is missing from $toolchain_dir (needed for -Z build-std=core)"
fi
need llvm-readelf
need llvm-objdump
need sha256sum

export PATH="$tools_dir/bin:$toolchain_dir/bin:$PATH"
# The repository config wraps rustc with a local cache; a cross-target BPF build
# must not go through it.
export RUSTC_WRAPPER=
export CARGO_HOME="${GUARD_CARGO_HOME:-$tools_dir/cargo-home}"
export CARGO_TARGET_DIR="${GUARD_CARGO_TARGET_DIR:-$tools_dir/target/hydra-ebpf}"

# --- build ------------------------------------------------------------------
cd "$crate_dir"
"${cargo_cmd[@]}" build --release --locked --target bpfel-unknown-none -Z build-std=core

obj_src="$CARGO_TARGET_DIR/bpfel-unknown-none/release/hydra-ebpf"
[[ -f "$obj_src" ]] || fail "build did not produce $obj_src"

mkdir -p "$out_dir"

# Publish atomically per file: write a same-directory temp, fsync, rename. A
# reader that verifies the SHA before load therefore never sees a torn object.
# The pair fails closed: if the SHA cannot be published, the object is removed.
publish_pair() {
    local obj_tmp sha_tmp
    obj_tmp="$(mktemp "$out_dir/.guard-ebpf.o.XXXXXX")" || return 1
    sha_tmp="$(mktemp "$out_dir/.guard-ebpf.o.sha256.XXXXXX")" || {
        rm -f "$obj_tmp"
        return 1
    }
    if ! cp "$obj_src" "$obj_tmp"; then
        rm -f "$obj_tmp" "$sha_tmp"
        return 1
    fi
    if ! chmod 0644 "$obj_tmp"; then
        rm -f "$obj_tmp" "$sha_tmp"
        return 1
    fi
    sync "$obj_tmp" 2>/dev/null || true
    if ! mv -f "$obj_tmp" "$out_obj"; then
        rm -f "$obj_tmp" "$sha_tmp"
        return 1
    fi
    if ! ( cd "$out_dir" && sha256sum guard-ebpf.o >"$sha_tmp" ); then
        rm -f "$sha_tmp" "$out_obj"
        return 1
    fi
    chmod 0644 "$sha_tmp" 2>/dev/null || true
    sync "$sha_tmp" 2>/dev/null || true
    if ! mv -f "$sha_tmp" "$out_sha"; then
        rm -f "$sha_tmp" "$out_obj" "$out_sha"
        return 1
    fi
    return 0
}

if ! publish_pair; then
    rm -f "$out_obj" "$out_sha"
    fail "atomic publish failed; removed the object/SHA pair (fail closed)"
fi

# --- static ELF checks ------------------------------------------------------
elf_header="$(llvm-readelf -h "$out_obj")"
grep -q 'EM_BPF' <<<"$elf_header" || fail "object is not EM_BPF"
grep -q 'little endian' <<<"$elf_header" || fail "object is not little endian"

sections="$(llvm-readelf -S "$out_obj")"
for section in classifier maps .BTF; do
    grep -q " ${section} " <<<"$sections" || fail "missing ELF section $section"
done

symbols="$(llvm-readelf -s "$out_obj")"
for symbol in guard_ingress guard_egress SCOPES SCOPE_COUNT EVENTS COUNTERS; do
    grep -qE "[[:space:]]${symbol}\$" <<<"$symbols" || fail "missing ELF symbol $symbol"
done

# Verify, per program function, that the value moved into r0 immediately before
# the terminating `exit` is -1 (TCX_NEXT / TC_ACT_UNSPEC). This parses the
# disassembly by function so a `0xffffffff` anywhere else cannot satisfy it.
llvm-objdump -d --no-show-raw-insn -j classifier "$out_obj" >"$out_dir/.classifier.disasm"
python3 - "$out_dir/.classifier.disasm" <<'PY' || fail "classifier return action is not TCX_NEXT (-1)"
import re
import sys

text = open(sys.argv[1], encoding="utf-8").read()
blocks = re.split(r"^[0-9a-f]+ <(?P<name>[^>]+)>:$", text, flags=re.M)
# re.split yields [pre, name1, body1, name2, body2, ...]
funcs = {}
for i in range(1, len(blocks), 2):
    funcs[blocks[i]] = blocks[i + 1]

def last_r0_before_exit(body):
    value = None
    for line in body.splitlines():
        m = re.search(r"\br0 = (0x[0-9a-f]+|-?\d+)", line)
        if m:
            value = m.group(1)
        if re.search(r"\bexit\b", line):
            return value
    return None

ok = True
for name in ("guard_ingress", "guard_egress"):
    body = funcs.get(name)
    if body is None:
        print(f"missing classifier function {name}")
        ok = False
        continue
    value = last_r0_before_exit(body)
    # 0xffffffff is -1 as a 32-bit action; accept the signed spelling too.
    if value not in ("0xffffffff", "-1"):
        print(f"{name}: r0 before exit is {value!r}, expected 0xffffffff (-1 TCX_NEXT)")
        ok = False
sys.exit(0 if ok else 1)
PY

# Verify the object only calls approved helpers: map lookup/update (1/2), ktime
# (5), CPU id (8), skb load bytes (26), skb pull data (39, bounded egress payload
# retry), skb load bytes relative (68), ringbuf reserve/submit (131/132), ringbuf
# discard (133, a failed payload read discards its reservation) and bpf_loop
# (238, only emitted for the constant-iteration record fill — a bounded loop the
# kernel verifier checks against its iteration argument; it is not a packet,
# socket or map mutation helper). No store, adjust, redirect, clone or inject
# helper.
helper_ids="$(llvm-objdump -d --no-show-raw-insn "$out_obj" \
    | grep -oE 'call 0x[0-9a-f]+' | awk '{print $2}' | sort -u)"
for id in $helper_ids; do
    case "$id" in
        0x1|0x2|0x5|0x8|0x1a|0x27|0x44|0x83|0x84|0x85|0xee) ;;
        *) fail "unexpected helper call $id in object (only approved read/counter/ring helpers allowed)" ;;
    esac
done

# Verify every helper 26/68 call passes a size whose lower bound is >= 1. The
# verifier rejects `ARG_CONST_SIZE` with a possibly-zero size; this abstracts the
# disassembly per register and fails on any callsite it cannot prove >= 1.
llvm-objdump -d --no-show-raw-insn "$out_obj" >"$out_dir/.full.disasm"
python3 "$repo_root/scripts/check-ebpf-b3.py" "$out_dir/.full.disasm" \
    || fail "helper 26/68 size lower bound is not provably >= 1 (B3 regression)"

# Verify no variable-length copy survives (B5): a `memcpy`/`memmove` call, or any
# dynamic (register + register) destination store, is the class the verifier
# rejected at team1 run 3. Also require the preview copy to be a fixed contiguous
# constant-offset block so its write range is the compile-time 0..128.
if llvm-readelf -rW "$out_obj" | grep -qE 'R_BPF_64_32[[:space:]]+[0-9a-f]+[[:space:]]+(memcpy|memmove)$'; then
    fail "object calls memcpy/memmove (variable-length copy is verifier-unsafe; B5)"
fi
python3 "$repo_root/scripts/check-ebpf-copy.py" "$out_dir/.full.disasm" \
    || fail "verifier-unsafe variable-length copy pattern detected (B5 regression)"

rm -f "$out_dir/.classifier.disasm" "$out_dir/.full.disasm"

size="$(stat -c %s "$out_obj")"
sha="$(cut -d' ' -f1 "$out_sha")"
printf 'build-ebpf: object=%s size=%s sha256=%s\n' "$out_obj" "$size" "$sha"
printf 'build-ebpf: programs=guard_ingress,guard_egress maps=SCOPES,SCOPE_COUNT,EVENTS,COUNTERS\n'
printf 'build-ebpf: action=TCX_NEXT(-1) both programs verified from disassembly\n'
printf 'build-ebpf: verifier/attach/packet/SIGKILL checks are NOT RUN (authorized team1 only)\n'
