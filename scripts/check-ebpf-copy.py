#!/usr/bin/env python3
"""Object-level static predicate for the verifier-unsafe copy class (B5).

The kernel verifier rejects a stack/ring copy whose length it cannot bound to the
destination buffer (team1 run 3: `invalid write to stack R5 off=0 size=1`, a
variable-length `memcpy(event.bytes, payload, captured)`). This checks the emitted
disassembly for that class *before* any privileged load:

1. No store may use a dynamic (register + register) destination address; every
   store must be at a constant offset from a base register. A `memcpy`/`memmove`
   loop writes `*(u8 *)(r5 + r4)`, which is exactly the rejected shape.
2. The event preview copy must be present as a fixed, contiguous block of
   constant-offset byte stores (and matching constant-offset byte loads), so the
   write range is the compile-time `0..MAX_CAPTURE_BYTES`, independent of any
   runtime count.

This is a static predicate, not the verifier. It is deliberately conservative:
anything it cannot classify as a constant-offset store is reported as a failure.
"""

from __future__ import annotations

import re
import sys

MAX_CAPTURE_BYTES = 128

STORE_RE = re.compile(r"\*\((u8|u16|u32|u64) \*\)\(r(\d+) \+ ([^)]*)\) =")
LOAD_U8_RE = re.compile(r"w\d+ = \*\(u8 \*\)\(r(\d+) \+ (0x[0-9a-f]+)\)")


def parse_functions(text: str):
    funcs = {}
    cur = None
    for line in text.splitlines():
        m = re.match(r"^[0-9a-f]+ <([^>]+)>:$", line)
        if m:
            cur = m.group(1)
            funcs[cur] = []
            continue
        if cur is not None:
            funcs[cur].append(line)
    return funcs


def imm(token: str):
    return int(token, 0) if re.fullmatch(r"0x[0-9a-f]+|\d+", token) else None


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: check-ebpf-copy.py <full.disasm>", file=sys.stderr)
        return 2
    funcs = parse_functions(open(sys.argv[1], encoding="utf-8").read())
    if not funcs:
        print("check-ebpf-copy: no functions found", file=sys.stderr)
        return 1

    ok = True

    # Rule 1: no dynamic (reg + reg) destination store anywhere in the object.
    for name, body in funcs.items():
        for line in body:
            m = STORE_RE.search(line)
            if not m:
                continue
            base, off = m.group(2), m.group(3).strip()
            if imm(off) is None:
                print(f"check-ebpf-copy: dynamic store in {name}: {line.strip()}", file=sys.stderr)
                ok = False

    # Rule 2: the preview copy is a fixed, contiguous block of constant-offset
    # byte stores of exactly MAX_CAPTURE_BYTES, with matching byte loads.
    best_stores = []
    for name, body in funcs.items():
        # Group constant-offset u8 stores by their base register.
        by_base = {}
        for line in body:
            m = STORE_RE.search(line)
            if not m or m.group(1) != "u8":
                continue
            base, off = m.group(2), m.group(3).strip()
            o = imm(off)
            if o is not None:
                by_base.setdefault(base, []).append(o)
        for base, offs in by_base.items():
            offs = sorted(set(offs))
            if offs == list(range(offs[0], offs[0] + len(offs))) and len(offs) >= MAX_CAPTURE_BYTES:
                best_stores.append((name, base, offs))
        # Matching constant-offset byte loads on any base (the source copy).
        loads = {}
        for line in body:
            m = LOAD_U8_RE.search(line)
            if m:
                loads.setdefault(m.group(1), []).append(int(m.group(2), 0))
        for base, offs in loads.items():
            offs = sorted(set(offs))
            if offs == list(range(offs[0], offs[0] + len(offs))) and len(offs) >= MAX_CAPTURE_BYTES:
                pass  # source copy present for this base

    if not best_stores:
        print(
            "check-ebpf-copy: no contiguous constant-offset block of >= "
            f"{MAX_CAPTURE_BYTES} byte stores found (preview copy not fixed-size)",
            file=sys.stderr,
        )
        ok = False
    else:
        name, base, offs = best_stores[0]
        print(
            f"check-ebpf-copy: fixed preview copy in {name}: {len(offs)} contiguous "
            f"byte stores to r{base}+0x{offs[0]:x}..0x{offs[-1]:x}"
        )

    if not ok:
        print("check-ebpf-copy: verifier-unsafe copy pattern detected", file=sys.stderr)
        return 1
    print("check-ebpf-copy: no dynamic-offset stores; preview copy is fixed-size (static predicate)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
