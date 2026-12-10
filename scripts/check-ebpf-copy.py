#!/usr/bin/env python3
"""Object-level static predicate for the verifier-unsafe copy class (B5).

The kernel verifier rejects a copy whose length it cannot bound to the
destination buffer (team1 run 3: `invalid write to stack R5 off=0 size=1`, a
variable-length `memcpy(event.bytes, payload, captured)`). Since the ABI v2
record (592 bytes) no longer fits on the BPF stack, the capture path assembles
the record **in place** in the reserved ring slot:

- the payload tail and `reserved` fields are cleared with constant-size
  `memset` pseudo-calls (`r3` = immediate length),
- the 80-byte header is stamped with inline constant-offset stores,
- payload bytes are written only by the approved read helpers (26/68), whose
  size is bounded by the destination slice and checked by `check-ebpf-b3.py`.

This checks the emitted disassembly for that class *before* any privileged
load:

1. No store may use a dynamic (register + register) destination address; every
   store must be at a constant offset from a base register. A `memcpy`/`memmove`
   loop with a computed destination writes `*(u8 *)(r5 + r4)`, which is exactly
   the rejected shape.
2. In any function that touches the ring (reserve/submit or read helpers),
   every pseudo-call to a memory builtin must carry an **immediate** length
   argument (`r3`): a variable-length `memcpy(dst, src, len)` is the class the
   verifier rejected. The length is resolved by the nearest preceding `r3`
   assignment in the linear disassembly (a static *prediction*, not the
   verifier: a length selected across branches before the call would be
   reported as a failure, never silently passed).
3. The header stamp must cover the full `HEADER_SIZE` bytes of one base
   register with constant-offset stores, and the payload-tail clear must be a
   pseudo-call of exactly `MAX_CAPTURE_BYTES` immediate bytes.

Conservative: anything it cannot classify as constant-size is a failure.
"""

from __future__ import annotations

import re
import sys

# ABI v2 record geometry (keep in sync with crates/hydra-ebpf-common).
HEADER_SIZE = 80
MAX_CAPTURE_BYTES = 512

STORE_RE = re.compile(r"\*\((u8|u16|u32|u64) \*\)\(r(\d+) \+ ([^)]*)\) =")
R3_IMM_RE = re.compile(r"^\s*\d+:\s*r3 = (0x[0-9a-f]+|\d+)$")
R3_ANY_RE = re.compile(r"^\s*\d+:\s*r3 = ")
PSEUDO_CALL_RE = re.compile(r"^\s*\d+:\s*call -0x1$")
ANY_CALL_RE = re.compile(r"^\s*\d+:\s*call ")
RING_HELPER_RE = re.compile(r"^\s*\d+:\s*call (0x1a|0x44|0x53|0x54)$")

WIDTH = {"u8": 1, "u16": 2, "u32": 4, "u64": 8}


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
            off = m.group(3).strip()
            if imm(off) is None:
                print(f"check-ebpf-copy: dynamic store in {name}: {line.strip()}", file=sys.stderr)
                ok = False

    # Rule 2 + 3: record assembly is constant-size only.
    tail_clear_found = False
    for name, body in funcs.items():
        touches_ring = any(RING_HELPER_RE.search(line) for line in body)
        if not touches_ring:
            continue

        # 2a: every pseudo-call must have an immediate length argument.
        last_r3 = None  # ("imm", value) | ("reg", None)
        for line in body:
            m = R3_IMM_RE.match(line)
            if m:
                last_r3 = ("imm", int(m.group(1), 0))
                continue
            if R3_ANY_RE.match(line):
                last_r3 = ("reg", None)
                continue
            if PSEUDO_CALL_RE.match(line):
                if last_r3 is None or last_r3[0] != "imm":
                    print(
                        "check-ebpf-copy: pseudo-call without immediate length in "
                        f"{name}: {line.strip()}",
                        file=sys.stderr,
                    )
                    ok = False
                elif last_r3[1] == MAX_CAPTURE_BYTES:
                    tail_clear_found = True
                last_r3 = None
                continue
            if ANY_CALL_RE.match(line):
                # Any other call clobbers argument registers.
                last_r3 = None

        # 3a: header stamp coverage at one base register, plus constant-size
        # memset clears of header fields (the `reserved`/`reserved2` regions
        # are cleared with 12-byte memsets, not inline stores). Constant-size
        # memsets with length <= HEADER_SIZE are counted at face value; the
        # payload-tail clear (== MAX_CAPTURE_BYTES) is covered by rule 3b.
        header_memset_bytes = 0
        last_r3 = None  # ("imm", value) | ("reg", None)
        for line in body:
            m = R3_IMM_RE.match(line)
            if m:
                last_r3 = ("imm", int(m.group(1), 0))
                continue
            if R3_ANY_RE.match(line):
                last_r3 = ("reg", None)
                continue
            if PSEUDO_CALL_RE.match(line):
                if last_r3 is not None and last_r3[0] == "imm" and 0 < last_r3[1] <= HEADER_SIZE:
                    header_memset_bytes += last_r3[1]
                last_r3 = None
                continue
            if ANY_CALL_RE.match(line):
                # Any other call clobbers argument registers.
                last_r3 = None

        by_base = {}
        for line in body:
            m = STORE_RE.search(line)
            if not m:
                continue
            off = imm(m.group(3).strip())
            if off is None:
                continue
            by_base.setdefault(m.group(2), set()).update(
                range(off, off + WIDTH[m.group(1)])
            )
        best = max(
            (sum(1 for o in range(HEADER_SIZE) if o in s) for s in by_base.values()),
            default=0,
        )
        if best + header_memset_bytes < HEADER_SIZE:
            print(
                f"check-ebpf-copy: header stamp covers only {best} store bytes + "
                f"{header_memset_bytes} memset bytes of {HEADER_SIZE} in {name}",
                file=sys.stderr,
            )
            ok = False

    if tail_clear_expected(funcs) and not tail_clear_found:
        print(
            "check-ebpf-copy: no constant-size payload-tail clear of "
            f"{MAX_CAPTURE_BYTES} bytes found",
            file=sys.stderr,
        )
        ok = False

    if not ok:
        print("check-ebpf-copy: verifier-unsafe copy pattern detected", file=sys.stderr)
        return 1
    print(
        "check-ebpf-copy: record assembled in ring slot from constant-size writes; "
        "no dynamic-offset stores (static predicate)"
    )
    return 0


def tail_clear_expected(funcs) -> bool:
    """Any function touches the ring at all."""
    return any(RING_HELPER_RE.search(line) for body in funcs.values() for line in body)


if __name__ == "__main__":
    sys.exit(main())
