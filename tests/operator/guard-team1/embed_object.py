#!/usr/bin/env python3
"""Extract the eBPF object embedded in a `hydra-guard --features kernel` binary.

This is a *static* helper: it reads the binary as bytes and never executes it.
`include_bytes!` stores the object verbatim in the binary's read-only data, so
the object is recovered by locating the ELF header whose `e_machine` is
`EM_BPF` (247) and whose section-header table bounds a complete file.

Usage:
  embed_object.py extract <binary> --out <file> [--expected <sha256>]
  embed_object.py list <binary>

Exit codes:
  0  exactly one object was extracted and (if requested) matched the digest
  1  the object is missing, ambiguous, or the digest did not match
  2  bad usage / unreadable input
"""

from __future__ import annotations

import argparse
import hashlib
import struct
import sys
from pathlib import Path

ELF_MAGIC = b"\x7fELF"
EM_BPF = 247
# Reviewed Guard kernel objects have been 171008–172592 bytes. This is a sanity
# window, not an identity check: the digest is the identity. It keeps a
# false-positive ELF window from being reported as the object.
MIN_OBJECT_BYTES = 64 * 1024
MAX_OBJECT_BYTES = 8 * 1024 * 1024


def _u16(data: bytes, offset: int) -> int:
    return struct.unpack_from("<H", data, offset)[0]


def _u64(data: bytes, offset: int) -> int:
    return struct.unpack_from("<Q", data, offset)[0]


def _elf_end(data: bytes, start: int) -> int | None:
    """Return the end offset of an ELF64 LSB relocatable image, or None.

    Only the fields needed to bound a relocatable BPF object are read. A
    truncated or non-ELF64 image is rejected instead of guessed.
    """
    if start + 64 > len(data):
        return None
    ident = data[start : start + 16]
    if ident[:4] != ELF_MAGIC:
        return None
    if ident[4] != 2 or ident[5] != 1:  # ELFCLASS64, ELFDATA2LSB
        return None
    e_machine = _u16(data, start + 0x12)
    if e_machine != EM_BPF:
        return None
    e_phoff = _u64(data, start + 0x20)
    e_shoff = _u64(data, start + 0x28)
    e_phentsize = _u16(data, start + 0x36)
    e_phnum = _u16(data, start + 0x38)
    e_shentsize = _u16(data, start + 0x3A)
    e_shnum = _u16(data, start + 0x3C)
    if e_shnum == 0:
        return None
    end = max(
        start + e_phoff + e_phnum * e_phentsize,
        start + e_shoff + e_shnum * e_shentsize,
    )
    if end <= start or end > len(data):
        return None
    # A relocatable object's section-header table is the last structure; the
    # file ends exactly there. If the computed window is implausible, reject it.
    size = end - start
    if not (MIN_OBJECT_BYTES <= size <= MAX_OBJECT_BYTES):
        return None
    return end


def candidates(data: bytes) -> list[tuple[int, int]]:
    """All (start, end) ELF64/EM_BPF images in `data`, in file order."""
    found: list[tuple[int, int]] = []
    cursor = 0
    while True:
        at = data.find(ELF_MAGIC, cursor)
        if at < 0:
            break
        end = _elf_end(data, at)
        if end is not None:
            found.append((at, end))
        cursor = at + 4
    return found


def digest(blob: bytes) -> str:
    return hashlib.sha256(blob).hexdigest()


def cmd_list(args: argparse.Namespace) -> int:
    data = Path(args.binary).read_bytes()
    found = candidates(data)
    if not found:
        print("no embedded EM_BPF ELF object found", file=sys.stderr)
        return 1
    for start, end in found:
        blob = data[start:end]
        print(f"offset={start} size={len(blob)} sha256={digest(blob)}")
    return 0


def cmd_extract(args: argparse.Namespace) -> int:
    data = Path(args.binary).read_bytes()
    found = candidates(data)
    if not found:
        print("no embedded EM_BPF ELF object found", file=sys.stderr)
        return 1
    if len(found) != 1:
        print(
            f"expected exactly one embedded object, found {len(found)}; refusing",
            file=sys.stderr,
        )
        for start, end in found:
            print(
                f"  offset={start} size={end - start} sha256={digest(data[start:end])}",
                file=sys.stderr,
            )
        return 1
    start, end = found[0]
    blob = data[start:end]
    actual = digest(blob)
    if args.expected and actual != args.expected.lower():
        print(
            f"embedded object sha256 {actual} does not match expected {args.expected.lower()}",
            file=sys.stderr,
        )
        return 1
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(blob)
    print(f"offset={start} size={len(blob)} sha256={actual}")
    return 0


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    p_list = sub.add_parser("list", help="list embedded EM_BPF objects")
    p_list.add_argument("binary")
    p_list.set_defaults(func=cmd_list)

    p_extract = sub.add_parser("extract", help="extract the single embedded object")
    p_extract.add_argument("binary")
    p_extract.add_argument("--out", required=True)
    p_extract.add_argument("--expected", default=None)
    p_extract.set_defaults(func=cmd_extract)

    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except OSError as error:
        print(f"cannot read input: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
