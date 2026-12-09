#!/usr/bin/env python3
"""Pure unit checks for the team1 Guard acceptance driver helpers.

No socket is opened, no binary is executed, no network namespace is created.
These checks cover the deterministic payload formula, the JSONL evidence
comparison, the ASCII preview comparison, and the embedded-object ELF locator.
Run with: python3 tests/operator/guard-team1/selftest.py
"""

from __future__ import annotations

import contextlib
import io
import json
import struct
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import embed_object  # noqa: E402
import fixture  # noqa: E402
import verify  # noqa: E402


def check(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def test_payload() -> None:
    for length in (0, 1, 4, 127, 128, 129, 200):
        blob = fixture.payload(length)
        check(len(blob) == length, f"payload length {length}")
        check(blob == fixture.payload(length), "payload is deterministic")
        check(all(65 <= byte <= 90 for byte in blob), "ASCII payload stays A..Z")
    binary = fixture.payload(200, binary=True)
    check(len(binary) == 200, "binary payload length")
    check(any(byte > 127 for byte in binary), "binary payload is not ASCII")


def test_payload_prefixes() -> None:
    check(fixture.payload(0) == b"", "empty payload")
    check(len(fixture.payload(200)) == 200, "long payload")
    check(
        fixture.payload(130)[:128] == fixture.payload(128),
        "payload prefix is stable",
    )


def test_fixture_evidence() -> None:
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        server = root / "server.jsonl"
        client = root / "client.jsonl"
        out = root / "out.jsonl"
        payload = fixture.payload(4)
        digest = fixture.digest(payload)
        out_blob = (fixture.OUT_OF_SCOPE_MARKER + b"abcd")
        out_digest = fixture.digest(out_blob)
        server.write_text(
            "\n".join(
                json.dumps(row)
                for row in [
                    {"event": "recv", "transport": "udp", "scope": "in_scope",
                     "len": 0, "sha256": fixture.digest(b"")},
                    {"event": "recv", "transport": "udp", "scope": "in_scope",
                     "len": 4, "sha256": digest},
                    {"event": "recv", "transport": "udp", "scope": "out_of_scope",
                     "len": len(out_blob), "sha256": out_digest},
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        client.write_text(
            "\n".join(
                json.dumps(row)
                for row in [
                    {"event": "exchange", "transport": "udp", "scope": "in_scope",
                     "len": 4, "sha256": digest, "ok": True},
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        out.write_text(
            "\n".join(
                json.dumps(row)
                for row in [
                    {"event": "sent", "transport": "udp", "scope": "out_of_scope",
                     "len": len(out_blob), "sha256": out_digest},
                    {"event": "exchange", "transport": "udp", "scope": "out_of_scope",
                     "len": len(out_blob), "sha256": out_digest, "ok": True},
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        args = type(
            "Args",
            (),
            {
                "server_log": str(server),
                "client_log": str(client),
                "out_of_scope_log": str(out),
                "marker": fixture.OUT_OF_SCOPE_MARKER.decode(),
            },
        )()
        with contextlib.redirect_stdout(io.StringIO()):
            rc = verify.run_fixture(args)
        check(rc == 0, "fixture evidence passes")


def _synthetic_elf(machine: int) -> bytes:
    # 64-byte ELF64 header + a section-header table large enough to pass the
    # 64 KiB sanity window. The locator only reads e_machine and the bounds.
    header = bytearray(64)
    header[0:4] = b"\x7fELF"
    header[4] = 2  # ELFCLASS64
    header[5] = 1  # ELFDATA2LSB
    header[6] = 1  # EV_CURRENT
    struct.pack_into("<H", header, 0x10, 1)  # e_type = ET_REL
    struct.pack_into("<H", header, 0x12, machine)  # e_machine
    struct.pack_into("<I", header, 0x14, 1)  # e_version
    struct.pack_into("<Q", header, 0x28, 64)  # e_shoff
    struct.pack_into("<H", header, 0x34, 64)  # e_ehsize
    struct.pack_into("<H", header, 0x3A, 64)  # e_shentsize
    struct.pack_into("<H", header, 0x3C, 1024)  # e_shnum
    total = 64 + 1024 * 64
    return bytes(header) + b"\x00" * (total - 64)


def test_embedded_object_locator() -> None:
    bpf = _synthetic_elf(embed_object.EM_BPF)
    found = embed_object.candidates(bpf)
    check(len(found) == 1, "one synthetic BPF object")
    check(found[0][1] - found[0][0] == len(bpf), "object bounds are the whole blob")
    check(embed_object.digest(bpf) == embed_object.digest(bpf), "digest is stable")

    x86 = _synthetic_elf(62)
    check(embed_object.candidates(x86) == [], "x86-64 ELF is not an object")


def main() -> int:
    tests = [
        test_payload,
        test_payload_prefixes,
        test_fixture_evidence,
        test_embedded_object_locator,
    ]
    for test in tests:
        test()
        print(f"ok  {test.__name__}")
    print(f"{len(tests)} checks passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
