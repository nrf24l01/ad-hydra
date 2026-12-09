#!/usr/bin/env python3
"""Pure tests for the Guard mirror archive parser (no sockets, no lab).

Two independent kinds of evidence are used on purpose:

* Hard-coded golden bytes with a recorded SHA-256. They were derived by hand
  from the documented on-wire layout in
  ``apps/hydra-guard/src/capture/mirroring/record.rs`` and
  ``.../sink/archive.rs`` (not produced by this parser), so a round-trip test
  cannot hide a mirrored layout mistake.
* A drift check that reads the Rust sources and compares their numeric
  constants with the Python constants. If the product changes the wire format,
  this test fails instead of silently accepting a stale parser.

Run: python3 tests/operator/guard-mirror/test_mirror_archive.py
"""

from __future__ import annotations

import hashlib
import re
import struct
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent.parent
sys.path.insert(0, str(HERE))

import mirror_archive as ma  # noqa: E402

FAILS = 0
CHECKS = 0


def ok(label: str) -> None:
    global CHECKS
    CHECKS += 1


def bad(label: str, detail: str = "") -> None:
    global FAILS
    FAILS += 1
    print(f"FAIL {label}{(': ' + detail) if detail else ''}")


def expect(condition: bool, label: str, detail: str = "") -> None:
    if condition:
        ok(label)
    else:
        bad(label, detail)


def expect_eq(actual, want, label: str) -> None:
    expect(actual == want, label, f"got {actual!r}, want {want!r}")


def expect_code(fn, want_code: str, label: str) -> None:
    try:
        fn()
    except ma.ArchiveError as error:
        if error.code == want_code:
            ok(label)
        else:
            bad(label, f"error code {error.code!r}, want {want_code!r} ({error})")
        return
    except Exception as error:  # pragma: no cover - defensive
        bad(label, f"unexpected exception {type(error).__name__}: {error}")
        return
    bad(label, "no error raised")


# ---------------------------------------------------------------------------
# Golden bytes (hand-computed from the documented layout, independent of the
# parser). SHA-256 values are part of the contract: drift is a failure.
# ---------------------------------------------------------------------------

ARCHIVE_ID = "6f1c2d3e-4a5b-4c6d-8e7f-9012345678ab"

# The smallest valid record the Rust tests document: 68-byte header + 1-byte
# ids + two 6-byte `[::]:0` endpoints, no payload => 83 bytes.
GOLDEN_MINIMAL_RECORD_HEX = (
    "48594d5201000000000000000000000100000000000000010000000000000000"
    "0000000000000000000000000102010100000001000000010000000100000006"
    "000000067073695b3a3a5d3a305b3a3a5d3a30"
)
GOLDEN_MINIMAL_RECORD_SHA256 = (
    "0b73601055361998233750b292b03625086a4d916ca5bd4a74b0589ca231135a"
)

# One complete file: HYMARCH1 v1 header for ARCHIVE_ID + one 83-byte frame.
GOLDEN_ARCHIVE_HEX = (
    "48594d415243483100010000002436663163326433652d346135622d34633664"
    "2d386537662d3930313233343536373861620000018bcfe56800000000534859"
    "4d52010000000000000000000001000000000000000100000000000000000000"
    "0000000000000000000001020101000000010000000100000001000000060000"
    "00067073695b3a3a5d3a305b3a3a5d3a30"
)

# A two-frame FORMAT fixture: a metadata-only TCP record with original_len=200,
# completeness=partial and `truncated=false`, followed by a zero-length UDP
# record. This is a hand-built *format* fixture, not product-behaviour proof: the
# reviewed Guard sets `truncated=true` for a 200-byte source-truncated
# observation (record.rs:167-176). The shape (partial + no truncation flag) is
# still a valid record, e.g. a midstream observation without the SYN.
GOLDEN_TWO_FRAME_ARCHIVE_HEX = (
    "48594d415243483100010000002436663163326433652d346135622d346336642d"
    "386537662d3930313233343536373861620000019af232b2000000008c48594d52"
    "010000000000019af232b27b0000000000000007000000000000002a0000000000"
    "0000c800000000010102010000000800000009000000150000001100000011706f"
    "6c6963792d3167756172642d74637067756172642d6d6972726f722d6162636431"
    "32333431302e3231332e37372e313a323130383031302e3231332e37372e323a34"
    "303030300000008c48594d52010000000000019af232b3c8000000000000000700"
    "0000000000002b0000000000000000000000000202010100000008000000090000"
    "00150000001100000011706f6c6963792d3167756172642d75647067756172642d"
    "6d6972726f722d616263643132333431302e3231332e37372e313a323130393031"
    "302e3231332e37372e323a3333343137"
)
GOLDEN_TWO_FRAME_ARCHIVE_SHA256 = (
    "1061c8e92af1971ed20400e4072461e65dbfe054bc5d685c7bede510f97040d8"
)


def build_record_bytes(
    *,
    policy: bytes = b"p",
    service: bytes = b"s",
    instance: bytes = b"i",
    local: bytes = b"[::]:0",
    remote: bytes = b"[::]:0",
    direction: int = 1,
    transport: int = 2,
    completeness: int = 1,
    redaction: int = 1,
    flags: int = 0,
    timestamp: int = 1,
    epoch: int = 1,
    observation: int = 0,
    original_len: int = 0,
    captured_len: int = 0,
    payload: bytes = b"",
    magic: bytes = b"HYMR",
    version: int = 1,
    reserved: int = 0,
) -> bytes:
    """Independent encoder used only to build corruption cases."""
    out = bytearray()
    out += magic + bytes([version, flags]) + struct.pack(">H", reserved)
    out += struct.pack(">Q", timestamp)
    out += struct.pack(">Q", epoch)
    out += struct.pack(">Q", observation)
    out += struct.pack(">Q", original_len)
    out += struct.pack(">I", captured_len)
    out += bytes([direction, transport, completeness, redaction])
    strings = [policy, service, instance, local, remote]
    for item in strings:
        out += struct.pack(">I", len(item))
    for item in strings:
        out += item
    out += payload
    return bytes(out)


def build_archive_bytes(
    body: bytes = b"", *, archive_id: str = ARCHIVE_ID, version: int = 1,
    reserved: int = 0, magic: bytes = b"HYMARCH1", created_ms: int = 1_700_000_000_000,
) -> bytes:
    encoded_id = archive_id.encode()
    header = bytearray()
    header += magic
    header += struct.pack(">H", version)
    header += struct.pack(">H", reserved)
    header += struct.pack(">H", len(encoded_id))
    header += encoded_id
    header += struct.pack(">Q", created_ms)
    return bytes(header) + body


def frame(record: bytes) -> bytes:
    return struct.pack(">I", len(record)) + record


# ---------------------------------------------------------------------------
# Constants and drift against the Rust source of truth.
# ---------------------------------------------------------------------------

def test_constants() -> None:
    expect_eq(ma.ARCHIVE_MAGIC, b"HYMARCH1", "archive magic")
    expect_eq(ma.ARCHIVE_VERSION, 1, "archive version")
    expect_eq(ma.RECORD_MAGIC, b"HYMR", "record magic")
    expect_eq(ma.RECORD_VERSION, 1, "record version")
    expect_eq(ma.RECORD_HEADER_BYTES, 68, "record header is 68 bytes")
    expect_eq(ma.MIN_VALID_RECORD_BYTES, 73, "structural minimum 73")
    expect_eq(ma.MAX_ENCODED_RECORD_BYTES, 66104, "structural maximum 66104")
    expect_eq(ma.MAX_RECORD_PAYLOAD, 64 * 1024, "max payload 64 KiB")


def _rust(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _const(
    text: str,
    name: str,
    known: dict[str, int] | None = None,
    pattern: str = r":\s*usize\s*=\s*([^;]+);",
) -> int:
    """Extract and evaluate one simple integer constant from Rust source.

    Only integer literals, ``+ * ( )`` and previously resolved constant names
    are accepted; nothing else is evaluated.
    """
    match = re.search(rf"(?:pub(?:\([^)]*\))?\s+)?const\s+{name}\s*{pattern}", text)
    if not match:
        raise AssertionError(f"constant {name} not found")
    expression = match.group(1).strip()
    expression = re.sub(r"\s+as\s+usize$", "", expression)
    expression = " ".join(expression.split())
    for symbol, value in (known or {}).items():
        expression = re.sub(rf"\b{re.escape(symbol)}\b", str(value), expression)
    if not re.fullmatch(r"[0-9_+\s*()]+", expression):
        raise AssertionError(f"unexpected expression for {name}: {expression!r}")
    return int(eval(expression.replace("_", ""), {"__builtins__": {}}, {}))  # noqa: S307


def test_rust_drift() -> None:
    record_rs = REPO / "apps/hydra-guard/src/capture/mirroring/record.rs"
    archive_rs = REPO / "apps/hydra-guard/src/capture/mirroring/sink/archive.rs"
    domain_rs = REPO / "crates/hydra-domain/src/mirroring.rs"
    for path in (record_rs, archive_rs, domain_rs):
        expect(path.is_file(), f"source of truth present: {path.name}")

    record = _rust(record_rs)
    archive = _rust(archive_rs)
    domain = _rust(domain_rs)

    known: dict[str, int] = {}
    known["MAX_MIRROR_ID_BYTES"] = _const(domain, "MAX_MIRROR_ID_BYTES")
    known["MAX_MIRROR_RECORD_BYTES"] = _const(
        domain, "MAX_MIRROR_RECORD_BYTES", pattern=r":\s*u32\s*=\s*([^;]+);"
    )
    known["MAX_SOCKET_ADDR_STRING_BYTES"] = _const(
        record, "MAX_SOCKET_ADDR_STRING_BYTES"
    )
    known["RECORD_HEADER_BYTES"] = _const(record, "RECORD_HEADER_BYTES", known)
    known["MIN_VALID_RECORD_BYTES"] = _const(record, "MIN_VALID_RECORD_BYTES", known)
    known["MAX_ENCODED_RECORD_BYTES"] = _const(
        record, "MAX_ENCODED_RECORD_BYTES", known
    )

    header = known["RECORD_HEADER_BYTES"]
    minimum = known["MIN_VALID_RECORD_BYTES"]
    maximum = known["MAX_ENCODED_RECORD_BYTES"]
    addr_string = known["MAX_SOCKET_ADDR_STRING_BYTES"]
    id_bytes = known["MAX_MIRROR_ID_BYTES"]
    payload = known["MAX_MIRROR_RECORD_BYTES"]

    expect_eq(header, ma.RECORD_HEADER_BYTES, "drift: RECORD_HEADER_BYTES")
    expect_eq(minimum, ma.MIN_VALID_RECORD_BYTES, "drift: MIN_VALID_RECORD_BYTES")
    expect_eq(maximum, ma.MAX_ENCODED_RECORD_BYTES, "drift: MAX_ENCODED_RECORD_BYTES")
    expect_eq(addr_string, ma.MAX_SOCKET_ADDR_STRING_BYTES, "drift: address string bound")
    expect_eq(id_bytes, ma.MAX_MIRROR_ID_BYTES, "drift: MAX_MIRROR_ID_BYTES")
    expect_eq(payload, ma.MAX_RECORD_PAYLOAD, "drift: MAX_MIRROR_RECORD_BYTES")

    recomputed = header + 5 * 4 + 3 * id_bytes + 2 * addr_string + payload
    expect_eq(recomputed, ma.MAX_ENCODED_RECORD_BYTES, "drift: maximum recomputes")
    expect_eq(
        minimum, header + 5, "drift: minimum is header plus five 1-byte strings"
    )

    # The capture-preview bound is what decides complete-vs-partial for a
    # single-segment observation; pin it against both product constants.
    capture_rs = REPO / "apps/hydra-guard/src/capture/mod.rs"
    expect(capture_rs.is_file(), "source of truth present: capture/mod.rs")
    capture = _rust(capture_rs)
    guard_preview = _const(capture, "MAX_PREVIEW_BYTES")
    domain_preview = _const(domain, "PREVIEW_CAPTURE_BYTES", pattern=r":\s*u32\s*=\s*([^;]+);")
    expect_eq(guard_preview, ma.PREVIEW_BOUND, "drift: guard MAX_PREVIEW_BYTES")
    expect_eq(domain_preview, ma.PREVIEW_BOUND, "drift: domain PREVIEW_CAPTURE_BYTES")

    expect('RECORD_MAGIC: &[u8; 4] = b"HYMR"' in record, "drift: record magic")
    expect(
        "pub const RECORD_FORMAT_VERSION: u8 = 1;" in record,
        "drift: record version literal",
    )
    expect('ARCHIVE_MAGIC: &[u8; 8] = b"HYMARCH1"' in archive, "drift: archive magic")
    expect("const ARCHIVE_VERSION: u16 = 1;" in archive, "drift: archive version")
    expect('FILE_PREFIX: &str = "mirror-"' in archive, "drift: archive file prefix")
    expect('FILE_SUFFIX: &str = ".hym"' in archive, "drift: archive file suffix")

    # The code tables the parser hard-codes must be the ones the encoder uses.
    def arm(body: str, label: str) -> None:
        expect(body in record, f"drift: {label}")

    arm("1 => Some(CaptureDirection::ClientToServer)", "direction 1")
    arm("2 => Some(CaptureDirection::ServerToClient)", "direction 2")
    arm("1 => Some(Transport::Tcp)", "transport 1")
    arm("2 => Some(Transport::Udp)", "transport 2")
    arm("CaptureDirection::ClientToServer => 1", "direction code 1")
    arm("CaptureDirection::ServerToClient => 2", "direction code 2")
    arm("Transport::Tcp => 1", "transport code 1")
    arm("Transport::Udp => 2", "transport code 2")
    expect("1 => Some(MirrorRedaction::MetadataOnly)" in record, "drift: redaction 1")
    expect(
        "3 => Some(MirrorRedaction::RawCaptured)" in record, "drift: redaction 3"
    )
    expect("RECORD_HEADER_BYTES\n            + self.policy_id.len()" in record,
           "drift: encoded_len = header + ids + addresses + payload")


# ---------------------------------------------------------------------------
# Golden bytes.
# ---------------------------------------------------------------------------

def test_golden() -> None:
    minimal = bytes.fromhex(GOLDEN_MINIMAL_RECORD_HEX)
    expect_eq(len(minimal), 83, "golden minimal record is 83 bytes")
    expect_eq(
        hashlib.sha256(minimal).hexdigest(),
        GOLDEN_MINIMAL_RECORD_SHA256,
        "golden minimal record sha256",
    )
    record = ma.decode_record(minimal)
    expect_eq(record.policy_id, "p", "golden record policy id")
    expect_eq(record.service_id, "s", "golden record service id")
    expect_eq(record.instance_id, "i", "golden record instance id")
    expect_eq(record.local, "[::]:0", "golden record local")
    expect_eq(record.remote, "[::]:0", "golden record remote")
    expect_eq(record.transport, "udp", "golden record transport")
    expect_eq(record.direction, "client_to_server", "golden record direction")
    expect_eq(record.completeness, "complete", "golden record completeness")
    expect_eq(record.redaction, "metadata_only", "golden record redaction")
    expect_eq(record.original_len, 0, "golden record original_len")
    expect_eq(record.captured_len, 0, "golden record captured_len")
    expect_eq(record.payload, b"", "golden record payload")
    expect(record.payload_included is False, "golden record payload_included false")

    archive = bytes.fromhex(GOLDEN_ARCHIVE_HEX)
    expect_eq(len(archive), 145, "golden archive length")
    header, records = ma.parse_stream(archive)
    expect_eq(header.magic, "HYMARCH1", "golden archive magic")
    expect_eq(header.version, 1, "golden archive version")
    expect_eq(header.archive_id, ARCHIVE_ID, "golden archive uuid")
    expect_eq(header.created_ms, 1_700_000_000_000, "golden archive created_ms")
    expect_eq(len(records), 1, "golden archive record count")
    expect_eq(records[0].encoded_len, 83, "golden archive record length")

    two = bytes.fromhex(GOLDEN_TWO_FRAME_ARCHIVE_HEX)
    expect_eq(
        hashlib.sha256(two).hexdigest(),
        GOLDEN_TWO_FRAME_ARCHIVE_SHA256,
        "golden two-frame sha256",
    )
    header, records = ma.parse_stream(two)
    expect_eq(len(records), 2, "golden two-frame record count")
    tcp, udp = records
    expect_eq(tcp.transport, "tcp", "two-frame: first record transport")
    expect_eq(tcp.original_len, 200, "two-frame: tcp original_len")
    expect_eq(tcp.captured_len, 0, "two-frame: tcp captured_len")
    expect_eq(tcp.completeness, "partial", "two-frame: tcp completeness (format fixture)")
    expect(tcp.truncated is False,
           "two-frame: this format fixture carries no truncation flag")
    expect_eq(tcp.direction, "client_to_server", "two-frame: tcp direction")
    expect_eq(tcp.local, "10.213.77.1:21080", "two-frame: tcp local")
    expect_eq(udp.transport, "udp", "two-frame: second record transport")
    expect_eq(udp.original_len, 0, "two-frame: udp original_len")
    expect_eq(udp.direction, "server_to_client", "two-frame: udp direction")
    expect_eq(udp.completeness, "complete", "two-frame: udp completeness")
    expect(ma.matches_scope(tcp, "guard-tcp", "tcp", 21080) is True,
           "scope match for the tcp record")
    expect(ma.matches_scope(udp, "guard-udp", "udp", 21090) is True,
           "scope match for the udp record")


# ---------------------------------------------------------------------------
# Corruption matrix: one invariant per case, each a distinct error code.
# ---------------------------------------------------------------------------

def test_corruption() -> None:
    good = build_record_bytes()

    def decode_with(**overrides):
        return ma.decode_record(build_record_bytes(**overrides))

    def parse_with_archive(**overrides):
        return ma.parse_stream(build_archive_bytes(frame(build_record_bytes()), **overrides))

    expect_code(lambda: ma.decode_record(b"HYM"), "record_truncated_header",
                "header shorter than 68 bytes")
    expect_code(lambda: decode_with(magic=b"HYMX"), "record_magic",
                "bad record magic")
    expect_code(lambda: decode_with(version=2), "record_version",
                "unknown record version fails closed")
    expect_code(lambda: decode_with(reserved=1), "record_reserved",
                "non-zero reserved field")
    expect_code(lambda: decode_with(direction=0), "record_direction",
                "direction 0")
    expect_code(lambda: decode_with(direction=3), "record_direction",
                "direction 3")
    expect_code(lambda: decode_with(transport=0), "record_transport",
                "transport 0")
    expect_code(lambda: decode_with(transport=3), "record_transport",
                "transport 3")
    expect_code(lambda: decode_with(completeness=0), "record_completeness",
                "completeness 0")
    expect_code(lambda: decode_with(completeness=6), "record_completeness",
                "completeness 6")
    expect_code(lambda: decode_with(redaction=0), "record_redaction",
                "redaction 0")
    expect_code(lambda: decode_with(redaction=4), "record_redaction",
                "redaction 4")

    # Length invariants. A payload included bit with a non-zero captured_len is
    # valid; the reverse (payload omitted but bytes claimed) is not.
    expect_code(
        lambda: decode_with(flags=0, captured_len=3, payload=b"abc"),
        "record_payload_flag",
        "payload_included=0 with captured_len=3",
    )
    expect_code(
        lambda: decode_with(original_len=2, captured_len=4, flags=1, payload=b"abcd"),
        "record_original_len",
        "original_len smaller than captured_len",
    )
    # Truncated tail: declare a payload that is not present.
    expect_code(
        lambda: ma.decode_record(build_record_bytes(flags=1, captured_len=8)),
        "record_length_mismatch",
        "captured_len without payload bytes",
    )
    # Oversized captured_len field is bounded by the parsed length.
    huge = bytearray(build_record_bytes())
    huge[40:44] = struct.pack(">I", 0xFFFFFFFF)
    expect_code(lambda: ma.decode_record(bytes(huge)), "record_length_mismatch",
                "u32::MAX captured_len")

    # Empty ids and control characters.
    expect_code(lambda: decode_with(policy=b""), "record_id",
                "empty policy id")
    expect_code(lambda: decode_with(service=b"a\x01b"), "record_id",
                "control character in service id")
    expect_code(lambda: decode_with(instance=b"x" * 129), "record_id",
                "129-byte instance id")
    # Addresses must be host:port / [v6]:port.
    expect_code(lambda: decode_with(local=b"10.0.0.1"), "record_address",
                "address without a port")
    expect_code(lambda: decode_with(local=b"10.0.0.1:99999"), "record_address",
                "address with an out-of-range port")
    # A correctly bracketed IPv6 endpoint parses.
    expect(ma.decode_record(build_record_bytes(remote=b"[::1]:80")).remote == "[::1]:80",
           "valid IPv6 endpoint parses")
    expect_code(lambda: decode_with(remote=b"::1:80"), "record_address",
                "unbracketed IPv6 endpoint refused")
    # Duplicate NUL bytes inside an id are binary-safe but control characters
    # are still refused for the id fields.
    expect_code(lambda: decode_with(policy=b"pol\x00icy"), "record_id",
                "NUL in a policy id is a control character")

    # Archive header invariants.
    expect_code(lambda: ma.parse_stream(b"HYMARCH"), "archive_truncated",
                "truncated archive header")
    expect_code(lambda: parse_with_archive(magic=b"NOTARCH1"), "archive_magic",
                "bad archive magic")
    expect_code(lambda: parse_with_archive(version=2), "archive_version",
                "unknown archive version fails closed")
    expect_code(lambda: parse_with_archive(reserved=7), "archive_reserved",
                "non-zero archive reserved")
    expect_code(lambda: parse_with_archive(archive_id="../../etc"),
                "archive_id", "non-UUID archive id")
    expect_code(lambda: parse_with_archive(archive_id=ARCHIVE_ID.upper()),
                "archive_id", "uppercase archive id is not canonical")

    # Frame invariants.
    good_frame = frame(good)
    expect_code(
        lambda: ma.parse_stream(build_archive_bytes(good_frame[:-1])),
        "frame_truncated",
        "frame shorter than its declared length",
    )
    expect_code(
        lambda: ma.parse_stream(build_archive_bytes(struct.pack(">I", 72) + b"\0" * 72)),
        "frame_length",
        "declared length below the structural minimum",
    )
    expect_code(
        lambda: ma.parse_stream(build_archive_bytes(struct.pack(">I", 66105))),
        "frame_length",
        "declared length above the structural maximum",
    )
    expect_code(
        lambda: ma.parse_stream(build_archive_bytes(struct.pack(">I", 0))),
        "frame_length",
        "zero declared length",
    )
    expect_code(
        lambda: ma.parse_stream(build_archive_bytes(struct.pack(">I", 0xFFFFFFFF))),
        "frame_length",
        "u32::MAX declared length",
    )
    expect_code(
        lambda: ma.parse_stream(build_archive_bytes(b"\0\0")),
        "frame_truncated",
        "two trailing bytes cannot hold a frame length",
    )


def test_zero_length_and_binary() -> None:
    # A present, empty payload (the UDP empty datagram) is valid.
    empty = build_record_bytes(
        flags=1, redaction=2, captured_len=0, original_len=0, transport=2
    )
    record = ma.decode_record(empty)
    expect(record.payload_included is True, "empty payload with flag is included")
    expect_eq(record.captured_len, 0, "empty payload captured_len 0")
    expect_eq(record.completeness, "complete", "empty payload completeness")

    # Binary payload with NUL and 0xFF bytes round-trips exactly.
    blob = bytes([0, 255, 0, 1, 2, 128, 10, 13, 0])
    binary = build_record_bytes(
        flags=1, redaction=3, captured_len=len(blob), original_len=len(blob),
        payload=blob,
    )
    record = ma.decode_record(binary)
    expect_eq(record.payload, blob, "binary payload bytes preserved")
    expect_eq(record.redaction, "raw_captured", "raw captured redaction code")

    # A metadata-only record still reports the truthful original length.
    meta = build_record_bytes(
        flags=0, redaction=1, captured_len=0, original_len=200, transport=1
    )
    record = ma.decode_record(meta)
    expect_eq(record.original_len, 200, "metadata-only original_len truthful")
    expect_eq(record.payload, b"", "metadata-only stores no payload")


def test_file_safety() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        good = build_archive_bytes(frame(build_record_bytes()))
        target = tmp_path / "mirror-1-1-1.hym"
        target.write_bytes(good)

        header, records = ma.parse_file(target)
        expect_eq(header.archive_id, ARCHIVE_ID, "parse_file reads the header")
        expect_eq(len(records), 1, "parse_file reads one record")

        link = tmp_path / "link.hym"
        link.symlink_to(target)
        expect_code(lambda: ma.parse_file(link), "file_symlink",
                    "symlinked archive file refused")

        directory = tmp_path / "dir.hym"
        directory.mkdir()
        expect_code(lambda: ma.parse_file(directory), "file_not_regular",
                    "directory is not an archive file")

        expect_code(lambda: ma.parse_file(tmp_path / "missing.hym"), "file_missing",
                    "missing file is an error")

        expect_code(
            lambda: ma.parse_file(target, max_bytes=10), "file_bounds",
            "file above the read bound refused",
        )
        expect_code(
            lambda: ma.parse_file(Path("relative.hym")), "file_path",
            "relative path refused",
        )


def test_helpers() -> None:
    tcp = ma.decode_record(
        build_record_bytes(
            service=b"guard-tcp", local=b"10.0.0.1:21080",
            remote=b"10.0.0.2:40000", transport=1, direction=1,
            original_len=127,
        )
    )
    udp = ma.decode_record(
        build_record_bytes(
            service=b"guard-udp", local=b"10.0.0.1:21090",
            remote=b"10.0.0.2:40001", transport=2, direction=2,
            original_len=0,
        )
    )
    expect_eq(len(ma.records_by([tcp, udp], "tcp", 127)), 1, "records_by tcp/127")
    expect_eq(len(ma.records_by([tcp, udp], "udp", 0)), 1, "records_by udp/0")
    expect_eq(len(ma.records_by([tcp, udp], "tcp", 0)), 0, "records_by tcp/0")
    expect(ma.matches_scope(tcp, "guard-tcp", "tcp", 21080), "matches_scope tcp")
    expect(not ma.matches_scope(tcp, "guard-udp", "tcp", 21080),
           "matches_scope rejects a foreign service")
    expect(not ma.matches_scope(tcp, "guard-tcp", "tcp", 21090),
           "matches_scope rejects a foreign port")
    expect(not ma.matches_scope(udp, "guard-udp", "tcp", 21090),
           "matches_scope rejects a foreign transport")

    summary = ma.summarize([tcp, udp])
    expect_eq(len(summary), 2, "summarize returns one row per record")
    expect("payload" not in summary[0], "summary never carries payload bytes")
    expect_eq(summary[0]["original_len"], 127, "summary original_len")
    expect_eq(summary[0]["transport"], "tcp", "summary transport")

    expect(ma.is_managed_archive_id(ARCHIVE_ID), "canonical UUID accepted")
    for bad_id in ("", "../../etc", ARCHIVE_ID.upper(), ARCHIVE_ID + "0", "x"):
        expect(not ma.is_managed_archive_id(bad_id), f"non-UUID refused: {bad_id!r}")


def main() -> int:
    for name, function in sorted(globals().items()):
        if name.startswith("test_") and callable(function):
            try:
                function()
            except Exception as error:  # a crashing test is a failing test
                bad(name, f"raised {type(error).__name__}: {error}")
    print(f"checks={CHECKS} failures={FAILS}")
    if FAILS:
        print("RESULT: FAIL")
        return 1
    print("RESULT: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
