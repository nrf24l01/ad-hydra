#!/usr/bin/env python3
"""Pure tests for the M2 collector stream parser (HYMCOL1 + u32-framed HYMR).

RED/GREEN discipline: this file is written before ``collector_frames.py`` and
must fail with ``ModuleNotFoundError`` until the module exists. It is pure: no
socket, no filesystem side effect beyond reading the product sources, no Guard,
no Core, no VM.

The golden bytes are built here from the **documented product layout** (the same
layout ``apps/hydra-guard/src/capture/mirroring/sink/collector.rs`` writes and
``record.rs`` encodes), not by calling the module's own encoder. A parser bug
therefore cannot hide behind an encoder round-trip.
"""

from __future__ import annotations

import hashlib
import re
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent.parent
sys.path.insert(0, str(HERE))

import collector_frames  # noqa: E402

# Product sources are the drift authority.
COLLECTOR_RS = REPO / "apps/hydra-guard/src/capture/mirroring/sink/collector.rs"
RECORD_RS = REPO / "apps/hydra-guard/src/capture/mirroring/record.rs"

# The smallest real record shape: 68-byte header + five 1-byte strings = 73.
MIN_RECORD_BYTES = 73
# 68 + 5*4 + 3*128 + 2*48 + 65536 = 66104 (record.rs).
MAX_RECORD_BYTES = 66104

COLLECTOR_ID = "lab-collector"
GOLDEN_TIMESTAMP_MS = 1_700_000_000_000
GOLDEN_SOURCE_EPOCH = 7
GOLDEN_OBSERVATION_ID = 42
GOLDEN_POLICY_ID = "policy-1"
GOLDEN_SERVICE_ID = "guard-tcp"
GOLDEN_INSTANCE_ID = "guard-collector-abc12345"
GOLDEN_LOCAL = "10.213.77.1:21080"
GOLDEN_REMOTE = "10.213.77.2:40000"


def build_handshake(collector_id: str, *, version: int = 1, reserved: int = 0) -> bytes:
    """Build the product handshake exactly as ``collector_handshake`` does."""
    encoded = collector_id.encode("utf-8")
    return (
        b"HYMCOL1\x00"
        + struct.pack(">HHH", version, reserved, len(encoded))
        + encoded
    )


def build_record(
    *,
    magic: bytes = b"HYMR",
    version: int = 1,
    flags: int = 0,
    reserved: int = 0,
    timestamp_ms: int = GOLDEN_TIMESTAMP_MS,
    source_epoch: int = GOLDEN_SOURCE_EPOCH,
    observation_id: int = GOLDEN_OBSERVATION_ID,
    original_len: int = 127,
    captured_len: int = 0,
    direction: int = 1,
    transport: int = 1,
    completeness: int = 1,
    redaction: int = 1,
    policy_id: str = GOLDEN_POLICY_ID,
    service_id: str = GOLDEN_SERVICE_ID,
    instance_id: str = GOLDEN_INSTANCE_ID,
    local: str = GOLDEN_LOCAL,
    remote: str = GOLDEN_REMOTE,
    payload: bytes = b"",
) -> bytes:
    """Build one HYMR record from the 68-byte header + length-prefixed strings."""
    parts = [part.encode("utf-8") for part in (policy_id, service_id, instance_id, local, remote)]
    header = struct.pack(
        ">4sBBHQQQQIBBBBIIIII",
        magic,
        version,
        flags,
        reserved,
        timestamp_ms,
        source_epoch,
        observation_id,
        original_len,
        captured_len,
        direction,
        transport,
        completeness,
        redaction,
        len(parts[0]),
        len(parts[1]),
        len(parts[2]),
        len(parts[3]),
        len(parts[4]),
    )
    assert len(header) == 68, len(header)
    return header + b"".join(parts) + payload


def build_stream(records: list[bytes], *, collector_id: str = COLLECTOR_ID) -> bytes:
    out = bytearray(build_handshake(collector_id))
    for record in records:
        out += struct.pack(">I", len(record))
        out += record
    return bytes(out)


def expect_error(code: str, fn, *args, **kwargs) -> None:
    try:
        fn(*args, **kwargs)
    except collector_frames.CollectorError as error:
        assert error.code == code, f"expected {code!r}, got {error.code!r}: {error}"
        return
    raise AssertionError(f"expected CollectorError({code!r})")


def test_golden_handshake_parses() -> None:
    raw = build_handshake(COLLECTOR_ID)
    handshake = collector_frames.parse_handshake(raw)
    assert handshake.magic == b"HYMCOL1\x00"
    assert handshake.version == 1
    assert handshake.reserved == 0
    assert handshake.collector_id == COLLECTOR_ID
    assert handshake.bytes_consumed == len(raw)
    # A producer-shaped golden digest catches silent layout drift.
    assert hashlib.sha256(raw).hexdigest() == hashlib.sha256(
        b"HYMCOL1\x00\x00\x01\x00\x00\x00\x0dlab-collector"
    ).hexdigest()


def test_golden_record_and_stream_parse() -> None:
    record_bytes = build_record()
    stream = build_stream([record_bytes])
    handshake, records = collector_frames.parse_stream(stream)
    assert handshake.collector_id == COLLECTOR_ID
    assert len(records) == 1
    record = records[0]
    assert record.policy_id == GOLDEN_POLICY_ID
    assert record.service_id == GOLDEN_SERVICE_ID
    assert record.instance_id == GOLDEN_INSTANCE_ID
    assert record.local == GOLDEN_LOCAL
    assert record.remote == GOLDEN_REMOTE
    assert record.direction == "client_to_server"
    assert record.transport == "tcp"
    assert record.completeness == "complete"
    assert record.redaction == "metadata_only"
    assert record.original_len == 127
    assert record.captured_len == 0
    assert record.payload_included is False
    assert record.payload == b""
    assert record.observation_id == GOLDEN_OBSERVATION_ID
    assert record.source_epoch == GOLDEN_SOURCE_EPOCH
    assert record.timestamp_ms == GOLDEN_TIMESTAMP_MS
    # The golden digest is fixed so a layout change is visible in review.
    assert hashlib.sha256(stream).hexdigest() == (
        "45171db0af284fc98dff1812cd19168dd78b6ed8bcd713145aa9e0b65c8da778"
    )


def test_two_records_and_incremental_feed() -> None:
    first = build_record(observation_id=1, direction=1, original_len=127)
    second = build_record(observation_id=2, direction=2, original_len=200)
    stream = build_stream([first, second])
    decoder = collector_frames.FrameDecoder()
    events = []
    for byte in stream:
        events.extend(decoder.feed(bytes([byte])))
    decoder.finish()
    kinds = [event["kind"] for event in events]
    assert kinds == ["handshake", "record", "record"], kinds
    assert [event["record"].observation_id for event in events if event["kind"] == "record"] == [1, 2]


def test_handshake_unknown_version_fails_closed() -> None:
    expect_error(
        "handshake_version",
        collector_frames.parse_handshake,
        build_handshake(COLLECTOR_ID, version=2),
    )


def test_handshake_reserved_must_be_zero() -> None:
    expect_error(
        "handshake_reserved",
        collector_frames.parse_handshake,
        build_handshake(COLLECTOR_ID, reserved=1),
    )


def test_handshake_magic_is_exact() -> None:
    expect_error(
        "handshake_magic",
        collector_frames.parse_handshake,
        b"HYMCOL2\x00" + build_handshake(COLLECTOR_ID)[8:],
    )


def test_handshake_id_length_bounds() -> None:
    expect_error(
        "handshake_id_length",
        collector_frames.parse_handshake,
        b"HYMCOL1\x00" + struct.pack(">HHH", 1, 0, 0),
    )
    expect_error(
        "handshake_id_length",
        collector_frames.parse_handshake,
        b"HYMCOL1\x00" + struct.pack(">HHH", 1, 0, 129) + b"a" * 129,
    )


def test_handshake_truncated() -> None:
    expect_error(
        "handshake_truncated",
        collector_frames.parse_handshake,
        build_handshake(COLLECTOR_ID)[:-1],
    )
    expect_error("handshake_truncated", collector_frames.parse_handshake, b"HYMCOL1")


def test_frame_length_bounds_and_u32_max() -> None:
    handshake = build_handshake(COLLECTOR_ID)
    for length in (0, MIN_RECORD_BYTES - 1, MAX_RECORD_BYTES + 1, 0xFFFFFFFF):
        stream = handshake + struct.pack(">I", length)
        expect_error("frame_length", collector_frames.parse_stream, stream)


def test_truncated_frame_tail_fails_closed() -> None:
    record = build_record()
    stream = build_handshake(COLLECTOR_ID) + struct.pack(">I", len(record)) + record[:-1]
    expect_error("frame_truncated", collector_frames.parse_stream, stream)


def test_trailing_length_only_fails_closed() -> None:
    stream = build_handshake(COLLECTOR_ID) + b"\x00\x00"
    expect_error("frame_truncated", collector_frames.parse_stream, stream)


def test_record_corruption_matrix() -> None:
    cases = [
        ("record_magic", {"magic": b"HYMX"}),
        ("record_version", {"version": 2}),
        ("record_reserved", {"reserved": 1}),
        ("record_direction", {"direction": 0}),
        ("record_transport", {"transport": 0}),
        ("record_completeness", {"completeness": 0}),
        ("record_redaction", {"redaction": 0}),
    ]
    for code, changes in cases:
        record = build_record(**changes)
        expect_error(code, collector_frames.parse_stream, build_stream([record]))


def test_record_payload_flag_and_length_invariants() -> None:
    # payload_included clear but captured_len non-zero.
    bad = build_record(flags=0, captured_len=1, payload=b"x", original_len=1)
    expect_error("record_payload_flag", collector_frames.parse_stream, build_stream([bad]))
    # original_len < captured_len.
    bad = build_record(flags=1, captured_len=4, original_len=3, payload=b"abcd")
    expect_error("record_original_len", collector_frames.parse_stream, build_stream([bad]))


def test_record_address_and_id_validation() -> None:
    bad = build_record(local="not-an-address")
    expect_error("record_address", collector_frames.parse_stream, build_stream([bad]))
    bad = build_record(policy_id="")
    expect_error("record_id", collector_frames.parse_stream, build_stream([bad]))
    bad = build_record(service_id="bad\nid")
    expect_error("record_id", collector_frames.parse_stream, build_stream([bad]))


def test_payload_included_record_is_parsed_but_summary_never_contains_payload() -> None:
    payload = b"\x00\xffSECRET"
    record = build_record(flags=1, captured_len=len(payload), original_len=len(payload), payload=payload)
    handshake, records = collector_frames.parse_stream(build_stream([record]))
    assert handshake.collector_id == COLLECTOR_ID
    assert records[0].payload == payload
    summary = collector_frames.stream_summary(handshake, records)
    text = repr(summary)
    assert "SECRET" not in text
    assert summary["payload_included"] is True
    assert summary["captured_len_total"] == len(payload)


def test_bounds_are_enforced() -> None:
    decoder = collector_frames.FrameDecoder(max_bytes=20)
    expect_error("stream_bounds", decoder.feed, build_handshake(COLLECTOR_ID))
    decoder = collector_frames.FrameDecoder(max_records=1)
    decoder.feed(build_stream([build_record(observation_id=1)]))
    assert len(decoder.records) == 1
    expect_error(
        "record_bounds",
        decoder.feed,
        build_stream([build_record(observation_id=2)])[len(build_handshake(COLLECTOR_ID)):],
    )


def test_product_constants_do_not_drift() -> None:
    collector_source = COLLECTOR_RS.read_text(encoding="utf-8")
    record_source = RECORD_RS.read_text(encoding="utf-8")
    assert 'pub const COLLECTOR_MAGIC: &[u8; 8] = b"HYMCOL1\\0";' in collector_source
    assert "pub const COLLECTOR_PROTOCOL_VERSION: u16 = 1;" in collector_source
    # The handshake writes magic, version, reserved, id length, id in that order.
    handshake_body = collector_source.split("pub fn collector_handshake", 1)[1]
    for token in (
        "COLLECTOR_MAGIC",
        "COLLECTOR_PROTOCOL_VERSION.to_be_bytes()",
        "0u16.to_be_bytes()",
        "(collector_id.len() as u16).to_be_bytes()",
        "collector_id.as_bytes()",
    ):
        assert token in handshake_body, token
    # The frame is a u32 big-endian length followed by the encoded record.
    write_body = collector_source.split("fn write(&self, record: &MirrorRecord)", 1)[1]
    assert "(encoded.len() as u32).to_be_bytes()" in write_body
    # Record structural bounds from record.rs, computed from the product constants.
    header = int(re.search(r"pub const RECORD_HEADER_BYTES: usize = (\d+);", record_source).group(1))
    max_id = int(
        re.search(
            r"pub const MAX_MIRROR_ID_BYTES: usize = (\d+);",
            (REPO / "crates/hydra-domain/src/mirroring.rs").read_text(encoding="utf-8"),
        ).group(1)
    )
    max_addr = int(
        re.search(
            r"const MAX_SOCKET_ADDR_STRING_BYTES: usize = (\d+);", record_source
        ).group(1)
    )
    max_payload = 64 * 1024  # MAX_MIRROR_RECORD_BYTES = 64 * 1024
    assert collector_frames.MIN_FRAME_BYTES == header + 5
    assert collector_frames.MAX_FRAME_BYTES == header + 5 * 4 + 3 * max_id + 2 * max_addr + max_payload
    assert "assert_eq!(MIN_VALID_RECORD_BYTES, 73);" in record_source


def test_no_os_socket_claim() -> None:
    # This suite is pure. It proves the framed parser, not an OS SO_PEERCRED
    # exchange; the VM collector fixture is the only place that can prove the
    # latter, and it is NOT RUN here.
    source = Path(collector_frames.__file__).read_text(encoding="utf-8")
    assert "import socket" not in source
    assert "AF_UNIX" not in source


def main() -> int:
    tests = [(name, fn) for name, fn in sorted(globals().items()) if name.startswith("test_")]
    failures = 0
    for name, fn in tests:
        try:
            fn()
        except Exception as error:  # noqa: BLE001 - test harness
            failures += 1
            print(f"FAIL {name}: {type(error).__name__}: {error}")
        else:
            print(f"ok   {name}")
    print(f"\n{len(tests) - failures}/{len(tests)} passed")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
