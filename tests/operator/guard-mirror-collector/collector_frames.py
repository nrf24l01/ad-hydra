#!/usr/bin/env python3
"""Pure parser for the approved Unix collector stream (M2).

The product writes exactly one handshake followed by ``u32`` big-endian
length-framed ``HYMR`` records (``apps/hydra-guard/src/capture/mirroring/
sink/collector.rs``):

    handshake
      0..8    magic "HYMCOL1\\0"
      8..10   u16 version = 1
      10..12  u16 reserved = 0
      12..14  u16 collector_id_len
      14..    collector_id bytes

    then repeated:  u32 len, then len bytes of one HYMR record

The record body is the same ``HYMR`` v1 record the managed archive uses; this
module reuses the read-only ``mirror_archive`` parser for it instead of
duplicating the layout. It is pure: no socket, no listener, no filesystem
write, no Guard, no Core and no VM. The runtime fixture is the only place that
touches an OS socket, and that proof is NOT RUN locally.
"""

from __future__ import annotations

import struct
import sys
from dataclasses import dataclass
from pathlib import Path

HERE = Path(__file__).resolve().parent
_M1_DIR = HERE.parent / "guard-mirror"
if str(_M1_DIR) not in sys.path:
    sys.path.insert(0, str(_M1_DIR))

import mirror_archive  # noqa: E402  (read-only M1 pure parser)

COLLECTOR_MAGIC = b"HYMCOL1\0"
COLLECTOR_VERSION = 1
HANDSHAKE_FIXED_BYTES = 14  # magic + version + reserved + id_len
MAX_COLLECTOR_ID_BYTES = 128
MIN_FRAME_BYTES = mirror_archive.MIN_VALID_RECORD_BYTES  # 73
MAX_FRAME_BYTES = mirror_archive.MAX_ENCODED_RECORD_BYTES  # 66104
MAX_STREAM_BYTES = 8 * 1024 * 1024
MAX_RECORDS = 4096

Record = mirror_archive.Record


class CollectorError(Exception):
    """One typed parse failure with a stable ``code`` the gates can assert."""

    def __init__(self, code: str, message: str):
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


@dataclass(frozen=True)
class Handshake:
    magic: bytes
    version: int
    reserved: int
    collector_id: str
    bytes_consumed: int


def _validated_collector_id(raw: bytes) -> str:
    if not 1 <= len(raw) <= MAX_COLLECTOR_ID_BYTES:
        raise CollectorError(
            "handshake_id_length",
            f"collector id length {len(raw)} is outside 1..={MAX_COLLECTOR_ID_BYTES}",
        )
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as error:
        raise CollectorError("handshake_id", f"collector id is not UTF-8: {error}") from error
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in text):
        raise CollectorError("handshake_id", "collector id contains a control character")
    return text


def parse_handshake(data: bytes) -> Handshake:
    """Parse one handshake prefix; trailing frame bytes are left to the caller."""
    if not isinstance(data, (bytes, bytearray)):
        raise CollectorError("input_type", "handshake input must be bytes")
    if len(data) < len(COLLECTOR_MAGIC):
        raise CollectorError("handshake_truncated", f"need {len(COLLECTOR_MAGIC)} magic bytes")
    if data[0:8] != COLLECTOR_MAGIC:
        raise CollectorError("handshake_magic", "collector magic is not HYMCOL1\\0")
    if len(data) < HANDSHAKE_FIXED_BYTES:
        raise CollectorError("handshake_truncated", "handshake shorter than 14 bytes")
    version = struct.unpack_from(">H", data, 8)[0]
    if version != COLLECTOR_VERSION:
        raise CollectorError("handshake_version", f"unsupported collector version {version}")
    reserved = struct.unpack_from(">H", data, 10)[0]
    if reserved != 0:
        raise CollectorError("handshake_reserved", f"reserved field is {reserved}")
    id_len = struct.unpack_from(">H", data, 12)[0]
    total = HANDSHAKE_FIXED_BYTES + id_len
    if len(data) < total:
        raise CollectorError("handshake_truncated", "collector id is truncated")
    collector_id = _validated_collector_id(bytes(data[14:total]))
    return Handshake(
        magic=COLLECTOR_MAGIC,
        version=version,
        reserved=reserved,
        collector_id=collector_id,
        bytes_consumed=total,
    )


class FrameDecoder:
    """Bounded incremental decoder: handshake first, then u32-framed records."""

    def __init__(self, *, max_bytes: int = MAX_STREAM_BYTES, max_records: int = MAX_RECORDS):
        if not isinstance(max_bytes, int) or max_bytes < HANDSHAKE_FIXED_BYTES:
            raise ValueError("max_bytes must be an integer >= 14")
        if not isinstance(max_records, int) or max_records < 1:
            raise ValueError("max_records must be a positive integer")
        self._max_bytes = max_bytes
        self._max_records = max_records
        self._buffer = bytearray()
        self._handshake: Handshake | None = None
        self._records: list[Record] = []
        self._consumed = 0

    @property
    def handshake(self) -> Handshake | None:
        return self._handshake

    @property
    def records(self) -> list[Record]:
        return list(self._records)

    @property
    def bytes_consumed(self) -> int:
        return self._consumed

    @property
    def buffered_bytes(self) -> int:
        return len(self._buffer)

    def feed(self, data: bytes) -> list[dict]:
        if not isinstance(data, (bytes, bytearray)):
            raise CollectorError("input_type", "stream input must be bytes")
        if self._consumed + len(self._buffer) + len(data) > self._max_bytes:
            raise CollectorError(
                "stream_bounds",
                f"collector stream exceeds {self._max_bytes} bytes",
            )
        self._buffer.extend(data)
        events: list[dict] = []
        while True:
            if self._handshake is None:
                if len(self._buffer) < HANDSHAKE_FIXED_BYTES:
                    break
                # Wait for the full variable-length collector id before parsing;
                # a one-byte feed must not look like a truncated handshake.
                id_len = struct.unpack_from(">H", self._buffer, 12)[0]
                if not 1 <= id_len <= MAX_COLLECTOR_ID_BYTES:
                    # Let the strict parser raise the stable id-length error.
                    handshake = parse_handshake(bytes(self._buffer))
                elif len(self._buffer) < HANDSHAKE_FIXED_BYTES + id_len:
                    break
                else:
                    handshake = parse_handshake(bytes(self._buffer))
                del self._buffer[: handshake.bytes_consumed]
                self._consumed += handshake.bytes_consumed
                self._handshake = handshake
                events.append({"kind": "handshake", "handshake": handshake})
                continue
            if len(self._buffer) < 4:
                break
            length = struct.unpack_from(">I", self._buffer, 0)[0]
            if not MIN_FRAME_BYTES <= length <= MAX_FRAME_BYTES:
                raise CollectorError(
                    "frame_length",
                    f"frame length {length} is outside "
                    f"{MIN_FRAME_BYTES}..={MAX_FRAME_BYTES}",
                )
            if len(self._buffer) < 4 + length:
                break
            record_bytes = bytes(self._buffer[4 : 4 + length])
            del self._buffer[: 4 + length]
            self._consumed += 4 + length
            if len(self._records) >= self._max_records:
                raise CollectorError(
                    "record_bounds",
                    f"collector stream exceeds {self._max_records} records",
                )
            try:
                record = mirror_archive.decode_record(record_bytes)
            except mirror_archive.ArchiveError as error:
                raise CollectorError(error.code, error.message) from error
            self._records.append(record)
            events.append({"kind": "record", "record": record})
        return events

    def finish(self) -> None:
        if self._handshake is None:
            if self._buffer:
                raise CollectorError("handshake_truncated", "trailing handshake bytes")
            return
        if self._buffer:
            raise CollectorError(
                "frame_truncated",
                f"{len(self._buffer)} trailing byte(s) do not form a complete frame",
            )


def parse_stream(data: bytes) -> tuple[Handshake, list[Record]]:
    decoder = FrameDecoder()
    decoder.feed(data)
    decoder.finish()
    if decoder.handshake is None:
        raise CollectorError("handshake_missing", "collector stream has no handshake")
    return decoder.handshake, decoder.records


def summarize(records: list[Record]) -> list[dict]:
    """Metadata-only record view. Never includes payload bytes."""
    return mirror_archive.summarize(records)


def stream_summary(handshake: Handshake, records: list[Record]) -> dict:
    """A bounded, payload-free summary the verifier and evidence can share."""
    directions: dict[str, int] = {}
    transports: dict[str, int] = {}
    lengths: dict[str, int] = {}
    completeness: dict[str, int] = {}
    redactions: dict[str, int] = {}
    for record in records:
        directions[record.direction] = directions.get(record.direction, 0) + 1
        transports[record.transport] = transports.get(record.transport, 0) + 1
        key = f"{record.transport}:{record.original_len}"
        lengths[key] = lengths.get(key, 0) + 1
        completeness[record.completeness] = completeness.get(record.completeness, 0) + 1
        redactions[record.redaction] = redactions.get(record.redaction, 0) + 1
    unique = {
        (record.source_epoch, record.observation_id, record.direction)
        for record in records
    }
    return {
        "schema": "guard-mirror-collector-stream-v1",
        "collector_id": handshake.collector_id,
        "handshake_version": handshake.version,
        "handshake_reserved": handshake.reserved,
        "handshake_bytes": handshake.bytes_consumed,
        "record_count": len(records),
        "bytes_consumed": handshake.bytes_consumed
        + sum(4 + record.encoded_len for record in records),
        "payload_included": any(record.payload_included for record in records),
        "captured_len_total": sum(record.captured_len for record in records),
        "unique_observation_ids": len(unique),
        "directions": directions,
        "transports": transports,
        "lengths": lengths,
        "completeness": completeness,
        "redactions": redactions,
        "records": summarize(records),
    }
