#!/usr/bin/env python3
"""Pure reader for the Guard managed-archive wire format (HYMARCH1 / HYMR).

Layout (all integers big-endian), taken from the reviewed product sources
``apps/hydra-guard/src/capture/mirroring/record.rs`` and
``apps/hydra-guard/src/capture/mirroring/sink/archive.rs``::

    file header
      0..8    magic "HYMARCH1"
      8..10   u16 version = 1
      10..12  u16 reserved = 0
      12..14  u16 archive_id_len
      14..    archive_id bytes (canonical lowercase UUID)
      +8      u64 created_ms

    then repeated frames:  u32 len, then len record bytes

    record (68-byte header + five length-prefixed strings + payload)
      0..4    magic "HYMR"
      4       u8 version = 1
      5       u8 flags (bit0 payload_included, bit1 truncated_by_mirror)
      6..8    u16 reserved = 0
      8..16   u64 timestamp_ms
      16..24  u64 source_epoch
      24..32  u64 observation_id
      32..40  u64 original_len
      40..44  u32 captured_len
      44      u8 direction      (1 client_to_server, 2 server_to_client)
      45      u8 transport      (1 tcp, 2 udp)
      46      u8 completeness   (1 complete, 2 partial, 3 gap, 4 opaque, 5 unknown)
      47      u8 redaction      (1 metadata_only, 2 captured_prefix, 3 raw_captured)
      48..68  u32 lengths of policy_id, service_id, instance_id, local, remote
      68..    the five strings, then exactly captured_len payload bytes

This module is deliberately read-only and side-effect free: it never writes,
creates, truncates or repairs an archive, and it never opens a socket. It is
used by the offline test suite and by the runtime gate to summarise archive
files without printing payload bytes.

Every inconsistency raises :class:`ArchiveError` with a stable ``code``; the
parser fails closed, including on an unknown newer version.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import stat
import struct
import sys
from dataclasses import dataclass, field
from pathlib import Path

ARCHIVE_MAGIC = b"HYMARCH1"
ARCHIVE_VERSION = 1
ARCHIVE_HEADER_FIXED_BYTES = 14  # magic + version + reserved + id_len
ARCHIVE_CREATED_BYTES = 8

RECORD_MAGIC = b"HYMR"
RECORD_VERSION = 1
RECORD_HEADER_BYTES = 68

# Structural bounds, mirrored from record.rs. ``MIN_VALID_RECORD_BYTES`` is the
# header plus five 1-byte strings; the smallest *real* record is 83 bytes.
MIN_VALID_RECORD_BYTES = RECORD_HEADER_BYTES + 5
MAX_SOCKET_ADDR_STRING_BYTES = 48
MAX_MIRROR_ID_BYTES = 128
MAX_RECORD_PAYLOAD = 64 * 1024
# The eBPF capture ABI preview bound (guard `MAX_PREVIEW_BYTES` / domain
# `PREVIEW_CAPTURE_BYTES`). A longer observation is truncated to it, which is
# what makes a record `partial` with source truncation.
PREVIEW_BOUND = 128
MAX_ENCODED_RECORD_BYTES = (
    RECORD_HEADER_BYTES
    + 5 * 4
    + 3 * MAX_MIRROR_ID_BYTES
    + 2 * MAX_SOCKET_ADDR_STRING_BYTES
    + MAX_RECORD_PAYLOAD
)

# Conservative read bound for one archive file. The sink rotates well below
# this; the bound exists so a corrupt or hostile path cannot exhaust memory.
MAX_ARCHIVE_FILE_BYTES = 64 * 1024 * 1024
MAX_ARCHIVE_FILES = 1024

FLAG_PAYLOAD_INCLUDED = 0b0000_0001
FLAG_TRUNCATED = 0b0000_0010

DIRECTION_NAMES = {1: "client_to_server", 2: "server_to_client"}
TRANSPORT_NAMES = {1: "tcp", 2: "udp"}
COMPLETENESS_NAMES = {
    1: "complete",
    2: "partial",
    3: "gap",
    4: "opaque",
    5: "unknown",
}
REDACTION_NAMES = {1: "metadata_only", 2: "captured_prefix", 3: "raw_captured"}

_CANONICAL_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")


class ArchiveError(Exception):
    """One typed parse failure. ``code`` is stable so gates can assert it."""

    def __init__(self, code: str, message: str):
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


@dataclass(frozen=True)
class ArchiveHeader:
    magic: str
    version: int
    reserved: int
    archive_id: str
    created_ms: int
    header_bytes: int


@dataclass(frozen=True)
class Record:
    policy_id: str
    service_id: str
    instance_id: str
    source_epoch: int
    observation_id: int
    direction: str
    transport: str
    local: str
    remote: str
    local_host: str
    local_port: int
    remote_host: str
    remote_port: int
    completeness: str
    original_len: int
    captured_len: int
    payload_included: bool
    truncated: bool
    redaction: str
    timestamp_ms: int
    payload: bytes = field(repr=False, default=b"")

    @property
    def encoded_len(self) -> int:
        return (
            RECORD_HEADER_BYTES
            + len(self.policy_id.encode())
            + len(self.service_id.encode())
            + len(self.instance_id.encode())
            + len(self.local.encode())
            + len(self.remote.encode())
            + len(self.payload)
        )


def is_managed_archive_id(value: str) -> bool:
    """Canonical lowercase UUID v1..v5 with an RFC 4122 variant (as Rust)."""
    return bool(_CANONICAL_UUID.match(value or ""))


def _read_u16(data: bytes, offset: int, code: str) -> int:
    if offset + 2 > len(data):
        raise ArchiveError(code, f"need 2 bytes at {offset}")
    return struct.unpack_from(">H", data, offset)[0]


def _read_u32(data: bytes, offset: int, code: str) -> int:
    if offset + 4 > len(data):
        raise ArchiveError(code, f"need 4 bytes at {offset}")
    return struct.unpack_from(">I", data, offset)[0]


def _read_u64(data: bytes, offset: int, code: str) -> int:
    if offset + 8 > len(data):
        raise ArchiveError(code, f"need 8 bytes at {offset}")
    return struct.unpack_from(">Q", data, offset)[0]


def parse_socket_addr(text: str) -> tuple[str, int]:
    """Parse Rust ``SocketAddr`` rendering: ``a.b.c.d:port`` or ``[v6]:port``.

    The exact rendering is required (no hostnames, no ports with leading
    zeros, no non-canonical IPv6 text), because Guard always encodes the
    canonical ``Display`` form.
    """
    if not text or len(text.encode()) > MAX_SOCKET_ADDR_STRING_BYTES:
        raise ArchiveError("record_address", f"address length out of bounds: {text!r}")
    if text.startswith("["):
        end = text.find("]")
        if end < 0 or not text[end + 1 :].startswith(":"):
            raise ArchiveError("record_address", f"bad IPv6 address: {text!r}")
        host = text[1:end]
        port_text = text[end + 2 :]
        try:
            address = ipaddress.IPv6Address(host)
        except ValueError as error:
            raise ArchiveError("record_address", f"bad IPv6 address: {error}") from error
        canonical = f"[{address.compressed}]"
    else:
        host, separator, port_text = text.rpartition(":")
        if not separator or ":" in host:
            raise ArchiveError("record_address", f"missing port: {text!r}")
        try:
            address = ipaddress.IPv4Address(host)
        except ValueError as error:
            raise ArchiveError("record_address", f"bad IPv4 address: {error}") from error
        canonical = address.compressed
    if not port_text.isdigit() or not port_text.isascii():
        raise ArchiveError("record_address", f"bad port: {text!r}")
    port = int(port_text)
    if not 0 <= port <= 65535:
        raise ArchiveError("record_address", f"port out of range: {text!r}")
    if text != f"{canonical}:{port}":
        raise ArchiveError("record_address", f"non-canonical address: {text!r}")
    return canonical, port


def _validated_id(raw: bytes, name: str) -> str:
    if not 1 <= len(raw) <= MAX_MIRROR_ID_BYTES:
        raise ArchiveError("record_id", f"{name} length {len(raw)} out of 1..=128")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as error:
        raise ArchiveError("record_id", f"{name} is not UTF-8: {error}") from error
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in text):
        raise ArchiveError("record_id", f"{name} contains a control character")
    return text


def decode_record(data: bytes) -> Record:
    """Decode exactly one record. Trailing bytes are a length mismatch."""
    if len(data) < RECORD_HEADER_BYTES:
        raise ArchiveError(
            "record_truncated_header", f"need {RECORD_HEADER_BYTES}, have {len(data)}"
        )
    if data[0:4] != RECORD_MAGIC:
        raise ArchiveError("record_magic", "record magic is not HYMR")
    if data[4] != RECORD_VERSION:
        raise ArchiveError("record_version", f"unsupported record version {data[4]}")
    flags = data[5]
    payload_included = bool(flags & FLAG_PAYLOAD_INCLUDED)
    truncated = bool(flags & FLAG_TRUNCATED)
    reserved = _read_u16(data, 6, "record_truncated_header")
    if reserved != 0:
        raise ArchiveError("record_reserved", f"reserved field is {reserved}")
    timestamp_ms = _read_u64(data, 8, "record_truncated_header")
    source_epoch = _read_u64(data, 16, "record_truncated_header")
    observation_id = _read_u64(data, 24, "record_truncated_header")
    original_len = _read_u64(data, 32, "record_truncated_header")
    captured_len = _read_u32(data, 40, "record_truncated_header")
    direction_code = data[44]
    transport_code = data[45]
    completeness_code = data[46]
    redaction_code = data[47]
    if direction_code not in DIRECTION_NAMES:
        raise ArchiveError("record_direction", f"direction code {direction_code}")
    if transport_code not in TRANSPORT_NAMES:
        raise ArchiveError("record_transport", f"transport code {transport_code}")
    if completeness_code not in COMPLETENESS_NAMES:
        raise ArchiveError("record_completeness", f"completeness code {completeness_code}")
    if redaction_code not in REDACTION_NAMES:
        raise ArchiveError("record_redaction", f"redaction code {redaction_code}")
    lengths = [_read_u32(data, 48 + 4 * index, "record_truncated_header") for index in range(5)]
    strings_len = sum(lengths)
    expected = RECORD_HEADER_BYTES + strings_len + captured_len
    if len(data) != expected:
        raise ArchiveError(
            "record_length_mismatch", f"record is {len(data)} bytes, expected {expected}"
        )
    if not payload_included and captured_len != 0:
        raise ArchiveError(
            "record_payload_flag",
            f"payload_included is clear but captured_len is {captured_len}",
        )
    if original_len < captured_len:
        raise ArchiveError(
            "record_original_len",
            f"original_len {original_len} < captured_len {captured_len}",
        )
    cursor = RECORD_HEADER_BYTES
    parts = []
    for length in lengths:
        parts.append(data[cursor : cursor + length])
        cursor += length
    policy_id = _validated_id(parts[0], "policy_id")
    service_id = _validated_id(parts[1], "service_id")
    instance_id = _validated_id(parts[2], "instance_id")
    local_raw = parts[3]
    remote_raw = parts[4]
    if not local_raw or not remote_raw:
        raise ArchiveError("record_address", "empty address field")
    try:
        local = local_raw.decode("utf-8")
        remote = remote_raw.decode("utf-8")
    except UnicodeDecodeError as error:
        raise ArchiveError("record_address", f"address is not UTF-8: {error}") from error
    local_host, local_port = parse_socket_addr(local)
    remote_host, remote_port = parse_socket_addr(remote)
    payload = data[cursor : cursor + captured_len]
    if len(payload) != captured_len:
        raise ArchiveError("record_length_mismatch", "payload shorter than captured_len")
    return Record(
        policy_id=policy_id,
        service_id=service_id,
        instance_id=instance_id,
        source_epoch=source_epoch,
        observation_id=observation_id,
        direction=DIRECTION_NAMES[direction_code],
        transport=TRANSPORT_NAMES[transport_code],
        local=local,
        remote=remote,
        local_host=local_host,
        local_port=local_port,
        remote_host=remote_host,
        remote_port=remote_port,
        completeness=COMPLETENESS_NAMES[completeness_code],
        original_len=original_len,
        captured_len=captured_len,
        payload_included=payload_included,
        truncated=truncated,
        redaction=REDACTION_NAMES[redaction_code],
        timestamp_ms=timestamp_ms,
        payload=payload,
    )


def parse_stream(data: bytes) -> tuple[ArchiveHeader, list[Record]]:
    """Parse one archive file image: header then framed records."""
    if len(data) < len(ARCHIVE_MAGIC):
        raise ArchiveError("archive_truncated", f"need {len(ARCHIVE_MAGIC)} magic bytes")
    if data[0:8] != ARCHIVE_MAGIC:
        raise ArchiveError("archive_magic", "archive magic is not HYMARCH1")
    if len(data) < ARCHIVE_HEADER_FIXED_BYTES:
        raise ArchiveError("archive_truncated", "header shorter than 14 bytes")
    version = _read_u16(data, 8, "archive_truncated")
    if version != ARCHIVE_VERSION:
        raise ArchiveError("archive_version", f"unsupported archive version {version}")
    reserved = _read_u16(data, 10, "archive_truncated")
    if reserved != 0:
        raise ArchiveError("archive_reserved", f"reserved field is {reserved}")
    id_len = _read_u16(data, 12, "archive_truncated")
    header_bytes = ARCHIVE_HEADER_FIXED_BYTES + id_len + ARCHIVE_CREATED_BYTES
    if len(data) < header_bytes:
        raise ArchiveError("archive_truncated", "archive id/timestamp is truncated")
    try:
        archive_id = data[14 : 14 + id_len].decode("ascii")
    except UnicodeDecodeError as error:
        raise ArchiveError("archive_id", f"archive id is not ASCII: {error}") from error
    if not is_managed_archive_id(archive_id):
        raise ArchiveError("archive_id", f"archive id is not a canonical UUID: {archive_id!r}")
    created_ms = _read_u64(data, 14 + id_len, "archive_truncated")
    cursor = header_bytes
    records: list[Record] = []
    while cursor < len(data):
        if len(data) - cursor < 4:
            raise ArchiveError(
                "frame_truncated", "trailing bytes cannot hold a frame length"
            )
        length = struct.unpack_from(">I", data, cursor)[0]
        cursor += 4
        if not MIN_VALID_RECORD_BYTES <= length <= MAX_ENCODED_RECORD_BYTES:
            raise ArchiveError("frame_length", f"frame length {length} out of bounds")
        if len(data) - cursor < length:
            raise ArchiveError(
                "frame_truncated",
                f"frame declares {length} bytes, {len(data) - cursor} present",
            )
        records.append(decode_record(data[cursor : cursor + length]))
        cursor += length
    return (
        ArchiveHeader(
            magic=ARCHIVE_MAGIC.decode(),
            version=version,
            reserved=reserved,
            archive_id=archive_id,
            created_ms=created_ms,
            header_bytes=header_bytes,
        ),
        records,
    )


def parse_file(path: str | os.PathLike[str], *, max_bytes: int = MAX_ARCHIVE_FILE_BYTES):
    """Read and parse one archive file, refusing unsafe paths."""
    target = Path(path)
    if not target.is_absolute():
        raise ArchiveError("file_path", f"archive path must be absolute: {target}")
    try:
        metadata = target.lstat()
    except FileNotFoundError as error:
        raise ArchiveError("file_missing", f"no such archive file: {target}") from error
    except OSError as error:
        raise ArchiveError("file_missing", f"cannot stat {target}: {error}") from error
    if stat.S_ISLNK(metadata.st_mode):
        raise ArchiveError("file_symlink", f"archive path is a symlink: {target}")
    if not stat.S_ISREG(metadata.st_mode):
        raise ArchiveError("file_not_regular", f"archive path is not a regular file: {target}")
    if metadata.st_size > max_bytes:
        raise ArchiveError(
            "file_bounds", f"archive file {target} is {metadata.st_size} bytes (max {max_bytes})"
        )
    try:
        data = target.read_bytes()
    except OSError as error:
        raise ArchiveError("file_bounds", f"cannot read {target}: {error}") from error
    if len(data) > max_bytes:
        raise ArchiveError("file_bounds", f"archive file grew past {max_bytes} bytes")
    return parse_stream(data)


def records_by(records: list[Record], transport: str, length: int) -> list[Record]:
    """Records of one transport whose observed original length is ``length``."""
    return [
        record
        for record in records
        if record.transport == transport and record.original_len == length
    ]


def matches_scope(record: Record, service_id: str, transport: str, port: int) -> bool:
    """Literal selection check: service, transport and local (service) port."""
    return (
        record.service_id == service_id
        and record.transport == transport
        and record.local_port == port
    )


def summarize(records: list[Record]) -> list[dict]:
    """Metadata-only view of records. Deliberately never includes payload bytes."""
    rows = []
    for record in records:
        rows.append(
            {
                "policy_id": record.policy_id,
                "service_id": record.service_id,
                "instance_id": record.instance_id,
                "source_epoch": record.source_epoch,
                "observation_id": record.observation_id,
                "direction": record.direction,
                "transport": record.transport,
                "local": record.local,
                "local_host": record.local_host,
                "local_port": record.local_port,
                "remote": record.remote,
                "remote_host": record.remote_host,
                "remote_port": record.remote_port,
                "completeness": record.completeness,
                "original_len": record.original_len,
                "captured_len": record.captured_len,
                "payload_included": record.payload_included,
                "truncated": record.truncated,
                "redaction": record.redaction,
                "timestamp_ms": record.timestamp_ms,
                "encoded_len": record.encoded_len,
            }
        )
    return rows


def scan_directory(root: str | os.PathLike[str], *, max_files: int = MAX_ARCHIVE_FILES) -> dict:
    """List one directory and its entry modes without following symlinks.

    Returns ``{"root", "exists", "root_mode", "files", "symlinks", "others"}``.
    A symlink is reported (never followed) so a gate can fail on it.
    """
    base = Path(root)
    result: dict = {
        "root": str(base),
        "exists": False,
        "root_mode": None,
        "files": [],
        "dirs": [],
        "symlinks": [],
        "others": [],
    }
    if not base.is_absolute():
        raise ArchiveError("file_path", f"archive root must be absolute: {base}")
    try:
        metadata = base.lstat()
    except FileNotFoundError:
        return result
    except OSError as error:
        raise ArchiveError("file_bounds", f"cannot stat {base}: {error}") from error
    if stat.S_ISLNK(metadata.st_mode):
        result["symlinks"].append(str(base))
        return result
    if not stat.S_ISDIR(metadata.st_mode):
        raise ArchiveError("file_not_regular", f"archive root is not a directory: {base}")
    result["exists"] = True
    result["root_mode"] = stat.S_IMODE(metadata.st_mode)
    entries = sorted(base.iterdir(), key=lambda item: item.name)
    if len(entries) > max_files:
        raise ArchiveError("file_bounds", f"archive root has {len(entries)} entries (max {max_files})")
    for entry in entries:
        item = entry.lstat()
        if stat.S_ISLNK(item.st_mode):
            result["symlinks"].append(str(entry))
            continue
        if stat.S_ISDIR(item.st_mode):
            result["dirs"].append({"name": entry.name, "mode": stat.S_IMODE(item.st_mode)})
            continue
        if not stat.S_ISREG(item.st_mode):
            result["others"].append({"name": entry.name, "kind": "other",
                                     "mode": stat.S_IMODE(item.st_mode)})
            continue
        result["files"].append(
            {
                "name": entry.name,
                "path": str(entry),
                "size": item.st_size,
                "mode": stat.S_IMODE(item.st_mode),
            }
        )
    return result


def inspect_root(root: str | os.PathLike[str]) -> dict:
    """Full read-only inspection of a managed archive root. No payload bytes.

    The managed root holds one directory per archive UUID; each directory holds
    ``mirror-*.hym`` files. Both levels are inspected so the privacy gate can
    assert 0700 directories and 0600 files.
    """
    listing = scan_directory(root)
    report: dict = {
        "root": listing["root"],
        "exists": listing["exists"],
        "root_mode": listing["root_mode"],
        "dirs": [],
        "files": [],
        "symlinks": list(listing["symlinks"]),
        "others": list(listing["others"]),
        "archives": [],
        "header": None,
        "magic": None,
        "records": [],
        "record_count": 0,
        "total_bytes": 0,
        "parse_error": None,
    }
    # A regular file directly under the managed root is not a shape the sink
    # creates; record it so the privacy gate can reject it.
    for item in listing["files"]:
        report["files"].append(
            {
                "name": item["name"],
                "size": item["size"],
                "mode": item["mode"],
                "top_level": True,
            }
        )
    for entry in listing["dirs"]:
        directory = scan_directory(Path(listing["root"]) / entry["name"])
        report["symlinks"].extend(directory["symlinks"])
        report["others"].extend(directory["others"])
        for nested in directory["dirs"]:
            report["others"].append(
                {"name": f"{entry['name']}/{nested['name']}", "kind": "directory",
                 "mode": nested["mode"]}
            )
        files = directory["files"]
        report["files"].extend(files)
        report["dirs"].append(
            {
                "name": entry["name"],
                "mode": directory["root_mode"],
                "file_count": len(files),
                "files": [
                    {"name": item["name"], "size": item["size"], "mode": item["mode"]}
                    for item in files
                ],
            }
        )
        for item in files:
            if not item["name"].endswith(".hym"):
                continue
            archive: dict = {
                "name": f"{entry['name']}/{item['name']}",
                "size": item["size"],
                "mode": item["mode"],
            }
            try:
                header, records = parse_file(item["path"])
            except ArchiveError as error:
                archive["parse_error"] = error.code
                report["archives"].append(archive)
                report["parse_error"] = f"{archive['name']}: {error.code}"
                continue
            archive.update(
                {
                    "archive_id": header.archive_id,
                    "version": header.version,
                    "created_ms": header.created_ms,
                    "header_bytes": header.header_bytes,
                    "record_count": len(records),
                    "parse_error": None,
                }
            )
            report["archives"].append(archive)
            if report["header"] is None:
                report["header"] = {
                    "archive_id": header.archive_id,
                    "version": header.version,
                    "created_ms": header.created_ms,
                    "header_bytes": header.header_bytes,
                }
                report["magic"] = header.magic
            report["records"].extend(summarize(records))
            report["record_count"] += len(records)
            report["total_bytes"] += item["size"]
    return report


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="mode", required=True)
    inspect = sub.add_parser("inspect", help="summarise an archive root (read-only)")
    inspect.add_argument("--root", required=True)
    inspect.add_argument("--json-out", default="")
    args = parser.parse_args(argv)

    if args.mode == "inspect":
        try:
            report = inspect_root(args.root)
        except ArchiveError as error:
            print(json.dumps({"ok": False, "error": error.code,
                              "message": error.message}, sort_keys=True))
            return 1
        report["ok"] = report["parse_error"] is None and not report["symlinks"]
        text = json.dumps(report, sort_keys=True, indent=2) + "\n"
        if args.json_out:
            Path(args.json_out).write_text(text, encoding="utf-8")
        else:
            sys.stdout.write(text)
        return 0 if report["ok"] else 1
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
