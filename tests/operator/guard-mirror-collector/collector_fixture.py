#!/usr/bin/env python3
"""Bounded Unix-socket collector fixture for the M2 Guard mirror gate.

This is a **test tool**, not a product component. It listens on one lab-owned
``AF_UNIX`` ``SOCK_STREAM`` socket, accepts at most a bounded number of Guard
connections, verifies the Guard peer uid against ``--expected-peer-uid`` (the
same ``SO_PEERCRED`` rule the product uses in reverse), parses the
``HYMCOL1\\0`` handshake and ``u32``-framed ``HYMR`` records, and writes a
metadata-only stats/capture summary.

It **never writes a response** in normal mode: the only write to the Guard
connection is the explicit ``--sentinel`` test mode, whose whole purpose is to
prove Guard never reads it and the original service response is untouched. The
fixture never treats the Guard stream as a service answer.

The pure tests inject a fake listener/connection/clock and never bind a socket.
The real ``SO_PEERCRED`` exchange is VM-only and is **NOT RUN** locally.
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import socket
import stat
import struct
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import collector_frames  # noqa: E402

SCHEMA = "guard-mirror-collector-fixture-v2"
# Monotonic per-process counter incremented on **every** stats flush, written
# into the payload before the bytes so a reader can tell a new snapshot from a
# stale one even when the payload length and the filesystem mtime are identical.
GENERATION_FIELD = "stats_snapshot_generation"
OBSERVED_FIELD = "stats_observed_ns"
MAX_SOCKET_PATH_BYTES = 100
SOCKET_MODE = 0o600
PARENT_MODE = 0o700
READ_CHUNK = 4096


class FixtureError(Exception):
    """One typed fixture failure with a stable code."""


def current_process_uid() -> int | None:
    """The fixture's real effective uid, read from /proc/self/status.

    After `setuid` this is the transient uid actually in effect, so the gate can
    distinguish "the process ran as the wrong uid" from a config assertion.
    """
    try:
        with open("/proc/self/status", encoding="utf-8") as handle:
            for line in handle:
                if line.startswith("Uid:"):
                    fields = line.split()
                    if len(fields) >= 2:
                        return int(fields[1])
    except (OSError, ValueError):
        return None
    return None


def peer_uid_decision(expected_uid: int | None, actual_uid: int | None) -> str:
    """Strict model of the product's peer-uid comparison.

    This is deliberately a pure model, **not** an OS ``SO_PEERCRED`` claim. The
    runtime path reads the real credential; this function only proves the
    decision rule is fail-closed (an absent expected uid never means "trust
    any").
    """
    if not isinstance(expected_uid, int) or isinstance(expected_uid, bool) or expected_uid < 0:
        return "refuse"
    if not isinstance(actual_uid, int) or isinstance(actual_uid, bool):
        return "refuse"
    return "accept" if actual_uid == expected_uid else "refuse"


def validate_socket_path(path: str) -> str:
    if not isinstance(path, str) or not path:
        raise ValueError("socket path must be a non-empty string")
    if not path.startswith("/"):
        raise ValueError("socket path must be absolute")
    if len(path.encode("utf-8")) > MAX_SOCKET_PATH_BYTES:
        raise ValueError(f"socket path must be at most {MAX_SOCKET_PATH_BYTES} bytes")
    if "\x00" in path or any(ord(char) < 0x20 or ord(char) == 0x7F for char in path):
        raise ValueError("socket path must not contain NUL or control characters")
    parts = Path(path).parts
    if ".." in parts or "." in parts:
        raise ValueError("socket path must not contain '.' or '..'")
    return path


def validate_parent_mode(mode: int, uid: int, *, expected_uid: int = 0) -> str:
    if mode & 0o077:
        return "world_accessible"
    if mode & 0o700 != 0o700:
        return "not_private"
    if uid != expected_uid:
        return "foreign_owner"
    return "ok"


@dataclass
class FixtureConfig:
    socket_path: str
    expected_peer_uid: int
    socket_owner_uid: int | None = None
    socket_mode: int = SOCKET_MODE
    parent_owner_uid: int = 0
    parent_mode: int = PARENT_MODE
    drop_to_uid: int | None = None
    drop_to_gid: int | None = None
    listen_uid: int | None = None
    ready_path: str | None = None
    log_path: str | None = None
    stats_path: str | None = None
    capture_path: str | None = None
    capture_sink: Callable[[bytes], str] | None = None
    stats_sink: Callable[[dict], None] | None = None
    max_seconds: float = 60.0
    max_connections: int = 4
    max_bytes: int = 8 * 1024 * 1024
    max_records: int = collector_frames.MAX_RECORDS
    read_delay_ms: int = 0
    sentinel: bytes = b""
    sentinel_delay_ms: int = 0
    no_read: bool = False
    stdout_stats: bool = False


def validate_config(config: FixtureConfig) -> None:
    validate_socket_path(config.socket_path)
    if not isinstance(config.expected_peer_uid, int) or config.expected_peer_uid < 0:
        raise ValueError("expected_peer_uid must be a non-negative integer")
    if config.socket_owner_uid is not None and (
        not isinstance(config.socket_owner_uid, int) or config.socket_owner_uid < 0
    ):
        raise ValueError("socket_owner_uid must be a non-negative integer")
    if config.drop_to_uid is not None and (
        not isinstance(config.drop_to_uid, int) or config.drop_to_uid < 0
    ):
        raise ValueError("drop_to_uid must be a non-negative integer")
    if config.drop_to_gid is not None and (
        not isinstance(config.drop_to_gid, int) or config.drop_to_gid < 0
    ):
        raise ValueError("drop_to_gid must be a non-negative integer")
    if config.socket_mode & 0o077:
        raise ValueError("socket_mode must not be group/world accessible")
    if config.parent_mode & 0o077 or config.parent_mode & 0o700 != 0o700:
        raise ValueError("parent_mode must be a private 0700 directory mode")
    if not isinstance(config.max_seconds, (int, float)) or config.max_seconds <= 0:
        raise ValueError("max_seconds must be positive")
    if not isinstance(config.max_connections, int) or config.max_connections < 1:
        raise ValueError("max_connections must be >= 1")
    if not isinstance(config.max_bytes, int) or config.max_bytes < collector_frames.HANDSHAKE_FIXED_BYTES:
        raise ValueError("max_bytes must be at least the handshake fixed size")
    if not isinstance(config.max_records, int) or config.max_records < 1:
        raise ValueError("max_records must be >= 1")
    if not isinstance(config.read_delay_ms, int) or config.read_delay_ms < 0:
        raise ValueError("read_delay_ms must be a non-negative integer")
    if not isinstance(config.sentinel_delay_ms, int) or config.sentinel_delay_ms < 0:
        raise ValueError("sentinel_delay_ms must be a non-negative integer")
    if not isinstance(config.sentinel, (bytes, bytearray)):
        raise ValueError("sentinel must be bytes")
    if config.no_read and config.sentinel:
        raise ValueError("no_read cannot be combined with a sentinel response")
    if config.capture_path is not None and config.capture_sink is not None:
        raise ValueError("choose one capture destination")


class Fixture:
    """The bounded event loop. Pure tests inject fake listener/clock/sleep."""

    def __init__(
        self,
        config: FixtureConfig,
        *,
        listener,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
        wall_clock: Callable[[], int] = time.time_ns,
    ):
        validate_config(config)
        self._config = config
        self._listener = listener
        self._clock = clock
        self._sleep = sleep
        self._wall_clock = wall_clock
        self._stats_generation = 0
        self._stop = False
        self._stats_requested = False
        self._connections = 0
        self._accepted = 0
        self._peer_uid_rejections = 0
        self._handshakes = 0
        self._frames = 0
        self._bytes_read = 0
        self._bytes_to_peer = 0
        self._sentinel_written = False
        self._errors: list[str] = []
        self._first_handshake: collector_frames.Handshake | None = None
        self._all_records: list[collector_frames.Record] = []
        self._capture_bytes = 0
        self._capture_sha256: str | None = None
        self._capture_connections = 0
        self._started_ms = int(time.time() * 1000)
        self._started_monotonic = clock()

    def stop(self) -> None:
        self._stop = True

    def request_stats(self) -> None:
        self._stats_requested = True

    def _note_error(self, code: str) -> None:
        if code not in self._errors:
            self._errors.append(code)

    def _deadline_reached(self) -> bool:
        return self._clock() - self._started_monotonic >= self._config.max_seconds

    def run(self) -> dict:
        exit_reason = "done"
        while not self._stop:
            if self._stats_requested:
                self._stats_requested = False
                self._emit_stats("running")
            if self._connections >= self._config.max_connections:
                exit_reason = "max_connections"
                break
            if self._deadline_reached():
                exit_reason = "max_seconds"
                break
            try:
                connection, _ = self._listener.accept()
            except (BlockingIOError, TimeoutError):
                continue
            except OSError:
                self._note_error("listener_error")
                exit_reason = "listener_error"
                break
            self._connections += 1
            try:
                peer_uid = connection.get_peer_uid()
            except OSError:
                self._note_error("peer_uid_error")
                connection.close()
                continue
            if peer_uid_decision(self._config.expected_peer_uid, peer_uid) != "accept":
                self._peer_uid_rejections += 1
                connection.close()
                continue
            self._accepted += 1
            self._handle_connection(connection)
            connection.close()
        if self._stop:
            exit_reason = "stop"
        stats = self._build_stats(exit_reason)
        self._emit_stats(exit_reason, stats)
        return stats

    def _handle_connection(self, connection) -> None:
        decoder = collector_frames.FrameDecoder(
            max_bytes=self._config.max_bytes, max_records=self._config.max_records
        )
        capture: bytearray | None = bytearray() if self._capture_connections == 0 else None
        self._capture_connections += 1
        sent_sentinel = False
        feed_failed = False
        connection.settimeout(0.5)
        while not self._stop and not self._deadline_reached():
            if self._stats_requested:
                self._stats_requested = False
                self._emit_stats("running")
            if self._config.no_read:
                self._sleep(0.05)
                continue
            if self._config.read_delay_ms:
                self._sleep(self._config.read_delay_ms / 1000.0)
            try:
                chunk = connection.recv(READ_CHUNK)
            except (BlockingIOError, TimeoutError):
                continue
            except OSError:
                self._note_error("connection_error")
                break
            if not chunk:
                break
            self._bytes_read += len(chunk)
            if capture is not None:
                capture.extend(chunk)
                if len(capture) > self._config.max_bytes:
                    self._note_error("capture_bound")
                    capture = None
            try:
                events = decoder.feed(chunk)
            except collector_frames.CollectorError as error:
                self._note_error(error.code)
                feed_failed = True
                break
            for event in events:
                if event["kind"] == "handshake":
                    self._handshakes += 1
                    if self._first_handshake is None:
                        self._first_handshake = event["handshake"]
                    if self._config.sentinel and not sent_sentinel:
                        self._send_sentinel(connection)
                        sent_sentinel = True
                else:
                    self._frames += 1
                    self._all_records.append(event["record"])
        if not feed_failed:
            try:
                decoder.finish()
            except collector_frames.CollectorError as error:
                self._note_error(error.code)
        if capture is not None:
            self._finalize_capture(bytes(capture), decoder.records)

    def _finalize_capture(self, raw: bytes, records: list[collector_frames.Record]) -> None:
        if any(record.payload_included for record in records):
            # A metadata-only lab must never export payload bytes. Refuse the
            # whole capture instead of writing a partial secret.
            self._note_error("payload_refused")
            return
        if self._config.capture_sink is not None:
            self._capture_sha256 = self._config.capture_sink(raw)
            self._capture_bytes = len(raw)
            return
        if self._config.capture_path is not None:
            try:
                _write_private(self._config.capture_path, raw)
            except OSError:
                self._note_error("capture_write")
                return
            import hashlib

            self._capture_sha256 = hashlib.sha256(raw).hexdigest()
            self._capture_bytes = len(raw)

    def _send_sentinel(self, connection) -> None:
        if self._config.sentinel_delay_ms:
            self._sleep(self._config.sentinel_delay_ms / 1000.0)
        written = connection.write_bytes(self._config.sentinel)
        self._bytes_to_peer += int(written)
        self._sentinel_written = True

    def _build_stats(self, exit_reason: str, *, finished: bool = True) -> dict:
        summary = None
        if self._first_handshake is not None:
            summary = collector_frames.stream_summary(self._first_handshake, self._all_records)
        return {
            "schema": SCHEMA,
            GENERATION_FIELD: self._stats_generation,
            OBSERVED_FIELD: self._wall_clock(),
            "socket_path": self._config.socket_path,
            "socket_mode": self._config.socket_mode,
            "socket_owner_uid": self._config.socket_owner_uid,
            "process_uid": current_process_uid(),
            "listen_uid": self._config.listen_uid,
            "parent_owner_uid": self._config.parent_owner_uid,
            "parent_mode": self._config.parent_mode,
            "expected_peer_uid": self._config.expected_peer_uid,
            "started_ms": self._started_ms,
            "finished_ms": int(time.time() * 1000) if finished else None,
            "exit_reason": exit_reason,
            "connections": self._connections,
            "accepted": self._accepted,
            "peer_uid_rejections": self._peer_uid_rejections,
            "handshakes": self._handshakes,
            "frames": self._frames,
            "records": len(self._all_records),
            "bytes_read": self._bytes_read,
            "bytes_to_peer": self._bytes_to_peer,
            "sentinel_written": self._sentinel_written,
            "sentinel_sha256": __import__("hashlib").sha256(self._config.sentinel).hexdigest()
            if self._config.sentinel
            else None,
            "collector_id": self._first_handshake.collector_id
            if self._first_handshake is not None
            else None,
            "handshake_version": self._first_handshake.version
            if self._first_handshake is not None
            else None,
            "handshake_reserved": self._first_handshake.reserved
            if self._first_handshake is not None
            else None,
            "errors": list(self._errors),
            "record_summary": summary,
            "capture_path": self._config.capture_path,
            "capture_bytes": self._capture_bytes,
            "capture_sha256": self._capture_sha256,
            "capture_connections": self._capture_connections,
            "read_delay_ms": self._config.read_delay_ms,
            "no_read": self._config.no_read,
            "single_worker": True,
            "max_seconds": self._config.max_seconds,
            "max_connections": self._config.max_connections,
            "max_bytes": self._config.max_bytes,
            "max_records": self._config.max_records,
        }

    def _emit_stats(self, exit_reason: str, stats: dict | None = None) -> None:
        # Increment **before** serializing, always: a reader that measured the
        # previous generation can never accept an unchanged one as fresh.
        self._stats_generation += 1
        payload = stats if stats is not None else self._build_stats(exit_reason, finished=False)
        payload[GENERATION_FIELD] = self._stats_generation
        payload[OBSERVED_FIELD] = self._wall_clock()
        if self._config.stats_sink is not None:
            self._config.stats_sink(payload)
        if self._config.stdout_stats:
            sys.stdout.write(json.dumps(payload, sort_keys=True) + "\n")
            sys.stdout.flush()


class _UnixConnection:
    def __init__(self, connection: socket.socket):
        self._connection = connection

    def get_peer_uid(self) -> int:
        raw = self._connection.getsockopt(
            socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")
        )
        _pid, uid, _gid = struct.unpack("3i", raw)
        return uid

    def recv(self, size: int) -> bytes:
        return self._connection.recv(size)

    def write_bytes(self, data: bytes) -> int:
        self._connection.sendall(data)
        return len(data)

    def settimeout(self, seconds: float) -> None:
        self._connection.settimeout(seconds)

    def close(self) -> None:
        self._connection.close()


class _UnixListener:
    def __init__(self, listener: socket.socket):
        self._listener = listener

    def accept(self):
        connection, _ = self._listener.accept()
        return _UnixConnection(connection), None

    def settimeout(self, seconds: float) -> None:
        self._listener.settimeout(seconds)

    def close(self) -> None:
        self._listener.close()


def _write_private(path: str, data: bytes, *, exclusive: bool = True) -> None:
    """Create or replace a 0600 regular file without following a symlink."""
    flags = os.O_WRONLY | os.O_CREAT
    flags |= os.O_EXCL if exclusive else os.O_TRUNC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = os.open(path, flags, 0o600)
    try:
        os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(data)
    except Exception:
        try:
            os.close(descriptor)
        except OSError:
            pass
        raise


class _RealOps:
    """The real privileged startup primitives, used by `main`.

    Keeping them behind one object lets the pure suite inject a fake and prove
    the **actual** call order (bind/chmod/chown/pre-open, then the drop, then
    listen) without binding a socket.
    """

    def socket(self):
        return socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)

    def bind(self, listener, path: str) -> None:
        listener.bind(path)

    def chmod(self, path: str, mode: int) -> None:
        os.chmod(path, mode)

    def chown(self, path: str, uid: int, gid: int) -> None:
        os.chown(path, uid, gid)

    def open_fd(self, path: str, flags: int, mode: int) -> int:
        return os.open(path, flags, mode)

    def close_fd(self, fd: int) -> None:
        os.close(fd)

    def setgroups(self, groups) -> None:
        os.setgroups(groups)

    def setgid(self, gid: int) -> None:
        os.setgid(gid)

    def setuid(self, uid: int) -> None:
        os.setuid(uid)

    def listen(self, listener, backlog: int) -> None:
        listener.listen(backlog)

    def listen_uid(self) -> int | None:
        return current_process_uid()

    def process_uid(self) -> int | None:
        return current_process_uid()

    def write_all(self, fd: int, data: bytes) -> None:
        os.lseek(fd, 0, os.SEEK_SET)
        os.ftruncate(fd, 0)
        os.write(fd, data)
        os.fsync(fd)


def start_listener(config: FixtureConfig, *, ops=None) -> dict:
    """Create+bind the socket and pre-open root-owned files, drop privileges,
    then `listen()` on the inherited FD and record the credential the kernel
    actually latches at that call (`listen_uid`).

    A Unix socket's peer credential is captured at `listen()`, not at accept
    (`man 7 unix`). Dropping the uid **before** `listen()` is what makes the
    negative peercred case a real post-connect proof: the socket FS owner stays
    root 0600 (so Guard's pre-connect check passes), but the latched credential
    is the transient uid, so Guard's `SO_PEERCRED` check must reject it.
    """
    ops = ops if ops is not None else _RealOps()
    listener = ops.socket()
    ops.bind(listener, config.socket_path)
    ops.chmod(config.socket_path, SOCKET_MODE)
    if config.socket_owner_uid is not None:
        ops.chown(config.socket_path, config.socket_owner_uid, -1)
    # Capture the socket identity before any drop: after the drop the 0700 root
    # parent is not traversable by the child, so no path stat is permitted.
    socket_owner_uid = (
        config.socket_owner_uid
        if config.socket_owner_uid is not None
        else ops.process_uid()
    )
    stats_fd = None
    if config.stats_path:
        stats_fd = ops.open_fd(
            config.stats_path,
            os.O_WRONLY | os.O_CREAT | os.O_TRUNC,
            0o600,
        )
    ready_fd = None
    if config.ready_path:
        ready_fd = ops.open_fd(
            config.ready_path,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL,
            0o600,
        )
    if config.drop_to_uid is not None:
        ops.setgroups([])
        if config.drop_to_gid is not None:
            ops.setgid(config.drop_to_gid)
        ops.setuid(config.drop_to_uid)
    # Authoritative: the credential is latched here.
    ops.listen(listener, 1)
    listen_uid = ops.listen_uid()
    process_uid = ops.process_uid()
    if ready_fd is not None:
        ready = {
            "schema": SCHEMA,
            "pid": os.getpid(),
            "socket": config.socket_path,
            "socket_owner_uid": socket_owner_uid,
            "socket_mode": SOCKET_MODE,
            "expected_peer_uid": config.expected_peer_uid,
            "listen_uid": listen_uid,
            "process_uid": process_uid,
            "started_ms": int(time.time() * 1000),
        }
        ops.write_all(ready_fd, (json.dumps(ready, sort_keys=True) + "\n").encode())
        ops.close_fd(ready_fd)
    return {
        "listener": listener,
        "listen_uid": listen_uid,
        "process_uid": process_uid,
        "socket_owner_uid": socket_owner_uid,
        "socket_mode": SOCKET_MODE,
        "stats_fd": stats_fd,
    }


def scan_live_refs(socket_path: str, *, proc_root: str = "/proc") -> dict:
    """Count live processes whose argv names **this** collector fixture/socket.

    This is deliberately collector-specific: it must not count Core, Guard or
    the upstream fixture server merely because their argv contains the lab path.
    `/proc` is the source; an unreadable `/proc` is an explicit error (NOT RUN),
    never a silent zero.
    """
    result = {
        "schema": "guard-mirror-collector-live-refs-v1",
        "socket_path": socket_path,
        "source": "proc-cmdline",
        "count": None,
        "pids": [],
        "error": None,
        "excluded_own_pid": os.getpid(),
    }
    try:
        entries = os.listdir(proc_root)
    except OSError:
        result["error"] = "proc_unavailable"
        return result
    pids: list[int] = []
    for entry in entries:
        if not entry.isdigit():
            continue
        pid = int(entry)
        if pid == os.getpid():
            continue
        try:
            with open(os.path.join(proc_root, entry, "cmdline"), "rb") as handle:
                raw = handle.read(8192)
        except OSError:
            continue
        argv = [part.decode("utf-8", "replace") for part in raw.split(b"\x00") if part]
        if not argv:
            continue
        joined = " ".join(argv)
        if "collector_fixture.py" in joined and socket_path in joined:
            pids.append(pid)
    result["count"] = len(pids)
    result["pids"] = sorted(pids)
    return result


def _live_refs_cli(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="collector-specific live-ref scan")
    parser.add_argument("--socket", required=True)
    args = parser.parse_args(argv)
    try:
        validate_socket_path(args.socket)
    except ValueError as error:
        print(f"collector_fixture: {type(error).__name__}: {error}", file=sys.stderr)
        return 2
    result = scan_live_refs(args.socket)
    sys.stdout.write(json.dumps(result, sort_keys=True) + "\n")
    return 0 if result["error"] is None else 1


def main(argv: list[str]) -> int:
    if argv and argv[0] == "live-refs":
        return _live_refs_cli(argv[1:])
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--socket", required=True)
    parser.add_argument("--expected-peer-uid", type=int, required=True)
    parser.add_argument("--socket-owner-uid", type=int, default=None)
    parser.add_argument("--drop-to-uid", type=int, default=None)
    parser.add_argument("--drop-to-gid", type=int, default=None)
    parser.add_argument("--parent-owner-uid", type=int, default=0)
    parser.add_argument("--ready", default=None)
    parser.add_argument("--stats", default=None)
    parser.add_argument("--capture", default=None)
    parser.add_argument("--max-seconds", type=float, default=60.0)
    parser.add_argument("--max-connections", type=int, default=4)
    parser.add_argument("--max-bytes", type=int, default=8 * 1024 * 1024)
    parser.add_argument("--max-records", type=int, default=collector_frames.MAX_RECORDS)
    parser.add_argument("--read-delay-ms", type=int, default=0)
    parser.add_argument("--sentinel", default="")
    parser.add_argument("--sentinel-delay-ms", type=int, default=0)
    parser.add_argument("--no-read", action="store_true")
    parser.add_argument("--stdout-stats", action="store_true")
    args = parser.parse_args(argv)

    parent = Path(args.socket).parent
    try:
        parent_stat = parent.lstat()
    except OSError as error:
        print(f"collector_fixture: parent missing: {type(error).__name__}", file=sys.stderr)
        return 2
    if not stat.S_ISDIR(parent_stat.st_mode) or stat.S_ISLNK(parent_stat.st_mode):
        print("collector_fixture: parent is not a real directory", file=sys.stderr)
        return 2
    parent_verdict = validate_parent_mode(
        stat.S_IMODE(parent_stat.st_mode),
        parent_stat.st_uid,
        expected_uid=args.parent_owner_uid,
    )
    if parent_verdict != "ok":
        print(f"collector_fixture: parent mode/owner is {parent_verdict}", file=sys.stderr)
        return 2

    config = FixtureConfig(
        socket_path=args.socket,
        expected_peer_uid=args.expected_peer_uid,
        socket_owner_uid=args.socket_owner_uid,
        parent_owner_uid=args.parent_owner_uid,
        parent_mode=stat.S_IMODE(parent_stat.st_mode),
        drop_to_uid=args.drop_to_uid,
        drop_to_gid=args.drop_to_gid,
        ready_path=args.ready,
        stats_path=args.stats,
        capture_path=args.capture,
        max_seconds=args.max_seconds,
        max_connections=args.max_connections,
        max_bytes=args.max_bytes,
        max_records=args.max_records,
        read_delay_ms=args.read_delay_ms,
        sentinel=args.sentinel.encode("utf-8"),
        sentinel_delay_ms=args.sentinel_delay_ms,
        no_read=args.no_read,
        stdout_stats=args.stdout_stats,
    )
    try:
        validate_config(config)
    except ValueError as error:
        print(f"collector_fixture: {type(error).__name__}: {error}", file=sys.stderr)
        return 2
    if Path(config.socket_path).exists() or Path(config.socket_path).is_symlink():
        print("collector_fixture: socket path already exists", file=sys.stderr)
        return 2

    try:
        startup = start_listener(config)
    except OSError as error:
        print(f"collector_fixture: start_listener failed: {type(error).__name__}",
              file=sys.stderr)
        return 2
    listener = startup["listener"]
    listen_uid = startup["listen_uid"]
    stats_fd = startup["stats_fd"]
    try:
        listener.settimeout(0.5)
    except OSError:
        pass

    stats_sink = None
    if config.stats_path and stats_fd is not None:
        def stats_sink(payload: dict) -> None:
            # Same inherited descriptor every time: the path's inode must never
            # change, so no open/rename/unlink happens here.
            data = (json.dumps(payload, sort_keys=True) + "\n").encode()
            os.lseek(stats_fd, 0, os.SEEK_SET)
            os.ftruncate(stats_fd, 0)
            os.write(stats_fd, data)
            os.fsync(stats_fd)

    fixture = Fixture(
        FixtureConfig(
            **{
                **config.__dict__,
                "socket_owner_uid": startup["socket_owner_uid"],
                "socket_mode": startup["socket_mode"],
                "listen_uid": listen_uid,
                "stats_sink": stats_sink,
            }
        ),
        listener=_UnixListener(listener),
    )
    signal.signal(signal.SIGTERM, lambda _signum, _frame: fixture.stop())
    signal.signal(signal.SIGINT, lambda _signum, _frame: fixture.stop())
    if hasattr(signal, "SIGUSR1"):
        signal.signal(signal.SIGUSR1, lambda _signum, _frame: fixture.request_stats())

    try:
        stats = fixture.run()
    finally:
        try:
            listener.close()
        except OSError:
            pass
        # The child may not be able to stat/unlink inside the root-0700 parent
        # after the drop; the driver removes the socket as root. Ignore EACCES.
        try:
            if os.stat(config.socket_path).st_uid in (os.getuid(), 0):
                os.unlink(config.socket_path)
        except OSError:
            pass
        if stats_fd is not None:
            try:
                os.close(stats_fd)
            except OSError:
                pass
    return 0 if not any(
        code
        in (
            "handshake_magic",
            "handshake_version",
            "handshake_reserved",
            "frame_length",
            "stream_bounds",
            "record_bounds",
        )
        for code in stats["errors"]
    ) else 1


if __name__ == "__main__":
    try:
        raise SystemExit(main(sys.argv[1:]))
    except SystemExit:
        raise
    except Exception as error:  # noqa: BLE001 - final fail-closed boundary
        print(
            f"collector_fixture: error: {type(error).__name__} (details redacted)",
            file=sys.stderr,
        )
        raise SystemExit(1)
