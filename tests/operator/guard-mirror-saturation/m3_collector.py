#!/usr/bin/env python3
"""Bounded, owned Unix collector fixture for the M3 queue-full case.

This is a NEW M3 fixture, deliberately separate from the approved M2 collector
fixture. It reuses only the immutable ``collector_frames`` codec (handshake and
frame bounds) and the ``collector_stats`` freshness helpers.

Behaviour in ``--no-read`` mode:

1. accept exactly one owned Unix-socket connection and verify the peer uid;
2. read and validate the ``HYMCOL1\\0`` handshake only;
3. shrink the receive buffer to a bounded profile and then **never read again**,
   so the Guard's sink meets connection backpressure;
4. never write a product response, never forward, never select a response;
5. publish a metadata-only stats snapshot with a monotonic generation and the
   producer's own ``stats_observed_ns`` (so a poll cannot accept a stale file);
6. release only through an owned control file or a bounded deadline.

The core class is pure and injectable; the tests drive it with fake connections
and never create a socket. ``main()`` is the VM entry point and is not executed
by the test suite.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import socket
import stat
import struct
import sys
import time
from dataclasses import dataclass, field

import m3_frozen

m3_frozen.ensure_reuse_paths()
import collector_frames  # noqa: E402  (frozen read-only codec)
import collector_stats  # noqa: E402  (frozen read-only freshness helpers)

STATS_SCHEMA = "guard-mirror-saturation-collector-v1"
MAX_COLLECTOR_ID_BYTES = collector_frames.MAX_COLLECTOR_ID_BYTES
DEFAULT_RCVBUF = 4096
DEFAULT_MAX_SECONDS = 60.0
RELEASE_POLL_MAX_SECONDS = 45.0
_PATH_RE = re.compile(
    r"^/root/hydra-mirror-saturation-(?![.]{1,2}/)[A-Za-z0-9._-]{1,64}/"
    r"collector/(collector\.sock|[AB]\.sock|stats\.json|release)$"
)


class CollectorConfigError(ValueError):
    """A refused collector profile (never silently clamped)."""


@dataclass(frozen=True)
class CollectorConfig:
    socket_path: str
    stats_path: str
    release_path: str
    expected_peer_uid: int = 0
    socket_owner_uid: int = 0
    parent_uid: int = 0
    rcvbuf_bytes: int = DEFAULT_RCVBUF
    max_seconds: float = DEFAULT_MAX_SECONDS
    max_bytes: int = 8 * 1024 * 1024
    max_records: int = 4096
    no_read: bool = True
    metadata_only: bool = True
    read_delay_ms: int = 0

    def validate(self) -> None:
        for label, path in (("socket", self.socket_path),
                            ("stats", self.stats_path),
                            ("release", self.release_path)):
            if not isinstance(path, str) or not _PATH_RE.match(path):
                raise CollectorConfigError(
                    f"{label} path is not an owned "
                    "hydra-mirror-saturation-<token>/collector/ path"
                )
            if ".." in path.split("/"):
                raise CollectorConfigError(f"{label} path contains '..'")
        if len({self.socket_path, self.stats_path, self.release_path}) != 3:
            raise CollectorConfigError("socket/stats/release paths must differ")
        prefixes = {path.split("/collector/", 1)[0]
                    for path in (self.socket_path, self.stats_path,
                                 self.release_path)}
        if len(prefixes) != 1:
            raise CollectorConfigError(
                "socket/stats/release must share one lab root token"
            )
        for label, value in (("expected_peer_uid", self.expected_peer_uid),
                             ("socket_owner_uid", self.socket_owner_uid),
                             ("parent_uid", self.parent_uid)):
            if type(value) is not int or value < 0:
                raise CollectorConfigError(f"{label} must be a non-negative int")
        if not 1024 <= self.rcvbuf_bytes <= 1024 * 1024:
            raise CollectorConfigError("rcvbuf_bytes must be 1024..=1048576")
        if not 1.0 <= self.max_seconds <= 120.0:
            raise CollectorConfigError("max_seconds must be 1..=120")
        if not collector_frames.HANDSHAKE_FIXED_BYTES <= self.max_bytes <= 16 * 1024 * 1024:
            raise CollectorConfigError("max_bytes is outside the bounded profile")
        if not 0 <= self.max_records <= 8192:
            raise CollectorConfigError("max_records is outside the bounded profile")
        if not 0 <= self.read_delay_ms <= 5000:
            raise CollectorConfigError("read_delay_ms must be 0..=5000")
        if not self.metadata_only:
            raise CollectorConfigError(
                "this M3 fixture is metadata-only; it never exports a payload"
            )


@dataclass
class CollectorState:
    generation: int = 0
    accepted: int = 0
    handshakes: int = 0
    bytes_read: int = 0
    records_seen: int = 0
    sent_bytes: int = 0
    connections_open: int = 0
    released: bool = False
    stop_reason: str = "running"
    started_ns: int = 0
    first_handshake: dict | None = None
    frame_summary: dict | None = None
    errors: list[str] = field(default_factory=list)


def build_stats_payload(config: CollectorConfig, state: CollectorState,
                        *, now_ns: int, process_uid: int) -> dict:
    """Metadata-only snapshot. Never contains a payload or a secret."""
    return {
        "schema": STATS_SCHEMA,
        "stats_snapshot_generation": state.generation,
        "stats_observed_ns": int(now_ns),
        "process_uid": int(process_uid),
        "socket_path": config.socket_path,
        "expected_peer_uid": config.expected_peer_uid,
        "no_read": config.no_read,
        "rcvbuf_bytes": config.rcvbuf_bytes,
        "max_seconds": config.max_seconds,
        "accepted": state.accepted,
        "handshakes": state.handshakes,
        "bytes_read": state.bytes_read,
        "records_seen": state.records_seen,
        "sent_bytes": state.sent_bytes,
        "connections_open": state.connections_open,
        "released": state.released,
        "stop_reason": state.stop_reason,
        "handshake": state.first_handshake,
        "frames": state.frame_summary,
        "payload_exported": False,
        "product_responses_sent": False,
        "errors": list(state.errors),
    }


class NoReadCollector:
    """Pure state machine; no socket is created here."""

    def __init__(self, config: CollectorConfig, *, clock_ns=time.time_ns,
                 write_text=None, process_uid=os.getuid(),
                 release_present=lambda path: os.path.exists(path),
                 sleep=time.sleep):
        config.validate()
        self._config = config
        self._clock_ns = clock_ns
        self._write_text = write_text
        self._process_uid = process_uid
        self._release_present = release_present
        self._sleep = sleep
        self.state = CollectorState(started_ns=int(clock_ns()))
        self._conn = None
        self._handshake_buffer = bytearray()
        self._decoder = None

    @property
    def config(self) -> CollectorConfig:
        return self._config

    def flush_stats(self) -> dict:
        # Generation is advanced BEFORE the bytes are written, matching the
        # producer contract collector_stats.check_fresh relies on.
        self.state.generation += 1
        payload = build_stats_payload(
            self._config, self.state, now_ns=self._clock_ns(),
            process_uid=self._process_uid,
        )
        if self._write_text is not None:
            self._write_text(self._config.stats_path,
                             json.dumps(payload, sort_keys=True) + "\n")
        return payload

    def accept(self, conn, *, now_ns: int | None = None) -> dict:
        """Accept one connection, verify the peer, read the handshake only."""
        now = int(self._clock_ns() if now_ns is None else now_ns)
        if self.state.released or self.state.stop_reason != "running":
            conn.close()
            return {"accepted": False, "reason": "collector_stopped"}
        if self.state.accepted >= 1:
            conn.close()
            return {"accepted": False, "reason": "single_connection_bound"}
        if now - self.state.started_ns > int(self._config.max_seconds * 1e9):
            conn.close()
            return {"accepted": False, "reason": "max_seconds"}
        peer_uid = conn.peer_uid()
        if peer_uid != self._config.expected_peer_uid:
            conn.close()
            self.state.errors.append("peer_uid_mismatch")
            return {"accepted": False, "reason": "peer_uid_mismatch"}
        conn.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF,
                        self._config.rcvbuf_bytes)
        self.state.accepted += 1
        self.state.connections_open = 1
        self._conn = conn
        self._handshake_buffer.clear()
        self._decoder = collector_frames.FrameDecoder(
            max_bytes=self._config.max_bytes,
            max_records=self._config.max_records,
        )
        self.flush_stats()
        return {"accepted": True, "peer_uid": peer_uid,
                "rcvbuf_bytes": self._config.rcvbuf_bytes}

    def _handshake_recv(self, size: int) -> bytes | None:
        """One bounded handshake read that never crashes on a socket timeout.

        The accepted connection carries the loop's short poll timeout, and the
        Guard writes the handshake right after its nonblocking connect. A
        scheduling race can therefore deliver the first byte later than one
        poll interval. Return ``b""`` for EOF, ``None`` for "no bytes yet"
        (the caller retries until the bounded deadline).
        """
        try:
            chunk = self._conn.recv(size)
        except (socket.timeout, TimeoutError):
            return None
        except BlockingIOError:
            return None
        if not chunk:
            return b""
        return chunk

    def read_handshake(self, *, now_ns: int | None = None) -> dict:
        """Read exactly the handshake, then stop reading forever (no-read).

        Retries a timed-out read until the collector's own ``max_seconds``
        deadline or the control-file release, so a fast accept cannot kill the
        collector before the Guard's handshake arrives (run 7: the collector
        crashed in this loop, left a zombie and every mirror record dropped).
        """
        if self._conn is None:
            return {"ok": False, "reason": "no_connection"}
        deadline = self.state.started_ns + int(self._config.max_seconds * 1e9)
        try:
            while len(self._handshake_buffer) < collector_frames.HANDSHAKE_FIXED_BYTES:
                if self.state.released or self._clock_ns() > deadline:
                    return {"ok": False, "reason": "handshake_deadline"}
                chunk = self._handshake_recv(
                    collector_frames.HANDSHAKE_FIXED_BYTES
                    - len(self._handshake_buffer))
                if chunk is None:
                    continue
                if not chunk:
                    return {"ok": False, "reason": "closed_before_handshake"}
                self._handshake_buffer.extend(chunk)
            id_len = struct.unpack_from(">H", self._handshake_buffer, 12)[0]
            total = collector_frames.HANDSHAKE_FIXED_BYTES + id_len
            if total > self._config.max_bytes:
                return {"ok": False, "reason": "handshake_over_max_bytes"}
            while len(self._handshake_buffer) < total:
                if self.state.released or self._clock_ns() > deadline:
                    return {"ok": False, "reason": "handshake_deadline"}
                chunk = self._handshake_recv(
                    total - len(self._handshake_buffer))
                if chunk is None:
                    continue
                if not chunk:
                    return {"ok": False, "reason": "truncated_handshake"}
                self._handshake_buffer.extend(chunk)
            handshake = collector_frames.parse_handshake(
                bytes(self._handshake_buffer)
            )
        except collector_frames.CollectorError as error:
            self.state.errors.append(f"handshake:{error.code}")
            return {"ok": False, "reason": error.code}
        self.state.bytes_read += len(self._handshake_buffer)
        self.state.handshakes += 1
        self.state.first_handshake = {
            "version": handshake.version,
            "reserved": handshake.reserved,
            "collector_id": handshake.collector_id,
            "bytes_consumed": handshake.bytes_consumed,
        }
        if self._config.no_read:
            # Deliberately no further recv: this is the backpressure profile.
            self.flush_stats()
            return {"ok": True, "handshake": self.state.first_handshake,
                    "no_read": True}
        frames = self.pump_frames(0.0)
        self.flush_stats()
        return {"ok": True, "handshake": self.state.first_handshake,
                "no_read": False, "frames": frames}

    def _paced_read(self, timeout: float) -> dict:
        """Read one bounded batch, then sleep ``read_delay_ms`` (slow reader)."""
        result = self.pump_frames(timeout)
        if self._config.read_delay_ms:
            self._sleep(self._config.read_delay_ms / 1000.0)
        return result

    def pump_frames(self, timeout: float) -> dict:
        """Read currently available frames; metadata-only, never a payload copy."""
        if self._conn is None or self._decoder is None:
            return {"ok": False, "reason": "no_connection"}
        try:
            self._conn.settimeout(timeout)
        except OSError:
            pass
        try:
            self._decoder.feed(bytes(self._handshake_buffer))
            self._handshake_buffer.clear()
            while True:
                try:
                    chunk = self._conn.recv(4096)
                except (socket.timeout, TimeoutError, BlockingIOError):
                    break
                if not chunk:
                    break
                self.state.bytes_read += len(chunk)
                self._decoder.feed(chunk)
        except collector_frames.CollectorError as error:
            self.state.errors.append(f"frames:{error.code}")
            return {"ok": False, "reason": error.code}
        records = self._decoder.records
        self.state.records_seen = len(records)
        self.state.frame_summary = {
            "records": len(records),
            "unique_observation_ids": len({record.observation_id
                                           for record in records}),
            "directions": sorted({record.direction for record in records}),
            "transports": sorted({record.transport for record in records}),
            "original_lens": sorted({record.original_len for record in records}),
            "captured_len_total": sum(record.captured_len for record in records),
            "payload_included_any": any(record.payload_included
                                        for record in records),
            "redactions": sorted({record.redaction for record in records}),
            "completeness": sorted({record.completeness for record in records}),
            "payload_exported": False,
        }
        return {"ok": True, "frames": self.state.frame_summary}

    def read_frames(self, handshake_bytes: bytes) -> dict:
        """Read bounded frames for the metadata-only profile; export no payload."""
        if self._conn is None:
            return {"ok": False, "reason": "no_connection"}
        decoder = collector_frames.FrameDecoder(
            max_bytes=self._config.max_bytes,
            max_records=self._config.max_records,
        )
        try:
            decoder.feed(handshake_bytes)
            while True:
                try:
                    chunk = self._conn.recv(4096)
                except (socket.timeout, TimeoutError, BlockingIOError):
                    break
                if not chunk:
                    break
                self.state.bytes_read += len(chunk)
                decoder.feed(chunk)
        except collector_frames.CollectorError as error:
            self.state.errors.append(f"frames:{error.code}")
            return {"ok": False, "reason": error.code}
        records = decoder.records
        self.state.records_seen = len(records)
        # Metadata only: counts, lengths and labels. The payload bytes are
        # deliberately never copied into the summary.
        self.state.frame_summary = {
            "records": len(records),
            "unique_observation_ids": len({record.observation_id
                                           for record in records}),
            "directions": sorted({record.direction for record in records}),
            "transports": sorted({record.transport for record in records}),
            "original_lens": sorted({record.original_len for record in records}),
            "captured_len_total": sum(record.captured_len for record in records),
            "payload_included_any": any(record.payload_included
                                        for record in records),
            "redactions": sorted({record.redaction for record in records}),
            "completeness": sorted({record.completeness for record in records}),
            "payload_exported": False,
        }
        return {"ok": True, "frames": self.state.frame_summary}

    def tick(self, *, now_ns: int | None = None) -> dict:
        now = int(self._clock_ns() if now_ns is None else now_ns)
        if self.state.stop_reason != "running":
            return {"running": False, "reason": self.state.stop_reason}
        if self._release_present(self._config.release_path):
            return self.release(now_ns=now, reason="released_by_owned_control")
        if now - self.state.started_ns > int(self._config.max_seconds * 1e9):
            return self.release(now_ns=now, reason="max_seconds")
        if self.state.bytes_read > self._config.max_bytes:
            return self.release(now_ns=now, reason="max_bytes")
        if self.state.records_seen > self._config.max_records:
            return self.release(now_ns=now, reason="max_records")
        return {"running": True, "reason": "running"}

    def release(self, *, now_ns: int | None = None,
                reason: str = "released") -> dict:
        if self.state.released:
            return {"running": False, "reason": self.state.stop_reason}
        self.state.released = True
        self.state.stop_reason = reason
        self.state.connections_open = 0
        if self._conn is not None:
            try:
                self._conn.close()
            except OSError:
                pass
            self._conn = None
        self.flush_stats()
        return {"running": False, "reason": reason}

    def run(self, *, accept, stop_requested=lambda: False,
            sleep=time.sleep, poll_seconds: float = 0.05,
            deadline_seconds: float = RELEASE_POLL_MAX_SECONDS) -> dict:
        """Bounded loop over an injected ``accept`` callable.

        ``accept(timeout)`` returns a connection or ``None``. The loop never
        sends a byte and never reads a frame. It stops on the owned release
        control, the deadline, or the configured maximum.
        """
        self.flush_stats()
        deadline_ns = self.state.started_ns + int(deadline_seconds * 1e9)
        while True:
            if stop_requested():
                self.release(reason="operator_stop_requested")
                break
            tick = self.tick()
            if not tick["running"]:
                break
            if self._clock_ns() >= deadline_ns:
                self.release(reason="release_poll_deadline")
                break
            conn = accept(poll_seconds)
            if conn is not None:
                result = self.accept(conn)
                if result["accepted"]:
                    self.read_handshake()
                    if not self._config.no_read:
                        self._paced_read(poll_seconds)
            elif not self._config.no_read and self._conn is not None:
                self._paced_read(poll_seconds)
            sleep(poll_seconds)
        self.flush_stats()
        return self.summary()

    def summary(self) -> dict:
        payload = build_stats_payload(
            self._config, self.state, now_ns=self._clock_ns(),
            process_uid=self._process_uid,
        )
        payload["release_poll_max_seconds"] = RELEASE_POLL_MAX_SECONDS
        payload["no_product_response"] = True
        payload["metadata_only"] = True
        return payload


# --- VM entry point (never executed by the pure test suite) -----------------

def _check_owned_parent(path: str, *, uid: int) -> None:
    parent = os.path.dirname(path)
    info = os.lstat(parent)
    if not stat.S_ISDIR(info.st_mode):
        raise CollectorConfigError(f"parent is not a directory: {parent}")
    if info.st_uid != uid:
        raise CollectorConfigError(f"parent is not owned by uid {uid}: {parent}")
    if stat.S_IMODE(info.st_mode) != 0o700:
        raise CollectorConfigError(f"parent mode is not 0700: {parent}")


def _bind_owned(path: str) -> socket.socket:
    _check_owned_parent(path, uid=os.getuid())
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.bind(path)
    os.chmod(path, 0o600)
    listener.listen(1)
    listener.settimeout(0.05)
    return listener


def parse_args(argv: list[str]) -> CollectorConfig:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--socket", required=True)
    parser.add_argument("--stats", required=True)
    parser.add_argument("--release", required=True)
    parser.add_argument("--expected-peer-uid", type=int, default=0)
    parser.add_argument("--rcvbuf-bytes", type=int, default=DEFAULT_RCVBUF)
    parser.add_argument("--max-seconds", type=float, default=DEFAULT_MAX_SECONDS)
    parser.add_argument("--max-bytes", type=int, default=8 * 1024 * 1024)
    parser.add_argument("--max-records", type=int, default=4096)
    profile = parser.add_mutually_exclusive_group(required=True)
    profile.add_argument("--metadata-only", action="store_true")
    profile.add_argument("--slow-reader", action="store_true")
    profile.add_argument("--no-read", action="store_true")
    parser.add_argument("--read-delay-ms", type=int, default=0)
    args = parser.parse_args(argv)
    if args.slow_reader and not (1 <= args.read_delay_ms <= 5000):
        parser.error("--slow-reader requires --read-delay-ms 1..5000")
    return CollectorConfig(
        socket_path=args.socket, stats_path=args.stats,
        release_path=args.release, expected_peer_uid=args.expected_peer_uid,
        rcvbuf_bytes=args.rcvbuf_bytes, max_seconds=args.max_seconds,
        max_bytes=args.max_bytes, max_records=args.max_records,
        no_read=args.no_read,
        read_delay_ms=args.read_delay_ms if args.slow_reader else 0,
    )


def main(argv: list[str]) -> int:
    config = parse_args(argv)
    config.validate()
    if os.geteuid() != 0:
        print(json.dumps({"ok": False, "reason": "requires_root"}), file=sys.stderr)
        return 2
    listener = _bind_owned(config.socket_path)

    def write_text(path: str, text: str) -> None:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())

    def accept(timeout: float):
        try:
            conn, _ = listener.accept()
        except socket.timeout:
            return None
        conn.settimeout(timeout)
        return _SocketConn(conn)

    collector = NoReadCollector(config, write_text=write_text)

    # DECISIONS 053 (teardown): a SIGTERM from the owned ProcessManager must
    # still publish a final stats snapshot. Without this the collector died at
    # cleanup leaving the last periodic snapshot in place, and every gate that
    # reads `summary` (handshake, records_seen) saw stale zeros. `release()`
    # closes the connection and flushes; `run()` then exits on its own.
    import signal

    def _on_sigterm(signum, frame):  # pragma: no cover - exercised on the host
        collector.release(reason="sigterm")

    try:
        signal.signal(signal.SIGTERM, _on_sigterm)
    except (ValueError, OSError):  # pragma: no cover - non-main thread
        pass
    try:
        summary = collector.run(accept=accept)
    finally:
        listener.close()
        try:
            os.unlink(config.socket_path)
        except OSError:
            pass
    print(json.dumps(summary, sort_keys=True))
    return 0


class _SocketConn:
    """Adapt a real socket to the pure connection interface."""

    def __init__(self, conn: socket.socket):
        self._conn = conn

    def recv(self, size: int) -> bytes:
        return self._conn.recv(size)

    def send(self, data: bytes) -> int:  # pragma: no cover - never called
        raise AssertionError("the M3 no-read collector never sends")

    def settimeout(self, seconds: float) -> None:
        self._conn.settimeout(seconds)

    def setsockopt(self, level, option, value) -> None:
        self._conn.setsockopt(level, option, value)

    def peer_uid(self) -> int:
        if not hasattr(socket, "SO_PEERCRED"):
            raise CollectorConfigError("SO_PEERCRED is unavailable")
        credentials = self._conn.getsockopt(
            socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")
        )
        _pid, uid, _gid = struct.unpack("3i", credentials)
        return uid

    def close(self) -> None:
        self._conn.close()


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
