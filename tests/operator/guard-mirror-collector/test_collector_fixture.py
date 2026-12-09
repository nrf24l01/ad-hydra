#!/usr/bin/env python3
"""Pure tests for the M2 Unix collector fixture.

RED/GREEN: written before ``collector_fixture.py``. These tests inject a fake
listener, fake connections and a fake clock, so they never bind a Unix socket,
never listen, never connect and never touch a VM. The real ``SO_PEERCRED``
exchange is VM-only and is explicitly **NOT RUN** here; this file proves the
strict decision model, the bounded framing and the "never responds" property,
not an OS credential exchange.
"""

from __future__ import annotations

import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import collector_fixture  # noqa: E402
import collector_frames  # noqa: E402

COLLECTOR_ID = "lab-collector"


def build_handshake(version: int = 1, collector_id: str = COLLECTOR_ID) -> bytes:
    import struct

    encoded = collector_id.encode()
    return b"HYMCOL1\x00" + struct.pack(">HHH", version, 0, len(encoded)) + encoded


def build_record(*, observation_id: int = 1, direction: int = 1, transport: int = 1,
                 original_len: int = 127, flags: int = 0, captured_len: int = 0,
                 payload: bytes = b"") -> bytes:
    import struct

    parts = [part.encode() for part in (
        "policy-1", "guard-tcp", "guard-collector-abc12345",
        "10.213.77.1:21080", "10.213.77.2:40000",
    )]
    header = struct.pack(
        ">4sBBHQQQQIBBBBIIIII",
        b"HYMR", 1, flags, 0, 1_700_000_000_000, 7, observation_id, original_len,
        captured_len, direction, transport, 1, 1,
        *[len(part) for part in parts],
    )
    return header + b"".join(parts) + payload


def frame(record: bytes) -> bytes:
    import struct

    return struct.pack(">I", len(record)) + record


class FakeClock:
    def __init__(self, start: float = 0.0):
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class FakeConnection:
    def __init__(self, chunks: list[bytes], *, peer_uid: int = 0, clock: FakeClock | None = None,
                 recv_advance: float = 0.0):
        self._chunks = list(chunks)
        self._peer_uid = peer_uid
        self._clock = clock
        self._recv_advance = recv_advance
        self.closed = False
        self.sent: list[bytes] = []

    def get_peer_uid(self) -> int:
        return self._peer_uid

    def recv(self, size: int) -> bytes:
        if self._clock is not None and self._recv_advance:
            self._clock.advance(self._recv_advance)
        if not self._chunks:
            return b""
        chunk = self._chunks.pop(0)
        return chunk[:size]

    def sendall(self, data: bytes) -> None:
        self.sent.append(bytes(data))

    def write_bytes(self, data: bytes) -> int:
        self.sent.append(bytes(data))
        return len(data)

    def close(self) -> None:
        self.closed = True

    def settimeout(self, _seconds: float) -> None:
        pass


class FakeListener:
    def __init__(self, connections: list[FakeConnection], *, clock: FakeClock | None = None,
                 accept_advance: float = 0.0, accept_timeouts: int = 0):
        self._connections = list(connections)
        self._clock = clock
        self._accept_advance = accept_advance
        self._timeouts = accept_timeouts
        self.closed = False

    def accept(self):
        if self._timeouts > 0:
            self._timeouts -= 1
            if self._clock is not None:
                self._clock.advance(self._accept_advance)
            raise BlockingIOError("no connection")
        if not self._connections:
            if self._clock is not None:
                self._clock.advance(self._accept_advance or 1.0)
            raise BlockingIOError("no connection")
        return self._connections.pop(0), None

    def close(self) -> None:
        self.closed = True

    def settimeout(self, _seconds: float) -> None:
        pass


def config(**overrides) -> collector_fixture.FixtureConfig:
    base = dict(
        socket_path="/tmp/opencode/collector.sock",
        expected_peer_uid=0,
        socket_owner_uid=0,
        socket_mode=0o600,
        max_seconds=10.0,
        max_connections=4,
        max_bytes=8 * 1024 * 1024,
        max_records=64,
    )
    base.update(overrides)
    return collector_fixture.FixtureConfig(**base)


def run_fixture(conn: FakeConnection, **overrides):
    clock = FakeClock()
    listener = FakeListener([conn], clock=clock, accept_advance=0.1)
    fixture = collector_fixture.Fixture(config(**overrides), listener=listener, clock=clock,
                                       sleep=lambda _s: clock.advance(_s))
    return fixture.run()


def test_peer_uid_model_is_strict_and_not_an_os_claim() -> None:
    # A model of the product's SO_PEERCRED comparison: expected uid is required
    # and a different uid is refused. This is NOT an OS credential exchange.
    assert collector_fixture.peer_uid_decision(0, 0) == "accept"
    assert collector_fixture.peer_uid_decision(0, 1000) == "refuse"
    assert collector_fixture.peer_uid_decision(None, 0) == "refuse"


def test_normal_connection_parses_and_never_writes() -> None:
    stream = build_handshake() + frame(build_record(observation_id=1)) + frame(
        build_record(observation_id=2, direction=2, original_len=200)
    )
    stats = run_fixture(FakeConnection([stream], peer_uid=0))
    assert stats["connections"] == 1
    assert stats["accepted"] == 1
    assert stats["handshakes"] == 1
    assert stats["frames"] == 2
    assert stats["records"] == 2
    assert stats["bytes_to_peer"] == 0
    assert stats["sentinel_written"] is False
    assert stats["errors"] == []
    assert stats["collector_id"] == COLLECTOR_ID
    assert stats["record_summary"]["payload_included"] is False


def test_wrong_peer_uid_is_refused() -> None:
    stream = build_handshake() + frame(build_record())
    stats = run_fixture(FakeConnection([stream], peer_uid=1000))
    assert stats["connections"] == 1
    assert stats["accepted"] == 0
    assert stats["peer_uid_rejections"] == 1
    assert stats["handshakes"] == 0
    assert stats["frames"] == 0
    assert stats["bytes_to_peer"] == 0


def test_unknown_handshake_version_fails_closed() -> None:
    stats = run_fixture(FakeConnection([build_handshake(version=2)], peer_uid=0))
    assert "handshake_version" in stats["errors"]
    assert stats["handshakes"] == 0


def test_oversized_frame_is_rejected() -> None:
    import struct

    stats = run_fixture(
        FakeConnection([build_handshake() + struct.pack(">I", 0xFFFFFFFF)], peer_uid=0)
    )
    assert "frame_length" in stats["errors"]
    assert stats["frames"] == 0


def test_truncated_frame_is_rejected() -> None:
    record = build_record()
    stats = run_fixture(
        FakeConnection([build_handshake() + frame(record)[:-1]], peer_uid=0)
    )
    assert "frame_truncated" in stats["errors"]


def test_sentinel_mode_writes_exactly_the_sentinel() -> None:
    sentinel = b"NOT-A-SERVICE-ANSWER"
    stream = build_handshake() + frame(build_record())
    stats = run_fixture(FakeConnection([stream], peer_uid=0), sentinel=sentinel)
    assert stats["sentinel_written"] is True
    assert stats["bytes_to_peer"] == len(sentinel)
    assert stats["errors"] == []


def test_normal_mode_never_writes_static_proof() -> None:
    source = Path(collector_fixture.__file__).read_text(encoding="utf-8")
    # Exactly one OS write primitive exists, inside the connection wrapper.
    assert source.count("sendall(") == 1
    writer = source.split("def write_bytes", 1)[1].split("def ", 1)[0]
    assert "sendall(" in writer
    # The sentinel path uses the wrapper; the normal path only calls it when a
    # sentinel is explicitly configured.
    sentinel = source.split("def _send_sentinel", 1)[1].split("def ", 1)[0]
    assert "write_bytes(" in sentinel
    handler = source.split("def _handle_connection", 1)[1].split("def ", 1)[0]
    assert handler.count("_send_sentinel(") == 1
    assert "if self._config.sentinel and not sent_sentinel:" in handler


def test_slow_mode_sleeps_before_reads() -> None:
    sleeps: list[float] = []
    clock = FakeClock()
    listener = FakeListener([FakeConnection([build_handshake() + frame(build_record())], peer_uid=0)],
                            clock=clock, accept_advance=0.1)
    fixture = collector_fixture.Fixture(
        config(read_delay_ms=50), listener=listener, clock=clock,
        sleep=lambda seconds: (sleeps.append(seconds), clock.advance(seconds)),
    )
    stats = fixture.run()
    assert stats["read_delay_ms"] == 50
    assert sleeps and sleeps[0] == 0.05
    assert stats["handshakes"] == 1


def test_no_read_mode_is_bounded_and_never_reads() -> None:
    clock = FakeClock()
    listener = FakeListener([FakeConnection([build_handshake()], peer_uid=0)], clock=clock,
                            accept_advance=0.1)
    fixture = collector_fixture.Fixture(
        config(no_read=True, max_seconds=0.5), listener=listener, clock=clock,
        sleep=lambda seconds: clock.advance(seconds),
    )
    stats = fixture.run()
    assert stats["bytes_read"] == 0
    assert stats["exit_reason"] in ("max_seconds", "stop")


def test_capture_refuses_payload_bytes() -> None:
    captured: list[bytes] = []

    def sink(data: bytes) -> str:
        captured.append(data)
        return "0" * 64

    payload = b"\x00SECRET"
    stream = build_handshake() + frame(
        build_record(flags=1, captured_len=len(payload), original_len=len(payload), payload=payload)
    )
    stats = run_fixture(
        FakeConnection([stream], peer_uid=0), capture_sink=sink
    )
    assert "payload_refused" in stats["errors"]
    assert captured == []


def test_metadata_only_capture_is_written() -> None:
    captured: list[bytes] = []

    def sink(data: bytes) -> str:
        captured.append(data)
        return "a" * 64

    stream = build_handshake() + frame(build_record())
    stats = run_fixture(FakeConnection([stream], peer_uid=0), capture_sink=sink)
    assert stats["errors"] == []
    assert captured and captured[0] == stream
    assert stats["capture_sha256"] == "a" * 64


def test_bounds_and_flag_validation() -> None:
    for bad in (
        dict(max_seconds=0),
        dict(max_connections=0),
        dict(max_records=0),
        dict(read_delay_ms=-1),
        dict(no_read=True, sentinel=b"x"),
        dict(socket_owner_uid=-1),
    ):
        try:
            collector_fixture.validate_config(config(**bad))
        except ValueError:
            pass
        else:
            raise AssertionError(f"accepted invalid config {bad!r}")
    collector_fixture.validate_config(config())


def test_socket_path_and_parent_mode_validation() -> None:
    for bad in (
        "",
        "relative.sock",
        "/root/../etc/c.sock",
        "/" + "a" * 100,
        "/root/bad\x00path",
    ):
        try:
            collector_fixture.validate_socket_path(bad)
        except ValueError:
            pass
        else:
            raise AssertionError(f"accepted unsafe socket path {bad!r}")
    assert collector_fixture.validate_parent_mode(0o700, 0) == "ok"
    assert collector_fixture.validate_parent_mode(0o755, 0) == "world_accessible"
    assert collector_fixture.validate_parent_mode(0o700, 1000) == "foreign_owner"


def test_stats_never_include_payload() -> None:
    payload = b"SECRET-PAYLOAD"
    stream = build_handshake() + frame(
        build_record(flags=1, captured_len=len(payload), original_len=len(payload), payload=payload)
    )
    stats = run_fixture(FakeConnection([stream], peer_uid=0))
    assert "SECRET-PAYLOAD" not in repr(stats)
    assert stats["record_summary"]["payload_included"] is True


def test_process_uid_is_reported_from_proc() -> None:
    import os
    uid = collector_fixture.current_process_uid()
    assert uid == os.getuid(), (uid, os.getuid())
    stream = build_handshake() + frame(build_record())
    stats = run_fixture(FakeConnection([stream], peer_uid=0))
    assert stats["process_uid"] == os.getuid()


def test_wrong_peer_uid_refusal_is_at_accept_not_before() -> None:
    # A wrong peer uid is refused after accept (the connection is counted), so
    # the model matches the product's post-connect authoritative check.
    stream = build_handshake() + frame(build_record())
    stats = run_fixture(FakeConnection([stream], peer_uid=1000))
    assert stats["connections"] == 1
    assert stats["peer_uid_rejections"] == 1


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
