#!/usr/bin/env python3
"""Pure no-read collector tests with fake connections; no socket is created."""

from __future__ import annotations

import json
import os
import socket
import struct
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import m3_collector as collector  # noqa: E402

TOKEN = "run-20261206"
BASE = f"/root/hydra-mirror-saturation-{TOKEN}/collector"


def handshake(collector_id: bytes = b"lab") -> bytes:
    return (b"HYMCOL1\0" + struct.pack(">H", 1)
            + struct.pack(">H", 0) + struct.pack(">H", len(collector_id))
            + collector_id)


def config(**overrides) -> collector.CollectorConfig:
    values = dict(
        socket_path=f"{BASE}/collector.sock",
        stats_path=f"{BASE}/stats.json",
        release_path=f"{BASE}/release",
        expected_peer_uid=0,
        rcvbuf_bytes=4096,
        max_seconds=60.0,
    )
    values.update(overrides)
    return collector.CollectorConfig(**values)


class FakeConn:
    def __init__(self, data: bytes, *, peer_uid: int = 0):
        self._data = bytearray(data)
        self._peer_uid = peer_uid
        self.recv_calls = 0
        self.closed = False
        self.sockopts = []
        self.sent = bytearray()

    def recv(self, size: int) -> bytes:
        self.recv_calls += 1
        chunk = bytes(self._data[:size])
        del self._data[:size]
        return chunk

    def send(self, data: bytes) -> int:
        self.sent.extend(data)
        return len(data)

    def settimeout(self, seconds: float) -> None:
        pass

    def setsockopt(self, level, option, value) -> None:
        self.sockopts.append((level, option, value))

    def peer_uid(self) -> int:
        return self._peer_uid

    def close(self) -> None:
        self.closed = True


class ConfigProfile(unittest.TestCase):
    def test_the_paths_must_be_the_owned_lab_paths(self):
        config().validate()
        for bad in (
            "/tmp/collector.sock",
            "/root/hydra-mirror-saturation-run/collector/collector.sock",
            f"/root/hydra-mirror-saturation-{TOKEN}/../collector/collector.sock",
            f"/root/other-{TOKEN}/collector/collector.sock",
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(collector.CollectorConfigError):
                    config(socket_path=bad).validate()

    def test_the_three_paths_must_share_one_token(self):
        with self.assertRaises(collector.CollectorConfigError):
            config(stats_path=(
                "/root/hydra-mirror-saturation-other/collector/stats.json"
            )).validate()

    def test_the_profile_is_bounded_and_metadata_only(self):
        with self.assertRaises(collector.CollectorConfigError):
            config(rcvbuf_bytes=512).validate()
        with self.assertRaises(collector.CollectorConfigError):
            config(max_seconds=0.5).validate()
        with self.assertRaises(collector.CollectorConfigError):
            config(metadata_only=False).validate()
        config(no_read=False).validate()  # case 1 metadata handshake profile


class NoReadBehaviour(unittest.TestCase):
    def test_a_wrong_peer_uid_is_closed_without_a_handshake(self):
        written = []
        fixture = collector.NoReadCollector(
            config(), write_text=lambda path, text: written.append((path, text))
        )
        conn = FakeConn(handshake(), peer_uid=1000)
        result = fixture.accept(conn)
        self.assertFalse(result["accepted"])
        self.assertEqual(result["reason"], "peer_uid_mismatch")
        self.assertTrue(conn.closed)
        self.assertEqual(fixture.state.handshakes, 0)

    def test_the_handshake_is_read_once_and_no_frame_is_ever_read(self):
        written = []
        fixture = collector.NoReadCollector(
            config(), write_text=lambda path, text: written.append((path, text))
        )
        payload = handshake() + b"\x00\x00\x00\x10" + b"x" * 16
        conn = FakeConn(payload)
        self.assertTrue(fixture.accept(conn)["accepted"])
        result = fixture.read_handshake()
        self.assertTrue(result["ok"])
        self.assertTrue(result["no_read"])
        self.assertEqual(fixture.state.handshakes, 1)
        self.assertEqual(fixture.state.records_seen, 0)
        self.assertEqual(conn.sent, b"")
        # Exactly the handshake bytes were consumed; the frame was never read.
        self.assertEqual(fixture.state.bytes_read, len(handshake()))
        self.assertGreater(len(conn._data), 0)
        self.assertEqual(conn.sockopts,
                         [(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)])

    def test_an_invalid_handshake_is_recorded_and_not_forwarded(self):
        fixture = collector.NoReadCollector(config())
        conn = FakeConn(b"NOTMAGIC" + b"\x00" * 6)
        fixture.accept(conn)
        result = fixture.read_handshake()
        self.assertFalse(result["ok"])
        self.assertEqual(result["reason"], "handshake_magic")
        self.assertIn("handshake:handshake_magic", fixture.state.errors)
        self.assertEqual(fixture.state.sent_bytes, 0)

    def test_only_one_connection_is_accepted(self):
        fixture = collector.NoReadCollector(config())
        first = FakeConn(handshake())
        second = FakeConn(handshake())
        self.assertTrue(fixture.accept(first)["accepted"])
        result = fixture.accept(second)
        self.assertFalse(result["accepted"])
        self.assertEqual(result["reason"], "single_connection_bound")
        self.assertTrue(second.closed)

    def test_the_stats_payload_is_metadata_only(self):
        written = []
        fixture = collector.NoReadCollector(
            config(), write_text=lambda path, text: written.append((path, text))
        )
        conn = FakeConn(handshake(b"lab-collector"))
        fixture.accept(conn)
        fixture.read_handshake()
        payload = json.loads(written[-1][1])
        self.assertEqual(payload["schema"], collector.STATS_SCHEMA)
        self.assertTrue(payload["no_read"])
        self.assertFalse(payload["payload_exported"])
        self.assertFalse(payload["product_responses_sent"])
        self.assertEqual(payload["sent_bytes"], 0)
        self.assertEqual(payload["handshake"]["collector_id"], "lab-collector")
        self.assertNotIn("payload", payload)
        self.assertIsNone(payload["frames"])  # no frame was read in no-read mode
        self.assertGreater(payload["stats_snapshot_generation"], 0)
        self.assertGreater(payload["stats_observed_ns"], 0)

    def test_release_is_through_the_owned_control_only(self):
        fixture = collector.NoReadCollector(config())
        conn = FakeConn(handshake())
        fixture.accept(conn)
        fixture.read_handshake()
        self.assertTrue(fixture.tick()["running"])
        fixture._release_present = lambda path: True
        tick = fixture.tick()
        self.assertFalse(tick["running"])
        self.assertEqual(tick["reason"], "released_by_owned_control")
        self.assertTrue(conn.closed)
        self.assertTrue(fixture.state.released)

    def test_the_release_poll_is_bounded_by_45_seconds(self):
        clock = [0]

        def now_ns():
            return clock[0]

        fixture = collector.NoReadCollector(config(), clock_ns=now_ns)
        summary = fixture.run(accept=lambda timeout: None,
                              sleep=lambda seconds: clock.__setitem__(
                                  0, clock[0] + int(0.5e9)))
        self.assertFalse(summary["released"] and summary["stop_reason"] == "running")
        self.assertEqual(summary["stop_reason"], "release_poll_deadline")
        self.assertLessEqual(collector.RELEASE_POLL_MAX_SECONDS, 45.0)

    def test_the_run_never_sends_and_stops_on_operator_request(self):
        calls = []

        def accept(timeout):
            calls.append(timeout)
            return None

        fixture = collector.NoReadCollector(config())
        summary = fixture.run(
            accept=accept,
            stop_requested=lambda: len(calls) >= 2,
            sleep=lambda seconds: None,
        )
        self.assertEqual(summary["stop_reason"], "operator_stop_requested")
        self.assertEqual(summary["sent_bytes"], 0)
        self.assertFalse(summary["product_responses_sent"])
        self.assertTrue(summary["metadata_only"])


class HandshakeTimeoutIsNotFatal(unittest.TestCase):
    """DECISIONS 053: a fast accept must never crash the collector.

    Run 7's collector accepted the Guard connection and then died in
    ``read_handshake`` because the accepted socket carries the loop's short
    poll timeout (50 ms) while the Guard's handshake write can land later. The
    exited collector became a zombie and every mirror record dropped.
    """

    def test_a_nonblocking_empty_read_does_not_crash_the_pump(self):
        class NonBlockingConn(FakeConn):
            def recv(self, size):
                if self._data:
                    return super().recv(size)
                raise BlockingIOError(11, "Resource temporarily unavailable")

        fixture = collector.NoReadCollector(config(no_read=False))
        payload = handshake()
        self.assertTrue(fixture.accept(
            NonBlockingConn(payload)
        )["accepted"])
        result = fixture.read_handshake()
        self.assertTrue(result["ok"], result)
        self.assertFalse(result["no_read"])
        self.assertEqual(fixture.state.handshakes, 1)
        self.assertEqual(fixture.state.errors, [])

    def test_a_timed_out_read_is_retried_until_the_handshake_arrives(self):
        class SlowConn(FakeConn):
            def __init__(self, data, *, timeouts):
                super().__init__(data)
                self._timeouts = timeouts

            def recv(self, size):
                if self._timeouts:
                    self._timeouts -= 1
                    raise socket.timeout("no bytes yet")
                return super().recv(size)

        written = []
        fixture = collector.NoReadCollector(
            config(), write_text=lambda path, text: written.append((path, text))
        )
        conn = SlowConn(handshake(), timeouts=3)
        self.assertTrue(fixture.accept(conn)["accepted"])
        result = fixture.read_handshake()
        self.assertTrue(result["ok"], result)
        self.assertEqual(fixture.state.handshakes, 1)
        self.assertEqual(fixture.state.bytes_read, len(handshake()))

    def test_a_silent_connection_gives_up_at_the_bounded_deadline(self):
        class MuteConn(FakeConn):
            def recv(self, size):
                raise socket.timeout("no bytes yet")

        clock = [1000.0]
        fixture = collector.NoReadCollector(
            config(max_seconds=1.0),
            clock_ns=lambda: int(clock[0] * 1e9),
        )
        self.assertTrue(fixture.accept(MuteConn(b""))["accepted"])
        clock[0] += 2.0  # past the bounded deadline
        result = fixture.read_handshake()
        self.assertFalse(result["ok"])
        self.assertEqual(result["reason"], "handshake_deadline")

    def test_release_stops_the_handshake_wait(self):
        class MuteConn(FakeConn):
            def recv(self, size):
                raise socket.timeout("no bytes yet")

        fixture = collector.NoReadCollector(config())
        self.assertTrue(fixture.accept(MuteConn(b""))["accepted"])
        fixture.release(reason="sigterm")
        result = fixture.read_handshake()
        self.assertFalse(result["ok"])
        # release() closes the connection; either bound is honest and neither
        # crashes the collector.
        self.assertIn(result["reason"], ("handshake_deadline",
                                         "no_connection"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
