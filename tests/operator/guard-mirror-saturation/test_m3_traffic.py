#!/usr/bin/env python3
"""Tests for the bounded UDP echo fixture. No socket is opened."""

from __future__ import annotations

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import m3_contract as contract  # noqa: E402
import m3_traffic as traffic  # noqa: E402


class FakeExchange:
    def __init__(self, *, fail_at=None, clock=None):
        self.calls = []
        self.fail_at = fail_at
        self.clock = clock

    def __call__(self, payload):
        self.calls.append(payload)
        if self.fail_at is not None and len(self.calls) >= self.fail_at:
            raise OSError("connection refused")
        return payload


class BoundedEcho(unittest.TestCase):
    def test_a_small_plan_is_byte_exact(self):
        exchange = FakeExchange()
        fixture = traffic.UdpEchoFixture(exchange=exchange)
        plan = contract.plan_burst(payload_bytes=200, requests=10)
        result = fixture.run(plan, payload=b"a" * 200)
        self.assertTrue(result["service_bytes_identical"])
        self.assertEqual(result["messages"], 20)
        self.assertEqual(result["application_bytes"], 4000)
        self.assertFalse(result["raised_after_failure"])
        self.assertEqual(len(exchange.calls), 10)

    def test_a_short_echo_breaks_byte_equality(self):
        fixture = traffic.UdpEchoFixture(exchange=lambda payload: payload[:-1])
        plan = contract.plan_burst(payload_bytes=200, requests=2)
        result = fixture.run(plan, payload=b"a" * 200)
        self.assertFalse(result["service_bytes_identical"])
        self.assertTrue(result["raised_after_failure"] is False)

    def test_a_transport_error_stops_at_the_first_failure(self):
        exchange = FakeExchange(fail_at=3)
        fixture = traffic.UdpEchoFixture(exchange=exchange)
        plan = contract.plan_burst(payload_bytes=200, requests=10)
        result = fixture.run(plan, payload=b"a" * 200)
        self.assertEqual(result["requests_sent"], 2)
        self.assertFalse(result["service_bytes_identical"])
        self.assertEqual(result["error"], "OSError")

    def test_the_plan_is_never_exceeded(self):
        clock = [0.0]

        def now():
            return clock[0]

        def exchange(payload):
            clock[0] += 1.0
            return payload

        fixture = traffic.UdpEchoFixture(exchange=exchange, clock=now)
        plan = contract.plan_burst(payload_bytes=10, requests=100)
        result = fixture.run(plan, payload=b"a" * 10)
        self.assertLessEqual(result["seconds"], contract.BURST_MAX_SECONDS)
        self.assertLessEqual(result["messages"], plan["messages"])

    def test_a_payload_longer_than_the_plan_is_refused(self):
        fixture = traffic.UdpEchoFixture(exchange=FakeExchange())
        plan = contract.plan_burst(payload_bytes=10, requests=1)
        with self.assertRaises(ValueError):
            fixture.run(plan, payload=b"a" * 11)


class AllowlistedAddress(unittest.TestCase):
    def test_only_the_owned_address_is_accepted(self):
        self.assertEqual(
            traffic.validate_address("192.0.2.10", 21090),
            ("192.0.2.10", 21090),
        )
        for host, port in (("10.0.0.1", 21090), ("192.0.2.10", 2222),
                           ("127.0.0.1", 21090)):
            with self.subTest(host=host, port=port):
                with self.assertRaises(ValueError):
                    traffic.validate_address(host, port)

    def test_the_server_argv_is_exact_and_bounded(self):
        argv = traffic.server_argv(
            bind="192.0.2.10", port=21090, max_seconds=30,
            max_messages=9000, python=sys.executable,
        )
        self.assertEqual(argv[0], sys.executable)
        self.assertIn("--bind", argv)
        self.assertIn("192.0.2.10:21090", argv)
        self.assertIn("--max-seconds", argv)
        self.assertNotIn("--unbounded", argv)


if __name__ == "__main__":
    unittest.main()
