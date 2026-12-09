#!/usr/bin/env python3
"""Tests for the M3 lab config writers (Guard TOML + Core service snapshot)."""

from __future__ import annotations

import json
import os
import sys
import tomllib
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import m3_config as config  # noqa: E402
import m3_contract as contract  # noqa: E402

TOKEN = "run-20261206"
OBJECT_SHA = "e0e1ccc390de58a8b8afa05aea804c07daa6bf14945e6a22d30b4434320f7e62"


def render(case="saturation-queue-full", *, collectors=("A",), workers=1):
    return config.render_guard_toml(
        case=case, token=TOKEN, lab_uid=0, object_sha=OBJECT_SHA,
        interface="lab0", address="192.0.2.10", port=21090,
        service_id="guard-udp", transport="udp",
        queue=dict(contract.TINY_QUEUE), workers=workers,
        spool_quota_bytes=contract.SPOOL_QUOTA_MIN_BYTES,
        collectors=list(collectors),
    )


class GuardToml(unittest.TestCase):
    def test_the_rendered_config_parses_and_carries_the_tiny_queue(self):
        text = render()
        parsed = tomllib.loads(text)
        self.assertEqual(parsed["mirror"]["workers"], 1)
        self.assertTrue(parsed["mirror"]["enabled"])
        self.assertEqual(parsed["capture"]["spool_quota_bytes"],
                         contract.SPOOL_QUOTA_MIN_BYTES)
        self.assertEqual(parsed["socket_mode"], 0o600)
        self.assertEqual(parsed["allowed_core_uid"], 0)

    def test_the_guard_trust_contains_only_the_approved_collectors(self):
        parsed = tomllib.loads(render(collectors=["A"]))
        collectors = parsed["mirror_trust"]["collectors"]
        self.assertEqual([item["collector_id"] for item in collectors], ["A"])
        self.assertEqual(collectors[0]["endpoint"]["kind"], "unix")
        self.assertEqual(collectors[0]["auth"]["kind"], "unix_local_socket")
        self.assertEqual(collectors[0]["auth"]["expected_uid"], 0)

    def test_a_second_collector_can_be_rendered_for_the_asymmetry_case(self):
        parsed = tomllib.loads(render(collectors=["A", "B"]))
        ids = [item["collector_id"]
               for item in parsed["mirror_trust"]["collectors"]]
        self.assertEqual(ids, ["A", "B"])

    def test_an_unknown_collector_label_is_refused(self):
        with self.assertRaises(ValueError):
            render(collectors=["C"])

    def test_a_non_allowlisted_service_is_refused(self):
        with self.assertRaises(ValueError):
            config.render_guard_toml(
                case="saturation-baseline", token=TOKEN, lab_uid=0,
                object_sha=OBJECT_SHA, interface="lab0", address="192.0.2.10",
                port=2222, service_id="guard-udp", transport="udp",
                queue=dict(contract.TINY_QUEUE), workers=1,
                spool_quota_bytes=contract.SPOOL_QUOTA_MIN_BYTES,
                collectors=["A"],
            )

    def test_the_workers_bound_is_enforced(self):
        with self.assertRaises(ValueError):
            render(workers=2)


class CoreSnapshot(unittest.TestCase):
    def test_the_snapshot_is_one_observe_guard_service(self):
        snapshot = json.loads(config.render_core_snapshot(
            token=TOKEN, interface="lab0", address="192.0.2.10", port=21090,
            service_id="guard-udp", transport="udp",
        ))
        self.assertEqual(snapshot["revision"], 1)
        self.assertEqual(len(snapshot["services"]), 1)
        service = snapshot["services"][0]
        self.assertEqual(service["id"], "guard-udp")
        self.assertEqual(service["transport"], "udp")
        backend = service["backend"]
        self.assertEqual(backend["kind"], "guard")
        self.assertEqual(backend["interfaces"], ["lab0"])
        self.assertEqual(backend["local_addresses"], ["192.0.2.10"])
        self.assertEqual(backend["service_ports"], [21090])
        self.assertEqual(backend["inspection_mode"], "observe")


class DestinationBody(unittest.TestCase):
    def test_the_approved_collector_destination_body_matches_the_dto(self):
        body = config.collector_destination_body("A")
        self.assertEqual(body, {
            "name": "collector-A",
            "kind": {"kind": "approved_collector", "collector_id": "A"},
            "enabled": True,
        })
        with self.assertRaises(ValueError):
            config.collector_destination_body("C")


if __name__ == "__main__":
    unittest.main(verbosity=2)
