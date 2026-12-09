#!/usr/bin/env python3
"""Pure contract tests: exact paths, bounds, cases and the approved probe CLI."""

from __future__ import annotations

import os
import stat
import sys
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import m3_contract as contract  # noqa: E402


class TokenAndPathShape(unittest.TestCase):
    def test_the_two_roots_are_strict_siblings_of_the_same_token(self):
        self.assertEqual(contract.lab_root("lab-1"),
                         "/root/hydra-mirror-saturation-lab-1")
        self.assertEqual(contract.evidence_root("lab-1"),
                         "/root/hydra-mirror-saturation-evidence-lab-1")
        self.assertEqual(contract.socket_path("lab-1"),
                         "/root/hydra-mirror-saturation-lab-1/run/guard.sock")
        self.assertEqual(
            contract.output_path("lab-1", 7),
            "/root/hydra-mirror-saturation-evidence-lab-1/artifacts/"
            "mirror-status/sample-7.json",
        )

    def test_a_token_cannot_escape_or_be_a_dot_entry(self):
        for bad in ("", ".", "..", "a/b", "a b", "a\nb", "x" * 65):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    contract.validate_token(bad)

    def test_sequence_is_bounded_and_integer_only(self):
        for bad in (-1, 1000, True, "3"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    contract.output_path("lab-1", bad)

    def test_the_cli_is_the_approved_read_only_cli(self):
        argv = contract.probe_argv(
            "lab-1", 0, expect_instance="guard-1",
            expect_applied_revision=9, expect_policy_ids=("p1", "p2"),
        )
        self.assertEqual(argv[0], "guard-mirror-status-probe")
        self.assertEqual(argv[1:3], ["--socket",
                         "/root/hydra-mirror-saturation-lab-1/run/guard.sock"])
        self.assertEqual(argv[3:5], ["--output",
                         "/root/hydra-mirror-saturation-evidence-lab-1/"
                         "artifacts/mirror-status/sample-0.json"])
        self.assertEqual(argv[5:7], ["--sequence", "0"])
        self.assertEqual(argv[7:9], ["--timeout-ms", "1000"])
        self.assertIn("--expect-applied-revision", argv)
        self.assertEqual(argv.count("--expect-policy-id"), 2)
        for forbidden in ("--allow-strict", "--allow-mode", "--root",
                          "--apply", "--ack", "--stream", "--url", "--endpoint"):
            self.assertNotIn(forbidden, argv)

    def test_the_cli_refuses_an_out_of_range_deadline_and_too_many_pins(self):
        with self.assertRaises(ValueError):
            contract.probe_argv("lab-1", 0, timeout_ms=99)
        with self.assertRaises(ValueError):
            contract.probe_argv("lab-1", 0, timeout_ms=2001)
        with self.assertRaises(ValueError):
            contract.probe_argv("lab-1", 0,
                                expect_policy_ids=("a", "b", "c", "d", "e"))


class ApprovedProbeIdentity(unittest.TestCase):
    def test_the_approved_hash_is_exactly_the_review_hash(self):
        self.assertEqual(
            contract.PROBE_SHA256,
            "639a1c1c4b8c1bed34865d2a8dcc65f3d64f686e84f171ad328b609a24c5cdd5",
        )
        self.assertEqual(contract.PROBE_SIZE_BYTES, 1_846_464)
        self.assertEqual(contract.PROBE_MODE, 0o755)
        self.assertEqual(contract.PROBE_GLIBC_MAX, "GLIBC_2.34")
        self.assertIn("APPROVE_PROBE_FOR_BOUNDED_MIRROR_STATUS_TEST",
                      contract.PROBE_APPROVAL_REFERENCE)
        self.assertIn("NOT a counter", contract.PROBE_APPROVAL_REFERENCE)

    def test_the_delivered_binary_matches_the_pinned_identity_when_present(self):
        path = Path(contract.PROBE_SOURCE_PATH)
        self.assertTrue(path.exists(),
                        "the approved probe delivery must be present")
        self.assertFalse(path.is_symlink())
        info = path.stat()
        self.assertEqual(stat.S_IMODE(info.st_mode), contract.PROBE_MODE)
        self.assertEqual(info.st_size, contract.PROBE_SIZE_BYTES)
        import hashlib
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        self.assertEqual(digest, contract.PROBE_SHA256)


class CasesAndBounds(unittest.TestCase):
    def test_exactly_four_cases_with_the_required_purposes(self):
        self.assertEqual(len(contract.CASES), 4)
        self.assertEqual(set(contract.CASE_CONTRACT), set(contract.CASES))
        self.assertFalse(contract.CASE_CONTRACT["saturation-baseline"]
                         ["requires_core_stop"])
        self.assertTrue(contract.CASE_CONTRACT["saturation-queue-full"]
                        ["requires_core_stop"])
        self.assertTrue(contract.CASE_CONTRACT
                        ["saturation-limits-and-rejection"]
                        ["requires_allowlist_asymmetry"])
        for case in contract.CASES:
            with self.subTest(case=case):
                self.assertEqual(contract.validate_case(case)["service_transport"],
                                 "udp")
                self.assertIn("host_attested_after_cleanup",
                              contract.CASE_GATE_NAMES[case])
        with self.assertRaises(ValueError):
            contract.validate_case("saturation-tcp")

    def test_every_case_uses_only_the_owned_service_allowlist(self):
        self.assertEqual(contract.LAB_SERVICE_ALLOWLIST["interface"], "lab0")
        self.assertEqual(contract.LAB_SERVICE_ALLOWLIST["local_address"],
                         "192.0.2.10")
        for case in contract.CASES:
            spec = contract.validate_case(case)
            service = contract.allowlisted_service(spec["service_transport"])
            self.assertEqual(spec["service_port"], service["port"])
            self.assertEqual(spec["service_id"], service["service_id"])
        with self.assertRaises(ValueError):
            contract.allowlisted_service("sctp")

    def test_the_burst_plan_is_fixed_before_the_test_and_cannot_be_raised(self):
        plan = contract.plan_burst(payload_bytes=200, requests=100)
        self.assertEqual(plan["messages"], 200)
        self.assertEqual(plan["application_bytes"], 40_000)
        self.assertTrue(plan["planned_before_test"])
        self.assertFalse(plan["may_be_raised_after_failure"])
        # 4501 requests -> 9002 messages, above the fixed 9000-message cap.
        with self.assertRaises(ValueError):
            contract.plan_burst(payload_bytes=200, requests=4501)
        # 100 * 65507 * 2 bytes is above the fixed 12 MiB cap.
        with self.assertRaises(ValueError):
            contract.plan_burst(payload_bytes=65507, requests=100)

    def test_the_hard_caps_are_the_assigned_caps(self):
        self.assertEqual(contract.BURST_MAX_BYTES, 12 * 1024 * 1024)
        self.assertEqual(contract.BURST_MAX_MESSAGES, 9000)
        self.assertEqual(contract.BURST_MAX_SECONDS, 25.0)
        self.assertEqual(contract.RECOVERY_MAX_SECONDS, 45.0)
        self.assertEqual(contract.SAMPLE_INTERVAL_MIN, 0.1)
        self.assertEqual(contract.SAMPLE_INTERVAL_MAX, 0.25)
        self.assertEqual(contract.SPOOL_QUOTA_MIN_BYTES, 64 * 1024 * 1024)

    def test_the_sampling_plan_is_bounded_and_never_loops_until_pass(self):
        plan = contract.sampling_plan(interval=0.2, max_samples=20)
        self.assertTrue(plan["bounded"])
        self.assertFalse(plan["loop_until_pass"])
        for interval in (0.05, 0.3):
            with self.assertRaises(ValueError):
                contract.sampling_plan(interval=interval, max_samples=5)
        with self.assertRaises(ValueError):
            contract.sampling_plan(interval=0.2,
                                   max_samples=contract.MAX_SAMPLES_PER_CASE + 1)

    def test_tiny_queue_is_the_product_minimum_and_the_record_cap_binds_first(self):
        self.assertEqual(contract.TINY_QUEUE,
                         {"queue_bytes": 65536, "queue_records": 16})
        self.assertEqual(contract.OVERFLOW_QUEUE_RECORD_BOUND, 16)
        self.assertLess(
            contract.MIN_QUEUE_RECORDS
            * (contract.RECORD_RETAINED_OVERHEAD + 128),
            contract.MIN_QUEUE_BYTES,
            "at the minimum profile the record cap must bind before the byte cap",
        )

    def test_counter_units_never_equate_queue_bytes_with_wire_bytes(self):
        self.assertEqual(
            contract.COUNTER_UNITS["queue_bytes"],
            "retained_queue_bytes_encoded_wire_plus_512_per_record",
        )
        self.assertEqual(contract.COUNTER_UNITS["emitted_bytes"], "wire_bytes")
        self.assertNotEqual(contract.COUNTER_UNITS["queue_bytes"],
                            contract.COUNTER_UNITS["emitted_bytes"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
