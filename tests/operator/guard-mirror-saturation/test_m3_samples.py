#!/usr/bin/env python3
"""Pure sample/gate tests over the approved probe's own JSON contract.

Every fixture is named synthetic. No socket, process or counter measurement is
created; these are shape and gate-logic tests only.
"""

from __future__ import annotations

import copy
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import m3_contract as contract  # noqa: E402
import m3_frozen  # noqa: E402
import m3_samples as samples  # noqa: E402

EXAMPLE_DIR = (m3_frozen.repo_root() / "tests" / "operator" /
               "guard-mirror-status-probe" / "examples")


def load_example(name: str) -> dict:
    return json.loads((EXAMPLE_DIR / name).read_text(encoding="utf-8"))


def as_measured_baseline() -> dict:
    """A production-shaped synthetic sample bound to the approved tool hash."""
    sample = copy.deepcopy(load_example("synthetic-active.json"))
    sample["provenance"]["probe_binary_sha256"] = contract.PROBE_SHA256
    for policy in sample["mirror"]["policies"]:
        policy["last_error_present"] = False
        policy["last_error_class"] = "none"
        policy["last_error_sha256"] = None
        policy["last_error_len"] = 0
    return sample


def window(*, queue_records=16, drops=(1, 2, 3), emitted=(100, 100, 100),
           last_error=False, revisions=(9, 9, 9), sequences=(0, 1, 2)) -> list[dict]:
    out = []
    for index in range(len(drops)):
        sample = as_measured_baseline()
        sample["sequence"] = sequences[index]
        sample["mirror"]["applied_revision"] = revisions[index]
        sample["mirror"]["queue_records"] = queue_records
        sample["mirror"]["dropped_records"] = drops[index]
        sample["mirror"]["last_error_present"] = last_error
        sample["mirror"]["last_error_class"] = (
            "collector_unavailable" if last_error else "none"
        )
        sample["mirror"]["policies"][0]["emitted_records"] = emitted[index]
        out.append(sample)
    return out


class ShapeContract(unittest.TestCase):
    def test_the_actual_synthetic_examples_pass_the_shape(self):
        for name in ("synthetic-active.json", "synthetic-empty.json",
                     "synthetic-degraded.json"):
            with self.subTest(name=name):
                samples.validate_sample_shape(load_example(name))
        samples.validate_error_shape(load_example("synthetic-error.json"))

    def test_an_invented_top_level_key_is_refused(self):
        sample = load_example("synthetic-active.json")
        sample["reason_counts"] = {"queue_full": 3}
        with self.assertRaises(samples.SampleError):
            samples.validate_sample_shape(sample)

    def test_an_invented_nested_key_is_refused(self):
        sample = load_example("synthetic-active.json")
        sample["mirror"]["destinations"] = [{"id": "x", "state": "healthy"}]
        with self.assertRaises(samples.SampleError):
            samples.validate_sample_shape(sample)
        sample = load_example("synthetic-active.json")
        sample["mirror"]["policies"][0]["reason_counts"] = {}
        with self.assertRaises(samples.SampleError):
            samples.validate_sample_shape(sample)

    def test_the_worker_liveness_field_does_not_exist_on_the_wire(self):
        sample = load_example("synthetic-active.json")
        sample["mirror"]["workers_running"] = 1
        with self.assertRaises(samples.SampleError):
            samples.validate_sample_shape(sample)

    def test_an_unknown_loss_reason_without_a_digest_is_refused(self):
        sample = load_example("synthetic-degraded.json")
        entry = sample["bracket"]["before"]["capture"]["loss"][0]
        entry["recognized"] = False
        entry["code"] = None
        entry["code_sha256"] = "0" * 64
        samples.validate_sample_shape(sample)  # a digest-only entry is valid
        entry["code_sha256"] = None
        with self.assertRaises(samples.SampleError):
            samples.validate_sample_shape(sample)

    def test_every_unit_constant_is_checked(self):
        sample = load_example("synthetic-active.json")
        sample["units"]["mirror"]["applied_revision"] = "revision"
        with self.assertRaises(samples.SampleError):
            samples.validate_sample_shape(sample)
        sample = load_example("synthetic-active.json")
        sample["units"]["capture"]["spool_bytes"] = "records"
        with self.assertRaises(samples.SampleError):
            samples.validate_sample_shape(sample)

    def test_capture_health_loss_entries_is_capped(self):
        sample = load_example("synthetic-active.json")
        sample["capture_health"]["loss_entries"] = 65
        with self.assertRaises(samples.SampleError):
            samples.validate_sample_shape(sample)

    def test_a_second_extra_error_key_is_refused(self):
        payload = load_example("synthetic-error.json")
        payload["error"]["message"] = "server text"
        with self.assertRaises(samples.SampleError):
            samples.validate_error_shape(payload)

    def test_parse_binds_sequence_and_token_and_hashes_exact_bytes(self):
        sample = as_measured_baseline()
        raw = json.dumps(sample).encode()
        parsed, digest = samples.parse_sample(
            raw, expected_token="run-20261205", expected_sequence=3
        )
        self.assertEqual(parsed["sequence"], 3)
        self.assertEqual(len(digest), 64)
        with self.assertRaises(samples.SampleError):
            samples.parse_sample(raw, expected_token="other-token",
                                 expected_sequence=3)
        with self.assertRaises(samples.SampleError):
            samples.parse_sample(raw, expected_token="run-20261205",
                                 expected_sequence=4)


class BaselineEligibility(unittest.TestCase):
    def test_probe_success_is_not_a_health_verdict(self):
        sample = as_measured_baseline()
        self.assertTrue(sample["success"])
        self.assertTrue(samples.baseline_eligibility(sample)["eligible"])
        unbound = load_example("synthetic-active.json")
        verdict = samples.baseline_eligibility(unbound)
        self.assertFalse(verdict["eligible"])
        self.assertIn("probe_binary_not_the_approved_hash", verdict["reasons"])
        self.assertTrue(verdict["not_run"])

    def test_no_engine_is_ineligible_even_when_m3_gate_says_capture_healthy(self):
        sample = load_example("synthetic-empty.json")
        sample["provenance"]["probe_binary_sha256"] = contract.PROBE_SHA256
        self.assertTrue(sample["m3_gate"]["eligible_for_baseline"])
        verdict = samples.baseline_eligibility(sample)
        self.assertFalse(verdict["eligible"])
        self.assertIn("mirror_engine_absent", verdict["reasons"])

    def test_a_degraded_capture_is_ineligible_not_a_probe_failure(self):
        sample = load_example("synthetic-degraded.json")
        sample["provenance"]["probe_binary_sha256"] = contract.PROBE_SHA256
        verdict = samples.baseline_eligibility(sample)
        self.assertFalse(verdict["eligible"])
        self.assertIn("capture_not_healthy", verdict["reasons"])
        self.assertTrue(verdict["inconclusive"])

    def test_truncated_or_unknown_loss_is_not_run(self):
        sample = as_measured_baseline()
        capture = sample["bracket"]["before"]["capture"]
        capture["loss_truncated"] = True
        capture["loss_omitted_count"] = 1
        capture["completeness"] = "partial"
        sample["capture_health"]["loss_truncated"] = True
        sample["capture_health"]["completeness"] = "partial"
        sample["capture_health"]["healthy"] = False
        sample["capture_health"]["health"] = "incomplete"
        sample["capture_health"]["reasons"] = ["loss_map_truncated"]
        sample["m3_gate"]["eligible_for_baseline"] = False
        sample["m3_gate"]["reasons"] = ["loss_map_truncated"]
        samples.validate_sample_shape(sample)
        verdict = samples.baseline_eligibility(sample)
        self.assertFalse(verdict["eligible"])
        for reason in ("capture_not_healthy", "capture_incomplete",
                       "capture_loss_truncated", "m3_gate_not_eligible"):
            self.assertIn(reason, verdict["reasons"])

    def test_an_ack_ahead_of_durable_blocks_baseline_eligibility(self):
        sample = as_measured_baseline()
        sample["bracket"]["before"]["capture"]["acked_floor"] = 100
        sample["bracket"]["before"]["capture"]["ack_within_durable"] = False
        sample["capture_health"]["ack_within_durable_before"] = False
        samples.validate_sample_shape(sample)
        verdict = samples.baseline_eligibility(sample)
        self.assertFalse(verdict["eligible"])
        self.assertIn("acked_floor_ahead_of_durable", verdict["reasons"])
        self.assertIn("bracket.before.capture.ack_ahead_of_durable",
                      verdict["reasons"])

    def test_the_policy_and_revision_pins_are_required(self):
        sample = as_measured_baseline()
        self.assertTrue(samples.baseline_eligibility(
            sample, expect_instance="guard-mirror-example",
            expect_applied_revision=9,
            expect_policy_ids=("pol-a", "pol-b"),
        )["eligible"])
        verdict = samples.baseline_eligibility(
            sample, expect_instance="another-guard",
            expect_applied_revision=10, expect_policy_ids=("pol-a",),
        )
        self.assertFalse(verdict["eligible"])
        self.assertIn("instance pin mismatch", verdict["reasons"])
        self.assertIn("applied revision pin mismatch", verdict["reasons"])
        self.assertIn("policy id pin mismatch", verdict["reasons"])

    def test_dropped_events_is_never_a_derived_loss_sum(self):
        sample = load_example("synthetic-degraded.json")
        record = samples.dropped_events_is_not_loss_sum(sample)
        self.assertIsNone(record["derived_total"])
        self.assertEqual(record["aggregation"],
                         "dropped_events_is_not_sum_of_loss_map")


class OverflowConjunction(unittest.TestCase):
    def test_all_four_parts_prove_the_record_bound_overflow(self):
        proof = samples.overflow_proof(window(), policy_id="pol-a")
        self.assertTrue(proof["proven"])
        self.assertFalse(proof["inconclusive"])
        self.assertEqual(proof["evidence"]["record_bound"], 16)
        self.assertEqual(proof["evidence"]["reason_counts"],
                         "not_exposed_by_mirror_status")

    def test_a_nonzero_queue_below_the_record_bound_is_inconclusive(self):
        proof = samples.overflow_proof(
            window(queue_records=15), policy_id="pol-a"
        )
        self.assertFalse(proof["proven"])
        self.assertTrue(proof["inconclusive"])
        self.assertIn("queue_records_never_at_the_record_bound",
                      proof["reasons"])

    def test_a_sink_error_is_not_an_admission_pressure_proof(self):
        proof = samples.overflow_proof(
            window(last_error=True), policy_id="pol-a"
        )
        self.assertFalse(proof["proven"])
        self.assertIn("last_error_present_so_not_admission_pressure",
                      proof["reasons"])

    def test_emitted_progress_breaks_the_flat_window(self):
        proof = samples.overflow_proof(
            window(emitted=(100, 101, 102)), policy_id="pol-a"
        )
        self.assertFalse(proof["proven"])
        self.assertIn("emitted_records_not_flat_in_the_window",
                      proof["reasons"])

    def test_a_short_window_is_inconclusive(self):
        proof = samples.overflow_proof(window()[:2], policy_id="pol-a")
        self.assertFalse(proof["proven"])
        self.assertTrue(proof["inconclusive"])

    def test_a_window_across_revisions_is_refused(self):
        proof = samples.overflow_proof(
            window(revisions=(9, 9, 10)), policy_id="pol-a"
        )
        self.assertFalse(proof["proven"])
        self.assertIn("window_spans_multiple_applied_revisions",
                      proof["reasons"])

    def test_queue_heap_bytes_are_not_wire_bytes(self):
        proof = samples.overflow_proof(window(), policy_id="pol-a")
        self.assertNotEqual(proof["evidence"]["queue_bytes"],
                            proof["evidence"]["emitted_records"])
        self.assertEqual(
            contract.COUNTER_UNITS["queue_bytes"],
            "retained_queue_bytes_encoded_wire_plus_512_per_record",
        )


class CollectorErrorCase(unittest.TestCase):
    def test_sink_error_and_drop_are_labelled_not_overflow(self):
        rows = window(queue_records=1, drops=(0, 1, 2), last_error=True)
        verdict = samples.collector_error_evidence(rows, policy_id="pol-a")
        self.assertTrue(verdict["consistent"])
        self.assertFalse(verdict["is_queue_overflow"])
        self.assertFalse(verdict["claims_reason_level"])
        self.assertIn("consistent with a collector error", verdict["label"])

    def test_a_queue_at_the_bound_makes_the_cause_ambiguous(self):
        rows = window(queue_records=16, drops=(0, 1, 2), last_error=True)
        verdict = samples.collector_error_evidence(rows, policy_id="pol-a")
        self.assertFalse(verdict["consistent"])
        self.assertIn("queue_reached_the_record_bound_so_overflow_is_ambiguous",
                      verdict["reasons"])


class CounterResetSemantics(unittest.TestCase):
    def test_a_same_revision_comparison_is_comparable(self):
        before = as_measured_baseline()
        after = copy.deepcopy(before)
        verdict = samples.policy_counters_are_reset_not_loss(before, after)
        self.assertFalse(verdict["reset"])
        self.assertTrue(verdict["comparable"])

    def test_an_accepted_apply_revision_is_a_reset_not_a_loss(self):
        before = as_measured_baseline()
        after = copy.deepcopy(before)
        after["mirror"]["applied_revision"] = 10
        for policy in after["mirror"]["policies"]:
            policy["dropped_records"] = 0
            policy["emitted_records"] = 0
        verdict = samples.policy_counters_are_reset_not_loss(before, after)
        self.assertTrue(verdict["reset"])
        self.assertFalse(verdict["comparable"])
        self.assertEqual(verdict["reason"],
                         "accepted_apply_revision_resets_per_policy_counters")


if __name__ == "__main__":
    unittest.main(verbosity=2)
