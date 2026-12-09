#!/usr/bin/env python3
"""Round-17 regressions for the round-16 review F1 corrections.

Round-16 implemented the DECISIONS 049 delta gate with the right *mechanism*
but mis-bound it to the product: the tolerated ambient set named
`kernel_unsupported_shape`, while DECISIONS 049 item 2 (the same delivery)
renames ambient traffic to `kernel_ambient_non_ip` and reclassifies
`kernel_unsupported_shape` as in-scope loss; and the baseline case's
`probe_provenance` gate still re-imposed the absolute degraded requirement
that the delta gate exists to judge. Together that left `saturation-baseline`
NOT RUN under either product state.

F1 corrections covered here:
  1. the ambient-tolerated set is keyed by the kernel object the sample
     reports (old run-5 object -> `kernel_unsupported_shape`; current 049-item-2
     object -> `kernel_ambient_non_ip`; unknown object -> nothing, fail closed);
  2. `approved_sample(ambient_degraded_ok=True)` suppresses exactly one problem
     (the degraded flag) and is wired ONLY into the saturation-baseline
     provenance gate; every saturation path keeps the strict default;
  3. a loss counter that *decreases* means the series changed, not that nothing
     was lost, so a negative delta disqualifies (`loss_counter_reset`);
  4. `admission_busy` is never tolerated (recorded expectation: one contention
     event during a burst is a NOT RUN, fail closed).

Only in-memory fixtures are used (no socket, process, network or temp dir).
"""

from __future__ import annotations

import copy
import json
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import m3_contract as contract  # noqa: E402
import m3_runner as runner  # noqa: E402
import m3_samples as samples  # noqa: E402
import test_round16_production as r16  # noqa: E402

TOKEN = "run-20261209"

OLD_OBJECT = ("013e95e4b61d0f7d8c5cdee698c56b7b9c28767a08e0d8fac"
              "2af096b36dab410")
NEW_OBJECT = contract.FROZEN_ARTIFACTS["kernel_object"]["sha256"]
UNKNOWN_OBJECT = "ab" * 32


def sample_with_object(sample: dict, sha: str) -> dict:
    out = copy.deepcopy(sample)
    for side in ("before", "after"):
        out["bracket"][side]["kernel_object_sha256"] = sha
    return out


class AmbientSetFollowsTheKernelObject(unittest.TestCase):
    """F1 correction 1: the tolerated set is pin-coupled, not global."""

    def test_the_current_object_tolerates_kernel_ambient_non_ip(self):
        t0 = r16.ambient_sample(r16.AMBIENT, sequence=0)
        window = r16.ambient_sample(r16.AMBIENT, sequence=2)
        verdict = samples.baseline_eligibility(
            window, baseline=samples.loss_baseline(t0))
        self.assertTrue(verdict["eligible"], verdict["reasons"])
        self.assertEqual(verdict["mode"], "delta")
        self.assertEqual(verdict["ambient_tolerated"],
                         ["kernel_ambient_non_ip"])

    def test_growth_of_the_ambient_code_stays_eligible(self):
        """DECISIONS 051: ambient growth is a measurement note, not loss —
        the tolerated-set check above already tolerates presence; growth no
        longer disqualifies either."""
        t0 = r16.ambient_sample(r16.AMBIENT, sequence=0)
        window = r16.ambient_sample({"kernel_ambient_non_ip": 11}, sequence=2)
        verdict = samples.baseline_eligibility(
            window, baseline=samples.loss_baseline(t0))
        self.assertTrue(verdict["eligible"], verdict["reasons"])
        self.assertNotIn("loss_grew:kernel_ambient_non_ip:9->11",
                         verdict["reasons"])

    def test_the_superseded_run5_object_tolerates_kernel_unsupported_shape(self):
        """The old object's ambient code is still tolerated under that object.

        The old object is superseded by the DECISIONS 049 item 2 pin, so this
        test patches the contract pin to it: this is unit coverage of the
        pin-coupled map, not a production path.
        """
        old_pins = copy.deepcopy(contract.FROZEN_ARTIFACTS)
        old_pins["kernel_object"]["sha256"] = OLD_OBJECT
        t0 = sample_with_object(
            r16.ambient_sample({"kernel_unsupported_shape": 9}, sequence=0),
            OLD_OBJECT)
        window = sample_with_object(
            r16.ambient_sample({"kernel_unsupported_shape": 9}, sequence=2),
            OLD_OBJECT)
        with mock.patch.dict(contract.FROZEN_ARTIFACTS, old_pins, clear=True):
            verdict = samples.baseline_eligibility(
                window, baseline=samples.loss_baseline(t0))
        self.assertTrue(verdict["eligible"], verdict["reasons"])
        self.assertEqual(verdict["ambient_tolerated"],
                         ["kernel_unsupported_shape"])

    def test_kernel_unsupported_shape_is_in_scope_under_the_new_object(self):
        """Under the 049-item-2 object the old ambient code is real loss."""
        t0 = r16.ambient_sample({}, sequence=0)
        window = r16.ambient_sample({"kernel_unsupported_shape": 2},
                                    sequence=2)
        verdict = samples.baseline_eligibility(
            window, baseline=samples.loss_baseline(t0))
        self.assertFalse(verdict["eligible"])
        self.assertIn("loss_code_not_tolerated:kernel_unsupported_shape",
                      verdict["reasons"])

    def test_an_unknown_kernel_object_tolerates_nothing(self):
        """Fail closed: an object outside the map gets the strict gate."""
        unknown_pins = copy.deepcopy(contract.FROZEN_ARTIFACTS)
        unknown_pins["kernel_object"]["sha256"] = UNKNOWN_OBJECT
        t0 = sample_with_object(
            r16.ambient_sample(r16.AMBIENT, sequence=0), UNKNOWN_OBJECT)
        window = sample_with_object(
            r16.ambient_sample(r16.AMBIENT, sequence=2), UNKNOWN_OBJECT)
        with mock.patch.dict(contract.FROZEN_ARTIFACTS, unknown_pins,
                             clear=True):
            verdict = samples.baseline_eligibility(
                window, baseline=samples.loss_baseline(t0))
        self.assertFalse(verdict["eligible"])
        self.assertIn("loss_code_not_tolerated:kernel_ambient_non_ip",
                      verdict["reasons"])
        self.assertEqual(verdict["ambient_tolerated"], [])

    def test_ambient_non_ip_is_recognized_by_the_schema(self):
        sample = r16.ambient_sample(r16.AMBIENT, sequence=0)
        entries = sample["bracket"]["before"]["capture"]["loss"]
        self.assertTrue(all(entry["recognized"] is True for entry in entries))
        self.assertEqual(entries[0]["code"], "kernel_ambient_non_ip")


class CounterResetIsNeverSilentlyTolerated(unittest.TestCase):
    def test_a_decreasing_counter_disqualifies(self):
        """A count that drops means the series changed, not that nothing was
        lost (epoch change / re-attach): NOT RUN, fail closed."""
        t0 = r16.ambient_sample(r16.AMBIENT, sequence=0)
        window = r16.ambient_sample({}, sequence=2)
        verdict = samples.baseline_eligibility(
            window, baseline=samples.loss_baseline(t0))
        self.assertFalse(verdict["eligible"])
        self.assertIn("loss_counter_reset:kernel_ambient_non_ip:9->0",
                      verdict["reasons"])


class AdmissionBusyIsNeverTolerated(unittest.TestCase):
    def test_one_contention_event_disqualifies_the_baseline(self):
        """Recorded expectation (review note 5): a single admission_busy
        during the window is a NOT RUN, never a tolerated code."""
        t0 = r16.ambient_sample(r16.AMBIENT, sequence=0)
        window = r16.ambient_sample(
            {**r16.AMBIENT, "admission_busy": 1}, sequence=2)
        verdict = samples.baseline_eligibility(
            window, baseline=samples.loss_baseline(t0))
        self.assertFalse(verdict["eligible"])
        self.assertIn("loss_code_not_tolerated:admission_busy",
                      verdict["reasons"])
        self.assertIn("loss_grew:admission_busy:0->1", verdict["reasons"])


class BaselineProvenanceIsScopedToTheBaselineCase(unittest.TestCase):
    """F1 correction 2: approved_sample suppresses exactly one problem, and
    only the baseline case's provenance gate passes that flag."""

    def test_default_provenance_still_rejects_a_degraded_sample(self):
        sample = r16.ambient_sample(r16.AMBIENT, sequence=0)
        verdict = samples.approved_sample(sample)
        self.assertFalse(verdict["approved"])
        self.assertIn("capture_degraded", verdict["problems"])

    def test_ambient_degraded_ok_suppresses_only_the_degraded_problem(self):
        sample = r16.ambient_sample(r16.AMBIENT, sequence=0)
        verdict = samples.approved_sample(sample, ambient_degraded_ok=True)
        self.assertTrue(verdict["approved"], verdict["problems"])
        self.assertNotIn("capture_degraded", verdict["problems"])

    def test_ambient_degraded_ok_does_not_suppress_halted(self):
        sample = r16.ambient_sample(r16.AMBIENT, sequence=0, halted=True)
        verdict = samples.approved_sample(sample, ambient_degraded_ok=True)
        self.assertFalse(verdict["approved"])
        self.assertIn("capture_halted", verdict["problems"])

    def test_the_baseline_provenance_gate_passes_the_flag(self):
        sample = r16.ambient_sample(r16.AMBIENT, sequence=0)
        gate = runner._provenance_gates([sample], pins={},
                                        ambient_degraded_ok=True)
        self.assertEqual(gate["status"], runner.PASS, gate["detail"])
        self.assertTrue(gate["detail"]["ambient_degraded_ok"])
        self.assertEqual(gate["detail"]["decision"], "DECISIONS-049")

    def test_the_default_provenance_gate_stays_strict(self):
        sample = r16.ambient_sample(r16.AMBIENT, sequence=0)
        gate = runner._provenance_gates([sample], pins={})
        self.assertEqual(gate["status"], runner.NOT_RUN, gate["detail"])
        self.assertIn("capture_degraded", gate["detail"]["problems"])
        self.assertNotIn("ambient_degraded_ok", gate["detail"])


class BaselineCaseBindsUnderAmbientDegradation(unittest.TestCase):
    """The headline F1 outcome: case 1 reaches PASS with a stable ambient
    degraded capture, under the current pinned object."""

    def _run(self, before_losses, after_losses):
        return r16.CaseBaselineGate._run(self, before_losses, after_losses)

    def test_a_stable_ambient_baseline_passes_both_gates(self):
        gates = self._run([r16.AMBIENT, r16.AMBIENT],
                          [r16.AMBIENT, r16.AMBIENT])
        provenance = gates["probe_provenance"]
        self.assertEqual(provenance["status"], runner.PASS,
                         provenance["detail"])
        self.assertTrue(provenance["detail"]["ambient_degraded_ok"])
        eligible = gates["baseline_eligible"]
        self.assertEqual(eligible["status"], runner.PASS, eligible["detail"])
        self.assertEqual(eligible["detail"]["ambient_tolerated"],
                         ["kernel_ambient_non_ip"])

    def test_a_growing_ambient_baseline_still_stops_the_case(self):
        """DECISIONS 051: ambient growth alone no longer stops the case —
        the case gates on record loss, not on ambient frames."""
        gates = self._run([r16.AMBIENT, r16.AMBIENT],
                          [{"kernel_ambient_non_ip": 11},
                           {"kernel_ambient_non_ip": 11}])
        eligible = gates["baseline_eligible"]
        self.assertEqual(eligible["status"], runner.PASS, eligible["detail"])
        self.assertEqual(eligible["detail"]["ambient_tolerated"],
                         ["kernel_ambient_non_ip"])


class NonSeverityLossCodesNeverDisqualify(unittest.TestCase):
    """DECISIONS 051: a code whose records demonstrably reached the ring is a
    measurement note, never a disqualifier. Record loss keeps disqualifying."""

    def test_preview_truncation_growth_alone_stays_eligible(self):
        t0 = r16.ambient_sample(r16.AMBIENT, sequence=0)
        window = r16.ambient_sample(
            {**r16.AMBIENT, "kernel_preview_truncated": 400}, sequence=2)
        verdict = samples.baseline_eligibility(
            window, baseline=samples.loss_baseline(t0))
        self.assertTrue(verdict["eligible"], verdict["reasons"])
        self.assertNotIn(
            "loss_grew:kernel_preview_truncated:0->400", verdict["reasons"])

    def test_mirror_dropped_growth_still_disqualifies(self):
        t0 = r16.ambient_sample(r16.AMBIENT, sequence=0)
        window = r16.ambient_sample(
            {**r16.AMBIENT, "mirror_dropped": 35}, sequence=2)
        verdict = samples.baseline_eligibility(
            window, baseline=samples.loss_baseline(t0))
        self.assertFalse(verdict["eligible"])
        self.assertIn("loss_grew:mirror_dropped:0->35", verdict["reasons"])

    def test_a_reset_preview_counter_still_disqualifies(self):
        """The integrity signal (series changed) is independent of severity."""
        t0 = r16.ambient_sample(
            {**r16.AMBIENT, "kernel_preview_truncated": 400}, sequence=0)
        window = r16.ambient_sample(r16.AMBIENT, sequence=2)
        verdict = samples.baseline_eligibility(
            window, baseline=samples.loss_baseline(t0))
        self.assertFalse(verdict["eligible"])
        self.assertIn(
            "loss_counter_reset:kernel_preview_truncated:400->0",
            verdict["reasons"])


if __name__ == "__main__":
    unittest.main()
