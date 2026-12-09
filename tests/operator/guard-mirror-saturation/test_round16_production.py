#!/usr/bin/env python3
"""Round-16 regressions for DECISIONS 049 item 1: the M3 baseline eligibility gate
is **delta-based**.

Run 5 proved the zero-loss gate is unsatisfiable on a live veth: ambient ARP/IPv6
frames bump `kernel_unsupported_shape` (9), the product reports capture
`degraded`, and the probe's per-sample `eligible_for_baseline` is false, so every
pre-traffic sample was ineligible and no baseline could ever be taken.

DECISIONS 049 authorises the **harness-side** gate change: baseline the ambient
loss at the pre-traffic sample T0 and disqualify only when loss *grows* in the
measured window. The probe's absolute verdict stays as recorded upstream signal;
the overflow verdict conjunction is untouched.

These tests drive the real `m3_samples.baseline_eligibility` / `loss_baseline` /
`loss_delta` and the real `m3_runner._case_baseline` gate. Only in-memory
fixtures are used (no socket, process, network or temp directory).

Round-17 note (round-16 review F1): which loss code carries ambient traffic is
a property of the pinned kernel object. These tests run against the CURRENT
pinned product (DECISIONS 049 item 2 object `e0e1ccc3…`), where ambient frames
surface as `kernel_ambient_non_ip`; the pin-coupled tolerated set, the
superseded run-5 object and the provenance scoping are covered by
test_round17_production.py.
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
import m3_runner as runner  # noqa: E402
import m3_samples as samples  # noqa: E402

EXAMPLE_DIR = (m3_frozen.repo_root() / "tests" / "operator" /
               "guard-mirror-status-probe" / "examples")
TOKEN = "run-20261206"


def example() -> dict:
    return json.loads((EXAMPLE_DIR / "synthetic-active.json")
                      .read_text(encoding="utf-8"))


def ambient_sample(loss: dict[int, int] | None = None, *,
                   sequence: int = 0, completeness: str = "complete_for_scope",
                   halted: bool = False, degraded: bool | None = None) -> dict:
    """A production-shaped sample carrying an explicit per-code loss map.

    ``loss`` maps a loss code to its count; every count is written into both
    bracket snapshots and summarised in ``capture_health`` exactly as the probe
    does (``loss_entries`` = number of codes, ``healthy`` false when degraded).
    """
    sample = copy.deepcopy(example())
    sample["sequence"] = sequence
    sample["provenance"]["probe_binary_sha256"] = contract.PROBE_SHA256
    for policy in sample["mirror"]["policies"]:
        policy["last_error_present"] = False
        policy["last_error_class"] = "none"
        policy["last_error_sha256"] = None
        policy["last_error_len"] = 0
    entries = [{"code": code, "code_sha256": None, "count": count,
                "recognized": True}
               for code, count in sorted((loss or {}).items()) if count > 0]
    for side in ("before", "after"):
        capture = sample["bracket"][side]["capture"]
        capture["loss"] = copy.deepcopy(entries)
        capture["loss_count"] = len(entries)
        capture["loss_truncated"] = False
        capture["loss_omitted_count"] = 0
        capture["loss_unrecognized_count"] = 0
        capture["halted"] = halted
        capture["degraded"] = (bool(entries) if degraded is None else degraded)
        capture["completeness"] = completeness
        capture["ack_within_durable"] = True
    is_degraded = bool(entries) if degraded is None else degraded
    reasons = []
    if is_degraded:
        reasons.append("capture_degraded")
    if entries:
        reasons.append("capture_loss_recorded")
    sample["capture_health"].update({
        "healthy": not reasons,
        "health": "degraded" if is_degraded else (
            "incomplete" if completeness != "complete_for_scope" else "healthy"),
        "completeness": completeness,
        "reasons": reasons,
        "halted": halted,
        "degraded": is_degraded,
        "loss_entries": len(entries),
        "loss_truncated": False,
        "loss_omitted_count": 0,
        "loss_unrecognized_count": 0,
        "ack_within_durable_before": True,
        "ack_within_durable_after": True,
    })
    # The probe's per-sample absolute verdict, exactly as run 5 produced it.
    sample["m3_gate"] = {"eligible_for_baseline": not reasons,
                         "reasons": list(reasons)}
    samples.validate_sample_shape(sample)
    return sample


AMBIENT = {"kernel_ambient_non_ip": 9}


class AmbientBaselineIsTolerated(unittest.TestCase):
    def test_a_stable_ambient_count_is_eligible(self):
        """9 → 9: the run-5 shape, which the old gate rejected."""
        t0 = ambient_sample(AMBIENT, sequence=0)
        window = ambient_sample(AMBIENT, sequence=2)
        baseline = samples.loss_baseline(t0)
        verdict = samples.baseline_eligibility(window, baseline=baseline)
        self.assertTrue(verdict["eligible"], verdict["reasons"])
        self.assertEqual(verdict["loss_baseline"],
                         {"kernel_ambient_non_ip": 9})
        self.assertEqual(verdict["loss_window"],
                         {"kernel_ambient_non_ip": 9})
        self.assertEqual(verdict["loss_delta"][
            "kernel_ambient_non_ip"],
            {"baseline": 9, "window": 9, "delta": 0})
        self.assertEqual(verdict["ambient_tolerated"],
                         ["kernel_ambient_non_ip"])
        # The probe's absolute verdict is still recorded, unchanged.
        self.assertIs(verdict["m3_gate"]["eligible_for_baseline"], False)
        self.assertEqual(verdict["m3_gate"]["reasons"],
                         ["capture_degraded", "capture_loss_recorded"])

    def test_the_pre_traffic_sample_itself_is_eligible(self):
        t0 = ambient_sample(AMBIENT, sequence=0)
        verdict = samples.baseline_eligibility(
            t0, baseline=samples.loss_baseline(t0))
        self.assertTrue(verdict["eligible"], verdict["reasons"])

    def test_growth_of_the_ambient_count_stays_eligible(self):
        """9 → 11 stays eligible (DECISIONS 051).

        Round 16 disqualified this growth. DECISIONS 051 (operator,
        2026-12-09, after run 6 measured the same 9→11 shape) makes an
        ambient-tolerated code non-severity-driving: the fixture's own first
        packets generate ARP/IPv6 ND, so growth inside the measured window is
        a measurement note, not capture loss. The delta is still recorded.
        """
        baseline = samples.loss_baseline(ambient_sample(AMBIENT, sequence=0))
        window = ambient_sample({"kernel_ambient_non_ip": 11}, sequence=2)
        verdict = samples.baseline_eligibility(window, baseline=baseline)
        self.assertTrue(verdict["eligible"], verdict["reasons"])
        self.assertNotIn("loss_grew:kernel_ambient_non_ip:9->11",
                         verdict["reasons"])
        self.assertEqual(verdict["loss_delta"][
            "kernel_ambient_non_ip"]["delta"], 2)

    def test_a_new_record_loss_code_disqualifies_even_at_a_small_count(self):
        """A non-severity code is tolerated; a *record loss* code is not.

        Round 16 used `kernel_preview_truncated` here. DECISIONS 051 moves that
        code to the non-severity class (its records reached the ring), so the
        example becomes a real record-loss code: `mirror_dropped`.
        """
        baseline = samples.loss_baseline(ambient_sample(AMBIENT, sequence=0))
        window = ambient_sample({**AMBIENT, "mirror_dropped": 1}, sequence=2)
        verdict = samples.baseline_eligibility(window, baseline=baseline)
        self.assertFalse(verdict["eligible"])
        self.assertIn("loss_grew:mirror_dropped:0->1", verdict["reasons"])

    def test_an_in_scope_code_is_never_tolerated_even_with_zero_growth(self):
        """kernel_scope_miss present at T0 and unchanged is still disqualifying."""
        loss = {**AMBIENT, "kernel_scope_miss": 2}
        baseline = samples.loss_baseline(ambient_sample(loss, sequence=0))
        window = ambient_sample(loss, sequence=2)
        verdict = samples.baseline_eligibility(window, baseline=baseline)
        self.assertFalse(verdict["eligible"])
        self.assertIn("loss_code_not_tolerated:kernel_scope_miss",
                      verdict["reasons"])
        self.assertNotIn("loss_grew:kernel_scope_miss:2->2",
                         verdict["reasons"])

    def test_admission_and_spool_codes_are_never_tolerated(self):
        baseline = samples.loss_baseline(ambient_sample(AMBIENT, sequence=0))
        for code in ("admission_queue_full", "admission_quota_full",
                     "kernel_payload_read_failed", "kernel_reserve_failed",
                     "kernel_config_invalid", "userspace_decode_rejected",
                     "history_rejected"):
            with self.subTest(code=code):
                window = ambient_sample({**AMBIENT, code: 1}, sequence=2)
                verdict = samples.baseline_eligibility(window,
                                                       baseline=baseline)
                self.assertFalse(verdict["eligible"])
                self.assertIn(f"loss_code_not_tolerated:{code}",
                              verdict["reasons"])

    def test_a_halted_capture_is_never_tolerated(self):
        baseline = samples.loss_baseline(ambient_sample(AMBIENT, sequence=0))
        window = ambient_sample(AMBIENT, sequence=2, halted=True)
        verdict = samples.baseline_eligibility(window, baseline=baseline)
        self.assertFalse(verdict["eligible"])
        self.assertIn("capture_halted", verdict["reasons"])

    def test_a_partial_scope_is_never_tolerated(self):
        baseline = samples.loss_baseline(ambient_sample(AMBIENT, sequence=0))
        window = ambient_sample(AMBIENT, sequence=2,
                                completeness="partial")
        verdict = samples.baseline_eligibility(window, baseline=baseline)
        self.assertFalse(verdict["eligible"])
        self.assertIn("capture_incomplete", verdict["reasons"])

    def test_degraded_without_an_attributable_loss_entry_fails_closed(self):
        baseline = samples.loss_baseline(ambient_sample(AMBIENT, sequence=0))
        window = ambient_sample({}, sequence=2, degraded=True)
        verdict = samples.baseline_eligibility(window, baseline=baseline)
        self.assertFalse(verdict["eligible"])
        self.assertIn("capture_degraded_unattributed", verdict["reasons"])

    def test_an_unrecognized_loss_reason_is_never_tolerated(self):
        baseline = samples.loss_baseline(ambient_sample(AMBIENT, sequence=0))
        window = ambient_sample(AMBIENT, sequence=2)
        window["bracket"]["after"]["capture"]["loss_unrecognized_count"] = 1
        window["capture_health"]["loss_unrecognized_count"] = 1
        window["capture_health"]["reasons"] = ["capture_degraded",
                                               "capture_loss_recorded",
                                               "loss_reason_unrecognized"]
        samples.validate_sample_shape(window)
        verdict = samples.baseline_eligibility(window, baseline=baseline)
        self.assertFalse(verdict["eligible"])
        self.assertIn("capture_loss_unrecognized", verdict["reasons"])

    def test_a_truncated_loss_map_is_never_tolerated(self):
        baseline = samples.loss_baseline(ambient_sample(AMBIENT, sequence=0))
        window = ambient_sample(AMBIENT, sequence=2)
        window["bracket"]["after"]["capture"]["loss_truncated"] = True
        window["capture_health"]["loss_truncated"] = True
        window["capture_health"]["reasons"] = ["capture_degraded",
                                               "capture_loss_recorded",
                                               "loss_map_truncated"]
        samples.validate_sample_shape(window)
        verdict = samples.baseline_eligibility(window, baseline=baseline)
        self.assertFalse(verdict["eligible"])
        self.assertIn("capture_loss_truncated", verdict["reasons"])


class PinsStillDisqualify(unittest.TestCase):
    def test_a_kernel_object_mismatch_disqualifies(self):
        baseline = samples.loss_baseline(ambient_sample(AMBIENT, sequence=0))
        window = ambient_sample(AMBIENT, sequence=2)
        for side in ("before", "after"):
            window["bracket"][side]["kernel_object_sha256"] = "0" * 64
        samples.validate_sample_shape(window)
        verdict = samples.baseline_eligibility(window, baseline=baseline)
        self.assertFalse(verdict["eligible"])
        self.assertIn("kernel_object_mismatch", verdict["reasons"])

    def test_an_instance_pin_mismatch_still_disqualifies(self):
        baseline = samples.loss_baseline(ambient_sample(AMBIENT, sequence=0))
        window = ambient_sample(AMBIENT, sequence=2)
        verdict = samples.baseline_eligibility(
            window, baseline=baseline, expect_instance="another-guard")
        self.assertFalse(verdict["eligible"])
        self.assertIn("instance pin mismatch", verdict["reasons"])


class HealthyZeroLossStillPasses(unittest.TestCase):
    def test_a_clean_capture_passes_with_or_without_a_baseline(self):
        clean = ambient_sample({}, sequence=0)
        self.assertTrue(samples.baseline_eligibility(clean)["eligible"])
        self.assertTrue(samples.baseline_eligibility(
            clean, baseline=samples.loss_baseline(clean))["eligible"])

    def test_the_no_baseline_path_stays_strict(self):
        """Without a T0 the gate must not relax: any loss disqualifies."""
        lossy = ambient_sample(AMBIENT, sequence=0)
        verdict = samples.baseline_eligibility(lossy)
        self.assertFalse(verdict["eligible"])
        self.assertIn("capture_loss_entries_present", verdict["reasons"])
        self.assertIn("capture_degraded", verdict["reasons"])


class CaseBaselineGate(unittest.TestCase):
    def _run(self, before_losses, after_losses):
        class Runtime:
            def run_baseline(self, *, token, prepared, plan, sampling, pins):
                def build(losses):
                    out = []
                    for index, loss in enumerate(losses):
                        sample = ambient_sample(loss, sequence=index)
                        out.append(sample)
                    return out
                return {"case": "saturation-baseline",
                        "before": build(before_losses),
                        "after": build(after_losses),
                        "collector": {"handshake": {"frames": 1},
                                      "payload_exported": False,
                                      "sent_bytes": 0, "records_seen": 1,
                                      "no_product_response": True},
                        "burst": {"messages": 2, "application_bytes": 400,
                                  "seconds": 1.0,
                                  "service_bytes_identical": True,
                                  "raised_after_failure": False},
                        "measurement": {"rss_bytes": 1024, "latency_ms": 1.0}}

        prepared = {
            "queue": {"queue_bytes": 65536, "queue_records": 64},
            "burst": {"payload_bytes": 200, "requests": 100},
            "sampling": {"interval_seconds": 0.2, "max_samples": 10},
            "service": {"interface": "lab0", "address": "192.0.2.10",
                        "transport": "udp", "port": 21090,
                        "service_id": "guard-udp"},
        }
        plan = contract.plan_burst(payload_bytes=200, requests=100)
        sampling = contract.sampling_plan(interval=0.2, max_samples=10)
        gates = runner._case_baseline(Runtime(), TOKEN, prepared, plan,
                                      sampling, {})
        return {item["name"]: item for item in gates["gates"]}

    def test_a_stable_ambient_baseline_passes_the_gate(self):
        gates = self._run([AMBIENT, AMBIENT], [AMBIENT, AMBIENT])
        gate = gates["baseline_eligible"]
        self.assertEqual(gate["status"], runner.PASS, gate)
        self.assertEqual(gate["detail"]["loss_baseline"],
                         {"kernel_ambient_non_ip": 9})
        self.assertEqual(len(gate["detail"]["window"]), 4)

    def test_a_growing_ambient_baseline_passes_the_gate(self):
        """DECISIONS 051: ambient growth no longer stops the baseline case.

        The delta is still recorded in the gate detail, and the case's other
        gates (record loss, pins, provenance) are unchanged.
        """
        gates = self._run([AMBIENT, AMBIENT],
                          [{"kernel_ambient_non_ip": 11},
                           {"kernel_ambient_non_ip": 11}])
        gate = gates["baseline_eligible"]
        self.assertEqual(gate["status"], runner.PASS, gate)
        self.assertEqual(gate["detail"]["loss_delta"]
                         ["kernel_ambient_non_ip"]["delta"], 2)

    def test_the_window_is_recorded_even_when_it_passes(self):
        gates = self._run([AMBIENT, AMBIENT], [AMBIENT, AMBIENT])
        gate = gates["baseline_eligible"]
        self.assertEqual(gate["detail"]["measured_window"], 2)
        self.assertEqual(gate["detail"]["pre_traffic"], 2)
        self.assertEqual(gate["detail"]["loss_delta"]
                         ["kernel_ambient_non_ip"]["delta"], 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
