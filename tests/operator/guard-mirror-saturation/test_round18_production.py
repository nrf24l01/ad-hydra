#!/usr/bin/env python3
"""Round-18 production-path regressions: DECISIONS 051 and 052.

* DECISIONS 051 — the delta gate's severity classes: the ambient code of the
  sample's pinned kernel object and the bounded-preview code
  (``kernel_preview_truncated``) are recorded, never severity-driving; record
  loss (``mirror_dropped``) still disqualifies; a counter reset disqualifies
  for every code.
* DECISIONS 052 — the baseline burst is paced (10 ms/request) so the
  zero-queue/zero-drop baseline contract is satisfiable at the pinned
  64-record baseline queue; the queue-full case keeps its own 20 ms pacing.

Drives the real ``run_case`` → ``ProductionRuntime`` → ``production_deps``
chain with only the lowest external effects mocked. No process, socket,
network, netns, cgroup or root operation is performed.
"""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import m3_contract as contract  # noqa: E402
import m3_runner as runner  # noqa: E402
import m3_runtime as runtime  # noqa: E402
import m3_samples as samples  # noqa: E402
import test_round3_production as r3  # noqa: E402
import test_round16_production as r16  # noqa: E402

TOKEN = r3.TOKEN


class BaselineBurstIsPaced(unittest.TestCase):
    """DECISIONS 052: the baseline client carries a positive, bounded pacing."""

    def test_the_baseline_client_carries_the_paced_interval(self):
        root = Path(tempfile.mkdtemp(prefix="m3-r18-"))
        world, deps, rt = r3.make_runtime(root)
        runner.run_case("saturation-baseline", rt, token=TOKEN,
                        run_id="m3-run-1", sequence_base=0)
        clients = [a for a in world.calls
                   if "m3_traffic" in " ".join(a) and "client" in a]
        paced = [int(a[a.index("--interval-ms") + 1]) for a in clients
                 if "--interval-ms" in a]
        self.assertTrue(paced, clients)
        self.assertEqual(set(paced), {contract.BASELINE_CLIENT_INTERVAL_MS})

    def test_the_interval_is_bounded_and_fits_the_burst_budget(self):
        self.assertGreater(contract.BASELINE_CLIENT_INTERVAL_MS, 0)
        self.assertLessEqual(contract.BASELINE_CLIENT_INTERVAL_MS, 1000)
        plan = contract.plan_burst(payload_bytes=200, requests=200)
        seconds = (plan["requests"]
                   * contract.BASELINE_CLIENT_INTERVAL_MS / 1000.0)
        self.assertLess(seconds, contract.BURST_MAX_SECONDS)

    def test_the_queue_full_case_keeps_its_own_interval(self):
        self.assertEqual(contract.QUEUE_FULL_CLIENT_INTERVAL_MS, 20)
        self.assertNotEqual(contract.QUEUE_FULL_CLIENT_INTERVAL_MS,
                            contract.BASELINE_CLIENT_INTERVAL_MS)


class CollectorOutlivesTheCaseBudget(unittest.TestCase):
    """DECISIONS 053: the owned collector must never self-exit before cleanup.

    Run 7's teardown failed closed because the collector's default 60 s
    deadline fired before cleanup (a paced baseline pushes the case past it),
    leaving a zombie and a preserved lab root. The launcher now pins the
    collector's own cap, which is strictly above the case budget.
    """

    def test_the_launcher_pins_the_collector_cap(self):
        launcher = runtime._CollectorLauncher(None, None)
        argv = launcher.argv(lab_root="/root/hydra-mirror-saturation-t", 
                             profile="metadata_only")
        index = argv.index("--max-seconds")
        self.assertEqual(float(argv[index + 1]),
                         contract.COLLECTOR_MAX_SECONDS)

    def test_the_deadline_is_bounded_and_above_the_case_budget(self):
        self.assertGreater(contract.COLLECTOR_MAX_SECONDS, 0)
        # The collector itself refuses anything above 120 s.
        self.assertLessEqual(contract.COLLECTOR_MAX_SECONDS, 120.0)
        budget = (contract.BURST_MAX_SECONDS
                  + contract.RECOVERY_MAX_SECONDS)
        self.assertGreater(contract.COLLECTOR_MAX_SECONDS, budget)

    def test_the_launcher_argv_parses_through_the_real_collector_cli(self):
        import m3_collector as collector
        launcher = runtime._CollectorLauncher(None, None)
        argv = launcher.argv(lab_root="/root/hydra-mirror-saturation-t",
                             profile="metadata_only")
        config = collector.parse_args(argv[3:])
        config.validate()
        self.assertEqual(config.max_seconds, contract.COLLECTOR_MAX_SECONDS)


class SeverityClassesAreRecordedNotGating(unittest.TestCase):
    """DECISIONS 051: exact run-6 window, then the counter-reset integrity."""

    def test_the_exact_run6_window_disqualifies_only_on_mirror_dropped(self):
        t0 = r16.ambient_sample(r16.AMBIENT, sequence=0)
        window = r16.ambient_sample(
            {"kernel_ambient_non_ip": 11,
             "kernel_preview_truncated": 400,
             "mirror_dropped": 35}, sequence=2)
        verdict = samples.baseline_eligibility(
            window, baseline=samples.loss_baseline(t0))
        self.assertFalse(verdict["eligible"])
        self.assertEqual(verdict["reasons"],
                         ["loss_grew:mirror_dropped:0->35",
                          "loss_code_not_tolerated:mirror_dropped"])
        self.assertEqual(verdict["ambient_tolerated"],
                         ["kernel_ambient_non_ip"])
        self.assertEqual(verdict["non_severity_codes"],
                         ["kernel_preview_truncated"])

    def test_the_severity_classes_are_recorded_in_the_delta_map(self):
        t0 = r16.ambient_sample(r16.AMBIENT, sequence=0)
        window = r16.ambient_sample(
            {"kernel_ambient_non_ip": 11,
             "kernel_preview_truncated": 400}, sequence=2)
        verdict = samples.baseline_eligibility(
            window, baseline=samples.loss_baseline(t0))
        self.assertTrue(verdict["eligible"], verdict["reasons"])
        self.assertEqual(
            verdict["loss_delta"]["kernel_preview_truncated"]["delta"], 400)
        self.assertEqual(
            verdict["loss_delta"]["kernel_ambient_non_ip"]["delta"], 2)

    def test_a_reset_of_a_non_severity_code_still_disqualifies(self):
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
