#!/usr/bin/env python3
"""Round-5 production-path regressions: C-1, C-2, I-9 and the Important fixes.

Drives the real ``run_case`` → ``ProductionRuntime`` → ``production_deps`` chain
with only the lowest external effects mocked (subprocess runner, urllib transport,
fs, clock). No Hydra, socket, netns, cgroup, mount, BPF, network or root action.
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import m3_config as lab_config  # noqa: E402
import m3_contract as contract  # noqa: E402
import m3_runner as runner  # noqa: E402
import m3_runtime as runtime  # noqa: E402
import m3_samples as samples  # noqa: E402
import test_round3_production as r3  # noqa: E402

TOKEN = r3.TOKEN


def _core_argv(world):
    return [argv for argv in world.spawned if "serve" in argv
            and "--guard-socket" in argv]


class C1CoreOperations(unittest.TestCase):
    def test_core_argv_carries_operations(self):
        root = Path(tempfile.mkdtemp(prefix="m3-r5-"))
        world, deps, rt = r3.make_runtime(root)
        runner.run_case("saturation-baseline", rt, token=TOKEN,
                        run_id="m3-run-1", sequence_base=0)
        core = _core_argv(world)
        self.assertTrue(core, "Core was never started")
        argv = core[0]
        self.assertIn("--operations", argv)
        ops = argv[argv.index("--operations") + 1]
        self.assertTrue(ops.endswith("/core/operations.json"), ops)
        self.assertTrue(world.core_operations, "no operations content captured")
        json.loads(world.core_operations[0])

    def test_operations_file_matches_the_product_shape(self):
        root = Path(tempfile.mkdtemp(prefix="m3-r5-"))
        world, deps, rt = r3.make_runtime(root)
        runner.run_case("saturation-baseline", rt, token=TOKEN,
                        run_id="m3-run-1", sequence_base=0)
        argv = _core_argv(world)[0]
        data = json.loads(world.core_operations[0])
        self.assertEqual(set(data), {"mirror_allowlist"})
        allow = data["mirror_allowlist"]
        self.assertFalse(allow["lab_mode"])
        self.assertEqual([c["collector_id"] for c in allow["collectors"]], ["A"])
        collector = allow["collectors"][0]
        self.assertEqual(collector["endpoint"]["kind"], "unix")
        self.assertTrue(collector["endpoint"]["path"].endswith("/collector/A.sock"))
        self.assertIn(contract.lab_root(TOKEN), collector["endpoint"]["path"])
        self.assertEqual(collector["auth"]["kind"], "unix_local_socket")
        self.assertEqual(collector["auth"]["expected_uid"], os.geteuid())
        self.assertIs(collector["enabled"], True)

    def test_an_unapproved_collector_toggle_is_refused(self):
        # The fake Core enforces the real allowlist rule by parsing --operations.
        root = Path(tempfile.mkdtemp(prefix="m3-r5-"))
        world, deps, rt = r3.make_runtime(root)
        rt.prepare_lab(case="saturation-limits-and-rejection", token=TOKEN,
                       sequence_base=0)
        rt._start_core()
        rt._bootstrap_and_login()
        # B is not in the allowlist written for this lab, so enabling its
        # policy must be rejected exactly as the real Core rejects it.
        rt._create_destination("B")
        rt._create_policy("B", enabled=False)
        status = rt._toggle_status("B", True)
        self.assertEqual(status, 400)
        self.assertEqual(rt._last_toggle_error, "collector_not_approved")


class C2TwoPhase(unittest.TestCase):
    def test_case4_phase1_rejects_b_phase2_guard_rejects_wholesale(self):
        root = Path(tempfile.mkdtemp(prefix="m3-r5-"))
        world, deps, rt = r3.make_runtime(root)
        result = runner.run_case("saturation-limits-and-rejection", rt,
                                 token=TOKEN, run_id="m3-run-1",
                                 sequence_base=0)
        names = {g["name"]: g for g in result["gates"]}
        self.assertNotIn("guard_rejects_b_only", names)
        self.assertNotIn("case_exception", names, names.get("case_exception"))
        gate = names["b_collector_never_applied_or_contacted"]
        self.assertEqual(gate["status"], runner.PASS, gate)
        self.assertTrue(gate["detail"]["phase1_core_rejected"])
        self.assertTrue(gate["detail"]["phase2_core_accepted"])
        self.assertTrue(gate["detail"]["snapshot_wide_rejection_observed"])
        self.assertFalse(gate["detail"]["a_applied_after_rejection"])

    def test_phase1_desired_and_applied_are_from_real_state(self):
        root = Path(tempfile.mkdtemp(prefix="m3-r5-"))
        world, deps, rt = r3.make_runtime(root)
        runner.run_case("saturation-limits-and-rejection", rt, token=TOKEN,
                        run_id="m3-run-1", sequence_base=0)
        data = rt._last_limits
        phase1 = data["phase1"]
        phase2 = data["phase2"]
        # Round 6 (C-C): the refused toggle advanced neither revision. We do not
        # require global desired == applied, because the B creates bump desired.
        self.assertTrue(phase1["desired_unchanged_by_toggle"])
        self.assertTrue(phase1["applied_unchanged_by_toggle"])
        self.assertGreaterEqual(phase1["baseline_applied_revision"], 2)
        self.assertGreater(phase2["desired_revision"],
                           phase2["applied_revision"])


class I9BurstVolume(unittest.TestCase):
    def test_burst_seconds_is_client_runtime_with_a_lower_bound(self):
        root = Path(tempfile.mkdtemp(prefix="m3-r5-"))
        world, deps, rt = r3.make_runtime(root)
        result = runner.run_case("saturation-queue-full", rt, token=TOKEN,
                                 run_id="m3-run-1", sequence_base=0)
        names = {g["name"]: g for g in result["gates"]}
        gate = names["burst_plan_fixed_before_test"]
        self.assertEqual(gate["status"], runner.PASS, gate)
        burst = gate["detail"]["burst"]
        self.assertGreater(burst["messages"], 0)
        self.assertGreater(burst["application_bytes"], 0)
        self.assertGreater(burst["seconds"], 0)
        self.assertLessEqual(burst["seconds"], contract.BURST_MAX_SECONDS)
        self.assertIn("post_stop_seconds", burst)


class ResidualPins(unittest.TestCase):
    def test_no_policy_a_fallback(self):
        prepared = {"policy_id": None}
        self.assertIsNone(runner._active_policy_id(_NoPins(), prepared))

    def test_overflow_proof_without_a_pin_is_not_run(self):
        root = Path(tempfile.mkdtemp(prefix="m3-r5-"))
        world, deps, rt = r3.make_runtime(root)
        # Force an empty pin set after the run.
        rt._active_pins = {"instance": None, "applied_revision": None,
                           "policy_ids": ()}
        # policy_id None has no sample entry -> SampleError (never a false pass).
        window = [{"mirror": {"policies": [], "queue_records": 16,
                              "applied_revision": 2, "dropped_records": i,
                              "last_error_present": False}}
                  for i in range(3)]
        proof = samples.overflow_proof(window, policy_id=None)
        self.assertFalse(proof["proven"])


class _NoPins:
    def active_pins(self):
        return {"instance": None, "applied_revision": None, "policy_ids": ()}


class WaitApplied(unittest.TestCase):
    def test_empty_pins_are_not_run(self):
        root = Path(tempfile.mkdtemp(prefix="m3-r5-"))
        world, deps, rt = r3.make_runtime(root)
        rt.prepare_lab(case="saturation-baseline", token=TOKEN, sequence_base=0)
        rt._start_core()
        rt._bootstrap_and_login()
        # Core never ACKs an enabled policy: applied stays 0.
        rt._require_api().wait_for_applied = lambda *a, **k: {
            "applied": False, "desired_revision": 1, "applied_revision": 0,
            "has_enabled_policy": False, "reason": "timeout"}
        with self.assertRaises(runtime.WaitNotApplied):
            rt._wait_applied(require_enabled=True)


class ProbeRefusalMapping(unittest.TestCase):
    def _verdict(self, category, code=None):
        root = Path(tempfile.mkdtemp(prefix="m3-r5-"))
        world, deps, rt = r3.make_runtime(root)
        deps.probe.sample = lambda *a, **k: {
            "ok": False, "category": category, "code": code or category,
            "reason": code or category}
        result = runner.run_case("saturation-baseline", rt, token=TOKEN,
                                 run_id="m3-run-1", sequence_base=0)
        return result["verdict"]

    def test_measurement_ineligibility_is_not_run(self):
        for category in ("expectation", "status", "bracket", "capture",
                         "connect", "rpc"):
            with self.subTest(category=category):
                self.assertEqual(self._verdict(category), runner.NOT_RUN)

    def test_harness_contract_violations_fail(self):
        for category in ("tool_pin", "output_missing", "schema", "usage",
                         "socket_path", "output_path"):
            with self.subTest(category=category):
                self.assertEqual(self._verdict(category), runner.FAIL)


class I6Residue(unittest.TestCase):
    def test_limits_has_no_literal_readonly_or_vacuous_conjunct(self):
        root = Path(tempfile.mkdtemp(prefix="m3-r5-"))
        world, deps, rt = r3.make_runtime(root)
        runner.run_case("saturation-limits-and-rejection", rt, token=TOKEN,
                        run_id="m3-run-1", sequence_base=0)
        data = rt._last_limits
        self.assertNotIn("pretended_core_http_400", data)
        self.assertNotIn("readonly_observation", data)
        self.assertFalse(hasattr(rt, "_b_toggle_status"))


class Case2InFlight(unittest.TestCase):
    def test_the_client_is_in_flight_when_core_stops(self):
        root = Path(tempfile.mkdtemp(prefix="m3-r5-"))
        world, deps, rt = r3.make_runtime(root)
        result = runner.run_case("saturation-queue-full", rt, token=TOKEN,
                                 run_id="m3-run-1", sequence_base=0)
        names = {g["name"]: g for g in result["gates"]}
        gate = names["core_stopped_during_traffic"]
        self.assertEqual(gate["status"], runner.PASS, gate)
        self.assertTrue(gate["detail"]["in_flight"])
        self.assertTrue(gate["detail"]["progress_after_stop"])


class HostAndFixtures(unittest.TestCase):
    def test_netns_flag_is_named_honestly(self):
        root = Path(tempfile.mkdtemp(prefix="m3-r5-"))
        world, deps, rt = r3.make_runtime(root)
        host = rt.host_preflight()
        self.assertNotIn("netns_inode_fresh", host)
        self.assertTrue(host.get("netns_inode_readable"))

    def test_fixture_paths_are_labelled(self):
        root = Path(tempfile.mkdtemp(prefix="m3-r5-"))
        world, deps, rt = r3.make_runtime(root)
        runner.run_case("saturation-limits-and-rejection", rt, token=TOKEN,
                        run_id="m3-run-1", sequence_base=0)
        fixtures = rt._last_limits["fixtures"]
        self.assertTrue(fixtures.get("self_reported"))

    def test_acceptance_root_prefix_requires_a_separator(self):
        import m3_acceptance
        self.assertFalse(m3_acceptance._inside_root("/rootevil/x", "/root"))
        self.assertTrue(m3_acceptance._inside_root("/root/x", "/root"))


if __name__ == "__main__":
    unittest.main(verbosity=2)