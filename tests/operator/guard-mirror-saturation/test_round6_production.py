#!/usr/bin/env python3
"""Round-6 production-path regressions: C-A, C-B, C-C, I-A..I-F.

Drives the real ``run_case`` → ``ProductionRuntime`` → ``production_deps`` chain
with only the lowest external effects mocked. The fake Core now models the REAL
product rules the earlier fakes hid:

* toggle CAS against the **per-policy** ``desired_revision`` (409 on mismatch);
* per-policy ``applied_revision`` set to the policy's own token, distinct from the
  global applied revision;
* destination/policy creates bump the global revision ahead of applied until the
  next (2 s) reconcile;
* the operator allowlist from ``--operations`` is enforced (400
  ``collector_not_approved``).

Reference implementation mirrored: M1 ``driver.sh:656-666`` (toggle uses the
per-policy desired revision) and ``verify_mirror.py:499-527`` (per-policy
``applied == desired``; global ``applied == desired``; ``global_desired >=
policy_desired``).
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import m3_contract as contract  # noqa: E402
import m3_runner as runner  # noqa: E402
import m3_runtime as runtime  # noqa: E402
import test_round3_production as r3  # noqa: E402

TOKEN = r3.TOKEN


def _core_argv(world):
    return [a for a in world.spawned if "serve" in a and "--guard-socket" in a]


class CA_TogglePerPolicyRevision(unittest.TestCase):
    def test_toggle_sends_the_per_policy_desired_revision(self):
        root = Path(tempfile.mkdtemp(prefix="m3-r6-"))
        world, deps, rt = r3.make_runtime(root)
        result = runner.run_case("saturation-baseline", rt, token=TOKEN,
                                 run_id="m3-run-1", sequence_base=0)
        names = {g["name"]: g for g in result["gates"]}
        self.assertNotIn("case_exception", names, names.get("case_exception"))
        toggles = [r for r in world.requests if "/toggle" in r["path"]]
        self.assertTrue(toggles, "no toggle was sent")
        # Every toggle carried the policy's own desired token, never the global.
        for request in toggles:
            self.assertEqual(request["expected_revision"],
                             request["policy_desired_revision"], request)
            self.assertNotEqual(request["expected_revision"],
                                request["global_desired_revision"], request)
        self.assertTrue(world.cas_conflicts == 0, world.cas_conflicts)

    def test_the_fake_core_rejects_a_global_revision_with_409(self):
        # The fake enforces the CAS: a global revision must be a conflict.
        root = Path(tempfile.mkdtemp(prefix="m3-r6-"))
        world, deps, rt = r3.make_runtime(root)
        rt.prepare_lab(case="saturation-baseline", token=TOKEN, sequence_base=0)
        rt._start_core()
        rt._bootstrap_and_login()
        rt._create_destination("A")
        rt._create_policy("A", enabled=False)
        policy_id = rt._policies["A"]
        global_rev = rt._require_api().status(rt._api_token)["desired_revision"]
        # Sending the global revision (the old bug) must be refused by the CAS.
        status, _ = rt._require_api().request(
            "POST", f"/api/v1/mirroring/policies/{policy_id}/toggle",
            token=rt._api_token,
            body={"enabled": True, "expected_revision": global_rev})
        self.assertEqual(status, 409)


class CB_PerPolicyApplied(unittest.TestCase):
    def test_pins_use_per_policy_applied_not_the_global(self):
        root = Path(tempfile.mkdtemp(prefix="m3-r6-"))
        world, deps, rt = r3.make_runtime(root)
        rt.prepare_lab(case="saturation-baseline", token=TOKEN, sequence_base=0)
        rt._start_core()
        rt._bootstrap_and_login()
        rt._create_destination("A")
        rt._create_policy("A", enabled=False)
        rt._toggle("A", True)
        ack = rt._wait_applied(require_enabled=True)
        pins = rt.active_pins()
        self.assertEqual(len(pins["policy_ids"]), 1)
        # Global applied != per-policy applied in the real shape.
        self.assertNotEqual(pins["applied_revision"],
                            world.policy_applied[pins["policy_ids"][0]])
        self.assertEqual(pins["applied_revision"], ack["applied_revision"])

    def test_an_empty_pin_set_is_not_run(self):
        root = Path(tempfile.mkdtemp(prefix="m3-r6-"))
        world, deps, rt = r3.make_runtime(root)
        rt.prepare_lab(case="saturation-baseline", token=TOKEN, sequence_base=0)
        rt._start_core()
        rt._bootstrap_and_login()
        rt._create_destination("A")
        rt._create_policy("A", enabled=False)  # never enabled
        with self.assertRaises(runtime.WaitNotApplied):
            rt._refresh_pins()
            rt._wait_applied(require_enabled=True)


class CC_Phase1DoesNotRequireGlobalEquality(unittest.TestCase):
    def test_case4_phase1_uses_a_before_toggle_snapshot(self):
        root = Path(tempfile.mkdtemp(prefix="m3-r6-"))
        world, deps, rt = r3.make_runtime(root)
        result = runner.run_case("saturation-limits-and-rejection", rt,
                                 token=TOKEN, run_id="m3-run-1",
                                 sequence_base=0)
        names = {g["name"]: g for g in result["gates"]}
        self.assertEqual(names["phase1_core_rejects_b"]["status"], runner.PASS,
                         names["phase1_core_rejects_b"])
        detail = names["phase1_core_rejects_b"]["detail"]
        self.assertTrue(detail["core_rejected"])
        self.assertTrue(detail["desired_unchanged_by_toggle"])
        self.assertTrue(detail["applied_unchanged_by_toggle"])

    def test_unrelated_creates_do_not_fail_the_phase1_gate(self):
        root = Path(tempfile.mkdtemp(prefix="m3-r6-"))
        world, deps, rt = r3.make_runtime(root)
        runner.run_case("saturation-limits-and-rejection", rt, token=TOKEN,
                        run_id="m3-run-1", sequence_base=0)
        # The fake bumped global desired on the B creates (real behaviour);
        # the phase-1 gate must still pass because it compares before/after the
        # toggle, not global desired vs applied.
        self.assertGreater(world.global_desired, world.global_applied)
        self.assertEqual(rt._last_limits["phase1"]["desired_unchanged_by_toggle"],
                         True)


class IA_PacedInFlight(unittest.TestCase):
    def test_the_client_is_provably_in_flight_when_core_stops(self):
        root = Path(tempfile.mkdtemp(prefix="m3-r6-"))
        world, deps, rt = r3.make_runtime(root)
        result = runner.run_case("saturation-queue-full", rt, token=TOKEN,
                                 run_id="m3-run-1", sequence_base=0)
        names = {g["name"]: g for g in result["gates"]}
        gate = names["core_stopped_during_traffic"]
        self.assertEqual(gate["status"], runner.PASS, gate)
        self.assertTrue(gate["detail"]["in_flight"])
        self.assertTrue(gate["detail"]["progress_after_stop"])
        # The client actually paced: the argv carries a POSITIVE interval.
        clients = [a for a in world.spawned if "client" in a]
        paced = [int(a[a.index("--interval-ms") + 1]) for a in clients
                 if "--interval-ms" in a]
        self.assertTrue(paced, clients)
        self.assertTrue(all(value > 0 for value in paced), paced)

    def test_a_no_overlap_run_is_not_run_not_pass(self):
        root = Path(tempfile.mkdtemp(prefix="m3-r6-"))
        world, deps, rt = r3.make_runtime(root)
        # Force the client to look finished before the stop.
        deps.process.alive = lambda record: False
        result = runner.run_case("saturation-queue-full", rt, token=TOKEN,
                                 run_id="m3-run-1", sequence_base=0)
        names = {g["name"]: g for g in result["gates"]}
        self.assertNotEqual(names["core_stopped_during_traffic"]["status"],
                            runner.PASS)


class IB_NoVacuousCounters(unittest.TestCase):
    def test_phase1_has_no_self_comparison(self):
        root = Path(tempfile.mkdtemp(prefix="m3-r6-"))
        world, deps, rt = r3.make_runtime(root)
        runner.run_case("saturation-limits-and-rejection", rt, token=TOKEN,
                        run_id="m3-run-1", sequence_base=0)
        phase1 = rt._last_limits["phase1"]
        self.assertNotIn("runtime_counters_unchanged", phase1)
        # The gated top-level comparison is real (pre/post sample).
        self.assertIn("counter_comparison", rt._last_limits)


class IC_AppliedWording(unittest.TestCase):
    def test_the_note_does_not_claim_a_is_unapplied(self):
        import inspect
        source = inspect.getsource(runner._case_limits)
        self.assertNotIn("so A is \n", source)
        self.assertIn("did not advance", source)


class ID_PathBounds(unittest.TestCase):
    def test_a_long_token_is_refused_before_any_command(self):
        long_token = "t" * 60  # 46 + 60 = 106 > 100
        with self.assertRaises(ValueError):
            contract.validate_derived_path_lengths(long_token)

    def test_a_normal_token_passes(self):
        contract.validate_derived_path_lengths(TOKEN)


class IF_StaleNames(unittest.TestCase):
    def test_common_gates_match_the_emitted_flags(self):
        self.assertIn("host_netns_inode_readable", contract.COMMON_GATES)
        self.assertNotIn("host_route_table_unchanged", contract.COMMON_GATES)
        self.assertNotIn("host_netns_fresh", contract.COMMON_GATES)

    def test_no_collector_a_literal_fallback(self):
        import inspect
        source = inspect.getsource(runtime.ProductionRuntime)
        self.assertNotIn('"collector-A"', source)


if __name__ == "__main__":
    unittest.main(verbosity=2)