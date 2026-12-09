#!/usr/bin/env python3
"""Round-7 production-path regressions: C-1, C-2, I-1, I-2, portability.

The fake now models the Guard mirror engine (counters, admission drops, and a
``last_error`` that never clears) and the Core reconcile tick, so the
overflow/collector evidence defects cannot hide offline.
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


class C1QueueFullOverflow(unittest.TestCase):
    def test_case2_proves_the_record_bound_overflow(self):
        root = Path(tempfile.mkdtemp(prefix="m3-r7-"))
        world, deps, rt = r3.make_runtime(root)
        result = runner.run_case("saturation-queue-full", rt, token=TOKEN,
                                 run_id="m3-run-1", sequence_base=0)
        names = {g["name"]: g for g in result["gates"]}
        self.assertNotIn("case_exception", names, names.get("case_exception"))
        for gate in ("queue_at_record_bound", "drop_delta_positive",
                     "last_error_absent", "emitted_flat_in_window"):
            self.assertEqual(names[gate]["status"], runner.PASS,
                             (gate, names[gate]))

    def test_case2_uses_the_slow_reader_profile_not_no_read(self):
        root = Path(tempfile.mkdtemp(prefix="m3-r7-"))
        world, deps, rt = r3.make_runtime(root)
        runner.run_case("saturation-queue-full", rt, token=TOKEN,
                        run_id="m3-run-1", sequence_base=0)
        self.assertEqual(world.collector_profile, "slow_reader")

    def test_the_window_is_sampled_while_the_client_is_in_flight(self):
        root = Path(tempfile.mkdtemp(prefix="m3-r7-"))
        world, deps, rt = r3.make_runtime(root)
        runner.run_case("saturation-queue-full", rt, token=TOKEN,
                        run_id="m3-run-1", sequence_base=0)
        self.assertTrue(world.window_sampled_while_in_flight)

    def test_last_error_never_clears(self):
        # Guard's stats.rs record_error never clears last_error, so once a sink
        # error is recorded a LATER successful traffic burst must not remove it.
        root = Path(tempfile.mkdtemp(prefix="m3-r7-"))
        world, deps, rt = r3.make_runtime(root)
        world.collector_profile = "no_read"
        world._simulate_traffic(4)           # sink errors -> last_error set
        self.assertTrue(world.mirror["last_error_present"])
        world.collector_profile = "metadata_only"
        world._simulate_traffic(4)           # healthy again
        self.assertTrue(world.mirror["last_error_present"],
                        "last_error must persist after recovery")
        self.assertEqual(world.mirror["last_error_class"],
                         "collector_deadline")


class C2CollectorUnavailable(unittest.TestCase):
    def test_case3_observes_the_sink_drop_burst_while_traffic_runs(self):
        root = Path(tempfile.mkdtemp(prefix="m3-r7-"))
        world, deps, rt = r3.make_runtime(root)
        result = runner.run_case("saturation-collector-unavailable", rt,
                                 token=TOKEN, run_id="m3-run-1",
                                 sequence_base=0)
        names = {g["name"]: g for g in result["gates"]}
        self.assertNotIn("case_exception", names, names.get("case_exception"))
        for gate in ("last_error_present", "sink_drop_delta_positive",
                     "queue_bounded_not_overflow"):
            self.assertEqual(names[gate]["status"], runner.PASS,
                             (gate, names[gate]))

    def test_case3_cause_is_distinct_from_queue_admission(self):
        root = Path(tempfile.mkdtemp(prefix="m3-r7-"))
        world, deps, rt = r3.make_runtime(root)
        runner.run_case("saturation-collector-unavailable", rt, token=TOKEN,
                        run_id="m3-run-1", sequence_base=0)
        obs = rt._last_observation
        self.assertIs(obs["sink_error_observed"], True)
        # The queue is near zero, so it is not admission pressure.
        self.assertNotIn("is_queue_overflow", obs)
        self.assertEqual(rt._last_observation["last_error_class"][:10],
                         "collector_")


class I1Phase2AppliedReference(unittest.TestCase):
    def test_phase2_compares_to_the_phase2_baseline(self):
        root = Path(tempfile.mkdtemp(prefix="m3-r7-"))
        world, deps, rt = r3.make_runtime(root)
        result = runner.run_case("saturation-limits-and-rejection", rt,
                                 token=TOKEN, run_id="m3-run-1",
                                 sequence_base=0)
        phase2 = rt._last_limits["phase2"]
        self.assertEqual(phase2["applied_reference"],
                         phase2["before_toggle_applied"])
        # The phase-2 before-toggle applied differs from the phase-1 ACK (a B
        # create bumped it), so a gate that compared to the ACK would be wrong.
        data = rt._last_limits
        self.assertNotEqual(phase2["applied_reference"],
                            data["phase1"]["baseline_applied_revision"])
        # The gate itself must PASS with the correct reference.
        names = {g["name"]: g for g in result["gates"]}
        self.assertEqual(
            names["b_collector_never_applied_or_contacted"]["status"],
            runner.PASS, names["b_collector_never_applied_or_contacted"])


class I2Phase1Quiescence(unittest.TestCase):
    def test_phase1_quiesces_before_the_before_toggle_snapshot(self):
        root = Path(tempfile.mkdtemp(prefix="m3-r7-"))
        world, deps, rt = r3.make_runtime(root)
        result = runner.run_case("saturation-limits-and-rejection", rt,
                                 token=TOKEN, run_id="m3-run-1",
                                 sequence_base=0)
        names = {g["name"]: g for g in result["gates"]}
        self.assertEqual(names["phase1_core_rejects_b"]["status"], runner.PASS,
                         names["phase1_core_rejects_b"])
        phase1 = rt._last_limits["phase1"]
        self.assertEqual(phase1["before_toggle_desired"],
                         phase1["before_toggle_applied"])


class Portability(unittest.TestCase):
    def test_frozen_artifacts_resolve_from_the_source_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp)
            pins = contract.artifact_pins(source_dir=str(src))
            for name, pin in pins.items():
                self.assertTrue(pin["path"].startswith(str(src)), pin)
                self.assertEqual(pin["sha256"],
                                 contract.FROZEN_ARTIFACTS[name]["sha256"])

    def test_staging_verifies_and_copies_the_pinned_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp)
            pins = {}
            for name, spec in contract.FROZEN_ARTIFACTS.items():
                data = f"artifact-{name}".encode()
                (src / spec["relname"]).write_bytes(data)
                pins[name] = {"relname": spec["relname"], "mode": spec["mode"],
                              "sha256": contract.sha256_hex(data)}
            root = Path(tempfile.mkdtemp(prefix="m3-r7-"))
            world, deps, rt = r3.make_runtime(root)
            rt._artifact_source_dir = str(src)
            rt._frozen_pins = pins
            staged = rt._stage_frozen_artifacts()
            self.assertTrue(staged["ok"], staged)
            for name, path in staged["paths"].items():
                self.assertTrue(Path(path).is_file())
                self.assertEqual(contract.sha256_file(path), pins[name]["sha256"])
            # prepare_lab must execute the STAGED copies, not the source paths.
            rt.prepare_lab(case="saturation-baseline", token=TOKEN,
                           sequence_base=0)
            self.assertIn(f"{rt.lab_root()}/frozen", rt._guard_bin)
            self.assertIn(f"{rt.lab_root()}/frozen", rt._core_bin)

    def test_a_wrong_hash_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp)
            pins = {}
            for name, spec in contract.FROZEN_ARTIFACTS.items():
                (src / spec["relname"]).write_bytes(b"wrong bytes")
                pins[name] = {"relname": spec["relname"], "mode": spec["mode"],
                              "sha256": "0" * 64}
            root = Path(tempfile.mkdtemp(prefix="m3-r7-"))
            world, deps, rt = r3.make_runtime(root)
            rt._artifact_source_dir = str(src)
            rt._frozen_pins = pins
            staged = rt._stage_frozen_artifacts()
            self.assertFalse(staged["ok"])
            self.assertTrue(staged["reason"])

    def test_a_missing_artifact_fails_closed_with_a_reason(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tempfile.mkdtemp(prefix="m3-r7-"))
            world, deps, rt = r3.make_runtime(root)
            rt._artifact_source_dir = tmp
            rt._frozen_pins = {n: {"relname": s["relname"], "mode": s["mode"],
                                   "sha256": s["sha256"]}
                               for n, s in contract.FROZEN_ARTIFACTS.items()}
            staged = rt._stage_frozen_artifacts()
            self.assertFalse(staged["ok"])
            self.assertIn("missing", staged["reason"].lower())


class I5PathBounds(unittest.TestCase):
    def test_token_53_is_the_largest_accepted(self):
        # 53 chars -> 100-byte collector path (the product limit); 54 -> 101.
        contract.validate_derived_path_lengths("t" * 53)
        with self.assertRaises(ValueError):
            contract.validate_derived_path_lengths("t" * 54)

    def test_guard_sun_path_refuses_108_bytes_including_nul(self):
        # sun_path is 108 bytes INCLUDING the trailing NUL, so a 108-byte path
        # must be refused and a 107-byte path accepted. The collector bound is
        # tighter, so raise it to reach the guard branch directly.
        saved = contract.MAX_COLLECTOR_PATH_BYTES
        try:
            contract.MAX_COLLECTOR_PATH_BYTES = 4096
            # guard path length == base + len(token); base for an empty token.
            base = len(contract.lab_root("x")) + len("/run/guard.sock") - 1
            ok = "t" * (107 - base)
            self.assertEqual(
                len(contract.lab_root(ok) + "/run/guard.sock"), 107)
            contract.validate_derived_path_lengths(ok)
            bad = "t" * (108 - base)
            self.assertEqual(
                len(contract.lab_root(bad) + "/run/guard.sock"), 108)
            with self.assertRaises(ValueError):
                contract.validate_derived_path_lengths(bad)
        finally:
            contract.MAX_COLLECTOR_PATH_BYTES = saved


class FakeFidelity(unittest.TestCase):
    def test_a_pending_desired_becomes_applied_after_a_tick(self):
        root = Path(tempfile.mkdtemp(prefix="m3-r7-"))
        world, deps, rt = r3.make_runtime(root)
        rt.prepare_lab(case="saturation-baseline", token=TOKEN, sequence_base=0)
        rt._start_core()
        rt._bootstrap_and_login()
        rt._create_destination("A")
        rt._create_policy("A", enabled=False)
        before = rt._require_api().status(rt._api_token)
        self.assertGreater(before["desired_revision"], before["applied_revision"])
        # A bounded reconcile tick advances applied toward desired.
        for _ in range(10):
            after = rt._require_api().status(rt._api_token)
            if after["applied_revision"] == after["desired_revision"]:
                break
        self.assertEqual(after["applied_revision"], after["desired_revision"])

    def test_status_lists_disabled_policies_as_the_exact_set(self):
        # Guard's status reports EVERY policy, including disabled ones (the
        # "applied set" is not "enabled only"). The fake must model that exact set.
        root = Path(tempfile.mkdtemp(prefix="m3-r7-"))
        world, deps, rt = r3.make_runtime(root)
        rt.prepare_lab(case="saturation-baseline", token=TOKEN, sequence_base=0)
        rt._start_core()
        rt._bootstrap_and_login()
        a = rt._create_policy("A", enabled=False)
        b = rt._create_policy("B", enabled=False)
        status = rt._require_api().status(rt._api_token)
        listed = {p["id"]: p for p in status["policies"]}
        self.assertEqual(set(listed), {a, b})
        self.assertFalse(listed[a]["enabled"])
        self.assertFalse(listed[b]["enabled"])

    def test_create_rejects_more_than_queue_records_15(self):
        root = Path(tempfile.mkdtemp(prefix="m3-r7-"))
        world, deps, rt = r3.make_runtime(root)
        rt.prepare_lab(case="saturation-baseline", token=TOKEN, sequence_base=0)
        rt._start_core()
        rt._bootstrap_and_login()
        rt._create_destination("A")
        bad = dict(runtime.mirror_api.POLICY_LIMITS, queue_bytes=65535)
        status, payload = rt._require_api().request(
            "POST", "/api/v1/mirroring/policies", token=rt._api_token,
            body={"name": "m3-bad", "enabled": False,
                  "selection": {"service_ids": ["guard-udp"],
                                "directions": ["client_to_server",
                                               "server_to_client"],
                                "transport": "udp", "local_ports": [21090],
                                "remote_ports": []},
                  "capture_level": "metadata_only",
                  "redaction": {"kind": "metadata_only"},
                  "destination_id": rt._destinations["A"],
                  "limits": bad, "expected_revision": 0})
        self.assertEqual(status, 400)


if __name__ == "__main__":
    unittest.main(verbosity=2)