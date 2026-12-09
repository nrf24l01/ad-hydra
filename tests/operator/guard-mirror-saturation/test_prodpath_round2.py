#!/usr/bin/env python3
"""Focused production-path regressions for the round-1 re-review findings.

Each test exercises the REAL runtime/collector/labnet/acceptance code with only
lowest-level effects mocked. These fail on the round-1 tree and pass after the
fix. No process, socket, network, netns, cgroup or root operation is performed.
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import m3_collector as collector  # noqa: E402
import m3_contract as contract  # noqa: E402
import m3_labnet as labnet  # noqa: E402
import m3_runtime as runtime  # noqa: E402
import test_m3_runtime as harness  # noqa: E402

TOKEN = harness.TOKEN
UUID = harness.UUID


class C4CollectorArgv(unittest.TestCase):
    def test_the_launcher_argv_parses_through_the_real_collector_cli(self):
        tmp = tempfile.mkdtemp(prefix="m3-c4-")
        root = Path(tmp)
        world, deps, process, probe = harness.build_world(root)
        launcher = runtime._CollectorLauncher(process, process)
        root_lab = "/root/hydra-mirror-saturation-run-20261206"
        for profile, expected in (("metadata_only", False), ("no_read", True)):
            argv = launcher.argv(lab_root=root_lab, profile=profile)
            # Strip python -m m3_collector and parse the real CLI.
            config = collector.parse_args(argv[3:])
            config.validate()
            self.assertEqual(config.no_read, expected)
            self.assertTrue(config.socket_path.endswith("/collector/A.sock"))


class C5LabNet(unittest.TestCase):
    def test_setup_argv_is_bounded_and_never_touches_routes_qdisc(self):
        commands = labnet.setup_argv(TOKEN)
        joined = " ".join(" ".join(argv) for argv in commands)
        self.assertIn("ip netns add hydra-m3-run-20261206-s", joined)
        self.assertIn("type veth", joined)
        self.assertIn("192.0.2.10/30", joined)
        self.assertNotIn(" route ", joined)
        self.assertNotIn(" qdisc ", joined)
        self.assertNotIn(" tc ", joined)
        self.assertNotIn("iptables", joined)

    def test_an_unsafe_token_is_refused_before_any_argv(self):
        with self.assertRaises(ValueError):
            labnet.namespace_names("../x")

    def test_queue_full_hard_stops_before_traffic_without_netns(self):
        root = Path(tempfile.mkdtemp(prefix="m3-c5-"))
        world, deps, process, probe = harness.build_world(root)
        rt = harness.make_runtime(world, deps, root)
        prepared = rt.prepare_lab(case="saturation-queue-full", token=TOKEN,
                                  sequence_base=0)
        rt._lab["netns_ready"] = False
        with self.assertRaises(runtime.RuntimeContractError):
            rt._traffic_segment(prepared, requests=1, payload_bytes=200)


class C8MidBurstStop(unittest.TestCase):
    def test_core_is_stopped_during_the_burst_and_derived(self):
        root = Path(tempfile.mkdtemp(prefix="m3-c8-"))
        world, deps, process, probe = harness.build_world(root)
        rt = harness.make_runtime(world, deps, root)
        prepared = rt.prepare_lab(case="saturation-queue-full", token=TOKEN,
                                  sequence_base=0)
        harness._make_audit_db(Path(rt._db()))
        ready = Path(rt.lab_root()) / "collector" / "echo-ready"
        ready.parent.mkdir(parents=True, exist_ok=True)
        ready.write_text("ready\n", encoding="utf-8")
        probe._tool_path = rt._probe_tool()
        plan = contract.plan_burst(payload_bytes=200, requests=20)
        sampling = contract.sampling_plan(interval=0.2, max_samples=3)
        data = rt.run_queue_full(token=TOKEN, prepared=prepared, plan=plan,
                                 sampling=sampling, pins={})
        self.assertTrue(data["core"]["stopped_during_traffic"], data["core"])
        timeline = data["core"]["timeline"]
        self.assertTrue(timeline["in_flight"])
        self.assertTrue(timeline["core_alive_at_stop"])
        self.assertTrue(timeline["core_dead_after_stop"])
        self.assertTrue(timeline["client_alive_after_stop"])
        self.assertGreaterEqual(data["burst"]["messages"], 2)
        self.assertTrue(data["core"]["probe_direct_while_down"])

    def test_counters_unchanged_is_derived_not_constant(self):
        self.assertTrue(runtime._counters_unchanged(
            {"queue_bytes": 0, "queue_records": 0, "dropped_records": 0,
             "applied_revision": 1},
            {"queue_bytes": 0, "queue_records": 0, "dropped_records": 0,
             "applied_revision": 1}))
        self.assertFalse(runtime._counters_unchanged(
            {"queue_bytes": 0, "queue_records": 0, "dropped_records": 0,
             "applied_revision": 1},
            {"queue_bytes": 0, "queue_records": 0, "dropped_records": 5,
             "applied_revision": 1}))

    def test_guard_connections_to_b_none_is_accepted_by_the_gate(self):
        import m3_runner as runner
        gates = runner._case_limits(
            _LimitsRuntime(), TOKEN, {"policy_id": "p", "service": {
                "interface": "lab0", "address": "192.0.2.10", "transport": "udp",
                "port": 21090, "service_id": "guard-udp"}}, None, None, {})
        fixture_gate = next(g for g in gates["gates"]
                            if g["name"] == "allowlist_asymmetry_fixtures")
        self.assertEqual(fixture_gate["status"], runner.PASS)


class _LimitsRuntime:
    def run_limits(self, *, token, prepared):
        return {
            "case": "saturation-limits-and-rejection",
            "core": {"queue_records_15": {"status": 400,
                                          "error_code": "invalid_budget"},
                     "unknown_field": {"status": 422}},
            "status_before": {"desired_revision": 9, "applied_revision": 9},
            "status_after_rejects": {"desired_revision": 9,
                                     "applied_revision": 9},
            "phase1": {"applied_revision": 9, "desired_revision": 9,
                       "baseline_applied_revision": 9, "toggle_status": 400,
                       "toggle_error_code": "collector_not_approved",
                       "core_rejected": True,
                       "runtime_counters_unchanged": True,
                       "counter_comparison": {"before": {}}},
            "phase2": {"baseline_applied_revision": 9,
                       "desired_revision": 10, "applied_revision": 9,
                       "core_accepted": True, "toggle_status": 200,
                       "guard_error_code": "collector_not_approved",
                       "guard_observable": True,
                       "snapshot_wide_rejection_observed": True,
                       "a_applied_after_rejection": False},

            "fixtures": {"core_paths": ["A", "B"], "guard_trust_paths": ["A"],
                         "root_owned_0700": True,
                         "arbitrary_or_opposing_host": False,
                         "self_reported": True},
            "guard_connections_to_b": None,
            "guard_result": {"applied": False,
                             "error_code": "collector_not_approved",
                             "observable": True, "applied_revision": 9,
                             "silent_downgrade": False},
            "baseline_applied_revision": 9,
            "applied_revision_after_b": 9,
            "runtime_counters_unchanged": True,
            "counter_comparison": {},
            "desired_after_b": 10,
            "desired_not_applied_recorded": True,
            "pretended_core_http_400": False,
            "audit_actor_id": UUID,
        }


class I1StagedProbe(unittest.TestCase):
    def test_the_runtime_probe_path_is_the_lab_owned_stage(self):
        root = Path(tempfile.mkdtemp(prefix="m3-i1-"))
        world, deps, process, probe = harness.build_world(root)
        rt = harness.make_runtime(world, deps, root)
        rt.prepare_lab(case="saturation-baseline", token=TOKEN, sequence_base=0)
        staged = rt._probe_tool()
        self.assertTrue(staged.startswith(rt.lab_root()))
        self.assertTrue(staged.endswith("bin/guard-mirror-status-probe"))
        self.assertNotIn("/tmp/opencode", staged)


class I3HostAttestation(unittest.TestCase):
    def test_attestation_cleaned_is_derived_from_cleanup(self):
        root = Path(tempfile.mkdtemp(prefix="m3-i3-"))
        world, deps, process, probe = harness.build_world(root)
        rt = harness.make_runtime(world, deps, root)
        prepared = rt.prepare_lab(case="saturation-baseline", token=TOKEN,
                                  sequence_base=0)
        harness._make_audit_db(Path(rt._db()))
        ready = Path(rt.lab_root()) / "collector" / "echo-ready"
        ready.parent.mkdir(parents=True, exist_ok=True)
        ready.write_text("ready\n", encoding="utf-8")
        probe._tool_path = rt._probe_tool()
        plan = contract.plan_burst(payload_bytes=200, requests=10)
        sampling = contract.sampling_plan(interval=0.2, max_samples=2)
        rt.run_baseline(token=TOKEN, prepared=prepared, plan=plan,
                        sampling=sampling, pins={})
        rt.cleanup(case="saturation-baseline", token=TOKEN)
        attestation = rt.host_attestation(case="saturation-baseline", token=TOKEN)
        self.assertTrue(attestation["cleaned"])
        self.assertTrue(attestation["host_status"]["before"])
        self.assertTrue(attestation["host_status"]["after"])


class I6RunRecord(unittest.TestCase):
    def test_finalize_run_writes_a_no_clobber_run_json(self):
        root = Path(tempfile.mkdtemp(prefix="m3-i6-"))
        world, deps, process, probe = harness.build_world(root)
        rt = harness.make_runtime(world, deps, root)
        rt.prepare_lab(case="saturation-baseline", token=TOKEN, sequence_base=0)
        freeze = {"schema": "guard-mirror-saturation-freeze-v1",
                  "run_id": "m3-run-1", "binding_schema": "x",
                  "job_root": str(root), "case_count": 4,
                  "opened_at": "2026-12-06T10:00:00.000Z",
                  "source_manifest_sha256": "a" * 64,
                  "cases": list(contract.CASES)}
        record = rt.finalize_run(run_id="m3-run-1", token=TOKEN, freeze=freeze,
                                 results=[])
        self.assertTrue(record["ok"], record)
        path = Path(record["path"])
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        payload = json.loads(path.read_text())
        self.assertEqual(payload["runtime"], "production")
        # Second write must not clobber.
        again = rt.finalize_run(run_id="m3-run-1", token=TOKEN, freeze=freeze,
                                results=[])
        self.assertFalse(again["ok"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
