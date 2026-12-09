#!/usr/bin/env python3
"""Round-4 production-path regressions for C1, C2 and I-3..I-10.

Drives the real ``run_case`` → ``ProductionRuntime`` → ``production_deps`` chain
with only lowest-level effects mocked (subprocess, urllib transport, fs, clock).
No Hydra, socket, netns, cgroup, mount, BPF, network or root action.
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import m3_acceptance as acceptance  # noqa: E402
import m3_bindings as bindings  # noqa: E402
import m3_contract as contract  # noqa: E402
import m3_evidence as evidence  # noqa: E402
import m3_frozen  # noqa: E402
import m3_labnet as labnet  # noqa: E402
import m3_runtime as runtime  # noqa: E402
import m3_samples as samples  # noqa: E402
import m3_runner as runner  # noqa: E402
import test_round3_production as r3  # noqa: E402

TOKEN = r3.TOKEN
EXAMPLE = r3.EXAMPLE
PROBE = contract.PROBE_SOURCE_PATH


def _probe_calls(world):
    return [argv for argv in world.calls
            if argv and argv[0].endswith("guard-mirror-status-probe")]


class C1RealAckPins(unittest.TestCase):
    def test_baseline_uses_the_real_ack_id_and_revision(self):
        root = Path(tempfile.mkdtemp(prefix="m3-r4-"))
        world, deps, rt = r3.make_runtime(root)
        result = runner.run_case("saturation-baseline", rt, token=TOKEN,
                                 run_id="m3-run-1", sequence_base=0)
        calls = _probe_calls(world)
        self.assertTrue(calls, "the probe was never executed")
        # The probe's expectation is the GLOBAL applied revision (matches the
        # Guard's snapshot-level mirror.applied_revision), derived from the real
        # ACK, not a literal.
        self.assertGreaterEqual(world.applied_revision, 2)
        expected_id = world.applied_policy_ids[0]
        for argv in calls:
            if "--expect-applied-revision" in argv:
                self.assertEqual(
                    argv[argv.index("--expect-applied-revision") + 1],
                    str(world.applied_revision))
            if "--expect-policy-id" in argv:
                self.assertEqual(
                    argv[argv.index("--expect-policy-id") + 1], expected_id)
        # No fabricated placeholder leaked into the probe argv.
        self.assertNotIn("policy-A", " ".join(" ".join(a) for a in calls))
        self.assertNotIn("case_exception",
                         {g["name"] for g in result["gates"]})

    def test_a_mismatched_sample_is_refused(self):
        root = Path(tempfile.mkdtemp(prefix="m3-r4-"))
        world, deps, rt = r3.make_runtime(root)
        # Force the produced sample to report a wrong revision and id.
        original = r3._write_probe_sample

        def tampered(path, sequence, world_, **kwargs):
            original(path, sequence, world_, **kwargs)
            data = json.loads(Path(path).read_text())
            data["mirror"]["applied_revision"] = 9
            data["bracket"]["before"]["applied_mirror_revision"] = 9
            data["bracket"]["after"]["applied_mirror_revision"] = 9
            data["mirror"]["policies"][0]["id"] = "not-the-ack"
            Path(path).write_text(json.dumps(data))
        r3._write_probe_sample = tampered
        try:
            result = runner.run_case("saturation-baseline", rt, token=TOKEN,
                                     run_id="m3-run-1", sequence_base=0)
        finally:
            r3._write_probe_sample = original
        self.assertNotEqual(result["verdict"], runner.PASS)


class C2PerPathSequence(unittest.TestCase):
    def _tree(self, root: Path, *, tamper=False):
        ev = root / Path(contract.evidence_root(TOKEN)).name
        (ev / "artifacts" / "mirror-status").mkdir(parents=True)
        (ev / "raw").mkdir()
        run = {"runtime": "production", "run_id": "m3-run-1", "token": TOKEN,
               "cases": []}
        manifest = m3_frozen.combined_source_manifest()["sha256"]
        plan = [("saturation-baseline", 4), ("saturation-queue-full", 1),
                ("saturation-collector-unavailable", 1),
                ("saturation-limits-and-rejection", 1)]
        cursor = 0
        for case, count in plan:
            seqs = list(range(cursor, cursor + count))
            cursor += count
            sample_paths = []
            for i, seq in enumerate(seqs):
                path = ev / "artifacts" / "mirror-status" / (
                    f"sample-{seq}.json")
                data = json.loads(EXAMPLE.read_text(encoding="utf-8"))
                data["sequence"] = seq
                data["provenance"]["probe_binary_sha256"] = contract.PROBE_SHA256
                data["request_socket_path"] = contract.socket_path(TOKEN)
                data["bracket"]["before"]["instance_id"] = f"guard-m3-{TOKEN}"
                data["bracket"]["after"]["instance_id"] = f"guard-m3-{TOKEN}"
                if tamper and case == "saturation-baseline" and i == 2:
                    data["sequence"] = 99
                path.write_text(json.dumps(data), encoding="utf-8")
                sample_paths.append(
                    f"artifacts/mirror-status/sample-{seq}.json")
            digest = m3_frozen.sha256_file(
                ev / "artifacts" / "mirror-status" / f"sample-{seqs[0]}.json")
            artifacts = {role: digest for role in bindings.REQUIRED_ARTIFACTS}
            sample_digests = {
                path: m3_frozen.sha256_file(ev / path)
                for path in sample_paths}
            binding = bindings.make_binding(
                run_id="m3-run-1", case=case, token=TOKEN,
                sequence=seqs[0], observed_at="2026-12-06T10:00:00.000Z",
                source_manifest_sha256=manifest, artifacts=artifacts,
                case_uid=0, root_group=0, sample_sequences=seqs,
                sample_digests=sample_digests)
            run["cases"].append({
                "case": case, "binding": binding,
                "sample_paths": sample_paths,
                "cleanup": {"ok": True, "verify": {
                    "lab_root": "x", "marker": "y", "owned_pids_before": [],
                    "rm_result": {"ok": True}, "evidence_root": str(ev)}},
                "attestation": {}})
        (ev / "run.json").write_text(json.dumps(run), encoding="utf-8")
        return ev

    def test_a_four_sample_case_is_accepted(self):
        with tempfile.TemporaryDirectory() as tmp:
            ev = self._tree(Path(tmp))
            verdict = acceptance.evaluate(str(ev), production_root=tmp)
            gate = next(g for g in verdict["gates"] if g["name"] == "samples")
            self.assertEqual(gate["status"], acceptance.PASS, gate)

    def test_a_wrong_sequence_file_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            ev = self._tree(Path(tmp), tamper=True)
            verdict = acceptance.evaluate(str(ev), production_root=tmp)
            gate = next(g for g in verdict["gates"] if g["name"] == "samples")
            self.assertEqual(gate["status"], acceptance.FAIL, gate)


class I3CompareArgOrder(unittest.TestCase):
    def test_lab_root_precedes_positionals(self):
        root = Path(tempfile.mkdtemp(prefix="m3-r4-"))
        world, deps, rt = r3.make_runtime(root)
        runner.run_case("saturation-baseline", rt, token=TOKEN,
                        run_id="m3-run-1", sequence_base=0)
        compares = [a for a in world.calls if "host-snapshot.sh" in " ".join(a)
                    and "compare" in a]
        self.assertTrue(compares)
        argv = compares[0]
        self.assertEqual(argv[3], "--lab-root")
        self.assertEqual(argv[4], rt.lab_root())
        self.assertNotIn("--lab-root", argv[6:])
        # positionals follow the flag
        self.assertTrue(argv[5].endswith("host-before-saturation-baseline"))
        self.assertTrue(argv[6].endswith("host-after-saturation-baseline"))


class I4PartialCgroupCleanup(unittest.TestCase):
    def test_partial_cgroup_failure_is_removed(self):
        root = Path(tempfile.mkdtemp(prefix="m3-r4-"))
        cgroup_root = Path(tempfile.mkdtemp(prefix="m3-cg-"))
        original = labnet.current_cgroup_dir
        labnet.current_cgroup_dir = lambda reader: str(cgroup_root)
        try:
            world, deps, rt = r3.make_runtime(root)
            # Real makedirs; writer fails on memory.max.
            def writer(path, text):
                if path.endswith("memory.max"):
                    raise OSError("cgroup write denied")
                world.cgroup_writes[path] = text
            deps.labnet = labnet.LabNet(
                runner=world, writer=writer, reader=world.reader,
                makedirs=os.makedirs, confirm=lambda argv, code: code == 0)
            with self.assertRaises(runtime.RuntimeContractError):
                rt.prepare_lab(case="saturation-baseline", token=TOKEN,
                               sequence_base=0)
            scope_dir = cgroup_root / labnet.scope_name(TOKEN)
            self.assertTrue(scope_dir.is_dir(), "scope dir was not created")
            rt.cleanup(case="saturation-baseline", token=TOKEN)
            self.assertFalse(scope_dir.exists(),
                             "partial cgroup scope leaked")
        finally:
            labnet.current_cgroup_dir = original


class I5NoRemovalWhilePidsAlive(unittest.TestCase):
    def test_state_is_kept_when_children_are_alive(self):
        root = Path(tempfile.mkdtemp(prefix="m3-r4-"))
        world, deps, rt = r3.make_runtime(root)
        rt.prepare_lab(case="saturation-baseline", token=TOKEN,
                       sequence_base=0)
        rt._start_echo_server()  # one owned child
        staged = Path(rt._probe_tool())
        self.assertTrue(staged.exists())
        deps.process.stop_all = lambda records, **kw: {"ok": False,
                                                       "results": []}
        result = rt.cleanup(case="saturation-baseline", token=TOKEN)
        self.assertFalse(result["ok"])
        self.assertTrue(staged.exists(),
                        "owned state was removed while PIDs were alive")


class I6DerivedFields(unittest.TestCase):
    def test_guard_result_fields_derive_from_history(self):
        root = Path(tempfile.mkdtemp(prefix="m3-r4-"))
        world, deps, rt = r3.make_runtime(root)
        world.history_entries = [
            {"revision": 4, "applied": False,
             "error_code": "collector_not_approved", "error_message": "",
             "at_ms": 2},
            {"revision": 2, "applied": True, "error_code": "",
             "error_message": "", "at_ms": 1},
        ]
        result = runner.run_case("saturation-limits-and-rejection", rt,
                                 token=TOKEN, run_id="m3-run-1",
                                 sequence_base=0)
        data = rt._last_limits
        self.assertIs(data["guard_result"]["applied"], False)
        self.assertIs(data["guard_result"]["silent_downgrade"], False)
        self.assertNotIn("pretended_core_http_400", data)
        self.assertNotIn("readonly_observation", data)

    def test_guard_result_fields_are_derived_from_history(self):
        # With a rejected (non-applied) history entry, silent_downgrade is False.
        root = Path(tempfile.mkdtemp(prefix="m3-r4-"))
        world, deps, rt = r3.make_runtime(root)
        world.history_entries = [
            {"revision": 4, "applied": False,
             "error_code": "collector_not_approved", "error_message": "",
             "at_ms": 2},
        ]
        runner.run_case("saturation-limits-and-rejection", rt, token=TOKEN,
                        run_id="m3-run-1", sequence_base=0)
        data = rt._last_limits
        self.assertIs(data["guard_result"]["applied"], False)
        self.assertIs(data["guard_result"]["silent_downgrade"], False)


class I7NoDuplicateGate(unittest.TestCase):
    def test_collector_observation_has_no_reconnect_bounded_duplicate(self):
        root = Path(tempfile.mkdtemp(prefix="m3-r4-"))
        world, deps, rt = r3.make_runtime(root)
        runner.run_case("saturation-collector-unavailable", rt, token=TOKEN,
                        run_id="m3-run-1", sequence_base=0)
        observation = rt._last_observation
        self.assertNotIn("reconnect_bounded", observation)


class I8ObjectAndNetns(unittest.TestCase):
    def test_labnet_reports_a_real_freshness_flag(self):
        root = Path(tempfile.mkdtemp(prefix="m3-r4-"))
        world, deps, rt = r3.make_runtime(root)
        prepared = rt.prepare_lab(case="saturation-baseline", token=TOKEN,
                                  sequence_base=0)
        self.assertIs(rt._lab["netns_fresh"], True)

    def test_a_sample_without_the_pinned_object_hash_is_ineligible(self):
        data = json.loads(EXAMPLE.read_text(encoding="utf-8"))
        data["provenance"]["probe_binary_sha256"] = contract.PROBE_SHA256
        data["request_socket_path"] = contract.socket_path(TOKEN)
        data["bracket"]["before"]["kernel_object_sha256"] = ""
        data["bracket"]["after"]["kernel_object_sha256"] = ""
        verdict = samples.approved_sample(data)
        self.assertFalse(verdict["approved"])
        self.assertTrue(any("kernel_object" in p for p in verdict["problems"]))


class I9BurstSeconds(unittest.TestCase):
    def test_burst_seconds_is_the_client_runtime(self):
        root = Path(tempfile.mkdtemp(prefix="m3-r4-"))
        world, deps, rt = r3.make_runtime(root)
        result = runner.run_case("saturation-queue-full", rt, token=TOKEN,
                                 run_id="m3-run-1", sequence_base=0)
        names = {g["name"]: g for g in result["gates"]}
        self.assertNotIn("case_exception", names, names.get("case_exception"))
        burst_gate = names.get("burst_plan_fixed_before_test")
        self.assertEqual(burst_gate["status"], runner.PASS)
        self.assertLessEqual(burst_gate["detail"]["burst"]["seconds"],
                             contract.BURST_MAX_SECONDS)


class I10OrderingAndHost(unittest.TestCase):
    def test_window_is_sampled_before_collector_release(self):
        root = Path(tempfile.mkdtemp(prefix="m3-r4-"))
        world, deps, rt = r3.make_runtime(root)
        release_at = {}

        def traced_release(record):
            release_at["max_sample"] = max(world.sample_trace or [0])
            return {"ok": True, "released": True}
        deps.collector.release = traced_release
        result = runner.run_case("saturation-queue-full", rt, token=TOKEN,
                                 run_id="m3-run-1", sequence_base=0)
        names = {g["name"]: g for g in result["gates"]}
        self.assertNotIn("case_exception", names, names.get("case_exception"))
        window = result.get("window_sequences") or rt._last_window_sequences
        self.assertTrue(window, "no window sequences recorded")
        self.assertTrue(all(seq <= release_at["max_sample"] for seq in window),
                        (window, release_at))

    def test_host_snapshot_is_the_14_entry_capture(self):
        root = Path(tempfile.mkdtemp(prefix="m3-r4-"))
        world, deps, rt = r3.make_runtime(root)
        runner.run_case("saturation-baseline", rt, token=TOKEN,
                        run_id="m3-run-1", sequence_base=0)
        before = Path(rt.evidence_root()) / "raw" / (
            "host-before-saturation-baseline")
        self.assertTrue(before.is_dir())
        files = sorted(p.name for p in before.iterdir())
        for name in ("facts.txt", "listeners.txt", "routes.txt",
                     "bpf-progs.txt", "qdisc.txt", "iptables.txt", "nft.txt",
                     "mounts.txt", "production-pids.txt", "passwd.sha256",
                     "group.sha256", "digests.txt"):
            self.assertIn(name, files)
        import uid_probe
        report = uid_probe.host_capture_report(str(before))
        self.assertTrue(report["ok"], report["problems"])
        self.assertEqual(report["manifest_entries"], 14)


class NonBlocking( unittest.TestCase):
    def test_a_typed_probe_refusal_is_not_run(self):
        root = Path(tempfile.mkdtemp(prefix="m3-r4-"))
        world, deps, rt = r3.make_runtime(root)
        deps.probe.sample = lambda *a, **k: {
            "ok": False, "category": "expectation",
            "code": "expected_policy_unexpected"}
        result = runner.run_case("saturation-baseline", rt, token=TOKEN,
                                 run_id="m3-run-1", sequence_base=0)
        self.assertEqual(result["verdict"], runner.NOT_RUN)
        gate = next(g for g in result["gates"]
                    if g["name"] == "case_exception")
        self.assertTrue(gate["detail"]["probe_refusal"])

    def test_limits_samples_are_schema_validated(self):
        root = Path(tempfile.mkdtemp(prefix="m3-r4-"))
        world, deps, rt = r3.make_runtime(root)
        result = runner.run_case("saturation-limits-and-rejection", rt,
                                 token=TOKEN, run_id="m3-run-1",
                                 sequence_base=0)
        gate = next(g for g in result["gates"]
                    if g["name"] == "sample_schema")
        self.assertEqual(gate["status"], runner.PASS, gate)


if __name__ == "__main__":
    unittest.main(verbosity=2)