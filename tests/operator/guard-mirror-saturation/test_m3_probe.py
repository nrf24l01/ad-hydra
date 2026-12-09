#!/usr/bin/env python3
"""Tests for the approved-probe runner: pins, roots, argv, parse, dedupe."""

from __future__ import annotations

import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import m3_contract as contract  # noqa: E402
import m3_frozen  # noqa: E402
import m3_probe as probe  # noqa: E402

TOKEN = "run-20261206"
EXAMPLE = (m3_frozen.repo_root() / "tests" / "operator" /
           "guard-mirror-status-probe" / "examples" / "synthetic-active.json")


def sample_bytes(sequence=0, sha=contract.PROBE_SHA256) -> bytes:
    data = json.loads(EXAMPLE.read_text(encoding="utf-8"))
    data["sequence"] = sequence
    data["provenance"]["probe_binary_sha256"] = sha
    data["request_socket_path"] = contract.socket_path(TOKEN)
    return json.dumps(data).encode("utf-8")


class FakeRunner:
    def __init__(self, rc=0, stdout="", stderr=""):
        self.rc = rc
        self.stdout = stdout
        self.stderr = stderr
        self.calls = []

    def run(self, argv, *, timeout, stdin=None, env=None, cwd=None):
        import m3_process
        self.calls.append({"argv": list(argv), "timeout": timeout})
        return m3_process.CommandResult(argv=tuple(argv), returncode=self.rc,
                                        stdout=self.stdout, stderr=self.stderr)


def make_lab(token=TOKEN, *, uid=None, mode=0o700):
    uid = os.getuid() if uid is None else uid
    base = tempfile.mkdtemp(prefix="m3-lab-")
    root = Path(base)
    lab = root / f"hydra-mirror-saturation-{token}"
    ev = root / f"hydra-mirror-saturation-evidence-{token}"
    for path in (lab, lab / "run", ev, ev / "artifacts",
                 ev / "artifacts" / "mirror-status"):
        path.mkdir(parents=True, exist_ok=True)
        os.chmod(path, mode)
    return root, lab, ev


def make_tool(root: Path, *, data=b"x" * 10, mode=0o755, sha=None):
    path = root / "guard-mirror-status-probe"
    path.write_bytes(data)
    os.chmod(path, mode)
    return path


class ToolPins(unittest.TestCase):
    def test_a_wrong_hash_is_refused_before_launch(self):
        with tempfile.TemporaryDirectory() as tmp:
            tool = make_tool(Path(tmp), data=b"not the approved binary")
            runner = FakeRunner()
            guard = probe.ProbeRunner(runner=runner, tool_path=str(tool),
                                      token=TOKEN, expected_uid=os.getuid())
            verdict = guard.verify_tool()
            self.assertFalse(verdict["ok"])
            self.assertTrue(any("sha256" in p for p in verdict["problems"]))
            self.assertEqual(runner.calls, [])

    def test_a_symlink_or_bad_mode_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            real = make_tool(Path(tmp))
            link = Path(tmp) / "link"
            link.symlink_to(real)
            guard = probe.ProbeRunner(runner=FakeRunner(), tool_path=str(link),
                                      token=TOKEN, expected_uid=os.getuid())
            self.assertFalse(guard.verify_tool()["ok"])
            bad = make_tool(Path(tmp), mode=0o644)
            guard = probe.ProbeRunner(runner=FakeRunner(), tool_path=str(bad),
                                      token=TOKEN, expected_uid=os.getuid())
            self.assertTrue(any("mode" in p for p in guard.verify_tool()["problems"]))

    def test_a_wrong_owner_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            tool = make_tool(Path(tmp))
            guard = probe.ProbeRunner(runner=FakeRunner(), tool_path=str(tool),
                                      token=TOKEN, expected_uid=os.getuid() + 1)
            self.assertTrue(any("owner" in p for p in guard.verify_tool()["problems"]))


class RootChecks(unittest.TestCase):
    def test_private_roots_pass(self):
        root, _lab, _ev = make_lab()
        guard = probe.ProbeRunner(runner=FakeRunner(), tool_path="/x",
                                  token=TOKEN, expected_uid=os.getuid())
        verdict = guard.verify_roots(root=str(root))
        self.assertTrue(verdict["ok"], verdict)

    def test_a_non_0700_root_is_refused(self):
        root, lab, _ev = make_lab(mode=0o755)
        guard = probe.ProbeRunner(runner=FakeRunner(), tool_path="/x",
                                  token=TOKEN, expected_uid=os.getuid())
        verdict = guard.verify_roots(root=str(root))
        self.assertFalse(verdict["ok"])
        self.assertTrue(any("mode" in problem for problem in verdict["problems"]))

    def test_a_symlinked_root_is_refused(self):
        root, lab, ev = make_lab()
        alias = Path(root) / "alias"
        alias.symlink_to(lab)
        guard = probe.ProbeRunner(runner=FakeRunner(), tool_path="/x",
                                  token=TOKEN, expected_uid=os.getuid())
        verdict = guard.verify_roots(root=str(root), lab_root_override=str(alias))
        self.assertFalse(verdict["ok"])


class SampleRun(unittest.TestCase):
    def test_a_successful_run_parses_the_actual_schema_and_hashes_bytes(self):
        root, _lab, _ev = make_lab()
        tool = make_tool(Path(root), data=b"x")
        raw = sample_bytes(0)
        runner = FakeRunner()
        guard = probe.ProbeRunner(
            runner=runner, tool_path=str(tool), token=TOKEN,
            expected_uid=os.getuid(), sha256=lambda path: contract.PROBE_SHA256,
            reader=lambda path: raw.decode("utf-8"),
            size_of=lambda path: contract.PROBE_SIZE_BYTES,
        )
        result = guard.sample(0, timeout_ms=1000, expect_instance="guard-mirror-example",
                              expect_applied_revision=9,
                              expect_policy_ids=("pol-a", "pol-b"))
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["sample"]["sequence"], 0)
        self.assertEqual(result["sha256"], m3_frozen.sha256_file_bytes(raw))
        argv = runner.calls[0]["argv"]
        self.assertEqual(argv[0], str(tool))
        self.assertEqual(argv[1:3], ["--socket",
                         contract.socket_path(TOKEN)])
        self.assertIn("--expect-applied-revision", argv)

    def test_a_nonzero_exit_is_a_typed_error_not_a_sample(self):
        root, _lab, _ev = make_lab()
        tool = make_tool(Path(root), data=b"x")
        runner = FakeRunner(rc=3, stdout='{"success":false,"error":{"category":'
                                         '"capture","code":"capture_halted"}}')
        guard = probe.ProbeRunner(
            runner=runner, tool_path=str(tool), token=TOKEN,
            expected_uid=os.getuid(), sha256=lambda path: contract.PROBE_SHA256,
            reader=lambda path: None,
            size_of=lambda path: contract.PROBE_SIZE_BYTES,
        )
        result = guard.sample(0, timeout_ms=1000)
        self.assertFalse(result["ok"])
        self.assertEqual(result["category"], "capture")
        self.assertEqual(result["code"], "capture_halted")

    def test_a_wrong_sequence_filename_is_refused(self):
        root, _lab, _ev = make_lab()
        tool = make_tool(Path(root), data=b"x")
        raw = sample_bytes(7)
        guard = probe.ProbeRunner(
            runner=FakeRunner(), tool_path=str(tool), token=TOKEN,
            expected_uid=os.getuid(), sha256=lambda path: contract.PROBE_SHA256,
            reader=lambda path: raw.decode("utf-8"),
            size_of=lambda path: contract.PROBE_SIZE_BYTES,
        )
        result = guard.sample(0, timeout_ms=1000)
        self.assertFalse(result["ok"])
        self.assertIn("sequence", result["reason"])

    def test_a_dedupe_reuses_no_realpath_or_sequence(self):
        root, _lab, _ev = make_lab()
        first = Path(root) / "sample-0.json"
        second = Path(root) / "sample-0-copy.json"
        first.write_text("{}", encoding="utf-8")
        second.write_text("{}", encoding="utf-8")
        verdict = probe.dedupe_samples([
            {"path": str(first), "sequence": 0},
            {"path": str(second), "sequence": 0},
        ])
        self.assertFalse(verdict["unique"])
        self.assertEqual(verdict["duplicates"][0]["reason"], "reused_sequence")


if __name__ == "__main__":
    unittest.main(verbosity=2)
