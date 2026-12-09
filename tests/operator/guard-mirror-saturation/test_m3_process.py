#!/usr/bin/env python3
"""Tests for the process/command layer: real argv, identity-before-signal.

No process is started: the runner, handle and identity readers are injected.
"""

from __future__ import annotations

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import m3_process as process  # noqa: E402


class FakeHandle:
    def __init__(self, pid: int):
        self.pid = pid
        self.signals = []
        self.waited = []

    def wait(self, timeout):
        self.waited.append(timeout)
        return 0

    def terminate(self):
        self.signals.append("TERM")

    def kill(self):
        self.signals.append("KILL")


class FakeRunner:
    def __init__(self):
        self.runs = []
        self.spawns = []
        self.results = {}

    def run(self, argv, *, timeout, stdin=None, env=None, cwd=None):
        self.runs.append({"argv": list(argv), "timeout": timeout,
                          "stdin": stdin, "env": env, "cwd": cwd})
        key = tuple(argv)
        return self.results.get(key, process.CommandResult(
            argv=tuple(argv), returncode=0, stdout="", stderr=""))

    def spawn(self, argv, *, stdin=None, env=None, cwd=None):
        self.spawns.append({"argv": list(argv), "stdin": stdin, "env": env,
                            "cwd": cwd})
        return FakeHandle(pid=4242)


class CommandResultShape(unittest.TestCase):
    def test_a_result_carries_the_exact_argv_and_typed_fields(self):
        result = process.CommandResult(argv=("a", "--b"), returncode=3,
                                       stdout="out", stderr="err",
                                       timed_out=True)
        self.assertEqual(result.argv, ("a", "--b"))
        self.assertEqual(result.returncode, 3)
        self.assertTrue(result.timed_out)
        self.assertEqual(result.as_dict()["argv"], ["a", "--b"])

    def test_the_subprocess_runner_never_uses_a_shell(self):
        runner = process.SubprocessRunner()
        result = runner.run([sys.executable, "-c", "print('x')"], timeout=5)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout.strip(), "x")
        self.assertFalse(hasattr(process.SubprocessRunner, "shell"))


class ProcessIdentity(unittest.TestCase):
    def test_a_changed_identity_is_never_signalled(self):
        records = {}

        def identity(pid):
            return records[pid]

        manager = process.ProcessManager(FakeRunner(), identity=identity)
        records[4242] = {"pid": 4242, "starttime": "1", "exe": "/x",
                         "netns_inode": 9}
        started = manager.start(["guard", "--config", "g.toml"])
        self.assertEqual(started["identity"]["pid"], 4242)
        # The pid was reused by a different process.
        records[4242] = {"pid": 4242, "starttime": "2", "exe": "/y",
                         "netns_inode": 9}
        verdict = manager.stop(started, timeout=1.0)
        self.assertFalse(verdict["ok"])
        self.assertEqual(verdict["reason"], "identity_changed")
        self.assertEqual(started["handle"].signals, [])

    def test_a_matching_identity_is_terminated_then_waited(self):
        records = {4242: {"pid": 4242, "starttime": "1", "exe": "/x",
                          "netns_inode": 9}}

        def identity(pid):
            return records[pid]

        manager = process.ProcessManager(FakeRunner(), identity=identity)
        started = manager.start(["guard"])
        verdict = manager.stop(started, timeout=2.0)
        self.assertTrue(verdict["ok"])
        self.assertEqual(started["handle"].signals, ["TERM"])
        self.assertEqual(started["handle"].waited, [2.0])

    def test_a_missing_identity_is_not_signalled(self):
        manager = process.ProcessManager(FakeRunner(),
                                         identity=lambda pid: None)
        started = manager.start(["guard"])
        verdict = manager.stop(started, timeout=1.0)
        self.assertFalse(verdict["ok"])
        # B3 (round 12): an unproven identity is not a change finding.
        self.assertEqual(verdict["reason"], "identity_not_stabilized")
        self.assertEqual(started["handle"].signals, [])


class OwnedPaths(unittest.TestCase):
    def test_an_owned_marker_must_be_a_regular_non_symlink_file(self):
        with __import__("tempfile").TemporaryDirectory() as tmp:
            good = os.path.join(tmp, "marker")
            with open(good, "w", encoding="utf-8") as handle:
                handle.write("owned")
            self.assertTrue(process.check_owned_marker(good))
            link = os.path.join(tmp, "link")
            os.symlink(good, link)
            self.assertFalse(process.check_owned_marker(link))
            self.assertFalse(process.check_owned_marker(
                os.path.join(tmp, "missing")))

    def test_the_netns_argv_is_exact(self):
        argv = process.netns_argv("labns", ["guard", "--config", "g.toml"])
        self.assertEqual(argv, ["ip", "netns", "exec", "labns",
                                "guard", "--config", "g.toml"])

    def test_an_unsafe_netns_name_is_refused(self):
        for bad in ("", "../x", "a/b", "a b"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    process.netns_argv(bad, ["guard"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
