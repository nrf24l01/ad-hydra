#!/usr/bin/env python3
"""Round-11 production-path regressions for the two run-3 defects.

**D1 — fixture children cannot import under the documented launch.** The echo
server, traffic client and collector are `python3 -m m3_*` children. The child
used to inherit the harness CWD and no ``PYTHONPATH``, so launching the harness
from anywhere but its own directory made every fixture child die at import
(measured on Team2: ``No module named m3_traffic`` from the stage root and from
``/root``). The fix derives the harness directory from the module file and
passes ``PYTHONPATH=<harness dir>[:inherited]`` for exactly those children.

**D2 — owned-child identity was captured before ``ip netns exec`` exec'd.**
``ProcessManager.start`` recorded ``pid_identity`` immediately after spawn, but
the child is ``ip netns exec <ns> python3 …``: ``ip`` setns+execvp's in the same
pid, changing both ``exe`` and ``netns_inode``. Cleanup then always reported
``identity_changed`` (and ``alive()`` was false for a live child). The fix polls
(bounded) until the identity stabilizes and records both identities.

**D3 — ``ip netns add`` leaves an empty ``/run/netns`` tmpfs mount** that
teardown did not remove.

Only lowest-level effects are faked. Two tests run a real local subprocess
(``python3 -c "import m3_traffic"``) to prove the import contract; nothing opens
a socket, namespace, cgroup, mount, container or network connection.
"""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import m3_evidence as evidence  # noqa: E402
import m3_labnet as labnet  # noqa: E402
import m3_process as process  # noqa: E402
import m3_runner as runner  # noqa: E402
import m3_runtime as runtime  # noqa: E402
import test_round3_production as r3  # noqa: E402

TOKEN = r3.TOKEN
HARNESS_DIR = os.path.dirname(os.path.abspath(process.__file__))
RUN_NETNS = "/run/netns"


# --- D1: fixture children import independently of the operator CWD ----------

class FixtureArgv(unittest.TestCase):
    def test_the_fixture_module_predicate_is_exact(self):
        self.assertTrue(process.is_fixture_module_argv(
            ["python3", "-m", "m3_traffic", "serve", "--bind", "x"]))
        self.assertTrue(process.is_fixture_module_argv(
            ["python3", "-m", "m3_collector", "--socket", "s"]))
        # The production shape: wrapped by `ip netns exec`.
        self.assertTrue(process.is_fixture_module_argv(
            process.netns_argv("labns", ["python3", "-m", "m3_traffic",
                                         "client", "--target", "x"])))
        for argv in (["ip", "netns", "list"],
                     ["/lab/bin/hydra-guard", "--config", "g.toml"],
                     ["/lab/bin/hydra-core", "serve"],
                     ["python3", "script.py"],
                     ["python3", "-m", "json.tool"],
                     ["python3", "-m", "m3_traffics"]):
            with self.subTest(argv=argv):
                self.assertFalse(process.is_fixture_module_argv(argv))

    def test_the_harness_dir_default_comes_from_the_module_file(self):
        derived = process.default_harness_dir()
        self.assertEqual(derived, HARNESS_DIR)
        self.assertTrue(os.path.isabs(derived))
        for name in ("m3_traffic.py", "m3_collector.py", "m3_main.py"):
            self.assertTrue(os.path.isfile(os.path.join(derived, name)), name)

    def test_child_env_prepends_the_harness_dir_and_keeps_the_inherited_path(self):
        env = process.child_env({"PYTHONPATH": "/elsewhere", "PATH": "/bin"},
                                harness_dir="/harness")
        self.assertEqual(env["PYTHONPATH"],
                         "/harness" + os.pathsep + "/elsewhere")
        self.assertEqual(env["PATH"], "/bin")
        bare = process.child_env({}, harness_dir="/harness")
        self.assertEqual(bare["PYTHONPATH"], "/harness")
        # An inherited empty PYTHONPATH must not produce a trailing separator.
        blank = process.child_env({"PYTHONPATH": ""}, harness_dir="/harness")
        self.assertEqual(blank["PYTHONPATH"], "/harness")
        # The caller's mapping is never mutated.
        source = {"PYTHONPATH": "/elsewhere"}
        process.child_env(source, harness_dir="/harness")
        self.assertEqual(source, {"PYTHONPATH": "/elsewhere"})

    def test_a_foreign_cwd_cannot_import_the_fixture_without_the_env(self):
        """The measured run-3 defect, reproduced locally (no network)."""
        foreign = tempfile.mkdtemp(prefix="m3-r11-cwd-")
        real = process.SubprocessRunner()
        # Inherit the real environment but strip PYTHONPATH: that is exactly the
        # run-3 shape (the child inherited the harness environment without the
        # harness directory on its import path).
        base = dict(os.environ)
        base.pop("PYTHONPATH", None)
        bare = real.run([sys.executable, "-c", "import m3_traffic"],
                        timeout=30, cwd=foreign, env=base)
        self.assertNotEqual(bare.returncode, 0)
        self.assertIn("ModuleNotFoundError", bare.stderr)
        self.assertIn("m3_traffic", bare.stderr)
        fixed = real.run([sys.executable, "-c", "import m3_traffic"],
                         timeout=30, cwd=foreign,
                         env=process.child_env(base))
        self.assertEqual(fixed.returncode, 0, fixed.stderr)

    def test_the_collector_also_imports_from_a_foreign_cwd_with_the_env(self):
        foreign = tempfile.mkdtemp(prefix="m3-r11-cwd2-")
        real = process.SubprocessRunner()
        base = dict(os.environ)
        base.pop("PYTHONPATH", None)
        bare = real.run([sys.executable, "-c", "import m3_collector"],
                        timeout=60, cwd=foreign, env=base)
        self.assertNotEqual(bare.returncode, 0)
        fixed = real.run([sys.executable, "-c", "import m3_collector"],
                         timeout=60, cwd=foreign,
                         env=process.child_env(base))
        self.assertEqual(fixed.returncode, 0, fixed.stderr)


class ProductionDepsEnv(unittest.TestCase):
    def _deps(self, captured, *, harness_dir=None):
        seams = {
            "runner": lambda argv, **kw: captured.append(("run", list(argv),
                                                          kw.get("env")))
            or process.CommandResult(argv=tuple(argv), returncode=0),
            "spawn": lambda argv, **kw: captured.append(("spawn", list(argv),
                                                         kw.get("env")))
            or _Handle(),
            "harness_dir": harness_dir or "/harness",
        }
        return runtime.production_deps(token=TOKEN, probe_tool="/frozen/probe",
                                       seams=seams)

    def test_run_and_spawn_inject_the_env_for_fixture_children_only(self):
        captured = []
        deps = self._deps(captured)
        deps.runner.run(process.netns_argv(
            "labns", ["python3", "-m", "m3_traffic", "client"]), timeout=5)
        deps.runner.spawn(["python3", "-m", "m3_collector", "--socket", "s"])
        deps.runner.run(["ip", "netns", "list"], timeout=5)
        deps.runner.spawn(["/lab/bin/hydra-guard", "--config", "g"])
        kinds = [(kind, argv[0], env) for kind, argv, env in captured]
        self.assertEqual(kinds[0][0], "run")
        self.assertEqual(kinds[0][2]["PYTHONPATH"], "/harness")
        self.assertEqual(kinds[1][0], "spawn")
        self.assertEqual(kinds[1][2]["PYTHONPATH"], "/harness")
        # Non-fixture commands keep the inherited environment (env=None).
        self.assertIsNone(kinds[2][2])
        self.assertIsNone(kinds[3][2])

    def test_an_explicit_env_is_extended_not_replaced(self):
        captured = []
        deps = self._deps(captured)
        deps.runner.run(["python3", "-m", "m3_traffic", "serve"],
                        timeout=5, env={"PYTHONPATH": "/keep", "X": "1"})
        env = captured[0][2]
        self.assertEqual(env["PYTHONPATH"], "/harness" + os.pathsep + "/keep")
        self.assertEqual(env["X"], "1")

    def test_the_default_harness_dir_is_the_module_directory(self):
        deps = runtime.production_deps(token=TOKEN, probe_tool="/frozen/probe",
                                       seams={"runner": lambda a, **k: None,
                                              "spawn": lambda a, **k: None})
        self.assertEqual(deps.runner.harness_dir, HARNESS_DIR)
        overridden = runtime.production_deps(
            token=TOKEN, probe_tool="/frozen/probe",
            seams={"runner": lambda a, **k: None,
                   "spawn": lambda a, **k: None,
                   "harness_dir": "/elsewhere"})
        self.assertEqual(overridden.runner.harness_dir, "/elsewhere")


class _Handle:
    pid = 4242

    def __init__(self):
        self.signals = []

    def wait(self, timeout=None):
        return 0

    def terminate(self):
        self.signals.append("TERM")

    def kill(self):
        self.signals.append("KILL")


class RealRuntimeChildren(unittest.TestCase):
    """The echo server, collector and client spawns all carry the env."""

    def _runtime_with_capture(self, root):
        world = r3.World(root)
        src, pins = r3._fake_artifacts(root)
        host_pins = {name: {"path": f"{src}/{entry['relname']}",
                            "sha256": entry["sha256"]}
                     for name, entry in pins.items()}
        captured = []
        original_run, original_spawn = world.run, world.spawn

        def run(argv, **kw):
            captured.append(("run", [str(a) for a in argv], kw.get("env")))
            return original_run(argv, **kw)

        def spawn(argv, **kw):
            captured.append(("spawn", [str(a) for a in argv], kw.get("env")))
            return original_spawn(argv, **kw)

        world.run, world.spawn = run, spawn
        deps = r3.build_deps(world, root, host_pins=host_pins)
        rt = r3.build_runtime(world, deps, root)
        rt._artifact_source_dir = src
        rt._frozen_pins = pins
        return world, deps, rt, captured

    def test_every_fixture_child_of_a_real_case_carries_the_env(self):
        root = Path(tempfile.mkdtemp(prefix="m3-r11-rt-"))
        world, deps, rt, seen = self._runtime_with_capture(root)
        result = runner.run_case("saturation-baseline", rt, token=r3.TOKEN,
                                 run_id="m3-run-1", sequence_base=0)
        self.assertNotIn("case_exception",
                         {g["name"] for g in result["gates"]})
        shapes = {"serve": None, "client": None, "collector": None}
        for kind, argv, env in seen:
            joined = " ".join(argv)
            if "-m m3_traffic serve" in joined:
                shapes["serve"] = env
            elif "-m m3_traffic client" in joined:
                shapes["client"] = env
            elif "-m m3_collector" in joined:
                shapes["collector"] = env
        for name, env in shapes.items():
            self.assertIsNotNone(env, f"{name} spawn carried no env")
            self.assertEqual(env["PYTHONPATH"].split(os.pathsep)[0],
                             HARNESS_DIR, name)


# --- D2: identity is recorded after the namespace exec settles -------------

class IdentitySequence:
    """A scripted identity reader: one entry per read, last entry repeats."""

    def __init__(self, entries):
        self.entries = list(entries)
        self.reads = 0

    def __call__(self, pid):
        index = min(self.reads, len(self.entries) - 1)
        self.reads += 1
        value = self.entries[index]
        return dict(value) if value is not None else None


class FakeRunner:
    def __init__(self):
        self.spawns = []
        self.results = {}

    def run(self, argv, *, timeout, stdin=None, env=None, cwd=None):
        key = tuple(argv)
        return self.results.get(key, process.CommandResult(
            argv=tuple(argv), returncode=0))

    def spawn(self, argv, *, stdin=None, env=None, cwd=None):
        self.spawns.append({"argv": list(argv), "env": env, "cwd": cwd})
        return _Handle()


PRE_EXEC = {"pid": 4242, "starttime": "108729260", "exe": "/usr/bin/ip",
            "netns_inode": 4026531840}
POST_EXEC = {"pid": 4242, "starttime": "108729260",
             "exe": "/usr/bin/python3", "netns_inode": 4026532000}


class IdentityStabilization(unittest.TestCase):
    def _manager(self, identity, *, sleeps=None):
        clock = {"now": 0.0}

        def sleep(seconds):
            clock["now"] += seconds
            if sleeps is not None:
                sleeps.append(seconds)

        return process.ProcessManager(
            FakeRunner(), identity=identity, clock=lambda: clock["now"],
            sleep=sleep,
            # Fixed positive baseline so the exec proof is host-independent.
            harness_netns_inode=lambda: PRE_EXEC["netns_inode"]), clock

    def test_the_record_carries_the_pre_exec_and_the_stable_identity(self):
        manager, _clock = self._manager(
            IdentitySequence([PRE_EXEC, PRE_EXEC, POST_EXEC, POST_EXEC]))
        started = manager.start(process.netns_argv(
            "labns", ["python3", "-m", "m3_traffic", "serve"]))
        self.assertEqual(started["spawn_identity"]["exe"], "/usr/bin/ip")
        self.assertEqual(started["identity"]["exe"], "/usr/bin/python3")
        self.assertEqual(started["identity"]["netns_inode"], 4026532000)
        self.assertIs(started["identity_stabilized"], True)
        self.assertTrue(manager.alive(started))
        verdict = manager.stop(started, timeout=1.0)
        self.assertTrue(verdict["ok"], verdict)

    def test_a_child_that_dies_before_stabilization_fails_closed(self):
        manager, _clock = self._manager(IdentitySequence([PRE_EXEC, None]))
        started = manager.start(["python3", "-m", "m3_traffic", "serve"])
        self.assertEqual(started["spawn_identity"]["exe"], "/usr/bin/ip")
        self.assertIsNone(started["identity"])
        self.assertIs(started["identity_stabilized"], False)
        self.assertIs(started["identity_lost"], True)
        self.assertFalse(manager.alive(started))
        verdict = manager.stop(started, timeout=1.0)
        self.assertFalse(verdict["ok"])
        self.assertEqual(verdict["reason"], "identity_not_stabilized")
        self.assertEqual(started["handle"].signals, [])

    def test_a_later_genuine_change_is_still_detected(self):
        manager, _clock = self._manager(
            IdentitySequence([POST_EXEC, POST_EXEC]))
        started = manager.start(["python3", "-m", "m3_traffic", "serve"])
        self.assertTrue(manager.alive(started))
        # A different process reused the pid.
        manager._identity = lambda pid: {**POST_EXEC, "starttime": "9"}
        self.assertFalse(manager.alive(started))
        verdict = manager.stop(started, timeout=1.0)
        self.assertFalse(verdict["ok"])
        self.assertEqual(verdict["reason"], "identity_changed")
        self.assertEqual(verdict["recorded_identity"]["exe"],
                         "/usr/bin/python3")
        self.assertEqual(verdict["observed_identity"]["starttime"], "9")

    def test_an_exec_after_stabilization_is_still_detected(self):
        manager, _clock = self._manager(
            IdentitySequence([POST_EXEC, POST_EXEC]))
        started = manager.start(["python3", "-m", "m3_traffic", "serve"])
        # The child exec'd again on its own: same starttime, new exe/netns.
        manager._identity = lambda pid: {**POST_EXEC,
                                         "exe": "/usr/bin/bash",
                                         "netns_inode": 1}
        verdict = manager.stop(started, timeout=1.0)
        self.assertEqual(verdict["reason"], "identity_changed")
        self.assertEqual(verdict["observed_identity"]["exe"], "/usr/bin/bash")

    def test_the_stabilization_wait_is_bounded(self):
        sleeps = []
        counter = {"n": 0}

        def identity(pid):
            counter["n"] += 1
            return {**POST_EXEC, "starttime": str(counter["n"])}

        manager, _clock = self._manager(identity, sleeps=sleeps)
        started = manager.start(["python3", "-m", "m3_traffic", "serve"])
        # B1 (round 12): the cap/timeout path fails closed — no last-seen
        # identity is recorded, and the reason says why.
        self.assertIsNone(started["identity"])
        self.assertIs(started["identity_lost"], True)
        self.assertIs(started["identity_stabilized"], False)
        self.assertEqual(started["identity_reason"],
                         "identity_settle_timeout")
        self.assertLessEqual(sum(sleeps),
                             process.IDENTITY_STABILIZE_TIMEOUT + 1e-6)
        self.assertLessEqual(len(sleeps),
                             int(process.IDENTITY_STABILIZE_TIMEOUT
                                 / process.IDENTITY_POLL_SECONDS) + 1)

    def test_the_comparison_semantics_are_not_widened(self):
        same = dict(POST_EXEC)
        self.assertTrue(evidence.same_process(POST_EXEC, same))
        for field, value in (("starttime", "1"), ("exe", "/x"),
                             ("netns_inode", 1), ("pid", 1)):
            with self.subTest(field=field):
                other = {**POST_EXEC, field: value}
                self.assertFalse(evidence.same_process(POST_EXEC, other))
        self.assertFalse(evidence.same_process(None, POST_EXEC))


class CleanupIdentityReport(unittest.TestCase):
    def test_cleanup_reports_the_stable_identity_and_the_spawn_identity(self):
        root = Path(tempfile.mkdtemp(prefix="m3-r11-clean-"))
        world, deps, rt = r3.make_runtime(root)
        rt.prepare_lab(case="saturation-baseline", token=r3.TOKEN,
                       sequence_base=0)
        record = rt._start_echo_server()
        self.assertIn("spawn_identity", record)
        self.assertIn("identity", record)
        cleanup = rt.cleanup(case="saturation-baseline", token=r3.TOKEN)
        verify = cleanup["verify"]
        self.assertIn("owned_pids_before", verify)
        self.assertIn("owned_pids_spawn_identity", verify)
        self.assertEqual(len(verify["owned_pids_spawn_identity"]),
                         len(verify["owned_pids_before"]))


# --- D3: the owned /run/netns mount is removed and reported ----------------

class _NetnsFs:
    def __init__(self, *, exists, entries=()):
        self.exists = exists
        self.entries = list(entries)

    def path_exists(self, path):
        return self.exists and path == RUN_NETNS

    def listdir(self, path):
        if path != RUN_NETNS:
            raise FileNotFoundError(path)
        return list(self.entries)


class _LabRunner:
    def __init__(self, *, umount_rc=0):
        self.calls = []
        self.umount_rc = umount_rc

    def run(self, argv, *, timeout, stdin=None, env=None, cwd=None):
        argv = [str(item) for item in argv]
        self.calls.append(argv)
        out = ""
        rc = 0
        if argv[:3] == ["ip", "netns", "list"]:
            names = labnet.namespace_names(TOKEN)
            out = f"{names['server']}\n{names['client']}\n"
        if argv[:1] == ["umount"]:
            rc = self.umount_rc
        return process.CommandResult(argv=tuple(argv), returncode=rc,
                                     stdout=out)


class RunNetnsTeardown(unittest.TestCase):
    def _net(self, fs, lab_runner):
        def stat(path):
            class Info:
                st_ino = 111 if path == "/proc/self/ns/net" else 222
            return Info()

        def reader(path):
            if path == "/proc/self/cgroup":
                return "0::/system.slice/hydra-m3-harness.scope\n"
            if path.endswith("/cgroup.controllers"):
                return "+memory +cpu\n"
            if path.endswith("/cgroup.subtree_control"):
                return "+memory +cpu\n"
            return None

        return labnet.LabNet(
            runner=lab_runner,
            writer=lambda path, text: None,
            reader=reader,
            makedirs=lambda path, exist_ok=False: None,
            confirm=lambda argv, code: code == 0,
            stat=stat, getpid=lambda: 4242,
            exists=fs.path_exists, listdir=fs.listdir)

    def test_an_empty_owned_run_netns_mount_is_unmounted_and_removed(self):
        fs = _NetnsFs(exists=False)
        lab_runner = _LabRunner()
        removed = []

        def rmdir(path):
            removed.append(path)

        net = self._net(fs, lab_runner)
        created = net.create(TOKEN, memory_max=2 * 1024 ** 3, swap_max=0,
                             cpu_max=200000)
        self.assertTrue(created["ok"], created)
        self.assertIs(created["run_netns_preexisting"], False)
        # After teardown the mount is present and empty.
        fs.exists = True
        fs.entries = []
        with mock.patch.object(labnet.os, "rmdir", rmdir):
            destroyed = net.destroy(TOKEN, created["scope"])
        self.assertIn(["umount", RUN_NETNS], lab_runner.calls)
        report = destroyed["run_netns"]
        self.assertIs(report["unmounted"], True)
        self.assertIs(report["removed"], True)
        self.assertTrue(destroyed["ok"], destroyed)

    def test_a_preexisting_run_netns_mount_is_left_alone(self):
        fs = _NetnsFs(exists=True, entries=[])
        lab_runner = _LabRunner()
        net = self._net(fs, lab_runner)
        created = net.create(TOKEN, memory_max=2 * 1024 ** 3, swap_max=0,
                             cpu_max=200000)
        self.assertIs(created["run_netns_preexisting"], True)
        destroyed = net.destroy(TOKEN, created["scope"])
        self.assertNotIn(["umount", RUN_NETNS], lab_runner.calls)
        report = destroyed["run_netns"]
        self.assertIs(report["unmounted"], False)
        self.assertEqual(report["reason"], "preexisting_mount_left_alone")
        self.assertTrue(destroyed["ok"], destroyed)

    def test_a_non_empty_run_netns_is_not_unmounted(self):
        fs = _NetnsFs(exists=False)
        lab_runner = _LabRunner()
        net = self._net(fs, lab_runner)
        created = net.create(TOKEN, memory_max=2 * 1024 ** 3, swap_max=0,
                             cpu_max=200000)
        fs.exists = True
        fs.entries = ["someone-elses-ns"]
        destroyed = net.destroy(TOKEN, created["scope"])
        self.assertNotIn(["umount", RUN_NETNS], lab_runner.calls)
        report = destroyed["run_netns"]
        self.assertIs(report["unmounted"], False)
        self.assertEqual(report["reason"], "not_empty_foreign_namespaces")
        self.assertEqual(report["entries"], 1)

    def test_a_failed_unmount_fails_cleanup_honestly(self):
        fs = _NetnsFs(exists=False)
        lab_runner = _LabRunner(umount_rc=32)
        net = self._net(fs, lab_runner)
        created = net.create(TOKEN, memory_max=2 * 1024 ** 3, swap_max=0,
                             cpu_max=200000)
        fs.exists = True
        fs.entries = []
        destroyed = net.destroy(TOKEN, created["scope"])
        self.assertFalse(destroyed["ok"], destroyed)
        self.assertEqual(destroyed["reason"], "run_netns_remaining")
        self.assertIs(destroyed["run_netns"]["unmounted"], False)
        self.assertEqual(destroyed["run_netns"]["umount_rc"], 32)

    def test_ownership_unknown_never_touches_the_mount(self):
        fs = _NetnsFs(exists=True, entries=[])
        lab_runner = _LabRunner()
        net = self._net(fs, lab_runner)
        # destroy without create: ownership of /run/netns is unknown.
        destroyed = net.destroy(TOKEN, None)
        self.assertNotIn(["umount", RUN_NETNS], lab_runner.calls)
        self.assertEqual(destroyed["run_netns"]["reason"],
                         "ownership_unknown")
        self.assertTrue(destroyed["ok"], destroyed)


if __name__ == "__main__":
    unittest.main(verbosity=2)
