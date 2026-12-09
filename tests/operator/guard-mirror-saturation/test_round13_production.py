#!/usr/bin/env python3
"""Round-13 regressions for the round-12 review findings R1/N1/N2/N3/N6.

**R1** — case 2 (`saturation-queue-full`) restarted Core unconditionally after an
unproven Core stop, so a harness identity failure could become a product FAIL (or
a second Core on the same DB/socket). The restart is now gated on the *Core*
stop result, mirroring the case-4 guard.

**N1** — the exec proof compared against a sampled first read, which is racy: a
descheduled parent can make the first read already post-exec, and every healthy
netns child then times out. The proof is now positive — the accepted identity's
`netns_inode` must differ from the harness's own `/proc/self/ns/net` inode.

**N2** — a fast-dying child (zombie) yields two identical reads with `exe: None`
and was accepted as stabilized, later surfacing as a product FAIL. Acceptance now
requires a non-None `exe`.

**N3** — `is_netns_exec_argv` failed open for an `ip` argv whose literal
three-word prefix did not match (absolute path / `-n` form), silently dropping
`require_exec`. Any `ip` argv now requires the exec proof.

Only mocked effects are used; no runtime, namespace, cgroup, mount, container or
network operation is performed.
"""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import m3_process as process  # noqa: E402
import m3_runner as runner  # noqa: E402
import test_round3_production as r3  # noqa: E402

TOKEN = r3.TOKEN
PRE = {"pid": 4242, "starttime": "108729260", "exe": "/usr/bin/ip",
       "netns_inode": 4026531840}
POST = {"pid": 4242, "starttime": "108729260", "exe": "/usr/bin/python3",
        "netns_inode": 4026532000}
HARNESS_NETNS = 4026531840
NETNS_ARGV = process.netns_argv(
    "labns", ["/usr/bin/python3", "-m", "m3_traffic", "serve"])
PLAIN_ARGV = ["/usr/bin/python3", "-m", "m3_traffic", "serve"]


class Handle:
    def __init__(self):
        self.pid = 4242
        self.signals = []

    def wait(self, timeout=None):
        return 0

    def terminate(self):
        self.signals.append("TERM")

    def kill(self):
        self.signals.append("KILL")


class Runner:
    def spawn(self, argv, *, stdin=None, env=None, cwd=None):
        return Handle()


class Sequence:
    def __init__(self, entries):
        self.entries = list(entries)
        self.reads = 0

    def __call__(self, pid):
        value = self.entries[min(self.reads, len(self.entries) - 1)]
        self.reads += 1
        return dict(value) if value is not None else None


def manager(identity, *, harness_netns=HARNESS_NETNS):
    clock = {"now": 0.0}

    def sleep(seconds):
        clock["now"] += seconds

    kwargs = {"identity": identity, "clock": lambda: clock["now"],
              "sleep": sleep, "harness_netns_inode": (lambda: harness_netns)}
    try:
        return process.ProcessManager(Runner(), **kwargs), clock
    except TypeError:
        # Only for the pre-round-13 bytes: the seam does not exist there, and
        # dropping it lets the test fail on the *behaviour* it targets.
        kwargs.pop("harness_netns_inode")
        return process.ProcessManager(Runner(), **kwargs), clock


def gate_of(gates, name):
    return next(item for item in gates if item["name"] == name)


# --- R1: case 2 never restarts Core after an unproven stop ----------------

class QueueFullCoreStop(unittest.TestCase):
    def _case(self, stop_result):
        root = Path(tempfile.mkdtemp(prefix="m3-r13-r1-"))
        world, deps, rt = r3.make_runtime(root)
        original = deps.process.stop

        def stop(record, **kwargs):
            if record is getattr(rt, "_core_process", None):
                return dict(stop_result, pid=record.get("pid"))
            return original(record, **kwargs)

        deps.process.stop = stop
        result = runner.run_case("saturation-queue-full", rt, token=TOKEN,
                                 run_id="m3-run-1", sequence_base=20)
        cores = [argv for argv in world.spawned
                 if argv and str(argv[0]) == rt._core_bin]
        return result, cores

    def test_an_unproven_core_stop_aborts_before_a_second_core(self):
        result, cores = self._case({"ok": False,
                                    "reason": "identity_not_stabilized"})
        gate = gate_of(result["gates"], "case_exception")
        self.assertEqual(gate["status"], runner.NOT_RUN, gate)
        self.assertIs(gate["detail"].get("harness_inconclusive"), True)
        self.assertEqual(gate["detail"].get("reason_code"),
                         "identity_not_stabilized")
        self.assertEqual(len(cores), 1, f"a second Core was started: {cores}")
        self.assertEqual(result["verdict"], runner.NOT_RUN)

    def test_another_core_stop_failure_stays_a_fail(self):
        result, cores = self._case({"ok": False, "reason": "identity_changed"})
        gate = gate_of(result["gates"], "case_exception")
        self.assertEqual(gate["status"], runner.FAIL, gate)
        self.assertIs(gate["detail"].get("harness_inconclusive"), False)
        self.assertEqual(len(cores), 1, f"a second Core was started: {cores}")
        self.assertEqual(result["verdict"], runner.FAIL)


# --- N1: the exec proof is positive, not baseline-sampled -----------------

class PositiveExecProof(unittest.TestCase):
    def test_a_first_read_that_is_already_post_exec_stabilizes(self):
        """The N1 race: the harness never sees the trampoline identity."""
        mgr, _clock = manager(Sequence([POST, POST]))
        started = mgr.start(NETNS_ARGV)
        self.assertIs(started["identity_stabilized"], True)
        self.assertEqual(started["identity_reason"], "ok")
        self.assertEqual(started["identity"]["netns_inode"],
                         POST["netns_inode"])
        self.assertEqual(started["spawn_identity"]["netns_inode"],
                         POST["netns_inode"])
        self.assertTrue(mgr.alive(started))

    def test_a_late_exec_still_stabilizes(self):
        mgr, _clock = manager(Sequence([PRE, PRE, POST, POST]))
        started = mgr.start(NETNS_ARGV)
        self.assertIs(started["identity_stabilized"], True)
        self.assertEqual(started["identity"]["exe"], "/usr/bin/python3")

    def test_a_child_still_in_the_harness_netns_is_not_accepted(self):
        inside = {**POST, "netns_inode": HARNESS_NETNS}
        mgr, _clock = manager(Sequence([PRE, inside, inside, inside]))
        started = mgr.start(NETNS_ARGV)
        self.assertIsNone(started["identity"])
        self.assertIs(started["identity_lost"], True)
        self.assertEqual(started["identity_reason"],
                         "identity_settle_timeout")

    def test_an_unreadable_harness_netns_fails_closed(self):
        mgr, _clock = manager(Sequence([PRE, POST, POST]),
                              harness_netns=None)
        started = mgr.start(NETNS_ARGV)
        self.assertIsNone(started["identity"])
        self.assertIs(started["identity_stabilized"], False)
        self.assertIs(started["identity_lost"], True)
        self.assertEqual(started["identity_reason"],
                         "identity_settle_timeout")
        self.assertEqual(started["identity_settle_seconds"], 0.0)

    def test_a_plain_child_needs_no_netns_proof(self):
        mgr, _clock = manager(Sequence([POST, POST]), harness_netns=None)
        started = mgr.start(PLAIN_ARGV)
        self.assertIs(started["identity_stabilized"], True)
        self.assertEqual(started["identity_reason"], "ok")


# --- N2: an accepted identity must have a readable exe --------------------

class ExecutableReadable(unittest.TestCase):
    def test_a_zombie_like_child_is_never_stabilized(self):
        zombie = {**POST, "exe": None, "netns_inode": None}
        mgr, _clock = manager(Sequence([PRE, zombie, zombie, zombie]))
        started = mgr.start(NETNS_ARGV)
        self.assertIsNone(started["identity"])
        self.assertIs(started["identity_stabilized"], False)
        self.assertIs(started["identity_lost"], True)
        self.assertEqual(started["identity_reason"],
                         "identity_settle_timeout")

    def test_a_plain_child_without_a_readable_exe_is_rejected(self):
        zombie = {**POST, "exe": None}
        mgr, _clock = manager(Sequence([zombie, zombie, zombie]))
        started = mgr.start(PLAIN_ARGV)
        self.assertIsNone(started["identity"])
        self.assertEqual(started["identity_reason"],
                         "identity_settle_timeout")

    def test_a_healthy_plain_child_still_stabilizes(self):
        mgr, _clock = manager(Sequence([POST, POST]))
        started = mgr.start(PLAIN_ARGV)
        self.assertIs(started["identity_stabilized"], True)
        self.assertEqual(started["identity"]["exe"], "/usr/bin/python3")


# --- N3: an `ip` argv always requires the exec proof ---------------------

class NetnsShapeFailClosed(unittest.TestCase):
    def test_the_documented_shape_is_detected(self):
        self.assertTrue(process.is_netns_exec_argv(NETNS_ARGV))

    def test_an_absolute_path_ip_is_treated_as_netns(self):
        self.assertTrue(process.is_netns_exec_argv(
            ["/usr/sbin/ip", "netns", "exec", "labns", "python3", "-m",
             "m3_traffic"]))
        self.assertTrue(process.is_netns_exec_argv(
            ["/usr/bin/ip", "netns", "exec", "labns", "true"]))

    def test_any_ip_argv_fails_closed_to_requiring_the_proof(self):
        # A future `ip -n <ns> exec …` or `ip netns list` argv must not
        # silently drop require_exec.
        self.assertTrue(process.is_netns_exec_argv(
            ["ip", "-n", "labns", "exec", "true"]))
        self.assertTrue(process.is_netns_exec_argv(["ip", "netns", "list"]))
        self.assertTrue(process.is_netns_exec_argv(["ip", "netns"]))

    def test_non_ip_argvs_do_not_require_the_proof(self):
        self.assertFalse(process.is_netns_exec_argv(PLAIN_ARGV))
        self.assertFalse(process.is_netns_exec_argv(
            ["/lab/bin/hydra-guard", "--config", "g.toml"]))
        self.assertFalse(process.is_netns_exec_argv([]))

    def test_an_absolute_path_ip_child_gets_the_exec_proof(self):
        # require_exec applies, so an unchanged netns inode is rejected.
        inside = {**POST, "netns_inode": HARNESS_NETNS}
        mgr, _clock = manager(Sequence([PRE, inside, inside, inside]))
        started = mgr.start(["/usr/sbin/ip", "netns", "exec", "labns",
                             "/usr/bin/python3", "-m", "m3_traffic"])
        self.assertIsNone(started["identity"])
        self.assertEqual(started["identity_reason"],
                         "identity_settle_timeout")


if __name__ == "__main__":
    unittest.main(verbosity=2)
