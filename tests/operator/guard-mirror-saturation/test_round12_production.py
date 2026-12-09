#!/usr/bin/env python3
"""Round-12 regressions for the round-11 review findings B1/B2/B3.

**B1** — the stabilization cap/timeout path must fail closed: no plausible
"last seen" identity, a typed reason (`identity_settle_timeout`) distinct from
the dead-process branch (`identity_gone`).

**B2** — the accepted identity must be anchored to the spawned kernel process
(same pid + starttime) and, for an `ip netns exec` child, must differ from the
trampoline in `exe` or `netns_inode`. Late exec and death-then-pid-reuse must
never be accepted.

**B3** — an unproven harness identity is a harness-inconclusive NOT RUN, never a
product FAIL: `stop()` reports `identity_not_stabilized` (no signal), cleanup is
classified NOT RUN, the case-2 in-flight gate is NOT RUN, and the case-4 phase-2
restart aborts before starting a second Core. A true `identity_changed` on a
stabilized record stays a FAIL.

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
FOREIGN = {"pid": 4242, "starttime": "999999999", "exe": "/usr/bin/bash",
           "netns_inode": 4026533000}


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
    """A scripted identity reader: the last entry repeats forever."""

    def __init__(self, entries):
        self.entries = list(entries)
        self.reads = 0

    def __call__(self, pid):
        value = self.entries[min(self.reads, len(self.entries) - 1)]
        self.reads += 1
        return dict(value) if value is not None else None


class Timed:
    """A time-aware identity reader: `pre` until `exec_at`, then `post`."""

    def __init__(self, clock, *, exec_at, pre=PRE, post=POST):
        self.clock = clock
        self.exec_at = exec_at
        self.pre = pre
        self.post = post

    def __call__(self, pid):
        value = self.post if self.clock["now"] >= self.exec_at else self.pre
        return dict(value)


def manager(identity):
    clock = {"now": 0.0}

    def sleep(seconds):
        clock["now"] += seconds

    return process.ProcessManager(
        Runner(), identity=identity, clock=lambda: clock["now"],
        sleep=sleep,
        # Fixed positive baseline: the fixture's PRE identity is the harness's
        # own netns, so the trampoline is rejected deterministically.
        harness_netns_inode=lambda: PRE["netns_inode"]), clock


NETNS_ARGV = process.netns_argv(
    "labns", ["/usr/bin/python3", "-m", "m3_traffic", "serve"])
PLAIN_ARGV = ["/usr/bin/python3", "-m", "m3_traffic", "serve"]


# --- B1: the cap/timeout path fails closed --------------------------------

class CapPath(unittest.TestCase):
    def test_the_cap_path_records_no_identity_and_a_typed_reason(self):
        counter = {"n": 0}

        def identity(pid):
            counter["n"] += 1
            return {**POST, "starttime": str(counter["n"])}

        mgr, _clock = manager(identity)
        started = mgr.start(NETNS_ARGV)
        self.assertIsNone(started["identity"])
        self.assertIs(started["identity_lost"], True)
        self.assertIs(started["identity_stabilized"], False)
        self.assertEqual(started["identity_reason"],
                         "identity_settle_timeout")
        self.assertIsNotNone(started["spawn_identity"])
        self.assertLessEqual(started["identity_settle_seconds"], 2.0)

    def test_the_dead_path_reason_is_distinct(self):
        mgr, _clock = manager(Sequence([PRE, None, None]))
        started = mgr.start(NETNS_ARGV)
        self.assertIsNone(started["identity"])
        self.assertIs(started["identity_lost"], True)
        self.assertEqual(started["identity_reason"], "identity_gone")
        self.assertNotEqual(started["identity_reason"],
                            "identity_settle_timeout")


# --- B2: the accepted identity is anchored to the spawned process ---------

class Anchoring(unittest.TestCase):
    def test_a_late_exec_is_never_accepted_as_the_trampoline(self):
        # Both early reads are the trampoline; the exec only lands at 0.5 s.
        holder = {}

        def identity(pid):
            return Timed(holder["clock"], exec_at=0.5)(pid)

        mgr, clock = manager(lambda pid: None)
        holder["clock"] = clock
        mgr._identity = identity
        started = mgr.start(NETNS_ARGV)
        self.assertEqual(started["spawn_identity"]["exe"], "/usr/bin/ip")
        self.assertEqual(started["identity"]["exe"], "/usr/bin/python3")
        self.assertEqual(started["identity"]["netns_inode"], 4026532000)
        self.assertIs(started["identity_stabilized"], True)
        self.assertGreaterEqual(started["identity_settle_seconds"], 0.5)

    def test_a_death_then_pid_reuse_is_never_accepted(self):
        mgr, _clock = manager(
            Sequence([PRE, None, FOREIGN, FOREIGN, FOREIGN]))
        started = mgr.start(NETNS_ARGV)
        self.assertIsNone(started["identity"])
        self.assertIs(started["identity_lost"], True)
        self.assertIs(started["identity_stabilized"], False)
        self.assertEqual(started["identity_reason"],
                         "identity_settle_timeout")
        self.assertFalse(mgr.alive(started))
        verdict = mgr.stop(started)
        self.assertEqual(verdict["reason"], "identity_not_stabilized")
        self.assertEqual(started["handle"].signals, [])

    def test_a_plain_fixture_child_without_exec_stabilizes_normally(self):
        mgr, _clock = manager(Sequence([POST, POST]))
        started = mgr.start(PLAIN_ARGV)
        self.assertIs(started["identity_stabilized"], True)
        self.assertEqual(started["identity_reason"], "ok")
        self.assertEqual(started["identity"]["exe"], "/usr/bin/python3")
        self.assertTrue(mgr.alive(started))

    def test_the_netns_shape_is_detected_exactly(self):
        # Round 13 (N3) inverted this pin: any `ip` argv now requires the exec
        # proof, so a future absolute-path or `-n` form cannot silently drop it.
        self.assertTrue(process.is_netns_exec_argv(NETNS_ARGV))
        self.assertFalse(process.is_netns_exec_argv(PLAIN_ARGV))
        self.assertTrue(process.is_netns_exec_argv(["ip", "netns", "list"]))
        self.assertTrue(process.is_netns_exec_argv(["ip", "netns"]))
        self.assertTrue(process.is_netns_exec_argv(
            ["/usr/bin/ip", "netns", "exec", "ns", "true"]))


# --- B3: an unproven identity is harness-inconclusive, not a product FAIL --

class StopClassification(unittest.TestCase):
    def test_stop_on_an_unstabilized_record_is_not_a_change(self):
        mgr, _clock = manager(lambda pid: dict(POST))
        handle = Handle()
        record = {"pid": 4242, "handle": handle, "spawn_identity": PRE,
                  "identity": PRE, "identity_stabilized": False,
                  "identity_lost": False,
                  "identity_reason": "identity_settle_timeout"}
        verdict = mgr.stop(record)
        self.assertFalse(verdict["ok"])
        self.assertEqual(verdict["reason"], "identity_not_stabilized")
        self.assertNotEqual(verdict["reason"], "identity_changed")
        self.assertEqual(verdict["identity_reason"],
                         "identity_settle_timeout")
        self.assertEqual(handle.signals, [])

    def test_stop_on_a_lost_record_is_not_a_change(self):
        mgr, _clock = manager(lambda pid: dict(FOREIGN))
        handle = Handle()
        record = {"pid": 4242, "handle": handle, "spawn_identity": PRE,
                  "identity": None, "identity_stabilized": False,
                  "identity_lost": True, "identity_reason": "identity_gone"}
        verdict = mgr.stop(record)
        self.assertEqual(verdict["reason"], "identity_not_stabilized")
        self.assertEqual(handle.signals, [])

    def test_a_true_change_on_a_stabilized_record_still_fails(self):
        mgr, _clock = manager(Sequence([POST, POST]))
        started = mgr.start(PLAIN_ARGV)
        mgr._identity = lambda pid: dict(FOREIGN)
        verdict = mgr.stop(started)
        self.assertEqual(verdict["reason"], "identity_changed")
        self.assertEqual(verdict["recorded_identity"]["exe"],
                         "/usr/bin/python3")
        self.assertEqual(verdict["observed_identity"]["starttime"],
                         "999999999")


def gate_of(gates, name):
    return next(item for item in gates if item["name"] == name)


class CleanupClassification(unittest.TestCase):
    def _case(self, stop_all, root):
        _world, deps, rt = r3.make_runtime(root)
        deps.process.stop_all = stop_all
        result = runner.run_case("saturation-baseline", rt, token=r3.TOKEN,
                                 run_id="m3-run-1", sequence_base=0)
        return rt, result

    def test_an_unstabilized_stop_is_cleanup_not_run(self):
        root = Path(tempfile.mkdtemp(prefix="m3-r12-b3-"))

        def stop_all(records, **kw):
            return {"ok": False, "results": [{
                "ok": False, "reason": "identity_not_stabilized", "pid": 1,
                "identity_stabilized": False, "identity_lost": True}]}

        rt, result = self._case(stop_all, root)
        gate = gate_of(result["gates"], "cleanup_verified")
        self.assertEqual(gate["status"], runner.NOT_RUN, gate)
        self.assertEqual(gate["detail"].get("not_run_reason"),
                         "identity_not_stabilized")
        self.assertEqual(result["verdict"], runner.NOT_RUN,
                         (result["verdict"],
                          [(g["name"], g["status"]) for g in result["gates"]]))

    def test_a_true_identity_change_is_still_cleanup_fail(self):
        root = Path(tempfile.mkdtemp(prefix="m3-r12-b3-"))

        def stop_all(records, **kw):
            return {"ok": False, "results": [{
                "ok": False, "reason": "identity_changed", "pid": 1}]}

        _rt, result = self._case(stop_all, root)
        gate = gate_of(result["gates"], "cleanup_verified")
        self.assertEqual(gate["status"], runner.FAIL, gate)


class InFlightClassification(unittest.TestCase):
    def test_an_unproven_identity_does_not_fail_the_in_flight_gate(self):
        root = Path(tempfile.mkdtemp(prefix="m3-r12-b3-"))
        _world, deps, rt = r3.make_runtime(root)
        original = rt._start_continuous_client

        def start_client(*args, **kwargs):
            record = original(*args, **kwargs)
            record["identity_stabilized"] = False
            record["identity_lost"] = False
            record["identity_reason"] = "identity_settle_timeout"
            return record

        rt._start_continuous_client = start_client
        deps.process.alive = lambda record: False
        result = runner.run_case("saturation-queue-full", rt, token=r3.TOKEN,
                                 run_id="m3-run-1", sequence_base=20)
        gate = gate_of(result["gates"], "core_stopped_during_traffic")
        self.assertEqual(gate["status"], runner.NOT_RUN, gate)
        self.assertEqual(gate["detail"].get("reason"),
                         "identity_not_stabilized")
        self.assertIsNot(gate["status"], runner.PASS)


class Phase2Restart(unittest.TestCase):
    def test_an_unstabilized_core_stop_aborts_before_a_second_core(self):
        root = Path(tempfile.mkdtemp(prefix="m3-r12-b3-"))
        world, deps, rt = r3.make_runtime(root)
        original = deps.process.stop

        def stop(record, **kwargs):
            if record is getattr(rt, "_core_process", None):
                return {"ok": False, "reason": "identity_not_stabilized",
                        "pid": record.get("pid"),
                        "identity_stabilized": False}
            return original(record, **kwargs)

        deps.process.stop = stop
        result = runner.run_case("saturation-limits-and-rejection", rt,
                                 token=r3.TOKEN, run_id="m3-run-1",
                                 sequence_base=60)
        gate = gate_of(result["gates"], "case_exception")
        self.assertEqual(gate["status"], runner.NOT_RUN, gate)
        self.assertIs(gate["detail"].get("harness_inconclusive"), True)
        self.assertEqual(gate["detail"].get("reason_code"),
                         "identity_not_stabilized")
        core_spawns = [argv for argv in world.spawned
                       if argv and str(argv[0]) == rt._core_bin]
        self.assertEqual(len(core_spawns), 1,
                         f"a second Core was started: {core_spawns}")
        self.assertEqual(result["verdict"], runner.NOT_RUN)


if __name__ == "__main__":
    unittest.main(verbosity=2)
