#!/usr/bin/env python3
"""Real-component runtime tests (round 2, re-pointed to the round-3 harness).

These exercise the REAL ``ProductionRuntime``/``production_deps`` chain with only
lowest-level effects mocked, via the round-3 ``World``/``build_deps`` helpers.
They are kept for continuity with the round-2 coverage; the round-3 file adds
the full ``run_case`` entry-point tests.
"""

from __future__ import annotations

import os
import sys
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import test_round3_production as r3  # noqa: E402

TOKEN = r3.TOKEN
UUID = r3.UUID
World = r3.World
_make_audit_db = r3._make_audit_db


def build_world(root: Path):
    world, deps, _rt = r3.make_runtime(root)
    return world, deps, deps.process, deps.probe


def make_runtime(world, deps, root: Path, *, require_probe=True):
    rt = r3.build_runtime(world, deps, root)
    src, pins = r3._fake_artifacts(root)
    rt._artifact_source_dir = src
    rt._frozen_pins = pins
    return rt


class RealBaseline(unittest.TestCase):
    def test_baseline_runs_the_real_call_chain(self):
        import tempfile
        import m3_runner as runner
        root = Path(tempfile.mkdtemp(prefix="m3-rt2-"))
        world, deps, rt = r3.make_runtime(root)
        result = runner.run_case("saturation-baseline", rt, token=TOKEN,
                                 run_id="m3-run-1", sequence_base=0)
        names = {g["name"] for g in result["gates"]}
        self.assertNotIn("case_exception", names)
        probe_calls = [a for a in world.calls
                       if a and a[0].endswith("guard-mirror-status-probe")]
        self.assertTrue(probe_calls)

    def test_export_works_with_dead_core_cached_actor(self):
        import tempfile
        import m3_runner as runner
        root = Path(tempfile.mkdtemp(prefix="m3-rt2-"))
        world, deps, rt = r3.make_runtime(root)
        runner.run_case("saturation-baseline", rt, token=TOKEN,
                        run_id="m3-run-1", sequence_base=0)
        deps.api_factory = lambda *a, **k: (_ for _ in ()).throw(
            AssertionError("export must not call the API"))
        exported = rt.export_evidence(case="saturation-baseline", token=TOKEN)
        self.assertTrue(exported["ok"])

    def test_cleanup_removes_db_key_and_keeps_evidence(self):
        import tempfile
        import m3_runner as runner
        root = Path(tempfile.mkdtemp(prefix="m3-rt2-"))
        world, deps, rt = r3.make_runtime(root)
        runner.run_case("saturation-baseline", rt, token=TOKEN,
                        run_id="m3-run-1", sequence_base=0)
        self.assertFalse(Path(rt._db()).exists())
        self.assertFalse(Path(rt._key()).exists())
        self.assertTrue(Path(rt.evidence_root()).is_dir())


class SequenceBudget(unittest.TestCase):
    def test_unique_global_sequences(self):
        import m3_sequencer
        alloc = m3_sequencer.SequenceAllocator()
        values = [alloc.next() for _ in range(5)]
        self.assertEqual(len(set(values)), 5)
        self.assertEqual(values, sorted(values))

    def test_exhaustion_refuses(self):
        import m3_sequencer
        alloc = m3_sequencer.SequenceAllocator(start=998, budget=1)
        alloc.next()
        with self.assertRaises(m3_sequencer.SequenceExhausted):
            alloc.next()


if __name__ == "__main__":
    unittest.main(verbosity=2)