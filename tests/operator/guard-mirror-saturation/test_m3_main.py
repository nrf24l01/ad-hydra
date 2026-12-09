#!/usr/bin/env python3
"""Tests for the production entrypoint: refusal, dry-run, no bypass flags."""

from __future__ import annotations

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import m3_main as main  # noqa: E402


class Refusals(unittest.TestCase):
    def test_no_mode_is_refused(self):
        code, out = main.main(["--token", "run-1", "--run-id", "r1",
                               "--job-root", "/tmp/job"], geteuid=lambda: 1000)
        self.assertEqual(code, 2)
        self.assertIn("refused", out.lower())

    def test_a_bypass_flag_is_rejected_by_the_parser(self):
        for flag in ("--runtime", "--stub", "--probe-path", "--sha",
                     "--bind", "--connect", "--endpoint", "--url"):
            with self.subTest(flag=flag):
                code, out = main.main(["--token", "run-1", "--run-id", "r1",
                                       "--job-root", "/tmp/job", flag, "x"],
                                      geteuid=lambda: 0)
                self.assertEqual(code, 2)

    def test_execute_requires_root_and_an_operator_token(self):
        code, out = main.main(
            ["--token", "run-1", "--run-id", "r1", "--job-root", "/tmp/job",
             "--execute"],
            geteuid=lambda: 1000, environ={})
        self.assertEqual(code, 2)
        self.assertIn("root", out.lower())

    def test_execute_without_operator_token_is_refused(self):
        code, out = main.main(
            ["--token", "run-1", "--run-id", "r1", "--job-root", "/tmp/job",
             "--execute"],
            geteuid=lambda: 0, environ={})
        self.assertEqual(code, 2)
        self.assertIn("operator", out.lower())


class AllFlag(unittest.TestCase):
    def test_all_and_case_are_mutually_exclusive(self):
        code, out = main.main(
            ["--token", "run-1", "--run-id", "r1", "--job-root", "/tmp/job",
             "--dry-run", "--all", "--case", "saturation-baseline"],
            geteuid=lambda: 0, environ={})
        self.assertEqual(code, 2)

    def test_all_dry_run_lists_the_four_cases(self):
        code, out = main.main(
            ["--token", "run-1", "--run-id", "r1", "--job-root", "/tmp/job",
             "--dry-run", "--all"],
            geteuid=lambda: 0, environ={})
        self.assertEqual(code, 0)
        self.assertIn("saturation-queue-full", out)


class DryRun(unittest.TestCase):
    def test_dry_run_prints_the_plan_and_starts_nothing(self):
        started = []

        def factory(**kwargs):
            started.append(kwargs)
            raise AssertionError("dry-run must not build deps")

        code, out = main.main(
            ["--token", "run-1", "--run-id", "r1", "--job-root", "/tmp/job",
             "--dry-run"],
            geteuid=lambda: 0, environ={}, _deps_factory=factory)
        self.assertEqual(code, 0)
        self.assertIn("dry-run", out.lower())
        self.assertEqual(started, [])

    def test_dry_run_lists_the_four_cases(self):
        code, out = main.main(
            ["--token", "run-1", "--run-id", "r1", "--job-root", "/tmp/job",
             "--dry-run"],
            geteuid=lambda: 0, environ={}, _deps_factory=None)
        self.assertEqual(code, 0)
        for case in ("saturation-baseline", "saturation-queue-full",
                     "saturation-collector-unavailable",
                     "saturation-limits-and-rejection"):
            self.assertIn(case, out)


class FreezeAndPins(unittest.TestCase):
    def test_the_freeze_uses_the_combined_source_manifest(self):
        freeze = main.build_freeze(run_id="r1", job_root="/tmp/job",
                                   opened_at="2026-12-06T10:00:00.000Z")
        self.assertEqual(freeze["case_count"], 4)
        self.assertEqual(len(freeze["source_manifest_sha256"]), 64)

    def test_a_repo_root_override_is_refused_in_production(self):
        with self.assertRaises(RuntimeError):
            main.verify_production_inputs(environ={"HYDRA_REPO_ROOT": "/tmp"})


if __name__ == "__main__":
    unittest.main(verbosity=2)
