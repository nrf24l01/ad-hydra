#!/usr/bin/env python3
"""C4: the collector CLI must select an explicit profile, not default to no-read."""

from __future__ import annotations

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import m3_collector as collector  # noqa: E402

TOKEN = "run-20261206"
BASE = f"/root/hydra-mirror-saturation-{TOKEN}/collector"


class ProfileCli(unittest.TestCase):
    def _args(self, *extra):
        return [
            "--socket", f"{BASE}/collector.sock",
            "--stats", f"{BASE}/stats.json",
            "--release", f"{BASE}/release",
            *extra,
        ]

    def test_no_profile_is_refused(self):
        with self.assertRaises(SystemExit):
            collector.parse_args(self._args())

    def test_metadata_only_selects_a_reading_profile(self):
        config = collector.parse_args(self._args("--metadata-only"))
        self.assertFalse(config.no_read)
        self.assertTrue(config.metadata_only)

    def test_no_read_selects_the_backpressure_profile(self):
        config = collector.parse_args(self._args("--no-read"))
        self.assertTrue(config.no_read)
        self.assertTrue(config.metadata_only)

    def test_both_profiles_together_are_refused(self):
        with self.assertRaises(SystemExit):
            collector.parse_args(self._args("--metadata-only", "--no-read"))

    def test_the_metadata_profile_is_metadata_only(self):
        config = collector.parse_args(self._args("--metadata-only"))
        config.validate()
        self.assertFalse(config.no_read)


if __name__ == "__main__":
    unittest.main(verbosity=2)
