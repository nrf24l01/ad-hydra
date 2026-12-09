#!/usr/bin/env python3
"""Frozen reuse closure, source manifest and import-boundary tests."""

from __future__ import annotations

import os
import sys
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import m3_contract as contract  # noqa: E402
import m3_frozen  # noqa: E402


class ReuseClosure(unittest.TestCase):
    def test_the_six_reused_helpers_match_their_actual_content_pins(self):
        verdict = m3_frozen.verify_reuse_closure()
        self.assertTrue(verdict["ok"], verdict["problems"])
        self.assertEqual(verdict["count"], 6)
        self.assertEqual(set(verdict["files"]), set(contract.REUSE_FILES))

    def test_the_closure_is_the_minimal_actual_import_closure(self):
        # mirror_api -> mirror_config; collector_frames -> mirror_archive;
        # collector_stats -> stdlib only.
        self.assertEqual(contract.REUSE_FILES["guard-mirror/mirror_config.py"],
                         m3_frozen.sha256_file(
                             m3_frozen.reuse_path(
                                 "guard-mirror/mirror_config.py")))
        self.assertIn("guard-mirror/mirror_api.py", contract.REUSE_FILES)
        self.assertIn("guard-mirror/mirror_archive.py", contract.REUSE_FILES)
        self.assertIn("guard-mirror-collector/collector_frames.py",
                      contract.REUSE_FILES)
        self.assertIn("guard-mirror-collector/collector_stats.py",
                      contract.REUSE_FILES)

    def test_the_source_manifest_counts_actual_files_not_a_historical_number(self):
        own = m3_frozen.harness_source_manifest()
        reused = m3_frozen.reuse_source_manifest()
        combined = m3_frozen.combined_source_manifest()
        self.assertEqual(reused["count"], len(contract.REUSE_FILES))
        self.assertEqual(combined["count"], own["count"] + len(contract.REUSE_FILES))
        self.assertEqual(own["count"], len(m3_frozen.harness_files()))
        self.assertEqual(len(combined["sha256"]), 64)
        self.assertNotEqual(combined["sha256"], "0" * 64)

    def test_no_driver_or_team1_constant_import_exists(self):
        sources = {
            path.name: path.read_text(encoding="utf-8")
            for path in m3_frozen.harness_files()
            if path.suffix == ".py" and not path.name.startswith("test_")
        }
        problems = m3_frozen.forbidden_imports(sources)
        self.assertEqual(problems, [])
        for name, text in sources.items():
            if name == "m3_frozen.py":
                continue  # the static checker itself names the tokens
            self.assertNotIn("guard-team1/lib.sh", text, name)
            self.assertNotIn("runpy.run_path", text, name)

    def test_the_harness_never_imports_the_m2_driver(self):
        for path in m3_frozen.harness_files():
            if path.suffix != ".py" or path.name.startswith("test_"):
                continue
            if path.name == "m3_frozen.py":
                continue  # the static checker itself names the tokens
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("import driver", text, path.name)
            self.assertNotIn("from driver import", text, path.name)
            self.assertNotIn("driver.sh", text, path.name)


class PinsBeforeImport(unittest.TestCase):
    def test_a_drifted_hard_helper_is_recorded_fail_closed(self):
        original = dict(contract.REUSE_FILES)
        try:
            contract.REUSE_FILES[
                "guard-mirror/mirror_config.py"] = "0" * 64
            # A drift is recorded (so preflight can report NOT RUN), not raised at
            # import; production refuses separately in m3_main.
            m3_frozen.ensure_reuse_paths()
            self.assertTrue(any("mirror_config.py" in p
                                for p in m3_frozen.closure_problems()))
        finally:
            contract.REUSE_FILES.clear()
            contract.REUSE_FILES.update(original)
            m3_frozen.ensure_reuse_paths()

    def test_production_rejects_a_repo_root_override(self):
        previous = os.environ.get("HYDRA_REPO_ROOT")
        os.environ["HYDRA_REPO_ROOT"] = "/tmp"
        try:
            with self.assertRaises(RuntimeError):
                m3_frozen.ensure_reuse_paths(production=True)
        finally:
            if previous is None:
                os.environ.pop("HYDRA_REPO_ROOT", None)
            else:
                os.environ["HYDRA_REPO_ROOT"] = previous


class ExecutablePin(unittest.TestCase):
    def test_the_executable_pin_is_present_and_matches(self):
        verdict = m3_frozen.verify_reuse_executables()
        self.assertTrue(verdict["ok"], verdict["problems"])
        self.assertIn("guard-team1/bootstrap_user.py", verdict["files"])

    def test_the_host_snapshot_pin_is_the_reviewed_bytes(self):
        # Re-pinned 2026-12-09 (M3 fix-round8) to the UID-reviewed bytes; see
        # the dated note in m3_contract.REUSE_EXECUTABLES.
        relative = "guard-identity/evidence/host-snapshot.sh"
        self.assertIn(relative, contract.REUSE_EXECUTABLES)
        self.assertEqual(
            contract.REUSE_EXECUTABLES[relative],
            "a41300aa746ec2035cd8a632e604e71d865026b5c4a57eef5d7f92b8af2f7ea8")
        self.assertEqual(m3_frozen.sha256_file(m3_frozen.reuse_path(relative)),
                         contract.REUSE_EXECUTABLES[relative])

    def test_a_tampered_host_snapshot_pin_is_refused(self):
        relative = "guard-identity/evidence/host-snapshot.sh"
        original = contract.REUSE_EXECUTABLES[relative]
        try:
            contract.REUSE_EXECUTABLES[relative] = "0" * 64
            verdict = m3_frozen.verify_reuse_executables()
            self.assertFalse(verdict["ok"])
            self.assertTrue(any("host-snapshot.sh" in p
                                for p in verdict["problems"]))
        finally:
            contract.REUSE_EXECUTABLES[relative] = original
        self.assertTrue(m3_frozen.verify_reuse_executables()["ok"])

    def test_a_tampered_executable_is_refused(self):
        original = dict(contract.REUSE_EXECUTABLES)
        try:
            contract.REUSE_EXECUTABLES["guard-team1/bootstrap_user.py"] = "0" * 64
            verdict = m3_frozen.verify_reuse_executables()
            self.assertFalse(verdict["ok"])
            self.assertTrue(any("bootstrap_user.py" in p
                                for p in verdict["problems"]))
        finally:
            contract.REUSE_EXECUTABLES.clear()
            contract.REUSE_EXECUTABLES.update(original)

    def test_a_missing_executable_is_refused(self):
        original = dict(contract.REUSE_EXECUTABLES)
        try:
            contract.REUSE_EXECUTABLES["guard-team1/absent.py"] = "0" * 64
            verdict = m3_frozen.verify_reuse_executables()
            self.assertFalse(verdict["ok"])
        finally:
            contract.REUSE_EXECUTABLES.clear()
            contract.REUSE_EXECUTABLES.update(original)


class ApprovedToolIdentity(unittest.TestCase):
    def test_the_delivered_tool_is_the_approved_component(self):
        path = Path(contract.PROBE_SOURCE_PATH)
        self.assertTrue(path.exists(),
                        "the approved probe delivery must be present")
        self.assertEqual(m3_frozen.sha256_file(path), contract.PROBE_SHA256)
        self.assertEqual(path.stat().st_size, contract.PROBE_SIZE_BYTES)
        self.assertFalse(path.is_symlink())


if __name__ == "__main__":
    unittest.main(verbosity=2)
