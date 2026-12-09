#!/usr/bin/env python3
"""Tests for the independent acceptance evaluator (reads files, recomputes)."""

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
import m3_frozen  # noqa: E402

TOKEN = "run-20261206"
EXAMPLE = (m3_frozen.repo_root() / "tests" / "operator" /
           "guard-mirror-status-probe" / "examples" / "synthetic-active.json")
DIGEST = "a" * 64


def sample(sequence):
    data = json.loads(EXAMPLE.read_text(encoding="utf-8"))
    data["sequence"] = sequence
    data["provenance"]["probe_binary_sha256"] = contract.PROBE_SHA256
    data["request_socket_path"] = contract.socket_path(TOKEN)
    return data


def build_tree(root: Path, *, runtime_marker="production",
               tamper_sample=False, tamper_binding=False):
    ev = root / Path(contract.evidence_root(TOKEN)).name
    (ev / "artifacts" / "mirror-status").mkdir(parents=True)
    (ev / "raw").mkdir()
    run = {"runtime": runtime_marker, "run_id": "m3-run-1", "token": TOKEN,
           "cases": []}
    manifest = m3_frozen.combined_source_manifest()["sha256"]
    bindings_rows = []
    for index, case in enumerate(contract.CASES):
        base = index * 20
        sample_path = Path(contract.output_path(TOKEN, base))
        rel = Path("artifacts/mirror-status") / f"sample-{base}.json"
        text = json.dumps(sample(base))
        (ev / rel).write_text(text, encoding="utf-8")
        raw_path = ev / "raw" / f"sample-{base}.json"
        raw_path.write_text(text, encoding="utf-8")
        digest = m3_frozen.sha256_file_bytes(text.encode())
        artifacts = {role: digest for role in bindings.REQUIRED_ARTIFACTS}
        if tamper_sample and index == 0:
            (ev / rel).write_text(text.replace('"sequence": 0',
                                               '"sequence": 0 '),
                                  encoding="utf-8")
        binding = bindings.make_binding(
            run_id="m3-run-1", case=case, token=TOKEN, sequence=base,
            observed_at="2026-12-06T10:00:00.000Z",
            source_manifest_sha256=manifest, artifacts=artifacts,
            case_uid=0, root_group=0, sample_sequences=[base],
        )
        if tamper_binding and index == 1:
            binding["run_id"] = "historical"
        bindings_rows.append(binding)
        run["cases"].append({
            "case": case,
            "binding": binding,
            "sample_paths": [str(rel)],
            "cleanup": {"ok": True, "cleanup_attempted": True,
                        "verify": {"lab_root": str(root / "lab"),
                                   "marker": str(root / "lab" / "marker"),
                                   "owned_pids_before": [],
                                   "rm_result": {"ok": True},
                                   "evidence_root": str(ev)}},
            "attestation": {"schema": bindings.ATTESTATION_SCHEMA,
                            "case": case, "token": TOKEN,
                            "observed_at": "2026-12-06T10:00:00.000Z",
                            "status_files": {"before": digest},
                            "artifact_files": {"sample": digest},
                            "case_file_sha256": DIGEST,
                            "time_file_sha256": DIGEST,
                            "raw_files": {"sample": str(raw_path)},
                            "host_status": {
                                "before": [{"schema": "x", "tool": "routes",
                                            "available": True,
                                            "empty_valid": True, "rc": 0,
                                            "normalized": []}],
                                "after": [{"schema": "x", "tool": "routes",
                                           "available": True,
                                           "empty_valid": True, "rc": 0,
                                           "normalized": []}],
                                "required_tools": ["routes"]},
                            "raw_self_pass": False,
                            "before_file_reused_as_after": False,
                            "cleaned": True},
        })
    (ev / "run.json").write_text(json.dumps(run), encoding="utf-8")
    return ev


class Acceptance(unittest.TestCase):
    def test_a_synthetic_marker_is_never_a_pass(self):
        with tempfile.TemporaryDirectory() as tmp:
            ev = build_tree(Path(tmp), runtime_marker="synthetic")
            verdict = acceptance.evaluate(str(ev), production_root=tmp)
            self.assertNotEqual(verdict["verdict"], "PASS")
            self.assertIn("production_marker",
                          {gate["name"] for gate in verdict["gates"]})

    def test_a_missing_run_file_is_not_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            verdict = acceptance.evaluate(tmp, production_root=tmp)
            self.assertEqual(verdict["verdict"], "NOT RUN")

    def test_a_tampered_sample_hash_is_a_fail(self):
        with tempfile.TemporaryDirectory() as tmp:
            ev = build_tree(Path(tmp), tamper_sample=True)
            verdict = acceptance.evaluate(str(ev), production_root=tmp)
            self.assertEqual(verdict["verdict"], "FAIL")

    def test_a_historical_binding_is_a_fail(self):
        with tempfile.TemporaryDirectory() as tmp:
            ev = build_tree(Path(tmp), tamper_binding=True)
            verdict = acceptance.evaluate(str(ev), production_root=tmp)
            self.assertEqual(verdict["verdict"], "FAIL")

    def test_a_non_production_root_is_not_run_even_when_shaped(self):
        with tempfile.TemporaryDirectory() as tmp:
            ev = build_tree(Path(tmp))
            verdict = acceptance.evaluate(str(ev), production_root="/root")
            self.assertEqual(verdict["verdict"], "NOT RUN")
            self.assertIn("production_root",
                          {gate["name"] for gate in verdict["gates"]})

    def test_the_summary_is_secret_free(self):
        with tempfile.TemporaryDirectory() as tmp:
            ev = build_tree(Path(tmp))
            verdict = acceptance.evaluate(str(ev), production_root=tmp)
            text = acceptance.summary(verdict)
            self.assertNotIn("Bearer", text)
            self.assertNotIn("eyJ", text)


if __name__ == "__main__":
    unittest.main(verbosity=2)
