#!/usr/bin/env python3
"""Pure binding/freeze/dedupe/attestation tests. Temp files only, no sockets."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import m3_bindings as bindings  # noqa: E402
import m3_contract as contract  # noqa: E402

DIGEST = "a" * 64
TOKEN = "run-20261206"


def freeze() -> dict:
    return bindings.make_freeze(
        run_id="m3-run-1", schema=bindings.BINDING_SCHEMA,
        job_root="/tmp/opencode/m3-job-1", case_count=4,
        opened_at="2026-12-06T10:00:00.000Z", source_manifest_sha256=DIGEST,
    )


def artifacts() -> dict:
    return {role: DIGEST for role in bindings.REQUIRED_ARTIFACTS}


def binding(case: str, *, sequence: int = 0, run_id: str = "m3-run-1",
            token: str = TOKEN, manifest: str = DIGEST) -> dict:
    return bindings.make_binding(
        run_id=run_id, case=case, token=token, sequence=sequence,
        observed_at="2026-12-06T10:00:01.000Z",
        source_manifest_sha256=manifest, artifacts=artifacts(),
        case_uid=0, root_group=0,
    )


class FreezeAndBinding(unittest.TestCase):
    def test_a_freeze_covers_exactly_the_four_cases(self):
        frozen = freeze()
        self.assertEqual(frozen["case_count"], 4)
        self.assertEqual(frozen["cases"], list(contract.CASES))
        with self.assertRaises(bindings.BindingError):
            bindings.make_freeze(
                run_id="m3-run-1", schema=bindings.BINDING_SCHEMA,
                job_root="/tmp/opencode/m3-job-1", case_count=3,
                opened_at="2026-12-06T10:00:00.000Z",
                source_manifest_sha256=DIGEST,
            )

    def test_a_binding_derives_both_roots_from_the_same_token(self):
        record = binding("saturation-baseline", sequence=7)
        self.assertEqual(record["lab_root"],
                         "/root/hydra-mirror-saturation-run-20261206")
        self.assertEqual(
            record["evidence_root"],
            "/root/hydra-mirror-saturation-evidence-run-20261206",
        )
        self.assertEqual(
            record["output_path"],
            "/root/hydra-mirror-saturation-evidence-run-20261206/artifacts/"
            "mirror-status/sample-7.json",
        )
        self.assertEqual(bindings.validate_binding(record, freeze=freeze()), [])

    def test_a_cross_token_or_cross_run_binding_is_refused(self):
        record = binding("saturation-baseline")
        record["evidence_root"] = "/root/hydra-mirror-saturation-evidence-other"
        problems = bindings.validate_binding(record, freeze=freeze())
        self.assertIn("evidence_root is not derived from the token", problems)

        record = binding("saturation-baseline", run_id="old-run")
        self.assertIn("run_id does not match the frozen run",
                      bindings.validate_binding(record, freeze=freeze()))

        record = binding("saturation-baseline", manifest="b" * 64)
        self.assertIn("source manifest does not match the frozen manifest",
                      bindings.validate_binding(record, freeze=freeze()))

    def test_artifact_digests_must_match_the_actual_bytes(self):
        record = binding("saturation-baseline")
        expected = dict(artifacts())
        expected["sample"] = "c" * 64
        problems = bindings.validate_binding(
            record, freeze=freeze(), expected_artifacts=expected
        )
        self.assertIn("artifact sample does not match the actual bytes", problems)

    def test_a_missing_required_artifact_is_refused(self):
        with self.assertRaises(bindings.BindingError):
            bindings.make_binding(
                run_id="m3-run-1", case="saturation-baseline", token=TOKEN,
                sequence=0, observed_at="2026-12-06T10:00:01.000Z",
                source_manifest_sha256=DIGEST,
                artifacts={"sample": DIGEST}, case_uid=0, root_group=0,
            )


class RunSet(unittest.TestCase):
    def test_four_cases_with_one_freeze_tuple_are_accepted(self):
        rows = [binding(case, sequence=index)
                for index, case in enumerate(contract.CASES)]
        self.assertEqual(bindings.validate_run_set(rows, freeze=freeze()), [])

    def test_three_cases_or_a_historical_mix_is_refused(self):
        rows = [binding(case, sequence=index)
                for index, case in enumerate(contract.CASES[:3])]
        problems = bindings.validate_run_set(rows, freeze=freeze())
        self.assertIn("expected 4 case bindings, got 3", problems)

        rows = [binding(case, sequence=index)
                for index, case in enumerate(contract.CASES)]
        rows[2] = binding("saturation-collector-unavailable", sequence=2,
                          run_id="historical-run")
        problems = bindings.validate_run_set(rows, freeze=freeze())
        self.assertIn("case bindings do not share the frozen run id", problems)
        self.assertTrue(any("run_id does not match the frozen run" in item
                            for item in problems))

    def test_each_case_may_have_a_fresh_uid_and_root_group(self):
        rows = [binding(case, sequence=index)
                for index, case in enumerate(contract.CASES)]
        for index, row in enumerate(rows):
            row["case_uid"] = 1000 + index
            row["root_group"] = 2000 + index
        self.assertEqual(bindings.validate_run_set(rows, freeze=freeze()), [])

    def test_a_duplicate_case_binding_is_refused(self):
        rows = [binding(case, sequence=index)
                for index, case in enumerate(contract.CASES)]
        rows[3] = binding("saturation-baseline", sequence=3)
        problems = bindings.validate_run_set(rows, freeze=freeze())
        self.assertIn("case set is not exactly the four required cases", problems)
        self.assertIn("duplicate case binding", problems)


class Dedupe(unittest.TestCase):
    def test_a_realpath_duplicate_and_a_reused_sequence_are_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            real = Path(tmp) / "sample-0.json"
            real.write_text("{}", encoding="utf-8")
            alias = Path(tmp) / "alias.json"
            alias.symlink_to(real)
            verdict = bindings.dedupe_observations([
                {"path": str(real), "sequence": 0},
                {"path": str(alias), "sequence": 1},
                {"path": str(real), "sequence": 2},
            ])
            self.assertEqual(len(verdict["accepted"]), 1)
            reasons = {item["reason"] for item in verdict["duplicates"]}
            self.assertIn("duplicate_realpath", reasons)
            self.assertTrue(verdict["component_proof_only"])
            self.assertTrue(verdict["not_an_m3_pass"])

    def test_reused_sequence_on_a_distinct_path_is_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            first = Path(tmp) / "sample-0.json"
            second = Path(tmp) / "sample-0-copy.json"
            first.write_text("{}", encoding="utf-8")
            second.write_text("{}", encoding="utf-8")
            verdict = bindings.dedupe_observations([
                {"path": str(first), "sequence": 0},
                {"path": str(second), "sequence": 0},
            ])
            self.assertEqual(verdict["duplicates"][0]["reason"],
                             "reused_sequence")

    def test_ascending_unique_sequences_are_required(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = []
            for index in range(3):
                path = Path(tmp) / f"sample-{index}.json"
                path.write_text("{}", encoding="utf-8")
                paths.append(path)
            verdict = bindings.dedupe_observations([
                {"path": str(paths[2]), "sequence": 2},
                {"path": str(paths[0]), "sequence": 0},
            ])
            self.assertFalse(verdict["ascending"])


class HostAttestation(unittest.TestCase):
    def test_attestation_requires_post_cleanup_and_never_a_raw_self_pass(self):
        attestation = bindings.make_host_attestation(
            case="saturation-baseline", token=TOKEN,
            observed_at="2026-12-06T10:05:00.000Z",
            status_files={"before": DIGEST}, artifact_files={"sample": DIGEST},
            case_file_sha256=DIGEST, time_file_sha256=DIGEST, cleaned=True,
        )
        self.assertEqual(bindings.validate_host_attestation(attestation), [])
        with self.assertRaises(bindings.BindingError):
            bindings.make_host_attestation(
                case="saturation-baseline", token=TOKEN,
                observed_at="2026-12-06T10:05:00.000Z",
                status_files={"before": DIGEST},
                artifact_files={"sample": DIGEST},
                case_file_sha256=DIGEST, time_file_sha256=DIGEST, cleaned=False,
            )
        attestation["raw_self_pass"] = True
        self.assertIn("a raw self-PASS is not attestation",
                      bindings.validate_host_attestation(attestation))

    def test_actual_file_digests_are_bound_to_the_artifact_map(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sample.json"
            raw = b'{"synthetic":true}\n'
            path.write_text(raw.decode(), encoding="utf-8")
            digests = bindings.file_digests({"sample": str(path)})
            self.assertEqual(digests["sample"],
                             bindings.sha256_bytes(raw))
            artifact_map = bindings.artifact_map_from_paths(
                {"sample": str(path)}
            )
            self.assertEqual(artifact_map["sample"]["sha256"],
                             bindings.sha256_bytes(raw))
            self.assertEqual(artifact_map["sample"]["identity"]["uid"],
                             os.getuid())


if __name__ == "__main__":
    unittest.main(verbosity=2)
