#!/usr/bin/env python3
"""Round-14 regressions for the run-4 defect: the rendered Guard config carried
the kernel object's filesystem **path** in `[kernel].expected_object_sha256`,
where the pinned Guard requires a 64-hex SHA-256 digest.

Measured on Team2 (run 4): `hydra-guard --config <rendered> --check` →
`ERROR … expected_object_sha256 must be 64 hex characters`, rc=1; the same bytes
with only that field replaced by `013e95e4…b410` → `guard config is valid`, rc=0.

The fix computes the digest at render time from the staged file whose hash was
already pin-verified, and validates the rendered field before invoking
`guard --check`, so this class of defect can never again surface as an opaque
"guard --check refused the config".

Only mocked effects are used; no Guard/Core process, namespace, cgroup, mount,
container or network operation is performed.
"""

from __future__ import annotations

import os
import re
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import m3_config as lab_config  # noqa: E402
import m3_contract as contract  # noqa: E402
import m3_runner as runner  # noqa: E402
import m3_runtime as runtime  # noqa: E402
import test_round3_production as r3  # noqa: E402

TOKEN = r3.TOKEN
HEX64 = re.compile(r"^[0-9a-f]{64}$")


def rendered_field(text: str, field: str = "expected_object_sha256") -> str:
    match = re.search(rf'^{field}\s*=\s*"([^"]*)"', text, re.M)
    if not match:
        raise AssertionError(f"{field} not found in the rendered config")
    return match.group(1)


def guard_toml(rt) -> str:
    return Path(rt._guard_toml()).read_text(encoding="utf-8")


class RenderUsesTheDigest(unittest.TestCase):
    def test_the_rendered_object_sha_is_the_staged_file_digest_not_its_path(self):
        root = Path(tempfile.mkdtemp(prefix="m3-r14-a-"))
        world, deps, rt = r3.make_runtime(root)
        rt.prepare_lab(case="saturation-baseline", token=TOKEN, sequence_base=0)
        staged = rt._kernel_object
        self.assertTrue(os.path.isfile(staged), staged)
        expected = contract.sha256_file(staged)
        value = rendered_field(guard_toml(rt))
        self.assertTrue(HEX64.match(value), value)
        self.assertEqual(value, expected)
        self.assertEqual(value, rt._frozen_pins["kernel_object"]["sha256"])
        # The defect shape: the path must never appear in that field.
        self.assertNotEqual(value, staged)
        self.assertNotIn("/", value)

    def test_the_digest_is_recomputed_from_the_staged_bytes(self):
        root = Path(tempfile.mkdtemp(prefix="m3-r14-b-"))
        world, deps, rt = r3.make_runtime(root)
        # Distinct, known kernel-object bytes for this run.
        raw = b"round-14 kernel object bytes\n"
        src = Path(rt._artifact_source_dir)
        (src / "guard-ebpf.o").write_bytes(raw)
        digest = contract.sha256_hex(raw)
        rt._frozen_pins["kernel_object"]["sha256"] = digest
        rt.prepare_lab(case="saturation-baseline", token=TOKEN, sequence_base=0)
        self.assertEqual(rendered_field(guard_toml(rt)), digest)
        self.assertEqual(rt._kernel_object_sha256, digest)

    def test_every_other_rendered_field_is_unchanged(self):
        root = Path(tempfile.mkdtemp(prefix="m3-r14-c-"))
        world, deps, rt = r3.make_runtime(root)
        rt.prepare_lab(case="saturation-baseline", token=TOKEN, sequence_base=0)
        text = guard_toml(rt)
        expected = lab_config.render_guard_toml(
            case="saturation-baseline", token=TOKEN, lab_uid=os.geteuid(),
            object_sha=contract.sha256_file(rt._kernel_object),
            interface=contract.LAB_NET["interface"],
            address=contract.LAB_NET["server_address"],
            port=contract.CASE_CONTRACT["saturation-baseline"]["service_port"],
            service_id="guard-udp", transport="udp",
            queue=dict(contract.TINY_QUEUE), workers=1,
            spool_quota_bytes=contract.SPOOL_QUOTA_MIN_BYTES,
            collectors=["A"])
        self.assertEqual(text, expected)


class RenderTimeValidation(unittest.TestCase):
    def test_an_unreadable_kernel_object_fails_before_guard_runs(self):
        root = Path(tempfile.mkdtemp(prefix="m3-r14-d-"))
        world, deps, rt = r3.make_runtime(root)
        original = rt._stage_frozen_artifacts

        def staged_without_a_file():
            frozen = original()
            frozen["paths"]["kernel_object"] = str(
                root / "does-not-exist-guard-ebpf.o")
            return frozen

        rt._stage_frozen_artifacts = staged_without_a_file
        with self.assertRaises(runtime.RuntimeContractError) as caught:
            rt.prepare_lab(case="saturation-baseline", token=TOKEN,
                           sequence_base=0)
        message = str(caught.exception)
        self.assertIn("expected_object_sha256", message)
        self.assertIn("kernel_object", message)
        # Guard was never asked to check anything.
        checks = [argv for argv in world.calls if "--check" in argv]
        self.assertEqual(checks, [], checks)

    def test_the_render_guard_rejects_a_non_hex_digest_with_a_precise_message(self):
        root = Path(tempfile.mkdtemp(prefix="m3-r14-e-"))
        world, deps, rt = r3.make_runtime(root)
        # A staged file whose digest is fine, but the render input is a path:
        # simulate by making the digest source return the path itself.
        rt._kernel_object_digest = lambda path: path
        with self.assertRaises(runtime.RuntimeContractError) as caught:
            rt.prepare_lab(case="saturation-baseline", token=TOKEN,
                           sequence_base=0)
        message = str(caught.exception)
        self.assertIn("expected_object_sha256", message)
        self.assertIn("64 hex", message)
        self.assertIn("path", message)
        checks = [argv for argv in world.calls if "--check" in argv]
        self.assertEqual(checks, [], checks)

    def test_the_validation_accepts_a_valid_digest(self):
        text = lab_config.render_guard_toml(
            case="saturation-baseline", token=TOKEN, lab_uid=0,
            object_sha="0" * 64, interface=contract.LAB_NET["interface"],
            address=contract.LAB_NET["server_address"], port=21090,
            service_id="guard-udp", transport="udp",
            queue=dict(contract.TINY_QUEUE), workers=1,
            spool_quota_bytes=contract.SPOOL_QUOTA_MIN_BYTES,
            collectors=["A"])
        self.assertEqual(
            runtime._validate_rendered_object_sha(text, "0" * 64), "0" * 64)

    def test_the_validation_rejects_a_path_value(self):
        text = lab_config.render_guard_toml(
            case="saturation-baseline", token=TOKEN, lab_uid=0,
            object_sha="/root/m3r4-stage/guard-ebpf.o",
            interface=contract.LAB_NET["interface"],
            address=contract.LAB_NET["server_address"], port=21090,
            service_id="guard-udp", transport="udp",
            queue=dict(contract.TINY_QUEUE), workers=1,
            spool_quota_bytes=contract.SPOOL_QUOTA_MIN_BYTES,
            collectors=["A"])
        with self.assertRaises(runtime.RuntimeContractError) as caught:
            runtime._validate_rendered_object_sha(
                text, "/root/m3r4-stage/guard-ebpf.o")
        message = str(caught.exception)
        self.assertIn("expected_object_sha256", message)
        self.assertIn("64 hex", message)

    def test_the_validation_rejects_an_uppercase_or_short_digest(self):
        for bad in ("A" * 64, "0" * 63, "0" * 65, "g" * 64, ""):
            with self.subTest(value=bad[:8] + "…"):
                text = lab_config.render_guard_toml(
                    case="saturation-baseline", token=TOKEN, lab_uid=0,
                    object_sha=bad, interface=contract.LAB_NET["interface"],
                    address=contract.LAB_NET["server_address"], port=21090,
                    service_id="guard-udp", transport="udp",
                    queue=dict(contract.TINY_QUEUE), workers=1,
                    spool_quota_bytes=contract.SPOOL_QUOTA_MIN_BYTES,
                    collectors=["A"])
                with self.assertRaises(runtime.RuntimeContractError):
                    runtime._validate_rendered_object_sha(text, bad)


class GuardCheckStillReceivesAValidConfig(unittest.TestCase):
    def test_a_full_case_renders_a_digest_the_pin_agrees_with(self):
        root = Path(tempfile.mkdtemp(prefix="m3-r14-f-"))
        world, deps, rt = r3.make_runtime(root)
        result = runner.run_case("saturation-baseline", rt, token=TOKEN,
                                 run_id="m3-run-1", sequence_base=0)
        self.assertNotIn("case_exception",
                         {g["name"] for g in result["gates"]})
        # The guard --check argv is unchanged: binary, --config, path, --check.
        checks = [argv for argv in world.calls if "--check" in argv]
        self.assertTrue(checks, "guard --check was never invoked")
        self.assertEqual(checks[0][1], "--config")
        self.assertTrue(checks[0][2].endswith("guard.toml"))
        self.assertEqual(checks[0][3], "--check")


if __name__ == "__main__":
    unittest.main(verbosity=2)
