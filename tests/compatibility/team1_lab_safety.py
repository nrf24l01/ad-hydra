#!/usr/bin/env python3
"""Pure safety/static tests for the team1 lab, staging and M1 fixture.

No Hydra binary, e2e suite, capture fixture, socket or remote host is used. The
only executable helpers are bash -n, py_compile, grep and the staging script run
against throwaway fake binaries.

Run:
    python3 tests/compatibility/team1_lab_safety.py
"""
import hashlib
import json
import os
import pathlib
import re
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
STAGE = ROOT / "scripts" / "multi-backend-team1-stage.sh"
LAB = ROOT / "scripts" / "multi-backend-team1-lab.sh"
M1 = ROOT / "tests" / "e2e" / "m1_mixed.py"


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


class Syntax(unittest.TestCase):
    def test_stage_syntax(self):
        r = subprocess.run(["bash", "-n", str(STAGE)], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_lab_syntax(self):
        r = subprocess.run(["bash", "-n", str(LAB)], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_m1_compiles(self):
        r = subprocess.run(["python3", "-m", "py_compile", str(M1)],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)


class Staging(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="hydra-stage-safety-")
        self.tmp = pathlib.Path(self._tmp.name)
        self.bin = self.tmp / "bin"
        self.bin.mkdir()
        (self.bin / "hydra-core").write_text("CORE")
        (self.bin / "hydra-proxy").write_text("PROXY")
        for f in self.bin.iterdir():
            f.chmod(0o700)
        self.manifest = self.tmp / "manifest.json"

    def tearDown(self):
        self._tmp.cleanup()

    def write_manifest(self, **overrides):
        doc = {
            "binaries": {
                "hydra-core": sha(self.bin / "hydra-core"),
                "hydra-proxy": sha(self.bin / "hydra-proxy"),
            },
            "source_head": "ff6a2aeadea747b3d0e141eedb7eabe2fad5242e",
        }
        doc.update(overrides)
        self.manifest.write_text(json.dumps(doc))

    def run_stage(self, *args):
        return subprocess.run(["bash", str(STAGE), *args],
                              capture_output=True, text=True, timeout=120)

    def stage(self, out="plan", mode="sftp", remote="/root/hydra-mb-stage-x"):
        return self.run_stage("--bin-dir", str(self.bin), "--manifest", str(self.manifest),
                              "--out-dir", str(self.tmp / out), "--mode", mode,
                              "--remote-dir", remote)

    def test_refuses_remote_dir_outside_root(self):
        self.write_manifest()
        r = self.stage(remote="/tmp/nope")
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn("must be under /root/hydra-mb-stage-", r.stderr)

    def test_refuses_missing_source_head(self):
        self.write_manifest(source_head="")
        r = self.stage()
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn("source_head", r.stderr)

    def test_refuses_unknown_mode(self):
        self.write_manifest()
        r = self.stage(mode="telnet")
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn("unknown --mode", r.stderr)

    def test_refuses_oversize_total(self):
        # Sparse file, so this stays fast: exceeds the 128 MiB default cap.
        big = self.bin / "hydra-core"
        with open(big, "wb") as fh:
            fh.truncate(130 * 1024 * 1024)
        self.write_manifest()
        r = self.stage()
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn("exceed", r.stderr)

    def test_cap_is_measured_not_arbitrary(self):
        """A 40 MiB pair is accepted: the old 32 MiB cap was too small."""
        big = self.bin / "hydra-core"
        with open(big, "wb") as fh:
            fh.truncate(40 * 1024 * 1024)
        self.write_manifest()
        r = self.stage()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("41943045B", r.stdout)

    def test_refuses_symlinked_binary(self):
        self.write_manifest()
        link = self.bin / "hydra-core"
        link.unlink()
        link.symlink_to(self.tmp / "elsewhere")
        r = self.stage()
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn("symlink", r.stderr)

    def test_refuses_hash_mismatch(self):
        self.write_manifest()
        (self.bin / "hydra-core").write_text("TAMPERED")
        r = self.stage()
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn("hash mismatch", r.stderr)

    def test_refuses_existing_out_dir(self):
        self.write_manifest()
        (self.tmp / "plan").mkdir()
        r = self.stage()
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn("already exists", r.stderr)

    def test_sftp_plan_has_no_shell_content(self):
        """SFTP mode must not put file bytes into any script."""
        self.write_manifest()
        r = self.stage(mode="sftp")
        self.assertEqual(r.returncode, 0, r.stderr)
        plan = self.tmp / "plan"
        # The binaries are separate files for upload, not embedded in scripts.
        self.assertTrue((plan / "hydra-core").is_file())
        self.assertTrue((plan / "hydra-proxy").is_file())
        self.assertTrue((plan / "plan.tsv").is_file())
        # Every emitted script stays small: no payload inside it.
        for script in plan.glob("*.sh"):
            with self.subTest(script=script.name):
                self.assertLess(script.stat().st_size, 4096,
                                "sftp-mode script must not carry file content")
        # The plan maps local -> remote for the upload tool.
        rows = (plan / "plan.tsv").read_text().strip().splitlines()
        self.assertEqual(rows[0], "local\tremote\tsha256\tbytes")
        self.assertIn("/root/hydra-mb-stage-x/hydra-core", rows[1])

    def test_sftp_plan_carries_provenance(self):
        self.write_manifest()
        r = self.stage(mode="sftp")
        self.assertEqual(r.returncode, 0, r.stderr)
        verify = (self.tmp / "plan" / "99-verify.sh").read_text()
        self.assertIn("ff6a2aeadea747b3d0e141eedb7eabe2fad5242e", verify)
        self.assertIn("PROVENANCE", verify)
        self.assertIn("rm -rf", verify, "verify must clean up on mismatch")

    def test_chunks_each_script_is_bounded(self):
        """Fallback mode: every append call must stay well under 128 KiB."""
        with open(self.bin / "hydra-core", "wb") as fh:
            fh.write(os.urandom(400 * 1024))
        self.write_manifest()
        r = self.stage(mode="chunks")
        self.assertEqual(r.returncode, 0, r.stderr)
        plan = self.tmp / "plan"
        chunk_scripts = sorted(plan.glob("0[0-9][0-9]-*.sh"))
        self.assertGreater(len(chunk_scripts), 1, "expected multiple chunks")
        for script in chunk_scripts:
            with self.subTest(script=script.name):
                self.assertLessEqual(script.stat().st_size, 128 * 1024,
                                     "append call must fit an exec channel")

    def test_chunks_reconstruct_byte_identical(self):
        """The generated chunks must rebuild the exact binary locally."""
        payload = os.urandom(300 * 1024)
        (self.bin / "hydra-core").write_bytes(payload)
        self.write_manifest()
        r = self.stage(mode="chunks")
        self.assertEqual(r.returncode, 0, r.stderr)
        plan = self.tmp / "plan"
        remote = self.tmp / "remote"

        def run(script):
            text = script.read_text().replace(
                'REMOTE_DIR="/root/hydra-mb-stage-x"', f'REMOTE_DIR="{remote}"')
            return subprocess.run(["bash", "-c", text], capture_output=True, text=True)

        self.assertEqual(run(plan / "00-prepare.sh").returncode, 0)
        for script in sorted(plan.glob("0[0-9][0-9]-*.sh")):
            res = run(script)
            self.assertEqual(res.returncode, 0, f"{script.name}: {res.stderr}")
        self.assertEqual(run(plan / "50-finalize.sh").returncode, 0)
        res = run(plan / "99-verify.sh")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertEqual((remote / "hydra-core").read_bytes(), payload)


class LabRefusals(unittest.TestCase):
    def run_lab(self, *args, confirm="yes"):
        env = {"PATH": os.environ["PATH"], "HOME": os.environ.get("HOME", "/tmp")}
        if confirm:
            env["HYDRA_MB_TEAM1_CONFIRM"] = confirm
        return subprocess.run(["bash", str(LAB), *args],
                              env=env, capture_output=True, text=True, timeout=60)

    BASE = ["--stage-dir", "/root/hydra-mb-stage-x",
            "--run-dir", "/root/hydra-mb-run-x",
            "--harness-src", "/root/hydra-mb-stage-x"]

    def test_requires_confirm(self):
        r = self.run_lab(*self.BASE, confirm=None)
        self.assertEqual(r.returncode, 2)
        self.assertIn("HYDRA_MB_TEAM1_CONFIRM", r.stderr)

    def test_rejects_unknown_phase(self):
        r = self.run_lab(*self.BASE, "--phase", "turbo")
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn("unknown --phase", r.stderr)
        self.assertIn("baseline performance", r.stderr)

    def test_accepts_startup_phase(self):
        """A startup probe phase must be a first-class, validated phase."""
        script = LAB.read_text()
        self.assertIn("startup baseline performance", script)
        self.assertIn("## startup probe", script)
        self.assertIn("STARTUP FAILED", script)

    def test_startup_probe_records_elf_type_without_using_it_as_acceptance(self):
        script = LAB.read_text()
        self.assertIn("e_type=", script)
        self.assertIn("never used as the sole acceptance criterion", script)
        # Acceptance is execution, not ELF shape.
        self.assertIn("cannot execute --help", script)

    def test_version_flag_is_capability_not_failure(self):
        """An absent --version (clap usage error, exit 2) must not fail startup."""
        script = LAB.read_text()
        self.assertIn("unsupported", script)
        # exit 2 is classified as unsupported, and both ok/unsupported pass.
        self.assertIn("2) printf 'unsupported'", script)
        self.assertIn("ok|unsupported", script)
        # Only crashes fail.
        self.assertIn("crash:", script)
        self.assertIn("PROBE_FAILED=1", script)

    def test_profile_guard_prevents_debug_resolution(self):
        """The suite lookup must never silently fall back to target/debug."""
        script = LAB.read_text()
        self.assertIn('HYDRA_BUILD_PROFILE must be release', script)
        self.assertIn('target/debug', script)
        self.assertIn('export TMPDIR="$RUN_DIR/lab" HYDRA_BUILD_PROFILE=release', script)

    def test_rejects_stage_dir_outside_root(self):
        r = self.run_lab("--stage-dir", "/tmp/x", "--run-dir", "/root/hydra-mb-run-x",
                         "--harness-src", "/root/hydra-mb-stage-x")
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn("stage dir must be under /root/hydra-mb-stage-", r.stderr)

    def test_rejects_harness_src_outside_approved(self):
        r = self.run_lab("--stage-dir", "/root/hydra-mb-stage-x",
                         "--run-dir", "/root/hydra-mb-run-x",
                         "--harness-src", "/tmp/evil")
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn("harness src must be under", r.stderr)

    def test_rejects_run_dir_outside_root(self):
        r = self.run_lab("--stage-dir", "/root/hydra-mb-stage-x", "--run-dir", "/tmp/lab",
                         "--harness-src", "/root/hydra-mb-stage-x")
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn("run dir must be under /root/hydra-mb-run-", r.stderr)

    def test_rejects_unknown_suite(self):
        r = self.run_lab(*self.BASE, "--suites", "../../etc/passwd")
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn("unknown suite", r.stderr)


class LabSkipSemantics(unittest.TestCase):
    """F5: a suite with skipped cases must never be recorded as PASS."""

    def test_record_marks_skipped_and_forces_nonzero(self):
        script = LAB.read_text()
        # The record helper must consult skipped= and emit a skipped row.
        self.assertIn("skipped=[0-9]+", script)
        self.assertIn("\\tskipped\\t", script)
        # And the final exit must fail when anything was skipped.
        self.assertRegex(script, r'\[ "\$SKIPPED" -eq 0 \] \|\| exit 1')

    def test_phase_disclaims_the_other_workload(self):
        script = LAB.read_text()
        self.assertIn("the 128-flow load gate was NOT run", script)
        self.assertIn("functional suites were not run", script)

    def test_performance_phase_invokes_real_harness(self):
        script = LAB.read_text()
        self.assertIn("visible_traffic.py", script)
        self.assertIn("--duration", script)
        self.assertIn("tests/performance", script)
        self.assertIn("tests/fixtures", script)


class M1Fixture(unittest.TestCase):
    """Static guarantees for the M1 acceptance fixture."""

    def setUp(self):
        self.src = M1.read_text()

    def test_no_production_identifiers(self):
        for bad in ("ens18", "10.58.57.1", "8080", "/var/lib", "/etc/hydra"):
            with self.subTest(bad=bad):
                self.assertNotIn(bad, self.src,
                                 f"fixture must not reference production scope: {bad}")

    def test_guard_scope_is_inert(self):
        self.assertIn("192.0.2.", self.src, "Guard address must be RFC 5737")
        self.assertIn("hydra-synth0", self.src, "Guard interface must be synthetic")

    def test_case_c_fails_when_pre_m1_absent(self):
        # Absence of the pre-M1 binary must not become a pass.
        self.assertNotIn("skipTest", self.src)
        idx = self.src.index("def test_c_pre_m1_proxy_accepts_core_scoped_request")
        body = self.src[idx:idx + 1200]
        self.assertIn("self.fail", body)
        self.assertIn("PRE_M1.exists()", body)

    def test_mixed_case_boots_proxy_empty(self):
        idx = self.src.index("def test_b_mixed_snapshot")
        body = self.src[idx:idx + 900]
        self.assertIn("EMPTY_SNAPSHOT", body,
                      "case (b) must boot the proxy empty so only Core can apply")

    def test_mixed_case_asserts_pending_and_applied_enabled(self):
        idx = self.src.index("def test_b_mixed_snapshot")
        body = self.src[idx:idx + 3500]
        self.assertIn('"pending"', body)
        self.assertIn("applied_enabled", body)
        self.assertIn('"guard"', body, "must assert persisted last-good has no guard")

    def test_case_c_boots_empty_and_uses_core(self):
        idx = self.src.index("def test_c_pre_m1_proxy_accepts_core_scoped_request")
        body = self.src[idx:]
        self.assertIn("EMPTY_SNAPSHOT", body)
        self.assertIn("start_core", body, "case (c) must let Core drive the request")
        self.assertIn("wait_applied", body)

    def test_creates_user_before_serve(self):
        self.assertIn('"create", "user"', self.src)


if __name__ == "__main__":
    unittest.main(verbosity=2)
