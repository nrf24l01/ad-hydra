#!/usr/bin/env python3
"""Safety tests for ``scripts/multi-backend-team1-run.sh``.

These tests are pure script checks. They never start Hydra, never run an e2e or
capture fixture, never open a socket and never touch a remote host. The fake
``hydra-core``/``hydra-guard`` fixtures deliberately write a sentinel file when
executed, so every test can assert they were *not* launched.

Run:
    python3 tests/compatibility/team1_runner_safety.py
"""
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
RUNNER = ROOT / "scripts" / "multi-backend-team1-run.sh"

# Sentinel written by the fake binaries if anything ever executes them.
SENTINEL_NAME = "BINARY_WAS_LAUNCHED"

FAKE_BINARY = """#!/bin/sh
: > "$HYDRA_TEST_SENTINEL"
exit 0
"""

# Deterministic `ip` shim. The suite must behave identically on a developer
# machine and on team1 itself, so the team1 gate is never allowed to depend on
# the real host addresses. This shim reports an address that is NOT the
# authorized one, so every non-dry-run invocation is refused before staging.
NO_TEAM1_IP = """#!/bin/sh
echo '1: eth0    inet 10.99.99.99/24 scope global eth0'
"""


class RunnerSafety(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="hydra-runner-safety-")
        self.tmp = pathlib.Path(self._tmp.name)
        self.bin_dir = self.tmp / "bin"
        self.bin_dir.mkdir()
        self.sentinel = self.tmp / SENTINEL_NAME
        for name in ("hydra-core", "hydra-guard"):
            path = self.bin_dir / name
            path.write_text(FAKE_BINARY)
            path.chmod(0o700)
        # Every runner invocation in this class goes through a deterministic
        # `ip` shim, so the team1 gate refuses even when the test host really
        # owns 10.58.57.1. No test here can stage a lab or reach a suite.
        self.shim = self.tmp / "shim"
        self.shim.mkdir()
        (self.shim / "ip").write_text(NO_TEAM1_IP)
        (self.shim / "ip").chmod(0o700)
        self.lab = self.tmp / "lab"

    def tearDown(self):
        self.assertFalse(
            self.sentinel.exists(),
            "a fake hydra binary was executed; these tests must never launch Hydra",
        )
        self._tmp.cleanup()

    # -- helpers ---------------------------------------------------------
    def run_runner(self, *args, cwd=None, confirm="yes", extra_env=None):
        env = {
            "PATH": f"{self.shim}:{os.environ['PATH']}",
            "HOME": os.environ.get("HOME", str(self.tmp)),
            "HYDRA_TEST_SENTINEL": str(self.sentinel),
        }
        if confirm is not None:
            env["HYDRA_MB_TEAM1_CONFIRM"] = confirm
        if extra_env:
            env.update(extra_env)
        return subprocess.run(
            ["bash", str(RUNNER), *args],
            cwd=str(cwd or self.tmp),
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
        )

    def assert_refused(self, result, needle=None):
        self.assertEqual(result.returncode, 2, f"expected refusal\n{result.stdout}{result.stderr}")
        self.assertIn("REFUSED", result.stderr)
        if needle:
            self.assertIn(needle, result.stderr)

    # -- 1. static checks -------------------------------------------------
    def test_shell_syntax(self):
        result = subprocess.run(["bash", "-n", str(RUNNER)], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_help_exits_zero(self):
        result = self.run_runner("--help", confirm=None)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("--lab", result.stdout)

    # -- 2. gate and argument refusals ------------------------------------
    def test_requires_confirm_token(self):
        self.assert_refused(self.run_runner("--lab", str(self.lab), "--bin-dir", str(self.bin_dir),
                                           confirm=None), "HYDRA_MB_TEAM1_CONFIRM")

    def test_confirm_token_must_be_yes(self):
        self.assert_refused(self.run_runner("--lab", str(self.lab), "--bin-dir", str(self.bin_dir),
                                           confirm="1"), "HYDRA_MB_TEAM1_CONFIRM")

    def test_requires_lab_and_bin_dir(self):
        self.assert_refused(self.run_runner("--dry-run"), "--lab and --bin-dir")

    def test_unknown_argument(self):
        self.assert_refused(self.run_runner("--frobnicate"), "unknown argument")

    def test_unknown_suite(self):
        self.assert_refused(
            self.run_runner("--lab", str(self.lab), "--bin-dir", str(self.bin_dir),
                            "--suites", "guard_pair,nope", "--dry-run"),
            "unknown suite")

    def test_suite_path_traversal_refused(self):
        # MN1: --suites must not reach outside the staged harness list.
        self.assert_refused(
            self.run_runner("--lab", str(self.lab), "--bin-dir", str(self.bin_dir),
                            "--suites", "../../etc/passwd", "--dry-run"),
            "unknown suite")

    def test_bad_timeout_refused(self):
        for value in ("10m", "5", "99999", ""):
            with self.subTest(value=value):
                self.assert_refused(
                    self.run_runner("--lab", str(self.lab), "--bin-dir", str(self.bin_dir),
                                    "--timeout", value, "--dry-run"),
                    "--timeout")

    def test_total_timeout_smaller_than_suite_refused(self):
        self.assert_refused(
            self.run_runner("--lab", str(self.lab), "--bin-dir", str(self.bin_dir),
                            "--timeout", "600", "--total-timeout", "120", "--dry-run"),
            "--total-timeout")

    # -- 3. path containment (MF1 regression) ------------------------------
    def test_relative_lab_inside_checkout_refused(self):
        # The reported bypass: `--lab lab` from the repository root must not
        # resolve to <repo>/lab and proceed.
        result = self.run_runner("--lab", "lab", "--bin-dir", str(self.bin_dir),
                                 "--dry-run", cwd=ROOT)
        self.assert_refused(result, "checkout")
        self.assertFalse((ROOT / "lab").exists(), "runner created a lab inside the checkout")

    def test_dotdot_traversal_into_checkout_refused(self):
        escaped = str(ROOT / "docs" / ".." / "runner-escape-lab")
        self.assert_refused(
            self.run_runner("--lab", escaped, "--bin-dir", str(self.bin_dir), "--dry-run",
                            cwd=ROOT),
            "checkout")
        self.assertFalse((ROOT / "runner-escape-lab").exists())

    def test_checkout_root_itself_refused(self):
        self.assert_refused(
            self.run_runner("--lab", str(ROOT), "--bin-dir", str(self.bin_dir), "--dry-run"),
            "checkout")

    def test_lab_named_ad_hydra_outside_checkout_not_rejected_by_substring(self):
        # MF1's over-broad half: a legitimate remote lab name must reach the
        # team1 gate rather than being refused for looking like a checkout.
        candidate = self.tmp / "ad-hydra-lab"
        result = self.run_runner("--lab", str(candidate), "--bin-dir", str(self.bin_dir),
                                 "--dry-run")
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertNotIn("checkout", result.stderr.lower())
        self.assertIn("10.58.57.1", result.stderr)

    def test_root_lab_refused(self):
        self.assert_refused(
            self.run_runner("--lab", "/", "--bin-dir", str(self.bin_dir), "--dry-run"),
            "refusing to use /")

    # -- 4. preexisting-lab policy (MF2) ----------------------------------
    def test_existing_lab_refused_and_untouched(self):
        self.lab.mkdir(mode=0o755)
        keep = self.lab / "precious.txt"
        keep.write_text("user work")
        before = (keep.read_text(), self.lab.stat().st_mode & 0o777)
        self.assert_refused(
            self.run_runner("--lab", str(self.lab), "--bin-dir", str(self.bin_dir), "--dry-run"),
            "already exists")
        self.assertTrue(keep.exists(), "preexisting lab content was removed")
        self.assertEqual(before, (keep.read_text(), self.lab.stat().st_mode & 0o777),
                         "preexisting lab was modified")

    def test_existing_lab_with_real_binaries_not_unlinked(self):
        # The destructive case: lab/target/<profile>/hydra-core must survive.
        target = self.lab / "target" / "release"
        target.mkdir(parents=True)
        real = target / "hydra-core"
        real.write_text("REAL-DEPLOYED-BINARY")
        self.assert_refused(
            self.run_runner("--lab", str(self.lab), "--bin-dir", str(self.bin_dir), "--dry-run"),
            "already exists")
        self.assertTrue(real.is_file() and not real.is_symlink())
        self.assertEqual(real.read_text(), "REAL-DEPLOYED-BINARY")

    def test_missing_lab_parent_refused(self):
        self.assert_refused(
            self.run_runner("--lab", str(self.tmp / "nope" / "lab"),
                            "--bin-dir", str(self.bin_dir), "--dry-run"),
            "parent")

    # -- 5. binary preconditions (MF3, no symlink traversal) --------------
    def test_missing_bin_dir_refused(self):
        self.assert_refused(
            self.run_runner("--lab", str(self.lab), "--bin-dir", str(self.tmp / "absent"),
                            "--dry-run"),
            "--bin-dir")

    def test_symlinked_binary_refused(self):
        link = self.bin_dir / "hydra-core"
        link.unlink()
        link.symlink_to(self.tmp / "elsewhere")
        self.assert_refused(
            self.run_runner("--lab", str(self.lab), "--bin-dir", str(self.bin_dir), "--dry-run"),
            "symlink")

    def test_non_executable_binary_refused(self):
        (self.bin_dir / "hydra-guard").chmod(0o600)
        self.assert_refused(
            self.run_runner("--lab", str(self.lab), "--bin-dir", str(self.bin_dir), "--dry-run"),
            "not executable")

    def test_relative_bin_dir_is_canonicalized(self):
        # MF3: a relative --bin-dir must not produce broken links later; the
        # canonical path must appear in the dry-run report.
        result = self.run_runner("--lab", str(self.lab), "--bin-dir", "bin", "--dry-run",
                                 cwd=self.tmp)
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("10.58.57.1", result.stderr)
        self.assertNotIn("does not exist", result.stderr)

    # -- 6. team1 gate is not environment-overridable (MF5) ---------------
    def test_team1_address_override_ignored(self):
        result = self.run_runner("--lab", str(self.lab), "--bin-dir", str(self.bin_dir),
                                 "--dry-run", extra_env={"HYDRA_MB_TEAM1_ADDR": "127.0.0.1"})
        self.assert_refused(result, "10.58.57.1")

    def test_non_team1_host_blocked_before_any_side_effect(self):
        # Not a dry run. With the deterministic shim the gate refuses on any
        # host, so nothing is staged and no binary runs even on team1 itself.
        result = self.run_runner("--lab", str(self.lab), "--bin-dir", str(self.bin_dir))
        self.assert_refused(result, "10.58.57.1")
        self.assertFalse(self.lab.exists(), "runner created a lab despite refusing")

    # -- 7. gate refusal is inert -----------------------------------------
    def test_dry_run_refused_without_creating(self):
        # The shim reports a non-team1 address, so this is a refusal, not a
        # dry-run: it proves the gate fires before any dry-run work too.
        result = self.run_runner("--lab", str(self.lab), "--bin-dir", str(self.bin_dir),
                                 "--dry-run")
        self.assert_refused(result, "10.58.57.1")
        self.assertFalse(self.lab.exists())

    def test_refusal_output_names_the_fixed_address(self):
        result = self.run_runner("--lab", str(self.lab), "--bin-dir", str(self.bin_dir),
                                 "--dry-run")
        combined = result.stdout + result.stderr
        self.assertIn("10.58.57.1", combined)
        self.assertNotIn("Traceback", combined)
        self.assertNotIn("dry run", result.stdout, "refusal must not reach dry-run output")

    def test_shim_makes_gate_deterministic_regardless_of_host(self):
        # Sanity check on the harness itself: the shim is what makes the suite
        # honest on team1. Without it, a team1 host would pass the gate.
        result = subprocess.run(["ip", "-o", "-4", "addr", "show"],
                                env={"PATH": f"{self.shim}:{os.environ['PATH']}"},
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0)
        self.assertNotIn("10.58.57.1", result.stdout)

    # -- 8. claims in the script header are accurate ----------------------
    def test_header_does_not_claim_ip_is_never_run(self):
        text = RUNNER.read_text()
        self.assertNotIn("nft, ip, tc", text)
        self.assertIn("read-only", text)
        self.assertIn("ip -o -4 addr show", text)

    def test_header_disclaims_performance_gate(self):
        text = RUNNER.read_text()
        self.assertIn("128-flow", text)
        self.assertIn("does NOT run", text)

    # -- 9. no dangerous tooling or destructive primitives ----------------
    @staticmethod
    def code_lines():
        """Script lines that are actual code, not comments or printed text."""
        out = []
        for line in RUNNER.read_text().splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            if stripped.startswith('say "'):
                continue
            out.append(line)
        return out

    def test_no_privileged_or_mutating_tooling(self):
        code = "\n".join(self.code_lines())
        for forbidden in ("sudo ", "systemctl ", "iptables", "nft ", "tc qdisc",
                          "apt-get", "apt ", "pkill", "killall", "modprobe"):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, code,
                                 f"runner must not invoke {forbidden!r}")

    def test_no_force_kill(self):
        self.assertNotIn("kill -9", "\n".join(self.code_lines()))

    def test_no_chmod_of_lab(self):
        code = "\n".join(self.code_lines())
        self.assertNotIn('chmod 700 "$LAB"', code)
        self.assertIn("mkdir -m 700", code)

    def test_rm_rf_is_marker_guarded(self):
        code = "\n".join(self.code_lines())
        for line in self.code_lines():
            if "rm -rf" in line:
                with self.subTest(line=line.strip()):
                    self.assertIn('-- "$LAB"', line)
        # The guard must require both the opt-in flag and the marker.
        self.assertIn("REMOVE_LAB", code)
        self.assertIn("MARKER_NAME", code)

    def test_teardown_is_group_scoped(self):
        code = "\n".join(self.code_lines())
        self.assertIn('kill -TERM -- "-$pgid"', code)
        self.assertIn("set -m", code)
        self.assertNotIn('pgrep -f -- "$LAB"', code)


class RunnerLifecycle(unittest.TestCase):
    """Exercises the create/stage/run/teardown path with a throwaway fake repo.

    Nothing here is Hydra: the harness stubs are two-line Python files, the
    binaries are shell scripts that exit immediately, and `ip` is a PATH shim
    that reports the team1 address. No socket is opened and no real interface
    is inspected or changed.
    """

    FAKE_IP = """#!/bin/sh
echo '1: eth0    inet 10.58.57.1/24 scope global eth0'
"""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="hydra-runner-life-")
        self.tmp = pathlib.Path(self._tmp.name)
        self.sentinel = self.tmp / SENTINEL_NAME

        self.repo = self.tmp / "fakerepo"
        (self.repo / "scripts").mkdir(parents=True)
        (self.repo / "tests" / "e2e").mkdir(parents=True)
        self.runner = self.repo / "scripts" / "multi-backend-team1-run.sh"
        shutil.copy2(RUNNER, self.runner)

        for name in ("guard_pair.py", "flags_controls.py", "operations.py",
                     "python_submitter.py", "farm_host.py"):
            (self.repo / "tests" / "e2e" / name).write_text("raise SystemExit(0)\n")

        self.bin_dir = self.tmp / "bin"
        self.bin_dir.mkdir()
        for name in ("hydra-core", "hydra-guard"):
            path = self.bin_dir / name
            path.write_text(FAKE_BINARY)
            path.chmod(0o700)

        self.shim = self.tmp / "shim"
        self.shim.mkdir()
        (self.shim / "ip").write_text(self.FAKE_IP)
        (self.shim / "ip").chmod(0o700)

        self.lab = self.tmp / "lab"

    def tearDown(self):
        self.assertFalse(self.sentinel.exists(), "a fake hydra binary was executed")
        self._tmp.cleanup()

    def run_runner(self, *args):
        env = {
            "PATH": f"{self.shim}:{os.environ['PATH']}",
            "HOME": os.environ.get("HOME", str(self.tmp)),
            "HYDRA_MB_TEAM1_CONFIRM": "yes",
            "HYDRA_TEST_SENTINEL": str(self.sentinel),
        }
        return subprocess.run(
            ["bash", str(self.runner), *args],
            cwd=str(self.tmp), env=env, capture_output=True, text=True, timeout=120,
        )

    def test_dry_run_creates_nothing(self):
        result = self.run_runner("--lab", str(self.lab), "--bin-dir", str(self.bin_dir), "--dry-run")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertFalse(self.lab.exists(), "dry run created the lab")
        self.assertIn("dry run", result.stdout)
        self.assertIn("128-flow", result.stdout)

    def test_successful_run_creates_lab_and_summary(self):
        result = self.run_runner("--lab", str(self.lab), "--bin-dir", str(self.bin_dir),
                                 "--suites", "guard_pair")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertTrue((self.lab / ".hydra-mb-lab").is_file(), "ownership marker missing")
        summary = (self.lab / "artifacts" / "summary.tsv").read_text()
        self.assertIn("guard_pair", summary)
        self.assertIn("Core+Guard pair contract", summary)
        # Binaries are copied, not symlinked, and hash-verified.
        staged = self.lab / "target" / "release" / "hydra-core"
        self.assertTrue(staged.is_file() and not staged.is_symlink())
        self.assertIn("lab kept", result.stdout)

    def test_remove_lab_deletes_only_the_marked_lab(self):
        result = self.run_runner("--lab", str(self.lab), "--bin-dir", str(self.bin_dir),
                                 "--suites", "guard_pair", "--remove-lab")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertFalse(self.lab.exists(), "--remove-lab did not delete the lab")
        self.assertTrue(self.bin_dir.is_dir(), "source bin-dir was removed")

    def test_second_run_on_same_lab_refused(self):
        first = self.run_runner("--lab", str(self.lab), "--bin-dir", str(self.bin_dir),
                                "--suites", "guard_pair")
        self.assertEqual(first.returncode, 0, first.stdout + first.stderr)
        marker_before = (self.lab / ".hydra-mb-lab").read_text()
        second = self.run_runner("--lab", str(self.lab), "--bin-dir", str(self.bin_dir),
                                 "--suites", "guard_pair")
        self.assertEqual(second.returncode, 2, second.stdout + second.stderr)
        self.assertIn("already exists", second.stderr)
        self.assertEqual(marker_before, (self.lab / ".hydra-mb-lab").read_text(),
                         "refused run still modified the existing lab")

    def test_failing_suite_reports_failure(self):
        (self.repo / "tests" / "e2e" / "guard_pair.py").write_text("raise SystemExit(7)\n")
        result = self.run_runner("--lab", str(self.lab), "--bin-dir", str(self.bin_dir),
                                 "--suites", "guard_pair")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("FAIL", result.stdout)
        self.assertIn("\t7\t", (self.lab / "artifacts" / "summary.tsv").read_text())

    def test_logs_are_not_printed(self):
        (self.repo / "tests" / "e2e" / "guard_pair.py").write_text(
            "print('CAPTURED-PAYLOAD-MARKER')\nraise SystemExit(0)\n")
        result = self.run_runner("--lab", str(self.lab), "--bin-dir", str(self.bin_dir),
                                 "--suites", "guard_pair")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn("CAPTURED-PAYLOAD-MARKER", result.stdout + result.stderr,
                         "suite output leaked to the transcript")
        self.assertIn("CAPTURED-PAYLOAD-MARKER",
                      (self.lab / "logs" / "guard_pair.log").read_text())

    def test_gate_token_not_exported_to_suites(self):
        (self.repo / "tests" / "e2e" / "guard_pair.py").write_text(
            "import os,sys\nsys.exit(9 if 'HYDRA_MB_TEAM1_CONFIRM' in os.environ else 0)\n")
        result = self.run_runner("--lab", str(self.lab), "--bin-dir", str(self.bin_dir),
                                 "--suites", "guard_pair")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_stop_group_reaps_grandchild_and_keeps_parent_alive(self):
        """R4: exercise the real stop_group path against a live process group.

        The stub suite spawns a long-lived grandchild and exits. The runner must
        TERM the suite's process group so the grandchild dies, while the runner
        itself (and therefore the invoking shell) survives. No Hydra process is
        involved: the only executable is `sleep`.
        """
        child_pid_file = self.lab.parent / "grandchild.pid"
        (self.repo / "tests" / "e2e" / "guard_pair.py").write_text(
            "import os, subprocess, sys\n"
            "p = subprocess.Popen(['sleep', '60'])\n"
            f"open({str(child_pid_file)!r}, 'w').write(str(p.pid))\n"
            "sys.exit(0)\n"
        )
        try:
            result = self.run_runner("--lab", str(self.lab), "--bin-dir", str(self.bin_dir),
                                     "--suites", "guard_pair")
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertTrue(child_pid_file.exists(), "stub suite did not record its child")
            grandchild = int(child_pid_file.read_text().strip())
            # The runner must have reaped it via the process group.
            deadline = 5.0
            waited = 0.0
            while waited < deadline:
                try:
                    os.kill(grandchild, 0)
                except OSError:
                    break
                import time as _time
                _time.sleep(0.1)
                waited += 0.1
            try:
                os.kill(grandchild, 0)
            except OSError:
                pass  # reaped, as required
            else:
                self.fail(f"grandchild {grandchild} survived the runner's group teardown")
        finally:
            if child_pid_file.exists():
                try:
                    os.kill(int(child_pid_file.read_text().strip()), 9)
                except (OSError, ValueError):
                    pass
                child_pid_file.unlink()

    def test_lab_preserved_when_live_orphan_referenced(self):
        """R3: a live process referencing the lab must block lab removal.

        The stub escapes the suite's process group (`start_new_session`), so it
        genuinely survives `stop_group` and the teardown must preserve the lab
        instead of deleting binaries under it.
        """
        pid_file = self.lab.parent / "orphan.pid"
        (self.repo / "tests" / "e2e" / "guard_pair.py").write_text(
            "import subprocess, sys\n"
            f"p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)',\n"
            f"                      {str(self.lab / 'target')!r}],\n"
            "                     start_new_session=True)\n"
            f"open({str(pid_file)!r}, 'w').write(str(p.pid))\n"
            "sys.exit(0)\n"
        )
        try:
            result = self.run_runner("--lab", str(self.lab), "--bin-dir", str(self.bin_dir),
                                     "--suites", "guard_pair", "--remove-lab")
            self.assertIn("REFUSING to remove lab", result.stderr,
                          f"lab was removed under a live orphan\n{result.stdout}{result.stderr}")
            self.assertNotEqual(result.returncode, 0, "run must not report success")
            self.assertTrue(self.lab.exists(), "lab was deleted despite a live straggler")
        finally:
            if pid_file.exists():
                try:
                    os.kill(int(pid_file.read_text().strip()), 9)
                except (OSError, ValueError):
                    pass
                pid_file.unlink()


    def test_lab_preserved_when_orphan_detector_fails(self):
        """Fail closed: a broken detector must not authorize lab removal."""
        (self.repo / "tests" / "e2e" / "guard_pair.py").write_text("raise SystemExit(0)\n")
        # A pgrep that reports an inventory failure rather than "no match".
        (self.shim / "pgrep").write_text("#!/bin/sh\nexit 3\n")
        (self.shim / "pgrep").chmod(0o700)
        result = self.run_runner("--lab", str(self.lab), "--bin-dir", str(self.bin_dir),
                                 "--suites", "guard_pair", "--remove-lab")
        self.assertIn("ORPHAN-DETECTOR FAILED", result.stderr,
                      f"broken detector was treated as clean\n{result.stdout}{result.stderr}")
        self.assertNotEqual(result.returncode, 0)
        self.assertTrue(self.lab.exists(), "lab removed while the detector was broken")

    def test_missing_orphan_detector_refused_before_staging(self):
        """A host without pgrep must be refused, not silently unguarded.

        team1's package inventory was never collected, so `procps` cannot be
        assumed. The PATH fixture below contains only the tools needed to reach
        the prerequisite check, and deliberately has no `pgrep`.
        """
        minimal = self.tmp / "minimal"
        minimal.mkdir()
        # Use the real interpreter, not a pyenv-style shim that needs its own PATH.
        tools = {
            "python3": sys.executable,
            "bash": shutil.which("bash"),
            "realpath": shutil.which("realpath"),
            "dirname": shutil.which("dirname"),
        }
        for name, real in tools.items():
            if real:
                (minimal / name).symlink_to(real)
        env = {
            "PATH": str(minimal),
            "HOME": str(self.tmp),
            "HYDRA_MB_TEAM1_CONFIRM": "yes",
            "HYDRA_TEST_SENTINEL": str(self.sentinel),
        }
        result = subprocess.run(
            [str(minimal / "bash"), str(RUNNER), "--lab", str(self.lab),
             "--bin-dir", str(self.bin_dir), "--suites", "guard_pair"],
            cwd=str(self.tmp), env=env, capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("pgrep", result.stderr)
        self.assertFalse(self.lab.exists(), "lab was created before the detector check")


if __name__ == "__main__":
    unittest.main(verbosity=2)
