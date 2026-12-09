#!/usr/bin/env python3
"""Round-9 production-path regressions: the three run-2 blocking defects.

Run 2 never measured a case because the production entrypoint could not start:
``production_deps`` had no production default for ``runner``/``spawn``, the host
preflight read cgroup limits at the hierarchy root (where cgroup v2 exposes
none), and the lab scope was created under a cgroup that cannot enable
controllers. The Docker precondition also needed precise, operator-actionable
semantics for a standing unrelated lab.

These tests drive the REAL ``production_deps``/``HostFacts``/``LabNet``/
``_preflight_gates`` code with only the lowest-level effects mocked (filesystem
reader/writer, makedirs, subprocess, stat). No cgroup, mount, namespace, socket,
container, network, Hydra, BPF, SSH or VM operation is performed.
"""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import m3_contract as contract  # noqa: E402
import m3_host as host  # noqa: E402
import m3_labnet as labnet  # noqa: E402
import m3_main as main  # noqa: E402
import m3_process as process  # noqa: E402
import m3_runner as runner  # noqa: E402
import m3_runtime as runtime  # noqa: E402

TOKEN = "r9-run-20261209"
CGROUP = "/sys/fs/cgroup"
SCOPE = f"{CGROUP}/system.slice/hydra-m3-harness.scope"
OWN_CGROUP = "0::/system.slice/hydra-m3-harness.scope\n"


# --- lowest-level fakes -----------------------------------------------------

class FakeFs:
    def __init__(self, files, *, free_bytes=3 * 1024 ** 3):
        self.files = files
        self.free_bytes = free_bytes

    def reader(self, path):
        return self.files.get(path)

    def statvfs(self, path):
        class V:
            f_bavail = self.free_bytes // 4096
            f_frsize = 4096
        return V()


class FakeRunner:
    def __init__(self, results=None):
        self.results = results or {}
        self.calls = []

    def run(self, argv, *, timeout, stdin=None, env=None, cwd=None):
        argv = [str(item) for item in argv]
        self.calls.append(argv)
        entry = self.results.get(tuple(argv), (0, ""))
        rc, out = entry[0], entry[1]
        missing = bool(entry[2]) if len(entry) > 2 else False
        return process.CommandResult(argv=tuple(argv), returncode=rc,
                                     stdout=out, stderr="",
                                     executable_missing=missing)


def host_facts(files, *, runner_results=None, docker_opt_in=False):
    fs = FakeFs(files)
    fake = FakeRunner(runner_results)
    probe = host.HostFacts(
        reader=fs.reader, statvfs=fs.statvfs, geteuid=lambda: 0,
        confstr=lambda name: "glibc 2.39", runner=fake,
        sha256=lambda path: contract.PROBE_SHA256,
        pins={name: {"path": "/frozen/" + name,
                     "sha256": contract.PROBE_SHA256}
              for name in contract.FROZEN_ARTIFACTS},
        docker_opt_in=docker_opt_in, token=TOKEN)
    return probe, fs, fake


def delegated_files(*, memory="2147483648", swap="0", cpu="200000 100000",
                    controllers="+memory +cpu\n", cgroup=OWN_CGROUP):
    files = {
        "/proc/self/cgroup": cgroup,
        f"{CGROUP}/cgroup.controllers": "+memory +cpu\n",
        f"{SCOPE}/cgroup.controllers": controllers,
        f"{SCOPE}/memory.max": memory + "\n",
        f"{SCOPE}/memory.swap.max": swap + "\n",
        f"{SCOPE}/cpu.max": cpu + "\n",
        "/proc/net/route": "Iface Destination\n",
    }
    return files


def docker_output(*rows):
    return "".join("\t".join(row) + "\n" for row in rows)


class CgroupFs:
    """Mocked cgroup filesystem: the exact paths LabNet reads and writes."""

    def __init__(self, *, cgroup=OWN_CGROUP, controllers="+memory +cpu\n",
                 subtree=""):
        self.cgroup = cgroup
        self.controllers = controllers
        self.subtree = subtree
        self.writes = {}
        self.dirs = []

    def reader(self, path):
        if path == "/proc/self/cgroup":
            return self.cgroup
        if path.endswith("/cgroup.controllers"):
            return self.controllers
        if path.endswith("/cgroup.subtree_control"):
            return self.subtree or None
        return None

    def writer(self, path, text):
        if path.endswith("cgroup.procs"):
            self.writes[path] = self.writes.get(path, "") + text
        else:
            self.writes[path] = text
        if path.endswith("cgroup.subtree_control"):
            self.subtree = text

    def makedirs(self, path, exist_ok=False):
        self.dirs.append(path)


class LabRunner(FakeRunner):
    """Runner for LabNet: every ip command succeeds, netns list is populated."""

    def run(self, argv, *, timeout, stdin=None, env=None, cwd=None):
        argv = [str(item) for item in argv]
        self.calls.append(argv)
        out = ""
        if argv[:3] == ["ip", "netns", "list"]:
            names = labnet.namespace_names(TOKEN)
            out = f"{names['server']}\n{names['client']}\n"
        return process.CommandResult(argv=tuple(argv), returncode=0,
                                     stdout=out, stderr="")


def lab_net(fs):
    def stat(path):
        class Info:
            st_ino = 111 if path == "/proc/self/ns/net" else 222
        return Info()

    return labnet.LabNet(
        runner=LabRunner(), writer=fs.writer, reader=fs.reader,
        makedirs=fs.makedirs, confirm=lambda argv, code: code == 0,
        stat=stat, getpid=lambda: 4242)


# --- 1. the production dependency path --------------------------------------

class ProductionDepsDefaults(unittest.TestCase):
    def test_production_deps_constructs_without_any_seams(self):
        deps = runtime.production_deps(token=TOKEN, probe_tool="/frozen/probe")
        self.assertIsInstance(deps.host, host.HostFacts)
        self.assertEqual(deps.host._token, TOKEN)
        self.assertFalse(deps.host._docker_opt_in)
        self.assertIsInstance(deps.process, process.ProcessManager)
        self.assertIsInstance(deps.labnet, labnet.LabNet)

    def test_the_command_layer_defaults_to_the_real_subprocess_runner(self):
        """This is the run-2 KeyError('runner'): no seam used to be a default."""
        calls = {}

        class Completed:
            returncode = 0
            stdout = "ok\n"
            stderr = ""

        def fake_run(argv, **kwargs):
            calls["run"] = (list(argv), kwargs)
            return Completed()

        class FakePopen:
            pid = 4321

            def __init__(self, argv, **kwargs):
                calls["spawn"] = (list(argv), kwargs)

            def wait(self, timeout=None):
                return 0

            def terminate(self):
                return None

            def kill(self):
                return None

        deps = runtime.production_deps(token=TOKEN, probe_tool="/frozen/probe")
        original_run = process.subprocess.run
        original_popen = process.subprocess.Popen
        process.subprocess.run = fake_run
        process.subprocess.Popen = FakePopen
        try:
            result = deps.runner.run(["true"], timeout=3)
            handle = deps.runner.spawn(["sleep", "0"])
        finally:
            process.subprocess.run = original_run
            process.subprocess.Popen = original_popen
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "ok\n")
        self.assertEqual(calls["run"][0], ["true"])
        self.assertEqual(calls["run"][1]["timeout"], 3)
        self.assertEqual(handle.pid, 4321)
        self.assertEqual(calls["spawn"][0], ["sleep", "0"])

    def test_an_absent_executable_is_a_typed_127(self):
        """A missing docker/ip binary is rc 127, not an aborting exception."""
        real = process.SubprocessRunner()

        def missing(argv, **kwargs):
            raise FileNotFoundError(argv[0])

        original = process.subprocess.run
        process.subprocess.run = missing
        try:
            result = real.run(["definitely-not-a-real-binary"], timeout=1)
        finally:
            process.subprocess.run = original
        self.assertEqual(result.returncode, 127)
        self.assertFalse(result.timed_out)

    def test_the_docker_opt_in_reaches_the_host_probe(self):
        deps = runtime.production_deps(token=TOKEN, probe_tool="/frozen/probe",
                                       docker_opt_in=True)
        self.assertTrue(deps.host._docker_opt_in)

    def test_the_entrypoint_passes_the_docker_opt_in_to_the_factory(self):
        captured = {}

        def factory(**kwargs):
            captured.update(kwargs)
            raise RuntimeError("stop after construction")

        original = main.verify_production_inputs
        main.verify_production_inputs = lambda **kwargs: None
        try:
            with self.assertRaises(RuntimeError):
                main.main(["--token", TOKEN, "--run-id", "r9", "--job-root",
                           "/tmp/job", "--execute", "--docker-window-safe"],
                          geteuid=lambda: 0,
                          environ={main.OPERATOR_TOKEN_ENV: "t"},
                          _deps_factory=factory)
        finally:
            main.verify_production_inputs = original
        self.assertEqual(captured.get("token"), TOKEN)
        self.assertIs(captured.get("docker_opt_in"), True)


# --- 2. cgroup limits from the process's own cgroup -------------------------

class HostCgroupDelegation(unittest.TestCase):
    def test_a_bounded_delegated_scope_passes_every_host_gate(self):
        probe, _fs, _runner = host_facts(
            delegated_files(),
            runner_results={tuple(host.DOCKER_PS_ARGV): (0, "")})
        facts = probe.preflight(job_root="/tmp", probe_path="/frozen/probe")
        self.assertEqual(facts["memory_max_bytes"], 2147483648)
        self.assertEqual(facts["swap_max_bytes"], 0)
        self.assertEqual(facts["cpu_max_quota_micros"], 200000)
        gates = {item["name"]: item
                 for item in runner._preflight_gates(facts)}
        host_gates = sorted(name for name in gates if name.startswith("host_")
                            and name != "host_reuse_closure")
        self.assertEqual(host_gates, [
            "host_cgroup_delegated", "host_cgroup_v2", "host_cpu_bound",
            "host_frozen_pins", "host_glibc", "host_headroom",
            "host_memory_bound", "host_netns_inode_readable",
            "host_no_docker_conflict", "host_probe_identity", "host_root",
            "host_swap_zero"])
        for name in host_gates:
            self.assertEqual(gates[name]["status"], runner.PASS,
                             (name, gates[name]))

    def test_the_hierarchy_root_fails_closed_with_the_launch_command(self):
        files = {
            "/proc/self/cgroup": "0::/\n",
            f"{CGROUP}/cgroup.controllers": "+memory +cpu\n",
            "/proc/net/route": "Iface Destination\n",
        }
        probe, _fs, _runner = host_facts(
            files, runner_results={tuple(host.DOCKER_PS_ARGV): (0, "")})
        facts = probe.preflight(job_root="/tmp")
        self.assertEqual(facts["cgroup_dir_source"], "hierarchy_root")
        self.assertIsNone(facts["memory_max_bytes"])
        self.assertFalse(facts["cgroup_delegated"])
        self.assertEqual(facts["cgroup_delegation_reason"], "hierarchy_root")
        gates = {item["name"]: item
                 for item in runner._preflight_gates(facts)}
        self.assertEqual(gates["host_cgroup_delegated"]["status"],
                         runner.NOT_RUN)
        self.assertEqual(
            gates["host_cgroup_delegated"]["detail"]["reason"],
            "hierarchy_root")
        self.assertIn("systemd-run --scope",
                      gates["host_cgroup_delegated"]["detail"]
                      ["required_launch_command"])
        # The bound gates say why, not just "observed: None".
        for name in ("host_memory_bound", "host_swap_zero", "host_cpu_bound"):
            detail = gates[name]["detail"]
            self.assertEqual(detail["cgroup_delegation_reason"],
                             "hierarchy_root", name)
            self.assertIn("systemd-run", detail["required_launch_command"])

    def test_an_unbounded_scope_fails_closed(self):
        probe, _fs, _runner = host_facts(
            delegated_files(memory="max", swap="max", cpu="max 100000"),
            runner_results={tuple(host.DOCKER_PS_ARGV): (0, "")})
        facts = probe.preflight(job_root="/tmp")
        self.assertFalse(facts["cgroup_delegated"])
        self.assertEqual(facts["cgroup_delegation_reason"],
                         "memory_not_bounded")
        gates = {item["name"]: item
                 for item in runner._preflight_gates(facts)}
        self.assertEqual(gates["host_cgroup_delegated"]["status"],
                         runner.NOT_RUN)

    def test_limits_come_from_the_own_cgroup_not_the_root(self):
        files = delegated_files()
        files[f"{CGROUP}/memory.max"] = "max\n"   # must never be read
        probe, _fs, _runner = host_facts(
            files, runner_results={tuple(host.DOCKER_PS_ARGV): (0, "")})
        facts = probe.preflight(job_root="/tmp")
        self.assertEqual(facts["memory_max_bytes"], 2147483648)

    def test_the_owned_init_cgroup_reads_the_operator_scope(self):
        files = delegated_files(
            cgroup=("0::/system.slice/hydra-m3-harness.scope/"
                    "hydra-m3-r9-init\n"))
        probe, _fs, _runner = host_facts(
            files, runner_results={tuple(host.DOCKER_PS_ARGV): (0, "")})
        facts = probe.preflight(job_root="/tmp")
        self.assertEqual(facts["cgroup_dir"], SCOPE)
        self.assertEqual(facts["cgroup_dir_source"], "own_init_parent")
        self.assertTrue(facts["cgroup_delegated"])

    def test_the_production_runtime_preflight_passes_in_a_delegated_scope(self):
        import test_round3_production as r3
        root = Path(tempfile.mkdtemp(prefix="m3-r9-rt-"))
        _world, _deps, rt = r3.make_runtime(root)
        facts = rt.host_preflight()
        self.assertTrue(facts["cgroup_delegated"], facts)
        gates = {item["name"]: item
                 for item in runner._preflight_gates(facts)}
        for name, item in gates.items():
            if name.startswith("host_") and name != "host_reuse_closure":
                self.assertEqual(item["status"], runner.PASS, (name, item))

    def test_the_production_runtime_creates_the_lab_scope_under_the_scope(self):
        import test_round3_production as r3
        root = Path(tempfile.mkdtemp(prefix="m3-r9-rt-"))
        world, _deps, rt = r3.make_runtime(root)
        prepared = rt.prepare_lab(case="saturation-baseline", token=r3.TOKEN,
                                  sequence_base=0)
        scope_path = f"{SCOPE}/{labnet.scope_name(r3.TOKEN)}"
        self.assertEqual(prepared["case"], "saturation-baseline")
        self.assertEqual(world.cgroup_writes[f"{scope_path}/memory.max"],
                         "2147483648\n")
        self.assertEqual(world.cgroup_writes[f"{SCOPE}/cgroup.subtree_control"],
                         "+memory +cpu\n")


# --- 3. the Docker precondition --------------------------------------------

class DockerWindowGate(unittest.TestCase):
    def _gates(self, *, rc, stdout, opt_in=False, missing=False):
        probe, _fs, _runner = host_facts(
            {"/proc/self/cgroup": OWN_CGROUP,
             f"{CGROUP}/cgroup.controllers": "+memory +cpu\n",
             f"{SCOPE}/cgroup.controllers": "+memory +cpu\n",
             f"{SCOPE}/memory.max": "2147483648\n",
             f"{SCOPE}/memory.swap.max": "0\n",
             f"{SCOPE}/cpu.max": "200000 100000\n",
             "/proc/net/route": "Iface Destination\n"},
            runner_results={tuple(host.DOCKER_PS_ARGV): (rc, stdout, missing)},
            docker_opt_in=opt_in)
        facts = probe.preflight(job_root="/tmp")
        return {item["name"]: item
                for item in runner._preflight_gates(facts)}, facts

    def test_a_clean_host_passes(self):
        gates, facts = self._gates(rc=0, stdout="")
        self.assertEqual(gates["host_no_docker_conflict"]["status"],
                         runner.PASS)
        self.assertFalse(facts["docker_conflict"])

    def test_an_absent_docker_passes(self):
        # Only a genuinely missing executable is "absent" (N2).
        gates, _facts = self._gates(rc=127, stdout="", missing=True)
        self.assertEqual(gates["host_no_docker_conflict"]["status"],
                         runner.PASS)
        self.assertEqual(gates["host_no_docker_conflict"]["detail"]["reason"],
                         "docker_not_present")

    def test_a_docker_cli_that_exits_127_is_not_run(self):
        gates, _facts = self._gates(rc=127, stdout="")
        self.assertEqual(gates["host_no_docker_conflict"]["status"],
                         runner.NOT_RUN)
        self.assertEqual(gates["host_no_docker_conflict"]["detail"]["reason"],
                         "docker_observation_failed")

    def test_a_standing_unrelated_lab_is_not_run_and_names_the_opt_in(self):
        gates, _facts = self._gates(
            rc=0, stdout=docker_output(("abc", "ctf-auto-1", "nginx:latest",
                                        "ctf-services")))
        gate = gates["host_no_docker_conflict"]
        self.assertEqual(gate["status"], runner.NOT_RUN)
        self.assertEqual(gate["detail"]["reason"],
                         "standing_unrelated_containers")
        self.assertEqual(gate["detail"]["observed_containers"][0]["name"],
                         "ctf-auto-1")
        self.assertIn("--docker-window-safe", gate["detail"]["message"])
        self.assertFalse(gate["detail"]["operator_declared_window_safe"])

    def test_the_recorded_opt_in_passes_and_keeps_the_observation(self):
        gates, _facts = self._gates(
            rc=0, stdout=docker_output(("abc", "ctf-auto-1", "nginx:latest",
                                        "ctf-services")), opt_in=True)
        gate = gates["host_no_docker_conflict"]
        self.assertEqual(gate["status"], runner.PASS)
        self.assertTrue(gate["detail"]["operator_declared_window_safe"])
        # The observation is not disabled by the assertion.
        self.assertEqual(gate["detail"]["observed_containers"][0]["name"],
                         "ctf-auto-1")
        self.assertIn("operator declared", gate["detail"]["operator_assertion"])

    def test_a_hydra_container_fails_even_with_the_opt_in(self):
        gates, _facts = self._gates(
            rc=0, stdout=docker_output(("def", "hydra-core-1",
                                        "hydra-core:dev", "hydra")),
            opt_in=True)
        gate = gates["host_no_docker_conflict"]
        self.assertEqual(gate["status"], runner.FAIL)
        self.assertEqual(gate["detail"]["reason"], "hydra_container_running")
        self.assertEqual(len(gate["detail"]["hydra_containers"]), 1)

    def test_a_failed_observation_is_never_a_clean_host(self):
        gates, _facts = self._gates(rc=1, stdout="")
        gate = gates["host_no_docker_conflict"]
        self.assertEqual(gate["status"], runner.NOT_RUN)
        self.assertEqual(gate["detail"]["reason"],
                         "docker_observation_failed")


# --- 4. the lab cgroup scope under a delegated parent -----------------------

class LabScopeCreation(unittest.TestCase):
    def test_a_child_scope_is_created_inside_a_delegated_cgroup(self):
        fs = CgroupFs()
        net = lab_net(fs)
        result = net.create(TOKEN, memory_max=2 * 1024 ** 3, swap_max=0,
                            cpu_max=200000)
        self.assertTrue(result["ok"], result)
        scope = result["scope"]
        self.assertEqual(scope["path"], f"{SCOPE}/{labnet.scope_name(TOKEN)}")
        self.assertTrue(scope["controllers_enabled"])
        self.assertEqual(fs.writes[f"{SCOPE}/cgroup.subtree_control"],
                         "+memory +cpu\n")
        init = f"{SCOPE}/{labnet.init_scope_name(TOKEN)}"
        self.assertEqual(fs.writes[f"{init}/cgroup.procs"], "4242\n")
        self.assertEqual(fs.writes[f"{scope['path']}/memory.max"],
                         "2147483648\n")
        self.assertEqual(fs.writes[f"{scope['path']}/memory.swap.max"], "0\n")
        self.assertEqual(fs.writes[f"{scope['path']}/cpu.max"],
                         "200000 100000\n")
        self.assertIn(init, fs.dirs)
        self.assertIn(scope["path"], fs.dirs)

    def test_an_already_delegated_scope_is_not_moved_again(self):
        fs = CgroupFs(subtree="+memory +cpu\n")
        net = lab_net(fs)
        result = net.create(TOKEN, memory_max=2 * 1024 ** 3, swap_max=0,
                            cpu_max=200000)
        self.assertTrue(result["ok"], result)
        self.assertFalse(result["scope"]["controllers_enabled"])
        self.assertFalse([path for path in fs.writes
                          if path.endswith("cgroup.procs")
                          and labnet.init_scope_name(TOKEN) in path])

    def test_creation_at_the_hierarchy_root_fails_closed(self):
        fs = CgroupFs(cgroup="0::/\n")
        net = lab_net(fs)
        result = net.create(TOKEN, memory_max=2 * 1024 ** 3, swap_max=0,
                            cpu_max=200000)
        self.assertFalse(result["ok"])
        self.assertEqual(result["stage"], "cgroup")
        self.assertEqual(result["scope"]["reason"], "hierarchy_root")
        self.assertIn("systemd-run --scope",
                      result["scope"]["required_launch_command"])
        self.assertEqual(fs.writes, {})

    def test_an_undelegated_scope_fails_closed_with_the_launch_command(self):
        fs = CgroupFs(controllers="+cpu\n")
        net = lab_net(fs)
        result = net.create(TOKEN, memory_max=2 * 1024 ** 3, swap_max=0,
                            cpu_max=200000)
        self.assertFalse(result["ok"])
        self.assertEqual(result["scope"]["reason"],
                         "controllers_not_delegated")
        self.assertIn("systemd-run --scope",
                      result["scope"]["required_launch_command"])
        self.assertFalse([path for path in fs.writes
                          if path.endswith("memory.max")])

    def test_a_rerun_inside_the_own_init_child_uses_the_scope_parent(self):
        fs = CgroupFs(
            cgroup=("0::/system.slice/hydra-m3-harness.scope/"
                    + labnet.init_scope_name(TOKEN) + "\n"),
            subtree="+memory +cpu\n")
        net = lab_net(fs)
        result = net.create(TOKEN, memory_max=2 * 1024 ** 3, swap_max=0,
                            cpu_max=200000)
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["scope"]["path"],
                         f"{SCOPE}/{labnet.scope_name(TOKEN)}")
        self.assertEqual(fs.writes[f"{SCOPE}/{labnet.scope_name(TOKEN)}"
                                   "/memory.max"], "2147483648\n")

    def test_a_partial_scope_is_typed_and_removable(self):
        root = Path(tempfile.mkdtemp(prefix="m3-r9-cg-"))
        parent = root / "scope"
        parent.mkdir()
        fs = CgroupFs()

        def writer(path, text):
            if path.endswith("memory.max"):
                raise OSError("cgroup write denied")
            fs.writes[path] = text

        original = labnet.current_cgroup_dir
        labnet.current_cgroup_dir = lambda reader: str(parent)
        try:
            net = labnet.LabNet(
                runner=LabRunner(), writer=writer, reader=fs.reader,
                makedirs=os.makedirs, confirm=lambda argv, code: code == 0,
                stat=lambda path: type("I", (), {"st_ino": 7})(),
                getpid=lambda: 4242)
            result = net.create(TOKEN, memory_max=2 * 1024 ** 3, swap_max=0,
                                cpu_max=200000)
            self.assertFalse(result["ok"])
            self.assertEqual(result["stage"], "cgroup")
            self.assertEqual(result["scope"]["reason"], "OSError")
            scope_dir = parent / labnet.scope_name(TOKEN)
            self.assertTrue(scope_dir.is_dir(), "scope dir was not created")
            destroyed = net.destroy(TOKEN, result["scope"])
            self.assertTrue(destroyed["ok"], destroyed)
            self.assertFalse(scope_dir.exists(), "partial cgroup scope leaked")
        finally:
            labnet.current_cgroup_dir = original


# --- 5. the documented launch recipe ---------------------------------------

class LaunchRecipe(unittest.TestCase):
    def test_the_launch_command_names_the_required_properties(self):
        command = contract.launch_command(TOKEN)
        for fragment in ("systemd-run --scope", "MemoryMax=2G",
                         "MemorySwapMax=0", "CPUQuota=200%",
                         "--property=Delegate=yes", "--execute"):
            self.assertIn(fragment, command)
        self.assertIn(TOKEN, command)

    def test_the_dry_run_prints_the_launch_command(self):
        code, out = main.main(
            ["--token", TOKEN, "--run-id", "r9", "--job-root", "/tmp/job",
             "--dry-run"], geteuid=lambda: 0, environ={})
        self.assertEqual(code, 0)
        self.assertIn("systemd-run --scope", out)
        self.assertIn("not declared", out)


if __name__ == "__main__":
    unittest.main(verbosity=2)
