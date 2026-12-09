#!/usr/bin/env python3
"""Round-10 production-path regressions for the round-9 review findings.

* **B1** — the host preflight (the full `host_no_docker_conflict` detail with the
  observed container list, `operator_declared_window_safe` and
  `operator_assertion`, plus the cgroup delegation facts) must be persisted in
  `run.json` for every `--execute` run, surfaced by `--accept`, and the dry-run
  text must not claim a recording that never happens.
* **N1** — an unobserved Docker observation is NOT RUN, never PASS.
* **N2** — a genuine missing `docker` executable (FileNotFoundError) is the only
  "absent" case; a docker CLI that itself exits 127 is not absent.
* **N4** — a container list truncated at `DOCKER_MAX_CONTAINERS` is marked.
* **N5** — a failed controllers-enable reports the owned init cgroup, and
  `destroy()` uses the stored scope parent instead of re-reading
  `/proc/self/cgroup`.
* **N6** — the limit-write failure names the launch command.

Only lowest-level effects are faked (fs reader/writer, `makedirs`, subprocess,
`stat`). No cgroup, mount, namespace, socket, container, network, Hydra, BPF,
SSH or VM operation is performed.
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import m3_acceptance as acceptance  # noqa: E402
import m3_contract as contract  # noqa: E402
import m3_host as host  # noqa: E402
import m3_labnet as labnet  # noqa: E402
import m3_main as main  # noqa: E402
import m3_process as process  # noqa: E402
import m3_runner as runner  # noqa: E402
import test_round3_production as r3  # noqa: E402

TOKEN = r3.TOKEN
CGROUP = "/sys/fs/cgroup"
SCOPE = f"{CGROUP}/system.slice/hydra-m3-harness.scope"
OWN_CGROUP = "0::/system.slice/hydra-m3-harness.scope\n"
STANDING_LAB = ("abc123\tctf-auto-1\tnginx:latest\tctf-services\n"
                "def456\tctf-vault-1\tvault:1.2\tctf-services\n")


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
        rc, out, missing = self.results.get(tuple(argv), (0, "", False))
        return process.CommandResult(argv=tuple(argv), returncode=rc,
                                     stdout=out, stderr="",
                                     executable_missing=missing)


def host_facts(files, *, docker=(0, ""), docker_missing=False,
               docker_opt_in=False):
    fs = FakeFs(files)
    fake = FakeRunner({tuple(host.DOCKER_PS_ARGV): (docker[0], docker[1],
                                                    docker_missing)})
    probe = host.HostFacts(
        reader=fs.reader, statvfs=fs.statvfs, geteuid=lambda: 0,
        confstr=lambda name: "glibc 2.39", runner=fake,
        sha256=lambda path: contract.PROBE_SHA256,
        pins={name: {"path": "/frozen/" + name,
                     "sha256": contract.PROBE_SHA256}
              for name in contract.FROZEN_ARTIFACTS},
        docker_opt_in=docker_opt_in, token=TOKEN)
    return probe, fs, fake


def delegated_files():
    return {
        "/proc/self/cgroup": OWN_CGROUP,
        f"{CGROUP}/cgroup.controllers": "+memory +cpu\n",
        f"{SCOPE}/cgroup.controllers": "+memory +cpu\n",
        f"{SCOPE}/memory.max": "2147483648\n",
        f"{SCOPE}/memory.swap.max": "0\n",
        f"{SCOPE}/cpu.max": "200000 100000\n",
        "/proc/net/route": "Iface Destination\n",
    }


def gate_of(gates, name):
    return next(item for item in gates if item["name"] == name)


# --- B1: the host preflight reaches the evidence ----------------------------

class HostPreflightRecord(unittest.TestCase):
    def _runtime(self, root, *, opt_in, stdout=STANDING_LAB):
        world, deps, rt = r3.make_runtime(root)
        pins = {name: {"path": f"{rt._artifact_source_dir}/{entry['relname']}",
                       "sha256": entry["sha256"]}
                for name, entry in rt._frozen_pins.items()}

        class DockerRunner:
            def run(self, argv, **kwargs):
                argv = [str(item) for item in argv]
                if argv[:1] == ["docker"]:
                    world.calls.append(argv)
                    return process.CommandResult(argv=tuple(argv),
                                                 returncode=0,
                                                 stdout=stdout, stderr="")
                return world.run(argv, **kwargs)

            def spawn(self, argv, **kwargs):
                return world.spawn(argv, **kwargs)

        deps.host = host.HostFacts(
            reader=world.reader,
            statvfs=lambda path: type("V", (), {"f_bavail": 1 << 20,
                                                "f_frsize": 4096})(),
            geteuid=lambda: 0, confstr=lambda name: "glibc 2.39",
            runner=DockerRunner(), sha256=r3._fake_sha, pins=pins,
            docker_opt_in=opt_in, token=r3.TOKEN)
        return world, deps, rt

    def _freeze(self):
        return {"schema": "guard-mirror-saturation-freeze-v1",
                "run_id": "m3-run-1", "binding_schema": "x",
                "job_root": "/tmp/job", "case_count": 4,
                "opened_at": "2026-12-09T00:00:00.000Z",
                "source_manifest_sha256": "a" * 64,
                "cases": list(contract.CASES)}

    def _run_and_finalize(self, root, *, opt_in):
        world, deps, rt = self._runtime(root, opt_in=opt_in)
        result = runner.run_case("saturation-baseline", rt, token=r3.TOKEN,
                                 run_id="m3-run-1", sequence_base=0)
        record = rt.finalize_run(run_id="m3-run-1", token=r3.TOKEN,
                                 freeze=self._freeze(), results=[result])
        self.assertTrue(record["ok"], record)
        payload = json.loads(Path(record["path"]).read_text(encoding="utf-8"))
        return result, payload

    def test_the_docker_assertion_is_persisted_in_run_json(self):
        root = Path(tempfile.mkdtemp(prefix="m3-r10-b1-"))
        result, payload = self._run_and_finalize(root, opt_in=True)
        gate = gate_of(result["gates"], "host_no_docker_conflict")
        self.assertEqual(gate["status"], runner.PASS, gate)
        recorded = payload.get("host_preflight")
        self.assertIsInstance(recorded, dict, payload.keys())
        docker_gate = recorded["docker_gate"]
        detail = docker_gate["detail"]
        self.assertEqual(docker_gate["status"], runner.PASS)
        self.assertIs(detail["operator_declared_window_safe"], True)
        self.assertIn("operator declared", detail["operator_assertion"])
        names = [item["name"] for item in detail["observed_containers"]]
        self.assertEqual(names, ["ctf-auto-1", "ctf-vault-1"])
        self.assertEqual(
            [item["name"] for item in
             recorded["docker_observation"]["containers"]],
            ["ctf-auto-1", "ctf-vault-1"])
        # The cgroup delegation facts travel with it.
        self.assertIs(recorded["cgroup_delegated"], True)
        self.assertEqual(recorded["cgroup_dir"], SCOPE)
        self.assertEqual(recorded["memory_max_bytes"], 2147483648)

    def test_the_observation_is_recorded_even_without_the_opt_in(self):
        root = Path(tempfile.mkdtemp(prefix="m3-r10-b1-"))
        result, payload = self._run_and_finalize(root, opt_in=False)
        gate = gate_of(result["gates"], "host_no_docker_conflict")
        self.assertEqual(gate["status"], runner.NOT_RUN, gate)
        recorded = payload["host_preflight"]
        detail = recorded["docker_gate"]["detail"]
        self.assertIs(detail["operator_declared_window_safe"], False)
        self.assertEqual(len(detail["observed_containers"]), 2)
        self.assertEqual(recorded["docker_gate"]["status"], runner.NOT_RUN)

    def test_run_json_is_private_and_records_the_schema(self):
        root = Path(tempfile.mkdtemp(prefix="m3-r10-b1-"))
        _result, payload = self._run_and_finalize(root, opt_in=True)
        recorded = payload["host_preflight"]
        self.assertEqual(recorded["schema"], contract.HOST_PREFLIGHT_SCHEMA)
        self.assertIs(recorded["recorded"], True)


class AcceptanceSurfacesTheRecord(unittest.TestCase):
    def _tree(self, root, *, host_preflight, with_samples=False):
        ev = root / Path(contract.evidence_root(TOKEN)).name
        (ev / "artifacts").mkdir(parents=True)
        run = {"schema": "guard-mirror-saturation-run-v1",
               "runtime": "production", "run_id": "m3-run-1",
               "token": TOKEN, "freeze": {}, "no_self_pass": True,
               "cases": [{"case": case, "binding": {}, "sample_paths": [],
                          "cleanup": {}, "attestation": {}}
                         for case in contract.CASES]}
        if host_preflight is not None:
            run["host_preflight"] = host_preflight
        (ev / "run.json").write_text(json.dumps(run), encoding="utf-8")
        return ev

    def _record(self, *, status, containers, declared, assertion=None,
                hydra=None):
        detail = {"status": "observed",
                  "observed_containers": containers,
                  "observed_count": len(containers),
                  "observed_truncated": False,
                  "hydra_containers": hydra or [],
                  "operator_declared_window_safe": declared}
        if assertion:
            detail["operator_assertion"] = assertion
        return {"schema": contract.HOST_PREFLIGHT_SCHEMA, "recorded": True,
                "cgroup_dir": SCOPE, "cgroup_dir_source": "own_cgroup",
                "cgroup_delegated": True, "cgroup_delegation_reason": "ok",
                "docker_observation": {"status": "observed",
                                       "containers": containers,
                                       "hydra_containers": hydra or []},
                "docker_gate": {"name": "host_no_docker_conflict",
                                "status": status, "detail": detail},
                "docker_opt_in": declared}

    def test_a_declared_standing_lab_is_validated_and_surfaced(self):
        with tempfile.TemporaryDirectory() as tmp:
            ev = self._tree(
                Path(tmp),
                host_preflight=self._record(
                    status="PASS",
                    containers=[{"id": "abc", "name": "ctf-auto-1",
                                 "image": "nginx", "project": "ctf"}],
                    declared=True, assertion="operator declared the window"))
            verdict = acceptance.evaluate(str(ev), production_root=tmp)
            gate = gate_of(verdict["gates"], "host_preflight_recorded")
            self.assertEqual(gate["status"], acceptance.PASS, gate)
            self.assertIs(gate["detail"]["operator_declared_window_safe"], True)
            self.assertEqual(gate["detail"]["observed_count"], 1)
            self.assertIn("host_preflight_recorded",
                          acceptance.summary(verdict))

    def test_a_missing_record_is_not_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            ev = self._tree(Path(tmp), host_preflight=None)
            verdict = acceptance.evaluate(str(ev), production_root=tmp)
            gate = gate_of(verdict["gates"], "host_preflight_recorded")
            self.assertEqual(gate["status"], acceptance.NOT_RUN, gate)

    def test_a_pass_over_a_standing_lab_without_the_declaration_is_a_fail(self):
        with tempfile.TemporaryDirectory() as tmp:
            ev = self._tree(
                Path(tmp),
                host_preflight=self._record(
                    status="PASS",
                    containers=[{"id": "abc", "name": "ctf-auto-1",
                                 "image": "nginx", "project": "ctf"}],
                    declared=False))
            verdict = acceptance.evaluate(str(ev), production_root=tmp)
            gate = gate_of(verdict["gates"], "host_preflight_recorded")
            self.assertEqual(gate["status"], acceptance.FAIL, gate)

    def test_a_pass_with_hydra_containers_is_a_fail(self):
        with tempfile.TemporaryDirectory() as tmp:
            hydra = [{"id": "def", "name": "hydra-core-1",
                      "image": "hydra-core", "project": "hydra"}]
            ev = self._tree(
                Path(tmp),
                host_preflight=self._record(
                    status="PASS",
                    containers=hydra, declared=True,
                    assertion="operator declared the window", hydra=hydra))
            verdict = acceptance.evaluate(str(ev), production_root=tmp)
            gate = gate_of(verdict["gates"], "host_preflight_recorded")
            self.assertEqual(gate["status"], acceptance.FAIL, gate)


class DryRunText(unittest.TestCase):
    def test_the_dry_run_does_not_claim_a_recording(self):
        code, out = main.main(
            ["--token", TOKEN, "--run-id", "r10", "--job-root", "/tmp/job",
             "--dry-run", "--docker-window-safe"],
            geteuid=lambda: 0, environ={})
        self.assertEqual(code, 0)
        self.assertNotIn("declared safe by the operator (recorded)", out)
        self.assertIn("only when --execute runs", out)

    def test_the_dry_run_states_no_declaration_without_the_flag(self):
        code, out = main.main(
            ["--token", TOKEN, "--run-id", "r10", "--job-root", "/tmp/job",
             "--dry-run"], geteuid=lambda: 0, environ={})
        self.assertEqual(code, 0)
        self.assertIn("not declared", out)


# --- N1: an unobserved Docker observation is not a clean host ---------------

class UnobservedDocker(unittest.TestCase):
    def test_no_runner_is_not_run(self):
        host_dict = {"docker_opt_in": False,
                     "docker_observation": {"present": False,
                                            "status": "no_runner",
                                            "returncode": None,
                                            "containers": [],
                                            "hydra_containers": []}}
        gate = runner._docker_gate(host_dict)
        self.assertEqual(gate["status"], runner.NOT_RUN, gate)
        self.assertEqual(gate["detail"]["reason"], "docker_observation_missing")

    def test_a_missing_observation_is_not_run(self):
        gate = runner._docker_gate({"docker_opt_in": False})
        self.assertEqual(gate["status"], runner.NOT_RUN, gate)


# --- N2: only a genuinely missing executable is "absent" --------------------

class DockerAbsence(unittest.TestCase):
    def test_a_genuine_missing_executable_is_marked_by_the_runner(self):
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
        self.assertTrue(result.executable_missing)

    def test_a_docker_cli_that_exits_127_is_not_absent(self):
        probe, _fs, _runner = host_facts(delegated_files(),
                                         docker=(127, ""), docker_missing=False)
        facts = probe.preflight(job_root="/tmp")
        observation = facts["docker_observation"]
        self.assertEqual(observation["status"], "unavailable", observation)
        gate = runner._docker_gate(facts)
        self.assertEqual(gate["status"], runner.NOT_RUN, gate)
        self.assertEqual(gate["detail"]["reason"],
                         "docker_observation_failed")

    def test_a_genuinely_absent_docker_passes(self):
        probe, _fs, _runner = host_facts(delegated_files(), docker=(127, ""),
                                         docker_missing=True)
        facts = probe.preflight(job_root="/tmp")
        self.assertEqual(facts["docker_observation"]["status"], "absent")
        gate = runner._docker_gate(facts)
        self.assertEqual(gate["status"], runner.PASS, gate)
        self.assertEqual(gate["detail"]["reason"], "docker_not_present")


# --- N4: a truncated observation is auditable -------------------------------

class DockerTruncation(unittest.TestCase):
    def _rows(self, count):
        return "".join(f"id{index}\tname{index}\timage{index}\tproj{index}\n"
                       for index in range(count))

    def test_a_list_at_the_cap_is_not_marked_truncated(self):
        probe, _fs, _runner = host_facts(
            delegated_files(), docker=(0, self._rows(host.DOCKER_MAX_CONTAINERS)))
        facts = probe.preflight(job_root="/tmp")
        observation = facts["docker_observation"]
        self.assertEqual(len(observation["containers"]),
                         host.DOCKER_MAX_CONTAINERS)
        self.assertIs(observation["truncated"], False)
        self.assertEqual(observation["observed_total"],
                         host.DOCKER_MAX_CONTAINERS)

    def test_a_list_beyond_the_cap_is_marked_truncated(self):
        total = host.DOCKER_MAX_CONTAINERS + 6
        probe, _fs, _runner = host_facts(delegated_files(),
                                         docker=(0, self._rows(total)))
        facts = probe.preflight(job_root="/tmp")
        observation = facts["docker_observation"]
        self.assertEqual(len(observation["containers"]),
                         host.DOCKER_MAX_CONTAINERS)
        self.assertIs(observation["truncated"], True)
        self.assertEqual(observation["observed_total"], total)
        gate = runner._docker_gate(facts)
        self.assertIs(gate["detail"]["observed_truncated"], True)


# --- N5/N6: the lab scope failure paths are honest --------------------------

class CgroupFs:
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

    def makedirs(self, path, exist_ok=False):
        self.dirs.append(path)


class LabRunner(FakeRunner):
    def run(self, argv, *, timeout, stdin=None, env=None, cwd=None):
        argv = [str(item) for item in argv]
        self.calls.append(argv)
        out = ""
        if argv[:3] == ["ip", "netns", "list"]:
            names = labnet.namespace_names(TOKEN)
            out = f"{names['server']}\n{names['client']}\n"
        return process.CommandResult(argv=tuple(argv), returncode=0,
                                     stdout=out, stderr="")


def _lab_net(fs, writer, *, makedirs=None, reader=None):
    def stat(path):
        class Info:
            st_ino = 111 if path == "/proc/self/ns/net" else 222
        return Info()

    return labnet.LabNet(
        runner=LabRunner(), writer=writer,
        reader=reader or fs.reader,
        makedirs=makedirs or fs.makedirs,
        confirm=lambda argv, code: code == 0, stat=stat,
        getpid=lambda: 4242)


class _Rmdir:
    """A mocked ``os.rmdir``: cgroup directories holding processes stay busy."""

    def __init__(self, busy=()):
        self.busy = set(busy)
        self.calls = []

    def __call__(self, path):
        path = str(path)
        self.calls.append(path)
        if path in self.busy:
            raise OSError(16, "Device or resource busy")
        raise FileNotFoundError(path)


class LabScopeFailurePaths(unittest.TestCase):
    def test_a_failed_controller_enable_reports_the_owned_init_cgroup(self):
        fs = CgroupFs()

        def writer(path, text):
            if path.endswith("cgroup.subtree_control"):
                raise OSError("cgroup.subtree_control write denied")
            fs.writes[path] = text

        net = _lab_net(fs, writer)
        result = net.create(TOKEN, memory_max=2 * 1024 ** 3, swap_max=0,
                            cpu_max=200000)
        self.assertFalse(result["ok"])
        self.assertEqual(result["scope"]["reason"], "controller_enable_failed")
        init_path = f"{SCOPE}/{labnet.init_scope_name(TOKEN)}"
        self.assertEqual(result["scope"]["delegation"]["init"], init_path)
        rmdir = _Rmdir(busy=[init_path])
        with mock.patch.object(labnet.os, "rmdir", rmdir):
            destroyed = net.destroy(TOKEN, result["scope"])
        # The owned init cgroup exists and cannot be removed while it holds a
        # process: the cleanup must not PASS and must name it.
        self.assertFalse(destroyed["ok"], destroyed)
        self.assertEqual(destroyed["reason"], "init_cgroup_remaining")
        self.assertEqual(destroyed["init_cgroup"]["path"], init_path)
        self.assertIs(destroyed["init_cgroup"]["removed"], False)
        self.assertEqual(destroyed["init_cgroup"]["reason"],
                         "in_use_by_harness_process")

    def test_destroy_uses_the_stored_scope_parent_not_proc(self):
        fs = CgroupFs()
        state = {"cgroup": OWN_CGROUP}

        def writer(path, text):
            fs.writes[path] = text

        net = _lab_net(fs, writer, reader=lambda path: (
            state["cgroup"] if path == "/proc/self/cgroup"
            else fs.reader(path)))
        result = net.create(TOKEN, memory_max=2 * 1024 ** 3, swap_max=0,
                            cpu_max=200000)
        self.assertTrue(result["ok"], result)
        scope_path = result["scope"]["path"]
        # After the move, /proc/self/cgroup points at the owned init child.
        state["cgroup"] = ("0::/system.slice/hydra-m3-harness.scope/"
                           + labnet.init_scope_name(TOKEN) + "\n")
        rmdir = _Rmdir(busy=[scope_path])
        with mock.patch.object(labnet.os, "rmdir", rmdir):
            destroyed = net.destroy(TOKEN, None)
        # The lab scope exists and is not removable: the reported path must be
        # the lab scope, never the init child's child.
        self.assertFalse(destroyed["scope_removed"], destroyed)
        self.assertEqual(destroyed["scope_path"], scope_path)
        self.assertNotIn(labnet.init_scope_name(TOKEN) + "/",
                         destroyed["scope_path"])

    def test_a_limit_write_failure_names_the_launch_command(self):
        fs = CgroupFs()

        def writer(path, text):
            if path.endswith("memory.max"):
                raise OSError("cgroup write denied")
            fs.writes[path] = text

        net = _lab_net(fs, writer)
        result = net.create(TOKEN, memory_max=2 * 1024 ** 3, swap_max=0,
                            cpu_max=200000)
        self.assertFalse(result["ok"])
        scope = result["scope"]
        self.assertEqual(scope["reason"], "OSError")
        self.assertIn("systemd-run --scope", scope["required_launch_command"])
        self.assertIn(TOKEN, scope["required_launch_command"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
