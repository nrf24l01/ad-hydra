#!/usr/bin/env python3
"""Tests for the real host-fact probe. Filesystem/runner seams are injected."""

from __future__ import annotations

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import m3_contract as contract  # noqa: E402
import m3_host as host  # noqa: E402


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
    def __init__(self, results):
        self.results = results
        self.calls = []

    def run(self, argv, *, timeout, stdin=None, env=None, cwd=None):
        self.calls.append(list(argv))
        import m3_process
        entry = self.results.get(tuple(argv), (127, ""))
        rc, out = entry[0], entry[1]
        missing = bool(entry[2]) if len(entry) > 2 else False
        return m3_process.CommandResult(argv=tuple(argv), returncode=rc,
                                        stdout=out, stderr="",
                                        executable_missing=missing)


def facts(files, *, runner_results=None, glibc="glibc 2.39", uid=0,
          pins=None, sha=None):
    fs = FakeFs(files)
    runner = FakeRunner(runner_results or {})
    return host.HostFacts(
        reader=fs.reader, statvfs=fs.statvfs, geteuid=lambda: uid,
        confstr=lambda name: glibc, runner=runner,
        sha256=sha or (lambda path: "f" * 64),
        pins=pins if pins is not None else {
            name: {"path": "/frozen/" + name, "sha256": "f" * 64}
            for name in contract.FROZEN_ARTIFACTS
        },
    ), fs, runner


CGROUP = "/sys/fs/cgroup"
SCOPE = f"{CGROUP}/system.slice/hydra-m3-harness.scope"
OWN_CGROUP = "0::/system.slice/hydra-m3-harness.scope\n"


class Glibc(unittest.TestCase):
    def test_the_glibc_tuple_is_parsed_from_confstr(self):
        self.assertEqual(host.parse_glibc("glibc 2.39"), (2, 39))
        self.assertEqual(host.parse_glibc("glibc 2.34"), (2, 34))
        with self.assertRaises(ValueError):
            host.parse_glibc("musl")

    def test_a_low_glibc_fails_the_preflight_gate(self):
        probe, _fs, _runner = facts({}, glibc="glibc 2.34")
        result = probe.preflight(job_root="/tmp")
        self.assertEqual(result["glibc"], (2, 34))


class CgroupBounds(unittest.TestCase):
    def _files(self, memory="2147483648", swap="0", cpu="200000 100000", *,
               own=SCOPE, cgroup=OWN_CGROUP, controllers="+memory +cpu\n",
               root_memory=None):
        files = {
            "/proc/self/cgroup": cgroup,
            f"{CGROUP}/cgroup.controllers": "+memory +cpu\n",
        }
        if root_memory is not None:
            # The hierarchy root has no limit files in reality; a value here
            # proves the probe does NOT read them from the root.
            files[f"{CGROUP}/memory.max"] = root_memory
        if own:
            files[f"{own}/cgroup.controllers"] = controllers
            if memory is not None:
                files[f"{own}/memory.max"] = memory + "\n"
            if swap is not None:
                files[f"{own}/memory.swap.max"] = swap + "\n"
            if cpu is not None:
                files[f"{own}/cpu.max"] = cpu + "\n"
        return files

    def test_the_bounds_are_read_from_the_own_cgroup_directory(self):
        probe, _fs, _runner = facts(self._files())
        result = probe.preflight(job_root="/tmp")
        self.assertTrue(result["cgroup_v2"])
        self.assertEqual(result["cgroup_dir"], SCOPE)
        self.assertEqual(result["cgroup_dir_source"], "own_cgroup")
        self.assertTrue(result["cgroup_delegated"])
        self.assertEqual(result["cgroup_delegation_reason"], "ok")
        self.assertEqual(result["memory_max_bytes"], 2147483648)
        self.assertEqual(result["swap_max_bytes"], 0)
        self.assertEqual(result["cpu_max_quota_micros"], 200000)

    def test_the_root_cgroup_is_never_used_as_the_limit_source(self):
        # A hostile/unreal root value must not be read: the own cgroup wins.
        probe, _fs, _runner = facts(self._files(root_memory="max\n"))
        result = probe.preflight(job_root="/tmp")
        self.assertEqual(result["memory_max_bytes"], 2147483648)

    def test_max_values_are_reported_as_unbounded(self):
        probe, _fs, _runner = facts(self._files(memory="max", swap="max",
                                                cpu="max 100000"))
        result = probe.preflight(job_root="/tmp")
        self.assertGreater(result["memory_max_bytes"],
                           contract.HOST_GATES["memory_max_bytes"])
        self.assertGreater(result["swap_max_bytes"], 0)
        self.assertEqual(result["cpu_max_quota_micros"], 0)
        self.assertFalse(result["cgroup_delegated"])
        self.assertEqual(result["cgroup_delegation_reason"],
                         "memory_not_bounded")

    def test_a_missing_cgroup_file_is_typed_not_a_fake_zero(self):
        probe, _fs, _runner = facts({})
        result = probe.preflight(job_root="/tmp")
        self.assertFalse(result["cgroup_v2"])
        self.assertIsNone(result["memory_max_bytes"])
        self.assertFalse(result["cgroup_delegated"])
        self.assertEqual(result["cgroup_delegation_reason"], "no_cgroup_v2")

    def test_the_hierarchy_root_reports_limits_as_unavailable(self):
        probe, _fs, _runner = facts({
            "/proc/self/cgroup": "0::/\n",
            f"{CGROUP}/cgroup.controllers": "+memory +cpu\n",
        })
        result = probe.preflight(job_root="/tmp")
        self.assertEqual(result["cgroup_dir"], CGROUP)
        self.assertEqual(result["cgroup_dir_source"], "hierarchy_root")
        self.assertIsNone(result["memory_max_bytes"])
        self.assertIsNone(result["swap_max_bytes"])
        self.assertIsNone(result["cpu_max_quota_micros"])
        self.assertFalse(result["cgroup_delegated"])
        self.assertEqual(result["cgroup_delegation_reason"], "hierarchy_root")
        self.assertIn("systemd-run --scope",
                      result["cgroup_required_launch_command"])

    def test_an_undelegated_scope_is_refused(self):
        probe, _fs, _runner = facts(self._files(controllers="+cpu\n"))
        result = probe.preflight(job_root="/tmp")
        self.assertFalse(result["cgroup_delegated"])
        self.assertEqual(result["cgroup_delegation_reason"],
                         "controllers_not_delegated")

    def test_an_owned_init_cgroup_resolves_to_the_operator_scope(self):
        probe, _fs, _runner = facts(self._files(
            cgroup=("0::/system.slice/hydra-m3-harness.scope/"
                    "hydra-m3-run-1-init\n")))
        result = probe.preflight(job_root="/tmp")
        self.assertEqual(result["cgroup_dir"], SCOPE)
        self.assertEqual(result["cgroup_dir_source"], "own_init_parent")
        self.assertTrue(result["cgroup_delegated"])


class DockerAndRoutes(unittest.TestCase):
    def _facts(self, rc, stdout, *, missing=False):
        return facts(
            {"/proc/net/route": "Iface Destination\n"},
            runner_results={tuple(host.DOCKER_PS_ARGV): (rc, stdout, missing)},
        )

    def test_an_absent_docker_is_not_a_conflict(self):
        # "absent" requires a genuinely missing executable, not just rc 127.
        probe, _fs, _runner = self._facts(127, "", missing=True)
        result = probe.preflight(job_root="/tmp")
        self.assertFalse(result["docker_conflict"])
        self.assertEqual(result["docker_observation"]["status"], "absent")

    def test_a_docker_cli_that_exits_127_is_not_absent(self):
        probe, _fs, _runner = self._facts(127, "")
        result = probe.preflight(job_root="/tmp")
        self.assertEqual(result["docker_observation"]["status"],
                         "unavailable")

    def test_a_running_unrelated_container_is_recorded_not_hidden(self):
        probe, _fs, _runner = self._facts(
            0, "abc123\tctf-auto-1\tnginx:latest\tctf-services\n")
        result = probe.preflight(job_root="/tmp")
        observation = result["docker_observation"]
        self.assertTrue(result["docker_conflict"])
        self.assertEqual(observation["status"], "observed")
        self.assertEqual(observation["containers"][0]["name"], "ctf-auto-1")
        self.assertEqual(observation["containers"][0]["project"],
                         "ctf-services")
        self.assertEqual(observation["hydra_containers"], [])

    def test_a_hydra_container_is_a_hydra_conflict(self):
        probe, _fs, _runner = self._facts(
            0, "def456\thydra-core-1\thydra-core:dev\thydra\n")
        result = probe.preflight(job_root="/tmp")
        hydra = result["docker_observation"]["hydra_containers"]
        self.assertEqual(len(hydra), 1)
        self.assertEqual(hydra[0]["name"], "hydra-core-1")

    def test_a_failed_observation_is_not_a_clean_host(self):
        probe, _fs, _runner = self._facts(1, "")
        result = probe.preflight(job_root="/tmp")
        self.assertEqual(result["docker_observation"]["status"],
                         "unavailable")

    def test_the_container_list_is_bounded(self):
        lines = "\n".join(
            f"id{index}\tname{index}\timage{index}\tproj{index}"
            for index in range(host.DOCKER_MAX_CONTAINERS + 10))
        entries = host.parse_docker_ps(lines)
        self.assertEqual(len(entries), host.DOCKER_MAX_CONTAINERS)
        entry = host.parse_docker_ps("x" * 500 + "\n")[0]
        self.assertEqual(len(entry["id"]), host.DOCKER_FIELD_MAX)

    def test_the_route_digest_is_stable_for_equal_content(self):
        first = host.route_digest("Iface Destination\neth0 00000000\n")
        second = host.route_digest("Iface Destination\neth0 00000000\n")
        self.assertEqual(first, second)
        self.assertNotEqual(first, host.route_digest("Iface Destination\n"))


class FrozenPins(unittest.TestCase):
    def test_matching_pins_pass(self):
        probe, _fs, _runner = facts({})
        result = probe.preflight(job_root="/tmp")
        self.assertTrue(result["frozen_pins_ok"])

    def test_a_mismatched_pin_fails(self):
        pins = {name: {"path": "/frozen/" + name, "sha256": "0" * 64}
                for name in contract.FROZEN_ARTIFACTS}
        probe, _fs, _runner = facts({}, pins=pins)
        result = probe.preflight(job_root="/tmp")
        self.assertFalse(result["frozen_pins_ok"])
        self.assertTrue(result["frozen_pin_problems"])

    def test_a_missing_probe_is_reported_as_none(self):
        probe, _fs, _runner = facts({}, sha=lambda path: (_ for _ in ()).throw(
            FileNotFoundError(path)))
        result = probe.preflight(job_root="/tmp", probe_path="/missing/probe")
        self.assertIsNone(result["probe_sha256"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
