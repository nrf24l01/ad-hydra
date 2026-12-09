#!/usr/bin/env python3
"""Real host-fact probe: /proc, cgroup v2, glibc, route digest, frozen pins.

The only OS readers are injected (``reader``, ``statvfs``, ``confstr``,
``sha256``) so tests run offline. The production instance uses the defaults.
No file is modified and no process is started.
"""

from __future__ import annotations

import hashlib
import os
import re

import m3_contract as contract
import m3_frozen

CGROUP_ROOT = "/sys/fs/cgroup"
PROC_SELF_CGROUP = "/proc/self/cgroup"
ROUTE_PATH = "/proc/net/route"
NETNS_PATH = "/proc/self/ns/net"

# One bounded `docker ps` read; every field is truncated before it is recorded.
DOCKER_PS_ARGV = ["docker", "ps", "--format",
                  '{{.ID}}\t{{.Names}}\t{{.Image}}'
                  '\t{{.Label "com.docker.compose.project"}}']
DOCKER_MAX_CONTAINERS = 64
DOCKER_FIELD_MAX = 128
HYDRA_CONTAINER_RE = re.compile(r"hydra", re.IGNORECASE)


def _default_reader(path: str) -> str | None:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            return handle.read(1 << 20)
    except OSError:
        return None


def _cgroup_relative(reader=_default_reader) -> tuple[str | None, str]:
    """The process's own cgroup v2 path from ``/proc/self/cgroup``."""
    text = reader(PROC_SELF_CGROUP)
    if text is None:
        return None, "no_proc_self_cgroup"
    for line in text.splitlines():
        if line.startswith("0::"):
            relative = line[3:].strip() or "/"
            return relative, "cgroup_v2"
    return None, "no_cgroup_v2_entry"


def current_cgroup_dir(reader=_default_reader) -> str | None:
    """The directory cgroup v2 exposes this process's own limits in.

    cgroup v2 has no limit files at the hierarchy root, so this is the only
    directory whose ``memory.max``/``cpu.max`` describe the process itself.
    """
    relative, _reason = _cgroup_relative(reader)
    if relative is None:
        return None
    if relative == "/":
        return CGROUP_ROOT
    return CGROUP_ROOT + relative


def owned_init_parent(own_dir: str | None) -> str | None:
    """The delegated scope behind an owned ``<scope>/hydra-m3-<token>-init``."""
    if not own_dir or not own_dir.startswith(CGROUP_ROOT + "/"):
        return None
    name = own_dir.rsplit("/", 1)[-1]
    pattern = re.escape(contract.CGROUP_SCOPE_PREFIX) + r"[A-Za-z0-9_.-]+" + \
        re.escape(contract.CGROUP_INIT_SUFFIX)
    if not re.fullmatch(pattern, name):
        return None
    return own_dir.rsplit("/", 1)[0]


def resolve_cgroup_dir(reader=_default_reader) -> tuple[str | None, str]:
    """Return (directory to read limits from, how it was chosen)."""
    own = current_cgroup_dir(reader)
    if own is None:
        return None, "unavailable"
    if own == CGROUP_ROOT:
        return own, "hierarchy_root"
    parent = owned_init_parent(own)
    if parent is not None:
        return parent, "own_init_parent"
    return own, "own_cgroup"


def _controller_set(text: str | None) -> set[str]:
    return {token.lstrip("+-") for token in (text or "").split()}


def parse_docker_ps(text: str | None) -> list[dict]:
    """Bounded, truncated container observations from one ``docker ps``."""
    entries: list[dict] = []
    for line in (text or "").splitlines():
        if not line.strip():
            continue
        fields = line.split("\t")
        if len(fields) == 1 and "\\t" in fields[0]:
            # Tolerate a CLI that emits the literal escape instead of a tab.
            fields = fields[0].split("\\t")
        entry = {
            "id": (fields[0] if len(fields) > 0 else "")[:DOCKER_FIELD_MAX],
            "name": (fields[1] if len(fields) > 1 else "")[:DOCKER_FIELD_MAX],
            "image": (fields[2] if len(fields) > 2 else "")[:DOCKER_FIELD_MAX],
            "project": (fields[3] if len(fields) > 3 else "")[:DOCKER_FIELD_MAX],
        }
        entries.append(entry)
        if len(entries) >= DOCKER_MAX_CONTAINERS:
            break
    return entries


def hydra_containers(entries: list[dict]) -> list[dict]:
    """The observed containers that belong to a Hydra deployment."""
    return [
        entry for entry in entries
        if any(HYDRA_CONTAINER_RE.search(str(entry.get(field) or ""))
               for field in ("name", "image", "project"))
    ]


def parse_glibc(text: str | None) -> tuple[int, int]:
    match = re.match(r"^glibc\s+(\d+)\.(\d+)", (text or "").strip())
    if not match:
        raise ValueError("confstr did not report a glibc version")
    return int(match.group(1)), int(match.group(2))


def _parse_limit(text: str | None) -> int | None:
    if text is None:
        return None
    text = text.strip()
    if text == "max":
        return 2 ** 63
    try:
        return int(text)
    except ValueError:
        return None


def _parse_cpu_max(text: str | None) -> int | None:
    if text is None:
        return None
    parts = text.split()
    if not parts:
        return None
    if parts[0] == "max":
        return 0
    try:
        return int(parts[0])
    except ValueError:
        return None


def ephemeral_port(*, bind=None):
    """Ask the OS for a free loopback port (bind 127.0.0.1:0, read, close)."""
    import socket
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    if not isinstance(port, int) or not 1 <= port <= 65535:
        raise RuntimeError("could not allocate a loopback port")
    return port


def route_digest(text: str) -> str:
    normalized = "\n".join(
        line.strip() for line in (text or "").splitlines() if line.strip()
    )
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


class HostFacts:
    """Computes the runner's ``host_preflight`` dict from real inputs."""

    def __init__(self, *, reader=_default_reader, statvfs=os.statvfs,
                 geteuid=os.geteuid, confstr=os.confstr, runner=None,
                 sha256=m3_frozen.sha256_file, pins=None,
                 docker_opt_in=False, token=None):
        self._reader = reader
        self._statvfs = statvfs
        self._geteuid = geteuid
        self._confstr = confstr
        self._runner = runner
        self._sha256 = sha256
        self._pins = pins if pins is not None else contract.artifact_pins()
        self._docker_opt_in = docker_opt_in is True
        self._token = token
        self._route_baseline = None
        self._netns_baseline = None

    def _safe_sha(self, path: str) -> str | None:
        try:
            return self._sha256(path)
        except (OSError, FileNotFoundError):
            return None

    def frozen_pin_report(self) -> dict:
        problems = []
        digests = {}
        for name, entry in sorted(self._pins.items()):
            digest = self._safe_sha(entry["path"])
            digests[name] = digest
            if digest is None:
                problems.append(f"{name}: artifact missing")
            elif digest != entry["sha256"]:
                problems.append(f"{name}: hash mismatch")
        return {"ok": not problems, "problems": problems, "digests": digests}

    def _delegation(self, *, cgroup_dir, cgroup_dir_source, controllers,
                    memory, swap, cpu) -> tuple[bool, str]:
        """Whether this process is inside a bounded, delegated cgroup."""
        if cgroup_dir is None:
            return False, "no_cgroup_v2"
        if cgroup_dir_source == "hierarchy_root":
            return False, "hierarchy_root"
        if memory is None or swap is None or cpu is None:
            return False, "limits_unavailable"
        if not {"memory", "cpu"} <= _controller_set(controllers):
            return False, "controllers_not_delegated"
        bounds = contract.HOST_GATES
        if not 0 < memory <= bounds["memory_max_bytes"]:
            return False, "memory_not_bounded"
        if swap != bounds["swap_max_bytes"]:
            return False, "swap_not_zero"
        if not 0 < cpu <= bounds["cpu_max_quota_micros"]:
            return False, "cpu_not_bounded"
        return True, "ok"

    def _launch_command(self) -> str:
        if self._token:
            return contract.launch_command(self._token)
        return contract.LAUNCH_COMMAND_TEMPLATE.replace("{token}", "<token>")

    def _observe_docker(self) -> dict:
        """Observe running containers; never stop, filter or assume."""
        base = {"present": False, "status": "no_runner", "returncode": None,
                "containers": [], "hydra_containers": [],
                "truncated": False, "observed_total": 0}
        if self._runner is None:
            return base
        result = self._runner.run(list(DOCKER_PS_ARGV), timeout=5)
        if result.returncode != 0:
            # "absent" is only sound when the executable itself is missing.
            # A docker CLI that exists and exits 127 (or whose shebang
            # interpreter is missing) is an observation failure, not a clean
            # host, so it stays "unavailable".
            absent = (result.returncode == 127
                      and getattr(result, "executable_missing", False) is True)
            status = "absent" if absent else "unavailable"
            return {**base, "status": status, "returncode": result.returncode,
                    "executable_missing": absent}
        lines = [line for line in (result.stdout or "").splitlines()
                 if line.strip()]
        entries = parse_docker_ps(result.stdout)
        return {
            "present": True,
            "status": "observed",
            "returncode": 0,
            "containers": entries,
            "hydra_containers": hydra_containers(entries),
            "observed_total": len(lines),
            "truncated": len(lines) > DOCKER_MAX_CONTAINERS,
        }

    def preflight(self, *, job_root: str,
                  probe_path: str | None = None) -> dict:
        root_controllers = self._reader(f"{CGROUP_ROOT}/cgroup.controllers")
        cgroup_v2 = root_controllers is not None
        cgroup_dir, cgroup_dir_source = resolve_cgroup_dir(self._reader)
        controllers = (self._reader(f"{cgroup_dir}/cgroup.controllers")
                       if cgroup_dir else None)
        memory = (_parse_limit(self._reader(f"{cgroup_dir}/memory.max"))
                  if cgroup_dir else None)
        swap = (_parse_limit(self._reader(f"{cgroup_dir}/memory.swap.max"))
                if cgroup_dir else None)
        cpu = (_parse_cpu_max(self._reader(f"{cgroup_dir}/cpu.max"))
               if cgroup_dir else None)
        delegated, delegation_reason = self._delegation(
            cgroup_dir=cgroup_dir, cgroup_dir_source=cgroup_dir_source,
            controllers=controllers, memory=memory, swap=swap, cpu=cpu)
        try:
            stats = self._statvfs(job_root)
            free_bytes = stats.f_bavail * stats.f_frsize
        except OSError:
            free_bytes = 0
        docker = self._observe_docker()
        route_text = self._reader(ROUTE_PATH)
        route = route_digest(route_text or "")
        if self._route_baseline is None:
            self._route_baseline = route
        netns_inode = self._safe_netns_inode()
        if self._netns_baseline is None:
            self._netns_baseline = netns_inode
        pins = self.frozen_pin_report()
        probe_sha = self._safe_sha(probe_path) if probe_path else None
        try:
            glibc = parse_glibc(self._confstr("CS_GNU_LIBC_VERSION"))
        except (ValueError, OSError):
            glibc = (0, 0)
        return {
            "uid": self._geteuid(),
            "glibc": glibc,
            "cgroup_v2": cgroup_v2,
            "cgroup_dir": cgroup_dir,
            "cgroup_dir_source": cgroup_dir_source,
            "cgroup_controllers": controllers,
            "cgroup_delegated": delegated,
            "cgroup_delegation_reason": delegation_reason,
            "cgroup_required_launch_command": self._launch_command(),
            "memory_max_bytes": memory,
            "swap_max_bytes": swap,
            "cpu_max_quota_micros": cpu,
            "free_bytes": free_bytes,
            "docker_conflict": bool(docker["containers"]),
            "docker_observation": docker,
            "docker_opt_in": self._docker_opt_in,
            "route_table_digest": route,
            # Readability only; the real lab-vs-host freshness proof is in
            # m3_labnet.create (lab inode != host inode).
            "netns_inode_readable": netns_inode is not None,
            "netns_inode": netns_inode,
            "probe_sha256": probe_sha,
            "frozen_pins_ok": pins["ok"],
            "frozen_pin_problems": pins["problems"],
            "frozen_pin_digests": pins["digests"],
        }

    def _safe_netns_inode(self) -> int | None:
        try:
            return os.stat(NETNS_PATH).st_ino
        except OSError:
            return None

    def capture_route(self) -> dict:
        """Capture the real host route table OUTSIDE any namespace."""
        if self._runner is None:
            return {"rc": 1, "stdout": ""}
        result = self._runner.run(["ip", "route", "show"], timeout=5)
        return {"rc": result.returncode,
                "stdout": result.stdout if result.returncode == 0 else ""}

    def route_unchanged_since(self, baseline_digest: str) -> bool:
        current = route_digest(self._reader(ROUTE_PATH) or "")
        return current == baseline_digest
