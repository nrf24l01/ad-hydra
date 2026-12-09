#!/usr/bin/env python3
"""Owned, bounded lab network namespace + veth and cgroup scope.

The M3 lab does not assert these bounds: it creates them. Everything here is a
narrow, owned-prefix operation:

* two namespaces named ``hydra-m3-<token>-s`` / ``-c``;
* one veth pair, server ``lab0`` = 192.0.2.10/30, client ``lab1`` = 192.0.2.9/30;
* a cgroup v2 sub-scope with bounded ``memory.max``/``memory.swap.max``/``cpu.max``.

The cgroup scope is created under the operator's bounded delegated systemd scope
(``hydra-m3-<token>-init`` is the owned child the harness process moves itself
into so the scope can enable controllers). Without such a scope the lab fails
closed with the exact required launch command; it never invents limits.

There is no wildcard, no ``ip route``/``tc``/iptables change, no unrelated
namespace, and no host-network traffic. If setup fails the lab hard-stops before
any traffic.

The ``runner`` and cgroup file writer are injected so the tests assert the exact
argv and file writes without touching the host.
"""

from __future__ import annotations

import os
import re

import m3_contract as contract
# The own-cgroup derivation is shared with the host probe: cgroup v2 exposes a
# process's limits only in its own (non-root) cgroup directory.
from m3_host import (CGROUP_ROOT, current_cgroup_dir,  # noqa: F401 (seam)
                     owned_init_parent)

_ALLOWED = contract.LAB_NET
_NS_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
# `ip netns add` mounts a tmpfs here; `ip netns del` removes the namespaces but
# not the mount, so owned teardown must remove it when this run created it.
RUN_NETNS_DIR = "/run/netns"


def _owned_prefix(token: str) -> str:
    contract.validate_token(token)
    return f"{_ALLOWED['namespace_prefix']}{token}"


def namespace_names(token: str) -> dict:
    prefix = _owned_prefix(token)
    return {"server": f"{prefix}-s", "client": f"{prefix}-c"}


def scope_name(token: str) -> str:
    return f"{contract.CGROUP_SCOPE_PREFIX}{token}"


def init_scope_name(token: str) -> str:
    """The owned child the harness process moves into before delegation."""
    return f"{scope_name(token)}{contract.CGROUP_INIT_SUFFIX}"


def _controller_set(text: str | None) -> set[str]:
    return {token.lstrip("+-") for token in (text or "").split()}


def setup_argv(token: str) -> list[list[str]]:
    """The exact, ordered setup commands. No route/qdisc/wildcard."""
    names = namespace_names(token)
    interface = _ALLOWED["interface"]
    client_interface = _ALLOWED["client_interface"]
    return [
        ["ip", "netns", "add", names["server"]],
        ["ip", "netns", "add", names["client"]],
        ["ip", "-n", names["server"], "link", "add", interface, "type", "veth",
         "peer", "name", client_interface],
        ["ip", "-n", names["server"], "link", "set", client_interface,
         "netns", names["client"]],
        ["ip", "-n", names["server"], "addr", "add",
         f"{_ALLOWED['server_address']}/30", "dev", interface],
        ["ip", "-n", names["client"], "addr", "add",
         f"{_ALLOWED['client_address']}/30", "dev", client_interface],
        ["ip", "-n", names["server"], "link", "set", "lo", "up"],
        ["ip", "-n", names["client"], "link", "set", "lo", "up"],
        ["ip", "-n", names["server"], "link", "set", interface, "up"],
        ["ip", "-n", names["client"], "link", "set", client_interface, "up"],
    ]


def teardown_argv(token: str) -> list[list[str]]:
    names = namespace_names(token)
    return [
        ["ip", "netns", "del", names["server"]],
        ["ip", "netns", "del", names["client"]],
    ]


def _default_writer(path: str, text: str) -> None:
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(text)
        handle.flush()
        os.fsync(handle.fileno())


def _default_reader(path: str) -> str | None:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            return handle.read(4096)
    except OSError:
        return None


class LabNet:
    def __init__(self, *, runner, writer=_default_writer,
                 reader=_default_reader, makedirs=os.makedirs,
                 confirm=lambda argv, code: code == 0, stat=os.stat,
                 getpid=os.getpid, exists=os.path.exists,
                 listdir=os.listdir):
        self._runner = runner
        self._writer = writer
        self._reader = reader
        self._makedirs = makedirs
        self._confirm = confirm
        self._stat = stat
        self._getpid = getpid
        self._exists = exists
        self._listdir = listdir
        # The operator's delegated scope. Cached because the harness moves
        # itself into an owned init child, after which /proc/self/cgroup points
        # one level deeper for the rest of the run.
        self._scope_parent = None
        self._init_path = None
        self._controllers_enabled = False
        # Whether /run/netns existed before this run created its namespaces;
        # None means no create() ran, so ownership is unknown.
        self._run_netns_preexisting = None

    @staticmethod
    def host_netns_path() -> str:
        return "/proc/self/ns/net"

    @staticmethod
    def lab_netns_path(namespace: str) -> str:
        if not _NS_RE.match(namespace or ""):
            raise ValueError("namespace name is not owned")
        return f"/var/run/netns/{namespace}"

    def _inode(self, path: str) -> int | None:
        try:
            return int(self._stat(path).st_ino)
        except (OSError, AttributeError):
            return None

    def create(self, token: str, *, memory_max: int, swap_max: int,
               cpu_max: int) -> dict:
        # Record whether the /run/netns tmpfs predates this run BEFORE the first
        # `ip netns add` (which is what mounts it), so teardown only ever
        # removes a mount this run created.
        self._run_netns_preexisting = bool(self._exists(RUN_NETNS_DIR))
        host_inode = self._inode(self.host_netns_path())
        commands = []
        for argv in setup_argv(token):
            result = self._runner.run(argv, timeout=15)
            commands.append({"argv": argv, "returncode": result.returncode})
            if not self._confirm(argv, result.returncode):
                return {"ok": False, "stage": "netns", "commands": commands,
                        "failed": argv,
                        "run_netns_preexisting": self._run_netns_preexisting}
        names = namespace_names(token)
        present = self._namespaces_present(names)
        if not present:
            return {"ok": False, "stage": "netns_identity",
                    "commands": commands, "namespaces": names,
                    "run_netns_preexisting": self._run_netns_preexisting}
        lab_inode = self._inode(self.lab_netns_path(names["server"]))
        netns_fresh = (host_inode is not None and lab_inode is not None
                       and lab_inode != host_inode)
        scope = self._create_scope(token, memory_max=memory_max,
                                   swap_max=swap_max, cpu_max=cpu_max)
        if not scope["ok"]:
            return {"ok": False, "stage": "cgroup", "commands": commands,
                    "scope": scope,
                    "run_netns_preexisting": self._run_netns_preexisting}
        return {"ok": True, "commands": commands, "namespaces": names,
                "scope": scope, "netns_fresh": netns_fresh,
                "host_netns_inode": host_inode,
                "lab_netns_inode": lab_inode,
                "run_netns_preexisting": self._run_netns_preexisting}

    def _cleanup_run_netns(self) -> tuple[dict, bool]:
        """Remove the /run/netns tmpfs mount only when this run created it.

        Returns ``(report, ok)``. A mount that predates the run, holds foreign
        namespaces, or whose ownership is unknown is reported and left alone.
        """
        preexisting = self._run_netns_preexisting
        report = {"path": RUN_NETNS_DIR, "preexisting": preexisting,
                  "present": None, "entries": None, "unmounted": False,
                  "removed": False, "umount_rc": None, "reason": None}
        report["present"] = bool(self._exists(RUN_NETNS_DIR))
        if preexisting is None:
            report["reason"] = "ownership_unknown"
            return report, True
        if preexisting:
            report["reason"] = "preexisting_mount_left_alone"
            return report, True
        if not report["present"]:
            report["removed"] = True
            return report, True
        try:
            entries = list(self._listdir(RUN_NETNS_DIR))
        except OSError:
            entries = []
        report["entries"] = len(entries)
        if entries:
            # Someone else's namespaces live in this mount: never unmount it.
            report["reason"] = "not_empty_foreign_namespaces"
            return report, True
        result = self._runner.run(["umount", RUN_NETNS_DIR], timeout=10)
        report["umount_rc"] = result.returncode
        if result.returncode != 0:
            report["reason"] = "umount_failed"
            return report, False
        report["unmounted"] = True
        try:
            os.rmdir(RUN_NETNS_DIR)
            report["removed"] = True
        except FileNotFoundError:
            report["removed"] = True
        except OSError:
            report["reason"] = "rmdir_failed"
            return report, False
        return report, True

    def _namespaces_present(self, names: dict) -> bool:
        result = self._runner.run(["ip", "netns", "list"], timeout=5)
        if result.returncode != 0:
            return False
        listed = result.stdout
        return names["server"] in listed and names["client"] in listed

    def _delegated_parent(self) -> tuple[str | None, str]:
        """The operator's delegated scope, or a typed refusal reason."""
        if self._scope_parent:
            return self._scope_parent, "ok"
        parent = current_cgroup_dir(self._reader)
        if not parent:
            return None, "no_cgroup_v2"
        if parent == CGROUP_ROOT:
            # cgroup v2 has no limit files at the root, and the lab must be
            # bounded by the scope the operator launched us in.
            return None, "hierarchy_root"
        # A re-run inside the same scope after a crash may already be in the
        # owned init child; the delegated scope is its parent.
        nested = owned_init_parent(parent)
        if nested is not None:
            parent = nested
        # Cache immediately: after the move into the init child, /proc/self/cgroup
        # points one level deeper, so cleanup must not re-derive from it.
        self._scope_parent = parent
        return parent, "ok"

    def _ensure_controllers(self, parent: str, token: str) -> dict:
        """Make the delegated scope able to hand controllers to a child.

        The kernel's no-internal-process rule forbids enabling a controller in a
        cgroup that holds processes, and the scope holds this process. So the
        harness first moves itself into an owned init child; the ancestor
        scope's ``memory.max`` still bounds it hierarchically.
        """
        available = _controller_set(
            self._reader(f"{parent}/cgroup.controllers"))
        if not {"memory", "cpu"} <= available:
            return {"ok": False, "reason": "controllers_not_delegated",
                    "parent": parent,
                    "available": sorted(available),
                    "required_launch_command": contract.launch_command(token)}
        enabled = _controller_set(
            self._reader(f"{parent}/cgroup.subtree_control"))
        if {"memory", "cpu"} <= enabled:
            return {"ok": True, "enabled": False, "parent": parent,
                    "init": self._init_path}
        init_path = f"{parent}/{init_scope_name(token)}"
        try:
            self._makedirs(init_path, exist_ok=True)
            # Record the owned init cgroup BEFORE any further write: once the
            # process is moved into it, cleanup must be able to report it even
            # if the controllers-enable write below fails.
            self._init_path = init_path
            self._writer(f"{init_path}/cgroup.procs", f"{int(self._getpid())}\n")
            self._writer(f"{parent}/cgroup.subtree_control", "+memory +cpu\n")
        except OSError as error:
            return {"ok": False, "reason": "controller_enable_failed",
                    "error": type(error).__name__, "parent": parent,
                    "init": init_path,
                    "required_launch_command": contract.launch_command(token)}
        self._controllers_enabled = True
        return {"ok": True, "enabled": True, "parent": parent,
                "init": init_path}

    def _create_scope(self, token: str, *, memory_max: int, swap_max: int,
                      cpu_max: int) -> dict:
        parent, reason = self._delegated_parent()
        if parent is None:
            return {"ok": False, "reason": reason,
                    "required_launch_command": contract.launch_command(token)}
        controllers = self._ensure_controllers(parent, token)
        if not controllers["ok"]:
            return {"ok": False, "reason": controllers["reason"],
                    "delegation": controllers,
                    "required_launch_command":
                        contract.launch_command(token)}
        self._controllers_enabled = True
        path = f"{parent}/{scope_name(token)}"
        try:
            self._makedirs(path, exist_ok=True)
            self._writer(f"{path}/memory.max", f"{int(memory_max)}\n")
            self._writer(f"{path}/memory.swap.max", f"{int(swap_max)}\n")
            self._writer(f"{path}/cpu.max", f"{int(cpu_max)} 100000\n")
        except OSError as error:
            return {"ok": False, "reason": type(error).__name__, "path": path,
                    "required_launch_command": contract.launch_command(token)}
        return {"ok": True, "path": path,
                "procs": f"{path}/cgroup.procs",
                "parent": parent, "init": self._init_path,
                "controllers_enabled": controllers.get("enabled", False)}

    def join(self, scope: dict, pid: int) -> dict:
        procs = scope.get("procs")
        if not procs:
            return {"ok": False, "reason": "no_scope"}
        try:
            self._writer(procs, f"{int(pid)}\n")
        except OSError as error:
            return {"ok": False, "reason": type(error).__name__}
        return {"ok": True, "pid": pid}

    def destroy(self, token: str, scope: dict | None = None) -> dict:
        results = []
        for argv in teardown_argv(token):
            result = self._runner.run(argv, timeout=15)
            results.append({"argv": argv, "returncode": result.returncode})
        removed_scope = False
        scope_path = scope.get("path") if isinstance(scope, dict) else None
        if not scope_path:
            # Re-derive from the token so a partial prepare that lost the scope
            # object still removes the owned cgroup directory. The parent is the
            # stored delegated scope: after the init-cgroup move,
            # /proc/self/cgroup points at the owned init child, so re-reading it
            # would produce a bogus <init>/<scope> path.
            parent = self._scope_parent
            scope_path = f"{parent}/{scope_name(token)}" if parent else None
        if scope_path:
            try:
                os.rmdir(scope_path)
                removed_scope = True
            except FileNotFoundError:
                removed_scope = True
            except OSError:
                removed_scope = False
        # The owned init child holds this process, so it cannot be removed while
        # the harness runs; the operator's systemd scope releases the tree when
        # the process exits. Report the real state instead of claiming removal.
        init = None
        if self._init_path:
            try:
                os.rmdir(self._init_path)
                init = {"path": self._init_path, "removed": True}
            except FileNotFoundError:
                init = {"path": self._init_path, "removed": True}
            except OSError:
                init = {"path": self._init_path, "removed": False,
                        "reason": "in_use_by_harness_process",
                        "released_by": "operator_scope_teardown"}
        # An init cgroup left behind by a *failed* controllers-enable is not a
        # legitimate part of a completed run: it must not let cleanup PASS.
        orphaned = bool(init and init["removed"] is False
                        and not self._controllers_enabled)
        run_netns, run_netns_ok = self._cleanup_run_netns()
        report = {"ok": all(item["returncode"] == 0 for item in results)
                  and (scope is None or removed_scope)
                  and not orphaned and run_netns_ok,
                  "commands": results, "scope_removed": removed_scope,
                  "scope_path": scope_path, "init_cgroup": init,
                  "run_netns": run_netns}
        if orphaned:
            report["reason"] = "init_cgroup_remaining"
            report["message"] = (
                "an owned init cgroup remains after a failed controllers-enable; "
                "it is reported and released by the operator scope teardown, and "
                "cleanup does not claim a clean host")
        elif not run_netns_ok:
            report["reason"] = "run_netns_remaining"
            report["message"] = (
                "an owned /run/netns tmpfs mount remains after teardown; it is "
                "reported and cleanup does not claim a clean host")
        return report
