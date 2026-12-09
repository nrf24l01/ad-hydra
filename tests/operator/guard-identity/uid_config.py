#!/usr/bin/env python3
"""Pure renderer/validator for the distinct-UID Guard/Core lab.

This module never opens a socket, starts a process or touches the host.  It
renders the exact Guard TOML and Core snapshot for one transport and prints the
launch argv the driver must use.  The argv builders are pure so the shell tests
can assert the launch semantics without running a privileged child.

Two launch shapes exist, and they are not interchangeable:

* every **dropped-privilege** role (Core, the three negative peers, the fixture,
  the untrusted child, the connect probes and the preflight exec probe) goes
  through ``uid_exec.py drop-exec``, which empties the bounding set and lets the
  kernel's uid transition clear the permitted/effective sets *before* the
  ``execve`` decision, then verifies the measured state.  ``setpriv``'s
  ``--bounding-set/--inh-caps/--ambient-caps`` argv cannot do that: it restores
  the effective set it captured while still root (Team2 run 6 measured a
  ``0700 root:root`` exec as uid 61003 succeeding with ``rc=0``).
* the **Guard** role keeps the reviewed ``setpriv`` ambient-capability argv --
  raising ambient capabilities needs ``CAP_SETPCAP`` and therefore cannot be
  done after the drop -- and appends ``uid_exec.py verify-exec --expect guard``,
  so the ``hydra-guard`` exec is decided with exactly
  ``CAP_BPF+CAP_NET_ADMIN+CAP_PERFMON``
  and nothing else.

The product contract this lab exercises is unchanged:

* ``socket_mode`` is ``0600`` or ``0660`` (``apps/hydra-guard/src/config/mod.rs``);
* ``allowed_core_uid`` is an explicit numeric uid, never a group or a name;
* the socket parent must be a real directory owned by Guard/root and not
  group- or world-writable (``apps/hydra-guard/src/security/mod.rs``).

This harness only ever renders ``0660`` and a non-root Core uid.  It refuses to
render the same-uid ``0600`` shape because that would not prove TB-05.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

# The numeric identities are lab-only and deliberately temporary.  No passwd or
# group entry is created; setpriv accepts numeric ids without a passwd entry.
GUARD_UID = 61001
GUARD_GID = 61000
SHARED_GID = 61000
CORE_UID = 61002
CORE_GID = 61002
WRONG_UID = 61003
WRONG_GID = 61003
WRONG_GROUP_UID = 61004
WRONG_GROUP_GID = 61004
UNTRUSTED_UID = 61005
UNTRUSTED_GID = 61005
FIXTURE_UID = 61006
FIXTURE_GID = 61006
ROOT_UID = 0
ROOT_GID = 0

# Exact capability indexes from linux/capability.h.
#
# Guard is allowed exactly CAP_NET_ADMIN (12) + CAP_BPF (39) + CAP_PERFMON (38);
# Core and every child get none.  CAP_PERFMON is part of the recorded attachment
# contract per DECISIONS047: the kernel verifier only permits pointer arithmetic
# on map/stack pointers when `allow_ptr_leaks` is true, which requires
# CAP_PERFMON (or root).  Team2 run 8 measured the refusal with exactly the older
# pair.  The mask stays EXACT: any extra or missing capability fails.
CAP_NET_ADMIN = 12
CAP_BPF = 39
CAP_PERFMON = 38
FORBIDDEN_CAPS = (2, 19, 21)  # CAP_DAC_READ_SEARCH, CAP_SYS_PTRACE, CAP_SYS_ADMIN

SOCKET_MODE = 0o660
SAFE_SOCKET_MODES = (0o600, 0o660)

# The reviewed exec shim.  It is staged inside the traversable lab root as
# `tools/uid_exec.py` (0640 root:61000), exactly like the other runtime helpers,
# and bound to its source bytes by `capture_runtime_bindings`.
EXEC_SHIM_REL = "tools/uid_exec.py"


def exec_shim_path(lab_root: str) -> str:
    return f"{lab_root}/{EXEC_SHIM_REL}"

# Bounded fixture ports.  The service port is the only captured port; the
# extra UDP port is the out-of-scope control.
TCP_PORT = 21080
UDP_PORT = 21090
OUT_OF_SCOPE_PORT = 21999

TRANSPORTS = ("tcp", "udp")
SERVICE_IDS = {"tcp": "guard-tcp", "udp": "guard-udp"}
PORTS = {"tcp": TCP_PORT, "udp": UDP_PORT}

_TOKEN_RE = re.compile(r"^[a-z0-9]{8,32}$")
_SHA_RE = re.compile(r"^[0-9a-f]{64}$")
_LAB_RE = re.compile(r"^/run/hydra-guard-uid-[a-z0-9]{8,32}$")
_VETH_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,14}$")
_SUBNET_RE = re.compile(r"^10\.[0-9]{1,3}\.[0-9]{1,3}$")


def _validate_token(token: str) -> None:
    if not _TOKEN_RE.match(token):
        raise ValueError("token must be 8..32 lowercase alphanumeric characters")


def _validate_sha(value: str, label: str) -> None:
    if not _SHA_RE.match(value):
        raise ValueError(f"{label} must be 64 lowercase hex characters")


def _validate_lab(lab_root: str) -> None:
    if not _LAB_RE.match(lab_root):
        raise ValueError(
            "lab root must be exactly /run/hydra-guard-uid-<8..32 lowercase token>"
        )


def _validate_veth(veth: str) -> None:
    if not _VETH_RE.match(veth):
        raise ValueError("veth name must be <=15 lowercase alphanumeric/dash characters")


def _validate_subnet(subnet: str) -> None:
    if not _SUBNET_RE.match(subnet):
        raise ValueError("subnet must be a /30 base such as 10.213.76")


def render_guard_toml(
    transport: str,
    *,
    lab_root: str,
    token: str,
    object_sha: str,
    veth: str,
    subnet: str,
) -> str:
    """Render the Guard TOML for exactly one guard-backed service."""
    if transport not in TRANSPORTS:
        raise ValueError(f"unknown transport {transport!r}")
    _validate_token(token)
    _validate_lab(lab_root)
    _validate_sha(object_sha, "object_sha")
    _validate_veth(veth)
    _validate_subnet(subnet)
    service = SERVICE_IDS[transport]
    port = PORTS[transport]
    return f"""# Generated by the guard-identity driver. Lab-only; no secrets.
# Transport: {transport}; one guard-backed service.
socket = "{lab_root}/run/guard.sock"
socket_mode = 0o660
state_file = "{lab_root}/guard/last-good.json"
allowed_core_uid = {CORE_UID}

[capture]
enabled = true
spool_path = "{lab_root}/guard/spool"
spool_quota_bytes = 8388608
history_bytes = 1048576
history_ttl_ms = 600000
preview_bytes = 128
max_flows = 256
tcp_idle_ms = 60000
udp_idle_ms = 10000
out_of_order_segments = 32
reassembly_window_bytes = 65536
global_pending_bytes = 4194304
sample_max_bytes = 4096

[kernel]
expected_object_sha256 = "{object_sha}"

[mirror]
enabled = false

[snapshot]
revision = 1

[[snapshot.services]]
id = "{service}"
transport = "{transport}"
protocol_id = "raw"
enabled = true
retain_history = true

[snapshot.services.backend]
kind = "guard"
interfaces = ["{veth}"]
local_addresses = ["{subnet}.1"]
service_ports = [{port}]
inspection_mode = "observe"
on_unavailable = "allow"
"""


def render_core_snapshot(
    transport: str,
    *,
    veth: str,
    subnet: str,
) -> str:
    """Render the Core desired snapshot for exactly one guard-backed service."""
    if transport not in TRANSPORTS:
        raise ValueError(f"unknown transport {transport!r}")
    _validate_veth(veth)
    _validate_subnet(subnet)
    snapshot = {
        "revision": 1,
        "services": [
            {
                "id": SERVICE_IDS[transport],
                "transport": transport,
                "protocol_id": "raw",
                "enabled": True,
                "retain_history": True,
                "backend": {
                    "kind": "guard",
                    "interfaces": [veth],
                    "local_addresses": [f"{subnet}.1"],
                    "service_ports": [PORTS[transport]],
                    "inspection_mode": "observe",
                    "on_unavailable": "allow",
                },
            }
        ],
    }
    return json.dumps(snapshot, indent=2) + "\n"


def validate_guard_text(text: str, *, expect_transport: str | None = None) -> list[str]:
    """Return human-readable problems; an empty list means the lab contract holds."""
    problems: list[str] = []
    try:
        import tomllib

        guard = tomllib.loads(text)
    except Exception as error:  # noqa: BLE001 - reported as a validation problem
        return [f"TOML parse failed: {error}"]

    mode = guard.get("socket_mode")
    if mode not in SAFE_SOCKET_MODES:
        problems.append(f"socket_mode {mode!r} is not 0600/0660")
    if mode != SOCKET_MODE:
        problems.append("TB-05 requires socket_mode = 0o660 for distinct uids")
    if guard.get("allowed_core_uid") != CORE_UID:
        problems.append(f"allowed_core_uid must be {CORE_UID}")
    if guard.get("allowed_core_uid") == 0:
        problems.append("allowed_core_uid = 0 is forbidden")
    socket = str(guard.get("socket", ""))
    if not socket.startswith("/run/hydra-guard-uid-"):
        problems.append("socket must live under the /run distinct-uid lab root")
    if not socket.endswith("/run/guard.sock"):
        problems.append("socket must be <lab>/run/guard.sock")
    state = str(guard.get("state_file", ""))
    if not state.endswith("/guard/last-good.json"):
        problems.append("state_file must be <lab>/guard/last-good.json")
    capture = guard.get("capture") or {}
    if capture.get("enabled") is not True:
        problems.append("capture.enabled must be true")
    spool = str(capture.get("spool_path", ""))
    if not spool.endswith("/guard/spool"):
        problems.append("capture.spool_path must be <lab>/guard/spool")
    if capture.get("spool_quota_bytes", 0) < 8388608:
        problems.append("spool_quota_bytes must be at least 8388608")
    if capture.get("history_bytes", 0) < 1048576:
        problems.append("history_bytes must be at least 1048576")
    mirror = guard.get("mirror") or {}
    if mirror.get("enabled") is not False:
        problems.append("mirror.enabled must be false")
    snapshot = guard.get("snapshot") or {}
    if snapshot.get("revision") != 1:
        problems.append("snapshot.revision must be 1")
    services = snapshot.get("services") or []
    if len(services) != 1:
        problems.append("exactly one snapshot service is required")
        return problems
    service = services[0]
    transport = service.get("transport")
    if expect_transport and transport != expect_transport:
        problems.append(f"service transport {transport!r} != {expect_transport!r}")
    if transport not in TRANSPORTS:
        problems.append(f"unknown service transport {transport!r}")
        return problems
    if service.get("id") != SERVICE_IDS[transport]:
        problems.append(f"service id must be {SERVICE_IDS[transport]}")
    backend = service.get("backend") or {}
    if backend.get("kind") != "guard":
        problems.append("service backend.kind must be guard")
    if backend.get("service_ports") != [PORTS[transport]]:
        problems.append(f"service_ports must be [{PORTS[transport]}]")
    if backend.get("inspection_mode") != "observe":
        problems.append("inspection_mode must be observe")
    if backend.get("on_unavailable") != "allow":
        problems.append("on_unavailable must be allow")
    if not backend.get("interfaces"):
        problems.append("backend.interfaces must name the owned veth")
    return problems


def validate_core_snapshot(text: str, *, expect_transport: str | None = None) -> list[str]:
    problems: list[str] = []
    try:
        snapshot = json.loads(text)
    except Exception as error:  # noqa: BLE001
        return [f"JSON parse failed: {error}"]
    if snapshot.get("revision") != 1:
        problems.append("revision must be 1")
    services = snapshot.get("services") or []
    if len(services) != 1:
        problems.append("exactly one service is required")
        return problems
    service = services[0]
    transport = service.get("transport")
    if expect_transport and transport != expect_transport:
        problems.append(f"service transport {transport!r} != {expect_transport!r}")
    if transport not in TRANSPORTS:
        problems.append(f"unknown service transport {transport!r}")
        return problems
    if service.get("id") != SERVICE_IDS[transport]:
        problems.append(f"service id must be {SERVICE_IDS[transport]}")
    backend = service.get("backend") or {}
    if backend.get("kind") != "guard":
        problems.append("backend.kind must be guard")
    if backend.get("service_ports") != [PORTS[transport]]:
        problems.append(f"service_ports must be [{PORTS[transport]}]")
    if backend.get("inspection_mode") != "observe":
        problems.append("inspection_mode must be observe")
    if backend.get("on_unavailable") != "allow":
        problems.append("on_unavailable must be allow")
    return problems


def ready_path(lab_root: str, name: str) -> str:
    """The shim-completion marker for one role.

    The marker is written by the shim *after* the capability verification and
    immediately before its ``execve``; the driver waits for it instead of
    guessing from ``/proc``.  It lives in a root-owned `ready/` directory so a
    dropped role can never write it (the shim opens it while still root).
    """
    return f"{lab_root}/ready/{name}.json"


def drop_exec_argv(program: str, args: list[str], *, uid: int, gid: int,
                   supplementary: tuple[int, ...], lab_root: str,
                   ready: str = "") -> list[str]:
    """The one shape every dropped-privilege role uses.

    ``uid_exec.py drop-exec`` runs as root, empties the capability bounding set,
    clears the ambient set, then drops groups/gid/uid.  The kernel clears the
    permitted and effective sets on that uid transition, so the ``execve`` of
    ``program`` is decided with no capability at all; the shim re-reads its own
    ``/proc/self/status`` and refuses to exec unless every vector is zero.  The
    literal ``--`` keeps the "prefix up to the separator" bootstrap shape.

    ``uid 0`` is the reviewed root peer and must be requested explicitly, so this
    builder cannot be repurposed as a general "exec as root" primitive.
    """
    if not lab_root:
        raise ValueError("lab_root is required to locate the reviewed exec shim")
    argv = [
        "python3",
        exec_shim_path(lab_root),
        "drop-exec",
        "--uid",
        str(uid),
        "--gid",
        str(gid),
        "--groups",
        ",".join(str(group) for group in supplementary),
    ]
    if ready:
        argv.extend(["--ready", ready])
    if uid == 0:
        argv.append("--allow-uid-zero")
    argv.extend(["--", program, *args])
    return argv


def verify_exec_argv(program: str, args: list[str], *, expect: str,
                     lab_root: str, ready: str = "") -> list[str]:
    """The verification hop appended after ``setpriv``'s ambient work."""
    if not lab_root:
        raise ValueError("lab_root is required to locate the reviewed exec shim")
    argv = [
        "python3",
        exec_shim_path(lab_root),
        "verify-exec",
        "--expect",
        expect,
    ]
    if ready:
        argv.extend(["--ready", ready])
    argv.extend(["--", program, *args])
    return argv


SETPRIV_CAP_OPTIONS = ("--bounding-set", "--inh-caps", "--ambient-caps")


def launcher_problems(argv: list[str], *, role: str) -> list[str]:
    """Prove the launch shape cannot repeat the run-6 capability leak.

    The invariant: whatever execs the role's program must have had its
    permitted/effective sets cleared (or reduced to the reviewed mask) *before*
    that ``execve``, and the harness must verify it from the child's own
    ``/proc/self/status``.  ``setpriv``'s capability options alone cannot
    promise that -- it keeps the permitted set alive across the uid change and
    restores the effective set it captured while root -- so they are only
    allowed in front of ``verify-exec``.
    """
    problems: list[str] = []
    if not argv:
        return [f"{role}: empty launch argv"]
    shim_name = EXEC_SHIM_REL.rsplit("/", 1)[-1]
    positions = [index for index, token in enumerate(argv)
                 if token.rsplit("/", 1)[-1] == shim_name]
    if not positions:
        return [f"{role}: launch argv has no reviewed exec shim ({shim_name})"]
    index = positions[0]
    if index == 0 or argv[index - 1] != "python3":
        problems.append(f"{role}: the exec shim is not started through python3")
    mode = argv[index + 1] if index + 1 < len(argv) else ""
    if mode not in ("drop-exec", "verify-exec"):
        problems.append(f"{role}: the exec shim has no reviewed mode")
    setpriv_caps = [token for token in argv
                    if token.startswith(SETPRIV_CAP_OPTIONS)]
    if [token for token in argv[index + 2:]
            if token.startswith(SETPRIV_CAP_OPTIONS)]:
        problems.append(f"{role}: setpriv capability options appear after the exec shim")
    if mode == "verify-exec":
        if not argv or argv[0] != "setpriv":
            problems.append(
                f"{role}: verify-exec requires the reviewed setpriv ambient launch"
            )
        if "--expect" not in argv[index:]:
            problems.append(f"{role}: verify-exec has no capability expectation")
    elif mode == "drop-exec":
        if setpriv_caps:
            problems.append(
                f"{role}: drop-exec must not rely on setpriv capability options"
            )
        if "setpriv" in argv:
            problems.append(
                f"{role}: drop-exec is the only privilege drop and must not nest setpriv"
            )
    if "--" not in argv[index:]:
        problems.append(f"{role}: the exec shim has no program separator")
    return problems


def guard_launch_argv(guard_bin: str, config: str, *, lab_root: str) -> list[str]:
    """Exact non-root Guard launch.

    The bounding set is restricted *before* the inheritable/ambient additions so
    the kernel accepts them, then the uid/gid drop happens.  ``setpriv`` applies
    the options to the current process and only the final execve is unprivileged,
    so the execve capability transform leaves exactly the ambient pair.  The
    exec of ``hydra-guard`` is then made by ``verify-exec``, which refuses to
    continue unless all five capability vectors are exactly
    ``CAP_BPF+CAP_NET_ADMIN+CAP_PERFMON``: ``setpriv`` keeps the permitted set
  alive across
    the uid change and restores the effective set, so its own exec of the
    interpreter is not the decision that matters -- the verified hop is.
    """
    return [
        "setpriv",
        "--reuid",
        str(GUARD_UID),
        "--regid",
        str(GUARD_GID),
        "--clear-groups",
        "--bounding-set=-all,+bpf,+net_admin,+perfmon",
        "--inh-caps=+bpf,+net_admin,+perfmon",
        "--ambient-caps=+bpf,+net_admin,+perfmon",
        "--nnp",
        "--",
        *verify_exec_argv(
            guard_bin,
            ["--config", config],
            expect="guard",
            lab_root=lab_root,
            # Guard is already dropped when it writes its marker, so the marker
            # lives in Guard's own `0700 guard:guard` directory.  Nothing else in
            # the lab can write it, and no permission is widened for it.
            ready=f"{lab_root}/guard/ready.json",
        ),
    ]


def core_launch_argv(
    core_bin: str,
    *,
    lab_root: str,
    socket: str,
    guard_socket: str,
    database: str,
    key: str,
    snapshot: str,
    listen: str,
    origin: str,
    uid: int = CORE_UID,
    gid: int = CORE_GID,
    supplementary: tuple[int, ...] = (SHARED_GID,),
    ready_name: str = "core",
) -> list[str]:
    # The shared group is exactly what the role needs to traverse the 0750 lab
    # root; an empty tuple means "no supplementary group" and is rendered as an
    # empty --groups list, never as a second, conflicting option.
    return drop_exec_argv(
        core_bin,
        [
            "--socket",
            socket,
            "--guard-socket",
            guard_socket,
            "--database",
            database,
            "--key",
            key,
            "serve",
            "--snapshot",
            snapshot,
            "--listen",
            listen,
            "--origin",
            origin,
        ],
        uid=uid,
        gid=gid,
        supplementary=supplementary,
        lab_root=lab_root,
        ready=ready_path(lab_root, ready_name),
    )


def probe_launch_argv(
    core_bin: str,
    *,
    lab_root: str,
    uid: int,
    gid: int,
    supplementary: tuple[int, ...],
    guard_socket: str,
    database: str,
    key: str,
    snapshot: str,
    listen: str,
    origin: str,
) -> list[str]:
    """A real Core process as the wrong peer.  It never opens a raw socket by hand."""
    return core_launch_argv(
        core_bin,
        lab_root=lab_root,
        socket=f"/nonexistent/proxy-{uid}.sock",
        guard_socket=guard_socket,
        database=database,
        key=key,
        snapshot=snapshot,
        listen=listen,
        origin=origin,
        uid=uid,
        gid=gid,
        supplementary=supplementary,
        ready_name=f"probe-{uid}",
    )


def no_cap_launch_argv(program: str, args: list[str], *, uid: int, gid: int,
                       supplementary: tuple[int, ...], lab_root: str,
                       ready_name: str = "") -> list[str]:
    return drop_exec_argv(
        program,
        args,
        uid=uid,
        gid=gid,
        supplementary=supplementary,
        lab_root=lab_root,
        ready=ready_path(lab_root, ready_name) if ready_name else "",
    )


def fixture_launch_argv(
    fixture_script: str,
    *,
    lab_root: str,
    subnet: str,
    tcp_port: int,
    udp_port: int,
    out_of_scope_port: int,
    log: str,
    ready: str,
    max_seconds: int = 900,
    uid: int = FIXTURE_UID,
    gid: int = FIXTURE_GID,
    supplementary: tuple[int, ...] = (SHARED_GID,),
) -> list[str]:
    """The bounded synthetic fixture server, dropped to the fixture uid.

    The fixture keeps its own primary gid (61006) and gets the shared group as a
    supplementary group so it can traverse the `0750 root:61000` lab root, the
    same way the authorized Core does.  Its private `fixture/` directory stays
    `0700 fixture:fixture`; the group grants traversal only, never read access to
    Core or Guard state.
    """
    return no_cap_launch_argv(
        "python3",
        [
            fixture_script,
            "server",
            "--bind",
            f"{subnet}.1",
            "--tcp-port",
            str(tcp_port),
            "--udp-port",
            str(udp_port),
            "--extra-udp-port",
            str(out_of_scope_port),
            "--log",
            log,
            "--ready",
            ready,
            "--max-seconds",
            str(max_seconds),
        ],
        uid=uid,
        gid=gid,
        supplementary=supplementary,
        lab_root=lab_root,
        ready_name="fixture",
    )


def connect_probe_argv(
    connect_script: str,
    *,
    uid: int,
    gid: int,
    supplementary: tuple[int, ...],
    socket: str,
    lab_root: str,
    timeout_ms: int = 2000,
) -> list[str]:
    """The narrow no-bytes Unix connect probe, dropped to one lab uid."""
    return no_cap_launch_argv(
        "python3",
        [
            connect_script,
            "--socket",
            socket,
            "--lab-root",
            lab_root,
            "--timeout-ms",
            str(timeout_ms),
        ],
        uid=uid,
        gid=gid,
        supplementary=supplementary,
        lab_root=lab_root,
    )


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    render = sub.add_parser("render")
    render.add_argument("--transport", choices=TRANSPORTS, required=True)
    render.add_argument("--lab-root", required=True)
    render.add_argument("--token", required=True)
    render.add_argument("--object-sha", required=True)
    render.add_argument("--veth", required=True)
    render.add_argument("--subnet", required=True)
    render.add_argument("--guard-out", required=True)
    render.add_argument("--core-out", required=True)

    check = sub.add_parser("check")
    check.add_argument("--transport", choices=TRANSPORTS, required=True)
    check.add_argument("--guard", required=True)
    check.add_argument("--core", required=True)

    fixture = sub.add_parser("fixture-argv")
    fixture.add_argument("--script", required=True)
    fixture.add_argument("--lab-root", required=True)
    fixture.add_argument("--subnet", required=True)
    fixture.add_argument("--tcp-port", type=int, required=True)
    fixture.add_argument("--udp-port", type=int, required=True)
    fixture.add_argument("--out-of-scope-port", type=int, required=True)
    fixture.add_argument("--log", required=True)
    fixture.add_argument("--ready", required=True)
    fixture.add_argument("--max-seconds", type=int, default=900)

    setpriv = sub.add_parser("setpriv")
    setpriv.add_argument("--role", choices=("guard", "core", "probe-wrong-uid",
                                            "probe-wrong-group", "probe-root",
                                            "connect-wrong-uid", "connect-wrong-group",
                                            "connect-root", "fixture", "untrusted"),
                         required=True)
    setpriv.add_argument("--binary", required=True)
    setpriv.add_argument("--connect-script", default="uid_connect.py")
    setpriv.add_argument("--lab-root", default="/run/hydra-guard-uid-aaaaaaaa")
    setpriv.add_argument("--listen", default="127.0.0.1:28080")
    setpriv.add_argument("--probe-root", default="")
    setpriv.add_argument("--origin", default="https://localhost:28080")

    args = parser.parse_args(argv)
    if args.command == "render":
        guard = render_guard_toml(
            args.transport,
            lab_root=args.lab_root,
            token=args.token,
            object_sha=args.object_sha,
            veth=args.veth,
            subnet=args.subnet,
        )
        core = render_core_snapshot(args.transport, veth=args.veth, subnet=args.subnet)
        Path(args.guard_out).write_text(guard, encoding="utf-8")
        Path(args.core_out).write_text(core, encoding="utf-8")
        return 0
    if args.command == "check":
        guard_text = Path(args.guard).read_text(encoding="utf-8")
        core_text = Path(args.core).read_text(encoding="utf-8")
        problems = validate_guard_text(guard_text, expect_transport=args.transport)
        problems += validate_core_snapshot(core_text, expect_transport=args.transport)
        for problem in problems:
            print(problem, file=sys.stderr)
        return 0 if not problems else 1
    if args.command == "fixture-argv":
        out = fixture_launch_argv(
            args.script,
            lab_root=args.lab_root,
            subnet=args.subnet,
            tcp_port=args.tcp_port,
            udp_port=args.udp_port,
            out_of_scope_port=args.out_of_scope_port,
            log=args.log,
            ready=args.ready,
            max_seconds=args.max_seconds,
        )
        sys.stdout.buffer.write(b"\0".join(item.encode() for item in out))
        return 0
    if args.command == "setpriv":
        lab = args.lab_root
        if args.role == "guard":
            out = guard_launch_argv(args.binary, f"{lab}/guard/guard.toml",
                                    lab_root=lab)
        elif args.role == "core":
            out = core_launch_argv(
                args.binary,
                lab_root=lab,
                socket=f"{lab}/run/proxy.sock",
                guard_socket=f"{lab}/run/guard.sock",
                database=f"{lab}/core/core.sqlite3",
                key=f"{lab}/core/jwt.pem",
                snapshot=f"{lab}/core/snapshot.json",
                listen=args.listen,
                origin=args.origin,
            )
        elif args.role == "probe-wrong-uid":
            root = args.probe_root or f"{lab}/probe-{WRONG_UID}"
            out = probe_launch_argv(
                args.binary, lab_root=lab, uid=WRONG_UID, gid=WRONG_GID,
                supplementary=(),
                guard_socket=f"{lab}/run/guard.sock",
                database=f"{root}/core.sqlite3",
                key=f"{root}/jwt.pem",
                snapshot=f"{root}/snapshot.json",
                listen=args.listen, origin=args.origin,
            )
        elif args.role == "probe-wrong-group":
            out = probe_launch_argv(
                args.binary, lab_root=lab, uid=WRONG_GROUP_UID, gid=WRONG_GROUP_GID,
                supplementary=(SHARED_GID,),
                guard_socket=f"{lab}/run/guard.sock",
                database=f"{lab}/probe-{WRONG_GROUP_UID}/core.sqlite3",
                key=f"{lab}/probe-{WRONG_GROUP_UID}/jwt.pem",
                snapshot=f"{lab}/probe-{WRONG_GROUP_UID}/snapshot.json",
                listen=args.listen, origin=args.origin,
            )
        elif args.role == "probe-root":
            out = probe_launch_argv(
                args.binary, lab_root=lab, uid=ROOT_UID, gid=ROOT_GID,
                supplementary=(SHARED_GID,),
                guard_socket=f"{lab}/run/guard.sock",
                database=f"{lab}/probe-{ROOT_UID}/core.sqlite3",
                key=f"{lab}/probe-{ROOT_UID}/jwt.pem",
                snapshot=f"{lab}/probe-{ROOT_UID}/snapshot.json",
                listen=args.listen, origin=args.origin,
            )
        elif args.role == "connect-wrong-uid":
            out = connect_probe_argv(
                args.connect_script, uid=WRONG_UID, gid=WRONG_GID,
                supplementary=(), socket=f"{lab}/run/guard.sock",
                lab_root=lab,
            )
        elif args.role == "connect-wrong-group":
            out = connect_probe_argv(
                args.connect_script, uid=WRONG_GROUP_UID, gid=WRONG_GROUP_GID,
                supplementary=(SHARED_GID,), socket=f"{lab}/run/guard.sock",
                lab_root=lab,
            )
        elif args.role == "connect-root":
            out = connect_probe_argv(
                args.connect_script, uid=ROOT_UID, gid=ROOT_GID,
                supplementary=(SHARED_GID,), socket=f"{lab}/run/guard.sock",
                lab_root=lab,
            )
        elif args.role == "fixture":
            # The fixture needs the shared group to traverse the 0750 lab root.
            out = no_cap_launch_argv(args.binary, [], uid=FIXTURE_UID,
                                     gid=FIXTURE_GID, supplementary=(SHARED_GID,),
                                     lab_root=lab)
        else:
            out = no_cap_launch_argv(args.binary, [], uid=UNTRUSTED_UID,
                                     gid=UNTRUSTED_GID, supplementary=(),
                                     lab_root=lab, ready_name="untrusted")
        # NUL-separated so a shell can mapfile it without word splitting.  No
        # trailing NUL: mapfile reads the final element at EOF.
        sys.stdout.buffer.write(b"\0".join(item.encode() for item in out))
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
