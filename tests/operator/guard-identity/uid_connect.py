#!/usr/bin/env python3
"""Narrow, owned-lab-only Unix connect probe for the distinct-UID stage.

This is **not** an application client and not a general socket injector.  It
opens exactly one path — ``<lab_root>/run/guard.sock`` where ``lab_root`` is a
validated ``/run/hydra-guard-uid-<token>`` directory — as the already-dropped
uid/gid supplied by the caller.  It writes **zero bytes** (no gRPC preface, no
HTTP/2, no request) and only classifies the connect result:

* ``eacces``             — the filesystem denied the connect;
* ``connected_then_eof`` — the connect succeeded and the peer closed;
* ``connected_open``     — the connect succeeded and the peer stayed open;
* ``refused``            — the socket refused the connection;
* ``timeout``            — the bounded connect/read timed out;
* ``unavailable``        — the path is missing or not a socket;
* ``invalid``            — the path failed the owned-lab validation.

The driver runs it through the reviewed ``uid_exec.py drop-exec`` shim (or the
root-started in-process drop when the target uid cannot traverse the lab root).
The actual Core process remains the protocol peer; this probe exists only to
separate "the OS denied the connect" from "the OS allowed the connect and Guard
dropped the peer".  A ``Core`` log message alone is never treated as proof of the
latter.
"""

from __future__ import annotations

import argparse
import errno
import json
import os
import re
import socket
import stat
import sys
import time
from pathlib import Path

_LAB_RE = re.compile(r"^/run/hydra-guard-uid-[a-z0-9]{8,32}$")
CATEGORIES = (
    "connected_open",
    "connected_then_eof",
    "eacces",
    "refused",
    "timeout",
    "unavailable",
    "invalid",
)


def validate_path(socket_path: str, lab_root: str) -> list[str]:
    """Pure lexical validation; no filesystem access."""
    problems: list[str] = []
    if not _LAB_RE.match(lab_root or ""):
        problems.append("lab_root is not an owned /run/hydra-guard-uid-<token> path")
    if not socket_path or not socket_path.startswith("/"):
        problems.append("socket path is not absolute")
    if "/../" in socket_path or socket_path.endswith("/.."):
        problems.append("socket path contains parent traversal")
    expected = f"{lab_root}/run/guard.sock"
    if socket_path != expected:
        problems.append(f"socket path is not the exact lab Guard socket ({expected})")
    return problems


def _default_connect(socket_path: str, timeout_s: float) -> socket.socket:
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(timeout_s)
    sock.connect(socket_path)
    return sock


def _errno_category(error: OSError) -> str:
    if error.errno in (errno.EACCES, errno.EPERM):
        return "eacces"
    if error.errno in (errno.ECONNREFUSED,):
        return "refused"
    if error.errno in (errno.ETIMEDOUT, errno.EAGAIN, errno.EWOULDBLOCK):
        return "timeout"
    if error.errno in (errno.ENOENT, errno.ENOTSOCK, errno.ENOTDIR):
        return "unavailable"
    return "unavailable"


CAP_NAMES = {
    1: "CAP_DAC_OVERRIDE", 6: "CAP_SETGID", 7: "CAP_SETUID",
    8: "CAP_SETPCAP", 21: "CAP_SYS_ADMIN",
}


def _drop_cap_problems(caps_int: dict | None) -> list[str]:
    """A uid transition away from 0 must leave permitted/effective empty."""
    if not isinstance(caps_int, dict):
        return ["the drop did not measure its capability vectors"]
    problems: list[str] = []
    for key in ("CapPrm", "CapEff"):
        value = caps_int.get(key)
        if not isinstance(value, int):
            problems.append(f"{key} was not measured")
        elif value != 0:
            names = [name for index, name in CAP_NAMES.items() if value & (1 << index)]
            problems.append(
                f"{key}={value:#x} ({','.join(names) or 'unnamed'}) survived the drop"
            )
    return problems


def _cap_state() -> dict:
    """Read this process's own capability vectors, or an error marker."""
    try:
        text = Path("/proc/self/status").read_text(encoding="utf-8")
    except OSError as error:  # pragma: no cover - defensive
        return {"ok": False, "error": f"cannot read /proc/self/status: {error}"}
    caps: dict[str, int] = {}
    for line in text.splitlines():
        key, sep, rest = line.partition(":")
        if sep and key in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"):
            try:
                caps[key] = int(rest.strip(), 16)
            except ValueError:
                caps[key] = -1
    return {"ok": True, "caps_int": caps, "source": "/proc/self/status"}


def drop_privileges(uid: int, gid: int, groups: tuple[int, ...]) -> dict:
    """Drop a root-started helper to the exact lab uid/gid before any I/O.

    Used only when the target uid cannot traverse the lab root to read the
    helper itself (61003/61005).  The drop is immediate: no attacker-controlled
    code runs as root, and the result is verified via the real process ids.

    The uid transition away from 0 makes the kernel clear the permitted and
    effective sets (``capabilities(7)``), so the connect that follows is decided
    without ``CAP_DAC_OVERRIDE``.  The measured vectors are recorded and a
    non-empty permitted/effective set aborts the probe: an unverified drop must
    never be reported as an OS denial.
    """
    if os.geteuid() != 0:
        raise SystemExit("drop requested but the helper is not root")
    os.setgroups(sorted(set(groups)))
    os.setresgid(gid, gid, gid)
    os.setresuid(uid, uid, uid)
    state = _cap_state()
    caps = state.get("caps_int") or {}
    problems = _drop_cap_problems(caps)
    if problems:
        raise SystemExit(
            "refusing to treat an unverified capability state as an OS denial: "
            + "; ".join(problems)
        )
    return {
        "uid": os.getuid(),
        "euid": os.geteuid(),
        "gid": os.getgid(),
        "egid": os.getegid(),
        "groups": list(os.getgroups()),
        "via": "in-process setresuid",
        "caps_int": caps,
        "caps_source": state.get("source"),
    }


def probe(
    socket_path: str,
    lab_root: str,
    timeout_ms: int,
    *,
    connect_fn=None,
    stat_fn=None,
) -> dict:
    """Connect once with no application bytes and classify the outcome.

    ``connect_fn``/``stat_fn`` are injectable so the pure tests can exercise
    every branch without creating a real socket.
    """
    timeout_ms = max(1, int(timeout_ms))
    record = {
        "path": socket_path,
        "lab_root": lab_root,
        "category": "invalid",
        "errno": None,
        "connected": False,
        "bytes_sent": 0,
        "timeout_ms": timeout_ms,
        "unexpected_bytes": 0,
        "identity": {
            "uid": os.getuid(), "euid": os.geteuid(),
            "gid": os.getgid(), "egid": os.getegid(),
            "groups": list(os.getgroups()),
        },
        "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    problems = validate_path(socket_path, lab_root)
    if problems:
        record["problems"] = problems
        return record

    if stat_fn is None and connect_fn is None:
        try:
            meta = os.lstat(socket_path)
        except OSError as error:
            record["category"] = _errno_category(error)
            record["errno"] = error.errno
            return record
        if not stat.S_ISSOCK(meta.st_mode):
            record["category"] = "invalid"
            record["problems"] = ["path is not a Unix socket"]
            return record
        if os.path.realpath(socket_path) != socket_path:
            record["category"] = "invalid"
            record["problems"] = ["socket path resolves through a symlink"]
            return record

    timeout_s = timeout_ms / 1000.0
    try:
        if connect_fn is None:
            sock = _default_connect(socket_path, timeout_s)
        else:
            sock = connect_fn(socket_path, timeout_s)
    except PermissionError as error:
        record.update(category="eacces", errno=error.errno or errno.EACCES)
        return record
    except FileNotFoundError as error:
        record.update(category="unavailable", errno=error.errno or errno.ENOENT)
        return record
    except ConnectionRefusedError as error:
        record.update(category="refused", errno=error.errno or errno.ECONNREFUSED)
        return record
    except TimeoutError as error:
        record.update(category="timeout", errno=error.errno or errno.ETIMEDOUT)
        return record
    except OSError as error:
        record.update(category=_errno_category(error), errno=error.errno)
        return record

    record["connected"] = True
    try:
        try:
            data = sock.recv(1)
        except (TimeoutError, BlockingIOError):
            record["category"] = "connected_open"
        except OSError:
            record["category"] = "connected_then_eof"
        else:
            if data == b"":
                record["category"] = "connected_then_eof"
            else:
                record["category"] = "connected_open"
                record["unexpected_bytes"] = len(data)
    finally:
        try:
            sock.close()
        except OSError:
            pass
    return record


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--socket", required=True)
    parser.add_argument("--lab-root", required=True)
    parser.add_argument("--timeout-ms", type=int, default=2000)
    parser.add_argument("--out", default="")
    parser.add_argument("--drop-uid", type=int, default=None)
    parser.add_argument("--drop-gid", type=int, default=None)
    parser.add_argument("--drop-groups", default="")
    args = parser.parse_args(argv)
    identity = None
    if args.drop_uid is not None:
        if args.drop_gid is None:
            parser.error("--drop-uid requires --drop-gid")
        groups = tuple(int(item) for item in args.drop_groups.split(",") if item)
        identity = drop_privileges(args.drop_uid, args.drop_gid, groups)
    record = probe(args.socket, args.lab_root, args.timeout_ms)
    if identity is not None:
        record["identity"] = identity
    text = json.dumps(record, sort_keys=True, indent=2) + "\n"
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    return 0 if record["category"] != "invalid" else 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))