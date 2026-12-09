#!/usr/bin/env python3
"""Render and validate the M2 Unix collector lab config trio.

One case = one Guard TOML + one Core ``snapshot.json`` + (for collector cases)
one Core ``--operations`` JSON carrying the operator-approved
``mirror_allowlist``. The renderer is a pure string builder; the validator
parses the rendered text with ``tomllib``/``json`` so a driver bug cannot
smuggle a second service, a foreign port, an HMAC/TCP collector or a path
outside the lab into a run.

This module does not start Guard/Core, open a socket or touch a VM. The runtime
fixture is the only place that binds a Unix socket, and that proof is NOT RUN
locally.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import tomllib
import os
from pathlib import Path, PurePosixPath

# Reviewed copy-only artifacts for this delivery. These are the exact pins the
# M1/Team2 evidence used; the driver refuses any other value and never accepts
# a caller-supplied SHA override.
REVIEWED_PINS = {
    "guard": "6f835ffa65c1eafaceb5d00140fa3e812cf85bfb0691e7162307a2e6a81203dd",
    "core": "89f41a8c996d45a282c3cda2414f89b7e33ad03f99c9a02877247f9eb52ae6bd",
    "object": "013e95e4b61d0f7d8c5cdee698c56b7b9c28767a08e0d8fac2af096b36dab410",
    "probe": "6c1d94da3b3063c3920d4726717e1944877d29f2b3c1612e3bda86e934eee1e2",
    "config": "705c8eda7a4b55cd936cf4292d0cbef5671d3eda45b993954bf45d6f47476e33",
}

CASES: dict[str, dict] = {
    "collector-off": {
        "service": "guard-tcp",
        "port": 21080,
        "transport": "tcp",
        "mirror_enabled": False,
        "collector": False,
        "suffix": "off",
    },
    "collector-on-tcp": {
        "service": "guard-tcp",
        "port": 21080,
        "transport": "tcp",
        "mirror_enabled": True,
        "collector": True,
        "suffix": "tcp",
    },
    "collector-on-udp": {
        "service": "guard-udp",
        "port": 21090,
        "transport": "udp",
        "mirror_enabled": True,
        "collector": True,
        "suffix": "udp",
    },
    "collector-peer-uid-mismatch": {
        "service": "guard-tcp",
        "port": 21080,
        "transport": "tcp",
        "mirror_enabled": True,
        "collector": True,
        "suffix": "uid",
    },
    "collector-negatives": {
        "service": "guard-tcp",
        "port": 21080,
        "transport": "tcp",
        "mirror_enabled": True,
        "collector": True,
        "suffix": "neg",
    },
}

COLLECTOR_ID = "lab-collector"
MAX_COLLECTOR_PATH_BYTES = 100  # hydra_domain::mirroring::MAX_COLLECTOR_PATH_BYTES
_OBJECT_SHA = re.compile(r"^[0-9a-f]{64}$")
_TOKEN = re.compile(r"^[0-9a-f]{8}$")

# Small bounded budgets inside the frozen domain bounds. A collector is a
# diagnostic copy, not a retention test; queue/retention stay small on purpose.
POLICY_LIMITS: dict[str, int] = {
    "queue_bytes": 65536,
    "queue_records": 64,
    "retention_bytes": 1048576,
    "retention_records": 4096,
    "retention_ms": 60000,
    "connect_timeout_ms": 500,
    "write_timeout_ms": 1000,
    "drain_timeout_ms": 2000,
}


def case_spec(case: str) -> dict:
    try:
        return dict(CASES[case])
    except KeyError:
        raise ValueError(f"unsupported case: {case!r} (expected one of {sorted(CASES)})") from None


def validate_token(token: str) -> str:
    if not _TOKEN.match(token or ""):
        raise ValueError("token must be 8 lowercase hex characters")
    return token


def validate_object_sha(value: str) -> str:
    if not _OBJECT_SHA.match(value or ""):
        raise ValueError("object sha must be 64 lowercase hex characters")
    return value


def validate_uid(value, *, name: str = "uid") -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < 0 or value > 2**32 - 1:
        raise ValueError(f"{name} must be a non-negative 32-bit integer")
    return value


def validate_collector_path(path: str) -> str:
    """Absolute Unix socket path, at most 100 bytes, no traversal/control/NUL."""
    if not isinstance(path, str) or not path:
        raise ValueError("collector path must be a non-empty string")
    if not path.startswith("/"):
        raise ValueError("collector path must be absolute")
    if len(path.encode("utf-8")) > MAX_COLLECTOR_PATH_BYTES:
        raise ValueError(f"collector path must be at most {MAX_COLLECTOR_PATH_BYTES} bytes")
    if "\x00" in path or any(ord(char) < 0x20 or ord(char) == 0x7F for char in path):
        raise ValueError("collector path must not contain NUL or control characters")
    parts = PurePosixPath(path).parts
    if ".." in parts or "." in parts:
        raise ValueError("collector path must not contain '.' or '..'")
    return path


def _toml_value(value) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, str):
        return json.dumps(value)
    if isinstance(value, list):
        return "[" + ", ".join(_toml_value(item) for item in value) + "]"
    raise TypeError(f"unsupported TOML value: {type(value).__name__}")


def _dump_toml(data: dict) -> str:
    """A minimal TOML dumper for the already-validated lab shape.

    Used by tests to mutate a parsed table and re-serialise it. It emits scalars
    first, then sub-tables, which is valid TOML for this bounded shape.
    """
    lines: list[str] = []

    def emit(prefix: str, table: dict) -> None:
        scalars = {key: value for key, value in table.items() if not isinstance(value, (dict, list))}
        sub_tables = {
            key: value for key, value in table.items() if isinstance(value, dict)
        }
        sub_arrays = {
            key: value
            for key, value in table.items()
            if isinstance(value, list) and value and all(isinstance(item, dict) for item in value)
        }
        scalar_lists = {
            key: value
            for key, value in table.items()
            if isinstance(value, list) and key not in sub_arrays
        }
        for key, value in scalars.items():
            lines.append(f"{key} = {_toml_value(value)}")
        for key, value in scalar_lists.items():
            lines.append(f"{key} = {_toml_value(value)}")
        for key, value in sub_tables.items():
            name = f"{prefix}.{key}" if prefix else key
            lines.append("")
            lines.append(f"[{name}]")
            emit(name, value)
        for key, value in sub_arrays.items():
            name = f"{prefix}.{key}" if prefix else key
            for item in value:
                lines.append("")
                lines.append(f"[[{name}]]")
                emit(name, item)

    emit("", data)
    return "\n".join(lines).strip() + "\n"


def render_guard_toml(
    case: str,
    *,
    lab_root: str,
    lab_uid: int,
    token: str,
    object_sha: str,
    veth: str,
    subnet: str,
    collector_path: str | None = None,
    expected_uid: int | None = None,
    collector_id: str = COLLECTOR_ID,
) -> str:
    spec = case_spec(case)
    validate_token(token)
    validate_object_sha(object_sha)
    validate_uid(lab_uid, name="lab_uid")
    if not lab_root.startswith("/"):
        raise ValueError("lab root must be absolute")
    if not isinstance(veth, str) or not veth:
        raise ValueError("veth must be a non-empty interface name")
    if not re.match(r"^\d+\.\d+\.\d+$", subnet or ""):
        raise ValueError("subnet must be a /30 base such as 10.213.77")
    archive_root = f"{lab_root}/guard/mirror"
    trust_block = ""
    if spec["collector"]:
        validate_collector_path(collector_path or "")
        validate_uid(expected_uid, name="expected_uid")
        if not collector_id or len(collector_id.encode()) > 128:
            raise ValueError("collector id must be 1..=128 bytes")
        trust_block = f"""
[mirror_trust]
lab_mode = false
archive_root = "{archive_root}"
workers = 2
opposing = []

[[mirror_trust.collectors]]
collector_id = "{collector_id}"
enabled = true

[mirror_trust.collectors.endpoint]
kind = "unix"
path = "{collector_path}"

[mirror_trust.collectors.auth]
kind = "unix_local_socket"
expected_uid = {int(expected_uid)}
"""
    return f"""# Generated by the guard-mirror-collector driver. Lab-only; no secrets.
# Case: {case} (mirroring {'enabled' if spec['mirror_enabled'] else 'disabled'})
socket = "{lab_root}/run/guard.sock"
socket_mode = 0o600
state_file = "{lab_root}/guard/last-good.json"
allowed_core_uid = {int(lab_uid)}
instance_id = "guard-collector-{token}"

[capture]
enabled = true
spool_path = "{lab_root}/guard/spool"
spool_quota_bytes = 67108864
history_bytes = 16777216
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
enabled = {str(spec['mirror_enabled']).lower()}
archive_root = "{archive_root}"
workers = 2
{trust_block}
[snapshot]
revision = 1

[[snapshot.services]]
id = "{spec['service']}"
transport = "{spec['transport']}"
protocol_id = "raw"
enabled = true
retain_history = true

[snapshot.services.backend]
kind = "guard"
interfaces = ["{veth}"]
local_addresses = ["{subnet}.1"]
service_ports = [{spec['port']}]
inspection_mode = "observe"
on_unavailable = "allow"
"""


def render_core_snapshot(
    case: str,
    *,
    lab_root: str,
    lab_uid: int,
    token: str,
    object_sha: str,
    veth: str,
    subnet: str,
) -> str:
    del lab_root, lab_uid, token, object_sha  # not part of a Core snapshot
    spec = case_spec(case)
    snapshot = {
        "revision": 1,
        "services": [
            {
                "id": spec["service"],
                "transport": spec["transport"],
                "protocol_id": "raw",
                "enabled": True,
                "retain_history": True,
                "backend": {
                    "kind": "guard",
                    "interfaces": [veth],
                    "local_addresses": [f"{subnet}.1"],
                    "service_ports": [spec["port"]],
                    "inspection_mode": "observe",
                    "on_unavailable": "allow",
                },
            }
        ],
    }
    return json.dumps(snapshot, indent=2) + "\n"


def render_operations(
    case: str,
    *,
    collector_path: str,
    expected_uid: int,
    collector_id: str = COLLECTOR_ID,
    lab_mode: bool = False,
) -> str | None:
    spec = case_spec(case)
    if not spec["collector"]:
        return None
    validate_collector_path(collector_path)
    validate_uid(expected_uid, name="expected_uid")
    payload = {
        "mirror_allowlist": {
            "lab_mode": bool(lab_mode),
            "collectors": [
                {
                    "collector_id": collector_id,
                    "endpoint": {"kind": "unix", "path": collector_path},
                    "auth": {
                        "kind": "unix_local_socket",
                        "expected_uid": int(expected_uid),
                    },
                    "enabled": True,
                }
            ],
        }
    }
    return json.dumps(payload, indent=2) + "\n"


def render(case: str, **kwargs) -> dict:
    guard_keys = {
        "lab_root",
        "lab_uid",
        "token",
        "object_sha",
        "veth",
        "subnet",
        "collector_path",
        "expected_uid",
        "collector_id",
    }
    core_keys = {"lab_root", "lab_uid", "token", "object_sha", "veth", "subnet"}
    guard_kwargs = {key: value for key, value in kwargs.items() if key in guard_keys}
    core_kwargs = {key: value for key, value in kwargs.items() if key in core_keys}
    spec = case_spec(case)
    return {
        "guard": render_guard_toml(case, **guard_kwargs),
        "core": render_core_snapshot(case, **core_kwargs),
        "operations": render_operations(
            case,
            collector_path=kwargs.get("collector_path") or "",
            expected_uid=kwargs.get("expected_uid") if kwargs.get("expected_uid") is not None else 0,
            collector_id=kwargs.get("collector_id", COLLECTOR_ID),
        )
        if spec["collector"]
        else None,
    }


def _service_gates(service: dict, spec: dict, prefix: str) -> dict[str, bool]:
    backend = service.get("backend") or {}
    ports = backend.get("service_ports")
    return {
        f"{prefix}_service_identity": service.get("id") == spec["service"],
        f"{prefix}_service_transport": service.get("transport") == spec["transport"],
        f"{prefix}_service_port": ports == [spec["port"]],
        f"{prefix}_backend_guard": backend.get("kind") == "guard",
        f"{prefix}_observe_allow": backend.get("inspection_mode") == "observe"
        and backend.get("on_unavailable") == "allow",
        f"{prefix}_single_interface": isinstance(backend.get("interfaces"), list)
        and len(backend["interfaces"]) == 1,
        f"{prefix}_single_local_address": isinstance(backend.get("local_addresses"), list)
        and len(backend["local_addresses"]) == 1,
    }


def check_operations(
    operations_text: str,
    *,
    collector_path: str | None = None,
    expected_uid: int | None = None,
    collector_id: str = COLLECTOR_ID,
) -> tuple[dict[str, bool], dict]:
    gates: dict[str, bool] = {}
    problems: list[str] = []
    try:
        data = json.loads(operations_text)
    except (TypeError, json.JSONDecodeError) as error:
        gates["operations_parse"] = False
        problems.append(f"invalid operations JSON: {type(error).__name__}")
        return gates, {"problems": problems}
    gates["operations_parse"] = isinstance(data, dict)
    if not isinstance(data, dict):
        problems.append("operations JSON is not an object")
        return gates, {"problems": problems}
    gates["operations_no_unknown_fields"] = set(data) == {"mirror_allowlist"}
    if not gates["operations_no_unknown_fields"]:
        problems.append("operations JSON has fields outside {mirror_allowlist}")
    allowlist = data.get("mirror_allowlist")
    gates["operations_allowlist_present"] = isinstance(allowlist, dict)
    if not isinstance(allowlist, dict):
        problems.append("mirror_allowlist is missing or not an object")
        return gates, {"problems": problems}
    gates["operations_no_unknown_fields"] = gates["operations_no_unknown_fields"] and set(
        allowlist
    ) == {"lab_mode", "collectors"}
    gates["operations_lab_mode_false"] = allowlist.get("lab_mode") is False
    collectors = allowlist.get("collectors")
    gates["operations_collector_single"] = isinstance(collectors, list) and len(collectors) == 1
    if not gates["operations_collector_single"]:
        problems.append("operations must approve exactly one collector")
        return gates, {"problems": problems}
    collector = collectors[0]
    if not isinstance(collector, dict):
        problems.append("approved collector is not an object")
        return gates, {"problems": problems}
    gates["operations_no_unknown_fields"] = gates["operations_no_unknown_fields"] and set(
        collector
    ) == {"collector_id", "endpoint", "auth", "enabled"}
    gates["operations_collector_id"] = collector.get("collector_id") == collector_id
    if not gates["operations_collector_id"]:
        problems.append(f"collector id is not {collector_id!r}")
    gates["operations_collector_enabled"] = collector.get("enabled") is True
    endpoint = collector.get("endpoint")
    auth = collector.get("auth")
    endpoint_kind = endpoint.get("kind") if isinstance(endpoint, dict) else None
    auth_kind = auth.get("kind") if isinstance(auth, dict) else None
    gates["operations_collector_unix"] = endpoint_kind == "unix"
    gates["operations_no_tcp"] = endpoint_kind != "tcp" and auth_kind != "lab_no_auth"
    if not gates["operations_no_tcp"]:
        problems.append("collector_auth_unsupported/lab_mode_required: TCP/lab_no_auth is not M2")
    gates["operations_no_hmac"] = auth_kind != "hmac_shared_secret"
    if not gates["operations_no_hmac"]:
        problems.append("collector_auth_unsupported: HMAC collector authentication is unsupported")
    gates["operations_collector_path"] = False
    if endpoint_kind == "unix" and isinstance(endpoint, dict):
        try:
            path = validate_collector_path(endpoint.get("path"))
        except ValueError as error:
            problems.append(str(error))
        else:
            gates["operations_collector_path"] = collector_path is None or path == collector_path
            if not gates["operations_collector_path"]:
                problems.append("operations collector path does not match the lab socket")
    gates["operations_collector_expected_uid"] = False
    if auth_kind == "unix_local_socket" and isinstance(auth, dict):
        uid = auth.get("expected_uid")
        if isinstance(uid, int) and not isinstance(uid, bool) and uid >= 0:
            gates["operations_collector_expected_uid"] = (
                expected_uid is None or uid == expected_uid
            )
            if not gates["operations_collector_expected_uid"]:
                problems.append("operations expected_uid does not match the lab uid")
        else:
            problems.append(
                "collector_auth_required: a Unix collector must declare expected_uid"
            )
    else:
        problems.append("collector_auth_required: a Unix collector must use unix_local_socket")
    return gates, {"problems": problems}


def check(
    case: str,
    *,
    guard_text: str,
    core_text: str,
    operations_text: str | None = None,
    collector_path: str | None = None,
    expected_uid: int | None = None,
    collector_id: str = COLLECTOR_ID,
) -> tuple[dict[str, bool], dict]:
    spec = case_spec(case)
    gates: dict[str, bool] = {}
    details: dict = {"problems": []}
    try:
        guard = tomllib.loads(guard_text)
    except (tomllib.TOMLDecodeError, ValueError) as error:
        gates["guard_parse"] = False
        details["problems"].append(f"invalid guard TOML: {type(error).__name__}")
        return gates, details
    gates["guard_parse"] = True
    try:
        snapshot = json.loads(core_text)
    except (TypeError, json.JSONDecodeError) as error:
        gates["snapshot_parse"] = False
        details["problems"].append(f"invalid Core snapshot JSON: {type(error).__name__}")
        return gates, details
    gates["snapshot_parse"] = isinstance(snapshot, dict)

    mirror = guard.get("mirror") or {}
    gates["guard_mirror_enabled_matches"] = mirror.get("enabled") is spec["mirror_enabled"]
    gates["guard_workers"] = mirror.get("workers") == 2
    gates["guard_socket_mode"] = guard.get("socket_mode") == 0o600
    gates["guard_allowed_core_uid"] = isinstance(guard.get("allowed_core_uid"), int)
    gates["guard_instance_id"] = isinstance(guard.get("instance_id"), str) and guard[
        "instance_id"
    ].startswith("guard-collector-")
    capture = guard.get("capture") or {}
    gates["guard_capture_enabled"] = capture.get("enabled") is True
    kernel = guard.get("kernel") or {}
    gates["guard_kernel_object"] = bool(
        _OBJECT_SHA.match(kernel.get("expected_object_sha256") or "")
    )
    trust = guard.get("mirror_trust")
    gates["guard_trust_present"] = (trust is not None) is spec["collector"]
    if spec["collector"]:
        trust = trust or {}
        gates["guard_lab_mode_false"] = trust.get("lab_mode") is False
        gates["guard_trust_root_matches"] = trust.get("archive_root") == mirror.get("archive_root")
        gates["guard_trust_workers"] = trust.get("workers") == 2
        gates["guard_opposing_empty"] = trust.get("opposing") in (None, [])
        collectors = trust.get("collectors")
        gates["guard_collector_single"] = isinstance(collectors, list) and len(collectors) == 1
        collector = collectors[0] if gates["guard_collector_single"] else {}
        gates["guard_collector_id"] = collector.get("collector_id") == collector_id
        gates["guard_collector_enabled"] = collector.get("enabled") is True
        endpoint = collector.get("endpoint") or {}
        auth = collector.get("auth") or {}
        gates["guard_collector_unix"] = endpoint.get("kind") == "unix"
        gates["guard_no_tcp"] = endpoint.get("kind") != "tcp"
        gates["guard_no_hmac"] = auth.get("kind") != "hmac_shared_secret"
        gates["guard_collector_expected_uid"] = (
            auth.get("kind") == "unix_local_socket"
            and isinstance(auth.get("expected_uid"), int)
            and (expected_uid is None or auth.get("expected_uid") == expected_uid)
        )
        try:
            path = validate_collector_path(endpoint.get("path"))
        except ValueError as error:
            details["problems"].append(str(error))
            gates["guard_collector_path"] = False
        else:
            gates["guard_collector_path"] = collector_path is None or path == collector_path
    else:
        gates["guard_no_trust"] = trust is None

    services = (guard.get("snapshot") or {}).get("services") or []
    gates["guard_single_service"] = isinstance(services, list) and len(services) == 1
    service = services[0] if gates["guard_single_service"] else {}
    gates.update(_service_gates(service, spec, "guard"))
    gates["guard_service_single"] = gates["guard_single_service"]

    core_services = snapshot.get("services") if isinstance(snapshot, dict) else None
    gates["snapshot_revision"] = snapshot.get("revision") == 1 if isinstance(snapshot, dict) else False
    gates["snapshot_single_service"] = isinstance(core_services, list) and len(core_services) == 1
    core_service = core_services[0] if gates["snapshot_single_service"] else {}
    gates.update(_service_gates(core_service, spec, "snapshot"))

    if spec["collector"]:
        if operations_text is None:
            gates["operations_parse"] = False
            details["problems"].append("collector case has no operations allowlist")
        else:
            op_gates, op_details = check_operations(
                operations_text,
                collector_path=collector_path,
                expected_uid=expected_uid,
                collector_id=collector_id,
            )
            gates.update(op_gates)
            details["problems"].extend(op_details.get("problems", []))
    else:
        gates["operations_absent"] = operations_text is None

    details.update({key: value for key, value in gates.items()})
    return gates, details


def write_private_file(path: str, text: str) -> None:
    """Write `text` atomically to `path` with mode 0600.

    Core's `Settings::load` refuses an `--operations` file that is not a private
    regular file (`mode & 0o077 == 0`, `nlink == 1`, <=64 KiB). A plain
    `write_text` would be 0644 under the default umask, so the file is created in
    a 0700 temp file in the same directory and renamed into place. The parent is
    created 0700 and the target is `chmod 0600` before and after the rename.
    """
    target = Path(path)
    parent = target.parent
    parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        parent.chmod(0o700)
    except OSError:
        pass
    temporary = parent / f".{target.name}.{os.getpid()}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = os.open(temporary, flags, 0o600)
    try:
        os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, target)
    except Exception:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise
    os.chmod(target, 0o600)
    # Durability: fsync the containing directory so the rename is on disk too.
    try:
        directory_fd = os.open(parent, os.O_RDONLY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    except OSError:
        pass


def plan(case: str) -> dict:
    spec = case_spec(case)
    return {
        "case": case,
        "service": spec["service"],
        "transport": spec["transport"],
        "port": spec["port"],
        "mirror_enabled": spec["mirror_enabled"],
        "collector": spec["collector"],
        "collector_id": COLLECTOR_ID if spec["collector"] else None,
        "pins": REVIEWED_PINS,
    }


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="mode", required=True)
    plan_parser = sub.add_parser("plan")
    plan_parser.add_argument("--case", required=True)
    pin_parser = sub.add_parser("pin")
    pin_parser.add_argument("--name", required=True, choices=sorted(REVIEWED_PINS))
    render_parser = sub.add_parser("render")
    render_parser.add_argument("--case", required=True)
    render_parser.add_argument("--lab-root", required=True)
    render_parser.add_argument("--lab-uid", type=int, required=True)
    render_parser.add_argument("--token", required=True)
    render_parser.add_argument("--object-sha", required=True)
    render_parser.add_argument("--veth", required=True)
    render_parser.add_argument("--subnet", required=True)
    render_parser.add_argument("--collector-path", default=None)
    render_parser.add_argument("--expected-uid", type=int, default=None)
    render_parser.add_argument("--collector-id", default=COLLECTOR_ID)
    render_parser.add_argument("--guard-out", required=True)
    render_parser.add_argument("--core-out", required=True)
    render_parser.add_argument("--operations-out", default="")
    check_parser = sub.add_parser("check")
    check_parser.add_argument("--case", required=True)
    check_parser.add_argument("--guard", required=True)
    check_parser.add_argument("--core", required=True)
    check_parser.add_argument("--operations", default="")
    check_parser.add_argument("--collector-path", default=None)
    check_parser.add_argument("--expected-uid", type=int, default=None)
    check_parser.add_argument("--collector-id", default=COLLECTOR_ID)
    check_ops_parser = sub.add_parser("check-operations")
    check_ops_parser.add_argument("--operations", required=True)
    check_ops_parser.add_argument("--collector-path", default=None)
    check_ops_parser.add_argument("--expected-uid", type=int, default=None)
    check_ops_parser.add_argument("--collector-id", default=COLLECTOR_ID)
    args = parser.parse_args(argv)

    try:
        if args.mode == "plan":
            print(json.dumps(plan(args.case), indent=2, sort_keys=True))
            return 0
        if args.mode == "pin":
            print(REVIEWED_PINS[args.name])
            return 0
        if args.mode == "render":
            rendered = render(
                args.case,
                lab_root=args.lab_root,
                lab_uid=args.lab_uid,
                token=args.token,
                object_sha=args.object_sha,
                veth=args.veth,
                subnet=args.subnet,
                collector_path=args.collector_path,
                expected_uid=args.expected_uid,
                collector_id=args.collector_id,
            )
            Path(args.guard_out).write_text(rendered["guard"], encoding="utf-8")
            Path(args.core_out).write_text(rendered["core"], encoding="utf-8")
            if rendered["operations"] is not None:
                if not args.operations_out:
                    raise ValueError("collector case requires --operations-out")
                write_private_file(args.operations_out, rendered["operations"])
            print(json.dumps({"ok": True, "case": args.case}, sort_keys=True))
            return 0
        if args.mode == "check":
            guard_text = Path(args.guard).read_text(encoding="utf-8")
            core_text = Path(args.core).read_text(encoding="utf-8")
            operations_text = (
                Path(args.operations).read_text(encoding="utf-8") if args.operations else None
            )
            gates, details = check(
                args.case,
                guard_text=guard_text,
                core_text=core_text,
                operations_text=operations_text,
                collector_path=args.collector_path,
                expected_uid=args.expected_uid,
                collector_id=args.collector_id,
            )
            print(
                json.dumps(
                    {"ok": all(gates.values()), "gates": gates, "details": details},
                    indent=2,
                    sort_keys=True,
                )
            )
            return 0 if all(gates.values()) else 1
        if args.mode == "check-operations":
            operations_text = Path(args.operations).read_text(encoding="utf-8")
            gates, details = check_operations(
                operations_text,
                collector_path=args.collector_path,
                expected_uid=args.expected_uid,
                collector_id=args.collector_id,
            )
            print(
                json.dumps(
                    {"present": True, "ok": all(gates.values()), "gates": gates,
                     "details": details},
                    indent=2,
                    sort_keys=True,
                )
            )
            return 0 if all(gates.values()) else 1
    except (OSError, ValueError) as error:
        print(f"collector_config: {type(error).__name__}: {error}", file=sys.stderr)
        return 2
    except Exception as error:  # noqa: BLE001 - final fail-closed boundary
        print(f"collector_config: error: {type(error).__name__} (details redacted)",
              file=sys.stderr)
        return 1
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
