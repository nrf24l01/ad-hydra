#!/usr/bin/env python3
"""Render and validate the Guard mirror lab config pair.

One case = one Guard TOML + one Core ``snapshot.json`` for exactly one service.
The three M1 cases are ``mirror-off`` (shipped default: engine disabled, no
``[mirror_trust]``, no Core mirror resources), ``mirror-archive-tcp`` and
``mirror-archive-udp`` (engine enabled, managed archive root, one service).

The renderer is deliberately a pure string builder: it never writes outside the
paths the caller passes, never starts Guard and never opens a socket. The
validator parses the *rendered text* with ``tomllib``/``json`` so a driver bug
cannot smuggle a second service, a foreign port or a mismatched archive root
into a run.

Subcommands:
  plan     print the case plan
  render   write the Guard TOML and the Core snapshot
  check    parse both files and return one gate per requirement
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import tomllib
from pathlib import Path

# One service per case: the documented Guard slice attaches exactly one
# service, and one managed-archive UUID has exactly one owning policy.
CASES: dict[str, dict] = {
    "mirror-off": {
        "name": "mirror-off",
        "service": "guard-tcp",
        "port": 21080,
        "transport": "tcp",
        "mirror_enabled": False,
        "archive": False,
        "instance_suffix": "off",
    },
    "mirror-archive-tcp": {
        "name": "mirror-archive-tcp",
        "service": "guard-tcp",
        "port": 21080,
        "transport": "tcp",
        "mirror_enabled": True,
        "archive": True,
        "instance_suffix": "tcp",
    },
    "mirror-archive-udp": {
        "name": "mirror-archive-udp",
        "service": "guard-udp",
        "port": 21090,
        "transport": "udp",
        "mirror_enabled": True,
        "archive": True,
        "instance_suffix": "udp",
    },
}

ACCEPTANCE_CASES = ("mirror-off", "mirror-archive-tcp", "mirror-archive-udp")

# The only archive cases. `mirror-off` is intentionally not here: it must never
# create a Core mirror destination or policy.
ARCHIVE_CASES = ("mirror-archive-tcp", "mirror-archive-udp")

# Per-policy limits used by the M1 policy. Every value is inside the frozen
# `hydra_domain::mirroring::MirrorPolicyLimits` bounds and is small on purpose:
# the archive is a bounded diagnostic copy in a 2 GiB lab, not a retention test.
#
# `retention_records` is 4096, not the plan's initial 8: one TCP case produces
# 10 records (127/128/129 at two directions plus the ASCII and binary 200-byte
# exchanges at two directions) and one UDP case produces 12 (0/4/127/128/129/200
# at two directions). The sink deletes the oldest file as soon as the total
# record budget is exceeded, so an 8-record budget would prune records that the
# `mirror_*_length_matrix` gates must observe. 4096 is still a bound (max is
# 1_000_000) and `verify_mirror` asserts the observed count never exceeds it.
POLICY_LIMITS: dict[str, int] = {
    "queue_bytes": 65536,
    "queue_records": 64,
    "retention_bytes": 4194304,
    "retention_records": 4096,
    "retention_ms": 60000,
    "connect_timeout_ms": 500,
    "write_timeout_ms": 1000,
    "drain_timeout_ms": 2000,
}

# Frozen domain bounds (crates/hydra-domain/src/mirroring.rs). Mirrored here so
# a config mistake is caught before an HTTP 400, and drift is test-visible.
_LIMIT_BOUNDS = {
    "queue_bytes": (65536, 8 * 1024 * 1024),
    "queue_records": (16, 65536),
    "retention_bytes": (1024 * 1024, 4 * 1024 * 1024 * 1024),
    "retention_records": (1, 1_000_000),
    "retention_ms": (1000, 7 * 24 * 60 * 60 * 1000),
    "connect_timeout_ms": (50, 60000),
    "write_timeout_ms": (50, 60000),
    "drain_timeout_ms": (50, 60000),
}

SERVICE_IDS = {"tcp": "guard-tcp", "udp": "guard-udp"}
SERVICE_PORTS = {"tcp": 21080, "udp": 21090}

# Records one fixture run produces in each direction, derived from the fixture
# matrix: TCP sends 127/128/129/200 (ASCII) plus one extra 200-byte binary
# payload; UDP sends 0/4/127/128/129/200. Every exchange is observed in both
# directions, and a 200-byte TCP length therefore appears twice per direction.
def records_produced_by(case: str) -> int:
    spec = case_spec(case)
    if not spec["archive"]:
        return 0
    if spec["transport"] == "tcp":
        return (3 * 2) + (2 * 2)  # 127/128/129 plus ASCII+binary 200, x2 directions
    return 6 * 2  # 0/4/127/128/129/200 x2 directions

_TOKEN = re.compile(r"^[0-9a-f]{8}$")
_OBJECT_SHA = re.compile(r"^[0-9a-f]{64}$")


def case_spec(case: str) -> dict:
    """Return a copy of the case plan; refuse anything unknown."""
    try:
        return dict(CASES[case])
    except KeyError:
        raise ValueError(
            f"unsupported case: {case!r} (expected one of {sorted(CASES)})"
        ) from None


def validate_object_sha(value: str) -> str:
    if not _OBJECT_SHA.match(value or ""):
        raise ValueError("object sha must be 64 lowercase hex characters")
    return value


def validate_token(value: str) -> str:
    if not _TOKEN.match(value or ""):
        raise ValueError("token must be 8 lowercase hex characters")
    return value


def validate_limits(limits: dict) -> list[str]:
    """Return one problem string per out-of-bounds limit (empty means valid)."""
    problems: list[str] = []
    if set(limits) != set(_LIMIT_BOUNDS):
        problems.append("limit fields do not match the domain shape")
        return problems
    for field, (low, high) in _LIMIT_BOUNDS.items():
        value = limits[field]
        if not isinstance(value, int) or isinstance(value, bool):
            problems.append(f"{field} must be an integer")
        elif not low <= value <= high:
            problems.append(f"{field}={value} outside {low}..={high}")
    return problems


def render_guard_toml(
    case: str,
    *,
    lab_root: str,
    lab_uid: int,
    token: str,
    object_sha: str,
    veth: str,
    subnet: str,
) -> str:
    spec = case_spec(case)
    validate_token(token)
    validate_object_sha(object_sha)
    if not lab_root.startswith("/"):
        raise ValueError("lab root must be absolute")
    if not isinstance(lab_uid, int) or lab_uid < 0:
        raise ValueError("lab uid must be a non-negative integer")
    service = spec["service"]
    transport = spec["transport"]
    port = spec["port"]
    archive_root = f"{lab_root}/guard/mirror"
    trust_block = ""
    if spec["archive"]:
        # A managed archive in M1: no collector, no lab mode, no opposing list.
        # `archive_root` must be identical to `[mirror].archive_root`.
        trust_block = f"""
[mirror_trust]
lab_mode = false
archive_root = "{archive_root}"
workers = 2
"""
    return f"""# Generated by the guard-mirror driver. Lab-only; no secrets.
# Case: {case} (mirroring {'enabled' if spec['mirror_enabled'] else 'disabled'})
socket = "{lab_root}/run/guard.sock"
socket_mode = 0o600
state_file = "{lab_root}/guard/last-good.json"
allowed_core_uid = {int(lab_uid)}
instance_id = "guard-mirror-{token}"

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
    case: str,
    *,
    lab_root: str,
    lab_uid: int,
    token: str,
    object_sha: str,
    veth: str,
    subnet: str,
) -> str:
    """The Core desired snapshot: the same one-service shape Team1 renders.

    The parameters that do not belong in a Core snapshot are accepted and
    ignored so both renderers share one call signature.
    """
    del lab_root, lab_uid, token, object_sha  # not part of the Core snapshot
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


def render(case: str, **kwargs) -> tuple[str, str]:
    return (
        render_guard_toml(case, **kwargs),
        render_core_snapshot(case, **kwargs),
    )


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
        f"{prefix}_single_local_address": isinstance(
            backend.get("local_addresses"), list
        )
        and len(backend["local_addresses"]) == 1,
    }


def check(case: str, guard_text: str, core_text: str) -> tuple[dict[str, bool], dict]:
    """Return one gate per config requirement; every gate must be true."""
    spec = case_spec(case)
    gates: dict[str, bool] = {}
    detail: dict = {"case": case, "expected": spec}

    try:
        guard = tomllib.loads(guard_text)
        gates["guard_toml_parse"] = True
    except (tomllib.TOMLDecodeError, ValueError) as error:
        gates["guard_toml_parse"] = False
        detail["guard_parse_error"] = str(error)
        guard = {}

    mirror = guard.get("mirror") or {}
    trust = guard.get("mirror_trust")
    gates["guard_trust_block_expected"] = (trust is not None) is bool(spec["archive"])
    gates["guard_mirror_enabled_matches"] = mirror.get("enabled") is spec["mirror_enabled"]
    gates["guard_workers_bounded"] = mirror.get("workers") == 2
    gates["guard_archive_root_absolute"] = str(mirror.get("archive_root", "")).startswith("/")
    gates["guard_trust_root_matches"] = (
        True
        if not spec["archive"]
        else isinstance(trust, dict)
        and trust.get("archive_root") == mirror.get("archive_root")
    )
    gates["guard_trust_lab_mode_off"] = (
        True if trust is None else trust.get("lab_mode") is False
    )
    gates["guard_trust_no_collectors"] = (
        True if trust is None else (trust.get("collectors") or []) == []
    )
    gates["guard_trust_no_opposing"] = (
        True if trust is None else (trust.get("opposing") or []) == []
    )
    gates["guard_capture_enabled"] = (guard.get("capture") or {}).get("enabled") is True
    gates["guard_socket_mode"] = guard.get("socket_mode") == 0o600
    gates["guard_allowed_core_uid"] = isinstance(guard.get("allowed_core_uid"), int)
    gates["guard_instance_id"] = str(guard.get("instance_id", "")).startswith("guard-mirror-")
    gates["guard_state_file_set"] = bool(guard.get("state_file"))
    gates["guard_object_sha"] = bool(
        _OBJECT_SHA.match(str((guard.get("kernel") or {}).get("expected_object_sha256", "")))
    )
    gates["guard_snapshot_revision"] = (guard.get("snapshot") or {}).get("revision") == 1

    services = (guard.get("snapshot") or {}).get("services") or []
    gates["guard_one_service"] = len(services) == 1
    if len(services) == 1:
        gates.update(_service_gates(services[0], spec, "guard"))
    else:
        gates.update(
            {
                "guard_service_identity": False,
                "guard_service_transport": False,
                "guard_service_port": False,
                "guard_backend_guard": False,
                "guard_observe_allow": False,
                "guard_single_interface": False,
                "guard_single_local_address": False,
            }
        )

    try:
        core = json.loads(core_text)
        gates["core_json_parse"] = True
    except json.JSONDecodeError as error:
        gates["core_json_parse"] = False
        detail["core_parse_error"] = str(error)
        core = {}

    core_services = core.get("services") or []
    gates["core_one_service"] = len(core_services) == 1
    if len(core_services) == 1:
        gates.update(_service_gates(core_services[0], spec, "core"))
        gates["core_transport_matches"] = (
            core_services[0].get("transport") == spec["transport"]
        )
    else:
        gates.update(
            {
                "core_service_identity": False,
                "core_service_transport": False,
                "core_service_port": False,
                "core_backend_guard": False,
                "core_observe_allow": False,
                "core_single_interface": False,
                "core_single_local_address": False,
                "core_transport_matches": False,
            }
        )
    gates["core_snapshot_revision"] = core.get("revision") == 1

    # Positive scope proof: the case must not smuggle the other transport in
    # either file, and the two files must name the same service.
    other = {"tcp": "udp", "udp": "tcp"}[spec["transport"]]
    combined = f"{guard_text}\n{core_text}"
    foreign_id = re.search(rf"\b{re.escape(SERVICE_IDS[other])}\b", combined)
    foreign_port = re.search(
        rf"(?<![0-9]){SERVICE_PORTS[other]}(?![0-9])", combined
    )
    gates["guard_no_foreign_service"] = foreign_id is None
    gates["guard_no_foreign_port"] = foreign_port is None
    gates["core_matches_guard_service"] = (
        len(services) == 1
        and len(core_services) == 1
        and services[0].get("id") == core_services[0].get("id")
        and (services[0].get("backend") or {}).get("service_ports")
        == (core_services[0].get("backend") or {}).get("service_ports")
    )
    detail["mirror"] = {
        "enabled": mirror.get("enabled"),
        "archive_root": mirror.get("archive_root"),
        "trust_archive_root": (trust or {}).get("archive_root"),
        "workers": mirror.get("workers"),
    }
    detail["services"] = [service.get("id") for service in services]
    return gates, detail


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="mode", required=True)

    plan = sub.add_parser("plan")
    plan.add_argument("--case", required=True)
    plan.add_argument("--format", choices=("json", "tsv"), default="json")

    render_p = sub.add_parser("render")
    render_p.add_argument("--case", required=True)
    render_p.add_argument("--lab-root", required=True)
    render_p.add_argument("--lab-uid", type=int, required=True)
    render_p.add_argument("--token", required=True)
    render_p.add_argument("--object-sha", required=True)
    render_p.add_argument("--veth", required=True)
    render_p.add_argument("--subnet", required=True)
    render_p.add_argument("--guard-out", required=True)
    render_p.add_argument("--core-out", required=True)

    check_p = sub.add_parser("check")
    check_p.add_argument("--case", required=True)
    check_p.add_argument("--guard", required=True)
    check_p.add_argument("--core", required=True)

    args = parser.parse_args(argv)

    if args.mode == "plan":
        try:
            spec = case_spec(args.case)
        except ValueError as error:
            print(str(error), file=sys.stderr)
            return 2
        if args.format == "tsv":
            print(f"{spec['name']}\t{spec['service']}\t{spec['port']}\t{spec['transport']}")
        else:
            print(json.dumps(spec, sort_keys=True))
        return 0

    if args.mode == "render":
        try:
            guard_text, core_text = render(
                args.case,
                lab_root=args.lab_root,
                lab_uid=args.lab_uid,
                token=args.token,
                object_sha=args.object_sha,
                veth=args.veth,
                subnet=args.subnet,
            )
        except ValueError as error:
            print(str(error), file=sys.stderr)
            return 2
        Path(args.guard_out).write_text(guard_text, encoding="utf-8")
        Path(args.core_out).write_text(core_text, encoding="utf-8")
        return 0

    if args.mode == "check":
        try:
            guard_text = Path(args.guard).read_text(encoding="utf-8")
            core_text = Path(args.core).read_text(encoding="utf-8")
            gates, detail = check(args.case, guard_text, core_text)
        except (OSError, ValueError) as error:
            print(json.dumps({"ok": False, "error": str(error)}, sort_keys=True))
            return 1
        ok = all(gates.values())
        print(json.dumps({"ok": ok, "gates": gates, "detail": detail}, sort_keys=True))
        return 0 if ok else 1
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
