#!/usr/bin/env python3
"""Render and validate the single-service Team1 Guard acceptance case.

The documented first Guard slice observes exactly one service on one interface
(one attach plan). The Team1 harness therefore runs two sequential cases, TCP
then UDP, each with exactly one Guard ``[[snapshot.services]]`` entry and one
Core ``snapshot.json`` service. This helper is the single source of truth for
that per-case shape and for the one-service self-check that runs before Guard
starts.

It is stdlib-only. ``check`` parses TOML with ``tomllib`` (Python 3.11+) and
JSON with ``json``; it never starts Guard, opens a socket, or touches a mount.

Subcommands:
  plan        print the case plan (service, port, transport)
  render      write one Guard TOML and one Core snapshot for the case
  check       reject a config that is not exactly the expected one-service case
  acceptance  require one green TCP report AND one green UDP report
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import tomllib
from pathlib import Path

CASES = {
    "tcp": {"service": "guard-tcp", "port": 21080, "transport": "tcp"},
    "udp": {"service": "guard-udp", "port": 21090, "transport": "udp"},
}

OTHER = {
    "tcp": {"service": "guard-udp", "port": 21090, "transport": "udp"},
    "udp": {"service": "guard-tcp", "port": 21080, "transport": "tcp"},
}

# ---------------------------------------------------------------------------
# Required-gate contract.
#
# A green status file is not enough: every gate the driver promises for the
# selected phase must be present exactly once, under its own phase, with result
# PASS. The lists below are the driver's real gate names (`driver.sh`/`lib.sh`)
# and are mirrored literally in `test_case_config.py`, so drift between this
# contract and the driver is a test failure rather than a silent agreement.
#
# An entry with more than one name is a mutually exclusive branch: exactly one
# of them must be present. `netns_mount_owned` and `netns_mount_preexisting`
# are the two truthful `/run/netns` ownership outcomes; a report carrying both
# (or neither) is rejected.
#
# Gates that a `--phase crash` report legitimately does not contain are absent
# by design: the mirror stage is never selected, `capture_after_counter_
# removal_baseline` is only recorded when the count fails to stabilise, and
# `load_only_prerequisite` is only recorded when the load did not pass.
# ---------------------------------------------------------------------------

CASE_PHASES = ("preflight", "load-only", "capture-chain", "crash")

REQUIRED_GATES_BY_PHASE: dict[str, tuple[tuple[str, ...], ...]] = {
    "preflight": (
        ("glibc_2_39_or_newer",),
        ("kernel_6_6_or_newer",),
        ("bpftool_present",),
        ("unshare_present",),
        ("core_binary",),
        ("guard_binary",),
        ("guard_example_config",),
        ("load_helper_present",),
        ("load_helper_binary",),
        ("load_helper_arch",),
        ("load_helper_glibc",),
        ("lab_subnet_free",),
        ("lab_subnet_free_at_capture",),
        ("preflight_gate",),
    ),
    "load-only": (
        ("embedded_object_identity",),
        ("load_report_protocol",),
        ("load_only_contract",),
        ("loader_opens_both_programs",),
        ("verifier_accepts_both_programs",),
        ("load_only_no_residual_programs",),
        ("load_only_no_residual_maps",),
        ("load_only_gate",),
    ),
    "capture-chain": (
        ("case_transport",),
        ("mount_namespace_private",),
        ("netns_mount_owned", "netns_mount_preexisting"),
        ("isolated_netns",),
        ("case_config_render",),
        ("guard_config_single_service",),
        ("guard_config_check",),
        ("fixture_server_ready",),
        ("guard_socket_ready",),
        ("core_uid_matches_allowed",),
        ("core_api_ready",),
        ("tcx_chain_counter_installed",),
        ("out_of_scope_client",),
        ("tcx_chain_out_of_scope_ingress",),
        ("tcx_chain_out_of_scope_egress",),
        ("in_scope_client",),
        ("core_persisted_rows",),
        ("tcx_chain_ingress_in_scope",),
        ("tcx_chain_egress_in_scope",),
        ("fixture_round_trip",),
        ("tcx_chain_counter_removed",),
        ("capture_after_counter_removal",),
        ("core_capture_source_and_ack",),
        ("decoded_preview_and_coverage",),
    ),
    "crash": (
        ("tcx_attachment_baseline",),
        ("sigkill_auto_detach",),
        ("no_bpf_pin_created",),
        ("core_survives_guard_crash",),
    ),
    "postflight": (
        ("owned_resources_released",),
        ("netns_dir_cleanup",),
        ("production_pids_unchanged",),
        ("production_listeners_unchanged",),
        ("production_iptables_unchanged",),
        ("production_nft_unchanged",),
        ("production_bpf-progs_unchanged",),
        ("production_bpf-links_unchanged",),
        ("production_bpf-net_unchanged",),
        ("production_qdisc_unchanged",),
        ("production_mounts_unchanged",),
        ("no_stale_lab_mount",),
    ),
}

# The top-level phases acceptance understands. `mirror` is deliberately absent:
# the mirror stage is not implemented, so `--phase all` is not acceptance.
ACCEPTANCE_PHASES = ("capture-chain", "crash")


def case_required_gates(phase: str = "crash") -> list[tuple[str, tuple[str, ...]]]:
    """Ordered `(phase, alternatives)` contract for one case report.

    Postflight gates are always part of the contract: every phase path runs
    cleanup and `compare_baseline`, so a report without them is truncated.
    """
    if phase not in ACCEPTANCE_PHASES:
        raise ValueError(
            f"unsupported acceptance phase: {phase!r} (expected one of {ACCEPTANCE_PHASES})"
        )
    upto = CASE_PHASES.index(phase)
    contract: list[tuple[str, tuple[str, ...]]] = []
    for name in CASE_PHASES[: upto + 1]:
        for alternatives in REQUIRED_GATES_BY_PHASE[name]:
            contract.append((name, alternatives))
    for alternatives in REQUIRED_GATES_BY_PHASE["postflight"]:
        contract.append(("postflight", alternatives))
    return contract



def case_plan(transport: str) -> dict:
    """Return a copy of the case plan; refuse anything but tcp/udp."""
    try:
        return dict(CASES[transport])
    except KeyError:
        raise ValueError(f"unsupported transport: {transport!r} (expected tcp or udp)")


def _sha(value: str) -> str:
    if not re.fullmatch(r"[0-9a-f]{64}", value or ""):
        raise ValueError("object sha must be 64 lowercase hex characters")
    return value


def render_guard_config(
    *,
    lab_root: str,
    lab_uid: int,
    token: str,
    object_sha: str,
    veth: str,
    subnet: str,
    transport: str,
) -> str:
    case = case_plan(transport)
    _sha(object_sha)
    service = case["service"]
    service_transport = case["transport"]
    port = case["port"]
    return f"""# Generated by the team1 Guard acceptance driver. Lab-only; no secrets.
socket = "{lab_root}/run/guard.sock"
socket_mode = 0o600
state_file = "{lab_root}/guard/last-good.json"
allowed_core_uid = {int(lab_uid)}
instance_id = "guard-team1-{token}"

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
enabled = false
archive_root = "{lab_root}/guard/mirror"
workers = 2

[snapshot]
revision = 1

[[snapshot.services]]
id = "{service}"
transport = "{service_transport}"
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
    *,
    lab_root: str,
    lab_uid: int,
    token: str,
    object_sha: str,
    veth: str,
    subnet: str,
    transport: str,
) -> str:
    del lab_root, lab_uid, token, object_sha  # not part of the Core snapshot
    case = case_plan(transport)
    snapshot = {
        "revision": 1,
        "services": [
            {
                "id": case["service"],
                "transport": case["transport"],
                "protocol_id": "raw",
                "enabled": True,
                "retain_history": True,
                "backend": {
                    "kind": "guard",
                    "interfaces": [veth],
                    "local_addresses": [f"{subnet}.1"],
                    "service_ports": [case["port"]],
                    "inspection_mode": "observe",
                    "on_unavailable": "allow",
                },
            }
        ],
    }
    return json.dumps(snapshot, indent=2) + "\n"


def _guard_service_gates(service: dict, case: dict) -> dict[str, bool]:
    backend = service.get("backend") or {}
    ports = backend.get("service_ports")
    return {
        "guard_service_identity": service.get("id") == case["service"]
        and service.get("transport") == case["transport"],
        "guard_service_port": ports == [case["port"]],
        "guard_backend_guard": backend.get("kind") == "guard",
        "guard_observe_mode": backend.get("inspection_mode") == "observe"
        and backend.get("on_unavailable") == "allow",
        "guard_single_interface": isinstance(backend.get("interfaces"), list)
        and len(backend["interfaces"]) == 1,
        "guard_single_local_address": isinstance(
            backend.get("local_addresses"), list
        )
        and len(backend["local_addresses"]) == 1,
    }


def _core_service_gates(service: dict, case: dict) -> dict[str, bool]:
    backend = service.get("backend") or {}
    ports = backend.get("service_ports")
    return {
        "core_service_identity": service.get("id") == case["service"]
        and service.get("transport") == case["transport"],
        "core_service_port": ports == [case["port"]],
        "core_backend_guard": backend.get("kind") == "guard",
        "core_observe_mode": backend.get("inspection_mode") == "observe"
        and backend.get("on_unavailable") == "allow",
        "core_single_interface": isinstance(backend.get("interfaces"), list)
        and len(backend["interfaces"]) == 1,
        "core_single_local_address": isinstance(
            backend.get("local_addresses"), list
        )
        and len(backend["local_addresses"]) == 1,
    }


def check_configs(
    guard_text: str, core_text: str, transport: str
) -> tuple[dict[str, bool], dict]:
    """Return one gate per requirement; every gate must be true."""
    case = case_plan(transport)
    other = OTHER[transport]
    gates: dict[str, bool] = {}
    detail: dict = {"transport": transport, "expected": case}

    try:
        guard = tomllib.loads(guard_text)
        gates["guard_toml_parse"] = True
    except (tomllib.TOMLDecodeError, ValueError) as error:
        gates["guard_toml_parse"] = False
        detail["guard_parse_error"] = str(error)
        guard = {}

    guard_services = (guard.get("snapshot") or {}).get("services") or []
    gates["guard_one_service"] = len(guard_services) == 1
    if len(guard_services) == 1:
        gates.update(_guard_service_gates(guard_services[0], case))
    else:
        gates.update(
            {
                "guard_service_identity": False,
                "guard_service_port": False,
                "guard_backend_guard": False,
                "guard_observe_mode": False,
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
        gates.update(_core_service_gates(core_services[0], case))
    else:
        gates.update(
            {
                "core_service_identity": False,
                "core_service_port": False,
                "core_backend_guard": False,
                "core_observe_mode": False,
                "core_single_interface": False,
                "core_single_local_address": False,
            }
        )

    # The case must not smuggle the other transport anywhere in either file.
    combined = f"{guard_text}\n{core_text}"
    foreign_id = re.search(rf"\b{re.escape(other['service'])}\b", combined)
    foreign_port = re.search(rf"(?<![0-9]){other['port']}(?![0-9])", combined)
    gates["no_foreign_service"] = foreign_id is None and foreign_port is None
    detail["foreign_service_id"] = bool(foreign_id)
    detail["foreign_service_port"] = bool(foreign_port)
    return gates, detail


def _read_status(path: str) -> list[dict]:
    rows: list[dict] = []
    text = Path(path).read_text(encoding="utf-8")
    for line in text.splitlines():
        if not line.strip() or line.startswith("phase\t"):
            continue
        parts = line.split("\t")
        if len(parts) < 3:
            continue
        rows.append(
            {
                "phase": parts[0],
                "gate": parts[1],
                "result": parts[2],
                "reason": parts[3] if len(parts) > 3 else "",
            }
        )
    return rows


def acceptance(
    status_paths: list[str], phase: str = "crash"
) -> tuple[dict[str, bool], dict]:
    """Require one green TCP report and one green UDP report.

    "Green" is the whole contract, not the absence of failures:

    * every gate the driver promises for `phase` is present **exactly once**,
      under its own phase, with result `PASS`;
    * a mutually exclusive ownership branch is satisfied by exactly one of its
      alternatives, never both and never neither;
    * no row anywhere is `FAIL`, `NOT RUN` or `SKIP`, and no row belongs to a
      phase outside the selected contract (so a stray mirror row cannot ride
      along);
    * one report per transport, no duplicates.

    A TCP-only or UDP-only report is explicitly not acceptance. Truncated,
    empty, hand-edited and duplicate-conflicting reports are rejected.
    """
    contract = case_required_gates(phase)
    reports: dict[str, str] = {}
    detail: dict = {"phase": phase, "reports": []}
    readable = True
    duplicate = False
    presence_ok = True
    results_ok = True
    allowed_phases = {name for name, _alts in contract}

    for path in status_paths:
        problems: list[str] = []
        presence_problems: list[str] = []
        result_problems: list[str] = []
        try:
            rows = _read_status(path)
        except OSError as error:
            readable = False
            detail["reports"].append({"path": path, "error": str(error)})
            presence_ok = False
            continue

        case_rows = [
            row
            for row in rows
            if row["gate"] == "case_transport" and row["result"] == "PASS"
        ]
        transport = None
        if len(case_rows) != 1:
            presence_problems.append("expected exactly one PASS case_transport row")
        else:
            reason = case_rows[0]["reason"]
            match = re.search(r"transport=(tcp|udp)\b", reason)
            if match:
                transport = match.group(1)
                if f"service=guard-{transport}" not in reason:
                    presence_problems.append(
                        "case_transport service id does not match the transport"
                    )
            else:
                presence_problems.append("case_transport reason has no transport")

        by_gate: dict[str, list[dict]] = {}
        for row in rows:
            by_gate.setdefault(row["gate"], []).append(row)

        for expected_phase, alternatives in contract:
            present = [name for name in alternatives if name in by_gate]
            if not present:
                presence_problems.append(
                    "missing required gate " + "|".join(alternatives)
                )
                continue
            if len(present) > 1:
                presence_problems.append(
                    "conflicting ownership branches present: " + ", ".join(present)
                )
                continue
            gate_rows = by_gate[present[0]]
            if len(gate_rows) != 1:
                presence_problems.append(
                    f"gate {present[0]} recorded {len(gate_rows)} times"
                )
                continue
            row = gate_rows[0]
            if row["phase"] != expected_phase:
                presence_problems.append(
                    f"gate {present[0]} recorded under phase {row['phase']!r}, "
                    f"expected {expected_phase!r}"
                )
                continue
            if row["result"] != "PASS":
                result_problems.append(
                    f"gate {present[0]} is {row['result']}"
                )

        bad_rows = [
            row
            for row in rows
            if row["result"] in {"FAIL", "NOT RUN", "SKIP"}
            and row["gate"] not in {alt for _p, alts in contract for alt in alts}
        ]
        if bad_rows:
            result_problems.append(
                f"{len(bad_rows)} unexpected non-PASS row(s): "
                + ", ".join(sorted({row["gate"] for row in bad_rows}))
            )
        stray_phases = sorted({row["phase"] for row in rows} - allowed_phases)
        if stray_phases:
            presence_problems.append(
                "rows for phases outside the contract: " + ", ".join(stray_phases)
            )

        if transport is not None:
            if transport in reports:
                duplicate = True
            reports[transport] = path
        problems = presence_problems + result_problems
        if len(problems) > 20:
            problems = problems[:20] + [f"... {len(problems) - 20} more problem(s)"]
        if presence_problems:
            presence_ok = False
        if result_problems:
            results_ok = False
        detail["reports"].append(
            {
                "path": path,
                "transport": transport,
                "rows": len(rows),
                "problems": problems,
            }
        )

    gates = {
        "reports_readable": readable,
        "tcp_case_present": "tcp" in reports,
        "udp_case_present": "udp" in reports,
        "no_duplicate_cases": not duplicate,
        "required_gates_present": presence_ok,
        "required_gates_pass": results_ok,
        "both_cases_green": readable
        and "tcp" in reports
        and "udp" in reports
        and not duplicate
        and presence_ok
        and results_ok,
    }
    return gates, detail


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="mode", required=True)

    plan = sub.add_parser("plan")
    plan.add_argument("--transport", required=True)
    plan.add_argument("--format", choices=("json", "tsv"), default="json")

    render = sub.add_parser("render")
    render.add_argument("--transport", required=True)
    render.add_argument("--lab-root", required=True)
    render.add_argument("--lab-uid", type=int, required=True)
    render.add_argument("--token", required=True)
    render.add_argument("--object-sha", required=True)
    render.add_argument("--veth", required=True)
    render.add_argument("--subnet", required=True)
    render.add_argument("--guard-out", required=True)
    render.add_argument("--core-out", required=True)

    check = sub.add_parser("check")
    check.add_argument("--guard", required=True)
    check.add_argument("--core", required=True)
    check.add_argument("--transport", required=True)

    accept = sub.add_parser("acceptance")
    accept.add_argument("--status", action="append", required=True)
    accept.add_argument("--phase", choices=ACCEPTANCE_PHASES, default="crash")

    args = parser.parse_args(argv)

    if args.mode == "plan":
        try:
            case = case_plan(args.transport)
        except ValueError as error:
            print(str(error), file=sys.stderr)
            return 2
        if args.format == "tsv":
            print(f"{case['service']}\t{case['port']}\t{case['transport']}")
        else:
            print(json.dumps(case, sort_keys=True))
        return 0

    if args.mode == "render":
        try:
            guard = render_guard_config(
                lab_root=args.lab_root,
                lab_uid=args.lab_uid,
                token=args.token,
                object_sha=args.object_sha,
                veth=args.veth,
                subnet=args.subnet,
                transport=args.transport,
            )
            core = render_core_snapshot(
                lab_root=args.lab_root,
                lab_uid=args.lab_uid,
                token=args.token,
                object_sha=args.object_sha,
                veth=args.veth,
                subnet=args.subnet,
                transport=args.transport,
            )
        except ValueError as error:
            print(str(error), file=sys.stderr)
            return 2
        Path(args.guard_out).write_text(guard, encoding="utf-8")
        Path(args.core_out).write_text(core, encoding="utf-8")
        return 0

    if args.mode == "check":
        try:
            guard_text = Path(args.guard).read_text(encoding="utf-8")
            core_text = Path(args.core).read_text(encoding="utf-8")
            gates, detail = check_configs(guard_text, core_text, args.transport)
        except (OSError, ValueError) as error:
            print(json.dumps({"ok": False, "error": str(error)}, sort_keys=True))
            return 1
        ok = all(gates.values())
        print(json.dumps({"ok": ok, "gates": gates, "detail": detail}, sort_keys=True))
        return 0 if ok else 1

    gates, detail = acceptance(args.status, phase=args.phase)
    ok = all(gates.values())
    print(json.dumps({"ok": ok, "gates": gates, "detail": detail}, sort_keys=True))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
