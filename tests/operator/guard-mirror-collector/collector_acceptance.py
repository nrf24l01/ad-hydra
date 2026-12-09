#!/usr/bin/env python3
"""Acceptance contract for the M2 approved Unix collector slice.

Requires all five reports (``collector-off``, ``collector-on-tcp``,
``collector-on-udp``, ``collector-peer-uid-mismatch``, ``collector-negatives``).
Each required gate must appear exactly once under its own phase with ``PASS``;
any missing/duplicate/mis-phased/stray/``FAIL``/``NOT RUN``/``SKIP`` row is a
failure or unproven. A green subset is never acceptance.

Exit: ``0`` all pass, ``1`` a contract violation or failed gate, ``3`` unproven
(missing report/gate/NOT RUN).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
_M1_DIR = HERE.parent / "guard-mirror"
for path in (HERE, _M1_DIR):
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))

import collector_config  # noqa: E402
import verify_collector  # noqa: E402

CASES = verify_collector.CASES
PHASES = verify_collector.ACCEPTANCE_PHASES
AUDIT_ACTIONS = verify_collector.AUDIT_ACTIONS
REVIEWED_PINS = collector_config.REVIEWED_PINS

_CASE_RE = re.compile(
    r"case=(collector-off|collector-on-tcp|collector-on-udp|"
    r"collector-peer-uid-mismatch|collector-negatives)\b"
)


def expected_contract(case: str) -> list[tuple[str, tuple[str, ...]]]:
    contract: list[tuple[str, tuple[str, ...]]] = []
    for phase in (case, "postflight"):
        for alternatives in verify_collector.GATES_BY_PHASE[phase]:
            contract.append((phase, alternatives))
    return contract


def _read_status(path: str) -> tuple[list[dict], bool]:
    rows: list[dict] = []
    readable = True
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError:
        return [], False
    for line in text.splitlines():
        if not line.strip() or line.startswith("phase\t"):
            continue
        parts = line.split("\t")
        if len(parts) < 3:
            readable = False
            continue
        rows.append(
            {
                "phase": parts[0],
                "gate": parts[1],
                "result": parts[2],
                "reason": parts[3] if len(parts) > 3 else "",
            }
        )
    return rows, readable


_SHA256_HEX = re.compile(r"^[0-9a-f]{64}$")


def _sha256(path: Path) -> str | None:
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return None


def _is_digest(value) -> bool:
    return isinstance(value, str) and bool(_SHA256_HEX.match(value))


def _validate_bindings(
    status_paths: list[str], bindings_paths: list[str]
) -> tuple[bool, bool, list[str]]:
    problems: list[str] = []
    if not bindings_paths:
        return False, False, problems
    by_case_status: dict[str, Path] = {}
    for status in status_paths:
        rows, _ = _read_status(status)
        for row in rows:
            if row["gate"] == "collector_case" and row["result"] == "PASS":
                match = _CASE_RE.search(row["reason"])
                if match:
                    by_case_status[match.group(1)] = Path(status)
                break
    seen: set[str] = set()
    for raw in bindings_paths:
        path = Path(raw)
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as error:
            problems.append(f"unreadable bindings {raw}: {type(error).__name__}")
            continue
        case = data.get("case")
        if case not in CASES:
            problems.append(f"bindings {raw} names an unknown case {case!r}")
            continue
        if case in seen:
            problems.append(f"duplicate bindings for case {case}")
        seen.add(case)
        pins = data.get("pins") or {}
        for name, expected in REVIEWED_PINS.items():
            if pins.get(name) != expected:
                problems.append(f"bindings for {case} carry a non-reviewed {name} pin")
        actual = data.get("actual") or {}
        for name in ("guard", "core"):
            value = actual.get(name)
            if not _is_digest(value):
                problems.append(f"bindings for {case} carry no valid actual {name} hash")
            elif value != pins.get(name):
                problems.append(f"bindings for {case} actual {name} hash != reviewed pin")
        if "object" in actual:
            value = actual.get("object")
            if not _is_digest(value) or value != pins.get("object"):
                problems.append(f"bindings for {case} actual object hash != reviewed pin")
        if not isinstance(data.get("actor_id"), str) or not data["actor_id"]:
            problems.append(f"bindings for {case} carry no JWT actor id")
        status = by_case_status.get(case)
        if status is None:
            problems.append(f"bindings for {case} have no matching status report")
            continue
        recorded = data.get("status_sha256")
        if not _is_digest(recorded) or _sha256(status) != recorded:
            problems.append(f"bindings for {case} do not hash its status file")
        artifacts = data.get("artifacts") or {}
        if not isinstance(artifacts, dict):
            problems.append(f"bindings for {case} artifacts is not an object")
        else:
            for name, digest in artifacts.items():
                if not _is_digest(digest):
                    problems.append(
                        f"bindings for {case}: artifact {name} has no valid digest"
                    )
                    break
                artifact = status.parent / "artifacts" / name
                if _sha256(artifact) != digest:
                    problems.append(f"bindings for {case}: artifact {name} hash mismatch")
                    break
    if seen != set(CASES):
        problems.append("bindings do not cover exactly the five cases")
    return True, not problems, problems


def acceptance(
    status_paths: list[str], phase: str = "collector",
    bindings_paths: list[str] | None = None,
    require_bindings: bool = False,
) -> tuple[dict[str, bool], dict]:
    if phase not in PHASES:
        raise ValueError(f"unsupported acceptance phase: {phase!r} (expected {PHASES})")
    detail: dict = {"phase": phase, "reports": []}
    by_case: dict[str, str] = {}
    readable_all = True
    attributable_all = True
    duplicate_case = False
    duplicate_gate = False
    stray = False
    misphased = False
    missing_gate = False
    failed_row = False
    unproven_row = False

    for path in status_paths:
        rows, readable = _read_status(path)
        readable_all = readable_all and readable
        problems: list[str] = []
        case_rows = [
            row for row in rows
            if row["gate"] == "collector_case" and row["result"] == "PASS"
        ]
        case = None
        if len(case_rows) != 1:
            problems.append("expected exactly one PASS collector_case row")
        else:
            match = _CASE_RE.search(case_rows[0]["reason"])
            if match:
                case = match.group(1)
            else:
                problems.append("collector_case reason has no case identity")
        if case is None:
            unproven_row = True
            attributable_all = False
            detail["reports"].append({"path": path, "case": None, "problems": problems})
            continue
        if case in by_case:
            duplicate_case = True
            problems.append(f"duplicate report for case {case}")
        by_case[case] = path
        contract = expected_contract(case)
        expected = {name for _, alternatives in contract for name in alternatives}
        phase_of = {
            name: phase for phase, alternatives in contract for name in alternatives
        }
        seen: set[str] = {"collector_case"}
        for row in rows:
            gate = row["gate"]
            if gate == "collector_case":
                continue
            if gate not in expected:
                stray = True
                problems.append(f"stray gate {gate!r}")
                continue
            if gate in seen:
                duplicate_gate = True
                problems.append(f"duplicate gate {gate!r}")
            seen.add(gate)
            if row["phase"] != phase_of[gate]:
                misphased = True
                problems.append(
                    f"gate {gate!r} under phase {row['phase']!r}, expected {phase_of[gate]!r}"
                )
            if row["result"] == "FAIL":
                failed_row = True
                problems.append(f"gate {gate!r} FAILed: {row['reason']}")
            elif row["result"] in ("NOT RUN", "SKIP"):
                unproven_row = True
                problems.append(f"gate {gate!r} is {row['result']}: {row['reason']}")
            elif row["result"] != "PASS":
                failed_row = True
                problems.append(f"gate {gate!r} has unknown result {row['result']!r}")
        missing = expected - seen
        if missing:
            missing_gate = True
            problems.append("missing gate(s): " + ", ".join(sorted(missing)))
        detail["reports"].append(
            {"path": path, "case": case, "rows": len(rows), "problems": problems}
        )

    missing_cases = [case for case in CASES if case not in by_case]
    if missing_cases:
        unproven_row = True
    bindings_present, bindings_matched, bindings_problems = _validate_bindings(
        status_paths, bindings_paths or []
    )
    bindings_ok = True
    bindings_failed = False
    bindings_unproven = False
    if require_bindings:
        if not bindings_present:
            bindings_ok = False
            bindings_unproven = True
        elif not bindings_matched:
            bindings_ok = False
            bindings_failed = True
    gates = {
        "all_five_reports_present": not missing_cases,
        "reports_readable": readable_all,
        "reports_attributable": attributable_all,
        "no_duplicate_case": not duplicate_case,
        "no_duplicate_gate": not duplicate_gate,
        "no_stray_phase_or_gate": not stray,
        "no_misphased_gate": not misphased,
        "no_missing_gate": not missing_gate,
        "no_failed_row": not failed_row,
        "no_unproven_row": not unproven_row,
        "bindings_satisfied": bindings_ok,
    }
    failed = (
        failed_row
        or duplicate_case
        or duplicate_gate
        or stray
        or misphased
        or bindings_failed
    )
    unproven = (
        missing_cases or unproven_row or missing_gate or bindings_unproven
    )
    verdict = "fail" if failed else ("unproven" if unproven else "pass")
    detail.update(
        {
            "cases": sorted(by_case),
            "missing_cases": missing_cases,
            "verdict": verdict,
            "bindings": {
                "provided": bindings_present,
                "required": require_bindings,
                "matched": bindings_matched,
                "problems": bindings_problems,
            },
            "gates": gates,
        }
    )
    return gates, detail


def exit_code(gates: dict[str, bool], *, verdict: str | None = None) -> int:
    if all(gates.values()):
        return 0
    if verdict == "fail":
        return 1
    if verdict == "unproven":
        return 3
    # Fallback for callers that only pass the gate map.
    if gates.get("no_failed_row") is False or gates.get("no_duplicate_gate") is False:
        return 1
    return 3


def self_check() -> int:
    problems: list[str] = []
    for case in CASES:
        names = verify_collector.expected_gates(case)
        if len(names) != len(set(names)):
            problems.append(f"{case}: duplicate gate name in the contract")
        for name in names:
            if name not in verify_collector._GATE_FUNCTIONS:
                problems.append(f"{case}: gate {name} has no evaluator")
    for action in (
        "mirror.destination.create",
        "mirror.policy.create",
        "mirror.policy.enable",
        "mirror.policy.disable",
    ):
        if action not in AUDIT_ACTIONS:
            problems.append(f"audit action {action} is not in the M1 constant")
    # The actual Core service strings are the source of truth. On a staged VM
    # directory the repo source is absent; skip this repo-only cross-check
    # instead of raising.
    service_path = (
        Path(__file__).resolve().parent.parent.parent.parent
        / "apps/hydra-core/src/modules/mirroring/service.rs"
    )
    try:
        service = service_path.read_text(encoding="utf-8")
    except OSError:
        service = None
    if service is not None:
        for action in (
            "mirror.destination.create",
            "mirror.policy.create",
            "mirror.policy.enable",
            "mirror.policy.disable",
        ):
            if f'"{action}"' not in service:
                problems.append(f"audit action {action} is not emitted by the Core service")
    if problems:
        print(json.dumps({"ok": False, "problems": problems}, indent=2))
        return 1
    print(
        json.dumps(
            {
                "ok": True,
                "cases": list(CASES),
                "gate_counts": {
                    case: len(verify_collector.expected_gates(case)) for case in CASES
                },
            },
            indent=2,
        )
    )
    return 0


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--phase", default="collector", choices=PHASES)
    parser.add_argument("--require-bindings", action="store_true")
    parser.add_argument("--bindings", action="append", default=[])
    parser.add_argument("--self-check", action="store_true")
    parser.add_argument("status", nargs="*")
    args = parser.parse_args(argv)
    if args.self_check:
        return self_check()
    if not args.status:
        print("acceptance needs at least one status.tsv", file=sys.stderr)
        return 2
    try:
        gates, detail = acceptance(
            args.status,
            phase=args.phase,
            bindings_paths=args.bindings,
            require_bindings=args.require_bindings,
        )
    except ValueError as error:
        print(f"collector_acceptance: {type(error).__name__}: {error}", file=sys.stderr)
        return 2
    except Exception as error:  # noqa: BLE001 - final fail-closed boundary
        print(f"collector_acceptance: error: {type(error).__name__} (details redacted)",
              file=sys.stderr)
        return 1
    print(
        json.dumps(
            {
                "ok": all(gates.values()),
                "gates": gates,
                "detail": detail,
            },
            indent=2,
            sort_keys=True,
        )
    )
    return exit_code(gates, verdict=detail.get("verdict"))


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))