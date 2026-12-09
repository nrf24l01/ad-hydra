#!/usr/bin/env python3
"""Acceptance contract for the Guard mirror M1 archive gate.

A green subset is never acceptance. ``--phase archive`` requires exactly the
three reports ``mirror-off``, ``mirror-archive-tcp`` and ``mirror-archive-udp``,
each carrying every gate for its own phase plus ``postflight`` exactly once and
PASS, with no stray phase, no duplicate row and no FAIL/NOT RUN/SKIP row.

Exit: 0 every required gate PASS for all three cases; 1 a contract violation or
a FAILed gate; 3 unproven (missing report, missing gate or NOT RUN).

A full run also passes `--require-bindings` and one `--bindings
<evidence>/artifacts/run-bindings.json` per case. Acceptance then re-hashes the
status file, checks the reviewed pins and the artifact hashes, and refuses a
mismatch (1) or missing binding (3).

Usage:
  mirror_acceptance.py --phase archive --require-bindings \
    --bindings <off>/artifacts/run-bindings.json \
    --bindings <tcp>/artifacts/run-bindings.json \
    --bindings <udp>/artifacts/run-bindings.json \
    /root/hydra-mirror-evidence-*/status.tsv
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import verify_mirror  # noqa: E402

# Re-exported so the self-check can compare the gate list and audit actions
# without importing a second definition.
AUDIT_ACTIONS = verify_mirror.AUDIT_ACTIONS
ACCEPTANCE_CASES = verify_mirror.CASE_PHASES
PHASES = verify_mirror.ACCEPTANCE_PHASES

_CASE_RE = re.compile(r"case=(mirror-off|mirror-archive-tcp|mirror-archive-udp)\b")


def expected_contract(case: str) -> list[tuple[str, tuple[str, ...]]]:
    """Ordered ``(phase, alternatives)`` for one report."""
    contract: list[tuple[str, tuple[str, ...]]] = []
    for phase in (case, "postflight"):
        for alternatives in verify_mirror.GATES_BY_PHASE[phase]:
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
    """A binding digest must be a real 64-hex SHA-256, never None/empty."""
    return isinstance(value, str) and bool(_SHA256_HEX.match(value))


def _validate_bindings(
    status_paths: list[str], bindings_paths: list[str]
) -> tuple[bool, bool, list[str]]:
    """Return (present, matched, problems).

    A bindings file is the run's own post-cleanup manifest: it must name one M1
    case, carry the reviewed pins, and hash the exact status file it binds.
    """
    problems: list[str] = []
    if not bindings_paths:
        return False, False, problems
    by_case_status: dict[str, Path] = {}
    for status in status_paths:
        rows, _ = _read_status(status)
        for row in rows:
            if row["gate"] == "mirror_case" and row["result"] == "PASS":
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
        if case not in ACCEPTANCE_CASES:
            problems.append(f"bindings {raw} names an unknown case {case!r}")
            continue
        if case in seen:
            problems.append(f"duplicate bindings for case {case}")
        seen.add(case)
        pins = data.get("pins") or {}
        for name, expected in verify_mirror.REVIEWED_PINS.items():
            if pins.get(name) != expected:
                problems.append(f"bindings for {case} carry a non-reviewed {name} pin")
        # Y2: the recorded ACTUAL binary hashes must equal the reviewed pins. The
        # driver measured them at preflight; acceptance cannot re-read a binary
        # that cleanup may have removed, so it trusts the recorded measurement and
        # requires it to equal the pin (a foreign, missing, empty or swapped value
        # fails). The object hash is checked when recorded.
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
                # D2: a None/empty digest must never match a missing file.
                if not _is_digest(digest):
                    problems.append(
                        f"bindings for {case}: artifact {name} has no valid digest")
                    break
                artifact = status.parent / "artifacts" / name
                if _sha256(artifact) != digest:
                    problems.append(f"bindings for {case}: artifact {name} hash mismatch")
                    break
    if seen != set(ACCEPTANCE_CASES):
        problems.append("bindings do not cover exactly the three cases")
    return True, not problems, problems


def acceptance(
    status_paths: list[str], phase: str = "archive",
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
            if row["gate"] == "mirror_case" and row["result"] == "PASS"
        ]
        case = None
        if len(case_rows) != 1:
            problems.append("expected exactly one PASS mirror_case row")
        else:
            match = _CASE_RE.search(case_rows[0]["reason"])
            if match:
                case = match.group(1)
            else:
                problems.append("mirror_case reason has no case identity")
        if case is None:
            # Cannot attribute the report: unproven, never accepted.
            attributable_all = False
            detail["reports"].append(
                {"path": str(path), "case": None, "rows": len(rows),
                 "problems": problems + ["report is not attributable to a case"]}
            )
            continue

        if case in by_case:
            duplicate_case = True
            problems.append(f"duplicate report for case {case}")
        by_case[case] = path

        contract = expected_contract(case)
        expected_phase = {
            name: phase_name
            for phase_name, alternatives in contract
            for name in alternatives
        }
        allowed_phases = set(expected_phase.values())

        counts: dict[str, int] = {}
        for row in rows:
            counts[row["gate"]] = counts.get(row["gate"], 0) + 1
        for gate, count in counts.items():
            if count > 1:
                duplicate_gate = True
                problems.append(f"gate {gate} recorded {count} times")

        for row in rows:
            if row["phase"] not in allowed_phases:
                stray = True
                problems.append(f"row for stray phase {row['phase']!r}")
                continue
            if row["gate"] not in expected_phase:
                stray = True
                problems.append(f"unexpected gate {row['gate']} under {row['phase']}")
                continue
            if expected_phase[row["gate"]] != row["phase"]:
                misphased = True
                problems.append(
                    f"gate {row['gate']} recorded under {row['phase']!r}, "
                    f"expected {expected_phase[row['gate']]!r}"
                )
            if row["result"] == "FAIL":
                failed_row = True
                problems.append(f"gate {row['gate']} is FAIL")
            elif row["result"] in ("NOT RUN", "SKIP"):
                unproven_row = True
                problems.append(f"gate {row['gate']} is {row['result']}")

        for phase_name, alternatives in contract:
            present = [name for name in alternatives if name in counts]
            if not present:
                missing_gate = True
                problems.append("missing required gate " + "|".join(alternatives))
            elif len(present) > 1:
                stray = True
                problems.append("conflicting branches present: " + ", ".join(present))

        detail["reports"].append(
            {"path": str(path), "case": case, "rows": len(rows), "problems": problems}
        )

    missing_cases = [case for case in ACCEPTANCE_CASES if case not in by_case]
    if missing_cases:
        detail["missing_cases"] = missing_cases

    bindings_present, bindings_match, binding_problems = _validate_bindings(
        status_paths, list(bindings_paths or [])
    )
    if bindings_present and not bindings_match:
        bindings_verdict = "mismatch"
    elif require_bindings and not bindings_present:
        bindings_verdict = "missing"
    else:
        bindings_verdict = "ok"
    detail["bindings"] = {
        "provided": bindings_present,
        "matched": bindings_match,
        "required": require_bindings,
        "verdict": bindings_verdict,
        "problems": binding_problems,
    }

    contract_violation = duplicate_case or duplicate_gate or stray or misphased
    gates = {
        "reports_readable": readable_all,
        "reports_attributable": attributable_all,
        "all_cases_present": not missing_cases and len(by_case) == len(ACCEPTANCE_CASES),
        "no_duplicate_cases": not duplicate_case,
        "exactly_one_per_case": not duplicate_case,
        # Structural presence (duplicate/stray/mis-phased) is a contract
        # violation; a simply missing gate is unproven (exit 3).
        "required_gates_present": not (duplicate_gate or stray or misphased),
        "no_missing_gates": not missing_gate,
        "required_gates_pass": not (failed_row or unproven_row or missing_gate
                                    or not readable_all or not attributable_all),
        "no_failed_rows": not failed_row,
        "no_contract_violation": not contract_violation,
        # A full run must bind its reports to the reviewed pins and the exact
        # status/artifact bytes. `bindings_verdict` is the single decision:
        # "ok" (not required, or matched), "missing" (required but absent),
        # "mismatch" (provided but wrong).
        "bindings_satisfied": bindings_verdict == "ok",
    }
    detail["summary"] = {
        "cases": sorted(by_case),
        "duplicate_case": duplicate_case,
        "duplicate_gate": duplicate_gate,
        "stray": stray,
        "misphased": misphased,
        "missing_gate": missing_gate,
        "failed_row": failed_row,
        "unproven_row": unproven_row,
    }
    return gates, detail


def exit_code(gates: dict[str, bool], *, bindings_verdict: str = "ok") -> int:
    """0 = accepted, 1 = failed/violation, 3 = unproven."""
    # A provided-but-wrong binding is a failure; a required-but-missing one is
    # unproven. Neither is ever 0.
    if bindings_verdict == "mismatch":
        return 1
    if bindings_verdict == "missing":
        return 3
    if (
        not gates.get("no_duplicate_cases", False)
        or not gates.get("exactly_one_per_case", False)
        or not gates.get("required_gates_present", False)
        or not gates.get("no_failed_rows", False)
        or not gates.get("no_contract_violation", False)
    ):
        return 1
    if (
        not gates.get("reports_readable", False)
        or not gates.get("reports_attributable", False)
        or not gates.get("all_cases_present", False)
        or not gates.get("no_missing_gates", True)
        or not gates.get("required_gates_pass", True)
        or not gates.get("bindings_satisfied", True)
    ):
        return 3
    return 0


def self_check() -> int:
    """Assert the evaluator and acceptance agree on gates and audit actions."""
    problems = []
    if tuple(AUDIT_ACTIONS) != tuple(verify_mirror.AUDIT_ACTIONS):
        problems.append("audit action list drift")
    for case in ACCEPTANCE_CASES:
        expected = verify_mirror.expected_gates(case)
        contract = [name for _phase, alternatives in expected_contract(case)
                    for name in alternatives]
        if expected != contract:
            problems.append(f"gate list drift for {case}")
    print(json.dumps({"ok": not problems, "problems": problems,
                      "cases": list(ACCEPTANCE_CASES),
                      "audit_actions": list(AUDIT_ACTIONS)}, sort_keys=True))
    return 0 if not problems else 1


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--phase", required=True, choices=PHASES)
    parser.add_argument("--self-check", action="store_true")
    parser.add_argument("--bindings", action="append", default=[],
                        help="run-bindings.json for one case (repeatable)")
    parser.add_argument("--require-bindings", action="store_true")
    parser.add_argument("status", nargs="*")
    args = parser.parse_args(argv)

    if args.self_check:
        return self_check()
    if not args.status:
        print(json.dumps({"ok": False, "error": "no status files supplied"},
                         sort_keys=True))
        return 3
    gates, detail = acceptance(
        args.status, phase=args.phase, bindings_paths=args.bindings,
        require_bindings=args.require_bindings,
    )
    code = exit_code(gates, bindings_verdict=detail["bindings"]["verdict"])
    print(json.dumps({"ok": code == 0, "exit_code": code, "gates": gates,
                      "detail": detail}, sort_keys=True, indent=2))
    return code


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))