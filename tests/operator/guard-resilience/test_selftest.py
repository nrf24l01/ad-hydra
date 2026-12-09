#!/usr/bin/env python3
"""Tests for the SIMULATED self-test harness.

These tests exercise the real validators and the public acceptance path, plus the
producer-shaped fault matrix, without running the production driver and without
a VM, root, a socket, a netns or BPF. Every artifact here is explicitly
synthetic and is never delivery evidence.

Run: python3 tests/operator/guard-resilience/test_selftest.py
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE / "selftest"))

import run_selftest as selftest  # noqa: E402
import verify_saturation as vs  # noqa: E402

FAILS = 0


def ok(name: str) -> None:
    print(f"ok   {name}")


def bad(name: str, detail: str = "") -> None:
    global FAILS
    FAILS += 1
    print(f"FAIL {name}{(' — ' + detail) if detail else ''}")


def check(condition: bool, name: str, detail: str = "") -> None:
    if condition:
        ok(name)
    else:
        bad(name, detail)


def _status_copy(root: Path, ev: dict) -> Path:
    status, _diag = selftest.write_status(root, ev)
    return status


def test_selftest_entrypoint() -> None:
    completed = subprocess.run(
        [sys.executable, str(HERE / "selftest" / "run_selftest.py")],
        capture_output=True, text=True, timeout=120,
    )
    check(completed.returncode == 0, "selftest: the entrypoint passes",
          completed.stdout[-400:] + completed.stderr[-400:])
    check("SIMULATED" in completed.stdout, "selftest: the entrypoint is labeled SIMULATED")


def test_green_and_rejections() -> None:
    with tempfile.TemporaryDirectory(prefix="guard-resilience-selftest-test-") as name:
        root = Path(name)
        ev = selftest.evidence(with_probe=True)
        status = _status_copy(root, ev)

        rows = vs.read_status(status)
        required = {g for _p, names in vs.required_gate_rows("spool_cap") for g in names}
        missing = sorted(required - {r["gate"] for r in rows})
        check(not missing, "contract: every required gate is present", ", ".join(missing))
        stray = sorted({r["gate"] for r in rows} - required
                       - set(vs.DIAGNOSTIC_GATES["spool_cap"]))
        check(not stray, "contract: no stray gate", ", ".join(stray))

        att, code, problems = selftest.build_attestation(root, status)
        check(code == 0 and att["result"] == "PASS", "contract: internal attestation is PASS",
              str(problems))
        att_path = root / "att.json"
        att_path.write_text(json.dumps(att), encoding="utf-8")
        public = vs.acceptance("spool_cap", str(status), str(att_path))
        check(not public["ok"], "public acceptance rejects synthetic evidence by default",
              str(public["problems"]))

        # Fault matrix (all synthetic, all must not be green).
        fault_cases = {
            "holes": (selftest.evidence(with_probe=True, holes=[[5, 7]]),
                      "sat_no_semantic_hole"),
            "unknown_loss": (selftest.evidence(
                with_probe=True, loss=[{"reason": "mystery", "count": 1}]),
                "sat_no_semantic_hole"),
            "oom": (selftest.evidence(with_probe=True, oom_kill=1), "sat_no_oom"),
            "no_peak": (selftest.evidence(with_probe=True, drop_peak=True),
                        "sat_spool_bytes_bounded"),
            "no_probe": (selftest.evidence(with_probe=False),
                         "sat_loss_counters_monotonic"),
        }
        for label, (fault_ev, gate) in fault_cases.items():
            fault_status = _status_copy(root, fault_ev)
            rows = {r["gate"]: r for r in vs.read_status(fault_status)}
            check(rows.get(gate, {}).get("result") != "PASS",
                  f"fault {label}: {gate} is not PASS",
                  str(rows.get(gate, {}).get("result")))
            result = vs._acceptance_synthetic("spool_cap", str(fault_status))
            check(not result["ok"], f"fault {label}: the case is not accepted")

        # A counter that decreases across the probe samples must fail.
        ev = selftest.evidence(with_probe=True)
        # t0=26000 then t1=10 is a counter decrease.
        epoch = ev["spool_t2"]["epoch"]
        instance = ev["expected_instance_id"]
        decreasing = {
            "t0": selftest._probe_doc("t0", epoch, instance, dropped=26000,
                                      loss={"admission_quota_full": 26000},
                                      observed_at="2026-01-01T00:00:00.000Z"),
            "t1": selftest._probe_doc("t1", epoch, instance, dropped=10,
                                      loss={"admission_quota_full": 10},
                                      observed_at="2026-01-01T00:01:00.000Z"),
            "t2": selftest._probe_doc("t2", epoch, instance, dropped=12,
                                      loss={"admission_quota_full": 12},
                                      observed_at="2026-01-01T00:02:30.000Z"),
        }
        ev["probe"] = vs.merge_probe_measurements(decreasing)
        status = _status_copy(root, ev)
        rows = {r["gate"]: r for r in vs.read_status(status)}
        check(rows["sat_loss_counters_monotonic"]["result"] == "FAIL",
              "probe: a decreasing counter fails monotonicity")

        # A probe bound to the wrong epoch must fail.
        ev = selftest.evidence(with_probe=True)
        ev["probe"] = selftest.synthetic_probe(
            ev["expected_instance_id"], "99999999-9999-9999-9999-999999999999")
        status = _status_copy(root, ev)
        rows = {r["gate"]: r for r in vs.read_status(status)}
        check(rows["sat_loss_counters_monotonic"]["result"] == "FAIL",
              "probe: a wrong epoch fails monotonicity")


def test_incomplete_host() -> None:
    with tempfile.TemporaryDirectory(prefix="guard-resilience-selftest-host-") as name:
        root = Path(name)
        status = _status_copy(root, selftest.evidence(with_probe=True))
        att, code, problems = selftest.build_attestation(root, status, complete=False)
        check(att is not None and att["result"] == "NOT RUN",
              "host: an incomplete snapshot is NOT RUN", str(problems))
        check(code == 3, "host: the finalize exit code is 3 (NOT RUN)")


def main() -> int:
    test_selftest_entrypoint()
    test_green_and_rejections()
    test_incomplete_host()
    print()
    if FAILS:
        print(f"{FAILS} failure(s)")
        return 1
    print("all self-test harness tests passed (SIMULATED)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())