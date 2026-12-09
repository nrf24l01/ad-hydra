#!/usr/bin/env python3
"""Pure tests for the Core+Guard resource measurement helper (TB-RES).

No runtime: synthetic ``/proc`` text, synthetic cgroup v2 files and a synthetic
report. The helper must reject missing samples, wrong PID identity, negative /
overflow / boolean-as-int values, and must report the SPEC target honestly.

Run: python3 tests/operator/guard-resilience/test_guard_pair.py
"""

from __future__ import annotations

import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import guard_pair as gp  # noqa: E402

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


def raises(fn, name: str) -> None:
    try:
        fn()
    except Exception:  # noqa: BLE001
        ok(name)
    else:
        bad(name, "did not refuse")


STATUS = """Name:\thydra-guard
VmPeak:\t  123456 kB
VmHWM:\t  100000 kB
VmRSS:\t   90000 kB
Threads:\t8
"""
STAT = "1234 (hydra-guard) S 1 1234 1234 0 -1 4194560 0 0 0 0 10 20 0 0 20 0 8 0 100 1000 100 0 0\n"
SMAPS = """Rss:               90000 kB
Pss:               80000 kB
Private_Dirty:     70000 kB
"""
MEM_EVENTS = """low 0
high 0
max 0
oom 0
oom_kill 0
"""
MEM_STAT = """anon 123456
file 654321
slab 1000
kernel_stack 200
page_tables 300
"""
CPU_STAT = """usage_usec 123456
user_usec 100000
system_usec 23456
nr_periods 10
nr_throttled 1
throttled_usec 500
"""


def test_parsers() -> None:
    status = gp.parse_status(STATUS)
    check(status["vmrss_kib"] == 90000, "status: VmRSS parsed")
    check(status["vmhwm_kib"] == 100000, "status: VmHWM parsed")
    check(status["vmpeak_kib"] == 123456, "status: VmPeak parsed")
    check(status["threads"] == 8, "status: Threads parsed")

    stat = gp.parse_stat(STAT)
    check(stat["utime"] == 10 and stat["stime"] == 20, "stat: utime/stime parsed")
    check(stat["starttime"] == 100, "stat: starttime parsed")

    smaps = gp.parse_smaps_rollup(SMAPS)
    check(smaps["rss_kib"] == 90000 and smaps["pss_kib"] == 80000, "smaps: Rss/Pss parsed")
    check(smaps["private_dirty_kib"] == 70000, "smaps: Private_Dirty parsed")

    events = gp.parse_memory_events(MEM_EVENTS)
    check(events["oom"] == 0 and events["oom_kill"] == 0, "cgroup: memory.events parsed")

    memstat = gp.parse_memory_stat(MEM_STAT)
    check(memstat["anon"] == 123456 and memstat["slab"] == 1000, "cgroup: memory.stat parsed")

    cpu = gp.parse_cpu_stat(CPU_STAT)
    check(cpu["usage_usec"] == 123456, "cgroup: cpu.stat usage parsed")
    check(cpu["nr_throttled"] == 1 and cpu["throttled_usec"] == 500, "cgroup: throttling parsed")

    raises(lambda: gp.parse_status("VmRSS: lots kB\n"), "status: non-numeric RSS refused")
    raises(lambda: gp.parse_status("VmRSS: 1.5 kB\n"), "status: float RSS refused")
    raises(lambda: gp.parse_stat("no parens\n"), "stat: malformed line refused")
    raises(lambda: gp.parse_memory_events("oom true\n"), "cgroup: boolean-as-int refused")


def test_summary() -> None:
    summary = gp.summarize([1, 2, 3, 4])
    check(summary["min"] == 1 and summary["peak"] == 4, "summary: min/peak")
    check(summary["median"] == 2.5, "summary: median")
    check(summary["growth"] == 3, "summary: growth")
    check(summary["count"] == 4, "summary: count")
    raises(lambda: gp.summarize([]), "summary: empty series refused")
    raises(lambda: gp.summarize([1, -1]), "summary: negative value refused")
    raises(lambda: gp.summarize([1, True]), "summary: boolean value refused")

    check(gp.classify_target(160 * 1024 * 1024, 160) == "TARGET_MET", "target: 160 MiB meets the target")
    check(gp.classify_target(161 * 1024 * 1024, 160) == "TARGET_MISSED", "target: 161 MiB misses the target")


def _sample(pid: int, *, rss_kib: int = 90000, starttime: int = 100) -> dict:
    return {
        "ts": "2026-12-05T00:00:00Z",
        "processes": {
            "core": {"pid": pid, "starttime": starttime, "exe": "/lab/hydra-core",
                     "status": {"vmrss_kib": rss_kib, "vmhwm_kib": rss_kib, "vmpeak_kib": rss_kib, "threads": 4},
                     "stat": {"utime": 1, "stime": 2, "starttime": starttime},
                     "smaps": {"rss_kib": rss_kib, "pss_kib": rss_kib, "private_dirty_kib": rss_kib},
                     "fd_count": 10, "task_count": 4},
            "guard": {"pid": pid + 1, "starttime": starttime, "exe": "/lab/hydra-guard",
                      "status": {"vmrss_kib": rss_kib, "vmhwm_kib": rss_kib, "vmpeak_kib": rss_kib, "threads": 8},
                      "stat": {"utime": 3, "stime": 4, "starttime": starttime},
                      "smaps": {"rss_kib": rss_kib, "pss_kib": rss_kib, "private_dirty_kib": rss_kib},
                      "fd_count": 20, "task_count": 8},
        },
        "cgroup": {
            "memory_current": 200 * 1024 * 1024,
            "memory_peak": 210 * 1024 * 1024,
            "memory_max": 2 * 1024 * 1024 * 1024,
            "memory_events": {"oom": 0, "oom_kill": 0},
            "memory_stat": {"anon": 1, "file": 2, "slab": 3, "kernel_stack": 4, "page_tables": 5},
            "cpu_stat": {"usage_usec": 1000, "nr_throttled": 0, "throttled_usec": 0},
            "pids_current": 2,
            "pids_max": 64,
        },
    }


def test_report() -> None:
    windows = {
        "idle": [_sample(100) for _ in range(30)],
        "load": [_sample(100, rss_kib=100000) for _ in range(30)],
        "soak": [_sample(100, rss_kib=110000) for _ in range(60)],
    }
    environment = {
        "kernel": "6.8.0-149-generic",
        "glibc": "2.39",
        "cpu_model": "synthetic",
        "cpu_count": 2,
        "mem_total_kib": 4 * 1024 * 1024,
        "cgroup": {"memory_max": 2 * 1024 * 1024 * 1024, "cpu_max": "200000 100000"},
        "build_profile": "release,thin-lto,codegen-units=1,strip",
        "exclusive": True,
    }
    report = gp.build_report(windows, environment=environment, spec_targets={"core": 160, "guard": 160})
    check(report["ok"], "report: a complete three-window report is valid", str(report.get("problems")))
    check(report["sample_count"] == {"idle": 30, "load": 30, "soak": 60}, "report: sample counts")
    check(report["environment"]["kernel"] == "6.8.0-149-generic", "report: environment is included")
    check("idle" in report["windows"] and "raw_samples" in report["windows"]["idle"], "report: raw samples are included")
    check(report["spec_targets"]["core"]["result"] == "TARGET_MET", "report: SPEC target classified")

    rows = gp.evaluate_resource_gates(report)
    gates = {gate: result for gate, result, _ in rows}
    for gate in (
        "res_idle_samples",
        "res_load_samples",
        "res_soak_samples",
        "res_metrics_present",
        "res_no_oom",
        "res_peak_within_cgroup",
        "res_spec_targets_reported",
    ):
        check(gates.get(gate) == "PASS", f"report: {gate} passes", str(gates.get(gate)))

    # Missing a window is not a PASS.
    report2 = gp.build_report({"idle": windows["idle"]}, environment=environment,
                              spec_targets={"core": 160, "guard": 160})
    check(not report2["ok"], "report: a missing window is rejected")
    rows = gp.evaluate_resource_gates(report2)
    gates = {gate: result for gate, result, _ in rows}
    check(gates.get("res_soak_samples") == "NOT RUN", "report: a missing soak window is NOT RUN")

    # Wrong PID identity is rejected.
    bad = _sample(100)
    bad["processes"]["core"]["exe"] = "/usr/bin/other"
    report3 = gp.build_report(
        {"idle": [bad] * 30, "load": [bad] * 30, "soak": [bad] * 60},
        environment=environment,
        spec_targets={"core": 160, "guard": 160},
        identity={"core": {"starttime": 100, "exe": "/lab/hydra-core"},
                  "guard": {"starttime": 100, "exe": "/lab/hydra-guard"}},
    )
    check(not report3["ok"], "report: a changed executable is rejected")

    # OOM is a hard failure.
    oom = _sample(100)
    oom["cgroup"]["memory_events"]["oom_kill"] = 1
    report4 = gp.build_report(
        {"idle": [oom] * 30, "load": [oom] * 30, "soak": [oom] * 60},
        environment=environment,
        spec_targets={"core": 160, "guard": 160},
    )
    rows = gp.evaluate_resource_gates(report4)
    gates = {gate: result for gate, result, _ in rows}
    check(gates.get("res_no_oom") == "FAIL", "report: OOM is a FAIL")


def test_no_sample_and_limits() -> None:
    """I3/I15: no samples must be NOT RUN, and cgroup 'max' must parse."""
    report = {"windows": {}, "sample_count": {}, "spec_targets": {}}
    gates = {g: r for g, r, _ in gp.evaluate_resource_gates(report)}
    check(gates.get("res_metrics_present") == "NOT RUN",
          "no samples: res_metrics_present is NOT RUN, not a false PASS")
    check(gates.get("res_no_oom") == "NOT RUN",
          "no samples: res_no_oom is NOT RUN, not a false PASS")

    check(gp.parse_limit("max", "pids.max") == "max", "limits: pids.max = max parses")
    check(gp.parse_limit("64", "pids.max") == 64, "limits: a numeric pids.max parses")
    raises(lambda: gp.parse_limit("lots", "pids.max"), "limits: a bad limit is refused")


def test_contract_drift() -> None:
    """The resource gate rows must match the contract's non-preflight gates."""
    import verify_saturation as vs

    windows = {
        "idle": [_sample(100) for _ in range(30)],
        "load": [_sample(100) for _ in range(30)],
        "soak": [_sample(100) for _ in range(60)],
    }
    environment = {
        "kernel": "6.8.0", "glibc": "2.39", "cpu_model": "synthetic", "cpu_count": 2,
        "mem_total_kib": 4 * 1024 * 1024, "build_profile": "release", "exclusive": True,
    }
    report = gp.build_report(windows, environment=environment, spec_targets=gp.SPEC_TARGET_MIB)
    emitted = {gate for gate, _r, _x in gp.evaluate_resource_gates(report)}
    # These are the gates the report owns; the rest of the postflight contract
    # (cleanup, host attestation, artifact re-verification) is driver-owned.
    measured = {
        "res_idle_samples",
        "res_load_samples",
        "res_soak_samples",
        "res_metrics_present",
        "res_no_oom",
        "res_peak_within_cgroup",
        "res_spec_targets_reported",
    }
    contract = {gate for _phase, gates in vs.required_gate_rows("resource") for gate in gates}
    check(
        measured <= contract,
        "drift: every measured resource gate is in the contract",
        ", ".join(sorted(measured - contract)),
    )
    missing = sorted(measured - emitted)
    check(not missing, "drift: the resource evaluator emits every measured gate", ", ".join(missing))
    stray = sorted(emitted - measured)
    check(not stray, "drift: the resource evaluator emits no stray gate", ", ".join(stray))


def main() -> int:
    test_parsers()
    test_summary()
    test_report()
    test_no_sample_and_limits()
    test_contract_drift()
    print()
    if FAILS:
        print(f"{FAILS} failure(s)")
        return 1
    print("all pure resource tests passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
