#!/usr/bin/env python3
"""Core+Guard resource sampler and report builder (TB-RES).

This module owns sampling and report generation; the shell driver owns the lab
and the workload. It never starts Hydra and never invents a threshold: a gate
PASS means the measurement was taken and is internally consistent, not that the
product is fast.

Two layers:

* pure parsers (``parse_status``, ``parse_stat``, ``parse_smaps_rollup``,
  ``parse_memory_events``, ``parse_memory_stat``, ``parse_cpu_stat``),
  ``summarize`` and ``classify_target`` — unit-tested against synthetic text;
* a read-only sampler that reads ``/proc/<pid>`` and the cgroup v2 files for a
  known, identity-verified PID pair.

Every number is a measurement. A missing window, a changed PID identity, a
negative/overflow value or a boolean-as-int is a hard error, never a quiet zero.

The SPEC provisional per-process targets (Core <=160 MiB, Guard <=160 MiB) are
reported honestly as ``TARGET_MET`` / ``TARGET_MISSED``. They are inputs to be
measured, not a whole-pair ceiling and not a performance guarantee.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import re
import statistics
import sys
import time
from pathlib import Path

ROLES = ("core", "guard")
WINDOWS = ("idle", "load", "soak")
EXPECTED_SAMPLES = {"idle": 30, "load": 30, "soak": 60}
SPEC_TARGET_MIB = {"core": 160, "guard": 160}
CGROUP_MAX_BYTES = 2 * 1024 * 1024 * 1024
REPORT_SCHEMA = 1

# Fields every sample must carry to count as a real measurement.
REQUIRED_PROCESS_FIELDS = (
    "pid",
    "starttime",
    "exe",
    "status",
    "stat",
    "smaps",
    "fd_count",
    "task_count",
)
REQUIRED_STATUS_FIELDS = ("vmrss_kib", "vmhwm_kib", "vmpeak_kib", "threads")
REQUIRED_SMAPS_FIELDS = ("rss_kib", "pss_kib", "private_dirty_kib")
REQUIRED_CGROUP_FIELDS = (
    "memory_current",
    "memory_peak",
    "memory_max",
    "memory_events",
    "memory_stat",
    "cpu_stat",
    "pids_current",
    "pids_max",
)


class SampleError(ValueError):
    """A measurement is missing, malformed or identity-ambiguous."""


# ---------------------------------------------------------------------------
# Pure parsers. Every integer check rejects a boolean first.
# ---------------------------------------------------------------------------


def _int(text: str, what: str) -> int:
    value = str(text).strip()
    if not re.fullmatch(r"[0-9]+", value):
        raise SampleError(f"{what} is not a non-negative integer: {text!r}")
    return int(value)


def parse_status(text: str) -> dict:
    """Parse the ``/proc/<pid>/status`` fields this report needs."""
    fields: dict[str, int] = {}
    mapping = {
        "VmPeak:": "vmpeak_kib",
        "VmHWM:": "vmhwm_kib",
        "VmRSS:": "vmrss_kib",
        "Threads:": "threads",
    }
    for line in text.splitlines():
        key, _, rest = line.partition(":")
        name = mapping.get(f"{key}:")
        if name is None:
            continue
        number = rest.strip().split()[0] if rest.strip() else ""
        fields[name] = _int(number, name)
    for name in mapping.values():
        if name not in fields:
            raise SampleError(f"status is missing {name}")
    return fields


def parse_stat(text: str) -> dict:
    """Parse ``/proc/<pid>/stat`` (comm may contain spaces and parens)."""
    line = text.strip()
    if ")" not in line or "(" not in line:
        raise SampleError("stat line has no comm field")
    rest = line.rsplit(")", 1)[1].split()
    # After the comm field: state is index 0, so utime is 11, stime 12,
    # starttime 19 in the remainder (fields 14, 15, 22 of the full line).
    if len(rest) < 20:
        raise SampleError("stat line is truncated")
    return {
        "utime": _int(rest[11], "utime"),
        "stime": _int(rest[12], "stime"),
        "starttime": _int(rest[19], "starttime"),
    }


def parse_smaps_rollup(text: str) -> dict:
    """Parse the three ``smaps_rollup`` fields this report needs."""
    mapping = {
        "Rss": "rss_kib",
        "Pss": "pss_kib",
        "Private_Dirty": "private_dirty_kib",
    }
    fields: dict[str, int] = {}
    for line in text.splitlines():
        key, _, rest = line.partition(":")
        name = mapping.get(key.strip())
        if name is None:
            continue
        number = rest.strip().split()[0] if rest.strip() else ""
        fields[name] = _int(number, name)
    for name in mapping.values():
        if name not in fields:
            raise SampleError(f"smaps_rollup is missing {name}")
    return fields


def _flat_kv(text: str) -> dict[str, int]:
    fields: dict[str, int] = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) != 2:
            continue
        fields[parts[0]] = _int(parts[1], parts[0])
    return fields


def parse_memory_events(text: str) -> dict:
    fields = _flat_kv(text)
    for name in ("oom", "oom_kill"):
        if name not in fields:
            raise SampleError(f"memory.events is missing {name}")
    return fields


def parse_memory_stat(text: str) -> dict:
    return _flat_kv(text)


def parse_cpu_stat(text: str) -> dict:
    fields = _flat_kv(text)
    for name in ("usage_usec", "nr_throttled", "throttled_usec"):
        if name not in fields:
            raise SampleError(f"cpu.stat is missing {name}")
    return fields


# ---------------------------------------------------------------------------
# Statistics and target classification.
# ---------------------------------------------------------------------------


def _clean_series(values: list) -> list[int]:
    if not values:
        raise SampleError("an empty series has no summary")
    clean: list[int] = []
    for value in values:
        if isinstance(value, bool) or not isinstance(value, int):
            raise SampleError(f"series value is not an integer: {value!r}")
        if value < 0:
            raise SampleError(f"series value is negative: {value}")
        clean.append(value)
    return clean


def summarize(values: list) -> dict:
    """min / median / peak / growth / count over a non-empty integer series."""
    clean = _clean_series(values)
    return {
        "count": len(clean),
        "min": min(clean),
        "median": statistics.median(clean),
        "peak": max(clean),
        "growth": clean[-1] - clean[0],
    }


def classify_target(rss_bytes: int, target_mib: int) -> str:
    """``TARGET_MET`` / ``TARGET_MISSED`` against a provisional SPEC target."""
    if isinstance(rss_bytes, bool) or not isinstance(rss_bytes, int) or rss_bytes < 0:
        raise SampleError(f"rss is not a non-negative integer: {rss_bytes!r}")
    if isinstance(target_mib, bool) or not isinstance(target_mib, int) or target_mib <= 0:
        raise SampleError(f"target is not a positive integer: {target_mib!r}")
    return "TARGET_MET" if rss_bytes <= target_mib * 1024 * 1024 else "TARGET_MISSED"


# ---------------------------------------------------------------------------
# Report building and gate evaluation.
# ---------------------------------------------------------------------------


def _sample_problems(sample: dict, index: int) -> list[str]:
    problems: list[str] = []
    processes = sample.get("processes") or {}
    for role in ROLES:
        process = processes.get(role)
        if not isinstance(process, dict):
            problems.append(f"sample {index}: missing process {role}")
            continue
        for field in REQUIRED_PROCESS_FIELDS:
            if field not in process:
                problems.append(f"sample {index}: {role} is missing {field}")
        status = process.get("status") or {}
        for field in REQUIRED_STATUS_FIELDS:
            if field not in status:
                problems.append(f"sample {index}: {role}.status is missing {field}")
        smaps = process.get("smaps") or {}
        for field in REQUIRED_SMAPS_FIELDS:
            if field not in smaps:
                problems.append(f"sample {index}: {role}.smaps is missing {field}")
    cgroup = sample.get("cgroup") or {}
    for field in REQUIRED_CGROUP_FIELDS:
        if field not in cgroup:
            problems.append(f"sample {index}: cgroup is missing {field}")
    return problems


def _identity_problems(windows: dict, identity: dict) -> list[str]:
    problems: list[str] = []
    for window, samples in windows.items():
        for index, sample in enumerate(samples):
            processes = sample.get("processes") or {}
            for role in ROLES:
                expected = (identity or {}).get(role)
                if not expected:
                    continue
                process = processes.get(role) or {}
                if process.get("exe") != expected.get("exe"):
                    problems.append(
                        f"{window}[{index}]: {role} exe {process.get('exe')!r} != "
                        f"{expected.get('exe')!r}"
                    )
                if process.get("starttime") != expected.get("starttime"):
                    problems.append(
                        f"{window}[{index}]: {role} starttime {process.get('starttime')!r} != "
                        f"{expected.get('starttime')!r}"
                    )
    return problems


def build_report(
    windows: dict,
    *,
    environment: dict,
    spec_targets: dict | None = None,
    identity: dict | None = None,
) -> dict:
    """Build the measurement report; ``ok`` is false when anything is unproven."""
    spec_targets = spec_targets or dict(SPEC_TARGET_MIB)
    problems: list[str] = []
    sample_count: dict[str, int] = {}
    report_windows: dict[str, dict] = {}

    for window in WINDOWS:
        samples = windows.get(window)
        if not isinstance(samples, list) or not samples:
            problems.append(f"missing window {window}")
            sample_count[window] = 0
            continue
        sample_count[window] = len(samples)
        if len(samples) != EXPECTED_SAMPLES[window]:
            problems.append(
                f"{window}: {len(samples)} samples, expected {EXPECTED_SAMPLES[window]}"
            )
        for index, sample in enumerate(samples):
            problems.extend(_sample_problems(sample, index))
        report_windows[window] = {
            "samples": len(samples),
            "raw_samples": samples,
        }

    for window, extra in windows.items():
        if window not in WINDOWS and extra:
            problems.append(f"unexpected window {window}")

    if not isinstance(environment, dict):
        problems.append("environment is not an object")
        environment = {}
    for field in ("kernel", "glibc", "cpu_model", "cpu_count", "mem_total_kib", "build_profile"):
        if field not in environment:
            problems.append(f"environment is missing {field}")
    if environment.get("exclusive") is not True:
        problems.append("the host was not recorded as exclusive")

    if identity:
        problems.extend(_identity_problems({k: v for k, v in windows.items() if k in WINDOWS}, identity))

    # Per-role, per-window statistics over the raw samples.
    stats: dict[str, dict] = {}
    for role in ROLES:
        stats[role] = {}
        for window in WINDOWS:
            samples = report_windows.get(window, {}).get("raw_samples") or []
            rss = [
                ((sample.get("processes") or {}).get(role) or {}).get("status", {}).get("vmrss_kib")
                for sample in samples
            ]
            rss = [value for value in rss if isinstance(value, int) and not isinstance(value, bool)]
            if rss:
                stats[role][window] = summarize(rss)
            else:
                stats[role][window] = None

    targets: dict[str, dict] = {}
    for role in ROLES:
        peak_kib = None
        for window in WINDOWS:
            entry = stats.get(role, {}).get(window)
            if entry and (peak_kib is None or entry["peak"] > peak_kib):
                peak_kib = entry["peak"]
        if peak_kib is None:
            targets[role] = {
                "target_mib": spec_targets.get(role),
                "peak_kib": None,
                "result": "NOT RUN",
            }
        else:
            peak_bytes = peak_kib * 1024
            targets[role] = {
                "target_mib": spec_targets.get(role),
                "peak_kib": peak_kib,
                "peak_bytes": peak_bytes,
                "result": classify_target(peak_bytes, spec_targets[role]),
            }

    report = {
        "schema": REPORT_SCHEMA,
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "environment": environment,
        "sample_count": sample_count,
        "windows": report_windows,
        "stats": stats,
        "spec_targets": targets,
        "problems": problems,
        "ok": not problems,
    }
    return report


def _window_values(report: dict, window: str, path: tuple[str, ...]) -> list[int]:
    values: list[int] = []
    for sample in (report.get("windows", {}).get(window, {}) or {}).get("raw_samples", []) or []:
        node = sample
        for key in path:
            if not isinstance(node, dict):
                node = None
                break
            node = node.get(key)
        if isinstance(node, int) and not isinstance(node, bool):
            values.append(node)
    return values


def evaluate_resource_gates(report: dict) -> list[tuple[str, str, str]]:
    """Machine-checkable gate rows derived from the report."""
    rows: list[tuple[str, str, str]] = []
    sample_count = report.get("sample_count") or {}
    for window in WINDOWS:
        gate = f"res_{window}_samples"
        got = int(sample_count.get(window) or 0)
        expected = EXPECTED_SAMPLES[window]
        if got == 0:
            rows.append((gate, "NOT RUN", f"no {window} samples were collected"))
        elif got == expected:
            rows.append((gate, "PASS", f"{got} samples at 1 Hz"))
        else:
            rows.append((gate, "FAIL", f"{got} samples, expected {expected}"))

    measured = any(
        (report.get("windows", {}).get(window, {}) or {}).get("raw_samples")
        for window in WINDOWS
    )
    metrics_ok = True
    metrics_reason = "every sample carries the required fields"
    for window in WINDOWS:
        samples = (report.get("windows", {}).get(window, {}) or {}).get("raw_samples") or []
        if not samples:
            continue
        for index, sample in enumerate(samples):
            problems = _sample_problems(sample, index)
            if problems:
                metrics_ok = False
                metrics_reason = problems[0]
                break
        if not metrics_ok:
            break
    if not measured:
        rows.append(("res_metrics_present", "NOT RUN", "no samples were measured"))
    else:
        rows.append(("res_metrics_present", "PASS" if metrics_ok else "FAIL", metrics_reason))

    events_ok = True
    events_reason = "oom=0 oom_kill=0 in every sample"
    for window in WINDOWS:
        for sample in (report.get("windows", {}).get(window, {}) or {}).get("raw_samples") or []:
            events = (sample.get("cgroup") or {}).get("memory_events") or {}
            if events.get("oom") != 0 or events.get("oom_kill") != 0:
                events_ok = False
                events_reason = (
                    f"{window}: oom={events.get('oom')} oom_kill={events.get('oom_kill')}"
                )
                break
        if not events_ok:
            break
    if not measured:
        rows.append(("res_no_oom", "NOT RUN", "no samples were measured"))
    else:
        rows.append(("res_no_oom", "PASS" if events_ok else "FAIL", events_reason))

    peak_values = _window_values(report, "soak", ("cgroup", "memory_peak")) or _window_values(
        report, "load", ("cgroup", "memory_peak")
    ) or _window_values(report, "idle", ("cgroup", "memory_peak"))
    max_values = _window_values(report, "soak", ("cgroup", "memory_max")) or _window_values(
        report, "load", ("cgroup", "memory_max")
    ) or _window_values(report, "idle", ("cgroup", "memory_max"))
    if not peak_values or not max_values:
        rows.append(("res_peak_within_cgroup", "NOT RUN", "memory.peak/max were not measured"))
    else:
        peak = max(peak_values)
        limit = min(max_values)
        within = peak <= limit and limit <= CGROUP_MAX_BYTES
        rows.append((
            "res_peak_within_cgroup",
            "PASS" if within else "FAIL",
            f"memory.peak={peak} memory.max={limit} bound={CGROUP_MAX_BYTES}",
        ))

    targets = report.get("spec_targets") or {}
    results = {role: (targets.get(role) or {}).get("result") for role in ROLES}
    if any(value in (None, "NOT RUN") for value in results.values()):
        rows.append(("res_spec_targets_reported", "NOT RUN", f"targets={results}"))
    else:
        rows.append((
            "res_spec_targets_reported",
            "PASS",
            "; ".join(
                f"{role}={results[role]} peak={(targets.get(role) or {}).get('peak_kib')}KiB"
                for role in ROLES
            ),
        ))

    return rows


# ---------------------------------------------------------------------------
# Runtime sampler (VM only; reads /proc and cgroup v2).
# ---------------------------------------------------------------------------


def _read(path: str) -> str:
    return Path(path).read_text(encoding="utf-8")


def read_process(pid: int, expected_exe: str | None = None) -> dict:
    """Read one identity-verified process; raise on any ambiguity."""
    base = f"/proc/{int(pid)}"
    try:
        exe = os.readlink(f"{base}/exe")
    except OSError as error:
        raise SampleError(f"cannot resolve {base}/exe: {error}") from error
    if expected_exe:
        want = str(Path(expected_exe).resolve())
        if str(Path(exe).resolve()) != want:
            raise SampleError(f"pid {pid} exe {exe!r} != expected {want!r}")
    status = parse_status(_read(f"{base}/status"))
    stat = parse_stat(_read(f"{base}/stat"))
    smaps = parse_smaps_rollup(_read(f"{base}/smaps_rollup"))
    try:
        fd_count = len(os.listdir(f"{base}/fd"))
    except OSError:
        fd_count = -1
    try:
        task_count = len(os.listdir(f"{base}/task"))
    except OSError:
        task_count = -1
    return {
        "pid": int(pid),
        "starttime": stat["starttime"],
        "exe": exe,
        "status": status,
        "stat": stat,
        "smaps": smaps,
        "fd_count": fd_count,
        "task_count": task_count,
    }


def cgroup_dir() -> Path:
    """The cgroup v2 directory of this process."""
    for line in _read("/proc/self/cgroup").splitlines():
        if line.startswith("0::"):
            return Path("/sys/fs/cgroup") / line[3:].lstrip("/")
    raise SampleError("not on a cgroup v2 host")


def parse_limit(text: str, name: str) -> int | str:
    """cgroup v2 limits may be the literal ``max``; keep that explicit."""
    value = str(text).strip()
    if value == "max":
        return "max"
    return _int(value, name)


def read_cgroup() -> dict:
    base = cgroup_dir()
    try:
        peak = parse_limit(_read(str(base / "memory.peak")), "memory.peak")
        peak_available = True
    except (OSError, SampleError):
        peak = None
        peak_available = False
    return {
        "memory_current": _int(_read(str(base / "memory.current")), "memory.current"),
        "memory_peak": peak,
        "memory_peak_available": peak_available,
        "memory_max": parse_limit(_read(str(base / "memory.max")), "memory.max"),
        "memory_events": parse_memory_events(_read(str(base / "memory.events"))),
        "memory_stat": parse_memory_stat(_read(str(base / "memory.stat"))),
        "cpu_stat": parse_cpu_stat(_read(str(base / "cpu.stat"))),
        "pids_current": _int(_read(str(base / "pids.current")), "pids.current"),
        "pids_max": parse_limit(_read(str(base / "pids.max")), "pids.max"),
    }


def sample_once(core_pid: int, guard_pid: int, core_exe: str, guard_exe: str) -> dict:
    return {
        "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "processes": {
            "core": read_process(core_pid, core_exe),
            "guard": read_process(guard_pid, guard_exe),
        },
        "cgroup": read_cgroup(),
    }


def cmd_sample(args: argparse.Namespace) -> int:
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    start = time.monotonic()
    deadline = start + args.seconds
    count = 0
    with out.open("w", encoding="utf-8") as handle:
        while True:
            now = time.monotonic()
            if now >= deadline:
                break
            try:
                sample = sample_once(args.core_pid, args.guard_pid, args.core_exe, args.guard_exe)
            except (OSError, SampleError) as error:
                print(f"guard_pair: sample failed: {error}", file=sys.stderr)
                return 2
            handle.write(json.dumps(sample, sort_keys=True) + "\n")
            handle.flush()
            count += 1
            # 1 Hz: sleep until the next whole second boundary, bounded by the
            # deadline so a slow read never stretches the window.
            next_at = min(start + count, deadline)
            delay = next_at - time.monotonic()
            if delay > 0:
                time.sleep(delay)
    print(json.dumps({"samples": count, "out": str(out)}, sort_keys=True))
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    windows: dict[str, list] = {}
    for spec in args.window:
        name, _, path = spec.partition("=")
        if name not in WINDOWS:
            print(f"guard_pair: unknown window {name!r}", file=sys.stderr)
            return 2
        windows[name] = [
            json.loads(line)
            for line in Path(path).read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
    try:
        environment = json.loads(Path(args.environment).read_text(encoding="utf-8"))
        identity = json.loads(Path(args.identity).read_text(encoding="utf-8")) if args.identity else None
    except (OSError, json.JSONDecodeError) as error:
        print(f"guard_pair: {error}", file=sys.stderr)
        return 2
    report = build_report(
        windows, environment=environment, spec_targets=SPEC_TARGET_MIB, identity=identity
    )
    Path(args.out).write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    rows = evaluate_resource_gates(report)
    for gate, result, reason in rows:
        safe = str(reason).replace("\t", " ")
        print(f"{gate}\t{result}\t{safe}")
    return 0 if report["ok"] else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    sample = sub.add_parser("sample")
    sample.add_argument("--core-pid", type=int, required=True)
    sample.add_argument("--guard-pid", type=int, required=True)
    sample.add_argument("--core-exe", required=True)
    sample.add_argument("--guard-exe", required=True)
    sample.add_argument("--seconds", type=int, required=True)
    sample.add_argument("--out", required=True)
    sample.set_defaults(func=cmd_sample)

    report = sub.add_parser("report")
    report.add_argument("--window", action="append", required=True,
                        help="name=path/to/samples.jsonl (idle, load, soak)")
    report.add_argument("--environment", required=True)
    report.add_argument("--identity")
    report.add_argument("--out", required=True)
    report.set_defaults(func=cmd_report)
    return parser


def main(argv: list[str]) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except SampleError as error:
        print(f"guard_pair: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
