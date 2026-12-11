#!/usr/bin/env python3
"""Latency/RSS/CPU measurement for the guard-filtering lab (measure.py).

Three 60-second phases, 3 repeats each, against the same fixture service:

  capture_only          Guard capture enabled, no rules applied
  capture_observe_eval  one active regex rule in shadow mode (evaluation, no drops)
  capture_inline        ten active regex rules with drop_packet (INLINE verdicts)

For every phase×repeat it measures, from the generator's own echo RTTs:
  p50/p99 added latency, send/error counts; and samples Guard RSS/CPU from
  /proc. Queue high-water and drop/accept counts are reported only if the
  Guard exposes them; today they are NOT RUN (GuardStatus lacks inline
  counters), and the report says so instead of inventing numbers.

A phase result is a measurement, never a claim that the product meets a
throughput target.
"""

from __future__ import annotations

import json
import os
import statistics
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import harness_lib as lib  # noqa: E402

PHASES = ("capture_only", "capture_observe_eval", "capture_inline")
RUN_SECONDS = float(os.environ.get("HYDRA_GF_MEASURE_SECONDS", "60"))
REPEATS = int(os.environ.get("HYDRA_GF_MEASURE_REPEATS", "3"))
RATE = float(os.environ.get("HYDRA_GF_MEASURE_RATE", "200"))
INLINE_RULE_COUNT = 10


def guard_pid() -> int:
    return int(os.environ["HYDRA_GF_GUARD_PID"])


def sample_proc(pid: int) -> dict:
    stat = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    utime, stime = int(stat[11]), int(stat[12])
    statm = Path(f"/proc/{pid}/statm").read_text().split()
    rss_pages = int(statm[1])
    return {
        "rss_mib": round(rss_pages * os.sysconf("SC_PAGE_SIZE") / (1024 * 1024), 2),
        "cpu_ticks": utime + stime,
    }


def apply_rules(api, count: int, shadow: bool) -> list[str]:
    """Apply `count` rules with distinct patterns; returns ids to clean up."""
    ids = []
    revision = next_revision(api)
    for index in range(count):
        marker = f"MEASURERULE{index:02d}[0-9]"
        status, body = lib.apply_filter(
            api, service_id="gf-tcp", name=f"measure-{index:02d}", pattern=marker,
            action_type="drop_packet", mode="shadow" if shadow else "enforce",
            expected_revision=revision)
        if status not in (200, 201, 202):
            raise RuntimeError(f"rule apply failed: HTTP {status} {body!r}")
        ids.append(body["id"])
        revision = int(body.get("revision", revision + 1))
    lib.wait_rule_revision(api, revision)
    return ids


def delete_rules(api, ids: list[str]) -> None:
    revision = next_revision(api)
    for rule_id in reversed(ids):
        status, body = lib.delete_filter(api, rule_id, revision)
        if status in (200, 201, 202):
            revision = int((body or {}).get("revision", revision + 1))
    time.sleep(0.5)


def next_revision(api) -> int:
    status, body = api.request("GET", "/filters?limit=1")
    return int(body.get("revision", 1)) + 1 if status == 200 else 1


def one_run(tcp_port: int) -> dict:
    result = subprocess.run([
        sys.executable, str(Path(__file__).parent / "traffic_gen.py"),
        "--host", "127.0.0.1", "--tcp-port", str(tcp_port),
        "--pattern", "text", "--size", "512", "--rate", str(RATE),
        "--duration", str(RUN_SECONDS),
    ], capture_output=True, text=True, timeout=RUN_SECONDS + 60)
    if result.returncode != 0:
        raise RuntimeError(f"traffic generator failed: {result.stderr[:300]}")
    return json.loads(result.stdout)


def measure_phase(api, tcp_port, phase: str, pid: int) -> dict:
    rules: list[str] = []
    if phase == "capture_observe_eval":
        rules = apply_rules(api, 1, shadow=True)
    elif phase == "capture_inline":
        rules = apply_rules(api, INLINE_RULE_COUNT, shadow=False)
    try:
        repeats = []
        for _ in range(REPEATS):
            before = sample_proc(pid)
            started = time.monotonic()
            stats = one_run(tcp_port)
            after = sample_proc(pid)
            wall = time.monotonic() - started
            tcp = stats.get("tcp", {})
            repeats.append({
                "rtt_ms_p50": tcp.get("rtt_ms_p50"),
                "rtt_ms_p99": tcp.get("rtt_ms_p99"),
                "sent": tcp.get("sent"),
                "errors": tcp.get("errors"),
                "guard_rss_mib_end": after["rss_mib"],
                "guard_rss_mib_start": before["rss_mib"],
                "guard_cpu_percent": round(
                    (after["cpu_ticks"] - before["cpu_ticks"]) / os.sysconf("SC_CLK_TCK") / max(wall, 1e-6) * 100, 2),
            })
        p50s = [r["rtt_ms_p50"] for r in repeats if r["rtt_ms_p50"] is not None]
        p99s = [r["rtt_ms_p99"] for r in repeats if r["rtt_ms_p99"] is not None]
        return {
            "phase": phase,
            "repeats": repeats,
            "median_of_p50_ms": round(statistics.median(p50s), 3) if p50s else None,
            "median_of_p99_ms": round(statistics.median(p99s), 3) if p99s else None,
            "max_rss_mib": max(r["guard_rss_mib_end"] for r in repeats),
            "max_cpu_percent": max(r["guard_cpu_percent"] for r in repeats),
        }
    finally:
        if rules:
            delete_rules(api, rules)


def main() -> int:
    api = lib.CoreApi("127.0.0.1", int(lib.require_env("HYDRA_GF_API_PORT")))
    api.login()
    tcp_port = int(os.environ["HYDRA_GF_TCP_PORT"])
    pid = guard_pid()
    report = {
        "schema": 1,
        "run_seconds": RUN_SECONDS,
        "repeats": REPEATS,
        "rate_hz": RATE,
        "inline_rules": INLINE_RULE_COUNT,
        "queue_high_water": "NOT RUN (GuardStatus exposes no inline counters; "
                            "queue high-water requires a wire-contract addition, not a harness guess)",
        "phases": [],
    }
    for phase in PHASES:
        print(f"measuring {phase} …", flush=True)
        report["phases"].append(measure_phase(api, tcp_port, phase, pid))
    evidence = Path(os.environ.get("HYDRA_GF_EVIDENCE", "/tmp"))
    evidence.mkdir(parents=True, exist_ok=True)
    out = evidence.joinpath("measure_report.json")
    out.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))
    print(f"report written to {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
