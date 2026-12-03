#!/usr/bin/env python3
"""Bounded focused profile of the Core hot path during capture backlog drain.

Scope, deliberately narrow:

  * ONE synthetic loopback fixture from the staged r3 binaries (no production, no
    game ports, no netns/qdisc changes).
  * `perf record` attaches ONLY to the fixture's own hydra-core PID, 49 Hz,
    <= 30 s. Proxy is sampled separately only if requested.
  * /proc reads are limited to stat, schedstat, io, status, wchan for those PIDs.
    No environment, no auth keys, no sessions, no payload bytes are read.
  * `strace -c` attaches ONLY to the Core PID for <= 10 s, and its overhead is
    recorded as part of the result.

It answers one question: when the durable-spool consumer is draining a backlog,
where does Core spend its time - CPU (SQL/JSON/compression), fsync/IO, or
per-event ACK/RPC serialization - and how much does an API poller cost?

Exit 0 = profile completed, 2 = fixture could not start.

    python3 tests/diagnostics/core_hotpath_profile.py
"""
from __future__ import annotations

import json
import os
import pathlib
import subprocess
import sys
import time

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests" / "fixtures"))

from visible_traffic_harness import Fixture, exchange, request_bytes  # noqa: E402

PROBE_PATH = "/p/{tag}/fixed?n=32768&fill=77&w=16384"
BURST_SECONDS = float(os.environ.get("DIAG_BURST_SECONDS", "20"))
PERF_SECONDS = float(os.environ.get("DIAG_PERF_SECONDS", "25"))
PERF_HZ = int(os.environ.get("DIAG_PERF_HZ", "49"))
QUIET_DRAIN_SECONDS = float(os.environ.get("DIAG_QUIET_SECONDS", "20"))
POLLED_DRAIN_SECONDS = float(os.environ.get("DIAG_POLLED_SECONDS", "20"))
STRACE_SECONDS = float(os.environ.get("DIAG_STRACE_SECONDS", "10"))
SAMPLE_INTERVAL = 2.0


def token() -> str:
    return os.urandom(8).hex()


def proc_snapshot(pid: int) -> dict:
    """Only these five files. No environ, no fd walk, no memory contents."""
    base = pathlib.Path(f"/proc/{pid}")
    out: dict = {"pid": pid}
    try:
        stat = (base / "stat").read_text()
        # utime/stime are fields 14/15 (1-based) after the comm field.
        close = stat.rfind(")")
        fields = stat[close + 2:].split()
        out["utime_ticks"] = int(fields[11])
        out["stime_ticks"] = int(fields[12])
        out["num_threads"] = int(fields[17])
        out["rss_pages"] = int(fields[21])
    except Exception as error:  # noqa: BLE001
        out["stat_error"] = str(error)
    try:
        sched = (base / "schedstat").read_text().split()
        out["sched_runtime_ns"] = int(sched[0])
        out["sched_wait_ns"] = int(sched[1])
        out["sched_timeslices"] = int(sched[2])
    except Exception as error:  # noqa: BLE001
        out["schedstat_error"] = str(error)
    try:
        for line in (base / "io").read_text().splitlines():
            key, _, value = line.partition(":")
            out["io_" + key.strip()] = int(value)
    except Exception as error:  # noqa: BLE001
        out["io_error"] = str(error)
    try:
        for line in (base / "status").read_text().splitlines():
            if line.startswith(("voluntary_ctxt_switches", "nonvoluntary_ctxt_switches",
                                "VmRSS", "Threads")):
                key, _, value = line.partition(":")
                out["status_" + key.strip()] = value.strip()
    except Exception as error:  # noqa: BLE001
        out["status_error"] = str(error)
    try:
        out["wchan"] = (base / "wchan").read_text().strip()
    except Exception as error:  # noqa: BLE001
        out["wchan_error"] = str(error)
    return out


def spool(fixture) -> dict:
    status = fixture.status() or {}
    cap = status.get("capture") or {}
    return {
        "at": round(time.time(), 3),
        "acked_floor": cap.get("spool_acked_floor"),
        "durable_sequence": cap.get("spool_durable_sequence"),
        "store_messages": cap.get("store_messages"),
        "reparse_lag": cap.get("reparse_lag"),
        "worker_queue_depth": cap.get("worker_queue_depth"),
        "telemetry_dropped": status.get("telemetry_dropped"),
        "events_received": status.get("events_received"),
    }


def wal_size(workdir: pathlib.Path) -> dict:
    out = {}
    for name in ("core.db-wal", "core.db-shm", "core.db"):
        path = workdir / name
        try:
            out[name] = path.stat().st_size
        except OSError:
            out[name] = None
    return out


def burst(fixture, seconds: float) -> int:
    t_end = time.monotonic() + seconds
    n = 0
    while time.monotonic() < t_end:
        exchange(
            fixture.ports[fixture.http_service],
            request_bytes("GET", PROBE_PATH.format(tag=token())),
            timeout=30,
        )
        n += 1
    return n


def drain(fixture, seconds: float, *, poll_api: bool, core_pid: int) -> list:
    """Sample the drain. poll_api=False is the quiet-observer baseline."""
    series = []
    t_end = time.monotonic() + seconds
    while time.monotonic() < t_end:
        entry = {"proc": proc_snapshot(core_pid), "wal": wal_size(fixture.workdir)}
        if poll_api:
            entry["spool"] = spool(fixture)
        series.append(entry)
        time.sleep(SAMPLE_INTERVAL)
    if poll_api:
        series.append({"spool": spool(fixture), "proc": proc_snapshot(core_pid)})
    return series


def perf_profile(pid: int, out_path: pathlib.Path, seconds: float, hz: int) -> dict:
    """Attach perf to exactly one PID. Nothing else is sampled."""
    record = subprocess.run(
        ["perf", "record", "-o", str(out_path), "-p", str(pid), "-F", str(hz),
         "-g", "--call-graph", "dwarf", "--", "sleep", str(seconds)],
        capture_output=True, text=True, timeout=seconds + 60,
    )
    result = {"record_rc": record.returncode,
              "record_stderr": (record.stderr or "").strip()[-400:]}
    if record.returncode != 0:
        return result
    report = subprocess.run(
        ["perf", "report", "-i", str(out_path), "--stdio", "--no-children",
         "--percent-limit", "1.0", "-g", "none"],
        capture_output=True, text=True, timeout=120,
    )
    result["report_rc"] = report.returncode
    result["report_top"] = "\n".join(report.stdout.splitlines()[:40])
    return result


def strace_summary(pid: int, seconds: float) -> dict:
    """`strace -c` attaches to the Core PID only, for a bounded window.

    strace prints its table when it exits, so the process is terminated at the
    end of the window. Its own overhead is part of the recorded result.
    """
    proc = subprocess.Popen(
        ["strace", "-c", "-f", "-p", str(pid), "-e",
         "trace=fsync,fdatasync,write,pwrite64,futex,recvfrom,sendto,read"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    time.sleep(seconds)
    proc.terminate()
    try:
        stdout, stderr = proc.communicate(timeout=20)
    except subprocess.TimeoutExpired:
        proc.kill()
        stdout, stderr = proc.communicate()
    return {
        "seconds": seconds,
        "table": "\n".join((stderr or stdout or "").splitlines()[:40]),
    }


def main() -> int:
    perf_path = pathlib.Path("/tmp/opencode")
    perf_path.mkdir(parents=True, exist_ok=True)
    fixture = Fixture(profile="release", cpus=[0, 1], rss_bytes=2 * 1024**3, capture=True)
    report: dict = {
        "params": {
            "burst_seconds": BURST_SECONDS, "perf_seconds": PERF_SECONDS,
            "perf_hz": PERF_HZ, "quiet_drain_seconds": QUIET_DRAIN_SECONDS,
            "polled_drain_seconds": POLLED_DRAIN_SECONDS,
            "strace_seconds": STRACE_SECONDS, "sample_interval": SAMPLE_INTERVAL,
        }
    }
    try:
        fixture.start()
        core_pid = fixture.core.pid
        proxy_pid = fixture.proxy.pid
        report["pids"] = {"core": core_pid, "proxy": proxy_pid}
        report["workdir"] = str(fixture.workdir)
        report["spool_at_start"] = spool(fixture)

        # --- 1. build the backlog -----------------------------------------
        report["burst_requests"] = burst(fixture, BURST_SECONDS)
        report["spool_after_burst"] = spool(fixture)
        report["wal_after_burst"] = wal_size(fixture.workdir)

        # --- 2. perf on the Core PID only, during drain --------------------
        perf_out = perf_path / f"core-profile-{int(time.time())}.perf.data"
        report["perf"] = perf_profile(core_pid, perf_out, PERF_SECONDS, PERF_HZ)
        report["perf_data_path"] = str(perf_out)
        report["spool_after_perf"] = spool(fixture)

        # --- 3. strace -c on the Core PID only, bounded --------------------
        report["strace"] = strace_summary(core_pid, STRACE_SECONDS)
        report["spool_after_strace"] = spool(fixture)

        # --- 4. quiet drain (no API poll) ----------------------------------
        quiet_start = spool(fixture)
        report["quiet_series"] = drain(
            fixture, QUIET_DRAIN_SECONDS, poll_api=False, core_pid=core_pid)
        quiet_end = spool(fixture)
        report["quiet_drain"] = {
            "start": quiet_start, "end": quiet_end,
            "seconds": QUIET_DRAIN_SECONDS,
            "events_drained": (quiet_end.get("acked_floor") or 0)
            - (quiet_start.get("acked_floor") or 0),
        }

        # --- 5. polled drain (API every 2 s) for observer cost -------------
        burst(fixture, BURST_SECONDS)
        polled_start = spool(fixture)
        report["polled_series"] = drain(
            fixture, POLLED_DRAIN_SECONDS, poll_api=True, core_pid=core_pid)
        polled_end = spool(fixture)
        report["polled_drain"] = {
            "start": polled_start, "end": polled_end,
            "seconds": POLLED_DRAIN_SECONDS,
            "events_drained": (polled_end.get("acked_floor") or 0)
            - (polled_start.get("acked_floor") or 0),
        }

        report["spool_at_end"] = spool(fixture)
        report["wal_at_end"] = wal_size(fixture.workdir)
    finally:
        try:
            fixture.stop()
        except Exception:  # noqa: BLE001
            pass

    print(json.dumps(report, indent=2, sort_keys=True, default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main())
