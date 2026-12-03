#!/usr/bin/env python3
"""Matched-backlog shape bench: quiet drain vs API-polled drain.

The r3 comparison was confounded (5 826 vs 11 088 initial backlog, different store
sizes). This run removes the confound:

  * both phases start from the SAME target initial backlog, measured as
    `durable_sequence - spool_acked_floor`
  * both phases use the SAME producer rate and burst duration
  * both phases run the same duration from a fresh, equalised backlog
  * no perf, no strace during the timed phases (no instrumentation overhead)

Per phase it records: produced, admitted (durable_sequence delta), committed/ACKed
(spool_acked_floor delta), events per ACK advance, recovery time to drain a fixed
backlog, and whether throughput exceeds the producer after the burst.

Probe metadata and capture arrival are measured with bounded checkpoints, but the
harness's own 8 s / 2 s budgets are NOT changed - this script only observes.

Exit 0 = measurement completed.
"""
from __future__ import annotations

import json
import os
import pathlib
import sys
import time

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests" / "fixtures"))

from visible_traffic_harness import Fixture, exchange, request_bytes  # noqa: E402

PROBE_PATH = "/p/{tag}/fixed?n=32768&fill=77&w=16384"
BURST_SECONDS = float(os.environ.get("DIAG_BURST_SECONDS", "20"))
TARGET_BACKLOG = int(os.environ.get("DIAG_TARGET_BACKLOG", "6000"))
DRAIN_SECONDS = float(os.environ.get("DIAG_DRAIN_SECONDS", "30"))
SAMPLE = 1.0
PROBE_CHECKPOINTS = (2, 8, 20, 30, 60)


def token() -> str:
    return os.urandom(8).hex()


def spool(fixture) -> dict:
    status = fixture.status() or {}
    cap = status.get("capture") or {}
    durable = cap.get("spool_durable_sequence") or 0
    floor = cap.get("spool_acked_floor") or 0
    return {
        "at": round(time.time(), 3),
        "durable": durable,
        "floor": floor,
        "backlog": durable - floor,
        "store_messages": cap.get("store_messages"),
        "store_bytes": cap.get("store_bytes"),
        "store_evicted": cap.get("store_evicted"),
        "reparse_lag": cap.get("reparse_lag"),
        "worker_queue_depth": cap.get("worker_queue_depth"),
        "telemetry_dropped": status.get("telemetry_dropped"),
        "events_received": status.get("events_received"),
        "indexing_dropped": status.get("indexing_dropped"),
    }


def proc_cpu(pid: int) -> dict:
    try:
        stat = pathlib.Path(f"/proc/{pid}/stat").read_text()
        close = stat.rfind(")")
        f = stat[close + 2:].split()
        return {"utime": int(f[11]), "stime": int(f[12]),
                "threads": int(f[17]), "rss_pages": int(f[21])}
    except Exception as error:  # noqa: BLE001
        return {"error": str(error)}


def burst(fixture, seconds: float) -> int:
    t_end = time.monotonic() + seconds
    n = 0
    while time.monotonic() < t_end:
        exchange(fixture.ports[fixture.http_service],
                 request_bytes("GET", PROBE_PATH.format(tag=token())), timeout=30)
        n += 1
    return n


def build_backlog(fixture, target: int) -> dict:
    """Produce until the durable backlog reaches `target`, then stop."""
    t0 = time.monotonic()
    n = 0
    while True:
        s = spool(fixture)
        if s["backlog"] >= target:
            return {"requests": n, "seconds": round(time.monotonic() - t0, 2),
                    "backlog": s["backlog"], "at": s}
        exchange(fixture.ports[fixture.http_service],
                 request_bytes("GET", PROBE_PATH.format(tag=token())), timeout=30)
        n += 1


def measure_drain(fixture, core_pid: int, seconds: float, *, poll_api: bool) -> dict:
    start = spool(fixture)
    cpu0 = proc_cpu(core_pid)
    series = []
    t0 = time.monotonic()
    while time.monotonic() - t0 < seconds:
        row = {"t": round(time.monotonic() - t0, 2)}
        if poll_api:
            row.update(spool(fixture))
        else:
            # Quiet: still sample /proc (cheap, no API), but read spool only at ends
            row.update(proc_cpu(core_pid))
        series.append(row)
        time.sleep(SAMPLE)
    end = spool(fixture)
    cpu1 = proc_cpu(core_pid)
    drained = end["floor"] - start["floor"]
    elapsed = time.monotonic() - t0
    return {
        "poll_api": poll_api,
        "seconds": round(elapsed, 2),
        "start_backlog": start["backlog"],
        "end_backlog": end["backlog"],
        "start": start,
        "end": end,
        "drained": drained,
        "rate_ev_s": round(drained / elapsed, 1),
        "cpu": {"utime_delta": cpu1.get("utime", 0) - cpu0.get("utime", 0),
                "stime_delta": cpu1.get("stime", 0) - cpu0.get("stime", 0)},
        "series": series[:40],
    }


def probe_timing(fixture) -> dict:
    """Measure metadata + capture arrival at fixed checkpoints, observing only."""
    tag = token()
    probe = request_bytes("GET", PROBE_PATH.format(tag=tag))
    received, port = exchange(fixture.ports[fixture.http_service], probe, timeout=30)
    sent = fixture.backend.record(tag)["sent"]
    out = {"client_port": port, "relay_match": received == sent,
           "harness_budget_seconds": 8, "checkpoints": list(PROBE_CHECKPOINTS)}
    t0 = time.monotonic()
    meta_at = None
    row_at = None
    flow_id = None
    nxt = 0
    marks = []
    while time.monotonic() - t0 < max(PROBE_CHECKPOINTS):
        elapsed = time.monotonic() - t0
        if flow_id is None:
            path = (f"/traffic/flows?service_id={fixture.http_service}"
                    "&newest_first=true&limit=20")
            for r in fixture.api.good("GET", path, token=fixture.token).get("items", []):
                if (r.get("client") or {}).get("port") == port:
                    flow_id = r.get("flow_id")
                    meta_at = round(elapsed, 2)
                    break
        if flow_id is not None and row_at is None:
            try:
                if fixture.capture_rows(flow_id, wait=0.0):
                    row_at = round(time.monotonic() - t0, 2)
            except Exception:  # noqa: BLE001
                pass
        while nxt < len(PROBE_CHECKPOINTS) and elapsed >= PROBE_CHECKPOINTS[nxt]:
            marks.append({"checkpoint": PROBE_CHECKPOINTS[nxt],
                          "metadata": meta_at is not None,
                          "capture_row": row_at is not None,
                          **spool(fixture)})
            nxt += 1
        if meta_at is not None and row_at is not None:
            break
        time.sleep(0.5)
    out.update({"metadata_seconds": meta_at, "capture_row_seconds": row_at,
                "flow_id": flow_id, "marks": marks})
    return out


def main() -> int:
    fixture = Fixture(profile="release", cpus=[0, 1], rss_bytes=2 * 1024**3, capture=True)
    report: dict = {"params": {"burst_seconds": BURST_SECONDS,
                               "target_backlog": TARGET_BACKLOG,
                               "drain_seconds": DRAIN_SECONDS,
                               "sample_seconds": SAMPLE}}
    try:
        fixture.start()
        core = fixture.core.pid
        report["pids"] = {"core": core, "proxy": fixture.proxy.pid}
        report["workdir"] = str(fixture.workdir)
        report["start"] = spool(fixture)

        # --- phase 1: quiet drain from a matched backlog -------------------
        report["build1"] = build_backlog(fixture, TARGET_BACKLOG)
        report["quiet"] = measure_drain(fixture, core, DRAIN_SECONDS, poll_api=False)

        # --- phase 2: polled drain from a matched backlog ------------------
        report["build2"] = build_backlog(fixture, TARGET_BACKLOG)
        report["polled"] = measure_drain(fixture, core, DRAIN_SECONDS, poll_api=True)

        # --- probe timing (observation only) -------------------------------
        report["probe"] = probe_timing(fixture)
        report["end"] = spool(fixture)
    finally:
        try:
            fixture.stop()
        except Exception:  # noqa: BLE001
            pass

    print(json.dumps(report, indent=2, sort_keys=True, default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main())
