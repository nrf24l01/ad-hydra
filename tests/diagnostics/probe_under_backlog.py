#!/usr/bin/env python3
"""Gate-condition test: probe timing WHILE a capture backlog exists.

The shape bench measured the probe after the backlog had fully drained (0.0 s),
which is not the Gate 3 condition. Gate 3 probes immediately after a mixed
segment, i.e. with a live backlog. This reproduces exactly that:

  1. burst to build a backlog (no API calls inside the burst)
  2. immediately run the probe and measure metadata + capture-row arrival
  3. keep sampling the backlog so the delay can be attributed to it

Harness budgets are NOT changed: the report states whether the measured arrival
fits the harness's own 8 s metadata budget and 90 s publish budget.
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
WATCH_SECONDS = float(os.environ.get("DIAG_WATCH_SECONDS", "90"))


def token() -> str:
    return os.urandom(8).hex()


def spool(fixture) -> dict:
    status = fixture.status() or {}
    cap = status.get("capture") or {}
    durable = cap.get("spool_durable_sequence") or 0
    floor = cap.get("spool_acked_floor") or 0
    return {
        "durable": durable,
        "floor": floor,
        "backlog": durable - floor,
        "reparse_lag": cap.get("reparse_lag"),
        "store_messages": cap.get("store_messages"),
        "telemetry_dropped": status.get("telemetry_dropped"),
        "events_received": status.get("events_received"),
    }


def main() -> int:
    fixture = Fixture(profile="release", cpus=[0, 1], rss_bytes=2 * 1024**3, capture=True)
    report: dict = {"params": {"burst_seconds": BURST_SECONDS,
                               "watch_seconds": WATCH_SECONDS}}
    try:
        fixture.start()

        # --- build a live backlog, then probe IMMEDIATELY ------------------
        t0 = time.monotonic()
        n = 0
        port = fixture.ports[fixture.http_service]
        while time.monotonic() - t0 < BURST_SECONDS:
            exchange(port, request_bytes("GET", PROBE_PATH.format(tag=token())), timeout=30)
            n += 1
        burst_s = time.monotonic() - t0
        at_probe = spool(fixture)
        report["burst"] = {"requests": n, "seconds": round(burst_s, 2),
                           "requests_per_second": round(n / burst_s, 1),
                           "backlog_at_probe": at_probe["backlog"],
                           "admitted": at_probe["durable"],
                           "acked": at_probe["floor"]}

        # The probe, under a live backlog - the Gate 3 condition.
        tag = token()
        probe = request_bytes("GET", PROBE_PATH.format(tag=tag))
        received, probe_port = exchange(port, probe, timeout=30)
        sent = fixture.backend.record(tag)["sent"]
        report["probe"] = {"client_port": probe_port,
                           "relay_match": received == sent}

        t1 = time.monotonic()
        meta_at = None
        row_at = None
        flow_id = None
        marks = []
        next_mark = 0
        checkpoints = (2, 8, 20, 30, 60, 90)
        while time.monotonic() - t1 < WATCH_SECONDS:
            el = time.monotonic() - t1
            if flow_id is None:
                path = (f"/traffic/flows?service_id={fixture.http_service}"
                        "&newest_first=true&limit=20")
                for r in fixture.api.good("GET", path, token=fixture.token).get("items", []):
                    if (r.get("client") or {}).get("port") == probe_port:
                        flow_id = r.get("flow_id")
                        meta_at = round(el, 2)
                        break
            if flow_id is not None and row_at is None:
                try:
                    if fixture.capture_rows(flow_id, wait=0.0):
                        row_at = round(time.monotonic() - t1, 2)
                except Exception:  # noqa: BLE001
                    pass
            while next_mark < len(checkpoints) and el >= checkpoints[next_mark]:
                marks.append({"checkpoint": checkpoints[next_mark],
                              "metadata": meta_at is not None,
                              "capture_row": row_at is not None,
                              **spool(fixture)})
                next_mark += 1
            if meta_at is not None and row_at is not None:
                break
            time.sleep(0.5)

        report["probe"]["metadata_seconds"] = meta_at
        report["probe"]["capture_row_seconds"] = row_at
        report["probe"]["flow_id"] = flow_id
        report["probe"]["harness_metadata_budget_seconds"] = 8
        report["probe"]["fits_harness_budget"] = (meta_at is not None and meta_at <= 8)
        report["marks"] = marks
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
