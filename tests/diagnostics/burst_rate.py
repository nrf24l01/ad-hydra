#!/usr/bin/env python3
"""Pure-burst producer test: does the r4 consumer keep up at r3's producer rate?

The matched-backlog bench called `spool()` between requests, which capped the
producer at ~73 req/s. r3's measured producer rate was ~275 ev/s from a pure
burst loop with no API call between requests. This script reproduces that shape:

  1. pure burst, no API call inside the loop, fixed duration -> producer rate
  2. immediately sample backlog and its drain, with no polling during the burst
  3. report whether the backlog returns to zero and how fast

No perf/strace. No assertion changes.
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
WATCH_SECONDS = float(os.environ.get("DIAG_WATCH_SECONDS", "60"))
SAMPLE = 1.0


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
        "store_evicted": cap.get("store_evicted"),
        "reparse_lag": cap.get("reparse_lag"),
        "worker_queue_depth": cap.get("worker_queue_depth"),
        "telemetry_dropped": status.get("telemetry_dropped"),
        "events_received": status.get("events_received"),
    }


def main() -> int:
    fixture = Fixture(profile="release", cpus=[0, 1], rss_bytes=2 * 1024**3, capture=True)
    report: dict = {"params": {"burst_seconds": BURST_SECONDS,
                               "watch_seconds": WATCH_SECONDS}}
    try:
        fixture.start()
        report["start"] = spool(fixture)

        # --- pure burst: no API call inside the loop ----------------------
        t0 = time.monotonic()
        n = 0
        port = fixture.ports[fixture.http_service]
        while time.monotonic() - t0 < BURST_SECONDS:
            exchange(port, request_bytes("GET", PROBE_PATH.format(tag=token())), timeout=30)
            n += 1
        burst_s = time.monotonic() - t0
        after_burst = spool(fixture)
        report["burst"] = {
            "requests": n,
            "seconds": round(burst_s, 2),
            "requests_per_second": round(n / burst_s, 1),
            "spool_after": after_burst,
        }

        # --- watch the drain ---------------------------------------------
        series = []
        drained_at = None
        t1 = time.monotonic()
        peak_backlog = after_burst["backlog"]
        while time.monotonic() - t1 < WATCH_SECONDS:
            s = spool(fixture)
            series.append({"t": round(time.monotonic() - t1, 2), **s})
            peak_backlog = max(peak_backlog, s["backlog"])
            if s["backlog"] == 0 and drained_at is None and len(series) > 1:
                drained_at = round(time.monotonic() - t1, 2)
                break
            time.sleep(SAMPLE)

        end = spool(fixture)
        report["watch"] = {
            "seconds": round(time.monotonic() - t1, 2),
            "peak_backlog": peak_backlog,
            "final_backlog": end["backlog"],
            "drained_to_zero": end["backlog"] == 0,
            "drained_at_seconds": drained_at,
            "acked_delta": end["floor"] - after_burst["floor"],
            "admitted_delta": end["durable"] - after_burst["durable"],
            "end": end,
            "series": series[:70],
        }

        # drain rate over the watch window
        el = max(0.001, time.monotonic() - t1)
        report["watch"]["drain_rate_ev_s"] = round(
            (end["floor"] - after_burst["floor"]) / el, 1)
        report["producer_vs_consumer"] = {
            "producer_ev_s": report["burst"]["requests_per_second"],
            "consumer_ev_s": report["watch"]["drain_rate_ev_s"],
            "consumer_exceeds_producer": report["watch"]["drain_rate_ev_s"]
            > report["burst"]["requests_per_second"],
        }
    finally:
        try:
            fixture.stop()
        except Exception:  # noqa: BLE001
            pass

    print(json.dumps(report, indent=2, sort_keys=True, default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main())
