#!/usr/bin/env python3
"""Diagnostic v4: what shape does the probe flow have when it first appears?

v3 established the probe flow's metadata arrives at ~31 s (harness budget 8 s) and
the capture row at ~50 s, while `telemetry_dropped` (10 948) exceeded
`events_received` (8 682) and `spool_acked_floor` drained 726 -> 6531.

This run answers the decisive question for the fix:

  * if the flow appears as `synthetic: true` / `metadata_missing: true` with no
    client, the live `flow_opened` telemetry was LOST and the row is a capture-path
    stub  -> telemetry loss is the cause, and `flow()` matching client.port can
    never find it even when the durable capture is healthy.
  * if it appears with a complete client, it is purely an indexing-lag question.

It polls `GET /traffic/flows/{id}` directly by id, so it never depends on the
client-port match that failed.

Exit 0 diagnostic completed.
"""
from __future__ import annotations

import json
import os
import pathlib
import sys
import time
import urllib.parse

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests" / "fixtures"))

from visible_traffic_harness import Fixture, exchange, request_bytes  # noqa: E402

PROBE_PATH = "/p/{tag}/fixed?n=32768&fill=77&w=16384"
WINDOW = 75.0
POLL = 2.0
WORKLOAD_SECONDS = float(os.environ.get("DIAG_WORKLOAD_SECONDS", "20"))


def token() -> str:
    return os.urandom(8).hex()


def counters(fixture) -> dict:
    status = fixture.status() or {}
    cap = status.get("capture") or {}
    return {
        "telemetry_dropped": status.get("telemetry_dropped"),
        "events_received": status.get("events_received"),
        "reparse_lag": cap.get("reparse_lag"),
        "spool_acked_floor": cap.get("spool_acked_floor"),
        "spool_durable_sequence": cap.get("spool_durable_sequence"),
        "store_messages": cap.get("store_messages"),
        "worker_queue_depth": cap.get("worker_queue_depth"),
    }


def find_flow_by_port(api, service_id: str, token_value: str, port: int, limit: int = 20):
    path = (
        f"/traffic/flows?service_id={urllib.parse.quote(service_id)}"
        f"&newest_first=true&limit={limit}"
    )
    for row in api.good("GET", path, token=token_value).get("items", []):
        if (row.get("client") or {}).get("port") == port:
            return row
    return None


def main() -> int:
    fixture = Fixture(profile="release", cpus=[0, 1], rss_bytes=2 * 1024**3, capture=True)
    report: dict = {}
    try:
        fixture.start()
        report["counters_at_start"] = counters(fixture)

        t_end = time.monotonic() + WORKLOAD_SECONDS
        n = 0
        while time.monotonic() < t_end:
            exchange(
                fixture.ports[fixture.http_service],
                request_bytes("GET", PROBE_PATH.format(tag=token())),
                timeout=30,
            )
            n += 1
        report["workload_requests"] = n
        report["counters_after_workload"] = counters(fixture)

        tag = token()
        probe = request_bytes("GET", PROBE_PATH.format(tag=tag))
        received, probe_port = exchange(fixture.ports[fixture.http_service], probe, timeout=30)
        probe_sent = fixture.backend.record(tag)["sent"]
        report["probe"] = {
            "client_port": probe_port,
            "relay_bytes_match": received == probe_sent,
        }

        t0 = time.monotonic()
        first_meta = None
        first_detail = None
        first_row = None
        flow_id = None
        timeline = []
        while time.monotonic() - t0 < WINDOW:
            elapsed = round(time.monotonic() - t0, 2)
            c = counters(fixture)
            if flow_id is None:
                hit = find_flow_by_port(fixture.api, fixture.http_service, fixture.token, probe_port)
                if hit is not None:
                    flow_id = hit.get("flow_id")
                    first_meta = elapsed
                    # Detail for THIS id, independent of the port match.
                    try:
                        status, _h, detail = fixture.api.request(
                            "GET", f"/traffic/flows/{urllib.parse.quote(flow_id)}",
                            token=fixture.token,
                        )
                    except Exception as error:  # noqa: BLE001
                        detail, status = {"error": str(error)}, 0
                    first_detail = {
                        "elapsed": elapsed,
                        "status": status,
                        "client": detail.get("client"),
                        "synthetic": detail.get("synthetic"),
                        "metadata_missing": detail.get("metadata_missing"),
                        "service_id": detail.get("service_id"),
                    }
            if flow_id is not None and first_row is None:
                try:
                    rows = fixture.capture_rows(flow_id, wait=0.0)
                except Exception:  # noqa: BLE001
                    rows = []
                if rows:
                    first_row = elapsed
            timeline.append({
                "elapsed": elapsed,
                "flow_id_known": flow_id is not None,
                "capture_row_found": first_row is not None,
                **c,
            })
            if first_meta is not None and first_row is not None:
                break
            time.sleep(POLL)

        report["result"] = {
            "flow_id": flow_id,
            "first_metadata_seconds": first_meta,
            "first_detail_shape": first_detail,
            "first_capture_row_seconds": first_row,
            "harness_flow_budget_seconds": 8,
            "harness_flow_attempts": 2,
        }
        report["timeline"] = timeline
        report["counters_at_end"] = counters(fixture)
    finally:
        try:
            fixture.stop()
        except Exception:  # noqa: BLE001
            pass

    print(json.dumps(report, indent=2, sort_keys=True, default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main())
