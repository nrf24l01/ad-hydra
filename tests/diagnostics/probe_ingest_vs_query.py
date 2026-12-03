#!/usr/bin/env python3
"""Diagnostic v2: does the probe flow exist in SQLite before the API returns it?

v1 established the probe flow IS eventually visible via the API, at ~38.6 s, while
the harness waits only 8 s. v2 answers the follow-up question that decides whether
this is an ingestion problem or a query problem:

  * poll SQLite (read-only, raw `data` column parsed in Python so no custom SQL
    functions are required) and the public API in the same loop
  * record first-seen time for each
  * record telemetry_dropped / reparse_lag / spool counters alongside

If SQLite sees the row early but the API does not, it is a query/visibility bug.
If neither sees it until tens of seconds later, it is ingestion lag.

Exit 0 diagnostic completed, 2 fixture could not start.
"""
from __future__ import annotations

import json
import os
import pathlib
import sqlite3
import sys
import time
import urllib.parse

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests" / "fixtures"))

from visible_traffic_harness import Fixture, exchange, request_bytes  # noqa: E402

WINDOW_SECONDS = 90.0
POLL_SECONDS = 1.0
PROBE_PATH = "/p/{tag}/fixed?n=32768&fill=77&w=16384"
WORKLOAD_SECONDS = float(os.environ.get("DIAG_WORKLOAD_SECONDS", "20"))


def token() -> str:
    return os.urandom(8).hex()


def api_flows(api, service_id: str, token_value: str, *, cap: int = 5000) -> list:
    items: list = []
    after = None
    while True:
        path = (
            f"/traffic/flows?service_id={urllib.parse.quote(service_id)}"
            f"&newest_first=true&limit=100"
            + (f"&after={after}" if after is not None else "")
        )
        body = api.good("GET", path, token=token_value)
        page = body.get("items", [])
        items.extend(page)
        after = body.get("next_cursor")
        if after is None or not page or len(items) >= cap:
            return items


def db_has_port(db_path: pathlib.Path, service_id: str, port: int) -> tuple[bool, int, int]:
    """Read-only scan of the raw data column. Returns (found, rows_scanned, rows_service)."""
    con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=10)
    try:
        cur = con.execute("SELECT data FROM traffic_flows ORDER BY seq DESC LIMIT 3000")
        scanned = 0
        service_rows = 0
        for (raw,) in cur:
            scanned += 1
            try:
                row = json.loads(raw)
            except Exception:  # noqa: BLE001
                continue
            if row.get("service_id") != service_id:
                continue
            service_rows += 1
            if (row.get("client") or {}).get("port") == port:
                return True, scanned, service_rows
        return False, scanned, service_rows
    finally:
        con.close()


def counters(fixture) -> dict:
    status = fixture.status() or {}
    cap = status.get("capture") or {}
    return {
        "events_received": status.get("events_received"),
        "telemetry_dropped": status.get("telemetry_dropped"),
        "indexing_dropped": status.get("indexing_dropped"),
        "reparse_lag": cap.get("reparse_lag"),
        "spool_durable_sequence": cap.get("spool_durable_sequence"),
        "spool_acked_floor": cap.get("spool_acked_floor"),
        "store_messages": cap.get("store_messages"),
    }


def main() -> int:
    fixture = Fixture(profile="release", cpus=[0, 1], rss_bytes=2 * 1024**3, capture=True)
    report: dict = {"workload_seconds": WORKLOAD_SECONDS, "window_seconds": WINDOW_SECONDS}
    try:
        fixture.start()
        report["counters_at_start"] = counters(fixture)

        deadline = time.monotonic() + WORKLOAD_SECONDS
        sent = 0
        while time.monotonic() < deadline:
            exchange(
                fixture.ports[fixture.http_service],
                request_bytes("GET", PROBE_PATH.format(tag=token())),
                timeout=30,
            )
            sent += 1
        report["workload_requests"] = sent
        report["counters_after_workload"] = counters(fixture)

        tag = token()
        probe = request_bytes("GET", PROBE_PATH.format(tag=tag))
        received, probe_port = exchange(fixture.ports[fixture.http_service], probe, timeout=30)
        probe_sent = fixture.backend.record(tag)["sent"]
        report["probe"] = {
            "client_port": probe_port,
            "relay_bytes_match": received == probe_sent,
        }

        db_path = fixture.workdir / "core.db"
        report["db_path"] = str(db_path)
        t0 = time.monotonic()
        timeline = []
        api_seen = None
        db_seen = None
        while time.monotonic() - t0 < WINDOW_SECONDS:
            elapsed = round(time.monotonic() - t0, 2)
            flows = api_flows(fixture.api, fixture.http_service, fixture.token)
            api_hit = any((r.get("client") or {}).get("port") == probe_port for r in flows)
            try:
                db_hit, scanned, service_rows = db_has_port(db_path, fixture.http_service, probe_port)
            except Exception as error:  # noqa: BLE001
                db_hit, scanned, service_rows = False, -1, -1
                timeline.append({"db_error": f"{type(error).__name__}: {error}"})
            c = counters(fixture)
            timeline.append({
                "elapsed": elapsed,
                "api_found": api_hit,
                "db_found": db_hit,
                "api_flows": len(flows),
                "db_scanned": scanned,
                "db_service_rows": service_rows,
                **c,
            })
            if api_hit and api_seen is None:
                api_seen = elapsed
            if db_hit and db_seen is None:
                db_seen = elapsed
            if api_seen is not None and db_seen is not None:
                break
            time.sleep(POLL_SECONDS)

        report["first_seen"] = {
            "db_seconds": db_seen,
            "api_seconds": api_seen,
            "harness_budget_seconds": 8,
        }
        report["timeline"] = timeline[:15]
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
