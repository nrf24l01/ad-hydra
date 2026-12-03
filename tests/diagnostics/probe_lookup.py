#!/usr/bin/env python3
"""Targeted diagnostic for the Gate 3 mixed-integrity probe failure.

Reproduces the workers=1 case only, keeps the fixture alive, and instruments the
exact lookup that failed:

    "Core did not index the visible-http flow for client port <N>"

For one probe flow it records, over a bounded window:
  * the real client local ip:port and the moment the request completed
  * how many flows Core returns, page by page, following next_cursor
  * whether ANY flow carries that client port, and at which elapsed second
  * what client ports Core *does* hold near the head of the list
  * the same question answered directly from the lab SQLite, read-only
  * proxy counters: reparse_lag, spool head/ack, loss, index queue

Read-only against the database: only SELECT statements are issued.

Exit codes: 0 diagnostic completed (whatever it found), 2 fixture could not start.

    python3 tests/diagnostics/probe_lookup.py
"""
from __future__ import annotations

import json
import pathlib
import sqlite3
import sys
import time
import urllib.parse

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests" / "fixtures"))
sys.path.insert(0, str(ROOT / "tests" / "e2e"))

from visible_traffic_harness import (  # noqa: E402
    Fixture,
    exchange,
    request_bytes,
)

WINDOW_SECONDS = 90.0
POLL_SECONDS = 1.0
PROBE_PATH = "/p/{tag}/fixed?n=32768&fill=77&w=16384"


def token() -> str:
    """Same tag generator the harness uses (visible_traffic.py:124)."""
    import os

    return os.urandom(8).hex()


def all_flows(api, service_id: str, token_value: str, *, cap: int = 5000) -> tuple[list, int]:
    """Follow next_cursor across pages; return (items, pages)."""
    items: list = []
    after = None
    pages = 0
    while True:
        path = (
            f"/traffic/flows?service_id={urllib.parse.quote(service_id)}"
            f"&newest_first=true&limit=100"
            + (f"&after={after}" if after is not None else "")
        )
        body = api.good("GET", path, token=token_value)
        page = body.get("items", [])
        items.extend(page)
        pages += 1
        after = body.get("next_cursor")
        if after is None or not page or len(items) >= cap:
            return items, pages


def db_flow_rows(db_path: pathlib.Path, service_id: str) -> list[tuple]:
    """Read-only: does the flow exist in SQLite at all?"""
    uri = f"file:{db_path}?mode=ro"
    con = sqlite3.connect(uri, uri=True, timeout=10)
    try:
        cur = con.execute(
            "SELECT json_extract(data,'$.flow_id'),"
            "       json_extract(data,'$.service_id'),"
            "       json_extract(data,'$.client.port'),"
            "       json_extract(data,'$.client.address'),"
            "       json_extract(data,'$.opened_at')"
            "  FROM traffic_flows"
            " WHERE json_extract(data,'$.service_id')=? "
            " ORDER BY seq DESC LIMIT 200",
            (service_id,),
        )
        return cur.fetchall()
    finally:
        con.close()


def counters(fixture) -> dict:
    status = fixture.status() or {}
    cap = status.get("capture") or {}
    return {
        "connected": status.get("connected"),
        "events_received": status.get("events_received"),
        "reparse_lag": cap.get("reparse_lag"),
        "spool_durable_sequence": cap.get("spool_durable_sequence"),
        "spool_acked_floor": cap.get("spool_acked_floor"),
        "spool_degraded": cap.get("spool_degraded"),
        "store_messages": cap.get("store_messages"),
        "store_bytes": cap.get("store_bytes"),
        "indexing_dropped": status.get("indexing_dropped"),
        "telemetry_dropped": status.get("telemetry_dropped"),
        "rejected_flows": status.get("rejected_flows"),
    }


def main() -> int:
    fixture = Fixture(profile="release", cpus=[0, 1], rss_bytes=2 * 1024**3, capture=True)
    report: dict = {"probe_path": PROBE_PATH, "window_seconds": WINDOW_SECONDS}
    try:
        fixture.start()
        report["process_identity"] = fixture.process_identity
        report["counters_at_start"] = counters(fixture)

        # Minimal workload that still creates flow pressure, like one mixed segment.
        deadline = time.monotonic() + 20.0
        sent = 0
        while time.monotonic() < deadline:
            body = request_bytes("GET", PROBE_PATH.format(tag=token()))
            exchange(fixture.ports[fixture.http_service], body, timeout=30)
            sent += 1
        report["workload_requests"] = sent
        report["counters_after_workload"] = counters(fixture)

        # The exact probe the failing harness performs.
        tag = token()
        probe = request_bytes("GET", PROBE_PATH.format(tag=tag))
        received, probe_port = exchange(fixture.ports[fixture.http_service], probe, timeout=30)
        probe_sent = fixture.backend.record(tag)["sent"]
        report["probe"] = {
            "client_port": probe_port,
            "client_address": "127.0.0.1",
            "relay_bytes_match": received == probe_sent,
            "relay_bytes": len(probe_sent),
            "completed_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }

        # Poll the public API exactly as Fixture.flow() does, but for 90 s.
        t0 = time.monotonic()
        timeline = []
        found_at = None
        found_flow_id = None
        while time.monotonic() - t0 < WINDOW_SECONDS:
            elapsed = round(time.monotonic() - t0, 2)
            items, pages = all_flows(fixture.api, fixture.http_service, fixture.token)
            hit = next(
                (r for r in items
                 if (r.get("client") or {}).get("port") == probe_port),
                None,
            )
            ports = [(r.get("client") or {}).get("port") for r in items[:8]]
            timeline.append({
                "elapsed": elapsed,
                "flows_returned": len(items),
                "pages": pages,
                "found": hit is not None,
                "head_client_ports": ports,
                "reparse_lag": (fixture.status().get("capture") or {}).get("reparse_lag"),
            })
            if hit is not None and found_at is None:
                found_at = elapsed
                found_flow_id = hit.get("flow_id")
                break
            time.sleep(POLL_SECONDS)

        report["api_lookup"] = {
            "found": found_at is not None,
            "found_at_seconds": found_at,
            "flow_id": found_flow_id,
            "polls": len(timeline),
            "timeline": timeline[:12],
        }

        # Same question, straight from the database (read-only).
        db_path = fixture.workdir / "core.db"
        report["db_path"] = str(db_path)
        try:
            rows = db_flow_rows(db_path, fixture.http_service)
            match = [r for r in rows if r[2] == probe_port]
            report["db_lookup"] = {
                "rows_for_service": len(rows),
                "probe_port_present": bool(match),
                "match": match[0] if match else None,
                "newest_5": rows[:5],
            }
        except Exception as error:  # noqa: BLE001 - diagnostic, record anything
            report["db_lookup"] = {"error": f"{type(error).__name__}: {error}"}

        report["counters_at_end"] = counters(fixture)
        report["workdir"] = str(fixture.workdir)
    finally:
        try:
            fixture.stop()
        except Exception:  # noqa: BLE001
            pass

    print(json.dumps(report, indent=2, sort_keys=True, default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main())
