#!/usr/bin/env python3
"""Diagnostic v3: classify the coverage gaps and time the two latencies separately.

Answers the reviewer's §5 decisive measurement, remote-only, no product change:

 1. Reproduces the exact coverage sampling (`api.flows(...)[:40]`, `capture_rows(wait=2.0)`)
    and classifies every reported-missing flow id as one of:
       absent              - no flow detail at all
       stub_client_null    - flow exists but `client` is null / synthetic metadata_missing
       present_unmatched   - flow exists with a complete client, just not matched
 2. Times **first flow metadata** and **first capture row** separately, with probes at
    2 / 8 / 20 / 30 / 60 s, using a bounded newest page of 20 and a 2 s poll interval
    instead of pulling 1000 rows every 100 ms.
 3. Records the counters that could hide a cause: telemetry_dropped, reparse_lag,
    spool durable/acked, store_messages, worker queue depth, and whether the wire
    exposes an inline-eviction counter at all.

Read-only against SQLite when used. Exit 0 = diagnostic completed.

    python3 tests/diagnostics/coverage_classify.py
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

from visible_traffic_harness import (  # noqa: E402
    CaptureMismatch,
    Fixture,
    exchange,
    request_bytes,
)

PROBE_PATH = "/p/{tag}/fixed?n=32768&fill=77&w=16384"
SAMPLE = 40
COVERAGE_WAIT = 2.0
POLL = 2.0
CHECKPOINTS = (2, 8, 20, 30, 60)
WORKLOAD_SECONDS = float(os.environ.get("DIAG_WORKLOAD_SECONDS", "20"))


def token() -> str:
    return os.urandom(8).hex()


def newest_page(api, service_id: str, token_value: str, limit: int = 20) -> list:
    """One bounded newest page - deliberately not a 1000-row pagination walk."""
    path = (
        f"/traffic/flows?service_id={urllib.parse.quote(service_id)}"
        f"&newest_first=true&limit={limit}"
    )
    return api.good("GET", path, token=token_value).get("items", [])


def flow_detail(api, flow_id: str, token_value: str):
    try:
        status, _headers, body = api.request(
            "GET", f"/traffic/flows/{urllib.parse.quote(flow_id)}", token=token_value
        )
    except Exception as error:  # noqa: BLE001
        return None, f"{type(error).__name__}: {error}"
    if status != 200:
        return None, f"http {status}"
    return body, None


def classify(detail) -> str:
    if detail is None:
        return "absent"
    client = detail.get("client")
    if not client or not isinstance(client, dict) or client.get("port") is None:
        if detail.get("synthetic") or detail.get("metadata_missing"):
            return "stub_client_null"
        return "client_missing"
    return "present_complete"


def counters(fixture) -> dict:
    status = fixture.status() or {}
    cap = status.get("capture") or {}
    return {
        "telemetry_dropped": status.get("telemetry_dropped"),
        "events_received": status.get("events_received"),
        "indexing_dropped": status.get("indexing_dropped"),
        "reparse_lag": cap.get("reparse_lag"),
        "spool_durable_sequence": cap.get("spool_durable_sequence"),
        "spool_acked_floor": cap.get("spool_acked_floor"),
        "store_messages": cap.get("store_messages"),
        "store_bytes": cap.get("store_bytes"),
        "store_evicted": cap.get("store_evicted"),
        "worker_queue_depth": cap.get("worker_queue_depth"),
        # Does the wire even carry an inline-eviction counter?
        "wire_capture_keys": sorted(cap.keys()),
        "wire_has_inline_evicted": any("inline" in k for k in cap.keys()),
    }


def db_lookup(db_path: pathlib.Path, flow_id: str):
    """Read-only: is the flow row physically in SQLite?

    `traffic_flows` is a VIEW over `traffic_flows_zstd` whose `data` column is
    `hydra_text(data)` - a zstd decompressor only the Rust binary registers. A
    plain `SELECT ... FROM traffic_flows` therefore fails with
    `no such function: hydra_text`. Query the base table instead; its
    id/service_id/client_ip/occurred_ms columns answer presence without needing
    any custom function. The compressed payload is decompressed separately only
    when a decoder is available.
    """
    try:
        con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=10)
    except Exception as error:  # noqa: BLE001
        return None, f"{type(error).__name__}: {error}"
    try:
        cur = con.execute(
            "SELECT seq,id,service_id,occurred_ms,client_ip,data"
            "  FROM traffic_flows_zstd WHERE id=? LIMIT 1",
            (flow_id,),
        )
        row = cur.fetchone()
        if not row:
            return None, None
        seq, fid, service_id, occurred_ms, client_ip, blob = row
        out = {
            "seq": seq,
            "flow_id": fid,
            "service_id": service_id,
            "occurred_ms": occurred_ms,
            "client_ip": client_ip,
            "data_bytes": len(blob) if blob is not None else 0,
            "client": None,
        }
        # Best-effort decompress for the client endpoint. `zstandard` is not
        # installed on the host; the `zstd` CLI is, so use it with a bounded
        # output size. Absence of a decoder is recorded, never treated as a
        # missing row.
        try:
            import subprocess

            proc = subprocess.run(
                ["zstd", "-d", "-c", "-q"],
                input=blob,
                capture_output=True,
                timeout=15,
            )
            if proc.returncode == 0 and len(proc.stdout) <= (1 << 20):
                parsed = json.loads(proc.stdout)
                out["client"] = parsed.get("client")
                out["synthetic"] = parsed.get("synthetic")
                out["metadata_missing"] = parsed.get("metadata_missing")
            else:
                out["decompress_error"] = f"zstd rc={proc.returncode}"
        except Exception as error:  # noqa: BLE001
            out["decompress_error"] = f"{type(error).__name__}: {error}"
        return out, None
    finally:
        con.close()


def main() -> int:
    fixture = Fixture(profile="release", cpus=[0, 1], rss_bytes=2 * 1024**3, capture=True)
    report: dict = {
        "sample": SAMPLE,
        "coverage_wait_seconds": COVERAGE_WAIT,
        "poll_seconds": POLL,
        "checkpoints": CHECKPOINTS,
    }
    try:
        fixture.start()
        report["counters_at_start"] = counters(fixture)

        # Reproduce the fixture's own workload shape: a matrix-like burst first,
        # then mixed-style traffic, so the newest-40 window is contaminated in the
        # same way the failing run was.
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

        # --- 1. coverage sampling, exactly as visible_traffic.py:912-915 -------
        flows = fixture.api.flows(fixture.http_service, fixture.token)[:SAMPLE]
        report["coverage_flows_sampled"] = len(flows)
        missing_ids = []
        for row in flows:
            try:
                rows = fixture.capture_rows(row["flow_id"], wait=COVERAGE_WAIT)
            except CaptureMismatch:
                missing_ids.append(row["flow_id"])
                continue
            if not rows:
                missing_ids.append(row["flow_id"])
        report["coverage_missing_count"] = len(missing_ids)

        # --- 2. classify up to 10 reported-missing ids ------------------------
        db_path = fixture.workdir / "core.db"
        report["db_path"] = str(db_path)
        classes: dict[str, int] = {}
        samples = []
        for flow_id in missing_ids[:10]:
            detail, err = flow_detail(fixture.api, flow_id, fixture.token)
            kind = classify(detail)
            classes[kind] = classes.get(kind, 0) + 1
            db_row, db_err = db_lookup(db_path, flow_id)
            samples.append({
                "flow_id": flow_id,
                "api_class": kind,
                "api_error": err,
                "db_present": db_row is not None,
                "db_client": (db_row or {}).get("client"),
                "db_synthetic": (db_row or {}).get("synthetic"),
                "db_metadata_missing": (db_row or {}).get("metadata_missing"),
                "db_error": db_err,
            })
        report["missing_classification"] = classes
        report["missing_samples"] = samples

        # --- 3. probe: time metadata vs first capture row separately ---------
        tag = token()
        probe = request_bytes("GET", PROBE_PATH.format(tag=tag))
        received, probe_port = exchange(fixture.ports[fixture.http_service], probe, timeout=30)
        probe_sent = fixture.backend.record(tag)["sent"]
        report["probe"] = {
            "client_port": probe_port,
            "relay_bytes_match": received == probe_sent,
            "harness_flow_budget_seconds": 8,
            "harness_flow_attempts": 2,
        }

        t0 = time.monotonic()
        meta_seen = None
        row_seen = None
        flow_id_found = None
        timeline = []
        next_checkpoint = 0
        while True:
            elapsed = time.monotonic() - t0
            if elapsed > max(CHECKPOINTS):
                break
            page = newest_page(fixture.api, fixture.http_service, fixture.token)
            hit = next(
                (r for r in page if (r.get("client") or {}).get("port") == probe_port), None
            )
            if hit is not None and meta_seen is None:
                meta_seen = round(elapsed, 2)
                flow_id_found = hit.get("flow_id")
            if flow_id_found and row_seen is None:
                try:
                    rows = fixture.capture_rows(flow_id_found, wait=0.0)
                except CaptureMismatch:
                    rows = []
                if rows:
                    row_seen = round(time.monotonic() - t0, 2)
            while next_checkpoint < len(CHECKPOINTS) and elapsed >= CHECKPOINTS[next_checkpoint]:
                timeline.append({
                    "checkpoint": CHECKPOINTS[next_checkpoint],
                    "metadata_found": meta_seen is not None,
                    "capture_row_found": row_seen is not None,
                    "page_size": len(page),
                    **counters(fixture),
                })
                next_checkpoint += 1
            if meta_seen is not None and row_seen is not None:
                break
            time.sleep(POLL)

        # Fill any checkpoints we skipped by breaking early.
        while next_checkpoint < len(CHECKPOINTS):
            timeline.append({
                "checkpoint": CHECKPOINTS[next_checkpoint],
                "metadata_found": meta_seen is not None,
                "capture_row_found": row_seen is not None,
                "note": "probe resolved before this checkpoint",
            })
            next_checkpoint += 1

        report["probe_timing"] = {
            "first_metadata_seconds": meta_seen,
            "first_capture_row_seconds": row_seen,
            "flow_id": flow_id_found,
            "harness_budget_seconds": 8,
            "exceeds_harness_budget": (
                meta_seen is None or meta_seen > 8
            ),
        }
        report["probe_timeline"] = timeline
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
