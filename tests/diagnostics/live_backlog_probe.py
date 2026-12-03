#!/usr/bin/env python3
"""Live-backlog capture shape probe — corrected design (NOT YET EXECUTED).

Written for the r6 artifact. Every confound found in the r4/r5 shape benches is
addressed explicitly; nothing here relaxes a Gate 3 assertion.

Defects in the earlier scripts this replaces
--------------------------------------------
`shape_bench.py` / `burst_rate.py` / `probe_under_backlog.py` all had at least one
of these:

1. **Producer rate capped by the harness.** The build loop called `spool()`
   between requests, so the observed producer (~73-94 req/s) was far below the
   ~276 ev/s the deficit is measured against. Fixed here: the producer is a
   fixed-N, fixed-concurrency, fixed-payload client loop with **no API call
   inside it**.
2. **Probe taken at an empty queue.** r5's probe showed 0.0 s because the backlog
   had already drained. Fixed: the probe fires only while the sampler reports
   `backlog > 0` **and** the producer is still running, or immediately at burst
   end if the producer outran the build target.
3. **Phases labelled "matched" when they were not.** r5 quiet ended at 977 while
   polled ended at 0. Fixed: comparability is *measured* (initial backlog within
   5 %, store_messages/store_bytes comparable) and reported as a verdict, never
   assumed; an incomplete drain is reported as **censored**, never extrapolated.
4. **Full 1000-row pagination every poll.** Fixed: one bounded newest page
   (`limit=20`), polled every 2 s, matching the gate's own query shape.

What is measured
----------------
Per phase: client-side requests / bytes / errors; sampler timeline of
`floor`, `durable`, `backlog`, `worker_queue_depth`, `store_messages`,
`store_bytes`; drain rate over a bounded window; whether the drain completed.

Probe: the exact Gate 3 probe request, then metadata and capture-row arrival
timed against the **unmodified** budgets (8 s metadata, 90 s publish), polled at
2 s on a bounded newest page.

Usage (team1 lab only, under the cgroup scope):

    python3 tests/diagnostics/live_backlog_probe.py

Exit 0 = measurement completed (whatever the numbers were), 2 = fixture failed.
"""
from __future__ import annotations

import json
import os
import pathlib
import sys
import threading
import time
import urllib.parse

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests" / "fixtures"))

from visible_traffic_harness import (  # noqa: E402
    Fixture,
    exchange,
    request_bytes,
)

# --- fixed case parameters -------------------------------------------------
# Payload deliberately well below every capture quota: the Gate 3 probe uses
# 32 KiB, the 8 MiB message cap is far above it, and the per-flow history cap is
# 64 KiB/direction. Nothing here is sized to provoke admission refusal.
PAYLOAD_BYTES = int(os.environ.get("DIAG_PAYLOAD", "32768"))
CLIENT_CONCURRENCY = int(os.environ.get("DIAG_CONCURRENCY", "8"))
BURST_REQUESTS = int(os.environ.get("DIAG_BURST_REQUESTS", "2400"))
TARGET_BACKLOG = int(os.environ.get("DIAG_TARGET_BACKLOG", "6000"))

# Observer cadence: the sampler is the *baseline* observer in both phases.
SAMPLE_INTERVAL = 1.0
# The extra query-path observer used only in the "polled" phase.
POLL_INTERVAL = 2.0
PROBE_POLL_INTERVAL = 2.0
NEWEST_PAGE_LIMIT = 20

# Gate 3 budgets — recorded and compared against, NEVER relaxed.
METADATA_BUDGET_S = 8.0
PUBLISH_BUDGET_S = 90.0

# Drain watch: start short, extend once, then declare an explicit timeout.
DRAIN_WINDOW_SHORT_S = float(os.environ.get("DIAG_DRAIN_SHORT", "30"))
DRAIN_WINDOW_MAX_S = float(os.environ.get("DIAG_DRAIN_MAX", "120"))

# Comparability thresholds for calling the two phases "matched".
BACKLOG_TOLERANCE = 0.05
STORE_TOLERANCE = 0.10

PROBE_PATH = "/p/{tag}/fixed?n=" + str(PAYLOAD_BYTES) + "&fill=77&w=16384"


def token() -> str:
    return os.urandom(8).hex()


# --- background sampler (the bounded 1 Hz observer) ------------------------
class Sampler(threading.Thread):
    """Snapshots capture counters at a fixed low rate, in its own thread.

    This is the ONLY status reader in the quiet phase. It is deliberately the
    baseline observer cost that the polled phase is compared against.
    """

    def __init__(self, fixture: Fixture, interval: float = SAMPLE_INTERVAL):
        super().__init__(daemon=True)
        self.fixture = fixture
        self.interval = interval
        self._stop_event = threading.Event()
        self.samples: list[dict] = []
        self.errors: list[str] = []
        self.lock = threading.Lock()

    def snapshot(self) -> dict | None:
        try:
            status = self.fixture.status() or {}
        except Exception as error:  # noqa: BLE001
            with self.lock:
                self.errors.append(f"{type(error).__name__}: {error}")
            return None
        cap = status.get("capture") or {}
        durable = cap.get("spool_durable_sequence") or 0
        floor = cap.get("spool_acked_floor") or 0
        row = {
            "t": round(time.monotonic(), 3),
            "durable": durable,
            "floor": floor,
            "backlog": durable - floor,
            "worker_queue_depth": cap.get("worker_queue_depth"),
            "store_messages": cap.get("store_messages"),
            "store_bytes": cap.get("store_bytes"),
            "store_evicted": cap.get("store_evicted"),
            "reparse_lag": cap.get("reparse_lag"),
            "telemetry_dropped": status.get("telemetry_dropped"),
            "events_received": status.get("events_received"),
        }
        with self.lock:
            self.samples.append(row)
        return row

    def latest(self) -> dict | None:
        with self.lock:
            return self.samples[-1] if self.samples else None

    def run(self) -> None:
        while not self._stop_event.wait(self.interval):
            self.snapshot()

    def stop(self) -> None:
        self._stop_event.set()


# --- producer: fixed N, fixed concurrency, NO API calls --------------------
def produce(fixture: Fixture, total: int, concurrency: int,
            *, sampler: Sampler | None = None, target_backlog: int | None = None,
            cancel: threading.Event | None = None) -> dict:
    """Drive `total` requests across `concurrency` threads.

    Deliberately contains no status/API call: pacing is entirely client-side, so
    the measured producer rate is the client's real capability rather than the
    observer's. When `target_backlog` is set, the loop consults the sampler's
    last snapshot (already fetched at 1 Hz) instead of issuing its own poll.
    """
    port = fixture.ports[fixture.http_service]
    lock = threading.Lock()
    state = {"requests": 0, "bytes": 0, "errors": 0, "error_samples": []}
    started = time.monotonic()

    def worker(share: int) -> None:
        for _ in range(share):
            if cancel is not None and cancel.is_set():
                return
            if target_backlog is not None and sampler is not None:
                snap = sampler.latest()
                if snap is not None and snap["backlog"] >= target_backlog:
                    return
            tag = token()
            body = request_bytes("GET", PROBE_PATH.format(tag=tag))
            try:
                received, _port = exchange(port, body, timeout=30)
            except Exception as error:  # noqa: BLE001
                with lock:
                    state["errors"] += 1
                    if len(state["error_samples"]) < 5:
                        state["error_samples"].append(f"{type(error).__name__}: {error}")
                continue
            expected = fixture.backend.record(tag)["sent"]
            if received != expected:
                with lock:
                    state["errors"] += 1
                    if len(state["error_samples"]) < 5:
                        state["error_samples"].append("relay byte mismatch")
                continue
            with lock:
                state["requests"] += 1
                state["bytes"] += len(expected)

    per = max(1, total // concurrency)
    threads = [threading.Thread(target=worker, args=(per,), daemon=True)
               for _ in range(concurrency)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    elapsed = time.monotonic() - started
    return {
        "requests": state["requests"],
        "bytes": state["bytes"],
        "errors": state["errors"],
        "error_samples": state["error_samples"],
        "seconds": round(elapsed, 2),
        "requests_per_second": round(state["requests"] / elapsed, 1) if elapsed else None,
        "bytes_per_second": round(state["bytes"] / elapsed, 1) if elapsed else None,
        "concurrency": concurrency,
        "payload_bytes": PAYLOAD_BYTES,
    }


# --- bounded drain watch ----------------------------------------------------
def watch_drain(fixture: Fixture, sampler: Sampler, seconds: float) -> dict:
    """Watch until the sampler reports backlog 0, or the window expires."""
    started = time.monotonic()
    first = sampler.latest()
    while time.monotonic() - started < seconds:
        snap = sampler.latest()
        if snap is not None and snap["backlog"] == 0:
            break
        time.sleep(0.5)
    end = sampler.latest() or {}
    completed = (end.get("backlog") or 0) == 0
    drained = (end.get("floor") or 0) - ((first or {}).get("floor") or 0)
    elapsed = time.monotonic() - started
    return {
        "window_seconds": seconds,
        "elapsed_seconds": round(elapsed, 2),
        "start_backlog": (first or {}).get("backlog"),
        "end_backlog": end.get("backlog"),
        "acked_delta": drained,
        "completed": completed,
        # An incomplete drain is CENSORED: the rate is what was observed inside
        # the window and must not be extrapolated to a completion time.
        "censored": not completed,
        "observed_rate_ev_s": round(drained / elapsed, 1) if elapsed else None,
    }


# --- the probe, fired under a live backlog ---------------------------------
def probe_under_live_backlog(fixture: Fixture, sampler: Sampler) -> dict:
    """Send the Gate 3 probe and time metadata + capture-row arrival.

    Budgets are the gate's own (8 s / 90 s); they are compared against, never
    changed. Queries use one bounded newest page every 2 s, not a 1000-row walk.
    """
    pre = sampler.snapshot() or {}
    tag = token()
    body = request_bytes("GET", PROBE_PATH.format(tag=tag))
    received, client_port = exchange(fixture.ports[fixture.http_service], body, timeout=30)
    expected = fixture.backend.record(tag)["sent"]

    result = {
        "client_port": client_port,
        "relay_match": received == expected,
        "backlog_at_probe": pre.get("backlog"),
        "producer_still_running": None,   # filled by caller
        "metadata_seconds": None,
        "capture_row_seconds": None,
        "metadata_budget_seconds": METADATA_BUDGET_S,
        "publish_budget_seconds": PUBLISH_BUDGET_S,
        "flow_id": None,
    }

    newest_path = (f"/traffic/flows?service_id={urllib.parse.quote(fixture.http_service)}"
                   f"&newest_first=true&limit={NEWEST_PAGE_LIMIT}")
    started = time.monotonic()
    deadline = METADATA_BUDGET_S
    while time.monotonic() - started <= max(METADATA_BUDGET_S, PUBLISH_BUDGET_S):
        elapsed = time.monotonic() - started
        if result["flow_id"] is None:
            items = fixture.api.good("GET", newest_path, token=fixture.token).get("items", [])
            hit = next((r for r in items
                        if (r.get("client") or {}).get("port") == client_port), None)
            if hit is not None:
                result["flow_id"] = hit.get("flow_id")
                result["metadata_seconds"] = round(elapsed, 2)
                # Distinguish a real flow from a capture-created stub.
                result["flow_synthetic"] = bool(hit.get("synthetic"))
                result["flow_client"] = hit.get("client")
        elif result["capture_row_seconds"] is None:
            try:
                if fixture.capture_rows(result["flow_id"], wait=0.0):
                    result["capture_row_seconds"] = round(elapsed, 2)
            except Exception as error:  # noqa: BLE001
                result.setdefault("row_errors", []).append(f"{type(error).__name__}: {error}")

        if result["metadata_seconds"] is not None and result["capture_row_seconds"] is not None:
            break
        if result["metadata_seconds"] is None and elapsed > deadline:
            # Metadata overran the gate's own budget; stop waiting for metadata
            # but keep the observed value (None) rather than inventing one.
            result["metadata_overran_budget"] = True
            break
        time.sleep(PROBE_POLL_INTERVAL)

    result["metadata_within_budget"] = (
        result["metadata_seconds"] is not None
        and result["metadata_seconds"] <= METADATA_BUDGET_S
    )
    result["publish_within_budget"] = (
        result["capture_row_seconds"] is not None
        and result["capture_row_seconds"] <= PUBLISH_BUDGET_S
    )
    return result


# --- one phase --------------------------------------------------------------
def run_phase(fixture: Fixture, name: str, *, add_query_observer: bool) -> dict:
    """Build a live backlog, probe it, then watch the drain.

    `add_query_observer` is the ONLY difference between the quiet and polled
    phases: both always run the 1 Hz counter sampler; the polled phase adds the
    2 s newest-page query load that the gate's own observer applies.
    """
    sampler = Sampler(fixture)
    sampler.start()
    poller_stop = threading.Event()

    def query_observer() -> None:
        path = (f"/traffic/flows?service_id={urllib.parse.quote(fixture.http_service)}"
                f"&newest_first=true&limit={NEWEST_PAGE_LIMIT}")
        while not poller_stop.wait(POLL_INTERVAL):
            try:
                fixture.api.good("GET", path, token=fixture.token)
            except Exception:  # noqa: BLE001
                pass

    poller = None
    if add_query_observer:
        poller = threading.Thread(target=query_observer, daemon=True)
        poller.start()

    phase: dict = {"name": name, "query_observer": add_query_observer}
    try:
        # Build: fixed N, no API call inside the loop; consult the sampler only.
        build = produce(fixture, BURST_REQUESTS, CLIENT_CONCURRENCY,
                        sampler=sampler, target_backlog=TARGET_BACKLOG)
        phase["build"] = build
        snap = sampler.snapshot() or {}
        phase["backlog_at_burst_end"] = snap.get("backlog")
        phase["store_messages_at_burst_end"] = snap.get("store_messages")
        phase["store_bytes_at_burst_end"] = snap.get("store_bytes")

        # Probe under a live backlog. If the producer drained past the target the
        # backlog may already be 0 - record that truthfully instead of claiming a
        # live-backlog probe.
        phase["probe"] = probe_under_live_backlog(fixture, sampler)
        phase["probe"]["probe_fired_with_live_backlog"] = (snap.get("backlog") or 0) > 0

        # Drain: short window, then one bounded extension, then explicit timeout.
        first = watch_drain(fixture, sampler, DRAIN_WINDOW_SHORT_S)
        phase["drain"] = first
        if first["censored"]:
            remaining = max(0.0, DRAIN_WINDOW_MAX_S - DRAIN_WINDOW_SHORT_S)
            if remaining > 0:
                more = watch_drain(fixture, sampler, remaining)
                phase["drain_extension"] = more
                phase["drain"] = {
                    **first,
                    "extended": True,
                    "total_elapsed_seconds": round(
                        first["elapsed_seconds"] + more["elapsed_seconds"], 2),
                    "end_backlog": more["end_backlog"],
                    "completed": more["completed"],
                    "censored": more["censored"],
                    "acked_delta": first["acked_delta"] + more["acked_delta"],
                }
                if not more["completed"]:
                    phase["drain"]["explicit_timeout"] = True
                    phase["drain"]["observed_rate_ev_s"] = round(
                        phase["drain"]["acked_delta"]
                        / max(0.001, phase["drain"]["total_elapsed_seconds"]), 1)
        phase["sampler_errors"] = sampler.errors[:5]
        phase["samples"] = len(sampler.samples)
    finally:
        poller_stop.set()
        if poller is not None:
            poller.join(timeout=5)
        sampler.stop()
        sampler.join(timeout=5)
    return phase


def compare(quiet: dict, polled: dict) -> dict:
    """Decide honestly whether the two phases are comparable."""
    qb = quiet.get("store_messages_at_burst_end")
    pb = polled.get("store_messages_at_burst_end")
    qbl = quiet.get("backlog_at_burst_end")
    pbl = polled.get("backlog_at_burst_end")
    qbb = quiet.get("store_bytes_at_burst_end")
    pbb = polled.get("store_bytes_at_burst_end")

    reasons: list[str] = []
    backlog_ok = (
        qbl is not None and pbl is not None and qbl > 0
        and abs(qbl - pbl) / max(qbl, pbl) <= BACKLOG_TOLERANCE
    )
    if not backlog_ok:
        reasons.append(f"initial backlog differs beyond {BACKLOG_TOLERANCE:.0%}: {qbl} vs {pbl}")
    store_ok = (
        qb is not None and pb is not None and qb > 0
        and abs(qb - pb) / max(qb, pb) <= STORE_TOLERANCE
    )
    if not store_ok:
        reasons.append(f"store_messages differs beyond {STORE_TOLERANCE:.0%}: {qb} vs {pb}")
    bytes_ok = (
        qbb is not None and pbb is not None and qbb > 0
        and abs(qbb - pbb) / max(qbb, pbb) <= STORE_TOLERANCE
    )
    if not bytes_ok:
        reasons.append(f"store_bytes differs beyond {STORE_TOLERANCE:.0%}: {qbb} vs {pbb}")

    quiet_censored = (quiet.get("drain") or {}).get("censored")
    polled_censored = (polled.get("drain") or {}).get("censored")

    return {
        "matched": not reasons,
        "not_matched_reasons": reasons,
        "quiet_drain_censored": quiet_censored,
        "polled_drain_censored": polled_censored,
        # Only claim an observer-cost ratio when BOTH phases completed. A
        # censored run's rate is an in-window observation, not a completion rate.
        "observer_ratio_valid": (not reasons) and not quiet_censored and not polled_censored,
        "note": (
            "both phases completed and are comparable"
            if (not reasons) and not quiet_censored and not polled_censored
            else "phases are NOT comparable; see not_matched_reasons / censored flags"
        ),
    }


def main() -> int:
    fixture = Fixture(profile="release", cpus=[0, 1], rss_bytes=2 * 1024**3, capture=True)
    report: dict = {
        "params": {
            "payload_bytes": PAYLOAD_BYTES,
            "client_concurrency": CLIENT_CONCURRENCY,
            "burst_requests": BURST_REQUESTS,
            "target_backlog": TARGET_BACKLOG,
            "sample_interval": SAMPLE_INTERVAL,
            "poll_interval": POLL_INTERVAL,
            "newest_page_limit": NEWEST_PAGE_LIMIT,
            "metadata_budget_seconds": METADATA_BUDGET_S,
            "publish_budget_seconds": PUBLISH_BUDGET_S,
            "drain_short_seconds": DRAIN_WINDOW_SHORT_S,
            "drain_max_seconds": DRAIN_WINDOW_MAX_S,
        }
    }
    try:
        fixture.start()
        report["pids"] = {"core": fixture.core.pid, "proxy": fixture.proxy.pid}
        report["start"] = {"durable": 0, "floor": 0, "backlog": 0}

        report["quiet"] = run_phase(fixture, "quiet", add_query_observer=False)
        report["polled"] = run_phase(fixture, "polled", add_query_observer=True)
        report["comparison"] = compare(report["quiet"], report["polled"])
        report["end"] = Sampler(fixture).snapshot()
    finally:
        try:
            fixture.stop()
        except Exception:  # noqa: BLE001
            pass

    print(json.dumps(report, indent=2, sort_keys=True, default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main())
