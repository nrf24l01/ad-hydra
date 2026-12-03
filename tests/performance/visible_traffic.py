#!/usr/bin/env python3
"""Real-process capture load/matrix harness for visible traffic (Task 14).

Sibling of ``tests/performance/loopback.py``: that file remains the throughput
baseline for the relay; this file measures the *capture* path.  It starts a real
``hydra-core`` + ``hydra-proxy`` pair on a private loopback fixture with capture
enabled and a real HTTP/1.1 backend, then records raw JSON.

What it measures (spec §16.6 dimensions that fit 2 vCPU / 2 GiB):

* message size 1 KiB, 64 KiB, 1 MiB, 8 MiB, 8 MiB + 1 (cap);
* read/write chunk size 1 KiB, 16 KiB, 64 KiB (1-byte writes on 1 KiB only);
* placement mix (RAM threshold default: small = ram, large = disk);
* concurrency 1/16/64/128 in the mixed sweep;
* mixed HTTP valid + malformed + raw TCP + UDP, capture on;
* per-cell forwarded-byte exactness, body paging exactness and raw hash;
* RSS/CPU from ``/proc``, telemetry drop counters before/after.

Not measured here, and reported as such (never inferred): store-full, queue-full,
tmpfs disk-full, and the 1 h soak.  ``--soak`` runs a bounded soak instead of
claiming one.

Host conditions are enforced, not labelled: the two children run with
``RLIMIT_AS`` (default 2 GiB) and a 2-CPU affinity mask.  When the caller has no
cgroup limit, that is recorded as ``cgroup: unavailable`` and the actual
enforced values are recorded.

Exit codes: 0 pass, 1 real assertion failed, 2 blocked (missing/unstamped
binaries, capture not negotiated).

Every cell is a real two-process observation with the same build stamp rule as
the E2E gate: a run is release evidence only if the stamped source fingerprint
still matches the tree at the end.

    cargo build --release -p hydra-core -p hydra-proxy
    python3 tests/performance/visible_traffic.py --duration 60
"""

from __future__ import annotations

import argparse
import errno
import http.client
import itertools
import json
import os
import pathlib
import socket
import statistics
import sys
import threading
import time
import traceback

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests" / "fixtures"))

from visible_traffic_harness import (  # noqa: E402
    Blocked,
    CaptureMismatch,
    Fixture,
    HOST,
    LoopbackBackend,
    MAX_BODY_LIMIT,
    MAX_MESSAGE_BYTES,
    classify_capture_length,
    default_output_dir,
    exchange,
    fixed_message,
    host_limits,
    page_ranges,
    pattern_bytes,
    preflight_capture,
    read_process,
    request_bytes,
    verify_probe_identity,
    write_report,
)

SIZES = [
    ("1KiB", 1024),
    ("64KiB", 65_536),
    ("1MiB", 1_048_576),
    ("8MiB", MAX_MESSAGE_BYTES),
    ("cap+1", MAX_MESSAGE_BYTES + 1),
]
CHUNKS = [("1KiB", 1024), ("16KiB", 16_384), ("64KiB", 65_536)]
CONCURRENCY = [1, 16, 64, 128]

# Capture publish-latency bounds for the post-segment integrity probe.
#
# Measured with the corrected clock (flow indexing excluded, so this is capture
# *publish* latency only). Two independent workloads on 5f77b71:
#
#   fresh fixture, 15 s per level   0.00 / 1.16 / 5.62 / 5.74 s   median 3.39
#   full gate, 60 s mixed sweep     5.66 / 4.63 / 0.11 / 28.19 s  median 5.15
#
# The distribution is heavy-tailed and non-monotonic: the same level ranged
# 0.1-28.2 s across runs because a probe row competes with a saturated store.
# A single per-level bound would therefore be either flaky (tight) or toothless
# (loose), so latency is asserted on two statistics instead of one point:
#
#   median bound  15 s  = 2.9x the observed median (5.15 s). Catches a
#                        systematic regression, and is robust to one outlier.
#   per-level     60 s  = 2.1x the observed p100 (28.19 s). Catches a
#   ceiling              catastrophic single-level stall that a median hides.
#   wait budget   90 s  = 1.5x the ceiling. Deliberately above the ceiling so a
#                        slow row is *measured and reported* and only a genuine
#                        stall becomes "missing".
PROBE_WAIT_BUDGET_SECONDS = 90.0
PROBE_LATENCY_LIMIT_SECONDS = 15.0
PROBE_LATENCY_CEILING_SECONDS = 60.0

NOT_MEASURED = {
    "store_full": "not measured: the store quota minimum is 32 MiB and filling it "
    "would evict the cells under test; Task 12/13 own quota disposition",
    "queue_full": "not measured: worker queue saturation needs a slow-disk fixture "
    "and is covered by the Proxy worker unit tests",
    "tmpfs_disk_full": "not measured: requires a dedicated tmpfs mount, which this "
    "harness does not create",
    "soak_1h": "not measured by default; run --soak 3600 for a bounded soak",
}


def token() -> str:
    return os.urandom(8).hex()


def self_check() -> int:
    checks = []
    for label, total in SIZES:
        message = fixed_message(total)
        checks.append((f"length_{label}", len(message) == total))
        expected = classify_capture_length(total)
        checks.append((f"cap_{label}", expected["prefix_len"] == min(total, MAX_MESSAGE_BYTES)))
        checks.append((f"state_{label}", expected["state"] in ("final", "incomplete")))
    checks.append(("cap_reason", classify_capture_length(MAX_MESSAGE_BYTES + 1)["reason"] == "message_cap"))
    checks.append(("at_cap_final", classify_capture_length(MAX_MESSAGE_BYTES)["entire_parse"] is True))
    for _, chunk in CHUNKS:
        request = request_bytes("POST", "/p/x/echo", pattern_bytes(4096, 1), chunked=True, chunk=chunk)
        checks.append((f"chunk_{chunk}", request.endswith(b"0\r\n\r\n")))
    for level in CONCURRENCY:
        checks.append((f"concurrency_{level}", 1 <= level <= 128))
    pages = page_ranges(MAX_MESSAGE_BYTES)
    checks.append(("pages_exact", sum(length for _, length in pages) == MAX_MESSAGE_BYTES))
    checks.append(("pages_bounded", all(length <= MAX_BODY_LIMIT for _, length in pages)))
    # The direct baseline must build the same workload as the proxied run.
    kinds = {build_mixed_item(index)["kind"] for index in range(10)}
    checks.append(("mixed_workload_covers_all_kinds", len(kinds) == 6))
    error = _error_detail("connect", ConnectionRefusedError(111, "refused"), 1.5)
    checks.append(("error_detail_is_bounded", len(error["message"]) <= 160))
    checks.append(("error_detail_has_stage", error["stage"] == "connect" and error["errno"] == 111))
    # The no-Hydra control and the proxied run must expose the same ports.
    class _Fake:
        def __init__(self):
            self.http_port, self.raw_port, self.udp_port = 1, 2, 3
    direct = DirectTarget(_Fake())
    checks.append(("direct_target_ports", direct.ports["visible-http"] == 1
                   and direct.ports["visible-raw"] == 2 and direct.ports["visible-udp"] == 3))
    report = {
        "status": "pass" if all(ok for _, ok in checks) else "failed",
        "kind": "helper-self-check-only",
        "note": "Deterministic helper validation only; not a performance or E2E claim.",
        "checks": [{"name": name, "ok": ok} for name, ok in checks],
    }
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["status"] == "pass" else 1


# ---------------------------------------------------------------------------
# matrix
# ---------------------------------------------------------------------------


def matrix_cell(fixture: Fixture, label: str, total: int, chunk_label: str, chunk: int) -> dict:
    """One size x chunk cell.  Every cell asserts relay and body exactness."""
    tag = token()
    fill = (total + chunk) % 251
    request = request_bytes(
        "GET", f"/p/{tag}/fixed?n={total}&fill={fill}&w={chunk}"
    )
    started = time.monotonic()
    received, client_port = exchange(
        fixture.ports[fixture.http_service],
        request,
        write_chunk=chunk if total <= 64 * 1024 else max(chunk, 65_536),
        timeout=300,
    )
    elapsed = time.monotonic() - started
    sent = fixture.backend.record(tag)["sent"]
    if received != sent:
        raise CaptureMismatch(
            f"{label}/{chunk_label}: relay changed bytes "
            f"({len(received)} received vs {len(sent)} sent)"
        )
    expected = classify_capture_length(total)
    row = fixture.verify_exchange(
        service_id=fixture.http_service,
        request=request,
        received=received,
        client_port=client_port,
        expected_sent=sent,
        expect_state=expected["state"],
        expect_reason=expected["reason"] or None,
        expect_prefix=expected["prefix_len"],
        timeout=120,
    )
    if expected["capped"] and row["entire_parse"] is not False:
        raise CaptureMismatch(f"{label}: capped message claims entire_parse")
    if not expected["capped"] and row["entire_parse"] is not True:
        raise CaptureMismatch(f"{label}: full message did not entire_parse")
    if row["body_pages"]:
        for page in row["body_pages"]:
            if page["length"] > MAX_BODY_LIMIT:
                raise CaptureMismatch(f"{label}: body page above the 256 KiB cap")
        if row["body_pages"][-1]["eof"] is not True:
            raise CaptureMismatch(f"{label}: last body page is not EOF")
    if row["preview_chars"] > 4096:
        raise CaptureMismatch(f"{label}: preview above the 4 KiB cap")
    placement = (row.get("placement") or {})
    return {
        **row,
        "label": label,
        "chunk_label": chunk_label,
        "chunk_bytes": chunk,
        "wire_bytes": total,
        "relay_seconds": round(elapsed, 4),
        "relay_bytes_exact": True,
        "placement": placement,
        "preview_not_raw": row["preview_chars"] <= 4096,
    }


def run_matrix(fixture: Fixture, args) -> dict:
    report = {"cells": {}, "not_measured": dict(NOT_MEASURED), "failures": []}
    sizes = SIZES
    if args.quick:
        sizes = [SIZES[0], SIZES[1], SIZES[3], SIZES[4]]
    for label, total in sizes:
        for chunk_label, chunk in CHUNKS:
            if args.quick and total >= MAX_MESSAGE_BYTES and chunk_label != "64KiB":
                continue
            cell_id = f"{label}/{chunk_label}"
            started = time.monotonic()
            fixture.sample(f"matrix:{cell_id}:before")
            try:
                cell = matrix_cell(fixture, label, total, chunk_label, chunk)
                cell["seconds"] = round(time.monotonic() - started, 3)
                report["cells"][cell_id] = cell
            except (CaptureMismatch, AssertionError, OSError) as error:
                report["failures"].append({"cell": cell_id, "error": str(error)})
                report["cells"][cell_id] = {
                    "label": label,
                    "chunk_label": chunk_label,
                    "relay_bytes_exact": False,
                    "error": str(error),
                }
            fixture.sample(f"matrix:{cell_id}:after")
    report["ok"] = not report["failures"] and bool(report["cells"])
    return report


# ---------------------------------------------------------------------------
# mixed load
# ---------------------------------------------------------------------------


def build_mixed_item(index: int) -> dict:
    """One workload item. Identical traffic for the proxied and the direct run."""
    kind = index % 10
    tag = token()
    if kind in (0, 1, 2, 3, 4):
        size = 8 * 1024 if kind % 2 else 64 * 1024
        return {
            "kind": "http",
            "tag": tag,
            "request": request_bytes(
                "GET", f"/p/{tag}/fixed?n={size}&fill={index % 7}&w=16384"
            ),
        }
    if kind == 5:
        body = pattern_bytes(16 * 1024, index)
        return {
            "kind": "chunked",
            "tag": tag,
            "request": request_bytes(
                "POST", f"/p/{tag}/echo", body, chunked=True, chunk=4096
            ),
        }
    if kind == 6:
        return {
            "kind": "malformed",
            "tag": tag,
            "request": (
                f"POST /p/{tag}/drain HTTP/1.1\r\nHost: {HOST}\r\n"
                "Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
                "zz\r\nmalformed body stays visible\r\n"
            ).encode(),
        }
    if kind == 7:
        return {"kind": "raw", "tag": tag, "payload": pattern_bytes(8 * 1024, index)}
    if kind == 8:
        return {"kind": "udp", "tag": tag, "payload": pattern_bytes(1024, index)}
    return {
        "kind": "binary",
        "tag": tag,
        "request": request_bytes(
            "GET", f"/p/{tag}/binary?n=262144&fill={index % 5}&w=65536"
        ),
    }


def _error_detail(stage: str, error: BaseException, elapsed_ms: float) -> dict:
    """Bounded, structured error detail: never a payload dump."""
    errno_value = getattr(error, "errno", None)
    return {
        "stage": stage,
        "type": type(error).__name__,
        "errno": errno_value,
        "errno_name": errno.errorcode.get(errno_value) if errno_value else None,
        "message": str(error)[:160],
        "elapsed_ms": round(elapsed_ms, 1),
    }


def run_mixed_item(target, item: dict) -> dict:
    """One exchange through `target`, classifying the exact failure stage.

    `target` is a `Fixture` (proxied) or a `DirectTarget` (no Hydra): both expose
    `.ports`, `.http_service`, `.raw_service`, `.udp_service`, `.backend`.
    Returns a dict; it never raises, so a failure is data, not a lost sample.
    """
    started = time.monotonic()
    kind = item["kind"]
    try:
        if kind == "udp":
            sock = socket.socket(type=socket.SOCK_DGRAM)
            try:
                sock.bind((HOST, 0))
                sock.settimeout(10)
                client_port = sock.getsockname()[1]
                try:
                    sock.sendto(item["payload"], (HOST, target.ports[target.udp_service]))
                except OSError as error:
                    return {"ok": False, "kind": kind, "client_port": client_port,
                            "error": _error_detail("send", error, (time.monotonic() - started) * 1000)}
                try:
                    received, _ = sock.recvfrom(65_507)
                except (TimeoutError, socket.timeout) as error:
                    return {"ok": False, "kind": kind, "client_port": client_port,
                            "error": _error_detail("receive_timeout", error, (time.monotonic() - started) * 1000)}
            finally:
                sock.close()
            if received != item["payload"]:
                return {"ok": False, "kind": kind, "client_port": client_port,
                        "error": {"stage": "verify", "type": "PayloadMismatch",
                                  "errno": None, "errno_name": None,
                                  "message": f"udp echo {len(received)}B != {len(item['payload'])}B",
                                  "elapsed_ms": round((time.monotonic() - started) * 1000, 1)}}
            return {"ok": True, "kind": kind, "client_port": client_port,
                    "bytes": len(received), "request": item["payload"],
                    "expected": item["payload"]}

        port = (
            target.ports[target.raw_service]
            if kind == "raw"
            else target.ports[target.http_service]
        )
        payload = item.get("payload") or item["request"]
        sock = socket.create_connection((HOST, port), timeout=60)
        sock.settimeout(60)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        client_port = sock.getsockname()[1]
        try:
            try:
                sock.sendall(payload)
            except OSError as error:
                return {"ok": False, "kind": kind, "client_port": client_port,
                        "error": _error_detail("send", error, (time.monotonic() - started) * 1000)}
            try:
                sock.shutdown(socket.SHUT_WR)
            except OSError:
                pass
            received = bytearray()
            try:
                while True:
                    part = sock.recv(65_536)
                    if not part:
                        break
                    received.extend(part)
            except (TimeoutError, socket.timeout) as error:
                return {"ok": False, "kind": kind, "client_port": client_port,
                        "error": _error_detail("receive_timeout", error, (time.monotonic() - started) * 1000)}
        finally:
            sock.close()

        expected = (
            item["payload"]
            if kind == "raw"
            else target.backend.take_record(item["tag"]).get("sent")
        )
        if expected is None:
            return {"ok": False, "kind": kind, "client_port": client_port,
                    "error": {"stage": "backend_record", "type": "MissingRecord",
                              "errno": None, "errno_name": None,
                              "message": "the backend recorded no response for this request",
                              "elapsed_ms": round((time.monotonic() - started) * 1000, 1)}}
        if bytes(received) != expected:
            return {"ok": False, "kind": kind, "client_port": client_port,
                    "error": {"stage": "verify", "type": "PayloadMismatch",
                              "errno": None, "errno_name": None,
                              "message": f"received {len(received)}B != expected {len(expected)}B",
                              "elapsed_ms": round((time.monotonic() - started) * 1000, 1)}}
        return {"ok": True, "kind": kind, "client_port": client_port,
                "bytes": len(expected), "request": payload, "expected": expected}
    except (OSError, AssertionError, CaptureMismatch) as error:
        stage = "connect" if isinstance(error, (ConnectionRefusedError,)) else "exchange"
        return {"ok": False, "kind": kind, "client_port": None,
                "error": _error_detail(stage, error, (time.monotonic() - started) * 1000)}


class DirectTarget:
    """Backend-only target: the same workload with no Hydra process in the path."""

    def __init__(self, backend, http_service="visible-http", raw_service="visible-raw",
                 udp_service="visible-udp"):
        self.backend = backend
        self.http_service = http_service
        self.raw_service = raw_service
        self.udp_service = udp_service
        self.ports = {
            http_service: backend.http_port,
            raw_service: backend.raw_port,
            udp_service: backend.udp_port,
        }
        self.samples = []

    def sample(self, label: str = "") -> dict:
        """The load generator and the backend are this process, so sample it."""
        record = {
            "at_ms": int(time.time() * 1000),
            "label": label,
            "processes": {"harness": read_process(os.getpid())},
        }
        self.samples.append(record)
        return record

    def resource_summary(self) -> dict:
        values = [
            sample["processes"]["harness"]
            for sample in self.samples
            if "harness" in sample["processes"]
        ]
        if not values:
            return {"samples": 0}
        return {
            "samples": len(values),
            "rss_first_bytes": values[0]["rss_bytes"],
            "rss_peak_bytes": max(value["rss_bytes"] for value in values),
            "rss_last_bytes": values[-1]["rss_bytes"],
            "threads_peak": max(value["threads"] for value in values),
            "cpus_allowed": values[-1].get("cpus_allowed"),
        }


def mixed_segment(target, workers: int, seconds: float, *, direct: bool = False) -> dict:
    """One concurrency level. Errors are classified, never just counted."""
    stop = threading.Event()
    counters = {
        "http": 0, "chunked": 0, "malformed": 0, "raw": 0, "udp": 0, "binary": 0,
        "bytes": 0, "requests": 0, "errors": 0,
    }
    lock = threading.Lock()
    samples = []
    error_classes: dict[str, int] = {}
    error_stages: dict[str, int] = {}
    error_kinds: dict[str, int] = {}
    error_samples: list[dict] = []
    started = time.monotonic()

    # One shared counter so every concurrency level exercises all six kinds;
    # a fixed per-thread index would make level 1 run only `http`.
    sequence = itertools.count()

    def worker(index: int):
        while not stop.is_set():
            item = build_mixed_item(next(sequence))
            try:
                result = run_mixed_item(target, item)
            except Exception as error:  # a harness bug must be visible, not silent
                result = {
                    "ok": False,
                    "kind": item["kind"],
                    "client_port": None,
                    "error": _error_detail(
                        "harness", error, 0.0
                    ),
                }
            with lock:
                if result["ok"]:
                    counters["requests"] += 1
                    counters[result["kind"]] = counters.get(result["kind"], 0) + 1
                    counters["bytes"] += result["bytes"]
                else:
                    counters["errors"] += 1
                    detail = result["error"]
                    key = f"{detail['stage']}/{detail['type']}"
                    error_classes[key] = error_classes.get(key, 0) + 1
                    error_stages[detail["stage"]] = error_stages.get(detail["stage"], 0) + 1
                    error_kinds[result["kind"]] = error_kinds.get(result["kind"], 0) + 1
                    if len(error_samples) < 12:
                        error_samples.append({**detail, "kind": result["kind"]})

    def sampler():
        while not stop.is_set():
            samples.append(target.sample(f"mixed:{workers}"))
            time.sleep(1.0)

    threads = [threading.Thread(target=worker, args=(i,), daemon=True) for i in range(workers)]
    sampler_thread = threading.Thread(target=sampler, daemon=True)
    for thread in threads:
        thread.start()
    sampler_thread.start()
    time.sleep(seconds)
    stop.set()
    for thread in threads:
        thread.join(timeout=10)
    sampler_thread.join(timeout=5)
    elapsed = max(0.001, time.monotonic() - started)

    result = {
        "workers": workers,
        "seconds": round(elapsed, 3),
        "requests": counters["requests"],
        "errors": counters["errors"],
        "bytes": counters["bytes"],
        "kinds": {key: counters[key] for key in ("http", "chunked", "malformed", "raw", "udp", "binary")},
        "requests_per_second": round(counters["requests"] / elapsed, 2),
        "bytes_per_second": round(counters["bytes"] / elapsed, 1),
        "error_classes": error_classes,
        "error_stages": error_stages,
        "error_kinds": error_kinds,
        "error_samples": error_samples,
        "samples": len(samples),
    }
    if direct:
        # No Hydra: there is no capture row or body route to assert.
        result["integrity_verified"] = 1 if counters["errors"] == 0 else 0
        # No capture path exists to measure, so there is no latency to bound.
        result["probe_latency_ok"] = 1
        result["direct"] = True
        return result

    # Two separate concerns, deliberately not conflated:
    #
    # INTEGRITY (strict, unchanged): when the row arrives it must be terminal,
    # byte-exact, and carry the exact prefix length of what was relayed.
    # LATENCY (measured and bounded): how long the row took to appear, against
    # a documented multiple of the observed p100, so a real regression fails.
    integrity = {
        "verified": 0,
        "probe_attempts": 0,
        "probe_errors": [],
        "arrival_seconds": None,
        "reparse_lag": None,
        "latency_ok": 0,
        "latency_limit_seconds": PROBE_LATENCY_LIMIT_SECONDS,
        "wait_budget_seconds": PROBE_WAIT_BUDGET_SECONDS,
    }
    last_error = None
    for attempt in range(1, 3):
        integrity["probe_attempts"] = attempt
        # The exact value the operator must export for this run.
        integrity["probe_path_prefix"] = "/p/zzprobe"
        # A probe-only tag prefix: `/p/` is shared with the matrix and load generators,
        # so a prefix that broad would pin unrelated flows. `token()` is hex only, and
        # "zzprobe" contains non-hex characters, so `/p/zzprobe` can never match a
        # matrix or load path. The backend route (`/p/<tag>/<action>`) still matches.
        tag = "zzprobe" + token()
        probe_target = f"/p/{tag}/fixed?n=32768&fill=77&w=16384"
        probe = request_bytes("GET", probe_target)
        # Monotonic clock at send time: every later stage is recorded as a wall-clock
        # stamp on this same process clock, so the deltas are directly comparable.
        probe_sent_at = time.monotonic()
        probe_received, probe_port = exchange(
            target.ports[target.http_service], probe, timeout=30
        )
        probe_sent = target.backend.record(tag)["sent"]
        if probe_received != probe_sent:
            raise CaptureMismatch("mixed segment probe relay mismatch")
        # Record the full stable identifiers and the monotonic clock at every stage.
        # A client port alone is not enough: it is reused by the OS, and attempt 1 of
        # the r6 run timed out with only the port in the record, so the failure could
        # not be re-examined afterwards.
        attempt_record = {
            "attempt": attempt,
            "tag": tag,
            "client_port": probe_port,
            "connection": probe_port.connection,
            "identity_verified": False,
            "t_sent": round(probe_sent_at, 6),
            "flow_id": None,
            "t_flow_found": None,
            "metadata_seconds": None,
            "t_row_found": None,
            "row_message_id": None,
            "row_revision": None,
            "row_generation": None,
            "row_capture_sequence": None,
            "error": None,
        }
        integrity.setdefault("attempts", []).append(attempt_record)
        try:
            found = target.flow(
                target.http_service, probe_port, timeout=8,
                diagnostics=attempt_record.setdefault("metadata_lookup", {}),
            )
            flow_id = found["flow_id"]
            attempt_record["flow_id"] = flow_id
            attempt_record["t_flow_found"] = round(time.monotonic(), 6)
            attempt_record["metadata_seconds"] = round(
                attempt_record["t_flow_found"] - probe_sent_at, 3
            )
        except CaptureMismatch as error:
            last_error = str(error)
            attempt_record["error"] = last_error[:200]
            integrity["probe_errors"].append(last_error[:200])
            time.sleep(0.5)
            continue
        # The clock starts once the flow is indexed, so this measures capture
        # *publish* latency only and not Core's flow-indexing latency, which is
        # a different metric. The reparse lag is sampled at that same instant,
        # so the two numbers describe the same backlog run over run.
        started = time.monotonic()
        integrity["reparse_lag"] = (target.status().get("capture") or {}).get(
            "reparse_lag"
        )
        row = None
        while time.monotonic() - started < PROBE_WAIT_BUDGET_SECONDS:
            # A transient listing error is a "not yet", never a verdict: the
            # harness's own wait policy catches exactly this tuple.
            try:
                rows = target.capture_rows(flow_id, wait=0.0)
            except (OSError, http.client.HTTPException, CaptureMismatch):
                rows = []
            candidates = [
                candidate
                for candidate in rows
                if candidate.get("direction") == 2
                and (candidate.get("parse_state") or candidate.get("producer_state"))
                in ("final", "opaque", "incomplete", "aborted")
            ]
            if candidates:
                row = max(candidates, key=lambda item: item.get("ordinal", 0))
                attempt_record["t_row_found"] = round(time.monotonic(), 6)
                attempt_record["row_message_id"] = row.get("message_id")
                attempt_record["row_revision"] = row.get("revision")
                attempt_record["row_generation"] = row.get("generation")
                attempt_record["row_capture_sequence"] = row.get("capture_sequence")
                attempt_record["unverified_send_to_row_seconds"] = round(
                    attempt_record["t_row_found"] - probe_sent_at, 3
                )
                break
            time.sleep(0.05)
        integrity["arrival_seconds"] = round(time.monotonic() - started, 3)
        if row is None:
            last_error = (
                f"no terminal capture row for flow {flow_id} direction 2 "
                f"within {PROBE_WAIT_BUDGET_SECONDS:.0f}s"
            )
            integrity["probe_errors"].append(last_error[:200])
            time.sleep(0.5)
            continue
        # Metadata was timed independently without awaiting parsing. Now check
        # the unique request URI and the terminal response's exact key/reference
        # before accepting a publication latency or fetching its body. Identical
        # fixed replies cannot substitute for connection identity.
        try:
            verify_probe_identity(flow_id, probe_target, row, rows)
        except CaptureMismatch as error:
            last_error = str(error)
            attempt_record["error"] = last_error
            attempt_record["unverified_arrival_seconds"] = integrity["arrival_seconds"]
            integrity["arrival_seconds"] = None
            integrity["probe_errors"].append(last_error)
            time.sleep(0.5)
            continue
        attempt_record["identity_verified"] = True
        # Backwards-compatible diagnostic field, now only emitted for an
        # associated probe. It is send→row, unlike arrival_seconds, whose clock
        # starts after metadata lookup (the unchanged publication gate).
        attempt_record["publish_seconds"] = attempt_record["unverified_send_to_row_seconds"]
        # Recorded even when it exceeds the ceiling: the number is the evidence.
        integrity["latency_ok"] = (
            1 if integrity["arrival_seconds"] <= PROBE_LATENCY_CEILING_SECONDS else 0
        )
        try:
            body, _ = target.read_body(row, timeout=PROBE_WAIT_BUDGET_SECONDS)
        except CaptureMismatch as error:
            last_error = str(error)
            integrity["probe_errors"].append(last_error[:200])
            time.sleep(0.5)
            continue
        prefix_len = int(row["prefix_len"])
        # Exact prefix length, not merely a matching slice: a truncated
        # prefix_len would otherwise satisfy the body comparison below.
        if prefix_len != len(probe_sent):
            last_error = (
                f"mixed segment prefix_len {prefix_len} != relayed {len(probe_sent)}"
            )
            integrity["probe_errors"].append(last_error)
            time.sleep(0.5)
            continue
        if body != probe_sent[:prefix_len]:
            last_error = "mixed segment body is not the exact raw prefix"
            integrity["probe_errors"].append(last_error)
            time.sleep(0.5)
            continue
        integrity["verified"] = 1
        integrity["probe_prefix_len"] = prefix_len
        # Do not retry on a latency overrun: a second flow would measure the
        # same backlog and would hide the number we are trying to report.
        break
    if not integrity["verified"]:
        integrity["probe_error"] = (
            "no fresh message was fully captured after the mixed segment in "
            f"{integrity['probe_attempts']} attempts: {last_error}"
        )
    elif not integrity["latency_ok"]:
        integrity["probe_error"] = (
            f"capture publish latency {integrity['arrival_seconds']}s exceeds the "
            f"{PROBE_LATENCY_CEILING_SECONDS}s per-level ceiling (reparse_lag "
            f"{integrity['reparse_lag']})"
        )
    integrity["coverage"] = capture_coverage(target, sample=40)
    result.update(
        {
            "integrity_verified": integrity["verified"],
            "probe_attempts": integrity["probe_attempts"],
            "probe_errors": integrity["probe_errors"],
            "probe_error": integrity.get("probe_error"),
            "capture_coverage": integrity.get("coverage"),
            "probe_arrival_seconds": integrity["arrival_seconds"],
            "probe_reparse_lag": integrity["reparse_lag"],
            "probe_latency_ok": integrity["latency_ok"],
            "probe_latency_limit_seconds": PROBE_LATENCY_LIMIT_SECONDS,
            "probe_latency_ceiling_seconds": PROBE_LATENCY_CEILING_SECONDS,
            # Per-attempt identities and stage timestamps: metadata lookup time is a
            # separate quantity from publish time and both must be visible, not just
            # the winning attempt's aggregate.
            "probe_attempts_detail": integrity.get("attempts", []),
        }
    )
    return result


def run_direct_baseline(levels, seconds_per_level: float) -> dict:
    """Same workload, no Hydra: measures the fixture backend's own capacity.

    This is the control that decides whether a client error observed through the
    Proxy belongs to the Python fixture (backlog, thread limits) or to Hydra.
    """
    backend = LoopbackBackend()
    target = DirectTarget(backend)
    server_class = type(backend.http)
    segments = []
    try:
        for level in levels:
            segments.append(mixed_segment(target, level, seconds_per_level, direct=True))
    finally:
        backend.close()
    totals = {
        "requests": sum(segment["requests"] for segment in segments),
        "errors": sum(segment["errors"] for segment in segments),
        "bytes": sum(segment["bytes"] for segment in segments),
    }
    return {
        "target": "direct_upstream_no_hydra",
        "backend": {
            "server_class": server_class.__name__,
            "request_queue_size": server_class.request_queue_size,
            "threading": "ThreadingTCPServer: one thread per connection, unbounded",
            "daemon_threads": getattr(server_class, "daemon_threads", None),
            "http_port": "loopback ephemeral",
        },
        "segments": segments,
        "totals": totals,
        "resources": target.resource_summary(),
        "ok": totals["errors"] == 0,
    }

#: The actual wire shape of `GET /api/v1/system/proxy` as committed in
#: `addf8ac`: capture counters are a **nested** object, present only when the
#: Proxy advertises capture protocol v1. A flat `capture_store_bytes` field does
#: not exist and must never be invented here.
CAPTURE_NESTED_FIELDS = (
    "store_bytes",
    "store_messages",
    "store_evicted",
    "spool_path_hash",
    "spool_durable_sequence",
    "spool_acked_floor",
    "spool_degraded",
    "worker_queue_depth",
    "reparse_lag",
    "protocol_version",
)
TOP_LEVEL_COUNTERS = (
    "telemetry_dropped",
    "rejected_flows",
    "dropped_udp_datagrams",
    "events_received",
    "indexing_dropped",
    "connected",
)


def _capture_status(status: dict) -> dict:
    """Read the nested `capture` DTO exactly as Core serialises it.

    `capture` is `Option<CaptureStatus>`: `null` when the Proxy reports protocol
    version 0 (an older Proxy). A `null` is reported as `not_measured`, never as
    zero, because zero would be a false "capture is idle" claim.
    """
    capture = status.get("capture")
    present: dict = {}
    missing: list[str] = []
    if isinstance(capture, dict):
        for key in CAPTURE_NESTED_FIELDS:
            if key in capture:
                present[key] = capture[key]
            else:
                missing.append(f"capture.{key}")
    else:
        missing.extend(f"capture.{key}" for key in CAPTURE_NESTED_FIELDS)
    for key in TOP_LEVEL_COUNTERS:
        if key in status:
            present[key] = status[key]
        else:
            missing.append(key)
    return {
        "capture_present": isinstance(capture, dict),
        "capture_not_measured_reason": (
            None
            if isinstance(capture, dict)
            else "Core returned capture=null (Proxy advertises capture_protocol_version 0)"
        ),
        "present": present,
        "missing": missing,
    }


# Every reason string the Proxy can attach to a capture row, with the exact
# file:line that emits it. Enumerated from source, not from what the gate has
# happened to observe, so the set is auditable and a *new* reason shows up as a
# deliberate gate update instead of a silent pass.
#
# A reason only has to appear here when it explains missing bytes. On a row
# that has its bytes, `reason` is protocol information (an Opaque response, for
# example) and is not an availability claim.
REASON_PROVENANCE = {
    # -- L1/L2 framing, emitted by the protocol runtime and carried through
    #    `TerminalOutcome` / `ParseFailure::reason()` into the capture row.
    "bare_lf": "crates/hydra-protocol-runtime/src/http_stream/boundary.rs:406",
    "chunk_size": "crates/hydra-protocol-runtime/src/http_stream/boundary.rs:603",
    "chunk_terminator": "crates/hydra-protocol-runtime/src/http_stream/boundary.rs:649",
    "trailer_limit": "crates/hydra-protocol-runtime/src/http_stream/boundary.rs:674",
    "trailer_syntax": "crates/hydra-protocol-runtime/src/http_stream/boundary.rs:687",
    "header_limit": "crates/hydra-protocol-runtime/src/http_stream/boundary.rs:397",
    "header_syntax": "crates/hydra-protocol-runtime/src/http_stream/headers.rs:51",
    "header_encoding": "crates/hydra-protocol-runtime/src/http_stream/headers.rs:338",
    "conflicting_framing": "crates/hydra-protocol-runtime/src/http_stream/boundary.rs:1127",
    "conflicting_content_length": "crates/hydra-protocol-runtime/src/http_stream/boundary.rs:1131",
    "invalid_content_length": "crates/hydra-protocol-runtime/src/http_stream/headers.rs:88",
    "obs_fold": "crates/hydra-protocol-runtime/src/http_stream/boundary.rs:1139",
    "unsupported_transfer_encoding": "crates/hydra-protocol-runtime/src/http_stream/boundary.rs:1135",
    "unsupported_version": "crates/hydra-protocol-runtime/src/http_stream/headers.rs:353",
    "whitespace_before_colon": "crates/hydra-protocol-runtime/src/http_stream/boundary.rs:1143",
    "start_mismatch": "crates/hydra-protocol-runtime/src/http_stream/full.rs:245",
    "framing_mismatch": "crates/hydra-protocol-runtime/src/http_stream/full.rs:281",
    "body_overrun": "crates/hydra-protocol-runtime/src/http_stream/full.rs:392",
    # -- `ParseFailure::reason()` labels (full.rs:59-67).
    "window_limit": "crates/hydra-protocol-runtime/src/http_stream/full.rs:62",
    "incomplete": "crates/hydra-protocol-runtime/src/http_stream/full.rs:63",
    "message_cap": "crates/hydra-protocol-runtime/src/http_stream/full.rs:64",
    # -- Relay terminal plumbing.
    "unsupported_protocol": "apps/hydra-proxy/src/inspection/capture/relay.rs:521",
    "aborted": "apps/hydra-proxy/src/inspection/capture/workers/mod.rs:1235",
    "invalid_terminal_state": "apps/hydra-proxy/src/inspection/capture/workers/mod.rs:594",
    "reset": "apps/hydra-proxy/src/inspection/capture/relay.rs:1003",
    "relay_reset": "apps/hydra-proxy/src/inspection/capture/append.rs:1831",
    # Documented bounded reason code (workers/mod.rs:148); constructed by the
    # worker tests today, kept here because it is a declared terminal label.
    "body_level_failure": "apps/hydra-proxy/src/inspection/capture/workers/mod.rs:148",
    # -- Store admission, write and durability reasons.
    "store_evicted": "apps/hydra-proxy/src/inspection/capture/workers/publish.rs:233",
    "store_quota": "apps/hydra-proxy/src/inspection/capture/store/mod.rs:769",
    "append_queue_full": "apps/hydra-proxy/src/inspection/capture/store/mod.rs:893",
    "ram_budget": "apps/hydra-proxy/src/inspection/capture/store/mod.rs:1109",
    "store_length_mismatch": "apps/hydra-proxy/src/inspection/capture/append.rs:974",
    "store_short_chunks": "apps/hydra-proxy/src/inspection/capture/store/read.rs:86",
    "store_unavailable": "apps/hydra-proxy/src/inspection/capture/relay.rs:780",
    "store_io": "apps/hydra-proxy/src/inspection/capture/append.rs:612",
    "store_fsync_failed": "apps/hydra-proxy/src/inspection/capture/append.rs:890",
    "store_meta_failed": "apps/hydra-proxy/src/inspection/capture/append.rs:553",
    "chunk_limit": "apps/hydra-proxy/src/inspection/capture/append.rs:692",
    "store_aborted": "apps/hydra-proxy/src/inspection/capture/store/mod.rs:1235",
    "store_closed": "apps/hydra-proxy/src/inspection/capture/store/mod.rs:753",
    "store_read": "apps/hydra-proxy/src/inspection/capture/store/read.rs:127",
    "store_directory": "apps/hydra-proxy/src/inspection/capture/append.rs:1078",
    "store_id_mismatch": "apps/hydra-proxy/src/inspection/capture/store/mod.rs:644",
    "store_stale_generation": "apps/hydra-proxy/src/inspection/capture/store/mod.rs:1201",
    "empty_event_id": "apps/hydra-proxy/src/inspection/capture/store/mod.rs:1411",
    # -- Worker rejection reasons (enqueue_rejection / publish_rejected).
    "worker_index_full": "apps/hydra-proxy/src/inspection/capture/workers/mod.rs:555",
    "worker_queue_full": "apps/hydra-proxy/src/inspection/capture/workers/mod.rs:724",
    "worker_unavailable": "apps/hydra-proxy/src/inspection/capture/workers/mod.rs:698",
    "bad_chunk": "apps/hydra-proxy/src/inspection/capture/workers/publish.rs:195",
    # -- Store recovery reasons.
    "store_tail_lost": "apps/hydra-proxy/src/inspection/capture/store/recovery.rs:100",
    "store_recovered_partial": "apps/hydra-proxy/src/inspection/capture/store/recovery.rs:363",
    "store_duplicate_id": "apps/hydra-proxy/src/inspection/capture/store/recovery.rs:296",
    "store_index_trimmed": "apps/hydra-proxy/src/inspection/capture/store/recovery.rs:226",
    "store_metadata_corrupt": "apps/hydra-proxy/src/inspection/capture/store/recovery.rs:199",
    "store_orphan_removed": "apps/hydra-proxy/src/inspection/capture/store/recovery.rs:184",
}

UNAVAILABLE_REASONS = frozenset(REASON_PROVENANCE)

# A terminal state that legitimately carries zero bytes with no reason.
_EMPTY_OK_STATES = frozenset({"final", "opaque"})


def classify_capture_message(message: dict) -> str:
    """Classify one capture row into exactly one of four outcomes.

    visible                 raw bytes are present and addressable
    legitimately_empty      a real zero-byte message (HEAD/204): final or
                            opaque, no reason, nothing missing
    explicitly_unavailable  no bytes, but the Proxy labelled *why* with a
                            reason from the closed set above
    silently_empty          anything else: an unexplained zero-length capture.
                            This is the only outcome that is a defect.
    """
    prefix = int(message.get("prefix_len") or 0)
    reason = (message.get("reason") or "").strip()
    state = (message.get("parse_state") or "").strip()
    has_body = message.get("body_ref") is not None

    if prefix > 0 and has_body:
        return "visible"
    if prefix > 0 and not has_body:
        # Bytes were admitted but the body reference is gone. The row still
        # reports real length; it is not silently empty, but it is not fully
        # visible either, so it must be explained by a reason.
        return "explicitly_unavailable" if reason in UNAVAILABLE_REASONS else "silently_empty"
    # prefix == 0 from here on.
    if not reason and state in _EMPTY_OK_STATES:
        return "legitimately_empty"
    if reason in UNAVAILABLE_REASONS:
        return "explicitly_unavailable"
    # Empty, unexplained, or explained by a string nobody enumerated.
    return "silently_empty"


def capture_coverage(fixture: Fixture, sample: int = 60) -> dict:
    """Classify every sampled capture message, never averaging a failure away.

    `silently_empty` is the only count asserted to be zero: every message must
    be either visible, or explicitly unavailable with a reason from the closed
    set, never silently empty. `visible`, `legitimately_empty` and
    `explicitly_unavailable` are reported as data.
    """
    outcomes = {
        "visible": 0,
        "legitimately_empty": 0,
        "explicitly_unavailable": 0,
        "silently_empty": 0,
    }
    reasons: dict[str, int] = {}
    unknown_reasons: set[str] = set()
    silent_samples: list[dict] = []
    flows = 0
    failures = 0
    missing = 0
    for row in fixture.api.flows(fixture.http_service, fixture.token)[:sample]:
        flows += 1
        try:
            rows = fixture.capture_rows(row["flow_id"], wait=2.0)
        except CaptureMismatch:
            failures += 1
            continue
        if not rows:
            # Capture reaches Core on its own durable path; a flow with no row
            # after the bounded wait is counted, never assumed healthy.
            missing += 1
            continue
        for message in rows:
            outcome = classify_capture_message(message)
            outcomes[outcome] += 1
            reason = (message.get("reason") or "").strip()
            # A reason only has to be in the closed set when it is the
            # *explanation for missing bytes*. On a visible row it is protocol
            # information (e.g. an Opaque response from a malformed chunk size),
            # not an availability claim, so it is not constrained here.
            if outcome in ("explicitly_unavailable", "silently_empty") and reason:
                reasons[reason] = reasons.get(reason, 0) + 1
                if reason not in UNAVAILABLE_REASONS:
                    unknown_reasons.add(reason)
            if outcome == "silently_empty" and len(silent_samples) < 8:
                silent_samples.append(
                    {
                        "message_id": message.get("message_id"),
                        "direction": message.get("direction"),
                        "prefix_len": message.get("prefix_len"),
                        "reason": reason,
                        "parse_state": message.get("parse_state"),
                        "capture_incomplete": message.get("capture_incomplete"),
                        "body_ref": message.get("body_ref") is not None,
                    }
                )
    messages = sum(outcomes.values())
    return {
        "flows_inspected": flows,
        "messages": messages,
        **outcomes,
        "unavailable_reasons": dict(sorted(reasons.items())),
        "unknown_reasons": sorted(unknown_reasons),
        # The closed set itself travels with the report so a future reason is
        # obviously a gate update: bump the table and the provenance with it.
        "reason_set_size": len(UNAVAILABLE_REASONS),
        "reason_provenance": dict(REASON_PROVENANCE),
        "silently_empty_samples": silent_samples,
        "flows_without_rows": missing,
        "list_failures": failures,
        # Backwards-compatible aliases for report consumers.
        "captured_messages": outcomes["visible"],
        "empty_messages": outcomes["legitimately_empty"] + outcomes["explicitly_unavailable"],
    }


def capture_quota_bytes(fixture: Fixture) -> int | None:
    """The quota the running Proxy was actually started with.

    Read from the generated `proxy.json` rather than assumed, so the report
    reflects the real configuration even if a caller overrides it.
    """
    try:
        config = json.loads((fixture.workdir / "proxy.json").read_text())
    except (OSError, ValueError):
        return None
    quota = (config.get("capture") or {}).get("quota_bytes")
    return int(quota) if quota else None


def retention_depth(
    coverage: dict,
    after_capture: dict,
    durable_delta: int | None,
    *,
    status_window_seconds: float | None,
    load_seconds: float | None,
    window_basis: str,
    epoch_compatible: bool,
    quota_bytes: int | None,
    epochs_present: bool = True,
) -> dict:
    """How much traffic the store currently holds, expressed in seconds.

    Reported as data so a retention regression is visible even when the
    classification invariant holds. `store_messages` is the live retained
    count. The rate uses the **observed status window**, not the load window:
    the before/after counters are sampled after the probe wait, so dividing
    their delta by the load-only duration would overstate the rate.

    The rate is deliberately `None` when the two status samples cannot be
    compared: a missing delta, a spool epoch change, or a non-positive window.
    A guessed rate is worse than an explicit unknown.
    """
    retained = after_capture.get("store_messages")
    store_bytes = after_capture.get("store_bytes")
    rate = None
    unknown = None
    if durable_delta is None:
        unknown = "durable sequence delta unavailable"
    elif not epochs_present:
        # Both status reads simply lacked an epoch. That is *not* a resync, and
        # calling it one would hide a missing field behind a plausible story.
        unknown = "spool epoch unavailable in the status samples"
    elif not epoch_compatible:
        unknown = "spool epoch changed between the status samples"
    elif status_window_seconds is None or status_window_seconds <= 0:
        unknown = "status sample window unavailable"
    else:
        rate = durable_delta / status_window_seconds
    seconds_covered = None
    if retained is not None and rate:
        seconds_covered = round(retained / rate, 3)
    percent_of_quota = None
    if store_bytes is not None and quota_bytes:
        percent_of_quota = round(100.0 * store_bytes / quota_bytes, 2)
    return {
        "messages_retained": retained,
        "store_bytes": store_bytes,
        "quota_bytes": quota_bytes,
        "store_percent_of_quota": percent_of_quota,
        "messages_per_second": round(rate, 2) if rate is not None else None,
        "seconds_of_load_covered": seconds_covered,
        "status_window_seconds": (
            round(status_window_seconds, 3) if status_window_seconds is not None else None
        ),
        "load_seconds": round(load_seconds, 3) if load_seconds is not None else None,
        "window_basis": window_basis,
        "rate_unknown_reason": unknown,
        "durable_delta": durable_delta,
        "messages_sampled": coverage.get("messages"),
    }


class CaptureStatusSampler:
    """Bounded <=1 Hz capture-status sampler, independent of request producers.

    The before/after status pair alone cannot show *when* the spool head and ACK
    floor moved during the probe wait. This sampler records only the durable
    head, ACK floor, store gauges, source epoch and a monotonic timestamp. It is
    deliberately not driven by the request generator: a per-request poll would
    change the workload it is supposed to observe.
    """

    def __init__(self, fixture, *, interval: float = 1.0, max_samples: int = 256,
                 max_bytes: int = 64 * 1024, status_timeout: float = 15.0):
        self.fixture = fixture
        self.interval = interval
        self.max_samples = max_samples
        self.max_bytes = max_bytes
        # `Fixture.status()` uses a 15 s HTTP timeout. A stop must cover one
        # in-flight read, or the daemon thread would outlive its join.
        self.status_timeout = status_timeout
        self._stop = threading.Event()
        self._thread = None
        self._lock = threading.Lock()
        self.series: list[dict] = []
        self.bytes = 0
        self.dropped = 0
        self.errors = 0
        self.truncated = False
        self.incomplete = False
        self.stop_timeout_seconds = 0.0

    def start(self) -> None:
        self._thread = threading.Thread(
            target=self._run, name="capture-status-sampler", daemon=True
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            # Cover one blocked status read (bounded by the fixture's own HTTP
            # timeout) plus a small margin. If the thread still refuses to
            # finish, say so instead of pretending the join was clean.
            self.stop_timeout_seconds = self.status_timeout + 1.0
            self._thread.join(timeout=self.stop_timeout_seconds)
            self.incomplete = self._thread.is_alive()

    def _run(self) -> None:
        while not self._stop.is_set():
            self.sample_once()
            self._stop.wait(self.interval)

    def sample_once(self) -> None:
        """Take one bounded sample. Never raises into the measurement."""
        t = time.monotonic()
        try:
            status = self.fixture.status()
            capture = _capture_status(status if isinstance(status, dict) else {})
            present = capture["present"]
            record = {
                "t": round(t, 6),
                "capture_present": capture["capture_present"],
                "spool_durable_sequence": present.get("spool_durable_sequence"),
                "spool_acked_floor": present.get("spool_acked_floor"),
                "store_messages": present.get("store_messages"),
                "store_bytes": present.get("store_bytes"),
                "spool_degraded": present.get("spool_degraded"),
                "proxy_epoch_id": (
                    status.get("proxy_epoch_id") if isinstance(status, dict) else None
                ),
            }
            is_error = False
        except Exception as error:  # a diagnostic read must not fail the run
            record = {"t": round(t, 6), "error_type": type(error).__name__}
            is_error = True
        size = len(json.dumps(record, separators=(",", ":")).encode("utf-8"))
        with self._lock:
            if len(self.series) >= self.max_samples or self.bytes + size > self.max_bytes:
                self.dropped += 1
                self.truncated = True
                return
            self.series.append(record)
            self.bytes += size
            if is_error:
                self.errors += 1

    def summary(self) -> dict:
        with self._lock:
            series = list(self.series)
            return {
                "interval_seconds": self.interval,
                "max_samples": self.max_samples,
                "max_bytes": self.max_bytes,
                "samples": len(series),
                "bytes": self.bytes,
                "dropped": self.dropped,
                "errors": self.errors,
                "truncated": self.truncated,
                "incomplete": self.incomplete,
                "stop_timeout_seconds": round(self.stop_timeout_seconds, 3),
                "first_t": series[0]["t"] if series else None,
                "last_t": series[-1]["t"] if series else None,
                "series": series,
            }


def run_mixed(fixture: Fixture, args) -> dict:
    # The status pair must be timestamped on the same monotonic clock as the
    # probe. `after` is sampled *after* the probe wait, so the counter delta
    # spans load + probe wait; dividing it by the load duration alone would
    # overstate the rate. The sampler runs across both phases so the probe wait
    # is observable even when the before/after pair is all we keep.
    sampler = CaptureStatusSampler(fixture)
    sampler.start()
    t_before = time.monotonic()
    before = fixture.status()
    t_before_done = time.monotonic()
    fixture.sample("mixed:before")
    segments = []
    if args.concurrency_sweep:
        levels = CONCURRENCY
        per = max(1.0, args.duration / len(levels))
    else:
        levels = [args.concurrency]
        per = args.duration
    for level in levels:
        try:
            segments.append(mixed_segment(fixture, level, per))
        except Exception as error:
            segments.append(
                {
                    "workers": level,
                    "ok": False,
                    "requests": 0,
                    "errors": 0,
                    "bytes": 0,
                    "integrity_verified": 0,
                    "error": f"{type(error).__name__}: {error}",
                }
            )
    fixture.sample("mixed:after")
    t_after = time.monotonic()
    after = fixture.status()
    t_after_done = time.monotonic()
    sampler.stop()
    coverage = capture_coverage(fixture)
    before_capture = _capture_status(before)
    after_capture = _capture_status(after)

    # The rate window is the interval between the *two status reads*, not the
    # load interval. Use the read midpoints: the counter values describe the
    # state somewhere inside each request, so the honest window is midpoint to
    # midpoint. The read duration is recorded separately, never folded in.
    before_mid = (t_before + t_before_done) / 2.0
    after_mid = (t_after + t_after_done) / 2.0
    status_window = max(0.0, after_mid - before_mid)
    epoch_before = before.get("proxy_epoch_id") if isinstance(before, dict) else None
    epoch_after = after.get("proxy_epoch_id") if isinstance(after, dict) else None
    epochs_present = bool(epoch_before) and bool(epoch_after)
    epoch_compatible = epochs_present and epoch_before == epoch_after
    if not epochs_present:
        # A missing field is not a resync. Keep the two reasons distinct so the
        # report says what actually happened.
        window_basis = "status_reads_epoch_missing"
    elif epoch_before != epoch_after:
        window_basis = "status_reads_epoch_changed"
    elif status_window > 0:
        window_basis = "status_reads"
    else:
        window_basis = "unavailable"

    def delta(key: str):
        present_before = before_capture["present"]
        present_after = after_capture["present"]
        if key not in present_before or key not in present_after:
            return None
        try:
            return int(present_after[key]) - int(present_before[key])
        except (TypeError, ValueError):
            return None

    requests = sum(segment["requests"] for segment in segments)
    errors = sum(segment["errors"] for segment in segments)
    bytes_received = sum(segment["bytes"] for segment in segments)
    total_seconds = sum(segment["seconds"] for segment in segments)
    # Latency is reported per concurrency level so growth is visible run over
    # run, and asserted at every level that ran a capture probe.
    latency_levels = [
        {
            "workers": segment.get("workers"),
            "arrival_seconds": segment.get("probe_arrival_seconds"),
            "reparse_lag": segment.get("probe_reparse_lag"),
            "limit_seconds": segment.get("probe_latency_limit_seconds"),
            "ok": segment.get("probe_latency_ok"),
        }
        for segment in segments
        if "probe_arrival_seconds" in segment
    ]
    arrivals = [
        level["arrival_seconds"]
        for level in latency_levels
        if level["arrival_seconds"] is not None
    ]
    median_arrival = statistics.median(arrivals) if arrivals else None
    median_ok = (
        1 if median_arrival is not None and median_arrival <= PROBE_LATENCY_LIMIT_SECONDS else 0
    )
    latency_error = None
    if median_arrival is not None and median_ok == 0:
        latency_error = (
            f"median capture publish latency {median_arrival}s exceeds the "
            f"{PROBE_LATENCY_LIMIT_SECONDS}s bound across {len(arrivals)} levels"
        )
    # Aggregate the classified failures across concurrency levels.
    error_classes: dict[str, int] = {}
    error_stages: dict[str, int] = {}
    error_kinds: dict[str, int] = {}
    for segment in segments:
        for key, count in (segment.get("error_classes") or {}).items():
            error_classes[key] = error_classes.get(key, 0) + count
        for key, count in (segment.get("error_stages") or {}).items():
            error_stages[key] = error_stages.get(key, 0) + count
        for key, count in (segment.get("error_kinds") or {}).items():
            error_kinds[key] = error_kinds.get(key, 0) + count
    return {
        "segments": segments,
        "requests": requests,
        "errors": errors,
        "error_classes": error_classes,
        "error_stages": error_stages,
        "error_kinds": error_kinds,
        "bytes": bytes_received,
        "requests_per_second": round(requests / max(total_seconds, 0.001), 2),
        "bytes_per_second": round(bytes_received / max(total_seconds, 0.001), 1),
        "integrity_verified": sum(segment["integrity_verified"] for segment in segments),
        "drops": {
            "telemetry_dropped": delta("telemetry_dropped"),
            "rejected_flows": delta("rejected_flows"),
            "dropped_udp_datagrams": delta("dropped_udp_datagrams"),
            "indexing_dropped": delta("indexing_dropped"),
            "capture_store_evicted": delta("store_evicted"),
            "capture_worker_queue_depth": after_capture["present"].get("worker_queue_depth"),
            "capture_reparse_lag": after_capture["present"].get("reparse_lag"),
            "capture_store_bytes": after_capture["present"].get("store_bytes"),
            "capture_store_messages": after_capture["present"].get("store_messages"),
            "capture_spool_durable_sequence": after_capture["present"].get("spool_durable_sequence"),
            "capture_spool_acked_floor": after_capture["present"].get("spool_acked_floor"),
            "capture_spool_degraded": after_capture["present"].get("spool_degraded"),
            "capture_protocol_version": after_capture["present"].get("protocol_version"),
        },
        "capture_coverage": coverage,
        "retention": retention_depth(
            coverage,
            after_capture["present"],
            delta("spool_durable_sequence"),
            status_window_seconds=status_window,
            load_seconds=total_seconds,
            window_basis=window_basis,
            epoch_compatible=epoch_compatible,
            quota_bytes=capture_quota_bytes(fixture),
            epochs_present=epochs_present,
        ),
        "capture_status_window": {
            "t_before": round(t_before, 6),
            "t_before_done": round(t_before_done, 6),
            "t_after": round(t_after, 6),
            "t_after_done": round(t_after_done, 6),
            "status_window_seconds": round(status_window, 3),
            "load_seconds": round(total_seconds, 3),
            "probe_wait_in_window": round(status_window - total_seconds, 3),
            "epoch_before": epoch_before,
            "epoch_after": epoch_after,
            "epochs_present": epochs_present,
            "epoch_compatible": epoch_compatible,
            "window_basis": window_basis,
        },
        "capture_status_series": sampler.summary(),
        "latency": {
            "levels": latency_levels,
            "median_arrival_seconds": median_arrival,
            "median_ok": median_ok,
            "worst_arrival_seconds": max(arrivals) if arrivals else None,
            "limit_seconds": PROBE_LATENCY_LIMIT_SECONDS,
            "ceiling_seconds": PROBE_LATENCY_CEILING_SECONDS,
            "wait_budget_seconds": PROBE_WAIT_BUDGET_SECONDS,
            "error": latency_error,
        },
        "status_before": before_capture,
        "status_after": after_capture,
        "ok": (
            errors == 0
            and requests > 0
            # Every message is visible, or explicitly unavailable with a reason
            # from the closed set. Never silently empty.
            and coverage["silently_empty"] == 0
            and not coverage["unknown_reasons"]
            and coverage["flows_without_rows"] == 0
            and after_capture["present"].get("spool_degraded") is False
            and all(segment.get("integrity_verified") for segment in segments)
            # Latency stays asserted: a systematic regression fails the median
            # bound, a catastrophic single-level stall fails the ceiling.
            and median_ok == 1
            and all(segment.get("probe_latency_ok", 1) for segment in segments)
        ),
    }


def run_soak(fixture: Fixture, seconds: float, workers: int) -> dict:
    before = fixture.status()
    fixture.sample("soak:before")
    segment = mixed_segment(fixture, workers, seconds)
    fixture.sample("soak:after")
    after = fixture.status()
    samples = fixture.samples
    rss = [
        sample["processes"]["core"]["rss_bytes"] + sample["processes"]["proxy"]["rss_bytes"]
        for sample in samples
        if "core" in sample["processes"] and "proxy" in sample["processes"]
    ]
    window = max(1, len(rss) // 5)
    growth = (sum(rss[-window:]) / window - sum(rss[:window]) / window) if len(rss) >= 2 * window else 0
    return {
        "seconds": seconds,
        "workers": workers,
        "segment": segment,
        "rss_samples": len(rss),
        "rss_first_window_mean_bytes": int(sum(rss[:window]) / window) if rss else 0,
        "rss_last_window_mean_bytes": int(sum(rss[-window:]) / window) if rss else 0,
        "rss_growth_bytes": int(growth),
        "bounded_growth": growth < 32 * 1024 * 1024,
        "status_before": _capture_status(before),
        "status_after": _capture_status(after),
        "ok": segment["errors"] == 0 and growth < 32 * 1024 * 1024,
    }


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------


def compare_direct_vs_proxy(direct: dict | None, mixed: dict) -> dict:
    """Per-level direct vs proxied counts, so a fixture bottleneck is visible."""
    if not direct:
        return {"available": False, "reason": "direct baseline was not run"}
    by_level = {segment["workers"]: segment for segment in mixed.get("segments", [])}
    rows = []
    for segment in direct.get("segments", []):
        level = segment["workers"]
        proxied = by_level.get(level)
        rows.append(
            {
                "workers": level,
                "direct": {
                    "requests": segment["requests"],
                    "errors": segment["errors"],
                    "requests_per_second": segment["requests_per_second"],
                    "error_classes": segment.get("error_classes") or {},
                },
                "proxied": {
                    "requests": proxied["requests"] if proxied else None,
                    "errors": proxied["errors"] if proxied else None,
                    "requests_per_second": proxied["requests_per_second"] if proxied else None,
                    "error_classes": (proxied or {}).get("error_classes") or {},
                },
            }
        )
    direct_errors = sum(row["direct"]["errors"] for row in rows)
    proxied_errors = sum(
        row["proxied"]["errors"] or 0 for row in rows if row["proxied"]["errors"] is not None
    )
    return {
        "available": True,
        "rows": rows,
        "direct_errors_total": direct_errors,
        "proxied_errors_total": proxied_errors,
        "attribution": (
            "the fixture backend itself fails at these levels: fix the harness "
            "before attributing client errors to Hydra"
            if direct_errors
            else "the fixture backend is clean at every level, so client errors "
            "seen only through the Proxy belong to the proxied path"
        ),
    }


def run(args, direct: dict | None = None) -> tuple[int, dict]:
    started = time.monotonic()
    report = {
        "kind": "capture-performance-matrix",
        "status": "running",
        "started_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "commands": {
            "build": "cargo build --locked --release -p hydra-core -p hydra-proxy",
            "matrix": "python3 tests/performance/visible_traffic.py --duration 60",
            "soak": "python3 tests/performance/visible_traffic.py --duration 60 --soak 3600",
        },
        "profile": args.profile,
        "host": host_limits(),
        "conditions": {
            "enforced_cpus_per_child": args.cpus,
            "enforced_rss_bytes_per_child": (args.rss_mib * 1024 * 1024) if args.rss_mib else None,
            "per_child_note": (
                "sched_setaffinity + RLIMIT_AS are applied to EACH child, so the "
                "two-process fixture has a 4 vCPU / 4 GiB ceiling in total, not a "
                "2 vCPU / 2 GiB global one"
            ),
            "combined_ceiling": {
                "cpus": (len(args.cpus) * 2) if args.cpus else None,
                "rss_bytes": (args.rss_mib * 2 * 1024 * 1024) if args.rss_mib else None,
            },
            "global_cgroup_limit": host_limits()["cgroup"],
            "global_cgroup_note": (
                "the session cgroup sets no memory or cpu limit, so no global "
                "2 GiB/2 vCPU bound is claimed; only the per-child limits above "
                "are real"
            ),
        },
        "not_measured": dict(NOT_MEASURED),
    }
    fixture = Fixture(
        profile=args.profile,
        cpus=args.cpus,
        rss_bytes=(args.rss_mib * 1024 * 1024) if args.rss_mib else None,
        capture=True,
        verbose=args.verbose,
    )
    report["workdir"] = str(fixture.workdir)
    report["provenance"] = fixture.provenance
    try:
        fixture.start()
        report["process_identity"] = fixture.process_identity
        report["preflight"] = preflight_capture(fixture)
        # Each section records its own failure so the report always carries the
        # measured cells, resources and provenance, even when a later stage
        # fails. A section that raised is a failed section, never a skipped one.
        try:
            report["matrix"] = run_matrix(fixture, args)
        except Exception as error:
            report["matrix"] = {
                "ok": False,
                "cells": {},
                "failures": [{"cell": "<matrix>", "error": f"{type(error).__name__}: {error}"}],
            }
        try:
            report["mixed"] = run_mixed(fixture, args)
        except Exception as error:
            report["mixed"] = {
                "ok": False,
                "segments": [],
                "requests": 0,
                "errors": 0,
                "bytes": 0,
                "integrity_verified": 0,
                "drops": {},
                "capture_coverage": None,
                "error": f"{type(error).__name__}: {error}",
            }
        report["direct_baseline"] = direct
        report["direct_vs_proxy"] = compare_direct_vs_proxy(direct, report["mixed"])
        report["resources"] = fixture.resource_summary()
        report["status_after"] = fixture.status()
        if args.soak:
            try:
                report["soak"] = run_soak(fixture, args.soak, args.concurrency)
            except Exception as error:
                report["soak"] = {"ok": False, "error": f"{type(error).__name__}: {error}"}
        else:
            report["soak"] = {"measured": False, "reason": NOT_MEASURED["soak_1h"]}
        report["provenance_after"] = fixture.provenance_after()
        ok = (
            report["matrix"]["ok"]
            and report["mixed"]["ok"]
            and report["mixed"]["integrity_verified"] > 0
            and (not args.soak or report["soak"]["ok"])
        )
        report["status"] = "pass" if ok else "failed"
        report["summary"] = _summary(report, started)
        return (0 if ok else 1), report
    except Blocked as error:
        report["status"] = "blocked"
        report["blocked"] = error.as_dict()
        report["summary"] = _summary(report, started)
        return 2, report
    except Exception as error:
        report["status"] = "failed"
        report["error"] = {
            "type": type(error).__name__,
            "message": str(error),
            "traceback": traceback.format_exc(limit=8),
        }
        report["summary"] = _summary(report, started)
        return 1, report
    finally:
        fixture.stop()


def _summary(report: dict, started: float) -> dict:
    """A summary is always written, even for a failed or blocked run."""
    matrix = report.get("matrix") or {}
    mixed = report.get("mixed") or {}
    resources = report.get("resources") or {}
    provenance = report.get("provenance_after") or {}
    return {
        "matrix_cells": len(matrix.get("cells") or {}),
        "matrix_failures": len(matrix.get("failures") or []),
        "mixed_requests": mixed.get("requests"),
        "mixed_errors": mixed.get("errors"),
        "mixed_requests_per_second": mixed.get("requests_per_second"),
        "mixed_bytes_per_second": mixed.get("bytes_per_second"),
        "mixed_integrity_verified": mixed.get("integrity_verified"),
        "capture_coverage": mixed.get("capture_coverage"),
        "mixed_latency": mixed.get("latency"),
        "mixed_retention": mixed.get("retention"),
        "combined_rss_peak_bytes": resources.get("combined_rss_peak_bytes"),
        "source_changed_mid_run": provenance.get("source_changed_mid_run"),
        "release_evidence": provenance.get("release_evidence"),
        "direct_errors_total": (report.get("direct_vs_proxy") or {}).get("direct_errors_total"),
        "proxied_errors_total": (report.get("direct_vs_proxy") or {}).get("proxied_errors_total"),
        "error_attribution": (report.get("direct_vs_proxy") or {}).get("attribution"),
        "seconds": round(time.monotonic() - started, 3),
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", default=os.environ.get("HYDRA_BUILD_PROFILE", "release"))
    parser.add_argument("--output", type=pathlib.Path)
    parser.add_argument("--self-check", action="store_true")
    parser.add_argument("--preflight-only", action="store_true")
    parser.add_argument("--duration", type=float, default=60.0)
    parser.add_argument("--concurrency", type=int, default=16)
    parser.add_argument("--concurrency-sweep", action="store_true", default=True)
    parser.add_argument("--no-concurrency-sweep", dest="concurrency_sweep", action="store_false")
    parser.add_argument("--soak", type=float, default=0.0)
    parser.add_argument(
        "--direct-baseline",
        action="store_true",
        default=True,
        help="run the same workload against the backend with no Hydra (default on)",
    )
    parser.add_argument(
        "--skip-direct", dest="direct_baseline", action="store_false",
        help="skip the no-Hydra control run",
    )
    parser.add_argument(
        "--direct-seconds",
        type=float,
        default=5.0,
        help="seconds per concurrency level for the no-Hydra control",
    )
    parser.add_argument(
        "--direct-only",
        action="store_true",
        help="run only the no-Hydra control (needs no binaries or build stamp)",
    )
    parser.add_argument("--quick", action="store_true")
    parser.add_argument("--rss-mib", type=int, default=2048)
    parser.add_argument("--no-limits", action="store_true")
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args(argv)
    if args.duration < 5 or args.duration > 3600:
        parser.error("--duration must be 5..3600 seconds")
    if args.concurrency < 1 or args.concurrency > 128:
        parser.error("--concurrency must be 1..128")
    if args.soak and not 60 <= args.soak <= 7200:
        parser.error("--soak must be 60..7200 seconds")
    if not 1 <= args.direct_seconds <= 60:
        parser.error("--direct-seconds must be 1..60")
    if args.self_check:
        return self_check()
    if args.no_limits:
        args.cpus = None
        args.rss_mib = 0
    else:
        args.cpus = sorted(os.sched_getaffinity(0))[:2]
    output = args.output or default_output_dir("performance")
    report: dict = {"status": "running"}
    started = time.monotonic()
    try:
        if args.direct_only:
            # No Hydra and no build stamp: this control only measures the
            # fixture backend, so it is valid on any checkout state.
            report = {
                "kind": "direct-baseline-only",
                "status": "running",
                "host": host_limits(),
                "conditions": {
                    "enforced_cpus_per_child": args.cpus,
                    "enforced_rss_bytes_per_child": (args.rss_mib * 1024 * 1024) if args.rss_mib else None,
                    "note": "no Hydra process in the path; only the harness runs",
                },
            }
            direct = run_direct_baseline(
                [1, 16, 64, 128], args.direct_seconds
            )
            report["direct_baseline"] = direct
            report["status"] = "pass" if direct["ok"] else "failed"
            report["summary"] = {
                "direct_requests": direct["totals"]["requests"],
                "direct_errors": direct["totals"]["errors"],
                "backend_request_queue_size": direct["backend"]["request_queue_size"],
                "resources": direct["resources"],
            }
            code = 0 if direct["ok"] else 1
        elif args.preflight_only:
            fixture = Fixture(
                profile=args.profile,
                cpus=args.cpus,
                rss_bytes=(args.rss_mib * 1024 * 1024) if args.rss_mib else None,
                capture=True,
                verbose=args.verbose,
            )
            try:
                fixture.start()
                report = {
                    "kind": "preflight-only",
                    "status": "pass",
                    "provenance": fixture.provenance,
                    "host": host_limits(),
                    "preflight": preflight_capture(fixture),
                }
            finally:
                fixture.stop()
            code = 0
        else:
            direct = None
            if args.direct_baseline:
                # Control first, while the machine is otherwise idle, so the
                # comparison is not polluted by the Proxy's own load.
                direct = run_direct_baseline(
                    [1, 16, 64, 128] if args.concurrency_sweep else [args.concurrency],
                    args.direct_seconds,
                )
            code, report = run(args, direct)
    except Blocked as error:
        code, report = 2, {"kind": "capture-performance-matrix", "status": "blocked",
                           "blocked": error.as_dict()}
    report["elapsed_seconds"] = round(time.monotonic() - started, 3)
    path = write_report(output / "report.json", report)
    print(json.dumps({"status": report.get("status"), "report": str(path),
                      "elapsed_seconds": report.get("elapsed_seconds")}, indent=2))
    return code


if __name__ == "__main__":
    sys.exit(main())
